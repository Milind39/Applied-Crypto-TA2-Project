import { Server as HttpServer } from 'http';
import { Server, Socket } from 'socket.io';
import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import { config } from './config';
import { query } from './db';
import { storeEncryptedMessage } from './services/messageService';
import {
  decryptTransportPayload,
  encryptTransportPayload,
  getTransportSession,
} from './ca/pq-transport';

interface AuthenticatedSocket extends Socket {
  userId?: string;
  username?: string;
  pqSessionId?: string;
}

// Map userId -> Set<socketId> for multiple tabs/devices
const userSockets = new Map<string, Set<string>>();
// Map socketId -> pqSessionId for PQ-encrypted Socket.IO transport
const socketPqSessions = new Map<string, string>();

function parseCookies(cookieHeader?: string): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!cookieHeader) return cookies;
  for (const part of cookieHeader.split(';')) {
    const idx = part.indexOf('=');
    if (idx > -1) {
      const key = part.slice(0, idx).trim();
      const val = decodeURIComponent(part.slice(idx + 1).trim());
      cookies[key] = val;
    }
  }
  return cookies;
}

function emitToSocket(io: Server, socketId: string, event: string, payload: any): void {
  const pqSessionId = socketPqSessions.get(socketId);
  if (pqSessionId && getTransportSession(pqSessionId)) {
    encryptTransportPayload(pqSessionId, { event, data: payload })
      .then((envelope) => {
        io.to(socketId).emit('pq:event', envelope);
      })
      .catch((err) => {
        console.error('[Socket] PQ transport encrypt error:', (err as Error).message);
      });
    return;
  }
  io.to(socketId).emit(event, payload);
}

function emitToUser(io: Server, userId: string, event: string, payload: any): void {
  const sockets = userSockets.get(userId);
  if (!sockets) return;
  for (const socketId of sockets) {
    emitToSocket(io, socketId, event, payload);
  }
}

function broadcastPresence(
  io: Server,
  senderSocketId: string,
  event: string,
  payload: any
): void {
  for (const [socketId] of io.sockets.sockets) {
    if (socketId !== senderSocketId) {
      emitToSocket(io, socketId, event, payload);
    }
  }
}

export function initSocketIO(httpServer: HttpServer): Server {
  const io = new Server(httpServer, {
    cors: {
      origin: config.corsOrigin,
      credentials: true,
      methods: ['GET', 'POST'],
    },
  });

  // Auth middleware: verify JWT from handshake auth or cookies
  io.use(async (socket: AuthenticatedSocket, next) => {
    let token = socket.handshake.auth?.token as string | undefined;

    if (!token && socket.handshake.headers.authorization) {
      const authHeader = socket.handshake.headers.authorization;
      if (authHeader.startsWith('Bearer ')) {
        token = authHeader.substring(7);
      }
    }

    if (!token && socket.handshake.headers.cookie) {
      const cookies = parseCookies(socket.handshake.headers.cookie);
      token = cookies.token;
    }

    if (!token) {
      return next(new Error('Authentication required'));
    }

    try {
      const decoded = jwt.verify(token, config.jwtSecret) as {
        id: string;
        username: string;
        email: string;
      };

      const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
      const sessionRes = await query<{ is_active: boolean; expires_at: Date; is_email_verified: any }>(
        `SELECT s.is_active, s.expires_at, u.is_email_verified
         FROM sessions s
         JOIN users u ON s.user_id = u.id
         WHERE s.token_hash = $1 LIMIT 1`,
        [tokenHash]
      );

      if (
        sessionRes.rows.length > 0 &&
        (!sessionRes.rows[0].is_active ||
          new Date(sessionRes.rows[0].expires_at) < new Date())
      ) {
        return next(new Error('Session expired or revoked'));
      }

      if (
        sessionRes.rows.length > 0 &&
        config.requireEmailVerification &&
        process.env.NODE_ENV !== 'test' &&
        !Boolean(sessionRes.rows[0].is_email_verified)
      ) {
        return next(new Error('Account email not verified'));
      }

      socket.userId = decoded.id;
      socket.username = decoded.username;
      next();
    } catch {
      next(new Error('Invalid or expired token'));
    }
  });

  io.on('connection', async (socket: AuthenticatedSocket) => {
    const userId = socket.userId!;
    const username = socket.username!;

    // Attach PQ transport session if provided in handshake auth
    const authPqSessionId = socket.handshake.auth?.pqSessionId as string | undefined;
    if (authPqSessionId && getTransportSession(authPqSessionId)) {
      socket.pqSessionId = authPqSessionId;
      socketPqSessions.set(socket.id, authPqSessionId);
    }

    socket.on(
      'pq:attach',
      (data: { sessionId?: string }, callback?: (ack: { ok?: boolean; error?: string }) => void) => {
        if (data?.sessionId && getTransportSession(data.sessionId)) {
          socket.pqSessionId = data.sessionId;
          socketPqSessions.set(socket.id, data.sessionId);
          callback?.({ ok: true });
        } else {
          callback?.({ error: 'Invalid or expired PQ transport session' });
        }
      }
    );

    // Track socket
    if (!userSockets.has(userId)) {
      userSockets.set(userId, new Set());
    }
    const sockets = userSockets.get(userId)!;
    const isFirstConnection = sockets.size === 0;
    sockets.add(socket.id);

    if (isFirstConnection) {
      try {
        await query(
          'UPDATE users SET is_online = TRUE, updated_at = NOW() WHERE id = $1',
          [userId]
        );
        broadcastPresence(io, socket.id, 'user:online', { userId, username });
      } catch (err) {
        console.error('[Socket] Error setting user online:', (err as Error).message);
      }
    }

    const handleMessageSend = async (
      data: {
        conversationId: string;
        recipientId: string;
        ciphertext: string;
        nonce?: string;
        iv?: string;
        tag?: string;
        sequenceNumber?: number;
        metadata?: Record<string, any>;
        messageId?: string;
      },
      callback?: (ack: any) => void
    ) => {
      try {
        if (!data || !data.conversationId || !data.ciphertext) {
          if (callback) callback({ error: 'Invalid message payload' });
          return;
        }

        if ((data as any).plaintext !== undefined) {
          if (callback) callback({ error: 'Plaintext messages are not permitted' });
          return;
        }

        const outcome = await storeEncryptedMessage({
          conversationId: data.conversationId,
          senderId: userId,
          ciphertext: data.ciphertext,
          nonce: data.nonce,
          iv: data.iv,
          tag: data.tag,
          sequenceNumber: data.sequenceNumber,
          metadata: data.metadata,
          messageId: data.messageId,
        });

        if (!outcome.ok) {
          if (callback) callback({ error: outcome.error });
          return;
        }

        const storedMessage = outcome.message;
        const recipientId =
          data.recipientId ||
          (outcome.participantA === userId
            ? outcome.participantB
            : outcome.participantA);

        // Deliver to recipient sockets
        emitToUser(io, recipientId, 'message:receive', {
          ...storedMessage,
          clientMessageId: data.messageId,
        });

        // Sync to all sender sockets (including current socket to guarantee delivery confirmation & sidebar update)
        emitToUser(io, userId, 'message:receive', {
          ...storedMessage,
          clientMessageId: data.messageId,
        });

        if (callback) {
          callback({ ok: true, message: storedMessage });
        }
      } catch (err) {
        console.error('[Socket] message:send error:', (err as Error).message);
        if (callback) callback({ error: 'Failed to send message' });
      }
    };

    const handleMessageDelivered = async (data: {
      messageId: string;
      conversationId?: string;
    }) => {
      try {
        if (!data?.messageId) return;

        const checkMsg = await query<{ id: string; conversation_id: string; sender_id: string }>(
          `SELECT m.id, m.conversation_id, m.sender_id
           FROM messages m
           JOIN conversations c ON c.id = m.conversation_id
           WHERE m.id = $1
             AND (c.participant_a = $2 OR c.participant_b = $2)
             AND m.sender_id != $2`,
          [data.messageId, userId]
        );

        if (checkMsg.rows.length > 0) {
          await query(
            `UPDATE messages
             SET status = CASE WHEN status = 'read' THEN 'read' ELSE 'delivered' END,
                 delivered_at = COALESCE(delivered_at, NOW())
             WHERE id = $1`,
            [data.messageId]
          );

          const result = await query(
            `SELECT id, conversation_id, sender_id, status, delivered_at FROM messages WHERE id = $1`,
            [data.messageId]
          );

          if (result.rows.length > 0) {
            const msg = result.rows[0];
            emitToUser(io, msg.sender_id, 'message:delivered', {
              messageId: msg.id,
              conversationId: msg.conversation_id,
              deliveredAt: msg.delivered_at,
              status: msg.status,
            });
          }
        }
      } catch (err) {
        console.error('[Socket] message:delivered error:', (err as Error).message);
      }
    };

    const handleMessageRead = async (data: {
      messageId: string;
      conversationId?: string;
    }) => {
      try {
        if (!data?.messageId) return;

        const checkMsg = await query<{ id: string; conversation_id: string; sender_id: string }>(
          `SELECT m.id, m.conversation_id, m.sender_id
           FROM messages m
           JOIN conversations c ON c.id = m.conversation_id
           WHERE m.id = $1
             AND (c.participant_a = $2 OR c.participant_b = $2)
             AND m.sender_id != $2`,
          [data.messageId, userId]
        );

        if (checkMsg.rows.length > 0) {
          await query(
            `UPDATE messages
             SET status = 'read',
                 delivered_at = COALESCE(delivered_at, NOW()),
                 read_at = COALESCE(read_at, NOW())
             WHERE id = $1`,
            [data.messageId]
          );

          const result = await query(
            `SELECT id, conversation_id, sender_id, status, read_at FROM messages WHERE id = $1`,
            [data.messageId]
          );

          if (result.rows.length > 0) {
            const msg = result.rows[0];
            emitToUser(io, msg.sender_id, 'message:read', {
              messageId: msg.id,
              conversationId: msg.conversation_id,
              readAt: msg.read_at,
              status: msg.status,
            });
          }
        }
      } catch (err) {
        console.error('[Socket] message:read error:', (err as Error).message);
      }
    };

    const handleHandshakeInitiate = (data: {
      targetUserId: string;
      kemPublicKey: string;
      signedKemPublicKey?: string;
      signature?: string;
      certificate?: any;
      caSignature?: string;
      conversationId?: string;
      senderSigningPublicKey?: string;
    }) => {
      if (
        !data?.targetUserId ||
        !data?.kemPublicKey ||
        (!data?.signedKemPublicKey && !data?.signature)
      ) {
        return;
      }
      emitToUser(io, data.targetUserId, 'handshake:initiate', {
        ...data,
        fromUserId: userId,
        fromUsername: username,
      });
    };

    const handleHandshakeRespond = (data: {
      targetUserId: string;
      encapsulatedKey?: string;
      encapsulatedCiphertext?: string;
      signedEncapsulatedKey?: string;
      signature?: string;
      certificate?: any;
      caSignature?: string;
      conversationId?: string;
      senderSigningPublicKey?: string;
    }) => {
      if (
        !data?.targetUserId ||
        (!data?.encapsulatedKey && !data?.encapsulatedCiphertext) ||
        (!data?.signedEncapsulatedKey && !data?.signature)
      ) {
        return;
      }
      emitToUser(io, data.targetUserId, 'handshake:respond', {
        ...data,
        fromUserId: userId,
        fromUsername: username,
      });
    };

    const handleTyping = (
      event: 'typing:start' | 'typing:stop',
      data: { targetUserId: string; conversationId?: string }
    ) => {
      if (!data?.targetUserId) return;
      emitToUser(io, data.targetUserId, event, {
        userId,
        username,
        conversationId: data.conversationId,
      });
    };

    // Plaintext socket event bindings (kept for compatibility with direct Socket.IO clients)
    socket.on('message:send', handleMessageSend);
    socket.on('message:delivered', handleMessageDelivered);
    socket.on('message:read', handleMessageRead);
    socket.on('handshake:initiate', handleHandshakeInitiate);
    socket.on('handshake:respond', handleHandshakeRespond);
    socket.on('typing:start', (d) => handleTyping('typing:start', d));
    socket.on('typing:stop', (d) => handleTyping('typing:stop', d));

    // PQ-encrypted transport event wrapper
    socket.on('pq:event', async (envelope: any, callback?: (ack: any) => void) => {
      try {
        const { sessionId, data: inner } = await decryptTransportPayload<{
          event: string;
          data: any;
        }>(envelope);

        if (!socket.pqSessionId) {
          socket.pqSessionId = sessionId;
          socketPqSessions.set(socket.id, sessionId);
        }

        const wrappedCallback = callback
          ? async (ackPayload: any) => {
              try {
                const encryptedAck = await encryptTransportPayload(sessionId, ackPayload);
                callback(encryptedAck);
              } catch {
                callback({ error: 'PQ transport ack encryption failed' });
              }
            }
          : undefined;

        switch (inner?.event) {
          case 'message:send':
            await handleMessageSend(inner.data, wrappedCallback);
            break;
          case 'message:delivered':
            await handleMessageDelivered(inner.data);
            break;
          case 'message:read':
            await handleMessageRead(inner.data);
            break;
          case 'handshake:initiate':
            handleHandshakeInitiate(inner.data);
            break;
          case 'handshake:respond':
            handleHandshakeRespond(inner.data);
            break;
          case 'typing:start':
            handleTyping('typing:start', inner.data);
            break;
          case 'typing:stop':
            handleTyping('typing:stop', inner.data);
            break;
          default:
            wrappedCallback?.({ error: `Unknown PQ event: ${inner?.event}` });
        }
      } catch (err) {
        callback?.({ error: (err as Error).message });
      }
    });

    // Disconnect handling
    socket.on('disconnect', async () => {
      socketPqSessions.delete(socket.id);
      const currentSockets = userSockets.get(userId);
      if (currentSockets) {
        currentSockets.delete(socket.id);
        if (currentSockets.size === 0) {
          userSockets.delete(userId);
          try {
            const now = new Date();
            await query(
              'UPDATE users SET is_online = FALSE, last_seen = NOW(), updated_at = NOW() WHERE id = $1',
              [userId]
            );
            const lastSeen = now.toISOString();
            broadcastPresence(io, socket.id, 'user:offline', {
              userId,
              username,
              lastSeen,
            });
          } catch (err) {
            console.error('[Socket] Error setting user offline:', (err as Error).message);
          }
        }
      }
    });
  });

  return io;
}
