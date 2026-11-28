import { io, Socket } from 'socket.io-client';
import { Message } from '../types';
import { ensureCsrfToken, normalizeMessage } from './api';
import {
  decryptFromServer,
  encryptForServer,
  ensureTransportSession,
  getActiveTransportSessionId,
} from '../crypto/pq-transport';

export interface IncomingHandshakeInitiate {
  fromUserId: string;
  fromUsername: string;
  kemPublicKey: string;
  signedKemPublicKey: string;
  conversationId?: string;
  senderSigningPublicKey?: string;
}

export interface IncomingHandshakeRespond {
  fromUserId: string;
  fromUsername: string;
  encapsulatedKey: string;
  signedEncapsulatedKey: string;
  conversationId?: string;
  senderSigningPublicKey?: string;
}

class SocketService {
  private socket: Socket | null = null;
  private listeners = new Map<string, Set<(data: any) => void>>();

  private dispatchLocal(event: string, data: any): void {
    const handlers = this.listeners.get(event);
    if (!handlers) return;
    for (const handler of handlers) {
      handler(data);
    }
  }

  private addListener(event: string, handler: (data: any) => void): () => void {
    if (!this.listeners.has(event)) {
      this.listeners.set(event, new Set());
    }
    this.listeners.get(event)!.add(handler);
    return () => {
      this.listeners.get(event)?.delete(handler);
    };
  }

  private emitPQ(
    event: string,
    data: any,
    callback?: (ack: any) => void
  ): void {
    if (!this.socket) {
      callback?.({ error: 'Socket not connected' });
      return;
    }

    encryptForServer({ event, data }, ensureCsrfToken)
      .then((envelope) => {
        if (!this.socket) {
          callback?.({ error: 'Socket not connected' });
          return;
        }
        this.socket.emit('pq:event', envelope, async (ack: any) => {
          if (!callback) return;
          if (ack && ack.pqTransport === true) {
            try {
              const decrypted = await decryptFromServer(ack);
              callback(decrypted);
            } catch (err) {
              callback({ error: (err as Error).message });
            }
          } else {
            callback(ack);
          }
        });
      })
      .catch((err) => {
        callback?.({ error: (err as Error).message });
      });
  }

  connect(token?: string): Socket {
    if (this.socket && this.socket.connected) {
      return this.socket;
    }

    if (this.socket) {
      this.socket.disconnect();
    }

    const pqSessionId = getActiveTransportSessionId();
    const authPayload: Record<string, string> = {};
    if (token) authPayload.token = token;
    if (pqSessionId) authPayload.pqSessionId = pqSessionId;

    this.socket = io('/', {
      auth: Object.keys(authPayload).length > 0 ? authPayload : undefined,
      withCredentials: true,
      autoConnect: true,
      reconnection: true,
      reconnectionAttempts: Infinity,
      reconnectionDelay: 1000,
      reconnectionDelayMax: 5000,
    });

    this.socket.on('connect', () => {
      ensureTransportSession(ensureCsrfToken)
        .then((session) => {
          this.socket?.emit('pq:attach', { sessionId: session.sessionId });
        })
        .catch((err) => {
          console.error('[PQ-Transport] Socket attach failed:', err.message);
        });
    });

    this.socket.on('pq:event', async (envelope: any) => {
      try {
        const inner = await decryptFromServer<{ event: string; data: any }>(
          envelope
        );
        if (inner?.event) {
          this.dispatchLocal(inner.event, inner.data);
        }
      } catch (err) {
        console.error('[PQ-Transport] Socket decrypt error:', (err as Error).message);
      }
    });

    return this.socket;
  }

  disconnect(): void {
    if (this.socket) {
      this.socket.disconnect();
      this.socket = null;
    }
  }

  getSocket(): Socket | null {
    return this.socket;
  }

  isConnected(): boolean {
    return Boolean(this.socket?.connected);
  }

  // ── Outbound Events ───────────────────────────────────────────────────────

  sendEncryptedMessage(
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
    callback?: (ack: { ok?: boolean; message?: any; error?: string }) => void
  ): void {
    this.emitPQ('message:send', data, callback);
  }

  markDelivered(messageId: string, conversationId?: string): void {
    this.emitPQ('message:delivered', { messageId, conversationId });
  }

  markRead(messageId: string, conversationId?: string): void {
    this.emitPQ('message:read', { messageId, conversationId });
  }

  initiateHandshake(data: {
    targetUserId: string;
    kemPublicKey: string;
    signedKemPublicKey: string;
    conversationId?: string;
    senderSigningPublicKey?: string;
  }): void {
    this.emitPQ('handshake:initiate', data);
  }

  respondHandshake(data: {
    targetUserId: string;
    encapsulatedKey: string;
    signedEncapsulatedKey: string;
    conversationId?: string;
    senderSigningPublicKey?: string;
  }): void {
    this.emitPQ('handshake:respond', data);
  }

  sendTyping(targetUserId: string, conversationId: string, isTyping: boolean): void {
    this.emitPQ(isTyping ? 'typing:start' : 'typing:stop', {
      targetUserId,
      conversationId,
    });
  }

  // ── Event Listeners (return unsubscribe function) ─────────────────────────

  onMessage(handler: (msg: Message & { clientMessageId?: string }) => void): () => void {
    const wrapped = (raw: any) => {
      handler({
        ...normalizeMessage(raw),
        clientMessageId: raw.clientMessageId,
      });
    };
    return this.addListener('message:receive', wrapped);
  }

  onDelivered(
    handler: (data: {
      messageId: string;
      conversationId: string;
      deliveredAt: string;
      status: string;
    }) => void
  ): () => void {
    return this.addListener('message:delivered', handler);
  }

  onRead(
    handler: (data: {
      messageId: string;
      conversationId: string;
      readAt: string;
      status: string;
    }) => void
  ): () => void {
    return this.addListener('message:read', handler);
  }

  onHandshakeInitiate(
    handler: (data: IncomingHandshakeInitiate) => void
  ): () => void {
    return this.addListener('handshake:initiate', handler);
  }

  onHandshakeRespond(
    handler: (data: IncomingHandshakeRespond) => void
  ): () => void {
    return this.addListener('handshake:respond', handler);
  }

  onUserOnline(
    handler: (data: { userId: string; username: string }) => void
  ): () => void {
    return this.addListener('user:online', handler);
  }

  onUserOffline(
    handler: (data: { userId: string; username: string; lastSeen: string }) => void
  ): () => void {
    return this.addListener('user:offline', handler);
  }

  onTyping(
    handler: (data: {
      userId: string;
      username: string;
      conversationId?: string;
      isTyping: boolean;
    }) => void
  ): () => void {
    const onStart = (d: { userId: string; username: string; conversationId?: string }) =>
      handler({ ...d, isTyping: true });
    const onStop = (d: { userId: string; username: string; conversationId?: string }) =>
      handler({ ...d, isTyping: false });
    const unsubStart = this.addListener('typing:start', onStart);
    const unsubStop = this.addListener('typing:stop', onStop);
    return () => {
      unsubStart();
      unsubStop();
    };
  }
}

export const socketService = new SocketService();
