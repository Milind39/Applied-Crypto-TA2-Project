import crypto, { webcrypto } from 'crypto';
import { v4 as uuidv4 } from 'uuid';

const subtle = webcrypto.subtle;

const importEsm = new Function('specifier', 'return import(specifier)') as (
  specifier: string
) => Promise<typeof import('@oqs/liboqs-js')>;

let sigInstance: any = null;
let kemInstance: any = null;
let serverPublicKey: Uint8Array | null = null;
let serverSecretKey: Uint8Array | null = null;

interface PendingChallenge {
  dk: Uint8Array;
  ek: Uint8Array;
  expiresAt: number;
}

export interface PQTransportSession {
  sessionId: string;
  c2sKey: webcrypto.CryptoKey;
  s2cKey: webcrypto.CryptoKey;
  c2sSeq: number;
  s2cSeq: number;
  createdAt: number;
  expiresAt: number;
}

export interface PQEncryptedEnvelope {
  pqTransport: true;
  sessionId: string;
  seq: number;
  iv: string;
  ciphertext: string;
  tag: string;
}

const CHALLENGE_TTL_MS = 60 * 1000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;

const pendingChallenges = new Map<string, PendingChallenge>();
const activeSessions = new Map<string, PQTransportSession>();

export async function initPQTransport(): Promise<void> {
  if (sigInstance && kemInstance && serverPublicKey && serverSecretKey) return;

  const { createMLDSA65, createMLKEM768 } = await importEsm('@oqs/liboqs-js');
  const [sig, kem] = await Promise.all([createMLDSA65(), createMLKEM768()]);
  sigInstance = sig;
  kemInstance = kem;

  const keyPair = await sigInstance.generateKeyPair();
  serverPublicKey = keyPair.publicKey;
  serverSecretKey = keyPair.secretKey;

  console.log('[PQ-Transport] Server ML-DSA-65 transport identity initialized');
}

export function getTransportPublicKey(): string {
  if (!serverPublicKey) throw new Error('PQ Transport not initialized');
  return Buffer.from(serverPublicKey).toString('base64');
}

function buildChallengeMessage(handshakeId: string, ek: Uint8Array): Uint8Array {
  const prefix = new TextEncoder().encode(`pq-transport:v1:${handshakeId}:`);
  const msg = new Uint8Array(prefix.length + ek.length);
  msg.set(prefix, 0);
  msg.set(ek, prefix.length);
  return msg;
}

function cleanupExpired(): void {
  const now = Date.now();
  for (const [id, ch] of pendingChallenges.entries()) {
    if (ch.expiresAt <= now) pendingChallenges.delete(id);
  }
  for (const [id, sess] of activeSessions.entries()) {
    if (sess.expiresAt <= now) activeSessions.delete(id);
  }
}

export async function createTransportChallenge(): Promise<{
  handshakeId: string;
  kemPublicKey: string;
  signature: string;
  serverPublicKey: string;
}> {
  if (!sigInstance || !kemInstance || !serverPublicKey || !serverSecretKey) {
    throw new Error('PQ Transport not initialized');
  }

  cleanupExpired();

  const handshakeId = uuidv4();
  const { publicKey: ek, secretKey: dk } = await kemInstance.generateKeyPair();
  const message = buildChallengeMessage(handshakeId, ek);
  const sigBytes = await sigInstance.sign(message, serverSecretKey);

  pendingChallenges.set(handshakeId, {
    dk,
    ek,
    expiresAt: Date.now() + CHALLENGE_TTL_MS,
  });

  return {
    handshakeId,
    kemPublicKey: Buffer.from(ek).toString('base64'),
    signature: Buffer.from(sigBytes).toString('base64'),
    serverPublicKey: Buffer.from(serverPublicKey).toString('base64'),
  };
}

async function deriveTransportKeys(
  sharedSecret: Uint8Array,
  handshakeId: string,
  ek: Uint8Array,
  ct: Uint8Array
): Promise<{ c2sKey: webcrypto.CryptoKey; s2cKey: webcrypto.CryptoKey }> {
  const idBytes = new TextEncoder().encode(handshakeId);
  const transcriptInput = new Uint8Array(ek.length + ct.length + idBytes.length);
  transcriptInput.set(ek, 0);
  transcriptInput.set(ct, ek.length);
  transcriptInput.set(idBytes, ek.length + ct.length);

  const transcript = new Uint8Array(
    await subtle.digest('SHA-256', Buffer.from(transcriptInput))
  );

  const saltInput = new Uint8Array(idBytes.length + transcript.length);
  saltInput.set(idBytes, 0);
  saltInput.set(transcript, idBytes.length);
  const salt = new Uint8Array(await subtle.digest('SHA-256', Buffer.from(saltInput)));

  const keyMaterial = await subtle.importKey(
    'raw',
    Buffer.from(sharedSecret),
    'HKDF',
    false,
    ['deriveKey']
  );

  const c2sKey = await subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: new TextEncoder().encode('pq-transport:c2s:v1'),
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  const s2cKey = await subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt,
      info: new TextEncoder().encode('pq-transport:s2c:v1'),
    },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );

  return { c2sKey, s2cKey };
}

export async function completeTransportHandshake(
  handshakeId: string,
  ciphertextB64: string
): Promise<PQEncryptedEnvelope> {
  if (!kemInstance) throw new Error('PQ Transport not initialized');

  const challenge = pendingChallenges.get(handshakeId);
  if (!challenge) {
    throw new Error('Invalid or expired transport handshake');
  }
  // Single-use ephemeral secret key: remove immediately
  pendingChallenges.delete(handshakeId);

  if (challenge.expiresAt <= Date.now()) {
    throw new Error('Transport handshake expired');
  }

  const ct = new Uint8Array(Buffer.from(ciphertextB64, 'base64'));
  const sharedSecret: Uint8Array = await kemInstance.decapsulate(ct, challenge.dk);

  const { c2sKey, s2cKey } = await deriveTransportKeys(
    sharedSecret,
    handshakeId,
    challenge.ek,
    ct
  );

  const sessionId = uuidv4();
  const now = Date.now();
  const session: PQTransportSession = {
    sessionId,
    c2sKey,
    s2cKey,
    c2sSeq: 0,
    s2cSeq: 0,
    createdAt: now,
    expiresAt: now + SESSION_TTL_MS,
  };
  activeSessions.set(sessionId, session);

  return encryptTransportPayload(sessionId, {
    ok: true,
    sessionId,
    expiresAt: new Date(session.expiresAt).toISOString(),
  });
}

export function getTransportSession(sessionId: string): PQTransportSession | null {
  const session = activeSessions.get(sessionId);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    activeSessions.delete(sessionId);
    return null;
  }
  return session;
}

function buildTransportAAD(
  sessionId: string,
  seq: number,
  dir: 'c2s' | 's2c'
): Uint8Array<ArrayBuffer> {
  return new Uint8Array(
    new TextEncoder().encode(JSON.stringify({ dir, seq, sessionId }))
  );
}

export async function encryptTransportPayload(
  sessionId: string,
  payload: unknown
): Promise<PQEncryptedEnvelope> {
  const session = getTransportSession(sessionId);
  if (!session) throw new Error('Invalid or expired PQ transport session');

  session.s2cSeq += 1;
  const seq = session.s2cSeq;
  const iv = crypto.randomBytes(12);
  const aad = buildTransportAAD(sessionId, seq, 's2c');
  const encoded = new TextEncoder().encode(JSON.stringify(payload));

  const encrypted = new Uint8Array(
    await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      session.s2cKey,
      encoded
    )
  );

  const ct = encrypted.slice(0, encrypted.length - 16);
  const tag = encrypted.slice(encrypted.length - 16);

  return {
    pqTransport: true,
    sessionId,
    seq,
    iv: Buffer.from(iv).toString('base64'),
    ciphertext: Buffer.from(ct).toString('base64'),
    tag: Buffer.from(tag).toString('base64'),
  };
}

export async function decryptTransportPayload<T = any>(
  envelope: Partial<PQEncryptedEnvelope>
): Promise<{ sessionId: string; data: T }> {
  if (
    !envelope ||
    envelope.pqTransport !== true ||
    typeof envelope.sessionId !== 'string' ||
    typeof envelope.seq !== 'number' ||
    typeof envelope.iv !== 'string' ||
    typeof envelope.ciphertext !== 'string' ||
    typeof envelope.tag !== 'string'
  ) {
    throw new Error('Malformed PQ transport envelope');
  }

  const session = getTransportSession(envelope.sessionId);
  if (!session) {
    throw new Error('Invalid or expired PQ transport session');
  }

  if (!Number.isInteger(envelope.seq) || envelope.seq <= session.c2sSeq) {
    throw new Error('PQ transport replay or out-of-order sequence detected');
  }

  const iv = Buffer.from(envelope.iv, 'base64');
  const ct = Buffer.from(envelope.ciphertext, 'base64');
  const tag = Buffer.from(envelope.tag, 'base64');
  const combined = Buffer.concat([ct, tag]);
  const aad = buildTransportAAD(envelope.sessionId, envelope.seq, 'c2s');

  const decrypted = await subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    session.c2sKey,
    combined
  );

  // Advance sequence counter only after AEAD verification succeeds
  session.c2sSeq = envelope.seq;

  const data = JSON.parse(new TextDecoder().decode(decrypted)) as T;
  return { sessionId: envelope.sessionId, data };
}
