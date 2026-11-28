import {
  base64ToUint8Array,
  encapsulate,
  initCrypto,
  uint8ArrayToBase64,
  verify,
} from './pq-crypto';

export interface PQEncryptedEnvelope {
  pqTransport: true;
  sessionId: string;
  seq: number;
  iv: string;
  ciphertext: string;
  tag: string;
}

interface ClientTransportSession {
  sessionId: string;
  c2sKey: CryptoKey;
  s2cKey: CryptoKey;
  c2sSeq: number;
  s2cSeq: number;
  expiresAt: number;
}

let activeSession: ClientTransportSession | null = null;
let pinnedServerPublicKey: string | null = null;
let handshakeInFlight: Promise<ClientTransportSession> | null = null;

function buildChallengeMessage(handshakeId: string, ek: Uint8Array): Uint8Array {
  const prefix = new TextEncoder().encode(`pq-transport:v1:${handshakeId}:`);
  const msg = new Uint8Array(prefix.length + ek.length);
  msg.set(prefix, 0);
  msg.set(ek, prefix.length);
  return msg;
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

async function deriveTransportKeys(
  sharedSecret: Uint8Array,
  handshakeId: string,
  ek: Uint8Array,
  ct: Uint8Array
): Promise<{ c2sKey: CryptoKey; s2cKey: CryptoKey }> {
  const idBytes = new TextEncoder().encode(handshakeId);
  const transcriptInput = new Uint8Array(ek.length + ct.length + idBytes.length);
  transcriptInput.set(ek, 0);
  transcriptInput.set(ct, ek.length);
  transcriptInput.set(idBytes, ek.length + ct.length);

  const transcript = new Uint8Array(
    await crypto.subtle.digest('SHA-256', transcriptInput)
  );

  const saltInput = new Uint8Array(idBytes.length + transcript.length);
  saltInput.set(idBytes, 0);
  saltInput.set(transcript, idBytes.length);
  const salt = new Uint8Array(await crypto.subtle.digest('SHA-256', saltInput));

  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new Uint8Array(sharedSecret),
    'HKDF',
    false,
    ['deriveKey']
  );

  const c2sKey = await crypto.subtle.deriveKey(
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

  const s2cKey = await crypto.subtle.deriveKey(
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

async function decryptWithKey<T>(
  envelope: Partial<PQEncryptedEnvelope>,
  key: CryptoKey,
  expectedSessionId: string | null,
  minSeq: number
): Promise<{ sessionId: string; seq: number; data: T }> {
  if (
    !envelope ||
    envelope.pqTransport !== true ||
    typeof envelope.sessionId !== 'string' ||
    typeof envelope.seq !== 'number' ||
    typeof envelope.iv !== 'string' ||
    typeof envelope.ciphertext !== 'string' ||
    typeof envelope.tag !== 'string'
  ) {
    throw new Error('Malformed PQ transport envelope from server');
  }

  if (expectedSessionId && envelope.sessionId !== expectedSessionId) {
    throw new Error('PQ transport session mismatch');
  }

  if (!Number.isInteger(envelope.seq) || envelope.seq <= minSeq) {
    throw new Error('PQ transport replay or out-of-order server sequence');
  }

  const iv = new Uint8Array(base64ToUint8Array(envelope.iv));
  const ct = base64ToUint8Array(envelope.ciphertext);
  const tag = base64ToUint8Array(envelope.tag);
  const combined = new Uint8Array(ct.length + tag.length);
  combined.set(ct, 0);
  combined.set(tag, ct.length);

  const aad = buildTransportAAD(envelope.sessionId, envelope.seq, 's2c');
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    key,
    combined
  );

  const data = JSON.parse(new TextDecoder().decode(decrypted)) as T;
  return { sessionId: envelope.sessionId, seq: envelope.seq, data };
}

export function getActiveTransportSessionId(): string | null {
  if (!activeSession || activeSession.expiresAt <= Date.now()) {
    return null;
  }
  return activeSession.sessionId;
}

export function clearTransportSession(): void {
  activeSession = null;
}

export async function ensureTransportSession(
  getCsrfToken: () => Promise<string>
): Promise<ClientTransportSession> {
  if (activeSession && activeSession.expiresAt > Date.now() + 5000) {
    return activeSession;
  }
  if (handshakeInFlight) {
    return handshakeInFlight;
  }

  handshakeInFlight = (async () => {
    await initCrypto();

    const challengeRes = await fetch('/api/transport/challenge', {
      method: 'GET',
      credentials: 'include',
    });
    if (!challengeRes.ok) {
      throw new Error('Failed to fetch PQ transport challenge');
    }

    const { handshakeId, kemPublicKey, signature, serverPublicKey } =
      (await challengeRes.json()) as {
        handshakeId: string;
        kemPublicKey: string;
        signature: string;
        serverPublicKey: string;
      };

    if (pinnedServerPublicKey && pinnedServerPublicKey !== serverPublicKey) {
      throw new Error('Server ML-DSA-65 transport identity key changed unexpectedly');
    }
    pinnedServerPublicKey = serverPublicKey;

    const ek = base64ToUint8Array(kemPublicKey);
    const sig = base64ToUint8Array(signature);
    const serverPk = base64ToUint8Array(serverPublicKey);

    const isValidSig = await verify(
      buildChallengeMessage(handshakeId, ek),
      sig,
      serverPk
    );
    if (!isValidSig) {
      throw new Error('Server ML-DSA-65 transport signature verification failed');
    }

    const { ciphertext: ct, sharedSecret } = await encapsulate(ek);
    const { c2sKey, s2cKey } = await deriveTransportKeys(
      sharedSecret,
      handshakeId,
      ek,
      ct
    );

    const csrfToken = await getCsrfToken();
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };
    if (csrfToken) {
      headers['X-CSRF-Token'] = csrfToken;
    }

    const handshakeRes = await fetch('/api/transport/handshake', {
      method: 'POST',
      headers,
      credentials: 'include',
      body: JSON.stringify({
        handshakeId,
        ciphertext: uint8ArrayToBase64(ct),
      }),
    });

    if (!handshakeRes.ok) {
      throw new Error('PQ transport handshake rejected by server');
    }

    const confirmEnvelope = (await handshakeRes.json()) as PQEncryptedEnvelope;
    const { sessionId, seq, data } = await decryptWithKey<{
      ok: boolean;
      sessionId: string;
      expiresAt: string;
    }>(confirmEnvelope, s2cKey, null, 0);

    if (!data?.ok || data.sessionId !== sessionId) {
      throw new Error('PQ transport key confirmation failed');
    }

    const session: ClientTransportSession = {
      sessionId,
      c2sKey,
      s2cKey,
      c2sSeq: 0,
      s2cSeq: seq,
      expiresAt: new Date(data.expiresAt).getTime(),
    };
    activeSession = session;
    return session;
  })();

  try {
    return await handshakeInFlight;
  } finally {
    handshakeInFlight = null;
  }
}

export async function encryptForServer(
  payload: unknown,
  getCsrfToken: () => Promise<string>
): Promise<PQEncryptedEnvelope> {
  const session = await ensureTransportSession(getCsrfToken);
  session.c2sSeq += 1;
  const seq = session.c2sSeq;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aad = buildTransportAAD(session.sessionId, seq, 'c2s');
  const encoded = new TextEncoder().encode(JSON.stringify(payload));

  const encrypted = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
    session.c2sKey,
    encoded
  );

  const encryptedArray = new Uint8Array(encrypted);
  const ct = encryptedArray.slice(0, encryptedArray.length - 16);
  const tag = encryptedArray.slice(encryptedArray.length - 16);

  return {
    pqTransport: true,
    sessionId: session.sessionId,
    seq,
    iv: uint8ArrayToBase64(iv),
    ciphertext: uint8ArrayToBase64(ct),
    tag: uint8ArrayToBase64(tag),
  };
}

export async function decryptFromServer<T = any>(
  envelope: Partial<PQEncryptedEnvelope>
): Promise<T> {
  if (!activeSession) {
    throw new Error('No active PQ transport session');
  }
  const { seq, data } = await decryptWithKey<T>(
    envelope,
    activeSession.s2cKey,
    activeSession.sessionId,
    activeSession.s2cSeq
  );
  activeSession.s2cSeq = seq;
  return data;
}
