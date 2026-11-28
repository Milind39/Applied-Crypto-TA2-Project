import { describe, it, before } from 'node:test';
import assert from 'node:assert/strict';
import crypto, { webcrypto } from 'node:crypto';
import {
  initPQTransport,
  createTransportChallenge,
  completeTransportHandshake,
  encryptTransportPayload,
  decryptTransportPayload,
} from '../src/ca/pq-transport';

const subtle = webcrypto.subtle;

const importEsm = new Function('specifier', 'return import(specifier)') as (
  specifier: string
) => Promise<typeof import('@oqs/liboqs-js')>;

function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64');
}

function fromBase64(b64: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

describe('Application-Layer PQ Transport Unit Suite', () => {
  let dsa: any;
  let kem: any;

  before(async () => {
    await initPQTransport();
    const oqs = await importEsm('@oqs/liboqs-js');
    dsa = await oqs.createMLDSA65();
    kem = await oqs.createMLKEM768();
  });

  it('completes ML-KEM-768 + ML-DSA-65 handshake, encrypts/decrypts bidirectionally, and rejects replay/tampering', async () => {
    const challenge = await createTransportChallenge();

    const ek = fromBase64(challenge.kemPublicKey);
    const sig = fromBase64(challenge.signature);
    const serverPk = fromBase64(challenge.serverPublicKey);

    const prefix = new TextEncoder().encode(
      `pq-transport:v1:${challenge.handshakeId}:`
    );
    const msg = new Uint8Array(prefix.length + ek.length);
    msg.set(prefix, 0);
    msg.set(ek, prefix.length);

    assert.equal(await dsa.verify(msg, sig, serverPk), true);

    const { ciphertext: ct, sharedSecret } = await kem.encapsulate(ek);
    const idBytes = new TextEncoder().encode(challenge.handshakeId);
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
    const salt = new Uint8Array(
      await subtle.digest('SHA-256', Buffer.from(saltInput))
    );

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

    const confirmEnv = await completeTransportHandshake(
      challenge.handshakeId,
      toBase64(ct)
    );
    assert.equal(confirmEnv.pqTransport, true);

    const decryptS2C = async (env: any) => {
      const iv = fromBase64(env.iv);
      const cipher = fromBase64(env.ciphertext);
      const tag = fromBase64(env.tag);
      const combined = new Uint8Array(cipher.length + tag.length);
      combined.set(cipher, 0);
      combined.set(tag, cipher.length);
      const aad = new Uint8Array(
        new TextEncoder().encode(
          JSON.stringify({ dir: 's2c', seq: env.seq, sessionId: env.sessionId })
        )
      );
      const plain = await subtle.decrypt(
        { name: 'AES-GCM', iv: Buffer.from(iv), additionalData: aad, tagLength: 128 },
        s2cKey,
        combined
      );
      return JSON.parse(new TextDecoder().decode(plain));
    };

    const confirm = await decryptS2C(confirmEnv);
    assert.equal(confirm.ok, true);
    const sessionId = confirm.sessionId;

    // Client -> Server encryption
    const iv = crypto.randomBytes(12);
    const aad = new Uint8Array(
      new TextEncoder().encode(
        JSON.stringify({ dir: 'c2s', seq: 1, sessionId })
      )
    );
    const encrypted = new Uint8Array(
      await subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
        c2sKey,
        new TextEncoder().encode(JSON.stringify({ email: 'alice@example.com', password: 'secret' }))
      )
    );
    const c2sEnv = {
      pqTransport: true as const,
      sessionId,
      seq: 1,
      iv: toBase64(iv),
      ciphertext: toBase64(encrypted.slice(0, encrypted.length - 16)),
      tag: toBase64(encrypted.slice(encrypted.length - 16)),
    };

    const dec = await decryptTransportPayload(c2sEnv);
    assert.equal(dec.sessionId, sessionId);
    assert.equal(dec.data.email, 'alice@example.com');

    // Replay must fail
    await assert.rejects(() => decryptTransportPayload(c2sEnv), /replay/i);

    // Tampered ciphertext must fail
    await assert.rejects(
      () =>
        decryptTransportPayload({
          ...c2sEnv,
          seq: 2,
          ciphertext: toBase64(crypto.randomBytes(24)),
        }),
      /.*/
    );

    // Server -> Client encryption
    const s2cEnv = await encryptTransportPayload(sessionId, { token: 'jwt-123' });
    const s2cDec = await decryptS2C(s2cEnv);
    assert.equal(s2cDec.token, 'jwt-123');
  });
});
