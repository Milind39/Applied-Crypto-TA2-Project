# Live Attack & Defense Demonstration Guide

This guide provides practical, reproducible attacks you can run against **PQ Messenger** to demonstrate its post-quantum and web-security defenses in a live evaluation.

---

## Prerequisites

1. Ensure **MariaDB**, the **backend (`:4000`)**, and the **frontend (`:3000`)** are running (see [`docs/run-guide.md`](run-guide.md)).
2. Open two independent browser sessions (e.g., normal browser window for **Alice**, Incognito/Private window for **Bob**), log in both users, complete the **ML-KEM-768** handshake, and send at least one test message (e.g., `TopSecretQuantum123`).

---

## Attack 1: Passive Network Sniffing (Wireshark / `tshark`)

**Goal:** Capture live network traffic on the loopback interface and attempt to read the message in plaintext.

### Using `tshark` (Terminal)
```bash
tshark -i lo -f "tcp port 4000" -Y "websocket" -T fields -e text
```

### Using Wireshark (GUI)
1. Launch Wireshark and capture on **`Loopback: lo`**.
2. Apply display filter:
   ```text
   tcp.port == 4000 && websocket
   ```
3. Press **Ctrl + F** → select **Packet bytes** → **String** → search for `TopSecretQuantum123`.

### Expected Defense Result
- Searching for the plaintext returns **`"String not found"`**.
- Expanding the WebSocket text frame shows only Base64 `ciphertext`, `nonce`, `tag`, `sequenceNumber`, and signed `ML-KEM-768` / `ML-DSA-65` handshake artifacts.
- **Proves:** End-to-end encryption and zero-knowledge network relay.

---

## Attack 2: Compromised Server / Rogue DBA (MariaDB Inspection)

**Goal:** Simulate an attacker who gains full read access to the database and dumps stored messages and user credentials.

```bash
# 1. Inspect stored messages
mariadb -h localhost -P 3306 -u toji -p pqmessenger -e \
  "SELECT id, sequence_number, LEFT(ciphertext, 32) AS ct_prefix, nonce, tag, status FROM messages;"

# 2. Inspect stored user passwords
mariadb -h localhost -P 3306 -u toji -p pqmessenger -e \
  "SELECT id, username, email, LEFT(password_hash, 38) AS argon2_hash FROM users;"
```

### Expected Defense Result
- `messages` contains only AES-256-GCM ciphertext, 96-bit nonces, and 128-bit authentication tags — **no plaintext**.
- `users` contains only one-way `$argon2id$` password hashes — **no plaintext passwords**.
- No ML-DSA-65 private signing keys, ML-KEM-768 decapsulation keys, or AES session keys exist in any table.
- **Proves:** Zero-knowledge server storage and Argon2id credential hashing.

---

## Attack 3: Ciphertext Tampering / Bit-Flipping (AEAD Integrity)

**Goal:** Modify a single encrypted message in the database (simulating packet tampering in transit) and see if the recipient accepts corrupted plaintext.

```bash
mariadb -h localhost -P 3306 -u toji -p pqmessenger -e \
  "UPDATE messages SET ciphertext = CONCAT('AAAA', SUBSTRING(ciphertext, 5)) ORDER BY created_at DESC LIMIT 1;"
```

Then refresh the chat in the browser (or re-open the conversation).

### Expected Defense Result
- **AES-256-GCM** authentication tag verification fails (`OperationError`) in the browser.
- The tampered message is **rejected** and flagged with a decryption error instead of rendering corrupted plaintext.
- **Proves:** Authenticated encryption (integrity + authenticity of ciphertext and canonicalized AAD).

---

## Attack 4: Replay Attack (Re-sending Captured Ciphertext)

**Goal:** Capture a valid encrypted message that was already sent over WebSocket (`message:send`) and replay it to the server.

*(Note: Live chat sends messages over **WebSocket**, so `POST /api/messages` will not appear under XHR/Fetch in the Network tab. You can inspect the frame under **DevTools → Network → WS → `/socket.io/` → Messages** as `42["message:send", {...}]`, or grab the latest stored message directly from MariaDB.)*

1. Query the latest sent message from MariaDB:
   ```bash
   mariadb -h localhost -P 3306 -u toji -p pqmessenger -e \
     "SELECT id, conversation_id, sequence_number, ciphertext, nonce, tag FROM messages ORDER BY created_at DESC LIMIT 1\G"
   ```
2. Replay that payload to `POST http://localhost:4000/api/messages` (which runs the exact same `storeEncryptedMessage` replay guard as Socket.IO) using your `csrf-token` and `token` cookies from DevTools:
   ```bash
   curl -i -X POST http://localhost:4000/api/messages \
     -H "Content-Type: application/json" \
     -H "X-CSRF-Token: <YOUR_CSRF_TOKEN_COOKIE>" \
     -H "Cookie: csrf-token=<YOUR_CSRF_TOKEN_COOKIE>; token=<YOUR_JWT_TOKEN_COOKIE>" \
     -d '{
       "messageId": "<EXISTING_MESSAGE_ID>",
       "conversationId": "<EXISTING_CONVERSATION_ID>",
       "ciphertext": "<EXISTING_CIPHERTEXT>",
       "nonce": "<EXISTING_NONCE>",
       "iv": "<EXISTING_NONCE>",
       "tag": "<EXISTING_TAG>",
       "sequenceNumber": <EXISTING_SEQUENCE_NUMBER>
     }'
   ```

### Expected Defense Result
- The backend rejects the replayed request with **`409 Conflict`**: `"Replay detected: duplicate messageId"` (or `"Replay detected: sequenceNumber must be strictly greater than previous messages"` if `messageId` is changed/omitted).
- Even if injected directly into the client socket, `ReplayProtector` in `client/src/crypto/handshake.ts` drops duplicate message IDs and non-monotonic sequence numbers.
- **Proves:** Dual-layer (client + server) replay protection.

---

## Attack 5: Revoked Identity / Forged Certificate (MITM Defense)

**Goal:** Simulate a compromised user identity key and attempt to establish a new encrypted session using a revoked certificate.

1. Log in as **Alice**, navigate to **Security & Keys** (`/security`), and click **Revoke Certificate**.
2. Click **Verify with Server CA** (calls `POST /api/certificates/verify`).
3. Attempt to start a new ML-KEM-768 handshake with **Bob**.

### Expected Defense Result
- `/api/certificates/verify` reports `valid=false, revoked=true`.
- Bob's browser checks the peer certificate against the CA public key, expiration, and Certificate Revocation List (`GET /api/certificates/crl`) and **rejects the handshake** before trusting any ephemeral KEM key.
- **Proves:** Mutual ML-DSA-65 authentication and CRL revocation enforcement.

---

## Attack 6: Unauthenticated & Missing-CSRF API Probes

**Goal:** Attempt to access protected messaging endpoints without a valid JWT cookie or CSRF token.

```bash
# 1. Unauthenticated read attempt (expect 401)
curl -i http://localhost:4000/api/conversations

# 2. State-changing request without CSRF token (expect 403)
curl -i -X POST http://localhost:4000/api/messages \
  -H "Content-Type: application/json" \
  -d '{"conversationId":"test","ciphertext":"abc"}'
```

### Expected Defense Result
- Protected routes return **`401 Unauthorized`** without a valid active session JWT.
- State-changing requests without matching `csrf-token` cookie and `X-CSRF-Token` header return **`403 Forbidden`**.

---

## Threat-Model Boundaries (For Viva / Q&A)

| Threat | Protected? | Mechanism |
| :--- | :--- | :--- |
| Passive network / quantum eavesdropping | **Yes** | ML-KEM-768 + AES-256-GCM |
| Database / server admin snooping | **Yes** | Client-side encryption, Argon2id, zero-knowledge DB |
| Ciphertext or metadata tampering | **Yes** | AES-256-GCM 128-bit tag + canonicalized AAD |
| Message replay | **Yes** | Monotonic `sequence_number` + unique `messageId` |
| Impersonation / revoked key MITM | **Yes** | ML-DSA-65 CA signatures + CRL checks |
| Compromised endpoint (XSS / malware in RAM) | **Out of scope** | Browser JS runtime has access to decrypted plaintext |
| Compromised CA private key | **Active MITM on new sessions** | Past sessions retain forward secrecy via ephemeral ML-KEM-768 |
