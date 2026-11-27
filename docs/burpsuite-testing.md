# Burp Suite Security Testing Guide (Defenses & Vulnerable Surfaces)

This guide documents how to use **Burp Suite** against **PQ Messenger** to demonstrate both:
1. **Attacks that are blocked** (proving the application's cryptographic and web-security controls).
2. **Known weaknesses / residual risks** in the current development configuration (important for honest threat modeling and viva Q&A).

---

## 1. Burp Suite Setup for Localhost

Browsers often bypass proxies for `localhost` by default. To route traffic through Burp Suite (`127.0.0.1:8080`):

1. Start **MariaDB**, **Backend (`:4000`)**, and **Frontend (`:3000`)** (see [`run-guide.md`](run-guide.md)).
2. Open **Burp Suite → Proxy → Proxy settings** and confirm the listener is active on `127.0.0.1:8080`.
3. Use **Burp's built-in Chromium browser** (easiest — zero proxy config needed), or in Firefox/FoxyProxy disable the `localhost, 127.0.0.1` proxy bypass list.
4. Browse to **`http://localhost:3000`** and turn **Intercept** on/off as needed.

---

## 2. Attacks Blocked by the Application (Proof of Security)

### A. CSRF Attack (Burp Repeater)
- **How to test:**
  1. Intercept any state-changing request (`POST`, `PUT`, `DELETE`, e.g., `POST /api/conversations` or `POST /api/certificates/revoke`) and send it to **Repeater** (`Ctrl + R`).
  2. Delete or alter the `X-CSRF-Token` header so it no longer matches the `csrf-token` cookie, then click **Send**.
- **Result:** `HTTP/1.1 403 Forbidden` — `{"error":"CSRF token validation failed"}`.
- **Control proven:** Strict double-submit cookie verification using `crypto.timingSafeEqual` ([`server/src/middleware/security.ts`](../server/src/middleware/security.ts)).

### B. Broken Object Level Authorization / IDOR (Burp Repeater)
- **How to test:**
  1. Log in as **Alice** in Burp's browser and open a conversation; send `GET /api/conversations/<ALICE_CONV_ID>/messages` to **Repeater**.
  2. Log in as **Bob** in another browser (outside Burp) and create a conversation with a third user **Charlie** (`<BOB_CHARLIE_CONV_ID>`).
  3. In Alice's **Repeater** tab, replace the conversation ID with `<BOB_CHARLIE_CONV_ID>` and click **Send**.
- **Result:** `403` / `404` access denied.
- **Control proven:** Server-side participant authorization checks on all conversation and message endpoints.

### C. SQL Injection (Burp Repeater)
- **How to test:**
  1. Intercept `GET /api/users/search?q=bob` or `POST /api/auth/login` and send to **Repeater**.
  2. Replace `q=bob` with `q=' OR '1'='1` or `q=bob'; DROP TABLE users; --`.
- **Result:** Returns empty/safe JSON results (`[]`) without SQL errors or data leakage.
- **Control proven:** Parameterized SQL queries (`$1`, `$2` placeholders) in [`server/src/db.ts`](../server/src/db.ts) and `express-validator` input validation.

### D. Plaintext Injection / E2EE Bypass (Burp Repeater)
- **How to test:**
  1. Intercept an authenticated `POST /api/messages` (or craft one with a valid JWT + CSRF token).
  2. Add `"plaintext": "Injected unencrypted text"` to the JSON body.
- **Result:** `HTTP/1.1 400 Bad Request` — server explicitly rejects requests containing plaintext.
- **Control proven:** Zero-knowledge server enforcement ([`server/src/services/messageService.ts`](../server/src/services/messageService.ts)).

### E. WebSocket Ciphertext Tampering & Replay (Burp Proxy → WebSockets History)
- **How to test (Tampering):**
  1. Turn **Intercept** ON while sending a chat message.
  2. In the intercepted WebSocket frame `42["message:send", {...}]`, change 2 characters inside `"ciphertext"` or `"tag"` and forward it.
  - **Result:** Recipient's browser fails **AES-256-GCM** authentication tag verification (`OperationError`) and rejects the corrupted payload.
- **How to test (Replay):**
  1. Open **Proxy → WebSockets history**, copy a `42["message:send", {...}]` payload, and replay it via `POST /api/messages` in **Repeater** (using valid `token` + `csrf-token` + `X-CSRF-Token`).
  - **Result:** `HTTP/1.1 409 Conflict` — `{"error":"Replay detected: ..."}`.

### F. Session Reuse After Logout (Burp Repeater)
- **How to test:**
  1. Send `GET /api/auth/me` to **Repeater** while logged in.
  2. Click **Logout** in the browser, then click **Send** again in **Repeater** with the old `token` cookie.
- **Result:** `HTTP/1.1 401 Unauthorized` (JWT is invalidated in the `sessions` table on logout).

---

## 3. Vulnerable / Weak Surfaces to Know (Development & Residual Risks)

When presenting to your professor, being transparent about **what Burp Suite CAN exploit or observe in dev mode** shows deep security maturity:

| Finding | Severity (Dev) | How to Observe in Burp Suite | Remediation for Production |
| :--- | :--- | :--- | :--- |
| **1. Dev Password-Reset Token Disclosure** | **High** *(Dev only)* | Send `POST /api/auth/password-reset/request` with a victim's email in **Repeater** when `NODE_ENV !== 'production'`. The response body includes `resetToken` directly for local testing without SMTP, allowing immediate account takeover via `/api/auth/password-reset/confirm`. *(Note: does not decrypt old `key_backups` encrypted with the old password.)* | Set `NODE_ENV=production` so `resetToken` is never returned in HTTP responses and is sent only via email. |
| **2. Unencrypted HTTP / WS Transport** | **High** *(Dev only)* | Burp Proxy sees all HTTP headers, `token` JWT cookies, and JSON metadata in cleartext over `http://localhost:3000` / `ws://localhost:4000`, and cookies lack the `Secure` flag (`secure: process.env.NODE_ENV === 'production'`). | Terminate TLS 1.3 (`HTTPS` / `WSS`) via Nginx/reverse proxy and run with `NODE_ENV=production`. |
| **3. Permissive Auth Rate Limit (`100 req / 15 min`)** | **Medium** | Send `POST /api/auth/login` to **Burp Intruder** with a 150-password wordlist. The first ~100 guesses are processed before `authRateLimit` triggers `HTTP 429 Too Many Requests` (though Argon2id slows each guess). | Lower `authRateLimit` in [`security.ts`](../server/src/middleware/security.ts) to `5–10` requests per 15 minutes and add per-account exponential backoff. |
| **4. Socket Token in `sessionStorage` (XSS Impact)** | **Low–Medium** *(If XSS exists)* | While the auth cookie is `HttpOnly`, the frontend stores `pq_socket_token` in `sessionStorage` and private keys in IndexedDB. If an XSS vulnerability were ever introduced, an injected script could steal the socket token and read IndexedDB. | Add a strict `Content-Security-Policy` (CSP) via Helmet and authenticate Socket.IO exclusively via the `HttpOnly` cookie. |
| **5. Account & Metadata Enumeration** | **Informational** | `GET /api/users/search` and registration responses (`409` on existing email/username) allow enumerating registered accounts, and WebSocket traffic reveals who is online/typing and message timestamps. | Expected for user discovery; see [`threat-model.md`](threat-model.md) for metadata privacy tradeoffs. |
