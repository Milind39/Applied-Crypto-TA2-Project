# Terminal Run Guide — PQ Messenger

Step-by-step commands to start **MariaDB**, the **Backend (`:4000`)**, and the **Frontend (`:3000`)** in separate terminals, plus useful database inspection commands.

---

## Terminal 1: Start MariaDB & Backend Server (`:4000`)

1. Start the MariaDB database service (prompts for your `sudo` password):
   ```bash
   sudo systemctl start mariadb
   ```

2. Verify MariaDB is active:
   ```bash
   sudo systemctl status mariadb --no-pager | head -5
   ```

3. Start the Node.js/Express/Socket.IO backend server:
   ```bash
   cd /home/toji/NFSU/SEM-1/Applied-Crypto/TA-2-Project/server
   npm run dev
   ```

4. Confirm you see the startup logs (listening on port `4000`, MariaDB tables initialized, ML-DSA-65 CA initialized).

---

## Terminal 2: Start Frontend Client (`:3000`)

1. If a background Vite process is already running on port `3000`, stop it first (optional):
   ```bash
   pkill -f "vite --port 3000" || true
   ```

2. Start the React + Vite development server:
   ```bash
   cd /home/toji/NFSU/SEM-1/Applied-Crypto/TA-2-Project/client
   npm run dev
   ```

3. Confirm Vite prints:
   ```text
   Local: http://localhost:3000/
   ```

---

## Open Two Independent Browser Sessions (Alice & Bob)

Because IndexedDB and session cookies are shared across tabs in the same browser profile, use **two separate browser profiles or windows**:

1. **Session A (Alice):** Open **`http://localhost:3000`** in a normal browser window.
2. **Session B (Bob):** Open **`http://localhost:3000`** in an **Incognito / Private** window (or a second browser).
3. Register or log in with separate accounts in each window.
4. From Alice's Dashboard, search for Bob, open the conversation, and click **Start ML-KEM Handshake**.
5. Once the badge shows **PQ E2EE Active**, exchange messages in real time.

---

## Terminal 3 (Optional): Inspect MariaDB Accounts & Ciphertexts

Connect to the `pqmessenger` database (enter your `DB_PASSWORD` from `server/.env` when prompted):

```bash
mariadb -h localhost -P 3306 -u toji -p pqmessenger
```

Useful SQL queries inside the MariaDB shell:

```sql
SHOW TABLES;

-- View registered accounts
SELECT id, username, email, is_online, created_at FROM users;

-- View issued ML-DSA-65 certificates
SELECT user_id, fingerprint, issued_at, expires_at, is_revoked FROM certificates;

-- View stored encrypted messages (ciphertext only)
SELECT id, sequence_number, LEFT(ciphertext, 32) AS ct_prefix, nonce, tag, status FROM messages;
```

---

## Stopping the Project

- Press **`Ctrl + C`** in Terminal 1 (Backend) and Terminal 2 (Frontend).
- Optionally stop MariaDB:
  ```bash
  sudo systemctl stop mariadb
  ```
