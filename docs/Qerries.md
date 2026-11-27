# Cryptographic Q&A — Database Exposure, Argon2id & Metadata

## Question

> When inspecting the `users` table in MariaDB:
> ```sql
> SELECT id, username, email, LEFT(password_hash, 38) AS argon2_hash FROM users;
> ```
> Output shows plaintext `username`, `email`, and the password-hashing method/parameters (`$argon2id$v=19$m=65536,t=3,p=4$...`).
> **Does this prove the system is safe? Isn't it exposing the emails, usernames, and the method used to store passwords?**

---

## Answer

That query proves **password-storage safety**, **not** total database anonymity. Here is the exact security breakdown:

### 1. Why Exposing `$argon2id$v=19$m=65536,t=3,p=4$...` Is Safe

- **Kerckhoffs's Principle (No "Security Through Obscurity"):**
  In modern cryptography, a system must remain secure even if an attacker knows the exact algorithms and parameters used. Hiding that the server uses Argon2id provides zero real security.
- **Standard PHC String Format:**
  Argon2id stores its algorithm version (`v=19`), memory cost (`m=65536` = 64 MiB per guess), time cost (`t=3` iterations), parallelism (`p=4` threads), and a **unique cryptographic salt** per user inside the hash string so the server can verify logins reliably even if parameters are upgraded later.
- **Why an attacker still cannot crack it:**
  - **Per-User Unique Salts:** Even if two users choose the exact same password, their salts differ, producing completely different hashes. This defeats precomputed rainbow tables and forces attackers to brute-force each account individually.
  - **Memory-Hardness (64 MiB per guess):** Unlike fast hashes (MD5, SHA-256), Argon2id requires 64 MiB of RAM for every single password guess, making GPU/ASIC brute-force attacks orders of magnitude slower and more expensive.

---

### 2. Why `username` and `email` Are Visible (Metadata vs. Content)

An attacker who compromises the database **can** read `username` and `email` (account metadata / PII).

- **Why they are stored in plaintext here:**
  - `username` is required for **user search and discovery** (`GET /api/users/search`).
  - `email` is required for **login lookup**, **email verification**, and **password-reset emails**.
- **Industry Context:**
  End-to-end encrypted platforms (such as Signal and WhatsApp) protect **message content** and **private cryptographic keys**, while account identifiers and routing metadata remain visible to the server so messages can be delivered.
- **Optional Further Hardening:**
  If email exposure in a passive database dump must also be minimized, the backend could store an **HMAC-SHA-256 blind index** (`HMAC(pepper, email)`) for login lookups and encrypt the `email` column with an application-level key (e.g., KMS), decrypting only when sending verification or password-reset emails.

---

### 3. Summary for Evaluation / Viva

| Data in Database | Exposed in DB Dump? | Security Guarantee |
| :--- | :--- | :--- |
| **Passwords** (`users.password_hash`) | Hash + parameters visible | Protected by **Argon2id** (salted + memory-hard; Kerckhoffs's principle) |
| **Messages** (`messages.ciphertext`) | Ciphertext + nonce + tag visible | Protected by **client-side AES-256-GCM + ML-KEM-768** (zero-knowledge relay) |
| **Private Keys** | Not stored unencrypted on server | Kept in browser **IndexedDB** (optional PBKDF2 + AES-GCM encrypted backup) |
| **Account Metadata** (`username`, `email`, `conversations`) | Visible | Required for search, routing, and email flows (documented in [`threat-model.md`](threat-model.md)) |
