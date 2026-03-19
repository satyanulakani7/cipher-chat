# 🔐 CIPHER CHAT — Secure Real-Time Messaging

A production-grade, end-to-end encrypted chat system with real-time messaging via Socket.IO, browser-native cryptography, and a hardened Node.js backend.

---

## ✨ Features

| Category | Details |
|---|---|
| **Real-time** | Socket.IO WebSocket — instant bidirectional delivery |
| **E2E Encryption** | ECDH P-256 key exchange + AES-256-GCM per-message encryption |
| **Auth** | bcrypt (cost 12) passwords · JWT (HS256, 1h expiry) sessions |
| **Forward Secrecy** | Fresh ephemeral ECDH keypair generated on every login |
| **Status** | Sent ✓ / Delivered ✓✓ / Read ✓✓ (blue) indicators |
| **Typing** | Live typing indicators |
| **Presence** | Online/offline user indicators |
| **Rate Limiting** | Auth: 10/15min · Messages: 30/min · API: 100/min |
| **Input Safety** | HTML sanitization · SQL prepared statements · payload limits |
| **Database** | SQLite WAL mode · foreign keys · parameterized queries |

---

## 🚀 Quick Start

### Prerequisites
- Node.js ≥ 18
- npm ≥ 8

### 1. Clone & enter directory

```bash
cd cipher-chat
```

### 2. Set up server

```bash
cd server
npm install

# Configure environment
cp .env.example .env
# Edit .env and set a strong JWT_SECRET !
```

### 3. Set up client

```bash
cd ../client
npm install
```

### 4. Run (two terminals)

**Terminal 1 — Backend:**
```bash
cd server
npm run dev        # nodemon (auto-restart)
# or: npm start    # production
```

**Terminal 2 — Frontend:**
```bash
cd client
npm run dev
```

### 5. Open the app

- **User 1:** http://localhost:5173 (or any browser tab)
- **User 2:** http://localhost:5173 (open a **second** tab or window)

Register two accounts, log into each window with a different account, and start chatting!

---

## 🔒 Security Architecture

### End-to-End Encryption

```
  ALICE                          SERVER                         BOB
  ─────                          ──────                         ───
  Generate ECDH keypair          Relay public keys only         Generate ECDH keypair
  POST public key ──────────────►Store pk_alice                 POST public key
                                 Store pk_bob ◄──────────────── 
  GET pk_bob ◄──────────────────►                               GET pk_alice
  
  ECDH(alice_priv, bob_pub)                                     ECDH(bob_priv, alice_pub)
  = shared_secret ═══════════════════════════════════════════►  = SAME shared_secret
  
  AES-256-GCM key                                               AES-256-GCM key
  ↓                                                             ↓
  encrypt(plaintext) ──── {iv, ciphertext} ────────────────►  decrypt(ciphertext)
```

**The server stores and transmits ONLY `{iv, ciphertext}` blobs. It is mathematically incapable of reading message content.**

### Cryptographic Primitives

| Primitive | Algorithm | Specification |
|---|---|---|
| Key Exchange | ECDH P-256 | NIST SP 800-56A |
| Message Encryption | AES-256-GCM | NIST SP 800-38D |
| IV Generation | CSPRNG 96-bit | Per-message, never reused |
| Auth Tag | GCM 128-bit | Detects any tampering |
| Password Hash | bcrypt | Cost factor 12 |
| Session Token | JWT HS256 | 1-hour expiry |

### Security Headers (Helmet.js)
- `Content-Security-Policy` — strict allowlists
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: SAMEORIGIN`
- `Strict-Transport-Security` (production)
- `X-XSS-Protection`

### Threat Model & Mitigations

| Threat | Mitigation |
|---|---|
| Password brute-force | bcrypt (slow), rate limiting (10/15min) |
| Message interception | AES-256-GCM E2E — server sees only ciphertext |
| MITM on key exchange | Key fingerprints (compare out-of-band) |
| XSS | Input sanitization + CSP headers |
| SQL Injection | Prepared statements throughout |
| CSRF | JWT Bearer tokens (not cookies) |
| Message spam | Server rate limit: 30 msg/min |
| Large payload DoS | 16KB JSON limit + 20KB message limit |
| Replay attacks | Per-message random IVs |
| Timing attacks | Constant-time bcrypt.compare on login |

---

## 📁 Project Structure

```
cipher-chat/
├── README.md
│
├── server/
│   ├── package.json
│   ├── .env.example          ← Copy to .env, set JWT_SECRET
│   └── server.js             ← Express + Socket.IO + SQLite backend
│
└── client/
    ├── package.json
    ├── vite.config.js         ← Proxies /api and /socket.io to server
    ├── index.html
    └── src/
        ├── main.jsx           ← React entry point
        ├── App.jsx            ← All UI: auth, lobby, chat views
        ├── crypto.js          ← Web Crypto API: ECDH, AES-GCM, helpers
        └── api.js             ← REST client + Socket.IO singleton
```

---

## 🌐 API Reference

### Auth
```
POST /api/auth/register   { username, password }  → 201 { message }
POST /api/auth/login      { username, password }  → 200 { token, username }
```

### Users & Keys
```
GET  /api/users           Auth  → [{ username, public_key }]
POST /api/keys            Auth  { publicKey }     → { ok }
GET  /api/keys/:username  Auth  → { publicKey }
```

### Messages
```
GET  /api/messages/:partner  Auth  → [{ id, from_user, to_user, iv, ciphertext, status, timestamp }]
```

### Socket.IO Events

**Client → Server:**
```
send_message  { to, iv, ciphertext, clientId }
mark_read     { messageId, from }
typing        { to, typing: bool }
```

**Server → Client:**
```
message         { id, from, to, iv, ciphertext, status, timestamp, clientId }
message_ack     { id, clientId, status }
typing          { from, typing }
online_users    [username, ...]
user_online     { username }
user_offline    { username }
key_updated     { username, publicKey }
error_event     { code, message }
```

---

## 🛠 Production Deployment

1. **Set environment variables:**
   ```bash
   JWT_SECRET=<64-char random hex>
   NODE_ENV=production
   CLIENT_URL=https://yourdomain.com
   PORT=3001
   ```

2. **Generate JWT secret:**
   ```bash
   node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
   ```

3. **Build client:**
   ```bash
   cd client && npm run build
   ```

4. **Serve built client from server** (add to server.js):
   ```javascript
   app.use(express.static(path.join(__dirname, '../client/dist')));
   ```

5. **Use a reverse proxy** (nginx/Caddy) with TLS:
   - TLS ensures transport encryption (HTTPS/WSS)
   - E2E encryption protects content even from server operators

6. **Database backup:** `cipher.db` contains all users and encrypted messages.

---

## 🔑 Key Fingerprint Verification

To defend against a compromised server performing MITM, users can compare **key fingerprints** out-of-band (phone call, in person):

1. Open chat → click **🔑 INFO**
2. Read "YOUR KEY FINGERPRINT" aloud to your partner
3. Your partner verifies it matches "PARTNER KEY FINGERPRINT" on their screen

If fingerprints match, the ECDH key exchange is authentic.

---

## 📄 License

MIT License — free for personal and commercial use.
"# cipher-chat" 
