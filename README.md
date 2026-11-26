# ZK Vault – Zero-Knowledge Secure File Storage

A secure vault application built entirely in JavaScript.

## Setup

1. Install dependencies:
   ```bash
   npm install
   ```

2. Start both frontend and backend together:
   ```bash
   npm run dev
   ```

3. Start backend only:
   ```bash
   cd server
   npm start
   ```

## Notes

- Frontend: React, Vite, Tailwind CSS, ShadCN-style UI, Framer Motion, Recharts, Lucide React
- Backend: Node.js, Express.js, MongoDB, Mongoose, JWT, bcryptjs, express-validator
- Cryptography: Web Crypto API in browser for AES-GCM file encryption and PBKDF2 key wrapping
- Server security records: SHA-256 proof hashes, application timestamps, Merkle proofs, and tamper-evident audit hash chain
- Zero-knowledge boundary: plaintext files and raw file keys are not uploaded to the backend

## Environment

Copy `server/.env.example` to `server/.env` and set your values:

```env
MONGO_URI=mongodb://127.0.0.1:27017/secure-valt
JWT_SECRET=your-strong-jwt-secret
PORT=4000
CORS_ORIGIN=http://localhost:5173
JSON_LIMIT=35mb
```

You can also set `VITE_API_BASE` in `client/.env` if you want a custom API URL:

```env
VITE_API_BASE=http://localhost:4000
```

## Security model

Files and text secrets are encrypted in the browser with a random per-file AES-GCM key. That file key is wrapped with a user-entered passphrase before it is sent to the server. Sharing creates recipient-specific wrapped key material; the raw key is never stored by the backend.

Proof-of-existence uses the SHA-256 hash of the encrypted payload, an application timestamp, and a Merkle proof. This project does not include an external timestamp authority, so the UI describes timestamps as application timestamps.
