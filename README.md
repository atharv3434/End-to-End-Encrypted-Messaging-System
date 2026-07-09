# End-to-End Encrypted Messaging System

A full-stack secure messaging application where messages are encrypted on the
client before being sent to the server. The server **never sees plaintext**.

---

## Cryptographic Design

```
Alice wants to message Bob:

1. Alice fetches Bob's public key from server
2. Alice derives a shared secret:
     shared_secret = X25519(alice_private_key, bob_public_key)
3. Alice derives a message key:
     message_key = HKDF-SHA256(shared_secret, salt)
4. Alice encrypts:
     ciphertext = AES-256-GCM(message_key, plaintext)
5. Alice sends { ciphertext, nonce, salt } to server
6. Bob retrieves message, derives same shared_secret, decrypts

The server stores only ciphertext — it cannot read messages.
```

---

## Project Structure

```
e2e-messaging/
├── main.py                        # App entry point
├── requirements.txt
├── README.md
├── backend/
│   ├── api/
│   │   ├── auth.py                # Register, login, JWT
│   │   └── messages.py            # Send, receive, inbox endpoints
│   ├── crypto/
│   │   ├── keys.py                # X25519 key generation & management
│   │   └── encryption.py          # AES-256-GCM encrypt/decrypt
│   ├── db/
│   │   └── database.py            # SQLite setup & queries
│   └── models/
│       └── schemas.py             # Pydantic request/response schemas
├── frontend/
│   ├── templates/
│   │   └── index.html             # Single-page chat UI
│   └── static/
│       ├── css/style.css          # Styling
│       └── js/
│           ├── crypto.js          # Client-side E2E crypto (Web Crypto API)
│           └── app.js             # Chat UI logic
└── tests/
    └── test_e2e.py                # Unit + integration tests
```

---

## Quick Start

```bash
pip install -r requirements.txt
python main.py
# Open http://localhost:8000
```

---

## API Endpoints

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/api/auth/register` | — | Register + upload public key |
| `POST` | `/api/auth/login` | — | Login → JWT token |
| `GET`  | `/api/auth/me` | JWT | Get own profile & public key |
| `GET`  | `/api/users` | JWT | List registered users |
| `GET`  | `/api/users/{username}/key` | JWT | Fetch a user's public key |
| `POST` | `/api/messages/send` | JWT | Send encrypted message |
| `GET`  | `/api/messages/inbox` | JWT | Fetch received messages |
| `GET`  | `/api/messages/sent` | JWT | Fetch sent messages |
| `GET`  | `/api/messages/{id}` | JWT | Get single message |

---

## Security Properties

| Property | Implementation |
|----------|----------------|
| E2E Encryption | X25519 ECDH + AES-256-GCM |
| Key Exchange | Elliptic Curve Diffie-Hellman (X25519) |
| Key Derivation | HKDF-SHA256 |
| Authentication | JWT (HS256) + bcrypt password hashing |
| Replay protection | Random nonce per message |
| Forward secrecy | Per-message salt for HKDF |
| Server knowledge | Zero — only stores ciphertext |
