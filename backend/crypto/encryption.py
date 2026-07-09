"""
backend/crypto/encryption.py
─────────────────────────────
Server-side AES-256-GCM + X25519 + HKDF utilities.

In production these run CLIENT-SIDE in JavaScript (Web Crypto API).
This module exists for:
  - Integration tests (encrypting/decrypting in Python test suite)
  - The demo endpoint that shows the crypto pipeline
  - Server-to-server message routing if needed

The server itself NEVER calls decrypt() on user messages.
"""

import os
import base64
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ── Key exchange & derivation ─────────────────────────────────────────────────

def derive_shared_secret(
    private_key_b64: str,
    peer_public_key_b64: str,
) -> bytes:
    """
    X25519 Diffie-Hellman key exchange.
    Returns the 32-byte raw shared secret.
    """
    private_bytes = base64.b64decode(private_key_b64)
    public_bytes  = base64.b64decode(peer_public_key_b64)

    private_key = X25519PrivateKey.from_private_bytes(private_bytes)
    public_key  = X25519PublicKey.from_public_bytes(public_bytes)

    return private_key.exchange(public_key)


def derive_message_key(shared_secret: bytes, salt: bytes) -> bytes:
    """
    HKDF-SHA256 to derive a 32-byte AES key from the shared secret.
    A fresh random salt is used per message for forward secrecy.
    """
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"e2e-messaging-v1",
    )
    return hkdf.derive(shared_secret)


# ── AES-256-GCM encrypt / decrypt ─────────────────────────────────────────────

def encrypt(
    plaintext: str,
    shared_secret: bytes,
) -> tuple[str, str, str]:
    """
    Encrypt a plaintext message.

    Parameters
    ----------
    plaintext     : the message string to encrypt
    shared_secret : 32-byte X25519 shared secret

    Returns
    -------
    (ciphertext_b64, nonce_b64, salt_b64)
    All values are base64-encoded strings safe for JSON transport.
    """
    salt  = os.urandom(32)   # per-message salt for HKDF
    nonce = os.urandom(12)   # 96-bit GCM nonce (NIST recommended)

    key = derive_message_key(shared_secret, salt)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)

    return (
        base64.b64encode(ciphertext).decode(),
        base64.b64encode(nonce).decode(),
        base64.b64encode(salt).decode(),
    )


def decrypt(
    ciphertext_b64: str,
    nonce_b64: str,
    salt_b64: str,
    shared_secret: bytes,
) -> str:
    """
    Decrypt a ciphertext message.

    Parameters
    ----------
    ciphertext_b64 : base64-encoded AES-256-GCM ciphertext + tag
    nonce_b64      : base64-encoded 12-byte nonce
    salt_b64       : base64-encoded 32-byte HKDF salt
    shared_secret  : 32-byte X25519 shared secret

    Returns
    -------
    Decrypted plaintext string.

    Raises
    ------
    cryptography.exceptions.InvalidTag if the ciphertext was tampered.
    """
    ciphertext = base64.b64decode(ciphertext_b64)
    nonce      = base64.b64decode(nonce_b64)
    salt       = base64.b64decode(salt_b64)

    key = derive_message_key(shared_secret, salt)
    aesgcm = AESGCM(key)
    plaintext_bytes = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext_bytes.decode("utf-8")
