"""
backend/crypto/keys.py
───────────────────────
Server-side key utilities.

Note: The server does NOT hold private keys for users.
These utilities are used only for:
  - Validating that a submitted public key is a valid X25519 key
  - Generating ephemeral server keys for the key-exchange demo endpoint
"""

import base64
import os
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization


def generate_keypair() -> tuple[str, str]:
    """
    Generate an X25519 key pair.
    Returns (private_key_b64, public_key_b64) — both raw 32-byte, base64-encoded.
    """
    private_key = X25519PrivateKey.generate()
    public_key  = private_key.public_key()

    private_bytes = private_key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    public_bytes = public_key.public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return (
        base64.b64encode(private_bytes).decode(),
        base64.b64encode(public_bytes).decode(),
    )


def validate_public_key(public_key_b64: str) -> bool:
    """Verify that the supplied base64 string is a valid 32-byte X25519 public key."""
    try:
        raw = base64.b64decode(public_key_b64)
        if len(raw) != 32:
            return False
        X25519PublicKey.from_public_bytes(raw)
        return True
    except Exception:
        return False
