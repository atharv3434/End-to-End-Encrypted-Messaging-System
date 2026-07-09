"""
tests/test_e2e.py
──────────────────
Unit + integration tests for the E2E Messaging System.
Run:  pytest tests/ -v
"""

import sys
import os
import pytest
import asyncio
import base64

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

os.environ["DB_PATH"] = "/tmp/test_messages.db"

from backend.crypto.keys       import generate_keypair, validate_public_key
from backend.crypto.encryption import (
    derive_shared_secret, derive_message_key, encrypt, decrypt
)


# ── Key generation ────────────────────────────────────────────────────────────

class TestKeyGeneration:
    def test_generates_two_keys(self):
        priv, pub = generate_keypair()
        assert priv and pub

    def test_keys_are_base64(self):
        priv, pub = generate_keypair()
        base64.b64decode(priv)
        base64.b64decode(pub)

    def test_public_key_is_32_bytes(self):
        _, pub = generate_keypair()
        assert len(base64.b64decode(pub)) == 32

    def test_private_key_is_32_bytes(self):
        priv, _ = generate_keypair()
        assert len(base64.b64decode(priv)) == 32

    def test_keypairs_are_unique(self):
        _, pub1 = generate_keypair()
        _, pub2 = generate_keypair()
        assert pub1 != pub2

    def test_validate_valid_key(self):
        _, pub = generate_keypair()
        assert validate_public_key(pub)

    def test_validate_invalid_key(self):
        assert not validate_public_key("not-a-key")
        assert not validate_public_key("")
        assert not validate_public_key(base64.b64encode(b"short").decode())

    def test_validate_wrong_length(self):
        bad = base64.b64encode(b"x" * 31).decode()
        assert not validate_public_key(bad)


# ── Key exchange ──────────────────────────────────────────────────────────────

class TestKeyExchange:
    def test_shared_secret_symmetric(self):
        """Alice and Bob must derive the same shared secret."""
        alice_priv, alice_pub = generate_keypair()
        bob_priv,   bob_pub   = generate_keypair()

        alice_secret = derive_shared_secret(alice_priv, bob_pub)
        bob_secret   = derive_shared_secret(bob_priv,   alice_pub)

        assert alice_secret == bob_secret

    def test_shared_secret_is_32_bytes(self):
        priv1, pub1 = generate_keypair()
        priv2, pub2 = generate_keypair()
        secret = derive_shared_secret(priv1, pub2)
        assert len(secret) == 32

    def test_different_pairs_different_secrets(self):
        a_priv, a_pub = generate_keypair()
        b_priv, b_pub = generate_keypair()
        c_priv, c_pub = generate_keypair()

        ab = derive_shared_secret(a_priv, b_pub)
        ac = derive_shared_secret(a_priv, c_pub)
        assert ab != ac

    def test_message_key_derived_from_secret(self):
        import os
        priv1, pub1 = generate_keypair()
        priv2, pub2 = generate_keypair()
        secret = derive_shared_secret(priv1, pub2)
        salt   = os.urandom(32)
        key    = derive_message_key(secret, salt)
        assert len(key) == 32

    def test_different_salts_produce_different_keys(self):
        import os
        priv1, pub1 = generate_keypair()
        priv2, pub2 = generate_keypair()
        secret = derive_shared_secret(priv1, pub2)
        key1   = derive_message_key(secret, os.urandom(32))
        key2   = derive_message_key(secret, os.urandom(32))
        assert key1 != key2


# ── Encryption / Decryption ───────────────────────────────────────────────────

class TestEncryption:
    def _keypairs(self):
        a_priv, a_pub = generate_keypair()
        b_priv, b_pub = generate_keypair()
        a_secret = derive_shared_secret(a_priv, b_pub)
        b_secret = derive_shared_secret(b_priv, a_pub)
        return a_secret, b_secret

    def test_encrypt_returns_three_values(self):
        secret, _ = self._keypairs()
        ct, nonce, salt = encrypt("Hello", secret)
        assert ct and nonce and salt

    def test_output_is_valid_base64(self):
        secret, _ = self._keypairs()
        ct, nonce, salt = encrypt("Test message", secret)
        for val in [ct, nonce, salt]:
            base64.b64decode(val)

    def test_decrypt_recovers_plaintext(self):
        alice_secret, bob_secret = self._keypairs()
        plaintext = "Hello, Bob! This is a secret message."
        ct, nonce, salt = encrypt(plaintext, alice_secret)
        result = decrypt(ct, nonce, salt, bob_secret)
        assert result == plaintext

    def test_different_messages_different_ciphertexts(self):
        secret, _ = self._keypairs()
        ct1, _, _ = encrypt("Hello Alice", secret)
        ct2, _, _ = encrypt("Hello Alice", secret)
        assert ct1 != ct2  # different nonces → different ciphertexts

    def test_empty_string_encrypts(self):
        alice_secret, bob_secret = self._keypairs()
        ct, nonce, salt = encrypt("", alice_secret)
        result = decrypt(ct, nonce, salt, bob_secret)
        assert result == ""

    def test_unicode_message(self):
        alice_secret, bob_secret = self._keypairs()
        plaintext = "こんにちは 🔐 مرحبا Héllo"
        ct, nonce, salt = encrypt(plaintext, alice_secret)
        assert decrypt(ct, nonce, salt, bob_secret) == plaintext

    def test_long_message(self):
        alice_secret, bob_secret = self._keypairs()
        plaintext = "A" * 10_000
        ct, nonce, salt = encrypt(plaintext, alice_secret)
        assert decrypt(ct, nonce, salt, bob_secret) == plaintext

    def test_tampered_ciphertext_raises(self):
        from cryptography.exceptions import InvalidTag
        alice_secret, bob_secret = self._keypairs()
        ct, nonce, salt = encrypt("Secret", alice_secret)

        # Flip a byte in the ciphertext
        raw = bytearray(base64.b64decode(ct))
        raw[0] ^= 0xFF
        bad_ct = base64.b64encode(bytes(raw)).decode()

        with pytest.raises(Exception):
            decrypt(bad_ct, nonce, salt, bob_secret)

    def test_wrong_key_raises(self):
        alice_secret, _ = self._keypairs()
        _, wrong_secret  = self._keypairs()   # completely unrelated key pair
        ct, nonce, salt  = encrypt("Secret", alice_secret)
        with pytest.raises(Exception):
            decrypt(ct, nonce, salt, wrong_secret)

    def test_tampered_nonce_raises(self):
        alice_secret, bob_secret = self._keypairs()
        ct, nonce, salt = encrypt("Secret", alice_secret)

        raw = bytearray(base64.b64decode(nonce))
        raw[0] ^= 0x01
        bad_nonce = base64.b64encode(bytes(raw)).decode()

        with pytest.raises(Exception):
            decrypt(ct, bad_nonce, salt, bob_secret)


# ── Async DB ──────────────────────────────────────────────────────────────────

@pytest.mark.asyncio
class TestDatabase:
    async def test_create_and_fetch_user(self):
        from backend.db.database import init_db, create_user, get_user
        await init_db()
        import time
        uname = f"testuser_{int(time.time())}"
        _, pub = generate_keypair()
        await create_user(uname, "hashed_pw", pub)
        user = await get_user(uname)
        assert user is not None
        assert user["username"] == uname

    async def test_user_not_found(self):
        from backend.db.database import get_user
        user = await get_user("this_user_does_not_exist_xyz")
        assert user is None

    async def test_save_and_retrieve_message(self):
        from backend.db.database import init_db, create_user, save_message, get_inbox
        await init_db()
        import time
        u1 = f"alice_{int(time.time())}"
        u2 = f"bob_{int(time.time())}"
        _, pub = generate_keypair()
        await create_user(u1, "pw1", pub)
        await create_user(u2, "pw2", pub)

        await save_message(u1, u2, "ct123", "nonce1", "salt1")
        inbox = await get_inbox(u2)
        senders = [m["sender"] for m in inbox]
        assert u1 in senders

    async def test_public_key_fetch(self):
        from backend.db.database import init_db, create_user, get_user_public_key
        await init_db()
        import time
        uname = f"keyuser_{int(time.time())}"
        _, pub = generate_keypair()
        await create_user(uname, "pw", pub)
        fetched = await get_user_public_key(uname)
        assert fetched == pub
