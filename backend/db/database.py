"""
backend/db/database.py
───────────────────────
SQLite database layer using aiosqlite.

Tables
──────
  users    : id, username, password_hash, public_key, created_at
  messages : id, sender, recipient, ciphertext, nonce, salt, sent_at
"""

import aiosqlite
import time
import os

DB_PATH = os.getenv("DB_PATH", "outputs/messages.db")


async def get_db() -> aiosqlite.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    db = await aiosqlite.connect(DB_PATH)
    db.row_factory = aiosqlite.Row
    await db.execute("PRAGMA journal_mode=WAL")
    await db.execute("PRAGMA foreign_keys=ON")
    return db


async def init_db() -> None:
    """Create tables on startup."""
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                username     TEXT    UNIQUE NOT NULL,
                password_hash TEXT   NOT NULL,
                public_key   TEXT    NOT NULL,
                created_at   REAL    NOT NULL DEFAULT (unixepoch())
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS messages (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                sender      TEXT    NOT NULL,
                recipient   TEXT    NOT NULL,
                ciphertext  TEXT    NOT NULL,
                nonce       TEXT    NOT NULL,
                salt        TEXT    NOT NULL,
                sent_at     REAL    NOT NULL DEFAULT (unixepoch()),
                FOREIGN KEY (sender)    REFERENCES users(username),
                FOREIGN KEY (recipient) REFERENCES users(username)
            )
        """)
        await db.execute("CREATE INDEX IF NOT EXISTS idx_messages_recipient ON messages(recipient)")
        await db.execute("CREATE INDEX IF NOT EXISTS idx_messages_sender    ON messages(sender)")
        await db.commit()


# ── User queries ──────────────────────────────────────────────────────────────

async def create_user(username: str, password_hash: str, public_key: str) -> dict:
    async with await get_db() as db:
        cursor = await db.execute(
            "INSERT INTO users (username, password_hash, public_key, created_at) VALUES (?,?,?,?)",
            (username, password_hash, public_key, time.time())
        )
        await db.commit()
        return {"id": cursor.lastrowid, "username": username}


async def get_user(username: str) -> dict | None:
    async with await get_db() as db:
        row = await db.execute_fetchone(
            "SELECT * FROM users WHERE username = ?", (username,)
        )
        return dict(row) if row else None


async def get_user_public_key(username: str) -> str | None:
    async with await get_db() as db:
        row = await db.execute_fetchone(
            "SELECT public_key FROM users WHERE username = ?", (username,)
        )
        return row["public_key"] if row else None


async def list_users(exclude: str | None = None) -> list[dict]:
    async with await get_db() as db:
        if exclude:
            rows = await db.execute_fetchall(
                "SELECT id, username, created_at FROM users WHERE username != ? ORDER BY username",
                (exclude,)
            )
        else:
            rows = await db.execute_fetchall(
                "SELECT id, username, created_at FROM users ORDER BY username"
            )
        return [dict(r) for r in rows]


async def user_exists(username: str) -> bool:
    async with await get_db() as db:
        row = await db.execute_fetchone(
            "SELECT 1 FROM users WHERE username = ?", (username,)
        )
        return row is not None


# ── Message queries ───────────────────────────────────────────────────────────

async def save_message(
    sender: str, recipient: str,
    ciphertext: str, nonce: str, salt: str
) -> dict:
    async with await get_db() as db:
        cursor = await db.execute(
            """INSERT INTO messages (sender, recipient, ciphertext, nonce, salt, sent_at)
               VALUES (?,?,?,?,?,?)""",
            (sender, recipient, ciphertext, nonce, salt, time.time())
        )
        await db.commit()
        return {"id": cursor.lastrowid, "sender": sender, "recipient": recipient}


async def get_inbox(username: str, limit: int = 50, offset: int = 0) -> list[dict]:
    async with await get_db() as db:
        rows = await db.execute_fetchall(
            """SELECT id, sender, recipient, ciphertext, nonce, salt, sent_at
               FROM messages WHERE recipient = ?
               ORDER BY sent_at DESC LIMIT ? OFFSET ?""",
            (username, limit, offset)
        )
        return [dict(r) for r in rows]


async def get_sent(username: str, limit: int = 50, offset: int = 0) -> list[dict]:
    async with await get_db() as db:
        rows = await db.execute_fetchall(
            """SELECT id, sender, recipient, ciphertext, nonce, salt, sent_at
               FROM messages WHERE sender = ?
               ORDER BY sent_at DESC LIMIT ? OFFSET ?""",
            (username, limit, offset)
        )
        return [dict(r) for r in rows]


async def get_message(msg_id: int, username: str) -> dict | None:
    """Fetch a message only if the user is sender or recipient."""
    async with await get_db() as db:
        row = await db.execute_fetchone(
            """SELECT * FROM messages WHERE id = ?
               AND (sender = ? OR recipient = ?)""",
            (msg_id, username, username)
        )
        return dict(row) if row else None


async def get_conversation(user_a: str, user_b: str, limit: int = 100) -> list[dict]:
    async with await get_db() as db:
        rows = await db.execute_fetchall(
            """SELECT * FROM messages
               WHERE (sender=? AND recipient=?) OR (sender=? AND recipient=?)
               ORDER BY sent_at ASC LIMIT ?""",
            (user_a, user_b, user_b, user_a, limit)
        )
        return [dict(r) for r in rows]
