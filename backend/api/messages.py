"""
backend/api/messages.py
────────────────────────
Message endpoints: send, inbox, sent, conversation, public-key lookup.

The server is ZERO-KNOWLEDGE:
  - It stores only { ciphertext, nonce, salt } — never plaintext.
  - It validates structure but cannot read content.
  - Decryption always happens on the client.
"""

from fastapi import APIRouter, HTTPException, Depends, Query

from backend.db.database import (
    save_message, get_inbox, get_sent,
    get_message, get_conversation,
    get_user_public_key, user_exists
)
from backend.api.auth import current_user
from backend.models.schemas import (
    SendMessageRequest, MessageResponse,
    InboxResponse, PublicKeyResponse
)

router = APIRouter(prefix="/api", tags=["messages"])


# ── Key lookup ────────────────────────────────────────────────────────────────

@router.get("/users/{username}/key", response_model=PublicKeyResponse)
async def get_public_key(
    username: str,
    caller: str = Depends(current_user)
):
    """
    Fetch another user's public key.
    The caller uses this to derive a shared secret for encryption.
    """
    pub_key = await get_user_public_key(username)
    if not pub_key:
        raise HTTPException(status_code=404, detail=f"User '{username}' not found")
    return PublicKeyResponse(username=username, public_key=pub_key)


# ── Send message ──────────────────────────────────────────────────────────────

@router.post("/messages/send", status_code=201, response_model=MessageResponse)
async def send_message(
    req: SendMessageRequest,
    sender: str = Depends(current_user)
):
    """
    Receive and store an encrypted message.
    The server validates structure only — it cannot read the content.
    """
    if req.recipient == sender:
        raise HTTPException(status_code=400, detail="Cannot send a message to yourself")

    if not await user_exists(req.recipient):
        raise HTTPException(status_code=404, detail=f"Recipient '{req.recipient}' not found")

    # Basic format validation (not decryption)
    import base64
    for field_name, value in [("ciphertext", req.ciphertext), ("nonce", req.nonce), ("salt", req.salt)]:
        try:
            base64.b64decode(value, validate=True)
        except Exception:
            raise HTTPException(status_code=400, detail=f"'{field_name}' must be valid base64")

    msg = await save_message(
        sender    = sender,
        recipient = req.recipient,
        ciphertext = req.ciphertext,
        nonce      = req.nonce,
        salt       = req.salt,
    )

    return MessageResponse(
        id         = msg["id"],
        sender     = sender,
        recipient  = req.recipient,
        ciphertext = req.ciphertext,
        nonce      = req.nonce,
        salt       = req.salt,
        sent_at    = __import__("time").time(),
    )


# ── Inbox / Sent ──────────────────────────────────────────────────────────────

@router.get("/messages/inbox", response_model=InboxResponse)
async def inbox(
    limit:  int = Query(default=50, le=200),
    offset: int = Query(default=0,  ge=0),
    username: str = Depends(current_user)
):
    """Fetch encrypted messages received by the caller."""
    msgs = await get_inbox(username, limit=limit, offset=offset)
    return InboxResponse(messages=[MessageResponse(**m) for m in msgs], total=len(msgs))


@router.get("/messages/sent", response_model=InboxResponse)
async def sent(
    limit:  int = Query(default=50, le=200),
    offset: int = Query(default=0,  ge=0),
    username: str = Depends(current_user)
):
    """Fetch encrypted messages sent by the caller."""
    msgs = await get_sent(username, limit=limit, offset=offset)
    return InboxResponse(messages=[MessageResponse(**m) for m in msgs], total=len(msgs))


@router.get("/messages/{msg_id}", response_model=MessageResponse)
async def get_single_message(
    msg_id: int,
    username: str = Depends(current_user)
):
    """Fetch a single message (caller must be sender or recipient)."""
    msg = await get_message(msg_id, username)
    if not msg:
        raise HTTPException(status_code=404, detail="Message not found")
    return MessageResponse(**msg)


@router.get("/messages/conversation/{other_user}", response_model=InboxResponse)
async def conversation(
    other_user: str,
    limit: int = Query(default=100, le=500),
    username: str = Depends(current_user)
):
    """Fetch the full encrypted conversation between caller and another user."""
    if not await user_exists(other_user):
        raise HTTPException(status_code=404, detail=f"User '{other_user}' not found")
    msgs = await get_conversation(username, other_user, limit=limit)
    return InboxResponse(messages=[MessageResponse(**m) for m in msgs], total=len(msgs))
