"""
backend/models/schemas.py
──────────────────────────
Pydantic request/response schemas for the API.
"""

from pydantic import BaseModel, field_validator
from typing import Optional


# ── Auth ──────────────────────────────────────────────────────────────────────

class RegisterRequest(BaseModel):
    username:   str
    password:   str
    public_key: str     # Base64-encoded X25519 public key

    @field_validator("username")
    @classmethod
    def username_valid(cls, v):
        v = v.strip().lower()
        if len(v) < 3 or len(v) > 32:
            raise ValueError("Username must be 3–32 characters")
        if not v.replace("_", "").replace("-", "").isalnum():
            raise ValueError("Username may only contain letters, digits, _ and -")
        return v

    @field_validator("password")
    @classmethod
    def password_strength(cls, v):
        if len(v) < 8:
            raise ValueError("Password must be at least 8 characters")
        return v


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type:   str = "bearer"
    username:     str


class UserResponse(BaseModel):
    id:         int
    username:   str
    public_key: str
    created_at: float


class UserListItem(BaseModel):
    id:       int
    username: str


# ── Messages ──────────────────────────────────────────────────────────────────

class SendMessageRequest(BaseModel):
    recipient:  str
    ciphertext: str   # Base64-encoded AES-256-GCM ciphertext
    nonce:      str   # Base64-encoded 12-byte GCM nonce
    salt:       str   # Base64-encoded 32-byte HKDF salt

    @field_validator("recipient")
    @classmethod
    def recipient_not_empty(cls, v):
        if not v.strip():
            raise ValueError("Recipient cannot be empty")
        return v.strip().lower()


class MessageResponse(BaseModel):
    id:         int
    sender:     str
    recipient:  str
    ciphertext: str
    nonce:      str
    salt:       str
    sent_at:    float


class InboxResponse(BaseModel):
    messages: list[MessageResponse]
    total:    int


class PublicKeyResponse(BaseModel):
    username:   str
    public_key: str


class ErrorResponse(BaseModel):
    detail: str
