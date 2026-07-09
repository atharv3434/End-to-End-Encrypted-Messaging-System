"""
backend/api/auth.py
────────────────────
Authentication endpoints: register, login, profile.

Security
────────
  - Passwords hashed with bcrypt (cost factor 12)
  - JWT tokens (HS256, 24h expiry)
  - Public keys validated as proper X25519 keys on registration
"""

import os
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from jose import jwt, JWTError
from passlib.context import CryptContext

from backend.db.database import create_user, get_user, list_users, user_exists
from backend.crypto.keys import validate_public_key
from backend.models.schemas import (
    RegisterRequest, LoginRequest, TokenResponse,
    UserResponse, UserListItem
)

router  = APIRouter(prefix="/api/auth", tags=["auth"])
bearer  = HTTPBearer()
pwd_ctx = CryptContext(schemes=["bcrypt"], deprecated="auto")

JWT_SECRET  = os.getenv("JWT_SECRET", "change-me-in-production-please")
JWT_ALGO    = "HS256"
JWT_EXPIRY  = 24   # hours


# ── Token helpers ─────────────────────────────────────────────────────────────

def create_token(username: str) -> str:
    expire  = datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRY)
    payload = {"sub": username, "exp": expire}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)


def decode_token(token: str) -> str:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
        username = payload.get("sub")
        if not username:
            raise HTTPException(status_code=401, detail="Invalid token")
        return username
    except JWTError:
        raise HTTPException(status_code=401, detail="Token expired or invalid")


async def current_user(
    creds: HTTPAuthorizationCredentials = Depends(bearer)
) -> str:
    """FastAPI dependency — returns the authenticated username."""
    return decode_token(creds.credentials)


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.post("/register", status_code=201, response_model=TokenResponse)
async def register(req: RegisterRequest):
    """
    Register a new user.
    The client must generate an X25519 key pair and upload the public key here.
    The private key NEVER leaves the client.
    """
    if await user_exists(req.username):
        raise HTTPException(status_code=409, detail="Username already taken")

    if not validate_public_key(req.public_key):
        raise HTTPException(
            status_code=400,
            detail="Invalid public key — must be a base64-encoded 32-byte X25519 key"
        )

    password_hash = pwd_ctx.hash(req.password)
    await create_user(req.username, password_hash, req.public_key)

    token = create_token(req.username)
    return TokenResponse(access_token=token, username=req.username)


@router.post("/login", response_model=TokenResponse)
async def login(req: LoginRequest):
    user = await get_user(req.username)
    if not user or not pwd_ctx.verify(req.password, user["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password"
        )
    token = create_token(req.username)
    return TokenResponse(access_token=token, username=req.username)


@router.get("/me", response_model=UserResponse)
async def me(username: str = Depends(current_user)):
    user = await get_user(username)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return UserResponse(**user)


@router.get("/users", response_model=list[UserListItem])
async def get_users(username: str = Depends(current_user)):
    """List all users except the caller (for 'start a conversation' UI)."""
    users = await list_users(exclude=username)
    return [UserListItem(**u) for u in users]
