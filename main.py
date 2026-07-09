"""
main.py
────────
FastAPI application entry point.

Run:  python main.py
      uvicorn main:app --reload --port 8000
"""

import os
import sys
sys.path.insert(0, os.path.dirname(__file__))

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from fastapi.requests import Request
from fastapi.responses import HTMLResponse

from backend.db.database import init_db
from backend.api.auth     import router as auth_router
from backend.api.messages import router as msg_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    os.makedirs("outputs", exist_ok=True)
    await init_db()
    print("\n✅  E2E Messaging Server ready")
    print("   Open: http://localhost:8000")
    print("   Docs: http://localhost:8000/docs\n")
    yield


app = FastAPI(
    title="E2E Encrypted Messaging",
    description="Zero-knowledge encrypted messaging — server never sees plaintext",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Routers
app.include_router(auth_router)
app.include_router(msg_router)

# Static files & templates
app.mount("/static", StaticFiles(directory="frontend/static"), name="static")
templates = Jinja2Templates(directory="frontend/templates")


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    return templates.TemplateResponse("index.html", {"request": request})


@app.get("/health")
async def health():
    return {"status": "ok", "encryption": "X25519 + AES-256-GCM + HKDF-SHA256"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
