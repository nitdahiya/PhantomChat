"""
PhantomChat — Blind Relay Server V3.1
=====================================
The server NEVER sees plaintext messages. It only reads `recipient_id`
from the sealed envelope and forwards the opaque payload.

Features:
  - Password-based authentication (non-blocking bcrypt + >72-byte safe hashing)
  - Session-authenticated WebSocket relay with clean multi-tab takeover
  - Encrypted key vault storage (zero-knowledge)
  - Chunked & direct large media relay (up to 50MB files)
  - Offline message queue with ordered flush
  - Account deletion & live presence/deletion broadcasts

Endpoints:
  GET  /api/health          — Server health check
  GET  /api/check/{user_id} — Check handle availability
  POST /api/register        — Register handle + password + keys
  POST /api/login           — Login with handle + password
  POST /api/logout          — Invalidate session token
  POST /api/delete-account  — Delete account permanently
  GET  /api/keys/{user_id}  — Fetch user's public keys for ECDH/ECDSA
  GET  /api/users           — List all registered users
  WS   /ws/{user_id}        — Authenticated real-time message relay
"""

import asyncio
import hashlib
import json
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import aiosqlite
import bcrypt as _bcrypt
from fastapi import FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Password hashing (bcrypt 5.x safe for >72 UTF-8 bytes & non-blocking)
# ---------------------------------------------------------------------------
def _prepare_password_bytes(pw: str) -> bytes:
    raw = pw.encode("utf-8")
    if len(raw) > 72:
        return hashlib.sha256(raw).hexdigest().encode("ascii")
    return raw


def _hash_password_sync(pw: str) -> str:
    return _bcrypt.hashpw(_prepare_password_bytes(pw), _bcrypt.gensalt()).decode("utf-8")


def _verify_password_sync(pw: str, hashed: str) -> bool:
    try:
        return _bcrypt.checkpw(_prepare_password_bytes(pw), hashed.encode("utf-8"))
    except ValueError:
        return False


async def hash_password(pw: str) -> str:
    return await asyncio.to_thread(_hash_password_sync, pw)


async def verify_password(pw: str, hashed: str) -> bool:
    return await asyncio.to_thread(_verify_password_sync, pw, hashed)


# ---------------------------------------------------------------------------
# Paths & Limits
# ---------------------------------------------------------------------------
FRONTEND_DIR = Path(__file__).parent.parent / "frontend"
DB_PATH = Path(__file__).parent / "phantom.db"
MAX_WS_SIZE = 75 * 1024 * 1024  # 75 MB ceiling (covers 50MB file + base64/JSON overhead)

SIGNALLING_TYPES = frozenset({"webrtc_offer", "webrtc_answer", "webrtc_ice"})


# ---------------------------------------------------------------------------
# In-memory connection manager
# ---------------------------------------------------------------------------
class ConnectionManager:
    """Tracks active WebSocket connections keyed by user_id."""

    def __init__(self):
        self.active: dict[str, WebSocket] = {}

    async def connect(self, user_id: str, ws: WebSocket):
        old_ws = self.active.get(user_id)
        await ws.accept()
        self.active[user_id] = ws
        if old_ws is not None and old_ws is not ws:
            try:
                await old_ws.close(code=4002, reason="Session opened in another window")
            except Exception:
                pass

    def disconnect(self, user_id: str, ws: WebSocket | None = None) -> bool:
        """
        Remove user's WebSocket if `ws` matches the currently active socket.
        Returns True only if the user is now offline.
        """
        current = self.active.get(user_id)
        if current is None:
            return False
        if ws is not None and current is not ws:
            return False
        self.active.pop(user_id, None)
        return True

    async def close_user(self, user_id: str, code: int = 1000, reason: str = "") -> bool:
        ws = self.active.pop(user_id, None)
        if ws is not None:
            try:
                await ws.close(code=code, reason=reason)
            except Exception:
                pass
            return True
        return False

    def is_online(self, user_id: str) -> bool:
        return user_id in self.active

    async def send_to(self, user_id: str, data: dict) -> bool:
        """Send JSON to a specific user. Returns True if delivered."""
        ws = self.active.get(user_id)
        if ws is not None:
            try:
                await ws.send_json(data)
                return True
            except Exception:
                self.disconnect(user_id, ws)
        return False

    def online_users(self) -> list[str]:
        return list(self.active.keys())


manager = ConnectionManager()


# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------
async def get_db() -> aiosqlite.Connection:
    db = await aiosqlite.connect(str(DB_PATH))
    db.row_factory = aiosqlite.Row
    await db.execute("PRAGMA journal_mode=WAL")
    await db.execute("PRAGMA foreign_keys=ON")
    return db


async def init_db():
    async with aiosqlite.connect(str(DB_PATH)) as db:
        await db.execute("PRAGMA journal_mode=WAL")
        await db.execute("PRAGMA foreign_keys=ON")
        await db.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                user_id              TEXT PRIMARY KEY,
                password_hash        TEXT NOT NULL,
                ecdh_public_key      TEXT NOT NULL,
                ecdsa_public_key     TEXT NOT NULL,
                encrypted_key_vault  TEXT NOT NULL,
                created_at           TEXT DEFAULT (datetime('now'))
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token       TEXT PRIMARY KEY,
                user_id     TEXT NOT NULL,
                created_at  TEXT DEFAULT (datetime('now')),
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            );
            CREATE TABLE IF NOT EXISTS offline_messages (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                recipient_id   TEXT NOT NULL,
                sealed_payload TEXT NOT NULL,
                created_at     TEXT DEFAULT (datetime('now')),
                FOREIGN KEY (recipient_id) REFERENCES users(user_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_offline_recipient
                ON offline_messages(recipient_id, id);
            CREATE INDEX IF NOT EXISTS idx_sessions_user
                ON sessions(user_id);
        """)
        await db.commit()


async def create_session(db: aiosqlite.Connection, user_id: str) -> str:
    token = secrets.token_urlsafe(32)
    await db.execute(
        "INSERT INTO sessions (token, user_id) VALUES (?, ?)",
        (token, user_id),
    )
    return token


# ---------------------------------------------------------------------------
# Lifespan & FastAPI app
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield


app = FastAPI(
    title="PhantomChat Relay",
    version="3.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ---------------------------------------------------------------------------
# Pydantic models
# ---------------------------------------------------------------------------
HANDLE_PATTERN = r"^[a-zA-Z0-9_]+$"


class RegisterRequest(BaseModel):
    user_id: str = Field(..., min_length=2, max_length=24, pattern=HANDLE_PATTERN)
    password: str = Field(..., min_length=4, max_length=128)
    ecdh_public_key: dict
    ecdsa_public_key: dict
    encrypted_key_vault: str


class LoginRequest(BaseModel):
    user_id: str = Field(..., min_length=2, max_length=24, pattern=HANDLE_PATTERN)
    password: str = Field(..., min_length=4, max_length=128)


class LogoutRequest(BaseModel):
    user_id: str = Field(..., min_length=2, max_length=24, pattern=HANDLE_PATTERN)
    token: str = Field(..., min_length=1)


class DeleteAccountRequest(BaseModel):
    user_id: str = Field(..., min_length=2, max_length=24)
    password: str = Field(..., min_length=4, max_length=128)


class UserPublicKeys(BaseModel):
    user_id: str
    ecdh_public_key: dict
    ecdsa_public_key: dict


class UserInfo(BaseModel):
    user_id: str
    online: bool


# ---------------------------------------------------------------------------
# REST endpoints
# ---------------------------------------------------------------------------
@app.get("/api/health")
async def health_check():
    return {
        "status": "ok",
        "version": "3.1.0",
        "online_users": len(manager.active),
    }


@app.post("/api/register", status_code=201)
async def register_user(req: RegisterRequest):
    """Register a new user with password, public keys, and zero-knowledge vault."""
    db = await get_db()
    try:
        existing = await db.execute(
            "SELECT user_id FROM users WHERE user_id = ?", (req.user_id,)
        )
        if await existing.fetchone():
            raise HTTPException(409, detail="Handle already taken")

        password_hash = await hash_password(req.password)

        await db.execute(
            """INSERT INTO users
               (user_id, password_hash, ecdh_public_key, ecdsa_public_key, encrypted_key_vault)
               VALUES (?, ?, ?, ?, ?)""",
            (
                req.user_id,
                password_hash,
                json.dumps(req.ecdh_public_key),
                json.dumps(req.ecdsa_public_key),
                req.encrypted_key_vault,
            ),
        )
        token = await create_session(db, req.user_id)
        await db.commit()
        return {"status": "registered", "user_id": req.user_id, "token": token}
    finally:
        await db.close()


@app.post("/api/login")
async def login_user(req: LoginRequest):
    """Login with handle + password. Returns encrypted key vault and session token."""
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT * FROM users WHERE user_id = ?", (req.user_id,)
        )
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(404, detail="User not found")

        if not await verify_password(req.password, row["password_hash"]):
            raise HTTPException(401, detail="Invalid password")

        token = await create_session(db, row["user_id"])
        await db.commit()

        return {
            "status": "authenticated",
            "user_id": row["user_id"],
            "token": token,
            "ecdh_public_key": json.loads(row["ecdh_public_key"]),
            "ecdsa_public_key": json.loads(row["ecdsa_public_key"]),
            "encrypted_key_vault": row["encrypted_key_vault"],
        }
    finally:
        await db.close()


@app.post("/api/logout")
async def logout_user(req: LogoutRequest):
    """Invalidate a session token and disconnect active WebSocket."""
    db = await get_db()
    try:
        cursor = await db.execute(
            "DELETE FROM sessions WHERE token = ? AND user_id = ?",
            (req.token, req.user_id),
        )
        await db.commit()
        deleted = cursor.rowcount
    finally:
        await db.close()

    if not deleted:
        raise HTTPException(401, detail="Invalid session token")

    if await manager.close_user(req.user_id, code=1000, reason="Logged out"):
        await broadcast_presence(req.user_id, False)
    return {"status": "logged_out"}


@app.post("/api/delete-account")
async def delete_account(req: DeleteAccountRequest):
    """Permanently delete a user account and all associated data."""
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT password_hash FROM users WHERE user_id = ?", (req.user_id,)
        )
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(404, detail="User not found")

        if not await verify_password(req.password, row["password_hash"]):
            raise HTTPException(401, detail="Invalid password")

        await db.execute(
            "DELETE FROM offline_messages WHERE recipient_id = ?", (req.user_id,)
        )
        await db.execute(
            "DELETE FROM sessions WHERE user_id = ?", (req.user_id,)
        )
        await db.execute(
            "DELETE FROM users WHERE user_id = ?", (req.user_id,)
        )
        await db.commit()

        await manager.close_user(req.user_id, code=4003, reason="Account deleted")
        await broadcast_event({
            "type": "user_deleted",
            "user_id": req.user_id,
        }, exclude_user=req.user_id)

        return {"status": "deleted", "user_id": req.user_id}
    finally:
        await db.close()


@app.get("/api/keys/{user_id}", response_model=UserPublicKeys)
async def get_user_keys(user_id: str):
    """Fetch a user's public keys for ECDH key exchange and ECDSA verification."""
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT user_id, ecdh_public_key, ecdsa_public_key FROM users WHERE user_id = ?",
            (user_id,),
        )
        row = await cursor.fetchone()
        if not row:
            raise HTTPException(404, detail="User not found")
        return UserPublicKeys(
            user_id=row["user_id"],
            ecdh_public_key=json.loads(row["ecdh_public_key"]),
            ecdsa_public_key=json.loads(row["ecdsa_public_key"]),
        )
    finally:
        await db.close()


@app.get("/api/users", response_model=list[UserInfo])
async def list_users():
    """List all registered users and their online status."""
    db = await get_db()
    try:
        cursor = await db.execute("SELECT user_id FROM users ORDER BY user_id")
        rows = await cursor.fetchall()
        return [
            UserInfo(user_id=r["user_id"], online=manager.is_online(r["user_id"]))
            for r in rows
        ]
    finally:
        await db.close()


@app.get("/api/check/{user_id}")
async def check_handle(user_id: str):
    """Check if a handle is available."""
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT user_id FROM users WHERE user_id = ?", (user_id,)
        )
        row = await cursor.fetchone()
        return {"available": row is None, "exists": row is not None}
    finally:
        await db.close()


# ---------------------------------------------------------------------------
# WebSocket relay
# ---------------------------------------------------------------------------
@app.websocket("/ws/{user_id}")
async def websocket_endpoint(
    ws: WebSocket,
    user_id: str,
    token: str | None = Query(default=None),
):
    """
    Authenticated real-time message relay.
    Routes: message, image, file, chunk, webrtc_offer/answer/ice, typing, read_receipt
    """
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT user_id FROM users WHERE user_id = ?", (user_id,)
        )
        if not await cursor.fetchone():
            await ws.accept()
            await ws.close(code=4001, reason="User not registered")
            return

        if not token:
            await ws.accept()
            await ws.close(code=4001, reason="Missing session token")
            return

        sess = await db.execute(
            "SELECT 1 FROM sessions WHERE token = ? AND user_id = ?",
            (token, user_id),
        )
        if not await sess.fetchone():
            await ws.accept()
            await ws.close(code=4001, reason="Invalid or expired session")
            return
    finally:
        await db.close()

    await manager.connect(user_id, ws)
    await broadcast_presence(user_id, True)
    await flush_offline_messages(user_id)

    try:
        while True:
            raw = await ws.receive_text()
            if len(raw) > MAX_WS_SIZE:
                await ws.send_json({"type": "error", "message": "Payload exceeds maximum size"})
                continue

            try:
                envelope = json.loads(raw)
            except json.JSONDecodeError:
                await ws.send_json({"type": "error", "message": "Invalid JSON"})
                continue

            if not isinstance(envelope, dict):
                await ws.send_json({"type": "error", "message": "Envelope must be a JSON object"})
                continue

            msg_type = envelope.get("type", "message")

            if msg_type == "ping":
                await ws.send_json({"type": "pong"})
            elif msg_type == "typing":
                recipient = envelope.get("recipient_id")
                if recipient:
                    await manager.send_to(recipient, {
                        "type": "typing",
                        "sender_id": user_id,
                    })
            elif msg_type == "read_receipt":
                recipient = envelope.get("recipient_id")
                if recipient:
                    await manager.send_to(recipient, {
                        "type": "read_receipt",
                        "sender_id": user_id,
                    })
            else:
                await handle_relay(user_id, envelope)

    except WebSocketDisconnect:
        if manager.disconnect(user_id, ws):
            await broadcast_presence(user_id, False)
    except Exception:
        if manager.disconnect(user_id, ws):
            await broadcast_presence(user_id, False)


async def handle_relay(sender_id: str, envelope: dict):
    """Route opaque JSON envelopes blindly to the recipient or store for offline delivery."""
    recipient_id = envelope.get("recipient_id")
    if not recipient_id or not isinstance(recipient_id, str):
        return

    envelope["sender_id"] = sender_id
    msg_type = envelope.get("type", "message")

    delivered = await manager.send_to(recipient_id, envelope)

    if not delivered and msg_type not in SIGNALLING_TYPES:
        db = await get_db()
        try:
            cursor = await db.execute(
                "SELECT 1 FROM users WHERE user_id = ?", (recipient_id,)
            )
            if await cursor.fetchone():
                await db.execute(
                    "INSERT INTO offline_messages (recipient_id, sealed_payload) VALUES (?, ?)",
                    (recipient_id, json.dumps(envelope)),
                )
                await db.commit()
        finally:
            await db.close()

    # Send delivery receipt only for complete messages (not signalling or intermediate chunks)
    if msg_type in SIGNALLING_TYPES:
        return
    if msg_type == "chunk":
        chunk_idx = envelope.get("chunk_index", 0)
        total_chunks = envelope.get("total_chunks", 1)
        if chunk_idx + 1 < total_chunks:
            return

    await manager.send_to(sender_id, {
        "type": "receipt",
        "recipient_id": recipient_id,
        "delivered": delivered,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    })


async def flush_offline_messages(user_id: str):
    """Deliver all stored offline messages in exact order and remove delivered rows."""
    db = await get_db()
    try:
        cursor = await db.execute(
            "SELECT id, sealed_payload FROM offline_messages WHERE recipient_id = ? ORDER BY id",
            (user_id,),
        )
        rows = await cursor.fetchall()
        ids_to_delete = []
        for row in rows:
            payload = json.loads(row["sealed_payload"])
            delivered = await manager.send_to(user_id, payload)
            if delivered:
                ids_to_delete.append(row["id"])
            else:
                break

        if ids_to_delete:
            placeholders = ",".join("?" * len(ids_to_delete))
            await db.execute(
                f"DELETE FROM offline_messages WHERE id IN ({placeholders})",
                ids_to_delete,
            )
            await db.commit()
    finally:
        await db.close()


async def broadcast_event(msg: dict, exclude_user: str | None = None):
    """Send an event payload to all connected users."""
    for uid in list(manager.active.keys()):
        if uid != exclude_user:
            await manager.send_to(uid, msg)


async def broadcast_presence(user_id: str, online: bool):
    """Notify all connected users of a presence change."""
    await broadcast_event({
        "type": "presence",
        "user_id": user_id,
        "online": online,
    }, exclude_user=user_id)


# ---------------------------------------------------------------------------
# Static files (Frontend)
# ---------------------------------------------------------------------------
if FRONTEND_DIR.exists():
    app.mount("/", StaticFiles(directory=FRONTEND_DIR, html=True), name="frontend")


if __name__ == "__main__":
    import os
    import socket
    import uvicorn

    port = int(os.environ.get("PORT", "8000"))
    sockets = []

    sock4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock4.bind(("0.0.0.0", port))
    sock4.listen(128)
    sockets.append(sock4)

    sock6 = None
    try:
        sock6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        sock6.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        sock6.bind(("::", port))
        sock6.listen(128)
        sockets.append(sock6)
    except OSError:
        if sock6 is not None:
            sock6.close()

    config = uvicorn.Config(
        app,
        host="0.0.0.0",
        port=port,
        ws_max_size=MAX_WS_SIZE,
    )
    server = uvicorn.Server(config)
    asyncio.run(server.serve(sockets=sockets))
