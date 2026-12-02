"""
Session renewal fix (2026-12-02) — renew on stream + absolute cap.

The bug: the 8h idle TTL slid only on HTTP requests and WebSocket
connects, so an open, streaming dashboard aged its session out and
the next click got a 401 ("Session expired"). The fix: the WS
handler renews its session periodically (auth.refresh_session), and
every session has a 24h absolute cap that activity cannot extend
(sessions.created_at, written once at login).
"""

import hashlib
import time

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from backend import auth, database
from backend.main import app

client = TestClient(app)
ADMIN = {"username": "admin", "password": "test-pass-123"}


def _row(token):
    h = hashlib.sha256(token.encode()).hexdigest()
    return database.get_session_row(h)


def _set(token, **fields):
    h = hashlib.sha256(token.encode()).hexdigest()
    with database.get_connection() as conn:
        for k, v in fields.items():
            conn.execute(f"UPDATE sessions SET {k} = ? WHERE token_hash = ?",
                         (v, h))
        conn.commit()


def test_refresh_renews_idle_session(fresh_db):
    token = auth.create_session("alice")
    _set(token, expires_at=time.time() + 60)  # a minute from idle death
    assert auth.refresh_session(token) is True
    assert _row(token)["expires_at"] > time.time() + 7 * 3600


def test_refresh_rejects_expired_and_unknown(fresh_db):
    token = auth.create_session("alice")
    _set(token, expires_at=time.time() - 5)
    assert auth.refresh_session(token) is False
    assert auth.refresh_session("0" * 64) is False
    assert auth.refresh_session("not-a-token") is False


def test_absolute_cap_rejects_old_session(fresh_db):
    token = auth.create_session("alice")
    _set(token, created_at=time.time() - 25 * 3600,
         expires_at=time.time() + 3600)  # idle-fresh but 25h old
    assert auth.validate_token(token) is None
    assert auth.refresh_session(token) is False


def test_slide_never_crosses_cap(fresh_db):
    token = auth.create_session("alice")
    created = time.time() - 23 * 3600
    _set(token, created_at=created, expires_at=time.time() + 600)
    assert auth.validate_token(token) == "alice"
    row = _row(token)
    assert row["expires_at"] <= created + 24 * 3600 + 1
    assert row["expires_at"] < time.time() + auth.TOKEN_TTL_SECONDS


def test_legacy_row_without_created_at_still_validates(fresh_db):
    token = auth.create_session("alice")
    _set(token, created_at=None)
    assert auth.validate_token(token) == "alice"


def test_ws_connect_rejects_capped_session(fresh_db):
    assert client.post("/api/auth/setup", json=ADMIN).status_code == 200
    token = client.post("/api/auth/login", json=ADMIN).json()["token"]
    _set(token, created_at=time.time() - 25 * 3600,
         expires_at=time.time() + 3600)
    with pytest.raises(WebSocketDisconnect) as exc:
        with client.websocket_connect(f"/ws/stream?token={token}") as ws:
            ws.receive_text()
    assert exc.value.code == 4401


def test_ws_keeper_renews_session(fresh_db, monkeypatch):
    import backend.main as main_module
    monkeypatch.setattr(main_module, "SESSION_REFRESH_INTERVAL_SECONDS", 0.2)
    assert client.post("/api/auth/setup", json=ADMIN).status_code == 200
    token = client.post("/api/auth/login", json=ADMIN).json()["token"]
    with client.websocket_connect(f"/ws/stream?token={token}") as ws:
        assert ws.receive_json()["type"] == "status"
        # Drag the session back to near idle-death; the keeper must
        # renew it within a tick or two.
        _set(token, expires_at=time.time() + 120)
        time.sleep(0.9)
        assert _row(token)["expires_at"] > time.time() + 3600
