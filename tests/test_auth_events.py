"""Tests for v3.2.0 Block 3 — auth outcomes mirrored into events.

Covers backend/database.py log_auth_event field mapping and the
main.py wiring that records setup / login / logout outcomes.
All tests run against the `fresh_db` fixture (throwaway SQLite file).
"""

from fastapi.testclient import TestClient

from backend import database
from backend.main import app

client = TestClient(app)

ADMIN = {"username": "admin", "password": "test-pass-123"}


def _events(fresh_db):
    with fresh_db.get_connection() as conn:
        rows = conn.execute("SELECT * FROM events ORDER BY id").fetchall()
    return [dict(r) for r in rows]


def test_log_auth_event_success_fields(fresh_db):
    database.log_auth_event("login", "success", "admin", "10.0.0.9",
                            "User logged in")
    (e,) = _events(fresh_db)
    assert e["event_category"] == "authentication"
    assert e["event_action"] == "login"
    assert e["event_type"] == "access"
    assert e["outcome"] == "success"
    assert e["severity_id"] == 1
    assert e["user_name"] == "admin"
    assert e["src_ip"] == "10.0.0.9"
    assert e["message"] == "User logged in"
    assert e["raw"] == "User logged in"


def test_log_auth_event_failure_fields(fresh_db):
    database.log_auth_event("login", "failure", "admin", "10.0.0.9",
                            "Failed login attempt")
    (e,) = _events(fresh_db)
    assert e["event_type"] == "denied"
    assert e["outcome"] == "failure"
    assert e["severity_id"] == 2


def test_login_endpoints_write_events(fresh_db):
    assert client.post("/api/auth/setup", json=ADMIN).status_code == 200
    bad = client.post(
        "/api/auth/login",
        json={"username": "admin", "password": "wrong-pass"},
    )
    assert bad.status_code == 401
    good = client.post("/api/auth/login", json=ADMIN)
    assert good.status_code == 200

    events = _events(fresh_db)
    assert [(e["event_action"], e["outcome"]) for e in events] == [
        ("setup", "success"),
        ("login", "failure"),
        ("login", "success"),
    ]
    assert events[0]["event_type"] == "creation"
    assert all(e["src_ip"] == "testclient" or e["src_ip"] for e in events)


def test_logout_writes_event(fresh_db):
    assert client.post("/api/auth/setup", json=ADMIN).status_code == 200
    token = client.post("/api/auth/login", json=ADMIN).json()["token"]
    out = client.post("/api/auth/logout", headers={"X-Auth-Token": token})
    assert out.status_code == 200

    events = _events(fresh_db)
    last = events[-1]
    assert last["event_action"] == "logout"
    assert last["event_type"] == "end"
    assert last["outcome"] == "success"
    assert last["user_name"] == "admin"
