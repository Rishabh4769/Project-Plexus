"""
Block 5 tests — event search + unified timeline.

Covers search_events() filters / paging / total, the timestamp
normalisation the timeline depends on (packets+alerts store local
"%Y-%m-%d %H:%M:%S"; events store UTC ISO), get_timeline() merging
all three kinds for an IP pivot and a user pivot, and the
/api/events + /api/timeline endpoints (auth, 400s).
"""

import sqlite3

import pytest

from backend.database import (
    get_connection,
    get_timeline,
    log_alert,
    log_event,
    search_events,
    _ts_to_epoch,
)


def _seed_event(ts, *, action="login", outcome="failure", user="admin",
                src_ip="203.0.113.200", category="authentication",
                severity_id=2, message=None):
    """Insert an event with a chosen timestamp (log_event stamps now)."""
    import uuid
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO events (timestamp, ingested_at, event_category, "
            "event_action, outcome, user_name, src_ip, severity_id, message, raw, "
            "event_uid, source_type) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (ts, ts, category, action, outcome, user, src_ip, severity_id,
             message or f"{action} {outcome}", f"raw {action} {outcome} {user}",
             uuid.uuid4().hex, "plexus-auth"),
        )
        conn.commit()


def _seed_packet(ts, src_ip="203.0.113.200", dst_ip="192.168.1.10"):
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO packets (session_id, timestamp, src_ip, dst_ip, "
            "src_port, dst_port, protocol, flags, length) "
            "VALUES ('s1', ?, ?, ?, 4444, 8000, 'TCP', 'SYN', 60)",
            (ts, src_ip, dst_ip),
        )
        conn.commit()


# ---------------------------------------------------------------------------
# search_events
# ---------------------------------------------------------------------------

def test_search_filters_and_total(fresh_db):
    _seed_event("2026-12-02T10:00:00.000Z", outcome="failure")
    _seed_event("2026-12-02T10:01:00.000Z", outcome="success")
    _seed_event("2026-12-02T10:02:00.000Z", action="logout", outcome="success",
                user="bob", src_ip="198.51.100.9")

    rows, total = search_events()
    assert total == 3 and len(rows) == 3
    assert rows[0]["timestamp"].endswith("10:02:00.000Z")  # newest first

    rows, total = search_events(outcome="failure")
    assert total == 1 and rows[0]["outcome"] == "failure"

    rows, total = search_events(user_name="adm")
    assert total == 2  # LIKE substring

    rows, total = search_events(src_ip="203.0.113")
    assert total == 2

    rows, total = search_events(text="logout")
    assert total == 1 and rows[0]["event_action"] == "logout"

    rows, total = search_events(event_category="authentication",
                                outcome="success", user_name="bob")
    assert total == 1  # AND semantics


def test_search_time_range_and_paging(fresh_db):
    for i in range(5):
        _seed_event(f"2026-12-02T10:0{i}:00.000Z")
    rows, total = search_events(from_ts="2026-12-02T10:01:00.000Z",
                                to_ts="2026-12-02T10:03:00.000Z")
    assert total == 3  # inclusive bounds
    page1, total = search_events(limit=2, offset=0)
    page2, _ = search_events(limit=2, offset=2)
    assert total == 5 and len(page1) == 2 and len(page2) == 2
    assert page1[0]["id"] != page2[0]["id"]


# ---------------------------------------------------------------------------
# timeline
# ---------------------------------------------------------------------------

def test_ts_epoch_parses_both_formats():
    assert _ts_to_epoch("2026-12-02T10:00:00.000Z", utc=True) > 0
    assert _ts_to_epoch("2026-12-02 10:00:00", utc=False) > 0
    assert _ts_to_epoch("", utc=True) == 0.0
    assert _ts_to_epoch("garbage", utc=True) == 0.0


def test_timeline_ip_pivot_merges_all_kinds(fresh_db):
    _seed_packet("2026-12-02 09:59:58")
    _seed_event("2026-12-02T10:00:31.000Z", outcome="failure")
    _seed_event("2026-12-02T10:02:11.000Z", outcome="success")
    eid = log_event({"timestamp": "2026-12-02T10:00:31.000Z",
                     "event_category": "authentication",
                     "event_action": "login", "outcome": "failure",
                     "user_name": "admin", "src_ip": "203.0.113.200",
                     "source_type": "app"})
    log_alert(("2026-12-02 10:00:31", "203.0.113.200",
               "AUTH_FAILED_LOGIN_BURST", "burst of failed logins", "sess"),
              rule_id="AUTH_FAILED_LOGIN_BURST", event_id=eid)
    _seed_event("2026-12-02T10:03:00.000Z", src_ip="198.51.100.9")  # other IP

    items = get_timeline(ip="203.0.113.200")
    kinds = [i["kind"] for i in items]
    assert "packet" in kinds and "alert" in kinds and "event" in kinds
    epochs = [i["ts_epoch"] for i in items]
    assert epochs == sorted(epochs, reverse=True)  # true time order
    assert all(i["data"].get("src_ip") == "203.0.113.200" or
               i["data"].get("dst_ip") == "203.0.113.200" for i in items)


def test_timeline_user_pivot(fresh_db):
    _seed_event("2026-12-02T10:00:31.000Z", user="admin")
    _seed_event("2026-12-02T10:01:00.000Z", user="bob")
    eid = log_event({"timestamp": "2026-12-02T10:02:11.000Z",
                     "event_category": "authentication",
                     "event_action": "login", "outcome": "success",
                     "user_name": "admin", "src_ip": "203.0.113.200",
                     "source_type": "app"})
    log_alert(("2026-12-02 10:02:11", "203.0.113.200",
               "AUTH_BURST_THEN_SUCCESS", "success after burst", "sess"),
              rule_id="AUTH_BURST_THEN_SUCCESS", event_id=eid)

    items = get_timeline(user="admin")
    assert {i["kind"] for i in items} == {"event", "alert"}
    assert all(i["data"].get("user_name") == "admin" or
               i["kind"] == "alert" for i in items)
    assert get_timeline(user="nobody") == []


# ---------------------------------------------------------------------------
# endpoints
# ---------------------------------------------------------------------------

from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)
ADMIN = {"username": "admin", "password": "test-pass-123"}


def _auth_headers(fresh_db):
    assert client.post("/api/auth/setup", json=ADMIN).status_code == 200
    token = client.post("/api/auth/login", json=ADMIN).json()["token"]
    return {"X-Auth-Token": token}


def test_events_endpoint_requires_auth_and_filters(fresh_db):
    # require_auth is a required Header dependency (codebase-wide):
    # no header -> FastAPI 422; a bad token -> 401.
    assert client.get("/api/events").status_code == 422
    assert client.get("/api/events",
                      headers={"X-Auth-Token": "bogus"}).status_code == 401
    assert client.get("/api/timeline",
                      params={"ip": "1.2.3.4"}).status_code == 422
    headers = _auth_headers(fresh_db)

    _seed_event("2026-12-02T10:00:00.000Z", outcome="failure")
    _seed_event("2026-12-02T10:01:00.000Z", outcome="success")
    r = client.get("/api/events", params={"outcome": "failure"},
                   headers=headers)
    assert r.status_code == 200
    body = r.json()
    assert body["total"] == 1 and body["events"][0]["outcome"] == "failure"

    r = client.get("/api/events", params={"from": "2026-12-02T11:00:00Z",
                                           "to": "2026-12-02T10:00:00Z"},
                   headers=headers)
    assert r.status_code == 400  # reversed range


def test_timeline_endpoint(fresh_db):
    headers = _auth_headers(fresh_db)
    assert client.get("/api/timeline", headers=headers).status_code == 400
    _seed_event("2026-12-02T10:00:31.000Z")
    r = client.get("/api/timeline", params={"ip": "203.0.113.200"},
                   headers=headers)
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) == 1 and items[0]["kind"] == "event"
    r = client.get("/api/timeline", params={"ip": "10.9.9.9"},
                   headers=headers)
    assert r.json()["items"] == []  # unknown pivot -> empty, not 404

# ---------------------------------------------------------------------------
# timeline window (Phase 2: server-side from/to)
# ---------------------------------------------------------------------------

def test_timeline_window_bounds(fresh_db):
    _seed_event("2026-12-02T09:00:00.000Z")
    _seed_event("2026-12-02T10:00:00.000Z")
    _seed_event("2026-12-02T11:00:00.000Z")
    lo = _ts_to_epoch("2026-12-02T09:30:00.000Z", utc=True)
    hi = _ts_to_epoch("2026-12-02T10:30:00.000Z", utc=True)
    items = get_timeline(ip="203.0.113.200", from_epoch=lo, to_epoch=hi)
    assert len(items) == 1
    assert items[0]["timestamp"] == "2026-12-02T10:00:00.000Z"
    assert len(get_timeline(ip="203.0.113.200", from_epoch=lo)) == 2
    assert len(get_timeline(ip="203.0.113.200", to_epoch=hi)) == 2
    assert len(get_timeline(ip="203.0.113.200")) == 3  # unbounded unchanged


def test_timeline_endpoint_window(fresh_db):
    headers = _auth_headers(fresh_db)
    _seed_event("2026-12-02T09:00:00.000Z")
    _seed_event("2026-12-02T10:00:00.000Z")
    r = client.get("/api/timeline",
                   params={"ip": "203.0.113.200",
                           "from": "2026-12-02T09:30:00Z",
                           "to": "2026-12-02T10:30:00Z"},
                   headers=headers)
    assert r.status_code == 200
    items = r.json()["items"]
    assert len(items) == 1
    assert items[0]["timestamp"] == "2026-12-02T10:00:00.000Z"
    r = client.get("/api/timeline",
                   params={"ip": "203.0.113.200",
                           "from": "2026-12-02T11:00:00Z",
                           "to": "2026-12-02T10:00:00Z"},
                   headers=headers)
    assert r.status_code == 400  # reversed range
