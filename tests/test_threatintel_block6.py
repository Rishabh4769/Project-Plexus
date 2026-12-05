"""Tests for v3.2.0 Block 6 — IPsum blocklist enrichment.

Covers the IPsum parser (threshold, comments, malformed lines),
loopback/RFC 1918 exclusion, src+dst enrichment with the feed tag,
stale-feed detection, refresh failure keeping the last good cache,
and the authenticated refresh endpoint (401/503/success). No test
touches the network: urlopen is monkeypatched.
"""

import json
import urllib.error
from datetime import datetime, timedelta, timezone

import pytest

from backend import rules, threatintel

SAMPLE = """# IPsum Feed
# Last update: Tue, 01 Dec 2026 03:01:10 +0100
195.178.110.78\t11
203.0.113.50\t5
203.0.113.51\t3
203.0.113.52\t2
203.0.113.53\t1

malformed-line
999.999.999.999\t9
203.0.113.54\tnotanumber
203.0.113.55
"""


def test_parser_threshold_and_distribution():
    parsed = threatintel.parse_ipsum(SAMPLE, threshold=3)
    assert parsed["ips"] == {"195.178.110.78", "203.0.113.50",
                             "203.0.113.51"}
    assert parsed["distribution"] == {2: 4, 3: 3, 5: 2}
    assert "01 Dec 2026" in parsed["source_last_update"]


def test_parser_skips_malformed():
    parsed = threatintel.parse_ipsum(SAMPLE, threshold=1)
    assert "999.999.999.999" not in parsed["ips"]
    assert "203.0.113.54" not in parsed["ips"]
    assert "203.0.113.55" not in parsed["ips"]
    assert threatintel.parse_ipsum("")["ips"] == set()


def test_loopback_and_rfc1918_never_match(monkeypatch):
    monkeypatch.setattr(
        threatintel, "_BLOCKLISTED_IPS",
        {"127.0.0.1", "::1", "10.0.0.5", "172.16.3.4",
         "192.168.1.9", "203.0.113.200"})
    for ip in ("127.0.0.1", "::1", "10.0.0.5", "172.16.3.4",
               "192.168.1.9", "not-an-ip", ""):
        assert threatintel.is_blocklisted(ip) is False
    # TEST-NET fallback entries still match (not RFC 1918).
    assert threatintel.is_blocklisted("203.0.113.200") is True


def test_enrich_alert_dst_ip():
    alert = ("2026-01-01 00:00:00", "192.168.1.50", "Flooding",
             "Traffic flooding", "pytest")
    tagged, flagged = threatintel.enrich_alert(
        alert, dst_ip="203.0.113.200")  # fallback-list entry
    assert flagged is True
    assert tagged[3].endswith(" [blocklisted:ipsum]")
    same, flagged = threatintel.enrich_alert(alert, dst_ip="8.8.8.8")
    assert flagged is False and same == alert


def test_stale_feed_detection():
    now = datetime(2026, 12, 5, tzinfo=timezone.utc)
    fresh = {"fetched_at": (now - timedelta(days=1)).isoformat()}
    stale = {"fetched_at": (now - timedelta(days=8)).isoformat()}
    assert threatintel.feed_is_stale(fresh, now=now) is False
    assert threatintel.feed_is_stale(stale, now=now) is True
    assert threatintel.feed_is_stale(None, now=now) is False
    assert threatintel.feed_is_stale({}, now=now) is False


class _FakeResponse:
    def __init__(self, text):
        self._text = text

    def read(self):
        return self._text.encode()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_refresh_writes_cache_and_metadata(tmp_path, monkeypatch):
    monkeypatch.setattr(threatintel.urllib.request, "urlopen",
                        lambda req, timeout, context=None: _FakeResponse(SAMPLE))
    ipsum = tmp_path / "ipsum.txt"
    meta_path = tmp_path / "ipsum.meta.json"
    meta = threatintel.refresh_blocklist(
        ipsum_path=ipsum, meta_path=meta_path)
    assert meta["feed"] == "ipsum"
    assert meta["threshold"] == 3
    assert meta["entry_count"] == 3
    assert meta["distribution"] == {"2": 4, "3": 3, "5": 2}
    assert set(ipsum.read_text().split()) == {
        "195.178.110.78", "203.0.113.50", "203.0.113.51"}
    assert json.loads(meta_path.read_text())["entry_count"] == 3


def test_refresh_failure_keeps_last_good_cache(tmp_path, monkeypatch):
    ipsum = tmp_path / "ipsum.txt"
    ipsum.write_text("203.0.113.50\n")
    meta_path = tmp_path / "ipsum.meta.json"
    meta_path.write_text('{"entry_count": 1}')

    def boom(req, timeout, context=None):
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(threatintel.urllib.request, "urlopen", boom)
    with pytest.raises(urllib.error.URLError):
        threatintel.refresh_blocklist(ipsum_path=ipsum,
                                      meta_path=meta_path)
    assert ipsum.read_text() == "203.0.113.50\n"
    assert json.loads(meta_path.read_text())["entry_count"] == 1


def test_dst_ip_event_fires_blocklist_rule(fresh_db, monkeypatch):
    monkeypatch.setattr(
        rules, "is_blocklisted",
        lambda ip: ip == "203.0.113.200")
    event_id = fresh_db.log_event({
        "timestamp": "2026-12-05T10:00:00.000Z",
        "event_category": "network",
        "event_action": "connection",
        "event_type": "connection",
        "outcome": "success",
        "severity_id": 1,
        "source_type": "app",
        "app": "plexus",
        "src_ip": "192.168.1.50",
        "dst_ip": "203.0.113.200",
    })
    event = fresh_db.get_event(event_id)
    assert rules.evaluate_event(event) == ["BLOCKLIST_IP_MATCH"]
    with fresh_db.get_connection() as conn:
        row = conn.execute("SELECT * FROM alerts").fetchone()
    assert "dst_ip 203.0.113.200" in row["description"]
    assert "[blocklisted:ipsum]" in row["description"]


# ── refresh endpoint ──────────────────────────────────────────────── #

from fastapi.testclient import TestClient  # noqa: E402

from backend.main import app  # noqa: E402

client = TestClient(app)
ADMIN = {"username": "admin", "password": "test-pass-123"}


def _auth_headers(fresh_db):
    assert client.post("/api/auth/setup", json=ADMIN).status_code == 200
    token = client.post("/api/auth/login", json=ADMIN).json()["token"]
    return {"X-Auth-Token": token}


def test_refresh_endpoint_requires_auth(fresh_db):
    # Codebase pattern: missing header -> 422, bad token -> 401.
    assert client.get("/api/threatintel/refresh").status_code == 422
    assert client.get(
        "/api/threatintel/refresh",
        headers={"X-Auth-Token": "bogus"}).status_code == 401


def test_refresh_endpoint_503_keeps_cache(fresh_db, monkeypatch):
    headers = _auth_headers(fresh_db)

    def boom():
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(threatintel, "refresh_blocklist", boom)
    r = client.get("/api/threatintel/refresh", headers=headers)
    assert r.status_code == 503


def test_refresh_endpoint_success(fresh_db, monkeypatch):
    headers = _auth_headers(fresh_db)
    monkeypatch.setattr(
        threatintel, "refresh_blocklist",
        lambda: {"feed": "ipsum", "entry_count": 3, "threshold": 3})
    monkeypatch.setattr(threatintel, "feed_metadata", lambda: None)
    r = client.get("/api/threatintel/refresh", headers=headers)
    assert r.status_code == 200
    body = r.json()
    assert body["entry_count"] == 3
    assert body["was_stale"] is False
