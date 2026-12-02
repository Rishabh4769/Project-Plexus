"""Tests for v3.2.0 Block 4 — declarative rule engine.

Covers backend/rules.py: threshold, sequence and blocklist rule
types, window behaviour, dedupe interaction via log_alert, rule-file
validation, and the loopback decisions (auth rules fire on loopback;
the blocklist rule never matches loopback).
All tests run against the `fresh_db` fixture (throwaway SQLite file).
"""

import json
from datetime import datetime, timedelta, timezone

import pytest

from backend import rules

BASE = datetime(2026, 12, 2, 10, 0, 0, tzinfo=timezone.utc)
ATTACKER = "203.0.113.7"


def _ts(offset_seconds: int) -> str:
    t = BASE + timedelta(seconds=offset_seconds)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def _add_event(fresh_db, *, offset, action="login", outcome="failure",
               src_ip=ATTACKER, dst_ip=None, category="authentication"):
    event_id = fresh_db.log_event({
        "timestamp": _ts(offset),
        "event_category": category,
        "event_action": action,
        "event_type": "denied" if outcome == "failure" else "access",
        "outcome": outcome,
        "severity_id": 2 if outcome == "failure" else 1,
        "source_type": "app",
        "app": "plexus",
        "user_name": "admin",
        "src_ip": src_ip,
        "dst_ip": dst_ip,
    })
    return fresh_db.get_event(event_id)


def _alerts(fresh_db):
    with fresh_db.get_connection() as conn:
        rows = conn.execute("SELECT * FROM alerts ORDER BY id").fetchall()
    return [dict(r) for r in rows]


def _burst(fresh_db, count, src_ip=ATTACKER, start=0):
    last = None
    for i in range(count):
        last = _add_event(fresh_db, offset=start + i * 10, src_ip=src_ip)
        rules.evaluate_event(last)
    return last


def test_below_threshold_no_alert(fresh_db):
    _burst(fresh_db, 4)
    assert _alerts(fresh_db) == []


def test_threshold_fires_with_rule_fields(fresh_db):
    last = _burst(fresh_db, 5)
    (alert,) = _alerts(fresh_db)
    assert alert["rule_id"] == "AUTH_FAILED_LOGIN_BURST"
    assert alert["rule_name"] == "Failed login burst"
    assert alert["alert_type"] == "Failed Login Burst"
    assert alert["severity_id"] == 3
    assert alert["mitre_technique_id"] == "T1110"
    assert alert["mitre_tactic"] == "credential-access"
    assert alert["event_id"] == last["id"]
    assert alert["src_ip"] == ATTACKER


def test_repeat_fire_merges_via_dedupe(fresh_db):
    _burst(fresh_db, 6)
    (alert,) = _alerts(fresh_db)
    assert alert["event_count"] == 2


def test_window_expiry_no_fire(fresh_db):
    _burst(fresh_db, 4)
    late = _add_event(fresh_db, offset=1000)
    assert rules.evaluate_event(late) == []
    assert _alerts(fresh_db) == []


def test_burst_then_success_fires(fresh_db):
    _burst(fresh_db, 5)
    success = _add_event(fresh_db, offset=100, outcome="success")
    fired = rules.evaluate_event(success)
    assert fired == ["AUTH_BURST_THEN_SUCCESS"]
    alerts = _alerts(fresh_db)
    assert len(alerts) == 2  # burst alert + burst-then-success alert
    bts = [a for a in alerts if a["rule_id"] == "AUTH_BURST_THEN_SUCCESS"]
    assert len(bts) == 1
    assert bts[0]["severity_id"] == 4
    assert bts[0]["mitre_technique_id"] == "T1078"


def test_success_without_burst_no_fire(fresh_db):
    success = _add_event(fresh_db, offset=0, outcome="success")
    assert rules.evaluate_event(success) == []
    assert _alerts(fresh_db) == []


def test_blocklist_match_and_loopback_skip(fresh_db, monkeypatch):
    monkeypatch.setattr(
        rules, "is_blocklisted",
        lambda ip: ip in ("192.0.2.99", "127.0.0.1"),
    )
    hit = _add_event(fresh_db, offset=0, action="login",
                     outcome="success", src_ip="192.0.2.99")
    assert rules.evaluate_event(hit) == ["BLOCKLIST_IP_MATCH"]
    loop = _add_event(fresh_db, offset=10, action="login",
                      outcome="success", src_ip="127.0.0.1")
    assert rules.evaluate_event(loop) == []
    assert len(_alerts(fresh_db)) == 1


def test_loopback_auth_burst_still_fires(fresh_db):
    _burst(fresh_db, 5, src_ip="127.0.0.1")
    (alert,) = _alerts(fresh_db)
    assert alert["rule_id"] == "AUTH_FAILED_LOGIN_BURST"


def test_disabled_rule_never_fires(fresh_db):
    disabled = [dict(r, enabled=False) for r in rules.RULES]
    last = None
    for i in range(5):
        last = _add_event(fresh_db, offset=i * 10)
        assert rules.evaluate_event(last, rules=disabled) == []
    assert _alerts(fresh_db) == []


def test_malformed_rules_raise(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(json.JSONDecodeError):
        rules.load_rules(bad)
    bad.write_text(json.dumps({"rules": [{"id": "X", "name": "x",
                                           "type": "nope",
                                           "alert_type": "X"}]}))
    with pytest.raises(ValueError):
        rules.load_rules(bad)
