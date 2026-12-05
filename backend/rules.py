"""rules.py — declarative detection rules over the events table.

v3.2.0 Block 4. Rules live in rules.json next to this module and are
evaluated against each newly written event. A fired rule creates (or
dedupe-merges) an alert through database.log_alert, carrying the
rule's id / name, severity and MITRE tags, plus a link to the
triggering event.

Rule types:
- threshold: count events matching `match`, grouped by `group_by`,
  inside `window_seconds`; fire at >= `threshold`. The triggering
  event is already stored when evaluation runs, so it is included in
  its own count.
- sequence: an event matching `match` fires when at least `threshold`
  events matching `preceding` occurred inside `window_seconds` before
  it, under the same group key. Burst-then-success is the example.
- blocklist: fire when the event's src_ip or dst_ip is on the
  blocklist (threatintel; IPsum feed since Block 6). Loopback and
  RFC 1918 addresses never match — self-traffic and LAN traffic must
  not alert, even if a feed lists them.

Auth threshold/sequence rules deliberately do NOT exclude loopback:
a brute force against the login page is a brute force even when it
comes from localhost.

A malformed rules file raises at import time. A silently rule-less
engine is worse than a loud startup failure.
"""

import ipaddress
import json
from datetime import datetime, timedelta
from pathlib import Path

from backend.database import get_connection, log_alert
from backend.threatintel import is_blocklisted

_RULES_PATH = Path(__file__).resolve().parent / "rules.json"
_RULE_TYPES = ("threshold", "sequence", "blocklist")
_MATCH_COLUMNS = ("event_category", "event_action", "event_type", "outcome")
_GROUP_COLUMNS = ("src_ip", "dst_ip", "user_name")


def _validate_rule(rule: dict) -> None:
    rid = rule.get("id", "<missing id>")
    for key in ("id", "name", "type", "alert_type"):
        if not rule.get(key):
            raise ValueError(f"rule {rid}: missing required key {key!r}")
    if rule["type"] not in _RULE_TYPES:
        raise ValueError(f"rule {rid}: unknown type {rule['type']!r}")
    if rule["type"] in ("threshold", "sequence"):
        for key in ("group_by", "threshold", "window_seconds", "match"):
            if key not in rule:
                raise ValueError(f"rule {rid}: missing required key {key!r}")
        if rule["group_by"] not in _GROUP_COLUMNS:
            raise ValueError(f"rule {rid}: bad group_by {rule['group_by']!r}")
        for key in rule["match"]:
            if key not in _MATCH_COLUMNS:
                raise ValueError(f"rule {rid}: bad match column {key!r}")
    if rule["type"] == "sequence":
        if "preceding" not in rule:
            raise ValueError(f"rule {rid}: missing required key 'preceding'")
        for key in rule["preceding"]:
            if key not in _MATCH_COLUMNS:
                raise ValueError(f"rule {rid}: bad preceding column {key!r}")


def load_rules(path: Path = _RULES_PATH) -> list[dict]:
    """Load and validate the rule set; raises on any malformation."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    rules = raw["rules"] if isinstance(raw, dict) else raw
    if not isinstance(rules, list) or not rules:
        raise ValueError("rules file: expected a non-empty rule list")
    for rule in rules:
        _validate_rule(rule)
    return rules


RULES: list[dict] = load_rules()


def _parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _matches(event: dict, match: dict) -> bool:
    return all(event.get(key) == value for key, value in match.items())


def _is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


def _count_window(match: dict, group_by: str, group_value: str,
                  end: datetime, window_seconds: int) -> int:
    clauses, params = [], []
    for key, value in match.items():
        clauses.append(f"{key} = ?")
        params.append(value)
    clauses.append(f"{group_by} = ?")
    params.append(group_value)
    start = end - timedelta(seconds=window_seconds)
    count = 0
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT timestamp FROM events WHERE " + " AND ".join(clauses),
            params,
        ).fetchall()
    for (ts,) in rows:
        if start <= _parse_ts(ts) <= end:
            count += 1
    return count


def _fire(rule: dict, event: dict, description: str) -> None:
    mitre = rule.get("mitre") or {}
    log_alert(
        (
            event["timestamp"],
            event.get("src_ip") or "",
            rule["alert_type"],
            description,
            event.get("session_id") or "events",
        ),
        rule_id=rule["id"],
        rule_name=rule["name"],
        severity_id=rule.get("severity_id"),
        mitre=(
            mitre.get("tactic"),
            mitre.get("technique_id"),
            mitre.get("technique_name"),
        ) if mitre else None,
        event_id=event.get("id"),
    )


def evaluate_event(event: dict, rules: list[dict] | None = None) -> list[str]:
    """Evaluate one stored event against the rule set.

    Returns the ids of the rules that fired. The event must already be
    in the events table (threshold counts include it) and should carry
    its row `id` so alerts can link back to it.
    """
    rules = RULES if rules is None else rules
    fired: list[str] = []
    end = _parse_ts(event["timestamp"])
    for rule in rules:
        if not rule.get("enabled", True):
            continue
        rtype = rule["type"]
        if rtype == "threshold":
            if not _matches(event, rule["match"]):
                continue
            key = event.get(rule["group_by"])
            if not key:
                continue
            count = _count_window(
                rule["match"], rule["group_by"], key, end,
                rule["window_seconds"],
            )
            if count >= rule["threshold"]:
                _fire(
                    rule, event,
                    f"{rule['name']}: {count} matching events from {key} "
                    f"within {rule['window_seconds']}s "
                    f"(threshold {rule['threshold']})",
                )
                fired.append(rule["id"])
        elif rtype == "sequence":
            if not _matches(event, rule["match"]):
                continue
            key = event.get(rule["group_by"])
            if not key:
                continue
            count = _count_window(
                rule["preceding"], rule["group_by"], key, end,
                rule["window_seconds"],
            )
            if count >= rule["threshold"]:
                _fire(
                    rule, event,
                    f"{rule['name']}: success from {key} after {count} "
                    f"preceding failures within {rule['window_seconds']}s "
                    f"(threshold {rule['threshold']})",
                )
                fired.append(rule["id"])
        elif rtype == "blocklist":
            for field in ("src_ip", "dst_ip"):
                ip = event.get(field)
                if ip and not _is_loopback(ip) and is_blocklisted(ip):
                    _fire(
                        rule, event,
                        f"{rule['name']}: {field} {ip} is on the "
                        f"blocklist (feed: {rule.get('feed', 'ipsum')}) "
                        f"[blocklisted:{rule.get('feed', 'ipsum')}]",
                    )
                    fired.append(rule["id"])
                    break
    return fired
