"""
database.py — SQLite layer for PLEXUS.
All queries use parameterised statements to prevent SQL injection.
"""

import sqlite3
import datetime
import os
import numpy as np
from pathlib import Path

# Overridable via PLEXUS_DB_PATH so the docker image can persist the
# database on a mounted volume (compose sets /data/network_traffic.db).
DB_PATH = Path(os.environ.get("PLEXUS_DB_PATH", Path(__file__).parent.parent / "network_traffic.db"))


# Alert severity for graph dot coloring (single source of truth).
#   critical -> red dot   (active attack: flood, ML-confirmed anomaly)
#   normal   -> yellow dot (reconnaissance: port scan)
# Unknown future alert types default to "normal".
ALERT_SEVERITY = {
    "Flooding":        "critical",
    "ML NIDS Anomaly": "critical",
    "Port Scanning":   "normal",
}

# v3.2.0 Block 2: OCSF severity_id (0-5) per alert type, consistent with
# the events table. Derived from ALERT_SEVERITY: critical -> 4, normal -> 2.
ALERT_SEVERITY_ID = {
    "Flooding":        4,
    "ML NIDS Anomaly": 4,
    "Port Scanning":   2,
    "SSH Brute Force": 3,
}
DEFAULT_ALERT_SEVERITY_ID = 2

# v3.2.0 Block 2: MITRE ATT&CK mapping applied at alert creation.
# (tactic, technique_id, technique_name). Block 7 builds the counts
# view on top of these columns; unmapped types stay NULL.
ALERT_MITRE = {
    "Port Scanning": ("reconnaissance", "T1046", "Network Service Discovery"),
    "Flooding":      ("impact",         "T1498", "Network Denial of Service"),
    "SSH Brute Force": ("credential-access", "T1110", "Brute Force"),
}

# Alert lifecycle (Block 2). Terminal states map to the empty set.
ALERT_STATUSES = ("open", "acknowledged", "resolved", "false_positive")
ALERT_TRANSITIONS = {
    "open":          {"acknowledged", "resolved", "false_positive"},
    "acknowledged":  {"open", "resolved", "false_positive"},
    "resolved":      set(),
    "false_positive": set(),
}


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_connection() as conn:
        c = conn.cursor()
        c.execute("""
            CREATE TABLE IF NOT EXISTS packets (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp  TEXT    NOT NULL,
                src_ip     TEXT    NOT NULL,
                dst_ip     TEXT    NOT NULL DEFAULT '',
                src_port   INTEGER NOT NULL DEFAULT 0,
                dst_port   INTEGER NOT NULL DEFAULT 0,
                length     INTEGER NOT NULL DEFAULT 0,
                protocol   TEXT    NOT NULL DEFAULT 'IP',
                flags      TEXT    NOT NULL DEFAULT '',
                ttl        INTEGER NOT NULL DEFAULT 0,
                checksum   INTEGER NOT NULL DEFAULT 0,
                payload    TEXT    NOT NULL DEFAULT '',
                session_id TEXT    NOT NULL
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT    NOT NULL,
                src_ip      TEXT    NOT NULL,
                alert_type  TEXT    NOT NULL,
                description TEXT    NOT NULL,
                session_id  TEXT    NOT NULL
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                username     TEXT    NOT NULL UNIQUE,
                password_hash TEXT   NOT NULL,
                created_at   TEXT    NOT NULL DEFAULT (datetime('now')),
                last_login   TEXT
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS app_logs (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp  TEXT    NOT NULL DEFAULT (datetime('now')),
                source     TEXT    NOT NULL,
                level      TEXT    NOT NULL DEFAULT 'INFO',
                category   TEXT    NOT NULL DEFAULT 'general',
                message    TEXT    NOT NULL,
                detail     TEXT    NOT NULL DEFAULT '',
                session_id TEXT    NOT NULL DEFAULT '',
                username   TEXT    NOT NULL DEFAULT ''
            )
        """)
        c.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                username   TEXT NOT NULL,
                expires_at REAL NOT NULL
            )
        """)
        # Session absolute-cap clock (2026-12-02): created_at is written
        # once at login and never slides. Rows predating the column get
        # the migration moment as their start — a one-time grace.
        _sess_cols = {r[1] for r in c.execute("PRAGMA table_info(sessions)")}
        if "created_at" not in _sess_cols:
            c.execute("ALTER TABLE sessions ADD COLUMN created_at REAL")
            c.execute(
                "UPDATE sessions SET created_at = ? WHERE created_at IS NULL",
                (datetime.datetime.now(datetime.timezone.utc).timestamp(),),
            )
        # Indexes for common query patterns
        c.execute("CREATE INDEX IF NOT EXISTS idx_packets_session ON packets(session_id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_logs_source    ON app_logs(source)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_logs_level     ON app_logs(level)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_logs_ts        ON app_logs(timestamp)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_alerts_session  ON alerts(session_id)")
        # Block 5: pivot/search indexes (packets had only the session index)
        c.execute("CREATE INDEX IF NOT EXISTS idx_packets_ts    ON packets(timestamp)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_packets_src   ON packets(src_ip)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_packets_dst   ON packets(dst_ip)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_alerts_ts     ON alerts(timestamp)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_alerts_src    ON alerts(src_ip)")
        # --- v3.2.0: events table (SIEM common schema; benchmarked against
        # ECS / OCSF / Wazuh / Splunk CIM — see docs/schema-benchmark-professional-siem.md)
        c.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id             INTEGER PRIMARY KEY AUTOINCREMENT,
                event_uid      TEXT    NOT NULL UNIQUE,
                timestamp      TEXT    NOT NULL,
                ingested_at    TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                schema_version TEXT    NOT NULL DEFAULT '1.0',
                event_category TEXT    NOT NULL CHECK (event_category IN
                    ('authentication','iam','system','host','network','process','file','configuration','application')),
                event_action   TEXT    NOT NULL,
                event_type     TEXT    CHECK (event_type IN
                    ('access','admin','change','connection','creation','deletion','denied','end','error','info','start','user')),
                outcome        TEXT    CHECK (outcome IN ('success','failure','unknown')),
                severity_id    INTEGER NOT NULL DEFAULT 1 CHECK (severity_id BETWEEN 0 AND 5),
                source_type    TEXT    NOT NULL,
                app            TEXT,
                user_name      TEXT,
                src_user_name  TEXT,
                user_id        INTEGER REFERENCES users(id),
                src_ip         TEXT,
                src_port       INTEGER CHECK (src_port BETWEEN 0 AND 65535),
                dst_ip         TEXT,
                dst_port       INTEGER CHECK (dst_port BETWEEN 0 AND 65535),
                host_name      TEXT,
                session_id     TEXT,
                message        TEXT,
                raw            TEXT,
                raw_hash       TEXT,
                detail         TEXT
            )
        """)
        c.execute("CREATE INDEX IF NOT EXISTS idx_events_ts       ON events(timestamp)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_events_cat_act  ON events(event_category, event_action, timestamp)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_events_src_ip   ON events(src_ip, timestamp)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_events_user     ON events(user_name, timestamp)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity_id, timestamp)")
        # --- v3.2.0: alerts lifecycle + rule identity + pivot columns (additive, idempotent)
        _alert_cols = {row[1] for row in c.execute("PRAGMA table_info(alerts)")}
        for _name, _ddl in (
            ("ingested_at",         "ingested_at TEXT"),
            ("severity_id",         "severity_id INTEGER CHECK (severity_id BETWEEN 0 AND 5)"),
            ("rule_id",             "rule_id TEXT"),
            ("rule_name",           "rule_name TEXT"),
            ("rule_groups",         "rule_groups TEXT"),
            ("dst_ip",              "dst_ip TEXT"),
            ("dst_port",            "dst_port INTEGER"),
            ("user_name",           "user_name TEXT"),
            ("host_name",           "host_name TEXT"),
            ("event_id",            "event_id INTEGER REFERENCES events(id)"),
            ("event_count",         "event_count INTEGER NOT NULL DEFAULT 1"),
            ("first_seen",          "first_seen TEXT"),
            ("last_seen",           "last_seen TEXT"),
            ("mitre_tactic",        "mitre_tactic TEXT"),
            ("mitre_technique_id",  "mitre_technique_id TEXT CHECK (mitre_technique_id IS NULL OR mitre_technique_id GLOB 'T[0-9][0-9][0-9][0-9]*')"),
            ("mitre_technique_name","mitre_technique_name TEXT"),
            ("status",              "status TEXT NOT NULL DEFAULT 'open'"),
            ("notes",               "notes TEXT NOT NULL DEFAULT ''"),
            ("resolved_at",         "resolved_at TEXT"),
            ("acknowledged_by",     "acknowledged_by TEXT"),
            ("resolved_by",         "resolved_by TEXT"),
        ):
            if _name not in _alert_cols:
                c.execute(f"ALTER TABLE alerts ADD COLUMN {_ddl}")
        conn.commit()


def log_packet(data: tuple) -> None:
    """data = (timestamp, src_ip, dst_ip, src_port, dst_port, length, protocol, flags, ttl, checksum, payload, session_id)"""
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO packets (timestamp, src_ip, dst_ip, src_port, dst_port, length, protocol, flags, ttl, checksum, payload, session_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            data,
        )
        conn.commit()


def _utc_now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def log_alert(data: tuple, *, rule_id: str | None = None,
              rule_name: str | None = None,
              severity_id: int | None = None,
              mitre: tuple | None = None,
              event_id: int | None = None) -> None:
    """data = (timestamp, src_ip, alert_type, description, session_id)

    v3.2.0 Block 2: occurrence counting. A repeat fire with the same
    (session_id, alert_type, src_ip) while the existing alert is open or
    acknowledged increments event_count and advances last_seen instead
    of inserting a duplicate row. A fire after the alert reached a
    terminal state opens a fresh alert. New alerts are created with
    status 'open', an OCSF severity_id and MITRE tags from the maps
    above, and first_seen == last_seen == the fire timestamp.
    """
    timestamp, src_ip, alert_type, description, session_id = data
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT id FROM alerts WHERE session_id = ? AND alert_type = ? "
            "AND src_ip = ? AND status IN ('open', 'acknowledged') "
            "ORDER BY id DESC LIMIT 1",
            (session_id, alert_type, src_ip),
        ).fetchone()
        if existing is not None:
            conn.execute(
                "UPDATE alerts SET event_count = event_count + 1, "
                "last_seen = ? WHERE id = ?",
                (timestamp, existing["id"]),
            )
        else:
            if mitre is None:
                mitre = ALERT_MITRE.get(alert_type, (None, None, None))
            conn.execute(
                "INSERT INTO alerts (timestamp, src_ip, alert_type, description, session_id, "
                "ingested_at, severity_id, first_seen, last_seen, "
                "mitre_tactic, mitre_technique_id, mitre_technique_name, "
                "rule_id, rule_name, event_id) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (timestamp, src_ip, alert_type, description, session_id,
                 _utc_now_iso(),
                 severity_id if severity_id is not None else
                 ALERT_SEVERITY_ID.get(alert_type, DEFAULT_ALERT_SEVERITY_ID),
                 timestamp, timestamp, mitre[0], mitre[1], mitre[2],
                 rule_id, rule_name, event_id),
            )
        conn.commit()


_EVENT_COLUMNS = (
    "event_uid", "timestamp", "ingested_at", "schema_version",
    "event_category", "event_action", "event_type", "outcome", "severity_id",
    "source_type", "app", "user_name", "src_user_name", "user_id",
    "src_ip", "src_port", "dst_ip", "dst_port", "host_name",
    "session_id", "message", "raw", "raw_hash", "detail",
)


def log_event(data: dict) -> int:
    """Insert one normalized event into the events table; returns the row id.

    Required keys: timestamp (ISO-8601 UTC), event_category, event_action,
    source_type. event_uid / ingested_at / schema_version / severity_id are
    filled with writer-side defaults when absent (schema discipline: UUID4
    identity, UTC ingest time, OCSF severity 0-5)."""
    import uuid
    from datetime import datetime, timezone

    row = {col: data.get(col) for col in _EVENT_COLUMNS}
    if not row["event_uid"]:
        row["event_uid"] = str(uuid.uuid4())
    if not row["ingested_at"]:
        row["ingested_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    if not row["schema_version"]:
        row["schema_version"] = "1.0"
    if row["severity_id"] is None:
        row["severity_id"] = 1
    cols = ", ".join(_EVENT_COLUMNS)
    marks = ", ".join("?" for _ in _EVENT_COLUMNS)
    with get_connection() as conn:
        cur = conn.execute(
            f"INSERT INTO events ({cols}) VALUES ({marks})",
            tuple(row[col] for col in _EVENT_COLUMNS),
        )
        conn.commit()
        return cur.lastrowid


_AUTH_EVENT_TYPES = {
    ("login", "success"): "access",
    ("login", "failure"): "denied",
    ("logout", "success"): "end",
    ("setup", "success"): "creation",
    ("setup", "failure"): "error",
}


def log_auth_event(action: str, outcome: str, username: str,
                   src_ip: str | None, message: str) -> int:
    """Write one PLEXUS auth outcome into the events table.

    v3.2.0 Block 3: mirrors the applog auth records into the
    normalized schema so the rule engine (Block 4) and event
    search (Block 5) can work on them. event_type uses the
    schema's CHECK vocabulary, mapped from (action, outcome).
    Severity: 1 for success, 2 for failure. Returns the row id.
    """
    return log_event({
        "timestamp": _utc_now_iso(),
        "event_category": "authentication",
        "event_action": action,
        "event_type": _AUTH_EVENT_TYPES.get((action, outcome), "info"),
        "outcome": outcome,
        "severity_id": 1 if outcome == "success" else 2,
        "source_type": "app",
        "app": "plexus",
        "user_name": username,
        "src_ip": src_ip,
        "message": message,
        "raw": message,
    })


def get_event(event_id: int) -> dict | None:
    """Fetch one stored event by row id (Block 4: rule triggers)."""
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM events WHERE id = ?",
                           (event_id,)).fetchone()
    return dict(row) if row is not None else None


# ---------------------------------------------------------------------------
# Block 5 — event search + unified timeline
# ---------------------------------------------------------------------------

def search_events(
    event_category: str | None = None,
    event_action: str | None = None,
    event_type: str | None = None,
    outcome: str | None = None,
    user_name: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    severity_id: int | None = None,
    text: str | None = None,
    from_ts: str | None = None,
    to_ts: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> tuple[list[dict], int]:
    """Filterable event search — all params AND-ed, None ignored.

    Mirrors search_packets(). IP / user / text filters are LIKE
    substring matches; category / action / type / outcome / severity
    are exact. from_ts / to_ts bound `timestamp` inclusively (events
    timestamps are UTC ISO, so string comparison is chronological).
    Returns (page, total) so the UI can say "N of M", never silently
    truncating. All values parameterised.
    """
    clauses: list[str] = []
    params: list = []
    if event_category:
        clauses.append("event_category = ?"); params.append(event_category)
    if event_action:
        clauses.append("event_action = ?"); params.append(event_action)
    if event_type:
        clauses.append("event_type = ?"); params.append(event_type)
    if outcome:
        clauses.append("outcome = ?"); params.append(outcome)
    if user_name:
        clauses.append("user_name LIKE ?"); params.append(f"%{user_name}%")
    if src_ip:
        clauses.append("src_ip LIKE ?"); params.append(f"%{src_ip}%")
    if dst_ip:
        clauses.append("dst_ip LIKE ?"); params.append(f"%{dst_ip}%")
    if severity_id is not None:
        clauses.append("severity_id = ?"); params.append(severity_id)
    if text:
        clauses.append("(message LIKE ? OR raw LIKE ?)")
        params.extend([f"%{text}%", f"%{text}%"])
    if from_ts:
        clauses.append("timestamp >= ?"); params.append(from_ts)
    if to_ts:
        clauses.append("timestamp <= ?"); params.append(to_ts)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with get_connection() as conn:
        total = conn.execute(
            f"SELECT COUNT(*) FROM events{where}", params
        ).fetchone()[0]
        rows = conn.execute(
            f"SELECT * FROM events{where} "
            "ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
    return [dict(r) for r in rows], total


def _ts_to_epoch(ts: str, *, utc: bool) -> float:
    """Parse a stored timestamp to epoch seconds.

    Events are UTC ISO ("2026-12-02T11:35:00.000Z"); packets and
    alerts are local time "%Y-%m-%d %H:%M:%S" written via
    time.localtime(), so they are parsed back as local time. The two
    formats must never be compared as strings — the timeline merges
    on epoch instead.
    """
    import time as _time
    from datetime import datetime as _dt
    if not ts:
        return 0.0
    try:
        if utc:
            return _dt.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
        return _time.mktime(_time.strptime(ts, "%Y-%m-%d %H:%M:%S"))
    except (ValueError, OverflowError):
        return 0.0


def get_timeline(ip: str | None = None, user: str | None = None,
                 limit: int = 200, from_epoch: float | None = None,
                 to_epoch: float | None = None) -> list[dict]:
    """Unified timeline for one pivot (an IP or a user).

    Merges packets, alerts and events into one list ordered by true
    time (epoch-normalised — see _ts_to_epoch), each row tagged with
    a `kind` discriminator. Pivot matching is EXACT (an investigation
    pivot is an entity, not a substring). For a user pivot, alerts
    join through their linked event (alerts.event_id).
    from_epoch / to_epoch optionally bound the merged rows on the
    same epoch axis (server-side preset windows).
    """
    items: list[dict] = []
    fetch = max(limit, 1)
    with get_connection() as conn:
        if ip:
            for r in conn.execute(
                "SELECT * FROM packets WHERE src_ip = ? OR dst_ip = ? "
                "ORDER BY id DESC LIMIT ?", (ip, ip, fetch),
            ).fetchall():
                d = dict(r)
                items.append({
                    "kind": "packet",
                    "ts_epoch": _ts_to_epoch(d.get("timestamp", ""), utc=False),
                    "timestamp": d.get("timestamp"),
                    "summary": (f"{d.get('protocol')} {d.get('src_ip')}:{d.get('src_port')} "
                                f"-> {d.get('dst_ip')}:{d.get('dst_port')}"),
                    "data": d,
                })
            for r in conn.execute(
                f"SELECT {_ALERT_SELECT} FROM alerts WHERE src_ip = ? "
                "ORDER BY id DESC LIMIT ?", (ip, fetch),
            ).fetchall():
                d = dict(r)
                items.append({
                    "kind": "alert",
                    "ts_epoch": _ts_to_epoch(d.get("timestamp", ""), utc=False),
                    "timestamp": d.get("timestamp"),
                    "summary": d.get("rule_id") or d.get("alert_type") or "alert",
                    "data": d,
                })
            for r in conn.execute(
                f"SELECT * FROM events "
                "WHERE src_ip = ? OR dst_ip = ? ORDER BY id DESC LIMIT ?",
                (ip, ip, fetch),
            ).fetchall():
                d = dict(r)
                items.append({
                    "kind": "event",
                    "ts_epoch": _ts_to_epoch(d.get("timestamp", ""), utc=True),
                    "timestamp": d.get("timestamp"),
                    "summary": d.get("message") or d.get("event_action") or "event",
                    "data": d,
                })
        if user:
            for r in conn.execute(
                f"SELECT * FROM events WHERE user_name = ? "
                "ORDER BY id DESC LIMIT ?", (user, fetch),
            ).fetchall():
                d = dict(r)
                items.append({
                    "kind": "event",
                    "ts_epoch": _ts_to_epoch(d.get("timestamp", ""), utc=True),
                    "timestamp": d.get("timestamp"),
                    "summary": d.get("message") or d.get("event_action") or "event",
                    "data": d,
                })
            for r in conn.execute(
                "SELECT a.* FROM alerts a "
                "JOIN events e ON a.event_id = e.id WHERE e.user_name = ? "
                "ORDER BY a.id DESC LIMIT ?", (user, fetch),
            ).fetchall():
                d = dict(r)
                items.append({
                    "kind": "alert",
                    "ts_epoch": _ts_to_epoch(d.get("timestamp", ""), utc=False),
                    "timestamp": d.get("timestamp"),
                    "summary": d.get("rule_id") or d.get("alert_type") or "alert",
                    "data": d,
                })
    if from_epoch is not None:
        items = [i for i in items if i["ts_epoch"] >= from_epoch]
    if to_epoch is not None:
        items = [i for i in items if i["ts_epoch"] <= to_epoch]
    items.sort(key=lambda x: x["ts_epoch"], reverse=True)
    return items[:limit]



def get_sessions() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute("""
            SELECT session_id,
                   MIN(timestamp) AS started_at,
                   COUNT(*)       AS packet_count
            FROM packets
            GROUP BY session_id
            ORDER BY started_at DESC
        """).fetchall()
    return [dict(r) for r in rows]


def get_packets(session_id: str, limit: int = 500, offset: int = 0) -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id, timestamp, src_ip, dst_ip, src_port, dst_port, length, protocol, flags, ttl, checksum, payload "
            "FROM packets WHERE session_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
            (session_id, limit, offset),
        ).fetchall()
    return [dict(r) for r in rows]


def search_packets(
    session_id: str,
    protocol: str | None = None,
    src_ip: str | None = None,
    dst_ip: str | None = None,
    src_port: int | None = None,
    dst_port: int | None = None,
    flags: str | None = None,
    limit: int = 500,
) -> list[dict]:
    """
    Multi-field search — all params are AND-ed together.
    Empty/None params are ignored (Wireshark-style behavior).
    """
    clauses = ["session_id = ?"]
    params  = [session_id]

    if protocol:
        clauses.append("LOWER(protocol) = LOWER(?)")
        params.append(protocol)
    if src_ip:
        clauses.append("src_ip LIKE ?")
        params.append(f"%{src_ip}%")
    if dst_ip:
        clauses.append("dst_ip LIKE ?")
        params.append(f"%{dst_ip}%")
    if src_port is not None:
        clauses.append("src_port = ?")
        params.append(src_port)
    if dst_port is not None:
        clauses.append("dst_port = ?")
        params.append(dst_port)
    if flags:
        clauses.append("flags LIKE ?")
        params.append(f"%{flags}%")

    sql = (
        "SELECT id, timestamp, src_ip, dst_ip, src_port, dst_port, length, protocol, flags, ttl, checksum, payload "
        "FROM packets WHERE " + " AND ".join(clauses) + " ORDER BY id DESC LIMIT ?"
    )
    params.append(limit)

    with get_connection() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


_ALERT_SELECT = (
    "id, timestamp, ingested_at, src_ip, dst_ip, dst_port, alert_type, "
    "description, session_id, severity_id, rule_id, rule_name, event_count, "
    "first_seen, last_seen, mitre_tactic, mitre_technique_id, "
    "mitre_technique_name, status, notes, resolved_at, acknowledged_by, "
    "resolved_by, user_name, host_name"
)


def get_alerts(session_id: str, limit: int = 200, offset: int = 0) -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            f"SELECT {_ALERT_SELECT} "
            "FROM alerts WHERE session_id = ? ORDER BY id DESC LIMIT ? OFFSET ?",
            (session_id, limit, offset),
        ).fetchall()
    return [dict(r) for r in rows]


def get_alert(alert_id: int) -> dict | None:
    with get_connection() as conn:
        row = conn.execute(
            f"SELECT {_ALERT_SELECT} FROM alerts WHERE id = ?",
            (alert_id,),
        ).fetchone()
    return dict(row) if row is not None else None


def list_alerts(status: str | None = None, severity_id: int | None = None,
                alert_type: str | None = None, src_ip: str | None = None,
                limit: int = 200, offset: int = 0) -> list[dict]:
    """Cross-session alert list for the Alerts page (Block 2).

    Ordered by most recent activity: last_seen, falling back to the
    creation timestamp for pre-Block-2 rows.
    """
    clauses, params = [], []
    if status is not None:
        clauses.append("status = ?")
        params.append(status)
    if severity_id is not None:
        clauses.append("severity_id = ?")
        params.append(severity_id)
    if alert_type is not None:
        clauses.append("alert_type = ?")
        params.append(alert_type)
    if src_ip is not None:
        clauses.append("src_ip = ?")
        params.append(src_ip)
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (f"SELECT {_ALERT_SELECT} FROM alerts{where} "
           "ORDER BY COALESCE(last_seen, timestamp) DESC, id DESC "
           "LIMIT ? OFFSET ?")
    params.extend([limit, offset])
    with get_connection() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def update_alert(alert_id: int, *, status: str | None = None,
                 severity_id: int | None = None, notes: str | None = None,
                 actor: str | None = None) -> dict:
    """Apply a lifecycle update to one alert (Block 2).

    Only the fields passed are changed. Status changes are validated
    against ALERT_TRANSITIONS; severity must be an OCSF id 0-5.
    Raises ValueError with a client-safe message on any invalid input
    or a missing alert; the API layer maps that to 400/404.
    """
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM alerts WHERE id = ?", (alert_id,)
        ).fetchone()
        if row is None:
            raise ValueError("alert not found")
        sets, params = [], []
        if status is not None:
            if status not in ALERT_STATUSES:
                raise ValueError(f"unknown alert status: {status}")
            current = row["status"]
            if status != current:
                if status not in ALERT_TRANSITIONS.get(current, set()):
                    raise ValueError(
                        f"invalid status transition: {current} -> {status}")
                sets.append("status = ?")
                params.append(status)
                if status == "acknowledged":
                    sets.append("acknowledged_by = ?")
                    params.append(actor)
                elif status in ("resolved", "false_positive"):
                    sets.append("resolved_by = ?")
                    params.append(actor)
                    sets.append("resolved_at = ?")
                    params.append(_utc_now_iso())
                elif status == "open":
                    sets.append("resolved_at = NULL")
                    sets.append("resolved_by = NULL")
        if severity_id is not None:
            if not isinstance(severity_id, int) or not 0 <= severity_id <= 5:
                raise ValueError("severity_id must be an integer between 0 and 5")
            sets.append("severity_id = ?")
            params.append(severity_id)
        if notes is not None:
            sets.append("notes = ?")
            params.append(notes)
        if sets:
            params.append(alert_id)
            conn.execute(
                f"UPDATE alerts SET {', '.join(sets)} WHERE id = ?", params)
            conn.commit()
    return get_alert(alert_id)


def get_port_usage(session_id: str) -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT dst_port, protocol, COUNT(*) AS count "
            "FROM packets WHERE session_id = ? "
            "GROUP BY dst_port, protocol ORDER BY count DESC LIMIT 50",
            (session_id,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_top_talkers(session_id: str, limit: int = 10) -> list[dict]:
    """Return top source IPs by packet count and total bytes."""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT src_ip, COUNT(*) AS packet_count, SUM(length) AS total_bytes "
            "FROM packets WHERE session_id = ? "
            "GROUP BY src_ip ORDER BY packet_count DESC LIMIT ?",
            (session_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def get_graph_data(session_id: str) -> dict:
    with get_connection() as conn:
        pkt_rows = conn.execute(
            "SELECT timestamp FROM packets WHERE session_id = ? ORDER BY timestamp",
            (session_id,),
        ).fetchall()
        alert_rows = conn.execute(
            "SELECT timestamp, alert_type FROM alerts WHERE session_id = ? ORDER BY timestamp",
            (session_id,),
        ).fetchall()

    def to_epoch(ts: str) -> float | None:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.datetime.strptime(ts, fmt).timestamp()
            except ValueError:
                continue
        return None

    pkt_times   = [t for t in (to_epoch(r["timestamp"]) for r in pkt_rows)   if t is not None]
    alert_times = []
    alert_sevs  = []
    for r in alert_rows:
        t = to_epoch(r["timestamp"])
        if t is not None:
            alert_times.append(t)
            alert_sevs.append(ALERT_SEVERITY.get(r["alert_type"], "normal"))

    if not pkt_times and not alert_times:
        return {"labels": [], "packets": [], "alerts": [], "alert_severity": []}

    all_times = pkt_times + alert_times
    min_ts, max_ts = min(all_times), max(all_times)
    duration = max_ts - min_ts
    buckets = 1 if duration == 0 else min(60, max(5, int(duration) + 1))
    edges = np.linspace(min_ts, max_ts + 1, buckets + 1)

    pkt_counts   = np.histogram(pkt_times,   bins=edges)[0] if pkt_times   else np.zeros(buckets, dtype=int)
    alert_counts = np.histogram(alert_times, bins=edges)[0] if alert_times else np.zeros(buckets, dtype=int)

    labels = [
        datetime.datetime.fromtimestamp(edges[i]).strftime("%H:%M:%S")
        for i in range(buckets)
    ]

    # Per-bucket severity for dot coloring: critical wins over normal,
    # None where the bucket has no alerts.
    sev_per_bucket = [None] * buckets
    if alert_times:
        bucket_idx = np.clip(np.digitize(alert_times, edges) - 1, 0, buckets - 1)
        for i, s in zip(bucket_idx, alert_sevs):
            i = int(i)
            if s == "critical":
                sev_per_bucket[i] = "critical"
            elif sev_per_bucket[i] is None:
                sev_per_bucket[i] = "normal"

    return {
        "labels":  labels,
        "packets": pkt_counts.tolist(),
        "alerts":  alert_counts.tolist(),
        "alert_severity": sev_per_bucket,
    }


def get_session_summary(session_id: str) -> dict:
    with get_connection() as conn:
        pkt_count = conn.execute(
            "SELECT COUNT(*) FROM packets WHERE session_id = ?", (session_id,)
        ).fetchone()[0]
        alert_count = conn.execute(
            "SELECT COUNT(*) FROM alerts WHERE session_id = ?", (session_id,)
        ).fetchone()[0]
        started = conn.execute(
            "SELECT MIN(timestamp) FROM packets WHERE session_id = ?", (session_id,)
        ).fetchone()[0]
    return {
        "session_id":   session_id,
        "packet_count": pkt_count,
        "alert_count":  alert_count,
        "started_at":   started,
    }


# ── Session management (persistent, multi-worker safe) ────────────────── #

def create_session_row(token_hash: str, username: str, expires_at: float,
                       created_at: float | None = None) -> None:
    with get_connection() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO sessions (token_hash, username, expires_at, created_at) "
            "VALUES (?, ?, ?, ?)",
            (token_hash, username, expires_at, created_at),
        )
        conn.commit()


def get_session_row(token_hash: str) -> dict | None:
    with get_connection() as conn:
        row = conn.execute(
            "SELECT username, expires_at, created_at FROM sessions WHERE token_hash = ?",
            (token_hash,),
        ).fetchone()
    return dict(row) if row else None


def touch_session(token_hash: str, expires_at: float) -> None:
    with get_connection() as conn:
        conn.execute(
            "UPDATE sessions SET expires_at = ? WHERE token_hash = ?",
            (expires_at, token_hash),
        )
        conn.commit()


def delete_session_row(token_hash: str) -> None:
    with get_connection() as conn:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        conn.commit()


def purge_expired_sessions(now: float) -> None:
    with get_connection() as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at < ?", (now,))
        conn.commit()


# ── User management ───────────────────────────────────────────────────── #

def create_user(username: str, password_hash: str) -> bool:
    """
    Insert a new user. Returns True on success, False if username already exists.
    password_hash must be a bcrypt hash — never store plaintext.
    """
    try:
        with get_connection() as conn:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash),
            )
            conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False


def create_first_user(username: str, password_hash: str) -> tuple[bool, str]:
    """
    Atomically create the very first user. The user_count check and the
    INSERT run inside one IMMEDIATE transaction, so two concurrent
    /api/auth/setup requests cannot both succeed.
    Returns (ok, message).
    """
    conn = get_connection()
    try:
        conn.isolation_level = None  # autocommit; we manage BEGIN/COMMIT ourselves
        conn.execute("BEGIN IMMEDIATE")
        count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if count > 0:
            conn.execute("ROLLBACK")
            return False, "Setup already complete"
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash) VALUES (?, ?)",
                (username, password_hash),
            )
        except sqlite3.IntegrityError:
            conn.execute("ROLLBACK")
            return False, "Username already taken"
        conn.execute("COMMIT")
        return True, "Account created"
    finally:
        conn.close()


def get_user(username: str) -> dict | None:
    """Return the user row or None if not found."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, created_at, last_login "
            "FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    return dict(row) if row else None


def update_last_login(username: str) -> None:
    with get_connection() as conn:
        conn.execute(
            "UPDATE users SET last_login = datetime('now') WHERE username = ?",
            (username,),
        )
        conn.commit()


def list_users() -> list[dict]:
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id, username, created_at, last_login FROM users ORDER BY id"
        ).fetchall()
    return [dict(r) for r in rows]


def user_count() -> int:
    with get_connection() as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


# ── App log functions ─────────────────────────────────────────────────── #

def write_log(
    source: str,
    level: str,
    category: str,
    message: str,
    detail: str = "",
    session_id: str = "",
    username: str = "",
) -> None:
    """
    Persist a log entry to app_logs.
    source   : 'backend' | 'frontend'
    level    : 'INFO' | 'WARNING' | 'ERROR' | 'DEBUG'
    category : 'auth' | 'capture' | 'sniffer' | 'api' | 'ui' | 'general'
    """
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO app_logs (source, level, category, message, detail, session_id, username) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (source, level.upper(), category, message, detail, session_id, username),
        )
        conn.commit()


def get_logs(
    source: str | None = None,
    level: str | None = None,
    category: str | None = None,
    session_id: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> list[dict]:
    clauses = []
    params: list = []

    if source:
        clauses.append("source = ?")
        params.append(source.lower())
    if level:
        clauses.append("UPPER(level) = UPPER(?)")
        params.append(level)
    if category:
        clauses.append("category = ?")
        params.append(category.lower())
    if session_id:
        clauses.append("session_id = ?")
        params.append(session_id)

    where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    sql = (
        f"SELECT id, timestamp, source, level, category, message, detail, session_id, username "
        f"FROM app_logs {where} ORDER BY id DESC LIMIT ? OFFSET ?"
    )
    params += [limit, offset]

    with get_connection() as conn:
        rows = conn.execute(sql, params).fetchall()
    return [dict(r) for r in rows]


def get_log_stats() -> dict:
    """Return counts grouped by source and level for the summary cards."""
    with get_connection() as conn:
        by_source = conn.execute(
            "SELECT source, COUNT(*) AS cnt FROM app_logs GROUP BY source"
        ).fetchall()
        by_level = conn.execute(
            "SELECT level, COUNT(*) AS cnt FROM app_logs GROUP BY level"
        ).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM app_logs").fetchone()[0]
    return {
        "total": total,
        "by_source": {r["source"]: r["cnt"] for r in by_source},
        "by_level":  {r["level"]:  r["cnt"] for r in by_level},
    }
