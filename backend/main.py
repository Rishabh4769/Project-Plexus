"""
main.py — FastAPI application entry point for PLEXUS.

Security:
  - CORS locked to the dev origins by default (extend via PLEXUS_CORS_ORIGINS)
  - All protected routes require X-Auth-Token header (server-side sessions)
  - BPF filter / iface whitelist-validated in sniffer / interfaces modules
  - All DB queries parameterised (see database.py)
  - Pydantic bounds on every numeric field
"""

import asyncio
import json
import re
import time
from contextlib import asynccontextmanager
from queue import Empty, Queue
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect, File, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
from pydantic import BaseModel, Field, field_validator

from scapy.all import PcapReader, IP  # type: ignore
from ml.features.flow_aggregator import FlowAggregator
from ml.inference.model_loader import NIDSModelLoader
import tempfile
import os
from backend.notifications import notify


from backend.auth import login, refresh_session, register_first_user, revoke_token, validate_token
from backend.ratelimit import is_rate_limited, record_failed_attempt, reset_attempts
from backend.database import (
    get_alert,
    get_alerts,
    get_event,
    get_graph_data,
    get_logs,
    get_log_stats,
    get_packets,
    get_port_usage,
    get_session_summary,
    get_sessions,
    get_top_talkers,
    init_db,
    log_alert,
    get_timeline,
    log_auth_event,
    log_packet,
    list_alerts,
    search_events,
    search_packets,
    update_alert,
    user_count,
    write_log,
)
from backend.rules import evaluate_event
from backend import threatintel
from backend.interfaces import get_interfaces, is_valid_interface
from backend.logger import log as applog
from backend.report import generate_pdf
from backend.sniffer import VALID_BPF_FILTERS, PacketSniffer

# ── Lifespan ──────────────────────────────────────────────────────────── #

@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    task = asyncio.create_task(_queue_broadcaster())
    yield
    task.cancel()
    if state.sniffer and state.capturing:
        state.sniffer.stop()


# ── App ───────────────────────────────────────────────────────────────── #

def get_cors_origins() -> list[str]:
    """Trusted frontend origins for CORS and the WS stream handshake.

    Overridable via PLEXUS_CORS_ORIGINS (comma-separated), e.g. behind the
    docker nginx proxy: PLEXUS_CORS_ORIGINS=http://localhost:8080.
    """
    raw = os.environ.get(
        "PLEXUS_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173"
    )
    return [o.strip() for o in raw.split(",") if o.strip()]


app = FastAPI(
    title="PLEXUS API",
    version="3.1.0",
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url=None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=get_cors_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type", "X-Auth-Token"],
)

# ── Upload limits ───────────────────────────────────────────────────────── #
MAX_PCAP_BYTES = 100 * 1024 * 1024  # 100 MB — streamed to disk in chunks

# ── Application state ─────────────────────────────────────────────────── #

class _AppState:
    sniffer:      Optional[PacketSniffer] = None
    packet_queue: Queue       = Queue()
    alert_queue:  Queue       = Queue()
    session_id:   str         = ""
    iface:        str         = ""
    capturing:    bool        = False
    packet_total: int         = 0
    alert_total:  int         = 0
    ws_clients:   set[WebSocket] = set()

state = _AppState()

# ── Auth dependency ───────────────────────────────────────────────────── #

def require_auth(x_token: str = Header(..., alias="X-Auth-Token")) -> str:
    username = validate_token(x_token)
    if username is None:
        raise HTTPException(status_code=401, detail="Invalid or expired session token")
    return username

# ── Pydantic schemas ──────────────────────────────────────────────────── #

class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)

class SetupRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=8, max_length=128)

class CaptureStartRequest(BaseModel):
    filter:            Optional[str] = Field(None)
    iface:             Optional[str] = Field(None)
    time_window:       int = Field(10,  ge=1, le=3600)
    max_ports_scanned: int = Field(5,   ge=1, le=65535)
    max_packets_flood: int = Field(1500, ge=1, le=1_000_000)

    @field_validator("filter")
    @classmethod
    def _chk_filter(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        c = v.strip().lower()
        if c not in VALID_BPF_FILTERS:
            raise ValueError(f"filter must be one of {sorted(VALID_BPF_FILTERS)}")
        return c

    @field_validator("iface")
    @classmethod
    def _chk_iface(cls, v: Optional[str]) -> Optional[str]:
        if not v or not v.strip():
            return None
        name = v.strip()
        if not is_valid_interface(name):
            raise ValueError(f"Interface '{name}' not found on this system")
        return name

class SettingsUpdateRequest(BaseModel):
    filter:            Optional[str] = None
    time_window:       Optional[int] = Field(None, ge=1, le=3600)
    max_ports_scanned: Optional[int] = Field(None, ge=1, le=65535)
    max_packets_flood: Optional[int] = Field(None, ge=1, le=1_000_000)

    @field_validator("filter")
    @classmethod
    def _chk_filter(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        c = v.strip().lower()
        if c not in VALID_BPF_FILTERS:
            raise ValueError(f"filter must be one of {sorted(VALID_BPF_FILTERS)}")
        return c

class AlertUpdateRequest(BaseModel):
    """Block 2: partial lifecycle update for one alert. All fields
    optional; only the fields sent are changed."""
    status:      Optional[str] = None
    severity_id: Optional[int] = Field(None, ge=0, le=5)
    notes:       Optional[str] = Field(None, max_length=2000)


# ── WS broadcaster ────────────────────────────────────────────────────── #

async def _broadcast(message: dict) -> None:
    dead: set[WebSocket] = set()
    data = json.dumps(message)
    for ws in state.ws_clients:
        try:
            await ws.send_text(data)
        except Exception:
            dead.add(ws)
    state.ws_clients -= dead


async def _queue_broadcaster() -> None:
    while True:
        await asyncio.sleep(0.5)
        if not state.capturing:
            continue

        packets_batch: list[dict] = []
        for _ in range(50):
            try:
                pkt = state.packet_queue.get_nowait()
            except Empty:
                break
            log_packet(pkt)
            state.packet_total += 1
            ts, src_ip, dst_ip, src_port, dst_port, length, protocol, flags, ttl, checksum, payload, _sid = pkt
            packets_batch.append({
                "timestamp": ts, "src_ip": src_ip, "dst_ip": dst_ip,
                "src_port": src_port, "dst_port": dst_port,
                "length": length, "protocol": protocol,
                "flags": flags, "ttl": ttl,
                "checksum": checksum, "payload": payload,
            })

        alerts_batch: list[dict] = []
        for _ in range(20):
            try:
                alert = state.alert_queue.get_nowait()
            except Empty:
                break
            log_alert(alert)
            state.alert_total += 1
            ts, src_ip, alert_type, description, _sid = alert
            alerts_batch.append({
                "timestamp": ts, "src_ip": src_ip,
                "alert_type": alert_type, "description": description,
            })
            # Trigger cross-platform native desktop notification
            try:
                notify(
                    title=f"🚨 PLEXUS NIDS: {alert_type}",
                    message=description
                )
            except Exception as notify_err:
                print(f"[PLEXUS/Alert] Notification failed: {notify_err}")



        if packets_batch or alerts_batch:
            await _broadcast({
                "type": "update",
                "packets": packets_batch,
                "alerts": alerts_batch,
                "packet_total": state.packet_total,
                "alert_total": state.alert_total,
                "session_id": state.session_id,
                "capturing": state.capturing,
            })

# ═══════════════════════════════════════════════════════════════════════
# PUBLIC ENDPOINTS (no auth)
# ═══════════════════════════════════════════════════════════════════════

def _record_auth_event(action: str, outcome: str, username: str,
                       src_ip: str | None, message: str) -> None:
    """Mirror an auth outcome into the events table (Block 3).

    Never raises: event recording must not break authentication.
    """
    try:
        event_id = log_auth_event(action, outcome, username, src_ip,
                                  message)
    except Exception:
        return
    try:
        event = get_event(event_id)
        if event is not None:
            evaluate_event(event)
    except Exception:
        pass  # rule evaluation must never break authentication


@app.get("/api/auth/status")
async def auth_status():
    return {"setup_required": user_count() == 0}


@app.post("/api/auth/setup")
async def auth_setup(body: SetupRequest, request: Request):
    ok, msg = register_first_user(body.username, body.password)
    if not ok:
        applog.warning("auth", f"Setup failed: {msg}", username=body.username)
        _record_auth_event("setup", "failure", body.username, request.client.host if request.client else "unknown",
                           f"Setup failed: {msg}")
        raise HTTPException(status_code=400, detail=msg)
    applog.info("auth", "First admin account created", username=body.username)
    _record_auth_event("setup", "success", body.username, request.client.host if request.client else "unknown",
                       "First admin account created")
    return {"message": msg}


@app.post("/api/auth/login")
async def auth_login(body: LoginRequest, request: Request):
    # Brute-force throttle: 5 failed attempts per minute, keyed by client IP + username.
    client_ip = request.client.host if request.client else "unknown"
    rl_key = f"{client_ip}:{body.username.strip().lower()}"
    if is_rate_limited(rl_key):
        applog.warning("auth", "Login rate-limited", username=body.username)
        _record_auth_event("login", "failure", body.username, client_ip,
                           "Login rate-limited")
        raise HTTPException(status_code=429, detail="Too many attempts — try again in a minute")
    ok, result = login(body.username, body.password)
    if not ok:
        record_failed_attempt(rl_key)
        applog.warning("auth", "Failed login attempt", username=body.username, detail=result)
        _record_auth_event("login", "failure", body.username, client_ip,
                           "Failed login attempt")
        raise HTTPException(status_code=401, detail=result)
    reset_attempts(rl_key)
    applog.info("auth", "User logged in", username=body.username)
    _record_auth_event("login", "success", body.username, client_ip,
                       "User logged in")
    return {"token": result, "username": body.username}


# ═══════════════════════════════════════════════════════════════════════
# PROTECTED ENDPOINTS (require X-Auth-Token)
# ═══════════════════════════════════════════════════════════════════════

@app.post("/api/auth/logout")
async def auth_logout(
    x_token: str = Header(..., alias="X-Auth-Token"),
    _username: str = Depends(require_auth),
):
    applog.info("auth", "User logged out", username=_username)
    _record_auth_event("logout", "success", _username, None,
                       "User logged out")
    revoke_token(x_token)
    return {"message": "Logged out"}


@app.get("/api/auth/me")
async def auth_me(username: str = Depends(require_auth)):
    return {"username": username}


# ── WebSocket origins allowed to open a stream (browsers always send Origin
# on the WS handshake; rejecting anything else stops random websites from
# siphoning the live packet feed via ws://127.0.0.1:8000).
# Same trusted set as CORS (see get_cors_origins) — behind the docker nginx
# proxy the browser's Origin is http://localhost:8080, so it must be listed
# via PLEXUS_CORS_ORIGINS there.
ALLOWED_WS_ORIGINS = set(get_cors_origins())

# Close codes: 4401 = unauthorized, 4403 = forbidden origin.
# NOTE: we accept() first, then close with a code. Closing *before* accept
# makes Starlette answer HTTP 403, which hides the reason from the client.
# Nothing is transmitted between accept and close, so no data leaks.
# How often a live stream renews its session (seconds). A streaming
# dashboard is activity: without this, the 8h idle TTL kills the
# session under an open, healthy stream and the next click 401s.
SESSION_REFRESH_INTERVAL_SECONDS = 300


async def _keep_session_alive(websocket: WebSocket, token: str) -> None:
    """Renew the stream's session until it dies or hits the cap."""
    try:
        while True:
            await asyncio.sleep(SESSION_REFRESH_INTERVAL_SECONDS)
            if not await asyncio.to_thread(refresh_session, token):
                await websocket.close(code=4401)
                return
    except asyncio.CancelledError:
        pass


@app.websocket("/ws/stream")
async def websocket_stream(websocket: WebSocket, token: str = Query("")):
    await websocket.accept()
    origin = websocket.headers.get("origin")
    if origin and origin not in ALLOWED_WS_ORIGINS:
        await websocket.close(code=4403)
        return
    # Browsers can't set custom headers on a WS handshake, so the session
    # token travels as a query param.
    username = validate_token(token) if token else None
    if username is None:
        await websocket.close(code=4401)
        return
    state.ws_clients.add(websocket)
    keeper = asyncio.create_task(_keep_session_alive(websocket, token))
    await websocket.send_text(json.dumps({
        "type": "status",
        "capturing": state.capturing,
        "session_id": state.session_id,
        "iface": state.iface,
        "packet_total": state.packet_total,
        "alert_total": state.alert_total,
    }))
    try:
        while True:
            await asyncio.sleep(30)
    except WebSocketDisconnect:
        pass
    finally:
        keeper.cancel()
        state.ws_clients.discard(websocket)


# ── Capture ───────────────────────────────────────────────────────────── #

@app.post("/api/capture/start")
async def start_capture(
    body: CaptureStartRequest,
    _: str = Depends(require_auth),
):
    if state.capturing:
        raise HTTPException(status_code=409, detail="Capture already running")
    while not state.packet_queue.empty():
        state.packet_queue.get_nowait()
    while not state.alert_queue.empty():
        state.alert_queue.get_nowait()

    session_id         = time.strftime("%Y%m%d_%H%M%S")
    state.session_id   = session_id
    state.iface        = body.iface or "all"
    state.packet_total = 0
    state.alert_total  = 0
    state.capturing    = True

    state.sniffer = PacketSniffer(
        packet_queue      = state.packet_queue,
        alert_queue       = state.alert_queue,
        session_id        = session_id,
        filter_exp        = body.filter,
        iface             = body.iface,
        time_window       = body.time_window,
        max_ports_scanned = body.max_ports_scanned,
        max_packets_flood = body.max_packets_flood,
    )
    state.sniffer.start()
    applog.info("capture", f"Capture started on interface '{state.iface}'",
                session_id=session_id, username=_)
    await _broadcast({"type": "status", "capturing": True, "session_id": session_id,
                      "iface": state.iface, "packet_total": 0, "alert_total": 0})
    return {"status": "started", "session_id": session_id, "iface": state.iface}


@app.post("/api/capture/stop")
async def stop_capture(_: str = Depends(require_auth)):
    if not state.capturing:
        raise HTTPException(status_code=409, detail="No capture is running")
    state.sniffer.stop()
    state.capturing = False
    applog.info("capture", f"Capture stopped — {state.packet_total} packets, {state.alert_total} alerts",
                session_id=state.session_id, username=_)
    await _broadcast({"type": "status", "capturing": False,
                      "session_id": state.session_id,
                      "packet_total": state.packet_total,
                      "alert_total": state.alert_total})
    return {"status": "stopped", "session_id": state.session_id}


@app.post("/api/capture/settings")
async def update_settings(
    body: SettingsUpdateRequest,
    _: str = Depends(require_auth),
):
    if not state.sniffer:
        raise HTTPException(status_code=409, detail="No sniffer instance exists")
    state.sniffer.update_settings(
        filter_exp        = body.filter,
        time_window       = body.time_window,
        max_ports_scanned = body.max_ports_scanned,
        max_packets_flood = body.max_packets_flood,
    )
    return {"status": "settings updated"}


@app.get("/api/capture/status")
async def capture_status(_: str = Depends(require_auth)):
    return {
        "capturing":    state.capturing,
        "session_id":   state.session_id,
        "iface":        state.iface,
        "packet_total": state.packet_total,
        "alert_total":  state.alert_total,
    }


@app.post("/api/capture/analyze-pcap")
async def analyze_pcap(
    file: UploadFile = File(...),
    _: str = Depends(require_auth),
):
    """
    Accepts a PCAP upload, processes its packet streams into network flows,
    and runs the trained XGBoost classifier to detect threats.

    Uploads are streamed to disk in chunks and capped at MAX_PCAP_BYTES —
    the whole file is never held in RAM.
    """
    filename = file.filename or ""
    if not filename.endswith((".pcap", ".pcapng")):
        raise HTTPException(status_code=400, detail="Only standard .pcap or .pcapng files are supported")

    # Save to a temporary file, streaming in chunks with a hard size cap
    temp_fd, temp_path = tempfile.mkstemp(suffix=".pcap")
    try:
        size = 0
        with os.fdopen(temp_fd, "wb") as tmp:
            while True:
                chunk = await file.read(1024 * 1024)  # 1 MB chunks
                if not chunk:
                    break
                size += len(chunk)
                if size > MAX_PCAP_BYTES:
                    raise HTTPException(status_code=413, detail="PCAP too large (max 100 MB)")
                tmp.write(chunk)

        aggregator = FlowAggregator(flow_timeout=999999.0)  # High timeout for file processing
        model_loader = NIDSModelLoader()
        
        total_packets = 0
        analyzed_flows = {}
        anomalies = []

        # Read packets using Scapy PcapReader (streaming, memory-safe)
        with PcapReader(temp_path) as pcap:
            for pkt in pcap:
                if IP not in pkt:
                    continue
                total_packets += 1
                
                # Flow Aggregator processes each packet
                # We use the packet time if available, otherwise current time
                pkt_time = float(pkt.time) if hasattr(pkt, "time") else time.time()
                res = aggregator.process_packet(pkt, pkt_time)
                if res:
                    flow_key, features = res
                    # Keep latest extracted features for each flow
                    analyzed_flows[flow_key] = features

        # For any remaining active flows that did not hit threshold or connection teardown, get final metrics
        for flow_key, flow in aggregator.flows.items():
            src_ip, dst_ip, sport, dport, proto = flow_key
            key_str = f"{src_ip}:{sport} -> {dst_ip}:{dport} ({proto})"
            if key_str not in analyzed_flows:
                analyzed_flows[key_str] = flow.get_features()

        # Run inference on all extracted flows
        normal_count = 0
        attack_count = 0
        
        for flow_key, features in analyzed_flows.items():
            is_attack, prob = model_loader.predict(features)
            if is_attack:
                attack_count += 1
                anomalies.append({
                    "flow": flow_key,
                    "confidence": round(prob * 100, 2),
                    "features": features
                })
            else:
                normal_count += 1

        return {
            "filename": file.filename,
            "total_packets": total_packets,
            "total_flows": len(analyzed_flows),
            "normal_flows": normal_count,
            "attack_flows": attack_count,
            "anomalies": anomalies
        }

    except Exception as e:
        applog.error("capture", f"PCAP Analysis failed: {e}")
        raise HTTPException(status_code=500, detail=f"Failed to analyze PCAP: {str(e)}")
    finally:
        if os.path.exists(temp_path):
            os.remove(temp_path)



@app.get("/api/interfaces")
async def list_interfaces(_: str = Depends(require_auth)):
    return get_interfaces()


# ── Logs endpoints ────────────────────────────────────────────────────── #

class FrontendLogEntry(BaseModel):
    level:      str = Field("INFO", pattern="^(DEBUG|INFO|WARNING|ERROR)$")
    category:   str = Field("ui",   max_length=32)
    message:    str = Field(...,    max_length=512)
    detail:     str = Field("",     max_length=1024)
    session_id: str = Field("",     max_length=64)

    @field_validator("category", "level")
    @classmethod
    def _strip(cls, v: str) -> str:
        return v.strip().lower() if v else v


@app.post("/api/logs")
async def ingest_frontend_log(
    body: FrontendLogEntry,
    username: str = Depends(require_auth),
):
    """Receive a log entry from the React frontend and persist it."""
    write_log(
        source     = "frontend",
        level      = body.level.upper(),
        category   = body.category,
        message    = body.message,
        detail     = body.detail,
        session_id = body.session_id,
        username   = username,
    )
    return {"status": "logged"}


@app.get("/api/logs")
async def query_logs(
    source:     Optional[str] = None,
    level:      Optional[str] = None,
    category:   Optional[str] = None,
    session_id: Optional[str] = None,
    limit:      int = 200,
    offset:     int = 0,
    _: str = Depends(require_auth),
):
    return get_logs(
        source     = source,
        level      = level,
        category   = category,
        session_id = session_id,
        limit      = min(limit, 1000),
        offset     = offset,
    )


@app.get("/api/logs/stats")
async def logs_stats(_: str = Depends(require_auth)):
    return get_log_stats()


# ── Threat intel (Block 6) ────────────────────────────────────────── #

@app.get("/api/threatintel/refresh")
async def threatintel_refresh(_: str = Depends(require_auth)):
    """Manually refresh the IPsum blocklist cache (no scheduler).

    Fetch failure keeps the last good cache and returns 503. The
    response carries the feed metadata plus whether the cache that
    was in force before this refresh had gone stale (> 7 days).
    """
    was_stale = threatintel.feed_is_stale(threatintel.feed_metadata())
    try:
        meta = threatintel.refresh_blocklist()
    except Exception as exc:
        applog.error("threatintel", "IPsum refresh failed", detail=str(exc))
        raise HTTPException(
            status_code=503,
            detail="Blocklist refresh failed; last good cache kept",
        )
    return {**meta, "was_stale": was_stale, "stale": False}


# ── Sessions ──────────────────────────────────────────────────────────── #

@app.get("/api/sessions")
async def list_sessions(_: str = Depends(require_auth)):
    return get_sessions()


@app.get("/api/sessions/{session_id}/summary")
async def session_summary(session_id: str, _: str = Depends(require_auth)):
    data = get_session_summary(session_id)
    if data["packet_count"] == 0 and data["alert_count"] == 0:
        raise HTTPException(status_code=404, detail="Session not found")
    return data


@app.get("/api/sessions/{session_id}/packets")
async def session_packets(
    session_id: str,
    limit: int = 500,
    offset: int = 0,
    _: str = Depends(require_auth),
):
    return get_packets(session_id, limit=min(limit, 1000), offset=offset)


@app.get("/api/sessions/{session_id}/packets/search")
async def search_session_packets(
    session_id: str,
    protocol:  Optional[str] = None,
    src_ip:    Optional[str] = None,
    dst_ip:    Optional[str] = None,
    src_port:  Optional[int] = None,
    dst_port:  Optional[int] = None,
    flags:     Optional[str] = None,
    limit:     int = 500,
    _: str = Depends(require_auth),
):
    def _clean(v: Optional[str]) -> Optional[str]:
        return v.strip()[:64] if v else None
    return search_packets(
        session_id,
        protocol  = _clean(protocol),
        src_ip    = _clean(src_ip),
        dst_ip    = _clean(dst_ip),
        src_port  = src_port,
        dst_port  = dst_port,
        flags     = _clean(flags),
        limit     = min(limit, 1000),
    )


@app.get("/api/sessions/{session_id}/alerts")
async def session_alerts(
    session_id: str,
    limit: int = 200,
    offset: int = 0,
    _: str = Depends(require_auth),
):
    return get_alerts(session_id, limit=min(limit, 500), offset=offset)


@app.get("/api/alerts")
async def alerts_list(
    status: Optional[str] = None,
    severity_id: Optional[int] = None,
    alert_type: Optional[str] = None,
    src_ip: Optional[str] = None,
    limit: int = 200,
    offset: int = 0,
    _: str = Depends(require_auth),
):
    """Block 2: cross-session alert queue for the Alerts page."""
    return list_alerts(status=status, severity_id=severity_id,
                       alert_type=alert_type, src_ip=src_ip,
                       limit=min(limit, 500), offset=offset)


@app.get("/api/events")
async def events_search(
    category: Optional[str] = None,
    action: Optional[str] = None,
    type: Optional[str] = None,
    outcome: Optional[str] = None,
    user: Optional[str] = None,
    src_ip: Optional[str] = None,
    dst_ip: Optional[str] = None,
    severity_id: Optional[int] = None,
    q: Optional[str] = None,
    from_ts: Optional[str] = Query(None, alias="from"),
    to_ts: Optional[str] = Query(None, alias="to"),
    limit: int = 200,
    offset: int = 0,
    _: str = Depends(require_auth),
):
    """Block 5: filterable event search (mirrors GET /api/logs)."""
    if from_ts and to_ts and from_ts > to_ts:
        raise HTTPException(status_code=400, detail="from must be <= to")
    limit = min(max(limit, 1), 1000)
    offset = max(offset, 0)
    rows, total = search_events(
        event_category=category, event_action=action, event_type=type,
        outcome=outcome, user_name=user, src_ip=src_ip, dst_ip=dst_ip,
        severity_id=severity_id, text=q, from_ts=from_ts, to_ts=to_ts,
        limit=limit, offset=offset,
    )
    return {"events": rows, "total": total, "limit": limit, "offset": offset}


def _timeline_bound(ts: Optional[str]) -> Optional[float]:
    """Parse a timeline window bound to epoch seconds.

    Accepts an ISO datetime (events format, incl. a trailing Z) or a
    local "%Y-%m-%d %H:%M:%S" (packets/alerts format); timeline rows
    are epoch-normalised, so both land on the same axis. Unparseable
    values are ignored (no bound) rather than failing the request.
    """
    if not ts:
        return None
    from datetime import datetime as _dt
    try:
        return _dt.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        pass
    try:
        import time as _time
        return _time.mktime(_time.strptime(ts, "%Y-%m-%d %H:%M:%S"))
    except (ValueError, OverflowError):
        return None


@app.get("/api/timeline")
async def timeline(
    ip: Optional[str] = None,
    user: Optional[str] = None,
    limit: int = 200,
    from_ts: Optional[str] = Query(None, alias="from"),
    to_ts: Optional[str] = Query(None, alias="to"),
    _: str = Depends(require_auth),
):
    """Block 5: unified timeline for one pivot — an IP or a user."""
    if not ip and not user:
        raise HTTPException(status_code=400, detail="ip or user is required")
    if from_ts and to_ts and from_ts > to_ts:
        raise HTTPException(status_code=400, detail="from must be <= to")
    limit = min(max(limit, 1), 1000)
    return {
        "items": get_timeline(ip=ip, user=user, limit=limit,
                              from_epoch=_timeline_bound(from_ts),
                              to_epoch=_timeline_bound(to_ts)),
        "pivot": {"ip": ip, "user": user},
    }


@app.patch("/api/alerts/{alert_id}")
async def alert_update(
    alert_id: int,
    body: AlertUpdateRequest,
    username: str = Depends(require_auth),
):
    """Block 2: lifecycle update (status / severity / notes) on one alert."""
    try:
        return update_alert(alert_id, status=body.status,
                            severity_id=body.severity_id, notes=body.notes,
                            actor=username)
    except ValueError as exc:
        msg = str(exc)
        raise HTTPException(status_code=404 if "not found" in msg else 400,
                            detail=msg)


@app.get("/api/sessions/{session_id}/port-usage")
async def session_port_usage(session_id: str, _: str = Depends(require_auth)):
    return get_port_usage(session_id)


@app.get("/api/sessions/{session_id}/graph")
async def session_graph(session_id: str, _: str = Depends(require_auth)):
    return get_graph_data(session_id)


@app.get("/api/sessions/{session_id}/top-talkers")
async def session_top_talkers(
    session_id: str,
    limit: int = 10,
    _: str = Depends(require_auth),
):
    return get_top_talkers(session_id, limit=min(limit, 50))


@app.get("/api/sessions/{session_id}/report")
async def session_report(session_id: str, _: str = Depends(require_auth)):
    # Strict allowlist: the id is interpolated into Content-Disposition,
    # so anything outside [A-Za-z0-9_-] is rejected outright.
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", session_id):
        raise HTTPException(status_code=404, detail="Session not found")
    summary = get_session_summary(session_id)
    if summary["packet_count"] == 0 and summary["alert_count"] == 0:
        raise HTTPException(status_code=404, detail="Session not found")
    pdf_bytes = generate_pdf(session_id)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="plexus_{session_id}.pdf"'},
    )


# ── Entry point ───────────────────────────────────────────────────────── #

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=False)
