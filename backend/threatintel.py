"""threatintel.py — blocklist enrichment for alerts and events.

v3.2.0 Block 6. The live feed is IPsum (an aggregate of public
blacklists; each line is ``IP<TAB>count`` where count is how many
lists carry the IP). It is keyless and refreshed manually through
``GET /api/threatintel/refresh`` — never on startup, never on a
schedule, so an offline Mac still starts fast. Only IPs listed by at
least ``IPSUM_THRESHOLD`` blacklists are kept; the filtered set is
cached in ``data/ipsum.txt`` with a metadata sidecar, and a failed
refresh keeps the last good cache.

The committed ``data/blocklist.txt`` (TEST-NET documentation ranges)
stays as the test/fallback list, so a fresh clone enriches nothing
real until the first refresh. Loopback and RFC 1918 addresses never
match, even if a feed lists them — the guard is in code, not trusted
to the feed. Pure stdlib; degrades to a no-op when files are missing.
"""

import ipaddress
import json
import logging
import ssl
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

FEED_NAME = "ipsum"
IPSUM_URL = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"
IPSUM_THRESHOLD = 3
STALE_AFTER = timedelta(days=7)

_DATA_DIR = Path(__file__).resolve().parent / "data"
_BLOCKLIST_PATH = _DATA_DIR / "blocklist.txt"
_IPSUM_PATH = _DATA_DIR / "ipsum.txt"
_IPSUM_META_PATH = _DATA_DIR / "ipsum.meta.json"
_BLOCKLISTED_TAG = f" [blocklisted:{FEED_NAME}]"

# Explicit networks, not ipaddress.is_private: is_private also covers
# the TEST-NET documentation ranges the fallback list relies on.
_EXCLUDED_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in ("127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12",
                 "192.168.0.0/16", "::1/128")
)


def _is_excluded(ip: str) -> bool:
    """True for loopback / RFC 1918 / unparseable addresses."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(addr in net for net in _EXCLUDED_NETWORKS
               if addr.version == net.version)


def _load_ip_file(path: Path) -> set[str]:
    ips: set[str] = set()
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                ips.add(line)
    except OSError:
        pass  # missing file -> empty set, enrichment degrades to no-op
    return ips


def _load_blocklisted() -> set[str]:
    return _load_ip_file(_BLOCKLIST_PATH) | _load_ip_file(_IPSUM_PATH)


_BLOCKLISTED_IPS: set[str] = _load_blocklisted()


def is_blocklisted(ip: str) -> bool:
    """True when ip is on the blocklist and not loopback/RFC 1918."""
    if not ip or _is_excluded(ip):
        return False
    return ip in _BLOCKLISTED_IPS


def enrich_alert(alert: tuple, dst_ip: str | None = None):
    """Tag an alert tuple when its source or destination IP is listed.

    Returns (alert_tuple, flagged). The description gains a
    " [blocklisted:ipsum]" suffix when flagged; otherwise the tuple
    is returned unchanged. dst_ip covers the outbound case: this host
    talked to a known-bad address.
    """
    ts, src_ip, alert_type, description, session_id = alert
    if is_blocklisted(src_ip) or (dst_ip and is_blocklisted(dst_ip)):
        description = f"{description}{_BLOCKLISTED_TAG}"
        return (ts, src_ip, alert_type, description, session_id), True
    return alert, False


def parse_ipsum(text: str, threshold: int = IPSUM_THRESHOLD) -> dict:
    """Parse IPsum ``IP<TAB>count`` text.

    Returns {"ips": set kept at >= threshold, "source_last_update":
    header line or None, "distribution": {2: n, 3: n, 5: n}}.
    Comment/blank/malformed lines are skipped, never fatal.
    """
    ips: set[str] = set()
    distribution = {2: 0, 3: 0, 5: 0}
    source_last_update = None
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("#"):
            if "last update" in line.lower():
                source_last_update = line.lstrip("#").strip()
            continue
        parts = line.split()
        if len(parts) != 2:
            continue
        ip, count_raw = parts
        try:
            count = int(count_raw)
            ipaddress.ip_address(ip)
        except ValueError:
            continue
        for level in distribution:
            if count >= level:
                distribution[level] += 1
        if count >= threshold:
            ips.add(ip)
    return {
        "ips": ips,
        "source_last_update": source_last_update,
        "distribution": distribution,
    }


def feed_metadata(meta_path: Path = _IPSUM_META_PATH) -> dict | None:
    """Read the refresh metadata sidecar; None when never refreshed."""
    try:
        return json.loads(Path(meta_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def feed_is_stale(meta: dict | None,
                  now: datetime | None = None) -> bool:
    """True when the cached feed is older than STALE_AFTER.

    A feed that was never refreshed is not "stale" — it is absent,
    and the fallback list is in force; that state is reported via
    metadata being None, not via this warning.
    """
    if not meta or not meta.get("fetched_at"):
        return False
    try:
        fetched = datetime.fromisoformat(
            meta["fetched_at"].replace("Z", "+00:00"))
    except ValueError:
        return True
    now = now or datetime.now(timezone.utc)
    return now - fetched > STALE_AFTER


def _ssl_context() -> ssl.SSLContext:
    """Verified TLS context that works on a stock Mac.

    The python.org framework build ships without CA certificates, so
    the default context fails verification there (found live on the
    first refresh). Prefer certifi when installed, else the macOS
    system bundle; never fall back to unverified TLS.
    """
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        pass
    if Path("/etc/ssl/cert.pem").exists():
        return ssl.create_default_context(cafile="/etc/ssl/cert.pem")
    return ssl.create_default_context()


def refresh_blocklist(url: str = IPSUM_URL,
                      threshold: int = IPSUM_THRESHOLD,
                      ipsum_path: Path = _IPSUM_PATH,
                      meta_path: Path = _IPSUM_META_PATH) -> dict:
    """Download IPsum, filter at threshold, cache set + metadata.

    On any fetch/parse failure the last good cache is left untouched
    and the exception propagates to the caller (the endpoint maps it
    to 503). An empty filtered result is treated as failure too —
    never replace a good cache with nothing. On success the in-memory
    set is reloaded and the metadata dict returned.
    """
    request = urllib.request.Request(
        url, headers={"User-Agent": "PLEXUS-threatintel/3.2"})
    with urllib.request.urlopen(
            request, timeout=10, context=_ssl_context()) as response:
        text = response.read().decode("utf-8", errors="ignore")
    parsed = parse_ipsum(text, threshold)
    if not parsed["ips"]:
        raise ValueError("IPsum refresh returned no usable entries")
    ipsum_path = Path(ipsum_path)
    ipsum_path.parent.mkdir(parents=True, exist_ok=True)
    ipsum_path.write_text(
        "\n".join(sorted(parsed["ips"])) + "\n", encoding="utf-8")
    meta = {
        "feed": FEED_NAME,
        "source_url": url,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
        "threshold": threshold,
        "entry_count": len(parsed["ips"]),
        "source_last_update": parsed["source_last_update"],
        "distribution": {str(k): v
                         for k, v in parsed["distribution"].items()},
    }
    Path(meta_path).write_text(json.dumps(meta, indent=2) + "\n",
                               encoding="utf-8")
    global _BLOCKLISTED_IPS
    _BLOCKLISTED_IPS = _load_blocklisted()
    return meta
