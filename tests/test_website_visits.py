"""Tests for website-visit extraction (DNS / TLS SNI / HTTP Host).

Covers backend/sniffer.py pure parsers, the packets.domain /
domain_source storage in backend/database.py, and the Websites / DNS
aggregation queries. DB tests run against the `fresh_db` fixture, so
the real network_traffic.db is never touched.
"""

from backend.sniffer import (
    extract_dns_qname,
    extract_http_host,
    extract_tls_sni,
)

BASE_PACKET = (
    "2026-01-01T00:00:01",  # timestamp
    "192.168.1.5",          # src_ip
    "93.184.216.34",        # dst_ip
    51000,                  # src_port
    53,                     # dst_port
    60,                     # length
    "UDP",                  # protocol
    "",                     # flags
    64,                     # ttl
    0,                      # checksum
    "",                     # payload
    "sess-1",               # session_id
)


def _packet(domain="", source="", ts="2026-01-01T00:00:01",
            src_ip="192.168.1.5", session="sess-1"):
    row = list(BASE_PACKET)
    row[0] = ts
    row[1] = src_ip
    row[11] = session
    return (*row, domain, source)


def _client_hello(hostname: str) -> bytes:
    """Build a minimal TLS ClientHello carrying one SNI hostname."""
    name = hostname.encode()
    sni_entry = b"\x00" + len(name).to_bytes(2, "big") + name
    sni_data = len(sni_entry).to_bytes(2, "big") + sni_entry
    ext = b"\x00\x00" + len(sni_data).to_bytes(2, "big") + sni_data
    body = (
        b"\x01"                    # handshake type: ClientHello
        + (0).to_bytes(3, "big")   # length (patched below)
        + b"\x03\x03"              # TLS 1.2
        + bytes(32)                # random
        + b"\x00"                  # session id: empty
        + (2).to_bytes(2, "big") + b"\x13\x01"   # cipher suites
        + b"\x01\x00"              # compression: null only
        + len(ext).to_bytes(2, "big") + ext
    )
    body = body[:1] + (len(body) - 4).to_bytes(3, "big") + body[4:]
    return b"\x16\x03\x01" + len(body).to_bytes(2, "big") + body


# ── TLS SNI parser ─────────────────────────────────────────────────── #

def test_sni_extracts_hostname():
    assert extract_tls_sni(_client_hello("www.example.com")) == "www.example.com"


def test_sni_rejects_non_tls_bytes():
    assert extract_tls_sni(b"GET / HTTP/1.1\r\n\r\n") == ""
    assert extract_tls_sni(b"") == ""
    assert extract_tls_sni(b"\x16") == ""


def test_sni_rejects_truncated_hello():
    raw = _client_hello("www.example.com")
    assert extract_tls_sni(raw[:20]) == ""
    # Declared record length exceeds the captured bytes -> reject,
    # never return a partial hostname.
    assert extract_tls_sni(raw[:-3]) == ""


# ── HTTP Host parser ───────────────────────────────────────────────── #

def test_http_host_extracted_and_normalised():
    raw = b"GET /index.html HTTP/1.1\r\nHost: Example.COM:80\r\nAccept: */*\r\n\r\n"
    assert extract_http_host(raw) == "example.com"


def test_http_host_requires_request_line():
    assert extract_http_host(b"Host: example.com\r\n\r\n") == ""
    assert extract_http_host(b"\x16\x03\x01\x00\x00") == ""


# ── DNS qname ──────────────────────────────────────────────────────── #

def test_dns_qname_from_packet():
    from scapy.all import DNS, DNSQR, IP, UDP  # type: ignore

    pkt = IP(src="192.168.1.5", dst="8.8.8.8") / UDP(sport=51000, dport=53) / DNS(
        qd=DNSQR(qname="www.example.com")
    )
    assert extract_dns_qname(pkt) == "www.example.com"


# ── Storage + aggregation ──────────────────────────────────────────── #

def test_log_packet_legacy_12_field_tuple_still_works(fresh_db):
    fresh_db.log_packet(BASE_PACKET)
    rows = fresh_db.get_packets("sess-1")
    assert len(rows) == 1
    assert rows[0]["domain"] == ""
    assert rows[0]["domain_source"] == ""


def test_website_visits_aggregate(fresh_db):
    fresh_db.log_packet(_packet("example.com", "dns"))
    fresh_db.log_packet(_packet("example.com", "sni", ts="2026-01-01T00:00:02"))
    fresh_db.log_packet(_packet("example.com", "dns", ts="2026-01-01T00:00:03"))
    fresh_db.log_packet(_packet("other.org", "http", ts="2026-01-01T00:00:04"))
    fresh_db.log_packet(_packet())  # no domain -> excluded
    fresh_db.log_packet(_packet("example.com", "dns", session="sess-2"))

    visits = fresh_db.get_website_visits("sess-1")
    assert len(visits) == 2
    top = visits[0]
    assert top["domain"] == "example.com"
    assert top["visits"] == 3
    assert top["first_seen"] == "2026-01-01T00:00:01"
    assert top["last_seen"] == "2026-01-01T00:00:03"
    assert set(top["sources"].split(",")) == {"dns", "sni"}


def test_dns_queries_only_dns_source(fresh_db):
    fresh_db.log_packet(_packet("example.com", "dns"))
    fresh_db.log_packet(_packet("example.com", "dns", ts="2026-01-01T00:00:02"))
    fresh_db.log_packet(_packet("example.com", "sni", ts="2026-01-01T00:00:03"))

    queries = fresh_db.get_dns_queries("sess-1")
    assert len(queries) == 1
    assert queries[0]["domain"] == "example.com"
    assert queries[0]["queries"] == 2
