"""IPv6 parsing tests (2026-12-09).

Before this change the packet handler dropped every packet without
an IPv4 layer, so IPv6 traffic was invisible to the packet log, the
detectors and the Websites/DNS views — while macOS prefers IPv6
whenever a site publishes a AAAA record. These tests feed crafted
IPv6 packets through the handler and check the queued packet tuple,
the domain extraction and the detector counters.
"""

from queue import Queue, Empty

from scapy.all import IP, IPv6, TCP, UDP, Raw, DNS, DNSQR
from scapy.layers.inet6 import IPv6ExtHdrHopByHop

from backend.sniffer import PacketSniffer, VALID_BPF_FILTERS

HOST6 = "2401:4900:1c5a::10"
SERVER6 = "2606:2800:220:1:248:1893:25c8:1946"  # example.com AAAA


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


def make_sniffer(**kw):
    pq, aq = Queue(), Queue()
    args = dict(packet_queue=pq, alert_queue=aq, session_id="pytest",
                time_window=10)
    args.update(kw)
    sniffer = PacketSniffer(**args)
    sniffer.running = True
    return sniffer, pq, aq


def drain(q):
    out = []
    while True:
        try:
            out.append(q.get_nowait())
        except Empty:
            return out


def test_ipv6_syn_logged_with_canonical_addresses():
    s, pq, _ = make_sniffer()
    pkt = IPv6(src="2401:4900:1c5a:0:0:0:0:9", dst=SERVER6, hlim=42) / \
        TCP(sport=51000, dport=443, flags="S")
    s._packet_callback(pkt)
    rows = drain(pq)
    assert len(rows) == 1
    row = rows[0]
    assert row[1] == "2401:4900:1c5a::9"   # src, canonical form
    assert row[2] == SERVER6               # dst
    assert row[6] == "TCP"                 # protocol
    assert row[8] == 42                    # hop limit in the ttl field


def test_ipv6_client_hello_sni_extracted():
    s, pq, _ = make_sniffer()
    pkt = IPv6(src=HOST6, dst=SERVER6) / \
        TCP(sport=51000, dport=443, flags="PA") / Raw(_client_hello("example.com"))
    s._packet_callback(pkt)
    rows = drain(pq)
    assert len(rows) == 1
    assert rows[0][12] == "example.com"    # domain
    assert rows[0][13] == "sni"            # domain_source


def test_ipv6_dns_query_extracted():
    s, pq, _ = make_sniffer()
    pkt = IPv6(src=HOST6, dst="2401:4900:1c5a::53") / UDP(sport=53000, dport=53) / \
        DNS(rd=1, qd=DNSQR(qname="example.com"))
    s._packet_callback(pkt)
    rows = drain(pq)
    assert len(rows) == 1
    assert rows[0][12] == "example.com"
    assert rows[0][13] == "dns"


def test_ipv6_spellings_share_one_counter_key():
    s, _, _ = make_sniffer()
    for spelling in ("2401:4900:1c5a:0:0:0:0:1", "2401:4900:1c5a::1"):
        s._packet_callback(
            IPv6(src=spelling, dst=HOST6) / TCP(sport=40000, dport=80, flags="S"))
    assert list(s._syn_counts.keys()) == ["2401:4900:1c5a::1"]
    assert s._syn_counts["2401:4900:1c5a::1"] == 2


def test_ipv4_mapped_unwrapped():
    s, pq, _ = make_sniffer()
    pkt = IPv6(src="::ffff:10.0.0.1", dst=HOST6) / TCP(sport=40000, dport=80, flags="S")
    s._packet_callback(pkt)
    rows = drain(pq)
    assert rows[0][1] == "10.0.0.1"


def test_ipv6_loopback_logged_but_never_counted():
    s, pq, _ = make_sniffer()
    pkt = IPv6(src="::1", dst="::1") / TCP(sport=40000, dport=80, flags="S")
    s._packet_callback(pkt)
    assert len(drain(pq)) == 1
    # The alert-evaluation block reads the counters through defaultdicts,
    # so keys may exist — what matters is that nothing was counted.
    assert s._connections.get("::1", set()) == set()
    assert s._packet_counts.get("::1", 0) == 0
    assert s._syn_counts.get("::1", 0) == 0


def test_ipv6_extension_header_tcp_still_seen():
    s, pq, _ = make_sniffer()
    pkt = IPv6(src=HOST6, dst=SERVER6) / IPv6ExtHdrHopByHop() / \
        TCP(sport=51000, dport=443, flags="PA") / Raw(_client_hello("example.com"))
    s._packet_callback(pkt)
    rows = drain(pq)
    assert len(rows) == 1
    assert rows[0][6] == "TCP"
    assert rows[0][12] == "example.com"
    assert rows[0][13] == "sni"


def test_bpf_whitelist_accepts_ip6():
    assert "ip6" in VALID_BPF_FILTERS
    s, _, _ = make_sniffer(filter_exp="ip6")
    assert s.filter == "ip6"


def test_ipv4_packet_unchanged():
    s, pq, _ = make_sniffer()
    pkt = IP(src="192.168.1.5", dst="93.184.216.34", ttl=64) / \
        TCP(sport=51000, dport=443, flags="S")
    s._packet_callback(pkt)
    rows = drain(pq)
    assert len(rows) == 1
    row = rows[0]
    assert row[1] == "192.168.1.5"
    assert row[2] == "93.184.216.34"
    assert row[8] == 64
