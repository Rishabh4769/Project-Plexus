"""Direction-aware scan/flood detection tests (2026-12-09).

The scan and flood heuristics must count connection initiations and
request-side traffic only. Server response traffic — TCP data with
ACK set, UDP from a service port (443 QUIC, 53 DNS) — is a download,
not an attack. Before this fix, CDN responses fired "Port Scanning"
(replies land on many local ephemeral ports) and "Flooding" (a fast
download crosses the packet threshold), and the host's own outbound
bursts flagged the host itself.
"""

from queue import Queue, Empty

from scapy.all import IP, TCP, UDP, Raw

from backend.sniffer import PacketSniffer

HOST = "192.168.1.10"
CDN = "199.232.210.251"  # Fastly — the 2026-12-07 false positive


def make_sniffer(**kw):
    pq, aq = Queue(), Queue()
    args = dict(packet_queue=pq, alert_queue=aq, session_id="pytest",
                time_window=10)
    args.update(kw)
    sniffer = PacketSniffer(**args)
    sniffer.running = True
    return sniffer, aq


def drain(q):
    out = []
    while True:
        try:
            out.append(q.get_nowait())
        except Empty:
            return out


def types(aq):
    return [a[2] for a in drain(aq)]


def syn(src, dport, sport=40000):
    return IP(src=src, dst=HOST) / TCP(sport=sport, dport=dport, flags="S")


def tcp_data(src, sport, dport):
    # Established-flow data packet: ACK set (PSH+ACK), carries payload.
    return IP(src=src, dst=HOST) / TCP(sport=sport, dport=dport, flags="PA") / Raw(b"x" * 100)


def udp(src, sport, dport):
    return IP(src=src, dst=HOST) / UDP(sport=sport, dport=dport) / Raw(b"x" * 100)


def test_cdn_response_burst_no_scan_no_flood():
    s, aq = make_sniffer(max_packets_flood=50)
    for i in range(60):
        # HTTPS download: server port 443 -> many local ephemeral ports.
        s._packet_callback(tcp_data(CDN, sport=443, dport=41000 + i))
    got = types(aq)
    assert "Port Scanning" not in got
    assert "Flooding" not in got


def test_quic_response_burst_no_flood():
    s, aq = make_sniffer(max_packets_flood=50)
    for i in range(60):
        s._packet_callback(udp(CDN, sport=443, dport=41000 + i))
    assert "Flooding" not in types(aq)


def test_own_host_outbound_data_no_flood():
    s, aq = make_sniffer(max_packets_flood=50)
    for i in range(60):
        # Host's own uploads inside established flows: ACK set.
        pkt = IP(src=HOST, dst=CDN) / TCP(sport=41000 + i, dport=443, flags="PA") / Raw(b"x" * 100)
        s._packet_callback(pkt)
    assert "Flooding" not in types(aq)


def test_syn_sweep_still_fires_port_scanning():
    s, aq = make_sniffer()
    for port in (21, 22, 23, 80, 443, 8080):
        s._packet_callback(syn("203.0.113.9", dport=port))
    assert types(aq).count("Port Scanning") == 1


def test_syn_burst_still_fires_flooding():
    s, aq = make_sniffer(max_packets_flood=40)
    for i in range(41):
        s._packet_callback(syn("203.0.113.9", dport=80, sport=40000 + i))
    assert types(aq).count("Flooding") == 1


def test_udp_request_burst_still_fires_flooding():
    s, aq = make_sniffer(max_packets_flood=40)
    for i in range(41):
        s._packet_callback(udp("203.0.113.9", sport=53000 + i, dport=9999))
    assert types(aq).count("Flooding") == 1
