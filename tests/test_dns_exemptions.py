"""DNS-tunneling heuristic exemptions (2026-12-02).

Live false positive: the sniffer flagged
lb._dns-sd._udp.0.106.252.10.in-addr.arpa as "DNS Tunneling" —
that is macOS Bonjour service discovery, not exfiltration. Reverse
DNS, mDNS (.local) and underscore service labels (RFC 6763) are
legitimately long and many-labelled and are exempt before the
heuristic runs. Plain long / many-label / high-entropy names must
still fire.
"""

from queue import Queue, Empty

from scapy.all import IP, UDP, DNS, DNSQR

from backend.sniffer import PacketSniffer


def dns_query(src, qname, dst="8.8.8.8"):
    return (
        IP(src=src, dst=dst)
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=qname))
    )


def make_sniffer():
    pq, aq = Queue(), Queue()
    s = PacketSniffer(packet_queue=pq, alert_queue=aq,
                      session_id="pytest", time_window=10)
    s.running = True
    return s, aq


def drain(q):
    out = []
    while True:
        try:
            out.append(q.get_nowait())
        except Empty:
            return out


def dns_alerts(aq):
    return [a for a in drain(aq) if a[2] == "DNS Tunneling"]


def test_dns_sd_false_positive_exempt():
    s, aq = make_sniffer()
    s._packet_callback(dns_query(
        "203.0.113.60", "lb._dns-sd._udp.0.106.252.10.in-addr.arpa"))
    assert dns_alerts(aq) == []


def test_reverse_dns_no_alert():
    s, aq = make_sniffer()
    s._packet_callback(dns_query(
        "203.0.113.60", "8.106.252.10.in-addr.arpa"))
    assert dns_alerts(aq) == []


def test_mdns_service_no_alert():
    s, aq = make_sniffer()
    s._packet_callback(dns_query(
        "203.0.113.60", "MyPrinter._ipp._tcp.local"))
    assert dns_alerts(aq) == []


def test_plain_long_name_still_fires():
    s, aq = make_sniffer()
    s._packet_callback(dns_query(
        "203.0.113.60", "a" * 51 + ".example.com"))
    assert len(dns_alerts(aq)) == 1


def test_many_data_labels_still_fire():
    s, aq = make_sniffer()
    s._packet_callback(dns_query(
        "203.0.113.60", "a.b.c.d.e.f.example.com"))
    assert len(dns_alerts(aq)) == 1
