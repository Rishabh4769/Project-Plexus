"""SSH brute-force detection tests (2026-12-02).

The sniffer counts bare SYNs to port 22 per source inside the
standard detection window: each SYN is one connection attempt.
At max_ssh_attempts (default 8) it emits one "SSH Brute Force"
alert per window per source (severity_id 3, MITRE T1110 via the
database maps). Data packets of an established session (ACK set)
must never inflate the count.
"""

from queue import Queue, Empty

from scapy.all import IP, TCP

from backend.sniffer import PacketSniffer

SSH_THRESHOLD = 8


def syn(src, dport=22, dst="192.168.1.10", sport=40000):
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="S")


def data_pkt(src, dport=22, dst="192.168.1.10", sport=40000):
    # Established-session packet: ACK set — not a connection attempt.
    return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags="PA")


def make_sniffer(**kw):
    pq, aq = Queue(), Queue()
    args = dict(packet_queue=pq, alert_queue=aq, session_id="pytest",
                time_window=10, max_ssh_attempts=SSH_THRESHOLD)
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


def ssh_alerts(aq):
    return [a for a in drain(aq) if a[2] == "SSH Brute Force"]


def test_burst_below_threshold_no_alert():
    s, aq = make_sniffer()
    for i in range(SSH_THRESHOLD - 1):
        s._packet_callback(syn("203.0.113.9", sport=40000 + i))
    assert ssh_alerts(aq) == []


def test_burst_at_threshold_fires_once():
    s, aq = make_sniffer()
    for i in range(SSH_THRESHOLD + 6):
        s._packet_callback(syn("203.0.113.9", sport=40000 + i))
    alerts = ssh_alerts(aq)
    assert len(alerts) == 1
    assert alerts[0][1] == "203.0.113.9"
    assert "port 22" in alerts[0][3]


def test_established_session_traffic_does_not_count():
    s, aq = make_sniffer()
    for i in range(SSH_THRESHOLD * 3):
        s._packet_callback(data_pkt("203.0.113.9", sport=40000 + i))
    assert ssh_alerts(aq) == []


def test_syns_to_other_ports_do_not_count():
    s, aq = make_sniffer()
    for i in range(SSH_THRESHOLD + 2):
        s._packet_callback(syn("203.0.113.9", dport=2222, sport=40000 + i))
    assert ssh_alerts(aq) == []


def test_loopback_ssh_burst_ignored():
    s, aq = make_sniffer()
    for i in range(SSH_THRESHOLD + 2):
        s._packet_callback(syn("127.0.0.1", sport=40000 + i))
    assert ssh_alerts(aq) == []


def test_second_source_alerts_independently():
    s, aq = make_sniffer()
    for i in range(SSH_THRESHOLD):
        s._packet_callback(syn("203.0.113.9", sport=40000 + i))
        s._packet_callback(syn("198.51.100.4", sport=41000 + i))
    assert len(ssh_alerts(aq)) == 2
