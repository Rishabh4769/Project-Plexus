"""
sniffer.py — Packet capture engine, fully decoupled from the UI.
Captures extended fields: src_port, dst_ip, ttl, checksum, payload preview.
"""

import time
import math
import ipaddress
from threading import Thread
from queue import Queue
from collections import defaultdict

from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, ARP  # type: ignore

import sys
from pathlib import Path
# Include project root in path to import ML features
sys.path.append(str(Path(__file__).resolve().parent.parent))

from backend.threatintel import enrich_alert
from ml.features.flow_aggregator import FlowAggregator
from ml.inference.model_loader import NIDSModelLoader

# Laya decision-model second opinion (optional). laya_scorer degrades
# gracefully when the `laya` package or its weights are missing, so this
# import is always safe — verdicts are purely additive to alerts.
try:
    from ml.inference.laya_scorer import second_opinion as laya_second_opinion
except Exception:
    laya_second_opinion = None


# Whitelist of safe BPF filter expressions accepted from the API
VALID_BPF_FILTERS = {"tcp", "udp", "icmp", "ip", "ip6"}


def _canonical_ip(addr: str) -> str:
    """Canonical text form of an IP address for storage and counting.

    IPv6 compresses zero groups with "::", so one host has several
    valid spellings; without canonicalisation the same host appears
    as multiple sources in the counters and the packet log.
    IPv4-mapped IPv6 addresses (::ffff:10.0.0.1) are unwrapped to
    their IPv4 form so the mapped spelling cannot escape the IPv4
    exclusions (Antigravity review, Part 2).
    """
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return addr
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)

# DNS-tunneling heuristics — a query is suspicious when ANY of these hold
DNS_QNAME_LEN_THRESHOLD = 50    # qname longer than this many characters
DNS_LABEL_COUNT_THRESHOLD = 5   # more dot-separated labels than this
DNS_ENTROPY_THRESHOLD = 4.5     # Shannon entropy (bits) of the leftmost label



_HTTP_METHODS = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ",
                 b"OPTIONS ", b"PATCH ", b"TRACE ", b"CONNECT ")


def extract_tls_sni(raw: bytes) -> str:
    """Server Name Indication from a TLS ClientHello, or "".

    Bounds-checked manual parse of the first TLS record. This runs on
    untrusted wire bytes: every length is validated before use and any
    malformation returns "" instead of raising.
    """
    try:
        # TLS record: type(1)=0x16 handshake, version(2), length(2)
        if len(raw) < 5 or raw[0] != 0x16:
            return ""
        rec_len = int.from_bytes(raw[3:5], "big")
        if len(raw) < 5 + rec_len:
            return ""
        body = raw[5:5 + rec_len]
        # Handshake: type(1)=0x01 ClientHello, length(3), version(2),
        # random(32)
        if len(body) < 38 or body[0] != 0x01:
            return ""
        pos = 4 + 2 + 32
        # session id
        if pos >= len(body):
            return ""
        pos += 1 + body[pos]
        # cipher suites
        if pos + 2 > len(body):
            return ""
        pos += 2 + int.from_bytes(body[pos:pos + 2], "big")
        # compression methods
        if pos >= len(body):
            return ""
        pos += 1 + body[pos]
        # extensions
        if pos + 2 > len(body):
            return ""
        ext_end = min(len(body),
                      pos + 2 + int.from_bytes(body[pos:pos + 2], "big"))
        pos += 2
        while pos + 4 <= ext_end:
            ext_type = int.from_bytes(body[pos:pos + 2], "big")
            ext_len = int.from_bytes(body[pos + 2:pos + 4], "big")
            ext = body[pos + 4:pos + 4 + ext_len]
            if len(ext) < ext_len:
                pos += 4 + ext_len
                continue
            if ext_type == 0 and len(ext) >= 5:
                # server_name: list length(2), entry type(1)=0 host_name,
                # name length(2), name bytes
                name_len = int.from_bytes(ext[3:5], "big")
                name = ext[5:5 + name_len]
                if len(name) != name_len:
                    return ""
                return name.decode("idna").lower()
            pos += 4 + ext_len
    except Exception:
        return ""
    return ""


def extract_http_host(raw: bytes) -> str:
    """Host header from a plain-HTTP request, or ""."""
    try:
        if not raw.startswith(_HTTP_METHODS):
            return ""
        head = raw[:2048].split(b"\r\n\r\n", 1)[0]
        for line in head.split(b"\r\n")[1:]:
            if line.lower().startswith(b"host:"):
                host = line[5:].strip().decode("ascii", "ignore")
                return host.split(":")[0].lower()
    except Exception:
        return ""
    return ""


def extract_dns_qname(pkt) -> str:
    """Query name from a packet's DNS question layer, or ""."""
    try:
        qname = pkt[DNSQR].qname
        if isinstance(qname, bytes):
            qname = qname.decode("utf-8", "ignore")
        return str(qname).rstrip(".").lower()
    except Exception:
        return ""


def _dns_entropy(label: str) -> float:
    """Shannon entropy of a DNS label, in bits. Random-looking labels
    (data exfiltration, DGAs) score high; dictionary words score low."""
    if not label:
        return 0.0
    counts = defaultdict(int)
    for ch in label:
        counts[ch] += 1
    length = len(label)
    return -sum(
        (c / length) * math.log2(c / length) for c in counts.values()
    )


class PacketSniffer:
    def __init__(
        self,
        packet_queue: Queue,
        alert_queue: Queue,
        session_id: str,
        filter_exp: str | None = None,
        iface: str | None = None,
        time_window: int = 10,
        max_ports_scanned: int = 5,
        max_packets_flood: int = 1500,
        max_syn_flood: int = 500,
        max_ssh_attempts: int = 8,
    ) -> None:
        self.packet_queue      = packet_queue
        self.alert_queue       = alert_queue
        self.session_id        = session_id
        self.time_window       = time_window
        self.max_ports_scanned = max_ports_scanned
        self.max_packets_flood = max_packets_flood
        self.max_syn_flood     = max_syn_flood
        self.max_ssh_attempts  = max_ssh_attempts

        # iface is pre-validated by the API layer (is_valid_interface check)
        # so we trust it here but still default to None (all interfaces)
        self.iface: str | None = iface or None

        # Sanitise BPF filter — whitelist only
        if filter_exp and filter_exp.strip().lower() in VALID_BPF_FILTERS:
            self.filter: str | None = filter_exp.strip().lower()
        else:
            self.filter = None

        self._connections:    defaultdict[str, set] = defaultdict(set)
        self._packet_counts:  defaultdict[str, int]  = defaultdict(int)
        self._syn_counts:     defaultdict[str, int]  = defaultdict(int)
        self._ssh_syn_counts: defaultdict[str, int]  = defaultdict(int)
        self._arp_table:      dict[str, str]         = {}  # IP -> MAC, persistent
        self._alerted_ips:    set[str]               = set()
        self._last_cleanup:   float                  = time.time()
        self.running:         bool                   = False
        self._thread:         Thread | None          = None

        # ML NIDS components
        self.flow_aggregator = FlowAggregator(flow_timeout=15.0)
        self.model_loader = NIDSModelLoader()
        self._alerted_ml_flows: set[str]             = set()


    # ── Public control ─────────────────────────────────────────────── #

    def start(self) -> None:
        self.running = True
        self._thread = Thread(target=self._sniff_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.running = False

    def update_settings(
        self,
        filter_exp:        str | None = None,
        time_window:       int | None = None,
        max_ports_scanned: int | None = None,
        max_packets_flood: int | None = None,
        max_syn_flood:     int | None = None,
    ) -> None:
        if filter_exp is not None:
            cleaned = filter_exp.strip().lower()
            self.filter = cleaned if cleaned in VALID_BPF_FILTERS else None
        if time_window is not None and time_window > 0:
            self.time_window = time_window
        if max_ports_scanned is not None and max_ports_scanned > 0:
            self.max_ports_scanned = max_ports_scanned
        if max_packets_flood is not None and max_packets_flood > 0:
            self.max_packets_flood = max_packets_flood
        if max_syn_flood is not None and max_syn_flood > 0:
            self.max_syn_flood = max_syn_flood

    def _emit_alert(self, ts: str, src_ip: str, alert_type: str, msg: str) -> None:
        """Push an alert tuple, tagging blocklisted source IPs."""
        alert, _flagged = enrich_alert(
            (ts, src_ip, alert_type, msg, self.session_id)
        )
        self.alert_queue.put(alert)

    # ── Internal loop ──────────────────────────────────────────────── #

    def _sniff_loop(self) -> None:
        try:
            kwargs: dict = {
                "prn":         self._packet_callback,
                "store":       0,
                "stop_filter": lambda _pkt: not self.running,
            }
            if self.filter:
                kwargs["filter"] = self.filter
            if self.iface:
                kwargs["iface"] = self.iface
            sniff(**kwargs)
        except Exception as exc:
            print(f"[PLEXUS/sniffer] Error: {exc}")

    def _packet_callback(self, pkt) -> None:
        if not self.running:
            return

        ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime())

        # ── ARP spoofing detection (layer-2; ARP packets carry no IP) ─── #
        if ARP in pkt:
            self._check_arp(pkt, ts)

        # IPv4 or IPv6 — before 2026-12-09 this gate accepted only
        # IPv4, so every IPv6 packet was dropped here: invisible to
        # the packet log, the detectors and the Websites/DNS views,
        # while macOS prefers IPv6 whenever a site publishes AAAA.
        if IP in pkt:
            ip_layer = pkt[IP]
            ttl = ip_layer.ttl
        elif IPv6 in pkt:
            ip_layer = pkt[IPv6]
            ttl = ip_layer.hlim  # hop limit, stored in the ttl column
        else:
            return

        src_ip   = _canonical_ip(ip_layer.src)
        dst_ip   = _canonical_ip(ip_layer.dst)
        length   = len(pkt)
        protocol = "IP"
        src_port = 0
        dst_port = 0
        flags    = ""
        checksum = 0

        if TCP in pkt:
            protocol = "TCP"
            src_port = int(pkt[TCP].sport)
            dst_port = int(pkt[TCP].dport)
            flags    = str(pkt[TCP].flags)
            checksum = int(pkt[TCP].chksum) if pkt[TCP].chksum else 0
        elif UDP in pkt:
            protocol = "UDP"
            src_port = int(pkt[UDP].sport)
            try:
                dst_port = int(pkt[UDP].dport)
            except Exception:
                dst_port = 0
            checksum = int(pkt[UDP].chksum) if pkt[UDP].chksum else 0
        elif ICMP in pkt:
            protocol = "ICMP"
            checksum = int(pkt[ICMP].chksum) if pkt[ICMP].chksum else 0

        # Grab up to 32 bytes of payload as a hex string for the detail pane
        try:
            raw_payload = bytes(ip_layer.payload)[:32]
            payload_hex = raw_payload.hex()
        except Exception:
            payload_hex = ""

        # -- Website-visit extraction: DNS query name / TLS SNI / HTTP
        # Host, stored per packet so the Websites and DNS views can
        # aggregate visits without re-reading payloads.
        domain, domain_source = "", ""
        try:
            if UDP in pkt and dst_port == 53 and DNS in pkt and DNSQR in pkt:
                domain = extract_dns_qname(pkt)
                if domain:
                    domain_source = "dns"
            elif TCP in pkt:
                tcp_raw = bytes(pkt[TCP].payload)
                if tcp_raw:
                    domain = extract_tls_sni(tcp_raw)
                    if domain:
                        domain_source = "sni"
                    else:
                        domain = extract_http_host(tcp_raw)
                        if domain:
                            domain_source = "http"
        except Exception:
            domain, domain_source = "", ""

        self.packet_queue.put((
            ts, src_ip, dst_ip, src_port, dst_port,
            length, protocol, flags, ttl, checksum,
            payload_hex, self.session_id,
            domain, domain_source,
        ))

        # ── ML-based NIDS Detection ─────────────────────────────────── #
        try:
            res = self.flow_aggregator.process_packet(pkt, time.time())
            if res:
                flow_key, features = res
                if flow_key not in self._alerted_ml_flows:
                    is_attack, prob = self.model_loader.predict(features)
                    if is_attack:
                        alert_msg = (
                            f"ML NIDS detected Attack on flow {flow_key} "
                            f"(Confidence: {prob * 100:.2f}%)"
                        )
                        # Laya second opinion (beta): independent calibrated
                        # verdict from the decision model. Purely additive —
                        # any failure leaves the alert exactly as before.
                        if laya_second_opinion is not None:
                            try:
                                verdict = laya_second_opinion(flow_key, protocol, features)
                                if verdict:
                                    alert_msg += f" | {verdict}"
                            except Exception as laya_err:
                                print(f"[PLEXUS/sniffer/Laya] second opinion failed: {laya_err}")
                        self._emit_alert(ts, src_ip, "ML NIDS Anomaly", alert_msg)
                        self._alerted_ml_flows.add(flow_key)
        except Exception as ml_err:
            print(f"[PLEXUS/sniffer/ML] Inference Error: {ml_err}")

        # ── Rule-based Anomaly detection ────────────────────────────── #
        # Loopback chatter (browser ↔ Vite, frontend ↔ backend API/WS) is
        # not hostile — never count it toward scan/flood heuristics, or
        # PLEXUS flags its own dashboard as a port scanner. Packets are
        # still logged below; only the detection is skipped.
        is_loopback = src_ip.startswith("127.") or src_ip == "::1"

        if not is_loopback:
            # ── Direction-aware accounting (2026-12-09) ─────────────── #
            # Scan/flood heuristics count connection initiations and
            # request-side traffic, never response traffic. A server's
            # replies are a download, not an attack: before this change,
            # CDN responses fired "Port Scanning" (replies land on many
            # local ephemeral ports, read as ports probed) and
            # "Flooding" (a fast download crosses the packet threshold),
            # and the host's own outbound bursts flagged the host itself
            # (2026-12-04: 222 false alerts; 2026-12-07: Fastly/Akamai
            # plus own-IP alerts).
            is_bare_syn = False
            counts_toward_flood = True
            if TCP in pkt:
                tcp_flags = int(pkt[TCP].flags)
                is_bare_syn = bool(tcp_flags & 0x02 and not tcp_flags & 0x10)
                if tcp_flags & 0x10:
                    # Established-flow data, either direction.
                    counts_toward_flood = False
            elif UDP in pkt and src_port in (53, 443):
                # DNS / QUIC server responses.
                counts_toward_flood = False

            if is_bare_syn:
                self._connections[src_ip].add(dst_port)
            if counts_toward_flood:
                self._packet_counts[src_ip] += 1

            # ── SYN-flood accounting: bare SYNs (SYN set, ACK not set) ── #
            if is_bare_syn:
                self._syn_counts[src_ip] += 1
                # SSH brute-force accounting: a bare SYN to port 22
                # is one connection attempt — count attempts, not
                # packets, so a single session's data flow (ACK set)
                # never inflates the count.
                if dst_port == 22:
                    self._ssh_syn_counts[src_ip] += 1

            # ── DNS-tunneling heuristic on outbound queries ───────────── #
            if UDP in pkt and dst_port == 53 and DNS in pkt and DNSQR in pkt:
                self._check_dns(pkt, ts, src_ip)


        now = time.time()
        if now - self._last_cleanup > self.time_window:
            self._connections.clear()
            self._packet_counts.clear()
            self._syn_counts.clear()
            self._ssh_syn_counts.clear()
            self._alerted_ips.clear()
            self._last_cleanup = now

        port_key  = src_ip
        flood_key = f"{src_ip}__flood"
        syn_key   = f"{src_ip}__synflood"

        if (
            len(self._connections[src_ip]) > self.max_ports_scanned
            and port_key not in self._alerted_ips
        ):
            msg = (
                f"Port scanning detected from {src_ip} "
                f"({len(self._connections[src_ip])} ports in {self.time_window}s)"
            )
            self._emit_alert(ts, src_ip, "Port Scanning", msg)
            self._alerted_ips.add(port_key)

        if (
            self._packet_counts[src_ip] > self.max_packets_flood
            and flood_key not in self._alerted_ips
        ):
            msg = (
                f"Traffic flooding from {src_ip} "
                f"({self._packet_counts[src_ip]} packets in {self.time_window}s)"
            )
            self._emit_alert(ts, src_ip, "Flooding", msg)
            self._alerted_ips.add(flood_key)

        if (
            self._syn_counts[src_ip] >= self.max_syn_flood
            and syn_key not in self._alerted_ips
        ):
            msg = (
                f"SYN flood detected from {src_ip} "
                f"({self._syn_counts[src_ip]} SYNs in {self.time_window}s)"
            )
            self._emit_alert(ts, src_ip, "SYN Flood", msg)
            self._alerted_ips.add(syn_key)

        ssh_key = f"{src_ip}__sshbrute"
        if (
            self._ssh_syn_counts[src_ip] >= self.max_ssh_attempts
            and ssh_key not in self._alerted_ips
        ):
            msg = (
                f"SSH brute-force pattern from {src_ip} "
                f"({self._ssh_syn_counts[src_ip]} connection attempts "
                f"to port 22 in {self.time_window}s)"
            )
            self._emit_alert(ts, src_ip, "SSH Brute Force", msg)
            self._alerted_ips.add(ssh_key)

    # ── Phase-2 detections ─────────────────────────────────────────── #

    def _check_arp(self, pkt, ts: str) -> None:
        """ARP-spoofing detection: alert when a known IP is suddenly
        claimed by a different MAC (possible MITM). First sightings are
        learned quietly; 0.0.0.0 claims are ignored."""
        try:
            arp = pkt[ARP]
            if int(arp.op) != 2:  # only replies ("is-at") make claims
                return
            claimed_ip  = str(arp.psrc)
            claimed_mac = str(arp.hwsrc).lower()
        except Exception:
            return
        if not claimed_ip or claimed_ip == "0.0.0.0":
            return
        known_mac = self._arp_table.get(claimed_ip)
        if known_mac is None:
            self._arp_table[claimed_ip] = claimed_mac  # learn first sighting
            return
        if known_mac != claimed_mac:
            key = f"{claimed_ip}__arpspoof"
            if key not in self._alerted_ips:
                msg = (
                    f"ARP spoofing detected: {claimed_ip} claimed by "
                    f"{claimed_mac} (was {known_mac}) — possible MITM"
                )
                self._emit_alert(ts, claimed_ip, "ARP Spoofing", msg)
                self._alerted_ips.add(key)
            self._arp_table[claimed_ip] = claimed_mac  # track latest claim

    def _check_dns(self, pkt, ts: str, src_ip: str) -> None:
        """DNS-tunneling heuristic: alert on queries whose qname is too
        long, has too many labels, or whose leftmost label has high
        Shannon entropy (data exfiltration / DGA lookalike)."""
        try:
            qname = pkt[DNSQR].qname
            if isinstance(qname, bytes):
                qname = qname.decode("utf-8", errors="ignore")
            qname = qname.rstrip(".")
        except Exception:
            return
        labels = qname.split(".")
        # Benign long-name families — exempt before the heuristic:
        # reverse-DNS (.in-addr.arpa / .ip6.arpa), mDNS (.local) and
        # service-discovery names (underscore labels, RFC 6763) are
        # legitimately long and many-labelled. The live false positive
        # was lb._dns-sd._udp.0.106.252.10.in-addr.arpa (2026-12-02):
        # macOS Bonjour, not tunneling. Tunneling payloads use data
        # labels, not underscore service labels, so the exemption
        # cannot hide an exfiltration channel.
        lower = qname.lower()
        if (
            lower.endswith((".in-addr.arpa", ".ip6.arpa", ".local"))
            or any(lbl.startswith("_") for lbl in labels)
        ):
            return
        suspicious = (
            len(qname) > DNS_QNAME_LEN_THRESHOLD
            or len(labels) > DNS_LABEL_COUNT_THRESHOLD
            or (labels and _dns_entropy(labels[0]) > DNS_ENTROPY_THRESHOLD)
        )
        if suspicious:
            key = f"{src_ip}__dnstunnel"
            if key not in self._alerted_ips:
                msg = (
                    f"Possible DNS tunneling from {src_ip} "
                    f"(suspicious query: {qname[:64]})"
                )
                self._emit_alert(ts, src_ip, "DNS Tunneling", msg)
                self._alerted_ips.add(key)
