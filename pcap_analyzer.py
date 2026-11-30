"""PCAP analyzer (ala Wireshark) untuk CyberHunt Toolkit.

Mendukung file .pcap dan .pcapng, parsing Ethernet/IPv4/IPv6/TCP/UDP/ICMP/ARP,
deteksi kredensial cleartext, HTTP, TLS SNI, DNS, ARP spoofing, dan port scan.
"""

from __future__ import annotations

import binascii
import csv
import json
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional

try:
    import dpkt
except ImportError:  # pragma: no cover - ditangani di GUI
    dpkt = None


TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20

DNS_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR",
    15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 255: "ANY",
}

CLEARTEXT_PORTS = {
    21: "FTP", 23: "Telnet", 25: "SMTP", 80: "HTTP", 110: "POP3",
    143: "IMAP", 389: "LDAP", 445: "SMB", 1433: "MSSQL",
    3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 11211: "Memcached",
}


@dataclass
class PacketInfo:
    index: int
    timestamp: float
    src: str
    dst: str
    sport: int
    dport: int
    proto: str
    length: int
    info: str
    src_mac: str = ""
    dst_mac: str = ""
    flags: str = ""
    payload: bytes = b""
    raw: bytes = b""
    detail: str = ""
    seq: int = 0
    ack: int = 0


@dataclass
class PcapFinding:
    level: str  # critical | warning | info
    title: str
    detail: str
    packet_index: int = 0
    timestamp: float = 0.0


@dataclass
class Conversation:
    src: str
    sport: int
    dst: str
    dport: int
    proto: str
    packets: int = 0
    bytes: int = 0
    start: float = 0.0
    end: float = 0.0

    @property
    def duration(self) -> float:
        return max(0.0, self.end - self.start)


@dataclass
class PcapAnalysis:
    path: str
    packets: list[PacketInfo] = field(default_factory=list)
    findings: list[PcapFinding] = field(default_factory=list)
    conversations: list[Conversation] = field(default_factory=list)
    protocol_hierarchy: dict[str, dict] = field(default_factory=dict)
    dns_queries: list[dict] = field(default_factory=list)
    tls_sni: list[dict] = field(default_factory=list)
    http_requests: list[dict] = field(default_factory=list)
    credentials: list[dict] = field(default_factory=list)
    start_time: float = 0.0
    end_time: float = 0.0
    total_bytes: int = 0
    linktype: int = 1
    errors: list[str] = field(default_factory=list)

    @property
    def duration(self) -> float:
        return max(0.0, self.end_time - self.start_time)

    @property
    def packet_count(self) -> int:
        return len(self.packets)


def _mac(value: bytes) -> str:
    return ":".join(f"{byte:02x}" for byte in value) if value else ""


def _tcp_flags(flags: int) -> str:
    names = []
    for bit, label in (
        (TCP_SYN, "SYN"), (TCP_ACK, "ACK"), (TCP_FIN, "FIN"),
        (TCP_RST, "RST"), (TCP_PSH, "PSH"), (TCP_URG, "URG"),
    ):
        if flags & bit:
            names.append(label)
    return ",".join(names)


def _parse_tls_sni(data: bytes) -> str:
    """Ambil SNI dari TLS ClientHello."""
    if len(data) < 6 or data[0] != 0x16:
        return ""
    try:
        hs = data[5:]
        if not hs or hs[0] != 0x01:
            return ""
        p = 4 + 2 + 32  # handshake header + version + random
        session_len = hs[p]
        p += 1 + session_len
        cipher_len = int.from_bytes(hs[p:p + 2], "big")
        p += 2 + cipher_len
        comp_len = hs[p]
        p += 1 + comp_len
        ext_len = int.from_bytes(hs[p:p + 2], "big")
        p += 2
        end = min(len(hs), p + ext_len)
        while p + 4 <= end:
            ext_type = int.from_bytes(hs[p:p + 2], "big")
            ext_size = int.from_bytes(hs[p + 2:p + 4], "big")
            p += 4
            if ext_type == 0:  # server_name
                q = p + 2
                if q + 3 <= len(hs):
                    name_len = int.from_bytes(hs[q + 1:q + 3], "big")
                    raw = hs[q + 3:q + 3 + name_len]
                    return raw.decode("ascii", "replace").rstrip(".")
            p += ext_size
    except (IndexError, ValueError):
        return ""
    return ""


def _parse_http_request(payload: bytes) -> tuple[str, dict]:
    text = payload.decode("iso-8859-1", "replace")
    lines = text.split("\r\n")
    first = lines[0] if lines else ""
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            break
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return first, headers


def _parse_http_response(payload: bytes) -> tuple[str, dict]:
    return _parse_http_request(payload)


def _http_basic_decode(value: str) -> str:
    try:
        import base64
        return base64.b64decode(value, validate=True).decode("utf-8", "replace")
    except Exception:
        return ""


def _extract_credentials(
    port: int, payload: bytes, src: str, dst: str, index: int, ts: float,
) -> list[dict]:
    found = []
    text = payload.decode("iso-8859-1", "replace")
    lower = text.lower()

    if port in (80, 8080, 8000, 8888, 3000, 5000):
        _, headers = _parse_http_request(payload)
        auth = headers.get("authorization", "")
        if auth.lower().startswith("basic "):
            decoded = _http_basic_decode(auth.split(None, 1)[1])
            if decoded:
                found.append({
                    "type": "HTTP Basic Auth", "src": src, "dst": dst,
                    "value": decoded, "packet": index, "timestamp": ts,
                })
        if lower.startswith("post "):
            body = text.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in text else ""
            if re.search(r"(password|passwd|pwd|pass)=", body, re.I):
                found.append({
                    "type": "HTTP form (password di body)", "src": src,
                    "dst": dst, "value": body[:300], "packet": index,
                    "timestamp": ts,
                })

    if port == 21:
        for line in text.splitlines():
            if line.upper().startswith(("USER ", "PASS ")):
                found.append({
                    "type": "FTP cleartext", "src": src, "dst": dst,
                    "value": line.strip(), "packet": index, "timestamp": ts,
                })

    if port == 110:
        for line in text.splitlines():
            if line.upper().startswith(("USER ", "PASS ")):
                found.append({
                    "type": "POP3 cleartext", "src": src, "dst": dst,
                    "value": line.strip(), "packet": index, "timestamp": ts,
                })

    if port == 143:
        for line in text.splitlines():
            if line.upper().startswith("LOGIN "):
                found.append({
                    "type": "IMAP LOGIN cleartext", "src": src, "dst": dst,
                    "value": line.strip(), "packet": index, "timestamp": ts,
                })

    if port in (25, 587):
        for line in text.splitlines():
            if line.upper().startswith(("AUTH PLAIN", "AUTH LOGIN")):
                found.append({
                    "type": "SMTP AUTH cleartext", "src": src, "dst": dst,
                    "value": line.strip(), "packet": index, "timestamp": ts,
                })

    if port == 23 and ("login:" in lower or "password:" in lower):
        found.append({
            "type": "Telnet login prompt", "src": src, "dst": dst,
            "value": text.strip()[:200], "packet": index, "timestamp": ts,
        })

    return found


def _packet_detail(
    eth, ip, transport, sport: int, dport: int, proto: str, payload: bytes,
    src_text: str = "", dst_text: str = "",
) -> str:
    lines = []
    if eth is not None:
        lines.append(f"Ethernet: {_mac(eth.src)} -> {_mac(eth.dst)}")
    if ip is not None:
        lines.append(
            f"IP: {src_text or ip.src} -> {dst_text or ip.dst}  "
            f"TTL={getattr(ip, 'ttl', '-')}"
        )
    if transport is not None:
        if proto == "TCP":
            lines.append(
                f"TCP: {sport} -> {dport}  flags={_tcp_flags(transport.flags)}  "
                f"seq={transport.seq} ack={transport.ack} win={transport.win}"
            )
        elif proto == "UDP":
            lines.append(f"UDP: {sport} -> {dport}  len={transport.ulen}")
    if payload:
        preview = payload[:512]
        hexdump = binascii.hexlify(preview, sep=b" ").decode("ascii")
        text = preview.decode("utf-8", "replace")
        lines.append(f"Payload ({len(payload)} bytes):")
        lines.append(text[:512])
        lines.append("Hex:")
        lines.append(hexdump)
    return "\n".join(lines)


def packet_from_frame(
    index: int, timestamp: float, buf: bytes, linktype: int = 1,
) -> PacketInfo:
    """Parse satu frame (live capture / pcap) menjadi PacketInfo.

    Dipakai oleh Live Capture supaya tabel paket bisa terisi real-time tanpa
    harus menulis lalu membaca ulang file.
    """
    if dpkt is None:
        raise RuntimeError("dpkt belum terinstall. Jalankan: pip install dpkt")

    eth = None
    ip = None
    transport = None
    src = dst = ""
    sport = dport = 0
    proto = "OTHER"
    payload = b""
    src_mac = dst_mac = ""
    flags = ""
    seq_val = ack_val = 0
    info = ""

    try:
        if linktype == 1:
            eth = dpkt.ethernet.Ethernet(buf)
            src_mac, dst_mac = _mac(eth.src), _mac(eth.dst)
            data = eth.data
            while isinstance(data, getattr(dpkt.ethernet, "VLANtag8021Q", ())):
                data = data.data
        elif linktype == 0:  # DLT_NULL
            data = dpkt.ip.IP(buf[4:])
        elif linktype in (12, 101, 228):  # DLT_RAW / LINKTYPE_IPV4
            data = dpkt.ip.IP(buf)
        elif linktype == 229:  # LINKTYPE_IPV6
            data = dpkt.ip6.IP6(buf)
        elif linktype == 113:  # LINUX_SLL
            data = dpkt.ip.IP(buf[16:])
        elif linktype == 276:  # LINUX_SLL2
            data = dpkt.ip.IP(buf[20:])
        else:
            eth = dpkt.ethernet.Ethernet(buf)
            src_mac, dst_mac = _mac(eth.src), _mac(eth.dst)
            data = eth.data
            while isinstance(data, getattr(dpkt.ethernet, "VLANtag8021Q", ())):
                data = data.data

        if isinstance(data, dpkt.ip.IP):
            ip = data
            src = socket.inet_ntoa(ip.src)
            dst = socket.inet_ntoa(ip.dst)
            if isinstance(ip.data, dpkt.tcp.TCP):
                transport = ip.data
                proto = "TCP"
                sport, dport = transport.sport, transport.dport
                payload = transport.data
                flags = _tcp_flags(transport.flags)
                seq_val, ack_val = transport.seq, transport.ack
            elif isinstance(ip.data, dpkt.udp.UDP):
                transport = ip.data
                proto = "UDP"
                sport, dport = transport.sport, transport.dport
                payload = transport.data
            elif isinstance(ip.data, dpkt.icmp.ICMP):
                proto = "ICMP"
                transport = ip.data
        elif isinstance(data, dpkt.ip6.IP6):
            ip = data
            src = socket.inet_ntop(socket.AF_INET6, ip.src)
            dst = socket.inet_ntop(socket.AF_INET6, ip.dst)
            if isinstance(ip.data, dpkt.tcp.TCP):
                transport = ip.data
                proto = "TCP"
                sport, dport = transport.sport, transport.dport
                payload = transport.data
                flags = _tcp_flags(transport.flags)
                seq_val, ack_val = transport.seq, transport.ack
            elif isinstance(ip.data, dpkt.udp.UDP):
                transport = ip.data
                proto = "UDP"
                sport, dport = transport.sport, transport.dport
                payload = transport.data
        elif isinstance(data, dpkt.arp.ARP):
            proto = "ARP"
            src = socket.inet_ntoa(data.spa)
            dst = socket.inet_ntoa(data.tpa)
            src_mac, dst_mac = _mac(data.sha), _mac(data.tha)
            op = "request" if data.op == dpkt.arp.ARP_OP_REQUEST else "reply"
            info = f"ARP {op} {src} -> {dst}"
        else:
            info = f"Ethernet type=0x{eth.type:04x}" if eth is not None else "Packet"
    except Exception:
        info = "Unparsed packet"

    if proto == "TCP":
        if payload.startswith(
            (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ",
             b"OPTIONS ", b"PATCH ")
        ):
            first, _headers = _parse_http_request(payload)
            info = f"HTTP Request: {first[:160]}"
        elif payload.startswith(b"HTTP/"):
            first, _headers = _parse_http_response(payload)
            info = f"HTTP Response: {first[:160]}"
        elif payload.startswith(b"\x16\x03"):
            sni = _parse_tls_sni(payload)
            info = f"TLS Handshake {('SNI=' + sni) if sni else ''}".strip()
        else:
            info = f"{sport} -> {dport} [{flags}] Len={len(payload)}"
    elif proto == "UDP":
        if 53 in (sport, dport) and payload:
            try:
                dns = dpkt.dns.DNS(payload)
                qnames = []
                for question in dns.qd:
                    name = (
                        question.name.decode("ascii", "replace")
                        if isinstance(question.name, bytes)
                        else str(question.name)
                    )
                    qnames.append(name)
                info = (
                    f"DNS {'Response' if dns.qr else 'Query'}: "
                    f"{', '.join(qnames)[:120]}"
                )
            except Exception:
                info = f"DNS {sport} -> {dport} Len={len(payload)}"
        elif 123 in (sport, dport):
            info = f"NTP {sport} -> {dport}"
        else:
            info = f"{sport} -> {dport} Len={len(payload)}"
    elif proto == "ICMP":
        info = "ICMP"
    elif proto == "ARP":
        info = info or "ARP"
    else:
        info = info or f"{proto} packet"

    return PacketInfo(
        index=index, timestamp=timestamp, src=src, dst=dst,
        sport=sport, dport=dport, proto=proto, length=len(buf),
        info=info, src_mac=src_mac, dst_mac=dst_mac,
        flags=flags, payload=payload, raw=buf,
        detail=_packet_detail(
            eth, ip, transport, sport, dport, proto, payload, src, dst
        ),
        seq=seq_val, ack=ack_val,
    )


def parse_pcap(
    path: str,
    progress: Optional[Callable[[int, int], None]] = None,
) -> PcapAnalysis:
    """Parse file pcap/pcapng dan kembalikan analisis lengkap."""
    if dpkt is None:
        raise RuntimeError("dpkt belum terinstall. Jalankan: pip install dpkt")

    analysis = PcapAnalysis(path=path)
    reader = None
    handle = None
    try:
        handle = open(path, "rb")
        head = handle.read(4)
        handle.seek(0)
        if head == b"\x0a\x0d\x0d\x0a":
            reader = dpkt.pcapng.Reader(handle)
        else:
            reader = dpkt.pcap.Reader(handle)
    except Exception as exc:
        analysis.errors.append(f"Gagal membuka pcap: {exc}")
        if handle:
            handle.close()
        return analysis

    ip_to_macs: dict[str, set[str]] = {}
    conv_map: dict[tuple, Conversation] = {}
    syn_events: dict[str, list[tuple[float, int]]] = {}
    dns_names: dict[str, int] = {}
    http_count = 0

    try:
        for index, (ts, buf) in enumerate(reader, start=1):
            if index == 1:
                analysis.start_time = ts
                try:
                    analysis.linktype = reader.datalink()
                except Exception:
                    pass
            analysis.end_time = ts
            analysis.total_bytes += len(buf)

            eth = None
            ip = None
            transport = None
            src = dst = ""
            sport = dport = 0
            proto = "OTHER"
            payload = b""
            src_mac = dst_mac = ""
            flags = ""
            seq_val = ack_val = 0
            info = ""

            try:
                eth = dpkt.ethernet.Ethernet(buf)
                src_mac, dst_mac = _mac(eth.src), _mac(eth.dst)
                data = eth.data
                # VLAN unwrap
                while isinstance(data, getattr(dpkt.ethernet, "VLANtag8021Q", ())):
                    data = data.data
                if isinstance(data, dpkt.ip.IP):
                    ip = data
                    src = socket.inet_ntoa(ip.src)
                    dst = socket.inet_ntoa(ip.dst)
                    if isinstance(ip.data, dpkt.tcp.TCP):
                        transport = ip.data
                        proto = "TCP"
                        sport, dport = transport.sport, transport.dport
                        payload = transport.data
                        flags = _tcp_flags(transport.flags)
                        seq_val, ack_val = transport.seq, transport.ack
                    elif isinstance(ip.data, dpkt.udp.UDP):
                        transport = ip.data
                        proto = "UDP"
                        sport, dport = transport.sport, transport.dport
                        payload = transport.data
                    elif isinstance(ip.data, dpkt.icmp.ICMP):
                        proto = "ICMP"
                        transport = ip.data
                elif isinstance(data, dpkt.ip6.IP6):
                    ip = data
                    src = socket.inet_ntop(socket.AF_INET6, ip.src)
                    dst = socket.inet_ntop(socket.AF_INET6, ip.dst)
                    if isinstance(ip.data, dpkt.tcp.TCP):
                        transport = ip.data
                        proto = "TCP"
                        sport, dport = transport.sport, transport.dport
                        payload = transport.data
                        flags = _tcp_flags(transport.flags)
                        seq_val, ack_val = transport.seq, transport.ack
                    elif isinstance(ip.data, dpkt.udp.UDP):
                        transport = ip.data
                        proto = "UDP"
                        sport, dport = transport.sport, transport.dport
                        payload = transport.data
                elif isinstance(data, dpkt.arp.ARP):
                    proto = "ARP"
                    src = socket.inet_ntoa(data.spa)
                    dst = socket.inet_ntoa(data.tpa)
                    src_mac, dst_mac = _mac(data.sha), _mac(data.tha)
                    ip_to_macs.setdefault(src, set()).add(src_mac)
                    op = "request" if data.op == dpkt.arp.ARP_OP_REQUEST else "reply"
                    info = f"ARP {op} {src} -> {dst}"
                else:
                    info = f"Ethernet type=0x{eth.type:04x}"
            except Exception:
                info = "Unparsed packet"

            # Info string
            if proto == "TCP":
                if payload.startswith(b"GET ") or payload.startswith(b"POST ") or \
                   payload.startswith(b"HEAD ") or payload.startswith(b"PUT ") or \
                   payload.startswith(b"DELETE ") or payload.startswith(b"OPTIONS ") or \
                   payload.startswith(b"PATCH "):
                    first, headers = _parse_http_request(payload)
                    info = f"HTTP Request: {first[:160]}"
                    http_count += 1
                    analysis.http_requests.append({
                        "timestamp": ts, "src": src, "dst": dst,
                        "sport": sport, "dport": dport,
                        "request": first[:300],
                        "host": headers.get("host", ""),
                        "user_agent": headers.get("user-agent", ""),
                        "packet": index,
                    })
                elif payload.startswith(b"HTTP/"):
                    first, _ = _parse_http_response(payload)
                    info = f"HTTP Response: {first[:160]}"
                elif payload.startswith(b"\x16\x03"):
                    sni = _parse_tls_sni(payload)
                    info = f"TLS Handshake {('SNI=' + sni) if sni else ''}".strip()
                    if sni:
                        analysis.tls_sni.append({
                            "timestamp": ts, "src": src, "dst": dst,
                            "sni": sni, "packet": index,
                        })
                else:
                    info = f"{sport} -> {dport} [{flags}] Len={len(payload)}"
            elif proto == "UDP":
                if 53 in (sport, dport) and payload:
                    try:
                        dns = dpkt.dns.DNS(payload)
                        qnames = []
                        for q in dns.qd:
                            qname = q.name.decode("ascii", "replace") if isinstance(q.name, bytes) else str(q.name)
                            qnames.append(qname)
                            qtype = DNS_TYPES.get(q.type, str(q.type))
                            analysis.dns_queries.append({
                                "timestamp": ts, "src": src, "dst": dst,
                                "query": qname, "type": qtype,
                                "response": bool(dns.qr), "packet": index,
                            })
                            dns_names[qname] = dns_names.get(qname, 0) + 1
                        info = f"DNS {'Response' if dns.qr else 'Query'}: {', '.join(qnames)[:120]}"
                    except Exception:
                        info = f"DNS {sport} -> {dport} Len={len(payload)}"
                elif 123 in (sport, dport):
                    info = f"NTP {sport} -> {dport}"
                else:
                    info = f"{sport} -> {dport} Len={len(payload)}"
            elif proto == "ICMP":
                info = "ICMP"
            elif proto == "ARP":
                info = info or "ARP"
            else:
                info = info or f"{proto} packet"

            pkt = PacketInfo(
                index=index, timestamp=ts, src=src, dst=dst,
                sport=sport, dport=dport, proto=proto, length=len(buf),
                info=info, src_mac=src_mac, dst_mac=dst_mac,
                flags=flags, payload=payload, raw=buf,
                detail=_packet_detail(
                    eth, ip, transport, sport, dport, proto, payload, src, dst
                ),
                seq=seq_val, ack=ack_val,
            )
            analysis.packets.append(pkt)

            # Protocol hierarchy
            bucket = analysis.protocol_hierarchy.setdefault(
                proto, {"packets": 0, "bytes": 0}
            )
            bucket["packets"] += 1
            bucket["bytes"] += len(buf)

            # Conversation
            key = (src, sport, dst, dport, proto)
            conv = conv_map.get(key)
            if conv is None:
                conv = Conversation(src, sport, dst, dport, proto, start=ts, end=ts)
                conv_map[key] = conv
                analysis.conversations.append(conv)
            conv.packets += 1
            conv.bytes += len(buf)
            conv.end = ts

            # Credentials
            if payload and (dport in CLEARTEXT_PORTS or sport in CLEARTEXT_PORTS):
                port = dport if dport in CLEARTEXT_PORTS else sport
                creds = _extract_credentials(port, payload, src, dst, index, ts)
                analysis.credentials.extend(creds)

            # ARP spoof tracking
            if proto == "ARP":
                ip_to_macs.setdefault(src, set()).add(src_mac)

            # SYN tracking for port scan / flood
            if proto == "TCP" and flags and "SYN" in flags and "ACK" not in flags:
                syn_events.setdefault(src, []).append((ts, dport))

            if progress and index % 200 == 0:
                progress(index, 0)

    except Exception as exc:
        analysis.errors.append(f"Parsing error di packet: {exc}")
    finally:
        if handle:
            handle.close()

    # Findings
    if analysis.credentials:
        analysis.findings.append(PcapFinding(
            "critical", "Kredensial cleartext terdeteksi",
            f"{len(analysis.credentials)} kredensial dikirim tanpa enkripsi. "
            "Gunakan TLS/SSH dan rotate kredensial.",
        ))

    if http_count:
        analysis.findings.append(PcapFinding(
            "warning", "Trafik HTTP tanpa enkripsi",
            f"{http_count} request HTTP terdeteksi. Data bisa disadap/diubah.",
        ))

    for ip_addr, macs in ip_to_macs.items():
        if len(macs) > 1 and ip_addr not in ("0.0.0.0", "255.255.255.255"):
            analysis.findings.append(PcapFinding(
                "critical", "Kemungkinan ARP spoofing",
                f"IP {ip_addr} dipetakan ke beberapa MAC: {', '.join(sorted(macs))}.",
            ))

    for src, events in syn_events.items():
        ports = {port for _, port in events}
        if len(ports) >= 20:
            analysis.findings.append(PcapFinding(
                "warning", "Kemungkinan port scan",
                f"{src} mengirim SYN ke {len(ports)} port berbeda.",
            ))
        if len(events) >= 100:
            analysis.findings.append(PcapFinding(
                "warning", "Kemungkinan SYN flood",
                f"{src} mengirim {len(events)} paket SYN.",
            ))

    for name, count in dns_names.items():
        if len(name) > 50 or (count > 20 and len(name) > 30):
            analysis.findings.append(PcapFinding(
                "warning", "DNS query mencurigakan",
                f"Query panjang/berulang: {name[:100]} ({count}x). "
                "Bisa indikasi DNS tunneling.",
            ))
            break

    analysis.conversations.sort(key=lambda c: c.bytes, reverse=True)
    return analysis


def _eval_condition(pkt: PacketInfo, cond: str) -> bool:
    cond = cond.strip().lower()
    if not cond:
        return True
    if cond in ("tcp", "udp", "icmp", "arp"):
        return pkt.proto.lower() == cond
    if cond == "dns":
        return "dns" in pkt.info.lower()
    if cond == "http":
        return "http" in pkt.info.lower()
    if cond == "tls":
        return "tls" in pkt.info.lower()

    if cond.startswith("contains"):
        value = cond[len("contains"):].strip()
        if value.startswith("=="):
            value = value[2:].strip()
        value = value.strip().strip('"').strip("'")
        if not value:
            return False
        text = (pkt.info + " " + pkt.payload.decode("iso-8859-1", "replace")).lower()
        return value in text

    for op in (">=", "<=", "==", "!=", ">", "<"):
        if op in cond:
            field, value = cond.split(op, 1)
            field = field.strip()
            value = value.strip().strip('"').strip("'")
            if field in ("ip", "addr", "ip.addr"):
                matched = value in (pkt.src.lower(), pkt.dst.lower())
                return not matched if op == "!=" else matched
            if field in ("src", "ip.src"):
                return pkt.src.lower() == value if op == "==" else pkt.src.lower() != value
            if field in ("dst", "ip.dst"):
                return pkt.dst.lower() == value if op == "==" else pkt.dst.lower() != value
            if field in ("port", "tcp.port", "udp.port"):
                matched = value.isdigit() and int(value) in (pkt.sport, pkt.dport)
                return not matched if op == "!=" else matched
            if field == "sport":
                return str(pkt.sport) == value
            if field == "dport":
                return str(pkt.dport) == value
            if field == "proto":
                return pkt.proto.lower() == value
            if field == "length":
                try:
                    number = int(value)
                except ValueError:
                    return False
                return {
                    ">": pkt.length > number, "<": pkt.length < number,
                    ">=": pkt.length >= number, "<=": pkt.length <= number,
                    "==": pkt.length == number, "!=": pkt.length != number,
                }[op]
            if field in ("flags", "tcp.flags"):
                matched = value.upper() in pkt.flags.upper()
                return not matched if op == "!=" else matched
            return False
    return False


def packet_matches(pkt: PacketInfo, expression: str) -> bool:
    """Filter sederhana: 'tcp and port == 80', 'http or dns', 'ip == 1.2.3.4'."""
    expression = expression.strip()
    if not expression:
        return True
    # OR memiliki prioritas rendah
    for part in re.split(r"\s+or\s+", expression, flags=re.I):
        if all(
            _eval_condition(pkt, cond)
            for cond in re.split(r"\s+and\s+", part, flags=re.I)
        ):
            return True
    return False


def filter_packets(packets: Iterable[PacketInfo], expression: str) -> list[PacketInfo]:
    return [pkt for pkt in packets if packet_matches(pkt, expression)]


def _reassemble(segments: list[tuple[int, bytes]]) -> bytes:
    if not segments:
        return b""
    base = min(seq for seq, _ in segments)
    chunks: dict[int, bytes] = {}
    for seq, payload in segments:
        if not payload:
            continue
        offset = seq - base
        if offset < 0:
            continue
        chunks[offset] = payload
    out = bytearray()
    expected = 0
    for offset in sorted(chunks):
        data = chunks[offset]
        if offset > expected:
            out.extend(b"\n[...gap...]\n")
            expected = offset
        if offset + len(data) <= expected:
            continue
        if offset < expected:
            data = data[expected - offset:]
            offset = expected
        out.extend(data)
        expected = offset + len(data)
    return bytes(out)


def follow_tcp_stream(
    packets: list[PacketInfo],
    src: str, sport: int, dst: str, dport: int,
) -> dict:
    """Reassembles satu TCP stream dua arah."""
    forward = []
    reverse = []
    for pkt in packets:
        if pkt.proto != "TCP":
            continue
        if pkt.src == src and pkt.sport == sport and pkt.dst == dst and pkt.dport == dport:
            if pkt.payload:
                forward.append((pkt.seq, pkt.payload))
        elif pkt.src == dst and pkt.sport == dport and pkt.dst == src and pkt.dport == sport:
            if pkt.payload:
                reverse.append((pkt.seq, pkt.payload))

    client = _reassemble(forward)
    server = _reassemble(reverse)
    return {
        "client_text": client.decode("utf-8", "replace"),
        "server_text": server.decode("utf-8", "replace"),
        "client_hex": binascii.hexlify(client, sep=b" ").decode("ascii"),
        "server_hex": binascii.hexlify(server, sep=b" ").decode("ascii"),
        "client_bytes": len(client),
        "server_bytes": len(server),
    }


def export_filtered_pcap(path: str, packets: list[PacketInfo]) -> None:
    if dpkt is None:
        raise RuntimeError("dpkt belum terinstall")
    with open(path, "wb") as handle:
        writer = dpkt.pcap.Writer(handle)
        for pkt in packets:
            writer.writepkt(pkt.raw, ts=pkt.timestamp)
        writer.close()


def export_csv(path: str, packets: list[PacketInfo]) -> None:
    with open(path, "w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow([
            "no", "timestamp", "src", "dst", "sport", "dport",
            "proto", "length", "flags", "info",
        ])
        for pkt in packets:
            writer.writerow([
                pkt.index, f"{pkt.timestamp:.6f}", pkt.src, pkt.dst,
                pkt.sport, pkt.dport, pkt.proto, pkt.length,
                pkt.flags, pkt.info,
            ])


def export_json(path: str, analysis: PcapAnalysis) -> None:
    payload = {
        "file": analysis.path,
        "packets": analysis.packet_count,
        "bytes": analysis.total_bytes,
        "duration": analysis.duration,
        "protocol_hierarchy": analysis.protocol_hierarchy,
        "conversations": [
            {
                "src": c.src, "sport": c.sport, "dst": c.dst,
                "dport": c.dport, "proto": c.proto,
                "packets": c.packets, "bytes": c.bytes,
                "duration": c.duration,
            }
            for c in analysis.conversations
        ],
        "findings": [f.__dict__ for f in analysis.findings],
        "dns_queries": analysis.dns_queries,
        "tls_sni": analysis.tls_sni,
        "http_requests": analysis.http_requests,
        "credentials": analysis.credentials,
        "errors": analysis.errors,
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def summarize(analysis: PcapAnalysis) -> str:
    lines = [
        f"File: {analysis.path}",
        f"Paket: {analysis.packet_count:,} | Bytes: {analysis.total_bytes:,} | "
        f"Durasi: {analysis.duration:.2f}s",
        f"Protokol: " + ", ".join(
            f"{name} {data['packets']}" for name, data in
            sorted(analysis.protocol_hierarchy.items(),
                   key=lambda item: item[1]["packets"], reverse=True)
        ),
        f"Temuan: {len(analysis.findings)} | Kredensial: {len(analysis.credentials)} | "
        f"HTTP: {len(analysis.http_requests)} | DNS: {len(analysis.dns_queries)} | "
        f"TLS SNI: {len(analysis.tls_sni)}",
    ]
    if analysis.errors:
        lines.append(f"Error: {'; '.join(analysis.errors[:3])}")
    return "\n".join(lines)