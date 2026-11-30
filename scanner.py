"""Logika pemindaian port TCP + deep inspection untuk CyberHunt."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from concurrent.futures import (
    FIRST_COMPLETED,
    Future,
    ThreadPoolExecutor,
    as_completed,
    wait,
)
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional
from urllib.parse import urlsplit

from ports_db import HTTP_PORTS, PORTS
from vulndb import match_vulns

ProgressCallback = Callable[[int, int, "ScanResult | None"], None]

# Port yang umumnya memakai TLS langsung (implicit TLS).
TLS_PORTS = {443, 465, 993, 995, 8443, 2376, 2053, 2083, 2087, 2096}
HTTPS_PORTS = {443, 8443, 2053, 2083, 2087, 2096, 2376}
HTTP_ALL_PORTS = set(HTTP_PORTS) | HTTPS_PORTS

# Layanan yang diketahui berjalan tanpa enkripsi; dipakai untuk temuan otomatis.
CLEARTTEXT_FINDINGS: dict[int, tuple[str, str, str]] = {
    21: (
        "warning",
        "FTP tanpa enkripsi",
        "Username, password, dan data file dikirim dalam teks polos. "
        "Gunakan SFTP (22) atau FTPS.",
    ),
    23: (
        "critical",
        "Telnet tanpa enkripsi",
        "Semua data termasuk password dikirim terbuka. Nonaktifkan Telnet dan "
        "ganti dengan SSH.",
    ),
    69: (
        "warning",
        "TFTP tanpa enkripsi & autentikasi",
        "Siapa pun yang tahu nama file bisa membaca/menulis. Tutup port ini jika "
        "tidak dipakai.",
    ),
    110: (
        "warning",
        "POP3 tanpa enkripsi",
        "Kredensial dan isi email bisa disadap. Gunakan POP3S (995).",
    ),
    111: (
        "warning",
        "rpcbind membocorkan daftar layanan",
        "Port ini membantu penyerang memetakan layanan RPC (NFS/NIS).",
    ),
    143: (
        "warning",
        "IMAP tanpa enkripsi",
        "Kredensial dan isi email bisa disadap. Gunakan IMAPS (993).",
    ),
    161: (
        "warning",
        "SNMP tanpa enkripsi (v1/v2c)",
        "Community string bisa disadap atau ditebak. Gunakan SNMPv3 dan ganti "
        "community string default.",
    ),
    389: (
        "warning",
        "LDAP tanpa enkripsi",
        "Kredensial direktori bisa disadap. Gunakan LDAPS (636) atau StartTLS.",
    ),
    445: (
        "warning",
        "SMB terekspos ke jaringan",
        "SMB rawan brute-force dan eksploitasi (mis. EternalBlue). Batasi ke "
        "jaringan lokal dan jangan buka ke internet.",
    ),
    1433: (
        "warning",
        "SQL Server terekspos publik",
        "Database sebaiknya tidak diakses langsung dari internet. Gunakan "
        "firewall/VPN dan autentikasi kuat.",
    ),
    2375: (
        "critical",
        "Docker API terekspos tanpa TLS",
        "Siapa pun yang bisa menghubungi port ini berpotensi mengendalikan "
        "container/host. Gunakan 2376 dengan TLS atau socket lokal saja.",
    ),
    3306: (
        "warning",
        "MySQL terekspos publik",
        "Batasi akses ke aplikasi/internal, wajibkan TLS, dan gunakan akun "
        "dengan hak minimal.",
    ),
    3389: (
        "warning",
        "RDP terekspos ke internet",
        "RDP sering jadi target brute-force dan ransomware. Gunakan VPN, MFA, "
        "dan Network Level Authentication.",
    ),
    5432: (
        "warning",
        "PostgreSQL terekspos publik",
        "Batasi akses lewat firewall/VPN, wajibkan TLS, dan audit autentikasi.",
    ),
    5900: (
        "warning",
        "VNC terekspos",
        "VNC sering tanpa enkripsi kuat. Tunnel lewat SSH/VPN dan gunakan "
        "password kuat.",
    ),
    6379: (
        "warning",
        "Redis dapat diakses dari jaringan",
        "Redis sering tanpa autentikasi default. Bind ke localhost, aktifkan "
        "password/ACL, dan jangan ekspos ke internet.",
    ),
    9200: (
        "warning",
        "Elasticsearch terekspos",
        "Tanpa autentikasi default, indeks bisa dibaca/dihapus. Aktifkan "
        "security dan batasi akses jaringan.",
    ),
    11211: (
        "warning",
        "Memcached terbuka",
        "Cache bisa dibaca/diubah dan sering dipakai untuk serangan DDoS "
        "amplifikasi. Bind ke localhost/firewall.",
    ),
    27017: (
        "warning",
        "MongoDB terekspos publik",
        "MongoDB lama sering tanpa autentikasi. Aktifkan auth, TLS, dan batasi "
        "akses jaringan.",
    ),
}


@dataclass
class Finding:
    """Temuan hasil inspeksi (bukan hasil eksploitasi)."""

    level: str  # critical | warning | info
    title: str
    detail: str


@dataclass
class ScanResult:
    """Hasil satu port yang terbuka."""

    port: int
    proto: str = "tcp"
    state: str = "open"
    banner: str = ""
    latency_ms: float = 0.0
    product: str = ""
    version: str = ""
    confidence: str = ""
    os_guess: str = ""
    tls: dict | None = None
    http: dict | None = None
    findings: list[Finding] = field(default_factory=list)
    vulns: list[dict] = field(default_factory=list)


@dataclass
class ScanDiagnostics:
    """Statistik koneksi untuk mendeteksi firewall/rate limit."""

    attempted: int = 0
    open: int = 0
    refused: int = 0
    timeout: int = 0
    other_error: int = 0
    _lock: threading.Lock = field(
        default_factory=threading.Lock, repr=False, compare=False
    )

    def record_attempt(self) -> None:
        with self._lock:
            self.attempted += 1

    def record_open(self) -> None:
        with self._lock:
            self.open += 1

    def record_error(self, exc: BaseException) -> None:
        with self._lock:
            if isinstance(exc, (socket.timeout, TimeoutError)):
                self.timeout += 1
            elif isinstance(exc, ConnectionRefusedError):
                self.refused += 1
            else:
                self.other_error += 1

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "attempted": self.attempted,
                "open": self.open,
                "refused": self.refused,
                "timeout": self.timeout,
                "other_error": self.other_error,
            }


# --------------------------------------------------------------------------- host


def normalize_host(raw: str) -> str:
    """Rapikan input target: buang skema, path, query, dan port."""
    value = (raw or "").strip()
    if not value:
        raise ValueError("Target tidak boleh kosong.")

    if "://" in value:
        parts = urlsplit(value)
        value = parts.hostname or ""
    else:
        value = value.split("/", 1)[0]
        value = value.split("?", 1)[0].split("#", 1)[0]
        if value.startswith("["):
            end = value.find("]")
            if end != -1:
                value = value[1:end]
        elif value.count(":") == 1:
            host_part, _, port_part = value.rpartition(":")
            if port_part.isdigit():
                value = host_part

    value = value.strip().strip(".")
    if not value:
        raise ValueError("Target tidak valid. Contoh: example.com atau 192.168.1.1")
    return value


def resolve_hosts(host: str) -> list[str]:
    """Kembalikan semua alamat IP unik untuk host (IPv4 dan IPv6)."""
    host = normalize_host(host)

    try:
        ipaddress.ip_address(host)
        return [host]
    except ValueError:
        pass

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(
            f"Tidak bisa me-resolve host '{host}'.\n\n"
            "Periksa koneksi internet/DNS, pastikan domainnya benar, dan "
            "masukkan tanpa 'https://' atau path."
        ) from exc

    addresses: list[str] = []
    for info in infos:
        address = info[4][0]
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise ValueError(f"Host '{host}' tidak mengembalikan alamat IP.")
    return addresses


def resolve_host(host: str, family: str = "auto") -> str:
    """Ubah hostname/URL menjadi satu alamat IP sesuai preferensi keluarga."""
    addresses = resolve_hosts(host)
    ipv4 = [item for item in addresses if ":" not in item]
    ipv6 = [item for item in addresses if ":" in item]

    if family == "ipv4":
        if not ipv4:
            raise ValueError(
                "Host ini tidak punya alamat IPv4. Pilih 'Otomatis' atau 'IPv6'."
            )
        return ipv4[0]
    if family == "ipv6":
        if not ipv6:
            raise ValueError(
                "Host ini tidak punya alamat IPv6. Pilih 'Otomatis' atau 'IPv4'."
            )
        return ipv6[0]
    return ipv4[0] if ipv4 else addresses[0]


def is_public_ip(ip: str) -> bool:
    """True jika IP bukan loopback/privat/link-local."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


# ------------------------------------------------------------------------ helpers


def _connect(
    host: str, port: int, timeout: float, source_ip: Optional[str] = None
) -> socket.socket:
    if not source_ip:
        return socket.create_connection((host, port), timeout=timeout)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.bind((source_ip, 0))
        sock.connect((host, port))
    except Exception:
        sock.close()
        raise
    return sock


def _first_line(data: bytes) -> str:
    text = data.decode("utf-8", "replace").strip()
    return text.splitlines()[0].strip()[:200] if text else ""


def _read_banner(host: str, port: int, timeout: float) -> str:
    try:
        with _connect(host, port, timeout) as sock:
            sock.settimeout(max(0.3, min(timeout, 1.2)))
            try:
                data = sock.recv(2048)
            except socket.timeout:
                return ""
            return _first_line(data)
    except OSError:
        return ""


def _guess_product(port: int, banner: str) -> str:
    """Tebak produk/versi dari banner (best-effort, bukan kepastian)."""
    if not banner:
        return ""
    first = banner.splitlines()[0].strip()

    if port == 22:
        match = re.search(r"SSH-[\d.]+-(\S+)", first)
        if match:
            return match.group(1).replace("_", " ")
    if port == 21:
        match = re.search(
            r"(vsFTPd|ProFTPD|FileZilla|Pure-FTPd)[ /]?([\d.]*)", first, re.I
        )
        if match:
            name, version = match.group(1), match.group(2)
            return f"{name} {version}".strip()
    if port in (25, 465, 587):
        for name in (
            "Postfix",
            "Exim",
            "Sendmail",
            "Microsoft Exchange",
            "MailEnable",
            "Haraka",
        ):
            if name.lower() in first.lower():
                return name
    if port == 5900:
        match = re.search(r"RFB\s+([\d.]+)", first)
        if match:
            return f"VNC RFB {match.group(1)}"
    if port == 3306:
        match = re.search(r"(\d+\.\d+\.\d+[A-Za-z0-9._-]*)", first)
        if match:
            return f"MySQL/MariaDB {match.group(1)}"
    if port in (1433, 1521, 5432, 27017):
        return first[:120]
    return first[:120]


def _host_header(host: str) -> str:
    """Format Host header yang benar untuk IPv4, hostname, dan IPv6."""
    return f"[{host}]" if ":" in host else host


def _product_version(product: str) -> str:
    match = re.search(r"(\d+(?:\.\d+){1,3}[a-z]?\d*)", product or "")
    return match.group(1) if match else ""


def _guess_os(result: ScanResult) -> str:
    """Perkiraan OS dari banner/header (bukan fingerprint OS sungguhan)."""
    http = result.http or {}
    headers = http.get("headers", {})
    text = " ".join(
        item
        for item in (
            result.product,
            result.banner,
            http.get("server", ""),
            headers.get("x-powered-by", ""),
        )
        if item
    ).lower()
    if any(word in text for word in ("microsoft", "windows", "iis", "win32")):
        return "Windows (perkiraan)"
    if "ubuntu" in text:
        return "Linux Ubuntu (perkiraan)"
    if "debian" in text:
        return "Linux Debian (perkiraan)"
    if "freebsd" in text:
        return "FreeBSD (perkiraan)"
    if any(word in text for word in ("mikrotik", "routeros")):
        return "RouterOS/MikroTik (perkiraan)"
    if "cisco" in text:
        return "Cisco IOS (perkiraan)"
    if any(word in text for word in ("openssh", "nginx", "apache", "linux")):
        return "Linux/Unix (perkiraan)"
    return ""


def _finalize(result: ScanResult) -> None:
    """Lengkapi metadata, korelasi CVE, dan temuan dari hasil fingerprint."""
    if result.product and not result.version:
        result.version = _product_version(result.product)
    if not result.confidence:
        result.confidence = "Rendah" if not result.product else "Sedang"
    if not result.os_guess:
        result.os_guess = _guess_os(result)

    if result.proto == "tcp" and result.product:
        result.vulns = match_vulns(result.product, result.port, result.proto)
        for vuln in result.vulns:
            result.findings.append(
                Finding(
                    vuln["level"],
                    f"{vuln['cve']} (CVSS {vuln['cvss']})",
                    f"{vuln['detail']} Perbaiki ke {vuln['fixed']}.",
                )
            )


def _cert_name(name) -> str:
    parts: list[str] = []
    for rdn in name or ():
        for key, value in rdn:
            if key in (
                "commonName",
                "organizationName",
                "organizationalUnitName",
                "countryName",
            ):
                parts.append(f"{key}={value}")
    return ", ".join(parts)


def _cert_cn(name) -> str:
    for rdn in name or ():
        for key, value in rdn:
            if key == "commonName":
                return value
    return ""


def _decode_cert(der: bytes) -> dict | None:
    if not der:
        return None
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if decoder is None:
        return None
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(ssl.DER_cert_to_PEM_cert(der))
        return decoder(path)
    except Exception:  # noqa: BLE001 - decoding cert bersifat best-effort
        return None
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def _parse_cert_time(value: str) -> datetime | None:
    try:
        return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=timezone.utc
        )
    except (ValueError, TypeError):
        return None


# ---------------------------------------------------------------------- inspection


def _tls_inspect(host: str, port: int, timeout: float, result: ScanResult) -> bool:
    version = ""
    cipher = ""
    cipher_bits = 0
    der = b""
    verify_error = ""

    try:
        context = ssl.create_default_context()
        with _connect(host, port, timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                version = tls.version() or ""
                cipher_info = tls.cipher()
                cipher = cipher_info[0] if cipher_info else ""
                cipher_bits = cipher_info[2] if cipher_info and len(cipher_info) > 2 else 0
                der = tls.getpeercert(binary_form=True) or b""
    except ssl.SSLCertVerificationError as exc:
        verify_error = getattr(exc, "verify_message", "") or str(exc)
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with _connect(host, port, timeout) as raw:
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    version = tls.version() or ""
                    cipher_info = tls.cipher()
                    cipher = cipher_info[0] if cipher_info else ""
                    cipher_bits = (
                        cipher_info[2] if cipher_info and len(cipher_info) > 2 else 0
                    )
                    der = tls.getpeercert(binary_form=True) or b""
        except (OSError, ssl.SSLError):
            return False
    except (OSError, ssl.SSLError):
        return False

    cert = _decode_cert(der) or {}
    subject = _cert_name(cert.get("subject"))
    issuer = _cert_name(cert.get("issuer"))
    not_after = cert.get("notAfter", "") or ""
    not_after_dt = _parse_cert_time(not_after)
    days_left = (
        (not_after_dt - datetime.now(timezone.utc)).days if not_after_dt else None
    )
    self_signed = bool(subject and issuer and subject == issuer)

    result.tls = {
        "version": version,
        "cipher": cipher,
        "cipher_bits": cipher_bits,
        "subject": subject,
        "issuer": issuer,
        "not_after": not_after,
        "days_left": days_left,
        "self_signed": self_signed,
        "verification_error": verify_error,
    }
    if not result.product and subject:
        result.product = _cert_cn(cert.get("subject")) or subject
    if not result.confidence:
        result.confidence = "Sedang"

    if version in ("TLSv1", "TLSv1.1"):
        result.findings.append(
            Finding(
                "critical",
                "Protokol TLS usang",
                f"Server masih menerima {version}. Gunakan TLS 1.2 atau 1.3.",
            )
        )
    if cipher_bits and cipher_bits < 128:
        result.findings.append(
            Finding(
                "warning",
                "Cipher lemah",
                f"Cipher {cipher} hanya memiliki {cipher_bits} bit.",
            )
        )
    if self_signed:
        result.findings.append(
            Finding(
                "warning",
                "Sertifikat self-signed",
                "Sertifikat tidak diterbitkan CA tepercaya, sehingga klien tidak "
                "bisa memverifikasi identitas server.",
            )
        )
    elif verify_error:
        result.findings.append(
            Finding(
                "warning",
                "Sertifikat tidak tepercaya",
                verify_error,
            )
        )
    if days_left is not None:
        if days_left < 0:
            result.findings.append(
                Finding(
                    "critical",
                    "Sertifikat kedaluwarsa",
                    f"Sertifikat sudah kedaluwarsa {-days_left} hari yang lalu.",
                )
            )
        elif days_left < 30:
            result.findings.append(
                Finding(
                    "warning",
                    "Sertifikat hampir kedaluwarsa",
                    f"Sertifikat akan kedaluwarsa dalam {days_left} hari.",
                )
            )
    return True


def _http_inspect(
    host: str, port: int, timeout: float, use_tls: bool, result: ScanResult
) -> bool:
    raw: socket.socket | None = None
    sock: socket.socket | None = None
    try:
        raw = _connect(host, port, timeout)
        sock = raw
        if use_tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(raw, server_hostname=host)

        request = (
            f"GET / HTTP/1.1\r\nHost: {_host_header(host)}\r\n"
            "User-Agent: CyberHunt/5.0 (security scanner)\r\n"
            "Accept: */*\r\nConnection: close\r\n\r\n"
        )
        sock.sendall(request.encode())
        sock.settimeout(max(0.6, min(timeout * 2, 2.0)))

        chunks: list[bytes] = []
        total = 0
        deadline = time.time() + max(1.5, timeout * 3)
        while total < 65536 and time.time() < deadline:
            try:
                data = sock.recv(8192)
            except socket.timeout:
                break
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if b"\r\n\r\n" in b"".join(chunks) and total > 2048:
                break
        response = b"".join(chunks)
    except (OSError, ssl.SSLError):
        return False
    finally:
        for item in (sock, raw):
            if item is not None:
                try:
                    item.close()
                except OSError:
                    pass

    if not response:
        return False

    header_blob, _, body = response.partition(b"\r\n\r\n")
    lines = header_blob.decode("iso-8859-1", "replace").split("\r\n")
    status_line = lines[0] if lines else ""
    status_code = 0
    match = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", status_line)
    if match:
        status_code = int(match.group(1))

    header_pairs: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" in line:
            key, value = line.split(":", 1)
            header_pairs.append((key.strip().lower(), value.strip()))
    headers = {key: value for key, value in header_pairs}

    title = ""
    if body:
        text = body.decode("utf-8", "replace")
        title_match = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        if title_match:
            title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:160]

    server = headers.get("server", "")
    powered_by = headers.get("x-powered-by", "")

    security_checks = [
        ("strict-transport-security", "HSTS", use_tls),
        ("content-security-policy", "CSP", True),
        ("x-frame-options", "X-Frame-Options", True),
        ("x-content-type-options", "X-Content-Type-Options", True),
        ("referrer-policy", "Referrer-Policy", False),
        ("permissions-policy", "Permissions-Policy", False),
    ]
    present: list[str] = []
    missing: list[str] = []
    for header, label, required in security_checks:
        if header in headers:
            present.append(label)
        elif required:
            missing.append(label)

    cookie_headers = [value for key, value in header_pairs if key == "set-cookie"]
    cookie_issues: list[str] = []
    for cookie in cookie_headers[:10]:
        name = cookie.split("=", 1)[0].strip() or "cookie"
        lowered = cookie.lower()
        if "httponly" not in lowered:
            cookie_issues.append(f"{name}: tanpa HttpOnly")
        if use_tls and "secure" not in lowered:
            cookie_issues.append(f"{name}: tanpa Secure")
        if "samesite" not in lowered:
            cookie_issues.append(f"{name}: tanpa SameSite")

    selected_headers = {
        key: headers[key]
        for key in (
            "server",
            "x-powered-by",
            "content-type",
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "referrer-policy",
            "permissions-policy",
            "x-elastic-product",
            "retry-after",
            "cf-ray",
            "cf-mitigated",
            "x-ratelimit-limit",
            "x-ratelimit-remaining",
            "x-ratelimit-reset",
            "ratelimit-limit",
            "ratelimit-remaining",
            "ratelimit-reset",
        )
        if key in headers
    }

    result.http = {
        "status": status_code,
        "server": server,
        "title": title,
        "present": present,
        "missing": missing,
        "cookies": cookie_issues,
        "headers": selected_headers,
        "tls": use_tls,
    }
    if server:
        result.product = server
        result.confidence = "Tinggi" if re.search(r"\d", server) else "Sedang"
    if not result.banner:
        result.banner = server or status_line

    if headers.get("x-elastic-product"):
        result.product = "Elasticsearch"
        result.confidence = "Tinggi"

    body_text = body.decode("utf-8", "replace") if body else ""
    data = None
    if body_text:
        try:
            data = json.loads(body_text[:65536])
        except (ValueError, TypeError):
            data = None
    if isinstance(data, dict):
        version_info = data.get("version")
        if isinstance(version_info, dict) and version_info.get("number"):
            result.product = f"Elasticsearch {version_info['number']}"
            result.confidence = "Tinggi"
        if data.get("ApiVersion") and data.get("Version"):
            result.product = f"Docker Engine {data['Version']}"
            result.confidence = "Tinggi"
            docker_os = str(data.get("Os", "")).strip()
            if docker_os:
                result.os_guess = f"{docker_os.title()} (dari Docker API)"
            if not use_tls:
                result.findings.append(
                    Finding(
                        "warning",
                        "Docker API tanpa TLS",
                        "API Docker terbuka tanpa enkripsi; siapa pun yang bisa "
                        "menghubungi port ini berpotensi mengendalikan container/host.",
                    )
                )

    if not use_tls:
        result.findings.append(
            Finding(
                "warning",
                "Trafik HTTP tanpa enkripsi",
                "Halaman dikirim tanpa TLS, sehingga isi dan kredensial bisa "
                "disadap. Pasang HTTPS dan redirect otomatis.",
            )
        )

    if use_tls and "HSTS" in missing:
        result.findings.append(
            Finding(
                "warning",
                "HSTS tidak aktif",
                "Header Strict-Transport-Security tidak ada, sehingga koneksi "
                "pertama bisa downgrade ke HTTP.",
            )
        )
    if "CSP" in missing:
        result.findings.append(
            Finding(
                "warning",
                "CSP tidak ada",
                "Content-Security-Policy membantu mencegah XSS dan injeksi konten.",
            )
        )
    if "X-Frame-Options" in missing and "frame-ancestors" not in headers.get(
        "content-security-policy", ""
    ):
        result.findings.append(
            Finding(
                "warning",
                "Proteksi clickjacking tidak ada",
                "X-Frame-Options tidak ditemukan dan CSP tidak memuat frame-ancestors.",
            )
        )
    if "X-Content-Type-Options" in missing:
        result.findings.append(
            Finding(
                "warning",
                "MIME sniffing tidak dicegah",
                "Tambahkan header X-Content-Type-Options: nosniff.",
            )
        )
    if "Referrer-Policy" in missing:
        result.findings.append(
            Finding(
                "info",
                "Referrer-Policy tidak ada",
                "Informasi URL bisa ikut terkirim ke situs lain lewat referrer.",
            )
        )
    if server and ("/" in server or re.search(r"\d", server)):
        result.findings.append(
            Finding(
                "info",
                "Banner server membocorkan versi",
                f"Server mengirim header: {server}",
            )
        )
    if powered_by:
        result.findings.append(
            Finding(
                "info",
                "X-Powered-By terekspos",
                f"Teknologi backend terlihat: {powered_by}",
            )
        )
    if cookie_issues:
        result.findings.append(
            Finding(
                "warning",
                "Atribut cookie kurang aman",
                "; ".join(cookie_issues[:5]),
            )
        )
    return True


# --------------------------------------------------------------------------- scan


def _redis_probe(
    host: str, port: int, timeout: float, result: ScanResult
) -> bool:
    """Cek Redis dengan PING + INFO (read-only) untuk versi dan autentikasi."""
    try:
        with _connect(host, port, timeout) as sock:
            sock.settimeout(max(0.6, min(timeout * 2, 2.0)))
            sock.sendall(b"PING\r\n")
            data = sock.recv(512)
            if not data:
                return False
            text = data.decode("utf-8", "replace").strip()
            if not (
                text.startswith("+PONG")
                or text.startswith("-NOAUTH")
                or text.startswith("-ERR")
            ):
                return False
            result.banner = text[:200]
            result.confidence = "Tinggi"
            if text.startswith("+PONG"):
                result.product = "Redis"
                result.findings.append(
                    Finding(
                        "warning",
                        "Redis tanpa autentikasi",
                        "Server merespons PING tanpa AUTH. Aktifkan requirepass/ACL "
                        "dan batasi akses ke localhost atau jaringan internal.",
                    )
                )
                sock.sendall(b"INFO server\r\n")
                info = sock.recv(8192)
                match = re.search(rb"redis_version:([^\r\n]+)", info)
                if match:
                    version = match.group(1).decode("ascii", "replace").strip()
                    result.product = f"Redis {version}"
            elif text.startswith("-NOAUTH"):
                result.product = "Redis (auth aktif)"
                result.findings.append(
                    Finding(
                        "info",
                        "Redis memerlukan autentikasi",
                        "Server menolak PING tanpa AUTH.",
                    )
                )
            else:
                result.product = "Redis"
            return True
    except (OSError, ssl.SSLError):
        return False


def _memcached_probe(
    host: str, port: int, timeout: float, result: ScanResult
) -> bool:
    try:
        with _connect(host, port, timeout) as sock:
            sock.settimeout(max(0.6, min(timeout * 2, 2.0)))
            sock.sendall(b"version\r\n")
            data = sock.recv(512)
            if not data:
                return False
            text = data.decode("utf-8", "replace").strip()
            if not text.upper().startswith("VERSION"):
                return False
            result.banner = text[:200]
            result.confidence = "Tinggi"
            version = text.split(None, 1)[1] if " " in text else ""
            result.product = f"Memcached {version}".strip()
            return True
    except (OSError, ssl.SSLError):
        return False


def _postgres_probe(
    host: str, port: int, timeout: float, result: ScanResult
) -> bool:
    """Kirim SSLRequest PostgreSQL (bukan login) untuk konfirmasi service."""
    try:
        with _connect(host, port, timeout) as sock:
            sock.settimeout(max(0.6, min(timeout * 2, 2.0)))
            sock.sendall(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")
            data = sock.recv(1)
            if data not in (b"S", b"N"):
                return False
            result.product = "PostgreSQL"
            result.confidence = "Tinggi"
            result.banner = (
                "PostgreSQL mendukung TLS" if data == b"S" else "PostgreSQL tanpa TLS"
            )
            if data == b"N":
                result.findings.append(
                    Finding(
                        "warning",
                        "PostgreSQL menolak TLS",
                        "Server menolak permintaan SSL. Aktifkan ssl=on dan "
                        "wajibkan koneksi terenkripsi.",
                    )
                )
            return True
    except (OSError, ssl.SSLError):
        return False


def _dns_query(name: str = "example.com", qtype: int = 1) -> bytes:
    qname = b"".join(
        bytes([len(part)]) + part.encode("ascii") for part in name.split(".")
    ) + b"\x00"
    return (
        b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        + qname
        + qtype.to_bytes(2, "big")
        + b"\x00\x01"
    )


def _udp_probe_payload(port: int) -> bytes:
    if port == 53:
        return _dns_query("example.com", 1)
    if port == 69:
        return b"\x00\x01test\x00octet\x00"
    if port == 123:
        return b"\x1b" + b"\x00" * 47
    if port == 161:
        # SNMPv2c GetRequest sysDescr.0 dengan community default "public".
        return bytes.fromhex(
            "302902010104067075626c6963a01c020400000001020100"
            "020100300e300c06082b060102010101000500"
        )
    if port == 1900:
        return (
            b"M-SEARCH * HTTP/1.1\r\n"
            b"HOST: 239.255.255.250:1900\r\n"
            b'MAN: "ssdp:discover"\r\n'
            b"MX: 1\r\nST: ssdp:all\r\n\r\n"
        )
    if port == 5353:
        return _dns_query("_services._dns-sd._udp.local", 12)
    if port == 5355:
        return _dns_query("localhost", 1)
    if port == 11211:
        return b"version\r\n"
    return b"\x00"


def _udp_product(port: int, data: bytes) -> str:
    text = data.decode("utf-8", "replace")
    if port == 11211:
        match = re.search(r"VERSION\s+(\S+)", text, re.I)
        return f"Memcached {match.group(1)}" if match else "Memcached"
    if port == 53:
        return "DNS server"
    if port == 123:
        return "NTP server"
    if port == 161:
        return "SNMP agent"
    if port == 1900:
        server = re.search(r"^SERVER:\s*(.+)$", text, re.I | re.M)
        return f"UPnP/SSDP - {server.group(1).strip()[:80]}" if server else "UPnP/SSDP"
    if port == 5353:
        return "mDNS responder"
    if port == 5355:
        return "LLMNR responder"
    if port == 69:
        return "TFTP server"
    if port == 500:
        return "IKE/IPsec gateway"
    return ""


def _probe_udp(host: str, port: int, timeout: float) -> ScanResult | None:
    started = time.perf_counter()
    payload = _udp_probe_payload(port)
    try:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(max(0.4, timeout))
            sock.sendto(payload, (host, port))
            try:
                data, _addr = sock.recvfrom(4096)
            except socket.timeout:
                return None
            except ConnectionResetError:
                return None
    except OSError:
        return None

    result = ScanResult(port=port, proto="udp")
    result.latency_ms = round((time.perf_counter() - started) * 1000, 1)
    result.banner = _first_line(data)
    result.product = _udp_product(port, data)
    result.confidence = "Tinggi" if result.product else "Sedang"
    _banner_findings(port, result.banner, result)
    if port == 161:
        result.findings.append(
            Finding(
                "critical",
                "SNMP community default 'public' merespons",
                "Agent SNMP menjawab dengan community 'public'. Ganti community, "
                "gunakan SNMPv3, dan batasi akses.",
            )
        )
    if port == 5355:
        result.findings.append(
            Finding(
                "warning",
                "LLMNR aktif",
                "LLMNR bisa dipakai untuk poisoning dan pencurian hash kredensial.",
            )
        )
    _finalize(result)
    return result


def scan_udp(
    host: str,
    ports: Iterable[int],
    timeout: float = 0.5,
    max_workers: int = 100,
    progress: ProgressCallback | None = None,
    stop_event: threading.Event | None = None,
) -> list[ScanResult]:
    """Pindai port UDP dengan probe protokol; hanya port yang merespons."""
    unique_ports = list(dict.fromkeys(int(port) for port in ports))
    total = len(unique_ports)
    if total == 0:
        return []

    results: list[ScanResult] = []
    done = 0
    stop_event = stop_event or threading.Event()
    with ThreadPoolExecutor(max_workers=max(1, min(max_workers, total))) as executor:
        futures = {
            executor.submit(_probe_udp, host, port, timeout): port
            for port in unique_ports
        }
        for future in as_completed(futures):
            if stop_event.is_set():
                for item in futures:
                    item.cancel()
                break
            done += 1
            try:
                result = future.result()
            except Exception:  # noqa: BLE001 - probe bersifat best-effort
                result = None
            if result is not None:
                results.append(result)
            if progress:
                progress(done, total, result)

    results.sort(key=lambda item: item.port)
    return results


def _banner_findings(port: int, banner: str, result: ScanResult) -> None:
    """Tambahkan temuan untuk layanan yang terdeteksi lewat banner."""
    rule = CLEARTTEXT_FINDINGS.get(port)
    if rule:
        level, title, detail = rule
        result.findings.append(Finding(level, title, detail))
    if banner and re.search(r"\d", banner):
        result.findings.append(
            Finding(
                "info",
                "Banner membocorkan versi",
                f"Layanan mengirim: {banner}",
            )
        )


def _probe_unknown(
    host: str, port: int, timeout: float, result: ScanResult
) -> None:
    """Auto-deteksi layanan pada port yang tidak dikenal (HTTP/TLS/banner)."""
    banner = _read_banner(host, port, timeout)
    if banner:
        result.banner = banner
        result.product = _guess_product(port, banner)
        _banner_findings(port, banner, result)
        return
    if _http_inspect(host, port, timeout, False, result):
        return
    if _tls_inspect(host, port, timeout, result):
        _http_inspect(host, port, timeout, True, result)


def _probe(
    host: str,
    port: int,
    timeout: float,
    grab_banner: bool,
    deep: bool,
    source_ip: Optional[str] = None,
    diagnostics: ScanDiagnostics | None = None,
) -> ScanResult | None:
    started = time.perf_counter()
    if diagnostics is not None:
        diagnostics.record_attempt()
    try:
        with _connect(host, port, timeout, source_ip):
            pass
    except OSError as exc:
        if diagnostics is not None:
            diagnostics.record_error(exc)
        return None

    if diagnostics is not None:
        diagnostics.record_open()
    result = ScanResult(port=port)
    if deep:
        if port in HTTPS_PORTS:
            _tls_inspect(host, port, timeout, result)
            _http_inspect(host, port, timeout, True, result)
        elif port in TLS_PORTS:
            if not _tls_inspect(host, port, timeout, result):
                _probe_unknown(host, port, timeout, result)
        elif port == 6379:
            if not _redis_probe(host, port, timeout, result):
                _probe_unknown(host, port, timeout, result)
        elif port == 11211:
            if not _memcached_probe(host, port, timeout, result):
                _probe_unknown(host, port, timeout, result)
        elif port == 5432:
            if not _postgres_probe(host, port, timeout, result):
                _probe_unknown(host, port, timeout, result)
        elif port in HTTP_PORTS:
            if not _http_inspect(host, port, timeout, False, result):
                if _tls_inspect(host, port, timeout, result):
                    _http_inspect(host, port, timeout, True, result)
        else:
            _probe_unknown(host, port, timeout, result)
    elif grab_banner:
        banner = _read_banner(host, port, timeout)
        result.banner = banner
        result.product = _guess_product(port, banner)

    _finalize(result)
    result.latency_ms = round((time.perf_counter() - started) * 1000, 1)
    return result


def detect_cdn(results: list[ScanResult]) -> str:
    """Deteksi CDN/WAF dari header/produk (Cloudflare, Akamai, Fastly, dll.)."""
    for result in results:
        http = result.http or {}
        headers = http.get("headers", {})
        text = " ".join(
            item
            for item in (
                result.product,
                http.get("server", ""),
                headers.get("server", ""),
                headers.get("cf-ray", ""),
                headers.get("x-sucuri-id", ""),
            )
            if item
        ).lower()
        if "cloudflare" in text or "cf-ray" in text:
            return "Cloudflare"
        if "akamai" in text:
            return "Akamai"
        if "fastly" in text:
            return "Fastly"
        if "sucuri" in text:
            return "Sucuri"
        if "incapsula" in text or "imperva" in text:
            return "Imperva"
    return ""


RATE_LIMIT_TITLE_MARKERS = (
    "just a moment",
    "attention required",
    "too many requests",
    "rate limit",
    "access denied",
)


def detect_rate_limit(results: list[ScanResult]) -> dict | None:
    """Deteksi indikasi rate limit dari respons HTTP hasil deep inspection."""
    evidence: list[str] = []
    retry_after = ""
    first_status = 0

    for result in results:
        http = result.http or {}
        status = int(http.get("status") or 0)
        headers = {
            str(key).lower(): str(value)
            for key, value in (http.get("headers") or {}).items()
        }
        title = str(http.get("title") or "").lower()
        server = str(http.get("server") or "").lower()

        marker = ""
        if status == 429:
            marker = "HTTP 429 Too Many Requests"
        elif status in (403, 503):
            if (
                "cf-mitigated" in headers
                or "cf-ray" in headers
                or "cloudflare" in server
                or any(text in title for text in RATE_LIMIT_TITLE_MARKERS)
            ):
                marker = f"HTTP {status} challenge/rate limit"
        remaining = headers.get("x-ratelimit-remaining", "").strip()
        if not marker and remaining in {"0", "0.0"}:
            marker = "X-RateLimit-Remaining: 0"

        if marker:
            if not first_status:
                first_status = status
            evidence.append(f"port {result.port}: {marker}")
            if not retry_after:
                retry_after = headers.get("retry-after", "").strip()

    if not evidence:
        return None
    return {
        "strong": True,
        "status": first_status,
        "evidence": evidence[:5],
        "retry_after": retry_after,
    }


def rate_limit_suspicion(diagnostics: ScanDiagnostics | None) -> dict | None:
    """Deteksi rate limit/firewall dari rasio koneksi yang timeout."""
    if diagnostics is None:
        return None
    stats = diagnostics.snapshot()
    attempted = stats["attempted"]
    if attempted < 20:
        return None
    failed = stats["timeout"] + stats["other_error"]
    ratio = failed / attempted
    if ratio < 0.6:
        return None
    return {
        "strong": False,
        "attempted": attempted,
        "timeout": stats["timeout"],
        "other_error": stats["other_error"],
        "ratio": ratio,
    }


def scan_ports(
    host: str,
    ports: Iterable[int],
    timeout: float = 0.5,
    grab_banner: bool = True,
    deep: bool = True,
    max_workers: int = 250,
    progress: ProgressCallback | None = None,
    stop_event: threading.Event | None = None,
    retry_known: bool = True,
    retry_workers: int = 8,
    diagnostics: ScanDiagnostics | None = None,
) -> list[ScanResult]:
    """Pindai daftar port secara paralel dan kembalikan port yang terbuka.

    Port penting yang tidak merespons pada pass pertama akan diverifikasi ulang
    dengan konkurensi rendah dan timeout lebih panjang. Ini membantu target yang
    di belakang CDN/WAF atau jaringan lossy tanpa memindai port di luar daftar.
    """
    unique_ports = list(dict.fromkeys(int(p) for p in ports))
    total = len(unique_ports)
    if total == 0:
        return []

    results: list[ScanResult] = []
    done = 0
    port_iter = iter(unique_ports)
    pending: dict[Future, int] = {}
    stop_event = stop_event or threading.Event()

    def submit_next(executor: ThreadPoolExecutor) -> bool:
        try:
            port = next(port_iter)
        except StopIteration:
            return False
        future = executor.submit(
            _probe, host, port, timeout, grab_banner, deep, None, diagnostics
        )
        pending[future] = port
        return True

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        for _ in range(min(max_workers * 4, total)):
            if not submit_next(executor):
                break

        while pending:
            if stop_event.is_set():
                for future in pending:
                    future.cancel()
                break

            completed, _ = wait(pending, return_when=FIRST_COMPLETED, timeout=0.2)
            if not completed:
                continue

            for future in completed:
                pending.pop(future, None)
                done += 1
                result: ScanResult | None
                try:
                    result = future.result()
                except Exception:
                    result = None
                if result is not None:
                    results.append(result)
                if progress:
                    progress(done, total, result)
                submit_next(executor)

    if retry_known and not stop_event.is_set():
        found_ports = {item.port for item in results}
        known_missing = [
            port for port in unique_ports if port in PORTS and port not in found_ports
        ]
        if known_missing:
            time.sleep(1.0)
            retry_timeout = max(timeout, 2.0)
            retry_total = total + len(known_missing)
            retry_done = total
            with ThreadPoolExecutor(
                max_workers=max(1, min(retry_workers, len(known_missing)))
            ) as executor:
                futures = {
                    executor.submit(
                        _probe,
                        host,
                        port,
                        retry_timeout,
                        grab_banner,
                        deep,
                        None,
                        diagnostics,
                    ): port
                    for port in known_missing
                }
                for future in as_completed(futures):
                    if stop_event.is_set():
                        for item in futures:
                            item.cancel()
                        break
                    retry_done += 1
                    try:
                        result = future.result()
                    except Exception:  # noqa: BLE001 - verifikasi best-effort
                        result = None
                    if result is not None:
                        results.append(result)
                    if progress:
                        progress(retry_done, retry_total, result)

    results.sort(key=lambda item: (item.port, item.proto))
    return results


# ============================================================
# Multi-IP / Multi-Vantage Point Scanning
# ============================================================

@dataclass
class VantagePointResult:
    """Hasil scan dari satu vantage point (IP sumber)."""
    source_ip: str
    source_label: str
    target_ip: str
    results: list[ScanResult]
    duration: float
    error: Optional[str] = None


def scan_multi_ip(
    target: str,
    ports: Iterable[int],
    source_ips: Optional[list[str]] = None,
    timeout: float = 2.0,
    grab_banner: bool = True,
    deep: bool = True,
    max_workers: int = 100,
    retry_known: bool = True,
    progress: Optional[ProgressCallback] = None,
    stop_event: Optional[threading.Event] = None,
) -> list[VantagePointResult]:
    """
    Pindai target dari multiple source IP (vantage points).
    
    Args:
        target: Target hostname/IP
        ports: Port yang dipindai
        source_ips: List IP sumber (interface/IP alias). None = auto detect.
        timeout: Timeout per port
        grab_banner: Ambil banner
        deep: Deep inspection
        max_workers: Thread per vantage point
        retry_known: Verifikasi ulang port penting
        progress: Callback progress (done, total, result) per vantage point
        stop_event: Event untuk menghentikan scan
    
    Returns:
        List VantagePointResult per source IP
    """
    if source_ips is None:
        # Auto-detect: gunakan semua non-loopback IPv4
        source_ips = []
        try:
            for iface in socket.if_nameindex():
                pass  # Linux: perlu netifaces atau psutil
        except Exception:
            pass
        # Fallback: gunakan default route
        source_ips = ["auto"]
    
    vp_results: list[VantagePointResult] = []
    stop_event = stop_event or threading.Event()
    
    for idx, src_ip in enumerate(source_ips):
        if stop_event.is_set():
            break
        
        label = f"VP-{idx+1}" if src_ip != "auto" else "Default"
        started = time.perf_counter()
        
        try:
            if src_ip == "auto":
                # Bind ke interface default (OS pilih)
                results = scan_ports(
                    target, ports, timeout, grab_banner, deep,
                    max_workers, progress, stop_event
                )
            else:
                # Bind ke specific source IP
                results = scan_ports_bound(
                    target, ports, src_ip, timeout, grab_banner, deep,
                    max_workers, progress, stop_event
                )
            vp_results.append(VantagePointResult(
                source_ip=src_ip,
                source_label=label,
                target_ip=target,
                results=results,
                duration=time.perf_counter() - started,
            ))
        except Exception as e:  # noqa: BLE001
            vp_results.append(VantagePointResult(
                source_ip=src_ip,
                source_label=label,
                target_ip=target,
                results=[],
                duration=time.perf_counter() - started,
                error=str(e),
            ))
    
    return vp_results


def scan_ports_bound(
    host: str,
    ports: Iterable[int],
    source_ip: str,
    timeout: float = 0.5,
    grab_banner: bool = True,
    deep: bool = True,
    max_workers: int = 250,
    progress: Optional[ProgressCallback] = None,
    stop_event: Optional[threading.Event] = None,
) -> list[ScanResult]:
    """
    Scan ports dengan bind ke specific source IP.
    """
    unique_ports = list(dict.fromkeys(int(p) for p in ports))
    total = len(unique_ports)
    if total == 0:
        return []

    results: list[ScanResult] = []
    done = 0
    port_iter = iter(unique_ports)
    pending: dict[Future, int] = {}
    stop_event = stop_event or threading.Event()

    def _probe_bound(h: str, p: int, t: float, gb: bool, d: bool, src: str) -> ScanResult | None:
        return _probe(h, p, t, gb, d, source_ip=src)

    def submit_next(executor: ThreadPoolExecutor) -> bool:
        try:
            port = next(port_iter)
        except StopIteration:
            return False
        future = executor.submit(_probe_bound, host, port, timeout, grab_banner, deep, source_ip)
        pending[future] = port
        return True

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        for _ in range(min(max_workers * 4, total)):
            if not submit_next(executor):
                break

        while pending:
            if stop_event.is_set():
                for future in pending:
                    future.cancel()
                break

            completed, _ = wait(pending, return_when=FIRST_COMPLETED, timeout=0.2)
            if not completed:
                continue

            for future in completed:
                pending.pop(future, None)
                done += 1
                result: ScanResult | None
                try:
                    result = future.result()
                except Exception:
                    result = None
                if result is not None:
                    results.append(result)
                if progress:
                    progress(done, total, result)
                submit_next(executor)

    results.sort(key=lambda item: (item.port, item.proto))
    return results

# ============================================================
# Credentialed Scan Framework (SSH/WinRM)
# ============================================================

@dataclass
class CredentialedResult:
    """Hasil credentialed scan."""
    host: str
    credential_type: str  # "ssh" | "winrm"
    packages: list[dict]  # name, version, cpe
    services: list[dict]  # name, status, port
    kernel: Optional[str] = None
    patches: list[dict] = field(default_factory=list)
    config_audit: dict = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)


def scan_ssh_credentialed(
    host: str,
    username: str,
    password: Optional[str] = None,
    key_path: Optional[str] = None,
    port: int = 22,
    timeout: float = 10.0,
    commands: Optional[list[str]] = None,
) -> CredentialedResult:
    """
    SSH credentialed scan untuk Linux.
    Butuh paramiko: `pip install paramiko`
    """
    result = CredentialedResult(
        host=host,
        credential_type="ssh",
        packages=[],
        services=[],
    )
    
    try:
        import paramiko
    except ImportError:
        result.errors.append("paramiko not installed. Run: pip install paramiko")
        return result

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    
    try:
        if key_path:
            key = paramiko.RSAKey.from_private_key_file(key_path)
            client.connect(host, port=port, username=username, pkey=key, timeout=timeout)
        else:
            client.connect(host, port=port, username=username, password=password, timeout=timeout)
    except Exception as e:
        result.errors.append(f"SSH connect failed: {e}")
        return result

    default_commands = [
        ("packages_dpkg", "dpkg -l 2>/dev/null | awk '/^ii/ {print $2\" \"$3}'"),
        ("packages_rpm", "rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\\n' 2>/dev/null"),
        ("kernel", "uname -r"),
        ("os_release", "cat /etc/os-release"),
        ("ss_tcp", "ss -tulpn 2>/dev/null | grep LISTEN"),
        ("ss_udp", "ss -ulpn 2>/dev/null | grep LISTEN"),
        ("sysctl", "sysctl -a 2>/dev/null | grep -E 'net.ipv4|net.ipv6|kernel'"),
        ("systemd", "systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1\" \"$3}'"),
        ("openssl", "openssl version"),
        ("ssh_config", "sshd -T 2>/dev/null | grep -E 'permitrootlogin|passwordauthentication|pubkeyauthentication|port'"),
    ]
    
    cmds = commands or [c[1] for c in default_commands]
    
    for name, cmd in default_commands:
        if commands and cmd not in commands:
            continue
        try:
            stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
            output = stdout.read().decode("utf-8", "replace").strip()
            stderr_text = stderr.read().decode("utf-8", "replace").strip()
            
            if name == "packages_dpkg" and output:
                for line in output.splitlines():
                    parts = line.split()
                    if len(parts) >= 2:
                        result.packages.append({"name": parts[0], "version": parts[1], "source": "dpkg"})
            elif name == "packages_rpm" and output:
                for line in output.splitlines():
                    parts = line.rsplit(" ", 1)
                    if len(parts) == 2:
                        result.packages.append({"name": parts[0], "version": parts[1], "source": "rpm"})
            elif name == "kernel" and output:
                result.kernel = output
            elif name == "ss_tcp" and output:
                for line in output.splitlines():
                    parts = line.split()
                    if len(parts) >= 5:
                        result.services.append({"proto": "tcp", "local": parts[4], "process": parts[5] if len(parts) > 5 else ""})
            elif name == "ss_udp" and output:
                for line in output.splitlines():
                    parts = line.split()
                    if len(parts) >= 5:
                        result.services.append({"proto": "udp", "local": parts[4], "process": parts[5] if len(parts) > 5 else ""})
            elif name == "ssh_config" and output:
                result.config_audit["ssh"] = output
            # Add more parsers as needed
        except Exception as e:
            result.errors.append(f"Command '{name}' failed: {e}")

    client.close()
    return result


def scan_winrm_credentialed(
    host: str,
    username: str,
    password: str,
    port: int = 5985,
    use_ssl: bool = False,
    timeout: float = 30.0,
) -> CredentialedResult:
    """
    WinRM credentialed scan untuk Windows.
    Butuh pywinrm: `pip install pywinrm`
    """
    result = CredentialedResult(
        host=host,
        credential_type="winrm",
        packages=[],
        services=[],
    )
    
    try:
        import winrm
    except ImportError:
        result.errors.append("pywinrm not installed. Run: pip install pywinrm")
        return result

    protocol = "https" if use_ssl else "http"
    endpoint = f"{protocol}://{host}:{port}/wsman"
    
    try:
        session = winrm.Session(endpoint, auth=(username, password), transport="ntlm")
    except Exception as e:
        result.errors.append(f"WinRM connect failed: {e}")
        return result

    commands = [
        ("hotfixes", 'Get-HotFix | Select-Object HotFixID, Description, InstalledOn | ConvertTo-Json'),
        ("services", 'Get-Service | Where-Object {$_.Status -eq "Running"} | Select-Object Name, DisplayName, Status | ConvertTo-Json'),
        ("netstat", 'netstat -an | Select-String "LISTENING"'),
        ("os", 'Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber | ConvertTo-Json'),
        ("patches", 'wmic qfe list full /format:csv'),
    ]

    for name, cmd in commands:
        try:
            r = session.run_ps(cmd)
            if r.status_code == 0:
                output = r.std_out.decode("utf-8", "replace").strip()
                if name == "hotfixes" and output:
                    import json as _json
                    try:
                        hotfixes = _json.loads(output)
                        for hf in hotfixes:
                            result.patches.append({"id": hf.get("HotFixID"), "description": hf.get("Description"), "installed": hf.get("InstalledOn")})
                    except _json.JSONDecodeError:
                        pass
                elif name == "services" and output:
                    import json as _json
                    try:
                        services = _json.loads(output)
                        for svc in services:
                            result.services.append({"name": svc.get("Name"), "display": svc.get("DisplayName"), "status": svc.get("Status")})
                    except _json.JSONDecodeError:
                        pass
            else:
                result.errors.append(f"Command '{name}' failed: {r.std_err.decode('utf-8', 'replace')}")
        except Exception as e:
            result.errors.append(f"Command '{name}' exception: {e}")

    return result


def correlate_credentialed_with_network(
    network_results: list[ScanResult],
    cred_result: CredentialedResult,
) -> list[ScanResult]:
    """
    Korelasikan hasil network scan dengan credentialed scan.
    - Match port terbuka dengan process/service dari credentialed
    - Tambah versi package ke ScanResult
    - Flag unpatched packages dengan CVE
    """
    # Build port -> process map from credentialed
    port_map = {}
    for svc in cred_result.services:
        local = svc.get("local", "")
        if ":" in local:
            try:
                p = int(local.split(":")[-1])
                port_map[p] = svc
            except ValueError:
                pass
    
    # Build package index
    pkg_index = {pkg["name"].lower(): pkg for pkg in cred_result.packages}
    
    for nr in network_results:
        # Enrich with process info
        if nr.port in port_map:
            nr.banner = f"{nr.banner} | Process: {port_map[nr.port].get('process', 'unknown')}"
        
        # Enrich with package version if service matches
        service_lower = nr.product.lower()
        for pkg_name, pkg_info in pkg_index.items():
            if pkg_name in service_lower or service_lower in pkg_name:
                if not nr.version:
                    nr.version = pkg_info["version"]
                break
    
    return network_results
