"""Korelasi versi layanan dengan CVE historis (edukasi, bukan exploit).

Pencocokan dilakukan dari string produk/versi hasil fingerprint. Hasilnya
selalu berupa indikasi, bukan bukti kerentanan: versi bisa di-backport oleh
distribusi, dan konfigurasi aktual tetap menentukan.
"""

from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Vuln:
    cve: str
    cvss: float
    level: str  # critical | warning
    title: str
    detail: str
    fixed: str


def _version_tuple(text: str) -> tuple[int, ...]:
    numbers = re.findall(r"\d+", text or "")
    return tuple(int(item) for item in numbers[:4])


def _lt(version: str, threshold: str) -> bool:
    left = _version_tuple(version)
    right = _version_tuple(threshold)
    if not left:
        return False
    width = max(len(left), len(right))
    return left + (0,) * (width - len(left)) < right + (0,) * (width - len(right))


def _version_of(product: str, pattern: str) -> str:
    match = re.search(
        pattern + r"[/ _-]?v?(\d+(?:\.\d+){0,3}[a-z]?\d*)", product or "", re.I
    )
    return match.group(1) if match else ""


def match_vulns(product: str, port: int, proto: str = "tcp") -> list[dict]:
    """Kembalikan daftar CVE yang relevan dengan produk/versi terdeteksi."""
    if proto != "tcp" or not product:
        return []

    found: list[Vuln] = []

    # vsftpd 2.3.4 (backdoor yang pernah disisipkan ke source resmi)
    if re.search(r"vsftpd", product, re.I):
        version = _version_of(product, r"vsftpd")
        if version == "2.3.4":
            found.append(
                Vuln(
                    "CVE-2011-2523",
                    9.8,
                    "critical",
                    "Backdoor vsftpd 2.3.4",
                    "Versi 2.3.4 dari source resmi pernah disusupi backdoor yang "
                    "membuka shell di port 6200.",
                    "2.3.5",
                )
            )

    # OpenSSH: regreSSHion dan user enumeration
    if re.search(r"openssh", product, re.I):
        version = _version_of(product, r"openssh")
        if version and _lt(version, "9.8"):
            found.append(
                Vuln(
                    "CVE-2024-6387",
                    8.1,
                    "critical",
                    "regreSSHion (OpenSSH < 9.8)",
                    "Race condition pada sshd berbasis glibc yang berpotensi RCE "
                    "tanpa autentikasi. Tidak semua distro terpengaruh.",
                    "9.8p1",
                )
            )
        if version and _lt(version, "8.0"):
            found.append(
                Vuln(
                    "CVE-2018-15473",
                    5.3,
                    "warning",
                    "OpenSSH user enumeration (< 8.0)",
                    "Penyerang bisa menebak username yang valid lewat perbedaan "
                    "respons autentikasi.",
                    "8.0",
                )
            )

    # Apache HTTP Server: path traversal / RCE 2.4.49-2.4.50
    if re.search(r"apache", product, re.I):
        version = _version_of(product, r"apache")
        if version in ("2.4.49", "2.4.50"):
            cve = "CVE-2021-41773" if version == "2.4.49" else "CVE-2021-42013"
            found.append(
                Vuln(
                    cve,
                    9.8,
                    "critical",
                    f"Apache {version} path traversal/RCE",
                    "Path traversal pada mod_alias/mod_cgi yang bisa berujung "
                    "eksekusi kode jika CGI aktif.",
                    "2.4.51",
                )
            )

    # ProFTPD 1.3.3c
    if re.search(r"proftpd", product, re.I):
        version = _version_of(product, r"proftpd")
        if version == "1.3.3c":
            found.append(
                Vuln(
                    "CVE-2010-4221",
                    9.8,
                    "critical",
                    "ProFTPD 1.3.3c RCE",
                    "Buffer overflow pada penanganan perintah yang dapat "
                    "mengeksekusi kode jarak jauh.",
                    "1.3.3d",
                )
            )

    # Exim 4.87 - 4.91
    if re.search(r"exim", product, re.I):
        version = _version_of(product, r"exim")
        if version and _lt(version, "4.92") and not _lt(version, "4.87"):
            found.append(
                Vuln(
                    "CVE-2019-10149",
                    9.8,
                    "critical",
                    "Exim 4.87-4.91 RCE",
                    "Ekspansi string pada penerimaan mail memungkinkan eksekusi "
                    "perintah jarak jauh.",
                    "4.92",
                )
            )

    # nginx resolver off-by-one
    if re.search(r"nginx", product, re.I):
        version = _version_of(product, r"nginx")
        if version and _lt(version, "1.20.1"):
            found.append(
                Vuln(
                    "CVE-2021-23017",
                    7.7,
                    "warning",
                    "nginx resolver off-by-one (< 1.20.1)",
                    "Bug pada resolver DNS nginx yang bisa menyebabkan crash atau "
                    "memory corruption jika resolver dikonfigurasi.",
                    "1.20.1 / 1.21.0",
                )
            )

    # Elasticsearch lama
    if re.search(r"elasticsearch", product, re.I):
        version = _version_of(product, r"elasticsearch")
        if version and _lt(version, "1.5"):
            found.append(
                Vuln(
                    "CVE-2015-1427",
                    9.8,
                    "critical",
                    "Elasticsearch Groovy RCE (< 1.5)",
                    "Sandbox Groovy bisa dilewati untuk mengeksekusi kode jarak "
                    "jauh melalui query.",
                    "1.5.0",
                )
            )

    found.sort(key=lambda item: item.cvss, reverse=True)
    return [
        {
            "cve": item.cve,
            "cvss": item.cvss,
            "level": item.level,
            "title": item.title,
            "detail": item.detail,
            "fixed": item.fixed,
        }
        for item in found
    ]
