"""Ekspor hasil pemindaian ke HTML, PDF (lewat HTML), CSV, dan JSON."""

from __future__ import annotations

import csv
import html
import json
import re
import xml.etree.ElementTree as ET
from dataclasses import asdict
from datetime import datetime

from ports_db import CVE_REFERENCES, RISK_COLORS, RISK_ORDER, get_port_info
from risk import RiskSummary, compute_risk
from scanner import Finding, ScanResult, detect_cdn

FINDING_COLORS = {
    "critical": "#ef4444",
    "warning": "#f59e0b",
    "info": "#38bdf8",
}


def _palette(theme: str) -> dict[str, str]:
    if theme == "light":
        return {
            "bg": "#ffffff",
            "card": "#f8fafc",
            "border": "#e2e8f0",
            "text": "#0f172a",
            "muted": "#64748b",
            "accent": "#0369a1",
            "code_bg": "#f1f5f9",
            "code_text": "#0369a1",
            "th_bg": "#f1f5f9",
            "footer": "#94a3b8",
        }
    return {
        "bg": "#0b1220",
        "card": "#111c30",
        "border": "#1e293b",
        "text": "#e2e8f0",
        "muted": "#94a3b8",
        "accent": "#7dd3fc",
        "code_bg": "#0b1220",
        "code_text": "#7dd3fc",
        "th_bg": "#111c30",
        "footer": "#64748b",
    }


def _risk_badge(risk: str) -> str:
    color = RISK_COLORS.get(risk, "#64748b")
    return (
        f'<span style="display:inline-block;padding:2px 10px;border-radius:999px;'
        f'background:{color};color:#fff;font-size:12px;font-weight:600;">'
        f"{html.escape(risk)}</span>"
    )


def _score_badge(summary: RiskSummary) -> str:
    return (
        f'<span style="display:inline-block;padding:4px 14px;border-radius:999px;'
        f'background:{summary.color};color:#fff;font-size:14px;font-weight:700;">'
        f"{summary.grade} &middot; {summary.score}/100 &middot; "
        f"{html.escape(summary.label)}</span>"
    )


def _finding_list(findings: list[Finding]) -> str:
    intro = (
        '<p style="color:#64748b;font-size:11px;margin:2px 0 6px;">'
        "Temuan otomatis dari inspeksi pasif: header keamanan HTTP, sertifikat "
        "TLS, enkripsi layanan, dan kebocoran versi.</p>"
    )
    if not findings:
        return (
            intro
            + '<p style="color:#64748b;font-size:12px;margin:4px 0;">'
            "Tidak ada masalah konfigurasi yang terdeteksi. Ini bukan jaminan "
            "server aman.</p>"
        )
    items = []
    for finding in findings:
        color = FINDING_COLORS.get(finding.level, "#64748b")
        items.append(
            f'<li style="margin:4px 0;"><b style="color:{color};text-transform:uppercase;'
            f'font-size:11px;">{html.escape(finding.level)}</b> '
            f"<b>{html.escape(finding.title)}</b> - "
            f"{html.escape(finding.detail)}</li>"
        )
    return intro + f'<ul style="margin:4px 0;padding-left:20px;">{"".join(items)}</ul>'


def _tls_table(result: ScanResult, palette: dict[str, str]) -> str:
    if not result.tls:
        return ""
    tls = result.tls
    days = tls.get("days_left")
    days_text = f"{days} hari" if days is not None else "-"
    rows = [
        ("Versi TLS", tls.get("version") or "-"),
        ("Cipher", tls.get("cipher") or "-"),
        ("Subject", tls.get("subject") or "-"),
        ("Issuer", tls.get("issuer") or "-"),
        ("Kedaluwarsa", tls.get("not_after") or "-"),
        ("Sisa hari", days_text),
        ("Self-signed", "Ya" if tls.get("self_signed") else "Tidak"),
        ("Verifikasi", tls.get("verification_error") or "OK"),
    ]
    body = "".join(
        f"<tr><td style='color:{palette['muted']};'>{html.escape(key)}</td>"
        f"<td>{html.escape(str(value))}</td></tr>"
        for key, value in rows
    )
    return f"""
    <h4 style="color:{palette['accent']};margin:16px 0 6px;">INSPEKSI TLS</h4>
    <table style="margin-top:0;"><tbody>{body}</tbody></table>
    """


def _http_section(result: ScanResult, palette: dict[str, str]) -> str:
    if not result.http:
        return ""
    http = result.http
    present = ", ".join(http.get("present", [])) or "-"
    missing = ", ".join(http.get("missing", [])) or "-"
    cookies = "; ".join(http.get("cookies", [])) or "-"
    header_rows = "".join(
        f"<tr><td style='color:{palette['muted']};'>{html.escape(key)}</td>"
        f"<td>{html.escape(value)}</td></tr>"
        for key, value in http.get("headers", {}).items()
    )
    return f"""
    <h4 style="color:{palette['accent']};margin:16px 0 6px;">AUDIT HTTP</h4>
    <p style="margin:4px 0;">
      Status: <b>{http.get('status') or '-'}</b> &middot;
      Server: <b>{html.escape(http.get('server') or '-')}</b> &middot;
      Judul: {html.escape(http.get('title') or '-')}
    </p>
    <p style="margin:4px 0;">Header keamanan ada: <b>{html.escape(present)}</b></p>
    <p style="margin:4px 0;">Header keamanan hilang: <b>{html.escape(missing)}</b></p>
    <p style="margin:4px 0;">Cookie: {html.escape(cookies)}</p>
    <table style="margin-top:8px;"><tbody>{header_rows}</tbody></table>
    """


def _detected_vulns(result: ScanResult, palette: dict[str, str]) -> str:
    if not result.vulns:
        return ""
    items = []
    for vuln in result.vulns:
        color = "#ef4444" if vuln["level"] == "critical" else "#f59e0b"
        items.append(
            f'<li style="margin:6px 0;">'
            f'<b style="color:{color};">{html.escape(vuln["cve"])}</b> '
            f'<span style="color:{palette["muted"]};">CVSS {vuln["cvss"]}</span> - '
            f'{html.escape(vuln["title"])}<br>'
            f'<span style="color:{palette["muted"]};">'
            f'{html.escape(vuln["detail"])} Perbaiki ke '
            f'{html.escape(vuln["fixed"])}.</span></li>'
        )
    return f"""
    <h4 style="color:{palette['accent']};margin:16px 0 6px;">
      CVE TERDETEKSI DARI VERSI
    </h4>
    <ul style="margin:4px 0;padding-left:20px;">{''.join(items)}</ul>
    <p style="color:{palette['muted']};font-size:11px;margin:4px 0;">
      Korelasi otomatis dari versi yang terdeteksi. Distribusi bisa melakukan
      backport patch, jadi verifikasi manual tetap diperlukan.
    </p>
    """


def _cve_section(port: int, palette: dict[str, str]) -> str:
    refs = CVE_REFERENCES.get(port, [])
    if not refs:
        return ""
    items = "".join(
        f'<li style="margin:4px 0;"><code>{html.escape(cve)}</code> - '
        f"{html.escape(note)}</li>"
        for cve, note in refs
    )
    return f"""
    <h4 style="color:{palette['accent']};margin:16px 0 6px;">
      REFERENSI CVE HISTORIS (EDUKASI)
    </h4>
    <ul style="margin:4px 0;padding-left:20px;">{items}</ul>
    <p style="color:{palette['muted']};font-size:11px;margin:4px 0;">
      Bukan hasil deteksi versi. Verifikasi versi dan konfigurasi aktual sebelum
      menyimpulkan adanya kerentanan.
    </p>
    """


def build_report_html(
    target: str,
    ip: str,
    started_at: datetime,
    duration: float,
    scanned_count: int,
    timeout: float,
    results: list[ScanResult],
    public: bool = False,
    theme: str = "dark",
) -> str:
    """Bangun laporan HTML mandiri. theme: 'dark' (layar) atau 'light' (PDF)."""
    palette = _palette(theme)
    open_results = sorted(results, key=lambda item: (item.port, item.proto))
    summary = compute_risk(open_results, public)
    cdn = detect_cdn(open_results)
    cdn_html = ""
    if cdn:
        cdn_html = f"""
  <div class="card" style="border-color:#f59e0b;">
    <h3 style="color:#f59e0b;margin:0 0 8px;">&#9888; Target di belakang {cdn}</h3>
    <p class="muted" style="margin:0;">
      Port alternatif 2052-2096 adalah edge proxy CDN, bukan origin. Scan
      berulang atau konkurensi tinggi bisa memicu rate limit/WAF. Untuk audit
      origin, gunakan IP asli bila diizinkan.
    </p>
  </div>
"""

    rows = []
    for result in open_results:
        info = get_port_info(result.port, result.proto)
        product = result.product or "-"
        findings_count = len(result.findings)
        rows.append(
            "<tr>"
            f"<td class='mono'>{result.port}/{result.proto}</td>"
            f"<td><b>{html.escape(info['service'])}</b></td>"
            f"<td>{html.escape(product)}</td>"
            f"<td>{_risk_badge(info['risk'])}</td>"
            f"<td>{html.escape(info['summary'])}</td>"
            f"<td class='mono'>{findings_count}</td>"
            "</tr>"
        )
    if not rows:
        rows.append(
            "<tr><td colspan='6' style='text-align:center;color:#94a3b8;'>"
            "Tidak ada port terbuka yang terdeteksi.</td></tr>"
        )

    details = []
    for result in open_results:
        info = get_port_info(result.port, result.proto)
        risks = "".join(f"<li>{html.escape(item)}</li>" for item in info["risks"])
        prevention = "".join(
            f"<li>{html.escape(item)}</li>" for item in info["prevention"]
        )
        banner = (
            f"<p class='muted'><b>Banner:</b> "
            f"<code>{html.escape(result.banner)}</code></p>"
            if result.banner
            else ""
        )
        product = (
            f"<p class='muted'><b>Terdeteksi:</b> {html.escape(result.product)}</p>"
            if result.product
            else ""
        )
        fingerprint = ""
        if result.confidence:
            fingerprint += (
                f"<p class='muted'><b>Keyakinan fingerprint:</b> "
                f"{html.escape(result.confidence)}</p>"
            )
        if result.os_guess:
            fingerprint += (
                f"<p class='muted'><b>Perkiraan OS:</b> "
                f"{html.escape(result.os_guess)}</p>"
            )
        details.append(
            f"""
            <section class="card">
              <h3>Port {result.port}/{result.proto} &middot; {html.escape(info['service'])}
                {_risk_badge(info['risk'])}
              </h3>
              <p>{html.escape(info['what'])}</p>
              {product}
              {banner}
              {fingerprint}
              {_tls_table(result, palette)}
              {_http_section(result, palette)}
              <h4>Temuan Inspeksi</h4>
              {_finding_list(result.findings)}
              {_detected_vulns(result, palette)}
              {_cve_section(result.port, palette)}
              <h4>Kemungkinan jika port ini terbuka</h4>
              <ul>{risks}</ul>
              <h4>Pencegahan</h4>
              <ul>{prevention}</ul>
            </section>
            """
        )
    if not details:
        details.append("<p>Tidak ada detail karena tidak ada port terbuka.</p>")

    generated = datetime.now().strftime("%d %B %Y, %H:%M:%S")
    exposure = "Publik" if public else "Lokal / privat"

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
<meta charset="utf-8">
<title>Laporan CyberHunt - {html.escape(target)}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0; padding: 32px; background: {palette['bg']}; color: {palette['text']};
    font-family: "Segoe UI", Arial, sans-serif; line-height: 1.6;
  }}
  .wrap {{ max-width: 1000px; margin: 0 auto; }}
  h1 {{ margin: 0 0 4px; font-size: 28px; }}
  h2 {{ margin-top: 34px; border-bottom: 1px solid {palette['border']}; padding-bottom: 8px; }}
  h3 {{ margin: 0 0 12px; font-size: 18px; }}
  h4 {{ margin: 18px 0 6px; color: {palette['accent']}; font-size: 13px;
       text-transform: uppercase; letter-spacing: .04em; }}
  .muted {{ color: {palette['muted']}; }}
  .mono {{ font-family: Consolas, "Courier New", monospace; }}
  .meta {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
          gap: 12px; margin: 24px 0; }}
  .meta div {{ background: {palette['card']}; border: 1px solid {palette['border']};
              border-radius: 10px; padding: 12px 16px; }}
  .meta span {{ display: block; color: {palette['muted']}; font-size: 11px;
               text-transform: uppercase; letter-spacing: .05em; }}
  .meta b {{ font-size: 15px; }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 14px; }}
  th, td {{ text-align: left; padding: 9px 12px;
           border-bottom: 1px solid {palette['border']}; vertical-align: top; }}
  th {{ background: {palette['th_bg']}; color: {palette['muted']}; font-size: 11px;
       text-transform: uppercase; letter-spacing: .05em; }}
  .card {{ background: {palette['card']}; border: 1px solid {palette['border']};
          border-radius: 12px; padding: 20px 24px; margin: 16px 0; }}
  code {{ background: {palette['code_bg']}; padding: 2px 6px; border-radius: 6px;
         color: {palette['code_text']}; }}
  ul {{ margin: 4px 0; padding-left: 22px; }}
  footer {{ margin-top: 40px; color: {palette['footer']}; font-size: 12px;
           border-top: 1px solid {palette['border']}; padding-top: 16px; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Laporan Pemindaian Port</h1>
  <p class="muted">CyberHunt v5.0 &middot; dibuat {generated}</p>
  <p>{_score_badge(summary)}</p>

  <div class="meta">
    <div><span>Target</span><b>{html.escape(target)}</b></div>
    <div><span>Alamat IP</span><b class="mono">{html.escape(ip)}</b></div>
    <div><span>Eksposur</span><b>{exposure}</b></div>
    <div><span>Waktu Mulai</span><b>{started_at.strftime('%d/%m/%Y %H:%M:%S')}</b></div>
    <div><span>Durasi</span><b>{duration:.2f} detik</b></div>
    <div><span>Port Dipindai</span><b>{scanned_count}</b></div>
    <div><span>Port Terbuka</span><b>{summary.total_open}</b></div>
    <div><span>Risiko Tinggi / Sedang / Rendah</span>
         <b>{summary.high} / {summary.medium} / {summary.low}</b></div>
    <div><span>Temuan Kritis / Peringatan</span>
         <b>{summary.critical_findings} / {summary.warning_findings}</b></div>
    <div><span>CVE Terdeteksi dari Versi</span><b>{summary.cve_count}</b></div>
    <div><span>Timeout per Port</span><b>{timeout:.1f} detik</b></div>
  </div>
  {cdn_html}

  <h2>Ringkasan Port Terbuka</h2>
  <table>
    <thead><tr><th>Port/Proto</th><th>Layanan</th><th>Deteksi</th><th>Risiko</th>
      <th>Ringkasan</th><th>Temuan</th></tr></thead>
    <tbody>{''.join(rows)}</tbody>
  </table>

  <h2>Penjelasan, Temuan &amp; Pencegahan</h2>
  {''.join(details)}

  <footer>
    CyberHunt adalah network security scanner. Pindai hanya perangkat atau jaringan
    yang Anda miliki atau yang Anda berwenang uji. Hasil pemindaian tidak
    menjamin ada/tidaknya kerentanan; selalu lakukan audit menyeluruh.
  </footer>
</div>
</body>
</html>
"""


def export_html(
    path: str,
    target: str,
    ip: str,
    started_at: datetime,
    duration: float,
    scanned_count: int,
    timeout: float,
    results: list[ScanResult],
    public: bool = False,
    theme: str = "dark",
) -> None:
    """Tulis laporan HTML mandiri."""
    doc = build_report_html(
        target=target,
        ip=ip,
        started_at=started_at,
        duration=duration,
        scanned_count=scanned_count,
        timeout=timeout,
        results=results,
        public=public,
        theme=theme,
    )
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(doc)


def export_csv(path: str, results: list[ScanResult]) -> None:
    """Tulis hasil pemindaian ke CSV (kompatibel Excel)."""
    fieldnames = [
        "port",
        "proto",
        "state",
        "service",
        "product",
        "version",
        "confidence",
        "os_guess",
        "risk",
        "summary",
        "banner",
        "latency_ms",
        "tls_version",
        "tls_issuer",
        "tls_days_left",
        "http_status",
        "http_server",
        "http_missing_headers",
        "findings",
        "cves_detected",
        "cves",
        "what",
        "risks",
        "prevention",
    ]
    with open(path, "w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for result in sorted(results, key=lambda item: (item.port, item.proto)):
            info = get_port_info(result.port, result.proto)
            tls = result.tls or {}
            http = result.http or {}
            writer.writerow(
                {
                    "port": result.port,
                    "proto": result.proto,
                    "state": result.state,
                    "service": info["service"],
                    "product": result.product,
                    "version": result.version,
                    "confidence": result.confidence,
                    "os_guess": result.os_guess,
                    "risk": info["risk"],
                    "summary": info["summary"],
                    "banner": result.banner,
                    "latency_ms": result.latency_ms,
                    "tls_version": tls.get("version", ""),
                    "tls_issuer": tls.get("issuer", ""),
                    "tls_days_left": tls.get("days_left", ""),
                    "http_status": http.get("status", ""),
                    "http_server": http.get("server", ""),
                    "http_missing_headers": ", ".join(http.get("missing", [])),
                    "findings": " | ".join(
                        f"{finding.level}: {finding.title}" for finding in result.findings
                    ),
                    "cves_detected": ", ".join(
                        vuln["cve"] for vuln in result.vulns
                    ),
                    "cves": ", ".join(cve for cve, _ in CVE_REFERENCES.get(result.port, [])),
                    "what": info["what"],
                    "risks": " | ".join(info["risks"]),
                    "prevention": " | ".join(info["prevention"]),
                }
            )


def export_json(
    path: str,
    target: str,
    ip: str,
    started_at: datetime,
    duration: float,
    scanned_count: int,
    timeout: float,
    results: list[ScanResult],
    public: bool = False,
) -> None:
    """Tulis hasil lengkap ke JSON untuk otomasi/integrasi."""
    summary = compute_risk(results, public)
    payload = {
        "tool": "CyberHunt",
        "version": "5.0",
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "target": target,
        "ip": ip,
        "public": public,
        "started_at": started_at.isoformat(timespec="seconds"),
        "duration_seconds": round(duration, 3),
        "scanned_ports": scanned_count,
        "timeout_seconds": timeout,
        "risk": {
            "score": summary.score,
            "grade": summary.grade,
            "label": summary.label,
            "high": summary.high,
            "medium": summary.medium,
            "low": summary.low,
            "critical_findings": summary.critical_findings,
            "warning_findings": summary.warning_findings,
            "cve_count": summary.cve_count,
        },
        "results": [
            {
                "port": result.port,
                "proto": result.proto,
                "state": result.state,
                "service": get_port_info(result.port, result.proto)["service"],
                "risk": get_port_info(result.port, result.proto)["risk"],
                "summary": get_port_info(result.port, result.proto)["summary"],
                "product": result.product,
                "version": result.version,
                "confidence": result.confidence,
                "os_guess": result.os_guess,
                "banner": result.banner,
                "latency_ms": result.latency_ms,
                "tls": result.tls,
                "http": result.http,
                "findings": [asdict(finding) for finding in result.findings],
                "vulns": result.vulns,
                "cves": [
                    {"id": cve, "note": note}
                    for cve, note in CVE_REFERENCES.get(result.port, [])
                ],
                "what": get_port_info(result.port, result.proto)["what"],
                "risks": get_port_info(result.port, result.proto)["risks"],
                "prevention": get_port_info(result.port, result.proto)["prevention"],
            }
            for result in sorted(results, key=lambda item: (item.port, item.proto))
        ],
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)


def export_nmap_xml(
    path: str,
    target: str,
    ip: str,
    started_at: datetime,
    duration: float,
    results: list[ScanResult],
) -> None:
    """Tulis hasil ke format XML Nmap agar bisa dipakai alat lain."""
    root = ET.Element(
        "nmaprun",
        scanner="cyberhunt",
        args=f"cyberhunt {target}",
        start=str(int(started_at.timestamp())),
        version="5.0",
        xmloutputversion="1.05",
    )
    host = ET.SubElement(root, "host")
    ET.SubElement(host, "status", state="up", reason="user-set")
    ET.SubElement(
        host,
        "address",
        addr=ip,
        addrtype="ipv6" if ":" in ip else "ipv4",
    )
    hostnames = ET.SubElement(host, "hostnames")
    ET.SubElement(hostnames, "hostname", name=target, type="user")

    ports_el = ET.SubElement(host, "ports")
    for result in sorted(results, key=lambda item: (item.port, item.proto)):
        info = get_port_info(result.port, result.proto)
        port_el = ET.SubElement(
            ports_el,
            "port",
            protocol=result.proto,
            portid=str(result.port),
        )
        ET.SubElement(
            port_el,
            "state",
            state="open",
            reason="udp-response" if result.proto == "udp" else "syn-ack",
        )
        service_name = re.sub(r"[^a-z0-9]+", "-", info["service"].lower()).strip("-")
        service = ET.SubElement(
            port_el,
            "service",
            name=service_name[:30] or "unknown",
            method="probed" if result.product else "table",
        )
        if result.product:
            service.set("product", result.product[:120])
        if result.version:
            service.set("version", result.version)
        if result.confidence:
            service.set("extrainfo", f"confidence={result.confidence}")
        for vuln in result.vulns:
            script = ET.SubElement(
                port_el,
                "script",
                id=vuln["cve"],
                output=f"CVSS {vuln['cvss']}: {vuln['title']}",
            )
            script.set("severity", vuln["level"])

    runstats = ET.SubElement(root, "runstats")
    finished = ET.SubElement(runstats, "finished", time=str(int(started_at.timestamp())))
    finished.set("elapsed", f"{duration:.2f}")
    ET.SubElement(
        runstats,
        "hosts",
        up="1",
        down="0",
        total="1",
    )
    ET.indent(root, space="  ")
    tree = ET.ElementTree(root)
    tree.write(path, encoding="utf-8", xml_declaration=True)


def sort_results_by_risk(results: list[ScanResult]) -> list[ScanResult]:
    """Urutkan hasil berdasarkan tingkat risiko lalu nomor port."""
    return sorted(
        results,
        key=lambda item: (
            RISK_ORDER.get(get_port_info(item.port, item.proto)["risk"], 9),
            item.port,
            item.proto,
        ),
    )
