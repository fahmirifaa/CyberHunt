"""CyberHunt CLI - pemindaian port untuk terminal/otomasi.

Contoh:
    python cli.py 127.0.0.1
    python cli.py example.com -p web --json hasil.json
    python cli.py 192.168.1.1 -p 1-1024 -t 0.3 -T 300 --html laporan.html
    python cli.py 127.0.0.1 --udp --nmap-xml hasil.xml --diff
    python cli.py example.com --credentialed-ssh user --ssh-key ~/.ssh/id_rsa
    python cli.py 192.168.1.10 --credentialed-winrm admin --password 'Pass123'
    python cli.py uinbanten.ac.id --multi-ip --waf-safe --diff --nmap-xml report.xml --authorized
"""

from __future__ import annotations

import argparse
import sys
from datetime import datetime

import history
import report
import risk
import scanner
from ports_db import SCAN_PROFILES, UDP_SCAN_PORTS, get_port_info

ALIASES = {
    "quick": "cepat (port umum)",
    "top100": "100 port populer",
    "web": "web",
    "db": "database",
    "database": "database",
    "remote": "remote access",
    "full": "1 - 65535 (lambat)",
}


def parse_ports(value: str) -> list[int]:
    ports: set[int] = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_text, end_text = part.split("-", 1)
            start, end = int(start_text), int(end_text)
            if start > end:
                raise ValueError(f"Rentang tidak valid: {part}")
            ports.update(range(start, end + 1))
        else:
            ports.add(int(part))
    return sorted(ports)


def resolve_ports(value: str) -> list[int]:
    key = value.strip().lower()
    key = ALIASES.get(key, key)
    for profile in SCAN_PROFILES:
        if profile["label"].lower() != key:
            continue
        if "ports" in profile:
            return list(profile["ports"])
        return list(range(int(profile["start"]), int(profile["end"]) + 1))
    return parse_ports(value)


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="cyberhunt",
        description="CyberHunt CLI - network security scanner dengan deep inspection.",
    )
    parser.add_argument("host", help="IP, domain, atau URL target")
    parser.add_argument(
        "-p",
        "--ports",
        default="quick",
        help="quick | top100 | web | db | remote | 1-1024 | 80,443,8000-8100",
    )
    parser.add_argument("-t", "--timeout", type=float, default=0.5)
    parser.add_argument("-T", "--threads", type=int, default=250)
    parser.add_argument(
        "--family",
        choices=("auto", "ipv4", "ipv6"),
        default="auto",
        help="Preferensi keluarga alamat IP (default: auto)",
    )
    parser.add_argument(
        "--udp",
        action="store_true",
        help="Ikut pindai port UDP umum (DNS, NTP, SNMP, mDNS, dll.)",
    )
    parser.add_argument(
        "--udp-ports",
        help="Daftar port UDP kustom, mis. 53,123,161,5353",
    )
    parser.add_argument(
        "--no-deep",
        action="store_true",
        help="Matikan inspeksi service/TLS/HTTP (lebih cepat)",
    )
    parser.add_argument(
        "--no-retry",
        action="store_true",
        help="Jangan verifikasi ulang port penting yang tidak merespons",
    )
    
    # Multi-IP / Vantage Point
    parser.add_argument(
        "--multi-ip",
        action="store_true",
        help="Scan dari multiple source IP (vantage points) untuk bypass WAF/rate limit",
    )
    parser.add_argument(
        "--source-ips",
        help="Comma-separated source IPs untuk multi-IP scan (interface/IP alias)",
    )
    
    # Credentialed scans
    parser.add_argument(
        "--credentialed-ssh",
        help="SSH credentialed scan: username (butuh paramiko: pip install paramiko)",
    )
    parser.add_argument(
        "--ssh-key",
        help="Path ke SSH private key untuk credentialed scan",
    )
    parser.add_argument(
        "--ssh-password",
        help="SSH password (kurang aman, prefer key)",
    )
    parser.add_argument(
        "--credentialed-winrm",
        help="WinRM credentialed scan: username (butuh pywinrm: pip install pywinrm)",
    )
    parser.add_argument(
        "--winrm-password",
        help="WinRM password",
    )
    parser.add_argument(
        "--winrm-ssl",
        action="store_true",
        help="Gunakan WinRM over HTTPS (port 5986)",
    )
    parser.add_argument(
        "--correlate-credentialed",
        action="store_true",
        help="Korelasikan credentialed findings dengan network scan",
    )
    
    # Nuclei web scanner
    parser.add_argument(
        "--nuclei",
        action="store_true",
        help="Jalankan Nuclei web vulnerability scan (butuh nuclei binary)",
    )
    parser.add_argument(
        "--nuclei-severity",
        help="Nuclei severity filter: critical,high,medium,low,info",
    )
    parser.add_argument(
        "--nuclei-templates",
        help="Custom nuclei templates path atau comma-separated template IDs",
    )
    parser.add_argument(
        "--nuclei-rate",
        type=int,
        default=150,
        help="Nuclei rate limit (default: 150)",
    )
    
    # CIS Benchmark
    parser.add_argument(
        "--cis",
        action="store_true",
        help="Jalankan CIS Benchmark checks (Linux/Docker)",
    )
    parser.add_argument(
        "--cis-docker",
        action="store_true",
        help="Include Docker CIS checks",
    )
    
    # Evaluation
    parser.add_argument(
        "--evaluate",
        action="store_true",
        help="Jalankan evaluasi vs Nmap/Masscan (butuh ground truth JSON)",
    )
    parser.add_argument(
        "--ground-truth",
        help="Path ke ground truth JSON untuk evaluasi",
    )
    parser.add_argument(
        "--eval-scanners",
        help="Comma-separated scanners untuk evaluasi: cyberhunt,nmap,masscan",
    )
    
    # WAF-safe mode (CLI flag)
    parser.add_argument(
        "--waf-safe",
        action="store_true",
        help="Mode WAF-safe: thread=100, timeout=2s, deep=on",
    )
    parser.add_argument(
        "--no-banner", action="store_true", help="Jangan ambil banner"
    )
    parser.add_argument("--json", help="Simpan hasil ke file JSON")
    parser.add_argument("--html", help="Simpan laporan ke file HTML")
    parser.add_argument("--csv", help="Simpan hasil ke file CSV")
    parser.add_argument("--nmap-xml", help="Simpan hasil ke XML kompatibel Nmap")
    parser.add_argument(
        "--diff",
        action="store_true",
        help="Bandingkan dengan scan terakhir target yang sama",
    )
    parser.add_argument(
        "--no-history",
        action="store_true",
        help="Jangan simpan hasil ke riwayat lokal",
    )
    parser.add_argument(
        "--authorized",
        action="store_true",
        help="Tandai bahwa Anda berwenang memindai target (opsional, untuk log)",
    )
    args = parser.parse_args()

    # WAF-safe mode overrides
    if args.waf_safe:
        args.threads = 100
        args.timeout = 2.0
        args.no_deep = False
        print("[*] Mode WAF-safe aktif: threads=100, timeout=2s, deep=on")

    try:
        ip = scanner.resolve_host(args.host, args.family)
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    public = scanner.is_public_ip(ip)
    if public and not args.authorized:
        print(
            "[*] Target publik. Pastikan Anda berwenang memindainya "
            "(flag --authorized bersifat opsional).",
            file=sys.stderr,
        )

    try:
        ports = resolve_ports(args.ports)
        udp_ports = (
            parse_ports(args.udp_ports) if args.udp_ports else list(UDP_SCAN_PORTS)
        )
        if not args.udp and args.udp_ports:
            args.udp = True
    except ValueError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 2

    # Parse source IPs for multi-IP scan
    source_ips = None
    if args.multi_ip:
        if args.source_ips:
            source_ips = [ip.strip() for ip in args.source_ips.split(",")]
        else:
            source_ips = ["auto"]
        print(f"[*] Multi-IP scan aktif: {source_ips}")

    # Parse nuclei severity
    nuclei_severity = None
    if args.nuclei_severity:
        nuclei_severity = [s.strip() for s in args.nuclei_severity.split(",")]

    # Parse nuclei templates
    nuclei_templates = None
    if args.nuclei_templates:
        nuclei_templates = [t.strip() for t in args.nuclei_templates.split(",")]

    # Parse eval scanners
    eval_scanners = None
    if args.eval_scanners:
        eval_scanners = [s.strip() for s in args.eval_scanners.split(",")]

    total_ports = len(ports) + (len(udp_ports) if args.udp else 0)
    print(
        f"CyberHunt - memindai {args.host} ({ip}) | "
        f"{len(ports)} TCP"
        + (f" + {len(udp_ports)} UDP" if args.udp else "")
        + f" | {'publik' if public else 'lokal/privat'}",
        flush=True,
    )

    previous = history.load_last(args.host, ip)
    started_at = datetime.now()
    diagnostics = None

    # ============================================================
    # Multi-IP / Vantage Point Scan
    # ============================================================
    if args.multi_ip:
        print(f"[*] Memulai multi-IP scan dari {len(source_ips)} vantage point...")
        vp_results = scanner.scan_multi_ip(
            ip,
            ports,
            source_ips=source_ips,
            timeout=args.timeout,
            grab_banner=not args.no_banner,
            deep=not args.no_deep,
            max_workers=args.threads,
            retry_known=not args.no_retry,
        )
        # Merge results from all vantage points
        all_results = []
        for vp in vp_results:
            if vp.error:
                print(f"[!] VP {vp.source_label} ({vp.source_ip}): ERROR - {vp.error}")
            else:
                print(f"[+] VP {vp.source_label} ({vp.source_ip}): {len(vp.results)} port terbuka ({vp.duration:.1f}s)")
                for r in vp.results:
                    r.banner = f"{r.banner} | VP: {vp.source_label}".strip(" | ")
                all_results.extend(vp.results)
        
        # Deduplicate by port/proto
        seen = set()
        results = []
        for r in all_results:
            key = (r.port, r.proto)
            if key not in seen:
                seen.add(key)
                results.append(r)
        results.sort(key=lambda item: (item.port, item.proto))
        
        duration = sum(vp.duration for vp in vp_results if not vp.error)
    
    else:
        # ============================================================
        # Standard Single-IP Scan
        # ============================================================
        diagnostics = scanner.ScanDiagnostics()
        results = scanner.scan_ports(
            ip,
            ports,
            timeout=args.timeout,
            grab_banner=not args.no_banner,
            deep=not args.no_deep,
            max_workers=args.threads,
            retry_known=not args.no_retry,
            diagnostics=diagnostics,
        )
        duration = (datetime.now() - started_at).total_seconds()

    # UDP Scan
    if args.udp:
        udp_results = scanner.scan_udp(
            ip,
            udp_ports,
            timeout=args.timeout,
            max_workers=min(args.threads, 100),
        )
        results.extend(udp_results)
        results.sort(key=lambda item: (item.port, item.proto))
        duration = (datetime.now() - started_at).total_seconds()

    # ============================================================
    # Credentialed Scans
    # ============================================================
    ssh_result = None
    winrm_result = None

    if args.credentialed_ssh:
        print(f"[*] Memulai SSH credentialed scan sebagai {args.credentialed_ssh}...")
        from credentialed import scan_ssh_credentialed
        ssh_result = scan_ssh_credentialed(
            ip,
            args.credentialed_ssh,
            password=args.ssh_password,
            key_path=args.ssh_key,
            timeout=30.0,
        )
        if ssh_result.errors:
            for e in ssh_result.errors:
                print(f"[!] SSH: {e}")
        else:
            print(f"[+] SSH scan selesai: {len(ssh_result.packages)} packages, {len(ssh_result.services)} services")

    if args.credentialed_winrm:
        if not args.winrm_password:
            print("[ERROR] WinRM butuh --winrm-password", file=sys.stderr)
            return 2
        print(f"[*] Memulai WinRM credentialed scan sebagai {args.credentialed_winrm}...")
        from credentialed import scan_winrm_credentialed
        winrm_result = scan_winrm_credentialed(
            ip,
            args.credentialed_winrm,
            args.winrm_password,
            port=5986 if args.winrm_ssl else 5985,
            use_ssl=args.winrm_ssl,
            timeout=60.0,
        )
        if winrm_result.errors:
            for e in winrm_result.errors:
                print(f"[!] WinRM: {e}")
        else:
            print(f"[+] WinRM scan selesai: {len(winrm_result.hotfixes)} hotfixes, {len(winrm_result.services)} services")

    # Korelasikan credentialed findings
    if args.correlate_credentialed and (ssh_result or winrm_result):
        print("[*] Mengkorelasikan credentialed findings dengan network scan...")
        if ssh_result:
            from credentialed import correlate_with_network
            results = correlate_with_network(ssh_result, results)
        if winrm_result:
            from credentialed.winrm import correlate_with_network as correlate_winrm
            results = correlate_winrm(winrm_result, results)
        print("[+] Korelasi selesai")

    # ============================================================
    # Nuclei Web Vulnerability Scan
    # ============================================================
    nuclei_results = None
    if args.nuclei:
        print("[*] Memulai Nuclei web vulnerability scan...")
        from nuclei_wrapper import NucleiScanner, nuclei_findings_to_cyberhunt
        nuclei_scanner = NucleiScanner(
            severity=nuclei_severity,
            rate_limit=args.nuclei_rate,
            timeout=10,
        )
        if not nuclei_scanner.check_installed():
            print("[!] Nuclei binary tidak ditemukan. Install: https://github.com/projectdiscovery/nuclei")
        else:
            # Scan web ports only
            web_ports = [r.port for r in results if r.port in {80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9200}]
            if web_ports:
                targets = [f"{'https' if p in {443, 8443} else 'http'}://{ip}:{p}" for p in web_ports]
                nuclei_results = nuclei_scanner.scan_multiple(targets, max_concurrent=3)
                total_findings = sum(len(r.findings) for r in nuclei_results)
                print(f"[+] Nuclei selesai: {total_findings} findings di {len(targets)} target")
                
                # Tambahkan findings ke results
                for nr in nuclei_results:
                    for port in web_ports:
                        if f":{port}" in nr.target:
                            for finding in nr.findings:
                                # Cari ScanResult yang cocok
                                for r in results:
                                    if r.port == port:
                                        pg_findings = nuclei_findings_to_cyberhunt([finding])
                                        for pf in pg_findings:
                                            from scanner import Finding
                                            r.findings.append(Finding(
                                                pf["level"],
                                                pf["title"],
                                                pf["detail"],
                                            ))
                            break
            else:
                print("[!] Tidak ada web port terbuka untuk di-scan Nuclei")

    # ============================================================
    # CIS Benchmark
    # ============================================================
    cis_result = None
    if args.cis:
        print("[*] Memulai CIS Benchmark checks...")
        from cis_benchmark import run_cis_linux
        cis_result = run_cis_linux()
        print(f"[+] CIS Linux: {cis_result.passed}/{cis_result.total_checks} passed (Score: {cis_result.score}%)")
        for check in cis_result.checks:
            if not check["passed"]:
                print(f"  [FAIL] {check['id']}: {check['title']} - {check['detail']}")

    # ============================================================
    # Evaluation
    # ============================================================
    if args.evaluate:
        if not args.ground_truth:
            print("[ERROR] --evaluate butuh --ground-truth JSON", file=sys.stderr)
            return 2
        print("[*] Memulai evaluasi vs Nmap/Masscan...")
        from evaluation import run_full_evaluation, generate_markdown_report
        eval_result = run_full_evaluation(
            target=args.host,
            ground_truth_path=args.ground_truth,
            scanners=eval_scanners or ["cyberhunt", "nmap", "masscan"],
            ports=ports,
            cyberhunt_kwargs={
                "timeout": args.timeout,
                "deep": not args.no_deep,
                "max_workers": args.threads,
                "retry_known": not args.no_retry,
            },
        )
        print(generate_markdown_report(eval_result))
        
        # Save eval report
        eval_file = f"eval_{args.host.replace('.', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
        with open(eval_file, "w") as f:
            f.write(generate_markdown_report(eval_result))
        print(f"[+] Evaluation report saved: {eval_file}")

    duration = (datetime.now() - started_at).total_seconds()
    summary = risk.compute_risk(results, public)

    # Output results...

    if results:
        print()
        print(
            f"{'PORT/PROTO':<12}{'LAYANAN':<20}{'RISIKO':<9}"
            f"{'DETEKSI':<32}RINGKASAN"
        )
        print("-" * 105)
        for result in results:
            info = get_port_info(result.port, result.proto)
            product = (result.product or "-")[:30]
            print(
                f"{f'{result.port}/{result.proto}':<12}"
                f"{info['service'][:19]:<20}{info['risk']:<9}"
                f"{product:<32}{info['summary']}"
            )
        print("-" * 105)
    else:
        print("\nTidak ada port terbuka yang terdeteksi.")

    print()
    print(
        f"Skor risiko: {summary.score}/100 | Grade {summary.grade} "
        f"({summary.label}) | Terbuka: {summary.total_open} | "
        f"Tinggi/Sedang/Rendah: {summary.high}/{summary.medium}/{summary.low} | "
        f"Temuan kritis/peringatan: {summary.critical_findings}/"
        f"{summary.warning_findings} | CVE: {summary.cve_count} | "
        f"Durasi: {duration:.2f}s"
    )

    cdn = scanner.detect_cdn(results)
    if cdn:
        print(
            f"[!] Target di belakang {cdn}: port alternatif 2052-2096 adalah "
            "edge proxy CDN, bukan origin. Scan berulang bisa memicu rate limit."
        )

    rate_info = scanner.detect_rate_limit(results)
    suspicion = scanner.rate_limit_suspicion(diagnostics)
    if rate_info:
        details = "; ".join(rate_info["evidence"])
        retry = rate_info.get("retry_after", "")
        print(
            f"[!] Rate limit terdeteksi: {details}."
            + (f" Retry-After: {retry}." if retry else "")
            + " Tunggu beberapa menit, turunkan --threads, atau pakai "
            "--waf-safe. Hasil scan mungkin tidak lengkap."
        )
    elif suspicion:
        percent = int(round(float(suspicion["ratio"]) * 100))
        print(
            f"[!] {percent}% koneksi timeout "
            f"({suspicion['timeout']} dari {suspicion['attempted']} percobaan). "
            "Kemungkinan target membatasi koneksi (firewall/rate limit). "
            "Coba turunkan --threads, naikkan --timeout, atau tunggu beberapa menit."
        )

    diff_data = history.diff(previous, results, summary)
    if args.diff:
        print()
        print(history.summarize(diff_data))
        if diff_data:
            for item in diff_data["added"]:
                print(
                    f"  + {item['port']}/{item['proto']} "
                    f"{item['service']} ({item['risk']})"
                )
            for item in diff_data["removed"]:
                print(
                    f"  - {item['port']}/{item['proto']} "
                    f"{item['service']} ({item['risk']})"
                )
            for item in diff_data["changed"]:
                print(
                    f"  ~ {item['port']}/{item['proto']} "
                    f"{item['old_product'] or '-'} -> {item['new_product'] or '-'}"
                )

    if not args.no_history:
        history.save_scan(args.host, ip, results, summary)

    common = dict(
        target=args.host,
        ip=ip,
        started_at=started_at,
        duration=duration,
        scanned_count=total_ports,
        timeout=args.timeout,
        results=results,
        public=public,
    )
    if args.html:
        report.export_html(args.html, **common)
        print(f"Laporan HTML: {args.html}")
    if args.json:
        report.export_json(args.json, **common)
        print(f"Data JSON: {args.json}")
    if args.csv:
        report.export_csv(args.csv, results)
        print(f"Data CSV: {args.csv}")
    if args.nmap_xml:
        report.export_nmap_xml(
            args.nmap_xml,
            target=args.host,
            ip=ip,
            started_at=started_at,
            duration=duration,
            results=results,
        )
        print(f"XML Nmap: {args.nmap_xml}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
