"""Evaluation framework: bandingin CyberHunt vs Nmap/OpenVAS/Wazuh."""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from scanner import ScanResult, scan_ports


@dataclass
class GroundTruthPort:
    port: int
    proto: str = "tcp"
    service: str = ""
    product: str = ""
    version: str = ""
    state: str = "open"  # open, closed, filtered


@dataclass
class ScannerResult:
    scanner_name: str
    target: str
    ports_found: list[dict]  # port, proto, service, product, version
    duration: float
    error: Optional[str] = None


@dataclass
class ComparisonMetrics:
    target: str
    ground_truth: list[GroundTruthPort]
    results: dict[str, ScannerResult]
    metrics: dict[str, dict] = field(default_factory=dict)
    
    # Per-scanner metrics
    # metrics[scanner] = {
    #     "tp": int, "fp": int, "fn": int, "tn": int,
    #     "precision": float, "recall": float, "f1": float,
    #     "service_accuracy": float, "version_accuracy": float,
    #     "duration": float,
    # }


def load_ground_truth(json_path: str) -> list[GroundTruthPort]:
    with open(json_path, "r") as f:
        data = json.load(f)
    return [GroundTruthPort(**item) for item in data]


def save_ground_truth(path: str, ports: list[GroundTruthPort]) -> None:
    with open(path, "w") as f:
        json.dump([p.__dict__ for p in ports], f, indent=2)


def run_cyberhunt(target: str, ports: list[int], **kwargs) -> ScannerResult:
    started = time.time()
    try:
        results = scan_ports(target, ports, **kwargs)
        return ScannerResult(
            scanner_name="CyberHunt",
            target=target,
            ports_found=[
                {
                    "port": r.port,
                    "proto": r.proto,
                    "service": r.product.split()[0] if r.product else "",
                    "product": r.product,
                    "version": r.version,
                }
                for r in results
            ],
            duration=time.time() - started,
        )
    except Exception as e:
        return ScannerResult(
            scanner_name="CyberHunt",
            target=target,
            ports_found=[],
            duration=time.time() - started,
            error=str(e),
        )


def run_nmap(target: str, ports: list[int], args: str = "-sS -sV") -> ScannerResult:
    port_str = ",".join(str(p) for p in ports)
    started = time.time()
    try:
        cmd = ["nmap", "-p", port_str, "-oX", "-", *args.split(), target]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if proc.returncode != 0:
            return ScannerResult("Nmap", target, [], time.time() - started, proc.stderr)
        
        # Parse XML
        import xml.etree.ElementTree as ET
        root = ET.fromstring(proc.stdout)
        ports_found = []
        for host in root.findall(".//host"):
            for port_elem in host.findall(".//port"):
                port_id = int(port_elem.get("portid", 0))
                proto = port_elem.get("protocol", "tcp")
                state_elem = port_elem.find("state")
                state = state_elem.get("state") if state_elem is not None else "unknown"
                if state != "open":
                    continue
                service_elem = port_elem.find("service")
                service = service_elem.get("name", "") if service_elem is not None else ""
                product = service_elem.get("product", "") if service_elem is not None else ""
                version = service_elem.get("version", "") if service_elem is not None else ""
                ports_found.append({
                    "port": port_id,
                    "proto": proto,
                    "service": service,
                    "product": product,
                    "version": version,
                })
        return ScannerResult("Nmap", target, ports_found, time.time() - started)
    except Exception as e:
        return ScannerResult("Nmap", target, [], time.time() - started, str(e))


def run_openvas(target: str, ports: list[int]) -> ScannerResult:
    """Placeholder untuk OpenVAS/GVM - butuh setup GVM."""
    return ScannerResult("OpenVAS", target, [], 0, "OpenVAS not implemented (requires GVM setup)")


def run_masscan(target: str, ports: list[int]) -> ScannerResult:
    port_str = ",".join(str(p) for p in ports)
    started = time.time()
    try:
        cmd = ["masscan", "-p", port_str, "--rate", "1000", "-oJ", "-", target]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        if proc.returncode != 0 and proc.returncode != 1:
            return ScannerResult("Masscan", target, [], time.time() - started, proc.stderr)
        
        ports_found = []
        for line in proc.stdout.strip().splitlines():
            if not line:
                continue
            import json
            try:
                data = json.loads(line)
                if data.get("ports"):
                    for p in data["ports"]:
                        ports_found.append({
                            "port": p["port"],
                            "proto": p["proto"],
                            "service": "",
                            "product": "",
                            "version": "",
                        })
            except json.JSONDecodeError:
                continue
        return ScannerResult("Masscan", target, ports_found, time.time() - started)
    except Exception as e:
        return ScannerResult("Masscan", target, [], time.time() - started, str(e))


def compare_results(
    ground_truth: list[GroundTruthPort],
    scanner_results: dict[str, ScannerResult],
) -> dict[str, dict]:
    """Hitung precision, recall, F1 per scanner."""
    gt_ports = {(p.port, p.proto): p for p in ground_truth}
    gt_set = set(gt_ports.keys())
    
    metrics = {}
    for name, result in scanner_results.items():
        if result.error:
            metrics[name] = {"error": result.error}
            continue
        
        found_ports = {(p["port"], p["proto"]): p for p in result.ports_found}
        found_set = set(found_ports.keys())
        
        tp = len(gt_set & found_set)
        fp = len(found_set - gt_set)
        fn = len(gt_set - found_set)
        tn = 0  # tidak dihitung tanpa full port space
        
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0
        f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
        
        # Service/version accuracy pada true positives
        service_correct = 0
        version_correct = 0
        tp_count = 0
        for port_key in gt_set & found_set:
            tp_count += 1
            gt = gt_ports[port_key]
            found = found_ports[port_key]
            if gt.service and gt.service.lower() in found.get("service", "").lower():
                service_correct += 1
            if gt.version and gt.version == found.get("version", ""):
                version_correct += 1
        
        metrics[name] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(precision, 3),
            "recall": round(recall, 3),
            "f1": round(f1, 3),
            "service_accuracy": round(service_correct / tp_count, 3) if tp_count > 0 else 0,
            "version_accuracy": round(version_correct / tp_count, 3) if tp_count > 0 else 0,
            "duration": round(result.duration, 2),
        }
    
    return metrics


def run_full_evaluation(
    target: str,
    ground_truth_path: str,
    scanners: list[str] = None,
    ports: list[int] = None,
    cyberhunt_kwargs: dict = None,
) -> dict:
    """Jalankan evaluasi lengkap."""
    scanners = scanners or ["cyberhunt", "nmap", "masscan"]
    ports = ports or list(range(1, 1001))  # Top 1000
    cyberhunt_kwargs = cyberhunt_kwargs or {"timeout": 1.0, "deep": True, "max_workers": 200}
    
    ground_truth = load_ground_truth(ground_truth_path)
    
    results = {}
    for scanner in scanners:
        if scanner == "cyberhunt":
            results["CyberHunt"] = run_cyberhunt(target, ports, **cyberhunt_kwargs)
        elif scanner == "nmap":
            results["Nmap"] = run_nmap(target, ports)
        elif scanner == "masscan":
            results["Masscan"] = run_masscan(target, ports)
        elif scanner == "openvas":
            results["OpenVAS"] = run_openvas(target, ports)
    
    metrics = compare_results(ground_truth, results)
    
    return {
        "target": target,
        "ground_truth_count": len(ground_truth),
        "scanners": {name: r.__dict__ for name, r in results.items()},
        "metrics": metrics,
    }


def generate_markdown_report(eval_result: dict) -> str:
    """Generate markdown report untuk thesis."""
    lines = [
        f"# Evaluation Report: {eval_result['target']}",
        f"Ground Truth Ports: {eval_result['ground_truth_count']}",
        "",
        "## Metrics Comparison",
        "",
        "| Scanner | TP | FP | FN | Precision | Recall | F1 | Service Acc | Version Acc | Duration (s) |",
        "|---------|----|----|----|-----------|--------|----|-------------|-------------|--------------|",
    ]
    
    for name, m in eval_result["metrics"].items():
        if "error" in m:
            lines.append(f"| {name} | - | - | - | - | - | - | - | - | Error: {m['error']} |")
            continue
        lines.append(
            f"| {name} | {m['tp']} | {m['fp']} | {m['fn']} | "
            f"{m['precision']:.3f} | {m['recall']:.3f} | {m['f1']:.3f} | "
            f"{m['service_accuracy']:.3f} | {m['version_accuracy']:.3f} | {m['duration']:.1f} |"
        )
    
    lines.extend([
        "",
        "## Detailed Findings",
        "",
    ])
    
    for name, m in eval_result["metrics"].items():
        if "error" not in m:
            lines.append(f"### {name}")
            lines.append(f"- True Positives: {m['tp']}")
            lines.append(f"- False Positives: {m['fp']}")
            lines.append(f"- False Negatives: {m['fn']}")
            lines.append(f"- Precision: {m['precision']:.1%}")
            lines.append(f"- Recall: {m['recall']:.1%}")
            lines.append(f"- F1 Score: {m['f1']:.3f}")
            lines.append(f"- Service Accuracy: {m['service_accuracy']:.1%}")
            lines.append(f"- Version Accuracy: {m['version_accuracy']:.1%}")
            lines.append(f"- Scan Duration: {m['duration']:.1f}s")
            lines.append("")
    
    return "\n".join(lines)


# ============================================================
# Ground Truth Generator (untuk lab controlled)
# ============================================================

def generate_ground_truth_from_credentialed(
    target: str,
    cred_result,
) -> list[GroundTruthPort]:
    """Generate ground truth dari credentialed scan (SSH/WinRM)."""
    gt = []
    for svc in cred_result.services:
        local = svc.get("local", "")
        if ":" in local:
            try:
                port = int(local.split(":")[-1])
                proto = svc.get("proto", "tcp")
                process = svc.get("process", "")
                gt.append(GroundTruthPort(
                    port=port,
                    proto=proto,
                    service=process.split("/")[0] if "/" in process else process,
                    product=process,
                    version="",
                    state="open",
                ))
            except ValueError:
                continue
    return gt


def create_metasploitable_ground_truth() -> list[GroundTruthPort]:
    """Ground truth untuk Metasploitable 2/3 (known ports)."""
    return [
        GroundTruthPort(21, "tcp", "vsftpd", "vsftpd", "2.3.4"),
        GroundTruthPort(22, "tcp", "OpenSSH", "OpenSSH", "4.7p1"),
        GroundTruthPort(23, "tcp", "telnetd", "Linux telnetd", ""),
        GroundTruthPort(25, "tcp", "Postfix", "Postfix smtpd", ""),
        GroundTruthPort(53, "tcp", "ISC BIND", "ISC BIND", "9.4.2"),
        GroundTruthPort(80, "tcp", "Apache", "Apache httpd", "2.2.8"),
        GroundTruthPort(111, "tcp", "rpcbind", "rpcbind", ""),
        GroundTruthPort(139, "tcp", "Samba", "Samba smbd", "3.0.20"),
        GroundTruthPort(445, "tcp", "Samba", "Samba smbd", "3.0.20"),
        GroundTruthPort(512, "tcp", "rexec", "rexec", ""),
        GroundTruthPort(513, "tcp", "rlogin", "rlogin", ""),
        GroundTruthPort(514, "tcp", "rsh", "rsh", ""),
        GroundTruthPort(1099, "tcp", "Java RMI", "Java RMI Registry", ""),
        GroundTruthPort(1524, "tcp", "ingreslock", "ingreslock", ""),
        GroundTruthPort(2049, "tcp", "NFS", "NFS", ""),
        GroundTruthPort(2121, "tcp", "vsftpd", "vsftpd", "2.3.4"),
        GroundTruthPort(3306, "tcp", "MySQL", "MySQL", "5.0.51a"),
        GroundTruthPort(5432, "tcp", "PostgreSQL", "PostgreSQL", "8.3.0"),
        GroundTruthPort(5900, "tcp", "VNC", "VNC", ""),
        GroundTruthPort(6000, "tcp", "X11", "X11", ""),
        GroundTruthPort(6667, "tcp", "IRC", "UnrealIRCd", ""),
        GroundTruthPort(8009, "tcp", "Apache Tomcat", "Apache Tomcat", "5.5"),
        GroundTruthPort(8180, "tcp", "Tomcat", "Apache Tomcat", "5.5"),
        GroundTruthPort(8787, "tcp", "drbddist", "drbddist", ""),
        # UDP
        GroundTruthPort(69, "udp", "TFTP", "TFTP", "", "udp"),
        GroundTruthPort(111, "udp", "rpcbind", "rpcbind", "", "udp"),
        GroundTruthPort(137, "udp", "NetBIOS", "NetBIOS", "", "udp"),
        GroundTruthPort(138, "udp", "NetBIOS", "NetBIOS", "", "udp"),
    ]


def create_dvwa_ground_truth() -> list[GroundTruthPort]:
    """Ground truth untuk DVWA (Docker)."""
    return [
        GroundTruthPort(80, "tcp", "Apache", "Apache httpd", "2.4.41"),
        GroundTruthPort(3306, "tcp", "MySQL", "MySQL", "5.7"),
    ]


def create_juice_shop_ground_truth() -> list[GroundTruthPort]:
    """Ground truth untuk OWASP Juice Shop."""
    return [
        GroundTruthPort(3000, "tcp", "Node.js", "Express", "14.x"),
    ]


# ============================================================
# Statistical Significance Testing
# ============================================================

def mcnemar_test(scanner_a_results: dict, scanner_b_results: dict, ground_truth: list[GroundTruthPort]) -> dict:
    """McNemar's test untuk perbandingan paired classifiers."""
    gt_set = {(p.port, p.proto) for p in ground_truth}
    
    a_correct = set()
    b_correct = set()
    
    for p in ground_truth:
        key = (p.port, p.proto)
        if key in scanner_a_results:
            a_correct.add(key)
        if key in scanner_b_results:
            b_correct.add(key)
    
    # Discordant pairs
    a_only = a_correct - b_correct
    b_only = b_correct - a_correct
    
    n01 = len(a_only)
    n10 = len(b_only)
    
    # McNemar's chi-square
    if n01 + n10 > 0:
        chi2 = (abs(n01 - n10) - 1) ** 2 / (n01 + n10)
        # p-value dari chi-square distribution dengan df=1
        import math
        p_value = 1 - math.erf(math.sqrt(chi2 / 2))
    else:
        chi2 = 0
        p_value = 1.0
    
    return {
        "n01": n01,
        "n10": n10,
        "chi2": round(chi2, 3),
        "p_value": round(p_value, 4),
        "significant": p_value < 0.05,
    }