"""Nuclei wrapper untuk web vulnerability scanning."""

from __future__ import annotations

import json
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional


@dataclass
class NucleiFinding:
    template_id: str
    name: str
    severity: str
    description: str
    matched_at: str
    extracted_results: list[str] = field(default_factory=list)
    curl_command: str = ""
    tags: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    metadata: dict = field(default_factory=dict)


@dataclass
class NucleiResult:
    target: str
    findings: list[NucleiFinding]
    errors: list[str] = field(default_factory=list)
    duration: float = 0.0
    templates_used: int = 0


class NucleiScanner:
    """Wrapper untuk Nuclei vulnerability scanner."""
    
    DEFAULT_TEMPLATES = [
        "cves/",
        "vulnerabilities/",
        "misconfiguration/",
        "exposures/",
        "default-logins/",
    ]
    
    def __init__(
        self,
        nuclei_path: str = "nuclei",
        templates_dir: Optional[str] = None,
        severity: Optional[list[str]] = None,
        tags: Optional[list[str]] = None,
        exclude_tags: Optional[list[str]] = None,
        rate_limit: int = 150,
        timeout: int = 10,
        retries: int = 1,
    ):
        self.nuclei_path = nuclei_path
        self.templates_dir = templates_dir
        self.severity = severity or ["critical", "high", "medium", "low"]
        self.tags = tags
        self.exclude_tags = exclude_tags or ["dos", "fuzzing"]
        self.rate_limit = rate_limit
        self.timeout = timeout
        self.retries = retries
        self._lock = threading.Lock()
    
    def check_installed(self) -> bool:
        try:
            subprocess.run([self.nuclei_path, "-version"], capture_output=True, check=True)
            return True
        except (subprocess.CalledProcessError, FileNotFoundError):
            return False
    
    def update_templates(self) -> bool:
        try:
            subprocess.run([self.nuclei_path, "-update-templates"], capture_output=True, check=True, timeout=120)
            return True
        except Exception:
            return False
    
    def scan(
        self,
        target: str,
        custom_templates: Optional[list[str]] = None,
        custom_args: Optional[list[str]] = None,
    ) -> NucleiResult:
        import time
        started = time.time()
        
        with tempfile.NamedTemporaryFile(mode="w", suffix=".jsonl", delete=False) as f:
            output_file = f.name
        
        try:
            cmd = [
                self.nuclei_path,
                "-u", target,
                "-jsonl",
                "-o", output_file,
                "-rate-limit", str(self.rate_limit),
                "-timeout", str(self.timeout),
                "-retries", str(self.retries),
                "-silent",
            ]
            
            # Severity
            if self.severity:
                cmd.extend(["-severity", ",".join(self.severity)])
            
            # Tags
            if self.tags:
                cmd.extend(["-tags", ",".join(self.tags)])
            if self.exclude_tags:
                cmd.extend(["-exclude-tags", ",".join(self.exclude_tags)])
            
            # Templates
            if custom_templates:
                for t in custom_templates:
                    cmd.extend(["-t", t])
            elif self.templates_dir:
                cmd.extend(["-t", self.templates_dir])
            else:
                for t in self.DEFAULT_TEMPLATES:
                    cmd.extend(["-t", t])
            
            # Custom args
            if custom_args:
                cmd.extend(custom_args)
            
            # Run nuclei
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
            
            # Parse JSONL output
            findings = []
            templates_used = 0
            if Path(output_file).exists():
                with open(output_file, "r", encoding="utf-8") as f:
                    for line in f:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            data = json.loads(line)
                            templates_used += 1
                            findings.append(NucleiFinding(
                                template_id=data.get("template-id", ""),
                                name=data.get("info", {}).get("name", ""),
                                severity=data.get("info", {}).get("severity", "info"),
                                description=data.get("info", {}).get("description", ""),
                                matched_at=data.get("matched-at", ""),
                                extracted_results=data.get("extracted-results", []),
                                curl_command=data.get("curl-command", ""),
                                tags=data.get("info", {}).get("tags", []),
                                references=data.get("info", {}).get("reference", []),
                                metadata=data.get("info", {}).get("metadata", {}),
                            ))
                        except json.JSONDecodeError:
                            continue
            
            errors = []
            if proc.returncode != 0 and proc.stderr:
                errors.append(proc.stderr.strip())
            
            return NucleiResult(
                target=target,
                findings=findings,
                errors=errors,
                duration=time.time() - started,
                templates_used=templates_used,
            )
        
        finally:
            try:
                Path(output_file).unlink(missing_ok=True)
            except Exception:
                pass
    
    def scan_multiple(
        self,
        targets: list[str],
        max_concurrent: int = 3,
    ) -> list[NucleiResult]:
        from concurrent.futures import ThreadPoolExecutor, as_completed
        
        results = []
        with ThreadPoolExecutor(max_workers=max_concurrent) as executor:
            futures = {executor.submit(self.scan, t): t for t in targets}
            for future in as_completed(futures):
                try:
                    results.append(future.result())
                except Exception as e:
                    results.append(NucleiResult(
                        target=futures[future],
                        findings=[],
                        errors=[str(e)],
                    ))
        return results


def nuclei_findings_to_cyberhunt(findings: list[NucleiFinding]) -> list[dict]:
    """Konversi Nuclei findings ke format CyberHunt findings."""
    severity_map = {
        "critical": "critical",
        "high": "critical",
        "medium": "warning",
        "low": "info",
        "info": "info",
    }
    
    pg_findings = []
    for f in findings:
        pg_findings.append({
            "level": severity_map.get(f.severity.lower(), "info"),
            "title": f"Nuclei: {f.name} ({f.template_id})",
            "detail": f.description,
            "references": f.references,
            "tags": f.tags,
            "extracted": f.extracted_results,
            "curl": f.curl_command,
        })
    return pg_findings