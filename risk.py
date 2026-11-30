"""Skoring risiko host berdasarkan port terbuka dan temuan inspeksi."""

from __future__ import annotations

from dataclasses import dataclass

from ports_db import RISK_HIGH, RISK_LOW, RISK_MED, get_port_info
from scanner import ScanResult

RISK_WEIGHTS = {RISK_HIGH: 18, RISK_MED: 8, RISK_LOW: 3}
FINDING_WEIGHTS = {"critical": 12, "warning": 5, "info": 0}

GRADES = [
    (80, "F", "Kritis", "#dc2626"),
    (60, "E", "Tinggi", "#ef4444"),
    (35, "D", "Berisiko", "#f97316"),
    (15, "C", "Cukup", "#eab308"),
    (1, "B", "Baik", "#84cc16"),
    (0, "A", "Sangat Baik", "#22c55e"),
]


@dataclass
class RiskSummary:
    score: int
    grade: str
    label: str
    color: str
    high: int
    medium: int
    low: int
    critical_findings: int
    warning_findings: int
    total_open: int
    cve_count: int = 0


def _grade_for(score: int) -> tuple[str, str, str]:
    for threshold, grade, label, color in GRADES:
        if score >= threshold:
            return grade, label, color
    return "A", "Sangat Baik", "#22c55e"


def compute_risk(results: list[ScanResult], public: bool) -> RiskSummary:
    """Hitung skor 0-100 (makin tinggi makin berisiko) dan grade A-F."""
    score = 0.0
    high = medium = low = 0
    critical = warning = 0
    cve_count = 0

    for result in results:
        info = get_port_info(result.port, result.proto)
        score += RISK_WEIGHTS.get(info["risk"], 0)
        if info["risk"] == RISK_HIGH:
            high += 1
        elif info["risk"] == RISK_MED:
            medium += 1
        elif info["risk"] == RISK_LOW:
            low += 1

        cve_count += len(result.vulns)
        for finding in result.findings:
            score += FINDING_WEIGHTS.get(finding.level, 0)
            if finding.level == "critical":
                critical += 1
            elif finding.level == "warning":
                warning += 1

    if public:
        score *= 1.25

    score_int = min(100, int(round(score)))
    grade, label, color = _grade_for(score_int)
    return RiskSummary(
        score=score_int,
        grade=grade,
        label=label,
        color=color,
        high=high,
        medium=medium,
        low=low,
        critical_findings=critical,
        warning_findings=warning,
        total_open=len(results),
        cve_count=cve_count,
    )
