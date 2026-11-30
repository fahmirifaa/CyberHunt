"""Riwayat scan lokal dan perbandingan hasil (diff) antar pemindaian."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from pathlib import Path

from ports_db import get_port_info
from risk import RiskSummary
from scanner import ScanResult


def data_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("APPDATA") or str(Path.home())
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    path = Path(base) / "CyberHunt" / "history"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _path_for(target: str, ip: str) -> Path:
    key = hashlib.sha256(f"{target}|{ip}".encode("utf-8")).hexdigest()[:16]
    return data_dir() / f"{key}.json"


def load_last(target: str, ip: str) -> dict | None:
    path = _path_for(target, ip)
    if not path.exists():
        return None
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return None


def save_scan(
    target: str,
    ip: str,
    results: list[ScanResult],
    summary: RiskSummary,
) -> None:
    payload = {
        "target": target,
        "ip": ip,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "score": summary.score,
        "grade": summary.grade,
        "ports": [
            {
                "port": result.port,
                "proto": result.proto,
                "service": get_port_info(result.port, result.proto)["service"],
                "risk": get_port_info(result.port, result.proto)["risk"],
                "product": result.product,
            }
            for result in sorted(results, key=lambda item: (item.port, item.proto))
        ],
    }
    try:
        with open(_path_for(target, ip), "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False)
    except OSError:
        pass


def diff(
    previous: dict | None,
    results: list[ScanResult],
    summary: RiskSummary,
) -> dict | None:
    if not previous:
        return None

    old_ports = {
        (int(item["port"]), item.get("proto", "tcp")): item
        for item in previous.get("ports", [])
    }
    new_ports = {(result.port, result.proto): result for result in results}

    added = []
    for key, result in new_ports.items():
        if key in old_ports:
            continue
        info = get_port_info(result.port, result.proto)
        added.append(
            {
                "port": result.port,
                "proto": result.proto,
                "service": info["service"],
                "risk": info["risk"],
                "product": result.product,
            }
        )

    removed = []
    for key, item in old_ports.items():
        if key in new_ports:
            continue
        removed.append(
            {
                "port": int(item["port"]),
                "proto": item.get("proto", "tcp"),
                "service": item.get("service", "-"),
                "risk": item.get("risk", "-"),
                "product": item.get("product", ""),
            }
        )

    changed = []
    for key in new_ports.keys() & old_ports.keys():
        old_item = old_ports[key]
        result = new_ports[key]
        info = get_port_info(result.port, result.proto)
        if (
            old_item.get("product", "") != result.product
            or old_item.get("risk", "") != info["risk"]
        ):
            changed.append(
                {
                    "port": result.port,
                    "proto": result.proto,
                    "service": info["service"],
                    "old_product": old_item.get("product", ""),
                    "new_product": result.product,
                    "old_risk": old_item.get("risk", ""),
                    "new_risk": info["risk"],
                }
            )

    added.sort(key=lambda item: (item["port"], item["proto"]))
    removed.sort(key=lambda item: (item["port"], item["proto"]))
    changed.sort(key=lambda item: (item["port"], item["proto"]))
    score_before = int(previous.get("score", 0))
    return {
        "timestamp": previous.get("timestamp", ""),
        "score_before": score_before,
        "score_after": summary.score,
        "score_delta": summary.score - score_before,
        "added": added,
        "removed": removed,
        "changed": changed,
    }


def summarize(diff_data: dict | None) -> str:
    if not diff_data:
        return "Belum ada scan sebelumnya untuk target ini."
    return (
        f"Dibanding {diff_data['timestamp']}: "
        f"+{len(diff_data['added'])} port baru, "
        f"-{len(diff_data['removed'])} hilang, "
        f"{len(diff_data['changed'])} berubah, "
        f"skor {diff_data['score_before']} -> {diff_data['score_after']} "
        f"({diff_data['score_delta']:+d})"
    )
