"""Smoke test untuk MCP bridge CyberHunt (stdlib only)."""
from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main() -> int:
    proc = subprocess.Popen(
        [sys.executable, "mcp_bridge.py", "--stdio"],
        cwd=HERE,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        bufsize=1,
    )
    try:
        def call(message: dict) -> dict:
            proc.stdin.write(json.dumps(message) + "\n")
            proc.stdin.flush()
            return json.loads(proc.stdout.readline())

        init = call({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18"},
        })
        assert init["result"]["serverInfo"]["name"] == "CyberHunt"

        tools = call({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in tools["result"]["tools"]}
        assert "cyberhunt_scan_ports" in names
        assert "cyberhunt_decode" in names

        decoded = call({
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {
                "name": "cyberhunt_decode",
                "arguments": {"value": "aGVsbG8=", "mode": "Base64 Decode"},
            },
        })
        assert not decoded["result"]["isError"]
        assert "hello" in decoded["result"]["content"][0]["text"]

        blocked = call({
            "jsonrpc": "2.0", "id": 4, "method": "tools/call",
            "params": {
                "name": "cyberhunt_scan_ports",
                "arguments": {"target": "8.8.8.8", "ports": "53"},
            },
        })
        assert blocked["result"]["isError"]
        assert "authorized" in blocked["result"]["content"][0]["text"]

        print("MCP_BRIDGE_OK")
        return 0
    finally:
        proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    raise SystemExit(main())
