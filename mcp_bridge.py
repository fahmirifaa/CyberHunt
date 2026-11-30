"""CyberHunt MCP bridge — server + client (JSON-RPC 2.0 via stdio/HTTP).

Server exposes CyberHunt tools to AI clients. Client lets the desktop app call
an external MCP server. No extra dependency: stdlib + PySide6 (for the tab).
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import queue
import socket
import subprocess
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

PROTOCOL_VERSION = "2025-06-18"

BROWSER_PAGE = """<!doctype html>
<html lang="id"><head><meta charset="utf-8"><title>CyberHunt MCP</title>
<style>
body{background:#0b1020;color:#e6f1ff;font:14px Consolas,monospace;margin:0;padding:24px}
h1{color:#00e5ff;font-size:20px} small{color:#8fa6c8}
textarea,pre{width:100%;box-sizing:border-box;background:#111a30;color:#e6f1ff;
border:1px solid #24345a;border-radius:6px;padding:12px;font:13px Consolas,monospace}
pre{min-height:220px;white-space:pre-wrap} .row{margin:10px 0}
button{background:#00e5ff;color:#001018;border:0;border-radius:5px;padding:8px 14px;
cursor:pointer;font-weight:bold;margin-right:6px}
</style></head><body>
<h1>CyberHunt MCP</h1>
<small>Endpoint JSON-RPC 2.0. Browser kirim GET -> halaman ini; tool dipanggil lewat POST.</small>
<div class="row"><button onclick="preset('tools')">tools/list</button>
<button onclick="preset('decode')">decode</button>
<button onclick="preset('scan')">scan localhost</button></div>
<div class="row"><textarea id="req" rows="8">{"jsonrpc":"2.0","id":1,"method":"tools/list"}</textarea></div>
<div class="row"><button onclick="send()">Kirim POST</button></div>
<pre id="out">Hasil muncul di sini.</pre>
<script>
const req=document.getElementById('req'), out=document.getElementById('out');
function preset(k){
  const m={tools:{"jsonrpc":"2.0","id":1,"method":"tools/list"},
    decode:{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"cyberhunt_decode","arguments":{"value":"aGVsbG8=","mode":"Base64 Decode"}}},
    scan:{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"cyberhunt_scan_ports","arguments":{"target":"127.0.0.1","ports":"80,443,8765"}}}};
  req.value=JSON.stringify(m[k],null,2);
}
async function send(){
  out.textContent='Menunggu...';
  try{
    const r=await fetch(location.href,{method:'POST',headers:{'Content-Type':'application/json'},body:req.value});
    out.textContent=JSON.stringify(await r.json(),null,2);
  }catch(e){out.textContent='ERROR: '+e}
}
</script></body></html>""".encode("utf-8")

TOOL_DEFS: list[dict[str, Any]] = [
    {
        "name": "cyberhunt_scan_ports",
        "description": "Pindai port TCP pada target. Hanya untuk sistem yang Anda miliki/berwenang uji.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IP atau hostname"},
                "ports": {"type": "string", "description": "Contoh: 22,80,443 atau 1-1024", "default": "1-1024"},
                "timeout": {"type": "number", "default": 0.5},
                "deep": {"type": "boolean", "default": True},
                "workers": {"type": "integer", "default": 150},
                "authorized": {"type": "boolean", "default": False},
            },
            "required": ["target"],
        },
    },
    {
        "name": "cyberhunt_http_request",
        "description": "Kirim request HTTP/HTTPS dan kembalikan respons lengkap.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "default": "GET"},
                "url": {"type": "string"},
                "headers": {"type": "string", "default": ""},
                "body": {"type": "string", "default": ""},
                "timeout": {"type": "number", "default": 15},
                "verify_tls": {"type": "boolean", "default": False},
            },
            "required": ["url"],
        },
    },
    {
        "name": "cyberhunt_decode",
        "description": "Dekode/encode teks: Base64, URL, Hex, HTML, JWT, ROT13, Binary, hash identify.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "value": {"type": "string"},
                "mode": {"type": "string", "description": "Lihat http_tools.transform_text", "default": "Base64 Decode"},
            },
            "required": ["value"],
        },
    },
    {
        "name": "cyberhunt_compare_text",
        "description": "Bandingkan dua teks/request/response dan kembalikan diff.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "left": {"type": "string"},
                "right": {"type": "string"},
            },
            "required": ["left", "right"],
        },
    },
    {
        "name": "cyberhunt_pcap_summary",
        "description": "Analisis file .pcap/.pcapng dan kembalikan ringkasan.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "filter": {"type": "string", "default": ""},
            },
            "required": ["path"],
        },
    },
]


def _port_list(spec: Any) -> list[int]:
    if isinstance(spec, (list, tuple)):
        raw = [str(x) for x in spec]
    else:
        raw = str(spec or "1-1024").split(",")
    out: list[int] = []
    for chunk in raw:
        chunk = chunk.strip()
        if not chunk:
            continue
        if "-" in chunk:
            a, _, b = chunk.partition("-")
            try:
                lo, hi = int(a), int(b)
            except ValueError:
                continue
            if lo > hi:
                lo, hi = hi, lo
            out.extend(range(max(1, lo), min(65535, hi) + 1))
        else:
            try:
                out.append(int(chunk))
            except ValueError:
                continue
    return list(dict.fromkeys(out))[:65535]


def _local_target(target: str) -> bool:
    host = target.strip().lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return host.endswith(".local") or host.endswith(".test")


def _tool_scan(args: dict[str, Any]) -> dict[str, Any]:
    from dataclasses import asdict
    from scanner import scan_ports

    target = str(args.get("target", "")).strip()
    if not target:
        raise ValueError("target wajib diisi")
    if not _local_target(target) and not bool(args.get("authorized", False)):
        raise PermissionError("Target publik butuh authorized=true (Anda harus berwenang mengujinya)")
    ports = _port_list(args.get("ports", "1-1024"))
    if not ports:
        raise ValueError("Tidak ada port valid")
    results = scan_ports(
        target,
        ports,
        timeout=float(args.get("timeout", 0.5)),
        deep=bool(args.get("deep", True)),
        max_workers=int(args.get("workers", 150)),
    )
    return {"target": target, "open": len(results), "results": [asdict(r) for r in results]}


def _tool_http(args: dict[str, Any]) -> dict[str, Any]:
    from http_tools import format_http_result, send_http_request

    result = send_http_request(
        str(args.get("method", "GET") or "GET"),
        str(args.get("url", "")),
        str(args.get("headers", "") or ""),
        str(args.get("body", "") or ""),
        timeout=float(args.get("timeout", 15)),
        verify_tls=bool(args.get("verify_tls", False)),
    )
    return {"raw": format_http_result(result), "error": result.error, "status": getattr(result, "status_code", None)}


def _tool_decode(args: dict[str, Any]) -> dict[str, Any]:
    from http_tools import transform_text

    return {"output": transform_text(str(args.get("value", "")), str(args.get("mode", "Base64 Decode")))}


def _tool_compare(args: dict[str, Any]) -> dict[str, Any]:
    from http_tools import compare_texts

    return {"diff": compare_texts(str(args.get("left", "")), str(args.get("right", "")))}


def _tool_pcap(args: dict[str, Any]) -> dict[str, Any]:
    import os
    from pcap_analyzer import filter_packets, parse_pcap, summarize

    path = str(args.get("path", ""))
    if not os.path.isfile(path):
        raise FileNotFoundError(path)
    analysis = parse_pcap(path)
    expression = str(args.get("filter", "") or "").strip()
    if expression:
        packets = filter_packets(analysis.packets, expression)
    else:
        packets = analysis.packets
    return {"summary": summarize(analysis), "matched": len(packets), "total": len(analysis.packets)}


TOOL_DISPATCH = {
    "cyberhunt_scan_ports": _tool_scan,
    "cyberhunt_http_request": _tool_http,
    "cyberhunt_decode": _tool_decode,
    "cyberhunt_compare_text": _tool_compare,
    "cyberhunt_pcap_summary": _tool_pcap,
}


class RpcHandler:
    """JSON-RPC method dispatcher shared by stdio and HTTP transports."""

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        method = message.get("method")
        msg_id = message.get("id")
        if method in ("notifications/initialized", "notifications/cancelled"):
            return None
        try:
            if method == "initialize":
                result: Any = {
                    "protocolVersion": message.get("params", {}).get("protocolVersion", PROTOCOL_VERSION),
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "CyberHunt", "version": "2.3.0"},
                }
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                result = {"tools": TOOL_DEFS}
            elif method == "tools/call":
                params = message.get("params") or {}
                name = str(params.get("name", ""))
                args = params.get("arguments") or {}
                fn = TOOL_DISPATCH.get(name)
                if fn is None:
                    raise KeyError(f"tool tidak dikenal: {name}")
                payload = fn(args)
                result = {
                    "content": [{"type": "text", "text": json.dumps(payload, indent=2, ensure_ascii=False, default=str)}],
                    "isError": False,
                }
            else:
                return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": "Method not found"}}
            return {"jsonrpc": "2.0", "id": msg_id, "result": result}
        except Exception as exc:  # noqa: BLE001
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [{"type": "text", "text": f"{type(exc).__name__}: {exc}"}],
                    "isError": True,
                },
            }


RPC = RpcHandler()


def serve_stdio(stream_in=None, stream_out=None) -> None:
    inp = stream_in or sys.stdin
    out = stream_out or sys.stdout
    for line in inp:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = RPC.handle(req)
        if resp is not None:
            out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()


class _HttpHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send(self, code: int, payload: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(payload)

    def do_POST(self) -> None:  # noqa: N802
        try:
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            self._send(400, json.dumps({"error": str(exc)}).encode(), "application/json")
            return
        resp = RPC.handle(req)
        if resp is None:
            self._send(202, b"", "application/json")
            return
        self._send(200, json.dumps(resp, ensure_ascii=False).encode("utf-8"), "application/json")

    def do_GET(self) -> None:  # noqa: N802
        self._send(200, BROWSER_PAGE, "text/html; charset=utf-8")

    def log_message(self, *_args: Any) -> None:
        return


def start_http(port: int = 8765) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), _HttpHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True, name="cyberhunt-mcp-http").start()
    return server


class McpClient:
    """Minimal MCP client: HTTP JSON-RPC or stdio subprocess."""

    def __init__(self) -> None:
        self.mode = ""
        self.endpoint = ""
        self.proc: subprocess.Popen[str] | None = None
        self._queue: queue.Queue[str] | None = None
        self._id = 0

    def connect_http(self, url: str) -> dict[str, Any]:
        self.mode = "http"
        self.endpoint = url.strip()
        return self._rpc({"method": "initialize"})

    def connect_stdio(self, command: str) -> dict[str, Any]:
        self.mode = "stdio"
        self.endpoint = command.strip()
        self.proc = subprocess.Popen(
            self.endpoint,
            shell=True,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        self._queue = queue.Queue()
        threading.Thread(target=self._reader, daemon=True).start()
        return self._rpc({"method": "initialize"})

    def _reader(self) -> None:
        if not self.proc or not self.proc.stdout or not self._queue:
            return
        for line in self.proc.stdout:
            self._queue.put(line)

    def _next_id(self) -> int:
        self._id += 1
        return self._id

    def _rpc(self, payload: dict[str, Any]) -> dict[str, Any]:
        msg_id = self._next_id()
        message = {"jsonrpc": "2.0", "id": msg_id, **payload}
        if payload.get("method") == "initialize":
            message["params"] = {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "CyberHunt", "version": "2.3.0"},
            }
        if self.mode == "http":
            data = json.dumps(message).encode("utf-8")
            req = urllib.request.Request(
                self.endpoint,
                data=data,
                headers={"Content-Type": "application/json", "Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=60) as res:
                return json.loads(res.read().decode("utf-8"))
        if self.mode == "stdio" and self.proc and self.proc.stdin and self._queue:
            self.proc.stdin.write(json.dumps(message, ensure_ascii=False) + "\n")
            self.proc.stdin.flush()
            while True:
                line = self._queue.get(timeout=60)
                try:
                    response = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if response.get("id") == msg_id:
                    return response
        raise RuntimeError("MCP client belum terhubung")

    def list_tools(self) -> list[dict[str, Any]]:
        response = self._rpc({"method": "tools/list"})
        return list(response.get("result", {}).get("tools", []))

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self._rpc({"method": "tools/call", "params": {"name": name, "arguments": arguments}})

    def close(self) -> None:
        if self.proc:
            self.proc.terminate()
            self.proc = None
        self.mode = ""


def build_tab(parent=None):
    """Buat tab MCP untuk GUI CyberHunt."""
    from PySide6.QtWidgets import (
        QComboBox, QGroupBox, QHBoxLayout, QLabel, QLineEdit, QPushButton,
        QSpinBox, QTextEdit, QVBoxLayout, QWidget,
    )

    class McpTab(QWidget):
        def __init__(self, main=None):
            super().__init__(parent)
            self.main = main
            self.server = None
            self.client = McpClient()
            root = QVBoxLayout(self)

            server_box = QGroupBox("MCP Server — CyberHunt dipanggil AI client")
            sv = QVBoxLayout(server_box)
            row = QHBoxLayout()
            row.addWidget(QLabel("Port:"))
            self.port = QSpinBox()
            self.port.setRange(1024, 65535)
            self.port.setValue(8765)
            row.addWidget(self.port)
            self.start_btn = QPushButton("Start HTTP")
            self.stop_btn = QPushButton("Stop")
            self.stop_btn.setEnabled(False)
            row.addWidget(self.start_btn)
            row.addWidget(self.stop_btn)
            row.addStretch(1)
            sv.addLayout(row)
            self.server_status = QLabel("Server: stop")
            sv.addWidget(self.server_status)
            self.server_hint = QTextEdit()
            self.server_hint.setReadOnly(True)
            self.server_hint.setMaximumHeight(110)
            self.server_hint.setPlainText(
                "Endpoint: http://127.0.0.1:8765/mcp  (POST JSON-RPC)\n"
                "stdio: py -3.13 mcp_bridge.py --stdio\n"
                "Tool: scan_ports, http_request, decode, compare_text, pcap_summary"
            )
            sv.addWidget(self.server_hint)
            root.addWidget(server_box)

            client_box = QGroupBox("MCP Client — CyberHunt memanggil server lain")
            cv = QVBoxLayout(client_box)
            crow = QHBoxLayout()
            self.mode = QComboBox()
            self.mode.addItems(["HTTP", "stdio"])
            self.endpoint = QLineEdit("http://127.0.0.1:9000/mcp")
            self.connect_btn = QPushButton("Connect")
            crow.addWidget(self.mode)
            crow.addWidget(self.endpoint, 1)
            crow.addWidget(self.connect_btn)
            cv.addLayout(crow)
            self.client_status = QLabel("Client: belum terhubung")
            cv.addWidget(self.client_status)
            self.tools = QComboBox()
            cv.addWidget(self.tools)
            self.args = QTextEdit()
            self.args.setPlaceholderText('Argument JSON, mis. {"value":"aGVsbG8=","mode":"Base64 Decode"}')
            self.args.setMaximumHeight(90)
            cv.addWidget(self.args)
            self.call_btn = QPushButton("Call Tool")
            self.call_btn.setEnabled(False)
            cv.addWidget(self.call_btn)
            self.output = QTextEdit()
            self.output.setReadOnly(True)
            cv.addWidget(self.output)
            root.addWidget(client_box)

            self.start_btn.clicked.connect(self.start_server)
            self.stop_btn.clicked.connect(self.stop_server)
            self.connect_btn.clicked.connect(self.connect_client)
            self.call_btn.clicked.connect(self.call_tool)

        def start_server(self):
            try:
                self.server = start_http(self.port.value())
                self.start_btn.setEnabled(False)
                self.stop_btn.setEnabled(True)
                self.server_status.setText(f"Server: jalan di 127.0.0.1:{self.port.value()}")
            except Exception as exc:  # noqa: BLE001
                self.server_status.setText(f"Gagal start: {exc}")

        def stop_server(self):
            if self.server:
                self.server.shutdown()
                self.server.server_close()
                self.server = None
            self.start_btn.setEnabled(True)
            self.stop_btn.setEnabled(False)
            self.server_status.setText("Server: stop")

        def connect_client(self):
            self.client.close()
            self.client = McpClient()
            try:
                if self.mode.currentText() == "HTTP":
                    self.client.connect_http(self.endpoint.text())
                else:
                    self.client.connect_stdio(self.endpoint.text())
                tools = self.client.list_tools()
                self.tools.clear()
                for tool in tools:
                    self.tools.addItem(str(tool.get("name", "?")))
                self.client_status.setText(f"Client: terhubung ({len(tools)} tool)")
                self.call_btn.setEnabled(bool(tools))
            except Exception as exc:  # noqa: BLE001
                self.client_status.setText(f"Gagal connect: {exc}")
                self.call_btn.setEnabled(False)

        def call_tool(self):
            name = self.tools.currentText()
            if not name:
                return
            try:
                arguments = json.loads(self.args.toPlainText() or "{}")
                response = self.client.call_tool(name, arguments)
                self.output.setPlainText(json.dumps(response, indent=2, ensure_ascii=False, default=str))
            except Exception as exc:  # noqa: BLE001
                self.output.setPlainText(f"ERROR: {exc}")

        def closeEvent(self, event):  # noqa: N802
            self.stop_server()
            self.client.close()
            super().closeEvent(event)

    return McpTab(main=parent)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CyberHunt MCP bridge")
    parser.add_argument("--stdio", action="store_true", help="Jalankan MCP server lewat stdin/stdout")
    parser.add_argument("--http-port", type=int, default=0, help="Jalankan MCP server HTTP pada port")
    args = parser.parse_args(argv)
    if args.stdio:
        serve_stdio()
    elif args.http_port:
        server = start_http(args.http_port)
        print(f"CyberHunt MCP HTTP: http://127.0.0.1:{args.http_port}/mcp", file=sys.stderr, flush=True)
        try:
            threading.Event().wait()
        except KeyboardInterrupt:
            server.shutdown()
    else:
        parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
