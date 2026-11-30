"""HTTP capture proxy sederhana (ala Burp Suite, tanpa MITM HTTPS).

- HTTP: request/response ditangkap dan bisa dikirim ke Repeater.
- HTTPS: hanya tunnel CONNECT (host/port terlihat, isi tidak didekripsi).
  Untuk dekripsi HTTPS penuh dibutuhkan mitmproxy + CA certificate.
"""

from __future__ import annotations

import select
import socket
import socketserver
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable, Optional

MAX_HEADER = 64 * 1024
BUFFER = 65536
IDLE_TIMEOUT = 60.0


@dataclass
class ProxyFlow:
    timestamp: float
    client: str
    method: str
    url: str
    host: str
    port: int
    scheme: str = "http"
    status: int = 0
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: bytes = b""
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: bytes = b""
    duration: float = 0.0
    error: str = ""
    tunnel: bool = False
    bytes_up: int = 0
    bytes_down: int = 0


class _SocketReader:
    """Buffer socket supaya sisa body yang ikut terbaca bersama header tidak hilang."""

    def __init__(self, sock: socket.socket, initial: bytes = b"") -> None:
        self.sock = sock
        self.buf = bytearray(initial)

    def read_until(self, marker: bytes, limit: int = MAX_HEADER) -> bytes:
        while marker not in self.buf:
            chunk = self.sock.recv(BUFFER)
            if not chunk:
                break
            self.buf.extend(chunk)
            if len(self.buf) > limit:
                break
        index = self.buf.find(marker)
        if index < 0:
            data = bytes(self.buf)
            self.buf.clear()
            return data
        end = index + len(marker)
        data = bytes(self.buf[:end])
        del self.buf[:end]
        return data

    def read_exact(self, size: int) -> bytes:
        while len(self.buf) < size:
            chunk = self.sock.recv(BUFFER)
            if not chunk:
                break
            self.buf.extend(chunk)
        data = bytes(self.buf[:size])
        del self.buf[:size]
        return data

    def read_all(self) -> bytes:
        data = bytearray(self.buf)
        self.buf.clear()
        while True:
            try:
                chunk = self.sock.recv(BUFFER)
            except socket.timeout:
                break
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data)


def _parse_headers(raw: bytes) -> tuple[str, list[tuple[str, str]]]:
    text = raw.decode("iso-8859-1", "replace")
    lines = text.split("\r\n")
    first = lines[0] if lines else ""
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            break
        if ":" in line:
            key, value = line.split(":", 1)
            headers.append((key.strip(), value.strip()))
    return first, headers


def _header_get(headers: list[tuple[str, str]], name: str) -> str:
    lower = name.lower()
    for key, value in headers:
        if key.lower() == lower:
            return value
    return ""


def _read_chunked(reader: _SocketReader) -> bytes:
    raw = bytearray()
    while True:
        line = reader.read_until(b"\r\n", 1024)
        raw.extend(line)
        if not line:
            break
        size_text = line.split(b"\r\n", 1)[0].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            break
        if size == 0:
            trailer = reader.read_until(b"\r\n\r\n", 8192)
            raw.extend(trailer)
            break
        raw.extend(reader.read_exact(size))
        raw.extend(reader.read_exact(2))
    return bytes(raw)


def _read_body(
    reader: _SocketReader, headers: list[tuple[str, str]], until_eof: bool = False,
) -> bytes:
    transfer = _header_get(headers, "Transfer-Encoding").lower()
    if "chunked" in transfer:
        return _read_chunked(reader)
    length = _header_get(headers, "Content-Length")
    if length.isdigit():
        return reader.read_exact(int(length))
    return reader.read_all() if until_eof else b""


def _decode_chunked(raw: bytes) -> bytes:
    out = bytearray()
    pos = 0
    while pos < len(raw):
        end = raw.find(b"\r\n", pos)
        if end < 0:
            break
        size_text = raw[pos:end].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError:
            break
        pos = end + 2
        if size == 0:
            break
        out.extend(raw[pos:pos + size])
        pos += size + 2
    return bytes(out)


class _ProxyHandler(socketserver.BaseRequestHandler):
    server: "CaptureProxyServer"

    def handle(self) -> None:
        client = self.request
        client.settimeout(IDLE_TIMEOUT)
        peer = f"{self.client_address[0]}:{self.client_address[1]}"
        started = time.perf_counter()
        flow = ProxyFlow(
            timestamp=time.time(), client=peer, method="", url="",
            host="", port=0,
        )
        reported = False

        try:
            reader = _SocketReader(client)
            raw = reader.read_until(b"\r\n\r\n")
            if not raw:
                return
            first, headers = _parse_headers(raw)
            parts = first.split()
            if len(parts) < 2:
                return
            method, target = parts[0].upper(), parts[1]
            flow.method = method

            if method == "CONNECT":
                self._handle_connect(client, target, flow, started)
                reported = True
                return

            if not target.lower().startswith(("http://", "https://")):
                target = "http://" + _header_get(headers, "Host") + target
            parsed = urllib.parse.urlsplit(target)
            flow.scheme = parsed.scheme or "http"
            flow.host = parsed.hostname or ""
            flow.port = parsed.port or (443 if flow.scheme == "https" else 80)
            flow.url = urllib.parse.urlunsplit(
                (flow.scheme, parsed.netloc, parsed.path or "/", parsed.query, "")
            )
            flow.request_headers = {k: v for k, v in headers}

            body_raw = _read_body(reader, headers)
            is_chunked = "chunked" in _header_get(headers, "Transfer-Encoding").lower()
            flow.request_body = _decode_chunked(body_raw) if is_chunked else body_raw
            body_to_send = flow.request_body

            # Bangun request ke upstream (origin-form)
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            hop_by_hop = {
                "proxy-connection", "proxy-authorization", "connection",
                "keep-alive", "te", "trailer", "transfer-encoding", "upgrade",
                "content-length",
            }
            out_headers = [
                (k, v) for k, v in headers
                if k.lower() not in hop_by_hop and k.lower() != "host"
            ]
            out_headers.insert(0, ("Host", parsed.netloc))
            out_headers.append(("Connection", "close"))
            if body_to_send:
                out_headers.append(("Content-Length", str(len(body_to_send))))

            request_bytes = (
                f"{method} {path} HTTP/1.1\r\n".encode("iso-8859-1")
                + b"\r\n".join(
                    f"{k}: {v}".encode("iso-8859-1") for k, v in out_headers
                )
                + b"\r\n\r\n"
                + body_to_send
            )

            with socket.create_connection((flow.host, flow.port), timeout=15) as upstream:
                upstream.sendall(request_bytes)
                up_reader = _SocketReader(upstream)
                while True:
                    response_head = up_reader.read_until(b"\r\n\r\n")
                    if not response_head:
                        raise ConnectionError("Response kosong dari server")
                    status_line, resp_headers = _parse_headers(response_head)
                    resp_parts = status_line.split()
                    if len(resp_parts) >= 2 and resp_parts[1].isdigit():
                        flow.status = int(resp_parts[1])
                    # Teruskan response interim (100 Continue) ke client
                    if 100 <= flow.status < 200 and flow.status != 101:
                        client.sendall(response_head)
                        continue
                    break
                flow.response_headers = {k: v for k, v in resp_headers}
                no_body = (
                    method == "HEAD"
                    or flow.status in (204, 304)
                    or 100 <= flow.status < 200
                )
                resp_body_raw = (
                    b"" if no_body
                    else _read_body(up_reader, resp_headers, until_eof=True)
                )
                if "chunked" in _header_get(resp_headers, "Transfer-Encoding").lower():
                    flow.response_body = _decode_chunked(resp_body_raw)
                else:
                    flow.response_body = resp_body_raw

                # Kirim balik ke client
                client.sendall(response_head + resp_body_raw)
                flow.duration = time.perf_counter() - started
                flow.bytes_up = len(request_bytes)
                flow.bytes_down = len(response_head) + len(resp_body_raw)

        except Exception as exc:  # noqa: BLE001
            flow.error = f"{type(exc).__name__}: {exc}"
            flow.duration = time.perf_counter() - started
        finally:
            if flow.method and not reported:
                try:
                    self.server.on_flow(flow)
                except Exception:
                    pass
            try:
                client.close()
            except OSError:
                pass

    def _handle_connect(
        self, client: socket.socket, target: str, flow: ProxyFlow, started: float,
    ) -> None:
        flow.tunnel = True
        flow.url = f"https://{target}"
        if ":" in target:
            host, port_text = target.rsplit(":", 1)
            port = int(port_text) if port_text.isdigit() else 443
        else:
            host, port = target, 443
        flow.host, flow.port, flow.scheme = host, port, "https"

        try:
            upstream = socket.create_connection((host, port), timeout=15)
        except Exception as exc:  # noqa: BLE001
            try:
                client.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
            except OSError:
                pass
            flow.error = f"CONNECT gagal: {exc}"
            flow.duration = time.perf_counter() - started
            self.server.on_flow(flow)
            return

        try:
            client.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        except OSError as exc:
            upstream.close()
            flow.error = f"Client terputus: {exc}"
            self.server.on_flow(flow)
            return

        flow.status = 200
        flow.duration = time.perf_counter() - started
        self.server.on_flow(flow)

        sockets = [client, upstream]
        try:
            while True:
                readable, _, _ = select.select(sockets, [], [], IDLE_TIMEOUT)
                if not readable:
                    break
                for sock in readable:
                    data = sock.recv(BUFFER)
                    if not data:
                        return
                    if sock is client:
                        upstream.sendall(data)
                        flow.bytes_up += len(data)
                    else:
                        client.sendall(data)
                        flow.bytes_down += len(data)
        except (OSError, ValueError):
            pass
        finally:
            try:
                upstream.close()
            except OSError:
                pass


class CaptureProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        on_flow: Callable[[ProxyFlow], None],
    ) -> None:
        super().__init__(address, _ProxyHandler)
        self.on_flow = on_flow


class HttpCaptureProxy:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8080,
        on_flow: Optional[Callable[[ProxyFlow], None]] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.on_flow = on_flow or (lambda flow: None)
        self._server: Optional[CaptureProxyServer] = None
        self._thread: Optional[threading.Thread] = None

    @property
    def running(self) -> bool:
        return self._server is not None

    @property
    def address(self) -> str:
        if self._server is None:
            return ""
        host, port = self._server.server_address
        return f"{host}:{port}"

    def start(self) -> str:
        if self._server is not None:
            return self.address
        self._server = CaptureProxyServer((self.host, self.port), self.on_flow)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.address

    def stop(self) -> None:
        if self._server is None:
            return
        self._server.shutdown()
        self._server.server_close()
        self._server = None
        self._thread = None
