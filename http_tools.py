"""HTTP toolkit untuk CyberHunt: Repeater, Crawler, Decoder/Encoder, Comparer.

Modul ini tidak bergantung pada PySide6 supaya bisa dites dari CLI.
"""

from __future__ import annotations

import base64
import binascii
import difflib
import html
import json
import re
import time
import urllib.parse
import urllib.robotparser
from dataclasses import dataclass, field
from typing import Callable, Optional

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0 Safari/537.36 CyberHunt/5.0"
)


# ---------------------------------------------------------------------------
# HTTP Repeater
# ---------------------------------------------------------------------------

@dataclass
class HttpResult:
    method: str
    url: str
    status: int = 0
    reason: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""
    elapsed: float = 0.0
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: bytes = b""
    error: str = ""


def parse_headers_text(text: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip()
        if key:
            headers[key] = value.strip()
    return headers


def send_http_request(
    method: str,
    url: str,
    headers_text: str = "",
    body: str = "",
    timeout: float = 15.0,
    verify_tls: bool = False,
    allow_redirects: bool = False,
    max_body: int = 2_000_000,
) -> HttpResult:
    """Kirim request HTTP/HTTPS dan kembalikan response lengkap."""
    method = (method or "GET").upper().strip()
    url = (url or "").strip()
    if not url:
        return HttpResult(method=method, url=url, error="URL kosong")
    if not re.match(r"^https?://", url, re.I):
        url = "http://" + url

    headers = parse_headers_text(headers_text)
    headers.setdefault("User-Agent", DEFAULT_UA)

    result = HttpResult(method=method, url=url)
    result.request_headers = dict(headers)
    result.request_body = body.encode("utf-8", "replace")

    started = time.perf_counter()
    try:
        response = requests.request(
            method=method,
            url=url,
            headers=headers,
            data=result.request_body or None,
            timeout=timeout,
            verify=verify_tls,
            allow_redirects=allow_redirects,
            stream=False,
        )
        result.status = response.status_code
        result.reason = response.reason or ""
        result.headers = dict(response.headers)
        result.body = response.content[:max_body]
        result.elapsed = time.perf_counter() - started
    except requests.exceptions.SSLError as exc:
        result.error = f"TLS error: {exc}"
        result.elapsed = time.perf_counter() - started
    except requests.exceptions.Timeout:
        result.error = f"Timeout setelah {timeout}s"
        result.elapsed = time.perf_counter() - started
    except requests.exceptions.ConnectionError as exc:
        result.error = f"Koneksi gagal: {exc}"
        result.elapsed = time.perf_counter() - started
    except Exception as exc:  # noqa: BLE001 - ditampilkan ke pengguna
        result.error = f"{type(exc).__name__}: {exc}"
        result.elapsed = time.perf_counter() - started
    return result


def format_http_result(result: HttpResult) -> str:
    lines = []
    if result.error:
        lines.append(f"[ERROR] {result.error}")
        lines.append("")
    lines.append(f"{result.method} {result.url}")
    if result.status:
        lines.append(f"HTTP/1.1 {result.status} {result.reason}")
    for key, value in result.headers.items():
        lines.append(f"{key}: {value}")
    lines.append("")
    if result.body:
        try:
            lines.append(result.body.decode("utf-8"))
        except UnicodeDecodeError:
            lines.append(result.body.decode("iso-8859-1", "replace"))
    lines.append("")
    lines.append(f"[{result.elapsed:.3f}s, {len(result.body):,} bytes]")
    return "\n".join(lines)


def response_to_raw(result: HttpResult) -> bytes:
    head = [f"HTTP/1.1 {result.status} {result.reason}"]
    head += [f"{k}: {v}" for k, v in result.headers.items()]
    return ("\r\n".join(head) + "\r\n\r\n").encode("iso-8859-1") + result.body


# ---------------------------------------------------------------------------
# Web Crawler
# ---------------------------------------------------------------------------

@dataclass
class FormInfo:
    page_url: str
    action: str
    method: str
    inputs: list[dict[str, str]] = field(default_factory=list)


@dataclass
class CrawlPage:
    url: str
    status: int = 0
    title: str = ""
    content_type: str = ""
    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)
    error: str = ""


@dataclass
class CrawlResult:
    start_url: str
    pages: list[CrawlPage] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    external_urls: list[str] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def page_count(self) -> int:
        return len(self.pages)


def _normalize_url(url: str) -> str:
    url = (url or "").strip()
    if not url:
        return ""
    if not re.match(r"^https?://", url, re.I):
        url = "http://" + url
    parsed = urllib.parse.urlsplit(url)
    path = parsed.path or "/"
    return urllib.parse.urlunsplit(
        (parsed.scheme.lower(), parsed.netloc.lower(), path, parsed.query, "")
    )


def _same_site(a: str, b: str) -> bool:
    host_a = urllib.parse.urlsplit(a).hostname or ""
    host_b = urllib.parse.urlsplit(b).hostname or ""
    if not host_a or not host_b:
        return False
    return host_a == host_b or host_a.endswith("." + host_b) or host_b.endswith("." + host_a)


def _extract_links(base_url: str, soup, page_url: str) -> tuple[list[str], list[str], list[FormInfo]]:
    links: list[str] = []
    scripts: list[str] = []
    forms: list[FormInfo] = []

    for tag in soup.find_all(["a", "area", "link"]):
        href = tag.get("href")
        if not href:
            continue
        href = href.strip()
        if href.startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
            continue
        absolute = urllib.parse.urljoin(base_url, href)
        absolute, _ = urllib.parse.urldefrag(absolute)
        if absolute.startswith(("http://", "https://")):
            links.append(absolute)

    for tag in soup.find_all("script"):
        src = tag.get("src")
        if src:
            absolute = urllib.parse.urljoin(base_url, src)
            if absolute.startswith(("http://", "https://")):
                scripts.append(absolute)

    for form in soup.find_all("form"):
        action = urllib.parse.urljoin(base_url, form.get("action") or page_url)
        method = (form.get("method") or "GET").upper()
        inputs = []
        for inp in form.find_all(["input", "textarea", "select", "button"]):
            inputs.append({
                "name": inp.get("name") or "",
                "type": (inp.get("type") or inp.name or "").lower(),
                "value": inp.get("value") or "",
            })
        forms.append(FormInfo(
            page_url=page_url, action=action, method=method,
            inputs=[item for item in inputs if item["name"]],
        ))

    # unik, urutan tetap
    return list(dict.fromkeys(links)), list(dict.fromkeys(scripts)), forms


def crawl(
    start_url: str,
    max_pages: int = 30,
    max_depth: int = 2,
    same_domain: bool = True,
    timeout: float = 10.0,
    delay: float = 0.1,
    respect_robots: bool = True,
    user_agent: str = DEFAULT_UA,
    progress: Optional[Callable[[int, int, str], None]] = None,
    should_stop: Optional[Callable[[], bool]] = None,
) -> CrawlResult:
    """Crawl BFS sederhana, ambil link/form/script."""
    start_url = _normalize_url(start_url)
    result = CrawlResult(start_url=start_url)
    if not start_url:
        result.errors.append("URL kosong")
        return result

    session = requests.Session()
    session.headers.update({"User-Agent": user_agent})

    robots = None
    if respect_robots:
        parsed = urllib.parse.urlsplit(start_url)
        robots_url = f"{parsed.scheme}://{parsed.netloc}/robots.txt"
        try:
            robots = urllib.robotparser.RobotFileParser()
            robots.set_url(robots_url)
            robots.read()
        except Exception:
            robots = None

    visited: set[str] = set()
    queue: list[tuple[str, int]] = [(start_url, 0)]
    seen_urls: set[str] = set()
    external: set[str] = set()

    while queue and len(result.pages) < max_pages:
        if should_stop and should_stop():
            break
        url, depth = queue.pop(0)
        if url in visited:
            continue
        visited.add(url)

        if robots is not None:
            try:
                if not robots.can_fetch(user_agent, url):
                    continue
            except Exception:
                pass

        if progress:
            progress(len(result.pages) + 1, max_pages, url)

        page = CrawlPage(url=url)
        try:
            response = session.get(
                url, timeout=timeout, verify=False, allow_redirects=True,
                stream=False,
            )
            page.status = response.status_code
            page.content_type = response.headers.get("content-type", "")
            content = response.content[:3_000_000]
            if "html" in page.content_type.lower() or not page.content_type:
                try:
                    from bs4 import BeautifulSoup
                    soup = BeautifulSoup(content, "html.parser")
                except ImportError:
                    soup = None
                    result.errors.append("beautifulsoup4 belum terinstall")
                if soup is not None:
                    if soup.title and soup.title.string:
                        page.title = soup.title.string.strip()[:200]
                    links, scripts, forms = _extract_links(url, soup, url)
                    page.links = links
                    page.scripts = scripts
                    page.forms = forms
                    result.forms.extend(forms)
                    for link in links:
                        seen_urls.add(link)
                        if same_domain and not _same_site(start_url, link):
                            external.add(link)
                            continue
                        if link not in visited and depth < max_depth:
                            queue.append((link, depth + 1))
        except requests.exceptions.Timeout:
            page.error = f"Timeout {timeout}s"
            result.errors.append(f"{url}: timeout")
        except requests.exceptions.RequestException as exc:
            page.error = str(exc)
            result.errors.append(f"{url}: {exc}")
        except Exception as exc:  # noqa: BLE001
            page.error = f"{type(exc).__name__}: {exc}"
            result.errors.append(f"{url}: {exc}")

        result.pages.append(page)
        if delay > 0:
            time.sleep(delay)

    result.urls = sorted(seen_urls)
    result.external_urls = sorted(external)
    return result


# ---------------------------------------------------------------------------
# Decoder / Encoder
# ---------------------------------------------------------------------------

TRANSFORM_MODES = [
    "Base64 Encode",
    "Base64 Decode",
    "Base64 URL Encode",
    "Base64 URL Decode",
    "URL Encode",
    "URL Decode",
    "Hex Encode",
    "Hex Decode",
    "HTML Encode",
    "HTML Decode",
    "JWT Decode",
    "ROT13",
    "Binary Encode",
    "Binary Decode",
    "Hash Identify",
]


def _b64_decode(value: str) -> str:
    value = re.sub(r"\s+", "", value)
    value = value.replace("-", "+").replace("_", "/")
    value += "=" * (-len(value) % 4)
    return base64.b64decode(value).decode("utf-8", "replace")


def _hex_decode(value: str) -> str:
    value = re.sub(r"0x|[\s:]", "", value, flags=re.I)
    return bytes.fromhex(value).decode("utf-8", "replace")


def _binary_decode(value: str) -> str:
    bits = re.sub(r"[^01]", "", value)
    if len(bits) % 8:
        bits = bits[: len(bits) - (len(bits) % 8)]
    data = bytes(int(bits[i:i + 8], 2) for i in range(0, len(bits), 8))
    return data.decode("utf-8", "replace")


def _jwt_decode(value: str) -> str:
    parts = value.strip().split(".")
    if len(parts) < 2:
        raise ValueError("JWT harus punya minimal 2 bagian dipisah titik")
    output = []
    labels = ["Header", "Payload", "Signature"]
    for index, part in enumerate(parts[:3]):
        label = labels[index] if index < len(labels) else f"Part {index + 1}"
        if index == 2:
            output.append(f"{label} (raw): {part}")
            continue
        padded = part.replace("-", "+").replace("_", "/")
        padded += "=" * (-len(padded) % 4)
        raw = base64.b64decode(padded)
        try:
            decoded = json.dumps(json.loads(raw), indent=2, ensure_ascii=False)
        except Exception:
            decoded = raw.decode("utf-8", "replace")
        output.append(f"{label}:\n{decoded}")
    return "\n\n".join(output)


def _hash_identify(value: str) -> str:
    value = value.strip()
    patterns = [
        (r"^\$2[aby]\$\d{2}\$", "bcrypt"),
        (r"^\$argon2", "Argon2"),
        (r"^\$1\$", "MD5-crypt"),
        (r"^\$5\$", "SHA-256-crypt"),
        (r"^\$6\$", "SHA-512-crypt"),
        (r"^[a-f0-9]{32}$", "MD5 / NTLM"),
        (r"^[a-f0-9]{40}$", "SHA-1"),
        (r"^[a-f0-9]{64}$", "SHA-256"),
        (r"^[a-f0-9]{96}$", "SHA-384"),
        (r"^[a-f0-9]{128}$", "SHA-512"),
        (r"^[A-Za-z0-9+/]{22}==$", "Base64 (16 bytes)"),
        (r"^[A-Za-z0-9+/]{27}=$", "Base64 (20 bytes)"),
        (r"^[A-Za-z0-9+/]{43}=$", "Base64 (32 bytes)"),
    ]
    for pattern, name in patterns:
        if re.match(pattern, value, re.I):
            return f"Kemungkinan: {name}"
    return "Tidak dikenali (bukan hash umum)"


def transform_text(value: str, mode: str) -> str:
    if mode == "Base64 Encode":
        return base64.b64encode(value.encode("utf-8")).decode("ascii")
    if mode == "Base64 Decode":
        return _b64_decode(value)
    if mode == "Base64 URL Encode":
        return base64.urlsafe_b64encode(value.encode("utf-8")).decode("ascii")
    if mode == "Base64 URL Decode":
        return _b64_decode(value)
    if mode == "URL Encode":
        return urllib.parse.quote(value, safe="")
    if mode == "URL Decode":
        return urllib.parse.unquote(value)
    if mode == "Hex Encode":
        return binascii.hexlify(value.encode("utf-8")).decode("ascii")
    if mode == "Hex Decode":
        return _hex_decode(value)
    if mode == "HTML Encode":
        return html.escape(value)
    if mode == "HTML Decode":
        return html.unescape(value)
    if mode == "JWT Decode":
        return _jwt_decode(value)
    if mode == "ROT13":
        import codecs
        return codecs.encode(value, "rot_13")
    if mode == "Binary Encode":
        return " ".join(f"{byte:08b}" for byte in value.encode("utf-8"))
    if mode == "Binary Decode":
        return _binary_decode(value)
    if mode == "Hash Identify":
        return _hash_identify(value)
    raise ValueError(f"Mode tidak dikenal: {mode}")


# ---------------------------------------------------------------------------
# Comparer
# ---------------------------------------------------------------------------

def compare_texts(left: str, right: str, left_label: str = "Kiri", right_label: str = "Kanan") -> str:
    left_lines = left.splitlines(keepends=True)
    right_lines = right.splitlines(keepends=True)
    diff = difflib.unified_diff(
        left_lines, right_lines,
        fromfile=left_label, tofile=right_label, lineterm="",
    )
    output = "\n".join(line.rstrip("\n") for line in diff)
    if not output:
        return "Tidak ada perbedaan."
    return output
