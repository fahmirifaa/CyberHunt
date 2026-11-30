"""Live packet capture untuk CyberHunt (ala Wireshark).

Menggunakan Npcap/WinPcap lewat ``wpcap.dll`` (ctypes), tanpa dependensi Python
tambahan. Capturing di Windows memerlukan:

1. Npcap terpasang (https://npcap.com) - biasanya sudah ada jika Wireshark
   terpasang.
2. Aplikasi dijalankan sebagai Administrator (default Npcap membatasi akses
   driver ke Administrators).

Modul ini tetap bisa di-import di Linux/macOS; error Npcap baru muncul saat
capture dipakai.
"""

from __future__ import annotations

import ctypes
import os
import socket
import struct
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

PCAP_MAGIC = 0xA1B2C3D4
PCAP_VERSION_MAJOR = 2
PCAP_VERSION_MINOR = 4
DEFAULT_SNAPLEN = 65535
DEFAULT_TIMEOUT_MS = 250


class NpcapUnavailable(RuntimeError):
    """Npcap/wpcap.dll tidak ditemukan atau tidak bisa dipakai."""


class LiveCaptureError(RuntimeError):
    """Gagal memulai atau menjalankan capture."""


# ---------------------------------------------------------------------------
# ctypes structures (libpcap ABI)
# ---------------------------------------------------------------------------
class _Timeval(ctypes.Structure):
    _fields_ = [("tv_sec", ctypes.c_long), ("tv_usec", ctypes.c_long)]


class _PcapPkthdr(ctypes.Structure):
    _fields_ = [
        ("ts", _Timeval),
        ("caplen", ctypes.c_uint32),
        ("len", ctypes.c_uint32),
    ]


class _PcapStat(ctypes.Structure):
    _fields_ = [
        ("ps_recv", ctypes.c_uint),
        ("ps_drop", ctypes.c_uint),
        ("ps_ifdrop", ctypes.c_uint),
    ]


class _BpfProgram(ctypes.Structure):
    _fields_ = [
        ("bf_len", ctypes.c_uint),
        ("bf_insns", ctypes.c_void_p),
    ]


class _Sockaddr(ctypes.Structure):
    _fields_ = [
        ("sa_family", ctypes.c_ushort),
        ("sa_data", ctypes.c_char * 14),
    ]


class _InAddr(ctypes.Structure):
    _fields_ = [("s_addr", ctypes.c_ubyte * 4)]


class _SockaddrIn(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_ushort),
        ("sin_port", ctypes.c_ushort),
        ("sin_addr", _InAddr),
        ("sin_zero", ctypes.c_char * 8),
    ]


class _In6Addr(ctypes.Structure):
    _fields_ = [("s6_addr", ctypes.c_ubyte * 16)]


class _SockaddrIn6(ctypes.Structure):
    _fields_ = [
        ("sin6_family", ctypes.c_ushort),
        ("sin6_port", ctypes.c_ushort),
        ("sin6_flowinfo", ctypes.c_uint32),
        ("sin6_addr", _In6Addr),
        ("sin6_scope_id", ctypes.c_uint32),
    ]


class _PcapAddr(ctypes.Structure):
    pass


_PcapAddr._fields_ = [
    ("next", ctypes.POINTER(_PcapAddr)),
    ("addr", ctypes.POINTER(_Sockaddr)),
    ("netmask", ctypes.POINTER(_Sockaddr)),
    ("broadaddr", ctypes.POINTER(_Sockaddr)),
    ("dstaddr", ctypes.POINTER(_Sockaddr)),
]


class _PcapIf(ctypes.Structure):
    pass


_PcapIf._fields_ = [
    ("next", ctypes.POINTER(_PcapIf)),
    ("name", ctypes.c_char_p),
    ("description", ctypes.c_char_p),
    ("addresses", ctypes.POINTER(_PcapAddr)),
    ("flags", ctypes.c_uint),
]


@dataclass
class Interface:
    name: str
    description: str = ""
    addresses: list[str] = field(default_factory=list)

    @property
    def label(self) -> str:
        title = self.description or self.name
        if self.addresses:
            title = f"{title} - {', '.join(self.addresses)}"
        if len(title) > 110:
            title = title[:109] + "…"
        return title


# ---------------------------------------------------------------------------
# DLL loading
# ---------------------------------------------------------------------------
_lib = None
_lib_error = ""
_dll_dir_handles: list = []


def _candidate_paths() -> list[str | None]:
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return [
        None,
        os.path.join(root, "System32", "Npcap", "wpcap.dll"),
        os.path.join(root, "System32", "wpcap.dll"),
        os.path.join(root, "SysWOW64", "Npcap", "wpcap.dll"),
        r"C:\Program Files\Npcap\wpcap.dll",
        r"C:\Program Files (x86)\Npcap\wpcap.dll",
    ]


def _configure(lib) -> None:
    lib.pcap_findalldevs.argtypes = [
        ctypes.POINTER(ctypes.POINTER(_PcapIf)), ctypes.c_char_p,
    ]
    lib.pcap_findalldevs.restype = ctypes.c_int
    lib.pcap_freealldevs.argtypes = [ctypes.POINTER(_PcapIf)]
    lib.pcap_freealldevs.restype = None

    lib.pcap_open_live.argtypes = [
        ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ctypes.c_char_p,
    ]
    lib.pcap_open_live.restype = ctypes.c_void_p
    lib.pcap_close.argtypes = [ctypes.c_void_p]
    lib.pcap_close.restype = None

    lib.pcap_compile.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(_BpfProgram), ctypes.c_char_p,
        ctypes.c_int, ctypes.c_uint32,
    ]
    lib.pcap_compile.restype = ctypes.c_int
    lib.pcap_setfilter.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(_BpfProgram),
    ]
    lib.pcap_setfilter.restype = ctypes.c_int
    lib.pcap_freecode.argtypes = [ctypes.POINTER(_BpfProgram)]
    lib.pcap_freecode.restype = None

    lib.pcap_next_ex.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.POINTER(_PcapPkthdr)),
        ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
    ]
    lib.pcap_next_ex.restype = ctypes.c_int
    lib.pcap_datalink.argtypes = [ctypes.c_void_p]
    lib.pcap_datalink.restype = ctypes.c_int
    lib.pcap_geterr.argtypes = [ctypes.c_void_p]
    lib.pcap_geterr.restype = ctypes.c_char_p
    lib.pcap_breakloop.argtypes = [ctypes.c_void_p]
    lib.pcap_breakloop.restype = None
    lib.pcap_stats.argtypes = [ctypes.c_void_p, ctypes.POINTER(_PcapStat)]
    lib.pcap_stats.restype = ctypes.c_int


def load_wpcap():
    """Muat wpcap.dll; raise NpcapUnavailable jika tidak ada."""
    global _lib, _lib_error
    if _lib is not None:
        return _lib
    if os.name != "nt":
        raise NpcapUnavailable(
            "Live capture hanya tersedia di Windows (butuh Npcap)."
        )

    errors: list[str] = []
    for path in _candidate_paths():
        try:
            if path:
                folder = os.path.dirname(path)
                if hasattr(os, "add_dll_directory"):
                    try:
                        _dll_dir_handles.append(os.add_dll_directory(folder))
                    except OSError:
                        pass
                lib = ctypes.WinDLL(path)
            else:
                lib = ctypes.WinDLL("wpcap.dll")
            _configure(lib)
            _lib = lib
            _lib_error = ""
            return lib
        except OSError as exc:
            errors.append(f"{path or 'wpcap.dll'}: {exc}")
        except AttributeError as exc:
            errors.append(f"{path or 'wpcap.dll'}: {exc}")

    _lib_error = errors[-1] if errors else "wpcap.dll tidak ditemukan"
    raise NpcapUnavailable(
        "Npcap belum terpasang atau wpcap.dll tidak bisa dimuat.\n\n"
        "Install Npcap dari https://npcap.com (centang 'Install Npcap in "
        "WinPcap API-compatible Mode' jika diminta), lalu restart CyberHunt."
    )


def npcap_available() -> tuple[bool, str]:
    """Cek Npcap tanpa melempar exception."""
    try:
        load_wpcap()
        return True, "Npcap siap"
    except NpcapUnavailable as exc:
        return False, str(exc)
    except Exception as exc:  # noqa: BLE001
        return False, f"Npcap tidak bisa dipakai: {exc}"


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:  # noqa: BLE001
        return False


def relaunch_as_admin() -> bool:
    """Minta Windows menjalankan ulang CyberHunt sebagai Administrator."""
    if os.name != "nt":
        return False
    try:
        if getattr(sys, "frozen", False):
            executable = sys.executable
            params = " ".join(f'"{arg}"' for arg in sys.argv[1:])
        else:
            executable = sys.executable
            script = os.path.abspath(sys.argv[0])
            params = " ".join(
                f'"{arg}"' for arg in [script, *sys.argv[1:]]
            )
        result = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", executable, params, None, 1,
        )
        return int(result) > 32
    except Exception:  # noqa: BLE001
        return False


# ---------------------------------------------------------------------------
# Interfaces
# ---------------------------------------------------------------------------
def _interface_addresses(pcap_addr_ptr) -> list[str]:
    addresses: list[str] = []
    node = pcap_addr_ptr
    while node:
        try:
            addr = node.contents.addr
            if addr:
                family = addr.contents.sa_family
                if family == socket.AF_INET:
                    info = ctypes.cast(
                        addr, ctypes.POINTER(_SockaddrIn)
                    ).contents
                    ip = socket.inet_ntoa(bytes(info.sin_addr.s_addr))
                    if ip not in addresses:
                        addresses.append(ip)
                elif family == socket.AF_INET6:
                    info = ctypes.cast(
                        addr, ctypes.POINTER(_SockaddrIn6)
                    ).contents
                    ip = socket.inet_ntop(
                        socket.AF_INET6, bytes(info.sin6_addr.s6_addr)
                    )
                    if ip not in addresses:
                        addresses.append(ip)
            node = node.contents.next
        except Exception:  # noqa: BLE001
            break
    return addresses


def list_interfaces() -> list[Interface]:
    """Daftar adapter yang bisa ditangkap (butuh Npcap)."""
    lib = load_wpcap()
    alldevs = ctypes.POINTER(_PcapIf)()
    errbuf = ctypes.create_string_buffer(512)
    rc = lib.pcap_findalldevs(ctypes.byref(alldevs), errbuf)
    if rc != 0:
        message = errbuf.value.decode("utf-8", "replace") or "unknown error"
        raise NpcapUnavailable(f"pcap_findalldevs gagal: {message}")

    interfaces: list[Interface] = []
    try:
        node = alldevs
        while node:
            device = node.contents
            name = (
                device.name.decode("utf-8", "replace")
                if device.name else ""
            )
            description = (
                device.description.decode("utf-8", "replace")
                if device.description else ""
            )
            if name:
                interfaces.append(Interface(
                    name=name,
                    description=description,
                    addresses=_interface_addresses(device.addresses),
                ))
            node = device.next
    finally:
        lib.pcap_freealldevs(alldevs)
    return interfaces


def _outbound_ip() -> str:
    """IP lokal yang dipakai untuk keluar jaringan (untuk pilih adapter)."""
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.settimeout(0.3)
        probe.connect(("8.8.8.8", 80))
        ip = probe.getsockname()[0]
        probe.close()
        return ip
    except OSError:
        return ""


def default_interface(interfaces: list[Interface]) -> int:
    """Pilih adapter yang paling mungkin dipakai user."""
    outbound = _outbound_ip()
    if outbound:
        for index, iface in enumerate(interfaces):
            if outbound in iface.addresses:
                return index
    preferred_words = ("wi-fi", "wifi", "wlan", "ethernet", "local area")
    for index, iface in enumerate(interfaces):
        text = iface.description.lower()
        usable = [
            ip for ip in iface.addresses
            if not ip.startswith(("127.", "169.254.", "fe80:", "::1"))
        ]
        if usable and any(word in text for word in preferred_words):
            return index
    for index, iface in enumerate(interfaces):
        if any(
            not ip.startswith(("127.", "169.254.", "fe80:", "::1"))
            for ip in iface.addresses
        ):
            return index
    return 0


# ---------------------------------------------------------------------------
# Live capture
# ---------------------------------------------------------------------------
class LiveCapture:
    """Capture thread + penulis file pcap.

    ``on_batch`` dipanggil dari thread capture dengan list ``(timestamp, raw)``.
    GUI harus meneruskannya lewat Qt Signal agar aman.
    """

    def __init__(
        self,
        interface: str,
        filter_text: str = "",
        promisc: bool = True,
        snaplen: int = DEFAULT_SNAPLEN,
        timeout_ms: int = DEFAULT_TIMEOUT_MS,
        output_path: str | None = None,
        on_batch: Callable[[list[tuple[float, bytes]]], None] | None = None,
    ) -> None:
        self.interface = interface
        self.filter_text = filter_text.strip()
        self.promisc = promisc
        self.snaplen = snaplen
        self.timeout_ms = timeout_ms
        self.output_path = output_path or str(
            Path(tempfile.gettempdir())
            / f"cyberhunt_live_{int(time.time())}.pcap"
        )
        self.on_batch = on_batch
        self.packets = 0
        self.total_bytes = 0
        self.dropped = 0
        self.if_dropped = 0
        self.error = ""
        self.linktype = 1
        self.started_at = 0.0
        self.stopped_at = 0.0

        self._lib = None
        self._handle = None
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._file = None
        self._lock = threading.Lock()
        self._closed = False

    # ------------------------------------------------------------------ start
    def start(self) -> str:
        if self._thread is not None:
            raise LiveCaptureError("Capture sudah berjalan.")
        lib = load_wpcap()

        self._file = open(self.output_path, "wb")
        # Tulis header sementara; linktype diperbarui setelah pcap_datalink.
        self._file.write(struct.pack(
            "<IHHiIII", PCAP_MAGIC, PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR,
            0, 0, self.snaplen, 1,
        ))
        self._file.flush()

        errbuf = ctypes.create_string_buffer(512)
        handle = lib.pcap_open_live(
            self.interface.encode("utf-8", "replace"),
            self.snaplen,
            1 if self.promisc else 0,
            self.timeout_ms,
            errbuf,
        )
        if not handle:
            message = errbuf.value.decode("utf-8", "replace") or "unknown error"
            self._close_file()
            raise LiveCaptureError(
                f"pcap_open_live gagal: {message}\n\n"
                + self._permission_hint()
            )

        if self.filter_text:
            program = _BpfProgram()
            rc = lib.pcap_compile(
                handle, ctypes.byref(program),
                self.filter_text.encode("utf-8", "replace"),
                1, 0xFFFFFFFF,
            )
            if rc != 0:
                message = self._geterr(handle)
                self._close_file()
                lib.pcap_close(handle)
                raise LiveCaptureError(
                    f"Filter BPF tidak valid: {message}\n\n"
                    "Contoh: tcp, udp, port 80, host 192.168.1.1, "
                    "tcp port 443"
                )
            try:
                rc = lib.pcap_setfilter(handle, ctypes.byref(program))
                if rc != 0:
                    message = self._geterr(handle)
                    self._close_file()
                    lib.pcap_close(handle)
                    raise LiveCaptureError(f"pcap_setfilter gagal: {message}")
            finally:
                lib.pcap_freecode(ctypes.byref(program))

        self._lib = lib
        self._handle = handle
        try:
            self.linktype = int(lib.pcap_datalink(handle))
        except Exception:  # noqa: BLE001
            self.linktype = 1

        # Perbarui header dengan linktype sebenarnya.
        self._file.seek(0)
        self._file.write(struct.pack(
            "<IHHiIII", PCAP_MAGIC, PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR,
            0, 0, self.snaplen, self.linktype,
        ))
        self._file.flush()
        self.started_at = time.time()
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run, name="CyberHuntLiveCapture", daemon=True
        )
        self._thread.start()
        return self.output_path

    def _permission_hint(self) -> str:
        if is_admin():
            return (
                "Pastikan adapter tidak dipakai eksklusif oleh aplikasi lain, "
                "lalu coba lagi."
            )
        return (
            "Capture biasanya butuh hak Administrator. Tutup CyberHunt, klik "
            "kanan file .exe lalu pilih 'Run as administrator', kemudian coba "
            "lagi."
        )

    @staticmethod
    def _geterr(handle) -> str:
        try:
            raw = _lib.pcap_geterr(handle)  # type: ignore[union-attr]
            return raw.decode("utf-8", "replace") if raw else "unknown error"
        except Exception:  # noqa: BLE001
            return "unknown error"

    # ------------------------------------------------------------------ loop
    def _run(self) -> None:
        lib = self._lib
        handle = self._handle
        if lib is None or handle is None:
            return
        header_ptr = ctypes.POINTER(_PcapPkthdr)()
        data_ptr = ctypes.POINTER(ctypes.c_ubyte)()
        batch: list[tuple[float, bytes]] = []
        last_emit = time.monotonic()

        while not self._stop_event.is_set():
            try:
                rc = lib.pcap_next_ex(
                    handle, ctypes.byref(header_ptr), ctypes.byref(data_ptr)
                )
            except Exception as exc:  # noqa: BLE001
                self.error = f"Capture error: {exc}"
                break

            if rc == 1:
                header = header_ptr.contents
                sec = int(header.ts.tv_sec)
                usec = int(header.ts.tv_usec)
                timestamp = sec + usec / 1_000_000
                caplen = int(header.caplen)
                origlen = int(header.len)
                raw = ctypes.string_at(data_ptr, caplen)
                record = struct.pack(
                    "<IIII", sec & 0xFFFFFFFF, usec & 0xFFFFFFFF,
                    caplen, origlen,
                ) + raw
                with self._lock:
                    if self._file is not None and not self._closed:
                        try:
                            self._file.write(record)
                        except OSError as exc:
                            self.error = f"Gagal menulis file capture: {exc}"
                            self._stop_event.set()
                            break
                    self.packets += 1
                    self.total_bytes += origlen
                batch.append((timestamp, raw))
                now = time.monotonic()
                if len(batch) >= 32 or (now - last_emit) >= 0.25:
                    self._emit(batch)
                    batch = []
                    last_emit = now
            elif rc == 0:
                if batch:
                    self._emit(batch)
                    batch = []
                    last_emit = time.monotonic()
                continue
            elif rc == -1:
                self.error = (
                    "pcap_next_ex error: "
                    + self._geterr(handle)
                )
                break
            elif rc == -2:  # EOF / breakloop
                break

        if batch:
            self._emit(batch)
        self._collect_stats(handle)
        with self._lock:
            if self._file is not None and not self._closed:
                try:
                    self._file.flush()
                    self._file.close()
                except OSError:
                    pass
                self._closed = True
        self.stopped_at = time.time()

    def _emit(self, batch: list[tuple[float, bytes]]) -> None:
        if self.on_batch is None:
            return
        try:
            self.on_batch(batch)
        except Exception:  # noqa: BLE001
            pass

    def _collect_stats(self, handle) -> None:
        try:
            stats = _PcapStat()
            if self._lib.pcap_stats(handle, ctypes.byref(stats)) == 0:
                self.dropped = int(stats.ps_drop)
                self.if_dropped = int(stats.ps_ifdrop)
        except Exception:  # noqa: BLE001
            pass

    # ------------------------------------------------------------------ stop
    def stop(self, timeout: float = 5.0) -> str:
        self._stop_event.set()
        if self._lib is not None and self._handle is not None:
            try:
                self._lib.pcap_breakloop(self._handle)
            except Exception:  # noqa: BLE001
                pass
        thread = self._thread
        if thread is not None:
            thread.join(timeout)
            if thread.is_alive():
                # Jangan pcap_close saat thread masih memakai handle.
                self.error = self.error or (
                    "Capture thread belum berhenti; driver akan dibersihkan "
                    "saat aplikasi ditutup."
                )
                return self.output_path
        if self._lib is not None and self._handle is not None:
            try:
                self._lib.pcap_close(self._handle)
            except Exception:  # noqa: BLE001
                pass
            self._handle = None
        self._thread = None
        with self._lock:
            if self._file is not None and not self._closed:
                try:
                    self._file.flush()
                    self._file.close()
                except OSError:
                    pass
                self._closed = True
        return self.output_path

    def _close_file(self) -> None:
        with self._lock:
            if self._file is not None and not self._closed:
                try:
                    self._file.close()
                except OSError:
                    pass
                self._closed = True
        try:
            os.unlink(self.output_path)
        except OSError:
            pass
