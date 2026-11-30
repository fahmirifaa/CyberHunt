"""CyberHunt Toolkit v5.0 - PCAP Analyzer + HTTP Toolkit.

Tab:
- PCAP Analyzer (ala Wireshark): paket, filter, follow stream, statistik, temuan.
- HTTP Repeater (ala Burp Repeater).
- Web Crawler (link/form/script discovery).
- Capture Proxy (HTTP capture + HTTPS CONNECT tunnel).
- Decoder/Encoder (Base64, URL, Hex, JWT, dll).
- Comparer (diff dua teks/request/response).
"""

from __future__ import annotations

import csv
import html
import json
import os
import shutil
import socket
import sys
import time
import urllib.parse
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QObject, QThread, Qt, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices, QFont
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDoubleSpinBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

import http_proxy
import http_tools
import live_capture
import pcap_analyzer

APP_NAME = "CyberHunt Toolkit"
APP_VERSION = "5.0"

FINDING_COLORS = {
    "critical": "#ef4444",
    "warning": "#f59e0b",
    "info": "#38bdf8",
}

FALLBACK_STYLE = """
QMainWindow, QWidget {
    background: #0b1220; color: #e2e8f0;
    font-family: 'Segoe UI', 'Inter', sans-serif; font-size: 13px;
}
QTabWidget::pane { border: 1px solid #1e293b; background: #0f172a; }
QTabBar::tab {
    background: #16213a; color: #94a3b8; padding: 8px 14px;
    border: 1px solid #1e293b; border-bottom: none;
}
QTabBar::tab:selected { background: #0f172a; color: #38bdf8; }
QPushButton {
    background: #1e293b; border: 1px solid #334155; border-radius: 6px;
    padding: 7px 12px; color: #e2e8f0;
}
QPushButton:hover { background: #273449; }
QPushButton#primary {
    background: #0ea5e9; border-color: #0ea5e9; color: #04121f;
    font-weight: 600;
}
QPushButton#primary:hover { background: #38bdf8; }
QPushButton:disabled { background: #16213a; color: #64748b; border-color: #1e293b; }
QLineEdit, QPlainTextEdit, QTextBrowser, QTableWidget, QComboBox,
QSpinBox, QDoubleSpinBox {
    background: #0f172a; border: 1px solid #1e293b; border-radius: 6px;
    color: #e2e8f0; padding: 5px;
}
QHeaderView::section {
    background: #16213a; color: #94a3b8; border: none; padding: 6px;
}
QTableWidget { gridline-color: #1e293b; }
QProgressBar { border: 1px solid #1e293b; border-radius: 4px; background: #0f172a; }
QProgressBar::chunk { background: #0ea5e9; }
"""


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _mono(widget: QWidget) -> None:
    font = QFont("Consolas", 10)
    font.setStyleHint(QFont.StyleHint.Monospace)
    widget.setFont(font)


def _make_table(headers: list[str]) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    table.setAlternatingRowColors(True)
    table.verticalHeader().setVisible(False)
    table.horizontalHeader().setStretchLastSection(True)
    table.setWordWrap(False)
    return table


def _resize_columns(table: QTableWidget, stretch_last: bool = True) -> None:
    header = table.horizontalHeader()
    count = table.columnCount()
    for index in range(count - (1 if stretch_last else 0)):
        header.setSectionResizeMode(index, QHeaderView.ResizeMode.ResizeToContents)
    if stretch_last and count:
        header.setSectionResizeMode(count - 1, QHeaderView.ResizeMode.Stretch)


def _fill_table(
    table: QTableWidget,
    rows: list[list],
    color_column: int | None = None,
    color_map: dict[str, str] | None = None,
) -> None:
    table.setUpdatesEnabled(False)
    table.setRowCount(0)
    table.setRowCount(len(rows))
    for row_index, row in enumerate(rows):
        for column, value in enumerate(row):
            item = QTableWidgetItem("" if value is None else str(value))
            if (
                color_column is not None
                and column == color_column
                and color_map
            ):
                color = color_map.get(str(value).lower())
                if color:
                    item.setForeground(QColor(color))
            table.setItem(row_index, column, item)
    table.setUpdatesEnabled(True)


def _fmt_time(timestamp: float) -> str:
    if not timestamp:
        return ""
    try:
        return datetime.fromtimestamp(timestamp).strftime("%H:%M:%S.%f")[:-3]
    except (ValueError, OSError):
        return f"{timestamp:.3f}"


def _fmt_bytes(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.1f} {unit}" if unit != "B" else f"{int(value)} B"
        value /= 1024
    return f"{size} B"


def _short(text: str, limit: int = 180) -> str:
    text = " ".join((text or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _local_addresses() -> list[str]:
    """Alamat IP komputer ini yang aman dipakai sebagai listen host proxy."""
    addresses = ["127.0.0.1"]
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip not in addresses:
                addresses.append(ip)
    except OSError:
        pass
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.settimeout(0.5)
        probe.connect(("8.8.8.8", 80))
        ip = probe.getsockname()[0]
        probe.close()
        if ip not in addresses:
            addresses.append(ip)
    except OSError:
        pass
    return addresses


def _diff_html(diff: str) -> str:
    lines = []
    for line in diff.splitlines():
        escaped = html.escape(line)
        if line.startswith(("+++", "---")):
            lines.append(
                f'<span style="color:#94a3b8;font-weight:bold">{escaped}</span>'
            )
        elif line.startswith("+"):
            lines.append(f'<span style="color:#4ade80">{escaped}</span>')
        elif line.startswith("-"):
            lines.append(f'<span style="color:#f87171">{escaped}</span>')
        elif line.startswith("@@"):
            lines.append(f'<span style="color:#38bdf8">{escaped}</span>')
        else:
            lines.append(escaped)
    return (
        '<pre style="font-family:Consolas,monospace;font-size:12px;'
        'white-space:pre-wrap;">' + "\n".join(lines) + "</pre>"
    )


# ---------------------------------------------------------------------------
# Workers
# ---------------------------------------------------------------------------

class PcapLoadWorker(QThread):
    finished = Signal(object)
    failed = Signal(str)
    progress = Signal(int, int)

    def __init__(self, path: str, parent: QObject | None = None) -> None:
        super().__init__(parent)
        self.path = path

    def run(self) -> None:
        try:
            analysis = pcap_analyzer.parse_pcap(
                self.path,
                progress=lambda index, total: self.progress.emit(index, total),
            )
            self.finished.emit(analysis)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))


class HttpSendWorker(QThread):
    finished = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        method: str,
        url: str,
        headers: str,
        body: str,
        timeout: float,
        verify_tls: bool,
        allow_redirects: bool,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.method = method
        self.url = url
        self.headers = headers
        self.body = body
        self.timeout = timeout
        self.verify_tls = verify_tls
        self.allow_redirects = allow_redirects

    def run(self) -> None:
        try:
            result = http_tools.send_http_request(
                self.method,
                self.url,
                self.headers,
                self.body,
                timeout=self.timeout,
                verify_tls=self.verify_tls,
                allow_redirects=self.allow_redirects,
            )
            self.finished.emit(result)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))


class CrawlWorker(QThread):
    progress = Signal(int, int, str)
    finished = Signal(object)
    failed = Signal(str)

    def __init__(
        self,
        url: str,
        max_pages: int,
        max_depth: int,
        same_domain: bool,
        respect_robots: bool,
        delay: float,
        parent: QObject | None = None,
    ) -> None:
        super().__init__(parent)
        self.url = url
        self.max_pages = max_pages
        self.max_depth = max_depth
        self.same_domain = same_domain
        self.respect_robots = respect_robots
        self.delay = delay
        self._stop = False

    def stop(self) -> None:
        self._stop = True

    def run(self) -> None:
        try:
            result = http_tools.crawl(
                self.url,
                max_pages=self.max_pages,
                max_depth=self.max_depth,
                same_domain=self.same_domain,
                respect_robots=self.respect_robots,
                delay=self.delay,
                progress=lambda index, total, url: self.progress.emit(
                    index, total, url
                ),
                should_stop=lambda: self._stop,
            )
            self.finished.emit(result)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))


class ProxyBridge(QObject):
    flow = Signal(object)


# ---------------------------------------------------------------------------
# Stream dialog
# ---------------------------------------------------------------------------

class StreamDialog(QDialog):
    def __init__(self, stream: dict, title: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(980, 660)
        layout = QVBoxLayout(self)
        tabs = QTabWidget()
        for label, key in (
            ("Client (text)", "client_text"),
            ("Server (text)", "server_text"),
            ("Client (hex)", "client_hex"),
            ("Server (hex)", "server_hex"),
        ):
            editor = QPlainTextEdit()
            editor.setReadOnly(True)
            _mono(editor)
            editor.setPlainText(stream.get(key, ""))
            tabs.addTab(editor, label)
        layout.addWidget(tabs)
        close_button = QPushButton("Tutup")
        close_button.clicked.connect(self.accept)
        layout.addWidget(close_button, alignment=Qt.AlignmentFlag.AlignRight)


# ---------------------------------------------------------------------------
# PCAP Analyzer tab
# ---------------------------------------------------------------------------

class LiveBridge(QObject):
    """Meneruskan batch paket dari thread capture ke GUI thread."""
    batch = Signal(object)


class PcapTab(QWidget):
    MAX_DISPLAY = 50_000

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.analysis: pcap_analyzer.PcapAnalysis | None = None
        self.filtered: list[pcap_analyzer.PacketInfo] = []
        self.display_packets: list[pcap_analyzer.PacketInfo] = []
        self.worker: PcapLoadWorker | None = None
        self.live: live_capture.LiveCapture | None = None
        self.live_path: str | None = None
        self.live_packets: list[pcap_analyzer.PacketInfo] = []
        self._live_dropped = 0
        self._live_if_dropped = 0
        self._live_error = ""
        self._live_interfaces_loaded = False
        self.live_bridge = LiveBridge(self)
        self.live_bridge.batch.connect(self._on_live_batch)
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(8)

        top = QHBoxLayout()
        self.open_button = QPushButton("Buka PCAP")
        self.open_button.setObjectName("primary")
        self.open_button.clicked.connect(self.open_pcap)
        top.addWidget(self.open_button)
        self.live_button = QPushButton("Live Capture")
        self.live_button.setObjectName("primary")
        self.live_button.setToolTip(
            "Tangkap paket langsung dari adapter jaringan (ala Wireshark). "
            "Butuh Npcap + hak Administrator."
        )
        self.live_button.clicked.connect(self.toggle_live_panel)
        top.addWidget(self.live_button)
        self.file_label = QLabel("Belum ada file")
        self.file_label.setStyleSheet("color:#94a3b8;")
        top.addWidget(self.file_label, 1)
        self.export_pcap_button = QPushButton("Export PCAP")
        self.export_pcap_button.clicked.connect(self.export_pcap)
        self.export_csv_button = QPushButton("Export CSV")
        self.export_csv_button.clicked.connect(self.export_csv)
        self.export_json_button = QPushButton("Export JSON")
        self.export_json_button.clicked.connect(self.export_json)
        for button in (
            self.export_pcap_button, self.export_csv_button, self.export_json_button
        ):
            button.setEnabled(False)
            top.addWidget(button)
        root.addLayout(top)
        self._build_live_panel()
        root.addWidget(self.live_panel)

        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel("Filter"))
        self.filter_edit = QLineEdit()
        self.filter_edit.setPlaceholderText(
            "tcp and port == 80   |   http   |   dns   |   ip == 1.2.3.4   |   "
            'contains == "password"'
        )
        self.filter_edit.returnPressed.connect(self.apply_filter)
        filter_row.addWidget(self.filter_edit, 1)
        apply_button = QPushButton("Terapkan")
        apply_button.clicked.connect(self.apply_filter)
        filter_row.addWidget(apply_button)
        reset_button = QPushButton("Reset")
        reset_button.clicked.connect(self.reset_filter)
        filter_row.addWidget(reset_button)
        follow_button = QPushButton("Follow TCP Stream")
        follow_button.clicked.connect(self.follow_stream)
        filter_row.addWidget(follow_button)
        root.addLayout(filter_row)

        self.summary = QLabel("Buka file .pcap / .pcapng untuk mulai menganalisis.")
        self.summary.setWordWrap(True)
        self.summary.setStyleSheet("color:#94a3b8; padding:4px;")
        root.addWidget(self.summary)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        root.addWidget(self.progress)

        self.inner_tabs = QTabWidget()
        root.addWidget(self.inner_tabs, 1)

        # Packets + detail
        packet_page = QWidget()
        packet_layout = QVBoxLayout(packet_page)
        packet_layout.setContentsMargins(0, 0, 0, 0)
        splitter = QSplitter(Qt.Orientation.Vertical)
        self.packet_table = _make_table(
            ["No", "Waktu", "Source", "Destination", "Proto", "Len", "Info"]
        )
        self.packet_table.itemSelectionChanged.connect(self._show_packet_detail)
        splitter.addWidget(self.packet_table)
        self.packet_detail = QPlainTextEdit()
        self.packet_detail.setReadOnly(True)
        _mono(self.packet_detail)
        self.packet_detail.setPlaceholderText(
            "Pilih paket untuk melihat detail dan hexdump payload."
        )
        splitter.addWidget(self.packet_detail)
        splitter.setSizes([520, 220])
        packet_layout.addWidget(splitter)
        self.inner_tabs.addTab(packet_page, "Paket")

        # Findings
        self.findings_table = _make_table(["Level", "Temuan", "Detail"])
        self.inner_tabs.addTab(self.findings_table, "Temuan")

        # Conversations
        self.conversations_table = _make_table(
            ["Source", "Sport", "Destination", "Dport", "Proto",
             "Paket", "Bytes", "Durasi"]
        )
        self.inner_tabs.addTab(self.conversations_table, "Conversations")

        # Protocol hierarchy
        self.protocol_table = _make_table(["Protokol", "Paket", "Bytes", "% Paket"])
        self.inner_tabs.addTab(self.protocol_table, "Protokol")

        # DNS
        self.dns_table = _make_table(["Waktu", "Source", "Query", "Type", "Response"])
        self.inner_tabs.addTab(self.dns_table, "DNS")

        # TLS SNI
        self.tls_table = _make_table(["Waktu", "Source", "Destination", "SNI"])
        self.inner_tabs.addTab(self.tls_table, "TLS SNI")

        # HTTP
        self.http_table = _make_table(
            ["Waktu", "Source", "Destination", "Request", "Host", "User-Agent"]
        )
        self.inner_tabs.addTab(self.http_table, "HTTP")

        # Credentials
        self.credentials_table = _make_table(
            ["Waktu", "Tipe", "Source", "Destination", "Value"]
        )
        self.inner_tabs.addTab(self.credentials_table, "Kredensial")

    # ------------------------------------------------------------------ live
    def _build_live_panel(self) -> None:
        self.live_panel = QWidget()
        self.live_panel.setVisible(False)
        layout = QVBoxLayout(self.live_panel)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        info_row = QHBoxLayout()
        self.npcap_label = QLabel("Memeriksa Npcap...")
        self.npcap_label.setStyleSheet("color:#94a3b8;")
        info_row.addWidget(self.npcap_label, 1)
        self.install_npcap_button = QPushButton("Install Npcap")
        self.install_npcap_button.setToolTip(
            "Buka halaman download Npcap (driver capture untuk Windows)."
        )
        self.install_npcap_button.clicked.connect(
            lambda: QDesktopServices.openUrl(QUrl("https://npcap.com/#download"))
        )
        info_row.addWidget(self.install_npcap_button)
        self.recheck_button = QPushButton("Cek Ulang")
        self.recheck_button.clicked.connect(self.refresh_interfaces)
        info_row.addWidget(self.recheck_button)
        self.admin_button = QPushButton("Jalankan sebagai Admin")
        self.admin_button.clicked.connect(self._elevate)
        info_row.addWidget(self.admin_button)
        layout.addLayout(info_row)

        interface_row = QHBoxLayout()
        interface_row.addWidget(QLabel("Adapter"))
        self.interface_combo = QComboBox()
        self.interface_combo.setMinimumWidth(360)
        self.interface_combo.setToolTip(
            "Pilih kartu jaringan yang mau ditangkap (Wi-Fi, Ethernet, loopback)."
        )
        interface_row.addWidget(self.interface_combo, 1)
        self.refresh_iface_button = QPushButton("Refresh")
        self.refresh_iface_button.clicked.connect(self.refresh_interfaces)
        interface_row.addWidget(self.refresh_iface_button)
        interface_row.addWidget(QLabel("Filter BPF"))
        self.live_filter = QLineEdit()
        self.live_filter.setPlaceholderText("contoh: tcp port 443 / udp / host 192.168.1.10")
        self.live_filter.setMinimumWidth(240)
        interface_row.addWidget(self.live_filter, 1)
        self.promisc_check = QCheckBox("Promiscuous")
        self.promisc_check.setChecked(True)
        self.promisc_check.setToolTip(
            "Tangkap semua paket di adapter, bukan hanya yang ditujukan ke PC ini."
        )
        interface_row.addWidget(self.promisc_check)
        layout.addLayout(interface_row)

        action_row = QHBoxLayout()
        self.live_start_button = QPushButton("Mulai Tangkap")
        self.live_start_button.setObjectName("primary")
        self.live_start_button.clicked.connect(self.start_live)
        action_row.addWidget(self.live_start_button)
        self.live_stop_button = QPushButton("Stop")
        self.live_stop_button.setEnabled(False)
        self.live_stop_button.clicked.connect(self.stop_live)
        action_row.addWidget(self.live_stop_button)
        self.live_save_button = QPushButton("Simpan PCAP")
        self.live_save_button.setEnabled(False)
        self.live_save_button.clicked.connect(self.save_live_pcap)
        action_row.addWidget(self.live_save_button)
        self.live_status = QLabel("Pilih adapter lalu klik Mulai Tangkap.")
        self.live_status.setStyleSheet("color:#94a3b8;")
        action_row.addWidget(self.live_status, 1)
        layout.addLayout(action_row)

        note = QLabel(
            "Live capture butuh Npcap (npcap.com) dan biasanya hak Administrator. "
            "Setelah Stop, hasil otomatis dianalisis seperti file PCAP."
        )
        note.setWordWrap(True)
        note.setStyleSheet("color:#64748b; font-size:11px;")
        layout.addWidget(note)

        self._update_admin_button()

    def _update_admin_button(self) -> None:
        if live_capture.is_admin():
            self.admin_button.setText("Administrator: aktif")
            self.admin_button.setEnabled(False)
        else:
            self.admin_button.setText("Jalankan sebagai Admin")
            self.admin_button.setEnabled(True)

    def toggle_live_panel(self) -> None:
        show = self.live_panel.isHidden()
        self.live_panel.setVisible(show)
        if show:
            self.refresh_interfaces()

    def refresh_interfaces(self) -> None:
        ok, message = live_capture.npcap_available()
        self._update_admin_button()
        if not ok:
            self.npcap_label.setText(
                "Npcap belum terpasang - live capture belum bisa dipakai."
            )
            self.npcap_label.setStyleSheet("color:#f87171;")
            self.install_npcap_button.setVisible(True)
            self.interface_combo.clear()
            self.live_start_button.setEnabled(False)
            self.live_status.setText(
                message.splitlines()[0] if message else "Npcap tidak ditemukan."
            )
            return

        self.npcap_label.setText("Npcap siap.")
        self.npcap_label.setStyleSheet("color:#4ade80;")
        self.install_npcap_button.setVisible(False)
        try:
            interfaces = live_capture.list_interfaces()
        except Exception as exc:  # noqa: BLE001
            self.npcap_label.setText("Npcap ada, tapi adapter gagal dibaca.")
            self.npcap_label.setStyleSheet("color:#f87171;")
            self.live_status.setText(str(exc))
            self.live_start_button.setEnabled(False)
            return

        self.interface_combo.clear()
        for index, iface in enumerate(interfaces):
            self.interface_combo.addItem(iface.label, iface.name)
            self.interface_combo.setItemData(
                index, iface.name, Qt.ItemDataRole.ToolTipRole
            )
        self._live_interfaces_loaded = True
        if interfaces:
            self.interface_combo.setCurrentIndex(
                live_capture.default_interface(interfaces)
            )
            self.live_start_button.setEnabled(self.live is None)
            self.live_status.setText(
                f"{len(interfaces)} adapter ditemukan. Pilih adapter, atur "
                "filter bila perlu, lalu klik Mulai Tangkap."
            )
        else:
            self.live_start_button.setEnabled(False)
            self.live_status.setText("Tidak ada adapter yang bisa ditangkap.")

    def _reset_live_view(self) -> None:
        self.analysis = None
        self.filtered = []
        self.display_packets = []
        self.live_packets = []
        self._live_dropped = 0
        self._live_if_dropped = 0
        self._live_error = ""
        self.packet_table.setRowCount(0)
        for table in (
            self.findings_table, self.conversations_table, self.protocol_table,
            self.dns_table, self.tls_table, self.http_table,
            self.credentials_table,
        ):
            table.setRowCount(0)
        self.packet_detail.clear()
        self.filter_edit.clear()

    def start_live(self) -> None:
        if self.live is not None:
            return
        if pcap_analyzer.dpkt is None:
            QMessageBox.critical(
                self, "Live Capture", "dpkt belum terinstall.\n\npip install dpkt"
            )
            return
        interface = self.interface_combo.currentData()
        if not interface:
            QMessageBox.warning(
                self, "Live Capture",
                "Pilih adapter jaringan dulu. Klik Refresh jika daftar kosong.",
            )
            return
        ok, message = live_capture.npcap_available()
        if not ok:
            QMessageBox.critical(
                self, "Npcap belum terpasang",
                message
                + "\n\nDownload: https://npcap.com/#download\n"
                "Setelah install, klik Cek Ulang.",
            )
            return

        if not live_capture.is_admin():
            self.live_status.setText(
                "Mode non-admin: capture bisa dibatasi Npcap. Jika gagal, "
                "gunakan tombol 'Jalankan sebagai Admin'."
            )

        filter_text = self.live_filter.text().strip()
        self._reset_live_view()
        self.live = live_capture.LiveCapture(
            interface,
            filter_text=filter_text,
            promisc=self.promisc_check.isChecked(),
            on_batch=self.live_bridge.batch.emit,
        )
        try:
            self.live_path = self.live.start()
        except Exception as exc:  # noqa: BLE001
            self.live = None
            QMessageBox.critical(self, "Live Capture gagal", str(exc))
            return

        self.live_start_button.setEnabled(False)
        self.live_stop_button.setEnabled(True)
        self.live_save_button.setEnabled(False)
        self.open_button.setEnabled(False)
        for button in (
            self.export_pcap_button, self.export_csv_button,
            self.export_json_button,
        ):
            button.setEnabled(False)
        self.live_button.setText("● Merekam...")
        self.live_button.setStyleSheet("color:#f87171; font-weight:700;")
        self.file_label.setText(f"Live: {self.interface_combo.currentText()}")
        self.summary.setText(
            "Merekam paket langsung... Filter BPF: "
            f"{filter_text or '(semua)'}. Klik Stop untuk menganalisis."
        )
        self.live_status.setText("Merekam 0 paket...")
        self.inner_tabs.setCurrentIndex(0)

    def _set_packet_row(
        self, row: int, packet: pcap_analyzer.PacketInfo
    ) -> None:
        values = (
            packet.index, _fmt_time(packet.timestamp), packet.src,
            packet.dst, packet.proto, packet.length, packet.info,
        )
        for column, value in enumerate(values):
            item = QTableWidgetItem(str(value))
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            self.packet_table.setItem(row, column, item)

    def _on_live_batch(self, batch: object) -> None:
        if self.live is None:
            return
        if not isinstance(batch, list) or not batch:
            return
        linktype = self.live.linktype
        start_index = len(self.live_packets) + 1
        added = 0
        for offset, item in enumerate(batch):
            if len(self.live_packets) >= self.MAX_DISPLAY:
                break
            try:
                timestamp, raw = item
                packet = pcap_analyzer.packet_from_frame(
                    start_index + offset, timestamp, raw, linktype
                )
            except Exception:  # noqa: BLE001
                continue
            self.live_packets.append(packet)
            added += 1
        self.display_packets = self.live_packets
        if added:
            scrollbar = self.packet_table.verticalScrollBar()
            at_bottom = scrollbar.value() >= scrollbar.maximum() - 4
            first_row = self.packet_table.rowCount()
            self.packet_table.setRowCount(first_row + added)
            for row, packet in enumerate(
                self.live_packets[first_row:first_row + added], start=first_row
            ):
                self._set_packet_row(row, packet)
            if at_bottom:
                self.packet_table.scrollToBottom()

        capture = self.live
        count = getattr(capture, "packets", len(self.live_packets))
        size = getattr(capture, "total_bytes", 0)
        dropped = getattr(capture, "dropped", self._live_dropped)
        text = f"Merekam {count:,} paket ({_fmt_bytes(size)})"
        if dropped:
            text += f" - drop {dropped:,}"
        if len(self.live_packets) >= self.MAX_DISPLAY:
            text += f" - tampilan dibatasi {self.MAX_DISPLAY:,} paket"
        self.live_status.setText(text)
        self.summary.setText(
            f"Live capture: {text}. Klik Stop untuk analisis lengkap."
        )

    def stop_live(self) -> None:
        if self.live is None:
            return
        self.live_stop_button.setEnabled(False)
        self.live_status.setText("Menghentikan capture...")
        QApplication.processEvents()
        capture = self.live
        path = capture.stop()
        self._live_error = capture.error
        self._live_dropped = capture.dropped
        self._live_if_dropped = capture.if_dropped
        self.live = None
        self.live_button.setText("Live Capture")
        self.live_button.setStyleSheet("")
        self.live_start_button.setEnabled(True)
        self.open_button.setEnabled(True)

        if capture.error:
            QMessageBox.warning(self, "Live Capture", capture.error)

        if not path or not os.path.exists(path) or os.path.getsize(path) <= 24:
            self.summary.setText(
                "Live capture selesai tanpa paket. Coba adapter lain, matikan "
                "filter, atau jalankan sebagai Administrator."
            )
            self.live_status.setText("Selesai - 0 paket.")
            return

        self.live_save_button.setEnabled(True)
        self.file_label.setText(f"Live capture: {path}")
        dropped = capture.dropped + capture.if_dropped
        drop_text = f", drop {dropped:,}" if dropped else ""
        self.summary.setText(
            f"Live selesai: {capture.packets:,} paket{drop_text}. "
            "Menganalisis..."
        )
        self.live_status.setText(
            f"Selesai: {capture.packets:,} paket{drop_text}. Menganalisis..."
        )
        self.progress.setVisible(True)
        self.worker = PcapLoadWorker(path, self)
        self.worker.progress.connect(self._on_progress)
        self.worker.finished.connect(self._on_loaded)
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def save_live_pcap(self) -> None:
        if not self.live_path or not os.path.exists(self.live_path):
            QMessageBox.information(
                self, "Simpan PCAP", "Belum ada hasil live capture."
            )
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Simpan hasil live capture", "capture.pcap",
            "PCAP (*.pcap)",
        )
        if not path:
            return
        try:
            shutil.copyfile(self.live_path, path)
            QMessageBox.information(
                self, "Simpan PCAP", f"Tersimpan: {path}"
            )
        except OSError as exc:
            QMessageBox.critical(self, "Simpan PCAP", str(exc))

    def _elevate(self) -> None:
        if live_capture.is_admin():
            return
        if self.live is not None:
            QMessageBox.information(
                self, "Live Capture", "Stop capture dulu sebelum restart."
            )
            return
        answer = QMessageBox.question(
            self, "Jalankan sebagai Admin",
            "CyberHunt akan ditutup dan dibuka ulang dengan hak Administrator.\n"
            "Scan yang sedang berjalan akan berhenti. Lanjutkan?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        if live_capture.relaunch_as_admin():
            QApplication.quit()
        else:
            QMessageBox.warning(
                self, "Gagal",
                "Tidak bisa meminta hak Administrator. Tutup CyberHunt, klik "
                "kanan CyberHunt_v5.exe, lalu pilih 'Run as administrator'.",
            )

    # ------------------------------------------------------------------ load
    def open_pcap(self) -> None:
        if pcap_analyzer.dpkt is None:
            QMessageBox.critical(
                self, "PCAP Analyzer",
                "dpkt belum terinstall.\n\nJalankan: pip install dpkt",
            )
            return
        path, _ = QFileDialog.getOpenFileName(
            self, "Buka file PCAP", "",
            "Capture (*.pcap *.pcapng *.cap);;Semua file (*)",
        )
        if not path:
            return
        self.file_label.setText(path)
        self.summary.setText("Membaca file...")
        self.progress.setVisible(True)
        self.open_button.setEnabled(False)
        self.worker = PcapLoadWorker(path, self)
        self.worker.progress.connect(self._on_progress)
        self.worker.finished.connect(self._on_loaded)
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def _on_progress(self, index: int, _total: int) -> None:
        self.summary.setText(f"Membaca paket ke-{index:,}...")

    def _on_loaded(self, analysis: pcap_analyzer.PcapAnalysis) -> None:
        self.analysis = analysis
        self.filtered = list(analysis.packets)
        self.progress.setVisible(False)
        self.open_button.setEnabled(True)
        for button in (
            self.export_pcap_button, self.export_csv_button, self.export_json_button
        ):
            button.setEnabled(True)
        summary = pcap_analyzer.summarize(analysis)
        is_live_result = bool(
            self.live_path
            and os.path.abspath(analysis.path) == os.path.abspath(self.live_path)
        )
        if is_live_result:
            summary = summary.replace(
                f"File: {analysis.path}", "Live capture (hasil langsung)"
            )
            self.live_status.setText(
                f"Selesai: {analysis.packet_count:,} paket - hasil dianalisis."
            )
        self.summary.setText(summary)
        if analysis.packet_count > self.MAX_DISPLAY:
            self.summary.setText(
                self.summary.text()
                + f"\nMenampilkan {self.MAX_DISPLAY:,} dari "
                f"{analysis.packet_count:,} paket."
            )
        self._populate_all()
        self.inner_tabs.setCurrentIndex(0)

    def _on_failed(self, message: str) -> None:
        self.progress.setVisible(False)
        self.open_button.setEnabled(True)
        self.summary.setText("Gagal membaca PCAP.")
        QMessageBox.critical(self, "PCAP Analyzer", message)

    # ------------------------------------------------------------------ populate
    def _populate_all(self) -> None:
        if self.analysis is None:
            return
        analysis = self.analysis
        self._populate_packets(self.filtered)

        finding_rows = [
            [finding.level, finding.title, finding.detail]
            for finding in analysis.findings
        ]
        _fill_table(self.findings_table, finding_rows, 0, FINDING_COLORS)
        _resize_columns(self.findings_table)

        conversation_rows = [
            [
                conv.src, conv.sport, conv.dst, conv.dport, conv.proto,
                conv.packets, _fmt_bytes(conv.bytes), f"{conv.duration:.3f}s",
            ]
            for conv in analysis.conversations
        ]
        _fill_table(self.conversations_table, conversation_rows)
        _resize_columns(self.conversations_table)

        total_packets = max(1, analysis.packet_count)
        protocol_rows = [
            [
                name, data["packets"], _fmt_bytes(data["bytes"]),
                f"{data['packets'] / total_packets * 100:.1f}%",
            ]
            for name, data in sorted(
                analysis.protocol_hierarchy.items(),
                key=lambda item: item[1]["packets"],
                reverse=True,
            )
        ]
        _fill_table(self.protocol_table, protocol_rows)
        _resize_columns(self.protocol_table)

        dns_rows = [
            [
                _fmt_time(item["timestamp"]), item["src"], item["query"],
                item["type"], "Ya" if item["response"] else "Tidak",
            ]
            for item in analysis.dns_queries
        ]
        _fill_table(self.dns_table, dns_rows)
        _resize_columns(self.dns_table)

        tls_rows = [
            [_fmt_time(item["timestamp"]), item["src"], item["dst"], item["sni"]]
            for item in analysis.tls_sni
        ]
        _fill_table(self.tls_table, tls_rows)
        _resize_columns(self.tls_table)

        http_rows = [
            [
                _fmt_time(item["timestamp"]), item["src"], item["dst"],
                _short(item["request"], 120), item["host"],
                _short(item["user_agent"], 80),
            ]
            for item in analysis.http_requests
        ]
        _fill_table(self.http_table, http_rows)
        _resize_columns(self.http_table)

        credential_rows = [
            [
                _fmt_time(item["timestamp"]), item["type"], item["src"],
                item["dst"], _short(item["value"], 200),
            ]
            for item in analysis.credentials
        ]
        _fill_table(self.credentials_table, credential_rows)
        _resize_columns(self.credentials_table)

    def _populate_packets(self, packets: list[pcap_analyzer.PacketInfo]) -> None:
        self.display_packets = packets[: self.MAX_DISPLAY]
        rows = [
            [
                packet.index, _fmt_time(packet.timestamp), packet.src,
                packet.dst, packet.proto, packet.length, packet.info,
            ]
            for packet in self.display_packets
        ]
        _fill_table(self.packet_table, rows)
        header = self.packet_table.horizontalHeader()
        for index in range(6):
            header.setSectionResizeMode(index, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.packet_detail.clear()

    def _show_packet_detail(self) -> None:
        row = self.packet_table.currentRow()
        if 0 <= row < len(self.display_packets):
            packet = self.display_packets[row]
            self.packet_detail.setPlainText(packet.detail or packet.info)

    # ------------------------------------------------------------------ filter
    def apply_filter(self) -> None:
        if self.analysis is None:
            return
        expression = self.filter_edit.text().strip()
        try:
            self.filtered = pcap_analyzer.filter_packets(
                self.analysis.packets, expression
            )
        except Exception as exc:  # noqa: BLE001
            QMessageBox.warning(self, "Filter", f"Filter tidak valid: {exc}")
            return
        self._populate_packets(self.filtered)
        self.summary.setText(
            pcap_analyzer.summarize(self.analysis)
            + f"\nFilter: {expression or '(semua)'} -> "
            f"{len(self.filtered):,} paket"
        )
        if len(self.filtered) > self.MAX_DISPLAY:
            self.summary.setText(
                self.summary.text()
                + f"\nMenampilkan {self.MAX_DISPLAY:,} dari "
                f"{len(self.filtered):,} paket."
            )

    def reset_filter(self) -> None:
        self.filter_edit.clear()
        if self.analysis is not None:
            self.filtered = list(self.analysis.packets)
            self._populate_packets(self.filtered)

    # ------------------------------------------------------------------ actions
    def follow_stream(self) -> None:
        if self.analysis is None:
            QMessageBox.information(self, "Follow Stream", "Buka PCAP dulu.")
            return
        row = self.packet_table.currentRow()
        if not (0 <= row < len(self.display_packets)):
            QMessageBox.information(
                self, "Follow Stream", "Pilih satu paket TCP dulu."
            )
            return
        packet = self.display_packets[row]
        if packet.proto != "TCP":
            QMessageBox.information(
                self, "Follow Stream", "Follow stream hanya untuk paket TCP."
            )
            return
        stream = pcap_analyzer.follow_tcp_stream(
            self.analysis.packets,
            packet.src, packet.sport, packet.dst, packet.dport,
        )
        title = (
            f"TCP Stream {packet.src}:{packet.sport} <-> "
            f"{packet.dst}:{packet.dport}"
        )
        StreamDialog(stream, title, self).exec()

    def export_pcap(self) -> None:
        if not self.filtered:
            QMessageBox.information(self, "Export PCAP", "Tidak ada paket.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Simpan PCAP", "filtered.pcap", "PCAP (*.pcap)"
        )
        if not path:
            return
        try:
            pcap_analyzer.export_filtered_pcap(path, self.filtered)
            QMessageBox.information(
                self, "Export PCAP", f"Tersimpan: {path}\n{len(self.filtered):,} paket"
            )
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Export PCAP", str(exc))

    def export_csv(self) -> None:
        if not self.filtered:
            QMessageBox.information(self, "Export CSV", "Tidak ada paket.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Simpan CSV", "packets.csv", "CSV (*.csv)"
        )
        if not path:
            return
        try:
            pcap_analyzer.export_csv(path, self.filtered)
            QMessageBox.information(self, "Export CSV", f"Tersimpan: {path}")
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Export CSV", str(exc))

    def export_json(self) -> None:
        if self.analysis is None:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Simpan JSON", "pcap_analysis.json", "JSON (*.json)"
        )
        if not path:
            return
        try:
            pcap_analyzer.export_json(path, self.analysis)
            QMessageBox.information(self, "Export JSON", f"Tersimpan: {path}")
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Export JSON", str(exc))

    def shutdown(self) -> None:
        if self.live is not None:
            try:
                self.live.stop(timeout=3.0)
            except Exception:  # noqa: BLE001
                pass
            self.live = None
        if self.worker and self.worker.isRunning():
            self.worker.terminate()
            self.worker.wait(1000)
        if self.live_path:
            try:
                os.unlink(self.live_path)
            except OSError:
                pass
            self.live_path = None


# ---------------------------------------------------------------------------
# HTTP Repeater tab
# ---------------------------------------------------------------------------

class RepeaterTab(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.worker: HttpSendWorker | None = None
        self.history: list[http_tools.HttpResult] = []
        self.history_requests: list[dict] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(8)

        row = QHBoxLayout()
        self.method_combo = QComboBox()
        self.method_combo.setEditable(True)
        self.method_combo.addItems(
            ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]
        )
        self.method_combo.setMinimumWidth(100)
        row.addWidget(self.method_combo)
        self.url_edit = QLineEdit("http://127.0.0.1:8765/")
        self.url_edit.setPlaceholderText("https://target/path?query=1")
        row.addWidget(self.url_edit, 1)
        self.timeout_spin = QDoubleSpinBox()
        self.timeout_spin.setRange(1.0, 120.0)
        self.timeout_spin.setValue(15.0)
        self.timeout_spin.setSuffix(" s")
        row.addWidget(self.timeout_spin)
        self.verify_check = QCheckBox("Verifikasi TLS")
        row.addWidget(self.verify_check)
        self.redirect_check = QCheckBox("Ikuti redirect")
        row.addWidget(self.redirect_check)
        self.send_button = QPushButton("Kirim")
        self.send_button.setObjectName("primary")
        self.send_button.clicked.connect(self.send)
        row.addWidget(self.send_button)
        root.addLayout(row)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        request_widget = QWidget()
        request_layout = QVBoxLayout(request_widget)
        request_layout.setContentsMargins(0, 0, 0, 0)
        request_layout.addWidget(QLabel("Request Headers"))
        self.headers_edit = QPlainTextEdit()
        self.headers_edit.setPlaceholderText("Header: value\nCookie: session=...")
        _mono(self.headers_edit)
        self.headers_edit.setPlainText(
            "User-Agent: CyberHunt/5.0\nAccept: */*\n"
        )
        request_layout.addWidget(self.headers_edit)
        request_layout.addWidget(QLabel("Request Body"))
        self.body_edit = QPlainTextEdit()
        self.body_edit.setPlaceholderText(
            "Body mentah (JSON, form-urlencoded, XML, dll)."
        )
        _mono(self.body_edit)
        request_layout.addWidget(self.body_edit)
        splitter.addWidget(request_widget)

        response_widget = QWidget()
        response_layout = QVBoxLayout(response_widget)
        response_layout.setContentsMargins(0, 0, 0, 0)
        response_layout.addWidget(QLabel("Response"))
        self.response_edit = QPlainTextEdit()
        self.response_edit.setReadOnly(True)
        _mono(self.response_edit)
        self.response_edit.setPlaceholderText("Response akan muncul di sini.")
        response_layout.addWidget(self.response_edit)
        splitter.addWidget(response_widget)
        splitter.setSizes([520, 520])
        root.addWidget(splitter, 1)

        history_row = QHBoxLayout()
        history_row.addWidget(QLabel("History"))
        history_row.addStretch(1)
        clear_button = QPushButton("Hapus History")
        clear_button.clicked.connect(self.clear_history)
        history_row.addWidget(clear_button)
        root.addLayout(history_row)
        self.history_table = _make_table(
            ["Waktu", "Method", "URL", "Status", "Durasi", "Error"]
        )
        self.history_table.cellDoubleClicked.connect(self.load_history)
        self.history_table.setMaximumHeight(170)
        root.addWidget(self.history_table)

    # ------------------------------------------------------------------ send
    def send(self) -> None:
        if self.worker and self.worker.isRunning():
            return
        method = self.method_combo.currentText().strip().upper() or "GET"
        url = self.url_edit.text().strip()
        if not url:
            QMessageBox.information(self, "Repeater", "URL masih kosong.")
            return
        self.send_button.setEnabled(False)
        self.send_button.setText("Mengirim...")
        self.response_edit.setPlainText("Mengirim request...")
        self.worker = HttpSendWorker(
            method,
            url,
            self.headers_edit.toPlainText(),
            self.body_edit.toPlainText(),
            self.timeout_spin.value(),
            self.verify_check.isChecked(),
            self.redirect_check.isChecked(),
            self,
        )
        self.worker.finished.connect(self._on_sent)
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def _snapshot(self) -> dict:
        return {
            "method": self.method_combo.currentText().strip().upper(),
            "url": self.url_edit.text().strip(),
            "headers": self.headers_edit.toPlainText(),
            "body": self.body_edit.toPlainText(),
        }

    def _on_sent(self, result: http_tools.HttpResult) -> None:
        self.send_button.setEnabled(True)
        self.send_button.setText("Kirim")
        self.response_edit.setPlainText(http_tools.format_http_result(result))
        self.history.append(result)
        self.history_requests.append(self._snapshot())
        row = self.history_table.rowCount()
        self.history_table.insertRow(row)
        values = [
            _fmt_time(time.time()), result.method, result.url,
            result.status or "-", f"{result.elapsed:.3f}s", result.error,
        ]
        for column, value in enumerate(values):
            self.history_table.setItem(row, column, QTableWidgetItem(str(value)))
        self.history_table.scrollToBottom()

    def _on_failed(self, message: str) -> None:
        self.send_button.setEnabled(True)
        self.send_button.setText("Kirim")
        self.response_edit.setPlainText(f"[ERROR] {message}")

    def load_history(self, row: int, _column: int) -> None:
        if not (0 <= row < len(self.history_requests)):
            return
        snapshot = self.history_requests[row]
        self.load_request(
            snapshot["method"], snapshot["url"],
            http_tools.parse_headers_text(snapshot["headers"]),
            snapshot["body"],
        )

    def clear_history(self) -> None:
        self.history.clear()
        self.history_requests.clear()
        self.history_table.setRowCount(0)

    def load_request(
        self, method: str, url: str, headers: dict, body: bytes | str,
    ) -> None:
        method = (method or "GET").upper()
        index = self.method_combo.findText(method)
        if index < 0:
            self.method_combo.addItem(method)
            index = self.method_combo.count() - 1
        self.method_combo.setCurrentIndex(index)
        self.url_edit.setText(url)
        self.headers_edit.setPlainText(
            "\n".join(f"{key}: {value}" for key, value in headers.items())
        )
        if isinstance(body, bytes):
            body = body.decode("utf-8", "replace")
        self.body_edit.setPlainText(body or "")

    def shutdown(self) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.wait(1500)


# ---------------------------------------------------------------------------
# Crawler tab
# ---------------------------------------------------------------------------

class CrawlerTab(QWidget):
    def __init__(self, window: "ToolkitWindow", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.window = window
        self.worker: CrawlWorker | None = None
        self.result: http_tools.CrawlResult | None = None
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(8)

        row = QHBoxLayout()
        self.url_edit = QLineEdit("http://127.0.0.1:8765/")
        self.url_edit.setPlaceholderText("https://target/")
        row.addWidget(self.url_edit, 1)
        row.addWidget(QLabel("Max halaman"))
        self.max_pages_spin = QSpinBox()
        self.max_pages_spin.setRange(1, 1000)
        self.max_pages_spin.setValue(30)
        row.addWidget(self.max_pages_spin)
        row.addWidget(QLabel("Kedalaman"))
        self.depth_spin = QSpinBox()
        self.depth_spin.setRange(0, 10)
        self.depth_spin.setValue(2)
        row.addWidget(self.depth_spin)
        self.same_domain_check = QCheckBox("Domain sama")
        self.same_domain_check.setChecked(True)
        row.addWidget(self.same_domain_check)
        self.robots_check = QCheckBox("Patuhi robots.txt")
        self.robots_check.setChecked(True)
        row.addWidget(self.robots_check)
        row.addWidget(QLabel("Delay"))
        self.delay_spin = QDoubleSpinBox()
        self.delay_spin.setRange(0.0, 5.0)
        self.delay_spin.setSingleStep(0.1)
        self.delay_spin.setValue(0.1)
        self.delay_spin.setSuffix(" s")
        row.addWidget(self.delay_spin)
        self.start_button = QPushButton("Mulai Crawl")
        self.start_button.setObjectName("primary")
        self.start_button.clicked.connect(self.start)
        row.addWidget(self.start_button)
        self.stop_button = QPushButton("Stop")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop)
        row.addWidget(self.stop_button)
        root.addLayout(row)

        action_row = QHBoxLayout()
        self.status_label = QLabel("Siap.")
        self.status_label.setStyleSheet("color:#94a3b8;")
        action_row.addWidget(self.status_label, 1)
        self.open_browser_button = QPushButton("Buka di Browser")
        self.open_browser_button.clicked.connect(self.open_in_browser)
        action_row.addWidget(self.open_browser_button)
        self.to_repeater_button = QPushButton("URL ke Repeater")
        self.to_repeater_button.clicked.connect(self.send_page_to_repeater)
        action_row.addWidget(self.to_repeater_button)
        self.form_to_repeater_button = QPushButton("Form ke Repeater")
        self.form_to_repeater_button.clicked.connect(self.send_form_to_repeater)
        action_row.addWidget(self.form_to_repeater_button)
        export_csv_button = QPushButton("Export CSV")
        export_csv_button.clicked.connect(self.export_csv)
        action_row.addWidget(export_csv_button)
        export_json_button = QPushButton("Export JSON")
        export_json_button.clicked.connect(self.export_json)
        action_row.addWidget(export_json_button)
        root.addLayout(action_row)

        self.progress = QProgressBar()
        self.progress.setRange(0, 0)
        self.progress.setVisible(False)
        root.addWidget(self.progress)

        self.tabs = QTabWidget()
        self.pages_table = _make_table(
            ["URL", "Status", "Title", "Content-Type", "Links", "Forms", "Error"]
        )
        self.tabs.addTab(self.pages_table, "Halaman")
        self.forms_table = _make_table(["Halaman", "Method", "Action", "Input"])
        self.tabs.addTab(self.forms_table, "Form")
        self.urls_edit = QPlainTextEdit()
        self.urls_edit.setReadOnly(True)
        _mono(self.urls_edit)
        self.tabs.addTab(self.urls_edit, "URL Ditemukan")
        self.errors_edit = QPlainTextEdit()
        self.errors_edit.setReadOnly(True)
        _mono(self.errors_edit)
        self.tabs.addTab(self.errors_edit, "Error")
        root.addWidget(self.tabs, 1)

    def start(self) -> None:
        if self.worker and self.worker.isRunning():
            return
        url = self.url_edit.text().strip()
        if not url:
            QMessageBox.information(self, "Crawler", "URL masih kosong.")
            return
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.progress.setVisible(True)
        self.status_label.setText("Mulai crawl...")
        self.worker = CrawlWorker(
            url,
            self.max_pages_spin.value(),
            self.depth_spin.value(),
            self.same_domain_check.isChecked(),
            self.robots_check.isChecked(),
            self.delay_spin.value(),
            self,
        )
        self.worker.progress.connect(self._on_progress)
        self.worker.finished.connect(self._on_finished)
        self.worker.failed.connect(self._on_failed)
        self.worker.start()

    def stop(self) -> None:
        if self.worker:
            self.worker.stop()
            self.status_label.setText("Menghentikan...")

    def _on_progress(self, index: int, total: int, url: str) -> None:
        self.status_label.setText(
            f"Crawl {index}/{total}: {_short(url, 100)}"
        )

    def _on_finished(self, result: http_tools.CrawlResult) -> None:
        self.result = result
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.progress.setVisible(False)
        self.status_label.setText(
            f"Selesai: {result.page_count} halaman, {len(result.forms)} form, "
            f"{len(result.urls)} URL, {len(result.errors)} error."
        )
        page_rows = [
            [
                page.url, page.status, page.title, page.content_type,
                len(page.links), len(page.forms), page.error,
            ]
            for page in result.pages
        ]
        _fill_table(self.pages_table, page_rows)
        _resize_columns(self.pages_table)

        form_rows = [
            [
                form.page_url, form.method, form.action,
                ", ".join(
                    f"{item['name']}({item['type']})" for item in form.inputs
                ),
            ]
            for form in result.forms
        ]
        _fill_table(self.forms_table, form_rows)
        _resize_columns(self.forms_table)

        lines = list(result.urls)
        if result.external_urls:
            lines.append("")
            lines.append("# External")
            lines.extend(result.external_urls)
        self.urls_edit.setPlainText("\n".join(lines))
        self.errors_edit.setPlainText("\n".join(result.errors))
        self.tabs.setCurrentIndex(0)

    def _on_failed(self, message: str) -> None:
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.progress.setVisible(False)
        self.status_label.setText("Gagal.")
        QMessageBox.critical(self, "Crawler", message)

    def _selected_page_url(self) -> str:
        row = self.pages_table.currentRow()
        if self.result and 0 <= row < len(self.result.pages):
            return self.result.pages[row].url
        return self.url_edit.text().strip()

    def open_in_browser(self) -> None:
        url = self._selected_page_url()
        if url:
            QDesktopServices.openUrl(QUrl(url))

    def send_page_to_repeater(self) -> None:
        url = self._selected_page_url()
        if not url:
            return
        self.window.load_in_repeater(
            "GET", url, {"User-Agent": http_tools.DEFAULT_UA}, ""
        )

    def send_form_to_repeater(self) -> None:
        row = self.forms_table.currentRow()
        if not (self.result and 0 <= row < len(self.result.forms)):
            QMessageBox.information(
                self, "Crawler", "Pilih satu form di tab Form dulu."
            )
            return
        form = self.result.forms[row]
        body = urllib.parse.urlencode(
            {item["name"]: item["value"] for item in form.inputs if item["name"]}
        )
        self.window.load_in_repeater(
            form.method,
            form.action,
            {
                "User-Agent": http_tools.DEFAULT_UA,
                "Content-Type": "application/x-www-form-urlencoded",
            },
            body,
        )

    def export_csv(self) -> None:
        if not self.result:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Simpan CSV", "crawl.csv", "CSV (*.csv)"
        )
        if not path:
            return
        with open(path, "w", encoding="utf-8-sig", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(
                ["url", "status", "title", "content_type", "links", "forms", "error"]
            )
            for page in self.result.pages:
                writer.writerow([
                    page.url, page.status, page.title, page.content_type,
                    len(page.links), len(page.forms), page.error,
                ])
        QMessageBox.information(self, "Crawler", f"Tersimpan: {path}")

    def export_json(self) -> None:
        if not self.result:
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Simpan JSON", "crawl.json", "JSON (*.json)"
        )
        if not path:
            return
        payload = {
            "start_url": self.result.start_url,
            "pages": [
                {
                    "url": page.url, "status": page.status, "title": page.title,
                    "content_type": page.content_type, "links": page.links,
                    "scripts": page.scripts, "error": page.error,
                }
                for page in self.result.pages
            ],
            "forms": [
                {
                    "page_url": form.page_url, "method": form.method,
                    "action": form.action, "inputs": form.inputs,
                }
                for form in self.result.forms
            ],
            "urls": self.result.urls,
            "external_urls": self.result.external_urls,
            "errors": self.result.errors,
        }
        Path(path).write_text(
            json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        QMessageBox.information(self, "Crawler", f"Tersimpan: {path}")

    def shutdown(self) -> None:
        if self.worker and self.worker.isRunning():
            self.worker.stop()
            self.worker.wait(2000)


# ---------------------------------------------------------------------------
# Proxy tab
# ---------------------------------------------------------------------------

class ProxyTab(QWidget):
    def __init__(self, window: "ToolkitWindow", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.window = window
        self.proxy: http_proxy.HttpCaptureProxy | None = None
        self.bridge: ProxyBridge | None = None
        self.flows: list[http_proxy.ProxyFlow] = []
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(8)

        row = QHBoxLayout()
        row.addWidget(QLabel("Listen host"))
        self.host_combo = QComboBox()
        self.host_combo.setEditable(True)
        self.host_combo.addItems(_local_addresses())
        self.host_combo.setCurrentText("127.0.0.1")
        self.host_combo.setMinimumWidth(150)
        self.host_combo.setToolTip(
            "IP komputer ini yang dipakai proxy untuk mendengarkan. "
            "BUKAN IP target. Gunakan 127.0.0.1 untuk lokal."
        )
        row.addWidget(self.host_combo)
        row.addWidget(QLabel("Port"))
        self.port_spin = QSpinBox()
        self.port_spin.setRange(1, 65535)
        self.port_spin.setValue(8080)
        row.addWidget(self.port_spin)
        self.start_button = QPushButton("Start Proxy")
        self.start_button.setObjectName("primary")
        self.start_button.clicked.connect(self.start_proxy)
        row.addWidget(self.start_button)
        self.stop_button = QPushButton("Stop")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop_proxy)
        row.addWidget(self.stop_button)
        self.status_label = QLabel("Proxy belum aktif.")
        self.status_label.setStyleSheet("color:#94a3b8;")
        row.addWidget(self.status_label, 1)
        clear_button = QPushButton("Hapus")
        clear_button.clicked.connect(self.clear_flows)
        row.addWidget(clear_button)
        self.to_repeater_button = QPushButton("Kirim ke Repeater")
        self.to_repeater_button.clicked.connect(self.send_to_repeater)
        row.addWidget(self.to_repeater_button)
        root.addLayout(row)

        note = QLabel(
            "Listen host = IP komputer ini (biasanya 127.0.0.1), BUKAN IP target. "
            "HTTP ditangkap lengkap; HTTPS hanya tunnel CONNECT (host/port terlihat, "
            "isi tidak didekripsi). Untuk MITM HTTPS penuh gunakan mitmproxy + CA cert."
        )
        note.setWordWrap(True)
        note.setStyleSheet("color:#64748b; font-size:11px;")
        root.addWidget(note)

        self.flows_table = _make_table(
            ["Waktu", "Method", "URL", "Status", "Req", "Resp", "Tunnel", "Error"]
        )
        self.flows_table.itemSelectionChanged.connect(self._show_detail)
        root.addWidget(self.flows_table, 1)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        _mono(self.detail)
        self.detail.setPlaceholderText(
            "Pilih flow untuk melihat request/response lengkap."
        )
        root.addWidget(self.detail, 1)

    def start_proxy(self) -> None:
        if self.proxy is not None:
            return
        host = self.host_combo.currentText().strip() or "127.0.0.1"
        port = self.port_spin.value()

        allowed = set(_local_addresses())
        allowed.update({
            "localhost", socket.gethostname().lower(), "0.0.0.0", "::", "::1",
        })
        if host.lower() not in allowed:
            QMessageBox.warning(
                self, "Listen host salah",
                f"'{host}' bukan alamat komputer ini.\n\n"
                "Listen host adalah IP komputer tempat CyberHunt berjalan "
                "(biasanya 127.0.0.1), BUKAN IP target yang mau dipantau.\n\n"
                "Contoh benar: 127.0.0.1\n"
                "Contoh salah: IP Cloudflare/server target.",
            )
            return

        self.bridge = ProxyBridge()
        self.bridge.flow.connect(self._on_flow)
        self.proxy = http_proxy.HttpCaptureProxy(
            host, port, on_flow=self.bridge.flow.emit
        )
        try:
            address = self.proxy.start()
        except OSError as exc:
            self.proxy = None
            winerror = getattr(exc, "winerror", None)
            hint = ""
            if winerror == 10049 or "10049" in str(exc):
                hint = (
                    "\n\nAlamat listen tidak valid untuk komputer ini. "
                    "Gunakan 127.0.0.1, bukan IP target."
                )
            elif winerror == 10048 or "10048" in str(exc):
                hint = (
                    "\n\nPort sudah dipakai. Coba port lain "
                    "(mis. 8081/8082) atau tutup aplikasi yang memakai port itu."
                )
            QMessageBox.critical(
                self, "Proxy gagal start",
                f"Gagal start di {host}:{port}\n{exc}{hint}",
            )
            return
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        actual_port = address.rsplit(":", 1)[-1]
        display_host = "127.0.0.1" if host in ("0.0.0.0", "::") else host
        display = f"{display_host}:{actual_port}"
        extra = (
            " (terbuka ke jaringan lokal)" if host == "0.0.0.0" else ""
        )
        self.status_label.setText(
            f"Proxy aktif di http://{display}{extra} - set proxy browser/HP ke "
            f"{display}."
        )

    def stop_proxy(self) -> None:
        if self.proxy is not None:
            self.proxy.stop()
            self.proxy = None
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.status_label.setText("Proxy berhenti.")

    def _on_flow(self, flow: http_proxy.ProxyFlow) -> None:
        if len(self.flows) >= 5000:
            return
        self.flows.append(flow)
        row = self.flows_table.rowCount()
        self.flows_table.insertRow(row)
        values = [
            _fmt_time(flow.timestamp), flow.method, flow.url,
            flow.status or "-", _fmt_bytes(flow.bytes_up),
            _fmt_bytes(flow.bytes_down), "Ya" if flow.tunnel else "Tidak",
            flow.error,
        ]
        for column, value in enumerate(values):
            self.flows_table.setItem(row, column, QTableWidgetItem(str(value)))
        self.flows_table.scrollToBottom()

    def _show_detail(self) -> None:
        row = self.flows_table.currentRow()
        if not (0 <= row < len(self.flows)):
            return
        flow = self.flows[row]
        lines = [
            f"{_fmt_time(flow.timestamp)}  {flow.method} {flow.url}",
            f"Client: {flow.client}  Host: {flow.host}:{flow.port}  "
            f"Status: {flow.status}  Durasi: {flow.duration:.3f}s",
        ]
        if flow.tunnel:
            lines.append("")
            lines.append(
                "HTTPS tunnel: isi request/response tidak didekripsi. "
                "Hanya metadata koneksi yang tersedia."
            )
        else:
            lines.append("")
            lines.append("--- REQUEST HEADERS ---")
            lines.extend(f"{k}: {v}" for k, v in flow.request_headers.items())
            if flow.request_body:
                lines.append("")
                lines.append("--- REQUEST BODY ---")
                lines.append(flow.request_body.decode("utf-8", "replace"))
            lines.append("")
            lines.append("--- RESPONSE HEADERS ---")
            lines.extend(f"{k}: {v}" for k, v in flow.response_headers.items())
            if flow.response_body:
                lines.append("")
                lines.append("--- RESPONSE BODY ---")
                lines.append(flow.response_body.decode("utf-8", "replace"))
        if flow.error:
            lines.append("")
            lines.append(f"ERROR: {flow.error}")
        self.detail.setPlainText("\n".join(lines))

    def send_to_repeater(self) -> None:
        row = self.flows_table.currentRow()
        if not (0 <= row < len(self.flows)):
            QMessageBox.information(self, "Proxy", "Pilih satu flow dulu.")
            return
        flow = self.flows[row]
        if flow.tunnel:
            QMessageBox.information(
                self, "Proxy",
                "Flow HTTPS hanya tunnel; isi request tidak tersedia untuk Repeater.",
            )
            return
        self.window.load_in_repeater(
            flow.method, flow.url, flow.request_headers, flow.request_body
        )

    def clear_flows(self) -> None:
        self.flows.clear()
        self.flows_table.setRowCount(0)
        self.detail.clear()

    def shutdown(self) -> None:
        self.stop_proxy()


# ---------------------------------------------------------------------------
# Decoder / Encoder tab
# ---------------------------------------------------------------------------

class DecoderTab(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(8)
        row = QHBoxLayout()
        row.addWidget(QLabel("Mode"))
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(http_tools.TRANSFORM_MODES)
        row.addWidget(self.mode_combo)
        process_button = QPushButton("Proses")
        process_button.setObjectName("primary")
        process_button.clicked.connect(self.process)
        row.addWidget(process_button)
        swap_button = QPushButton("Output -> Input")
        swap_button.clicked.connect(self.swap)
        row.addWidget(swap_button)
        copy_button = QPushButton("Copy Output")
        copy_button.clicked.connect(self.copy_output)
        row.addWidget(copy_button)
        clear_button = QPushButton("Clear")
        clear_button.clicked.connect(self.clear)
        row.addWidget(clear_button)
        row.addStretch(1)
        root.addLayout(row)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.addWidget(QLabel("Input"))
        self.input_edit = QPlainTextEdit()
        self.input_edit.setPlaceholderText(
            "Tempel teks/encode di sini. Contoh: aGVsbG8= atau JWT."
        )
        _mono(self.input_edit)
        left_layout.addWidget(self.input_edit)
        splitter.addWidget(left)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.addWidget(QLabel("Output"))
        self.output_edit = QPlainTextEdit()
        self.output_edit.setReadOnly(True)
        _mono(self.output_edit)
        right_layout.addWidget(self.output_edit)
        splitter.addWidget(right)
        splitter.setSizes([500, 500])
        root.addWidget(splitter, 1)
        self.status_label = QLabel("")
        self.status_label.setStyleSheet("color:#94a3b8;")
        root.addWidget(self.status_label)

    def process(self) -> None:
        try:
            result = http_tools.transform_text(
                self.input_edit.toPlainText(), self.mode_combo.currentText()
            )
            self.output_edit.setPlainText(result)
            self.status_label.setText("OK")
        except Exception as exc:  # noqa: BLE001
            self.output_edit.setPlainText(f"[ERROR] {exc}")
            self.status_label.setText("Gagal memproses input.")

    def swap(self) -> None:
        self.input_edit.setPlainText(self.output_edit.toPlainText())

    def copy_output(self) -> None:
        QApplication.clipboard().setText(self.output_edit.toPlainText())
        self.status_label.setText("Output disalin ke clipboard.")

    def clear(self) -> None:
        self.input_edit.clear()
        self.output_edit.clear()
        self.status_label.clear()


# ---------------------------------------------------------------------------
# Comparer tab
# ---------------------------------------------------------------------------

class ComparerTab(QWidget):
    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(10, 10, 10, 10)
        root.setSpacing(8)
        row = QHBoxLayout()
        compare_button = QPushButton("Bandingkan")
        compare_button.setObjectName("primary")
        compare_button.clicked.connect(self.compare)
        row.addWidget(compare_button)
        swap_button = QPushButton("Tukar Kiri/Kanan")
        swap_button.clicked.connect(self.swap)
        row.addWidget(swap_button)
        clear_button = QPushButton("Clear")
        clear_button.clicked.connect(self.clear)
        row.addWidget(clear_button)
        row.addStretch(1)
        root.addLayout(row)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.addWidget(QLabel("Kiri (mis. request lama)"))
        self.left_edit = QPlainTextEdit()
        _mono(self.left_edit)
        left_layout.addWidget(self.left_edit)
        splitter.addWidget(left)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.addWidget(QLabel("Kanan (mis. request baru)"))
        self.right_edit = QPlainTextEdit()
        _mono(self.right_edit)
        right_layout.addWidget(self.right_edit)
        splitter.addWidget(right)
        splitter.setSizes([500, 500])
        root.addWidget(splitter, 1)

        root.addWidget(QLabel("Diff"))
        self.diff_browser = QTextBrowser()
        self.diff_browser.setOpenExternalLinks(False)
        root.addWidget(self.diff_browser, 1)

    def compare(self) -> None:
        diff = http_tools.compare_texts(
            self.left_edit.toPlainText(),
            self.right_edit.toPlainText(),
        )
        self.diff_browser.setHtml(_diff_html(diff))

    def swap(self) -> None:
        left = self.left_edit.toPlainText()
        right = self.right_edit.toPlainText()
        self.left_edit.setPlainText(right)
        self.right_edit.setPlainText(left)

    def clear(self) -> None:
        self.left_edit.clear()
        self.right_edit.clear()
        self.diff_browser.clear()


# ---------------------------------------------------------------------------
# Main toolkit window
# ---------------------------------------------------------------------------

class ToolkitWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(
            f"{APP_NAME} v{APP_VERSION} - PCAP + HTTP Security Toolkit"
        )
        self.resize(1320, 880)
        self.setMinimumSize(1050, 680)

        self.tabs = QTabWidget()
        self.setCentralWidget(self.tabs)

        self.pcap_tab = PcapTab(self)
        self.repeater_tab = RepeaterTab(self)
        self.crawler_tab = CrawlerTab(self, self)
        self.proxy_tab = ProxyTab(self, self)
        self.decoder_tab = DecoderTab(self)
        self.comparer_tab = ComparerTab(self)

        self.tabs.addTab(self.pcap_tab, "PCAP Analyzer")
        self.tabs.addTab(self.repeater_tab, "HTTP Repeater")
        self.tabs.addTab(self.crawler_tab, "Web Crawler")
        self.tabs.addTab(self.proxy_tab, "Capture Proxy")
        self.tabs.addTab(self.decoder_tab, "Decoder/Encoder")
        self.tabs.addTab(self.comparer_tab, "Comparer")

        self.statusBar().showMessage(
            "Toolkit siap. Gunakan hanya pada sistem yang Anda miliki/izin."
        )

    def load_in_repeater(
        self, method: str, url: str, headers: dict, body: bytes | str,
    ) -> None:
        self.repeater_tab.load_request(method, url, headers, body)
        self.tabs.setCurrentWidget(self.repeater_tab)
        self.statusBar().showMessage(f"Dimuat ke Repeater: {method} {url}")

    def closeEvent(self, event) -> None:  # noqa: N802 - Qt API
        for tab in (
            self.pcap_tab, self.repeater_tab, self.crawler_tab,
            self.proxy_tab,
        ):
            try:
                tab.shutdown()
            except Exception:
                pass
        super().closeEvent(event)


def main() -> None:
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv)
    if not app.styleSheet():
        app.setStyleSheet(FALLBACK_STYLE)
    window = ToolkitWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
