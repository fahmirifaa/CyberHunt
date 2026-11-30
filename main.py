"""CyberHunt v5.1 - professional network security scanner + toolkit PCAP/HTTP.

Jalankan: python main.py
Build .exe: lihat README.md
"""

from __future__ import annotations

import html
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QMarginsF, QRectF, QThread, Qt, QUrl, Signal
from PySide6.QtGui import (
    QAction,
    QColor,
    QShortcut,
    QKeySequence,
    QDesktopServices,
    QFont,
    QIcon,
    QPageLayout,
    QPageSize,
    QPainter,
    QPen,
    QPixmap,
    QTextDocument,
)
from PySide6.QtPrintSupport import QPrinter
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QSpinBox,
    QSplitter,
    QStatusBar,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
    QListWidget,
    QListWidgetItem,
)

import history
import report
import scanner
from ports_db import (
    CVE_REFERENCES,
    PORTS,
    RISK_COLORS,
    SCAN_PROFILES,
    UDP_PORTS,
    UDP_SCAN_PORTS,
    get_port_info,
)
from help_center import ORDER, help_for_index, show_help
from risk import RiskSummary, compute_risk
from scanner import Finding, ScanDiagnostics, ScanResult

APP_NAME = "CyberHunt"
APP_VERSION = "5.1"

FINDING_COLORS = {
    "critical": "#ef4444",
    "warning": "#f59e0b",
    "info": "#38bdf8",
}

import icons_rc  # noqa: F401  — daftarkan :/icons/check.svg untuk checkbox
from neon_theme import STYLE as STYLESHEET


def build_app_icon() -> QIcon:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    return QIcon(str(base / "cyberhunt_logo.png"))

class ScoreGauge(QWidget):
    """Gauge setengah lingkaran untuk skor risiko 0-100."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setMinimumSize(150, 108)
        self.setMaximumHeight(112)
        self._score = 0
        self._grade = "A"
        self._color = "#22c55e"

    def set_summary(self, summary: RiskSummary) -> None:
        self._score = summary.score
        self._grade = summary.grade
        self._color = summary.color
        self.update()

    def reset(self) -> None:
        self._score = 0
        self._grade = "A"
        self._color = "#22c55e"
        self.update()

    def paintEvent(self, event) -> None:  # noqa: N802 - nama method Qt
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        diameter = min(self.width() - 26, (self.height() - 16) * 2)
        left = (self.width() - diameter) / 2
        top = 6
        arc_rect = QRectF(left, top, diameter, diameter)

        painter.setPen(
            QPen(QColor("#1e293b"), 10, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        )
        painter.drawArc(arc_rect, 180 * 16, -180 * 16)

        painter.setPen(
            QPen(
                QColor(self._color),
                10,
                Qt.PenStyle.SolidLine,
                Qt.PenCapStyle.RoundCap,
            )
        )
        span = int(-180 * 16 * (self._score / 100))
        painter.drawArc(arc_rect, 180 * 16, span)

        font = QFont("Segoe UI", 22, QFont.Weight.Bold)
        painter.setFont(font)
        painter.setPen(QColor("#f8fafc"))
        painter.drawText(
            QRectF(left, top + diameter / 2 - 34, diameter, 40),
            Qt.AlignmentFlag.AlignCenter,
            str(self._score),
        )

        font.setPointSize(10)
        font.setWeight(QFont.Weight.DemiBold)
        painter.setFont(font)
        painter.setPen(QColor(self._color))
        painter.drawText(
            QRectF(left, top + diameter / 2 + 4, diameter, 20),
            Qt.AlignmentFlag.AlignCenter,
            f"Grade {self._grade}",
        )


class ScanWorker(QThread):
    """Menjalankan pemindaian di thread terpisah agar UI tetap responsif."""

    progress = Signal(int, int, object)
    completed = Signal(list, float, object)
    failed = Signal(str)

    def __init__(
        self,
        host: str,
        ports: list[int],
        timeout: float,
        grab_banner: bool,
        deep: bool,
        max_workers: int,
        udp_ports: list[int] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.host = host
        self.ports = ports
        self.timeout = timeout
        self.grab_banner = grab_banner
        self.deep = deep
        self.max_workers = max_workers
        self.udp_ports = udp_ports or []
        self.stop_event = threading.Event()
        self.diagnostics = ScanDiagnostics()

    def stop(self) -> None:
        self.stop_event.set()

    def run(self) -> None:
        started = time.perf_counter()
        last_emit = 0.0
        tcp_total = len(self.ports)
        total = tcp_total + len(self.udp_ports)

        def emit_progress(
            done: int, current_total: int, result: ScanResult | None
        ) -> None:
            nonlocal last_emit
            now = time.perf_counter()
            if result is not None or done == current_total or now - last_emit >= 0.05:
                self.progress.emit(done, total, result)
                last_emit = now

        def on_tcp(done: int, _total: int, result: ScanResult | None) -> None:
            emit_progress(done, tcp_total, result)

        def on_udp(done: int, _total: int, result: ScanResult | None) -> None:
            emit_progress(tcp_total + done, total, result)

        try:
            results = scanner.scan_ports(
                self.host,
                self.ports,
                timeout=self.timeout,
                grab_banner=self.grab_banner,
                deep=self.deep,
                max_workers=self.max_workers,
                progress=on_tcp,
                stop_event=self.stop_event,
                diagnostics=self.diagnostics,
            )
            if self.udp_ports and not self.stop_event.is_set():
                results.extend(
                    scanner.scan_udp(
                        self.host,
                        self.udp_ports,
                        timeout=self.timeout,
                        max_workers=min(self.max_workers, 100),
                        progress=on_udp,
                        stop_event=self.stop_event,
                    )
                )
                results.sort(key=lambda item: (item.port, item.proto))
        except Exception as exc:  # noqa: BLE001 - ditampilkan ke pengguna
            self.failed.emit(str(exc))
            return
        self.completed.emit(results, time.perf_counter() - started, self.diagnostics)


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.worker: ScanWorker | None = None
        self.results: list[ScanResult] = []
        self.results_by_port: dict[int, ScanResult] = {}
        self.started_at: datetime | None = None
        self.scan_ip = ""
        self.scan_target = ""
        self.scanned_count = 0
        self.duration = 0.0
        self.was_stopped = False
        self.is_public = False
        self.diff_data: dict | None = None
        self.toolkit_available = False

        self.setWindowTitle(f"{APP_NAME} v{APP_VERSION} - Network Security Scanner")
        self.setWindowIcon(build_app_icon())
        self.resize(1220, 820)
        self.setMinimumSize(1020, 680)

        self._build_ui()
        self._update_custom_range_state()
        self._set_idle_state()

    # ------------------------------------------------------------------ UI
    def _build_ui(self) -> None:
        self.main_tabs = QTabWidget()
        self.main_tabs.setObjectName("mainTabs")
        self.setCentralWidget(self.main_tabs)
        self.setStatusBar(QStatusBar())
        self._build_menu()
        self.main_tabs.currentChanged.connect(self._on_tab_changed)

        scanner_page = QWidget()
        root = QVBoxLayout(scanner_page)
        root.setContentsMargins(22, 18, 22, 16)
        root.setSpacing(12)

        header = QHBoxLayout()
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        title = QLabel(APP_NAME)
        title.setObjectName("title")
        subtitle = QLabel(
            "Deep port scanner - deteksi service, audit TLS/HTTP, skor risiko"
        )
        subtitle.setObjectName("subtitle")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header.addLayout(title_box)
        header.addStretch(1)
        help_button = QPushButton("Cara Pakai")
        help_button.setObjectName("primary")
        help_button.setToolTip(
            "Panduan singkat Scanner, PCAP, Repeater, Crawler, Proxy, Decoder"
        )
        help_button.clicked.connect(self._show_help)
        header.addWidget(help_button)
        about_button = QPushButton("Tentang")
        about_button.clicked.connect(self._show_about)
        header.addWidget(about_button)
        root.addLayout(header)

        # Kartu target
        card = QFrame()
        card.setObjectName("card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(18, 14, 18, 14)
        card_layout.setSpacing(8)

        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(6)

        grid.addWidget(self._field_label("TARGET"), 0, 0)
        self.target_edit = QLineEdit("127.0.0.1")
        self.target_edit.setPlaceholderText("127.0.0.1, localhost, atau domain")
        self.target_edit.setMinimumWidth(220)
        self.target_edit.returnPressed.connect(self.start_scan)
        grid.addWidget(self.target_edit, 1, 0)

        grid.addWidget(self._field_label("PROFIL"), 0, 1)
        self.preset_combo = QComboBox()
        for profile in SCAN_PROFILES:
            self.preset_combo.addItem(profile["label"])
        self.preset_combo.currentIndexChanged.connect(self._update_custom_range_state)
        grid.addWidget(self.preset_combo, 1, 1)

        grid.addWidget(self._field_label("RENTANG KUSTOM"), 0, 2)
        range_box = QHBoxLayout()
        range_box.setSpacing(6)
        self.start_spin = QSpinBox()
        self.start_spin.setRange(1, 65535)
        self.start_spin.setValue(1)
        self.end_spin = QSpinBox()
        self.end_spin.setRange(1, 65535)
        self.end_spin.setValue(1024)
        range_box.addWidget(self.start_spin)
        range_box.addWidget(QLabel("-"))
        range_box.addWidget(self.end_spin)
        grid.addLayout(range_box, 1, 2)

        grid.addWidget(self._field_label("TIMEOUT"), 0, 3)
        self.timeout_combo = QComboBox()
        for label, value in (
            ("0.3 detik", 0.3),
            ("0.5 detik", 0.5),
            ("1.0 detik", 1.0),
            ("2.0 detik", 2.0),
        ):
            self.timeout_combo.addItem(label, value)
        self.timeout_combo.setCurrentIndex(1)
        grid.addWidget(self.timeout_combo, 1, 3)

        grid.addWidget(self._field_label("THREADS"), 0, 4)
        self.threads_spin = QSpinBox()
        self.threads_spin.setRange(10, 500)
        self.threads_spin.setSingleStep(10)
        self.threads_spin.setValue(250)
        grid.addWidget(self.threads_spin, 1, 4)

        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        self.scan_button = QPushButton("Mulai Scan")
        self.scan_button.setObjectName("primary")
        self.scan_button.setMinimumWidth(120)
        self.scan_button.clicked.connect(self.start_scan)
        self.stop_button = QPushButton("Stop")
        self.stop_button.setObjectName("danger")
        self.stop_button.clicked.connect(self.stop_scan)
        buttons.addWidget(self.scan_button)
        buttons.addWidget(self.stop_button)
        grid.addLayout(buttons, 1, 5)

        grid.setColumnStretch(0, 3)
        grid.setColumnStretch(1, 2)
        grid.setColumnStretch(2, 2)
        grid.setColumnStretch(3, 1)
        grid.setColumnStretch(4, 1)
        card_layout.addLayout(grid)

        options_row = QHBoxLayout()
        self.banner_check = QCheckBox("Banner")
        self.banner_check.setChecked(True)
        self.banner_check.setToolTip("Ambil banner pada mode cepat.")
        self.deep_check = QCheckBox("Deep inspection")
        self.deep_check.setChecked(True)
        self.deep_check.setToolTip("Fingerprint service, audit TLS, dan header HTTP.")
        self.udp_check = QCheckBox("UDP")
        self.udp_check.setChecked(False)
        self.udp_check.setToolTip(
            "Pindai DNS, NTP, SNMP, mDNS, SSDP, dan Memcached lewat UDP. "
            "Hanya port yang merespons probe yang ditampilkan."
        )
        self.mode_combo = QComboBox()
        self.mode_combo.addItem("Mode: Normal", "normal")
        self.mode_combo.addItem("Mode: WAF-safe", "waf")
        self.mode_combo.setToolTip(
            "WAF-safe: 100 thread, timeout 2 detik, deep inspection. "
            "Gunakan untuk target di belakang Cloudflare/CDN agar tidak kena rate limit."
        )
        self.mode_combo.currentIndexChanged.connect(self._apply_mode)
        self.family_combo = QComboBox()
        for label, value in (
            ("IP: Otomatis", "auto"),
            ("IPv4", "ipv4"),
            ("IPv6", "ipv6"),
        ):
            self.family_combo.addItem(label, value)
        options_row.addWidget(self.banner_check)
        options_row.addWidget(self.deep_check)
        options_row.addWidget(self.udp_check)
        options_row.addWidget(self.mode_combo)
        options_row.addWidget(self.family_combo)
        options_row.addStretch(1)
        self.ip_label = QLabel("IP: -")
        self.ip_label.setObjectName("subtitle")
        options_row.addWidget(self.ip_label)
        card_layout.addLayout(options_row)

        self.cdn_label = QLabel("")
        self.cdn_label.setWordWrap(True)
        self.cdn_label.setStyleSheet(
            "color:#fbbf24; font-size:12px; padding:6px 10px; "
            "background:#3a2a0a; border:1px solid #92400e; border-radius:8px;"
        )
        self.cdn_label.setVisible(False)
        card_layout.addWidget(self.cdn_label)

        root.addWidget(card)

        # Progress
        progress_card = QFrame()
        progress_card.setObjectName("card")
        progress_layout = QVBoxLayout(progress_card)
        progress_layout.setContentsMargins(18, 10, 18, 10)
        progress_layout.setSpacing(7)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        progress_layout.addWidget(self.progress)
        status_row = QHBoxLayout()
        self.status_label = QLabel("Siap memindai.")
        self.status_label.setObjectName("status")
        self.summary_label = QLabel("")
        self.summary_label.setObjectName("summary")
        status_row.addWidget(self.status_label)
        status_row.addStretch(1)
        status_row.addWidget(self.summary_label)
        progress_layout.addLayout(status_row)
        root.addWidget(progress_card)

        # Hasil + detail
        splitter = QSplitter(Qt.Orientation.Horizontal)
        splitter.setChildrenCollapsible(False)

        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(6)
        table_title = QLabel("Port Terbuka")
        table_title.setObjectName("fieldLabel")
        left_layout.addWidget(table_title)
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(
            ["Port", "Layanan", "Deteksi", "Risiko", "Ringkasan"]
        )
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setShowGrid(False)
        header_view = self.table.horizontalHeader()
        header_view.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header_view.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header_view.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        header_view.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header_view.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(2, 150)
        self.table.itemSelectionChanged.connect(self._show_selected_detail)
        left_layout.addWidget(self.table)
        splitter.addWidget(left)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(0, 0, 0, 0)
        right_layout.setSpacing(6)

        risk_card = QFrame()
        risk_card.setObjectName("card")
        risk_layout = QHBoxLayout(risk_card)
        risk_layout.setContentsMargins(14, 10, 14, 10)
        risk_layout.setSpacing(12)
        self.gauge = ScoreGauge()
        risk_layout.addWidget(self.gauge)
        risk_text = QVBoxLayout()
        risk_text.setSpacing(4)
        self.grade_label = QLabel("Belum ada hasil")
        self.grade_label.setStyleSheet("font-size: 15px; font-weight: 700;")
        self.counts_label = QLabel(
            "<span style='color:#94a3b8;'>Jalankan scan untuk melihat skor risiko.</span>"
        )
        self.counts_label.setTextFormat(Qt.TextFormat.RichText)
        self.counts_label.setWordWrap(True)
        risk_text.addWidget(self.grade_label)
        risk_text.addWidget(self.counts_label)
        risk_text.addStretch(1)
        risk_layout.addLayout(risk_text, 1)
        right_layout.addWidget(risk_card)

        detail_title = QLabel("Penjelasan, Temuan & Pencegahan")
        detail_title.setObjectName("fieldLabel")
        right_layout.addWidget(detail_title)
        self.detail = QTextBrowser()
        self.detail.setOpenExternalLinks(False)
        self.detail.setHtml(self._placeholder_html())
        right_layout.addWidget(self.detail, 1)
        splitter.addWidget(right)

        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        splitter.setSizes([700, 470])
        root.addWidget(splitter, 1)

        footer = QHBoxLayout()
        self.export_button = QPushButton("Export Laporan")
        self.export_button.clicked.connect(self.export_report)
        self.diff_button = QPushButton("Diff")
        self.diff_button.setEnabled(False)
        self.diff_button.setToolTip("Bandingkan dengan scan terakhir target yang sama")
        self.diff_button.clicked.connect(self._show_diff)
        footer.addWidget(self.export_button)
        footer.addWidget(self.diff_button)
        footer.addStretch(1)
        version = QLabel(
            f"{APP_NAME} v{APP_VERSION} - Network Security Scanner"
        )
        version.setObjectName("subtitle")
        footer.addWidget(version)
        root.addLayout(footer)

        self.main_tabs.addTab(scanner_page, "Scanner")
        self._build_toolkit_tabs()
        self._build_advanced_tabs()
        help_button = QPushButton("? Cara Pakai")
        help_button.setToolTip("Panduan untuk tab yang sedang dibuka")
        help_button.clicked.connect(self._show_help)
        self.main_tabs.setCornerWidget(help_button, Qt.Corner.TopRightCorner)
        self._on_tab_changed(self.main_tabs.currentIndex())

    def _build_menu(self) -> None:
        """Menu 'Cara Pakai' di atas: satu entri per tab + tab aktif."""
        menu = self.menuBar().addMenu("Cara Pakai")
        current = QAction("Cara Pakai tab ini (F1)", self)
        current.setShortcut("F1")
        current.triggered.connect(lambda _checked=False: self._show_help())
        menu.addAction(current)
        menu.addSeparator()
        for index, tab_id in enumerate(ORDER):
            action = QAction(help_for_index(index)["title"], self)
            action.triggered.connect(
                lambda _checked=False, item=tab_id: show_help(self, item)
            )
            menu.addAction(action)

    def _on_tab_changed(self, index: int) -> None:
        """Tampilkan penjelasan singkat tab di status bar."""
        data = help_for_index(index)
        info = data["info"]
        if len(info) > 170:
            info = info[:167] + "..."
        self.statusBar().showMessage(f"{data['title']} — {info}")

    def _toggle_command_palette(self) -> None:
        """Tampilkan Command Palette (Ctrl+K) sebagai dialog modal."""
        self.command_palette_visible = not self.command_palette_visible
        if not self.command_palette_visible:
            # Previous dialog closed, restore focus
            self.main_tabs.setFocus()
            return
        # Build dialog
        dialog = QDialog(self)
        dialog.setWindowTitle("Command Palette (Ctrl+K)")
        dialog.resize(500, 400)
        layout = QVBoxLayout(dialog)

        # Search field
        self.cmd_search = QLineEdit()
        self.cmd_search.setPlaceholderText("Tuliskan untuk mencari fitur...".upper())
        self.cmd_search.textChanged.connect(self._filter_commands)
        layout.addWidget(self.cmd_search)

        # List of actions
        self.cmd_list = QListWidget()
        self.cmd_list.setFlow(QListWidget.LeftToRight)
        # Initial fill
        self._filter_commands()
        layout.addWidget(self.cmd_list, 1)

        # Buttons
        btn_layout = QHBoxLayout()
        btn_cancel = QPushButton("Batal")
        btn_cancel.clicked.connect(lambda: dialog.reject())
        btn_ok = QPushButton("Masuk")
        btn_ok.clicked.connect(lambda: self._run_command(self.cmd_list.currentItem()))
        btn_layout.addStretch(1)
        btn_layout.addWidget(btn_cancel)
        btn_layout.addWidget(btn_ok)
        layout.addLayout(btn_layout)

        dialog.setFocus()
        dialog.exec()
        self.command_palette_visible = False

    def _filter_commands(self):
        """Refresh command list based on search text."""
        text = self.cmd_search.text().strip().lower()
        self.cmd_list.clear()
        for label, callback in self.command_actions:
            if text and text not in label.lower():
                continue
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, callback)
            self.cmd_list.addItem(item)

    def _run_command(self, item):
        """Execute selected command."""
        if item is None:
            return
        callback = item.data(Qt.ItemDataRole.UserRole)
        if callback:
            callback()
        # Close palette
        self.command_palette_visible = False

    def _build_toolkit_tabs(self) -> None:
        """Gabungkan Toolkit sebagai tab di jendela utama (bukan jendela terpisah)."""
        try:
            from toolkit import (
                ComparerTab,
                CrawlerTab,
                DecoderTab,
                PcapTab,
                ProxyTab,
                RepeaterTab,
            )
        except Exception as exc:  # noqa: BLE001
            page = QWidget()
            layout = QVBoxLayout(page)
            label = QLabel(
                "Toolkit tidak bisa dimuat.\n\n"
                f"{exc}\n\n"
                "Install dependensi: pip install dpkt requests beautifulsoup4"
            )
            label.setWordWrap(True)
            layout.addWidget(label)
            layout.addStretch(1)
            self.main_tabs.addTab(page, "Toolkit (error)")
            self.toolkit_available = False
            return

        self.pcap_tab = PcapTab(self)
        self.repeater_tab = RepeaterTab(self)
        self.crawler_tab = CrawlerTab(self, self)
        self.proxy_tab = ProxyTab(self, self)
        self.decoder_tab = DecoderTab(self)
        self.comparer_tab = ComparerTab(self)
        self.toolkit_available = True

        self.main_tabs.addTab(self.pcap_tab, "PCAP")
        self.main_tabs.addTab(self.repeater_tab, "Repeater")
        self.main_tabs.addTab(self.crawler_tab, "Crawler")
        self.main_tabs.addTab(self.proxy_tab, "Proxy")
        self.main_tabs.addTab(self.decoder_tab, "Decoder")
        self.main_tabs.addTab(self.comparer_tab, "Comparer")

    def _build_advanced_tabs(self) -> None:
        """Tab tambahan v5.1: Dashboard, Analyzer, Fuzzer, Traffic Monitor."""
        try:
            from advanced_tabs import (
                AnalyzerTab, DashboardTab, FuzzerTab, TrafficMonitorTab,
            )
            from more_tabs import (
                InspectorTab, PortDatabaseTab, ReportsTab, SettingsTab,
            )
            from crypto_lab import CryptoTab
        except Exception as exc:  # noqa: BLE001
            print(f"[CyberHunt] Fitur tambahan tidak dimuat: {exc}", file=sys.stderr)
            return

        self.dashboard_tab = DashboardTab(self)
        self.analyzer_tab = AnalyzerTab(self)
        self.fuzzer_tab = FuzzerTab(self)
        self.traffic_tab = TrafficMonitorTab()
        self.port_db_tab = PortDatabaseTab()
        self.inspector_tab = InspectorTab(self)
        self.reports_tab = ReportsTab(self)
        self.settings_tab = SettingsTab(self)
        self.crypto_tab = CryptoTab(self)
        self.main_tabs.addTab(self.dashboard_tab, "Dashboard")
        self.main_tabs.addTab(self.analyzer_tab, "Security Analyzer")
        self.main_tabs.addTab(self.fuzzer_tab, "Intruder/Fuzzer")
        self.main_tabs.addTab(self.traffic_tab, "Traffic Monitor")
        self.main_tabs.addTab(self.port_db_tab, "Port Database")
        self.main_tabs.addTab(self.inspector_tab, "HTTP Inspector")
        self.main_tabs.addTab(self.reports_tab, "Reports")
        self.main_tabs.addTab(self.settings_tab, "Settings")
        self.main_tabs.addTab(self.crypto_tab, "Crypto Lab")

        try:
            from mcp_bridge import build_tab
            self.mcp_tab = build_tab(self)
            self.main_tabs.addTab(self.mcp_tab, "MCP")
        except Exception as exc:  # noqa: BLE001
            print(f"[CyberHunt] MCP tidak dimuat: {exc}", file=sys.stderr)

        # Command Palette (Ctrl+K)
        self.command_shortcut = QShortcut(QKeySequence("Ctrl+K"), self)
        self.command_shortcut.activated.connect(self._toggle_command_palette)
        self.command_palette_visible = False

        # Simple command list (tab name, callback)
        self.command_actions = [
            ("Dashboard", lambda: self.main_tabs.setCurrentIndex(0)),
            ("Security Analyzer", lambda: self.main_tabs.setCurrentIndex(1)),
            ("Intruder/Fuzzer", lambda: self.main_tabs.setCurrentIndex(2)),
            ("Traffic Monitor", lambda: self.main_tabs.setCurrentIndex(3)),
            ("Port Database", lambda: self.main_tabs.setCurrentIndex(4)),
            ("HTTP Inspector", lambda: self.main_tabs.setCurrentIndex(5)),
            ("Reports", lambda: self.main_tabs.setCurrentIndex(6)),
            ("Settings", lambda: self.main_tabs.setCurrentIndex(7)),
            ("Crypto Lab", lambda: self.main_tabs.setCurrentIndex(8)),
            ("MCP", lambda: self.switch_to_tab("mcp")),
            ("Scan", lambda: self.start_scan() if not self.scan_button.isEnabled() else None),
            ("Stop", lambda: self.stop_scan()),
            ("Help", lambda: show_help(self, "scanner")),
            ("About", lambda: QMessageBox.about(self, "About", f"CyberHunt v{APP_VERSION}\nNetwork Security Scanner & Toolkit")),
        ]
        # Pre-populate tab names from tab list
        tab_names = [self.main_tabs.tabText(i) for i in range(self.main_tabs.count())]
        for i, name in enumerate(tab_names):
            if name:
                idx = i
                self.command_actions.append((name, lambda i=idx: self.main_tabs.setCurrentIndex(i)))

    def switch_tab(self, tab_id: str) -> None:
        """Pindah tab dari dashboard/quick action."""
        mapping = {
            "scanner": None,
            "pcap": getattr(self, "pcap_tab", None),
            "traffic": getattr(self, "traffic_tab", None),
            "fuzzer": getattr(self, "fuzzer_tab", None),
            "analyzer": getattr(self, "analyzer_tab", None),
            "dashboard": getattr(self, "dashboard_tab", None),
            "repeater": getattr(self, "repeater_tab", None),
            "proxy": getattr(self, "proxy_tab", None),
            "crawler": getattr(self, "crawler_tab", None),
            "decoder": getattr(self, "decoder_tab", None),
            "comparer": getattr(self, "comparer_tab", None),
            "database": getattr(self, "port_db_tab", None),
            "inspector": getattr(self, "inspector_tab", None),
            "reports": getattr(self, "reports_tab", None),
            "settings": getattr(self, "settings_tab", None),
            "crypto": getattr(self, "crypto_tab", None),
            "mcp": getattr(self, "mcp_tab", None),
        }
        widget = mapping.get(tab_id)
        if tab_id == "scanner":
            widget = self.main_tabs.widget(0)
        if widget is not None:
            self.main_tabs.setCurrentWidget(widget)

    def load_in_repeater(
        self, method: str, url: str, headers: dict, body: bytes | str,
    ) -> None:
        """Dipakai Crawler/Proxy untuk mengirim request ke tab Repeater."""
        tab = getattr(self, "repeater_tab", None)
        if tab is None:
            return
        tab.load_request(method, url, headers, body)
        self.main_tabs.setCurrentWidget(tab)

    def _field_label(self, text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("fieldLabel")
        return label

    @staticmethod
    def _placeholder_html() -> str:
        return """
        <div style="font-family:'Segoe UI'; color:#e2e8f0;">
          <h2 style="color:#f8fafc; margin-top:0;">CyberHunt v5.0</h2>
          <p style="color:#94a3b8;">
            Network security scanner dengan inspeksi service, TLS, dan HTTP:
          </p>
          <ul style="color:#cbd5e1;">
            <li><b>Deteksi service/versi</b> dari banner dan header.</li>
            <li><b>Audit TLS</b>: versi protokol, cipher, sertifikat, masa berlaku.</li>
            <li><b>Audit HTTP</b>: security header, cookie, informasi server.</li>
            <li><b>Skor risiko</b> 0-100 dengan grade A-F.</li>
            <li><b>Penjelasan &amp; pencegahan</b> untuk setiap port.</li>
          </ul>
          <p style="color:#94a3b8;">
            Klik salah satu baris hasil scan untuk melihat detailnya.
          </p>
          <div style="background:#111c30; border:1px solid #1e293b; border-radius:10px; padding:14px; margin-top:16px;">
            <p style="color:#fbbf24; margin:0 0 6px;"><b>Catatan penggunaan.</b></p>
            <p style="color:#94a3b8; margin:0;">
              Pindai hanya sistem yang Anda miliki atau yang Anda berwenang
              menguji. Detail cakupan dan batasan ada di menu Tentang.
            </p>
          </div>
        </div>
        """

    # --------------------------------------------------------------- actions
    def _current_profile(self) -> dict:
        return SCAN_PROFILES[self.preset_combo.currentIndex()]

    def _update_custom_range_state(self) -> None:
        custom = bool(self._current_profile().get("custom"))
        self.start_spin.setEnabled(custom)
        self.end_spin.setEnabled(custom)

    def _apply_mode(self) -> None:
        """Preset konkurensi/timeout untuk mode Normal atau WAF-safe."""
        if self.mode_combo.currentData() == "waf":
            self.timeout_combo.setCurrentIndex(3)  # 2.0 detik
            self.threads_spin.setValue(100)
            self.deep_check.setChecked(True)
        else:
            self.timeout_combo.setCurrentIndex(1)  # 0.5 detik
            self.threads_spin.setValue(250)

    def _set_idle_state(self) -> None:
        self.scan_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.export_button.setEnabled(bool(self.results))
        self.target_edit.setEnabled(True)
        self.preset_combo.setEnabled(True)
        self.timeout_combo.setEnabled(True)
        self.threads_spin.setEnabled(True)
        self.banner_check.setEnabled(True)
        self.deep_check.setEnabled(True)
        self.udp_check.setEnabled(True)
        self.family_combo.setEnabled(True)
        self.mode_combo.setEnabled(True)
        self._update_custom_range_state()

    def _set_scanning_state(self) -> None:
        self.scan_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.export_button.setEnabled(False)
        self.target_edit.setEnabled(False)
        self.preset_combo.setEnabled(False)
        self.timeout_combo.setEnabled(False)
        self.threads_spin.setEnabled(False)
        self.banner_check.setEnabled(False)
        self.deep_check.setEnabled(False)
        self.udp_check.setEnabled(False)
        self.family_combo.setEnabled(False)
        self.mode_combo.setEnabled(False)
        self.start_spin.setEnabled(False)
        self.end_spin.setEnabled(False)

    def _build_port_list(self) -> list[int] | None:
        profile = self._current_profile()
        if profile.get("custom"):
            start = self.start_spin.value()
            end = self.end_spin.value()
            if start > end:
                QMessageBox.warning(
                    self,
                    "Rentang tidak valid",
                    "Port awal harus lebih kecil dari port akhir.",
                )
                return None
            return list(range(start, end + 1))

        if "ports" in profile:
            return list(profile["ports"])

        start = int(profile.get("start", 1))
        end = int(profile.get("end", 1024))
        if end - start > 20000:
            answer = QMessageBox.question(
                self,
                "Scan penuh",
                "Memindai lebih dari 20.000 port bisa memakan waktu beberapa menit. "
                "Lanjutkan?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return None
        return list(range(start, end + 1))

    def start_scan(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            return

        target = self.target_edit.text().strip()
        if not target:
            QMessageBox.warning(
                self, "Target kosong", "Masukkan alamat IP atau domain target."
            )
            return

        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        try:
            ip = scanner.resolve_host(
                target, str(self.family_combo.currentData() or "auto")
            )
        except ValueError as exc:
            QApplication.restoreOverrideCursor()
            QMessageBox.critical(self, "Gagal resolve host", str(exc))
            return
        QApplication.restoreOverrideCursor()

        public = scanner.is_public_ip(ip)

        ports = self._build_port_list()
        if ports is None:
            return
        udp_ports = list(UDP_SCAN_PORTS) if self.udp_check.isChecked() else []
        total_ports = len(ports) + len(udp_ports)

        self.scan_target = target
        self.scan_ip = ip
        self.is_public = public
        self.started_at = datetime.now()
        self.scanned_count = total_ports
        self.results = []
        self.results_by_port = {}
        self.was_stopped = False
        self.duration = 0.0
        self.diff_data = None
        if hasattr(self, "diff_button"):
            self.diff_button.setEnabled(False)
        if hasattr(self, "cdn_label"):
            self.cdn_label.setVisible(False)
        self.table.setRowCount(0)
        self.detail.setHtml(self._placeholder_html())
        self.summary_label.setText("")
        self.gauge.reset()
        self.grade_label.setText("Memindai...")
        self.grade_label.setStyleSheet("font-size: 15px; font-weight: 700; color:#38bdf8;")
        self.counts_label.setText(
            "<span style='color:#94a3b8;'>Menghitung skor risiko...</span>"
        )
        self.ip_label.setText(f"IP: {ip}")
        self.progress.setRange(0, total_ports)
        self.progress.setValue(0)
        self.status_label.setText(
            f"Memindai {target} ({ip}) - 0/{total_ports} port"
        )
        self._set_scanning_state()

        timeout = float(self.timeout_combo.currentData())
        self.worker = ScanWorker(
            ip,
            ports,
            timeout=timeout,
            grab_banner=self.banner_check.isChecked(),
            deep=self.deep_check.isChecked(),
            max_workers=self.threads_spin.value(),
            udp_ports=udp_ports,
            parent=self,
        )
        self.worker.progress.connect(self._on_progress)
        self.worker.completed.connect(self._on_completed)
        self.worker.failed.connect(self._on_failed)
        self.worker.finished.connect(self._on_worker_finished)
        self.worker.start()

    def stop_scan(self) -> None:
        if self.worker is not None and self.worker.isRunning():
            self.was_stopped = True
            self.worker.stop()
            self.stop_button.setEnabled(False)
            self.status_label.setText("Menghentikan pemindaian...")

    def _on_progress(self, done: int, total: int, result: object) -> None:
        self.progress.setMaximum(total)
        self.progress.setValue(done)
        if isinstance(result, ScanResult):
            self.results.append(result)
            self.results_by_port[(result.port, result.proto)] = result
            self._append_row(result)
            self._update_risk_panel()
        self.status_label.setText(
            f"Memindai {self.scan_target} ({self.scan_ip}) - {done}/{total} port"
        )

    def _append_row(self, result: ScanResult) -> None:
        info = get_port_info(result.port, result.proto, result)
        row = self.table.rowCount()
        self.table.insertRow(row)

        port_item = QTableWidgetItem(f"{result.port}/{result.proto}")
        port_item.setData(
            Qt.ItemDataRole.UserRole, (result.port, result.proto)
        )
        port_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        font = QFont()
        font.setBold(True)
        port_item.setFont(font)

        service_item = QTableWidgetItem(info["service"])
        product_item = QTableWidgetItem(result.product or "-")
        if result.product:
            product_item.setToolTip(
                f"{result.product}\nKeyakinan: {result.confidence or '-'}"
            )
        risk_item = QTableWidgetItem(info["risk"])
        risk_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
        risk_item.setForeground(QColor(RISK_COLORS.get(info["risk"], "#94a3b8")))
        risk_font = QFont()
        risk_font.setBold(True)
        risk_item.setFont(risk_font)
        summary_item = QTableWidgetItem(info["summary"])

        self.table.setItem(row, 0, port_item)
        self.table.setItem(row, 1, service_item)
        self.table.setItem(row, 2, product_item)
        self.table.setItem(row, 3, risk_item)
        self.table.setItem(row, 4, summary_item)

    def _update_risk_panel(self) -> None:
        summary = compute_risk(self.results, self.is_public)
        self.gauge.set_summary(summary)
        self.grade_label.setText(f"{summary.grade} - {summary.label}")
        self.grade_label.setStyleSheet(
            f"font-size: 15px; font-weight: 700; color:{summary.color};"
        )
        self.counts_label.setText(
            f"<span style='color:#ef4444;'>● Tinggi {summary.high}</span> &nbsp; "
            f"<span style='color:#f59e0b;'>● Sedang {summary.medium}</span> &nbsp; "
            f"<span style='color:#22c55e;'>● Rendah {summary.low}</span><br>"
            f"<span style='color:#94a3b8;'>Temuan kritis {summary.critical_findings} · "
            f"peringatan {summary.warning_findings} · "
            f"CVE {summary.cve_count} · terbuka {summary.total_open}</span>"
        )

    def _on_completed(
        self, results: list, duration: float, diagnostics: object = None
    ) -> None:
        self.results = list(results)
        self.results_by_port = {
            (item.port, item.proto): item for item in self.results
        }
        self.duration = duration
        self._rebuild_table()
        self._update_risk_panel()
        if hasattr(self, "dashboard_tab"):
            self.dashboard_tab.set_results(self.results, self.scan_target, duration)
        if hasattr(self, "analyzer_tab"):
            self.analyzer_tab.set_results(self.results)

        summary = compute_risk(self.results, self.is_public)
        rate_info = scanner.detect_rate_limit(self.results)
        suspicion = scanner.rate_limit_suspicion(diagnostics)
        rate_notice = ""
        if rate_info:
            details = "; ".join(rate_info["evidence"])
            retry = rate_info.get("retry_after", "")
            retry_text = f" Retry-After: {retry}." if retry else ""
            rate_notice = (
                f"[!] Rate limit terdeteksi: {details}.{retry_text} "
                "Tunggu beberapa menit, turunkan threads, atau pakai "
                "Mode: WAF-safe. Hasil scan mungkin tidak lengkap."
            )
            self._set_alert_banner(rate_notice, "danger")
            QMessageBox.warning(self, "Rate limit terdeteksi", rate_notice)
        elif suspicion:
            percent = int(round(float(suspicion["ratio"]) * 100))
            rate_notice = (
                f"[!] {percent}% koneksi timeout "
                f"({suspicion['timeout']} dari {suspicion['attempted']} percobaan). "
                "Kemungkinan target membatasi koneksi (firewall/rate limit). "
                "Coba turunkan threads, naikkan timeout, atau tunggu beberapa menit."
            )
            self._set_alert_banner(rate_notice, "warn")
        else:
            cdn = scanner.detect_cdn(self.results)
            if cdn:
                self._set_alert_banner(
                    f"[!] Target di belakang {cdn}. Port alternatif 2052-2096 adalah "
                    "edge proxy CDN, bukan origin. Scan berulang atau thread tinggi "
                    "bisa memicu rate limit; gunakan Mode: WAF-safe dan tunggu "
                    "beberapa menit sebelum scan ulang.",
                    "warn",
                )
            else:
                self.cdn_label.setVisible(False)
        previous = history.load_last(self.scan_target, self.scan_ip)
        self.diff_data = history.diff(previous, self.results, summary)
        if not self.was_stopped:
            history.save_scan(self.scan_target, self.scan_ip, self.results, summary)

        if hasattr(self, "diff_button"):
            self.diff_button.setEnabled(self.diff_data is not None)
            if self.diff_data:
                self.diff_button.setToolTip(history.summarize(self.diff_data))

        diff_short = ""
        if self.diff_data:
            diff_short = (
                f"  |  Perubahan +{len(self.diff_data['added'])}"
                f"/-{len(self.diff_data['removed'])}"
            )

        state = "Dihentikan" if self.was_stopped else "Selesai"
        rate_suffix = "  |  [!] indikasi rate limit" if rate_notice else ""
        self.status_label.setText(
            f"{state} - {self.scan_target} ({self.scan_ip}) - "
            f"{len(self.results)} port terbuka dari {self.scanned_count} dipindai"
            f"{rate_suffix}"
        )
        self.summary_label.setText(
            f"Grade {summary.grade} ({summary.score}/100)  |  "
            f"Durasi {duration:.2f} detik{diff_short}"
        )
        if self.results:
            self.table.selectRow(0)
        self._set_idle_state()
        self.progress.setValue(self.progress.maximum())

    def _set_alert_banner(self, text: str, level: str) -> None:
        if level == "danger":
            style = (
                "color:#fecaca; font-size:12px; padding:6px 10px; "
                "background:#3a1518; border:1px solid #b91c1c; border-radius:8px;"
            )
        else:
            style = (
                "color:#fbbf24; font-size:12px; padding:6px 10px; "
                "background:#3a2a0a; border:1px solid #92400e; border-radius:8px;"
            )
        self.cdn_label.setStyleSheet(style)
        self.cdn_label.setText(text)
        self.cdn_label.setVisible(True)

    def _on_failed(self, message: str) -> None:
        self.status_label.setText("Pemindaian gagal.")
        self.summary_label.setText("")
        QMessageBox.critical(self, "Pemindaian gagal", message)
        self._set_idle_state()

    def _on_worker_finished(self) -> None:
        self.worker = None
        self._set_idle_state()

    def _rebuild_table(self) -> None:
        self.table.setRowCount(0)
        for result in sorted(self.results, key=lambda item: (item.port, item.proto)):
            self._append_row(result)

    def _show_selected_detail(self) -> None:
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        port_item = self.table.item(rows[0].row(), 0)
        if port_item is None:
            return
        key = port_item.data(Qt.ItemDataRole.UserRole)
        result = self.results_by_port.get(tuple(key)) if key is not None else None
        if result is not None:
            self.detail.setHtml(self._detail_html(result))

    @staticmethod
    def _detail_html(result: ScanResult) -> str:
        info = get_port_info(result.port, result.proto, result)
        color = RISK_COLORS.get(info["risk"], "#64748b")
        risks = "".join(f"<li>{html.escape(item)}</li>" for item in info["risks"])
        prevention = "".join(
            f"<li>{html.escape(item)}</li>" for item in info["prevention"]
        )
        product = (
            f'<p style="color:#94a3b8; font-size:12px; margin:2px 0;">'
            f"<b>Terdeteksi:</b> {html.escape(result.product)}</p>"
            if result.product
            else ""
        )
        banner = (
            f'<p style="color:#94a3b8; font-size:12px; margin:2px 0;">'
            f'<b>Banner:</b> <code style="color:#7dd3fc;">'
            f"{html.escape(result.banner)}</code></p>"
            if result.banner
            else ""
        )
        fingerprint = ""
        if result.confidence:
            fingerprint += (
                f'<p style="color:#94a3b8; font-size:12px; margin:2px 0;">'
                f"<b>Keyakinan fingerprint:</b> "
                f"{html.escape(result.confidence)}</p>"
            )
        if result.os_guess:
            fingerprint += (
                f'<p style="color:#94a3b8; font-size:12px; margin:2px 0;">'
                f"<b>Perkiraan OS:</b> {html.escape(result.os_guess)}</p>"
            )

        observed_html = ""
        if info.get("observed"):
            items = "".join(
                f"<li>{html.escape(str(item))}</li>" for item in info["observed"]
            )
            observed_html = f"""
            <h3 style="color:#7dd3fc; font-size:13px; margin:14px 0 6px;">
              DATA TERDETEKSI DARI PORT
            </h3>
            <ul style="margin:0; padding-left:20px; color:#cbd5e1; font-size:12px;">
              {items}
            </ul>
            """
        if info.get("category"):
            observed_html += (
                '<p style="color:#64748b; font-size:11px; margin:4px 0;">'
                f"Kategori database: {html.escape(info['category'])}</p>"
            )

        findings_html = ""
        if result.findings:
            items = []
            for finding in result.findings:
                fcolor = FINDING_COLORS.get(finding.level, "#64748b")
                items.append(
                    f'<li style="margin:4px 0;"><b style="color:{fcolor};'
                    f'font-size:10px; text-transform:uppercase;">'
                    f"{html.escape(finding.level)}</b> "
                    f"<b>{html.escape(finding.title)}</b> - "
                    f"{html.escape(finding.detail)}</li>"
                )
            findings_html = f"""
            <h3 style="color:#7dd3fc; font-size:13px; margin:18px 0 6px;">
              TEMUAN INSPEKSI
            </h3>
            <p style="color:#64748b; font-size:11px; margin:0 0 6px;">
              Temuan otomatis dari inspeksi pasif: header keamanan HTTP,
              sertifikat TLS, enkripsi layanan, dan kebocoran versi.
            </p>
            <ul style="margin:0; padding-left:20px; color:#cbd5e1;">{''.join(items)}</ul>
            """
        else:
            findings_html = """
            <h3 style="color:#7dd3fc; font-size:13px; margin:18px 0 6px;">
              TEMUAN INSPEKSI
            </h3>
            <p style="color:#64748b; font-size:11px; margin:0 0 6px;">
              Temuan otomatis dari inspeksi pasif: header keamanan HTTP,
              sertifikat TLS, enkripsi layanan, dan kebocoran versi.
            </p>
            <p style="color:#64748b; font-size:12px; margin:0;">
              Tidak ada masalah konfigurasi yang terdeteksi. Ini bukan jaminan
              server aman - inspeksi hanya memeriksa hal-hal di atas.
            </p>
            """

        tls_html = ""
        if result.tls:
            tls = result.tls
            days = tls.get("days_left")
            days_text = f"{days} hari" if days is not None else "-"
            rows = [
                ("Versi TLS", tls.get("version") or "-"),
                ("Cipher", tls.get("cipher") or "-"),
                ("Subject", tls.get("subject") or "-"),
                ("Issuer", tls.get("issuer") or "-"),
                ("Kedaluwarsa", tls.get("not_after") or "-"),
                ("Sisa hari", days_text),
                ("Self-signed", "Ya" if tls.get("self_signed") else "Tidak"),
                ("Verifikasi", tls.get("verification_error") or "OK"),
            ]
            body = "".join(
                f'<tr><td style="color:#64748b; padding:3px 10px 3px 0;">'
                f"{html.escape(str(key))}</td>"
                f"<td>{html.escape(str(value))}</td></tr>"
                for key, value in rows
            )
            tls_html = f"""
            <h3 style="color:#7dd3fc; font-size:13px; margin:18px 0 6px;">
              INSPEKSI TLS
            </h3>
            <table style="font-size:12px;">{body}</table>
            """

        http_html = ""
        if result.http:
            http = result.http
            present = ", ".join(http.get("present", [])) or "-"
            missing = ", ".join(http.get("missing", [])) or "-"
            cookies = "; ".join(http.get("cookies", [])) or "-"
            header_rows = "".join(
                f'<tr><td style="color:#64748b; padding:2px 10px 2px 0;">'
                f"{html.escape(key)}</td><td>{html.escape(value)}</td></tr>"
                for key, value in http.get("headers", {}).items()
            )
            http_html = f"""
            <h3 style="color:#7dd3fc; font-size:13px; margin:18px 0 6px;">
              AUDIT HTTP
            </h3>
            <p style="color:#cbd5e1; font-size:12px; margin:2px 0;">
              Status: <b>{http.get('status') or '-'}</b> ·
              Server: <b>{html.escape(http.get('server') or '-')}</b> ·
              Judul: {html.escape(http.get('title') or '-')}
            </p>
            <p style="color:#cbd5e1; font-size:12px; margin:2px 0;">
              Header keamanan ada: <b>{html.escape(present)}</b>
            </p>
            <p style="color:#cbd5e1; font-size:12px; margin:2px 0;">
              Header keamanan hilang: <b>{html.escape(missing)}</b>
            </p>
            <p style="color:#cbd5e1; font-size:12px; margin:2px 0;">
              Cookie: {html.escape(cookies)}
            </p>
            <table style="font-size:12px; margin-top:4px;">{header_rows}</table>
            """

        cves = CVE_REFERENCES.get(result.port, [])
        cve_html = ""
        if cves:
            items = "".join(
                f'<li style="margin:3px 0;"><code style="color:#7dd3fc;">'
                f"{html.escape(cve)}</code> - {html.escape(note)}</li>"
                for cve, note in cves
            )
            cve_html = f"""
            <h3 style="color:#7dd3fc; font-size:13px; margin:18px 0 6px;">
              REFERENSI CVE HISTORIS (EDUKASI)
            </h3>
            <ul style="margin:0; padding-left:20px; color:#cbd5e1;">{items}</ul>
            <p style="color:#64748b; font-size:11px; margin:4px 0;">
              Bukan hasil deteksi versi. Verifikasi versi dan konfigurasi aktual.
            </p>
            """

        detected_html = ""
        if result.vulns:
            vuln_items = []
            for vuln in result.vulns:
                vcolor = FINDING_COLORS.get(vuln["level"], "#f59e0b")
                vuln_items.append(
                    f'<li style="margin:5px 0;">'
                    f'<b style="color:{vcolor};">{html.escape(vuln["cve"])}</b> '
                    f'<span style="color:#94a3b8;">CVSS {vuln["cvss"]}</span> - '
                    f'<b>{html.escape(vuln["title"])}</b><br>'
                    f'<span style="color:#cbd5e1;">{html.escape(vuln["detail"])} '
                    f'Perbaiki ke {html.escape(vuln["fixed"])}.</span></li>'
                )
            detected_html = f"""
            <h3 style="color:#7dd3fc; font-size:13px; margin:18px 0 6px;">
              CVE TERDETEKSI DARI VERSI
            </h3>
            <ul style="margin:0; padding-left:20px; color:#cbd5e1;">
              {''.join(vuln_items)}
            </ul>
            <p style="color:#64748b; font-size:11px; margin:4px 0;">
              Korelasi otomatis dari versi yang terdeteksi. Distribusi bisa
              melakukan backport patch, jadi verifikasi manual tetap diperlukan.
            </p>
            """

        return f"""
        <div style="font-family:'Segoe UI'; color:#e2e8f0;">
          <h2 style="color:#f8fafc; margin:0 0 8px;">
            Port {result.port}/{result.proto} &middot; {html.escape(info['service'])}
          </h2>
          <span style="background:{color}; color:#ffffff; padding:2px 10px;
                       border-radius:10px; font-size:11px; font-weight:700;">
            RISIKO {html.escape(info['risk']).upper()}
          </span>
          <p style="color:#94a3b8; margin:12px 0 4px;">
            {html.escape(info['summary'])}
          </p>
          <p style="color:#64748b; font-size:12px; margin:0 0 8px;">
            Latensi: {result.latency_ms:.1f} ms
          </p>
          {product}
          {banner}
          {fingerprint}
          {observed_html}
          {findings_html}
          {tls_html}
          {http_html}
          {detected_html}
          {cve_html}
          <h3 style="color:#7dd3fc; font-size:13px; margin:18px 0 6px;">
            APA ITU PORT INI?
          </h3>
          <p style="margin:0;">{html.escape(info['what'])}</p>
          <h3 style="color:#7dd3fc; font-size:13px; margin:18px 0 6px;">
            KEMUNGKINAN JIKA PORT TERBUKA
          </h3>
          <ul style="margin:0; padding-left:20px; color:#cbd5e1;">{risks}</ul>
          <h3 style="color:#7dd3fc; font-size:13px; margin:18px 0 6px;">
            PENCEGAHAN
          </h3>
          <ul style="margin:0; padding-left:20px; color:#cbd5e1;">{prevention}</ul>
          <p style="color:#64748b; font-size:11px; margin-top:18px;">
            Penjelasan ini bersifat umum. Risiko sebenarnya bergantung pada versi,
            konfigurasi, dan cara layanan tersebut dipakai.
          </p>
        </div>
        """

    def _show_diff(self) -> None:
        if not self.diff_data:
            return
        lines = [history.summarize(self.diff_data), ""]
        if self.diff_data["added"]:
            lines.append("Port baru:")
            lines.extend(
                f"  + {item['port']}/{item['proto']} "
                f"{item['service']} ({item['risk']})"
                for item in self.diff_data["added"]
            )
        if self.diff_data["removed"]:
            lines.append("Port yang hilang:")
            lines.extend(
                f"  - {item['port']}/{item['proto']} "
                f"{item['service']} ({item['risk']})"
                for item in self.diff_data["removed"]
            )
        if self.diff_data["changed"]:
            lines.append("Produk/risiko berubah:")
            lines.extend(
                f"  ~ {item['port']}/{item['proto']} "
                f"{item['old_product'] or '-'} -> {item['new_product'] or '-'}"
                for item in self.diff_data["changed"]
            )
        if not (
            self.diff_data["added"]
            or self.diff_data["removed"]
            or self.diff_data["changed"]
        ):
            lines.append("Tidak ada perubahan port sejak scan terakhir.")
        QMessageBox.information(
            self, "Perubahan Sejak Scan Terakhir", "\n".join(lines)
        )

    def export_report(self) -> None:
        if not self.results:
            QMessageBox.information(
                self,
                "Belum ada hasil",
                "Lakukan pemindaian terlebih dahulu sebelum mengekspor laporan.",
            )
            return

        safe_target = "".join(
            char if char.isalnum() or char in "-_." else "_"
            for char in (self.scan_target or "target")
        )
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        default_name = f"cyberhunt_{safe_target}_{stamp}.html"
        path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Simpan laporan",
            str(Path.home() / default_name),
            "Laporan HTML (*.html);;Laporan PDF (*.pdf);;"
            "Data CSV (*.csv);;Data JSON (*.json);;XML Nmap (*.xml)",
        )
        if not path:
            return

        lower = path.lower()
        filter_lower = selected_filter.lower()
        try:
            if "json" in filter_lower or lower.endswith(".json"):
                if not lower.endswith(".json"):
                    path += ".json"
                report.export_json(
                    path,
                    target=self.scan_target,
                    ip=self.scan_ip,
                    started_at=self.started_at or datetime.now(),
                    duration=self.duration,
                    scanned_count=self.scanned_count,
                    timeout=float(self.timeout_combo.currentData()),
                    results=self.results,
                    public=self.is_public,
                )
            elif "csv" in filter_lower or lower.endswith(".csv"):
                if not lower.endswith(".csv"):
                    path += ".csv"
                report.export_csv(path, self.results)
            elif "pdf" in filter_lower or lower.endswith(".pdf"):
                if not lower.endswith(".pdf"):
                    path += ".pdf"
                self._export_pdf(path)
            elif "xml" in filter_lower or lower.endswith(".xml"):
                if not lower.endswith(".xml"):
                    path += ".xml"
                report.export_nmap_xml(
                    path,
                    target=self.scan_target,
                    ip=self.scan_ip,
                    started_at=self.started_at or datetime.now(),
                    duration=self.duration,
                    results=self.results,
                )
            else:
                if not lower.endswith(".html"):
                    path += ".html"
                report.export_html(
                    path=path,
                    target=self.scan_target,
                    ip=self.scan_ip,
                    started_at=self.started_at or datetime.now(),
                    duration=self.duration,
                    scanned_count=self.scanned_count,
                    timeout=float(self.timeout_combo.currentData()),
                    results=self.results,
                    public=self.is_public,
                )
        except OSError as exc:
            QMessageBox.critical(
                self, "Gagal menyimpan", f"Tidak bisa menulis file:\n{exc}"
            )
            return

        answer = QMessageBox.question(
            self,
            "Laporan tersimpan",
            f"Laporan berhasil disimpan:\n{path}\n\nBuka sekarang?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if answer == QMessageBox.StandardButton.Yes:
            QDesktopServices.openUrl(QUrl.fromLocalFile(path))

    def _export_pdf(self, path: str) -> None:
        doc = QTextDocument()
        doc.setHtml(
            report.build_report_html(
                target=self.scan_target,
                ip=self.scan_ip,
                started_at=self.started_at or datetime.now(),
                duration=self.duration,
                scanned_count=self.scanned_count,
                timeout=float(self.timeout_combo.currentData()),
                results=self.results,
                public=self.is_public,
                theme="light",
            )
        )
        printer = QPrinter(QPrinter.PrinterMode.HighResolution)
        printer.setOutputFormat(QPrinter.OutputFormat.PdfFormat)
        printer.setOutputFileName(path)
        printer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
        printer.setPageMargins(
            QMarginsF(12, 12, 12, 12), QPageLayout.Unit.Millimeter
        )
        doc.print_(printer)

    def _show_help(self) -> None:
        """Buka panduan sesuai tab yang sedang aktif."""
        index = max(0, self.main_tabs.currentIndex())
        show_help(self, ORDER[index])

    def _show_about(self) -> None:
        QMessageBox.information(
            self,
            "Tentang CyberHunt",
            f"CyberHunt v{APP_VERSION}\n"
            "Network Security Scanner & Toolkit\n\n"
            "Kemampuan:\n"
            "- Scan port TCP/UDP, deteksi service/versi, audit TLS dan HTTP.\n"
            "- Skor risiko A-F, korelasi CVE, penjelasan dan pencegahan.\n"
            "- 16 tab: Scanner, PCAP, Repeater, Crawler, Proxy, Decoder,\n"
            "  Comparer, Dashboard, Security Analyzer, Intruder/Fuzzer,\n"
            "  Traffic Monitor, Port Database, HTTP Inspector, Reports,\n"
            "  Settings, dan Crypto Lab (hash, HMAC, Fernet, RSA/EC, CA, JWT).\n"
            "- Export laporan HTML/PDF/CSV/JSON dan mode CLI.\n"
            f"- Database port: {len(PORTS)} TCP + {len(UDP_PORTS)} UDP dengan\n"
            "  kategori, risiko, dan data hasil scan per port.\n\n"
            "Batasan:\n"
            "- Inspeksi bersifat pasif; tidak mengeksploitasi kerentanan.\n"
            "- Hasil tidak menjamin ada atau tidaknya kerentanan.\n\n"
            "Penggunaan:\n"
            "Pindai hanya sistem yang Anda miliki atau yang Anda berwenang uji.\n"
            "Pemindaian tanpa wewenang dapat melanggar hukum yang berlaku.",
        )

    def closeEvent(self, event) -> None:  # noqa: N802 - nama method Qt
        if self.worker is not None and self.worker.isRunning():
            self.worker.stop()
            self.worker.wait(3000)
        for name in (
            "pcap_tab", "repeater_tab", "crawler_tab", "proxy_tab",
            "fuzzer_tab", "traffic_tab", "crypto_tab",
        ):
            tab = getattr(self, name, None)
            if tab is not None:
                try:
                    tab.shutdown()
                except Exception:
                    pass
        super().closeEvent(event)


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationDisplayName(APP_NAME)
    app.setStyleSheet(STYLESHEET)
    window = MainWindow()
    window.show()
    return app.exec()


def _selftest() -> int:
    """Smoke test internal untuk memverifikasi build .exe (tanpa network)."""
    import hashlib
    import os
    import socket
    import tempfile
    from pathlib import Path

    output_path = Path(
        os.environ.get(
            "CYBERHUNT_SELFTEST_OUT",
            str(Path(tempfile.gettempdir()) / "cyberhunt_selftest.txt"),
        )
    )
    lines: list[str] = []
    try:
        import dpkt

        import http_tools
        import pcap_analyzer
        from toolkit import ToolkitWindow

        app = QApplication.instance() or QApplication([])
        lines.append(f"dpkt={getattr(dpkt, '__version__', 'ok')}")

        pcap_path = Path(tempfile.gettempdir()) / "cyberhunt_selftest.pcap"
        eth = dpkt.ethernet.Ethernet()
        eth.src = b"\x00\x11\x22\x33\x44\x55"
        eth.dst = b"\x66\x77\x88\x99\xaa\xbb"
        eth.type = dpkt.ethernet.ETH_TYPE_IP
        ip = dpkt.ip.IP(
            src=socket.inet_aton("10.0.0.5"),
            dst=socket.inet_aton("10.0.0.10"),
        )
        ip.p = dpkt.ip.IP_PROTO_TCP
        tcp = dpkt.tcp.TCP(
            sport=12345, dport=80,
            flags=dpkt.tcp.TH_PUSH | dpkt.tcp.TH_ACK, seq=1, ack=1,
        )
        tcp.data = (
            b"GET /login HTTP/1.1\r\nHost: example.com\r\n"
            b"Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
        )
        ip.data = tcp
        ip.len = len(ip)
        eth.data = ip
        with open(pcap_path, "wb") as handle:
            writer = dpkt.pcap.Writer(handle)
            writer.writepkt(bytes(eth), ts=1700000000.0)
            writer.close()

        analysis = pcap_analyzer.parse_pcap(str(pcap_path))
        lines.append(f"packets={analysis.packet_count}")
        lines.append(f"credentials={len(analysis.credentials)}")
        lines.append(f"http={len(analysis.http_requests)}")
        assert analysis.packet_count >= 1
        assert analysis.credentials

        import live_capture

        npcap_ok, _npcap_message = live_capture.npcap_available()
        lines.append(f"npcap={npcap_ok}")
        first = analysis.packets[0]
        frame_packet = pcap_analyzer.packet_from_frame(
            1, first.timestamp, first.raw, analysis.linktype
        )
        assert frame_packet.proto == first.proto
        assert frame_packet.src == first.src

        window = ToolkitWindow()
        assert hasattr(window.pcap_tab, "live_panel")
        window.pcap_tab.live = type("_DummyLive", (), {"linktype": 1})()
        window.pcap_tab._on_live_batch([(first.timestamp, first.raw)])
        lines.append(f"live_rows={window.pcap_tab.packet_table.rowCount()}")
        assert window.pcap_tab.packet_table.rowCount() >= 1
        window.pcap_tab.live = None
        window.pcap_tab._on_loaded(analysis)
        lines.append(f"pcap_rows={window.pcap_tab.packet_table.rowCount()}")
        lines.append(f"tabs={window.tabs.count()}")
        assert window.pcap_tab.packet_table.rowCount() >= 1
        assert window.tabs.count() == 6

        window.decoder_tab.input_edit.setPlainText("hello")
        window.decoder_tab.mode_combo.setCurrentText("Base64 Encode")
        window.decoder_tab.process()
        decoded = window.decoder_tab.output_edit.toPlainText()
        lines.append(f"base64={decoded}")
        assert decoded == "aGVsbG8="

        window.comparer_tab.left_edit.setPlainText("a\nb\n")
        window.comparer_tab.right_edit.setPlainText("a\nc\n")
        window.comparer_tab.compare()
        assert "b" in window.comparer_tab.diff_browser.toPlainText()

        window.proxy_tab.port_spin.setValue(18099)
        window.proxy_tab.start_proxy()
        lines.append(f"proxy={window.proxy_tab.status_label.text()}")
        window.proxy_tab.stop_proxy()
        window.close()

        main_window = MainWindow()
        lines.append(f"main_tabs={main_window.main_tabs.count()}")
        assert main_window.main_tabs.count() == 17

        rate_probe = ScanResult(port=80)
        rate_probe.http = {
            "status": 429,
            "headers": {"retry-after": "30", "server": "cloudflare"},
            "title": "Too Many Requests",
            "server": "cloudflare",
        }
        main_window.dashboard_tab.set_results([rate_probe], "127.0.0.1", 0.1)
        assert main_window.dashboard_tab.card_ports.value_label.text() == "1"
        main_window.analyzer_tab.set_results([rate_probe])
        assert main_window.analyzer_tab.table.rowCount() >= 1
        from advanced_tabs import normalize_url, parse_raw_request
        assert normalize_url("127.0.0.1:8000/x") == "http://127.0.0.1:8000/x"
        assert normalize_url("//example.com/x") == "http://example.com/x"
        raw_request = parse_raw_request(
            "GET / HTTP/1.1\nHost: 127.0.0.1:8000\n\n"
        )
        assert raw_request is not None
        assert normalize_url(raw_request[1], raw_request[2]) == (
            "http://127.0.0.1:8000/"
        )
        lines.append("advanced_tabs=ok")
        lines.append("url_normalize=ok")
        from help_center import HELP, ORDER, build_html
        assert len(ORDER) == 17
        for tab_id in ORDER:
            assert "<pre" in build_html(HELP[tab_id])
        assert any(a.text() == "Cara Pakai" for a in main_window.menuBar().actions())
        lines.append("help_center=ok")
        crypto_hash = main_window.crypto_tab.hash_tab
        crypto_hash.algo.setCurrentText("SHA256")
        crypto_hash.input.setPlainText("hello")
        crypto_hash._hash()
        assert crypto_hash.output.toPlainText() == hashlib.sha256(b"hello").hexdigest()
        lines.append("crypto_lab=ok")

        rate_info = scanner.detect_rate_limit([rate_probe])
        lines.append(f"ratelimit={bool(rate_info)}")
        assert rate_info and rate_info["retry_after"] == "30"
        diag = ScanDiagnostics()
        for _ in range(20):
            diag.record_attempt()
            diag.record_error(socket.timeout())
        assert scanner.rate_limit_suspicion(diag)
        main_window._set_alert_banner("uji banner", "warn")
        assert not main_window.cdn_label.isHidden()

        main_window.load_in_repeater(
            "GET", "http://example.com/", {"User-Agent": "selftest"}, ""
        )
        assert main_window.main_tabs.currentWidget() is main_window.repeater_tab
        main_window.close()

        lines.append("SELFTEST_OK")
        output_path.write_text("\n".join(lines), encoding="utf-8")
        return 0
    except Exception as exc:  # noqa: BLE001
        lines.append(f"SELFTEST_FAILED: {type(exc).__name__}: {exc}")
        try:
            output_path.write_text("\n".join(lines), encoding="utf-8")
        except OSError:
            pass
        return 1


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(_selftest())
    sys.exit(main())
