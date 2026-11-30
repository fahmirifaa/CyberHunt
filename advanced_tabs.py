"""CyberHunt v5.1 — tab tambahan yang semuanya berfungsi.

Dashboard, Security Analyzer, Intruder/Fuzzer, dan Traffic Monitor (DDoS).
Semua memakai engine v5 yang sudah ada; tidak ada placeholder.
"""

from __future__ import annotations

import csv
import tempfile
import time
from collections import Counter
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from PySide6.QtCore import QObject, Qt, QThread, Signal
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog,
    QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
    QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QTableWidget,
    QTableWidgetItem, QVBoxLayout, QWidget,
)

import http_tools
import live_capture
import pcap_analyzer
import scanner
from ports_db import get_port_info
from risk import compute_risk
from toolkit import PcapLoadWorker


def normalize_url(value: str, headers_text: str = "") -> str:
    """Terima IP, host:port, path, //host, http(s)://..., atau request mentah."""
    value = (value or "").strip()
    if not value:
        return value
    if value.startswith("//"):
        return "http:" + value
    parsed = urlparse(value)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return value
    if value.startswith("/"):
        headers = http_tools.parse_headers_text(headers_text)
        host = headers.get("Host") or headers.get("host") or ""
        if not host:
            host = "127.0.0.1"
        scheme = "https" if ":443" in str(host) else "http"
        return f"{scheme}://{host}{value}"
    if "://" in value:
        scheme, rest = value.split("://", 1)
        scheme = "https" if scheme.lower() == "https" else "http"
        return f"{scheme}://{rest}"
    return "http://" + value.lstrip("/")


def parse_raw_request(text: str):
    """Deteksi request mentah: 'GET / HTTP/1.1' + header + body."""
    lines = (text or "").replace("\r\n", "\n").split("\n")
    if not lines:
        return None
    first = lines[0].split()
    if len(first) < 2:
        return None
    method, target = first[0].upper(), first[1]
    if method not in ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"):
        return None
    if not (target.startswith("/") or "://" in target or ":" in target):
        return None
    index = 1
    header_lines: list[str] = []
    while index < len(lines) and lines[index].strip():
        header_lines.append(lines[index])
        index += 1
    body = "\n".join(lines[index + 1:]) if index < len(lines) else ""
    return method, target, "\n".join(header_lines), body


def _card(title: str, value: str, color: str = "#7dd3fc") -> QFrame:
    card = QFrame()
    card.setObjectName("card")
    layout = QVBoxLayout(card)
    layout.setContentsMargins(14, 12, 14, 12)
    label = QLabel(title)
    label.setStyleSheet("color:#94a3b8; font-size:11px; font-weight:600;")
    number = QLabel(value)
    number.setObjectName("metric")
    number.setStyleSheet(f"color:{color}; font-size:24px; font-weight:700;")
    number.setObjectName(f"metric_{title}")
    layout.addWidget(label)
    layout.addWidget(number)
    card.value_label = number  # type: ignore[attr-defined]
    return card


def _table(headers: list[str]) -> QTableWidget:
    table = QTableWidget(0, len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.verticalHeader().setVisible(False)
    table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    table.setAlternatingRowColors(True)
    table.horizontalHeader().setSectionResizeMode(
        len(headers) - 1, QHeaderView.ResizeMode.Stretch
    )
    return table


class DashboardTab(QWidget):
    """Ringkasan scan terakhir + aksi cepat (semuanya terhubung)."""

    def __init__(self, window, parent=None):
        super().__init__(parent)
        self.window = window
        self.results: list = []
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(12)

        title = QLabel("Dashboard")
        title.setObjectName("title")
        root.addWidget(title)

        self.cards = QGridLayout()
        self.card_target = _card("Target", "-")
        self.card_ports = _card("Port terbuka", "0", "#00ff88")
        self.card_score = _card("Skor risiko", "-", "#f59e0b")
        self.card_findings = _card("Temuan", "0", "#ef4444")
        self.card_tcp = _card("TCP", "0")
        self.card_udp = _card("UDP", "0")
        for index, card in enumerate(
            (self.card_target, self.card_ports, self.card_score,
             self.card_findings, self.card_tcp, self.card_udp)
        ):
            self.cards.addWidget(card, index // 3, index % 3)
        root.addLayout(self.cards)

        actions = QHBoxLayout()
        for text, tab, slot in (
            ("Mulai Scan", "scanner", None),
            ("Buka PCAP", "traffic", None),
            ("Fuzzer", "fuzzer", None),
            ("Analyzer", "analyzer", None),
        ):
            button = QPushButton(text)
            button.setObjectName("primary" if tab == "scanner" else "")
            button.clicked.connect(
                lambda _checked=False, t=tab: self.window.switch_tab(t)
            )
            actions.addWidget(button)
        actions.addStretch(1)
        root.addLayout(actions)

        self.note = QLabel(
            "Jalankan scan atau buka PCAP. Semua kartu mengikuti hasil terbaru."
        )
        self.note.setObjectName("subtitle")
        root.addWidget(self.note)
        root.addStretch(1)

    def set_results(self, results: list, target: str = "-", duration: float = 0.0):
        self.results = list(results)
        summary = compute_risk(self.results, getattr(self.window, "is_public", False))
        self.card_target.value_label.setText(target or "-")
        self.card_ports.value_label.setText(str(summary.total_open))
        self.card_score.value_label.setText(f"{summary.score} · {summary.grade}")
        self.card_findings.value_label.setText(
            str(summary.critical_findings + summary.warning_findings)
        )
        self.card_tcp.value_label.setText(
            str(sum(1 for r in self.results if r.proto == "tcp"))
        )
        self.card_udp.value_label.setText(
            str(sum(1 for r in self.results if r.proto == "udp"))
        )
        self.note.setText(
            f"{len(self.results)} port tercatat · {summary.cve_count} CVE · "
            f"durasi {duration:.1f}s"
        )


class AnalyzerTab(QWidget):
    """Temuan + CVE dari hasil scan, dengan filter level."""

    def __init__(self, window, parent=None):
        super().__init__(parent)
        self.window = window
        self.entries: list[dict] = []
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(8)

        top = QHBoxLayout()
        self.filter_combo = QComboBox()
        for label, value in (
            ("Semua", "all"), ("Kritis", "critical"),
            ("Peringatan", "warning"), ("Info", "info"), ("CVE", "cve"),
        ):
            self.filter_combo.addItem(label, value)
        self.filter_combo.currentIndexChanged.connect(self._refresh)
        refresh = QPushButton("Refresh dari Scanner")
        refresh.clicked.connect(self.pull_results)
        export = QPushButton("Export CSV")
        export.clicked.connect(self.export_csv)
        top.addWidget(self.filter_combo)
        top.addWidget(refresh)
        top.addWidget(export)
        top.addStretch(1)
        root.addLayout(top)

        self.table = _table(["Level", "Port", "Layanan", "Temuan", "Detail / Rekomendasi"])
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        root.addWidget(self.table, 1)
        self.count = QLabel("Belum ada hasil scan.")
        self.count.setObjectName("subtitle")
        root.addWidget(self.count)

    def set_results(self, results: list):
        self.entries = []
        for result in results:
            info = get_port_info(result.port, result.proto, result)
            for finding in result.findings:
                self.entries.append(dict(
                    level=finding.level, port=f"{result.port}/{result.proto}",
                    service=info["service"], title=finding.title,
                    detail=finding.detail,
                ))
            for vuln in result.vulns:
                self.entries.append(dict(
                    level="critical", port=f"{result.port}/{result.proto}",
                    service=info["service"], title=vuln["cve"],
                    detail=f"{vuln['title']} — {vuln['detail']} Fix: {vuln['fixed']}",
                ))
            if not result.findings and not result.vulns:
                self.entries.append(dict(
                    level="info", port=f"{result.port}/{result.proto}",
                    service=info["service"], title="Tidak ada temuan otomatis",
                    detail=info["summary"],
                ))
        self._refresh()

    def pull_results(self):
        self.set_results(getattr(self.window, "results", []))

    def _refresh(self):
        wanted = self.filter_combo.currentData()
        rows = [
            e for e in self.entries
            if wanted == "all"
            or (wanted == "cve" and e["title"].startswith("CVE-"))
            or e["level"] == wanted
        ]
        self.table.setRowCount(len(rows))
        for row, entry in enumerate(rows):
            values = (
                entry["level"].upper(), entry["port"], entry["service"],
                entry["title"], entry["detail"],
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                self.table.setItem(row, column, item)
        self.count.setText(f"{len(rows)} temuan tampil dari {len(self.entries)} entri.")

    def export_csv(self):
        path, _ = QFileDialog.getSaveFileName(
            self, "Export temuan", "cyberhunt_findings.csv", "CSV (*.csv)"
        )
        if not path:
            return
        try:
            with open(path, "w", newline="", encoding="utf-8-sig") as handle:
                writer = csv.writer(handle)
                writer.writerow(["level", "port", "service", "title", "detail"])
                for entry in self.entries:
                    writer.writerow([
                        entry["level"], entry["port"], entry["service"],
                        entry["title"], entry["detail"],
                    ])
            QMessageBox.information(self, "Export", f"Tersimpan: {path}")
        except OSError as exc:
            QMessageBox.critical(self, "Export gagal", str(exc))


class FuzzWorker(QThread):
    result = Signal(str, object)
    progress = Signal(int, int)
    failed = Signal(str)

    def __init__(self, method, url, param, payloads, headers, body,
                 timeout, delay, verify_tls, parent=None):
        super().__init__(parent)
        self.method = method
        self.url = url
        self.param = param
        self.payloads = payloads
        self.headers = headers
        self.body = body
        self.timeout = timeout
        self.delay_ms = int(delay * 1000)
        self.verify_tls = verify_tls
        self._stop = False

    def stop(self):
        self._stop = True

    def run(self):
        try:
            for index, payload in enumerate(self.payloads, 1):
                if self._stop:
                    break
                url = self.url
                body = self.body
                if self.param:
                    if self.method == "GET":
                        parts = urlparse(url)
                        query = dict(parse_qsl(parts.query, keep_blank_values=True))
                        query[self.param] = payload
                        url = urlunparse(parts._replace(query=urlencode(query)))
                    else:
                        form = dict(parse_qsl(body, keep_blank_values=True))
                        form[self.param] = payload
                        body = urlencode(form)
                result = http_tools.send_http_request(
                    self.method, url, self.headers, body,
                    timeout=self.timeout, verify_tls=self.verify_tls,
                )
                self.result.emit(payload, result)
                self.progress.emit(index, len(self.payloads))
                if self.delay_ms:
                    self.msleep(self.delay_ms)
        except Exception as exc:  # noqa: BLE001
            self.failed.emit(str(exc))


class FuzzerTab(QWidget):
    """Intruder sederhana: kirim payload satu per satu, aman untuk target lokal."""

    def __init__(self, window, parent=None):
        super().__init__(parent)
        self.window = window
        self.worker: FuzzWorker | None = None
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(8)

        top = QGridLayout()
        top.addWidget(QLabel("URL"), 0, 0)
        self.url_edit = QLineEdit("127.0.0.1:8000/")
        self.url_edit.setToolTip(
            "Boleh IP, host:port, example.com, /path + Host header, "
            "http(s)://..., atau request mentah 'GET / HTTP/1.1'."
        )
        top.addWidget(self.url_edit, 0, 1, 1, 3)

        top.addWidget(QLabel("Method"), 1, 0)
        self.method_combo = QComboBox()
        self.method_combo.addItems(["GET", "POST", "PUT", "DELETE"])
        top.addWidget(self.method_combo, 1, 1)
        top.addWidget(QLabel("Parameter"), 1, 2)
        self.param_edit = QLineEdit("q")
        top.addWidget(self.param_edit, 1, 3)

        top.addWidget(QLabel("Body"), 2, 0)
        self.body_edit = QLineEdit("")
        top.addWidget(self.body_edit, 2, 1)
        top.addWidget(QLabel("Header"), 2, 2)
        self.header_edit = QLineEdit("User-Agent: CyberHunt/5.1")
        top.addWidget(self.header_edit, 2, 3)

        top.addWidget(QLabel("Delay"), 3, 0)
        self.delay_spin = QDoubleSpinBox()
        self.delay_spin.setRange(0.0, 10.0)
        self.delay_spin.setSingleStep(0.1)
        self.delay_spin.setValue(0.2)
        top.addWidget(self.delay_spin, 3, 1)
        top.addWidget(QLabel("Timeout"), 3, 2)
        self.timeout_spin = QDoubleSpinBox()
        self.timeout_spin.setRange(1.0, 60.0)
        self.timeout_spin.setValue(10.0)
        top.addWidget(self.timeout_spin, 3, 3)
        root.addLayout(top)

        self.payload_edit = QPlainTextEdit()
        self.payload_edit.setPlaceholderText(
            "Satu payload per baris. Contoh: test, ' OR 1=1--, <script>alert(1)</script>"
        )
        self.payload_edit.setPlainText("test\nadmin\n' OR 1=1--")
        self.payload_edit.setMaximumHeight(100)
        root.addWidget(QLabel("Payload"))
        root.addWidget(self.payload_edit)

        controls = QHBoxLayout()
        self.verify_check = QCheckBox("Validasi TLS")
        self.verify_check.setChecked(True)
        self.public_check = QCheckBox("Izinkan target publik")
        controls.addWidget(self.verify_check)
        controls.addWidget(self.public_check)
        self.start_button = QPushButton("Mulai Fuzz")
        self.start_button.setObjectName("primary")
        self.start_button.clicked.connect(self.start)
        self.stop_button = QPushButton("Stop")
        self.stop_button.setObjectName("danger")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop)
        controls.addWidget(self.start_button)
        controls.addWidget(self.stop_button)
        controls.addStretch(1)
        root.addLayout(controls)

        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        root.addWidget(self.progress)
        self.table = _table(["Payload", "Status", "Ukuran", "Waktu (ms)", "Error"])
        self.table.doubleClicked.connect(self._send_to_repeater)
        root.addWidget(self.table, 1)

    def _target_is_public(self) -> bool:
        try:
            host = urlparse(self.url_edit.text().strip()).hostname or ""
            if not host:
                return False
            ip = scanner.resolve_host(host)
            return scanner.is_public_ip(ip)
        except Exception:  # noqa: BLE001
            return True

    def start(self):
        if self.worker is not None and self.worker.isRunning():
            return
        raw = self.url_edit.text().strip()
        method = self.method_combo.currentText()
        headers_text = self.header_edit.text()
        body_text = self.body_edit.text()
        parsed = parse_raw_request(raw)
        if parsed:
            method, raw, headers_text, body_text = parsed
            index = self.method_combo.findText(method)
            if index < 0:
                self.method_combo.addItem(method)
            self.method_combo.setCurrentText(method)
            self.header_edit.setText(headers_text)
            self.body_edit.setText(body_text)
        url = normalize_url(raw, headers_text)
        if not url:
            QMessageBox.warning(self, "Fuzzer", "Isi target dulu.")
            return
        self.url_edit.setText(url)
        if self._target_is_public() and not self.public_check.isChecked():
            QMessageBox.warning(
                self, "Target publik",
                "Target berada di Internet. Centang 'Izinkan target publik' "
                "jika Anda memang berwenang mengujinya.",
            )
            return
        payloads = [
            line for line in self.payload_edit.toPlainText().splitlines() if line.strip()
        ]
        if not payloads:
            QMessageBox.warning(self, "Fuzzer", "Isi minimal satu payload.")
            return
        self.table.setRowCount(0)
        self.worker = FuzzWorker(
            method, url, self.param_edit.text().strip(),
            payloads, headers_text, body_text,
            self.timeout_spin.value(), self.delay_spin.value(),
            self.verify_check.isChecked(), self,
        )
        self.worker.result.connect(self._add_result)
        self.worker.progress.connect(self._on_progress)
        self.worker.failed.connect(lambda msg: QMessageBox.critical(self, "Fuzzer", msg))
        self.worker.finished.connect(self._done)
        self.progress.setRange(0, len(payloads))
        self.progress.setValue(0)
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.worker.start()

    def stop(self):
        if self.worker is not None:
            self.worker.stop()

    def _done(self):
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)

    def _on_progress(self, current, total):
        self.progress.setValue(current)

    def _add_result(self, payload, result):
        row = self.table.rowCount()
        self.table.insertRow(row)
        values = (
            payload, str(result.status or result.error),
            str(len(result.body)), f"{result.elapsed * 1000:.0f}", result.error,
        )
        for column, value in enumerate(values):
            item = QTableWidgetItem(value)
            item.setToolTip(value)
            self.table.setItem(row, column, item)

    def _send_to_repeater(self, index):
        row = index.row()
        payload_item = self.table.item(row, 0)
        if payload_item is None:
            return
        method = self.method_combo.currentText()
        url = self.url_edit.text().strip()
        param = self.param_edit.text().strip()
        body = self.body_edit.text()
        if param:
            if method == "GET":
                parts = urlparse(url)
                query = dict(parse_qsl(parts.query, keep_blank_values=True))
                query[param] = payload_item.text()
                url = urlunparse(parts._replace(query=urlencode(query)))
            else:
                form = dict(parse_qsl(body, keep_blank_values=True))
                form[param] = payload_item.text()
                body = urlencode(form)
        self.window.load_in_repeater(
            method, url, self.header_edit.text(), body
        )

    def shutdown(self):
        self.stop()
        if self.worker is not None and self.worker.isRunning():
            self.worker.wait(2000)


class _LiveBridge(QObject):
    batch = Signal(object)


class TrafficMonitorTab(QWidget):
    """Deteksi anomali DDoS dari PCAP atau live capture: flood, scan, alert."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.analysis = None
        self.worker: PcapLoadWorker | None = None
        self.live = None
        self.live_packets: list = []
        self.live_start = 0.0
        self.live_bridge = _LiveBridge(self)
        self.live_bridge.batch.connect(self._on_live_batch)
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(8)

        top = QHBoxLayout()
        open_button = QPushButton("Buka PCAP")
        open_button.setObjectName("primary")
        open_button.clicked.connect(self.open_pcap)
        export_button = QPushButton("Export analisis JSON")
        export_button.clicked.connect(self.export_json)
        top.addWidget(open_button)
        top.addWidget(export_button)
        self.file_label = QLabel("Belum ada PCAP")
        self.file_label.setObjectName("subtitle")
        top.addWidget(self.file_label, 1)
        root.addLayout(top)

        live_row = QHBoxLayout()
        self.iface_combo = QComboBox()
        self.live_filter = QLineEdit("tcp or udp or icmp")
        self.live_filter.setPlaceholderText("Filter BPF, kosongkan untuk semua paket")
        self.live_start_button = QPushButton("Live Start")
        self.live_start_button.setObjectName("primary")
        self.live_start_button.clicked.connect(self.start_live)
        self.live_stop_button = QPushButton("Live Stop")
        self.live_stop_button.setObjectName("danger")
        self.live_stop_button.setEnabled(False)
        self.live_stop_button.clicked.connect(self.stop_live)
        live_row.addWidget(self.iface_combo, 1)
        live_row.addWidget(self.live_filter, 1)
        live_row.addWidget(self.live_start_button)
        live_row.addWidget(self.live_stop_button)
        root.addLayout(live_row)
        self.live_status = QLabel("Live capture: cek adapter dulu.")
        self.live_status.setObjectName("subtitle")
        root.addWidget(self.live_status)
        self.refresh_interfaces()

        self.progress = QProgressBar()
        self.progress.setRange(0, 1)
        root.addWidget(self.progress)

        cards = QHBoxLayout()
        self.card_packets = _card("Paket", "0")
        self.card_rate = _card("Paket/detik", "0", "#00ff88")
        self.card_bandwidth = _card("Bandwidth", "0 KB/s", "#00d4ff")
        self.card_syn = _card("SYN tanpa ACK", "0", "#ef4444")
        self.card_alerts = _card("Alert", "0", "#f59e0b")
        for card in (
            self.card_packets, self.card_rate, self.card_bandwidth,
            self.card_syn, self.card_alerts,
        ):
            cards.addWidget(card)
        root.addLayout(cards)

        self.table = _table(["Level", "Deteksi", "Detail", "Paket #"])
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        root.addWidget(self.table, 1)

        self.summary_label = QLabel("Buka file .pcap/.pcapng untuk analisis trafik.")
        self.summary_label.setObjectName("subtitle")
        root.addWidget(self.summary_label)

    def refresh_interfaces(self):
        ok, message = live_capture.npcap_available()
        self.iface_combo.clear()
        if not ok:
            self.live_status.setText(
                "Npcap tidak terdeteksi — live capture nonaktif. Buka file PCAP saja."
            )
            self.live_start_button.setEnabled(False)
            return
        try:
            interfaces = live_capture.list_interfaces()
        except Exception as exc:  # noqa: BLE001
            self.live_status.setText(f"Gagal membaca adapter: {exc}")
            self.live_start_button.setEnabled(False)
            return
        for index, iface in enumerate(interfaces):
            self.iface_combo.addItem(iface.label, iface.name)
            self.iface_combo.setItemData(
                index, iface.name, Qt.ItemDataRole.ToolTipRole
            )
        if interfaces:
            self.iface_combo.setCurrentIndex(
                live_capture.default_interface(interfaces)
            )
        self.live_start_button.setEnabled(bool(interfaces))
        self.live_status.setText(
            f"{len(interfaces)} adapter ditemukan. Pilih adapter lalu Live Start."
        )

    def start_live(self):
        if self.live is not None:
            return
        interface = self.iface_combo.currentData()
        if not interface:
            QMessageBox.warning(self, "Live Capture", "Pilih adapter dulu.")
            return
        self.live_packets = []
        self.live_start = time.time()
        out = Path(tempfile.gettempdir()) / "cyberhunt_live_capture.pcap"
        try:
            self.live = live_capture.LiveCapture(
                interface,
                filter_text=self.live_filter.text().strip(),
                on_batch=self.live_bridge.batch.emit,
                output_path=str(out),
            )
            self.live.start()
        except Exception as exc:  # noqa: BLE001
            self.live = None
            QMessageBox.critical(self, "Live Capture gagal", str(exc))
            return
        self.live_start_button.setEnabled(False)
        self.live_stop_button.setEnabled(True)
        self.file_label.setText(f"Live: {self.iface_combo.currentText()}")
        self.live_status.setText("Merekam trafik... klik Live Stop untuk analisis.")

    def stop_live(self):
        if self.live is None:
            return
        try:
            path = self.live.stop()
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Live Capture", str(exc))
            path = ""
        self.live = None
        self.live_start_button.setEnabled(True)
        self.live_stop_button.setEnabled(False)
        self.live_status.setText(f"Rekam selesai: {path or 'file tidak tersedia'}")
        if path and Path(path).exists():
            self.file_label.setText(Path(path).name)
            self.worker = PcapLoadWorker(path, self)
            self.worker.finished.connect(self._loaded)
            self.worker.failed.connect(
                lambda msg: QMessageBox.critical(self, "Analisis gagal", msg)
            )
            self.worker.start()

    def _on_live_batch(self, batch: object):
        if self.live is None or not isinstance(batch, list) or not batch:
            return
        linktype = self.live.linktype
        start_index = len(self.live_packets) + 1
        for offset, item in enumerate(batch):
            if len(self.live_packets) >= 50_000:
                break
            try:
                timestamp, raw = item
                packet = pcap_analyzer.packet_from_frame(
                    start_index + offset, timestamp, raw, linktype
                )
            except Exception:  # noqa: BLE001
                continue
            self.live_packets.append(packet)
        duration = max(0.001, time.time() - self.live_start)
        packets = self.live_packets
        syn = sum(1 for p in packets if "S" in p.flags and "A" not in p.flags)
        pps = len(packets) / duration
        total_bytes = sum(p.length for p in packets)
        alerts = []
        if pps > 5000:
            alerts.append(("critical", f"Flood trafik: {pps:,.0f} pps"))
        if syn > 1000:
            alerts.append(("critical", f"SYN flood: {syn:,} SYN tanpa ACK"))
        self.card_packets.value_label.setText(f"{len(packets):,}")
        self.card_rate.value_label.setText(f"{pps:,.0f}")
        self.card_bandwidth.value_label.setText(f"{total_bytes / duration / 1024:,.0f} KB/s")
        self.card_syn.value_label.setText(f"{syn:,}")
        self.card_alerts.value_label.setText(str(len(alerts)))
        self.table.setRowCount(len(alerts))
        for row, (level, message) in enumerate(alerts):
            self.table.setItem(row, 0, QTableWidgetItem(level))
            self.table.setItem(row, 1, QTableWidgetItem(message))

    def open_pcap(self):
        path, _ = QFileDialog.getOpenFileName(
            self, "Buka PCAP", "", "PCAP (*.pcap *.pcapng *.cap)"
        )
        if not path:
            return
        self.file_label.setText(Path(path).name)
        self.progress.setRange(0, 1)
        self.progress.setValue(0)
        self.worker = PcapLoadWorker(path, self)
        self.worker.progress.connect(
            lambda done, total: self.progress.setRange(0, max(1, total)) or
            self.progress.setValue(done)
        )
        self.worker.finished.connect(self._loaded)
        self.worker.failed.connect(
            lambda msg: QMessageBox.critical(self, "Gagal membaca PCAP", msg)
        )
        self.worker.start()

    def _loaded(self, analysis):
        self.analysis = analysis
        self.progress.setValue(self.progress.maximum())
        packets = analysis.packets
        duration = max(0.001, analysis.end_time - analysis.start_time)
        pps = len(packets) / duration
        bps = analysis.total_bytes / duration
        syn = sum(
            1 for p in packets
            if "S" in p.flags and "A" not in p.flags
        )
        udp_ports = Counter(p.dport for p in packets if p.proto == "UDP")
        top_port, top_count = udp_ports.most_common(1)[0] if udp_ports else (0, 0)

        self.card_packets.value_label.setText(f"{len(packets):,}")
        self.card_rate.value_label.setText(f"{pps:,.0f}")
        self.card_bandwidth.value_label.setText(
            f"{bps / 1024:,.0f} KB/s" if bps < 1024 * 1024
            else f"{bps / 1024 / 1024:,.1f} MB/s"
        )
        self.card_syn.value_label.setText(f"{syn:,}")

        findings = list(analysis.findings)
        if pps > 5000:
            findings.insert(0, pcap_analyzer.PcapFinding(
                level="critical",
                title="Kemungkinan flood trafik",
                detail=f"{pps:,.0f} paket/detik melebihi ambang 5.000 pps.",
                packet_index=0, timestamp=analysis.start_time,
            ))
        if syn > 1000 and duration < 60:
            findings.insert(0, pcap_analyzer.PcapFinding(
                level="critical",
                title="Kemungkinan SYN flood",
                detail=f"{syn:,} SYN tanpa ACK dalam {duration:.1f} detik.",
                packet_index=0, timestamp=analysis.start_time,
            ))
        if top_count > 500 and top_port:
            findings.insert(0, pcap_analyzer.PcapFinding(
                level="warning",
                title="Konsentrasi UDP tinggi",
                detail=f"{top_count:,} paket UDP ke port {top_port} — periksa amplifikasi DDoS.",
                packet_index=0, timestamp=analysis.start_time,
            ))

        self.card_alerts.value_label.setText(str(len(findings)))
        self.table.setRowCount(len(findings))
        for row, finding in enumerate(findings):
            values = (
                finding.level, finding.title, finding.detail,
                str(finding.packet_index or "-"),
            )
            for column, value in enumerate(values):
                self.table.setItem(row, column, QTableWidgetItem(str(value)))
        self.summary_label.setText(
            f"Durasi {duration:.1f}s · {analysis.total_bytes:,} byte · "
            f"{len(analysis.conversations)} conversasi · "
            f"{len(analysis.credentials)} kredensial cleartext"
        )

    def export_json(self):
        if self.analysis is None:
            QMessageBox.information(self, "Export", "Buka PCAP dulu.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Export analisis", "traffic_analysis.json", "JSON (*.json)"
        )
        if not path:
            return
        try:
            pcap_analyzer.export_json(path, self.analysis)
            QMessageBox.information(self, "Export", f"Tersimpan: {path}")
        except OSError as exc:
            QMessageBox.critical(self, "Export gagal", str(exc))

    def shutdown(self):
        if self.live is not None:
            try:
                self.live.stop()
            except Exception:  # noqa: BLE001
                pass
            self.live = None
        if self.worker is not None and self.worker.isRunning():
            self.worker.wait(2000)
