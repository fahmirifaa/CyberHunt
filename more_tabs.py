"""CyberHunt v5.1 — 4 tab tambahan: Database Port, Inspector, Reports, Settings."""

from __future__ import annotations

import json
from datetime import datetime

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDoubleSpinBox,
    QFileDialog, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMessageBox,
    QPlainTextEdit,
    QPushButton, QSpinBox, QTableWidget, QTableWidgetItem, QTextBrowser,
    QVBoxLayout, QWidget,
)

import history
import http_tools
import report
from ports_db import CVE_REFERENCES, PORTS, RISK_COLORS, UDP_PORTS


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


class PortDatabaseTab(QWidget):
    """Cari dan baca seluruh entri database port (TCP + UDP)."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.rows: list[dict] = []
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(8)

        top = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Cari port, layanan, kategori, atau risiko…")
        self.search.textChanged.connect(self._refresh)
        self.proto_combo = QComboBox()
        self.proto_combo.addItems(["Semua", "TCP", "UDP"])
        self.proto_combo.currentIndexChanged.connect(self._refresh)
        self.risk_combo = QComboBox()
        self.risk_combo.addItems(["Semua", "Tinggi", "Sedang", "Rendah", "Info"])
        self.risk_combo.currentIndexChanged.connect(self._refresh)
        copy_button = QPushButton("Salin detail")
        copy_button.clicked.connect(self._copy_detail)
        top.addWidget(self.search, 1)
        top.addWidget(self.proto_combo)
        top.addWidget(self.risk_combo)
        top.addWidget(copy_button)
        root.addLayout(top)

        self.table = _table(["Port", "Layanan", "Kategori", "Risiko", "Ringkasan"])
        self.table.itemSelectionChanged.connect(self._show_detail)
        root.addWidget(self.table, 1)
        self.detail = QTextBrowser()
        self.detail.setMaximumHeight(230)
        root.addWidget(self.detail)

        self._load_rows()
        self._refresh()

    def _load_rows(self):
        self.rows = []
        for port, info in sorted(PORTS.items()):
            self.rows.append(dict(port=port, proto="TCP", **info))
        for port, info in sorted(UDP_PORTS.items()):
            self.rows.append(dict(port=port, proto="UDP", **info))

    def _refresh(self):
        text = self.search.text().strip().lower()
        proto = self.proto_combo.currentText()
        risk = self.risk_combo.currentText()
        rows = []
        for entry in self.rows:
            if proto != "Semua" and entry["proto"] != proto:
                continue
            if risk != "Semua" and entry.get("risk") != risk:
                continue
            haystack = " ".join([
                str(entry["port"]), entry["proto"], entry.get("service", ""),
                entry.get("category", ""), entry.get("risk", ""),
                entry.get("summary", ""),
            ]).lower()
            if text and text not in haystack:
                continue
            rows.append(entry)
        self.table.setRowCount(len(rows))
        for row, entry in enumerate(rows):
            values = (
                f"{entry['port']}/{entry['proto']}",
                entry.get("service", "-"), entry.get("category", "-"),
                entry.get("risk", "-"), entry.get("summary", "-"),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                item.setToolTip(str(value))
                self.table.setItem(row, column, item)
        self._visible = rows
        if rows:
            self.table.selectRow(0)

    def _show_detail(self):
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            return
        entry = getattr(self, "_visible", [])[rows[0].row()]
        color = RISK_COLORS.get(entry.get("risk"), "#64748b")
        risks = "".join(f"<li>{item}</li>" for item in entry.get("risks", []))
        prevention = "".join(
            f"<li>{item}</li>" for item in entry.get("prevention", [])
        )
        cves = CVE_REFERENCES.get(entry["port"], [])
        cve_html = ""
        if cves:
            cve_html = "<h3>Referensi CVE historis</h3><ul>" + "".join(
                f"<li><b>{cve}</b> — {note}</li>" for cve, note in cves
            ) + "</ul>"
        self.detail.setHtml(f"""
        <div style="font-family:'Segoe UI'; color:#e2e8f0;">
          <h2>{entry['port']}/{entry['proto']} — {entry.get('service','-')}</h2>
          <p><b style="color:{color}">Risiko {entry.get('risk','-')}</b> ·
             Kategori: {entry.get('category','-')}</p>
          <p>{entry.get('what','')}</p>
          <h3>Kemungkinan risiko</h3><ul>{risks}</ul>
          <h3>Pencegahan</h3><ul>{prevention}</ul>
          {cve_html}
        </div>
        """)

    def _copy_detail(self):
        rows = self.table.selectionModel().selectedRows()
        if not rows:
            QMessageBox.information(self, "Salin", "Pilih satu port dulu.")
            return
        entry = self._visible[rows[0].row()]
        text = (
            f"{entry['port']}/{entry['proto']} — {entry.get('service','-')}\n"
            f"Risiko: {entry.get('risk','-')} | Kategori: {entry.get('category','-')}\n"
            f"{entry.get('summary','')}\n\n"
            "Risiko:\n" + "\n".join(f"- {x}" for x in entry.get("risks", [])) +
            "\n\nPencegahan:\n" +
            "\n".join(f"- {x}" for x in entry.get("prevention", []))
        )
        QApplication.clipboard().setText(text)
        QMessageBox.information(self, "Salin", "Detail port disalin ke clipboard.")


class InspectorTab(QWidget):
    """Parse request/response mentah jadi header + body."""

    def __init__(self, window, parent=None):
        super().__init__(parent)
        self.window = window
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(8)

        top = QHBoxLayout()
        request_button = QPushButton("Parse Request")
        request_button.setObjectName("primary")
        request_button.clicked.connect(lambda: self._parse("request"))
        response_button = QPushButton("Parse Response")
        response_button.clicked.connect(lambda: self._parse("response"))
        repeater_button = QPushButton("Ambil dari Repeater")
        repeater_button.clicked.connect(self._from_repeater)
        clear_button = QPushButton("Bersihkan")
        clear_button.clicked.connect(self._clear)
        for button in (request_button, response_button, repeater_button, clear_button):
            top.addWidget(button)
        top.addStretch(1)
        root.addLayout(top)

        self.input_edit = QPlainTextEdit()
        self.input_edit.setPlaceholderText(
            "Tempel request atau response mentah di sini…"
        )
        self.input_edit.setMaximumHeight(180)
        root.addWidget(QLabel("Teks mentah"))
        root.addWidget(self.input_edit)

        self.info = QLabel("Belum ada data.")
        self.info.setObjectName("subtitle")
        root.addWidget(self.info)
        self.table = _table(["Header", "Nilai"])
        root.addWidget(self.table, 1)
        root.addWidget(QLabel("Body"))
        self.body_edit = QPlainTextEdit()
        self.body_edit.setReadOnly(True)
        root.addWidget(self.body_edit, 1)

    def _parse(self, kind: str):
        text = self.input_edit.toPlainText()
        lines = text.replace("\r\n", "\n").split("\n")
        if not lines or not lines[0].strip():
            QMessageBox.warning(self, "Inspector", "Isi teks mentah dulu.")
            return
        first = lines[0].strip()
        headers: dict[str, str] = {}
        index = 1
        while index < len(lines) and lines[index].strip():
            if ":" in lines[index]:
                key, value = lines[index].split(":", 1)
                headers[key.strip()] = value.strip()
            index += 1
        body = "\n".join(lines[index + 1:]) if index < len(lines) else ""
        if kind == "request" and headers:
            headers = http_tools.parse_headers_text(
                "\n".join(f"{k}: {v}" for k, v in headers.items())
            ) or headers
        self.table.setRowCount(len(headers))
        for row, (key, value) in enumerate(headers.items()):
            self.table.setItem(row, 0, QTableWidgetItem(str(key)))
            self.table.setItem(row, 1, QTableWidgetItem(str(value)))
        self.body_edit.setPlainText(body)
        self.info.setText(f"{kind.upper()} · {first} · {len(headers)} header")

    def _from_repeater(self):
        tab = getattr(self.window, "repeater_tab", None)
        if tab is None:
            QMessageBox.warning(self, "Inspector", "Tab Repeater tidak tersedia.")
            return
        text = tab.response_edit.toPlainText()
        if not text or text.startswith("Mengirim"):
            QMessageBox.information(self, "Inspector", "Belum ada respons di Repeater.")
            return
        self.input_edit.setPlainText(text)
        self._parse("response")

    def _clear(self):
        self.input_edit.clear()
        self.body_edit.clear()
        self.table.setRowCount(0)
        self.info.setText("Belum ada data.")


class ReportsTab(QWidget):
    """Riwayat scan lokal + export laporan dari hasil scan saat ini."""

    def __init__(self, window, parent=None):
        super().__init__(parent)
        self.window = window
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(8)

        top = QHBoxLayout()
        refresh = QPushButton("Refresh Riwayat")
        refresh.clicked.connect(self._refresh)
        for label, slot in (
            ("Export HTML", lambda: self._export("html")),
            ("Export CSV", lambda: self._export("csv")),
            ("Export JSON", lambda: self._export("json")),
            ("Export Nmap XML", lambda: self._export("xml")),
        ):
            button = QPushButton(label)
            button.clicked.connect(slot)
            top.addWidget(button)
        top.insertWidget(0, refresh)
        root.addLayout(top)

        self.table = _table(["Target", "IP", "Waktu", "Grade", "Skor", "Port"])
        root.addWidget(self.table, 1)
        self.info = QLabel("Export memakai hasil scan yang sedang aktif.")
        self.info.setObjectName("subtitle")
        root.addWidget(self.info)
        self._refresh()

    def _refresh(self):
        entries = []
        for path in sorted(history.data_dir().glob("*.json"), reverse=True):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            entries.append(data)
        self.table.setRowCount(len(entries))
        for row, data in enumerate(entries):
            values = (
                data.get("target", "-"), data.get("ip", "-"),
                data.get("timestamp", "-"), data.get("grade", "-"),
                str(data.get("score", "-")), str(len(data.get("ports", []))),
            )
            for column, value in enumerate(values):
                self.table.setItem(row, column, QTableWidgetItem(str(value)))
        self.info.setText(
            f"{len(entries)} riwayat scan · export memakai hasil scan aktif "
            f"({len(getattr(self.window, 'results', []))} port)."
        )

    def _export(self, kind: str):
        results = getattr(self.window, "results", [])
        if not results:
            QMessageBox.warning(self, "Export", "Jalankan scan dulu.")
            return
        target = getattr(self.window, "scan_target", "") or "target"
        ip = getattr(self.window, "scan_ip", "") or "-"
        started = getattr(self.window, "started_at", None) or datetime.now()
        duration = getattr(self.window, "duration", 0.0)
        scanned = len(results)
        public = getattr(self.window, "is_public", False)
        suffix, pattern = {
            "html": ("html", "Laporan HTML (*.html)"),
            "csv": ("csv", "CSV (*.csv)"),
            "json": ("json", "JSON (*.json)"),
            "xml": ("xml", "Nmap XML (*.xml)"),
        }[kind]
        path, _ = QFileDialog.getSaveFileName(
            self, f"Export {kind.upper()}", f"cyberhunt_report.{suffix}", pattern
        )
        if not path:
            return
        try:
            if kind == "html":
                report.export_html(path, target, ip, started, duration,
                                   scanned, results, public)
            elif kind == "csv":
                report.export_csv(path, results)
            elif kind == "json":
                report.export_json(path, target, ip, started, duration,
                                   scanned, 0.5, results, public)
            else:
                report.export_nmap_xml(path, target, ip, started, duration, results)
            QMessageBox.information(self, "Export", f"Tersimpan: {path}")
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Export gagal", str(exc))


class SettingsTab(QWidget):
    """Simpan preferensi scan dengan QSettings, lalu terapkan ke Scanner."""

    def __init__(self, window, parent=None):
        super().__init__(parent)
        self.window = window
        self.settings = QSettings("CyberHunt", "CyberHunt v5.1")
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 16)
        root.setSpacing(10)

        self.threads = QSpinBox()
        self.threads.setRange(10, 500)
        self.threads.setSingleStep(10)
        self.timeout = QDoubleSpinBox()
        self.timeout.setRange(0.1, 10.0)
        self.timeout.setSingleStep(0.1)
        self.banner = QCheckBox("Ambil banner")
        self.deep = QCheckBox("Deep inspection")
        self.udp = QCheckBox("Scan UDP")
        self.waf = QCheckBox("Mode WAF-safe saat scan")
        self.verify = QCheckBox("Validasi TLS di Fuzzer")

        rows = [
            ("Threads", self.threads), ("Timeout (detik)", self.timeout),
            ("Banner", self.banner), ("Deep inspection", self.deep),
            ("UDP", self.udp), ("WAF-safe", self.waf),
            ("Validasi TLS", self.verify),
        ]
        form = QVBoxLayout()
        for label, widget in rows:
            row = QHBoxLayout()
            row.addWidget(QLabel(label))
            row.addWidget(widget)
            row.addStretch(1)
            form.addLayout(row)
        root.addLayout(form)

        buttons = QHBoxLayout()
        save = QPushButton("Simpan")
        save.setObjectName("primary")
        save.clicked.connect(self.save)
        load = QPushButton("Muat")
        load.clicked.connect(self.load)
        reset = QPushButton("Reset")
        reset.clicked.connect(self.reset)
        apply = QPushButton("Terapkan ke Scanner")
        apply.clicked.connect(self.apply)
        for button in (save, load, reset, apply):
            buttons.addWidget(button)
        buttons.addStretch(1)
        root.addLayout(buttons)
        self.info = QLabel("Preferensi disimpan lokal di QSettings.")
        self.info.setObjectName("subtitle")
        root.addWidget(self.info)
        root.addStretch(1)
        self.load()

    def save(self):
        self.settings.setValue("threads", self.threads.value())
        self.settings.setValue("timeout", self.timeout.value())
        for key, widget in (
            ("banner", self.banner), ("deep", self.deep), ("udp", self.udp),
            ("waf", self.waf), ("verify", self.verify),
        ):
            self.settings.setValue(key, widget.isChecked())
        self.settings.sync()
        self.info.setText("Preferensi tersimpan.")

    def load(self):
        self.threads.setValue(int(self.settings.value("threads", 250)))
        self.timeout.setValue(float(self.settings.value("timeout", 0.5)))
        for key, widget, default in (
            ("banner", self.banner, True), ("deep", self.deep, True),
            ("udp", self.udp, False), ("waf", self.waf, False),
            ("verify", self.verify, True),
        ):
            widget.setChecked(
                str(self.settings.value(key, default)).lower() == "true"
            )
        self.info.setText("Preferensi dimuat.")

    def reset(self):
        for key in ("threads", "timeout", "banner", "deep", "udp", "waf", "verify"):
            self.settings.remove(key)
        self.settings.sync()
        self.load()
        self.info.setText("Preferensi dikembalikan ke default.")

    def apply(self):
        window = self.window
        window.threads_spin.setValue(self.threads.value())
        index = window.timeout_combo.findData(self.timeout.value())
        if index >= 0:
            window.timeout_combo.setCurrentIndex(index)
        window.banner_check.setChecked(self.banner.isChecked())
        window.deep_check.setChecked(self.deep.isChecked())
        window.udp_check.setChecked(self.udp.isChecked())
        window.mode_combo.setCurrentIndex(1 if self.waf.isChecked() else 0)
        fuzzer = getattr(window, "fuzzer_tab", None)
        if fuzzer is not None:
            fuzzer.verify_check.setChecked(self.verify.isChecked())
        window.switch_tab("scanner")
        self.info.setText("Preferensi diterapkan ke Scanner/Fuzzer.")
