"""CyberHunt v5.1 — Crypto Lab: hash, HMAC, Fernet, RSA/EC, JWT, dan CA/cert."""

from __future__ import annotations

import base64
import hashlib
import hmac as hmac_lib
import ipaddress
import json
import secrets
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from PySide6.QtWidgets import (
    QComboBox, QFileDialog, QHBoxLayout, QLabel, QMessageBox, QPlainTextEdit,
    QPushButton, QTabWidget, QVBoxLayout, QWidget,
)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _row(*widgets) -> QHBoxLayout:
    layout = QHBoxLayout()
    for widget in widgets:
        layout.addWidget(widget)
    return layout


def _text(height: int = 90) -> QPlainTextEdit:
    edit = QPlainTextEdit()
    edit.setMinimumHeight(height)
    return edit


class HashTab(QWidget):
    HASHES = {
        "MD5": hashlib.md5,
        "SHA1": hashlib.sha1,
        "SHA256": hashlib.sha256,
        "SHA512": hashlib.sha512,
        "BLAKE2b": hashlib.blake2b,
        "SHA3-256": hashlib.sha3_256,
    }

    def __init__(self):
        super().__init__()
        root = QVBoxLayout(self)
        self.algo = QComboBox()
        self.algo.addItems(list(self.HASHES))
        self.input = _text()
        self.key = QPushButton("Hash")

        self.hmac_key = QPlainTextEdit()
        self.hmac_key.setMaximumHeight(50)
        self.hmac_key.setPlaceholderText("Kunci HMAC (opsional)")
        self.hmac_button = QPushButton("HMAC")
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.file_button = QPushButton("Hash File")
        self.copy_button = QPushButton("Salin Hasil")

        self.hash_button = self.key
        self.hash_button.clicked.connect(self._hash)
        self.hmac_button.clicked.connect(self._hmac)
        self.file_button.clicked.connect(self._hash_file)
        self.copy_button.clicked.connect(self._copy)

        root.addLayout(_row(QLabel("Algoritma"), self.algo, self.hash_button,
                            self.hmac_button, self.file_button, self.copy_button))
        root.addWidget(QLabel("Teks"))
        root.addWidget(self.input)
        root.addWidget(QLabel("Kunci HMAC"))
        root.addWidget(self.hmac_key)
        root.addWidget(QLabel("Hasil"))
        root.addWidget(self.output, 1)

    def _digest(self, data: bytes) -> "object":
        return self.HASHES[self.algo.currentText()]()

    def _hash(self):
        data = self.input.toPlainText().encode()
        digest = self.HASHES[self.algo.currentText()]()
        digest.update(data)
        self.output.setPlainText(digest.hexdigest())

    def _hmac(self):
        data = self.input.toPlainText().encode()
        key = self.hmac_key.toPlainText().encode()
        if not key:
            QMessageBox.warning(self, "HMAC", "Isi kunci HMAC dulu.")
            return
        algorithm = {
            "MD5": hashlib.md5, "SHA1": hashlib.sha1, "SHA256": hashlib.sha256,
            "SHA512": hashlib.sha512, "BLAKE2b": hashlib.blake2b,
            "SHA3-256": hashlib.sha3_256,
        }[self.algo.currentText()]
        result = hmac_lib.new(key, data, algorithm).hexdigest()
        self.output.setPlainText(result)

    def _hash_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Pilih file")
        if not path:
            return
        try:
            digest = self.HASHES[self.algo.currentText()]()
            with open(path, "rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            self.output.setPlainText(
                f"{Path(path).name}: {digest.hexdigest()}"
            )
        except OSError as exc:
            QMessageBox.critical(self, "Hash file", str(exc))

    def _copy(self):
        from PySide6.QtWidgets import QApplication
        QApplication.clipboard().setText(self.output.toPlainText())


class FernetTab(QWidget):
    def __init__(self):
        super().__init__()
        root = QVBoxLayout(self)
        self.key = QPlainTextEdit()
        self.key.setMaximumHeight(55)
        self.plaintext = _text()
        self.ciphertext = _text()
        self.generate = QPushButton("Buat Key")
        self.encrypt = QPushButton("Enkrip")
        self.decrypt = QPushButton("Dekrip")
        root.addLayout(_row(self.generate, self.encrypt, self.decrypt))
        root.addWidget(QLabel("Key (Fernet)"))
        root.addWidget(self.key)
        root.addWidget(QLabel("Plaintext"))
        root.addWidget(self.plaintext)
        root.addWidget(QLabel("Ciphertext"))
        root.addWidget(self.ciphertext, 1)
        self.generate.clicked.connect(self._new_key)
        self.encrypt.clicked.connect(self._encrypt)
        self.decrypt.clicked.connect(self._decrypt)

    def _fernet(self) -> Fernet:
        key = self.key.toPlainText().strip().encode()
        if not key:
            raise ValueError("Isi key Fernet dulu (klik Buat Key).")
        return Fernet(key)

    def _new_key(self):
        self.key.setPlainText(Fernet.generate_key().decode())

    def _encrypt(self):
        try:
            token = self._fernet().encrypt(
                self.plaintext.toPlainText().encode()
            )
            self.ciphertext.setPlainText(token.decode())
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Enkrip", str(exc))

    def _decrypt(self):
        try:
            data = self._fernet().decrypt(
                self.ciphertext.toPlainText().strip().encode()
            )
            self.plaintext.setPlainText(data.decode(errors="replace"))
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Dekrip", str(exc))


class KeyTab(QWidget):
    def __init__(self):
        super().__init__()
        root = QVBoxLayout(self)
        self.type_combo = QComboBox()
        self.type_combo.addItems(["RSA-2048", "EC P-256"])
        self.generate = QPushButton("Buat Pasangan Kunci")
        self.private = _text(120)
        self.public = _text(120)
        self.message = QPlainTextEdit()
        self.message.setMaximumHeight(55)
        self.sign = QPushButton("Tanda Tangan")
        self.verify = QPushButton("Verifikasi")
        self.signature = QPlainTextEdit()
        self.signature.setMaximumHeight(55)
        self.status = QLabel("Status: -")

        root.addLayout(_row(self.type_combo, self.generate, self.sign, self.verify))
        root.addWidget(QLabel("Private PEM"))
        root.addWidget(self.private)
        root.addWidget(QLabel("Public PEM"))
        root.addWidget(self.public)
        root.addWidget(QLabel("Pesan"))
        root.addWidget(self.message)
        root.addWidget(QLabel("Signature (base64)"))
        root.addWidget(self.signature)
        root.addWidget(self.status)
        self.generate.clicked.connect(self._generate)
        self.sign.clicked.connect(self._sign)
        self.verify.clicked.connect(self._verify)

    def _private_key(self):
        return serialization.load_pem_private_key(
            self.private.toPlainText().encode(), password=None
        )

    def _public_key(self):
        return serialization.load_pem_public_key(
            self.public.toPlainText().encode()
        )

    def _generate(self):
        if self.type_combo.currentText().startswith("RSA"):
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        else:
            key = ec.generate_private_key(ec.SECP256R1())
        private_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode()
        public_pem = key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode()
        self.private.setPlainText(private_pem)
        self.public.setPlainText(public_pem)
        self.status.setText("Status: kunci dibuat")

    def _sign(self):
        try:
            key = self._private_key()
            data = self.message.toPlainText().encode()
            if isinstance(key, rsa.RSAPrivateKey):
                signature = key.sign(
                    data, padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH,
                    ), hashes.SHA256(),
                )
            else:
                signature = key.sign(data, ec.ECDSA(hashes.SHA256()))
            self.signature.setPlainText(base64.b64encode(signature).decode())
            self.status.setText("Status: berhasil ditanda tangani")
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Tanda tangan", str(exc))

    def _verify(self):
        try:
            key = self._public_key()
            data = self.message.toPlainText().encode()
            signature = base64.b64decode(self.signature.toPlainText().strip())
            if isinstance(key, rsa.RSAPublicKey):
                key.verify(
                    signature, data,
                    padding.PSS(
                        mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH,
                    ), hashes.SHA256(),
                )
            else:
                key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
            self.status.setText("Status: VALID ✓")
        except Exception as exc:  # noqa: BLE001
            self.status.setText(f"Status: INVALID ({type(exc).__name__})")


class CertTab(QWidget):
    def __init__(self):
        super().__init__()
        root = QVBoxLayout(self)
        self.cn = QPlainTextEdit()
        self.cn.setMaximumHeight(45)
        self.cn.setPlainText("CyberHunt Local CA")
        self.sans = QPlainTextEdit()
        self.sans.setMaximumHeight(45)
        self.sans.setPlainText("localhost, 127.0.0.1, ::1")
        self.ca_cert = _text(100)
        self.ca_key = _text(100)
        self.leaf_cert = _text(100)
        self.leaf_key = _text(100)
        self.info = QPlainTextEdit()
        self.info.setReadOnly(True)

        buttons = QHBoxLayout()
        self.make_ca = QPushButton("Buat CA")
        self.make_leaf = QPushButton("Buat Cert Leaf")
        self.inspect = QPushButton("Periksa PEM")
        self.save_pem = QPushButton("Simpan PEM")
        self.save_p12 = QPushButton("Simpan PKCS12")
        for button in (self.make_ca, self.make_leaf, self.inspect,
                       self.save_pem, self.save_p12):
            buttons.addWidget(button)
        root.addLayout(buttons)
        root.addWidget(QLabel("CA Common Name"))
        root.addWidget(self.cn)
        root.addWidget(QLabel("SAN leaf (pisah koma)"))
        root.addWidget(self.sans)
        root.addWidget(QLabel("CA Certificate / Key"))
        root.addWidget(self.ca_cert)
        root.addWidget(self.ca_key)
        root.addWidget(QLabel("Leaf Certificate / Key"))
        root.addWidget(self.leaf_cert)
        root.addWidget(self.leaf_key)
        root.addWidget(QLabel("Info sertifikat"))
        root.addWidget(self.info, 1)
        root.addWidget(QLabel(
            "Catatan: untuk lab/pengujian lokal. Jangan install CA buatan ke trust store "
            "sistem kecuali Anda memang menguasai mesin tersebut."
        ))

        self.make_ca.clicked.connect(self._make_ca)
        self.make_leaf.clicked.connect(self._make_leaf)
        self.inspect.clicked.connect(self._inspect)
        self.save_pem.clicked.connect(self._save_pem)
        self.save_p12.clicked.connect(self._save_p12)

    def _name(self, common: str) -> x509.Name:
        return x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ID"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CyberHunt Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, common),
        ])

    def _make_ca(self):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = self._name(self.cn.toPlainText().strip() or "CyberHunt Local CA")
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=825))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, content_commitment=False,
                    key_encipherment=False, data_encipherment=False,
                    key_agreement=False, key_cert_sign=True, crl_sign=True,
                    encipher_only=False, decipher_only=False,
                ), critical=True,
            )
            .sign(key, hashes.SHA256())
        )
        self.ca_cert.setPlainText(
            cert.public_bytes(serialization.Encoding.PEM).decode()
        )
        self.ca_key.setPlainText(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ).decode()
        )
        self.info.setPlainText(f"CA dibuat: {subject.rfc4514_string()}")

    def _leaf_key(self):
        return serialization.load_pem_private_key(
            self.ca_key.toPlainText().encode(), password=None
        )

    def _make_leaf(self):
        if not self.ca_cert.toPlainText().strip():
            QMessageBox.warning(self, "Cert Leaf", "Buat CA dulu.")
            return
        ca_cert = x509.load_pem_x509_certificate(
            self.ca_cert.toPlainText().encode()
        )
        ca_key = self._leaf_key()
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        common = self.cn.toPlainText().strip() or "localhost"
        now = datetime.now(timezone.utc)
        builder = (
            x509.CertificateBuilder()
            .subject_name(self._name(common))
            .issuer_name(ca_cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=397))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
                critical=False,
            )
        )
        san_values = []
        for item in self.sans.toPlainText().split(","):
            item = item.strip()
            if not item:
                continue
            try:
                san_values.append(x509.IPAddress(ipaddress.ip_address(item)))
            except ValueError:
                san_values.append(x509.DNSName(item))
        if san_values:
            builder = builder.add_extension(
                x509.SubjectAlternativeName(san_values), critical=False
            )
        cert = builder.sign(ca_key, hashes.SHA256())
        self.leaf_cert.setPlainText(
            cert.public_bytes(serialization.Encoding.PEM).decode()
        )
        self.leaf_key.setPlainText(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ).decode()
        )
        self.info.setPlainText(f"Leaf dibuat untuk: {', '.join(str(s.value) for s in san_values)}")

    def _load_cert(self):
        text = self.leaf_cert.toPlainText().strip() or self.ca_cert.toPlainText().strip()
        if not text:
            raise ValueError("Tempel sertifikat PEM atau buat CA/leaf dulu.")
        return x509.load_pem_x509_certificate(text.encode())

    def _inspect(self):
        try:
            cert = self._load_cert()
            san = []
            try:
                san = [value.value for value in
                       cert.extensions.get_extension_for_class(
                           x509.SubjectAlternativeName
                       ).value]
            except x509.ExtensionNotFound:
                pass
            lines = [
                f"Subject      : {cert.subject.rfc4514_string()}",
                f"Issuer       : {cert.issuer.rfc4514_string()}",
                f"Serial       : {cert.serial_number:x}",
                f"Not before   : {cert.not_valid_before_utc}",
                f"Not after    : {cert.not_valid_after_utc}",
                f"Signature    : {cert.signature_algorithm_oid._name}",
                f"SHA256       : {cert.fingerprint(hashes.SHA256()).hex()}",
                f"SAN          : {', '.join(str(x) for x in san) or '-'}",
            ]
            self.info.setPlainText("\n".join(lines))
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "Periksa PEM", str(exc))

    def _save_pem(self):
        text = self.leaf_cert.toPlainText() or self.ca_cert.toPlainText()
        if not text:
            QMessageBox.warning(self, "Simpan", "Belum ada sertifikat.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Simpan PEM", "cyberhunt_cert.pem", "PEM (*.pem *.crt)"
        )
        if path:
            Path(path).write_text(text, encoding="utf-8")

    def _save_p12(self):
        if not self.leaf_cert.toPlainText() or not self.leaf_key.toPlainText():
            QMessageBox.warning(self, "Simpan", "Buat leaf cert dulu.")
            return
        path, _ = QFileDialog.getSaveFileName(
            self, "Simpan PKCS12", "cyberhunt_cert.p12", "PKCS12 (*.p12 *.pfx)"
        )
        if not path:
            return
        try:
            cert = x509.load_pem_x509_certificate(
                self.leaf_cert.toPlainText().encode()
            )
            key = serialization.load_pem_private_key(
                self.leaf_key.toPlainText().encode(), password=None
            )
            from cryptography.hazmat.primitives.serialization.pkcs12 import (
                serialize_key_and_certificates,
            )
            data = serialize_key_and_certificates(
                b"cyberhunt", key, cert, None,
                serialization.BestAvailableEncryption(b"cyberhunt"),
            )
            Path(path).write_bytes(data)
            QMessageBox.information(
                self, "PKCS12", "Tersimpan. Password default: cyberhunt"
            )
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "PKCS12", str(exc))


class JwtTab(QWidget):
    def __init__(self):
        super().__init__()
        root = QVBoxLayout(self)
        self.token = _text(100)
        self.secret = QPlainTextEdit()
        self.secret.setMaximumHeight(45)
        self.secret.setPlaceholderText("Secret untuk verifikasi HMAC (opsional)")
        self.decode = QPushButton("Decode")
        self.verify = QPushButton("Verifikasi HMAC")
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        root.addLayout(_row(self.decode, self.verify))
        root.addWidget(QLabel("Token JWT"))
        root.addWidget(self.token)
        root.addWidget(QLabel("Secret"))
        root.addWidget(self.secret)
        root.addWidget(QLabel("Hasil"))
        root.addWidget(self.output, 1)
        self.decode.clicked.connect(self._decode)
        self.verify.clicked.connect(self._verify)

    def _parts(self):
        parts = self.token.toPlainText().strip().split(".")
        if len(parts) != 3:
            raise ValueError("JWT harus punya 3 bagian: header.payload.signature")
        return parts

    def _decode(self):
        try:
            header, payload, _ = self._parts()
            result = {
                "header": json.loads(_b64url_decode(header)),
                "payload": json.loads(_b64url_decode(payload)),
            }
            self.output.setPlainText(
                json.dumps(result, indent=2, ensure_ascii=False)
            )
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "JWT", str(exc))

    def _verify(self):
        try:
            header, payload, signature = self._parts()
            secret = self.secret.toPlainText().encode()
            if not secret:
                QMessageBox.warning(self, "JWT", "Isi secret dulu.")
                return
            algorithm = json.loads(_b64url_decode(header)).get("alg", "HS256")
            if not algorithm.startswith("HS"):
                QMessageBox.warning(
                    self, "JWT", f"Algoritma {algorithm} tidak didukung di lab ini."
                )
                return
            digest = {
                "HS256": hashlib.sha256, "HS384": hashlib.sha384,
                "HS512": hashlib.sha512,
            }[algorithm]
            expected = _b64url(
                hmac_lib.new(secret, f"{header}.{payload}".encode(), digest).digest()
            )
            valid = secrets.compare_digest(expected, signature)
            self.output.setPlainText(
                f"Signature: {'VALID' if valid else 'INVALID'}\n"
                f"Alg: {algorithm}"
            )
        except Exception as exc:  # noqa: BLE001
            QMessageBox.critical(self, "JWT", str(exc))


class CryptoTab(QWidget):
    """Satu tab dengan 5 sub-fitur kriptografi yang semuanya jalan."""

    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 12, 12, 12)
        self.tabs = QTabWidget()
        self.hash_tab = HashTab()
        self.fernet_tab = FernetTab()
        self.key_tab = KeyTab()
        self.cert_tab = CertTab()
        self.jwt_tab = JwtTab()
        self.tabs.addTab(self.hash_tab, "Hash & HMAC")
        self.tabs.addTab(self.fernet_tab, "Fernet")
        self.tabs.addTab(self.key_tab, "RSA / EC")
        self.tabs.addTab(self.cert_tab, "CA & Certificate")
        self.tabs.addTab(self.jwt_tab, "JWT")
        root.addWidget(self.tabs)

    def shutdown(self):
        pass
