"""CyberHunt v5.1 — pusat bantuan kontekstual per tab."""

from __future__ import annotations

import html

from PySide6.QtWidgets import (
    QApplication, QDialog, QHBoxLayout, QPushButton, QTextBrowser, QVBoxLayout,
)

ORDER = [
    "scanner", "pcap", "repeater", "crawler", "proxy", "decoder",
    "comparer", "dashboard", "analyzer", "fuzzer", "traffic",
    "database", "inspector", "reports", "settings", "crypto", "mcp",
]

HELP: dict[str, dict] = {
    "scanner": dict(
        title="Scanner — Memindai Port",
        info=(
            "Memindai port TCP/UDP pada target, lalu mengidentifikasi layanan, "
            "versi, sertifikat TLS, header HTTP, CVE, dan skor risiko. "
            "Gunakan hanya pada sistem yang Anda miliki atau berwenang uji."
        ),
        steps=[
            "Isi TARGET dengan IP/host, misalnya 127.0.0.1.",
            "Pilih PROFIL: Cepat untuk uji, 100 populer, Web, atau kustom.",
            "Atur THREADS dan TIMEOUT. Untuk target di balik CDN, pilih Mode: WAF-safe.",
            "Centang Banner dan Deep inspection bila ingin detail service/TLS/HTTP.",
            "Klik Mulai Scan, lalu klik baris port untuk melihat penjelasan.",
        ],
        example=(
            "Target : 127.0.0.1\n"
            "Profil : 1-1024\n"
            "Threads: 250   Timeout: 0.5 detik\n"
            "Centang: Banner + Deep inspection\n"
            "Klik   : Mulai Scan\n\n"
            "Contoh hasil: 80/tcp HTTP 200, 443/tcp TLS, 3306/tcp MySQL."
        ),
    ),
    "pcap": dict(
        title="PCAP — Analisis Paket",
        info=(
            "Membaca file .pcap/.pcapng dan menampilkan paket, conversation, "
            "DNS, TLS SNI, HTTP, kredensial cleartext, dan Follow TCP Stream. "
            "Filter memakai sintaks mirip Wireshark."
        ),
        steps=[
            "Klik Buka PCAP dan pilih file .pcap atau .pcapng.",
            "Ketik filter pada kolom filter, lalu tekan Enter.",
            "Klik paket untuk melihat detail dan hexdump.",
            "Klik kanan paket TCP untuk Follow TCP Stream.",
            "Gunakan Export PCAP/CSV/JSON bila ingin menyimpan hasil."
        ],
        example=(
            "Filter : tcp and port == 80\n"
            "Filter : http or dns\n"
            "Filter : ip == 192.168.1.10\n"
            "Filter : contains == \"password\"\n\n"
            "Live capture tersedia lewat tombol Live Capture (butuh Npcap + Admin)."
        ),
    ),
    "repeater": dict(
        title="Repeater — Kirim Ulang Request",
        info=(
            "Mengirim request HTTP dengan method, header, dan body bebas. "
            "Berguna untuk menguji respons setelah mengubah satu bagian request. "
            "Riwayat request disimpan di tab ini."
        ),
        steps=[
            "Isi method (GET/POST) dan URL lengkap.",
            "Isi header satu per baris: Nama: nilai.",
            "Isi body untuk POST/PUT.",
            "Klik Send, lalu lihat status, header, dan body respons.",
            "Gunakan Load untuk mengambil request dari Proxy/Crawler/Fuzzer.",
        ],
        example=(
            "GET / HTTP/1.1\n"
            "Host: 127.0.0.1:8000\n"
            "User-Agent: CyberHunt/5.1\n\n"
            "Body (POST): q=test&page=1"
        ),
    ),
    "crawler": dict(
        title="Crawler — Penelusuran Web",
        info=(
            "Menelusuri link, form, dan script secara BFS dari satu URL awal. "
            "Menghormati robots.txt dan bisa diatur delay agar tidak membebani server."
        ),
        steps=[
            "Isi URL awal, misalnya http://127.0.0.1:8000/.",
            "Atur batas halaman dan kedalaman.",
            "Centang Hormati robots.txt dan isi delay (detik).",
            "Klik Mulai Crawl.",
            "Klik baris hasil untuk membuka di Repeater.",
        ],
        example=(
            "URL        : http://127.0.0.1:8000/\n"
            "Max halaman: 50\n"
            "Kedalaman  : 3\n"
            "Delay      : 0.5 detik\n\n"
            "Output: daftar URL, form, script, dan status tiap halaman."
        ),
    ),
    "proxy": dict(
        title="Proxy — Capture Traffic HTTP",
        info=(
            "Proxy lokal yang merekam request dan response. HTTPS hanya di-tunnel "
            "(CONNECT), tidak di-decrypt, jadi credential tidak diubah. "
            "Jalankan hanya untuk traffic yang Anda kuasai."
        ),
        steps=[
            "Klik Start Proxy. Perhatikan alamat listen (default 127.0.0.1:8080).",
            "Atur proxy di browser/HP ke alamat tersebut.",
            "Buka situs HTTP/HTTPS, lalu lihat tabel flow di tab Proxy.",
            "Klik flow untuk melihat request/response.",
            "Klik Kirim ke Repeater untuk memodifikasi request."
        ],
        example=(
            "Browser proxy: HTTP = 127.0.0.1:8080\n"
            "Buka         : http://127.0.0.1:8000/login\n"
            "Lalu lihat   : GET /login -> 200 OK\n\n"
            "Catatan: HTTPS tampil sebagai CONNECT host:443 (tunnel)."
        ),
    ),
    "decoder": dict(
        title="Decoder/Encoder — Ubah Teks",
        info=(
            "Mengubah teks antar format: Base64, Base64 URL, URL, Hex, HTML, JWT, "
            "ROT13, Binary, dan mengenali hash. Semua diproses lokal."
        ),
        steps=[
            "Pilih mode di combo, misalnya Base64 Decode.",
            "Tempel teks pada kolom input.",
            "Klik Process.",
            "Salin hasil dari kolom output.",
        ],
        example=(
            "Mode  : Base64 Decode\n"
            "Input : aGVsbG8=\n"
            "Output: hello\n\n"
            "Mode  : URL Encode\n"
            "Input : a b&c\n"
            "Output: a+b%26c"
        ),
    ),
    "comparer": dict(
        title="Comparer — Bandingkan Teks",
        info=(
            "Menampilkan perbedaan dua teks/request/response dengan pewarnaan. "
            "Berguna untuk melihat perubahan header, parameter, atau body."
        ),
        steps=[
            "Tempel teks pertama di kolom kiri.",
            "Tempel teks kedua di kolom kanan.",
            "Klik Compare.",
            "Lihat baris yang ditambah, dihapus, atau diubah.",
        ],
        example=(
            "Kiri  : a=1\nb=2\n"
            "Kanan : a=1\nb=3\n\n"
            "Hasil : baris b berubah dari 2 menjadi 3."
        ),
    ),
    "dashboard": dict(
        title="Dashboard — Ringkasan Scan",
        info=(
            "Menampilkan ringkasan hasil scan terakhir: target, jumlah port, "
            "skor risiko, temuan, serta jumlah TCP/UDP. Tombol di dashboard "
            "langsung memindah ke tab terkait."
        ),
        steps=[
            "Jalankan scan di tab Scanner.",
            "Buka tab Dashboard untuk melihat kartu ringkasan.",
            "Klik tombol Fuzzer/Analyzer/Traffic untuk lanjut kerja.",
        ],
        example=(
            "1. Scanner -> target 127.0.0.1 -> Mulai Scan\n"
            "2. Dashboard -> kartu 'Port terbuka' berjumlah 3\n"
            "3. Klik 'Analyzer' untuk rincian temuan."
        ),
    ),
    "analyzer": dict(
        title="Security Analyzer — Temuan & CVE",
        info=(
            "Mengubah hasil scan menjadi daftar temuan: level, port, layanan, "
            "judul, dan rekomendasi. CVE yang cocok dari versi juga masuk ke sini."
        ),
        steps=[
            "Jalankan scan di tab Scanner.",
            "Buka Security Analyzer, klik Refresh dari Scanner.",
            "Filter level Kritis/Peringatan/Info/CVE.",
            "Klik Export CSV untuk menyimpan daftar temuan.",
        ],
        example=(
            "Filter: Kritis\n"
            "Baris : 22/tcp | OpenSSH 7.4 | CVE-2018-15473\n"
            "Detail: versi rentan -> upgrade OpenSSH.\n\n"
            "Filter: CVE -> hanya menampilkan temuan bertanda CVE-."
        ),
    ),
    "fuzzer": dict(
        title="Intruder/Fuzzer — Uji Payload",
        info=(
            "Mengirim daftar payload ke satu parameter secara berurutan. "
            "Target lokal boleh ditulis apa saja; URL otomatis dinormalisasi. "
            "Target publik perlu centang konfirmasi. Validasi TLS aktif by default."
        ),
        steps=[
            "Isi TARGET: IP, host:port, domain, atau request mentah.",
            "Pilih method dan isi nama parameter.",
            "Tulis satu payload per baris.",
            "Atur delay agar server tidak overload.",
            "Klik Mulai Fuzz. Dobel-klik baris hasil untuk kirim ke Repeater.",
        ],
        example=(
            "Target   : 127.0.0.1:8000/\n"
            "Method   : GET     Parameter: q\n"
            "Payload  : test\n"
            "           admin\n"
            "           ' OR 1=1--\n"
            "Delay    : 0.2 detik\n\n"
            "Request mentah juga diterima:\n"
            "GET / HTTP/1.1\n"
            "Host: 127.0.0.1:8000"
        ),
    ),
    "traffic": dict(
        title="Traffic Monitor — Deteksi DDoS",
        info=(
            "Menganalisis PCAP atau menangkap trafik langsung (Npcap) untuk "
            "anomali: SYN flood, flood paket per detik, konsentrasi UDP, "
            "conversation, dan kredensial cleartext. Semua diproses lokal."
        ),
        steps=[
            "Buka PCAP, atau pilih adapter lalu klik Live Start untuk tangkap langsung.",
            "Klik Live Stop setelah selesai; file hasil dianalisis otomatis.",
            "Tunggu progress selesai.",
            "Lihat kartu Paket, Paket/detik, Bandwidth, SYN tanpa ACK, Alert.",
            "Klik baris alert untuk melihat detail.",
            "Klik Export analisis JSON bila ingin menyimpan.",
        ],
        example=(
            "Input : capture.pcap berisi 1.200 SYN ke port 80\n"
            "Hasil : SYN tanpa ACK = 1.200\n"
            "Alert : Kemungkinan SYN flood (kritis)\n\n"
            "Ambang: >5.000 paket/detik = kemungkinan flood trafik."
        ),
    ),
    "database": dict(
        title="Port Database — Cari Port",
        info=(
            "Daftar lengkap database CyberHunt: 96 port TCP dan 20 port UDP. "
            "Tiap entri punya layanan, kategori, tingkat risiko, penjelasan, "
            "kemungkinan penyalahgunaan, pencegahan, dan referensi CVE."
        ),
        steps=[
            "Ketik kata kunci di kolom cari, misalnya 22, mysql, atau Database.",
            "Filter Protokol (TCP/UDP) dan Risiko.",
            "Klik baris untuk membaca penjelasan lengkap.",
            "Klik Salin detail untuk menyalin ke clipboard.",
        ],
        example=(
            "Cari : 3306 -> MySQL | Database | Tinggi\n"
            "Cari : dns  -> 53/TCP + 53/UDP\n"
            "Filter: Risiko = Tinggi\n\n"
            "Detail memuat: apa layanannya, risikonya, dan cara mencegahnya."
        ),
    ),
    "inspector": dict(
        title="HTTP Inspector — Parse Request/Response",
        info=(
            "Mengurai teks request/response mentah menjadi tabel header dan body. "
            "Bisa mengambil respons terakhir dari tab Repeater."
        ),
        steps=[
            "Tempel request atau response mentah pada kolom teks.",
            "Klik Parse Request atau Parse Response.",
            "Lihat header pada tabel dan body di bawah.",
            "Klik Ambil dari Repeater untuk memakai respons terakhir.",
        ],
        example=(
            "HTTP/1.1 200 OK\n"
            "Content-Type: text/html\n"
            "Server: nginx\n\n"
            "<h1>OK</h1>\n\n"
            "Hasil: 3 header, body = <h1>OK</h1>."
        ),
    ),
    "reports": dict(
        title="Reports — Riwayat & Export",
        info=(
            "Menampilkan riwayat scan lokal dan mengekspor hasil scan yang sedang "
            "aktif ke HTML, CSV, JSON, atau XML kompatibel Nmap."
        ),
        steps=[
            "Klik Refresh Riwayat untuk melihat scan tersimpan.",
            "Jalankan scan agar hasil aktif tersedia.",
            "Pilih format export: HTML/CSV/JSON/Nmap XML.",
            "Simpan file ke lokasi yang Anda pilih.",
        ],
        example=(
            "Export HTML -> laporan berbasis browser (dark/light)\n"
            "Export CSV  -> tabel port untuk spreadsheet\n"
            "Export JSON -> data lengkap untuk tooling lain\n"
            "Export XML  -> bisa dibuka dengan Nmap/Zenmap"
        ),
    ),
    "settings": dict(
        title="Settings — Preferensi Scan",
        info=(
            "Menyimpan threads, timeout, Banner, Deep inspection, UDP, WAF-safe, "
            "dan validasi TLS. Preferensi tersimpan lokal memakai QSettings."
        ),
        steps=[
            "Ubah nilai yang diinginkan.",
            "Klik Simpan untuk menyimpan preferensi.",
            "Klik Terapkan ke Scanner agar langsung dipakai.",
            "Klik Reset untuk kembali ke default.",
        ],
        example=(
            "Threads      : 250\n"
            "Timeout      : 0.5 detik\n"
            "Centang      : Banner + Deep inspection\n"
            "WAF-safe     : aktif untuk target Cloudflare\n\n"
            "Klik Terapkan -> Scanner memakai nilai tersebut."
        ),
    ),
    "crypto": dict(
        title="Crypto Lab — Hash, Kunci, Certificate, JWT",
        info=(
            "Lima alat kriptografi lokal: Hash/HMAC, Fernet, RSA/EC, "
            "pembuatan CA + sertifikat leaf, dan decode/verifikasi JWT. "
            "Semua diproses di komputer Anda, memakai library cryptography."
        ),
        steps=[
            "Pilih sub-tab: Hash & HMAC, Fernet, RSA/EC, CA & Certificate, atau JWT.",
            "Untuk Hash: pilih algoritma, isi teks, klik Hash atau HMAC.",
            "Untuk Fernet: klik Buat Key, isi plaintext, klik Enkrip/Dekrip.",
            "Untuk RSA/EC: klik Buat Pasangan Kunci, isi pesan, Tanda Tangan, Verifikasi.",
            "Untuk CA: klik Buat CA lalu Buat Cert Leaf; Periksa PEM untuk detail.",
            "Untuk JWT: tempel token, klik Decode; isi secret lalu Verifikasi HMAC.",
        ],
        example=(
            "Hash   : SHA256('hello') -> 2cf24dba...\n"
            "HMAC   : key='secret', pesan='hello'\n"
            "Fernet : klik Buat Key -> Enkrip 'rahasia' -> Dekrip\n"
            "RSA/EC : generate -> sign 'pesan' -> verify -> VALID\n"
            "CA     : Buat CA -> Buat Cert Leaf (localhost, 127.0.0.1)\n"
            "JWT    : header.payload.signature + secret -> VALID\n\n"
            "Catatan: CA lab hanya untuk pengujian lokal."
        ),
    ),
    "mcp": dict(
        title="MCP — Hubungkan CyberHunt ke AI",
        info=(
            "MCP bridge menyediakan dua arah. Server memanggil tool CyberHunt "
            "dari AI client (OpenCode/Claude). Client memanggil MCP server "
            "eksternal dari dalam desktop CyberHunt. Memakai JSON-RPC 2.0 "
            "lewat stdio atau HTTP lokal."
        ),
        steps=[
            "Server: klik Start HTTP, lalu daftar endpoint http://127.0.0.1:8765/mcp di AI client.",
            "Untuk stdio, pakai command: py -3.13 mcp_bridge.py --stdio.",
            "Client: pilih HTTP atau stdio, isi endpoint/command, lalu klik Connect.",
            "Pilih tool dari daftar, isi argument JSON, lalu klik Call Tool.",
            "Scan target publik hanya dengan authorized=true dan wewenang yang sah.",
        ],
        example=(
            "Tool server: cyberhunt_scan_ports, cyberhunt_http_request,\n"
            "cyberhunt_decode, cyberhunt_compare_text, cyberhunt_pcap_summary\n\n"
            "Contoh argumen scan:\n"
            '{"target":"127.0.0.1","ports":"22,80,443","authorized":false}\n\n'
            "Contoh argumen decode:\n"
            '{"value":"aGVsbG8=","mode":"Base64 Decode"}'
        ),
    ),
}


def help_for_index(index: int) -> dict:
    """Data bantuan untuk index tab MainWindow."""
    tab_id = ORDER[index] if 0 <= index < len(ORDER) else "scanner"
    return HELP[tab_id]


def build_html(data: dict) -> str:
    steps = "".join(
        f"<li style='margin:4px 0;'>{html.escape(step)}</li>"
        for step in data["steps"]
    )
    example = html.escape(data["example"])
    return f"""
    <div style="font-family:'Segoe UI'; color:#e2e8f0;">
      <h2 style="color:#f8fafc; margin:0 0 6px;">{html.escape(data['title'])}</h2>
      <p style="color:#7dd3fc; font-size:12px; margin:0 0 12px;">
        INFORMASI SINGKAT
      </p>
      <p style="color:#cbd5e1; font-size:13px; margin:0 0 14px;">
        {html.escape(data['info'])}
      </p>
      <h3 style="color:#00ff88; font-size:13px; margin:0 0 6px;">CARA PAKAI</h3>
      <ol style="margin:0 0 14px; padding-left:22px; color:#cbd5e1;">{steps}</ol>
      <h3 style="color:#00d4ff; font-size:13px; margin:0 0 6px;">CONTOH</h3>
      <pre style="background:#0b1220; border:1px solid #1e293b; border-radius:8px;
                  padding:10px; color:#cbd5e1; font-family:Consolas,monospace;
                  font-size:12px; white-space:pre-wrap;">{example}</pre>
    </div>
    """


def show_help(parent, tab_id: str) -> None:
    """Tampilkan dialog bantuan untuk satu tab."""
    data = HELP.get(tab_id, HELP["scanner"])
    dialog = QDialog(parent)
    dialog.setWindowTitle(f"Cara Pakai — {data['title']}")
    dialog.resize(680, 560)

    browser = QTextBrowser()
    browser.setHtml(build_html(data))

    copy_button = QPushButton("Salin Contoh")
    copy_button.clicked.connect(
        lambda _checked=False, text=data["example"]:
            QApplication.clipboard().setText(text)
    )
    close_button = QPushButton("Tutup")
    close_button.setObjectName("primary")
    close_button.clicked.connect(dialog.accept)

    buttons = QHBoxLayout()
    buttons.addStretch(1)
    buttons.addWidget(copy_button)
    buttons.addWidget(close_button)

    layout = QVBoxLayout(dialog)
    layout.addWidget(browser, 1)
    layout.addLayout(buttons)
    dialog.exec()
