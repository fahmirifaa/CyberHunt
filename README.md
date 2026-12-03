# CyberHunt

**Network Security Scanner + Toolkit** untuk Windows dan Android. CyberHunt
adalah kelanjutan dari PortGuard v5: memindai port TCP/UDP, mendeteksi
service/versi, mengaudit TLS & HTTP, mengorelasikan CVE, memberi skor risiko,
serta menyediakan toolkit PCAP, HTTP, crawling, proxy, decoder, comparer, dan
crypto.

Ditujukan untuk administrator jaringan, analis keamanan, dan tim pentest yang
memeriksa sistem milik sendiri atau sistem yang mereka berwenang uji.

---

## Tahap Pengembangan

1. **PortGuard v5** — scanner + toolkit + CLI + export laporan.
2. **Audit arsitektur** — `AUDIT_REPORT.md`, rencana migrasi v6.
3. **CyberHunt** — rebrand, desktop one-file `.exe`, aplikasi Flutter 16 tab.
4. **Publikasi** — repo GitHub ini, README, biner Windows, dan APK Android.

---

## Rilis Siap Pakai

| File | Platform | Catatan |
|---|---|---|
| `releases/CyberHunt_v5_Upgrade.exe` | Windows | satu file, windowed, tanpa installer |
| `releases/CyberHunt_Flutter_v2.4.apk` | Android | Flutter release, 16 tab, splash + izin audit |

Package ID Android tetap `com.portguard.portguard_mobile` untuk kompatibilitas
dengan instalasi lama.

---

## Fitur Desktop

- Scan port TCP paralel + UDP probe (DNS, NTP, SNMP, mDNS, SSDP, Memcached, dll.)
- IPv4/IPv6, profil scan, rentang kustom, Mode WAF-safe
- Deep inspection: banner, service fingerprint, OS guess, TLS, HTTP header,
  cookie, dan deteksi CDN/WAF
- Korelasi CVE berbasis versi + skor risiko 0–100 dan grade A–F
- Riwayat scan + diff port baru/hilang/berubah
- Export HTML, PDF, CSV, JSON, dan XML kompatibel Nmap
- Toolkit: PCAP Analyzer, Live Capture (Npcap), HTTP Repeater, Web Crawler,
  Capture Proxy, Decoder/Encoder, Comparer
- CLI untuk otomasi, multi-IP, credentialed SSH/WinRM, Nuclei, CIS, evaluation
- **MCP bridge dua arah**: CyberHunt jadi MCP server (stdio/HTTP) untuk AI
  client, sekaligus MCP client untuk memanggil server eksternal

---

## Fitur Mobile (Flutter)

16 tab, semua tombol aktif, tiap tab punya panel **Cara Pakai**:

1. Scanner
2. PCAP
3. Repeater
4. Crawler
5. Proxy
6. Decoder
7. Comparer
8. Dashboard
9. Security Analyzer
10. Intruder/Fuzzer
11. Traffic Monitor
12. Port Database
13. HTTP Inspector
14. Reports
15. Settings
16. Crypto Lab

Checkbox memakai centang eksplisit. Tab **Scanner** memiliki ekspor hasil
CSV/JSON langsung, scrollbar, dan tombol kembali ke atas; port UDP tanpa
respons tidak ditandai sebagai terbuka. Tab **Intruder/Fuzzer** menerima target
dalam bentuk:

- IP kosong, mis. `192.168.1.10`
- `host:port`, mis. `example.com:8080`
- domain/URL, mis. `https://example.com`
- raw HTTP request lengkap

---

## Struktur Project

```
CyberHunt/
├── main.py                 # GUI PySide6 (desktop)
├── scanner.py              # mesin scan TCP/UDP + deep inspection
├── toolkit.py              # tab toolkit desktop
├── http_tools.py           # Repeater, Crawler, Decoder, Comparer
├── http_proxy.py           # proxy HTTP + tunnel HTTPS CONNECT
├── pcap_analyzer.py        # parser/analisis PCAP
├── live_capture.py         # live capture Npcap
├── cli.py                  # CLI
├── mcp_bridge.py           # MCP server + client + tab GUI
├── report.py               # export laporan
├── risk.py / vulndb.py / ports_db.py / history.py
├── credentialed/           # SSH & WinRM credentialed scan
├── nuclei_wrapper.py / cis_benchmark.py / evaluation.py
├── mobile_flutter/         # aplikasi Flutter Android (source inti)
├── releases/               # biner EXE dan APK siap pakai
├── AUDIT_REPORT.md
├── requirements.txt
└── README.md
```

Folder lokal `archive/` (source lama + biner lama) dan `outputs/` (laporan,
screenshot, log) sengaja tidak ikut ke GitHub dan diabaikan via `.gitignore`.

---

## Menjalankan dari Source

### Windows

```bat
py -3.13 -m pip install -r requirements.txt
py -3.13 main.py
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python main.py
```

### Android (Flutter)

```bash
cd mobile_flutter
flutter pub get
flutter build apk --release
```

Hasil: `mobile_flutter/build/app/outputs/flutter-apk/app-release.apk`.

---

## Mode CLI

```bash
# Scan cepat localhost
python cli.py 127.0.0.1

# Profil web + export JSON
python cli.py example.com -p web --json hasil.json --authorized

# Rentang kustom
python cli.py 192.168.1.10 -p 1-1024 -t 0.3 -T 300

# Mode WAF-safe
python cli.py example.com -p web -T 100 -t 2.0 --authorized

# UDP + IPv6 + diff + XML Nmap
python cli.py example.com -p web --udp --family ipv6 --diff --nmap-xml hasil.xml --authorized
```

`--authorized` hanya penanda wewenang; target publik tetap bisa dipindai
dengan pengingat.

---

## Build Windows `.exe`

Double-click `build_cyberhunt.bat`, atau:

```bat
py -3.13 -m pip install --upgrade PySide6 pyinstaller requests beautifulsoup4 dpkt
py -3.13 -m PyInstaller --noconfirm --clean --onefile --windowed ^
  --name CyberHunt --icon cyberhunt.ico ^
  --hidden-import=toolkit --hidden-import=pcap_analyzer ^
  --hidden-import=http_tools --hidden-import=http_proxy ^
  --hidden-import=dpkt --hidden-import=dpkt.pcap --hidden-import=dpkt.pcapng ^
  --hidden-import=bs4 --hidden-import=requests --hidden-import=urllib3 ^
  main.py
```

Build harus di Windows. Binary siap pakai sudah ada di `releases/`.

---

## Cara Pakai singkat

### Desktop

1. Buka `releases/CyberHunt_v5_Upgrade.exe`.
2. Isi **Target** (default `127.0.0.1`).
3. Pilih profil, timeout, threads.
4. Biarkan **Deep inspection** aktif.
5. Klik **Mulai Scan**, lalu pilih baris hasil untuk detail dan pencegahan.
6. Klik **Export Laporan** untuk HTML/PDF/CSV/JSON.

### Mobile

1. Install `releases/CyberHunt_Flutter_v2.4.apk`.
2. Buka aplikasi, pilih tab dari drawer/menu.
3. Tiap tab punya tombol **Cara Pakai** untuk panduan singkat.
4. Untuk fuzzing, isi target dengan IP/host:port/domain atau raw request.

---

## MCP (Model Context Protocol)

Tab **MCP** di desktop menyediakan dua arah:

- **Server**: tombol *Start HTTP* membuka `http://127.0.0.1:8765/mcp`
  (POST JSON-RPC). Untuk AI client yang meluncurkan proses, pakai:
  ```bat
  py -3.13 mcp_bridge.py --stdio
  ```
- **Client**: pilih HTTP atau stdio, isi endpoint/command, *Connect*, lalu
  pilih tool dan kirim argumen JSON.

Tool yang diekspos server:

- `cyberhunt_scan_ports`
- `cyberhunt_http_request`
- `cyberhunt_decode`
- `cyberhunt_compare_text`
- `cyberhunt_pcap_summary`

Contoh argumen:

```json
{"target":"127.0.0.1","ports":"22,80,443","authorized":false}
```

Target publik hanya dipindai jika `authorized: true` dan Anda benar-benar
berwenang mengujinya.

### Hubungkan ke OpenCode

Tambahkan ke `~/.config/opencode/opencode.json` (global) atau `opencode.json`
di folder proyek:

```json
{
  "mcp": {
    "servers": {
      "cyberhunt": {
        "type": "local",
        "command": ["py", "-3.13", "C:\\Users\\Fahmirifa\\Downloads\\CyberHunt\\mcp_bridge.py", "--stdio"],
        "cwd": "C:\\Users\\Fahmirifa\\Downloads\\CyberHunt",
        "protocol": "legacy"
      }
    }
  }
}
```

Cek: `opencode mcp list` harus muncul `✓ cyberhunt connected`. Config termuat
ulang otomatis; `/reload` kalau perlu. Di chat, panggil:

```text
tools.cyberhunt.cyberhunt_decode({"value":"aGVsbG8=","mode":"Base64 Decode"})
tools.cyberhunt.cyberhunt_scan_ports({"target":"127.0.0.1","ports":"80,443,8765"})
```

Untuk Claude Desktop, pakai `mcpServers.cyberhunt.command` = `py`, args =
`-3.13`, path `mcp_bridge.py`, `--stdio`.

## Keamanan & Disclaimer

- CyberHunt **bukan** alat eksploitasi. Inspeksi bersifat pasif (banner, TLS,
  HTTP header) dan tidak mengeksploitasi kerentanan.
- Pindai hanya sistem yang Anda miliki atau yang Anda berwenang uji.
- Hasil scan tidak menjamin ada/tidaknya kerentanan.
- Referensi CVE bersifat historis, bukan hasil deteksi versi mutlak.
- HTTPS MITM penuh tidak diimplementasikan; proxy hanya tunnel CONNECT.
- Live capture butuh Npcap dan hak Administrator (batasan Windows).

---

*CyberHunt — kelanjutan PortGuard v5. Diperbarui untuk publikasi GitHub.*
