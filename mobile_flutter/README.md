# CyberHunt Mobile (Flutter)

Aplikasi Android CyberHunt berbasis Flutter. Package ID tetap
`com.portguard.portguard_mobile` agar kompatibel dengan instalasi lama.

## Build

```bash
flutter pub get
flutter build apk --release
```

APK hasil: `build/app/outputs/flutter-apk/app-release.apk`. Binary rilis juga
tersedia di `releases/CyberHunt_Flutter_v2.3.apk` pada root repository.

## Isi

16 tab dengan panel **Cara Pakai** pada masing-masing tab:

Scanner, PCAP, Repeater, Crawler, Proxy, Decoder, Comparer, Dashboard,
Security Analyzer, Intruder/Fuzzer, Traffic Monitor, Port Database,
HTTP Inspector, Reports, Settings, Crypto Lab.

Tab **Intruder/Fuzzer** menerima:

- IP kosong: `192.168.1.10`
- `host:port`: `example.com:8080`
- domain/URL: `https://example.com`
- raw HTTP request lengkap

Checkbox menampilkan centang eksplisit. Layout responsif untuk ponsel dan
tablet.

## Catatan

Gunakan hanya pada sistem yang Anda miliki atau berwenang uji.
Lihat `../README.md` untuk dokumentasi lengkap dan disclaimer.
