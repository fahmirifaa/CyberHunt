"""Basis pengetahuan port umum untuk CyberHunt.

Setiap entri berisi penjelasan singkat layanan, tingkat risiko, kemungkinan
penyalahgunaan bila port terbuka, dan langkah pencegahan yang bisa dilakukan.
Konten ini bersifat referensi defensif, bukan panduan menyerang.
"""

from __future__ import annotations

RISK_HIGH = "Tinggi"
RISK_MED = "Sedang"
RISK_LOW = "Rendah"
RISK_INFO = "Info"

RISK_ORDER = {RISK_HIGH: 0, RISK_MED: 1, RISK_LOW: 2, RISK_INFO: 3}

RISK_COLORS = {
    RISK_HIGH: "#ef4444",
    RISK_MED: "#f59e0b",
    RISK_LOW: "#22c55e",
    RISK_INFO: "#64748b",
}

# Port yang umum memakai HTTP (untuk audit header keamanan).
HTTP_PORTS = {80, 3000, 5000, 8000, 8080, 8888, 9200, 2052, 2082, 2095, 2375}

PORTS: dict[int, dict] = {
    21: dict(
        service="FTP",
        risk=RISK_HIGH,
        category="File transfer",
        summary="Transfer file tanpa enkripsi",
        what=(
            "FTP (File Transfer Protocol) adalah protokol lama untuk mengirim dan "
            "menerima file antara komputer dan server."
        ),
        risks=[
            "Username, password, dan isi file dikirim dalam teks polos sehingga bisa disadap di jaringan.",
            "Sering dikonfigurasi anonymous access, sehingga siapa pun bisa mengunduh atau mengunggah file.",
            "Bisa dipakai penyerang untuk menyimpan payload atau mengambil data secara diam-diam.",
        ],
        prevention=[
            "Ganti ke SFTP (lewat SSH) atau FTPS (FTP + TLS).",
            "Matikan anonymous login dan gunakan akun dengan hak akses terbatas.",
            "Batasi akses dengan firewall/VPN, hanya dari IP tepercaya.",
            "Pantau log login dan aktifkan rate limiting.",
        ],
    ),
    22: dict(
        service="SSH",
        risk=RISK_MED,
        category="Remote access",
        summary="Remote shell terenkripsi",
        what=(
            "SSH (Secure Shell) memberi akses shell terenkripsi untuk administrasi "
            "server dari jarak jauh. Port ini normal terbuka di server, tetapi harus dikunci."
        ),
        risks=[
            "Brute-force password dan credential stuffing dari internet.",
            "Konfigurasi lemah: login root langsung, password sederhana, atau OpenSSH versi lama.",
            "Private key yang bocor bisa dipakai masuk tanpa password.",
        ],
        prevention=[
            "Gunakan key-based authentication; nonaktifkan login password dan login root.",
            "Batasi dengan firewall, fail2ban, dan allowlist IP.",
            "Aktifkan MFA serta rutin update OpenSSH.",
            "Audit authorized_keys dan cabut key yang tidak terpakai.",
        ],
    ),
    23: dict(
        service="Telnet",
        risk=RISK_HIGH,
        category="Remote access",
        summary="Remote login teks polos",
        what=(
            "Telnet adalah protokol remote login lama yang mengirim seluruh data, "
            "termasuk password, dalam teks polos."
        ),
        risks=[
            "Kredensial mudah disadap (sniffing) di jaringan yang sama.",
            "Session hijacking karena tidak ada enkripsi.",
            "Sering menjadi pintu masuk perangkat IoT/router dengan password default.",
        ],
        prevention=[
            "Nonaktifkan Telnet dan ganti dengan SSH.",
            "Jika terpaksa dipakai, isolasi di VLAN terpisah dan batasi aksesnya.",
            "Ganti semua password default perangkat.",
        ],
    ),
    25: dict(
        service="SMTP",
        risk=RISK_MED,
        category="Mail",
        summary="Pengiriman email antar server",
        what=(
            "SMTP (Simple Mail Transfer Protocol) adalah protokol pengiriman email "
            "antar server mail."
        ),
        risks=[
            "Open relay: server dipakai spammer untuk mengirim email atas nama domain Anda.",
            "Enumerasi user lewat perintah VRFY/EXPN.",
            "Email spoofing jika SPF, DKIM, dan DMARC tidak dikonfigurasi.",
        ],
        prevention=[
            "Wajibkan autentikasi dan batasi relay hanya untuk domain sendiri.",
            "Pasang SPF, DKIM, dan DMARC.",
            "Batasi koneksi keluar port 25 dari jaringan internal.",
            "Aktifkan rate limit dan monitoring antrian email.",
        ],
    ),
    53: dict(
        service="DNS",
        risk=RISK_MED,
        category="Networking",
        summary="Resolusi nama domain",
        what=(
            "DNS (Domain Name System) menerjemahkan nama domain menjadi alamat IP "
            "dan sebaliknya."
        ),
        risks=[
            "Open resolver bisa disalahgunakan untuk DNS amplification DDoS.",
            "Zone transfer (AXFR) terbuka membocorkan seluruh daftar DNS.",
            "DNS spoofing/cache poisoning jika DNSSEC tidak aktif.",
        ],
        prevention=[
            "Batasi rekursi hanya untuk klien internal.",
            "Nonaktifkan zone transfer ke pihak yang tidak dikenal.",
            "Aktifkan DNSSEC dan monitoring query anomali.",
            "Pisahkan DNS internal dan DNS eksternal.",
        ],
    ),
    67: dict(
        service="DHCP Server",
        risk=RISK_INFO,
        category="Networking",
        summary="Pembagian alamat IP otomatis",
        what=(
            "DHCP server otomatis memberikan alamat IP, gateway, dan DNS kepada "
            "perangkat yang terhubung ke jaringan."
        ),
        risks=[
            "Rogue DHCP server bisa memberi gateway/DNS palsu dan melakukan MITM.",
            "DHCP starvation bisa menghabiskan pool alamat IP.",
        ],
        prevention=[
            "Aktifkan DHCP snooping pada switch.",
            "Batasi port switch yang boleh menjalankan DHCP server.",
            "Pantau lease yang tidak wajar.",
        ],
    ),
    68: dict(
        service="DHCP Client",
        risk=RISK_INFO,
        category="Networking",
        summary="Klien DHCP",
        what=(
            "Port 68 dipakai perangkat sebagai klien untuk meminta alamat IP dari "
            "DHCP server."
        ),
        risks=[
            "Umumnya normal pada perangkat klien.",
            "Berisiko bila ada rogue DHCP server di jaringan.",
        ],
        prevention=[
            "Aktifkan DHCP snooping di switch.",
            "Gunakan jaringan terpisah untuk perangkat tamu.",
        ],
    ),
    69: dict(
        service="TFTP",
        risk=RISK_MED,
        category="File transfer",
        summary="Transfer file sederhana tanpa autentikasi",
        what=(
            "TFTP (Trivial File Transfer Protocol) adalah protokol transfer file "
            "sederhana tanpa autentikasi, sering dipakai untuk update firmware "
            "perangkat jaringan."
        ),
        risks=[
            "Tanpa autentikasi: siapa pun yang tahu nama file bisa membaca/menulis file.",
            "Sering dipakai malware untuk mengunduh payload tambahan.",
        ],
        prevention=[
            "Nonaktifkan TFTP jika tidak dipakai.",
            "Batasi akses ke perangkat tertentu menggunakan ACL.",
            "Ganti dengan SFTP atau HTTPS untuk transfer file.",
        ],
    ),
    80: dict(
        service="HTTP",
        risk=RISK_MED,
        category="Web",
        summary="Web tanpa enkripsi",
        what=(
            "HTTP adalah protokol web tanpa enkripsi. Port 80 umum dipakai untuk "
            "situs web dan redirect ke HTTPS."
        ),
        risks=[
            "Data, termasuk login, bisa disadap atau diubah di jaringan.",
            "Permukaan serangan aplikasi web: SQL injection, XSS, path traversal, dan lainnya.",
            "Banner server membocorkan versi software yang mungkin rentan.",
        ],
        prevention=[
            "Redirect semua trafik ke HTTPS dan aktifkan HSTS.",
            "Patch web server/CMS secara rutin dan sembunyikan versi.",
            "Pasang WAF serta lakukan pengujian keamanan berkala.",
            "Batasi akses panel admin dengan VPN atau allowlist IP.",
        ],
    ),
    110: dict(
        service="POP3",
        risk=RISK_MED,
        category="Mail",
        summary="Ambil email tanpa enkripsi",
        what=(
            "POP3 (Post Office Protocol v3) dipakai klien email untuk mengambil "
            "pesan dari server, umumnya tanpa enkripsi pada port ini."
        ),
        risks=[
            "Kredensial email bisa disadap di jaringan.",
            "Brute-force akun email.",
        ],
        prevention=[
            "Gunakan POP3S (995) atau IMAPS (993).",
            "Aktifkan MFA dan rate limiting.",
            "Blokir port 110 di firewall bila tidak dipakai.",
        ],
    ),
    111: dict(
        service="rpcbind",
        risk=RISK_MED,
        category="RPC",
        summary="Pemetaan layanan RPC",
        what=(
            "rpcbind memetakan layanan RPC (seperti NFS dan NIS) ke port yang "
            "sedang dipakai."
        ),
        risks=[
            "Membocorkan daftar layanan RPC yang berjalan.",
            "Sering menjadi langkah awal eksploitasi NFS/NIS.",
        ],
        prevention=[
            "Batasi akses hanya ke klien terpercaya.",
            "Nonaktifkan layanan RPC yang tidak diperlukan.",
            "Gunakan firewall dan segmentasi jaringan.",
        ],
    ),
    123: dict(
        service="NTP",
        risk=RISK_LOW,
        category="Networking",
        summary="Sinkronisasi waktu",
        what=(
            "NTP (Network Time Protocol) menyinkronkan waktu antar perangkat di "
            "jaringan."
        ),
        risks=[
            "Bisa dipakai untuk NTP amplification DDoS (mode 6/monlist).",
            "NTP spoofing dapat mengacaukan log, sertifikat, dan autentikasi berbasis waktu.",
        ],
        prevention=[
            "Batasi query ke klien internal dan nonaktifkan mode 6/7.",
            "Gunakan NTS atau NTP terautentikasi.",
            "Rutin update ntpd/chrony.",
        ],
    ),
    135: dict(
        service="MS RPC",
        risk=RISK_HIGH,
        category="RPC",
        summary="Endpoint mapper Windows",
        what=(
            "Microsoft RPC Endpoint Mapper dipakai Windows untuk memetakan layanan "
            "RPC ke port dinamisnya."
        ),
        risks=[
            "Sering menjadi target eksploitasi remote (misalnya worm era Blaster).",
            "Enumerasi layanan dan user Windows.",
        ],
        prevention=[
            "Blokir port 135 dari internet menggunakan firewall.",
            "Patch Windows secara rutin.",
            "Segmentasi jaringan dan matikan layanan RPC yang tidak perlu.",
        ],
    ),
    139: dict(
        service="NetBIOS",
        risk=RISK_HIGH,
        category="File sharing",
        summary="Berbagi file/printer lama Windows",
        what=(
            "NetBIOS Session Service dipakai untuk berbagi file dan printer pada "
            "jaringan Windows lama."
        ),
        risks=[
            "Membocorkan nama komputer, workgroup, dan daftar share.",
            "Null session enumeration.",
            "Sering dieksploitasi bersama SMB.",
        ],
        prevention=[
            "Nonaktifkan NetBIOS over TCP/IP bila tidak diperlukan.",
            "Blokir port 137-139 di firewall.",
            "Gunakan SMB modern dengan signing dan enkripsi.",
        ],
    ),
    143: dict(
        service="IMAP",
        risk=RISK_MED,
        category="Mail",
        summary="Sinkronisasi email tanpa enkripsi",
        what=(
            "IMAP (Internet Message Access Protocol) menyinkronkan email antara "
            "klien dan server; port ini adalah versi tanpa enkripsi."
        ),
        risks=[
            "Kredensial dan isi email bisa disadap.",
            "Brute-force akun email.",
        ],
        prevention=[
            "Gunakan IMAPS (993).",
            "Aktifkan MFA, rate limit, dan monitoring login gagal.",
            "Blokir port 143 di firewall.",
        ],
    ),
    161: dict(
        service="SNMP",
        risk=RISK_HIGH,
        category="Networking",
        summary="Monitoring perangkat jaringan",
        what=(
            "SNMP (Simple Network Management Protocol) dipakai untuk memantau dan "
            "mengelola perangkat jaringan seperti router dan switch."
        ),
        risks=[
            "Community string default (public/private) membocorkan konfigurasi perangkat.",
            "SNMPv1/v2c tidak terenkripsi sehingga mudah disadap.",
            "Jika write access terbuka, konfigurasi perangkat bisa diubah.",
        ],
        prevention=[
            "Gunakan SNMPv3 dengan autentikasi dan enkripsi.",
            "Ganti community string default.",
            "Batasi akses hanya ke host monitoring.",
            "Nonaktifkan write access bila tidak perlu.",
        ],
    ),
    389: dict(
        service="LDAP",
        risk=RISK_HIGH,
        category="Identity",
        summary="Direktori user tanpa enkripsi",
        what=(
            "LDAP (Lightweight Directory Access Protocol) dipakai untuk mengakses "
            "direktori user dan organisasi; port ini adalah versi tanpa enkripsi."
        ),
        risks=[
            "Kredensial dan data direktori bisa disadap.",
            "Anonymous bind membocorkan daftar user.",
            "LDAP injection pada aplikasi yang memakai direktori ini.",
        ],
        prevention=[
            "Gunakan LDAPS (636) atau StartTLS.",
            "Nonaktifkan anonymous bind.",
            "Batasi akses ke server direktori dari jaringan internal.",
            "Terapkan least privilege pada akun service.",
        ],
    ),
    443: dict(
        service="HTTPS",
        risk=RISK_LOW,
        category="Web",
        summary="Web terenkripsi (TLS)",
        what=(
            "HTTPS adalah HTTP di dalam TLS. Port ini normal terbuka untuk layanan "
            "web, tetapi konfigurasi dan aplikasinya tetap harus aman."
        ),
        risks=[
            "Aplikasi web tetap bisa memiliki celah (SQL injection, XSS, RCE).",
            "Konfigurasi TLS lemah atau sertifikat kedaluwarsa.",
            "Kebocoran versi server lewat header respons.",
        ],
        prevention=[
            "Patch aplikasi dan web server secara rutin.",
            "Gunakan TLS 1.2+/1.3 dan cipher modern.",
            "Aktifkan HSTS, WAF, dan monitoring masa berlaku sertifikat.",
            "Audit berkala mengacu OWASP Top 10.",
        ],
    ),
    445: dict(
        service="SMB",
        risk=RISK_HIGH,
        category="File sharing",
        summary="Berbagi file Windows",
        what=(
            "SMB (Server Message Block) dipakai Windows untuk berbagi file, "
            "printer, dan komunikasi domain."
        ),
        risks=[
            "Target ransomware legendaris (EternalBlue/WannaCry pada SMBv1).",
            "Share terbuka bisa membocorkan atau mengizinkan penulisan file.",
            "Null session dan NTLM relay attack.",
        ],
        prevention=[
            "Jangan pernah mengekspos port 445 ke internet.",
            "Nonaktifkan SMBv1 dan aktifkan SMB signing serta enkripsi.",
            "Batasi share dan permission dengan least privilege.",
            "Patch Windows dan pantau akses file yang anomali.",
        ],
    ),
    465: dict(
        service="SMTPS",
        risk=RISK_LOW,
        category="Mail",
        summary="Pengiriman email terenkripsi",
        what=(
            "SMTPS adalah SMTP di atas TLS, dipakai klien untuk mengirim email "
            "secara terenkripsi."
        ),
        risks=[
            "Kredensial yang bocor bisa dipakai mengirim spam.",
            "Konfigurasi TLS yang lemah.",
        ],
        prevention=[
            "Autentikasi kuat dan MFA.",
            "Rate limit pengiriman email.",
            "Pantau akun yang mengirim email massal.",
        ],
    ),
    514: dict(
        service="Syslog",
        risk=RISK_LOW,
        category="Remote access",
        summary="Pengumpulan log",
        what=(
            "Syslog menerima log dari perangkat dan server untuk disimpan serta "
            "dianalisis."
        ),
        risks=[
            "Jika terbuka, penyerang bisa memalsukan atau membanjiri log.",
            "Isi log bisa membocorkan informasi internal.",
        ],
        prevention=[
            "Batasi ke collector log yang tepercaya.",
            "Gunakan TLS dan autentikasi pada syslog.",
            "Simpan log terpusat dengan retensi dan integritas yang terjaga.",
        ],
    ),
    587: dict(
        service="SMTP Submission",
        risk=RISK_LOW,
        category="Mail",
        summary="Kirim email terautentikasi (STARTTLS)",
        what=(
            "Port 587 dipakai klien email untuk mengirim pesan dengan autentikasi "
            "dan STARTTLS."
        ),
        risks=[
            "Brute-force kredensial email.",
            "Akun yang bocor dipakai untuk spam atau phishing.",
        ],
        prevention=[
            "Aktifkan MFA dan rate limiting.",
            "Blokir login dari lokasi mencurigakan.",
            "Gunakan app password untuk aplikasi pihak ketiga.",
        ],
    ),
    631: dict(
        service="IPP/CUPS",
        risk=RISK_MED,
        category="Printing",
        summary="Layanan pencetakan jaringan",
        what=(
            "IPP (Internet Printing Protocol) dipakai CUPS dan printer jaringan "
            "untuk menerima pekerjaan cetak."
        ),
        risks=[
            "Printer terbuka bisa dipakai mencetak tanpa izin.",
            "Beberapa bug CUPS memungkinkan eksekusi kode jarak jauh.",
            "Membocorkan informasi perangkat.",
        ],
        prevention=[
            "Batasi printer ke jaringan internal atau VLAN khusus.",
            "Update firmware dan driver.",
            "Nonaktifkan akses admin dari luar jaringan.",
        ],
    ),
    993: dict(
        service="IMAPS",
        risk=RISK_LOW,
        category="Mail",
        summary="Sinkronisasi email terenkripsi",
        what=(
            "IMAPS adalah IMAP di atas TLS untuk menyinkronkan email secara "
            "terenkripsi."
        ),
        risks=[
            "Brute-force kredensial.",
            "Sertifikat lemah atau kedaluwarsa.",
        ],
        prevention=[
            "Aktifkan MFA dan rate limiting.",
            "Pantau login yang gagal.",
            "Pastikan konfigurasi TLS modern.",
        ],
    ),
    995: dict(
        service="POP3S",
        risk=RISK_LOW,
        category="Mail",
        summary="Ambil email terenkripsi",
        what=(
            "POP3S adalah POP3 di atas TLS untuk mengambil email secara "
            "terenkripsi."
        ),
        risks=[
            "Brute-force kredensial.",
            "Sertifikat lemah atau kedaluwarsa.",
        ],
        prevention=[
            "Aktifkan MFA dan rate limiting.",
            "Pantau login yang gagal.",
            "Pastikan konfigurasi TLS modern.",
        ],
    ),
    1080: dict(
        service="SOCKS Proxy",
        risk=RISK_HIGH,
        category="Proxy",
        summary="Proxy TCP",
        what=(
            "SOCKS proxy meneruskan koneksi TCP melalui server, sering dipakai "
            "untuk akses jaringan internal atau anonimisasi."
        ),
        risks=[
            "Open proxy dipakai penyerang untuk menyembunyikan jejak.",
            "Bisa melewati kontrol firewall internal.",
            "Menjadi jalur eksfiltrasi data.",
        ],
        prevention=[
            "Wajibkan autentikasi dan batasi daftar klien.",
            "Jangan mengekspos proxy ke internet.",
            "Pantau trafik keluar yang tidak wajar.",
        ],
    ),
    1433: dict(
        service="MSSQL",
        risk=RISK_HIGH,
        category="Database",
        summary="Database Microsoft SQL Server",
        what=(
            "Microsoft SQL Server mendengarkan koneksi database pada port ini."
        ),
        risks=[
            "Brute-force akun sa dengan password lemah.",
            "Eksploitasi RCE jika versi rentan.",
            "Data sensitif bisa diambil atau diubah.",
        ],
        prevention=[
            "Jangan mengekspos ke internet; akses lewat VPN atau private network.",
            "Gunakan Windows Authentication atau password kuat dan nonaktifkan akun sa.",
            "Patch SQL Server dan batasi permission.",
            "Audit login serta pantau query anomali.",
        ],
    ),
    1521: dict(
        service="Oracle DB",
        risk=RISK_HIGH,
        category="Database",
        summary="Database Oracle",
        what=(
            "Oracle Database Listener menerima koneksi database pada port ini."
        ),
        risks=[
            "Brute-force akun database.",
            "Listener yang terekspos bisa dibanjiri atau dieksploitasi.",
            "Data sensitif berisiko diambil.",
        ],
        prevention=[
            "Batasi akses ke jaringan internal/VPN.",
            "Gunakan password kuat dan account locking.",
            "Patch Oracle secara rutin.",
            "Aktifkan audit dan monitoring koneksi.",
        ],
    ),
    2049: dict(
        service="NFS",
        risk=RISK_HIGH,
        category="File sharing",
        summary="Berbagi filesystem jaringan",
        what=(
            "NFS (Network File System) mengekspos filesystem server ke klien "
            "melalui jaringan."
        ),
        risks=[
            "Export tanpa pembatasan bisa di-mount siapa pun.",
            "Data bisa dibaca, diubah, atau dihapus.",
            "Sering dieksploitasi untuk privilege escalation.",
        ],
        prevention=[
            "Batasi export ke IP/subnet tertentu melalui exports ACL.",
            "Gunakan NFSv4 dengan Kerberos (sec=krb5p).",
            "Jangan mengekspos ke internet dan terapkan segmentasi jaringan.",
        ],
    ),
    2375: dict(
        service="Docker API",
        risk=RISK_HIGH,
        category="Orchestration",
        summary="Docker daemon tanpa TLS",
        what=(
            "Docker daemon API tanpa TLS memungkinkan pengelolaan container dari "
            "jarak jauh."
        ),
        risks=[
            "Siapa pun yang bisa mengakses API dapat membuat container, me-mount filesystem host, dan mengambil alih server (RCE).",
            "Sering menjadi target cryptomining.",
        ],
        prevention=[
            "Jangan pernah mengekspos port 2375; gunakan 2376 dengan TLS client certificate.",
            "Batasi akses lewat SSH atau Unix socket lokal.",
            "Jalankan Docker dalam mode rootless bila memungkinkan.",
        ],
    ),
    2376: dict(
        service="Docker API (TLS)",
        risk=RISK_MED,
        category="Orchestration",
        summary="Docker daemon dengan TLS",
        what=(
            "Docker daemon API dengan TLS memungkinkan pengelolaan container dari "
            "jarak jauh secara terenkripsi."
        ),
        risks=[
            "Jika client certificate bocor, penyerang bisa mengendalikan Docker.",
            "Konfigurasi TLS yang lemah.",
        ],
        prevention=[
            "Simpan client certificate dengan aman dan rotasi berkala.",
            "Batasi akses ke jaringan admin.",
            "Gunakan TLS modern dan audit akses API.",
        ],
    ),
    3000: dict(
        service="Dev Server",
        risk=RISK_MED,
        category="Web",
        summary="Server development (Node/React)",
        what=(
            "Port 3000 umum dipakai server development Node.js, React, atau "
            "framework JavaScript lainnya."
        ),
        risks=[
            "Dev server sering tanpa autentikasi dan debug mode aktif.",
            "Bisa membocorkan source code atau variabel environment.",
        ],
        prevention=[
            "Jangan mengekspos ke jaringan publik.",
            "Matikan saat tidak dipakai dan gunakan firewall.",
            "Di produksi, gunakan reverse proxy dengan autentikasi.",
        ],
    ),
    3306: dict(
        service="MySQL/MariaDB",
        risk=RISK_HIGH,
        category="Database",
        summary="Database MySQL/MariaDB",
        what=(
            "MySQL dan MariaDB menerima koneksi database pada port ini."
        ),
        risks=[
            "Brute-force kredensial database.",
            "Ekspos data dan memperluas dampak SQL injection.",
            "Versi lama memiliki kerentanan RCE.",
        ],
        prevention=[
            "Bind ke 127.0.0.1 atau private network.",
            "Gunakan akun least privilege dan password kuat.",
            "Batasi dengan firewall/VPN serta patch rutin.",
            "Aktifkan audit log dan monitoring koneksi.",
        ],
    ),
    3389: dict(
        service="RDP",
        risk=RISK_HIGH,
        category="Remote access",
        summary="Remote Desktop Windows",
        what=(
            "RDP (Remote Desktop Protocol) memungkinkan akses desktop Windows dari "
            "jarak jauh."
        ),
        risks=[
            "Brute-force dan credential stuffing sangat sering terjadi.",
            "Kerentanan seperti BlueKeep pada versi lama.",
            "Ransomware sering masuk melalui RDP yang terekspos.",
        ],
        prevention=[
            "Jangan ekspos langsung; akses lewat VPN atau RD Gateway.",
            "Aktifkan NLA dan MFA.",
            "Batasi IP, terapkan account lockout, dan patch rutin.",
            "Pantau percobaan login yang gagal.",
        ],
    ),
    5000: dict(
        service="Flask/Python",
        risk=RISK_MED,
        category="Web",
        summary="Server development Python",
        what=(
            "Port 5000 umum dipakai server development Flask atau aplikasi Python "
            "lainnya."
        ),
        risks=[
            "Debug mode Flask dapat mengeksekusi kode dari browser (RCE).",
            "Tanpa autentikasi dan mudah diakses dari jaringan.",
        ],
        prevention=[
            "Matikan debug mode di luar pengembangan.",
            "Jangan expose ke jaringan publik; gunakan firewall.",
            "Jalankan di belakang reverse proxy dengan autentikasi.",
        ],
    ),
    5432: dict(
        service="PostgreSQL",
        risk=RISK_HIGH,
        category="Database",
        summary="Database PostgreSQL",
        what=(
            "PostgreSQL menerima koneksi database pada port ini."
        ),
        risks=[
            "Brute-force kredensial database.",
            "Ekspos data dan memperluas dampak SQL injection.",
            "Konfigurasi trust authentication yang terlalu permisif.",
        ],
        prevention=[
            "Bind ke localhost/private network.",
            "Gunakan password kuat, SCRAM-SHA-256, dan least privilege.",
            "Batasi dengan pg_hba.conf, firewall, dan VPN.",
            "Patch serta aktifkan logging koneksi.",
        ],
    ),
    5900: dict(
        service="VNC",
        risk=RISK_HIGH,
        category="Remote access",
        summary="Remote desktop VNC",
        what=(
            "VNC (Virtual Network Computing) memberi akses desktop jarak jauh."
        ),
        risks=[
            "Sering tanpa password atau memakai password lemah.",
            "Tidak terenkripsi secara default.",
            "Akses penuh ke layar dan keyboard korban.",
        ],
        prevention=[
            "Tunnel melalui SSH/VPN; jangan ekspos langsung.",
            "Gunakan password kuat dan autentikasi tambahan.",
            "Matikan VNC saat tidak dipakai.",
        ],
    ),
    6379: dict(
        service="Redis",
        risk=RISK_HIGH,
        category="Database",
        summary="Database in-memory",
        what=(
            "Redis adalah database in-memory yang sering dipakai sebagai cache, "
            "message broker, atau penyimpanan session."
        ),
        risks=[
            "Default tanpa password (protected-mode off) sehingga data bisa dibaca/ditulis.",
            "Bisa RCE lewat penyalahgunaan konfigurasi/modul.",
            "Sering menjadi target cryptominer.",
        ],
        prevention=[
            "Bind ke localhost atau private network.",
            "Aktifkan requirepass dan ACL user.",
            "Nonaktifkan perintah berbahaya seperti CONFIG dan MODULE.",
            "Batasi dengan firewall dan pantau akses.",
        ],
    ),
    8000: dict(
        service="HTTP Alt",
        risk=RISK_MED,
        category="Web",
        summary="Web server alternatif",
        what=(
            "Port 8000 sering dipakai server web alternatif, framework Python, "
            "atau panel administrasi."
        ),
        risks=[
            "Panel admin tanpa proteksi.",
            "Server development dengan debug aktif.",
            "Bisa menjadi proxy terbuka.",
        ],
        prevention=[
            "Batasi akses dan jangan ekspos tanpa autentikasi.",
            "Gunakan reverse proxy dengan TLS dan auth.",
            "Matikan service yang tidak dipakai.",
        ],
    ),
    8080: dict(
        service="HTTP Proxy/Alt",
        risk=RISK_MED,
        category="Web",
        summary="Web/proxy alternatif",
        what=(
            "Port 8080 umum dipakai sebagai port HTTP alternatif, proxy, atau "
            "panel manajemen aplikasi."
        ),
        risks=[
            "Open proxy bisa dipakai untuk menyembunyikan jejak.",
            "Panel admin terekspos tanpa autentikasi.",
            "Aplikasi dengan versi rentan.",
        ],
        prevention=[
            "Batasi akses ke jaringan internal.",
            "Aktifkan autentikasi dan TLS.",
            "Patch aplikasi dan pantau log akses.",
        ],
    ),
    8443: dict(
        service="HTTPS Alt",
        risk=RISK_LOW,
        category="Web",
        summary="Web terenkripsi alternatif",
        what=(
            "Port 8443 sering dipakai sebagai HTTPS alternatif, misalnya panel "
            "administrasi atau aplikasi enterprise."
        ),
        risks=[
            "Panel admin terekspos ke publik.",
            "Konfigurasi TLS atau sertifikat yang lemah.",
        ],
        prevention=[
            "Batasi akses panel admin dengan VPN/IP allowlist.",
            "Gunakan TLS modern dan sertifikat yang valid.",
            "Patch aplikasi secara rutin.",
        ],
    ),
    8888: dict(
        service="Jupyter Notebook",
        risk=RISK_HIGH,
        category="Web",
        summary="Notebook interaktif",
        what=(
            "Jupyter Notebook secara default berjalan di port 8888 dan "
            "memungkinkan eksekusi kode dari browser."
        ),
        risks=[
            "Tanpa token/password, siapa pun bisa mengeksekusi kode (RCE).",
            "Data dan variabel environment bisa bocor.",
        ],
        prevention=[
            "Aktifkan token/password dan HTTPS.",
            "Jangan ekspos ke internet; akses lewat VPN.",
            "Batasi IP dan jalankan dengan user terbatas.",
        ],
    ),
    9200: dict(
        service="Elasticsearch",
        risk=RISK_HIGH,
        category="Database",
        summary="REST API pencarian/data",
        what=(
            "Elasticsearch menyediakan REST API pada port 9200 untuk pencarian "
            "dan pengelolaan data."
        ),
        risks=[
            "Default tanpa autentikasi sehingga seluruh data bisa dibaca atau dihapus.",
            "Sering menjadi target ransomware yang menghapus index.",
            "Kerentanan RCE pada versi lama.",
        ],
        prevention=[
            "Aktifkan security (basic auth) dan TLS.",
            "Jangan ekspos ke internet.",
            "Batasi dengan firewall/VPN dan update versi.",
        ],
    ),
    11211: dict(
        service="Memcached",
        risk=RISK_HIGH,
        category="Database",
        summary="Cache in-memory",
        what=(
            "Memcached adalah cache in-memory yang menyimpan data sementara untuk "
            "mempercepat aplikasi."
        ),
        risks=[
            "Tanpa autentikasi sehingga data cache bisa dibaca atau diubah.",
            "Dipakai untuk DDoS amplification lewat UDP 11211.",
            "Dapat membantu session hijacking.",
        ],
        prevention=[
            "Bind ke localhost/private network dan blokir UDP.",
            "Batasi dengan firewall dan network ACL.",
            "Jangan menyimpan data sensitif di cache.",
        ],
    ),
    27017: dict(
        service="MongoDB",
        risk=RISK_HIGH,
        category="Database",
        summary="Database MongoDB",
        what=(
            "MongoDB menerima koneksi database pada port ini."
        ),
        risks=[
            "Versi lama default tanpa autentikasi sehingga semua database terbuka.",
            "Data bisa dicuri atau dihapus (ransomware MongoDB).",
            "Brute-force kredensial.",
        ],
        prevention=[
            "Aktifkan authentication dan role-based access control.",
            "Bind ke localhost/private network; jangan ekspos ke internet.",
            "Gunakan TLS, firewall, dan backup yang teruji.",
        ],
    ),
    2052: dict(
        service="HTTP alternatif",
        risk=RISK_MED,
        category="Web",
        summary="HTTP non-standar (proxy CDN)",
        what=(
            "Port 2052 umum dipakai sebagai saluran HTTP alternatif, misalnya oleh "
            "proxy CDN seperti Cloudflare untuk meneruskan trafik HTTP non-standar."
        ),
        risks=[
            "Aplikasi di port ini sering melewati konfigurasi keamanan utama.",
            "Panel atau API tersembunyi lebih jarang diaudit.",
            "Tanpa TLS, kredensial bisa disadap di perjalanan.",
        ],
        prevention=[
            "Wajibkan HTTPS dan redirect otomatis.",
            "Pastikan berada di belakang WAF/CDN dengan autentikasi.",
            "Tutup port ini bila tidak dipakai.",
        ],
    ),
    2053: dict(
        service="HTTPS alternatif",
        risk=RISK_LOW,
        category="Web",
        summary="HTTPS non-standar (proxy CDN)",
        what=(
            "Port 2053 adalah pasangan terenkripsi dari 2052, dipakai proxy CDN "
            "untuk saluran HTTPS alternatif."
        ),
        risks=[
            "Konfigurasi TLS yang lemah pada saluran alternatif.",
            "Sertifikat atau jalur keamanan yang tidak dipantau.",
        ],
        prevention=[
            "Gunakan TLS modern dan sertifikat valid.",
            "Tutup port bila tidak dipakai dan dokumentasikan.",
            "Pantau lewat WAF/CDN yang sama dengan saluran utama.",
        ],
    ),
    2082: dict(
        service="cPanel (HTTP)",
        risk=RISK_HIGH,
        category="Web",
        summary="Panel hosting cPanel non-terenkripsi",
        what=(
            "Port 2082 adalah port default cPanel untuk panel hosting versi "
            "tanpa enkripsi."
        ),
        risks=[
            "Panel hosting terekspos = target brute-force kredensial akun hosting.",
            "Tanpa TLS, data akun dan password bisa disadap.",
            "Konfigurasi lama cPanel sering punya plugin/versi yang sudah kadaluwarsa.",
        ],
        prevention=[
            "Pindahkan ke HTTPS (port 2083) dan pakai URL asli, bukan IP.",
            "Aktifkan MFA pada cPanel dan batasi login per IP.",
            "Jangan ekspos port panel ke publik; akses lewat VPN atau allowlist.",
        ],
    ),
    2083: dict(
        service="cPanel (HTTPS)",
        risk=RISK_MED,
        category="Web",
        summary="Panel hosting cPanel terenkripsi",
        what=(
            "Port 2083 adalah port default cPanel untuk panel hosting versi "
            "HTTPS."
        ),
        risks=[
            "Target brute-force karena selalu terekspos publik.",
            "Tambahan tema/plugin cPanel lama bisa membawa kerentanan.",
        ],
        prevention=[
            "Aktifkan MFA, rate limiting, dan WAF untuk halaman login.",
            "Blokir akses panel dari negara/rentang IP yang tidak perlu.",
            "Update cPanel dan tema/plugin secara berkala.",
        ],
    ),
    2086: dict(
        service="WHM (HTTP)",
        risk=RISK_HIGH,
        category="Web",
        summary="WHM admin server non-terenkripsi",
        what=(
            "Port 2086 adalah port default WHM (Web Host Manager), panel admin "
            "tingkat server untuk cPanel, versi tanpa enkripsi."
        ),
        risks=[
            "WHM mengontrol seluruh server; akun yang bocor berarti akses penuh.",
            "Kredensial admin dikirim tanpa enkripsi.",
            "Sering jadi sasaran pencarian otomatis penyerang.",
        ],
        prevention=[
            "Gunakan WHM HTTPS (2087) dan tutup port 2086.",
            "Aktifkan MFA dan tentukan daftar IP yang boleh mengakses WHM.",
            "Blokir port ini di firewall publik dan akses lewat VPN.",
        ],
    ),
    2087: dict(
        service="WHM (HTTPS)",
        risk=RISK_MED,
        category="Web",
        summary="WHM admin server terenkripsi",
        what=(
            "Port 2087 adalah versi HTTPS dari WHM, panel admin server untuk "
            "cPanel."
        ),
        risks=[
            "Panel admin server yang terekspos publik sangat rawan brute-force.",
            "Kesalahan konfigurasi WHM memengaruhi seluruh akun di server.",
        ],
        prevention=[
            "Batasi akses WHM ke IP/VPN tertentu.",
            "Aktifkan MFA dan audit login berkala.",
            "Update OS, cPanel, dan komponen server rutin.",
        ],
    ),
    2095: dict(
        service="Webmail (HTTP)",
        risk=RISK_MED,
        category="Web",
        summary="Webmail non-terenkripsi",
        what=(
            "Port 2095 adalah port default webmail (Roundcube/Horde) versi "
            "tanpa enkripsi pada hosting cPanel."
        ),
        risks=[
            "Kredensial email disadap bila dipakai via HTTP.",
            "Form login email menjadi sasaran phishing dan brute-force.",
        ],
        prevention=[
            "Pakai versi HTTPS (2096) atau paksa redirect ke s webmail resmi.",
            "Aktifkan MFA pada email dan app password untuk klien.",
            "Blokir port 2095 di firewall publik.",
        ],
    ),
    2096: dict(
        service="Webmail (HTTPS)",
        risk=RISK_LOW,
        category="Web",
        summary="Webmail terenkripsi",
        what=(
            "Port 2096 adalah port default webmail cPanel versi HTTPS "
            "(misalnya Roundcube)."
        ),
        risks=[
            "Brute-force pada form login email.",
            "Tema/plugin webmail lama bisa mengandung kerentanan.",
        ],
        prevention=[
            "Aktifkan MFA dan rate limiting pada login webmail.",
            "Update webmail dan pakai tema bawaan yang terawat.",
            "Gunakan domain dengan sertifikat valid, bukan akses IP.",
        ],
    ),
}

# Layanan khusus UDP (port yang sama bisa punya arti berbeda dari TCP).

# ---- v5.1: needuhan port tambahan ----
def _pg_entry(service, risk, summary, what, risks, prevention, **extra):
    """Buat entri database dari format ringkas (bullet dipisah '|')."""
    entry = dict(
        service=service,
        risk=risk,
        category="Web",
        summary=summary,
        what=what,
        risks=[item.strip() for item in risks.split("|") if item.strip()],
        prevention=[item.strip() for item in prevention.split("|") if item.strip()],
    )
    entry.update(extra)
    return entry


_EXTRA_PORTS = {
    20: _pg_entry("FTP Data", RISK_HIGH, "Kanal data FTP (sering plaintext)",
        "Port 20 dipakai FTP mode aktif untuk mentransfer file. Berpasangan dengan port 21.",
        "Data dikirim tanpa enkripsi sehingga bisa disadap|Mode aktif membuka koneksi balik yang sulit difilter firewall",
        "Gunakan SFTP/FTPS|Blokir FTP aktif|Batasi akses lewat VPN", category="File transfer"),
    79: _pg_entry("Finger", RISK_LOW, "Layanan info pengguna (usang)",
        "Finger mengembalikan daftar pengguna yang login. Protokol lama dan jarang diperlukan.",
        "Membocorkan nama akun untuk brute-force|Rawan enumerasi pengguna",
        "Matikan layanan Finger|Blokir port 79 di firewall", category="Informasi"),
    81: _pg_entry("HTTP Alternatif", RISK_MED, "Web server di port non-standar",
        "Port 81 sering dipakai panel administrasi atau web server cadangan.",
        "Panel admin terekspos|Versi server mudah bocor lewat header",
        "Batasi akses panel|Terapkan HTTPS dan autentikasi kuat|Sembunyikan versi server", category="Web"),
    88: _pg_entry("Kerberos", RISK_MED, "Autentikasi domain Kerberos",
        "Port 88/TCP dipakai KDC Kerberos untuk tiket autentikasi domain.",
        "Salah konfigurasi bisa memungkinkan kerberos relay|Waktu server tidak sinkron mengganggu tiket",
        "Sinkronkan NTP|Batasi akses KDC|Pantau tiket anomali", category="Identity"),
    113: _pg_entry("Ident", RISK_LOW, "Identifikasi pemilik koneksi TCP",
        "Ident mengembalikan username dari koneksi TCP. Protokol lama.",
        "Membocorkan informasi akun sistem|Jarang diperlukan dan sering disalahgunakan",
        "Nonaktifkan jika tidak dipakai|Blokir port 113", category="Informasi"),
    179: _pg_entry("BGP", RISK_MED, "Routing BGP antar-router",
        "BGP peer memakai port 179 untuk pertukaran tabel routing.",
        "Session tanpa MD5 bisa disuntik route|Route leak mengganggu traffic",
        "Aktifkan MD5/TCP-AO|Filter prefix|Batasi peer", category="Networking"),
    427: _pg_entry("SLP", RISK_HIGH, "Service Location Protocol",
        "SLP digunakan penemuan layanan jaringan. Rentan reflected amplification.",
        "Bisa dipakai DDoS amplifikasi|Mengungkap layanan di jaringan internal",
        "Nonaktifkan SLP|Blokir UDP/TCP 427 di edge", category="Discovery"),
    464: _pg_entry("kpasswd", RISK_MED, "Perubahan password Kerberos",
        "Layanan kpasswd menangani perubahan password Kerberos.",
        "Endpoint sensitif jika terekspos|Brute-force password",
        "Batasi ke jaringan internal|Aktifkan kebijakan password kuat", category="Identity"),
    548: _pg_entry("AFP", RISK_MED, "Apple Filing Protocol",
        "AFP dipakai berbagi file macOS lama.",
        "Versi lama punya kerentanan|Autentikasi bisa lemah",
        "Gunakan SMB modern atau SFTP|Nonaktifkan AFP|Batasi firewall", category="File transfer"),
    554: _pg_entry("RTSP", RISK_MED, "Streaming video Real-Time",
        "RTSP mengontrol stream media, sering pada kamera IP.",
        "Stream bisa diakses tanpa autentikasi|Kamera terekspos Internet",
        "Wajibkan autentikasi|Batasi akses|Gunakan TLS", category="Media"),
    623: _pg_entry("IPMI / BMC", RISK_HIGH, "Manajemen server out-of-band",
        "Port 623 dipakai IPMI/RMCP+ untuk kendali server lewat BMC.",
        "Banyak BMC punya default credential| Akses fisik/power control bisa disalahgunakan",
        "Ganti password default|Terapkan MANET|Jangan expose ke Internet", category="Management"),
    636: _pg_entry("LDAPS", RISK_MED, "LDAP over TLS",
        "LDAP aman dengan TLS untuk direktori seperti Active Directory.",
        "Sertifikat tidak tervalidasi membuka MITM|Informasi direktori sensitif",
        "Validasi sertifikat|Gunakan StartTLS|Batasi query anonim", category="Identity"),
    873: _pg_entry("rsync", RISK_MED, "Sinkronisasi file",
        "rsync daemon menyinkronkan file antar host.",
        "Modul tanpa autentikasi bisa membaca/menulis file|Konfigurasi lemah exposes path sensitif",
        "Wajibkan auth|Batasi ke IP tepercaya|Gunakan SSH", category="File transfer"),
    902: _pg_entry("VMware ESXi", RISK_HIGH, "Manajemen host VMware",
        "Port 902 dipakai layanan manajemen VMware ESXi.",
        "Panel host terekspos|Versi lama punya CVE kritis",
        "Batasi ke jaringan management|Patch ESXi|Aktifkan lockdown mode", category="Virtualization"),
    989: _pg_entry("FTPS Data", RISK_MED, "Kanal data FTPS (implicit TLS)",
        "Port 989 membawa data FTPS dengan TLS eksplisit pada port 990.",
        "Sertifikat tidak divalidasi|Konfigurasi pasif salah bisa membuka port rentang luas",
        "Validasi sertifikat|Batasi rentang port pasif|Gunakan SFTP bila memungkinkan", category="File transfer"),
    990: _pg_entry("FTPS Control", RISK_MED, "Kanal kontrol FTPS",
        "Port 990 untuk FTPS implicit TLS.",
        "Credential bisa bocor jika TLS drop|Versi lama rentan",
        "Paksa TLS|Patch server|Batasi akses", category="File transfer"),
    1099: _pg_entry("Java RMI", RISK_HIGH, "Remote Method Invocation Java",
        "RMI registry memungkinkan Java object dipanggil dari jarak jauh.",
        "Deserialisasi tidak aman bisa RCE|Registry sering tanpa autentikasi",
        "Jangan expose ke Internet|Terapkan autentikasi|Patch runtime", category="Application"),
    1194: _pg_entry("OpenVPN", RISK_MED, "VPN TLS",
        "OpenVPN listen di 1194 TCP/UDP.",
        "Salah konfigurasi tls-auth membuka serangan|Credential bocor",
        "Gunakan tls-crypt|Rotasi key|Batasi akses", category="VPN"),
    1723: _pg_entry("PPTP", RISK_HIGH, "VPN PPTP (usang)",
        "PPTP memakai GRE + port 1723. Protokol lama dengan MS-CHAPv2 lemah.",
        "Enkripsi mudah dipecah|Rawan brute-force",
        "Ganti ke WireGuard/IPsec|Nonaktifkan PPTP", category="VPN"),
    2181: _pg_entry("ZooKeeper", RISK_HIGH, "Koordinasi cluster Kafka",
        "ZooKeeper menyimpan konfigurasi cluster. Secara default tanpa auth.",
        "Siapa pun bisa membaca/mengubah node|Bisa mengganggu seluruh cluster",
        "Aktifkan SASL auth|Batasi jaringan|Jangan expose", category="Database"),
    2222: _pg_entry("SSH Alternatif", RISK_MED, "SSH di port kustom",
        "SSH sering dipindah ke 2222 untuk mengurangi noise, bukan menggantikan keamanan.",
        "Brute-force tetap terjadi|Password login masih berisiko",
        "Gunakan key auth|Fail2ban|Batasi IP", category="Remote access"),
    2379: _pg_entry("etcd", RISK_HIGH, "Key-value store Kubernetes",
        "etcd menyimpan state cluster Kubernetes.",
        "Tanpa auth bisa membocorkan secret cluster|Write akses menguasai cluster",
        "Aktifkan TLS client auth|Batasi ke control plane|Audit akses", category="Orchestration"),
    3268: _pg_entry("AD Global Catalog", RISK_MED, "Katalog global Active Directory",
        "Port 3268 untuk query Global Catalog LDAP tanpa TLS.",
        "Query plaintext|Informasi direktori sensitif",
        "Gunakan 3269 (LDAPS)|Batasi query|Terapkan least privilege", category="Identity"),
    3269: _pg_entry("AD Global Catalog TLS", RISK_MED, "Katalog global LDAPS",
        "Versi TLS dari port 3268.",
        "Sertifikat tidak divalidasi|Enumerasi akun",
        "Validasi sertifikat|Batasi akses|Pantau query", category="Identity"),
    3690: _pg_entry("Subversion", RISK_MED, "Repository SVN",
        "svnserve melayani repository pada port 3690.",
        "Kode sumber bisa dibaca jika auth lemah|Versi server bocor",
        "Wajibkan auth|Gunakan svn+ssh|Patch server", category="Development"),
    4443: _pg_entry("HTTPS Alternatif", RISK_MED, "TLS web port kustom",
        "Port 4443 sering dipakai HTTPS alternatif atau reverse proxy.",
        "Sertifikat self-signed|Panel admin terekspos",
        "Gunakan sertifikat valid|Batasi akses|Aktifkan HSTS", category="Web"),
    5060: _pg_entry("SIP", RISK_MED, "VoIP signaling",
        "SIP mengatur panggilan VoIP.",
        "Register hijack|Brute-force extension|Penyadapan calls",
        "Gunakan TLS/SRTP|Rate limit register|Ganti password extension", category="VoIP"),
    5601: _pg_entry("Kibana", RISK_HIGH, "Dashboard Elasticsearch",
        "Kibana biasanya di 5601 untuk visualisasi log.",
        "Tanpa auth data log terekspos|Versi lama punya RCE",
        "Aktifkan auth|Batasi jaringan|Patch Elasticsearch stack", category="Monitoring"),
    5672: _pg_entry("AMQP", RISK_MED, "RabbitMQ messaging",
        "AMQP dipakai RabbitMQ untuk antrean pesan.",
        "Default guest/guest|Queue bisa dibaca pihak luar",
        "Ganti credential default|Aktifkan TLS|Batasi vhost", category="Messaging"),
    5984: _pg_entry("CouchDB", RISK_HIGH, "Database NoSQL HTTP",
        "CouchDB menyediakan API HTTP pada port 5984.",
        "Admin party mode memberi akses penuh|Database terekspos",
        "Nonaktifkan admin party|Wajibkan auth|Jangan expose", category="Database"),
    5985: _pg_entry("WinRM HTTP", RISK_HIGH, "Remote management Windows",
        "WinRM HTTP mengelola server Windows dari jarak jauh.",
        "Credential relay|Script execution jarak jauh",
        "Gunakan 5986 HTTPS|Batasi IP|Aktifkan kerberos auth", category="Remote access"),
    5986: _pg_entry("WinRM HTTPS", RISK_MED, "Remote management Windows TLS",
        "WinRM over HTTPS.",
        "Sertifikat self-signed|Akun privileged target serangan",
        "Validasi sertifikat|Batasi akses|Terapkan JEA", category="Remote access"),
    6443: _pg_entry("Kubernetes API", RISK_HIGH, "API server Kubernetes",
        "Port 6443 adalah endpoint API cluster Kubernetes.",
        "Anonymous auth|Token bocor memberi kontrol cluster",
        "Nonaktifkan anonymous|RBAC ketat|Batasi network policy", category="Orchestration"),
    7001: _pg_entry("WebLogic", RISK_HIGH, "Oracle WebLogic admin",
        "WebLogic console biasanya di 7001.",
        "Panel admin terekspos|CVE lama seperti CVE-2020-14882",
        "Patch WebLogic|Batasi console|Ganti credential default", category="Application"),
    8081: _pg_entry("HTTP Alternatif 2", RISK_MED, "Web/admin port kedua",
        "Port 8081 sering dipakai admin console atau service internal.",
        "Console tanpa autentikasi|Informasi versi bocor",
        "Wajibkan auth|Terapkan TLS|Batasi akses", category="Web"),
    8500: _pg_entry("Consul", RISK_HIGH, "Service discovery HashiCorp",
        "Consul UI/API pada 8500.",
        "UI tanpa auth membocorkan seluruh layanan|Bisa mengubah service",
        "Aktifkan ACL|Jangan expose|Gunakan TLS", category="Orchestration"),
    9042: _pg_entry("Cassandra CQL", RISK_HIGH, "Database Cassandra",
        "CQL native transport pada 9042.",
        "Default auth lemah|Data bisa dibaca langsung",
        "Aktifkan autentikasi|TLS|Batasi jaringan", category="Database"),
    9090: _pg_entry("Prometheus", RISK_MED, "Monitoring metrics",
        "Prometheus UI/API pada 9090.",
        "Membocorkan metrik internal|Endpoint tanpa auth",
        "Batasi akses|Gunakan reverse proxy auth|Jangan expose", category="Monitoring"),
    9092: _pg_entry("Kafka", RISK_HIGH, "Message broker Kafka",
        "Kafka broker listener pada 9092.",
        "Tanpa auth topik bisa dibaca/ditulis|Data sensitif bocor",
        "Aktifkan SASL/SSL|ACL topik|Batasi jaringan", category="Messaging"),
    9418: _pg_entry("Git", RISK_MED, "Git daemon",
        "Git daemon menyajikan repository tanpa autentikasi.",
        "Repository bisa di-clone siapa saja|Informasi kode bocor",
        "Gunakan SSH/HTTPS|Nonaktifkan git daemon|Batasi firewall", category="Development"),
    10000: _pg_entry("Webmin", RISK_HIGH, "Panel administrasi Webmin",
        "Webmin pada port 10000 mengelola server lewat web.",
        "Panel privileged|CVE lama RCE|Default credential",
        "Patch Webmin|Wajibkan MFA|Batasi IP", category="Management"),
    27018: _pg_entry("MongoDB Alternatif", RISK_HIGH, "MongoDB port kustom",
        "MongoDB sering dipindah ke 27018.",
        "Tanpa auth database terbuka|Port kustom bukan keamanan",
        "Aktifkan auth|Bind ke localhost|Jangan expose", category="Database"),
    50000: _pg_entry("DB2", RISK_MED, "IBM Db2 database",
        "Port 50000 dipakai IBM Db2.",
        "Akun default|Konfigurasi TLS lemah",
        "Ganti credential|Aktifkan TLS|Batasi akses", category="Database"),
}
for _port, _entry in _EXTRA_PORTS.items():
    PORTS.setdefault(_port, _entry)

HTTP_PORTS.update({81, 4443, 5601, 7001, 8008, 8069, 8081, 8090, 8123, 8500, 9000, 9090, 10000})


UDP_PORTS: dict[int, dict] = {
    137: dict(
        service="NetBIOS Name Service",
        risk=RISK_MED,
        summary="Nama komputer Windows terekspos",
        what=(
            "NetBIOS Name Service (NBNS) dipakai komputer Windows lama untuk "
            "menerjemahkan nama komputer menjadi alamat IP di jaringan lokal."
        ),
        risks=[
            "Membocorkan nama komputer, workgroup, dan alamat IP ke jaringan.",
            "Rawan NetBIOS name poisoning/responder attack di jaringan lokal.",
            "Sering ikut aktif di perangkat lama meski tidak dibutuhkan.",
        ],
        prevention=[
            "Matikan NetBIOS over TCP/IP jika tidak dipakai.",
            "Blokir UDP 137 di firewall dan batasi ke jaringan lokal.",
            "Migrasikan penamaan ke DNS yang dikelola.",
        ],
    ),
    138: dict(
        service="NetBIOS Datagram",
        risk=RISK_MED,
        summary="Broadcast datagram NetBIOS",
        what=(
            "UDP 138 dipakai untuk layanan datagram NetBIOS, termasuk browser "
            "dan pengumuman nama di jaringan Windows lama."
        ),
        risks=[
            "Membocorkan daftar komputer dan layanan di jaringan.",
            "Bisa dipakai untuk spoofing/poisoning pada jaringan lokal.",
        ],
        prevention=[
            "Nonaktifkan NetBIOS over TCP/IP bila tidak diperlukan.",
            "Blokir UDP 137-139 dari jaringan yang tidak tepercaya.",
        ],
    ),
    162: dict(
        service="SNMP Trap",
        risk=RISK_INFO,
        summary="Penerima notifikasi SNMP",
        what=(
            "UDP 162 menerima trap/notifikasi dari perangkat SNMP. Biasanya "
            "hanya dibuka di server monitoring, bukan di host biasa."
        ),
        risks=[
            "Jika terekspos, penyerang bisa mengirim trap palsu untuk mengelabui monitoring.",
            "Membocorkan keberadaan sistem monitoring internal.",
        ],
        prevention=[
            "Batasi ke IP server monitoring saja.",
            "Gunakan SNMPv3 dengan autentikasi dan enkripsi.",
        ],
    ),
    500: dict(
        service="IKE / IPsec",
        risk=RISK_MED,
        summary="Negosiasi VPN IPsec",
        what=(
            "UDP 500 dipakai untuk negosiasi fase pertama IPsec/IKE, umumnya "
            "pada gateway VPN."
        ),
        risks=[
            "Membocorkan keberadaan gateway VPN dan vendor perangkat.",
            "Implementasi IKE lama bisa rentan terhadap downgrade atau DoS.",
        ],
        prevention=[
            "Update firmware gateway dan gunakan IKEv2.",
            "Batasi akses VPN ke klien yang berhak dan aktifkan MFA.",
        ],
    ),
    520: dict(
        service="RIP",
        risk=RISK_MED,
        summary="Routing Information Protocol",
        what=(
            "UDP 520 dipakai RIP untuk bertukar tabel routing antar-router. "
            "Protokol ini hampir tidak pernah dibutuhkan di internet publik."
        ),
        risks=[
            "Route injection jika tanpa autentikasi, bisa mengalihkan trafik.",
            "Membocorkan topologi jaringan internal.",
        ],
        prevention=[
            "Matikan RIP dan gunakan routing statis/OSPF dengan autentikasi.",
            "Blokir UDP 520 di firewall perbatasan.",
        ],
    ),
    1900: dict(
        service="SSDP / UPnP",
        risk=RISK_MED,
        summary="Discovery UPnP",
        what=(
            "UDP 1900 dipakai SSDP, protokol discovery untuk perangkat UPnP "
            "seperti router, smart TV, dan printer."
        ),
        risks=[
            "Membocorkan daftar perangkat dan layanan di jaringan.",
            "UPnP sering membuka port di router secara otomatis (NAT traversal).",
            "Bisa dipakai untuk amplifikasi DDoS jika terekspos ke internet.",
        ],
        prevention=[
            "Matikan UPnP di router jika tidak dipakai.",
            "Blokir UDP 1900 dari internet dan batasi ke LAN.",
        ],
    ),
    4500: dict(
        service="IPsec NAT-T",
        risk=RISK_LOW,
        summary="IPsec melewati NAT",
        what=(
            "UDP 4500 dipakai IPsec NAT-Traversal agar VPN tetap bekerja di "
            "belakang NAT."
        ),
        risks=[
            "Membocorkan keberadaan gateway VPN.",
            "Implementasi lama bisa terkena DoS.",
        ],
        prevention=[
            "Batasi hanya untuk klien VPN yang berhak.",
            "Update firmware dan gunakan konfigurasi IKEv2 modern.",
        ],
    ),
    5353: dict(
        service="mDNS",
        risk=RISK_LOW,
        summary="Discovery multicast lokal",
        what=(
            "UDP 5353 dipakai mDNS (Bonjour/Avahi) untuk menemukan perangkat "
            "dan layanan di jaringan lokal tanpa server DNS."
        ),
        risks=[
            "Membocorkan nama host, printer, dan layanan internal.",
            "Bisa dipakai untuk enumerasi jaringan lokal.",
        ],
        prevention=[
            "Batasi mDNS ke LAN dan blokir di perbatasan jaringan.",
            "Matikan responder mDNS pada perangkat yang tidak membutuhkan.",
        ],
    ),
    5355: dict(
        service="LLMNR",
        risk=RISK_MED,
        summary="Resolusi nama lokal Windows",
        what=(
            "UDP 5355 dipakai LLMNR untuk resolusi nama ketika DNS gagal, "
            "umumnya pada Windows."
        ),
        risks=[
            "Rawan LLMNR poisoning untuk mencuri hash kredensial.",
            "Membocorkan nama host dan domain internal.",
        ],
        prevention=[
            "Nonaktifkan LLMNR lewat Group Policy.",
            "Blokir UDP 5355 di firewall.",
        ],
    ),
}

# Port UDP yang dipindai pada opsi "UDP (port umum)".
UDP_SCAN_PORTS = [
    53, 67, 68, 69, 123, 137, 138, 161, 162, 500, 514, 520,
    1900, 4500, 5353, 5355, 11211,
]

# Port yang dipindai pada mode "Cepat".

# UDP tambahan yang sering muncul saat scan probe.
_EXTRA_UDP = {
    7: _pg_entry("Echo", RISK_LOW, "Layanan echo UDP",
        "Echo mengembalikan data yang diterima. Dipakai untuk diagnostik jaringan.",
        "Bisa dipakai amplifikasi traffic|Jarang diperlukan",
        "Nonaktifkan|Blokir di firewall", category="Diagnostic"),
    19: _pg_entry("Chargen", RISK_MED, "Character generator",
        "Chargen menghasilkan aliran karakter, rawan amplifikasi.",
        "Dipakai DDoS amplification|Mengganggu bandwidth",
        "Nonaktifkan layanan|Blokir UDP 19", category="Diagnostic"),
    49: _pg_entry("TACACS+", RISK_MED, "Autentikasi perangkat jaringan",
        "TACACS+ mengelola akses admin router/switch.",
        "Salah konfigurasi bisa bypass auth|Traffic plaintext pada implementasi lama",
        "Gunakan versi terenkripsi|Batasi ke perangkat network|Rotasi kunci", category="Identity"),
    53: _pg_entry("DNS", RISK_MED, "Domain Name System",
        "DNS menerjemahkan domain ke alamat IP.",
        "Open resolver dipakai amplifikasi DDoS|Cache poisoning",
        "Batasi resolver|Aktifkan DNSSEC|Rate limit", category="Networking"),
    88: _pg_entry("Kerberos UDP", RISK_MED, "KDC Kerberos lewat UDP",
        "Kerberos juga melayani tiket lewat UDP/88.",
        "Salah konfigurasi memungkinkan relay|Waktu tidak sinkron",
        "Sinkronkan NTP|Batasi akses KDC", category="Identity"),
    514: _pg_entry("Syslog", RISK_LOW, "Logging sistem",
        "Syslog menerima log perangkat dan server.",
        "Log bisa dibocorkan|Bisa disuntik log palsu",
        "Gunakan TLS syslog|Batasi sumber|Simpan log terpisah", category="Logging"),
    546: _pg_entry("DHCPv6 Client", RISK_LOW, "DHCPv6",
        "Klien DHCPv6 meminta alamat dan opsi jaringan.",
        "Rogue DHCP memberi DNS palsu|Informasi jaringan bocor",
        "Aktifkan DHCP snooping|Batasi VLAN", category="Networking"),
    547: _pg_entry("DHCPv6 Server", RISK_MED, "Server DHCPv6",
        "Server DHCPv6 memberikan konfigurasi alamat.",
        "Rogue server bisa mengalihkan traffic|Konflik IP",
        "DHCPv6 snooping|Batasi port di switch", category="Networking"),
    623: _pg_entry("IPMI UDP", RISK_HIGH, "Manajemen BMC",
        "IPMI/ASF juga memakai UDP/623.",
        "Default credential|Bisa mengendalikan power server",
        "Ganti password|MANET|Jangan expose", category="Management"),
    2049: _pg_entry("NFS UDP", RISK_HIGH, "Network File System",
        "NFS versi lama memakai UDP.",
        "Export dengan root squashing mati|Data bersama terbuka",
        "Gunakan NFSv4/TCP|Batasi export|Aktifkan kerberos", category="File transfer"),
    11211: _pg_entry("Memcached UDP", RISK_HIGH, "Cache memcached",
        "Memcached merespons UDP dan rawan amplification.",
        "DDoS amplification|Data cache tanpa auth",
        "Nonaktifkan UDP|Bind localhost|Wajibkan SASL", category="Database"),
}
for _port, _entry in _EXTRA_UDP.items():
    UDP_PORTS.setdefault(_port, _entry)

QUICK_PORTS = [
    21, 22, 23, 25, 53, 69, 80, 110, 111, 123, 135, 139, 143, 161,
    389, 443, 445, 465, 514, 587, 631, 993, 995, 1080, 1433, 1521,
    2049, 2375, 3000, 3306, 3389, 5000, 5432, 5900, 6379, 8000,
    8080, 8443, 8888, 9200, 11211, 27017,
]

# Daftar 100 port yang paling sering dipakai/dipindai.
TOP_100_PORTS = [
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111,
    113, 119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465,
    513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995,
    1025, 1026, 1027, 1028, 1029, 1080, 1110, 1433, 1720, 1723, 1755,
    1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389, 3986,
    4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666,
    5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081,
    8443, 8888, 9100, 9200, 9999, 10000, 11211, 27017, 32768, 49152,
    49153,
]

# Profil pemindaian. "ports" = daftar port, atau "start"/"end" untuk rentang.
SCAN_PROFILES = [
    {"label": "Cepat (port umum)", "ports": QUICK_PORTS},
    {"label": "100 port populer", "ports": TOP_100_PORTS},
    {
        "label": "Web",
        "ports": [80, 443, 3000, 5000, 8000, 8080, 8443, 8888,
                  2052, 2053, 2083, 2087, 2095, 2096],
    },
    {"label": "Database", "ports": [1433, 1521, 3306, 5432, 6379, 9200, 11211, 27017]},
    {"label": "Remote Access", "ports": [22, 23, 3389, 5900]},
    {"label": "1 - 1024", "start": 1, "end": 1024},
    {"label": "1 - 65535 (lambat)", "start": 1, "end": 65535},
    {"label": "Kustom", "start": 1, "end": 1024, "custom": True},
]

# Referensi CVE historis untuk edukasi. Ini BUKAN hasil deteksi versi;
# selalu verifikasi versi dan konfigurasi aktual sebelum mengambil kesimpulan.
CVE_REFERENCES: dict[int, list[tuple[str, str]]] = {
    21: [
        ("CVE-2015-3306", "ProFTPD 1.3.5 mod_copy: penyerang tanpa autentikasi dapat menyalin/menulis file dan mengeksekusi perintah."),
    ],
    22: [
        ("CVE-2024-6387", "regreSSHion: race condition pada OpenSSH < 9.8p1 yang dapat berujung RCE tanpa autentikasi pada sistem glibc."),
    ],
    445: [
        ("CVE-2017-0144", "EternalBlue: kerentanan SMBv1 yang dipakai WannaCry untuk menyebar."),
        ("CVE-2020-0796", "SMBGhost: kerentanan kompresi SMBv3 pada Windows 10 1903/1909."),
    ],
    3389: [
        ("CVE-2019-0708", "BlueKeep: RCE pre-autentikasi pada Remote Desktop Services Windows lama."),
    ],
    6379: [
        ("CVE-2022-0543", "Redis Lua sandbox escape pada paket Debian/Ubuntu tertentu yang dapat berujung RCE."),
    ],
    9200: [
        ("CVE-2015-1427", "Elasticsearch Groovy sandbox: eksekusi kode jarak jauh pada versi 1.3.x/1.4.x."),
    ],
    11211: [
        ("CVE-2018-1000115", "Memcached 1.5.5: DoS jarak jauh melalui UDP yang juga dipakai untuk amplifikasi DDoS."),
    ],
}


def get_port_info(port: int, proto: str = "tcp", result=None) -> dict:
    """Info port + bukti hasil scan. Tetap kompatibel untuk pemanggil lama."""
    base = UDP_PORTS.get(port) if proto == "udp" else None
    if base is None:
        base = PORTS.get(port)
    if base is None:
        label = "UDP" if proto == "udp" else "TCP"
        base = dict(
            service="Tidak dikenal",
            risk=RISK_INFO,
            summary=f"Layanan {label} tidak terdaftar di database umum",
            what=(
                f"Port {label} {port} tidak ada di daftar port umum CyberHunt. Bisa "
                "jadi ini layanan kustom, aplikasi internal, atau port dinamis yang "
                "dibuka sementara oleh sebuah program."
            ),
            risks=[
                "Risiko sangat bergantung pada aplikasi yang mendengarkan di port ini.",
                "Layanan internal yang terekspos bisa membocorkan data atau menerima perintah tanpa autentikasi.",
                "Port yang tidak terdokumentasi menyulitkan audit dan monitoring.",
            ],
            prevention=[
                "Identifikasi proses yang memakai port ini (misalnya dengan netstat/ss atau Resource Monitor).",
                "Jika tidak diperlukan, tutup layanannya dan blokir di firewall.",
                "Wajibkan autentikasi dan enkripsi untuk layanan yang memang harus terbuka.",
                "Dokumentasikan port yang dipakai agar mudah diaudit.",
            ],
        )

    info = dict(base)
    if result is None:
        return info

    observed = []
    product = getattr(result, "product", "") or ""
    version = getattr(result, "version", "") or ""
    banner = getattr(result, "banner", "") or ""
    http = getattr(result, "http", None) or {}
    tls = getattr(result, "tls", None) or {}

    if product:
        observed.append(f"Produk: {product}{(' ' + version) if version else ''}")
    if banner:
        observed.append(f"Banner: {banner[:160]}")
    if http.get("status"):
        observed.append(f"HTTP {http['status']} · {http.get('server') or '-'}")
    if http.get("title"):
        observed.append(f"Judul: {http['title'][:120]}")
    if tls.get("subject"):
        observed.append(f"TLS subject: {tls['subject'][:120]}")
    if getattr(result, "latency_ms", None) is not None:
        observed.append(f"Latensi {result.latency_ms:.1f} ms")
    observed.append(f"State: {getattr(result, 'state', 'open')}/{proto}")

    info["observed"] = observed
    info["detected_product"] = product
    info["detected_version"] = version
    if info["service"] == "Tidak dikenal":
        if product:
            info["service"] = product[:60]
            info["summary"] = f"Layanan terdeteksi: {product[:60]}"
        elif http.get("server"):
            info["service"] = f"HTTP ({http['server'][:40]})"
            info["summary"] = "Web server pada port non-standar"
    return info
