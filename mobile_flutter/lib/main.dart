import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'app_state.dart';
import 'crypto_screen.dart';
import 'extra_screens.dart';
import 'ui.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await appState.init();
  runApp(const CyberHuntApp());
}

class CyberHuntSplash extends StatefulWidget {
  const CyberHuntSplash({super.key});

  @override
  State<CyberHuntSplash> createState() => _CyberHuntSplashState();
}

class _CyberHuntSplashState extends State<CyberHuntSplash> with SingleTickerProviderStateMixin {
  late final AnimationController _controller = AnimationController(
    vsync: this,
    duration: const Duration(milliseconds: 1500),
  )..forward();

  @override
  void dispose() {
    _controller.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final ease = CurvedAnimation(parent: _controller, curve: Curves.easeOutCubic);
    return Scaffold(
      backgroundColor: kBg,
      body: Center(
        child: FadeTransition(
          opacity: ease,
          child: ScaleTransition(
            scale: Tween<double>(begin: 0.82, end: 1).animate(ease),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                RotationTransition(
                  turns: Tween<double>(begin: -0.04, end: 0).animate(ease),
                  child: Image.asset('assets/cyberhunt_logo.png', width: 112, height: 112),
                ),
                const SizedBox(height: 20),
                const Text('CYBERHUNT', style: TextStyle(color: kNeon, fontSize: 27, fontWeight: FontWeight.w800, letterSpacing: 2.2)),
                const SizedBox(height: 8),
                const Text('Network Security Toolkit', style: TextStyle(color: kMuted, fontSize: 13)),
                const SizedBox(height: 28),
                SizedBox(
                  width: 120,
                  child: AnimatedBuilder(
                    animation: _controller,
                    builder: (_, __) => LinearProgressIndicator(
                      minHeight: 3,
                      borderRadius: BorderRadius.circular(4),
                      backgroundColor: kCard2,
                      color: kNeon,
                      value: ease.value,
                    ),
                  ),
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

class CyberHuntApp extends StatefulWidget {
  const CyberHuntApp({super.key});

  @override
  State<CyberHuntApp> createState() => _CyberHuntAppState();
}

class _CyberHuntAppState extends State<CyberHuntApp> with TickerProviderStateMixin {
  int _index = 0;
  final GlobalKey<ScaffoldState> _scaffold = GlobalKey<ScaffoldState>();
  late final AnimationController _pulse = AnimationController(vsync: this, duration: const Duration(seconds: 2))..repeat(reverse: true);
  late final AnimationController _transition = AnimationController(vsync: this, duration: const Duration(milliseconds: 420));
  bool _showSplash = true;

  @override
  void initState() {
    super.initState();
    _transition.value = 1;
    WidgetsBinding.instance.addPostFrameCallback((_) async {
      await Future<void>.delayed(const Duration(milliseconds: 1600));
      if (!mounted) return;
      setState(() => _showSplash = false);
      WidgetsBinding.instance.addPostFrameCallback((_) {
        final ctx = _scaffold.currentState?.context;
        if (ctx != null && ctx.mounted) requireAuthorization(ctx);
      });
    });
  }

  @override
  void dispose() {
    _pulse.dispose();
    _transition.dispose();
    super.dispose();
  }

  static const List<String> _titles = [
    'Scanner', 'PCAP', 'Repeater', 'Crawler', 'Proxy', 'Decoder', 'Comparer',
    'Dashboard', 'Security Analyzer', 'Intruder/Fuzzer', 'Traffic Monitor',
    'Port Database', 'HTTP Inspector', 'Reports', 'Settings', 'Crypto Lab',
  ];
  static const List<IconData> _icons = [
    Icons.radar, Icons.storage, Icons.http, Icons.travel_explore,
    Icons.hub, Icons.code, Icons.compare_arrows, Icons.dashboard,
    Icons.security, Icons.bolt, Icons.monitor_heart, Icons.table_chart,
    Icons.find_replace, Icons.article, Icons.settings, Icons.vpn_key,
  ];

  late final List<Widget> _pages = [
    const ScannerScreen(), const PcapScreen(),
    AnimatedBuilder(
      animation: appState,
      builder: (_, __) => RepeaterScreen(key: ValueKey(appState.repeaterRequest ?? 'empty')),
    ),
    const CrawlerScreen(),
    const ProxyScreen(), const DecoderScreen(), const ComparerScreen(),
    DashboardScreen(onGo: _go), const AnalyzerScreen(), FuzzerScreen(onGo: _go),
    const TrafficScreen(), const PortDbScreen(), const InspectorScreen(),
    const ReportsScreen(), const AdvancedSettingsScreen(), const CryptoLabScreen(),
  ];

  void _openDrawer() => _scaffold.currentState?.openDrawer();


  void _go(int i) {
    if (i != _index) _transition.forward(from: 0);
    setState(() => _index = i);
    _scaffold.currentState?.closeDrawer();
    Navigator.of(context).maybePop();
  }

  void _help() {
    showDialog(
      context: context,
      builder: (_) => AlertDialog(
        backgroundColor: kCard,
        title: Row(children: const [
          Icon(Icons.help_outline, color: kNeon),
          SizedBox(width: 8),
          Text('Cara Pakai', style: TextStyle(color: kText)),
        ]),
        content: SingleChildScrollView(
          child: Text(_helpText(_index), style: const TextStyle(color: kMuted, height: 1.5)),
        ),
        actions: [
          TextButton.icon(
            icon: const Icon(Icons.copy, size: 16),
            label: const Text('Salin'),
            onPressed: () => Clipboard.setData(ClipboardData(text: _helpText(_index))),
          ),
          TextButton(onPressed: () => Navigator.pop(context), child: const Text('Tutup')),
        ],
      ),
    );
  }

  String _helpText(int i) {
    switch (i) {
      case 0:
        return 'SCAN\n1. Isi target: 127.0.0.1 atau domain, pisah koma untuk banyak target.\n'
            '2. Pilih TCP/UDP dan profil port.\n3. Tekan MULAI SCAN.\n'
            '4. Ekspor hasil lewat tombol CSV/JSON di bagian HASIL.\n'
            '5. Gunakan scrollbar; tombol panah di kanan bawah kembali ke atas.\n'
            'Catatan: UDP tanpa respons tidak ditandai sebagai open.\n'
            'Contoh: scanme.nmap.org → profil Web → MULAI SCAN.';
      case 1:
        return 'PCAP\n1. Tekan PILIH FILE .PCAP.\n2. Filter: tcp, udp, dns, port == 80, ip == 1.2.3.4.\n'
            '3. Tombol CONTOH memuat PCAP sintetis untuk mencoba parser.';
      case 2:
        return 'REPEATER\n1. Isi URL lengkap, method, header, body.\n2. Tekan KIRIM REQUEST.\n'
            '3. Centang trust TLS hanya untuk lab.';
      case 3:
        return 'CRAWLER\n1. Isi URL awal.\n2. Pilih batas halaman.\n3. Tekan MULAI CRAWL. '
            'Hanya link dalam host yang sama yang diikuti.';
      case 4:
        return 'PROXY\n1. Tekan MULAI PROXY.\n2. Set proxy Wi-Fi/browser ke 127.0.0.1:8080.\n'
            '3. HTTP tercatat lengkap. HTTPS hanya CONNECT tunnel.';
      case 5:
        return 'DECODER\n1. Pilih operasi.\n2. Tempel teks.\n3. Tekan PROSES.\n'
            'Contoh: aGVsbG8= + Base64 Decode → hello.';
      case 6:
        return 'COMPARER\n1. Tempel teks A dan B.\n2. Tekan BANDINGKAN.\n'
            'Baris identik, berubah, ditambah, dan dihapus ditandai.';
      case 7:
        return 'DASHBOARD\nRingkasan hasil scan terakhir: target, port terbuka, skor risiko, grade, temuan.\n'
            'Contoh: jalankan SCAN lalu buka Dashboard; quick action langsung membuka tab terkait.';
      case 8:
        return 'SECURITY ANALYZER\n1. Jalankan scan.\n2. Tekan REFRESH DARI SCANNER.\n'
            '3. Filter Semua/Kritis/Peringatan/Info/CVE. Contoh: filter CVE menampilkan temuan bertanda CVE-.';
      case 9:
        return 'FUZZER\n1. Isi URL: 127.0.0.1:8080, //host/path, atau request mentah.\n'
            '2. Isi parameter + payload per baris.\n3. Atur delay/timeout, lalu MULAI FUZZ.\n'
            'Contoh payload: admin\ntest\n\' OR 1=1-- . Centang izinkan target publik hanya untuk aset sendiri.';
      case 10:
        return 'TRAFFIC MONITOR\n1. Pilih file .pcap atau tekan CONTOH.\n'
            '2. Tekan ANALISIS. Kartu menampilkan pps, bandwidth, SYN tanpa ACK, dan alert flood.\n'
            '3. Untuk data langsung, jalankan Proxy lalu tekan REFRESH DARI PROXY.';
      case 11:
        return 'PORT DATABASE\n1. Cari port, layanan, kategori, risiko, atau ringkasan.\n'
            '2. Filter protokol TCP/UDP dan level risiko.\n3. Pilih entri untuk detail + CVE, lalu SALIN DETAIL.';
      case 12:
        return 'HTTP INSPECTOR\n1. Tempel request atau response mentah.\n2. Tekan PARSE REQUEST / PARSE RESPONSE.\n'
            '3. AMBIL DARI REPEATER memuat response terakhir. Contoh: GET / HTTP/1.1\\r\\nHost: localhost\\r\\n\\r\\n';
      case 13:
        return 'REPORTS\n1. Jalankan scan, fuzz, atau request agar riwayat terisi.\n'
            '2. Pilih format JSON/CSV/HTML/Nmap XML.\n3. Tekan EKSPOR untuk menyimpan file.';
      case 14:
        return 'SETTINGS\nAtur threads, timeout, banner, deep inspection, UDP, WAF-safe, dan TLS fuzzer.\n'
            'Contoh: target produksi → matikan deep, turunkan threads ke 50, aktifkan WAF-safe.';
      case 15:
        return 'CRYPTO LAB\n5 sub-tab: Hash & HMAC, Fernet, RSA/EC, CA & Certificate, JWT.\n'
            'Contoh: Base64/JWT decode; Hash "cyberhunt" dengan SHA-256; generate RSA-2048 lalu tanda tangani pesan.';
      default:
        return 'SETTINGS\nPengaturan sesi dan info aplikasi. CyberHunt Mobile Flutter v2.3.';
    }
  }

  @override
  Widget build(BuildContext context) {
    final wide = MediaQuery.sizeOf(context).width >= 900;
    return MaterialApp(
      debugShowCheckedModeBanner: false,
      title: 'CyberHunt Mobile',
      theme: ThemeData(
        useMaterial3: true,
        colorScheme: ColorScheme.fromSeed(seedColor: kNeon, brightness: Brightness.dark),
        scaffoldBackgroundColor: kBg,
        appBarTheme: const AppBarTheme(
          backgroundColor: kCard,
          foregroundColor: kText,
          elevation: 0,
          titleTextStyle: TextStyle(fontSize: 17, fontWeight: FontWeight.w700, color: kText),
        ),
        bottomNavigationBarTheme: const BottomNavigationBarThemeData(
          backgroundColor: kCard,
          selectedItemColor: kNeon,
          unselectedItemColor: kMuted,
          type: BottomNavigationBarType.fixed,
          selectedLabelStyle: const TextStyle(fontSize: 11),
          unselectedLabelStyle: const TextStyle(fontSize: 11),
        ),
        inputDecorationTheme: InputDecorationTheme(
          filled: true,
          fillColor: kCard2,
          hintStyle: const TextStyle(color: kMuted),
          border: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: const BorderSide(color: kBorder)),
          enabledBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: const BorderSide(color: kBorder)),
          focusedBorder: OutlineInputBorder(borderRadius: BorderRadius.circular(14), borderSide: const BorderSide(color: kNeon, width: 1.5)),
        ),
      ),
      home: _showSplash
          ? const CyberHuntSplash()
          : Scaffold(
              key: _scaffold,
              drawer: Drawer(
          backgroundColor: kCard,
          child: SafeArea(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Container(
                  padding: const EdgeInsets.fromLTRB(20, 24, 20, 18),
                  decoration: const BoxDecoration(
                    gradient: LinearGradient(colors: [Color(0xFF0B2B24), kCard]),
                    border: Border(bottom: BorderSide(color: kBorder)),
                  ),
                  child: Row(children: [
                    ClipRRect(
                      borderRadius: BorderRadius.circular(12),
                      child: Image.asset('assets/cyberhunt_logo.png', width: 46, height: 46, fit: BoxFit.cover),
                    ),
                    const SizedBox(width: 12),
                    const Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                      Text('CYBERHUNT', style: TextStyle(color: kNeon, fontSize: 21, fontWeight: FontWeight.w800, letterSpacing: 1.2)),
                      SizedBox(height: 5),
                      Text('Network Security Toolkit', style: TextStyle(color: kMuted, fontSize: 12)),
                    ])),
                  ]),
                ),
                Expanded(
                  child: ListView.builder(
                    padding: const EdgeInsets.symmetric(vertical: 10),
                    itemCount: _titles.length,
                    itemBuilder: (_, i) => ListTile(
                      leading: Icon(_icons[i], color: _index == i ? kNeon : kCyan),
                      title: Text(_titles[i], style: TextStyle(color: _index == i ? kNeon : kText)),
                      selected: _index == i,
                      onTap: () => _go(i),
                    ),
                  ),
                ),
                const Padding(
                  padding: EdgeInsets.all(16),
                  child: Text('v2.4 Flutter • 16 tools • audit only on owned systems', style: TextStyle(color: kMuted, fontSize: 11)),
                ),
              ],
            ),
          ),
        ),
        appBar: AppBar(
          leading: AnimatedBuilder(
            animation: _pulse,
            builder: (_, child) => IconButton(
              icon: Icon(Icons.menu, color: Color.lerp(kCyan, kNeon, _pulse.value)),
              onPressed: _openDrawer,
            ),
          ),
          title: AnimatedSwitcher(
            duration: const Duration(milliseconds: 350),
            switchInCurve: Curves.easeOutBack,
            transitionBuilder: (child, anim) => SlideTransition(
              position: Tween<Offset>(begin: const Offset(0, 0.35), end: Offset.zero).animate(anim),
              child: FadeTransition(opacity: anim, child: child),
            ),
            child: Row(key: ValueKey(_index), children: [
              AnimatedBuilder(
                animation: _pulse,
                builder: (_, __) => Transform.scale(
                  scale: 0.94 + _pulse.value * 0.08,
                  child: Image.asset('assets/cyberhunt_logo.png', width: 24, height: 24),
                ),
              ),
              const SizedBox(width: 8),
              Text(_titles[_index].toUpperCase()),
            ]),
          ),
          actions: [
            AnimatedBuilder(
              animation: appState,
              builder: (_, __) => statusPill(appState.authorized ? 'IZIN AKTIF' : 'PERLU IZIN', appState.authorized ? kNeon : kAmber),
            ),
            const SizedBox(width: 6),
            IconButton(tooltip: 'Cara Pakai', icon: const Icon(Icons.help_outline, color: kNeon), onPressed: _help),
          ],
        ),
        body: AnimatedBuilder(
          animation: _transition,
          builder: (context, child) => DecoratedBox(
            decoration: BoxDecoration(
              gradient: LinearGradient(
                begin: Alignment.topLeft,
                end: Alignment.bottomRight,
                colors: [
                  kBg,
                  Color.lerp(kBg, kNeon, 0.035 + (1 - _transition.value) * 0.06)!,
                  kBg,
                ],
              ),
            ),
            child: Opacity(
              opacity: 0.65 + _transition.value * 0.35,
              child: Transform.translate(
                offset: Offset(0, (1 - _transition.value) * 18),
                child: child,
              ),
            ),
          ),
          child: SafeArea(
            child: Row(
              children: [
                if (wide)
                  NavigationRail(
                    backgroundColor: kCard2,
                    selectedIndex: _index,
                    labelType: NavigationRailLabelType.all,
                    onDestinationSelected: _go,
                    destinations: [
                      for (int i = 0; i < _titles.length; i++)
                        NavigationRailDestination(icon: Icon(_icons[i]), selectedIcon: Icon(_icons[i], color: kNeon), label: Text(_titles[i])),
                    ],
                  ),
                Expanded(child: IndexedStack(index: _index, children: _pages)),
              ],
            ),
          ),
        ),
        bottomNavigationBar: wide
            ? null
            : BottomNavigationBar(
                currentIndex: const {0: 0, 2: 1, 5: 2, 6: 3}[_index] ?? 4,
                onTap: (i) {
                  if (i == 4) {
                    _openDrawer();
                  } else {
                    _go(const [0, 2, 5, 6][i]);
                  }
                },
                items: const [
                  BottomNavigationBarItem(icon: Icon(Icons.radar), label: 'Scan'),
                  BottomNavigationBarItem(icon: Icon(Icons.http), label: 'Request'),
                  BottomNavigationBarItem(icon: Icon(Icons.code), label: 'Decode'),
                  BottomNavigationBarItem(icon: Icon(Icons.compare_arrows), label: 'Compare'),
                  BottomNavigationBarItem(icon: Icon(Icons.menu), label: 'Menu'),
                ],
              ),
      ),
    );
  }
}

// ---------------------------------------------------------------- Scanner

const List<int> _quickPorts = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 8080, 8443];
const List<int> _webPorts = [80, 443, 8080, 8443, 3000, 5000, 8000, 8888];
const List<int> _dbPorts = [1433, 1521, 3306, 3389, 5432, 6379, 9042, 9200, 11211, 27017];
const List<int> _remotePorts = [22, 23, 135, 139, 445, 3389, 5900, 5985, 5986];
const List<int> _topPorts = [
  1, 7, 9, 13, 20, 21, 22, 23, 25, 37, 53, 67, 68, 69, 79, 80, 88, 110, 111, 123,
  135, 137, 138, 139, 143, 161, 162, 179, 389, 427, 443, 445, 465, 512, 513, 514,
  515, 520, 523, 548, 554, 587, 628, 631, 636, 873, 902, 989, 990, 993, 995, 1025,
  1026, 1027, 1029, 1433, 1521, 1720, 1723, 1883, 2049, 2082, 2083, 2086, 2087,
  2095, 2096, 2121, 2181, 2375, 2483, 2484, 3306, 3389, 3690, 4369, 4444, 4567,
  5000, 5060, 5432, 5601, 5631, 5632, 5900, 5901, 5984, 6000, 6379, 6443, 6666,
  6667, 7001, 7070, 8000, 8008, 8009, 8069, 8080, 8081, 8090, 8098, 8118, 8123,
  8161, 8181, 8222, 8443, 8500, 8545, 8554, 8649, 8880, 8888, 9000, 9001, 9042,
  9090, 9092, 9200, 9300, 9418, 9443, 10000, 11211, 15672, 16379, 27017,
];

String _serviceName(int p) {
  const names = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3',
    143: 'IMAP', 443: 'HTTPS', 445: 'SMB', 993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL',
    1521: 'Oracle', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 6379: 'Redis',
    8080: 'HTTP-Proxy', 8443: 'HTTPS-Alt', 27017: 'MongoDB',
  };
  return names[p] ?? 'Unknown';
}

class ScannerScreen extends StatefulWidget {
  const ScannerScreen({super.key});
  @override
  State<ScannerScreen> createState() => _ScannerScreenState();
}

class _ScannerScreenState extends State<ScannerScreen> {
  final TextEditingController _target = TextEditingController(text: '127.0.0.1');
  final TextEditingController _start = TextEditingController(text: '1');
  final TextEditingController _end = TextEditingController(text: '1024');
  final ScrollController _scroll = ScrollController();
  String _proto = 'TCP';
  String _profile = 'Quick';
  bool _running = false;
  bool _stop = false;
  int _done = 0;
  int _total = 0;
  String _status = 'Siap.';
  final List<ScanResult> _results = [];

  @override
  void dispose() {
    _target.dispose();
    _start.dispose();
    _end.dispose();
    _scroll.dispose();
    super.dispose();
  }

  List<int> get _ports {
    switch (_profile) {
      case 'Web': return _webPorts;
      case 'Database': return _dbPorts;
      case 'Remote Access': return _remotePorts;
      case '1-1024': return List<int>.generate(1024, (i) => i + 1);
      case '1-65535': return List<int>.generate(65535, (i) => i + 1);
      case 'Top 100': return _topPorts.take(100).toList();
      case 'Custom':
        final a = int.tryParse(_start.text) ?? 1;
        final b = int.tryParse(_end.text) ?? 1024;
        final lo = a.clamp(1, 65535);
        final hi = b.clamp(1, 65535);
        final from = lo <= hi ? lo : hi;
        final to = lo <= hi ? hi : lo;
        return List<int>.generate(to - from + 1, (i) => from + i);
      default: return _quickPorts;
    }
  }

  Future<void> _run() async {
    if (!await requireAuthorization(context)) return;
    final raw = _target.text.trim();
    if (raw.isEmpty) return;
    final hosts = raw.split(RegExp(r'[,\n;\s]+')).where((e) => e.isNotEmpty).toList();
    final ports = _ports;
    final jobs = <Future<ScanResult?> Function()>[];
    for (final h in hosts) {
      for (final p in ports) {
        jobs.add(() => _probe(h, p));
      }
    }
    setState(() {
      _running = true;
      _stop = false;
      _results.clear();
      _done = 0;
      _total = jobs.length;
      _status = 'Memindai ${hosts.length} target...';
    });
    final sw = Stopwatch()..start();

    final threads = (appState.settings['threads'] as int?) ?? 250;
    final batch = threads.clamp(10, 500);
    for (int i = 0; i < jobs.length && !_stop; i += batch) {
      final chunk = jobs.skip(i).take(batch).map((job) async {
        final r = await job();
        if (r != null && mounted) setState(() => _results.add(r));
        if (mounted) setState(() => _done++);
      });
      await Future.wait(chunk);
    }
    sw.stop();
    appState.setScanResults(raw, List.unmodifiable(_results), sw.elapsed, stopped: _stop);
    if (mounted) {
      setState(() {
        _running = false;
        _status = _stop ? 'Dihentikan' : 'Selesai • ${_results.length} port terbuka';
      });
    }
  }

  Future<InternetAddress?> _lookup(String host) async {
    try {
      final list = await InternetAddress.lookup(host);
      if (list.isEmpty) return null;
      return list.firstWhere((e) => e.type == InternetAddressType.IPv4, orElse: () => list.first);
    } catch (_) {
      return InternetAddress.tryParse(host);
    }
  }

  Future<ScanResult?> _probe(String host, int port) async {
    final address = await _lookup(host);
    if (address == null) return null;
    return _proto == 'UDP' ? _udp(address, host, port) : _tcp(address, host, port);
  }

  ScanResult _enrich(ScanResult r) {
    final info = portInfo(r.port, r.proto);
    return ScanResult(
      r.host, r.port, r.proto, r.service, r.state, r.detail,
      risk: info?.risk ?? 'Info',
      findings: findingsFor(r),
      cves: info?.cves ?? const [],
    );
  }

  Future<ScanResult?> _tcp(InternetAddress address, String host, int port) async {
    Socket? socket;
    final timeoutMs = ((appState.settings['timeout'] as num?) ?? 0.5) * 1000;
    try {
      socket = await Socket.connect(address, port, timeout: Duration(milliseconds: timeoutMs.round()));
      String banner = '';
      try {
        final data = await socket.first.timeout(const Duration(milliseconds: 250), onTimeout: () => Uint8List(0));
        banner = utf8.decode(data, allowMalformed: true).trim();
      } catch (_) {}
      if (_webPorts.contains(port)) _checkRateLimit(host, port);
      return _enrich(ScanResult(host, port, 'TCP', _serviceName(port), 'open', banner.isEmpty ? 'open' : banner.substring(0, banner.length.clamp(0, 80))));
    } catch (_) {
      return null;
    } finally {
      socket?.destroy();
    }
  }

  Future<ScanResult?> _udp(InternetAddress address, String host, int port) async {
    RawDatagramSocket? socket;
    try {
      socket = await RawDatagramSocket.bind(InternetAddress.anyIPv4, 0);
      final payload = utf8.encode('\r\n');
      socket.send(payload, address, port);
      try {
        await socket.firstWhere((e) => e == RawSocketEvent.read).timeout(const Duration(milliseconds: 900));
        final dg = socket.receive();
        final msg = dg == null ? '' : utf8.decode(dg.data, allowMalformed: true).trim();
        return _enrich(ScanResult(host, port, 'UDP', _serviceName(port), 'open', msg.isEmpty ? 'reply' : msg.substring(0, msg.length.clamp(0, 80))));
      } on TimeoutException {
        // Tanpa respons, port tidak dibuka/ditandai. Menandai semua port sebagai
        // open|filtered membuat hasil palsu pada UDP.
        return null;
      }
    } catch (_) {
      return null;
    } finally {
      socket?.close();
    }
  }

  Future<void> _checkRateLimit(String host, int port) async {
    try {
      final req = await HttpClient().headUrl(Uri.parse('http://$host:$port/')).timeout(const Duration(seconds: 2));
      final res = await req.close().timeout(const Duration(seconds: 2));
      if (res.statusCode == 429 || res.statusCode == 403) {
        if (mounted) setState(() => _status = 'RATE LIMIT terdeteksi: HTTP ${res.statusCode} di $host:$port');
      }
      await res.drain();
    } catch (_) {}
  }

  Future<void> _exportResults(String kind) async {
    if (_results.isEmpty) {
      showToast(context, 'Belum ada hasil scan untuk diekspor.');
      return;
    }
    final rows = _results.map((r) => <String, Object>{
      'host': r.host,
      'port': r.port,
      'protocol': r.proto,
      'service': r.service,
      'state': r.state,
      'risk': r.risk,
      'detail': r.detail,
      'findings': r.findings.map((f) => '${f.level}: ${f.title}').join('; '),
      'cves': r.cves.join('; '),
    }).toList();
    final isCsv = kind == 'CSV';
    final name = isCsv ? 'cyberhunt_scan.csv' : 'cyberhunt_scan.json';
    final mime = isCsv ? 'text/csv' : 'application/json';
    final String content;
    if (isCsv) {
      final keys = rows.first.keys.toList();
      final buf = StringBuffer()
        ..writeln(keys.map(csvCell).join(','))
        ..writeAll(rows.map((row) => keys.map((k) => csvCell('${row[k]}')).join(',')), '\n');
      content = buf.toString();
    } else {
      content = const JsonEncoder.withIndent('  ').convert(rows);
    }
    final message = await saveTextFile(name, mime, content);
    if (mounted) showToast(context, message);
  }

  @override
  Widget build(BuildContext context) => Stack(
        children: [
          Scrollbar(
            controller: _scroll,
            thumbVisibility: true,
            interactive: true,
            child: ListView(
              controller: _scroll,
              padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
              children: [
                NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            const SectionLabel('Target'),
            TextField(controller: _target, decoration: const InputDecoration(hintText: '127.0.0.1, scanme.nmap.org', prefixIcon: Icon(Icons.language, color: kCyan))),
            const SizedBox(height: 14),
            Row(children: [
              Expanded(child: DropdownButtonFormField<String>(initialValue: _proto, decoration: const InputDecoration(labelText: 'Protokol'), items: const [
                DropdownMenuItem(value: 'TCP', child: Text('TCP')), DropdownMenuItem(value: 'UDP', child: Text('UDP')),
              ], onChanged: (v) => setState(() => _proto = v ?? 'TCP'))),
              const SizedBox(width: 12),
              Expanded(child: DropdownButtonFormField<String>(initialValue: _profile, decoration: const InputDecoration(labelText: 'Profil'), items: const [
                DropdownMenuItem(value: 'Quick', child: Text('Quick')), DropdownMenuItem(value: 'Web', child: Text('Web')),
                DropdownMenuItem(value: 'Database', child: Text('Database')), DropdownMenuItem(value: 'Remote Access', child: Text('Remote Access')),
                DropdownMenuItem(value: 'Top 100', child: Text('Top 100')), DropdownMenuItem(value: '1-1024', child: Text('1-1024')),
                DropdownMenuItem(value: '1-65535', child: Text('1-65535')), DropdownMenuItem(value: 'Custom', child: Text('Custom')),
              ], onChanged: (v) => setState(() => _profile = v ?? 'Quick'))),
            ]),
            if (_profile == 'Custom') ...[
              const SizedBox(height: 12),
              Row(children: [
                Expanded(child: TextField(controller: _start, keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: 'Dari'))),
                const SizedBox(width: 12),
                Expanded(child: TextField(controller: _end, keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: 'Sampai'))),
              ]),
            ],
            const SizedBox(height: 16),
            Row(children: [
              Expanded(child: NeonButton('MULAI SCAN', icon: Icons.play_arrow, onPressed: _running ? null : _run)),
              const SizedBox(width: 12),
              SizedBox(height: 52, child: OutlinedButton(onPressed: _running ? () => setState(() => _stop = true) : null, style: OutlinedButton.styleFrom(foregroundColor: kRed, side: const BorderSide(color: kRed), shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14))), child: const Text('STOP'))),
            ]),
            const SizedBox(height: 14),
            LinearProgressIndicator(value: _total == 0 ? 0 : _done / _total, minHeight: 6, backgroundColor: kCard2, color: kNeon),
            const SizedBox(height: 10),
            Row(children: [statusPill(_running ? 'RUNNING' : 'IDLE', _running ? kNeon : kMuted), const SizedBox(width: 8), Expanded(child: Text(_status, style: const TextStyle(color: kMuted, fontSize: 12)))]),
          ])),
          const SizedBox(height: 16),
          Wrap(spacing: 8, runSpacing: 8, crossAxisAlignment: WrapCrossAlignment.center, children: [
            const Text('HASIL', style: TextStyle(color: kCyan, fontWeight: FontWeight.bold, letterSpacing: 1.1)),
            statusPill('${_results.length} port', kNeon),
            SizedBox(height: 38, child: OutlinedButton(
              onPressed: _results.isEmpty ? null : () => _exportResults('CSV'),
              style: OutlinedButton.styleFrom(foregroundColor: kCyan, side: const BorderSide(color: kCyan), shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10))),
              child: const Text('CSV'),
            )),
            SizedBox(height: 38, child: OutlinedButton(
              onPressed: _results.isEmpty ? null : () => _exportResults('JSON'),
              style: OutlinedButton.styleFrom(foregroundColor: kCyan, side: const BorderSide(color: kCyan), shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(10))),
              child: const Text('JSON'),
            )),
          ]),
          const SizedBox(height: 8),
          if (_results.isEmpty)
            const NeonCard(child: Padding(padding: EdgeInsets.all(22), child: Text('Belum ada hasil. Isi target lalu tekan MULAI SCAN.', style: TextStyle(color: kMuted), textAlign: TextAlign.center)))
          else
            ..._results.map((r) => Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: NeonCard(
                    padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 12),
                    child: Row(children: [
                      statusPill('${r.port}', kCyan),
                      const SizedBox(width: 10),
                      Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                        Text('${r.host} • ${r.service}', style: const TextStyle(color: kText, fontWeight: FontWeight.w700)),
                        Text(r.detail, maxLines: 1, overflow: TextOverflow.ellipsis, style: const TextStyle(color: kMuted, fontSize: 11)),
                      ])),
                      statusPill(r.state, r.port == 23 || r.port == 445 ? kRed : kNeon),
                    ]),
                  ),
                )),
              ],
            ),
          ),
          Positioned(
            right: 16,
            bottom: 84,
            child: FloatingActionButton.small(
              heroTag: 'scan_top',
              tooltip: 'Kembali ke atas',
              onPressed: () => _scroll.animateTo(
                0,
                duration: const Duration(milliseconds: 350),
                curve: Curves.easeOut,
              ),
              child: const Icon(Icons.arrow_upward),
            ),
          ),
        ],
      );
}

// ---------------------------------------------------------------- PCAP

class PcapPacket {
  final int index;
  final String time;
  final String proto;
  final String src;
  final String dst;
  final int srcPort;
  final int dstPort;
  final String summary;
  const PcapPacket(this.index, this.time, this.proto, this.src, this.dst, this.srcPort, this.dstPort, this.summary);
}

class PcapResult {
  final List<PcapPacket> packets;
  final String error;
  final int linkType;
  const PcapResult(this.packets, this.error, this.linkType);
}

class PcapParser {
  static PcapResult parse(Uint8List b) {
    if (b.length < 24) return const PcapResult([], 'File terlalu pendek.', 0);
    final magic = Uint8List.sublistView(b, 0, 4);
    final bool nano = magic[0] == 0x4d && magic[1] == 0x3c;
    final Endian endian = (magic[0] == 0xd4 || magic[0] == 0x4d) ? Endian.little : Endian.big;
    final bd = ByteData.view(b.buffer, b.offsetInBytes, b.lengthInBytes);
    final int linkType = bd.getUint32(20, endian);
    final packets = <PcapPacket>[];
    int off = 24;
    int idx = 0;
    while (off + 16 <= b.length) {
      final sec = bd.getUint32(off, endian);
      final usec = bd.getUint32(off + 4, endian);
      final incl = bd.getUint32(off + 8, endian);
      final start = off + 16;
      if (start + incl > b.length || incl == 0) break;
      final frame = Uint8List.sublistView(b, start, start + incl);
      final parsed = _parseFrame(frame, linkType);
      final div = nano ? 1000000 : 1000;
      packets.add(PcapPacket(
        ++idx,
        '${DateTime.fromMillisecondsSinceEpoch(sec * 1000, isUtc: true).toIso8601String().substring(11, 19)}.${(usec ~/ div).toString().padLeft(3, '0')}',
        parsed['proto'] as String,
        parsed['src'] as String,
        parsed['dst'] as String,
        parsed['sp'] as int,
        parsed['dp'] as int,
        parsed['sum'] as String,
      ));
      off = start + incl;
    }
    return PcapResult(packets, '', linkType);
  }

  static Map<String, dynamic> _parseFrame(Uint8List f, int link) {
    int ipOff = 0;
    if (link == 1) {
      if (f.length < 14) return _empty('ETH');
      if ((f[12] << 8 | f[13]) != 0x0800) return _empty('ETH-OTHER');
      ipOff = 14;
    } else if (link == 113 || link == 101) {
      ipOff = 0;
    } else {
      return _empty('LINK-$link');
    }
    if (f.length < ipOff + 20 || (f[ipOff] >> 4) != 4) return _empty('IPv6/OTHER');
    final bd = ByteData.view(f.buffer, f.offsetInBytes + ipOff, f.lengthInBytes - ipOff);
    final proto = f[ipOff + 9];
    final src = '${f[ipOff + 12]}.${f[ipOff + 13]}.${f[ipOff + 14]}.${f[ipOff + 15]}';
    final dst = '${f[ipOff + 16]}.${f[ipOff + 17]}.${f[ipOff + 18]}.${f[ipOff + 19]}';
    final t = ipOff + ((f[ipOff] & 0x0f) * 4);
    if (f.length < t + 4) return _empty('IP', src: src, dst: dst);
    if (proto == 6) {
      final sp = bd.getUint16(t);
      final dp = bd.getUint16(t + 2);
      return {'proto': 'TCP', 'src': src, 'dst': dst, 'sp': sp, 'dp': dp, 'sum': 'TCP $src:$sp → $dst:$dp'};
    }
    if (proto == 17) {
      final sp = bd.getUint16(t);
      final dp = bd.getUint16(t + 2);
      return {'proto': 'UDP', 'src': src, 'dst': dst, 'sp': sp, 'dp': dp, 'sum': 'UDP $src:$sp → $dst:$dp'};
    }
    if (proto == 1) return {'proto': 'ICMP', 'src': src, 'dst': dst, 'sp': 0, 'dp': 0, 'sum': 'ICMP $src → $dst'};
    return _empty('IP-$proto', src: src, dst: dst);
  }

  static Map<String, dynamic> _empty(String p, {String src = '', String dst = ''}) =>
      {'proto': p, 'src': src, 'dst': dst, 'sp': 0, 'dp': 0, 'sum': p};

  static Uint8List sample() {
    final b = BytesBuilder();
    b.add(const [0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 01, 0, 01, 0, 0, 0]);
    for (int i = 0; i < 3; i++) {
      final pkt = BytesBuilder();
      pkt.add(const [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00]);
      final dp = [80, 443, 22][i];
      pkt.add([0x45, 0, 0, 40, 0, i, 0, 0, 64, 6, 0, 0, 192, 168, 1, 10, 192, 168, 1, 1]);
      pkt.add([0xd4, 0x31, 0x00, dp, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
      final bytes = pkt.takeBytes();
      final h = ByteData(16);
      h.setUint32(0, 1700000000 + i, Endian.little);
      h.setUint32(4, i * 100000, Endian.little);
      h.setUint32(8, bytes.length, Endian.little);
      h.setUint32(12, bytes.length, Endian.little);
      b.add(h.buffer.asUint8List());
      b.add(bytes);
    }
    return b.takeBytes();
  }
}

class PcapScreen extends StatefulWidget {
  const PcapScreen({super.key});
  @override
  State<PcapScreen> createState() => _PcapScreenState();
}

class _PcapScreenState extends State<PcapScreen> {
  final TextEditingController _filter = TextEditingController();
  PcapResult _result = const PcapResult([], '', 0);
  String _file = '-';
  String _status = 'Belum ada file.';

  Future<void> _pick() async {
    try {
      final res = await FilePicker.pickFile(type: FileType.any);
      if (res == null || res.path == null) return;
      final bytes = await File(res.path!).readAsBytes();
      setState(() {
        _result = PcapParser.parse(bytes);
        _file = res.name;
        _status = _result.error.isEmpty ? '${_result.packets.length} paket • link ${_result.linkType}' : _result.error;
      });
    } catch (e) {
      setState(() => _status = 'Gagal: $e');
    }
  }

  void _sample() => setState(() {
        _result = PcapParser.parse(PcapParser.sample());
        _file = 'contoh.pcap';
        _status = '${_result.packets.length} paket contoh • link ${_result.linkType}';
      });

  List<PcapPacket> get _shown {
    final f = _filter.text.trim().toLowerCase();
    if (f.isEmpty) return _result.packets;
    final port = RegExp(r'port\s*==\s*(\d+)').firstMatch(f);
    final ip = RegExp(r'ip\s*==\s*([\d.]+)').firstMatch(f);
    return _result.packets.where((p) {
      if (f == 'tcp') return p.proto == 'TCP';
      if (f == 'udp') return p.proto == 'UDP';
      if (f == 'dns') return p.dstPort == 53 || p.srcPort == 53;
      if (f == 'http') return p.dstPort == 80 || p.srcPort == 80 || p.dstPort == 8080;
      if (port != null) return p.srcPort == int.parse(port.group(1)!) || p.dstPort == int.parse(port.group(1)!);
      if (ip != null) return p.src == ip.group(1) || p.dst == ip.group(1);
      return p.summary.toLowerCase().contains(f);
    }).toList();
  }

  @override
  Widget build(BuildContext context) => ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
        children: [
          NeonCard(child: Column(children: [
            Row(children: [
              Expanded(child: NeonButton('PILIH FILE .PCAP', icon: Icons.folder_open, onPressed: _pick)),
              const SizedBox(width: 10),
              SizedBox(height: 52, child: OutlinedButton(onPressed: _sample, style: OutlinedButton.styleFrom(foregroundColor: kCyan, side: const BorderSide(color: kCyan), shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14))), child: const Text('CONTOH'))),
            ]),
            const SizedBox(height: 12),
            TextField(controller: _filter, onChanged: (_) => setState(() {}), decoration: const InputDecoration(hintText: 'Filter: tcp, udp, port == 80, ip == 1.2.3.4', prefixIcon: Icon(Icons.filter_alt, color: kCyan))),
            const SizedBox(height: 10),
            Text('$_file • $_status', style: const TextStyle(color: kMuted, fontSize: 12)),
          ])),
          const SizedBox(height: 14),
          Row(children: [const Text('PAKET', style: TextStyle(color: kCyan, fontWeight: FontWeight.bold, letterSpacing: 1.1)), const Spacer(), statusPill('${_shown.length}', kNeon)]),
          const SizedBox(height: 8),
          if (_shown.isEmpty)
            const NeonCard(child: Padding(padding: EdgeInsets.all(22), child: Text('Belum ada paket. Pilih file atau tekan CONTOH.', style: TextStyle(color: kMuted), textAlign: TextAlign.center)))
          else
            ..._shown.map((p) => Padding(
                  padding: const EdgeInsets.only(bottom: 7),
                  child: NeonCard(padding: const EdgeInsets.all(12), child: Row(children: [
                    statusPill(p.proto, p.proto == 'TCP' ? kNeon : kCyan),
                    const SizedBox(width: 10),
                    Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                      Text('#${p.index}  ${p.time}', style: const TextStyle(color: kMuted, fontSize: 11)),
                      Text(p.summary, style: const TextStyle(color: kText, fontSize: 12)),
                    ])),
                  ])),
                )),
        ],
      );
}

// ---------------------------------------------------------------- Repeater

class RepeaterScreen extends StatefulWidget {
  const RepeaterScreen({super.key});
  @override
  State<RepeaterScreen> createState() => _RepeaterScreenState();
}

class _RepeaterScreenState extends State<RepeaterScreen> {
  final TextEditingController _url = TextEditingController(text: 'http://127.0.0.1:8080/');
  final TextEditingController _headers = TextEditingController(text: 'User-Agent: CyberHunt-Mobile/2.3');
  final TextEditingController _body = TextEditingController();
  String _method = 'GET';
  bool _trust = false;
  bool _busy = false;
  String _out = 'Response tampil di sini.';

  @override
  void initState() {
    super.initState();
    final raw = appState.repeaterRequest;
    if (raw != null && raw.isNotEmpty) {
      final parsed = parseRawRequest(raw);
      if (parsed != null) {
        _method = parsed['method'] as String;
        _url.text = normalizeUrl(parsed['target'] as String, headersText: parsed['headers'] as String);
        _headers.text = parsed['headers'] as String;
        _body.text = parsed['body'] as String;
      }
    }
  }

  Future<void> _send() async {
    if (!await requireAuthorization(context)) return;
    final normalized = normalizeUrl(_url.text.trim(), headersText: _headers.text);
    final uri = Uri.tryParse(normalized);
    if (uri == null) {
      setState(() => _out = 'URL tidak valid.');
      return;
    }
    appState.setRepeaterRequest('$_method $normalized HTTP/1.1\n${_headers.text}\n\n${_body.text}');
    setState(() { _busy = true; _out = 'Mengirim...'; });
    final client = HttpClient();
    if (_trust) client.badCertificateCallback = (_, __, ___) => true;
    final sw = Stopwatch()..start();
    try {
      final req = await client.openUrl(_method, uri).timeout(const Duration(seconds: 10));
      for (final line in _headers.text.split('\n')) {
        final c = line.indexOf(':');
        if (c > 0) {
          try { req.headers.add(line.substring(0, c).trim(), line.substring(c + 1).trim()); } catch (_) {}
        }
      }
      if (_body.text.isNotEmpty && _method != 'GET' && _method != 'HEAD') req.write(_body.text);
      final res = await req.close().timeout(const Duration(seconds: 15));
      final buf = StringBuffer('HTTP ${res.statusCode} ${res.reasonPhrase}\n');
      buf.writeln('Time: ${sw.elapsedMilliseconds}ms');
      res.headers.forEach((k, v) => buf.writeln('$k: ${v.join(', ')}'));
      buf.writeln();
      final bytes = await res.expand((e) => e).toList();
      buf.write(utf8.decode(bytes, allowMalformed: true));
      appState.setRepeaterResponse(buf.toString());
      if (mounted) setState(() => _out = buf.toString());
    } catch (e) {
      if (mounted) setState(() => _out = 'Gagal: $e');
    } finally {
      client.close();
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) => ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
        children: [
          NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            const SectionLabel('Request'),
            Row(children: [
              DropdownButton<String>(value: _method, dropdownColor: kCard, style: const TextStyle(color: kText), items: const ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].map((m) => DropdownMenuItem(value: m, child: Text(m))).toList(), onChanged: (v) => setState(() => _method = v ?? 'GET')),
              const SizedBox(width: 8),
              Expanded(child: TextField(controller: _url, decoration: const InputDecoration(hintText: 'http://host/path'))),
            ]),
            const SizedBox(height: 12),
            const SectionLabel('Headers'),
            TextField(controller: _headers, maxLines: 3, decoration: const InputDecoration(hintText: 'Name: value')),
            const SizedBox(height: 12),
            const SectionLabel('Body'),
            TextField(controller: _body, maxLines: 4, decoration: const InputDecoration(hintText: '{"key":"value"}')),
            CheckboxListTile(value: _trust, onChanged: (v) => setState(() => _trust = v ?? false), title: const Text('Trust TLS tidak valid (lab)', style: TextStyle(color: kMuted, fontSize: 12)), controlAffinity: ListTileControlAffinity.leading, activeColor: kNeon),
            const SizedBox(height: 8),
            NeonButton('KIRIM REQUEST', icon: Icons.send, onPressed: _busy ? null : _send),
          ])),
          const SizedBox(height: 14),
          NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(children: [
              const SectionLabel('Response'),
              const Spacer(),
              IconButton(icon: const Icon(Icons.copy, color: kCyan), onPressed: () => Clipboard.setData(ClipboardData(text: _out))),
            ]),
            SelectableText(_out, style: const TextStyle(color: kText, fontFamily: 'monospace', fontSize: 12, height: 1.45)),
          ])),
        ],
      );
}

// ---------------------------------------------------------------- Crawler

class CrawlerScreen extends StatefulWidget {
  const CrawlerScreen({super.key});
  @override
  State<CrawlerScreen> createState() => _CrawlerScreenState();
}

class _CrawlerScreenState extends State<CrawlerScreen> {
  final TextEditingController _url = TextEditingController(text: 'http://127.0.0.1:8080/');
  int _limit = 25;
  bool _running = false;
  bool _stop = false;
  String _log = 'Hasil crawl tampil di sini.';

  Future<void> _crawl() async {
    if (!await requireAuthorization(context)) return;
    var start = _url.text.trim();
    if (!start.startsWith('http')) start = 'http://$start';
    final uri = Uri.tryParse(start);
    if (uri == null) return;
    setState(() { _running = true; _stop = false; _log = 'Crawling $start ...\n'; });
    final queue = <Uri>[uri];
    final seen = <String>{uri.toString()};
    final host = uri.host;
    int count = 0;
    final client = HttpClient();
    while (queue.isNotEmpty && count < _limit && !_stop) {
      final cur = queue.removeAt(0);
      count++;
      _append('[$count/$_limit] $cur\n');
      try {
        final req = await client.getUrl(cur).timeout(const Duration(seconds: 8));
        req.headers.set('User-Agent', 'CyberHunt-Mobile/2.3');
        final res = await req.close().timeout(const Duration(seconds: 10));
        final bytes = await res.expand((e) => e).toList();
        final html = utf8.decode(bytes, allowMalformed: true);
        final title = RegExp(r'<title[^>]*>(.*?)</title>', caseSensitive: false, dotAll: true)
                .firstMatch(html)?.group(1)?.trim() ?? '';
        int found = 0;
        final linkPattern = RegExp(r'(?:href|src|action)\s*=\s*([^\s>]+)', caseSensitive: false);
        for (final m in linkPattern.allMatches(html)) {
          var rawLink = m.group(1)!;
          if (rawLink.startsWith("'") || rawLink.startsWith('"')) rawLink = rawLink.substring(1);
          if (rawLink.endsWith("'") || rawLink.endsWith('"')) rawLink = rawLink.substring(0, rawLink.length - 1);
          final next = cur.resolve(rawLink);
          if (next.host == host && seen.add(next.toString())) {
            queue.add(next);
            found++;
          }
          if (found > 200) break;
        }
        _append('  → ${res.statusCode}  $found link${title.isEmpty ? '' : ' | $title'}\n');
        await res.drain();
      } catch (e) {
        _append('  → gagal: ${e.runtimeType}\n');
      }
    }
    client.close();
    _append('\nSelesai: $count halaman, ${seen.length} URL.\n');
    appState.addReport(
      kind: 'Crawler',
      title: start,
      summary: '$count halaman · ${seen.length} URL',
      payload: seen.join('\n'),
    );
    if (mounted) setState(() => _running = false);
  }

  void _append(String s) {
    if (mounted) setState(() => _log += s);
  }

  @override
  Widget build(BuildContext context) => ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
        children: [
          NeonCard(child: Column(children: [
            TextField(controller: _url, decoration: const InputDecoration(hintText: 'http://target/', prefixIcon: Icon(Icons.link, color: kCyan))),
            const SizedBox(height: 12),
            Row(children: [
              Expanded(child: DropdownButtonFormField<int>(initialValue: _limit, decoration: const InputDecoration(labelText: 'Batas'), items: const [10, 25, 50, 100].map((n) => DropdownMenuItem(value: n, child: Text('$n halaman'))).toList(), onChanged: (v) => setState(() => _limit = v ?? 25))),
              const SizedBox(width: 10),
              Expanded(child: NeonButton('MULAI CRAWL', icon: Icons.travel_explore, onPressed: _running ? null : _crawl)),
            ]),
          ])),
          const SizedBox(height: 14),
          NeonCard(child: SelectableText(_log, style: const TextStyle(color: kText, fontFamily: 'monospace', fontSize: 12, height: 1.45))),
        ],
      );
}

// ---------------------------------------------------------------- Proxy

class ProxyService {
  ServerSocket? _server;
  final List<Socket> _clients = [];
  bool get isRunning => _server != null;

  Future<void> start(int port, void Function(String) log) async {
    _server = await ServerSocket.bind(InternetAddress.loopbackIPv4, port);
    log('Proxy aktif di http://127.0.0.1:$port');
    _server!.listen((c) => _handle(c, log), onError: (e) => log('Proxy error: $e'));
  }

  Future<void> stop() async {
    await _server?.close();
    _server = null;
    for (final s in List<Socket>.from(_clients)) s.destroy();
    _clients.clear();
  }

  Future<void> _handle(Socket client, void Function(String) log) async {
    _clients.add(client);
    final head = StringBuffer();
    final body = StringBuffer();
    bool headerDone = false;
    int? contentLength;
    Socket? tunnel;

    client.listen((data) async {
      if (tunnel != null) {
        tunnel!.add(data);
        return;
      }
      final text = utf8.decode(data, allowMalformed: true);
      if (!headerDone) {
        head.write(text);
        final all = head.toString();
        final idx = all.indexOf('\r\n\r\n');
        if (idx < 0) return;
        final raw = all.substring(0, idx + 4);
        body.write(all.substring(idx + 4));
        headerDone = true;
        final lines = raw.split('\r\n');
        final parts = lines.first.split(' ');
        if (parts.length < 2) return client.destroy();
        final method = parts[0];
        final target = parts[1];
        final flow = ProxyFlow(DateTime.now().toIso8601String().substring(11, 19), method, target);
        appState.addProxyFlow(flow);
        log('$method $target');

        final cl = RegExp(r'content-length:\s*(\d+)', caseSensitive: false).firstMatch(raw);
        contentLength = cl == null ? null : int.tryParse(cl.group(1)!);

        if (method == 'CONNECT') {
          final hp = target.split(':');
          final host = hp.first;
          final port = int.tryParse(hp.length > 1 ? hp[1] : '443') ?? 443;
          try {
            final up = await Socket.connect(host, port, timeout: const Duration(seconds: 8));
            tunnel = up;
            client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
            up.listen((d) => client.add(d), onDone: () => client.destroy(), onError: (_) => client.destroy());
          } catch (_) {
            client.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
            client.destroy();
          }
          return;
        }
        if (contentLength == null) _forward(client, raw, body.toString(), log);
        return;
      }

      body.write(text);
      if (contentLength != null && body.length >= contentLength!) {
        _forward(client, head.toString(), body.toString(), log);
        head.clear();
        body.clear();
        contentLength = null;
        headerDone = false;
      }
    }, onError: (_) => client.destroy(), onDone: () {
      if (tunnel == null && headerDone && contentLength == null) {
        _forward(client, head.toString(), body.toString(), log);
      }
    });
  }

  Future<void> _forward(Socket client, String raw, String body, void Function(String) log) async {
    final lines = raw.split('\r\n');
    final parts = lines.first.split(' ');
    if (parts.length < 2) {
      client.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      return client.destroy();
    }
    final target = parts[1];
    final uri = Uri.tryParse(target);
    if (uri == null) {
      client.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      return client.destroy();
    }
    final http = HttpClient();
    try {
      final req = await http.openUrl(lines.first.split(' ').first, uri);
      for (final l in lines.skip(1)) {
        final c = l.indexOf(':');
        if (c <= 0) continue;
        final k = l.substring(0, c).trim().toLowerCase();
        if (k == 'host' || k == 'content-length' || k == 'proxy-connection') continue;
        try { req.headers.add(k, l.substring(c + 1).trim()); } catch (_) {}
      }
      if (body.isNotEmpty) req.write(body);
      final res = await req.close();
      final out = StringBuffer('HTTP/1.1 ${res.statusCode} ${res.reasonPhrase}\r\n');
      res.headers.forEach((k, vs) {
        if (k.toLowerCase() == 'transfer-encoding') return;
        for (final v in vs) out.writeln('$k: $v');
      });
      out.writeln('Connection: close');
      out.writeln();
      client.write(out.toString());
      await for (final chunk in res) { client.add(chunk); }
      await client.flush();
      client.close();
    } catch (e) {
      log('Gagal forward: $e');
      try { client.write('HTTP/1.1 502 Bad Gateway\r\n\r\n'); } catch (_) {}
      client.destroy();
    } finally {
      http.close();
    }
  }
}

class ProxyScreen extends StatefulWidget {
  const ProxyScreen({super.key});
  @override
  State<ProxyScreen> createState() => _ProxyScreenState();
}

class _ProxyScreenState extends State<ProxyScreen> {
  final TextEditingController _port = TextEditingController(text: '8080');
  final ProxyService _proxy = ProxyService();
  final List<String> _logs = [];

  Future<void> _toggle() async {
    if (!await requireAuthorization(context)) return;
    if (_proxy.isRunning) {
      await _proxy.stop();
      setState(() => _logs.add('Proxy dihentikan.'));
      return;
    }
    final port = int.tryParse(_port.text) ?? 8080;
    try {
      await _proxy.start(port, (s) {
        if (mounted) setState(() => _logs.add('${DateTime.now().toIso8601String().substring(11, 19)}  $s'));
      });
    } catch (e) {
      setState(() => _logs.add('Gagal start: $e'));
    }
  }

  @override
  void dispose() {
    _proxy.stop();
    _port.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
        children: [
          NeonCard(child: Column(children: [
            TextField(controller: _port, keyboardType: TextInputType.number, decoration: const InputDecoration(labelText: 'Port lokal', prefixIcon: Icon(Icons.numbers, color: kCyan))),
            const SizedBox(height: 12),
            NeonButton(_proxy.isRunning ? 'STOP PROXY' : 'MULAI PROXY', icon: _proxy.isRunning ? Icons.stop : Icons.play_arrow, primary: !_proxy.isRunning, onPressed: _toggle),
            const SizedBox(height: 12),
            Text(_proxy.isRunning ? 'Aktif: http://127.0.0.1:${_port.text}' : 'Proxy mati.', style: TextStyle(color: _proxy.isRunning ? kNeon : kMuted)),
            const SizedBox(height: 8),
            const Text('Set proxy Wi-Fi/browser ke 127.0.0.1:8080. HTTPS hanya CONNECT tunnel.', style: TextStyle(color: kMuted, fontSize: 11)),
          ])),
          const SizedBox(height: 14),
          NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(children: [const SectionLabel('LOG'), const Spacer(), IconButton(icon: const Icon(Icons.delete_outline, color: kRed), onPressed: () => setState(_logs.clear))]),
            if (_logs.isEmpty) const Text('Belum ada log.', style: TextStyle(color: kMuted))
            else ..._logs.map((l) => Padding(padding: const EdgeInsets.only(bottom: 4), child: Text(l, style: const TextStyle(color: kText, fontFamily: 'monospace', fontSize: 11)))),
          ])),
        ],
      );
}

// ---------------------------------------------------------------- Decoder

class DecoderScreen extends StatefulWidget {
  const DecoderScreen({super.key});
  @override
  State<DecoderScreen> createState() => _DecoderScreenState();
}

class _DecoderScreenState extends State<DecoderScreen> {
  final TextEditingController _input = TextEditingController();
  final TextEditingController _output = TextEditingController();
  String _mode = 'Base64 Decode';
  static const modes = [
    'Base64 Encode', 'Base64 Decode', 'URL Encode', 'URL Decode',
    'Hex Encode', 'Hex Decode', 'SHA-256', 'MD5', 'JWT Decode', 'ROT13',
  ];

  String _rot13(String s) => s.splitMapJoin(RegExp(r'[A-Za-z]'), onMatch: (m) {
        final c = m.group(0)!.codeUnitAt(0);
        if (c >= 65 && c <= 90) return String.fromCharCode(((c - 65 + 13) % 26) + 65);
        return String.fromCharCode(((c - 97 + 13) % 26) + 97);
      });

  String _jwt(String token) {
    final parts = token.split('.');
    if (parts.length < 2) return 'Bukan JWT valid.';
    String decode(String p) {
      try {
        final norm = p.replaceAll('-', '+').replaceAll('_', '/');
        return utf8.decode(base64.decode(norm.padRight((norm.length + 3) ~/ 4 * 4, '=')), allowMalformed: true);
      } catch (e) { return 'gagal: $e'; }
    }
    return 'HEADER:\n${decode(parts[0])}\n\nPAYLOAD:\n${decode(parts[1])}\n\nSIGNATURE:\n${parts.length > 2 ? parts[2] : '(kosong)'}';
  }

  void _run() {
    final v = _input.text;
    try {
      switch (_mode) {
        case 'Base64 Encode': _output.text = base64.encode(utf8.encode(v)); break;
        case 'Base64 Decode': _output.text = utf8.decode(base64.decode(v.trim()), allowMalformed: true); break;
        case 'URL Encode': _output.text = Uri.encodeQueryComponent(v); break;
        case 'URL Decode': _output.text = Uri.decodeQueryComponent(v); break;
        case 'Hex Encode': _output.text = v.codeUnits.map((e) => e.toRadixString(16).padLeft(2, '0')).join(); break;
        case 'Hex Decode':
          final clean = v.replaceAll(RegExp(r'[^0-9a-fA-F]'), '');
          _output.text = utf8.decode(List<int>.generate(clean.length ~/ 2, (i) => int.parse(clean.substring(i * 2, i * 2 + 2), radix: 16)), allowMalformed: true);
          break;
        case 'SHA-256': _output.text = sha256.convert(utf8.encode(v)).toString(); break;
        case 'MD5': _output.text = md5.convert(utf8.encode(v)).toString(); break;
        case 'JWT Decode': _output.text = _jwt(v.trim()); break;
        case 'ROT13': _output.text = _rot13(v); break;
      }
    } catch (e) {
      _output.text = 'Error: $e';
    }
  }

  @override
  Widget build(BuildContext context) => ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
        children: [
          NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            DropdownButtonFormField<String>(initialValue: _mode, decoration: const InputDecoration(labelText: 'Operasi'), items: modes.map((m) => DropdownMenuItem(value: m, child: Text(m))).toList(), onChanged: (v) => setState(() => _mode = v ?? modes.first)),
            const SizedBox(height: 12),
            TextField(controller: _input, maxLines: 6, decoration: const InputDecoration(hintText: 'Tempel teks di sini...')),
            const SizedBox(height: 12),
            Row(children: [
              Expanded(child: NeonButton('PROSES', icon: Icons.bolt, onPressed: _run)),
              const SizedBox(width: 10),
              IconButton(icon: const Icon(Icons.copy, color: kCyan), onPressed: () => Clipboard.setData(ClipboardData(text: _output.text))),
            ]),
          ])),
          const SizedBox(height: 14),
          NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            const SectionLabel('Output'),
            TextField(controller: _output, maxLines: 8, readOnly: true, style: const TextStyle(fontFamily: 'monospace', fontSize: 12, color: kText)),
          ])),
        ],
      );
}

// ---------------------------------------------------------------- Comparer

class ComparerScreen extends StatefulWidget {
  const ComparerScreen({super.key});
  @override
  State<ComparerScreen> createState() => _ComparerScreenState();
}

class _ComparerScreenState extends State<ComparerScreen> {
  final TextEditingController _a = TextEditingController();
  final TextEditingController _b = TextEditingController();
  String _out = 'Hasil perbandingan tampil di sini.';

  void _compare() {
    final a = _a.text.split('\n');
    final b = _b.text.split('\n');
    if (_a.text == _b.text) {
      _out = 'IDENTIK\n\n${_a.text.length} karakter, ${a.length} baris.';
      return;
    }
    final buf = StringBuffer('BERBEDA\nA: ${a.length} baris | B: ${b.length} baris\n\n');
    final max = a.length > b.length ? a.length : b.length;
    int diff = 0;
    for (int i = 0; i < max; i++) {
      final x = i < a.length ? a[i] : null;
      final y = i < b.length ? b[i] : null;
      if (x == null) { buf.writeln('+ ${y ?? ''}'); diff++; }
      else if (y == null) { buf.writeln('- $x'); diff++; }
      else if (x != y) { buf.writeln('~ baris ${i + 1}\n  A: $x\n  B: $y'); diff++; }
      if (buf.length > 60000) break;
    }
    buf.writeln('\n$diff baris berbeda.');
    _out = buf.toString();
  }

  @override
  Widget build(BuildContext context) => ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
        children: [
          NeonCard(child: Column(children: [
            const SectionLabel('Teks A'),
            TextField(controller: _a, maxLines: 5, decoration: const InputDecoration(hintText: 'Tempel teks A')),
            const SizedBox(height: 12),
            const SectionLabel('Teks B'),
            TextField(controller: _b, maxLines: 5, decoration: const InputDecoration(hintText: 'Tempel teks B')),
            const SizedBox(height: 12),
            NeonButton('BANDINGKAN', icon: Icons.compare_arrows, onPressed: _compare),
          ])),
          const SizedBox(height: 14),
          NeonCard(child: SelectableText(_out, style: const TextStyle(color: kText, fontFamily: 'monospace', fontSize: 12, height: 1.45))),
        ],
      );
}

// ---------------------------------------------------------------- Settings

class SettingsScreen extends StatelessWidget {
  const SettingsScreen({super.key});
  @override
  Widget build(BuildContext context) => ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
        children: const [
          NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            SectionLabel('Aplikasi'),
            Text('CyberHunt Mobile Flutter', style: TextStyle(color: kText, fontSize: 18, fontWeight: FontWeight.bold)),
            SizedBox(height: 6),
            Text('Versi 2.1 • Flutter 3.41.2 • Dart 3.11', style: TextStyle(color: kMuted)),
            SizedBox(height: 16),
            Divider(color: kBorder),
            SizedBox(height: 12),
            Text('Fitur aktif: Scanner TCP/UDP, PCAP parser, HTTP Repeater, Crawler, Proxy lokal, Decoder, Comparer.', style: TextStyle(color: kMuted, height: 1.5)),
          ])),
          SizedBox(height: 14),
          NeonCard(child: Text('Gunakan hanya pada sistem yang kamu miliki atau punya izin audit.', style: TextStyle(color: kAmber, height: 1.5))),
        ],
      );
}
