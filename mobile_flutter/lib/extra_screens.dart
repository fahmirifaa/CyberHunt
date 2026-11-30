import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'app_state.dart';
import 'port_data.dart';
import 'ui.dart';

// ------------------------------------------------------------------ helpers

String _csvCell(String value) => '"${value.replaceAll('"', '""')}"';

String _durationText(Duration d) {
  if (d.inHours > 0) return '${d.inHours}j ${d.inMinutes.remainder(60)}m ${d.inSeconds.remainder(60)}d';
  if (d.inMinutes > 0) return '${d.inMinutes}m ${d.inSeconds.remainder(60)}d';
  return '${d.inSeconds}.${d.inMilliseconds.remainder(1000).toString().padLeft(3, '0')}d';
}

Color _riskColor(String risk) {
  final hex = kRiskColors[risk] ?? '#64748b';
  return Color(int.parse('ff${hex.substring(1)}', radix: 16));
}

void _toast(BuildContext context, String message) {
  ScaffoldMessenger.maybeOf(context)?.showSnackBar(SnackBar(content: Text(message)));
}

Future<String> _saveText(String name, String mime, String content) async {
  try {
    final uri = await FilePicker.saveFile(
      fileName: name,
      bytes: Uint8List.fromList(utf8.encode(content)),
      mimeType: mime,
    );
    return uri == null ? 'Dibatalkan' : 'Tersimpan: ${uri.path}';
  } catch (e) {
    return 'Gagal menyimpan: $e';
  }
}

// Dipakai tab Scanner untuk ekspor hasil langsung.
void showToast(BuildContext context, String message) => _toast(context, message);
Future<String> saveTextFile(String name, String mime, String content) =>
    _saveText(name, mime, content);
String csvCell(String value) => _csvCell(value);

Widget _metric(String label, String value, {Color color = kNeon}) => SizedBox(
      width: 148,
      child: NeonCard(
        padding: const EdgeInsets.all(12),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text(label.toUpperCase(), style: const TextStyle(color: kMuted, fontSize: 10, letterSpacing: 0.8)),
          const SizedBox(height: 5),
          Text(value, style: TextStyle(color: color, fontSize: 19, fontWeight: FontWeight.w800)),
        ]),
      ),
    );

Widget _kv(String key, String value) => Padding(
      padding: const EdgeInsets.symmetric(vertical: 3),
      child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
        SizedBox(width: 96, child: Text(key, style: const TextStyle(color: kMuted, fontSize: 12))),
        Expanded(child: Text(value, style: const TextStyle(color: kText, fontSize: 12))),
      ]),
    );

Widget _bullets(List<String> items) => Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: items.isEmpty
          ? [const Text('-', style: TextStyle(color: kMuted, fontSize: 12))]
          : items.map((e) => Padding(
              padding: const EdgeInsets.only(bottom: 4),
              child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                const Text('•  ', style: TextStyle(color: kNeon, fontSize: 13)),
                Expanded(child: Text(e, style: const TextStyle(color: kMuted, fontSize: 12, height: 1.35))),
              ]),
            )).toList(),
    );

// ---------------------------------------------------------------- Dashboard

class DashboardScreen extends StatefulWidget {
  const DashboardScreen({super.key, required this.onGo});

  final void Function(int) onGo;

  @override
  State<DashboardScreen> createState() => _DashboardScreenState();
}

class _DashboardScreenState extends State<DashboardScreen> {
  DateTime? _refreshed;

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
        animation: appState,
        builder: (context, _) {
          final results = appState.results;
          final risk = computeRisk(results, publicTarget: appState.publicTarget);
          final tcp = results.where((r) => r.proto.toUpperCase() == 'TCP').length;
          final udp = results.where((r) => r.proto.toUpperCase() == 'UDP').length;
          final findings = results.fold<int>(0, (n, r) => n + findingsFor(r).length);
          final scanAt = appState.scanTime == null
              ? '-'
              : '${appState.scanTime!.toLocal().toIso8601String().substring(0, 19).replaceAll('T', ' ')} • ${_durationText(appState.scanDuration)}';

          return ListView(
            padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
            children: [
              NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Row(children: [
                  const Expanded(child: SectionLabel('Target')),
                  IconButton(
                    tooltip: 'Refresh',
                    icon: const Icon(Icons.refresh, color: kCyan),
                    onPressed: () => setState(() => _refreshed = DateTime.now()),
                  ),
                ]),
                Text(appState.target, style: const TextStyle(color: kText, fontSize: 18, fontWeight: FontWeight.w800)),
                const SizedBox(height: 8),
                Wrap(spacing: 8, runSpacing: 8, children: [
                  statusPill(appState.publicTarget ? 'PUBLIC' : 'PRIVATE', appState.publicTarget ? kRed : kNeon),
                  statusPill('${results.length} HOST/PORT', kCyan),
                  statusPill(appState.scanStopped ? 'DIHENTIKAN' : 'SELESAI', appState.scanStopped ? kAmber : kNeon),
                ]),
                const SizedBox(height: 12),
                Text('Scan terakhir: $scanAt', style: const TextStyle(color: kMuted, fontSize: 12)),
                if (_refreshed != null)
                  Text('Refresh: ${_refreshed!.toLocal().toIso8601String().substring(11, 19)}',
                      style: const TextStyle(color: kMuted, fontSize: 11)),
              ])),
              const SizedBox(height: 14),
              const SectionLabel('Ringkasan'),
              Wrap(spacing: 10, runSpacing: 10, children: [
                _metric('Port terbuka', '${results.length}'),
                _metric('Skor risiko', '${risk.score} / 100', color: risk.score >= 60 ? kRed : kNeon),
                _metric('Grade', risk.grade, color: risk.score >= 60 ? kRed : kNeon),
                _metric('Temuan', '${findings + risk.cves}', color: kCyan),
                _metric('TCP', '$tcp', color: kCyan),
                _metric('UDP', '$udp', color: kAmber),
              ]),
              const SizedBox(height: 14),
              NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                const SectionLabel('Risiko'),
                _kv('Label', risk.label),
                _kv('Tinggi / Sedang / Rendah', '${risk.high} / ${risk.medium} / ${risk.low}'),
                _kv('Kritis / Peringatan', '${risk.critical} / ${risk.warning}'),
                _kv('CVE', '${risk.cves}'),
              ])),
              const SizedBox(height: 14),
              const SectionLabel('Aksi cepat'),
              Wrap(spacing: 10, runSpacing: 10, children: [
                SizedBox(width: 160, child: NeonButton('SCAN', icon: Icons.radar, onPressed: () => widget.onGo(0))),
                SizedBox(width: 160, child: NeonButton('PCAP', icon: Icons.storage, onPressed: () => widget.onGo(1), primary: false)),
                SizedBox(width: 160, child: NeonButton('FUZZER', icon: Icons.bolt, onPressed: () => widget.onGo(9), primary: false)),
                SizedBox(width: 160, child: NeonButton('ANALYZER', icon: Icons.security, onPressed: () => widget.onGo(8), primary: false)),
              ]),
            ],
          );
        },
      );
}

// ---------------------------------------------------------------- Analyzer

class AnalyzerScreen extends StatelessWidget {
  const AnalyzerScreen({super.key});

  @override
  Widget build(BuildContext context) => const _AnalyzerBody();
}

class _FindingRow {
  const _FindingRow(this.level, this.port, this.service, this.title, this.detail);
  final String level;
  final int port;
  final String service;
  final String title;
  final String detail;

  bool get isCve => title.startsWith('CVE-');
  String get label => switch (level) {
        'critical' => 'Kritis',
        'warning' => 'Peringatan',
        _ => 'Info',
      };
  Color get color => switch (level) {
        'critical' => kRed,
        'warning' => kAmber,
        _ => kCyan,
      };
}

class _AnalyzerBody extends StatefulWidget {
  const _AnalyzerBody();

  @override
  State<_AnalyzerBody> createState() => _AnalyzerBodyState();
}

class _AnalyzerBodyState extends State<_AnalyzerBody> {
  static const _filters = ['Semua', 'Kritis', 'Peringatan', 'Info', 'CVE'];
  String _filter = 'Semua';
  DateTime? _refreshed;

  List<_FindingRow> get _all {
    final out = <_FindingRow>[];
    for (final r in appState.results) {
      for (final f in findingsFor(r)) {
        out.add(_FindingRow(f.level, r.port, r.service, f.title, f.detail));
      }
    }
    return out;
  }

  List<_FindingRow> get _shown => _all.where((r) {
        if (_filter == 'Semua') return true;
        if (_filter == 'CVE') return r.isCve;
        return r.label == _filter;
      }).toList();

  Future<void> _export() async {
    final csv = StringBuffer()..writeln('Level,Port,Service,Temuan,Detail');
    for (final r in _shown) {
      csv.writeln([r.label, r.port, r.service, r.title, r.detail].map((v) => _csvCell(v.toString())).join(','));
    }
    final result = await _saveText('cyberhunt_analyzer.csv', 'text/csv', csv.toString());
    if (mounted) _toast(context, result);
  }

  @override
  Widget build(BuildContext context) {
    final shown = _shown;
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
      children: [
        NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Row(children: [
            const Expanded(child: SectionLabel('Filter temuan')),
            IconButton(
              tooltip: 'Refresh dari scanner',
              icon: const Icon(Icons.refresh, color: kCyan),
              onPressed: () => setState(() => _refreshed = DateTime.now()),
            ),
          ]),
          Wrap(spacing: 8, runSpacing: 8, children: [
            for (final f in _filters)
              ChoiceChip(
                label: Text(f),
                selected: _filter == f,
                selectedColor: kNeon.withValues(alpha: 0.22),
                backgroundColor: kCard2,
                side: BorderSide(color: _filter == f ? kNeon : kBorder),
                labelStyle: TextStyle(color: _filter == f ? kNeon : kMuted, fontSize: 12),
                onSelected: (_) => setState(() => _filter = f),
              ),
          ]),
          const SizedBox(height: 12),
          Row(children: [
            Expanded(child: Text('${appState.results.length} hasil scan • ${_all.length} temuan • ${_shown.length} ditampilkan',
                style: const TextStyle(color: kMuted, fontSize: 12))),
            const SizedBox(width: 8),
            SizedBox(height: 44, child: OutlinedButton.icon(
              onPressed: _export,
              icon: const Icon(Icons.download, size: 16),
              label: const Text('CSV'),
              style: OutlinedButton.styleFrom(foregroundColor: kCyan, side: const BorderSide(color: kCyan),
                  shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12))),
            )),
          ]),
          if (_refreshed != null)
            Text('Refresh: ${_refreshed!.toLocal().toIso8601String().substring(11, 19)}',
                style: const TextStyle(color: kMuted, fontSize: 11)),
        ])),
        const SizedBox(height: 14),
        if (shown.isEmpty)
          const NeonCard(child: Padding(padding: EdgeInsets.all(22),
              child: Text('Belum ada temuan. Jalankan scan lalu refresh.', style: TextStyle(color: kMuted), textAlign: TextAlign.center)))
        else
          LayoutBuilder(builder: (context, constraints) {
            if (constraints.maxWidth >= 820) {
              return SingleChildScrollView(
                scrollDirection: Axis.horizontal,
                child: DataTable(
                  headingRowColor: WidgetStateProperty.all(kCard2),
                  columns: const [
                    DataColumn(label: SizedBox(width: 90, child: Text('LEVEL', style: TextStyle(color: kCyan, fontSize: 11)))),
                    DataColumn(label: SizedBox(width: 60, child: Text('PORT', style: TextStyle(color: kCyan, fontSize: 11)))),
                    DataColumn(label: SizedBox(width: 110, child: Text('SERVICE', style: TextStyle(color: kCyan, fontSize: 11)))),
                    DataColumn(label: SizedBox(width: 220, child: Text('TEMUAN', style: TextStyle(color: kCyan, fontSize: 11)))),
                    DataColumn(label: SizedBox(width: 320, child: Text('DETAIL', style: TextStyle(color: kCyan, fontSize: 11)))),
                  ],
                  rows: shown.map((r) => DataRow(cells: [
                    DataCell(statusPill(r.label, r.color)),
                    DataCell(Text('${r.port}', style: const TextStyle(color: kText))),
                    DataCell(Text(r.service, style: const TextStyle(color: kText))),
                    DataCell(Text(r.title, style: const TextStyle(color: kText, fontSize: 12))),
                    DataCell(Text(r.detail, style: const TextStyle(color: kMuted, fontSize: 12), maxLines: 2)),
                  ])).toList(),
                ),
              );
            }
            return Column(children: shown.map((r) => Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: NeonCard(padding: const EdgeInsets.all(12), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Row(children: [
                  statusPill(r.label, r.color),
                  const SizedBox(width: 8),
                  Text('${r.port} · ${r.service}', style: const TextStyle(color: kCyan, fontSize: 12)),
                ]),
                const SizedBox(height: 7),
                Text(r.title, style: const TextStyle(color: kText, fontWeight: FontWeight.w700, fontSize: 13)),
                const SizedBox(height: 4),
                Text(r.detail, style: const TextStyle(color: kMuted, fontSize: 12, height: 1.35)),
              ])),
            )).toList());
          }),
      ],
    );
  }
}

// ------------------------------------------------------------------ Fuzzer

class _FuzzRow {
  const _FuzzRow({
    required this.payload,
    required this.status,
    required this.size,
    required this.ms,
    required this.error,
    required this.url,
    required this.request,
  });
  final String payload;
  final String status;
  final int size;
  final int ms;
  final String error;
  final String url;
  final String request;
}

class FuzzerScreen extends StatefulWidget {
  const FuzzerScreen({super.key, required this.onGo});

  final void Function(int) onGo;

  @override
  State<FuzzerScreen> createState() => _FuzzerScreenState();
}

class _FuzzerScreenState extends State<FuzzerScreen> {
  final _url = TextEditingController(text: 'http://127.0.0.1:8080/');
  final _param = TextEditingController(text: 'q');
  final _body = TextEditingController();
  final _headers = TextEditingController(text: 'User-Agent: CyberHunt-Mobile/2.1');
  final _payloads = TextEditingController(text: "test\nadmin\n' OR 1=1--");
  String _method = 'GET';
  double _delay = 0.2;
  int _timeout = 10;
  late bool _tls = appState.settings['fuzzTls'] != false;
  bool _allowPublic = false;
  bool _running = false;
  bool _stop = false;
  int _done = 0;
  int _total = 0;
  String _status = 'Siap.';
  final List<_FuzzRow> _rows = [];

  @override
  void dispose() {
    _url.dispose();
    _param.dispose();
    _body.dispose();
    _headers.dispose();
    _payloads.dispose();
    super.dispose();
  }

  Future<void> _start() async {
    if (_running) return;
    if (!await requireAuthorization(context)) return;
    final rawInput = _url.text.trim();
    if (rawInput.isEmpty) {
      setState(() => _status = 'URL wajib diisi.');
      return;
    }
    final raw = parseRawRequest(rawInput);
    var target = rawInput;
    var headersText = _headers.text;
    var method = _method;
    var bodyBase = _body.text;
    if (raw != null) {
      target = raw['target'] as String;
      headersText = raw['headers'] as String;
      method = raw['method'] as String;
      bodyBase = raw['body'] as String;
    }
    final normalized = normalizeUrl(target, headersText: headersText);
    final uri = Uri.tryParse(normalized);
    if (uri == null || (uri.scheme != 'http' && uri.scheme != 'https') || uri.host.isEmpty) {
      setState(() => _status = 'URL tidak valid: $normalized');
      return;
    }
    final publicTarget = isPublicAddress(uri.host);
    if (publicTarget && !_allowPublic) {
      setState(() => _status = 'Target publik diblokir. Centang izinkan bila aset sendiri.');
      appState.addReport(kind: 'Fuzzer', title: normalized, summary: 'Diblokir: target publik', payload: '');
      return;
    }
    final payloadLines = _payloads.text.split(RegExp(r'\r?\n')).map((e) => e.trim()).where((e) => e.isNotEmpty).toList();
    if (payloadLines.isEmpty) {
      setState(() => _status = 'Isi minimal satu payload per baris.');
      return;
    }
    final param = _param.text.trim().isEmpty ? 'q' : _param.text.trim();
    final headers = parseHeaders(headersText);
    final client = HttpClient();
    if (!_tls) client.badCertificateCallback = (_, _, _) => true;

    setState(() {
      _running = true;
      _stop = false;
      _rows.clear();
      _done = 0;
      _total = payloadLines.length;
      _status = publicTarget ? 'Berjalan • target publik diizinkan' : 'Berjalan...';
    });
    appState.setFuzzTarget(normalized);

    // ponytail: sequential requests keep the UI responsive without isolates; add an isolate pool if throughput becomes a bottleneck.
    try {
      for (int i = 0; i < payloadLines.length; i++) {
        if (_stop) break;
        final payload = payloadLines[i];
        final sw = Stopwatch()..start();
        var status = '-';
        var size = 0;
        var error = '';
        var fullUrl = normalized;
        var fullRequest = '';
        try {
          final isRead = method == 'GET' || method == 'HEAD';
          final query = Map<String, dynamic>.from(uri.queryParameters);
          query[param] = payload;
          final targetUri = isRead ? uri.replace(queryParameters: query) : uri;
          var body = bodyBase;
          if (!isRead) {
            final injection = '${Uri.encodeQueryComponent(param)}=${Uri.encodeQueryComponent(payload)}';
            body = body.isEmpty ? injection : '$body&$injection';
          }
          final req = await client.openUrl(method, targetUri).timeout(Duration(seconds: _timeout));
          for (final entry in headers.entries) {
            final key = entry.key.toLowerCase();
            if (const ['host', 'content-length', 'transfer-encoding', 'connection'].contains(key)) continue;
            try {
              req.headers.set(entry.key, entry.value);
            } catch (_) {}
          }
          if (!isRead && body.isNotEmpty) {
            if (!headers.keys.any((k) => k.toLowerCase() == 'content-type')) {
              req.headers.set('content-type', 'application/x-www-form-urlencoded');
            }
            req.write(body);
          }
          final res = await req.close().timeout(Duration(seconds: _timeout));
          final bytes = await res.expand((e) => e).toList().timeout(Duration(seconds: _timeout));
          size = bytes.length;
          status = '${res.statusCode}';
          fullUrl = targetUri.toString();
          final headerLines = headers.entries.map((e) => '${e.key}: ${e.value}').join('\n');
          fullRequest = '$method $targetUri HTTP/1.1\n$headerLines\n\n$body';
        } catch (e) {
          error = '$e';
        } finally {
          sw.stop();
        }
        final ms = sw.elapsedMilliseconds;
        if (mounted) {
          setState(() {
            _rows.insert(0, _FuzzRow(payload: payload, status: status, size: size, ms: ms,
                error: error, url: fullUrl, request: fullRequest.isEmpty ? '$method $fullUrl HTTP/1.1\n\n' : fullRequest));
            _done = i + 1;
            _status = _stop ? 'Dihentikan' : '${i + 1}/$_total • $payload → ${error.isEmpty ? status : 'error'}';
          });
        }
        if (_stop) break;
        if (i < payloadLines.length - 1 && _delay > 0) {
          await Future<void>.delayed(Duration(milliseconds: (_delay * 1000).round()));
        }
      }
    } catch (e) {
      if (mounted) setState(() => _status = 'Gagal: $e');
    } finally {
      client.close();
      if (mounted) {
        setState(() {
          _running = false;
          if (_stop) _status = 'Dihentikan • $_done/$_total';
        });
      }
      final errors = _rows.where((r) => r.error.isNotEmpty).length;
      appState.addReport(
        kind: 'Fuzzer',
        title: normalized,
        summary: '$_done/$_total payload • $errors error • method $method',
        payload: jsonEncode(_rows.map((r) => {
          'payload': r.payload, 'status': r.status, 'size': r.size, 'ms': r.ms,
          'error': r.error, 'url': r.url,
        }).toList()),
      );
    }
  }

  void _stopFuzz() => setState(() {
        _stop = true;
        _status = 'Menghentikan...';
      });

  void _toRepeater(_FuzzRow row) {
    appState.setRepeaterRequest(row.request);
    widget.onGo(2);
  }

  Future<void> _export() async {
    final csv = StringBuffer()..writeln('Payload,Status,Ukuran,Waktu(ms),Error');
    for (final r in _rows.reversed) {
      csv.writeln([r.payload, r.status, '${r.size}', '${r.ms}', r.error].map(_csvCell).join(','));
    }
    final result = await _saveText('cyberhunt_fuzzer.csv', 'text/csv', csv.toString());
    if (mounted) _toast(context, result);
  }

  @override
  Widget build(BuildContext context) => ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
        children: [
          NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            const SectionLabel('Target'),
            TextField(controller: _url,
                decoration: const InputDecoration(hintText: '127.0.0.1:8080/path, //host, http(s):// atau request mentah',
                    prefixIcon: Icon(Icons.link, color: kCyan))),
            const SizedBox(height: 12),
            Row(children: [
              Expanded(child: DropdownButtonFormField<String>(initialValue: _method,
                decoration: const InputDecoration(labelText: 'Method'),
                items: const ['GET', 'POST', 'PUT', 'DELETE'].map((m) => DropdownMenuItem(value: m, child: Text(m))).toList(),
                onChanged: _running ? null : (v) => setState(() => _method = v ?? 'GET'))),
              const SizedBox(width: 12),
              Expanded(child: TextField(controller: _param,
                  decoration: const InputDecoration(labelText: 'Parameter', hintText: 'q'))),
            ]),
            const SizedBox(height: 12),
            const SectionLabel('Header (satu per baris)'),
            TextField(controller: _headers, maxLines: 3,
                decoration: const InputDecoration(hintText: 'User-Agent: CyberHunt-Mobile/2.1')),
            const SizedBox(height: 12),
            const SectionLabel('Body dasar (POST/PUT/DELETE)'),
            TextField(controller: _body, maxLines: 3, decoration: const InputDecoration(hintText: 'opsional')),
            const SizedBox(height: 12),
            const SectionLabel('Payload (satu per baris)'),
            TextField(controller: _payloads, maxLines: 5,
                decoration: const InputDecoration(hintText: "test\nadmin\n' OR 1=1--")),
            const SizedBox(height: 14),
            Row(children: [
              const Text('Delay', style: TextStyle(color: kMuted, fontSize: 12)),
              Expanded(child: Slider(value: _delay, min: 0, max: 10, divisions: 100,
                  onChanged: _running ? null : (v) => setState(() => _delay = v))),
              SizedBox(width: 48, child: Text('${_delay.toStringAsFixed(1)}s', style: const TextStyle(color: kCyan, fontSize: 11))),
            ]),
            Row(children: [
              const Text('Timeout', style: TextStyle(color: kMuted, fontSize: 12)),
              Expanded(child: Slider(value: _timeout.toDouble(), min: 1, max: 60, divisions: 59,
                  onChanged: _running ? null : (v) => setState(() => _timeout = v.round()))),
              SizedBox(width: 48, child: Text('${_timeout}s', style: const TextStyle(color: kCyan, fontSize: 11))),
            ]),
            CheckboxListTile(value: _tls,
                onChanged: _running ? null : (v) => setState(() => _tls = v ?? true),
                title: const Text('Validasi sertifikat TLS', style: TextStyle(color: kMuted, fontSize: 12)),
                controlAffinity: ListTileControlAffinity.leading, activeColor: kNeon),
            CheckboxListTile(value: _allowPublic,
                onChanged: _running ? null : (v) => setState(() => _allowPublic = v ?? false),
                title: const Text('Izinkan target publik (aset sendiri)', style: TextStyle(color: kMuted, fontSize: 12)),
                controlAffinity: ListTileControlAffinity.leading, activeColor: kAmber),
            const SizedBox(height: 8),
            Row(children: [
              Expanded(child: NeonButton(_running ? 'STOP' : 'MULAI FUZZ',
                  icon: _running ? Icons.stop : Icons.play_arrow, primary: !_running,
                  onPressed: _running ? _stopFuzz : _start)),
              const SizedBox(width: 10),
              SizedBox(height: 52, child: OutlinedButton(onPressed: _export,
                  style: OutlinedButton.styleFrom(foregroundColor: kCyan, side: const BorderSide(color: kCyan),
                      shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14))),
                  child: const Text('CSV'))),
            ]),
            const SizedBox(height: 12),
            LinearProgressIndicator(value: _total == 0 ? 0 : _done / _total, minHeight: 6,
                backgroundColor: kCard2, color: kNeon),
            const SizedBox(height: 8),
            Row(children: [
              statusPill(_running ? 'RUNNING' : 'IDLE', _running ? kNeon : kMuted),
              const SizedBox(width: 8),
              Expanded(child: Text(_status, style: const TextStyle(color: kMuted, fontSize: 12))),
            ]),
          ])),
          const SizedBox(height: 14),
          Row(children: [
            const Text('HASIL', style: TextStyle(color: kCyan, fontWeight: FontWeight.bold, letterSpacing: 1.1)),
            const Spacer(),
            Text('Ketuk hasil → Repeater', style: TextStyle(color: kMuted.withValues(alpha: 0.8), fontSize: 11)),
          ]),
          const SizedBox(height: 8),
          if (_rows.isEmpty)
            const NeonCard(child: Padding(padding: EdgeInsets.all(22),
                child: Text('Belum ada hasil. Isi target dan payload lalu MULAI FUZZ.',
                    style: TextStyle(color: kMuted), textAlign: TextAlign.center)))
          else
            ..._rows.map((r) => Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: NeonCard(padding: const EdgeInsets.all(12), child: InkWell(
                onTap: () => _toRepeater(r),
                onDoubleTap: () => _toRepeater(r),
                child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Row(children: [
                    Expanded(child: Text(r.payload, style: const TextStyle(color: kText, fontFamily: 'monospace', fontSize: 12),
                        overflow: TextOverflow.ellipsis)),
                    const SizedBox(width: 8),
                    statusPill(r.status, r.error.isNotEmpty ? kRed : kNeon),
                  ]),
                  const SizedBox(height: 6),
                  Wrap(spacing: 12, children: [
                    Text('Ukuran ${r.size} B', style: const TextStyle(color: kMuted, fontSize: 11)),
                    Text('Waktu ${r.ms} ms', style: const TextStyle(color: kMuted, fontSize: 11)),
                  ]),
                  if (r.error.isNotEmpty) Text('Error: ${r.error}', style: const TextStyle(color: kRed, fontSize: 11)),
                ]),
              )),
            )),
        ],
      );
}

// ------------------------------------------------------------------ Traffic

class TrafficRow {
  TrafficRow({
    required this.index,
    required this.time,
    required this.epoch,
    required this.bytes,
    required this.proto,
    required this.src,
    required this.dst,
    required this.summary,
    this.sport = 0,
    this.dport = 0,
    this.flagBits = 0,
  });

  final int index;
  final String time;
  final double epoch;
  final int bytes;
  final String proto;
  final String src;
  final String dst;
  final String summary;
  final int sport;
  final int dport;
  final int flagBits;

  String get flags {
    if (flagBits == 0) return '-';
    final parts = <String>[
      if (flagBits & 0x01 != 0) 'FIN',
      if (flagBits & 0x02 != 0) 'SYN',
      if (flagBits & 0x04 != 0) 'RST',
      if (flagBits & 0x08 != 0) 'PSH',
      if (flagBits & 0x10 != 0) 'ACK',
      if (flagBits & 0x20 != 0) 'URG',
    ];
    return parts.join('+');
  }
}

class TrafficStats {
  const TrafficStats({
    required this.count,
    required this.bytes,
    required this.duration,
    required this.pps,
    required this.bandwidth,
    required this.synNoAck,
    required this.alerts,
  });

  final int count;
  final int bytes;
  final double duration;
  final double pps;
  final double bandwidth;
  final int synNoAck;
  final List<String> alerts;

  String get bandwidthText => bandwidth >= 1024 * 1024
      ? '${(bandwidth / (1024 * 1024)).toStringAsFixed(2)} MB/s'
      : '${(bandwidth / 1024).toStringAsFixed(1)} KB/s';
}

class LocalPcapParser {
  static TrafficStats stats(List<TrafficRow> rows) {
    if (rows.isEmpty) return const TrafficStats(count: 0, bytes: 0, duration: 0, pps: 0, bandwidth: 0, synNoAck: 0, alerts: []);
    var lo = rows.first.epoch;
    var hi = lo;
    var bytes = 0;
    var syn = 0;
    final udp = <int, int>{};
    for (final r in rows) {
      if (r.epoch < lo) lo = r.epoch;
      if (r.epoch > hi) hi = r.epoch;
      bytes += r.bytes;
      if (r.proto == 'TCP' && (r.flagBits & 0x02) != 0 && (r.flagBits & 0x10) == 0) syn++;
      if (r.proto == 'UDP') udp[r.dport] = (udp[r.dport] ?? 0) + 1;
    }
    final duration = hi - lo > 0 ? hi - lo : 1.0;
    final pps = rows.length / duration;
    final alerts = <String>[];
    if (pps > 5000) alerts.add('Lalu lintas tinggi: ${pps.toStringAsFixed(0)} paket/detik (> 5000 pps)');
    if (syn > 1000) alerts.add('SYN tanpa ACK: $syn paket (> 1000) — kemungkinan SYN flood');
    final topUdp = udp.entries.isEmpty ? null : udp.entries.reduce((a, b) => a.value >= b.value ? a : b);
    if (topUdp != null && topUdp.value > 500) {
      alerts.add('Konsentrasi UDP tinggi: port ${topUdp.key} menerima ${topUdp.value} paket (> 500)');
    }
    return TrafficStats(count: rows.length, bytes: bytes, duration: duration, pps: pps,
        bandwidth: bytes / duration, synNoAck: syn, alerts: alerts);
  }

  static List<TrafficRow> parse(Uint8List b) {
    if (b.length < 24) throw const FormatException('File terlalu pendek untuk header pcap.');
    final magic = Uint8List.sublistView(b, 0, 4);
    final nano = magic[0] == 0x4d && magic[1] == 0x3c;
    final endian = (magic[0] == 0xd4 || magic[0] == 0x4d) ? Endian.little : Endian.big;
    final bd = ByteData.view(b.buffer, b.offsetInBytes, b.lengthInBytes);
    final linkType = bd.getUint32(20, endian);
    if (linkType != 1 && linkType != 101 && linkType != 113) {
      throw FormatException('Link type $linkType belum didukung (butuh Ethernet/IPv4).');
    }
    final rows = <TrafficRow>[];
    var off = 24;
    var idx = 0;
    while (off + 16 <= b.length) {
      final sec = bd.getUint32(off, endian);
      final frac = bd.getUint32(off + 4, endian);
      final incl = bd.getUint32(off + 8, endian);
      final start = off + 16;
      if (incl == 0 || start + incl > b.length) break;
      final frame = Uint8List.sublistView(b, start, start + incl);
      final p = _frame(frame, linkType);
      final divisor = nano ? 1000000 : 1000;
      final ms = (frac ~/ divisor).toString().padLeft(3, '0');
      rows.add(TrafficRow(
        index: ++idx,
        time: '${DateTime.fromMillisecondsSinceEpoch(sec * 1000, isUtc: true).toIso8601String().substring(11, 19)}.$ms',
        epoch: sec + frac / (nano ? 1000000000 : 1000000),
        bytes: incl,
        proto: p['proto'] as String,
        src: p['src'] as String,
        dst: p['dst'] as String,
        sport: p['sp'] as int,
        dport: p['dp'] as int,
        flagBits: p['bits'] as int,
        summary: p['sum'] as String,
      ));
      off = start + incl;
    }
    return rows;
  }

  static Map<String, dynamic> _frame(Uint8List f, int link) {
    int ipOff = 0;
    if (link == 1) {
      if (f.length < 14) return _empty('ETH');
      if ((f[12] << 8 | f[13]) != 0x0800) return _empty('ETH-OTHER');
      ipOff = 14;
    }
    if (f.length < ipOff + 20 || (f[ipOff] >> 4) != 4) return _empty('IPv6/OTHER');
    final bd = ByteData.view(f.buffer, f.offsetInBytes + ipOff, f.lengthInBytes - ipOff);
    final protoNum = f[ipOff + 9];
    final src = '${f[ipOff + 12]}.${f[ipOff + 13]}.${f[ipOff + 14]}.${f[ipOff + 15]}';
    final dst = '${f[ipOff + 16]}.${f[ipOff + 17]}.${f[ipOff + 18]}.${f[ipOff + 19]}';
    final t = ipOff + (f[ipOff] & 0x0f) * 4;
    if (f.length < t + 4) return _empty('IP', src: src, dst: dst);
    if (protoNum == 6 || protoNum == 17) {
      final sp = bd.getUint16(t);
      final dp = bd.getUint16(t + 2);
      final name = protoNum == 6 ? 'TCP' : 'UDP';
      var bits = 0;
      if (protoNum == 6 && t + 14 <= f.length) bits = f[t + 13];
      return {
        'proto': name, 'src': src, 'dst': dst, 'sp': sp, 'dp': dp, 'bits': bits,
        'sum': '$name $src:$sp → $dst:$dp${bits == 0 ? '' : ' [$bits]'}',
      };
    }
    if (protoNum == 1) return {'proto': 'ICMP', 'src': src, 'dst': dst, 'sp': 0, 'dp': 0, 'bits': 0, 'sum': 'ICMP $src → $dst'};
    return _empty('IP-$protoNum', src: src, dst: dst);
  }

  static Map<String, dynamic> _empty(String p, {String src = '', String dst = ''}) =>
      {'proto': p, 'src': src, 'dst': dst, 'sp': 0, 'dp': 0, 'bits': 0, 'sum': p};

  // ponytail: synthetic classic pcap only; add a native VPN/capture plugin if live sniffing is ever needed.
  static Uint8List sample() {
    final out = BytesBuilder();
    out.add(const [0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
      0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]);
    var seq = 0;
    void addFrame(List<int> ip) {
      final frame = <int>[
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0x08, 0x00,
        ...ip,
      ];
      final h = ByteData(16);
      h.setUint32(0, 1700000000, Endian.little);
      h.setUint32(4, seq * 40, Endian.little);
      h.setUint32(8, frame.length, Endian.little);
      h.setUint32(12, frame.length, Endian.little);
      out.add(h.buffer.asUint8List());
      out.add(Uint8List.fromList(frame));
      seq++;
    }

    for (var i = 0; i < 1200; i++) {
      addFrame(const [
        0x45, 0, 0, 40, 0, 0, 0, 0, 64, 6, 0, 0, 192, 168, 1, 10, 192, 168, 1, 1,
        0x30, 0x39, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0,
      ]);
    }
    for (var i = 0; i < 600; i++) {
      addFrame(const [
        0x45, 0, 0, 36, 0, 0, 0, 0, 64, 17, 0, 0, 192, 168, 1, 10, 192, 168, 1, 1,
        0x9c, 0x40, 0, 53, 0, 16, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2,
      ]);
    }
    return out.takeBytes();
  }
}

class TrafficScreen extends StatefulWidget {
  const TrafficScreen({super.key});

  @override
  State<TrafficScreen> createState() => _TrafficScreenState();
}

class _TrafficScreenState extends State<TrafficScreen> {
  final List<TrafficRow> _rows = [];
  String _source = '-';
  String _status = 'Belum ada data. Pilih file .pcap atau tekan CONTOH.';
  TrafficStats? _stats;

  Future<void> _pick() async {
    try {
      final picked = await FilePicker.pickFile(type: FileType.custom, allowedExtensions: const ['pcap', 'cap', 'dump']);
      if (picked == null) return;
      final bytes = await File(picked.path!).readAsBytes();
      final rows = LocalPcapParser.parse(bytes);
      setState(() {
        _rows
          ..clear()
          ..addAll(rows);
        _source = picked.name;
        _stats = null;
        _status = '${rows.length} paket terbaca • tekan ANALISIS';
      });
    } catch (e) {
      setState(() => _status = 'Gagal: $e');
    }
  }

  void _sample() {
    try {
      final rows = LocalPcapParser.parse(LocalPcapParser.sample());
      setState(() {
        _rows
          ..clear()
          ..addAll(rows);
        _source = 'contoh.pcap';
        _stats = LocalPcapParser.stats(rows);
        _status = 'Contoh dimuat: ${rows.length} paket sintetis';
      });
    } catch (e) {
      setState(() => _status = 'Gagal contoh: $e');
    }
  }

  void _analyze() {
    if (_rows.isEmpty) {
      setState(() => _status = 'Tidak ada paket untuk dianalisis.');
      return;
    }
    setState(() {
      _stats = LocalPcapParser.stats(_rows);
      _status = 'Analisis selesai • ${_rows.length} paket';
    });
  }

  double _proxyEpoch(String time) {
    final parts = time.trim().split(RegExp(r'[ T:]'));
    if (parts.length < 3) return 0;
    final h = double.tryParse(parts[parts.length - 3]) ?? 0;
    final m = double.tryParse(parts[parts.length - 2]) ?? 0;
    final s = double.tryParse(parts[parts.length - 1]) ?? 0;
    return h * 3600 + m * 60 + s;
  }

  void _fromProxy() {
    final flows = appState.proxyFlows;
    if (flows.isEmpty) {
      setState(() => _status = 'Belum ada aliran proxy. Jalankan tab Proxy dulu.');
      return;
    }
    final rows = flows.asMap().map((i, f) => MapEntry(i, TrafficRow(
          index: i + 1,
          time: f.time,
          epoch: _proxyEpoch(f.time),
          bytes: f.url.length + f.status.length + f.error.length,
          proto: 'HTTP',
          src: '-',
          dst: '-',
          summary: '${f.method} ${f.url} → ${f.status.isNotEmpty ? f.status : (f.error.isEmpty ? '-' : f.error)}',
        ))).values.toList();
    setState(() {
      _rows
        ..clear()
        ..addAll(rows);
      _source = 'proxy (${flows.length} flow)';
      _stats = LocalPcapParser.stats(rows);
      _status = 'Data proxy dimuat • ${rows.length} aliran';
    });
  }

  Future<void> _export() async {
    final stats = _stats ?? LocalPcapParser.stats(_rows);
    final data = {
      'source': _source,
      'status': _status,
      'stats': {
        'packets': stats.count,
        'bytes': stats.bytes,
        'durationSeconds': stats.duration,
        'pps': stats.pps,
        'bandwidthBytesPerSecond': stats.bandwidth,
        'synWithoutAck': stats.synNoAck,
        'alerts': stats.alerts,
      },
      'rows': _rows.map((r) => {
        'index': r.index,
        'time': r.time,
        'proto': r.proto,
        'src': r.src,
        'dst': r.dst,
        'sport': r.sport,
        'dport': r.dport,
        'flags': r.flags,
        'bytes': r.bytes,
        'summary': r.summary,
      }).toList(),
    };
    final result = await _saveText('cyberhunt_traffic.json', 'application/json', const JsonEncoder.withIndent('  ').convert(data));
    if (mounted) _toast(context, result);
  }

  @override
  Widget build(BuildContext context) {
    final stats = _stats;
    final shown = _rows.length > 120 ? _rows.sublist(0, 120) : _rows;
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
      children: [
        NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          const SectionLabel('Sumber'),
          Wrap(spacing: 10, runSpacing: 10, children: [
            SizedBox(width: 190, child: NeonButton('PILIH FILE .PCAP', icon: Icons.folder_open, onPressed: _pick)),
            SizedBox(height: 52, child: OutlinedButton(onPressed: _sample,
                style: OutlinedButton.styleFrom(foregroundColor: kCyan, side: const BorderSide(color: kCyan),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14))),
                child: const Text('CONTOH'))),
            SizedBox(height: 52, child: OutlinedButton(onPressed: _analyze,
                style: OutlinedButton.styleFrom(foregroundColor: kNeon, side: const BorderSide(color: kNeon),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14))),
                child: const Text('ANALISIS'))),
            SizedBox(height: 52, child: OutlinedButton(onPressed: _fromProxy,
                style: OutlinedButton.styleFrom(foregroundColor: kAmber, side: const BorderSide(color: kAmber),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14))),
                child: const Text('REFRESH DARI PROXY'))),
            SizedBox(height: 52, child: OutlinedButton(onPressed: _export,
                style: OutlinedButton.styleFrom(foregroundColor: kCyan, side: const BorderSide(color: kCyan),
                    shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(14))),
                child: const Text('EKSPOR JSON'))),
          ]),
          const SizedBox(height: 12),
          Text('$_source • $_status', style: const TextStyle(color: kMuted, fontSize: 12)),
        ])),
        const SizedBox(height: 14),
        Wrap(spacing: 10, runSpacing: 10, children: [
          _metric('Paket', '${stats?.count ?? _rows.length}'),
          _metric('Durasi', '${(stats?.duration ?? 0).toStringAsFixed(3)} s', color: kCyan),
          _metric('pps', (stats?.pps ?? 0).toStringAsFixed(0), color: (stats?.pps ?? 0) > 5000 ? kRed : kNeon),
          _metric('Bandwidth', stats?.bandwidthText ?? '-', color: kCyan),
          _metric('SYN tanpa ACK', '${stats?.synNoAck ?? 0}', color: (stats?.synNoAck ?? 0) > 1000 ? kRed : kNeon),
        ]),
        const SizedBox(height: 14),
        NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          const SectionLabel('Alert'),
          if (stats == null)
            const Text('Tekan ANALISIS untuk menghitung metrik.', style: TextStyle(color: kMuted, fontSize: 12))
          else if (stats.alerts.isEmpty)
            const Text('Tidak ada anomali signifikan.', style: TextStyle(color: kNeon, fontSize: 12))
          else
            ...stats.alerts.map((a) => Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                const Icon(Icons.warning_amber, color: kRed, size: 16),
                const SizedBox(width: 8),
                Expanded(child: Text(a, style: const TextStyle(color: kRed, fontSize: 12))),
              ]),
            )),
        ])),
        const SizedBox(height: 14),
        Row(children: [
          const Text('PAKET / ALIRAN', style: TextStyle(color: kCyan, fontWeight: FontWeight.bold, letterSpacing: 1.1)),
          const Spacer(),
          statusPill('${_rows.length}', kNeon),
        ]),
        const SizedBox(height: 8),
        if (shown.isEmpty)
          const NeonCard(child: Padding(padding: EdgeInsets.all(22),
              child: Text('Belum ada paket. Pilih file, CONTOH, atau REFRESH DARI PROXY.',
                  style: TextStyle(color: kMuted), textAlign: TextAlign.center)))
        else ...[
          ...shown.map((r) => Padding(
            padding: const EdgeInsets.only(bottom: 7),
            child: NeonCard(padding: const EdgeInsets.all(12), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Row(children: [
                statusPill(r.proto, r.proto == 'TCP' ? kNeon : r.proto == 'UDP' ? kCyan : kMuted),
                const SizedBox(width: 8),
                Text('#${r.index} ${r.time}', style: const TextStyle(color: kMuted, fontSize: 11)),
                const Spacer(),
                Text('${r.bytes} B', style: const TextStyle(color: kMuted, fontSize: 11)),
              ]),
              const SizedBox(height: 5),
              Text(r.summary, style: const TextStyle(color: kText, fontSize: 12)),
              if (r.proto == 'TCP' || r.proto == 'UDP')
                Text('src ${r.src}:${r.sport} → dst ${r.dst}:${r.dport}  flags ${r.flags}',
                    style: const TextStyle(color: kMuted, fontSize: 11)),
            ])),
          )),
          if (_rows.length > shown.length)
            Text('Menampilkan ${shown.length} dari ${_rows.length} baris. Ekspor JSON untuk semua data.',
                style: const TextStyle(color: kMuted, fontSize: 11)),
        ],
      ],
    );
  }
}

// --------------------------------------------------------------- Port database

class _PortEntry {
  const _PortEntry(this.proto, this.port, this.info);
  final String proto;
  final int port;
  final PortInfo info;
}

class PortDbScreen extends StatefulWidget {
  const PortDbScreen({super.key});

  @override
  State<PortDbScreen> createState() => _PortDbScreenState();
}

class _PortDbScreenState extends State<PortDbScreen> {
  final _search = TextEditingController();
  String _proto = 'Semua';
  String _risk = 'Semua';
  _PortEntry? _selected;

  @override
  void initState() {
    super.initState();
    _selected = _all.firstWhere((e) => e.proto == 'tcp' && e.port == 22, orElse: () => _all.first);
  }

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  List<_PortEntry> get _all => [
        for (final entry in kPortDb.entries)
          for (final portEntry in entry.value.entries)
            _PortEntry(entry.key, portEntry.key, portEntry.value),
      ];

  List<_PortEntry> get _shown {
    final q = _search.text.trim().toLowerCase();
    return _all.where((e) {
      if (_proto != 'Semua' && e.proto != _proto.toLowerCase()) return false;
      if (_risk != 'Semua' && e.info.risk != _risk) return false;
      if (q.isEmpty) return true;
      final hay = '${e.port} ${e.info.service} ${e.info.category} ${e.info.summary} ${e.info.what}'.toLowerCase();
      return hay.contains(q);
    }).toList()
      ..sort((a, b) => a.port.compareTo(b.port));
  }

  Future<void> _copy(_PortEntry e) async {
    final text = StringBuffer()
      ..writeln('${e.port}/${e.proto} — ${e.info.service} (${e.info.risk})')
      ..writeln('Ringkasan: ${e.info.summary}')
      ..writeln('Apa itu: ${e.info.what}')
      ..writeln('Risiko:')
      ..writeln(e.info.risks.map((r) => '- $r').join('\n'))
      ..writeln('Pencegahan:')
      ..writeln(e.info.prevention.map((p) => '- $p').join('\n'))
      ..writeln('CVE: ${e.info.cves.isEmpty ? '-' : e.info.cves.join(', ')}');
    await Clipboard.setData(ClipboardData(text: text.toString()));
    if (mounted) _toast(context, 'Detail port disalin.');
  }

  @override
  Widget build(BuildContext context) {
    final shown = _shown;
    final selected = _selected;
    return ListView(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
      children: [
        NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          const SectionLabel('Cari port / layanan'),
          TextField(controller: _search, onChanged: (_) => setState(() {}),
              decoration: const InputDecoration(hintText: '22, SSH, database, web...',
                  prefixIcon: Icon(Icons.search, color: kCyan))),
          const SizedBox(height: 12),
          Wrap(spacing: 8, runSpacing: 8, children: [
            for (final p in ['Semua', 'TCP', 'UDP'])
              ChoiceChip(label: Text(p), selected: _proto == p,
                  selectedColor: kNeon.withValues(alpha: 0.22), backgroundColor: kCard2,
                  side: BorderSide(color: _proto == p ? kNeon : kBorder),
                  labelStyle: TextStyle(color: _proto == p ? kNeon : kMuted, fontSize: 12),
                  onSelected: (_) => setState(() => _proto = p)),
          ]),
          const SizedBox(height: 8),
          Wrap(spacing: 8, runSpacing: 8, children: [
            for (final r in ['Semua', 'Tinggi', 'Sedang', 'Rendah', 'Info'])
              ChoiceChip(label: Text(r), selected: _risk == r,
                  selectedColor: _riskColor(r).withValues(alpha: 0.18), backgroundColor: kCard2,
                  side: BorderSide(color: _risk == r ? _riskColor(r) : kBorder),
                  labelStyle: TextStyle(color: _risk == r ? _riskColor(r) : kMuted, fontSize: 12),
                  onSelected: (_) => setState(() => _risk = r)),
          ]),
          const SizedBox(height: 10),
          Text('${shown.length} entri cocok', style: const TextStyle(color: kMuted, fontSize: 12)),
        ])),
        const SizedBox(height: 14),
        const SectionLabel('Daftar port'),
        if (shown.isEmpty)
          const NeonCard(child: Padding(padding: EdgeInsets.all(22),
              child: Text('Tidak ada entri yang cocok.', style: TextStyle(color: kMuted), textAlign: TextAlign.center)))
        else
          ...shown.map((e) => Padding(
            padding: const EdgeInsets.only(bottom: 6),
            child: NeonCard(padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 10), child: InkWell(
              onTap: () => setState(() => _selected = e),
              child: Row(children: [
                statusPill('${e.port}', kCyan),
                const SizedBox(width: 10),
                Expanded(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                  Text('${e.info.service} · ${e.proto.toUpperCase()}',
                      style: TextStyle(color: selected == e ? kNeon : kText, fontWeight: FontWeight.w700, fontSize: 13)),
                  Text(e.info.summary, maxLines: 1, overflow: TextOverflow.ellipsis,
                      style: const TextStyle(color: kMuted, fontSize: 11)),
                ])),
                statusPill(e.info.risk, _riskColor(e.info.risk)),
              ]),
            )),
          )),
        const SizedBox(height: 14),
        if (selected != null) ...[
          const SectionLabel('Detail'),
          NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Row(children: [
              Expanded(child: Text('${selected.info.service} · ${selected.port}/${selected.proto.toUpperCase()}',
                  style: const TextStyle(color: kText, fontSize: 16, fontWeight: FontWeight.w800))),
              statusPill(selected.info.risk, _riskColor(selected.info.risk)),
            ]),
            const SizedBox(height: 10),
            _kv('Kategori', selected.info.category),
            _kv('Ringkasan', selected.info.summary),
            const SizedBox(height: 6),
            const SectionLabel('Apa itu'),
            Text(selected.info.what, style: const TextStyle(color: kMuted, fontSize: 12, height: 1.4)),
            const SizedBox(height: 8),
            const SectionLabel('Risiko'),
            _bullets(selected.info.risks),
            const SizedBox(height: 8),
            const SectionLabel('Pencegahan'),
            _bullets(selected.info.prevention),
            const SizedBox(height: 8),
            const SectionLabel('CVE'),
            _bullets(selected.info.cves.isEmpty ? ['Tidak ada CVE spesifik.'] : selected.info.cves),
            const SizedBox(height: 14),
            NeonButton('SALIN DETAIL', icon: Icons.copy, onPressed: () => _copy(selected), primary: false),
          ])),
        ],
      ],
    );
  }
}

// ------------------------------------------------------------------ Inspector

class _ParsedHttp {
  const _ParsedHttp({required this.firstLine, required this.method, required this.headers, required this.body});
  final String firstLine;
  final String method;
  final Map<String, String> headers;
  final String body;
}

class InspectorScreen extends StatefulWidget {
  const InspectorScreen({super.key});

  @override
  State<InspectorScreen> createState() => _InspectorScreenState();
}

class _InspectorScreenState extends State<InspectorScreen> {
  final _raw = TextEditingController();
  _ParsedHttp? _parsed;
  String _status = 'Tempel request atau response mentah.';

  @override
  void dispose() {
    _raw.dispose();
    super.dispose();
  }

  void _parse() {
    final text = _raw.text.replaceAll('\r\n', '\n').trim();
    if (text.isEmpty) {
      setState(() => _status = 'Teks kosong.');
      return;
    }
    final lines = text.split('\n');
    final first = lines.first.trim();
    final parts = first.split(RegExp(r'\s+'));
    final method = first.startsWith('HTTP/')
        ? 'HTTP'
        : (parts.isNotEmpty && RegExp(r'^[A-Za-z]+$').hasMatch(parts.first) ? parts.first.toUpperCase() : '-');
    final headerLines = <String>[];
    var i = 1;
    while (i < lines.length && lines[i].trim().isNotEmpty) {
      headerLines.add(lines[i]);
      i++;
    }
    final body = i < lines.length ? lines.sublist(i + 1).join('\n').trim() : '';
    setState(() {
      _parsed = _ParsedHttp(firstLine: first, method: method, headers: parseHeaders(headerLines.join('\n')), body: body);
      _status = 'Terurai: $method · ${headerLines.length} header · ${body.length} byte body';
    });
  }

  void _fromRepeater() {
    final value = appState.repeaterResponse;
    if (value == null || value.isEmpty) {
      setState(() => _status = 'Belum ada response di Repeater.');
      return;
    }
    setState(() {
      _raw.text = value;
      _parsed = null;
      _status = 'Response Repeater dimuat. Tekan PARSE RESPONSE.';
    });
  }

  void _clear() => setState(() {
        _raw.clear();
        _parsed = null;
        _status = 'Bersih.';
      });

  Future<void> _copy() async {
    final p = _parsed;
    if (p == null) {
      _toast(context, 'Belum ada hasil parse.');
      return;
    }
    final buf = StringBuffer()
      ..writeln(p.firstLine)
      ..writeln(p.headers.entries.map((e) => '${e.key}: ${e.value}').join('\n'))
      ..writeln()
      ..write(p.body);
    await Clipboard.setData(ClipboardData(text: buf.toString()));
    if (mounted) _toast(context, 'Hasil parse disalin.');
  }

  @override
  Widget build(BuildContext context) => ListView(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
        children: [
          NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            const SectionLabel('Raw request / response'),
            TextField(controller: _raw, maxLines: 10,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 12, color: kText),
                decoration: const InputDecoration(hintText: 'GET / HTTP/1.1\nHost: localhost\n\n')),
            const SizedBox(height: 12),
            Wrap(spacing: 10, runSpacing: 10, children: [
              SizedBox(width: 160, child: NeonButton('PARSE REQUEST', icon: Icons.input, onPressed: _parse)),
              SizedBox(width: 170, child: NeonButton('PARSE RESPONSE', icon: Icons.output, onPressed: _parse, primary: false)),
              SizedBox(width: 190, child: NeonButton('AMBIL DARI REPEATER', icon: Icons.http, onPressed: _fromRepeater, primary: false)),
              SizedBox(width: 130, child: NeonButton('BERSIHKAN', icon: Icons.clear, onPressed: _clear, primary: false)),
              SizedBox(width: 120, child: NeonButton('SALIN', icon: Icons.copy, onPressed: _copy, primary: false)),
            ]),
            const SizedBox(height: 10),
            Text(_status, style: const TextStyle(color: kMuted, fontSize: 12)),
          ])),
          const SizedBox(height: 14),
          if (_parsed == null)
            const NeonCard(child: Padding(padding: EdgeInsets.all(22),
                child: Text('Hasil parse tampil di sini.', style: TextStyle(color: kMuted), textAlign: TextAlign.center)))
          else ...[
            NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              const SectionLabel('Info'),
              Text('${_parsed!.method} · ${_parsed!.firstLine} · ${_parsed!.headers.length} header',
                  style: const TextStyle(color: kText, fontSize: 13, fontWeight: FontWeight.w700)),
            ])),
            const SizedBox(height: 12),
            const SectionLabel('Header'),
            NeonCard(child: Column(children: _parsed!.headers.entries.map((e) => Padding(
              padding: const EdgeInsets.symmetric(vertical: 4),
              child: Row(crossAxisAlignment: CrossAxisAlignment.start, children: [
                SizedBox(width: 130, child: Text(e.key, style: const TextStyle(color: kCyan, fontSize: 12))),
                Expanded(child: Text(e.value, style: const TextStyle(color: kText, fontSize: 12))),
              ]),
            )).toList())),
            const SizedBox(height: 12),
            const SectionLabel('Body'),
            NeonCard(child: SelectableText(_parsed!.body.isEmpty ? '(kosong)' : _parsed!.body,
                style: const TextStyle(color: kText, fontFamily: 'monospace', fontSize: 12, height: 1.4))),
          ],
        ],
      );
}

// ------------------------------------------------------------------- Reports

class ReportsScreen extends StatefulWidget {
  const ReportsScreen({super.key});

  @override
  State<ReportsScreen> createState() => _ReportsScreenState();
}

class _ReportsScreenState extends State<ReportsScreen> {
  DateTime? _refreshed;

  String _escape(String s) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;').replaceAll('"', '&quot;').replaceAll("'", '&#39;');

  String _asJson() => const JsonEncoder.withIndent('  ').convert(appState.reports.map((r) => {
        'time': r.time, 'kind': r.kind, 'title': r.title, 'summary': r.summary, 'payload': r.payload,
      }).toList());

  String _asCsv() {
    final buf = StringBuffer()..writeln('Waktu,Jenis,Judul,Ringkasan,Payload');
    for (final r in appState.reports) {
      buf.writeln([r.time, r.kind, r.title, r.summary, r.payload].map(_csvCell).join(','));
    }
    return buf.toString();
  }

  String _asHtml() {
    final buf = StringBuffer()
      ..writeln('<!DOCTYPE html><html><head><meta charset="utf-8"><title>CyberHunt Reports</title>')
      ..writeln('<style>body{background:#070c16;color:#e6eef9;font-family:sans-serif;padding:24px}')
      ..writeln('.card{background:#101a2c;border:1px solid #22304a;border-radius:14px;padding:14px;margin-bottom:10px}')
      ..writeln('h2{color:#00ff88}small{color:#94a3b8}pre{white-space:pre-wrap;color:#38bdf8}</style></head><body>')
      ..writeln('<h2>CyberHunt Reports</h2><p>${appState.reports.length} entri</p>');
    for (final r in appState.reports) {
      buf
        ..writeln('<div class="card"><small>${_escape(r.time)} · ${_escape(r.kind)}</small>')
        ..writeln('<h3>${_escape(r.title)}</h3><p>${_escape(r.summary)}</p>')
        ..writeln('<pre>${_escape(r.payload)}</pre></div>');
    }
    buf.writeln('</body></html>');
    return buf.toString();
  }

  String _asNmapXml() {
    final buf = StringBuffer()
      ..writeln('<?xml version="1.0" encoding="UTF-8"?>')
      ..writeln('<nmaprun scanner="CyberHunt" args="mobile">');
    for (final r in appState.reports) {
      buf
        ..writeln('<host starttime="${_escape(r.time)}">')
        ..writeln('<hostscript><script id="cyberhunt-${_escape(r.kind)}" output="${_escape(r.summary)}">')
        ..writeln('<elem key="title">${_escape(r.title)}</elem>')
        ..writeln('<elem key="summary">${_escape(r.summary)}</elem>')
        ..writeln('<elem key="payload">${_escape(r.payload)}</elem>')
        ..writeln('</script></hostscript></host>');
    }
    buf.writeln('</nmaprun>');
    return buf.toString();
  }

  Future<void> _export(String kind) async {
    final specs = {
      'JSON': ('cyberhunt_reports.json', 'application/json', _asJson()),
      'CSV': ('cyberhunt_reports.csv', 'text/csv', _asCsv()),
      'HTML': ('cyberhunt_reports.html', 'text/html', _asHtml()),
      'Nmap XML': ('cyberhunt_reports.xml', 'application/xml', _asNmapXml()),
    };
    final spec = specs[kind]!;
    final result = await _saveText(spec.$1, spec.$2, spec.$3);
    if (mounted) _toast(context, result);
  }

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
        animation: appState,
        builder: (context, _) {
          final reports = appState.reports;
          final kinds = <String, int>{};
          for (final r in reports) {
            kinds[r.kind] = (kinds[r.kind] ?? 0) + 1;
          }
          return ListView(
            padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
            children: [
              NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                Row(children: [
                  const Expanded(child: SectionLabel('Riwayat laporan')),
                  IconButton(tooltip: 'Refresh', icon: const Icon(Icons.refresh, color: kCyan),
                      onPressed: () => setState(() => _refreshed = DateTime.now())),
                ]),
                Wrap(spacing: 8, runSpacing: 8, children: [
                  statusPill('${reports.length} laporan', kNeon),
                  for (final e in kinds.entries) statusPill('${e.key}: ${e.value}', kCyan),
                ]),
                const SizedBox(height: 12),
                Wrap(spacing: 8, runSpacing: 8, children: [
                  for (final k in ['JSON', 'CSV', 'HTML', 'Nmap XML'])
                    SizedBox(height: 46, child: OutlinedButton(
                      onPressed: reports.isEmpty ? null : () => _export(k),
                      style: OutlinedButton.styleFrom(foregroundColor: kCyan, side: const BorderSide(color: kCyan),
                          shape: RoundedRectangleBorder(borderRadius: BorderRadius.circular(12))),
                      child: Text(k),
                    )),
                ]),
                if (_refreshed != null)
                  Padding(padding: const EdgeInsets.only(top: 10),
                    child: Text('Refresh: ${_refreshed!.toLocal().toIso8601String().substring(11, 19)}',
                        style: const TextStyle(color: kMuted, fontSize: 11))),
              ])),
              const SizedBox(height: 14),
              if (reports.isEmpty)
                const NeonCard(child: Padding(padding: EdgeInsets.all(22),
                    child: Text('Belum ada laporan. Jalankan scan, fuzz, atau request.',
                        style: TextStyle(color: kMuted), textAlign: TextAlign.center)))
              else
                ...reports.map((r) => Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: NeonCard(padding: const EdgeInsets.all(12), child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                    Row(children: [
                      statusPill(r.kind.toUpperCase(), r.kind == 'Scan' ? kNeon : kCyan),
                      const SizedBox(width: 8),
                      Expanded(child: Text(r.time, style: const TextStyle(color: kMuted, fontSize: 11))),
                    ]),
                    const SizedBox(height: 7),
                    Text(r.title, style: const TextStyle(color: kText, fontWeight: FontWeight.w700, fontSize: 13),
                        overflow: TextOverflow.ellipsis),
                    const SizedBox(height: 3),
                    Text(r.summary, style: const TextStyle(color: kMuted, fontSize: 12)),
                  ])),
                )),
            ],
          );
        },
      );
}

// --------------------------------------------------------- Advanced settings

class AdvancedSettingsScreen extends StatefulWidget {
  const AdvancedSettingsScreen({super.key});

  @override
  State<AdvancedSettingsScreen> createState() => _AdvancedSettingsScreenState();
}

class _AdvancedSettingsScreenState extends State<AdvancedSettingsScreen> {
  static const _defaults = <String, dynamic>{
    'threads': 250,
    'timeout': 0.5,
    'banner': true,
    'deep': true,
    'udp': false,
    'waf': false,
    'fuzzTls': true,
  };

  late final TextEditingController _threads;
  late final TextEditingController _timeout;
  late bool _banner;
  late bool _deep;
  late bool _udp;
  late bool _waf;
  late bool _fuzzTls;

  @override
  void initState() {
    super.initState();
    _threads = TextEditingController(text: '${appState.settings['threads'] ?? 250}');
    _timeout = TextEditingController(text: '${appState.settings['timeout'] ?? 0.5}');
    _banner = appState.settings['banner'] != false;
    _deep = appState.settings['deep'] != false;
    _udp = appState.settings['udp'] == true;
    _waf = appState.settings['waf'] == true;
    _fuzzTls = appState.settings['fuzzTls'] != false;
  }

  @override
  void dispose() {
    _threads.dispose();
    _timeout.dispose();
    super.dispose();
  }

  Map<String, dynamic>? _values() {
    final threads = int.tryParse(_threads.text.trim());
    final timeout = double.tryParse(_timeout.text.trim());
    if (threads == null || threads < 10 || threads > 500) {
      _toast(context, 'Threads harus angka 10–500.');
      return null;
    }
    if (timeout == null || timeout < 0.1 || timeout > 10) {
      _toast(context, 'Timeout harus angka 0.1–10 detik.');
      return null;
    }
    return {
      'threads': threads,
      'timeout': timeout,
      'banner': _banner,
      'deep': _deep,
      'udp': _udp,
      'waf': _waf,
      'fuzzTls': _fuzzTls,
    };
  }

  void _load([Map<String, dynamic>? source]) {
    final s = source ?? appState.settings;
    setState(() {
      _threads.text = '${s['threads'] ?? 250}';
      _timeout.text = '${s['timeout'] ?? 0.5}';
      _banner = s['banner'] != false;
      _deep = s['deep'] != false;
      _udp = s['udp'] == true;
      _waf = s['waf'] == true;
      _fuzzTls = s['fuzzTls'] != false;
    });
  }

  Future<void> _save() async {
    final values = _values();
    if (values == null) return;
    appState.updateSettings(values);
    await appState.saveSettings();
    if (mounted) _toast(context, 'Pengaturan disimpan permanen.');
  }

  void _reset() {
    _load(_defaults);
    appState.updateSettings(Map<String, dynamic>.from(_defaults));
    _toast(context, 'Pengaturan dikembalikan ke default.');
  }

  void _apply() {
    final values = _values();
    if (values == null) return;
    appState.updateSettings(values);
    _toast(context, 'Diterapkan ke scanner: ${values['threads']} threads, ${values['timeout']}s timeout.');
  }

  @override
  Widget build(BuildContext context) => AnimatedBuilder(
        animation: appState,
        builder: (context, _) => ListView(
          padding: const EdgeInsets.fromLTRB(16, 16, 16, 100),
          children: [
            NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              const SectionLabel('Izin audit'),
              CheckboxListTile(
                value: appState.authorized,
                onChanged: (v) async => appState.setAuthorized(v ?? false),
                title: const Text('Saya memiliki izin untuk mengaudit target', style: TextStyle(color: kText, fontSize: 13)),
                subtitle: const Text('Wajib untuk scan, request, crawl, proxy, dan fuzz', style: TextStyle(color: kMuted, fontSize: 11)),
                controlAffinity: ListTileControlAffinity.leading,
                activeColor: kNeon,
                checkColor: Color(0xFF03150D),
                contentPadding: EdgeInsets.zero,
              ),
              const SizedBox(height: 8),
              const SectionLabel('Kinerja scanner'),
              Row(children: [
                Expanded(child: TextField(controller: _threads, keyboardType: TextInputType.number,
                    decoration: const InputDecoration(labelText: 'Threads (10–500)'))),
                const SizedBox(width: 12),
                Expanded(child: TextField(controller: _timeout, keyboardType: const TextInputType.numberWithOptions(decimal: true),
                    decoration: const InputDecoration(labelText: 'Timeout detik (0.1–10)'))),
              ]),
              const SizedBox(height: 12),
              CheckboxListTile(value: _banner, onChanged: (v) => setState(() => _banner = v ?? true),
                  title: const Text('Banner grabbing', style: TextStyle(color: kText, fontSize: 13)),
                  controlAffinity: ListTileControlAffinity.leading, activeColor: kNeon),
              CheckboxListTile(value: _deep, onChanged: (v) => setState(() => _deep = v ?? true),
                  title: const Text('Deep inspection', style: TextStyle(color: kText, fontSize: 13)),
                  controlAffinity: ListTileControlAffinity.leading, activeColor: kNeon),
              CheckboxListTile(value: _udp, onChanged: (v) => setState(() => _udp = v ?? false),
                  title: const Text('UDP scan', style: TextStyle(color: kText, fontSize: 13)),
                  controlAffinity: ListTileControlAffinity.leading, activeColor: kNeon),
              CheckboxListTile(value: _waf, onChanged: (v) => setState(() => _waf = v ?? false),
                  title: const Text('WAF-safe (lebih pelan)', style: TextStyle(color: kText, fontSize: 13)),
                  controlAffinity: ListTileControlAffinity.leading, activeColor: kNeon),
              CheckboxListTile(value: _fuzzTls, onChanged: (v) => setState(() => _fuzzTls = v ?? true),
                  title: const Text('Fuzzer validasi TLS', style: TextStyle(color: kText, fontSize: 13)),
                  controlAffinity: ListTileControlAffinity.leading, activeColor: kNeon),
            ])),
            const SizedBox(height: 14),
            Wrap(spacing: 10, runSpacing: 10, children: [
              SizedBox(width: 150, child: NeonButton('SIMPAN', icon: Icons.save, onPressed: _save)),
              SizedBox(width: 150, child: NeonButton('MUAT', icon: Icons.download, onPressed: () => _load(), primary: false)),
              SizedBox(width: 150, child: NeonButton('RESET', icon: Icons.restore, onPressed: _reset, primary: false)),
              SizedBox(width: 200, child: NeonButton('TERAPKAN KE SCANNER', icon: Icons.check, onPressed: _apply)),
            ]),
            const SizedBox(height: 14),
            NeonCard(child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              const SectionLabel('Nilai aktif'),
              _kv('Threads', '${appState.settings['threads']}'),
              _kv('Timeout', '${appState.settings['timeout']} s'),
              _kv('Banner', '${appState.settings['banner']}'),
              _kv('Deep', '${appState.settings['deep']}'),
              _kv('UDP', '${appState.settings['udp']}'),
              _kv('WAF-safe', '${appState.settings['waf']}'),
              _kv('Fuzzer TLS', '${appState.settings['fuzzTls']}'),
              _kv('Izin audit', appState.authorized ? 'AKTIF' : 'BELUM'),
              const SizedBox(height: 8),
              const Text('Izin dan pengaturan disimpan permanen di perangkat.',
                  style: TextStyle(color: kMuted, fontSize: 11)),
            ])),
          ],
        ),
      );
}
