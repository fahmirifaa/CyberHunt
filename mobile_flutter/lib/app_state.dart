import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:shared_preferences/shared_preferences.dart';

import 'port_data.dart';

class Finding {
  final String level;
  final String title;
  final String detail;
  const Finding(this.level, this.title, this.detail);
}

class ScanResult {
  final String host;
  final int port;
  final String proto;
  final String service;
  final String state;
  final String detail;
  final String risk;
  final List<Finding> findings;
  final List<String> cves;

  const ScanResult(
    this.host,
    this.port,
    this.proto,
    this.service,
    this.state,
    this.detail, {
    this.risk = 'Info',
    this.findings = const [],
    this.cves = const [],
  });
}

typedef ScanOutcome = ScanResult;

class ProxyFlow {
  final String time;
  final String method;
  final String url;
  String status;
  String error;
  ProxyFlow(this.time, this.method, this.url, {this.status = '-', this.error = ''});
}

class ReportEntry {
  final String time;
  final String kind;
  final String title;
  final String summary;
  final String payload;
  const ReportEntry(this.time, this.kind, this.title, this.summary, this.payload);
}

class RiskSummary {
  final int score;
  final String grade;
  final String label;
  final int high;
  final int medium;
  final int low;
  final int critical;
  final int warning;
  final int cves;
  const RiskSummary(this.score, this.grade, this.label, this.high, this.medium,
      this.low, this.critical, this.warning, this.cves);
}

bool isPublicAddress(String host) {
  final v = host.trim().toLowerCase();
  if (v == 'localhost' || v.endsWith('.local') || v.endsWith('.internal')) return false;
  final parts = v.split('.');
  if (parts.length == 4) {
    final n = parts.map(int.tryParse).toList();
    if (n.every((e) => e != null)) {
      final a = n[0]!, b = n[1]!;
      if (a == 10 || a == 127 || (a == 192 && b == 168) || (a == 172 && b >= 16 && b <= 31) ||
          (a == 169 && b == 254) || (a == 100 && b >= 64 && b <= 127) || a == 0) return false;
      return true;
    }
  }
  return !v.contains(':');
}

PortInfo? portInfo(int port, String proto) => kPortDb[proto.toLowerCase()]?[port];

RiskSummary computeRisk(List<ScanResult> results, {bool publicTarget = false}) {
  final weights = {'Tinggi': 18, 'Sedang': 8, 'Rendah': 3};
  var score = 0.0;
  var high = 0, medium = 0, low = 0, critical = 0, warning = 0, cves = 0;
  for (final r in results) {
    final info = portInfo(r.port, r.proto);
    final risk = info?.risk ?? r.risk;
    score += weights[risk] ?? 0;
    if (risk == 'Tinggi') high++;
    if (risk == 'Sedang') medium++;
    if (risk == 'Rendah') low++;
    cves += r.cves.length;
    for (final f in r.findings) {
      if (f.level == 'critical') {
        score += 12;
        critical++;
      } else if (f.level == 'warning') {
        score += 5;
        warning++;
      }
    }
  }
  if (publicTarget) score *= 1.25;
  final s = score.clamp(0, 100).round();
  final grade = s >= 80 ? 'F' : s >= 60 ? 'E' : s >= 35 ? 'D' : s >= 15 ? 'C' : s >= 1 ? 'B' : 'A';
  final label = s >= 80 ? 'Kritis' : s >= 60 ? 'Tinggi' : s >= 35 ? 'Berisiko' : s >= 15 ? 'Cukup' : s >= 1 ? 'Baik' : 'Sangat Baik';
  return RiskSummary(s, grade, label, high, medium, low, critical, warning, cves);
}

List<Finding> findingsFor(ScanResult r) {
  final out = <Finding>[];
  final info = portInfo(r.port, r.proto);
  if (info != null) {
    for (final risk in info.risks.take(2)) {
      out.add(Finding(info.risk == 'Tinggi' ? 'critical' : 'warning', 'Risiko ${info.service}', risk));
    }
  }
  final d = r.detail.toLowerCase();
  if (d.contains('rate limit') || d.contains('429')) {
    out.add(const Finding('warning', 'Rate limit terdeteksi', 'Target membatasi permintaan berulang (HTTP 429/403).'));
  }
  if (r.port == 23 || r.port == 21 || r.port == 445) {
    out.add(const Finding('critical', 'Layanan berisiko tinggi', 'Protokol plaintext/lama terekspos. Batasi akses atau ganti alternatif aman.'));
  }
  for (final c in r.cves) {
    out.add(Finding('critical', c, info?.cves.firstWhere((x) => x.startsWith(c), orElse: () => 'Rujukan CVE untuk ${info.service}') ?? 'CVE pada layanan ini.'));
  }
  return out;
}

String normalizeUrl(String value, {String headersText = ''}) {
  var v = value.trim();
  if (v.isEmpty) return v;
  if (v.startsWith('//')) return 'http:$v';
  final parsed = Uri.tryParse(v);
  if (parsed != null && (parsed.scheme == 'http' || parsed.scheme == 'https') && parsed.host.isNotEmpty) return v;
  if (v.startsWith('/')) {
    var host = '127.0.0.1';
    for (final line in headersText.split(RegExp(r'\r?\n'))) {
      final i = line.indexOf(':');
      if (i > 0 && line.substring(0, i).trim().toLowerCase() == 'host') {
        host = line.substring(i + 1).trim();
        break;
      }
    }
    final scheme = host.contains(':443') ? 'https' : 'http';
    return '$scheme://$host$v';
  }
  if (v.contains('://')) {
    final split = v.split('://');
    final scheme = split.first.toLowerCase() == 'https' ? 'https' : 'http';
    return '$scheme://${split.sublist(1).join('://')}';
  }
  return 'http://${v.replaceFirst(RegExp(r'^/+'), '')}';
}

Map<String, String> parseHeaders(String text) {
  final out = <String, String>{};
  for (final line in text.split(RegExp(r'\r?\n'))) {
    if (line.trim().isEmpty || line.trim().startsWith('#')) continue;
    final i = line.indexOf(':');
    if (i <= 0) continue;
    out[line.substring(0, i).trim()] = line.substring(i + 1).trim();
  }
  return out;
}

Map<String, dynamic>? parseRawRequest(String text) {
  final lines = text.replaceAll('\r\n', '\n').split('\n');
  if (lines.isEmpty) return null;
  final first = lines.first.trim().split(RegExp(r'\s+'));
  if (first.length < 2) return null;
  final method = first[0].toUpperCase();
  if (!['GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'HEAD', 'OPTIONS'].contains(method)) return null;
  final target = first[1];
  if (!(target.startsWith('/') || target.contains('://') || target.contains(':'))) return null;
  int i = 1;
  final headers = <String>[];
  while (i < lines.length && lines[i].trim().isNotEmpty) {
    headers.add(lines[i]);
    i++;
  }
  final body = i + 1 <= lines.length ? lines.sublist(i + 1).join('\n') : '';
  return {'method': method, 'target': target, 'headers': headers.join('\n'), 'body': body};
}

class AppState extends ChangeNotifier {
  List<ScanResult> results = [];
  String target = '-';
  DateTime? scanTime;
  Duration scanDuration = Duration.zero;
  bool publicTarget = false;
  bool scanStopped = false;

  final Map<String, dynamic> settings = {
    'threads': 250,
    'timeout': 0.5,
    'banner': true,
    'deep': true,
    'udp': false,
    'waf': false,
    'fuzzTls': true,
  };

  final List<ReportEntry> reports = [];
  final List<ProxyFlow> proxyFlows = [];
  String? repeaterRequest;
  String? repeaterResponse;
  String? lastFuzzTarget;
  bool authorized = false;
  bool initialized = false;

  Future<void> init() async {
    if (initialized) return;
    final prefs = await SharedPreferences.getInstance();
    authorized = prefs.getBool('authorized') ?? false;
    final saved = prefs.getString('settings');
    if (saved != null) {
      try {
        final map = Map<String, dynamic>.from(jsonDecode(saved) as Map);
        settings.addAll(map);
      } catch (_) {}
    }
    initialized = true;
    notifyListeners();
  }

  Future<void> setAuthorized(bool value) async {
    authorized = value;
    final prefs = await SharedPreferences.getInstance();
    await prefs.setBool('authorized', value);
    notifyListeners();
  }

  Future<void> saveSettings() async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString('settings', jsonEncode(settings));
    notifyListeners();
  }

  void setScanResults(String target, List<ScanResult> results, Duration duration, {bool stopped = false}) {
    this.target = target;
    this.results = List.unmodifiable(results);
    scanTime = DateTime.now();
    scanDuration = duration;
    scanStopped = stopped;
    publicTarget = isPublicAddress(target.split(RegExp(r'[,\s;]+')).firstWhere((e) => e.isNotEmpty, orElse: () => '127.0.0.1'));
    addReport(
      kind: 'Scan',
      title: target,
      summary: '${results.length} port terbuka · ${computeRisk(results, publicTarget: publicTarget).grade}',
      payload: jsonEncode(results.map((r) => {
            'host': r.host,
            'port': r.port,
            'proto': r.proto,
            'service': r.service,
            'state': r.state,
            'detail': r.detail,
            'risk': r.risk,
            'cves': r.cves,
            'findings': r.findings.map((f) => {'level': f.level, 'title': f.title, 'detail': f.detail}).toList(),
          }).toList()),
    );
    notifyListeners();
  }

  void addReport({required String kind, required String title, required String summary, required String payload}) {
    reports.insert(0, ReportEntry(DateTime.now().toIso8601String().substring(0, 19), kind, title, summary, payload));
    if (reports.length > 100) reports.removeLast();
  }

  void updateSettings(Map<String, dynamic> values) {
    settings.addAll(values);
    notifyListeners();
  }

  void setRepeaterRequest(String value) {
    repeaterRequest = value;
    notifyListeners();
  }

  void setRepeaterResponse(String value) {
    repeaterResponse = value;
    addReport(kind: 'Repeater', title: value.split('\n').first, summary: 'Response HTTP tercatat', payload: value);
    notifyListeners();
  }

  void addProxyFlow(ProxyFlow flow) {
    proxyFlows.add(flow);
    if (proxyFlows.length > 5000) proxyFlows.removeAt(0);
    notifyListeners();
  }

  void clearProxyFlows() {
    proxyFlows.clear();
    notifyListeners();
  }

  void setFuzzTarget(String value) {
    lastFuzzTarget = value;
    notifyListeners();
  }
}

final appState = AppState();
