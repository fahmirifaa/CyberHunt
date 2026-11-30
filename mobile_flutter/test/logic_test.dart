import 'package:flutter_test/flutter_test.dart';
import 'package:portguard_mobile/app_state.dart';
import 'package:portguard_mobile/port_data.dart';

void main() {
  test('port database terisi', () {
    expect(kPortDb['tcp']!.length, 96);
    expect(kPortDb['udp']!.length, 20);
    expect(portInfo(22, 'TCP')!.service, 'SSH');
    expect(portInfo(53, 'UDP')!.service, 'DNS');
  });

  test('normalize URL menerima format fuzzer', () {
    expect(normalizeUrl('scanme.nmap.org'), 'http://scanme.nmap.org');
    expect(normalizeUrl('127.0.0.1:8080/x'), 'http://127.0.0.1:8080/x');
    expect(normalizeUrl('//host/a'), 'http://host/a');
    expect(normalizeUrl('/a', headersText: 'Host: example.com:443'), 'https://example.com:443/a');
    expect(normalizeUrl('ftp://host'), 'http://host');
    expect(normalizeUrl('https://host/a'), 'https://host/a');
  });

  test('parse raw request', () {
    final r = parseRawRequest('POST /login HTTP/1.1\nHost: 10.0.0.1\nContent-Type: text/plain\n\na=b');
    expect(r!['method'], 'POST');
    expect(r['target'], '/login');
    expect(parseHeaders(r['headers'])['Host'], '10.0.0.1');
    expect(r['body'], 'a=b');
  });

  test('skor risiko dan public target', () {
    expect(isPublicAddress('127.0.0.1'), isFalse);
    expect(isPublicAddress('192.168.1.1'), isFalse);
    expect(isPublicAddress('1.1.1.1'), isTrue);
    final results = [
      const ScanResult('x', 23, 'TCP', 'Telnet', 'open', 'open'),
      const ScanResult('x', 80, 'TCP', 'HTTP', 'open', 'open'),
    ];
    final risk = computeRisk(results);
    expect(risk.score, greaterThan(0));
    expect(risk.high, 1);
    expect(risk.grade, isNotEmpty);
    expect(findingsFor(results.first), isNotEmpty);
  });
}
