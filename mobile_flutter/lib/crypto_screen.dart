import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart' as crypto;
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:pointycastle/asn1.dart';
import 'package:pointycastle/export.dart' hide State, Padding;

import 'ui.dart';

class _Tlv {
  const _Tlv(this.tag, this.value, this.end);
  final int tag;
  final Uint8List value;
  final int end;
}

ASN1BitString _bitString(
  List<int> values, {
  int tag = ASN1Tags.BIT_STRING,
  int unusedBits = 0,
}) =>
    ASN1BitString(stringValues: values, tag: tag)..unusedbits = unusedBits;

class CryptoLabScreen extends StatelessWidget {
  const CryptoLabScreen({super.key});

  @override
  Widget build(BuildContext context) => const _CryptoLabView();
}

class _CryptoLabView extends StatefulWidget {
  const _CryptoLabView();

  @override
  State<_CryptoLabView> createState() => _CryptoLabScreenState();
}

class _CryptoLabScreenState extends State<_CryptoLabView> {
  static const List<String> _algos = <String>[
    'MD5',
    'SHA1',
    'SHA256',
    'SHA512',
    'BLAKE2b',
    'SHA3-256',
  ];

  final TextEditingController _hashInputCtrl = TextEditingController();
  final TextEditingController _hmacKeyCtrl = TextEditingController();
  final TextEditingController _fernetKeyCtrl = TextEditingController();
  final TextEditingController _fernetPlainCtrl = TextEditingController();
  final TextEditingController _fernetTokenCtrl = TextEditingController();
  final TextEditingController _keyPrivateCtrl = TextEditingController();
  final TextEditingController _keyPublicCtrl = TextEditingController();
  final TextEditingController _keyMsgCtrl = TextEditingController();
  final TextEditingController _keySigCtrl = TextEditingController();
  final TextEditingController _caCnCtrl = TextEditingController(text: 'CyberHunt Local CA');
  final TextEditingController _leafCnCtrl = TextEditingController(text: 'localhost');
  final TextEditingController _sanCtrl = TextEditingController(text: 'localhost, 127.0.0.1, ::1');
  final TextEditingController _caCertCtrl = TextEditingController();
  final TextEditingController _caKeyCtrl = TextEditingController();
  final TextEditingController _leafCertCtrl = TextEditingController();
  final TextEditingController _leafKeyCtrl = TextEditingController();
  final TextEditingController _certInspectCtrl = TextEditingController();
  final TextEditingController _jwtTokenCtrl = TextEditingController();
  final TextEditingController _jwtSecretCtrl = TextEditingController();

  String _algo = 'SHA256';
  String _hashResult = '';
  String _fernetResult = '';
  String _sigResult = '';
  String _verifyResult = '';
  String _certInfo = '';
  String _jwtHeader = '';
  String _jwtPayload = '';
  String _jwtVerifyResult = '';
  String _keyType = 'RSA';
  String _statusText = '';
  Color _statusColor = kMuted;

  AsymmetricKeyPair<RSAPublicKey, RSAPrivateKey>? _rsaPair;
  AsymmetricKeyPair<ECPublicKey, ECPrivateKey>? _ecPair;
  AsymmetricKeyPair<RSAPublicKey, RSAPrivateKey>? _caPair;

  @override
  void dispose() {
    for (final c in <TextEditingController>[
      _hashInputCtrl,
      _hmacKeyCtrl,
      _fernetKeyCtrl,
      _fernetPlainCtrl,
      _fernetTokenCtrl,
      _keyPrivateCtrl,
      _keyPublicCtrl,
      _keyMsgCtrl,
      _keySigCtrl,
      _caCnCtrl,
      _leafCnCtrl,
      _sanCtrl,
      _caCertCtrl,
      _caKeyCtrl,
      _leafCertCtrl,
      _leafKeyCtrl,
      _certInspectCtrl,
      _jwtTokenCtrl,
      _jwtSecretCtrl,
    ]) {
      c.dispose();
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => DefaultTabController(
        length: 5,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: <Widget>[
            Container(
              color: kBg,
              child: TabBar(
                isScrollable: true,
                tabAlignment: TabAlignment.start,
                labelColor: kNeon,
                unselectedLabelColor: kMuted,
                indicatorColor: kNeon,
                labelStyle: const TextStyle(fontSize: 12, fontWeight: FontWeight.w700),
                unselectedLabelStyle: const TextStyle(fontSize: 12),
                tabs: const <Tab>[
                  Tab(text: 'Hash & HMAC'),
                  Tab(text: 'Fernet'),
                  Tab(text: 'RSA / EC'),
                  Tab(text: 'CA & Certificate'),
                  Tab(text: 'JWT'),
                ],
              ),
            ),
            const SizedBox(height: 8),
            Expanded(
              child: TabBarView(
                children: <Widget>[
                  _hashTab(),
                  _fernetTab(),
                  _keyTab(),
                  _certTab(),
                  _jwtTab(),
                ],
              ),
            ),
          ],
        ),
      );

  Widget _hashTab() => _scroll(<Widget>[
        _card(<Widget>[
          const SectionLabel('Input teks'),
          _input(_hashInputCtrl, hint: 'Teks yang ingin di-hash', maxLines: 4),
          const SizedBox(height: 10),
          const SectionLabel('Algoritma'),
          DropdownButtonFormField<String>(
            initialValue: _algo,
            items: _algos
                .map((String a) => DropdownMenuItem<String>(value: a, child: Text(a)))
                .toList(),
            onChanged: (String? v) => setState(() => _algo = v ?? 'SHA256'),
            decoration: _decoration('Pilih algoritma'),
          ),
        ]),
        _card(<Widget>[
          const SectionLabel('Kunci HMAC'),
          _input(_hmacKeyCtrl, hint: 'Kunci HMAC', maxLines: 2),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              NeonButton('HASH', icon: Icons.fingerprint, onPressed: () => _safe(_hashText)),
              NeonButton('HMAC', icon: Icons.key, onPressed: () => _safe(_hmacText), primary: false),
              NeonButton('HASH FILE', icon: Icons.upload_file, onPressed: () => _safe(_hashFile), primary: false),
              NeonButton('SALIN', icon: Icons.copy, onPressed: () => _safe(() async => _copy(_hashResult)), primary: false),
            ],
          ),
        ]),
        _statusRow(),
        _output(_hashResult, title: 'HASIL HASH / HMAC'),
      ]);

  Widget _fernetTab() => _scroll(<Widget>[
        _card(<Widget>[
          const SectionLabel('Key Fernet (32 bytes, base64url)'),
          _input(_fernetKeyCtrl, hint: 'Klik BUAT KEY atau tempel key', maxLines: 2),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              NeonButton('BUAT KEY', icon: Icons.vpn_key, onPressed: () => _safe(() async => _fernetNewKey())),
            ],
          ),
        ]),
        _card(<Widget>[
          const SectionLabel('Plaintext'),
          _input(_fernetPlainCtrl, hint: 'Teks untuk dienkripsi', maxLines: 4),
          const SizedBox(height: 10),
          const SectionLabel('Token / ciphertext'),
          _input(_fernetTokenCtrl, hint: 'Tempel token untuk didekripsi', maxLines: 3),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              NeonButton('ENKRIPSI', icon: Icons.lock, onPressed: () => _safe(_fernetEncrypt)),
              NeonButton('DEKRIPSI', icon: Icons.lock_open, onPressed: () => _safe(_fernetDecrypt), primary: false),
              NeonButton('SALIN', icon: Icons.copy, onPressed: () => _safe(() async => _copy(_fernetResult)), primary: false),
            ],
          ),
        ]),
        _statusRow(),
        _output(_fernetResult, title: 'HASIL FERNET'),
      ]);

  Widget _keyTab() => _scroll(<Widget>[
        _card(<Widget>[
          const SectionLabel('Buat pasangan kunci'),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              NeonButton('BUAT RSA-2048', icon: Icons.enhanced_encryption, onPressed: () => _safe(() async => _generateRsa())),
              NeonButton('BUAT EC P-256', icon: Icons.more_horiz, onPressed: () => _safe(() async => _generateEc()), primary: false),
            ],
          ),
        ]),
        _output(_keyPrivateCtrl.text, title: 'PRIVATE KEY (PKCS8 PEM)'),
        _output(_keyPublicCtrl.text, title: 'PUBLIC KEY (SPKI PEM)'),
        _card(<Widget>[
          const SectionLabel('Pesan'),
          _input(_keyMsgCtrl, hint: 'Pesan untuk ditandatangani', maxLines: 3),
          const SizedBox(height: 10),
          const SectionLabel('Signature (base64)'),
          _input(_keySigCtrl, hint: 'Tempel signature untuk diverifikasi', maxLines: 3),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              NeonButton('TANDA TANGANI', icon: Icons.edit, onPressed: () => _safe(() async => _signMessage())),
              NeonButton('VERIFIKASI', icon: Icons.verified, onPressed: () => _safe(() async => _verifySignature()), primary: false),
              NeonButton('SALIN SIG', icon: Icons.copy, onPressed: () => _safe(() async => _copy(_sigResult)), primary: false),
            ],
          ),
        ]),
        _statusRow(),
        _output(_sigResult, title: 'SIGNATURE'),
        _output(_verifyResult, title: 'VERIFIKASI'),
      ]);

  Widget _certTab() => _scroll(<Widget>[
        _card(<Widget>[
          const SectionLabel('Identitas'),
          _input(_caCnCtrl, hint: 'CA Common Name', maxLines: 1),
          const SizedBox(height: 8),
          _input(_leafCnCtrl, hint: 'Leaf Common Name', maxLines: 1),
          const SizedBox(height: 8),
          _input(_sanCtrl, hint: 'SAN: localhost, 127.0.0.1, ::1', maxLines: 2),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              NeonButton('BUAT CA', icon: Icons.admin_panel_settings, onPressed: () => _safe(() async => _makeCa())),
              NeonButton('BUAT LEAF', icon: Icons.verified, onPressed: () => _safe(() async => _makeLeaf()), primary: false),
              NeonButton('INSPEK', icon: Icons.search, onPressed: () => _safe(() async => _inspectCert()), primary: false),
              NeonButton('SALIN', icon: Icons.copy, onPressed: () => _safe(() async => _copy(_certInfo.isNotEmpty ? _certInfo : _leafCertCtrl.text)), primary: false),
            ],
          ),
        ]),
        _card(<Widget>[
          const SectionLabel('CA Certificate / Key'),
          _input(_caCertCtrl, hint: 'CA certificate PEM', maxLines: 5),
          const SizedBox(height: 8),
          _input(_caKeyCtrl, hint: 'CA private key PEM', maxLines: 5),
        ]),
        _card(<Widget>[
          const SectionLabel('Leaf Certificate / Key'),
          _input(_leafCertCtrl, hint: 'Leaf certificate PEM', maxLines: 5),
          const SizedBox(height: 8),
          _input(_leafKeyCtrl, hint: 'Leaf private key PEM', maxLines: 5),
        ]),
        _card(<Widget>[
          const SectionLabel('PEM untuk INSPEK (opsional)'),
          _input(_certInspectCtrl, hint: 'Tempel sertifikat PEM; kosongkan untuk pakai leaf/CA', maxLines: 3),
        ]),
        _statusRow(),
        _output(_certInfo, title: 'INFO SERTIFIKAT'),
      ]);

  Widget _jwtTab() => _scroll(<Widget>[
        _card(<Widget>[
          const SectionLabel('Token JWT'),
          _input(_jwtTokenCtrl, hint: 'header.payload.signature', maxLines: 5),
          const SizedBox(height: 10),
          const SectionLabel('Secret (HS256/384/512)'),
          _input(_jwtSecretCtrl, hint: 'Secret HMAC', maxLines: 2),
          const SizedBox(height: 12),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: <Widget>[
              NeonButton('DECODE', icon: Icons.code, onPressed: () => _safe(() async => _jwtDecode())),
              NeonButton('VERIFY', icon: Icons.verified_user, onPressed: () => _safe(() async => _jwtVerify()), primary: false),
              NeonButton('SALIN', icon: Icons.copy, onPressed: () => _safe(() async => _copy(_jwtPayload)), primary: false),
            ],
          ),
        ]),
        _statusRow(),
        _output(_jwtHeader, title: 'HEADER'),
        _output(_jwtPayload, title: 'PAYLOAD'),
        _output(_jwtVerifyResult, title: 'SIGNATURE'),
      ]);

  Widget _scroll(List<Widget> children) => ListView(
        padding: const EdgeInsets.all(12),
        children: <Widget>[
          ...children,
          const SizedBox(height: 24),
        ],
      );

  Widget _card(List<Widget> children) => NeonCard(
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: children,
        ),
      );

  InputDecoration _decoration(String hint) => InputDecoration(
        hintText: hint,
        hintStyle: const TextStyle(color: kMuted, fontSize: 12),
        filled: true,
        fillColor: kCard2,
        contentPadding: const EdgeInsets.all(12),
        border: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: kBorder),
        ),
        enabledBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: kBorder),
        ),
        focusedBorder: OutlineInputBorder(
          borderRadius: BorderRadius.circular(12),
          borderSide: const BorderSide(color: kNeon),
        ),
      );

  Widget _input(TextEditingController controller, {required String hint, int maxLines = 2}) =>
      TextField(
        controller: controller,
        maxLines: maxLines,
        style: const TextStyle(color: kText, fontSize: 12, fontFamily: 'monospace'),
        decoration: _decoration(hint),
      );

  Widget _output(String value, {required String title}) => Padding(
        padding: const EdgeInsets.only(bottom: 12),
        child: NeonCard(
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: <Widget>[
              Row(
                children: <Widget>[
                  SectionLabel(title),
                  const Spacer(),
                  IconButton(
                    tooltip: 'Salin',
                    icon: const Icon(Icons.copy, size: 18, color: kMuted),
                    onPressed: value.isEmpty ? null : () => _safe(() async => _copy(value)),
                  ),
                ],
              ),
              SelectableText(
                value.isEmpty ? '-' : value,
                style: const TextStyle(color: kNeon, fontSize: 12, fontFamily: 'monospace'),
              ),
            ],
          ),
        ),
      );

  Widget _statusRow() => Padding(
        padding: const EdgeInsets.only(bottom: 12),
        child: _statusText.isEmpty
            ? const SizedBox.shrink()
            : Row(
                children: <Widget>[
                  Expanded(child: statusPill(_statusText, _statusColor)),
                ],
              ),
      );

  void _setStatus(String text, Color color) {
    if (!mounted) return;
    setState(() {
      _statusText = text;
      _statusColor = color;
    });
  }

  Future<void> _safe(Future<void> Function() action) async {
    try {
      await action();
    } catch (e) {
      _setStatus('GAGAL: $e', kRed);
    }
  }

  Future<void> _copy(String text) async {
    if (text.isEmpty) {
      _setStatus('Tidak ada hasil untuk disalin', kAmber);
      return;
    }
    await Clipboard.setData(ClipboardData(text: text));
    _setStatus('Disalin ke clipboard', kNeon);
  }

  // ---- Hash & HMAC -------------------------------------------------------

  crypto.Hash _cryptoHash(String algo) {
    switch (algo) {
      case 'MD5':
        return crypto.md5;
      case 'SHA1':
        return crypto.sha1;
      case 'SHA256':
        return crypto.sha256;
      case 'SHA512':
        return crypto.sha512;
      default:
        throw ArgumentError('Algoritma $algo tidak tersedia di package:crypto');
    }
  }

  bool _usesPointycastleDigest(String algo) =>
      algo == 'BLAKE2b' || algo == 'SHA3-256';

  Digest _pcDigest(String algo) {
    switch (algo) {
      case 'MD5':
        return MD5Digest();
      case 'SHA1':
        return SHA1Digest();
      case 'SHA256':
        return SHA256Digest();
      case 'SHA512':
        return SHA512Digest();
      case 'BLAKE2b':
        return Blake2bDigest();
      case 'SHA3-256':
        return SHA3Digest(256);
      default:
        throw ArgumentError('Digest $algo tidak dikenal');
    }
  }

  String _hex(List<int> bytes) => bytes
      .map((int b) => b.toRadixString(16).padLeft(2, '0'))
      .join();

  String _hashBytes(String algo, Uint8List data) {
    if (_usesPointycastleDigest(algo)) {
      return _hex(_pcDigest(algo).process(data));
    }
    return _cryptoHash(algo).convert(data).toString();
  }

  Uint8List _hmacBytes(String algo, Uint8List key, Uint8List data) {
    if (_usesPointycastleDigest(algo)) {
      final Mac mac = HMac.withDigest(_pcDigest(algo));
      mac.init(KeyParameter(key));
      mac.update(data, 0, data.length);
      final Uint8List out = Uint8List(mac.macSize);
      mac.doFinal(out, 0);
      return out;
    }
    return Uint8List.fromList(crypto.Hmac(_cryptoHash(algo), key).convert(data).bytes);
  }

  Future<void> _hashText() async {
    final Uint8List data = Uint8List.fromList(utf8.encode(_hashInputCtrl.text));
    final String result = _hashBytes(_algo, data);
    setState(() => _hashResult = result);
    _setStatus('Hash $_algo selesai', kNeon);
  }

  Future<void> _hmacText() async {
    final Uint8List key = Uint8List.fromList(utf8.encode(_hmacKeyCtrl.text));
    final Uint8List data = Uint8List.fromList(utf8.encode(_hashInputCtrl.text));
    final String result = _hex(_hmacBytes(_algo, key, data));
    setState(() => _hashResult = result);
    _setStatus('HMAC-$_algo selesai', kNeon);
  }

  Stream<Uint8List> _fileChunks(File file) async* {
    const int chunkSize = 1024 * 1024;
    final RandomAccessFile raf = await file.open();
    try {
      while (true) {
        final Uint8List buf = Uint8List(chunkSize);
        final int read = await raf.readInto(buf);
        if (read == 0) break;
        yield Uint8List.sublistView(buf, 0, read);
      }
    } finally {
      await raf.close();
    }
  }

  Future<void> _hashFile() async {
    final PlatformFile? picked = await FilePicker.pickFile(dialogTitle: 'Pilih file untuk di-hash');
    if (picked == null) {
      _setStatus('Pemilihan file dibatalkan', kAmber);
      return;
    }
    final String? path = picked.path;
    if (path == null) {
      throw const FormatException('Path file tidak tersedia di platform ini');
    }
    _setStatus('Meng-hash ${picked.name}...', kCyan);
    final File file = File(path);
    final Stopwatch sw = Stopwatch()..start();
    final Digest digest = _pcDigest(_algo);
    await for (final Uint8List chunk in _fileChunks(file)) {
      digest.update(chunk, 0, chunk.length);
    }
    final Uint8List out = Uint8List(digest.digestSize);
    digest.doFinal(out, 0);
    final String result = _hex(out);
    setState(() => _hashResult = result);
    _setStatus('${picked.name} selesai (${sw.elapsedMilliseconds} ms)', kNeon);
  }

  // ---- Fernet -----------------------------------------------------------

  FortunaRandom _rng() {
    final FortunaRandom rng = FortunaRandom();
    final Random secure = Random.secure();
    final Uint8List seed = Uint8List(32);
    for (int i = 0; i < seed.length; i++) {
      seed[i] = secure.nextInt(256);
    }
    rng.seed(KeyParameter(seed));
    return rng;
  }

  Uint8List _fernetKey() {
    final String text = _fernetKeyCtrl.text.trim();
    if (text.isEmpty) {
      throw const FormatException('Isi key Fernet dulu (klik BUAT KEY)');
    }
    final Uint8List key = Uint8List.fromList(base64Url.decode(_padBase64Url(text)));
    if (key.length != 32) {
      throw FormatException('Key Fernet harus 32 bytes, dapat ${key.length}');
    }
    return key;
  }

  String _padBase64Url(String text) {
    final String clean = text.trim().replaceAll(RegExp(r'\s'), '');
    final int r = clean.length % 4;
    if (r == 0) return clean;
    if (r == 1) throw const FormatException('Base64url tidak valid');
    return clean + List<int>.filled(4 - r, 0x3d).map((int c) => String.fromCharCode(c)).join();
  }

  Uint8List _hmacSha256(Uint8List key, Uint8List data) {
    final Mac mac = HMac.withDigest(SHA256Digest());
    mac.init(KeyParameter(key));
    mac.update(data, 0, data.length);
    final Uint8List out = Uint8List(mac.macSize);
    mac.doFinal(out, 0);
    return out;
  }

  int _constDiff(Uint8List a, Uint8List b) {
    if (a.length != b.length) return -1;
    int diff = 0;
    for (int i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff;
  }

  Future<void> _fernetNewKey() async {
    final String key = base64Url.encode(_rng().nextBytes(32));
    setState(() {
      _fernetKeyCtrl.text = key;
      _fernetResult = 'KEY: $key';
    });
    _setStatus('Key Fernet dibuat', kNeon);
  }

  PaddedBlockCipher _aesCbc(bool encrypt, Uint8List key, Uint8List iv) {
    final PaddedBlockCipher cipher =
        PaddedBlockCipherImpl(PKCS7Padding(), CBCBlockCipher(AESEngine()));
    cipher.init(
      encrypt,
      PaddedBlockCipherParameters<ParametersWithIV<KeyParameter>, Null>(
        ParametersWithIV<KeyParameter>(KeyParameter(key), iv),
        null,
      ),
    );
    return cipher;
  }

  Future<void> _fernetEncrypt() async {
    final Uint8List key = _fernetKey();
    final Uint8List signKey = Uint8List.fromList(key.sublist(0, 16));
    final Uint8List encKey = Uint8List.fromList(key.sublist(16, 32));
    final Uint8List iv = _rng().nextBytes(16);
    final Uint8List plain = Uint8List.fromList(utf8.encode(_fernetPlainCtrl.text));
    final Uint8List ct = _aesCbc(true, encKey, iv).process(plain);

    final int ts = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
    final Uint8List prefix = Uint8List(1 + 8 + 16 + ct.length);
    prefix[0] = 0x80;
    for (int i = 0; i < 8; i++) {
      prefix[1 + i] = (ts >> (8 * (7 - i))) & 0xff;
    }
    prefix.setRange(9, 25, iv);
    prefix.setRange(25, 25 + ct.length, ct);
    final Uint8List mac = _hmacSha256(signKey, prefix);
    final Uint8List token = Uint8List(prefix.length + mac.length);
    token.setRange(0, prefix.length, prefix);
    token.setRange(prefix.length, token.length, mac);
    final String value = base64Url.encode(token);
    setState(() {
      _fernetTokenCtrl.text = value;
      _fernetResult = value;
    });
    _setStatus('Enkripsi Fernet selesai', kNeon);
  }

  Future<void> _fernetDecrypt() async {
    final Uint8List key = _fernetKey();
    final String text = _fernetTokenCtrl.text.trim();
    if (text.isEmpty) {
      throw const FormatException('Tempel token Fernet dulu');
    }
    final Uint8List token = Uint8List.fromList(base64Url.decode(_padBase64Url(text)));
    if (token.length < 73) {
      throw const FormatException('Token Fernet terlalu pendek');
    }
    if (token[0] != 0x80) {
      throw const FormatException('Versi token Fernet tidak dikenal');
    }
    final Uint8List signKey = Uint8List.fromList(key.sublist(0, 16));
    final Uint8List encKey = Uint8List.fromList(key.sublist(16, 32));
    final Uint8List prefix = Uint8List.fromList(token.sublist(0, token.length - 32));
    final Uint8List expected = _hmacSha256(signKey, prefix);
    final Uint8List actual = Uint8List.fromList(token.sublist(token.length - 32));
    if (_constDiff(expected, actual) != 0) {
      throw const FormatException('HMAC tidak cocok (token diubah atau key salah)');
    }
    final Uint8List iv = Uint8List.fromList(token.sublist(9, 25));
    final Uint8List ct = Uint8List.fromList(token.sublist(25, token.length - 32));
    final Uint8List plain = _aesCbc(false, encKey, iv).process(ct);
    final String value = utf8.decode(plain);
    setState(() => _fernetResult = value);
    _setStatus('Dekripsi Fernet selesai', kNeon);
  }

  // ---- RSA / EC ---------------------------------------------------------

  AsymmetricKeyPair<RSAPublicKey, RSAPrivateKey> _generateRsaPair() {
    final RSAKeyGenerator gen = RSAKeyGenerator();
    gen.init(ParametersWithRandom<RSAKeyGeneratorParameters>(
      RSAKeyGeneratorParameters(BigInt.from(65537), 2048, 64),
      _rng(),
    ));
    return gen.generateKeyPair();
  }

  AsymmetricKeyPair<ECPublicKey, ECPrivateKey> _generateEcPair() {
    final ECKeyGenerator gen = ECKeyGenerator();
    gen.init(ParametersWithRandom<ECKeyGeneratorParameters>(
      ECKeyGeneratorParameters(ECCurve_prime256v1()),
      _rng(),
    ));
    return gen.generateKeyPair();
  }

  Uint8List _uintBytes(BigInt value, [int? length]) {
    final int len = length ?? max(1, (value.bitLength + 7) >> 3);
    final Uint8List out = Uint8List(len);
    BigInt v = value;
    for (int i = len - 1; i >= 0; i--) {
      out[i] = (v & BigInt.from(0xff)).toInt();
      v >>= 8;
    }
    return out;
  }

  Uint8List _rsaPublicDer(RSAPublicKey key) => ASN1Sequence(
        elements: <ASN1Object>[
          ASN1Integer(key.modulus),
          ASN1Integer(key.publicExponent),
        ],
      ).encode();

  Uint8List _rsaPrivateDer(RSAPrivateKey key) {
    final BigInt n = key.modulus!;
    final BigInt e = key.publicExponent!;
    final BigInt d = key.privateExponent!;
    final BigInt p = key.p!;
    final BigInt q = key.q!;
    final ASN1Sequence pkcs1 = ASN1Sequence(
      elements: <ASN1Object>[
        ASN1Integer(BigInt.zero),
        ASN1Integer(n),
        ASN1Integer(e),
        ASN1Integer(d),
        ASN1Integer(p),
        ASN1Integer(q),
        ASN1Integer(d % (p - BigInt.one)),
        ASN1Integer(d % (q - BigInt.one)),
        ASN1Integer(q.modInverse(p)),
      ],
    );
    return ASN1PrivateKeyInfo.fromPkcs1Rsa(pkcs1).encode();
  }

  ASN1Sequence _ecPrivateDer(ECPrivateKey key) {
    final ECPoint q = (key.parameters!.G * key.d!)!;
    return ASN1Sequence(
      elements: <ASN1Object>[
        ASN1Integer(BigInt.one),
        ASN1OctetString(octets: _uintBytes(key.d!, 32)),
        ASN1ObjectIdentifier(<int>[1, 2, 840, 10045, 3, 1, 7], tag: 0xa0),
        _bitString(q.getEncoded(false), tag: 0x81),
      ],
    );
  }

  ASN1Sequence _ecPublicDer(ECPublicKey key) => ASN1Sequence(
        elements: <ASN1Object>[
          ASN1Sequence(
            elements: <ASN1Object>[
              ASN1ObjectIdentifier.fromIdentifierString('1.2.840.10045.2.1'),
              ASN1ObjectIdentifier.fromIdentifierString('1.2.840.10045.3.1.7'),
            ],
          ),
          _bitString(key.Q!.getEncoded(false)),
        ],
      );

  ASN1Sequence _rsaSpki(RSAPublicKey key) => ASN1Sequence(
        elements: <ASN1Object>[
          ASN1Sequence(
            elements: <ASN1Object>[
              ASN1ObjectIdentifier.fromIdentifierString('1.2.840.113549.1.1.1'),
              ASN1Null(),
            ],
          ),
          _bitString(_rsaPublicDer(key)),
        ],
      );

  String _pem(String label, Uint8List der) {
    final String b64 = base64.encode(der);
    final StringBuffer buf = StringBuffer();
    buf.writeln('-----BEGIN $label-----');
    for (int i = 0; i < b64.length; i += 64) {
      buf.writeln(b64.substring(i, min(i + 64, b64.length)));
    }
    buf.writeln('-----END $label-----');
    return buf.toString();
  }

  Uint8List _pemBytes(String pem) => ASN1Utils.getBytesFromPEMString(pem);

  BigInt _bigIntFromBytes(List<int> bytes) {
    if (bytes.isEmpty) return BigInt.zero;
    BigInt result = BigInt.zero;
    for (final int b in bytes) {
      result = (result << 8) | BigInt.from(b);
    }
    if ((bytes.first & 0x80) != 0) {
      result -= BigInt.one << (bytes.length * 8);
    }
    return result;
  }

  BigInt _unsignedBigInt(List<int> bytes) {
    BigInt result = BigInt.zero;
    for (final int b in bytes) {
      result = (result << 8) | BigInt.from(b);
    }
    return result;
  }

  RSAPrivateKey _parseRsaPrivatePem(String pem) {
    final ASN1Sequence top = ASN1Sequence.fromBytes(_pemBytes(pem));
    final ASN1OctetString octets = top.elements![2] as ASN1OctetString;
    final ASN1Sequence pkcs1 = ASN1Sequence.fromBytes(octets.octets!);
    BigInt at(int i) => (pkcs1.elements![i] as ASN1Integer).integer!;
    return RSAPrivateKey(at(1), at(3), at(4), at(5));
  }

  RSAPublicKey _parseRsaPublicPem(String pem) {
    final ASN1Sequence top = ASN1Sequence.fromBytes(_pemBytes(pem));
    final ASN1BitString bits = top.elements![1] as ASN1BitString;
    final ASN1Sequence pkcs1 = ASN1Sequence.fromBytes(Uint8List.fromList(bits.stringValues!));
    return RSAPublicKey(
      (pkcs1.elements![0] as ASN1Integer).integer!,
      (pkcs1.elements![1] as ASN1Integer).integer!,
    );
  }

  ECPrivateKey _parseEcPrivatePem(String pem) {
    final ASN1Sequence top = ASN1Sequence.fromBytes(_pemBytes(pem));
    final ASN1OctetString octets = top.elements![2] as ASN1OctetString;
    final ASN1Sequence inner = ASN1Sequence.fromBytes(octets.octets!);
    final ASN1OctetString d = inner.elements![1] as ASN1OctetString;
    return ECPrivateKey(_unsignedBigInt(d.octets!), ECCurve_prime256v1());
  }

  ECPublicKey _parseEcPublicPem(String pem) {
    final ASN1Sequence top = ASN1Sequence.fromBytes(_pemBytes(pem));
    final ASN1BitString bits = top.elements![1] as ASN1BitString;
    final ECCurve_prime256v1 domain = ECCurve_prime256v1();
    return ECPublicKey(domain.curve.decodePoint(bits.stringValues!), domain);
  }

  Future<void> _generateRsa() async {
    final AsymmetricKeyPair<RSAPublicKey, RSAPrivateKey> pair = _generateRsaPair();
    _rsaPair = pair;
    _keyType = 'RSA';
    setState(() {
      _keyPrivateCtrl.text = _pem('PRIVATE KEY', _rsaPrivateDer(pair.privateKey));
      _keyPublicCtrl.text = _pem('PUBLIC KEY', _rsaPublicDer(pair.publicKey));
      _sigResult = '';
      _verifyResult = '';
    });
    _setStatus('RSA-2048 dibuat', kNeon);
  }

  Future<void> _generateEc() async {
    final AsymmetricKeyPair<ECPublicKey, ECPrivateKey> pair = _generateEcPair();
    _ecPair = pair;
    _keyType = 'EC';
    setState(() {
      _keyPrivateCtrl.text = _pem('PRIVATE KEY', _ecPrivateDer(pair.privateKey).encode());
      _keyPublicCtrl.text = _pem('PUBLIC KEY', _ecPublicDer(pair.publicKey).encode());
      _sigResult = '';
      _verifyResult = '';
    });
    _setStatus('EC P-256 dibuat', kNeon);
  }

  Uint8List _ecSignatureDer(ECSignature sig) => ASN1Sequence(
        elements: <ASN1Object>[ASN1Integer(sig.r), ASN1Integer(sig.s)],
      ).encode();

  ECSignature _ecSignatureFromDer(Uint8List bytes) {
    final ASN1Sequence seq = ASN1Sequence.fromBytes(bytes);
    return ECSignature(
      (seq.elements![0] as ASN1Integer).integer!,
      (seq.elements![1] as ASN1Integer).integer!,
    );
  }

  Future<void> _signMessage() async {
    final Uint8List msg = Uint8List.fromList(utf8.encode(_keyMsgCtrl.text));
    final String result;
    if (_keyType == 'RSA') {
      final RSAPrivateKey priv = _rsaPair?.privateKey ?? _parseRsaPrivatePem(_keyPrivateCtrl.text);
      final PSSSigner signer = PSSSigner(RSAEngine(), SHA256Digest(), SHA256Digest());
      signer.init(
        true,
        ParametersWithSaltConfiguration<PrivateKeyParameter<PrivateKey>>(
          PrivateKeyParameter<PrivateKey>(priv),
          _rng(),
          ((priv.modulus!.bitLength - 1) ~/ 8) - 32 - 2,
        ),
      );
      result = base64.encode(signer.generateSignature(msg).bytes);
    } else {
      final ECPrivateKey priv = _ecPair?.privateKey ?? _parseEcPrivatePem(_keyPrivateCtrl.text);
      final ECDSASigner signer = ECDSASigner(SHA256Digest());
      signer.init(
        true,
        ParametersWithRandom<PrivateKeyParameter<PrivateKey>>(
          PrivateKeyParameter<PrivateKey>(priv),
          _rng(),
        ),
      );
      result = base64.encode(_ecSignatureDer(signer.generateSignature(msg) as ECSignature));
    }
    setState(() => _sigResult = result);
    _setStatus('Tanda tangan dibuat ($_keyType)', kNeon);
  }

  Future<void> _verifySignature() async {
    final Uint8List msg = Uint8List.fromList(utf8.encode(_keyMsgCtrl.text));
    final Uint8List sigBytes = base64.decode(_keySigCtrl.text.trim());
    bool valid;
    if (_keyType == 'RSA') {
      final RSAPublicKey pub = _rsaPair?.publicKey ?? _parseRsaPublicPem(_keyPublicCtrl.text);
      final PSSSigner verifier = PSSSigner(RSAEngine(), SHA256Digest(), SHA256Digest());
      final int saltLen = ((pub.modulus!.bitLength - 1) ~/ 8) - 32 - 2;
      verifier.init(
        false,
        ParametersWithSalt<PublicKeyParameter<PublicKey>>(
          PublicKeyParameter<PublicKey>(pub),
          Uint8List(saltLen),
        ),
      );
      valid = verifier.verifySignature(msg, PSSSignature(sigBytes));
    } else {
      final ECPublicKey pub = _ecPair?.publicKey ?? _parseEcPublicPem(_keyPublicCtrl.text);
      final ECDSASigner verifier = ECDSASigner(SHA256Digest());
      verifier.init(false, PublicKeyParameter<PublicKey>(pub));
      valid = verifier.verifySignature(msg, _ecSignatureFromDer(sigBytes));
    }
    setState(() => _verifyResult = valid ? 'VALID ✓' : 'INVALID');
    _setStatus(valid ? 'Signature valid' : 'Signature invalid', valid ? kNeon : kRed);
  }

  // ---- CA & Certificate -------------------------------------------------

  ASN1Name _name(String commonName) => ASN1Name(<ASN1RDN>[
        ASN1RDN(
          ASN1Set(
            elements: <ASN1Object>[
              ASN1AttributeTypeAndValue(
                ASN1ObjectIdentifier.fromIdentifierString('2.5.4.3'),
                ASN1UTF8String(utf8StringValue: commonName),
              ),
            ],
          ),
        ),
      ]);

  ASN1Sequence _sigAlg() => ASN1Sequence(
        elements: <ASN1Object>[
          ASN1ObjectIdentifier.fromIdentifierString('1.2.840.113549.1.1.11'),
          ASN1Null(),
        ],
      );

  ASN1Sequence _extension(String oid, bool critical, Uint8List value) => ASN1Sequence(
        elements: <ASN1Object>[
          ASN1ObjectIdentifier.fromIdentifierString(oid),
          if (critical) ASN1Boolean(true),
          ASN1OctetString(octets: value),
        ],
      );

  Uint8List? _ipBytes(String text) {
    final List<String> v4 = text.split('.');
    if (v4.length == 4 && v4.every((String p) => int.tryParse(p) != null)) {
      final Uint8List out = Uint8List(4);
      for (int i = 0; i < 4; i++) {
        final int v = int.parse(v4[i]);
        if (v < 0 || v > 255) return null;
        out[i] = v;
      }
      return out;
    }
    if (!text.contains(':') || text.contains('.')) return null;
    final List<String> halves = text.split('::');
    if (halves.length > 2) return null;
    final List<int> left = halves[0].isEmpty
        ? <int>[]
        : halves[0].split(':').map((String g) => int.parse(g, radix: 16)).toList();
    final List<int> right = halves.length == 2 && halves[1].isNotEmpty
        ? halves[1].split(':').map((String g) => int.parse(g, radix: 16)).toList()
        : <int>[];
    if (halves.length == 1 && left.length != 8) return null;
    if (halves.length == 2 && left.length + right.length > 7) return null;
    final List<int> groups = <int>[
      ...left,
      ...List<int>.filled(8 - left.length - right.length, 0),
      ...right,
    ];
    final Uint8List out = Uint8List(16);
    for (int i = 0; i < 8; i++) {
      out[2 * i] = (groups[i] >> 8) & 0xff;
      out[2 * i + 1] = groups[i] & 0xff;
    }
    return out;
  }

  String _ipString(Uint8List bytes) {
    if (bytes.length == 4) return bytes.join('.');
    final List<String> groups = <String>[];
    for (int i = 0; i + 1 < bytes.length; i += 2) {
      groups.add(((bytes[i] << 8) | bytes[i + 1]).toRadixString(16));
    }
    return groups.join(':');
  }

  BigInt _randomSerial() {
    final Uint8List bytes = _rng().nextBytes(16);
    bytes[0] &= 0x7f;
    if (bytes[0] == 0) bytes[0] = 1;
    return _bigIntFromBytes(bytes);
  }

  Uint8List _makeCertificate({
    required RSAPrivateKey signingKey,
    required RSAPublicKey subjectPublicKey,
    required ASN1Object issuer,
    required ASN1Object subject,
    required BigInt serial,
    required DateTime notBefore,
    required DateTime notAfter,
    required bool ca,
    required Iterable<String> sans,
  }) {
    final ASN1Sequence sigAlg = _sigAlg();
    final ASN1Sequence spki = _rsaSpki(subjectPublicKey);
    final List<ASN1Object> exts = <ASN1Object>[
      _extension(
        '2.5.29.19',
        true,
        ASN1Sequence(
          elements: ca ? <ASN1Object>[ASN1Boolean(true)] : <ASN1Object>[],
        ).encode(),
      ),
      _extension(
        '2.5.29.15',
        true,
        _bitString(
          <int>[ca ? 0x85 : 0xa0],
          unusedBits: ca ? 1 : 5,
        ).encode(),
      ),
    ];
    if (!ca) {
      exts.add(
        _extension(
          '1.3.6.1.5.5.7.3.1',
          false,
          ASN1Sequence(
            elements: <ASN1Object>[
              ASN1ObjectIdentifier.fromIdentifierString('1.3.6.1.5.5.7.3.1'),
            ],
          ).encode(),
        ),
      );
    }
    final List<ASN1Object> names = <ASN1Object>[];
    for (final String entry in sans) {
      final String item = entry.trim();
      if (item.isEmpty) continue;
      final Uint8List? ip = _ipBytes(item);
      if (ip != null) {
        names.add(ASN1OctetString(octets: ip, tag: 0x87));
      } else {
        names.add(ASN1IA5String(stringValue: item, tag: 0x82));
      }
    }
    if (names.isNotEmpty) {
      exts.add(
        _extension(
          '2.5.29.17',
          false,
          ASN1Sequence(elements: names).encode(),
        ),
      );
    }

    final ASN1Sequence tbs = ASN1Sequence(
      elements: <ASN1Object>[
        ASN1Sequence(elements: <ASN1Object>[ASN1Integer(BigInt.from(2))], tag: 0xa0),
        ASN1Integer(serial),
        sigAlg,
        issuer,
        ASN1Sequence(
          elements: <ASN1Object>[ASN1UtcTime(notBefore), ASN1UtcTime(notAfter)],
        ),
        subject,
        spki,
        ASN1Sequence(elements: exts, tag: 0xa3),
      ],
    );
    final Uint8List tbsBytes = tbs.encode();
    final RSASigner signer = RSASigner(SHA256Digest(), '0609608648016503040201');
    signer.init(true, PrivateKeyParameter<PrivateKey>(signingKey));
    final RSASignature signature = signer.generateSignature(tbsBytes);
    return ASN1Sequence(
      elements: <ASN1Object>[
        tbs,
        sigAlg,
        _bitString(signature.bytes),
      ],
    ).encode();
  }

  Future<void> _makeCa() async {
    final AsymmetricKeyPair<RSAPublicKey, RSAPrivateKey> pair = _generateRsaPair();
    _caPair = pair;
    final String cn = _caCnCtrl.text.trim().isEmpty
        ? 'CyberHunt Local CA'
        : _caCnCtrl.text.trim();
    final ASN1Name name = _name(cn);
    final DateTime now = DateTime.now().toUtc();
    final Uint8List der = _makeCertificate(
      signingKey: pair.privateKey,
      subjectPublicKey: pair.publicKey,
      issuer: name,
      subject: name,
      serial: _randomSerial(),
      notBefore: now.subtract(const Duration(minutes: 5)),
      notAfter: now.add(const Duration(days: 825)),
      ca: true,
      sans: const <String>[],
    );
    final String certPem = _pem('CERTIFICATE', der);
    setState(() {
      _caCertCtrl.text = certPem;
      _caKeyCtrl.text = _pem('PRIVATE KEY', _rsaPrivateDer(pair.privateKey));
      _certInspectCtrl.text = certPem;
      _certInfo = _inspectDer(der);
      _leafCertCtrl.clear();
      _leafKeyCtrl.clear();
    });
    _setStatus('CA dibuat: $cn', kNeon);
  }

  Future<void> _makeLeaf() async {
    final String caCertText = _caCertCtrl.text.trim();
    if (caCertText.isEmpty) {
      throw const FormatException('Buat CA dulu');
    }
    final RSAPrivateKey caKey =
        _caPair?.privateKey ?? _parseRsaPrivatePem(_caKeyCtrl.text);
    final ASN1Sequence caCert = ASN1Sequence.fromBytes(_pemBytes(caCertText));
    final ASN1Object issuer = (caCert.elements![0] as ASN1Sequence).elements![3];
    final AsymmetricKeyPair<RSAPublicKey, RSAPrivateKey> pair = _generateRsaPair();
    final String cn = _leafCnCtrl.text.trim().isEmpty ? 'localhost' : _leafCnCtrl.text.trim();
    final DateTime now = DateTime.now().toUtc();
    final Uint8List der = _makeCertificate(
      signingKey: caKey,
      subjectPublicKey: pair.publicKey,
      issuer: issuer,
      subject: _name(cn),
      serial: _randomSerial(),
      notBefore: now.subtract(const Duration(minutes: 5)),
      notAfter: now.add(const Duration(days: 397)),
      ca: false,
      sans: _sanCtrl.text.split(','),
    );
    final String certPem = _pem('CERTIFICATE', der);
    setState(() {
      _leafCertCtrl.text = certPem;
      _leafKeyCtrl.text = _pem('PRIVATE KEY', _rsaPrivateDer(pair.privateKey));
      _certInspectCtrl.text = certPem;
      _certInfo = _inspectDer(der);
    });
    _setStatus('Leaf dibuat: $cn', kNeon);
  }

  _Tlv _readTlv(Uint8List bytes, int start) {
    if (start + 2 > bytes.length) throw const FormatException('DER terpotong');
    final int tag = bytes[start];
    int pos = start + 1;
    int len = bytes[pos++];
    if ((len & 0x80) != 0) {
      final int n = len & 0x7f;
      if (n == 0 || n > 4 || pos + n > bytes.length) {
        throw const FormatException('Panjang DER tidak valid');
      }
      len = 0;
      for (int i = 0; i < n; i++) {
        len = (len << 8) | bytes[pos++];
      }
    }
    if (pos + len > bytes.length) throw const FormatException('DER terpotong');
    return _Tlv(tag, Uint8List.sublistView(bytes, pos, pos + len), pos + len);
  }

  String _collectStrings(Uint8List bytes) {
    final List<String> parts = <String>[];
    int pos = 0;
    while (pos < bytes.length) {
      final _Tlv tlv = _readTlv(bytes, pos);
      if (tlv.tag == 0x0c || tlv.tag == 0x13 || tlv.tag == 0x16) {
        parts.add(utf8.decode(tlv.value));
      } else if ((tlv.tag & 0x20) != 0) {
        final String nested = _collectStrings(tlv.value);
        if (nested.isNotEmpty) parts.add(nested);
      }
      pos = tlv.end;
    }
    return parts.join(', ');
  }

  String _parseSans(Uint8List bytes) {
    final _Tlv outer = _readTlv(bytes, 0);
    final List<String> out = <String>[];
    int pos = 0;
    while (pos < outer.value.length) {
      final _Tlv name = _readTlv(outer.value, pos);
      if (name.tag == 0x82) {
        out.add(ascii.decode(name.value));
      } else if (name.tag == 0x87) {
        out.add(_ipString(name.value));
      }
      pos = name.end;
    }
    return out.isEmpty ? '-' : out.join(', ');
  }

  String _isoUtc(DateTime dt) => dt.toUtc().toIso8601String().replaceFirst('.000Z', 'Z');

  String _inspectDer(Uint8List der) {
    final ASN1Sequence cert = ASN1Sequence.fromBytes(der);
    final ASN1Sequence tbs = cert.elements![0] as ASN1Sequence;
    final ASN1Sequence sigAlg = cert.elements![1] as ASN1Sequence;
    final BigInt serial = (tbs.elements![1] as ASN1Integer).integer!;
    final ASN1Sequence validity = tbs.elements![4] as ASN1Sequence;
    final ASN1UtcTime notBefore = validity.elements![0] as ASN1UtcTime;
    final ASN1UtcTime notAfter = validity.elements![1] as ASN1UtcTime;
    final String sigOid = (sigAlg.elements![0] as ASN1ObjectIdentifier).objectIdentifierAsString ?? '-';
    String san = '-';
    if (tbs.elements!.length > 7) {
      final ASN1Object wrapper = tbs.elements![7];
      final ASN1Parser parser = ASN1Parser(wrapper.valueBytes!);
      while (parser.hasNext()) {
        final ASN1Sequence ext = parser.nextObject() as ASN1Sequence;
        final String oid = (ext.elements![0] as ASN1ObjectIdentifier).objectIdentifierAsString ?? '';
        if (oid == '2.5.29.17') {
          san = _parseSans((ext.elements!.last as ASN1OctetString).octets!);
        }
      }
    }
    final String fingerprint = crypto.sha256.convert(der).toString();
    return <String>[
      'Subject      : ${_collectStrings(tbs.elements![5].encode())}',
      'Issuer       : ${_collectStrings(tbs.elements![3].encode())}',
      'Serial       : ${serial.toRadixString(16)}',
      'Not before   : ${_isoUtc(notBefore.time!.toUtc())}',
      'Not after    : ${_isoUtc(notAfter.time!.toUtc())}',
      'Signature    : $sigOid',
      'SHA256       : $fingerprint',
      'SAN          : $san',
    ].join('\n');
  }

  Future<void> _inspectCert() async {
    String pem = _certInspectCtrl.text.trim();
    if (pem.isEmpty) pem = _leafCertCtrl.text.trim();
    if (pem.isEmpty) pem = _caCertCtrl.text.trim();
    if (pem.isEmpty) {
      throw const FormatException('Tempel sertifikat PEM atau buat CA/leaf dulu');
    }
    final String info = _inspectDer(_pemBytes(pem));
    setState(() => _certInfo = info);
    _setStatus('Sertifikat diinspeksi', kNeon);
  }

  // ---- JWT ---------------------------------------------------------------

  List<String> _jwtParts() {
    final List<String> parts = _jwtTokenCtrl.text.trim().split('.');
    if (parts.length != 3) {
      throw const FormatException('JWT harus punya 3 bagian: header.payload.signature');
    }
    return parts;
  }

  Future<void> _jwtDecode() async {
    final List<String> parts = _jwtParts();
    final Object? header = jsonDecode(utf8.decode(base64Url.decode(_padBase64Url(parts[0]))));
    final Object? payload = jsonDecode(utf8.decode(base64Url.decode(_padBase64Url(parts[1]))));
    final JsonEncoder encoder = const JsonEncoder.withIndent('  ');
    setState(() {
      _jwtHeader = encoder.convert(header);
      _jwtPayload = encoder.convert(payload);
    });
    _setStatus('JWT didekode', kNeon);
  }

  Future<void> _jwtVerify() async {
    final List<String> parts = _jwtParts();
    final Map<String, dynamic> header = jsonDecode(
      utf8.decode(base64Url.decode(_padBase64Url(parts[0]))),
    ) as Map<String, dynamic>;
    final String alg = (header['alg'] ?? '-').toString();
    crypto.Hash? hash;
    if (alg == 'HS256') {
      hash = crypto.sha256;
    } else if (alg == 'HS384') {
      hash = crypto.sha384;
    } else if (alg == 'HS512') {
      hash = crypto.sha512;
    }
    if (hash == null || _jwtSecretCtrl.text.isEmpty) {
      setState(() => _jwtVerifyResult = 'ALGORITHM / SECRET TIDAK DIDUKUNG');
      _setStatus('Gunakan HS256/384/512 dan isi secret', kAmber);
      return;
    }
    final Uint8List expected = Uint8List.fromList(
      crypto.Hmac(hash, utf8.encode(_jwtSecretCtrl.text))
          .convert(utf8.encode('${parts[0]}.${parts[1]}'))
          .bytes,
    );
    final Uint8List actual =
        Uint8List.fromList(base64Url.decode(_padBase64Url(parts[2])));
    final bool valid = _constDiff(expected, actual) == 0;
    setState(() => _jwtVerifyResult = valid ? 'Signature VALID ✓ ($alg)' : 'Signature INVALID ($alg)');
    _setStatus(valid ? 'Signature JWT valid' : 'Signature JWT invalid', valid ? kNeon : kRed);
  }
}
