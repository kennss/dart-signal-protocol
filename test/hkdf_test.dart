/// @file        hkdf_test.dart
/// @description SHA-256, HMAC-SHA256 and HKDF (RFC 5869) over package:crypto: the FIPS 180-4 / NIST vectors, the
///              RFC 4231 HMAC test cases 1-7, the RFC 5869 HKDF test cases 1-3, boundary conditions, and the
///              wiping of the buffers HKDF itself owns (PRK, T(i), the expanded block — the output is a copy)
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-04-10
/// @lastUpdated 2026-12-10 (0.6.0: the hand-rolled SHA-256 / HMAC replaced by package:crypto — NIST SHA-256 vectors,
///              RFC 4231 cases 1-7, RFC 5869 cases 1-3 with PRK and OKM, HKDF buffers zero at return).
///              Earlier 2026-11-23 (English-only comments; library directive; analyzer clean). Earlier 2026-04-10
///
/// @functions
///  - _hex() / _toHex(): hex helpers
///  - main(): SHA-256 vectors, HMAC-SHA256 RFC 4231, HKDF RFC 5869, boundaries, wiping
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
// The wipe observation point is not exported by the package barrel.
import 'package:dart_signal_protocol/src/hkdf.dart' show hkdfDebugOnWipe;
import 'package:test/test.dart';

/// Convert hex string to Uint8List.
Uint8List _hex(String hex) {
  final bytes = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < bytes.length; i++) {
    bytes[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return bytes;
}

/// Convert Uint8List to lowercase hex string.
String _toHex(Uint8List bytes) {
  return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
}

Uint8List _ascii(String s) => Uint8List.fromList(utf8.encode(s));

Uint8List _filled(int length, int value) =>
    Uint8List(length)..fillRange(0, length, value);

void main() {
  group('SHA-256 (FIPS 180-4 / NIST CAVP)', () {
    test('empty message', () {
      expect(
        _toHex(sha256(Uint8List(0))),
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
      );
    });

    test('"abc" (one block)', () {
      expect(
        _toHex(sha256(_ascii('abc'))),
        'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      );
    });

    test('the 448-bit two-block message', () {
      expect(
        _toHex(sha256(_ascii(
            'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'))),
        '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1',
      );
    });

    test('one million times "a"', () {
      expect(
        _toHex(sha256(_filled(1000000, 0x61))),
        'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0',
      );
    });

    test('output is always 32 bytes', () {
      expect(sha256(Uint8List.fromList([1, 2, 3, 4, 5])).length, 32);
    });
  });

  group('HMAC-SHA256 (RFC 4231)', () {
    test('test case 1 — 20-byte key', () {
      expect(
        _toHex(hmacSha256(_filled(20, 0x0b), _ascii('Hi There'))),
        'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
      );
    });

    test('test case 2 — key shorter than the output', () {
      expect(
        _toHex(
            hmacSha256(_ascii('Jefe'), _ascii('what do ya want for nothing?'))),
        '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
      );
    });

    test('test case 3 — 50 bytes of data', () {
      expect(
        _toHex(hmacSha256(_filled(20, 0xaa), _filled(50, 0xdd))),
        '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe',
      );
    });

    test('test case 4 — 25-byte key', () {
      final key = Uint8List.fromList(List.generate(25, (i) => i + 1));
      expect(
        _toHex(hmacSha256(key, _filled(50, 0xcd))),
        '82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b',
      );
    });

    test('test case 5 — output truncated to 128 bits', () {
      final mac = hmacSha256(_filled(20, 0x0c), _ascii('Test With Truncation'));
      expect(_toHex(Uint8List.sublistView(mac, 0, 16)),
          'a3b6167473100ee06e0c796c2955552b');
    });

    test('test case 6 — 131-byte key (longer than the block)', () {
      expect(
        _toHex(hmacSha256(_filled(131, 0xaa),
            _ascii('Test Using Larger Than Block-Size Key - Hash Key First'))),
        '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54',
      );
    });

    test('test case 7 — 131-byte key and data longer than the block', () {
      expect(
        _toHex(hmacSha256(
            _filled(131, 0xaa),
            _ascii('This is a test using a larger than block-size key and a '
                'larger than block-size data. The key needs to be hashed '
                'before being used by the HMAC algorithm.'))),
        '9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2',
      );
    });

    test('different keys produce different outputs; output is 32 bytes', () {
      final data = _ascii('same-data');
      final a = hmacSha256(_ascii('key-alpha'), data);
      final b = hmacSha256(_ascii('key-bravo'), data);
      expect(_toHex(a), isNot(_toHex(b)));
      expect(a.length, 32);
    });
  });

  group('HKDF-SHA256 (RFC 5869)', () {
    final cases = [
      (
        name: 'test case 1 — basic',
        ikm: _filled(22, 0x0b),
        salt: _hex('000102030405060708090a0b0c'),
        info: _hex('f0f1f2f3f4f5f6f7f8f9'),
        length: 42,
        prk: '077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5',
        okm: '3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf'
            '34007208d5b887185865',
      ),
      (
        name: 'test case 2 — longer inputs and outputs',
        ikm: Uint8List.fromList(List.generate(80, (i) => i)),
        salt: Uint8List.fromList(List.generate(80, (i) => 0x60 + i)),
        info: Uint8List.fromList(List.generate(80, (i) => 0xb0 + i)),
        length: 82,
        prk: '06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244',
        okm: 'b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c'
            '59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71'
            'cc30c58179ec3e87c14c01d5c1f3434f1d87',
      ),
      (
        name: 'test case 3 — zero-length salt and info',
        ikm: _filled(22, 0x0b),
        salt: Uint8List(0),
        info: Uint8List(0),
        length: 42,
        prk: '19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04',
        okm: '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d'
            '9d201395faa4b61a96c8',
      ),
    ];
    for (final c in cases) {
      test(c.name, () {
        final prk = hkdfExtract(c.salt, c.ikm);
        expect(_toHex(prk), c.prk, reason: 'PRK');
        expect(_toHex(hkdfExpand(prk, c.info, c.length)), c.okm, reason: 'OKM');
        expect(
          _toHex(hkdfDerive(
              ikm: c.ikm, salt: c.salt, info: c.info, length: c.length)),
          c.okm,
          reason: 'hkdfDerive',
        );
      });
    }

    test('empty salt is HashLen zeros (RFC 5869 §2.2)', () {
      final ikm = Uint8List.fromList([1, 2, 3]);
      expect(_toHex(hkdfExtract(Uint8List(0), ikm)),
          _toHex(hkdfExtract(Uint8List(32), ikm)));
    });

    test('output length matches the requested length, up to 255 blocks', () {
      final prk = _filled(32, 0x11);
      for (final n in [1, 16, 32, 33, 64, 100, 255 * 32]) {
        expect(hkdfExpand(prk, Uint8List(0), n).length, n);
      }
    });

    test('a length beyond 255 blocks, zero or negative is refused', () {
      final prk = _filled(32, 0x11);
      for (final n in [0, -1, 255 * 32 + 1]) {
        expect(() => hkdfExpand(prk, Uint8List(0), n), throwsArgumentError,
            reason: '$n');
      }
    });

    test('different salt or info produce different output', () {
      final ikm = Uint8List.fromList([1, 2, 3, 4]);
      final info = _ascii('app');
      final a = hkdfDerive(
          ikm: ikm, salt: _ascii('salt-one'), info: info, length: 32);
      final b = hkdfDerive(
          ikm: ikm, salt: _ascii('salt-two'), info: info, length: 32);
      final c = hkdfDerive(
          ikm: ikm,
          salt: _ascii('salt-one'),
          info: _ascii('other'),
          length: 32);
      expect(_toHex(a), isNot(_toHex(b)));
      expect(_toHex(a), isNot(_toHex(c)));
    });
  });

  group('HKDF wipes the buffers it owns', () {
    late List<Uint8List> wiped;
    setUp(() {
      wiped = [];
      hkdfDebugOnWipe = wiped.add;
    });
    tearDown(() => hkdfDebugOnWipe = null);

    test('hkdfDerive: PRK, every T(i), the expanded block — all zero at return',
        () {
      final okm = hkdfDerive(
        ikm: _filled(32, 0x42),
        salt: _filled(32, 0x24),
        info: _ascii('wipe'),
        length: 88,
      );
      expect(okm.any((b) => b != 0), isTrue);
      // PRK + 3 blocks T(1..3) + 3 block inputs + the expanded 96-byte block.
      expect(wiped.length, greaterThanOrEqualTo(8));
      for (final b in wiped) {
        expect(b.every((x) => x == 0), isTrue,
            reason: 'a wiped buffer is zero at return');
      }
      expect(wiped.any((b) => b.length == 96), isTrue,
          reason: 'the expanded block');
      expect(wiped.where((b) => b.length == 32).length, greaterThanOrEqualTo(4),
          reason: 'PRK and T(1..3)');
    });

    test(
        'the output is a copy of exactly the requested length, not a view of a wiped block',
        () {
      final okm = hkdfDerive(
        ikm: _filled(32, 0x42),
        salt: _filled(32, 0x24),
        info: _ascii('wipe'),
        length: 40,
      );
      expect(okm.buffer.lengthInBytes, 40);
      expect(okm.any((b) => b != 0), isTrue);
    });

    test("the caller's inputs are left as they were", () {
      final ikm = _filled(32, 0x42);
      final salt = _filled(32, 0x24);
      final info = _ascii('wipe');
      hkdfDerive(ikm: ikm, salt: salt, info: info, length: 32);
      expect(ikm, _filled(32, 0x42));
      expect(salt, _filled(32, 0x24));
      expect(info, _ascii('wipe'));
    });
  });
}
