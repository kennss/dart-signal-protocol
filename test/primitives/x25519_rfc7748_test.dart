/// @file        x25519_rfc7748_test.dart
/// @description pinenacl's X25519 (TweetNaCl.crypto_scalarmult, the call x25519Dh
///              makes) against RFC 7748: the section 5.2 iterated test (1 and
///              1,000 iterations here; 1,000,000 in
///              tool/verification/primitives_long_run.dart under AOT), the
///              section 6.1 Diffie-Hellman vector, and random inputs against the
///              BigInt reference. Vector values were cross-checked against Go's
///              x/crypto/curve25519 on 2026-12-16.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-16
/// @lastUpdated 2026-12-16
///
/// @functions
///  - RFC 7748 5.2 iterated X25519 (1, 1,000)
///  - RFC 7748 6.1 Alice / Bob key exchange
///  - random scalars and u-coordinates vs x25519Reference
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:pinenacl/tweetnacl.dart';
import 'package:test/test.dart';

import 'support/bigint_reference.dart';

Uint8List _x25519(Uint8List k, Uint8List u) {
  final q = Uint8List(32);
  TweetNaCl.crypto_scalarmult(q, k, u);
  return q;
}

String _iterate(int iterations) {
  var k = Uint8List(32)..[0] = 9;
  var u = Uint8List(32)..[0] = 9;
  for (var i = 0; i < iterations; i++) {
    final r = _x25519(k, u);
    u = k;
    k = r;
  }
  return bytesToHex(k);
}

void main() {
  group('RFC 7748 section 5.2 iterated X25519', () {
    test('after 1 iteration', () {
      expect(_iterate(1),
          '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079');
    });
    test('after 1,000 iterations', () {
      expect(_iterate(1000),
          '684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51');
    });
  });

  test('RFC 7748 section 6.1 key exchange', () {
    final a = hexToBytes(
        '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
    final b = hexToBytes(
        '5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
    final base = Uint8List(32)..[0] = 9;
    final ka = _x25519(a, base);
    final kb = _x25519(b, base);
    expect(bytesToHex(ka),
        '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a');
    expect(bytesToHex(kb),
        'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f');
    const shared =
        '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742';
    expect(bytesToHex(_x25519(a, kb)), shared);
    expect(bytesToHex(_x25519(b, ka)), shared);
  });

  test('200 random inputs agree with the BigInt reference', () {
    final rng = Random(20261216);
    for (var n = 0; n < 200; n++) {
      final k = Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));
      final u = Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));
      expect(bytesToHex(_x25519(k, u)), bytesToHex(x25519Reference(k, u)),
          reason: 'k=${bytesToHex(k)} u=${bytesToHex(u)}');
    }
  });
}
