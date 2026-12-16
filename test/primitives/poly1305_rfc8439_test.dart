/// @file        poly1305_rfc8439_test.dart
/// @description pinenacl's Poly1305 (TweetNaCl.crypto_onetimeauth — the MAC inside
///              crypto_secretbox) against RFC 8439 section 2.5.2 and appendix
///              A.3 (fixture test/fixtures/rfc8439_poly1305.json, cross-checked
///              against Go's x/crypto/poly1305 on 2026-12-16; vectors #5-#11
///              target the final reduction modulo 2^130 - 5), and random inputs
///              biased toward all-ones limbs against the BigInt reference.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-16
/// @lastUpdated 2026-12-16
///
/// @functions
///  - RFC 8439 vectors: tag and crypto_onetimeauth_verify
///  - random and edge-biased inputs vs poly1305Reference
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:pinenacl/tweetnacl.dart';
import 'package:test/test.dart';

import 'support/bigint_reference.dart';

Uint8List _tag(Uint8List key, Uint8List message) {
  final out = Uint8List(16);
  TweetNaCl.crypto_onetimeauth(out, message, message.length, key);
  return out;
}

/// Bytes biased toward 0x00 and 0xff so limbs and the accumulator sit near
/// their bounds and near 2^130 - 5.
Uint8List _edgeBytes(Random rng, int length) =>
    Uint8List.fromList(List.generate(length, (_) {
      switch (rng.nextInt(4)) {
        case 0:
          return 0x00;
        case 1:
        case 2:
          return 0xff;
        default:
          return rng.nextInt(256);
      }
    }));

void main() {
  final fixture =
      jsonDecode(File('test/fixtures/rfc8439_poly1305.json').readAsStringSync())
          as Map<String, dynamic>;
  final vectors = (fixture['vectors'] as List).cast<Map<String, dynamic>>();

  test('fixture holds 2.5.2 and A.3 #1-#11', () {
    expect(vectors.length, 12);
  });

  for (final v in vectors) {
    test(v['name'], () {
      final key = hexToBytes(v['key'] as String);
      final message = hexToBytes(v['msg'] as String);
      final tag = hexToBytes(v['tag'] as String);
      expect(bytesToHex(_tag(key, message)), bytesToHex(tag));
      expect(bytesToHex(poly1305Reference(key, message)), bytesToHex(tag));
      expect(TweetNaCl.crypto_onetimeauth_verify(tag, message, key), 0);
      final bad = Uint8List.fromList(tag)..[15] ^= 0x80;
      expect(TweetNaCl.crypto_onetimeauth_verify(bad, message, key), isNot(0));
    });
  }

  test('5,000 random and edge-biased inputs agree with the BigInt reference',
      () {
    final rng = Random(20261216);
    for (var n = 0; n < 5000; n++) {
      final edge = n.isOdd;
      final key = edge ? _edgeBytes(rng, 32) : _randomBytes(rng, 32);
      final length = rng.nextInt(130);
      final message =
          edge ? _edgeBytes(rng, length) : _randomBytes(rng, length);
      expect(bytesToHex(_tag(key, message)),
          bytesToHex(poly1305Reference(key, message)),
          reason: 'key=${bytesToHex(key)} message=${bytesToHex(message)}');
    }
  });
}

Uint8List _randomBytes(Random rng, int length) =>
    Uint8List.fromList(List.generate(length, (_) => rng.nextInt(256)));
