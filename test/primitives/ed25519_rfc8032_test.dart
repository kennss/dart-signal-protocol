/// @file        ed25519_rfc8032_test.dart
/// @description pinenacl's Ed25519 (SigningKey, the API the library signs with)
///              against RFC 8032 section 7.1 (fixture
///              test/fixtures/rfc8032_ed25519.json, cross-checked against Go's
///              crypto/ed25519 on 2026-12-16), then a sign-verify round trip
///              on random keys and messages: every signature must verify under
///              pinenacl and verifyEd25519Strict, and its S must equal the
///              BigInt reference (r + k * a) mod L. 1,000 round trips here;
///              100,000 in tool/verification/primitives_long_run.dart.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-16
/// @lastUpdated 2026-12-16
///
/// @functions
///  - RFC 8032 7.1: public key, signature bytes, verify, one-bit changes refused
///  - random round trips: verify (pinenacl, strict) and S vs reference
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:pinenacl/ed25519.dart' as ed;
import 'package:test/test.dart';

import 'support/bigint_reference.dart';

bool _pinenaclVerifies(Uint8List pk, Uint8List message, Uint8List sig) {
  try {
    return ed.VerifyKey(pk)
        .verify(signature: ed.Signature(sig), message: message);
  } catch (_) {
    return false;
  }
}

void main() {
  final fixture =
      jsonDecode(File('test/fixtures/rfc8032_ed25519.json').readAsStringSync())
          as Map<String, dynamic>;
  final vectors = (fixture['vectors'] as List).cast<Map<String, dynamic>>();

  test('fixture holds the five RFC 8032 section 7.1 vectors', () {
    expect(vectors.length, 5);
  });

  for (final v in vectors) {
    test(v['name'], () {
      final seed = hexToBytes(v['secretKey'] as String);
      final pk = hexToBytes(v['publicKey'] as String);
      final message = hexToBytes(v['message'] as String);
      final expected = hexToBytes(v['signature'] as String);

      final key = ed.SigningKey(seed: seed);
      expect(bytesToHex(key.verifyKey.asTypedList), bytesToHex(pk));
      final sig = Uint8List.fromList(key.sign(message).signature.asTypedList);
      expect(bytesToHex(sig), bytesToHex(expected));

      expect(_pinenaclVerifies(pk, message, sig), isTrue);
      expect(verifyEd25519Strict(pk, message, sig), isTrue);

      final badSig = Uint8List.fromList(sig)..[10] ^= 0x01;
      expect(_pinenaclVerifies(pk, message, badSig), isFalse);
      expect(verifyEd25519Strict(pk, message, badSig), isFalse);
      final badS = Uint8List.fromList(sig)..[40] ^= 0x01;
      expect(verifyEd25519Strict(pk, message, badS), isFalse);
      final badMessage = message.isEmpty
          ? Uint8List.fromList([0])
          : (Uint8List.fromList(message)..[0] ^= 0x01);
      expect(_pinenaclVerifies(pk, badMessage, sig), isFalse);
      expect(verifyEd25519Strict(pk, badMessage, sig), isFalse);
    });
  }

  test('1,000 random round trips: verify, strict verify, S == reference', () {
    final rng = Random.secure();
    for (var n = 0; n < 1000; n++) {
      final seed =
          Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));
      final message = Uint8List.fromList(
          List.generate(rng.nextInt(200), (_) => rng.nextInt(256)));
      final key = ed.SigningKey(seed: seed);
      final pk = Uint8List.fromList(key.verifyKey.asTypedList);
      final sig = Uint8List.fromList(key.sign(message).signature.asTypedList);
      final expanded = expandEd25519Seed(seed);
      final s = ed25519SignatureScalarReference(
        clampedScalar: expanded.clampedScalar,
        prefix: expanded.prefix,
        encodedR: sig.sublist(0, 32),
        publicKey: pk,
        message: message,
      );
      expect(bytesToHex(sig.sublist(32)), bytesToHex(s),
          reason: 'seed=${bytesToHex(seed)} message=${bytesToHex(message)}');
      expect(_pinenaclVerifies(pk, message, sig), isTrue);
      expect(verifyEd25519Strict(pk, message, sig), isTrue);
    }
  });
}
