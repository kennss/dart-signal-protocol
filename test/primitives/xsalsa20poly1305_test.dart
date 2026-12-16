/// @file        xsalsa20poly1305_test.dart
/// @description pinenacl's XSalsa20-Poly1305 through the API this library uses
///              (SecretBox: encrypt with a given nonce, decrypt) against
///              test/fixtures/xsalsa20poly1305_vectors.json — two NaCl C vectors
///              and 256 vectors sealed by Go's x/crypto/nacl/secretbox
///              (message lengths 0..255, across Salsa20's 64-byte and
///              Poly1305's 16-byte block edges). Also: any changed byte of the
///              box is refused, and so is a box shorter than the tag.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-16
/// @lastUpdated 2026-12-16
///
/// @functions
///  - fixture vectors: encrypt == nonce || box, decrypt == message
///  - tampering: every byte position of a short box, sampled positions of long ones
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:pinenacl/x25519.dart' as nacl;
import 'package:test/test.dart';

import 'support/bigint_reference.dart';

bool _opens(Uint8List key, Uint8List nonce, Uint8List box) {
  try {
    nacl.SecretBox(key)
        .decrypt(nacl.EncryptedMessage(nonce: nonce, cipherText: box));
    return true;
  } catch (_) {
    return false;
  }
}

void main() {
  final fixture = jsonDecode(File('test/fixtures/xsalsa20poly1305_vectors.json')
      .readAsStringSync()) as Map<String, dynamic>;
  final vectors = (fixture['vectors'] as List).cast<Map<String, dynamic>>();

  test('fixture holds 2 NaCl vectors and 256 Go vectors', () {
    expect(vectors.length, 258);
  });

  test('every vector: encrypt gives nonce || box, decrypt gives the message',
      () {
    for (final v in vectors) {
      final key = hexToBytes(v['key'] as String);
      final nonce = hexToBytes(v['nonce'] as String);
      final message = hexToBytes(v['msg'] as String);
      final box = hexToBytes(v['box'] as String);
      final encrypted = nacl.SecretBox(key).encrypt(message, nonce: nonce);
      expect(bytesToHex(encrypted.asTypedList), bytesToHex([...nonce, ...box]),
          reason: v['name'] as String);
      final opened = nacl.SecretBox(key)
          .decrypt(nacl.EncryptedMessage(nonce: nonce, cipherText: box));
      expect(bytesToHex(opened), bytesToHex(message),
          reason: v['name'] as String);
    }
  });

  test('a changed byte anywhere in the box is refused', () {
    for (final v in vectors) {
      final key = hexToBytes(v['key'] as String);
      final nonce = hexToBytes(v['nonce'] as String);
      final box = hexToBytes(v['box'] as String);
      final positions = box.length <= 48
          ? List<int>.generate(box.length, (i) => i)
          : <int>[0, 7, 15, 16, 17, box.length ~/ 2, box.length - 1];
      for (final p in positions) {
        final bad = Uint8List.fromList(box)..[p] ^= 0x01;
        expect(_opens(key, nonce, bad), isFalse,
            reason: '${v['name']} byte $p');
      }
      final badNonce = Uint8List.fromList(nonce)..[23] ^= 0x80;
      expect(_opens(key, badNonce, box), isFalse, reason: '${v['name']} nonce');
    }
  });

  test('a box shorter than the 16-byte tag is refused', () {
    final key = Uint8List(32);
    final nonce = Uint8List(24);
    for (var len = 0; len < 16; len++) {
      expect(_opens(key, nonce, Uint8List(len)), isFalse, reason: 'len $len');
    }
  });
}
