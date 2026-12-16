/// @file        sha512_test.dart
/// @description pinenacl's SHA-512 (TweetNaCl.crypto_hash — the hash inside
///              Ed25519; it emulates 64-bit words with 32-bit halves) against
///              the FIPS 180 examples ("abc", the empty string, the 896-bit
///              message, one million "a"; values checked with shasum and
///              Python hashlib on 2026-12-16) and against package:crypto's
///              SHA-512 on every length 0..300 and at block edges.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-16
/// @lastUpdated 2026-12-16
///
/// @functions
///  - FIPS 180 examples
///  - lengths 0..300 and 111/112/127/128/239/240/255/256 vs package:crypto
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha512;
import 'package:pinenacl/tweetnacl.dart';
import 'package:test/test.dart';

import 'support/bigint_reference.dart';

String _pinenaclSha512(List<int> message) {
  final out = Uint8List(64);
  TweetNaCl.crypto_hash(out, Uint8List.fromList(message));
  return bytesToHex(out);
}

void main() {
  group('FIPS 180 examples', () {
    test('"abc"', () {
      expect(
          _pinenaclSha512(ascii.encode('abc')),
          'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a'
          '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f');
    });
    test('empty string', () {
      expect(
          _pinenaclSha512(const []),
          'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce'
          '47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e');
    });
    test('896-bit message', () {
      expect(
          _pinenaclSha512(ascii
              .encode('abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn'
                  'hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu')),
          '8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018'
          '501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909');
    });
    test('one million "a"', () {
      expect(
          _pinenaclSha512(List<int>.filled(1000000, 0x61)),
          'e718483d0ce769644e2e42c7bc15b4638e1f98b13b2044285632a803afa973eb'
          'de0ff244877ea60a4cb0432ce577c31beb009c5c2c49aa2e4eadb217ad8cc09b');
    });
  });

  test('every length 0..300 and the block edges agree with package:crypto', () {
    final rng = Random(20261216);
    final lengths = [
      for (var i = 0; i <= 300; i++) i,
      111,
      112,
      127,
      128,
      239,
      240,
      255,
      256,
      1023,
      1024,
      4096,
    ];
    for (final len in lengths) {
      for (final fill in ['random', 'ff', '00']) {
        final m = List<int>.generate(
            len,
            (_) => fill == 'random'
                ? rng.nextInt(256)
                : (fill == 'ff' ? 0xff : 0x00));
        expect(_pinenaclSha512(m), bytesToHex(sha512.convert(m).bytes),
            reason: 'length $len fill $fill');
      }
    }
  });
}
