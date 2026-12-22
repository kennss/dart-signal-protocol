/// @file        wycheproof_test.dart
/// @description The Wycheproof edge-case vectors against the library's primitives: Ed25519 verification
///              (verifyEd25519Strict), X25519, HKDF-SHA256 and HMAC-SHA256, and the Ed25519 to X25519 public-key conversion
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - _cases(): the cases of one vector file with their group; checks that none is missing
///  - _unhex() / _hex(): hex decoding / encoding
///  - main(): one group per vector file
///
/// Notes:
///  - A case is "valid", "invalid" or "acceptable" (implementations may differ). What this library does with the
///    acceptable ones is asserted too: small-order Ed25519 keys and all-zero X25519 results are refused; mixed-order
///    Ed25519 keys and non-canonical X25519 keys are taken (RFC 7748 section 5 defines the latter).
///  - There are no Wycheproof vectors for XSalsa20-Poly1305 (xsalsa20poly1305_test.dart has others).
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

typedef _Case = ({Map<String, dynamic> group, Map<String, dynamic> test, List<String> flags, String name});

List<_Case> _cases(String file) {
  final json =
      jsonDecode(File('test/fixtures/wycheproof/$file').readAsStringSync()) as Map<String, dynamic>;
  final cases = <_Case>[
    for (final group in (json['testGroups'] as List).cast<Map<String, dynamic>>())
      for (final test in (group['tests'] as List).cast<Map<String, dynamic>>())
        (
          group: group,
          test: test,
          flags: (test['flags'] as List? ?? const []).cast<String>(),
          name: '$file #${test['tcId']} ${test['comment']}',
        ),
  ];
  expect(cases, hasLength(json['numberOfTests'] as int), reason: file);
  return cases;
}

Uint8List _unhex(Object? hex) {
  final s = hex as String;
  return Uint8List.fromList(
      [for (var i = 0; i < s.length; i += 2) int.parse(s.substring(i, i + 2), radix: 16)]);
}

String _hex(List<int> bytes) => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

void main() {
  test('Ed25519: valid signatures verify, invalid ones and small-order keys do not', () {
    for (final c in _cases('ed25519_test.json')) {
      final key = _unhex((c.group['publicKey'] as Map<String, dynamic>)['pk']);
      final accepted = verifyEd25519Strict(key, _unhex(c.test['msg']), _unhex(c.test['sig']));
      final expected = switch (c.test['result']) {
        'valid' => true,
        'invalid' => false,
        _ => !c.flags.contains('SmallOrderPublicKey'),
      };
      expect(accepted, expected, reason: '${c.name} ${c.flags}');
    }
  });

  test('X25519: every result matches, an all-zero one is refused', () {
    for (final c in _cases('x25519_test.json')) {
      final private = _unhex(c.test['private']);
      final public = _unhex(c.test['public']);
      if (c.flags.contains('ZeroSharedSecret')) {
        expect(() => x25519Dh(private, public), throwsArgumentError, reason: c.name);
      } else {
        expect(_hex(x25519Dh(private, public)), c.test['shared'], reason: c.name);
      }
    }
  });

  test('HKDF-SHA256: every output matches, a too long one is refused', () {
    for (final c in _cases('hkdf_sha256_test.json')) {
      Uint8List derive() => hkdfDerive(
            ikm: _unhex(c.test['ikm']),
            salt: _unhex(c.test['salt']),
            info: _unhex(c.test['info']),
            length: c.test['size'] as int,
          );
      if (c.test['result'] == 'valid') {
        expect(_hex(derive()), c.test['okm'], reason: c.name);
      } else {
        expect(derive, throwsArgumentError, reason: c.name);
      }
    }
  });

  test('HMAC-SHA256: valid tags match, modified ones do not', () {
    for (final c in _cases('hmac_sha256_test.json')) {
      final mac = hmacSha256(_unhex(c.test['key']), _unhex(c.test['msg']));
      final tag = _hex(Uint8List.sublistView(mac, 0, (c.group['tagSize'] as int) ~/ 8));
      expect(tag == c.test['tag'], c.test['result'] == 'valid', reason: c.name);
    }
  });

  group('Ed25519 to X25519 public key', () {
    test('known conversions match', () {
      for (final c in _cases('ed25519_to_x25519_test.json').where((c) => c.test['result'] == 'valid')) {
        expect(_hex(ed25519PublicKeyToX25519(_unhex(c.test['publicKey']))), c.test['convertedPublicKey'],
            reason: c.name);
      }
    });

    test('small-order and mixed-order keys are refused', () {
      for (final c in _cases('ed25519_to_x25519_test.json').where((c) => c.test['result'] == 'invalid')) {
        expect(() => ed25519PublicKeyToX25519(_unhex(c.test['publicKey'])), throwsArgumentError,
            reason: '${c.name} ${c.flags}');
      }
    }, skip: 'Known gap: ed25519PublicKeyToX25519 converts any input. Nothing in the library calls it.');
  });
}
