/// @file        clear_identity_test.dart
/// @description SignalProtocolService.clearIdentity(): the whole Signal identity leaves memory and the next one shares
///              no key with it; buffers the caller owns are never wiped; a sealing identity taken before is dead.
///              Also the typed failure of a prekey message no session opens, and an error text without held prekey ids
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - _pair(): two bound parties
///  - _connect() / _send() / _recv(): initiator session, encrypt, decrypt
///  - main(): the cases above
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'identity_test_support.dart';

const _devA = '0a0a0a0a-0000-4000-8000-00000000000a';
const _devB = '0b0b0b0b-0000-4000-8000-00000000000b';

Future<(TestParty, TestParty)> _pair() async {
  final a = await TestParty.create(seedByte: 1, deviceId: _devA);
  final b = await TestParty.create(seedByte: 2, deviceId: _devB);
  for (final p in [a, b]) {
    p.signal.setLocalIdentityBinding(p.localBinding(epoch: 1000));
  }
  return (a, b);
}

Future<void> _connect(TestParty from, TestParty to, {int? opkIndex}) =>
    from.signal.createSession(
      recipientId: to.peerId,
      deviceId: to.deviceId,
      preKeyBundle: to.bundle(
        binding: to.bindingFor(epoch: 1000),
        accountPublicKey: to.accountPub,
        opkIndex: opkIndex,
      ),
    );

Future<Map<String, dynamic>> _send(TestParty from, TestParty to, String text) =>
    from.signal.encryptMessage(
      recipientId: to.peerId,
      deviceId: to.deviceId,
      plaintext: Uint8List.fromList(utf8.encode(text)),
    );

Future<Uint8List> _recv(TestParty to, TestParty from, Uint8List ciphertext) =>
    to.signal.decryptMessage(
      certifiedIdentityKey: null,
      senderId: from.peerId,
      deviceId: from.deviceId,
      ciphertext: ciphertext,
      messageType: 2,
    );

void main() {
  group('clearIdentity', () {
    test('nothing of the identity is left', () async {
      final (a, b) = await _pair();
      a.signal.setStoreEncryptionKey(Uint8List(32)..fillRange(0, 32, 7));
      await a.signal.preKeysAnswered(signedPreKeyId: 1, accepted: true);
      await _connect(a, b);
      expect(await a.signal.hasSession(b.peerId, b.deviceId), isTrue);

      await a.signal.clearIdentity();

      expect(a.signal.hasIdentityKey, isFalse);
      expect(a.signal.identityPublicKey, isNull);
      expect(a.signal.sealingIdentity, isNull);
      expect(a.signal.signingKeySeed, isNull);
      expect(a.signal.verifyKey, isNull);
      expect(a.signal.registrationId, isNull);
      expect(a.signal.localIdentityBinding, isNull);
      expect(a.signal.hasStoreEncryptionKey, isFalse);
      expect(a.signal.hasAnySignedPreKey, isFalse);
      expect(a.signal.lastSignedPreKeyAcceptedAt, isNull);
      expect(a.signal.hasOneTimePreKey(1), isFalse);
      expect(a.signal.getRemoteIdentityKey(b.peerId), isNull);
      expect(await a.signal.hasSession(b.peerId, b.deviceId), isFalse);
    });

    test('the next identity has a new Ed25519 key; without it the old one is kept', () async {
      final kept = (await _pair()).$1.signal;
      final keptEd = kept.verifyKey;
      await kept.generateIdentityKeyPair();
      expect(kept.verifyKey, keptEd, reason: 'why clearIdentity exists');

      final (a, _) = await _pair();
      final ik = a.signal.identityPublicKey, edKey = a.signal.verifyKey;
      await a.signal.clearIdentity();
      await a.signal.generateIdentityKeyPair();
      expect(a.signal.identityPublicKey, isNot(equals(ik)));
      expect(a.signal.verifyKey, isNot(equals(edKey)));
    });

    test('the cleared identity cannot be saved', () async {
      final dir = await Directory.systemTemp.createTemp('dsp_clear_');
      addTearDown(() => dir.delete(recursive: true));
      final (a, _) = await _pair();
      a.signal.setStoreEncryptionKey(Uint8List(32)..fillRange(0, 32, 7));
      await a.signal.clearIdentity();
      final path = '${dir.path}/store.bin';
      expect(await a.signal.saveSessionStore(path), isFalse);
      expect(File(path).existsSync(), isFalse);
    });

    test('buffers the caller owns are not wiped', () async {
      final (a, _) = await _pair();
      final pub = Uint8List.fromList(a.identityKey);
      final priv = Uint8List.fromList(a.identityPrivateKey);
      final storeKey = Uint8List(32)..fillRange(0, 32, 7);
      a.signal.setIdentityKeyPair(pub, priv);
      a.signal.setStoreEncryptionKey(storeKey);
      final seed = a.signal.signingKeySeed!;

      await a.signal.clearIdentity();

      expect(priv, a.identityPrivateKey);
      expect(priv.any((b) => b != 0), isTrue);
      expect(seed.any((b) => b != 0), isTrue);
      expect(storeKey, everyElement(7));
    });

    test('a sealing identity taken before throws instead of using a zero key', () async {
      final (a, b) = await _pair();
      final held = a.signal.sealingIdentity!;
      expect(held.dh(b.identityKey), hasLength(32));
      await a.signal.clearIdentity();
      expect(() => held.dh(b.identityKey), throwsStateError);
    });

    test('a new identity on the same service talks again', () async {
      final (a, b) = await _pair();
      await b.signal.clearIdentity();
      await b.signal.generateIdentityKeyPair();
      await b.signal.generateSignedPreKey(1);
      final bundle = await b.signal.getPreKeyBundle();
      final ik = bundle['identityKey'] as Uint8List;
      final edKey = bundle['identityKeyEd25519'] as Uint8List;
      final binding = b.bindingFor(epoch: 1001, ikOverride: ik, edOverride: edKey);
      await a.signal.createSession(
        recipientId: b.peerId,
        deviceId: b.deviceId,
        preKeyBundle: {
          ...bundle,
          'identityBinding': binding,
          'accountPublicKey': b.accountPub,
        },
      );
      final enc = await _send(a, b, 'hello again');
      expect(utf8.decode(await _recv(b, a, enc['ciphertext'] as Uint8List)), 'hello again');
    });
  });

  group('a prekey message that does not open', () {
    test('carries prekeyNotDecryptedCode', () async {
      final (a, b) = await _pair();
      await _connect(a, b);
      final enc = await _send(a, b, 'hello');
      final json = jsonDecode(utf8.decode(enc['ciphertext'] as Uint8List)) as Map<String, dynamic>;
      final ct = json['ciphertext'] as String;
      json['ciphertext'] = ct.substring(0, ct.length - 1) + (ct.endsWith('0') ? '1' : '0');
      await expectLater(
        _recv(b, a, Uint8List.fromList(utf8.encode(jsonEncode(json)))),
        throwsA(isA<SignalProtocolException>().having((e) => e.code, 'code', prekeyNotDecryptedCode)),
      );
    });

    test('a missing one-time prekey is named without the ids still held', () async {
      final (a, b) = await _pair();
      await _connect(a, b, opkIndex: 0);
      final enc = await _send(a, b, 'hello');
      final json = jsonDecode(utf8.decode(enc['ciphertext'] as Uint8List)) as Map<String, dynamic>;
      json['oneTimePreKeyId'] = 999;
      await expectLater(
        _recv(b, a, Uint8List.fromList(utf8.encode(jsonEncode(json)))),
        throwsA(isA<SignalProtocolException>().having(
            (e) => e.message, 'message', allOf(contains('#999'), isNot(contains('available')), isNot(contains('['))))),
      );
    });
  });
}
