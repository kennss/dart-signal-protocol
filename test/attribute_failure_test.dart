/// @file        attribute_failure_test.dart
/// @description SignalProtocolService.attributeFailure (backport SnowChat 61d016d, Sealed Sender v3 design §6.2): a
///              failure to open a sealed message is its sender's only when this device's bound record of the account
///              has the certificate's identity key — never for a bound record with another key (a reinstall whose
///              old envelope came late), an unbound record or no record; judged from the store, no network; a store
///              failure is a transient SignalProtocolException. And sealingIdentity: the service's identity for
///              seal / unseal — its public key and DH with it, the private key never handed out.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-10
/// @lastUpdated 2026-12-10 (created for 0.6.0)
///
/// @functions
///  - _FailingStore: an identity store whose reads fail
///  - main(): the cases above
library;

import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'identity_test_support.dart';

const _devA = '11111111-1111-4111-8111-111111111111';
const _devB = '22222222-2222-4222-8222-222222222222';

class _FailingStore extends InMemoryVerifiedIdentityStore {
  @override
  Future<VerifiedIdentityRecord?> readRecord(String peerId,
          {bool fresh = false}) async =>
      throw StateError('storage unavailable');
}

void main() {
  group('attributeFailure', () {
    late TestParty me;
    late TestParty bob;
    final keyA = Uint8List.fromList(List.filled(32, 0xa1));
    final keyB = Uint8List.fromList(List.filled(32, 0xb2));

    setUp(() async {
      me = await TestParty.create(seedByte: 1, deviceId: _devA);
      bob = await TestParty.create(seedByte: 2, deviceId: _devB);
    });

    Future<void> record({required Uint8List key, required bool bound}) =>
        me.store.put(VerifiedIdentityRecord(
          peerId: bob.peerId,
          accountPublicKey: bob.accountPub,
          deviceId: bob.deviceId,
          epoch: bound ? 1000 : null,
          identityKey: key,
          ed25519: bound ? bob.ed25519 : null,
          bound: bound,
          updatedAt: DateTime.now().millisecondsSinceEpoch,
        ));

    test("a bound record with the certificate's key: attributed", () async {
      await record(key: keyA, bound: true);
      expect(await me.signal.attributeFailure(bob.peerId, keyA), isTrue);
    });

    test('a bound record with another key (a reinstall race): not attributed',
        () async {
      await record(key: keyB, bound: true);
      expect(await me.signal.attributeFailure(bob.peerId, keyA), isFalse);
    });

    test('an unbound record, even with the same key: not attributed', () async {
      await record(key: keyA, bound: false);
      expect(await me.signal.attributeFailure(bob.peerId, keyA), isFalse);
    });

    test('no record: not attributed', () async {
      expect(await me.signal.attributeFailure(bob.peerId, keyA), isFalse);
    });

    test('a key of another length: not attributed', () async {
      await record(key: keyA, bound: true);
      expect(await me.signal.attributeFailure(bob.peerId, keyA.sublist(0, 31)),
          isFalse);
    });

    test('a session made from a bound bundle attributes failures of its key',
        () async {
      await me.signal.createSession(
        recipientId: bob.peerId,
        deviceId: bob.deviceId,
        preKeyBundle: bob.bundle(
            binding: bob.bindingFor(epoch: 1000),
            accountPublicKey: bob.accountPub),
      );
      expect(await me.signal.attributeFailure(bob.peerId, bob.identityKey),
          isTrue);
      expect(await me.signal.attributeFailure(bob.peerId, keyA), isFalse);
    });

    test('a store that cannot be read: a transient SignalProtocolException',
        () async {
      final service = SignalProtocolService(identityStore: _FailingStore());
      await expectLater(
        service.attributeFailure(bob.peerId, keyA),
        throwsA(isA<SignalProtocolException>()
            .having((e) => e is IdentityBindingInvalidException, 'terminal',
                isFalse)
            .having((e) => e.code, 'code', identityStoreTransientCode)),
      );
    });
  });

  group('sealingIdentity', () {
    test('null before the identity exists', () {
      final s =
          SignalProtocolService(identityStore: InMemoryVerifiedIdentityStore());
      expect(s.sealingIdentity, isNull);
    });

    test(
        'its public key is the identity key; DH is with the identity private key',
        () async {
      final me = await TestParty.create(seedByte: 1, deviceId: _devA);
      final identity = me.signal.sealingIdentity!;
      expect(identity.publicKey, me.identityKey);
      final peer = X25519KeyPair.generate();
      expect(identity.dh(peer.publicKey),
          x25519Dh(peer.privateKey, me.identityKey));
    });

    test('publicKey is a copy', () async {
      final me = await TestParty.create(seedByte: 1, deviceId: _devA);
      me.signal.sealingIdentity!.publicKey.fillRange(0, 32, 0);
      expect(me.signal.sealingIdentity!.publicKey, me.identityKey);
      expect(me.signal.identityPublicKey, me.identityKey);
    });

    test('KeyPairSealingIdentity over a bare key pair agrees', () {
      final pair = X25519KeyPair.generate();
      final identity = KeyPairSealingIdentity(pair);
      final peer = X25519KeyPair.generate();
      expect(identity.publicKey, pair.publicKey);
      expect(identity.dh(peer.publicKey),
          x25519Dh(peer.privateKey, pair.publicKey));
    });
  });
}
