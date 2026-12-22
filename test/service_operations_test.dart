/// @file        service_operations_test.dart
/// @description Operations of SignalProtocolService that are not about one message: a commit that fails or whose outcome is
///              unknown (the store decides, not memory), clearIdentity() while others run, what every malformed prekey bundle
///              ends with, an identity store that cannot be read, the device a binding names, and buffers of the caller.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - main(): the cases above
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'identity_test_support.dart';
import 'memory_state_store.dart';
import 'signal_device.dart';

/// An identity store that cannot be read while [broken].
class _BrokenIdentities extends InMemoryVerifiedIdentityStore {
  bool broken = false;

  @override
  Future<VerifiedIdentityRecord?> readRecord(String peerId,
          {bool fresh = false}) async =>
      broken
          ? throw StateError('secret detail')
          : await super.readRecord(peerId, fresh: fresh);
}

Matcher _code(String code) =>
    throwsA(isA<SignalProtocolException>().having((e) => e.code, 'code', code));

final Matcher _unavailable = throwsA(isA<SignalStoreUnavailable>());

void main() {
  tearDown(TrustedTime.reset);

  group('a commit that is not about one account', () {
    for (final at in [Fault.write, Fault.afterCommit]) {
      final written = at == Fault.afterCommit;
      final name =
          written ? 'reported as failed after it was written' : 'that failed';

      test('$name: a new signed prekey', () async {
        final me = await SignalDevice.make();
        me.store.arm(at);
        await expectLater(me.signal.generateSignedPreKey(2), _unavailable);
        await me.signal.load();
        expect(
            me.signal.signedPreKeyPublicKey(2), written ? isNotNull : isNull);
        expect(me.rows(StateKind.spk).keys, written ? ['1', '2'] : ['1']);
      });

      test(
          '$name: one-time prekeys; an id and a batch number are not used twice',
          () async {
        final me = await SignalDevice.make();
        me.store.arm(at);
        await expectLater(me.signal.generateOneTimePreKeys(1, 2), _unavailable);
        await me.signal.load();
        expect(me.signal.hasOneTimePreKey(1), written);
        final next = await me.signal.generateOneTimePreKeys(11, 1);
        expect(next.id, written ? 2 : 1);
        await me.restart();
        expect([
          for (final id in [1, 2, 11]) me.signal.hasOneTimePreKey(id)
        ], [
          written,
          written,
          true
        ]);
      });

      test('$name: clearAllSessions', () async {
        final me = await SignalDevice.make(), peer = await testPeer(1);
        await me.connect(peer);
        expect(await peer.hear(me, await me.say(peer, 'a')), 'a');
        me.store.arm(at);
        await expectLater(me.signal.clearAllSessions(), _unavailable);
        expect(
            await me.signal.hasSession(peer.peerId, peer.deviceId), !written);
        expect(me.activeWith(peer), written ? 0 : 1);
        if (!written) {
          expect(await peer.hear(me, await me.say(peer, 'b')), 'b');
        }
      });

      test('$name: the state of another identity goes', () async {
        final me = await SignalDevice.make(), peer = await testPeer(1);
        await me.connect(peer);
        final other = Uint8List.fromList(List.filled(32, 9));
        me.store.arm(at);
        await expectLater(me.signal.bindIdentity(other), _unavailable);
        expect(await me.signal.bindIdentity(other), !written);
        expect(await me.signal.hasSession(peer.peerId, peer.deviceId), isFalse);
        expect(me.signal.hasAnySignedPreKey, isFalse);
        expect((me.activeWith(peer), me.rows(StateKind.spk).length), (0, 0));
      });
    }
  });

  group('clearIdentity', () {
    test('while operations wait: none of them writes with the old identity',
        () async {
      for (var turns = 0; turns < 12; turns++) {
        final me = await SignalDevice.make(), peer = await testPeer(1);
        await me.connect(peer);
        await me.restart(load: false);
        final running = [
          outcome(me.connect(peer)),
          outcome(me.say(peer, 'x')),
          outcome(me.signal.generateSignedPreKey(2)),
          outcome(me.signal.generateOneTimePreKeys(1, 1)),
          outcome(me.signal.clearAllSessions()),
        ];
        await settle(turns);
        await me.signal.clearIdentity();
        for (final result in await Future.wait(running)) {
          expect(result, isNot(isA<Error>()), reason: '$turns turns');
        }
        await settle();
        expect(me.signal.hasIdentityKey, isFalse);
        // One-time prekeys do not depend on the identity.
        final left = me.store.records.keys
            .where((k) =>
                k.$1 != StateKind.opk && k != (StateKind.meta, 'preKeyBatches'))
            .toList();
        expect(left, isEmpty, reason: '$turns turns');
      }
    });

    test('the store cannot be written: what it holds is not taken for gone',
        () async {
      final me = await SignalDevice.make(), peer = await testPeer(1);
      await me.connect(peer);
      me.store.arm(Fault.write);
      await expectLater(me.signal.clearIdentity(), _unavailable);
      expect(me.signal.hasIdentityKey, isFalse);
      await me.signal.load();
      expect(me.signal.hasAnySignedPreKey, isTrue);
      await me.signal.clearIdentity();
      expect(me.store.records, isEmpty);
    });

    test('the store cannot be written: an operation behind it reads it again',
        () async {
      final me = await SignalDevice.make(), peer = await testPeer(1);
      await me.connect(peer);
      await peer.hear(me, await me.say(peer, 'a'));
      final key = envelopeKey(1);
      await me.hear(peer, await peer.say(me, 'b'), as: key);
      me.store.arm(Fault.write);
      // The first keeps the gate; the last passes load() while the state is
      // still in memory, and has its turn when it no longer is.
      final first = me.kept(envelopeKey(2));
      final cleared = outcome(me.signal.clearIdentity());
      final behind = me.kept(key);
      expect(await first, isNull);
      expect(await cleared, isA<SignalStoreUnavailable>());
      expect(await behind, 'b');
    });

    test('a session without an answer sends nothing without the identity',
        () async {
      final me = await SignalDevice.make(), peer = await testPeer(1);
      await me.connect(peer);
      me.signal.forgetUnstoredIdentity();
      expect(await outcome(me.say(peer, 'x')), isA<SignalProtocolException>());
      expect(await outcome(me.connect(peer)), isA<SignalProtocolException>());
      expect(await outcome(me.signal.generateSignedPreKey(2)),
          isA<SignalProtocolException>());
      await me.restart();
      expect(await peer.hear(me, await me.say(peer, 'y')), 'y');
    });
  });

  group(
      'createSession: a malformed bundle is one kind of error, and changes nothing',
      () {
    final short = Uint8List(31);
    final cases = <String, void Function(Map<String, dynamic> b)>{
      for (final field in ['identityKey', 'identityKeyEd25519', 'signedPreKey'])
        '$field missing': (b) => b.remove(field),
      for (final field in [
        'identityKey', 'identityKeyEd25519', 'signedPreKey', //
        'oneTimePreKey', 'identityBinding', 'accountPublicKey',
      ])
        '$field of the wrong type': (b) => b[field] = 'x',
      for (final field in [
        'identityKey',
        'identityKeyEd25519',
        'accountPublicKey'
      ])
        '$field too short': (b) => b[field] = short,
      for (final part in ['signedPreKey', 'oneTimePreKey']) ...{
        for (final field in ['keyId', 'publicKey'])
          '$part without $field': (b) => (b[part] as Map).remove(field),
        '$part: a negative id': (b) => (b[part] as Map)['keyId'] = -1,
        '$part: an id that is no integer': (b) =>
            (b[part] as Map)['keyId'] = '1',
        '$part: a key too short': (b) => (b[part] as Map)['publicKey'] = short,
      },
      'a signature too short': (b) =>
          (b['signedPreKey'] as Map)['signature'] = Uint8List(63),
      'a signature that does not verify': (b) =>
          (b['signedPreKey'] as Map)['signature'] = Uint8List(64),
      'a one-time prekey X3DH refuses': (b) =>
          (b['oneTimePreKey'] as Map)['publicKey'] = Uint8List(32),
    };
    cases.forEach((name, change) {
      test(name, () async {
        final me = await SignalDevice.make(), peer = await testPeer(1);
        final before = Map.of(me.store.records);
        final bundle = peer.bundle(
            binding: peer.bindingFor(epoch: testEpoch),
            accountPublicKey: peer.accountPub);
        change(bundle);
        await expectLater(
            me.signal.createSession(
                recipientId: peer.peerId,
                deviceId: peer.deviceId,
                preKeyBundle: bundle),
            _code(badPreKeyBundleCode));
        expect(me.store.records, before);
      });
    });
  });

  test(
      'an identity store that cannot be read: transient, nothing sent or opened',
      () async {
    final identities = _BrokenIdentities();
    final me = await SignalDevice.make(identities: identities);
    final peer = await testPeer(1);
    await me.connect(peer);
    final hello = await me.say(peer, 'hello');
    expect(await peer.hear(me, hello), 'hello');
    final hi = await peer.say(me, 'hi');
    final before = Map.of(me.store.records);

    identities.broken = true;
    for (final operation in [
      () => me.say(peer, 'x'),
      () => me.hear(peer, hi),
      () => me.connect(peer),
      () => me.signal.hasSession(peer.peerId, peer.deviceId),
      () => me.signal.enforceBoundSessions(peer.peerId),
      () => me.signal.attributeFailure(peer.peerId, peer.identityKey),
    ]) {
      final e = await outcome(operation());
      expect(
          e,
          isA<SignalProtocolException>()
              .having((e) => e.code, 'code', identityStoreTransientCode));
      expect('$e', isNot(contains('secret detail')));
    }
    expect(me.store.records, before);
    identities.broken = false;
    expect(await me.hear(peer, hi), 'hi');
  });

  test(
      'a first message under another device id than its binding names is refused',
      () async {
    final me = await SignalDevice.make(), peer = await testPeer(1);
    await peer.startSession(me, await me.bundle());
    final first = await peer.say(me, 'first');
    const other = '99999999-9999-4999-8999-999999999999';
    for (final envelope in [null, other]) {
      await expectLater(
          me.signal.decryptMessage(
            senderId: peer.peerId,
            deviceId: other,
            ciphertext: first,
            messageType: 2,
            certifiedIdentityKey: peer.identityKey,
            envelopeDeviceId: envelope,
          ),
          throwsA(isA<IdentityBindingInvalidException>().having((e) => e.reason,
              'reason', IdentityBindingFailure.deviceMismatch)),
          reason: '$envelope');
    }
    expect(await me.hear(peer, first), 'first');
  });

  test('the identity keys are copied in and out', () async {
    final party = await TestParty.create(
        seedByte: 3, deviceId: '33333333-3333-4333-8333-333333333333');
    final publicKey = Uint8List.fromList(party.identityKey);
    final privateKey = Uint8List.fromList(party.identityPrivateKey);
    final seed = party.signal.signingKeySeed!;
    final service =
        SignalProtocolService(identityStore: InMemoryVerifiedIdentityStore())
          ..setIdentityKeyPair(publicKey, privateKey)
          ..setSigningKey(seed, Uint8List.fromList(party.ed25519));
    for (final buffer in [
      publicKey,
      privateKey,
      seed,
      service.signingKeySeed!,
      service.identityPublicKey!
    ]) {
      buffer.fillRange(0, buffer.length, 0);
    }
    expect(service.identityPublicKey, party.identityKey);
    expect(service.signingKeySeed, party.signal.signingKeySeed);
    final peer = await testPeer(1);
    expect(service.sealingIdentity!.dh(peer.identityKey),
        peer.signal.sealingIdentity!.dh(party.identityKey));
  });

  group('nextEpoch', () {
    const now = 1000000000000;
    final day = IdentityBindingV1.unprovenEpochAhead.inMilliseconds;

    test('above every floor of our own, however far', () {
      expect(
          IdentityBindingV1.nextEpoch(
              nowMs: now, exclusiveFloors: [null, now + 10 * day]),
          now + 10 * day + 1);
      expect(
          () => IdentityBindingV1.nextEpoch(
              nowMs: now, exclusiveFloors: [IdentityBindingV1.maxEpoch]),
          throwsStateError);
    });

    test('a floor only a server claims counts up to 24 hours ahead', () {
      int next(int floor) =>
          IdentityBindingV1.nextEpoch(nowMs: now, unprovenFloors: [floor]);
      expect(day, const Duration(hours: 24).inMilliseconds);
      expect(next(now - 5), now);
      expect(next(now + day), now + day + 1);
      expect(next(now + day + 1), now);
      expect(next(IdentityBindingV1.maxEpoch), now,
          reason: 'it does not lock us out');
    });
  });

  test('exceptions and their text name no account and no key', () async {
    final me = await SignalDevice.make(), peer = await testPeer(1);
    final first = <Object?>[
      await outcome(me.say(peer, 'x')),
      await outcome(me.hear(peer, Uint8List.fromList(utf8.encode('{')))),
    ];
    for (final e in first) {
      expect(e, isA<SignalProtocolException>());
      expect('$e', isNot(contains(peer.peerId)));
      expect('$e', isNot(contains(peer.deviceId)));
    }
  });
}
