/// @file        sealed_receive_recipe_test.dart
/// @description The receive order of a sealed message (README "Receiving a sealed message", SECURITY caller
///              contracts) end to end over two real SignalProtocolService / SealedSenderService pairs and a durable
///              consumed store: a copy after the commit is dropped; a crash before the commit reopens the message (from
///              the ratchet, or from the opened journal when the ratchet state was saved); a record write that fails
///              is not acknowledged, and the redelivery is a plain copy whose effect is not applied twice (F-08,
///              F-10); a failure attributed to its sender is recorded, an unattributed one is not.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-10
/// @lastUpdated 2026-12-22 (0.7.0: the kept plaintext is asked for before the decrypt; a load says what it did).
///              Earlier 2026-12-10 (created for 0.6.0)
///
/// @functions
///  - _DurableStore: a consumed-record store that outlives restarts (a database stand-in), writes can fail
///  - _Receiver: Bob's side — the receive order, a "database" of applied effects, restart over the saved store
///  - main(): the cases above
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:pinenacl/ed25519.dart' as ed;
import 'package:test/test.dart';

import 'identity_test_support.dart';

const _devA = '11111111-1111-4111-8111-111111111111';
const _devB = '22222222-2222-4222-8222-222222222222';
const _devM = '33333333-3333-4333-8333-333333333333';
const _epoch = 1000;

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

/// Survives restarts; [failWrites] makes record() fail.
class _DurableStore extends InMemoryConsumedEnvelopeStore {
  bool failWrites = false;
  int writes = 0;

  @override
  Future<void> record(Uint8List recordKey, String senderId, int expiresAtMs) {
    if (failWrites) {
      return Future.error(const FileSystemException('database locked'));
    }
    writes++;
    return super.record(recordKey, senderId, expiresAtMs);
  }
}

enum _Outcome {
  applied,
  copyDropped,
  consumedDropped,
  rejected,
  lostAttributed,
  unattributed,
  crashed,
  notAcknowledged
}

/// Bob's receiving side.
class _Receiver {
  _Receiver(this.party, this.serverPublic, this.dir) {
    signal = party.signal;
  }

  final TestParty party;
  final Uint8List serverPublic;
  final Directory dir;
  final _DurableStore consumed = _DurableStore();
  late SignalProtocolService signal;

  /// The application's database: effects applied, each under its record key.
  final Map<String, String> applied = {};
  final List<String> appliedLog = [];

  late final SealedSenderService sealed = SealedSenderService(
      trustedServerKeys: [serverPublic], consumedStore: consumed);

  String get storePath => '${dir.path}/bob.store';

  Future<void> saveRatchet() async {
    signal.setStoreEncryptionKey(Uint8List(32)..fillRange(0, 32, 5));
    expect(await signal.saveSessionStore(storePath), isTrue);
  }

  /// A new process: the session store from disk, the same database and
  /// consumed store.
  Future<void> restart() async {
    signal = SignalProtocolService(identityStore: party.store)
      ..setStoreEncryptionKey(Uint8List(32)..fillRange(0, 32, 5));
    expect((await signal.loadSessionStore(storePath)).loaded, isTrue);
  }

  /// The receive order. [crashBeforeCommit]: the process dies after the
  /// decrypt (optionally after the ratchet state was saved).
  Future<_Outcome> receive(Uint8List envelope,
      {bool crashBeforeCommit = false, bool saveBeforeCrash = false}) async {
    // 1. Consumed already: drop (and acknowledge).
    if (await sealed.isConsumed(envelope)) return _Outcome.consumedDropped;

    // 2. Unseal; a rejection is acknowledged and records nothing.
    final UnsealedMessage unsealed;
    try {
      unsealed = sealed.unseal(
          receiver: signal.sealingIdentity!,
          sealedEnvelope: envelope,
          expectedContext: sealedType1to1);
    } on StateError {
      return _Outcome.rejected;
    }

    // 3. Opened by an earlier delivery whose result was never stored? Then
    // that plaintext; else decrypt, keeping it under the record key.
    var plaintext = await signal.openedFor(unsealed.recordKey);
    if (plaintext == null) {
      try {
        plaintext = await signal.decryptMessage(
          senderId: unsealed.senderSnowchatId,
          deviceId: unsealed.senderDeviceId,
          ciphertext: unsealed.drCiphertext,
          messageType: signal.resolveSealedMessageType(
              unsealed.drCiphertext, unsealed.senderIdentityKey),
          certifiedIdentityKey: unsealed.senderIdentityKey,
          envelopeDeviceId: unsealed.senderDeviceId,
          keepOpenedAs: unsealed.recordKey,
        );
      } on DuplicateMessageException {
        // A copy of a message that was handled: nothing to do.
      } on DuplicatePreKeyMessageException catch (e) {
        if (!e.alreadySeen) return _fail(unsealed, refusal: e.refusal);
      } on SignalStoreUnavailable {
        return _Outcome.notAcknowledged;
      } on SignalNotReady {
        return _Outcome.notAcknowledged;
      } on SignalProtocolException catch (e) {
        if (e.code == identityStoreTransientCode) {
          return _Outcome.notAcknowledged;
        }
        return _fail(unsealed);
      } on MessageKeyEvictedException {
        return _fail(unsealed);
      } on MessageGapException {
        return _fail(unsealed);
      }
    }

    if (crashBeforeCommit) {
      if (saveBeforeCrash) await saveRatchet();
      return _Outcome.crashed;
    }

    final key = _hex(unsealed.recordKey);
    var outcome = _Outcome.copyDropped;
    if (plaintext != null) {
      // 4. Commit, idempotently (the applied mark is the database's).
      if (!applied.containsKey(key)) {
        applied[key] = utf8.decode(plaintext);
        appliedLog.add(utf8.decode(plaintext));
      }
      outcome = _Outcome.applied;
    }
    signal.forgetOpened(unsealed.recordKey);
    await saveRatchet();

    // 5. Record; 6. acknowledge only once recorded.
    try {
      await sealed.markConsumed(unsealed);
    } on FileSystemException {
      return _Outcome.notAcknowledged;
    }
    return outcome;
  }

  /// The message is lost: shown so, once, when its sender is known.
  Future<_Outcome> _fail(UnsealedMessage unsealed,
      {RefusedFirstMessage? refusal}) async {
    if (!await signal.attributeFailure(
        unsealed.senderSnowchatId, unsealed.senderIdentityKey)) {
      return _Outcome.unattributed; // acknowledged, nothing recorded
    }
    if (refusal != null) await signal.refusalShown(refusal);
    await sealed.markConsumed(unsealed);
    return _Outcome.lostAttributed;
  }
}

void main() {
  final server = ed.SigningKey(seed: Uint8List.fromList(List.filled(32, 9)));
  final serverPublic = Uint8List.fromList(server.verifyKey);
  late TestParty alice;
  late TestParty bob;
  late _Receiver receiver;
  late SealedSenderService aliceSealed;

  setUp(() async {
    alice = await TestParty.create(seedByte: 1, deviceId: _devA);
    bob = await TestParty.create(seedByte: 2, deviceId: _devB);
    for (final p in [alice, bob]) {
      p.signal.setLocalIdentityBinding(p.localBinding(epoch: _epoch));
    }
    await alice.signal.createSession(
      recipientId: bob.peerId,
      deviceId: bob.deviceId,
      preKeyBundle: bob.bundle(
          binding: bob.bindingFor(epoch: _epoch),
          accountPublicKey: bob.accountPub),
    );
    final dir = await Directory.systemTemp.createTemp('dsp_recipe_');
    addTearDown(() => dir.delete(recursive: true));
    receiver = _Receiver(bob, serverPublic, dir);
    aliceSealed = SealedSenderService(
        trustedServerKeys: [serverPublic],
        consumedStore: InMemoryConsumedEnvelopeStore());
  });

  Future<Uint8List> sealFromAlice(String text, {bool tamper = false}) async {
    final m = await alice.signal.encryptMessage(
        recipientId: bob.peerId,
        deviceId: bob.deviceId,
        plaintext: Uint8List.fromList(utf8.encode(text)));
    var dr = m['ciphertext'] as Uint8List;
    if (tamper) {
      final wire = jsonDecode(utf8.decode(dr)) as Map<String, dynamic>;
      final hex = wire['ciphertext'] as String;
      wire['ciphertext'] = hex.substring(0, hex.length - 1) +
          (int.parse(hex.substring(hex.length - 1), radix: 16) ^ 1)
              .toRadixString(16);
      dr = Uint8List.fromList(utf8.encode(jsonEncode(wire)));
    }
    final certificate = testSenderCertificate(server, alice);
    expect(certificate.isFor(alice.signal.sealingIdentity!.publicKey), isTrue);
    return aliceSealed.seal(
      recipientIdentityPubKey: bob.identityKey,
      sender: alice.signal.sealingIdentity!,
      drCiphertext: dr,
      certificate: certificate,
      messageContext: sealedType1to1,
    );
  }

  test('delivered, committed, recorded; a copy is dropped before unseal',
      () async {
    final e = await sealFromAlice('hello');
    expect(await receiver.receive(e), _Outcome.applied);
    expect(await receiver.receive(e), _Outcome.consumedDropped);
    expect(receiver.appliedLog, ['hello']);
  });

  test(
      'a crash before the commit, ratchet state not saved: the redelivery '
      'opens again', () async {
    await receiver.saveRatchet();
    final e = await sealFromAlice('first');
    expect(
        await receiver.receive(e, crashBeforeCommit: true), _Outcome.crashed);
    await receiver.restart();
    expect(await receiver.receive(e), _Outcome.applied);
    expect(receiver.appliedLog, ['first']);
  });

  test(
      'a crash before the commit, ratchet state saved: the redelivery is a '
      'copy whose plaintext the opened journal kept', () async {
    expect(
        await receiver.receive(await sealFromAlice('one')), _Outcome.applied);
    final e = await sealFromAlice('two');
    expect(
        await receiver.receive(e,
            crashBeforeCommit: true, saveBeforeCrash: true),
        _Outcome.crashed);
    await receiver.restart();
    expect(await receiver.receive(e), _Outcome.applied);
    expect(receiver.appliedLog, ['one', 'two']);
    expect(await receiver.signal.openedFor(SealedSenderService.recordKeyOf(e)!),
        isNull);
  });

  test(
      'a record write that fails is not acknowledged; the redelivery is a '
      'plain copy and the effect is applied once (F-08, F-10)', () async {
    final e = await sealFromAlice('pay 10');
    receiver.consumed.failWrites = true;
    expect(await receiver.receive(e), _Outcome.notAcknowledged);
    receiver.consumed.failWrites = false;
    expect(await receiver.receive(e), _Outcome.copyDropped);
    expect(await receiver.receive(e), _Outcome.consumedDropped);
    expect(receiver.appliedLog, ['pay 10']);
  });

  test("a failure attributed to its sender is recorded", () async {
    // Bob holds Alice bound after her first message.
    expect(await receiver.receive(await sealFromAlice('hi')), _Outcome.applied);
    final bad = await sealFromAlice('broken', tamper: true);
    final writes = receiver.consumed.writes;
    expect(await receiver.receive(bad), _Outcome.lostAttributed);
    expect(receiver.consumed.writes, writes + 1);
    expect(await receiver.receive(bad), _Outcome.consumedDropped);
  });

  test(
      'an unattributed failure (a sender this device holds no bound record of) '
      'records nothing', () async {
    final mallory = await TestParty.create(seedByte: 7, deviceId: _devM);
    final m = SealedSenderService(
        trustedServerKeys: [serverPublic],
        consumedStore: InMemoryConsumedEnvelopeStore());
    final e = m.seal(
      recipientIdentityPubKey: bob.identityKey,
      sender: mallory.signal.sealingIdentity!,
      drCiphertext: Uint8List.fromList(utf8.encode('{"ciphertext":"00"}')),
      certificate: testSenderCertificate(server, mallory),
      messageContext: sealedType1to1,
    );
    expect(await receiver.receive(e), _Outcome.unattributed);
    expect(receiver.consumed.writes, 0);
    expect(await receiver.sealed.isConsumed(e), isFalse);
  });

  test(
      'an envelope for the wrong context or a forged one: rejected, nothing '
      'recorded', () async {
    final e = await sealFromAlice('x');
    final flipped = Uint8List.fromList(e)..[40] ^= 1;
    expect(await receiver.receive(flipped), _Outcome.rejected);
    expect(receiver.consumed.writes, 0);
  });
}
