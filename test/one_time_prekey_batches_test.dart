/// @file        one_time_prekey_batches_test.dart
/// @description The batches of one-time prekeys and what the server's answer to an upload makes of them: no key the server
///              may hand out is given up, and the server cannot make this device keep ever more of them.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - main(): the cases above
///  - _Upload: what one upload carried
library;

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:dart_signal_protocol/src/signal_state_records.dart';
import 'package:test/test.dart';

import 'memory_state_store.dart';
import 'signal_device.dart';

/// What the server does with an upload. [lost]: it takes the keys, and its
/// answer does not arrive.
enum _Answer { accepts, refuses, lost }

typedef _Upload = ({
  Map<String, dynamic> signed,
  List<Map<String, dynamic>> keys
});

void main() {
  late SignalDevice me;
  var parties = 0, nextKey = 1, nextSigned = 2;

  setUp(() async {
    parties = 0;
    nextKey = 1;
    nextSigned = 2;
    me = await SignalDevice.make();
  });

  /// One upload, as the README describes it.
  Future<_Upload> upload(_Answer answer) async {
    final signed = me.signal.signedPreKeyToSendAgain ??
        await me.signal.generateSignedPreKey(nextSigned++);
    var batch = me.signal.oneTimePreKeysToSendAgain;
    if (batch == null) {
      batch = await me.signal.generateOneTimePreKeys(nextKey, 100);
      nextKey += 100;
    }
    if (answer != _Answer.lost) {
      await me.signal.preKeysAnswered(
          signedPreKeyId: signed['keyId'] as int,
          batch: batch.id,
          accepted: answer == _Answer.accepts);
    }
    return (signed: signed, keys: batch.keys);
  }

  Set<int> idsOf(_Upload u) => {for (final k in u.keys) k['keyId'] as int};

  /// Someone new writes with the [index]-th key of [u], as the server handed
  /// it out.
  Future<Object?> firstMessage(_Upload u, int index) async {
    final peer = await testPeer(1 + parties++);
    await peer.startSession(me, {
      ...await me.bundle(oneTimePreKey: u.keys[index]),
      'signedPreKey': u.signed
    });
    return outcome(me.hear(peer, await peer.say(me, 'hi')));
  }

  int held() => me.rows(StateKind.opk).length;
  List<PreKeyBatchState> states() => [
        for (final b in PreKeyBatch.decodeAll(
            me.rows(StateKind.meta)[preKeyBatchesKey]!))
          b.state,
      ];

  test(
      'taken by the server: the next upload makes others, the replaced ones '
      'still open first messages', () async {
    final one = await upload(_Answer.accepts);
    expect(states(), [PreKeyBatchState.confirmed]);
    final two = await upload(_Answer.accepts);
    expect(idsOf(two).intersection(idsOf(one)), isEmpty);
    expect(states(), [PreKeyBatchState.replaced, PreKeyBatchState.confirmed]);
    expect(await firstMessage(one, 0), 'hi');
    await me.restart();
    expect(states(), [PreKeyBatchState.replaced, PreKeyBatchState.confirmed]);
    expect(await firstMessage(one, 99), 'hi');
    expect(await firstMessage(two, 0), 'hi');
    expect(held(), 197, reason: 'each used one is gone');
  });

  test('refused: the same keys go again, after a restart too', () async {
    final one = await upload(_Answer.refuses);
    expect(states(), [PreKeyBatchState.refused]);
    final two = await upload(_Answer.refuses);
    expect([two.keys, two.signed], [one.keys, one.signed]);
    await me.restart();
    final three = await upload(_Answer.accepts);
    expect([three.keys, three.signed], [one.keys, one.signed]);
    expect(states(), [PreKeyBatchState.confirmed]);
    expect(held(), 100);
    expect(me.signal.signedPreKeyToSendAgain, isNull);
    expect(me.signal.oneTimePreKeysToSendAgain, isNull);
  });

  test('no answer: the server may have them, so they stay; others are made',
      () async {
    final lost = await upload(_Answer.lost);
    expect(states(), [PreKeyBatchState.unconfirmed]);
    await me.restart();
    final next = await upload(_Answer.accepts);
    expect(idsOf(next).intersection(idsOf(lost)), isEmpty);
    expect(await firstMessage(lost, 0), 'hi');
    expect(await firstMessage(next, 0), 'hi');
  });

  test('five without an answer: from then on the newest goes again', () async {
    final sent = [
      for (var i = 0; i < SignalLimits.unansweredBatches; i++)
        await upload(_Answer.lost),
    ];
    expect({for (final u in sent) ...idsOf(u)}, hasLength(500));
    for (var i = 0; i < 3; i++) {
      expect((await upload(_Answer.lost)).keys, sent.last.keys);
      await me.restart();
    }
    expect(held(), 500);
    expect((await upload(_Answer.accepts)).keys, sent.last.keys);
    expect(states(), [
      ...List.filled(4, PreKeyBatchState.replaced),
      PreKeyBatchState.confirmed,
    ]);
    expect(await firstMessage(sent.first, 0), 'hi');
  });

  test('a server that always asks for more: 500 replaced keys stay, no more',
      () async {
    final sent = [
      for (var i = 0; i < 8; i++) await upload(_Answer.accepts),
    ];
    expect(held(), 100 + SignalLimits.replacedPreKeys);
    expect(states(), [
      ...List.filled(5, PreKeyBatchState.replaced),
      PreKeyBatchState.confirmed,
    ]);
    expect(await firstMessage(sent[0], 0), isA<SignalProtocolException>());
    expect(await firstMessage(sent[2], 0), 'hi',
        reason: 'the oldest of the 500');
    expect(await firstMessage(sent[7], 0), 'hi');
  });

  test('the answer could not be recorded: the keys count as not answered',
      () async {
    await upload(_Answer.accepts);
    final batch = await me.signal.generateOneTimePreKeys(500, 2);
    me.store.arm(Fault.write);
    await expectLater(
        me.signal.preKeysAnswered(
            signedPreKeyId: 1, batch: batch.id, accepted: true),
        throwsA(isA<SignalStoreUnavailable>()));
    expect(
        states(), [PreKeyBatchState.confirmed, PreKeyBatchState.unconfirmed]);
    expect(
        await firstMessage((
          signed: (await me.bundle())['signedPreKey'] as Map<String, dynamic>,
          keys: batch.keys
        ), 0),
        'hi');
  });

  test('keys whose commit is unclear do not share a batch with the next ones',
      () async {
    me.store.arm(Fault.afterCommit);
    await expectLater(me.signal.generateOneTimePreKeys(1, 2),
        throwsA(isA<SignalStoreUnavailable>()));
    final next = await me.signal.generateOneTimePreKeys(3, 2);
    expect(next.id, 2, reason: 'batch 1 is in the store');
    expect(states(), List.filled(2, PreKeyBatchState.unconfirmed));
    expect(held(), 4);
  });

  test('the newest signed prekey of another signing key is not sent again',
      () async {
    await me.signal.generateSignedPreKey(2);
    expect(me.signal.signedPreKeyToSendAgain?['keyId'], 2);
    final other = (await testPeer(1)).signal;
    me.signal.setSigningKey(other.signingKeySeed!, other.verifyKey!);
    expect(me.signal.signedPreKeyToSendAgain, isNull);
  });
}
