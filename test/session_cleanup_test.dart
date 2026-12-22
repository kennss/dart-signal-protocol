/// @file        session_cleanup_test.dart
/// @description Sessions put aside, and what still opens afterwards — over restarts and past the hour of an archive;
///              deleteSession(); gaps and dropped keys, and which exception says what.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - main(): the cases above
library;

import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'identity_test_support.dart';
import 'signal_device.dart';

void main() {
  final start = DateTime.utc(2026, 12, 22, 12);
  late SignalDevice me;
  late TestParty peer;

  setUp(() async {
    setTestTime(start);
    peer = await testPeer(1);
    me = await SignalDevice.make();
  });
  tearDown(TrustedTime.reset);

  Future<Object?> hear(Uint8List c) => outcome(me.hear(peer, c));
  Future<Object?> next(String text) async => hear(await peer.say(me, text));
  Matcher failsWith(String code) =>
      isA<SignalProtocolException>().having((e) => e.code, 'code', code);

  /// The peer writes first; [answered]: this device answers, so the peer sends
  /// no more prekey messages.
  Future<void> peerStarts({bool answered = false}) async {
    await peer.startSession(me, await me.bundle());
    expect(await next('one'), 'one');
    if (!answered) return;
    expect(await peer.hear(me, await me.say(peer, 'answer')), 'answer');
    expect(await next('two'), 'two');
  }

  group('put aside, the peer was never answered', () {
    for (final restarts in [0, 1, 2]) {
      test('two hours and $restarts restart(s) later the next messages open',
          () async {
        await peerStarts();
        await me.restart();
        expect(await me.signal.archiveSessionsOf(peer.peerId), 1);
        expect(await me.signal.hasSession(peer.peerId, peer.deviceId), isFalse);
        expect((me.activeWith(peer), me.archivedWith(peer)), (0, 1));

        setTestTime(start.add(const Duration(hours: 2)));
        await me.signal.sweep();
        expect((me.archivedWith(peer), me.statesOf(peer)), (0, 1));
        for (var i = 0; i < restarts; i++) {
          await me.restart();
          await me.connect(await testPeer(2 + i)); // something else is written
        }
        expect(await next('two'), 'two');
        expect(await next('three'), 'three');
        await me.restart();
        expect(await next('four'), 'four');
      });
    }

    test('again and again: no message is lost', () async {
      await peerStarts();
      for (var i = 0; i < 8; i++) {
        await me.signal.archiveSessionsOf(peer.peerId);
        setTestTime(start.add(Duration(hours: 2 * (i + 1))));
        if (i.isOdd) await me.restart();
        expect(await next('m$i'), 'm$i');
      }
    });
  });

  group('put aside, the peer was answered', () {
    test(
        'what is on its way opens for an hour; later a message of this side '
        'heals it', () async {
      await peerStarts(answered: true);
      final late = await peer.say(me, 'late');
      await me.signal.archiveSessionsOf(peer.peerId);
      setTestTime(start.add(const Duration(minutes: 59)));
      await me.restart();
      expect(await next('within the hour'), 'within the hour');

      setTestTime(start.add(const Duration(hours: 2)));
      await me.restart();
      await me.signal.sweep();
      expect(await hear(late), failsWith(noSessionOpensCode));
      await me.connect(peer);
      expect(await peer.hear(me, await me.say(peer, 'again')), 'again');
      expect(await next('and on'), 'and on');
    });

    test(
        'message 600 of a chain opens after a reset, though it is a gap for '
        'the new session', () async {
      await peerStarts(answered: true);
      for (var i = 0; i < 600; i++) {
        expect(await next('m$i'), 'm$i');
      }
      final onItsWay = await peer.say(me, 'on its way');
      await me.signal.archiveSessionsOf(peer.peerId);
      await me.connect(peer);
      expect(await hear(onItsWay), 'on its way');
    });
  });

  group('deleteSession', () {
    test(
        'nothing of the session is left, active, archived or kept; its first '
        'message makes no session again', () async {
      await peer.startSession(me, await me.bundle());
      final first = await peer.say(me, 'one'),
          late = await peer.say(me, 'late');
      expect(await hear(first), 'one');
      await me.signal.archiveSessionsOf(peer.peerId);
      setTestTime(start.add(const Duration(hours: 2)));
      await me.signal.sweep();
      expect(me.statesOf(peer), 1, reason: 'kept under its base key');
      await me.connect(peer);

      await me.signal.deleteSession(peer.peerId, peer.deviceId);
      for (final when in ['now', 'after a restart']) {
        expect(
            (me.activeWith(peer), me.archivedWith(peer), me.statesOf(peer)), //
            (0, 0, 0), reason: when);
        expect(me.basesOf(peer), hasLength(1), reason: 'the hash stays');
        expect(
            await hear(first),
            isA<DuplicatePreKeyMessageException>()
                .having((e) => e.alreadySeen, 'alreadySeen', isTrue));
        expect(
            await hear(late),
            isA<DuplicatePreKeyMessageException>()
                .having((e) => e.alreadySeen, 'alreadySeen', isFalse));
        await me.restart();
      }

      // This side starts anew, and the peer follows.
      await me.connect(peer);
      expect(await peer.hear(me, await me.say(peer, 'again')), 'again');
      expect(await next('and on'), 'and on');
    });

    test('the sessions with another device of the peer stay', () async {
      await peerStarts(answered: true);
      await me.signal.deleteSession(peer.peerId, 'another-device');
      expect(await next('still'), 'still');
    });
  });

  test('clearAllSessions: no session is left; an old first message makes none',
      () async {
    await peer.startSession(me, await me.bundle());
    final first = await peer.say(me, 'one');
    expect(await hear(first), 'one');
    await me.signal.clearAllSessions();
    for (final when in ['now', 'after a restart']) {
      expect(
          (me.activeWith(peer), me.archivedWith(peer), me.statesOf(peer)), //
          (0, 0, 0), reason: when);
      expect(await hear(first), isA<DuplicatePreKeyMessageException>(),
          reason: when);
      expect(await me.signal.hasSession(peer.peerId, peer.deviceId), isFalse);
      await me.restart();
    }
  });

  group('more than 500 messages that never come', () {
    test('a gap; a new session of this side ends it', () async {
      await peerStarts(answered: true);
      for (var i = 0; i < 501; i++) {
        await peer.say(me, 'lost');
      }
      expect(await next('after the gap'), isA<MessageGapException>());
      await me.signal.archiveSessionsOf(peer.peerId);
      await me.connect(peer);
      expect(
          await next('no new session there yet'), isA<MessageGapException>());
      expect(await peer.hear(me, await me.say(peer, 'reply')), 'reply');
      expect(await next('after'), 'after');
    });

    test('exactly 500 are no gap, and they still open', () async {
      await peerStarts(answered: true);
      final late = [
        for (var i = 0; i < 500; i++) await peer.say(me, 'late $i'),
      ];
      expect(await next('now'), 'now');
      expect(await hear(late.first), 'late 0');
      expect(await hear(late.last), 'late 499');
    });

    test('the first 501 of a new session: a gap, not "does not open"',
        () async {
      await peer.startSession(me, await me.bundle());
      for (var i = 0; i < 501; i++) {
        await peer.say(me, 'lost');
      }
      expect(await next('the first to come'), isA<MessageGapException>());
    });
  });

  test('a message whose key the limit dropped is lost each time it comes',
      () async {
    await peerStarts(answered: true);
    final held = [for (var i = 0; i < 700; i++) await peer.say(me, 'm$i')];
    expect(await hear(held[400]), 'm400');
    expect(await hear(held[699]), 'm699');
    for (var i = 0; i < 3; i++) {
      expect(await hear(held[0]), isA<MessageKeyEvictedException>());
      if (i == 1) await me.restart();
    }
    expect(await hear(held[650]), 'm650');
    expect(await hear(held[699]), isA<DuplicateMessageException>());
  });
}
