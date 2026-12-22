/// @file        signal_state_store_test.dart
/// @description The Signal state in a SignalStateStore: an operation returns once its step is committed. Failed and
///              unclear commits, a process killed at every commit boundary, operations beside a clear, and a random
///              model of traffic, faults and restarts.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - main(): the cases above
///  - _killedAtEveryCommit(): run an operation again and again, killed at one commit after the other
///  - _Scene: a device and a peer that have talked
///  - _Model: one random run — nothing sent or received is lost, nothing opens twice
library;

import 'dart:async';
import 'dart:math';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'identity_test_support.dart';
import 'memory_state_store.dart';
import 'signal_device.dart';

/// A device and a peer that have exchanged a message each way.
class _Scene {
  final SignalDevice me;
  final TestParty peer;
  _Scene(this.me, this.peer);

  static Future<_Scene> make() async {
    final me = await SignalDevice.make(), peer = await testPeer(1);
    await me.connect(peer);
    expect(await peer.hear(me, await me.say(peer, 'hello')), 'hello');
    expect(await me.hear(peer, await peer.say(me, 'hi')), 'hi');
    return _Scene(me, peer);
  }

  Future<void> restart() => me.restart();

  /// Both directions go on.
  Future<void> talk() async {
    if (!await me.signal.hasSession(peer.peerId, peer.deviceId)) {
      await me.connect(peer);
    }
    expect(await peer.hear(me, await me.say(peer, 'on')), 'on');
    expect(await me.hear(peer, await peer.say(me, 'and on')), 'and on');
  }

  /// [ciphertext], delivered again after a failure: it opens, or it was opened and its plaintext is kept.
  Future<void> delivered(
      Uint8List ciphertext, String text, Uint8List key) async {
    final got = await outcome(me.hear(peer, ciphertext, as: key));
    if (got == text) return;
    expect(
        got,
        anyOf(isA<DuplicateMessageException>(),
            isA<DuplicatePreKeyMessageException>()));
    expect(await me.kept(key), text);
  }
}

/// [run] in a new scene each time, killed before and after its first commit, its second, … Then the app starts again
/// and [check] looks at what is left, knowing how many commits had happened. Returns the number of commits [run] makes.
Future<int> _killedAtEveryCommit<T>({
  required Future<T> Function(_Scene scene) prepare,
  required Future<void> Function(_Scene scene, T prepared) run,
  required Future<void> Function(_Scene scene, T prepared, int commits) check,
}) async {
  final all = <int>[];
  for (final at in [Fault.write, Fault.afterCommit]) {
    for (var n = 0;; n++) {
      final scene = await _Scene.make();
      final prepared = await prepare(scene);
      final faults = scene.me.store..arm(at, after: n, kill: true);
      await Future.any([outcome(run(scene, prepared)), faults.killed]);
      final killed = faults.dead;
      await scene.restart();
      await check(
          scene, prepared, killed && at == Fault.afterCommit ? n + 1 : n);
      if (!killed) {
        all.add(n);
        break;
      }
    }
  }
  expect(all[0], all[1]);
  return all[0];
}

bool _deviceFailed(Object e) =>
    e is SignalStoreUnavailable || e is SignalNotReady;

/// One random run of a device with three peers: messages both ways out of order, resets of either side, a disk that
/// fails, kills, and several operations at once. A message not acknowledged is delivered again.
class _Model {
  final int seed;
  final Random random;
  final List<TestParty> peers;

  /// What the server hands out for this device: made once, it does not learn of later keys.
  final Map<String, dynamic> bundle;
  final List<Map<String, dynamic>> oneTimePreKeys;
  final SignalDevice me;

  _Model(this.seed, this.peers, this.me, this.bundle, this.oneTimePreKeys)
      : random = Random(seed);

  int messages = 0, restarts = 0, failures = 0, fromJournal = 0;
  int _resets = 0, _nextOneTimePreKey = 0;
  late final List<List<(int, String, Uint8List)>> toMe = [
    for (final _ in peers) []
  ];
  late final List<List<(String, Uint8List)>> toPeer = [
    for (final _ in peers) []
  ];
  final Set<String> sent = {}, received = {};
  final List<String> wrong = [];

  /// The parties of the other side do one thing at a time.
  late final List<Future<void>> _peerLanes = [
    for (final _ in peers) Future.value()
  ];
  Future<void> _atPeer(int i, Future<void> Function() run) =>
      _peerLanes[i] = _peerLanes[i].then((_) => run());

  /// The operations of a killed run never report: what they took is delivered again.
  int _run = 0;
  final List<(int, (int, String, Uint8List))> _taken = [];

  static Future<_Model> start(int seed) async {
    final peers = [for (var i = 1; i <= 3; i++) await testPeer(i)];
    final me = await SignalDevice.make();
    final keys = (await me.signal.generateOneTimePreKeys(1, 20)).keys;
    final model = _Model(seed, peers, me, await me.bundle(), keys);
    for (var i = 0; i < peers.length; i++) {
      if (i.isEven) {
        await me.connect(peers[i]);
        await model._say(i);
        await model._peerHears(i);
      } else {
        await peers[i].startSession(me, model._bundle());
        await model._peerSays(i);
        await model._hear(i);
      }
    }
    return model;
  }

  Map<String, dynamic> _bundle() => {
        ...bundle,
        if (_nextOneTimePreKey < oneTimePreKeys.length)
          'oneTimePreKey': oneTimePreKeys[_nextOneTimePreKey++],
      };

  Future<void> _restart() async {
    restarts++;
    _run++;
    for (final (i, m) in _taken) {
      toMe[i].add(m);
    }
    _taken.clear();
    await me.restart(load: false);
  }

  Future<void> _say(int i) async {
    final text = 's${messages++}', run = _run;
    try {
      if (!await me.signal.hasSession(peers[i].peerId, peers[i].deviceId)) {
        await me.connect(peers[i]);
      }
      final ciphertext = await me.say(peers[i], text);
      if (run == _run) toPeer[i].add((text, ciphertext));
    } catch (e) {
      if (run != _run) return;
      failures++;
      // A reset came between the two.
      if (!_deviceFailed(e) && !'$e'.contains('No session for')) {
        wrong.add('$seed send: $e');
      }
    }
  }

  Future<void> _hear(int i, {bool diesBeforeStored = false}) async {
    if (toMe[i].isEmpty) return;
    final message = toMe[i].removeAt(random.nextInt(min(6, toMe[i].length)));
    final (id, text, ciphertext) = message;
    final run = _run, key = envelopeKey(id);
    _taken.add((i, message));
    String got;
    try {
      got = await me.hear(peers[i], ciphertext, as: key);
      if (run != _run) return;
    } catch (e) {
      if (run != _run) return;
      if (_deviceFailed(e)) {
        failures++;
        _taken.removeWhere((t) => identical(t.$2.$3, ciphertext));
        toMe[i].add(message);
        return;
      }
      String? kept;
      try {
        kept = await me.kept(key);
      } catch (e) {
        if (run != _run) return;
        // The store went away between the two: it comes again.
        failures++;
        _taken.removeWhere((t) => identical(t.$2.$3, ciphertext));
        toMe[i].add(message);
        return;
      }
      if (run != _run) return;
      if (kept == null) {
        wrong.add('$seed lost $text: $e');
        _taken.removeWhere((t) => identical(t.$2.$3, ciphertext));
        return;
      }
      fromJournal++;
      got = kept;
    }
    _taken.removeWhere((t) => identical(t.$2.$3, ciphertext));
    if (got != text) wrong.add('$seed wrong text');
    if (diesBeforeStored) {
      toMe[i].add(message); // not acknowledged
      return;
    }
    received.add(text);
    me.signal.forgetOpened(key);
  }

  Future<void> _peerSays(int i) => _atPeer(i, () async {
        final text = 'r${messages++}';
        sent.add(text);
        toMe[i].add((messages, text, await peers[i].say(me, text)));
      });

  Future<void> _peerHears(int i) => _atPeer(i, () async {
        if (toPeer[i].isEmpty) return;
        final (text, ciphertext) =
            toPeer[i].removeAt(random.nextInt(min(6, toPeer[i].length)));
        final got = await outcome(peers[i].hear(me, ciphertext));
        if (got != text) wrong.add('$seed the peer cannot open $text: $got');
      });

  Future<void> _reset(int i) async {
    if (_resets++ >= 6) return;
    if (random.nextBool()) {
      final e = await outcome(() async {
        await me.signal.archiveSessionsOf(peers[i].peerId);
        await me.connect(peers[i]);
      }());
      if (e == null) return;
      failures++;
      if (!_deviceFailed(e)) wrong.add('$seed reset: $e');
    } else {
      await _atPeer(i, () async {
        await peers[i].signal.archiveSession(me.peerId, me.deviceId);
        await peers[i].startSession(me, _bundle());
      });
    }
  }

  Future<void> _step() {
    final i = random.nextInt(peers.length);
    return switch (random.nextInt(12)) {
      0 || 1 || 2 => _say(i),
      3 || 4 || 5 => _peerSays(i),
      6 || 7 || 8 => _hear(i, diesBeforeStored: random.nextInt(5) == 0),
      9 || 10 => _peerHears(i),
      _ => _reset(i),
    };
  }

  static const _places = [
    Fault.write,
    Fault.write,
    Fault.afterCommit,
    Fault.read
  ];

  Future<void> run(int steps) async {
    for (var s = 0; s < steps; s++) {
      if (random.nextInt(4) == 0) {
        me.store.arm(_places[random.nextInt(4)],
            after: random.nextInt(5),
            times: 1 + random.nextInt(3),
            kill: random.nextInt(3) == 0);
      }
      await Future.any([
        Future.wait([for (var k = random.nextInt(5); k >= 0; k--) _step()]),
        me.store.killed,
      ]).timeout(const Duration(seconds: 20));
      if (me.store.dead || random.nextInt(25) == 0) {
        await _restart();
      } else if (random.nextInt(3) == 0) {
        me.store.disarm();
      }
    }
    await _restart();
    // Everything on its way arrives, and every conversation goes on.
    for (var i = 0; i < peers.length; i++) {
      while (toPeer[i].isNotEmpty) {
        await _peerHears(i);
      }
      for (var tries = 0; toMe[i].isNotEmpty && tries < 400; tries++) {
        await _hear(i);
      }
      if (toMe[i].isNotEmpty) {
        wrong.add('$seed ${toMe[i].length} messages never opened');
      }
      await _say(i);
      await _peerHears(i);
      await _peerSays(i);
      await _hear(i);
    }
    final missing = sent.difference(received);
    if (missing.isNotEmpty) wrong.add('$seed never received: $missing');
  }
}

/// An identity store whose reads for one account wait.
class _SlowStorage extends InMemoryVerifiedIdentityStore {
  String? slowFor;
  final Completer<void> release = Completer<void>();

  @override
  Future<VerifiedIdentityRecord?> readRecord(String peerId,
      {bool fresh = false}) async {
    if (slowFor == peerId) await release.future;
    return super.readRecord(peerId, fresh: fresh);
  }
}

void main() {
  tearDown(TrustedTime.reset);

  group('a commit that fails', () {
    const places = [Fault.write, Fault.afterCommit];

    for (final at in places) {
      test('${at.name}: a send gives no ciphertext, the next one opens',
          () async {
        final s = await _Scene.make();
        s.me.store.arm(at);
        await expectLater(
            s.me.say(s.peer, 'lost'), throwsA(isA<SignalStoreUnavailable>()));
        expect(s.me.store.fired, 1);
        await s.talk();
        await s.restart();
        await s.talk();
      });

      test('${at.name}: a message is not opened, and not lost', () async {
        final s = await _Scene.make();
        final ciphertext = await s.peer.say(s.me, 'once'), key = envelopeKey(1);
        s.me.store.arm(at);
        await expectLater(s.me.hear(s.peer, ciphertext, as: key),
            throwsA(isA<SignalStoreUnavailable>()));
        expect(await s.me.kept(key), at == Fault.afterCommit ? 'once' : isNull,
            reason: 'the store is asked again');
        final again = await outcome(s.me.hear(s.peer, ciphertext, as: key));
        if (at == Fault.afterCommit) {
          expect(again, isA<DuplicateMessageException>());
          expect(await s.me.kept(key), 'once');
        } else {
          expect(again, 'once');
        }
        await s.talk();
      });

      test(
          '${at.name}: a first message with a one-time prekey opens the next time, and spends the key once',
          () async {
        final peer = await testPeer(1), key = envelopeKey(1);
        final me = await SignalDevice.make();
        final keys = (await me.signal.generateOneTimePreKeys(1, 2)).keys;
        await peer.startSession(me, await me.bundle(oneTimePreKey: keys.first));
        final ciphertext = await peer.say(me, 'first');
        me.store.arm(at);
        await expectLater(me.hear(peer, ciphertext, as: key),
            throwsA(isA<SignalStoreUnavailable>()));
        final again = await outcome(me.hear(peer, ciphertext, as: key));
        if (at == Fault.afterCommit) {
          expect(
              again,
              isA<DuplicatePreKeyMessageException>()
                  .having((e) => e.alreadySeen, 'alreadySeen', isTrue));
          expect(await me.kept(key), 'first');
        } else {
          expect(again, 'first');
        }
        // Another account cannot use the key again.
        final other = await testPeer(2);
        await other.startSession(
            me, await me.bundle(oneTimePreKey: keys.first));
        expect(await outcome(me.hear(other, await other.say(me, 'x'))),
            isA<SignalProtocolException>());
        expect(me.rows(StateKind.opk).keys, ['2']);
        expect(await me.hear(peer, await peer.say(me, 'second')), 'second');
        expect(await peer.hear(me, await me.say(peer, 'reply')), 'reply');
      });

      test('${at.name}: a session is made the next time, once', () async {
        final peer = await testPeer(1);
        final me = await SignalDevice.make();
        me.store.arm(at);
        await expectLater(
            me.connect(peer), throwsA(isA<SignalStoreUnavailable>()));
        expect(await me.signal.hasSession(peer.peerId, peer.deviceId),
            at == Fault.afterCommit);
        if (at != Fault.afterCommit) await me.connect(peer);
        expect(me.activeWith(peer), 1);
        expect(await peer.hear(me, await me.say(peer, 'x')), 'x');
      });
    }

    test(
        'the records cannot be read again either: the operations wait for the disk, then go on',
        () async {
      final s = await _Scene.make();
      final ciphertext = await s.peer.say(s.me, 'once'), key = envelopeKey(1);
      s.me.store.arm(Fault.afterCommit);
      await expectLater(s.me.hear(s.peer, ciphertext, as: key),
          throwsA(isA<SignalStoreUnavailable>()));
      s.me.store.arm(Fault.read, times: 2);
      await expectLater(s.me.hear(s.peer, ciphertext, as: key),
          throwsA(isA<SignalStoreUnavailable>()));
      await expectLater(
          s.me.say(s.peer, 'x'), throwsA(isA<SignalStoreUnavailable>()));
      await s.delivered(ciphertext, 'once', key);
      await s.talk();
    });

    test(
        'the state cannot be read at the start: not ready, nothing changed, ready the next time',
        () async {
      final s = await _Scene.make();
      await s.me.restart(load: false);
      final before = s.me.rows(StateKind.session);
      s.me.store.arm(Fault.read, times: 2);
      await expectLater(s.me.signal.load(), throwsA(isA<SignalNotReady>()));
      expect(s.me.signal.isLoaded, isFalse);
      await expectLater(s.me.say(s.peer, 'x'), throwsA(isA<SignalNotReady>()));
      expect(s.me.rows(StateKind.session), before);
      await s.talk();
      expect(s.me.signal.isLoaded, isTrue);
    });
  });

  group('killed at every commit', () {
    test('a send', () async {
      final commits = await _killedAtEveryCommit(
        prepare: (_) async {},
        run: (s, _) async => s.me.say(s.peer, 'never left'),
        check: (s, _, commits) => s.talk(),
      );
      expect(commits, 1);
    });

    test('a message', () async {
      final commits = await _killedAtEveryCommit(
        prepare: (s) => s.peer.say(s.me, 'once'),
        run: (s, ciphertext) async =>
            s.me.hear(s.peer, ciphertext, as: envelopeKey(1)),
        check: (s, ciphertext, commits) async {
          expect(await s.me.kept(envelopeKey(1)),
              commits == 1 ? isNotNull : isNull);
          await s.delivered(ciphertext, 'once', envelopeKey(1));
          await s.talk();
        },
      );
      expect(commits, 1);
    });

    test('a first message with a one-time prekey', () async {
      final commits = await _killedAtEveryCommit(
        prepare: (s) async {
          final keys = (await s.me.signal.generateOneTimePreKeys(1, 1)).keys;
          await s.peer.signal.archiveSession(s.me.peerId, s.me.deviceId);
          await s.peer
              .startSession(s.me, await s.me.bundle(oneTimePreKey: keys.first));
          return s.peer.say(s.me, 'first');
        },
        run: (s, ciphertext) async =>
            s.me.hear(s.peer, ciphertext, as: envelopeKey(1)),
        check: (s, ciphertext, commits) async {
          expect(s.me.rows(StateKind.opk), hasLength(1 - commits));
          await s.delivered(ciphertext, 'first', envelopeKey(1));
          expect(s.me.rows(StateKind.opk), isEmpty);
          expect(s.me.basesOf(s.peer), hasLength(1));
          await s.talk();
        },
      );
      expect(commits, 1);
    });

    test('a new session', () async {
      final commits = await _killedAtEveryCommit(
        prepare: (_) => testPeer(2),
        run: (s, other) => s.me.connect(other),
        check: (s, other, commits) async {
          expect(await s.me.signal.hasSession(other.peerId, other.deviceId),
              commits == 1);
          if (commits == 0) await s.me.connect(other);
          expect(await other.hear(s.me, await s.me.say(other, 'x')), 'x');
          await s.talk();
        },
      );
      expect(commits, 1);
    });

    test('a session reset: what is on its way to the old session still opens',
        () async {
      final commits = await _killedAtEveryCommit(
        prepare: (s) => s.peer.say(s.me, 'on its way'),
        run: (s, _) async {
          await s.me.signal.archiveSessionsOf(s.peer.peerId);
          await s.me.connect(s.peer);
        },
        check: (s, ciphertext, commits) async {
          expect(s.me.activeWith(s.peer), commits == 1 ? 0 : 1);
          expect(await s.me.hear(s.peer, ciphertext), 'on its way');
          await s.talk();
        },
      );
      expect(commits, 2, reason: 'the archive, then the new session');
    });

    test(
        'sessions put aside: the same, and their first message makes no session again',
        () async {
      final commits = await _killedAtEveryCommit(
        prepare: (s) async {
          final other = await testPeer(2);
          await other.startSession(s.me, await s.me.bundle());
          final first = await other.say(s.me, 'first');
          expect(await s.me.hear(other, first), 'first');
          return (other, first, await other.say(s.me, 'on its way'));
        },
        run: (s, p) => s.me.signal.archiveSessionsOf(p.$1.peerId),
        check: (s, p, commits) async {
          final (other, first, late) = p;
          expect(await s.me.signal.hasSession(other.peerId, other.deviceId),
              commits == 0);
          final copy = await outcome(s.me.hear(other, first));
          expect(
              copy,
              isA<DuplicatePreKeyMessageException>()
                  .having((e) => e.alreadySeen, 'alreadySeen', isTrue));
          expect(await s.me.hear(other, late), 'on its way');
          expect(await s.me.signal.hasSession(other.peerId, other.deviceId),
              commits == 0);
          await s.talk();
        },
      );
      expect(commits, 1);
    });

    test('a clear of all sessions: all of them, or none', () async {
      final commits = await _killedAtEveryCommit(
        prepare: (s) async {
          for (var i = 2; i < 5; i++) {
            await s.me.connect(await testPeer(i));
          }
        },
        run: (s, _) => s.me.signal.clearAllSessions(),
        check: (s, _, commits) async {
          expect(s.me.rows(StateKind.session), hasLength(commits == 1 ? 0 : 4));
          expect(s.me.rows(StateKind.spk), hasLength(1));
        },
      );
      expect(commits, 1);
    });
  });

  test('what is stored is what the next run has', () async {
    final s = await _Scene.make();
    final late = await s.peer.say(s.me, 'late');
    expect(
        await s.me
            .hear(s.peer, await s.peer.say(s.me, 'now'), as: envelopeKey(1)),
        'now');
    final other = await testPeer(2);
    await other.startSession(s.me, await s.me.bundle());
    final first = await other.say(s.me, 'first'),
        second = await other.say(s.me, 'second');
    expect(await s.me.hear(other, first), 'first');
    await s.me.signal.archiveSessionsOf(other.peerId);
    final before = [for (final kind in _kinds) s.me.rows(kind)];

    await s.restart();
    expect([for (final kind in _kinds) s.me.rows(kind)], before);
    expect(await s.me.kept(envelopeKey(1)), 'now');
    expect(await s.me.hear(s.peer, late), 'late');
    expect(await s.me.hear(other, second), 'second');
    expect(await outcome(s.me.hear(other, first)),
        isA<DuplicatePreKeyMessageException>());
    expect(s.me.signal.getRemoteIdentityKey(other.peerId), other.identityKey);

    // Its result is stored: the plaintext goes, from the database too.
    expect(s.me.signal.forgetOpened(envelopeKey(1)), isTrue);
    await settle();
    expect(s.me.rows(StateKind.opened), isEmpty);
    await s.restart();
    expect(await s.me.kept(envelopeKey(1)), isNull);
  });

  group('operations beside each other', () {
    test('forty sends at once to two peers: each opens, in any order',
        () async {
      final a = await testPeer(1), b = await testPeer(2);
      final me = await SignalDevice.make();
      await me.connect(a);
      await me.connect(b);
      final all = await Future.wait(
          [for (var i = 0; i < 40; i++) me.say(i.isEven ? a : b, 'm$i')]);
      for (var i = 39; i >= 0; i--) {
        expect(await (i.isEven ? a : b).hear(me, all[i]), 'm$i');
      }
    });

    test('a slow operation holds back its own peer only', () async {
      final storage = _SlowStorage(),
          a = await testPeer(1),
          b = await testPeer(2);
      final me = await SignalDevice.make(identities: storage);
      await me.connect(a);
      await me.connect(b);
      storage.slowFor = a.peerId;
      final order = <String>[];
      final slow = [
        for (final text in ['1', '2'])
          me.say(a, text).then((c) {
            order.add(text);
            return c;
          }),
      ];
      expect(
          await b.hear(
              me, await me.say(b, 'x').timeout(const Duration(seconds: 5))),
          'x');
      expect(order, isEmpty);
      storage.release.complete();
      final sent = await Future.wait(slow);
      expect(order, ['1', '2']);
      expect([for (final c in sent) await a.hear(me, c)], ['1', '2']);
    });

    test('two first messages cannot both use a one-time prekey', () async {
      final a = await testPeer(1), b = await testPeer(2);
      final me = await SignalDevice.make();
      final key = (await me.signal.generateOneTimePreKeys(1, 1)).keys.single;
      for (final p in [a, b]) {
        await p.startSession(me, await me.bundle(oneTimePreKey: key));
      }
      final got = await Future.wait([
        for (final p in [a, b]) outcome(me.hear(p, await p.say(me, 'x'))),
      ]);
      expect(got.whereType<String>(), hasLength(1));
      expect(got.whereType<SignalProtocolException>(), hasLength(1));
    });

    test(
        'a clear waits for the running operations, and those after it find nothing',
        () async {
      final s = await _Scene.make();
      final running = [
        for (var i = 0; i < 10; i++) outcome(s.me.say(s.peer, 'm$i'))
      ];
      final clearing = s.me.signal.clearAllSessions();
      final after = [
        for (var i = 0; i < 4; i++) outcome(s.me.say(s.peer, 'n$i'))
      ];
      await clearing.timeout(const Duration(seconds: 10));
      expect(
          (await Future.wait(running)).whereType<Uint8List>(), hasLength(10));
      expect((await Future.wait(after)).whereType<SignalProtocolException>(),
          hasLength(4));
      for (final kind in [
        StateKind.session,
        StateKind.archive,
        StateKind.opened
      ]) {
        expect(s.me.rows(kind), isEmpty, reason: kind);
      }
      await s.me.connect(s.peer);
      expect(await s.peer.hear(s.me, await s.me.say(s.peer, 'new')), 'new');
    });

    test(
        'close: the running operations end, later ones are refused, nothing is written after it',
        () async {
      final s = await _Scene.make();
      final running = [
        for (var i = 0; i < 5; i++) outcome(s.me.say(s.peer, 'm$i'))
      ];
      final generation = s.me.store.generation;
      final closing = s.me.signal.close();
      await closing.timeout(const Duration(seconds: 10));
      final commits = s.me.store.commits;
      // Those that had not begun yet are refused, not run after it.
      for (final result in await Future.wait(running)) {
        expect(result, anyOf(isA<Uint8List>(), isA<SignalNotReady>()));
      }
      expect(s.me.store.commits, commits);
      // What was computed before it is not written after it either.
      await expectLater(
          s.me.store.apply(StateBatch()..put(StateKind.meta, 'x', 'y'),
              generation: generation),
          throwsA(isA<SignalStoreUnavailable>()
              .having((e) => e.cause, 'cause', isA<StaleSignalGeneration>())));
      await expectLater(s.me.say(s.peer, 'x'), throwsA(isA<SignalNotReady>()));
      await expectLater(s.me.connect(s.peer), throwsA(isA<SignalNotReady>()));
      await expectLater(
          s.me.signal.generateSignedPreKey(9), throwsA(isA<SignalNotReady>()));
      await expectLater(
          s.me.signal.clearAllSessions(), throwsA(isA<SignalNotReady>()));
      expect(s.me.store.commits, commits);
    });
  });

  test(
      'random traffic, faults, kills and restarts: nothing lost, nothing opened twice',
      () async {
    var messages = 0, restarts = 0, failures = 0, fromJournal = 0;
    for (var seed = 1; seed <= 12; seed++) {
      final model = await _Model.start(seed);
      await model.run(100);
      expect(model.wrong, isEmpty);
      messages += model.messages;
      restarts += model.restarts;
      failures += model.failures;
      fromJournal += model.fromJournal;
    }
    // The runs met what they are for.
    expect(messages, greaterThan(1000));
    expect(restarts, greaterThan(50));
    expect(failures, greaterThan(100));
    expect(fromJournal, greaterThan(20));
  }, timeout: const Timeout(Duration(minutes: 3)));
}

const _kinds = [
  StateKind.session, StateKind.archive, StateKind.base, StateKind.remote,
  StateKind.spk, StateKind.opk, //
  StateKind.opened, StateKind.meta,
];
