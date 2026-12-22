/// @file        signal_limits_test.dart
/// @description What the Signal state keeps and for how long: the limits under an
///              attack and with honest peers, a base key in all its spellings, and what goes by age when the phone's clock or
///              the server's is wrong.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - main(): the cases above
///  - _spellings(): the 16 keys that give one X25519 result
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:dart_signal_protocol/src/signal_state_records.dart';
import 'package:test/test.dart';

import 'identity_test_support.dart';
import 'signal_device.dart';

final BigInt _p = (BigInt.one << 255) - BigInt.from(19);
final BigInt _a = BigInt.from(486662);

BigInt _inverse(BigInt x) => x.modPow(_p - BigInt.two, _p);

/// The v of the curve point with [u].
BigInt _vOf(BigInt u) {
  final n = (((u * u + _a * u + BigInt.one) % _p) * u) % _p;
  final r = n.modPow((_p + BigInt.from(3)) >> 3, _p);
  return (r * r) % _p == n
      ? r
      : (r * BigInt.two.modPow((_p - BigInt.one) >> 2, _p)) % _p;
}

/// The u-coordinates of P + T for the eight points T of small order, each with and without bit 255: X25519 clears both.
List<Uint8List> _spellings(Uint8List key) {
  var u = BigInt.zero;
  for (final byte in key.reversed) {
    u = (u << 8) | BigInt.from(byte);
  }
  final v = _vOf(u), all = {u, _inverse(u)}; // 1/u: T of order 2
  for (final tu in [
    BigInt.one,
    BigInt.parse(
        '325606250916557431795983626356110631294008115727848805560023387167927233504'),
    BigInt.parse(
        '39382357235489614581723060781553021112529911719440698176882885853963445705823'),
  ]) {
    final tv = _vOf(tu);
    for (final signed in [tv, _p - tv]) {
      final slope = ((signed - v) * _inverse(tu - u)) % _p;
      all.add((slope * slope - _a - u - tu) % _p);
    }
  }
  return [
    for (final x in all)
      for (final top in [0, 0x80])
        Uint8List.fromList([
          for (var i = 0; i < 32; i++)
            ((x >> (8 * i)) & BigInt.from(255)).toInt()
        ])
          ..[31] |= top,
  ];
}

/// Knows which accounts the user chose.
class _Identities extends InMemoryVerifiedIdentityStore {
  final Set<String> vouched = {};

  @override
  Future<bool> isVouched(String peerId) async => vouched.contains(peerId);
}

const Duration _day = Duration(days: 1);

void main() {
  late _Identities identities;
  late SignalDevice me;
  late Map<String, dynamic> bundle;

  setUp(() async {
    identities = _Identities();
    me = await SignalDevice.make(identities: identities);
    bundle = await me.bundle();
  });
  tearDown(TrustedTime.reset);

  Future<void> restart() => me.restart();
  Future<Object?> hear(TestParty p, Uint8List c) => outcome(me.hear(p, c));

  /// The peer starts over with this device.
  Future<void> renew(TestParty p) async {
    await p.signal.archiveSession(me.peerId, me.deviceId);
    await p.startSession(me, bundle);
  }

  /// Skipped keys of [p]'s archived sessions and kept states.
  int skippedAside(TestParty p) {
    final archive = me.rows(StateKind.archive)['${p.peerId}:${p.deviceId}'];
    return [
      for (final b in me.basesOf(p))
        skippedKeysIn(b['sessionJson'] as Map<String, dynamic>?),
      if (archive != null)
        for (final a in jsonDecode(archive) as List)
          skippedKeysIn((a as Map)['sessionJson'] as Map<String, dynamic>),
    ].fold(0, (a, b) => a + b);
  }

  void insertBase(String peerId, Map<String, dynamic> record) =>
      me.insert(StateKind.base, '$peerId:${record['hash']}', jsonEncode(record),
          peer: peerId);

  group('one account', () {
    test(
        'thirty first messages, each 500 ahead: what is kept stays small, the talk goes on',
        () async {
      final peer = await testPeer(1);
      for (var i = 0; i < 30; i++) {
        await renew(peer);
        late Uint8List last;
        for (var n = 0; n < 500; n++) {
          last = await peer.say(me, 'x');
        }
        expect(await me.hear(peer, last), 'x');
        if (i.isEven) await me.signal.archiveSessionsOf(peer.peerId);
      }
      expect(
          me.activeWith(peer), lessThanOrEqualTo(SignalLimits.activePerDevice));
      expect(me.archivedWith(peer),
          lessThanOrEqualTo(SignalLimits.archivedPerDevice));
      expect(
          me.statesOf(peer), lessThanOrEqualTo(SignalLimits.statesPerAccount));
      expect(skippedAside(peer),
          inInclusiveRange(1, SignalLimits.skippedPerAccount));
      expect(me.basesOf(peer), hasLength(30), reason: 'the hashes stay');
      final bytes =
          me.store.records.values.fold(0, (n, r) => n + r.value.length);
      expect(bytes, lessThan(1 << 20));
      expect(await peer.hear(me, await me.say(peer, 'on')), 'on');
      expect(await me.hear(peer, await peer.say(me, 'and on')), 'and on');
    });

    test(
        '2,000 base keys: a new first message is refused, the talk, other accounts and later days go on',
        () async {
      final start = DateTime.utc(2026, 12, 22, 12);
      setTestTime(start);
      final peer = await testPeer(1), other = await testPeer(2);
      await renew(peer);
      final first = await peer.say(me, 'first');
      expect(await me.hear(peer, first), 'first');
      for (var i = 2; i < SignalLimits.baseKeysPerAccount; i++) {
        insertBase(peer.peerId, {
          'hash': i.toRadixString(16).padLeft(64, '0'),
          'device': peer.deviceId,
          'createdAt': start.millisecondsSinceEpoch,
        });
      }
      await restart();
      await renew(peer);
      expect(
          await hear(peer, await peer.say(me, 'the last one')), 'the last one');
      expect(me.basesOf(peer), hasLength(2000));

      await renew(peer);
      final refused = await peer.say(me, 'one more');
      for (var i = 0; i < 2; i++) {
        expect(
            await hear(peer, refused),
            isA<SignalProtocolException>()
                .having((e) => e.code, 'code', prekeyNotDecryptedCode));
      }
      expect(await hear(peer, first), isA<DuplicatePreKeyMessageException>());
      expect(me.basesOf(peer), hasLength(2000));
      await other.startSession(me, bundle);
      expect(await hear(other, await other.say(me, 'x')), 'x');

      setTestTime(start.add(const Duration(days: 17)));
      await me.signal.sweep();
      expect(me.basesOf(peer), isEmpty);
      expect(await hear(peer, refused), 'one more');
    });

    test('its limits are its own: another account keeps what it has', () async {
      final quiet = await testPeer(1), loud = await testPeer(2);
      await quiet.startSession(me, bundle);
      final late = await quiet.say(me, 'late');
      expect(await me.hear(quiet, await quiet.say(me, 'x')), 'x');
      await me.signal.archiveSessionsOf(quiet.peerId);
      for (var i = 0; i < 30; i++) {
        await renew(loud);
        expect(await me.hear(loud, await loud.say(me, 'x')), 'x');
      }
      expect(me.statesOf(loud), SignalLimits.statesPerAccount);
      expect(await hear(quiet, late), 'late');
    });
  });

  group('an honest peer loses nothing', () {
    for (final (n, order) in [
      (21, 'shuffled'),
      (60, 'in order'),
      (60, 'newest first')
    ]) {
      test(
          '$n sessions made while this device was away, three messages each, $order',
          () async {
        final peer = await testPeer(1);
        var all = <(String, Uint8List)>[];
        for (var i = 0; i < n; i++) {
          await renew(peer);
          for (var k = 0; k < 3; k++) {
            all.add(('$i.$k', await peer.say(me, '$i.$k')));
          }
        }
        if (order == 'shuffled') all.shuffle(Random(7));
        if (order == 'newest first') all = all.reversed.toList();
        for (final (text, ciphertext) in all) {
          expect(await hear(peer, ciphertext), text);
        }
      });
    }

    test('four sessions put aside, each still waiting for 250 messages',
        () async {
      final peer = await testPeer(1), late = <Uint8List>[];
      for (var i = 0; i < 4; i++) {
        await renew(peer);
        for (var n = 0; n < 250; n++) {
          late.add(await peer.say(me, 'late'));
        }
        expect(await me.hear(peer, await peer.say(me, 'x')), 'x');
        await me.signal.archiveSessionsOf(peer.peerId);
      }
      for (final ciphertext in late) {
        expect(await hear(peer, ciphertext), 'late');
      }
    });

    test(
        'both sides start again and again at once: the messages of every session open',
        () async {
      final peer = await testPeer(1);
      for (var i = 0; i < 12; i++) {
        await me.connect(peer);
        await renew(peer);
        final mine = await me.say(peer, 'mine $i'),
            theirs = await peer.say(me, 'theirs $i');
        expect(await peer.hear(me, mine), 'mine $i');
        expect(await hear(peer, theirs), 'theirs $i');
      }
      expect(
          me.activeWith(peer), lessThanOrEqualTo(SignalLimits.activePerDevice));
    });
  });

  group('the whole device', () {
    /// [n] states of [peerId], as rows: copies of [state] with hashes of their own.
    void insertStates(String peerId, int n, Map<String, dynamic> state) {
      for (var i = 0; i < n; i++) {
        insertBase(peerId, {
          ...state,
          'hash': baseKeyHash(utf8.encode('$peerId $i')),
          'createdAt': 1000 + i
        });
      }
    }

    int statesIn(String peerId) => me.store
        .of(StateKind.base)
        .where((r) =>
            r.peer == peerId &&
            (jsonDecode(r.value) as Map)['sessionJson'] != null)
        .length;
    int allStates() => me
        .rows(StateKind.base)
        .values
        .where((v) => (jsonDecode(v) as Map)['sessionJson'] != null)
        .length;

    /// A real kept state, and the late message it opens.
    Future<(TestParty, Uint8List, Map<String, dynamic>)> kept(int i) async {
      final peer = await testPeer(i);
      await peer.startSession(me, bundle);
      final late = await peer.say(me, 'late');
      expect(await me.hear(peer, await peer.say(me, 'x')), 'x');
      for (var k = 0; k < SignalLimits.activePerDevice; k++) {
        await renew(peer);
        expect(await me.hear(peer, await peer.say(me, 'x')), 'x');
      }
      return (
        peer,
        late,
        me.basesOf(peer).singleWhere((b) => b['sessionJson'] != null)
      );
    }

    String account(int i) => 'snow${i.toRadixString(16).padLeft(32, '0')}';

    test(
        'over 500 states: accounts not vouched for lose theirs first, those with the most before others',
        () async {
      final (friend, late, state) = await kept(1);
      identities.vouched.add(friend.peerId);
      insertStates(friend.peerId, 15, state); // older than any other
      for (var i = 0; i < 31; i++) {
        insertStates(account(i), 16, state);
      }
      insertStates(account(31), 4, state);
      await restart();
      expect(allStates(), 516);

      // With operations running beside it.
      final results = await Future.wait([
        for (var i = 0; i < 5; i++) outcome(me.say(friend, 'before')),
        me.signal.sweep().then((_) => 'swept'),
        for (var i = 0; i < 5; i++) outcome(me.say(friend, 'after')),
      ]).timeout(const Duration(seconds: 20));
      expect(
          results.where((r) => r is Uint8List || r == 'swept'), hasLength(11));

      expect(allStates(), SignalLimits.statesPerDevice);
      expect(statesIn(friend.peerId), 16);
      expect(statesIn(account(31)), 4, reason: 'it has the fewest');
      for (var i = 0; i < 31; i++) {
        expect(statesIn(account(i)), inInclusiveRange(15, 16));
      }
      expect(me.rows(StateKind.base).length, 6 + 15 + 31 * 16 + 4,
          reason: 'the hashes stay');
      expect(await hear(friend, late), 'late');
      await restart();
      expect(allStates(), SignalLimits.statesPerDevice);
    });

    test('an account vouched for loses states only when no other has any',
        () async {
      final (friend, _, state) = await kept(1);
      identities.vouched.add(friend.peerId);
      for (var i = 0; i < 32; i++) {
        identities.vouched.add(account(i));
        insertStates(account(i), 16, state);
      }
      insertStates(account(40), 3, state);
      await restart();
      await me.signal.sweep();
      expect(allStates(), SignalLimits.statesPerDevice);
      expect(statesIn(account(40)), 0);
      expect(statesIn(friend.peerId), 1);
    });

    test(
        'states of the runs before count: the operation that goes over 500 is followed by a sweep',
        () async {
      final (_, _, state) = await kept(1);
      for (var i = 0; i < 31; i++) {
        insertStates(account(i), 16, state);
      }
      await restart();
      expect(allStates(), 497);
      await kept(2);
      final (peer, _, _) = await kept(3);
      for (var i = 0; i < 6; i++) {
        await renew(peer);
        expect(await me.hear(peer, await peer.say(me, 'x')), 'x');
      }
      await settle(200);
      expect(allStates(), lessThanOrEqualTo(SignalLimits.statesPerDevice));
    });
  });

  group('a base key in another spelling is the same base key', () {
    test(
        'the 16 spellings have one name, other keys have others, a point of small order has none',
        () {
      final key = X25519KeyPair.generate().publicKey, all = _spellings(key);
      expect({for (final k in all) hexLower(k)}, hasLength(16));
      final scalar = Uint8List.fromList(List.filled(32, 77));
      expect({for (final k in all) hexLower(x25519Dh(scalar, k))}, hasLength(1),
          reason: 'control: one X25519 result');
      expect({for (final k in all) baseKeyPoint(k)}, {baseKeyPoint(key)});
      expect(baseKeyPoint(X25519KeyPair.generate().publicKey),
          isNot(baseKeyPoint(key)));
      expect(baseKeyPoint(Uint8List(32)), isNull);
      expect(baseKeyPoint(Uint8List(32)..[0] = 1), isNull);
    });

    for (final state in [
      'active',
      'archived',
      'kept under its base key',
      'gone, its hash is left'
    ]) {
      test('its session $state', () async {
        setTestTime(DateTime.utc(2026, 12, 22, 12));
        final peer = await testPeer(1);
        await renew(peer);
        final message = await peer.say(me, 'pay 100');
        expect(await me.hear(peer, message), 'pay 100');
        if (state != 'active') await me.signal.archiveSessionsOf(peer.peerId);
        if (state.startsWith('kept') || state.startsWith('gone')) {
          setTestTime(DateTime.utc(2026, 12, 22, 14));
          await me.signal.sweep();
          expect((me.archivedWith(peer), me.statesOf(peer)), (0, 1));
        }
        if (state.startsWith('gone')) {
          for (final MapEntry(:key, :value)
              in me.rows(StateKind.base).entries) {
            me.insert(StateKind.base, key,
                jsonEncode((jsonDecode(value) as Map)..remove('sessionJson')),
                peer: peer.peerId);
          }
          await restart();
          expect(me.statesOf(peer), 0);
        }
        final json = jsonDecode(utf8.decode(message)) as Map<String, dynamic>;
        final active = me.activeWith(peer);
        for (final k
            in _spellings(hexToBytesStrict(json['ephemeralKey'] as String))) {
          final copy =
              utf8.encode(jsonEncode({...json, 'ephemeralKey': hexLower(k)}));
          expect(
              await hear(peer, copy),
              isA<DuplicatePreKeyMessageException>()
                  .having((e) => e.alreadySeen, 'alreadySeen', isTrue));
        }
        expect(me.basesOf(peer), hasLength(1));
        expect(me.activeWith(peer), active);
      });
    }
  });

  group('by age', () {
    final start = DateTime.utc(2026, 12, 22, 12);

    /// The clocks, from [start]. [server] null: not seen in this run.
    void clocks(Duration phone, Duration? server) {
      TrustedTime.reset();
      TrustedTime.phone = () => start.add(phone);
      if (server != null) {
        TrustedTime.sawServer(start.add(server).millisecondsSinceEpoch);
      }
    }

    void both(Duration at) => clocks(at, at);

    /// The state of a peer with a session [where], and a message to it that is late.
    Future<(TestParty, Uint8List)> withLate(String where) async {
      final peer = await testPeer(1);
      await renew(peer);
      expect(await me.hear(peer, await peer.say(me, 'first')), 'first');
      final late = await peer.say(me, 'late');
      expect(await me.hear(peer, await peer.say(me, 'now')), 'now');
      if (where != 'active') await me.signal.archiveSessionsOf(peer.peerId);
      if (where == 'kept') {
        both(const Duration(hours: 2));
        await me.signal.sweep();
        expect((me.archivedWith(peer), me.statesOf(peer)), (0, 1));
      }
      return (peer, late);
    }

    for (final where in ['active', 'archived', 'kept']) {
      test(
          'the key of a message that did not come, its session $where: 8 days, then the message is lost, not a copy',
          () async {
        both(Duration.zero);
        final (peer, late) = await withLate(where);
        both(const Duration(days: 7, hours: 23));
        await me.signal.sweep();
        await restart();
        both(const Duration(days: 8, minutes: 1));
        // Its age counts at once where the session is used, and everywhere with the sweep.
        await me.signal.sweep();
        final gone = await hear(peer, late);
        expect(gone, isA<MessageKeyEvictedException>());
        final [json] = [
          for (final v in me.rows(StateKind.session).values)
            ...jsonDecode(v) as List,
          for (final b in me.basesOf(peer))
            if (b['sessionJson'] != null) b['sessionJson'],
        ];
        expect((json as Map)['skippedKeys'], isEmpty);
        expect(await hear(peer, late), isA<MessageKeyEvictedException>(),
            reason: 'and the next time too');
        await restart();
        expect(await hear(peer, late), isA<MessageKeyEvictedException>());
      });

      test('it opens on the eighth day, its session $where', () async {
        both(Duration.zero);
        final (peer, late) = await withLate(where);
        both(const Duration(days: 7, hours: 23));
        await me.signal.sweep();
        await restart();
        expect(await hear(peer, late), 'late');
      });
    }

    test(
        'a key kept by the first message of a session is dated in the same commit',
        () async {
      final peer = await testPeer(1);
      await renew(peer);
      await peer.say(me, 'late');
      expect(await me.hear(peer, await peer.say(me, 'now')), 'now');
      final [session] =
          jsonDecode(me.rows(StateKind.session).values.single) as List;
      expect(((session as Map)['skippedAt'] as Map?)?.keys,
          (session['skippedKeys'] as Map).keys);
    });

    /// Everything that goes by age, once each.
    Future<TestParty> everything() async {
      final (peer, _) = await withLate('active');
      expect(
          await me.hear(peer, await peer.say(me, 'waiting'),
              as: envelopeKey(1)),
          'waiting');
      final aside = await testPeer(2);
      await aside.startSession(me, bundle);
      await me.hear(aside, await aside.say(me, 'x'));
      await me.signal.archiveSessionsOf(aside.peerId);
      await me.signal.generateSignedPreKey(2);
      await me.signal.preKeysAnswered(signedPreKeyId: 2, accepted: true);
      return peer;
    }

    ({int skipped, int archives, int bases, int opened, int signedPreKeys})
        left() => (
              skipped: [
                for (final v in me.rows(StateKind.session).values)
                  for (final s in jsonDecode(v) as List)
                    skippedKeysIn((s as Map).cast()),
              ].fold(0, (a, b) => a + b),
              archives: me.rows(StateKind.archive).length,
              bases: me.rows(StateKind.base).length,
              opened: me.rows(StateKind.opened).length,
              signedPreKeys: me.rows(StateKind.spk).length,
            );
    const all =
        (skipped: 1, archives: 1, bases: 2, opened: 1, signedPreKeys: 2);
    const none =
        (skipped: 0, archives: 0, bases: 0, opened: 0, signedPreKeys: 1);

    test(
        'nothing goes by one clock alone, or before the server\'s time was seen',
        () async {
      both(Duration.zero);
      await everything();
      expect(left(), all);
      for (final (phone, server) in <(Duration, Duration?)>[
        (_day * 400, Duration.zero),
        (Duration.zero, _day * 400),
        (_day * 400, null),
      ]) {
        clocks(phone, server);
        await me.signal.sweep();
        expect(left(), all, reason: 'phone $phone, server $server');
        await restart();
        await me.signal.sweep();
        expect(left(), all,
            reason: 'phone $phone, server $server, after a restart');
      }
      both(_day * 31);
      await me.signal.sweep();
      expect(left(), none);
    });

    test(
        'dated before the server\'s time was known, by a phone long behind: the ages begin with the server\'s time',
        () async {
      clocks(_day * -300, null);
      await everything();
      both(Duration.zero);
      await me.signal.sweep();
      expect(left(), all);
      both(const Duration(minutes: 59));
      await me.signal.sweep();
      expect(left(), all);
      both(_day * 31);
      await me.signal.sweep();
      expect(left(), none);
    });

    test('dated by a phone a year ahead: nothing stays for a year', () async {
      clocks(_day * 365, null);
      await everything();
      both(Duration.zero);
      await me.signal.sweep();
      expect(left(), all);
      both(_day * 31);
      await me.signal.sweep();
      expect(left(), none);
    });

    for (final (name, before, later, known) in [
      ('20 days behind at the first message', -20, 0, true),
      (
        '20 days behind at the first message, the server not seen yet',
        -20,
        0,
        false
      ),
      ('set 20 days back for a while later', 0, -20, true),
      ('a year ahead at the first message', 365, 0, true),
      ('a year ahead later', 0, 365, true),
    ]) {
      test('the phone $name: a base key stays its 16 days, not less, not more',
          () async {
        final peer = await testPeer(1), firsts = <Uint8List>[];
        Future<void> next() async {
          await renew(peer);
          final first = await peer.say(me, 'n');
          expect(await me.hear(peer, first), 'n');
          firsts.add(first);
        }

        clocks(_day * before, known ? Duration.zero : null);
        await next();
        clocks(_day * later, Duration.zero);
        await next();
        both(Duration.zero);
        await next();
        expect(me.basesOf(peer), hasLength(3));
        both(const Duration(days: 15, hours: 23));
        await me.signal.sweep();
        await restart();
        for (final first in firsts) {
          expect(
              await hear(peer, first), isA<DuplicatePreKeyMessageException>());
        }
        both(_day * 17);
        await next();
        await me.signal.sweep();
        expect(me.basesOf(peer), hasLength(1));
      });
    }

    test('an opened plaintext goes after 8 days', () async {
      both(Duration.zero);
      final peer = await testPeer(1);
      await renew(peer);
      await me.hear(peer, await peer.say(me, 'waiting'), as: envelopeKey(1));
      both(const Duration(days: 7, hours: 23));
      await me.signal.sweep();
      await restart();
      expect(await me.kept(envelopeKey(1)), 'waiting');
      both(const Duration(days: 8, minutes: 1));
      expect(await me.kept(envelopeKey(1)), isNull);
      await me.signal.sweep();
      expect(me.rows(StateKind.opened), isEmpty);
    });

    test('a sweep does not bring back a plaintext forgotten meanwhile',
        () async {
      final peer = await testPeer(1);
      for (var turns = 0; turns < 30; turns++) {
        // Kept before the server's time was known: the sweep dates it again.
        TrustedTime.reset();
        TrustedTime.phone = () => start;
        final key = envelopeKey(turns);
        await renew(peer);
        await me.hear(peer, await peer.say(me, 'waiting'), as: key);
        TrustedTime.sawServer(start.millisecondsSinceEpoch);
        final sweeping = me.signal.sweep();
        for (var i = 0; i < turns; i++) {
          await null; // one microtask: the commit takes only a few
        }
        me.signal.forgetOpened(key);
        await sweeping;
        await settle();
        expect(await me.kept(key), isNull, reason: '$turns turns');
        expect(me.rows(StateKind.opened), isEmpty, reason: '$turns turns');
      }
    });

    test(
        'the first operation after the server\'s time is known sweeps on its own',
        () async {
      both(Duration.zero);
      final account = await everything();
      both(_day * 31);
      await restart();
      await me.signal.hasSession(account.peerId, account.deviceId);
      await settle(200);
      expect(left().archives, 0);
      expect(left().opened, 0);
    });
  });
}
