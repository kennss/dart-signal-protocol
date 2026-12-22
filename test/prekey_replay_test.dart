/// @file        prekey_replay_test.dart
/// @description Replays of prekey (type-2) messages: a session made from an incoming prekey message records
///              the sender's base key, and only that state may open a later prekey message with the same base
///              key — active, archived or retained for 16 days (twice the 8-day Sealed Sender window) — so a
///              replayed first message (above all one without a one-time prekey) never makes a new session, and a
///              replay never corrupts the live session; DuplicatePreKeyMessageException.alreadySeen tells a plain
///              copy from a message its state cannot open (reported once)
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-09
/// @lastUpdated 2026-12-22 (0.7.0: a message its state cannot open is refused again each time until refusalShown();
///              time is TrustedTime). Earlier 2026-12-10 (0.6.0, backport SnowChat f3d2573 F-14 and the F-09 fix: alreadySeen — a copy of an
///              opened message vs a message the state cannot open, reported once; the base-key retention is 16 days
///              by default (2 x the largest Sealed Sender window), a replay at +47 h, +49 h and +15 days is still a
///              duplicate). Earlier 2026-12-09
///
/// @functions
///  - _peer(): A bound TestParty with its binding installed and a movable clock
///  - _connect() / _send() / _recv(): session set-up and thin encrypt / decrypt wrappers
///  - replay while the session is active, after the ratchet moved on, after LRU eviction, after the
///    archive cap and TTL, after a restart, after deleteSession; alreadySeen; the 16-day retention
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'identity_test_support.dart';
import 'signal_device.dart' show setTestTime;

const _devA = '0a0a0a0a-0000-4000-8000-00000000000a';
const _devB = '0b0b0b0b-0000-4000-8000-00000000000b';

final DateTime _start = DateTime.utc(2026, 12, 1, 12);

Future<TestParty> _peer(int seedByte, String deviceId) async {
  final p = await TestParty.create(seedByte: seedByte, deviceId: deviceId);
  p.signal.setLocalIdentityBinding(p.localBinding(epoch: 1000));
  return p;
}

Future<(TestParty, TestParty)> _aliceBob() async =>
    (await _peer(1, _devA), await _peer(2, _devB));

/// [from] runs a new X3DH against [to]'s bound bundle (a new base key).
Future<void> _connect(TestParty from, TestParty to, {bool withOpk = false}) =>
    from.signal.createSession(
      recipientId: to.peerId,
      deviceId: to.deviceId,
      preKeyBundle: to.bundle(
        binding: to.bindingFor(epoch: 1000),
        accountPublicKey: to.accountPub,
        opkIndex: withOpk ? 0 : null,
      ),
    );

Future<Map<String, dynamic>> _send(TestParty from, TestParty to, String text) =>
    from.signal.encryptMessage(
      recipientId: to.peerId,
      deviceId: to.deviceId,
      plaintext: Uint8List.fromList(utf8.encode(text)),
    );

/// [to] opens [enc] from [from]; the transport certified [from]'s identity
/// key (as Sealed Sender does). [via] reads with another service instance.
Future<String> _recv(TestParty to, TestParty from, Map<String, dynamic> enc,
    {SignalProtocolService? via}) async {
  final pt = await (via ?? to.signal).decryptMessage(
    senderId: from.peerId,
    deviceId: from.deviceId,
    ciphertext: enc['ciphertext'] as Uint8List,
    messageType: enc['messageType'] as int,
    certifiedIdentityKey: from.identityKey,
    envelopeDeviceId: from.deviceId,
  );
  return utf8.decode(pt);
}

final _isDuplicate = throwsA(isA<DuplicatePreKeyMessageException>()
    .having((e) => e.alreadySeen, 'alreadySeen', isTrue));
final _isLostOnce = throwsA(isA<DuplicatePreKeyMessageException>()
    .having((e) => e.alreadySeen, 'alreadySeen', isFalse));

/// The refusal [to] gives for [enc] of [from].
Future<RefusedFirstMessage> _refusalOf(
    TestParty to, TestParty from, Map<String, dynamic> enc,
    {SignalProtocolService? via}) async {
  try {
    await _recv(to, from, enc, via: via);
  } on DuplicatePreKeyMessageException catch (e) {
    return e.refusal!;
  }
  fail('it opened');
}

/// [enc] with one bit of its Double Ratchet ciphertext flipped (the last hex
/// character) — the same prekey message header, a body nobody can open.
Map<String, dynamic> _tampered(Map<String, dynamic> enc) {
  final wire = jsonDecode(utf8.decode(enc['ciphertext'] as Uint8List))
      as Map<String, dynamic>;
  final hex = wire['ciphertext'] as String;
  final last = int.parse(hex.substring(hex.length - 1), radix: 16) ^ 0x1;
  wire['ciphertext'] =
      hex.substring(0, hex.length - 1) + last.toRadixString(16);
  return {
    ...enc,
    'ciphertext': Uint8List.fromList(utf8.encode(jsonEncode(wire))),
  };
}

void main() {
  setUp(() => setTestTime(_start));
  tearDown(TrustedTime.reset);

  group('a replayed prekey message never makes a new session', () {
    test('replay while the session is active: duplicate', () async {
      final (alice, bob) = await _aliceBob();
      await _connect(alice, bob); // no one-time prekey: replayable by X3DH
      final m1 = await _send(alice, bob, 'first');
      expect(m1['messageType'], 2);
      expect(await _recv(bob, alice, m1), 'first');

      await expectLater(_recv(bob, alice, m1), _isDuplicate);

      final r = await _send(bob, alice, 'reply');
      expect(await _recv(alice, bob, r), 'reply');
    });

    test('an honest re-send with the same base key still opens', () async {
      final (alice, bob) = await _aliceBob();
      await _connect(alice, bob);
      expect(await _recv(bob, alice, await _send(alice, bob, 'one')), 'one');
      // Alice has not heard back: her next message is type-2, same base key.
      final m2 = await _send(alice, bob, 'two');
      expect(m2['messageType'], 2);
      expect(await _recv(bob, alice, m2), 'two');
    });

    test(
        'replay after the ratchet moved on: duplicate, and the live session '
        'is untouched', () async {
      final (alice, bob) = await _aliceBob();
      await _connect(alice, bob);
      final m1 = await _send(alice, bob, 'first');
      expect(await _recv(bob, alice, m1), 'first');
      expect(await _recv(alice, bob, await _send(bob, alice, 'r1')), 'r1');
      final m2 = await _send(alice, bob, 'second');
      expect(m2['messageType'], 1);
      expect(await _recv(bob, alice, m2), 'second');

      // The replay carries Alice's first ratchet key, which Bob's session has
      // moved past: trying it advances a DH ratchet step before the AEAD
      // check fails. That step must be rolled back on the session itself.
      await expectLater(_recv(bob, alice, m1), _isDuplicate);

      expect(
          await _recv(bob, alice, await _send(alice, bob, 'third')), 'third');
      expect(await _recv(alice, bob, await _send(bob, alice, 'r2')), 'r2');
    });

    test('replay after the session was LRU-evicted: duplicate', () async {
      final (alice, bob) = await _aliceBob();
      await _connect(alice, bob);
      final m1 = await _send(alice, bob, 'first');
      expect(await _recv(bob, alice, m1), 'first');
      // Five more X3DH runs push the first session out of Bob's five slots.
      for (var i = 0; i < 5; i++) {
        await _connect(alice, bob);
        expect(await _recv(bob, alice, await _send(alice, bob, 'n$i')), 'n$i');
      }

      await expectLater(_recv(bob, alice, m1), _isDuplicate);
    });

    test('replay after six resets (archive cap): duplicate', () async {
      final (alice, bob) = await _aliceBob();
      await _connect(alice, bob);
      final m1 = await _send(alice, bob, 'first');
      expect(await _recv(bob, alice, m1), 'first');
      await bob.signal.archiveSession(alice.peerId, _devA);
      for (var i = 0; i < 5; i++) {
        await _connect(alice, bob);
        expect(await _recv(bob, alice, await _send(alice, bob, 'n$i')), 'n$i');
        await bob.signal.archiveSession(alice.peerId, _devA);
      }

      await expectLater(_recv(bob, alice, m1), _isDuplicate);
    });

    test(
        'after the archive TTL the state is retained: an honest re-send opens, '
        'a replay is a duplicate', () async {
      final dir = await Directory.systemTemp.createTemp('dsp_replay_');
      addTearDown(() => dir.delete(recursive: true));
      final (alice, bob) = await _aliceBob();
      bob.signal.setStoreEncryptionKey(Uint8List(32)..fillRange(0, 32, 7));
      await _connect(alice, bob);
      final m1 = await _send(alice, bob, 'first');
      expect(await _recv(bob, alice, m1), 'first');
      await bob.signal.archiveSession(alice.peerId, _devA);

      setTestTime(_start.add(const Duration(hours: 2)));
      await bob.signal.sweep(); // the archive is past its hour
      expect(await bob.signal.saveSessionStore('${dir.path}/s.bin'), isTrue);

      final m2 = await _send(alice, bob, 'second');
      expect(m2['messageType'], 2);
      expect(await _recv(bob, alice, m2), 'second');
      await expectLater(_recv(bob, alice, m1), _isDuplicate);
    });

    test('replay after a restart: duplicate', () async {
      final dir = await Directory.systemTemp.createTemp('dsp_replay_');
      addTearDown(() => dir.delete(recursive: true));
      final key = Uint8List(32)..fillRange(0, 32, 9);
      final path = '${dir.path}/s.bin';
      final (alice, bob) = await _aliceBob();
      bob.signal.setStoreEncryptionKey(key);
      await _connect(alice, bob);
      final m1 = await _send(alice, bob, 'first');
      expect(await _recv(bob, alice, m1), 'first');
      expect(await bob.signal.saveSessionStore(path), isTrue);

      final restarted =
          SignalProtocolService(identityStore: bob.store)
            ..setStoreEncryptionKey(key);
      await restarted.loadSessionStore(path);
      await expectLater(_recv(bob, alice, m1, via: restarted), _isDuplicate);
    });

    test(
        'replay after deleteSession: duplicate (the base key outlives the '
        'session)', () async {
      final (alice, bob) = await _aliceBob();
      await _connect(alice, bob);
      final m1 = await _send(alice, bob, 'first');
      expect(await _recv(bob, alice, m1), 'first');
      await bob.signal.deleteSession(alice.peerId, _devA);

      await expectLater(_recv(bob, alice, m1), _isDuplicate);
      expect(await bob.signal.hasSession(alice.peerId, _devA), isFalse);
    });

    for (final age in const [
      Duration(hours: 47),
      Duration(hours: 49),
      Duration(days: 15),
    ]) {
      test('a replay ${age.inHours} h later is still a duplicate (16-day retention)',
          () async {
        final (alice, bob) = await _aliceBob();
        await _connect(alice, bob);
        final m1 = await _send(alice, bob, 'first');
        expect(await _recv(bob, alice, m1), 'first');
        await bob.signal.deleteSession(alice.peerId, _devA);

        setTestTime(_start.add(age));
        await expectLater(_recv(bob, alice, m1), _isDuplicate);
      });
    }

    test(
        'past the 16-day retention a replay is no longer recognised — the '
        "transport's freshness window must be at most half of it (Sealed "
        'Sender: 8 days)', () async {
      final (alice, bob) = await _aliceBob();
      await _connect(alice, bob);
      final m1 = await _send(alice, bob, 'first');
      expect(await _recv(bob, alice, m1), 'first');
      await bob.signal.deleteSession(alice.peerId, _devA);

      setTestTime(_start.add(const Duration(days: 17)));
      expect(await _recv(bob, alice, m1), 'first');
    });
  });

  group('alreadySeen (F-14)', () {
    test('a copy of an opened message is a plain duplicate', () async {
      final (alice, bob) = await _aliceBob();
      await _connect(alice, bob);
      final m1 = await _send(alice, bob, 'hello');
      expect(await _recv(bob, alice, m1), 'hello');
      await expectLater(_recv(bob, alice, m1), _isDuplicate);
    });

    test(
        'a message under a known base key that its state cannot open is '
        'refused each time until it was shown, then a plain duplicate; the '
        'live state is intact',
        () async {
      final (alice, bob) = await _aliceBob();
      await _connect(alice, bob);
      expect(await _recv(bob, alice, await _send(alice, bob, 'one')), 'one');
      final second = await _send(alice, bob, 'two');
      expect(second['messageType'], 2);
      final tampered = _tampered(second);
      await expectLater(_recv(bob, alice, tampered), _isLostOnce);
      await expectLater(_recv(bob, alice, tampered), _isLostOnce,
          reason: 'nothing was shown yet');
      await bob.signal.refusalShown(await _refusalOf(bob, alice, tampered));
      await expectLater(_recv(bob, alice, tampered), _isDuplicate,
          reason: 'shown once: a later copy is a plain duplicate');
      expect(await _recv(bob, alice, second), 'two',
          reason: 'the live state was left intact');
    });

    test('the digests survive a restart', () async {
      final dir = await Directory.systemTemp.createTemp('dsp_replay_');
      addTearDown(() => dir.delete(recursive: true));
      final key = Uint8List(32)..fillRange(0, 32, 9);
      final path = '${dir.path}/s.bin';
      final (alice, bob) = await _aliceBob();
      bob.signal.setStoreEncryptionKey(key);
      await _connect(alice, bob);
      expect(await _recv(bob, alice, await _send(alice, bob, 'one')), 'one');
      final tampered = _tampered(await _send(alice, bob, 'two'));
      await expectLater(_recv(bob, alice, tampered), _isLostOnce);
      expect(await bob.signal.saveSessionStore(path), isTrue);

      final restarted =
          SignalProtocolService(identityStore: bob.store)
            ..setStoreEncryptionKey(key);
      await restarted.loadSessionStore(path);
      // A crash before it was shown costs nothing.
      await expectLater(
          _recv(bob, alice, tampered, via: restarted), _isLostOnce);
      await restarted.refusalShown(
          await _refusalOf(bob, alice, tampered, via: restarted));
      await expectLater(
          _recv(bob, alice, tampered, via: restarted), _isDuplicate);
    });
  });
}
