/// @file        opened_journal_test.dart
/// @description The opened journal (backport SnowChat 61d016d, Sealed Sender v3 design §15.3, with the F-11 limits):
///              decryptMessage(keepOpenedAs:) keeps the plaintext in the same synchronous step as the ratchet state
///              that produced it; a copy that arrives before the caller stored its result finds it (openedFor);
///              forgetOpened drops it, also from the next saved store; it survives a restart; it is bounded by
///              entries, by bytes (oldest out first) and by a lifetime of the largest Sealed Sender window (8 days);
///              clearAllSessions clears it.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-10
/// @lastUpdated 2026-12-22 (0.7.0: openedFor is asynchronous; time is TrustedTime; an expired entry goes with the
///              sweep). Earlier 2026-12-10 (created for 0.6.0)
///
/// @functions
///  - _Pair: Alice and Bob with a session both ways and a movable clock
///  - main(): the cases above
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'identity_test_support.dart';
import 'signal_device.dart' show setTestTime;

const _devA = '11111111-1111-4111-8111-111111111111';
const _devB = '22222222-2222-4222-8222-222222222222';
const _epoch = 1000;

Uint8List _bytes(String text) => Uint8List.fromList(utf8.encode(text));
Uint8List _key(int fill) => Uint8List.fromList(List.filled(32, fill));

final DateTime _start = DateTime.utc(2026, 12, 10);

void main() {
  tearDown(TrustedTime.reset);

  late TestParty alice;
  late TestParty bob;
  late SignalProtocolService bobService;

  Future<Map<String, dynamic>> send(String t) => alice.signal.encryptMessage(
      recipientId: bob.peerId, deviceId: bob.deviceId, plaintext: _bytes(t));

  Future<Uint8List> open(Map<String, dynamic> m,
          {Uint8List? keep, SignalProtocolService? via}) =>
      (via ?? bobService).decryptMessage(
        senderId: alice.peerId,
        deviceId: alice.deviceId,
        ciphertext: m['ciphertext'] as Uint8List,
        messageType: m['messageType'] as int,
        certifiedIdentityKey: alice.identityKey,
        envelopeDeviceId: alice.deviceId,
        keepOpenedAs: keep,
      );

  Future<void> setUpPair({OpenedJournalLimits? limits}) async {
    setTestTime(_start);
    alice = await TestParty.create(seedByte: 1, deviceId: _devA);
    bob = await TestParty.create(
        seedByte: 2,
        deviceId: _devB,
        openedJournal: limits ?? const OpenedJournalLimits());
    bobService = bob.signal;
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
  }

  Future<void> handshake() async {
    expect(utf8.decode(await open(await send('first'))), 'first');
    final r = await bob.signal.encryptMessage(
        recipientId: alice.peerId,
        deviceId: alice.deviceId,
        plaintext: _bytes('reply'));
    await alice.signal.decryptMessage(
      senderId: bob.peerId,
      deviceId: bob.deviceId,
      ciphertext: r['ciphertext'] as Uint8List,
      messageType: r['messageType'] as int,
      certifiedIdentityKey: bob.identityKey,
      envelopeDeviceId: bob.deviceId,
    );
  }

  group('kept with the step that opened it', () {
    setUp(() => setUpPair());

    test('a copy finds it; forgotten once stored', () async {
      await handshake();
      final m = await send('kept');
      expect(utf8.decode(await open(m, keep: _key(0x41))), 'kept');
      await expectLater(
          open(m, keep: _key(0x41)), throwsA(isA<DuplicateMessageException>()));
      expect(utf8.decode((await bob.signal.openedFor(_key(0x41)))!), 'kept');
      expect(bob.signal.forgetOpened(_key(0x41)), isTrue);
      expect(await bob.signal.openedFor(_key(0x41)), isNull);
      expect(bob.signal.forgetOpened(_key(0x41)), isFalse);
    });

    test('a first (prekey) message is kept too', () async {
      expect(utf8.decode(await open(await send('first'), keep: _key(0x42))),
          'first');
      expect(utf8.decode((await bob.signal.openedFor(_key(0x42)))!), 'first');
    });

    test('nothing is kept for a message that did not open', () async {
      await handshake();
      final m = await send('x');
      final wire = jsonDecode(utf8.decode(m['ciphertext'] as Uint8List))
          as Map<String, dynamic>;
      final hex = wire['ciphertext'] as String;
      wire['ciphertext'] = hex.substring(0, hex.length - 1) +
          (int.parse(hex.substring(hex.length - 1), radix: 16) ^ 1)
              .toRadixString(16);
      await expectLater(
          open({'ciphertext': _bytes(jsonEncode(wire)), 'messageType': 1},
              keep: _key(0x45)),
          throwsA(isA<SignalProtocolException>()));
      expect(await bob.signal.openedFor(_key(0x45)), isNull);
    });

    test('openedFor returns a copy', () async {
      await handshake();
      await open(await send('copy'), keep: _key(0x46));
      (await bob.signal.openedFor(_key(0x46)))!.fillRange(0, 4, 0);
      expect(utf8.decode((await bob.signal.openedFor(_key(0x46)))!), 'copy');
    });

    test('clearAllSessions clears it', () async {
      await handshake();
      await open(await send('gone'), keep: _key(0x47));
      await bob.signal.clearAllSessions();
      expect(await bob.signal.openedFor(_key(0x47)), isNull);
    });
  });

  group('saved with the ratchet state', () {
    setUp(() => setUpPair());

    Future<String> storePath() async {
      final dir = await Directory.systemTemp.createTemp('dsp_journal_');
      addTearDown(() => dir.delete(recursive: true));
      bob.signal.setStoreEncryptionKey(_key(7));
      return '${dir.path}/store.bin';
    }

    SignalProtocolService restart() =>
        SignalProtocolService(identityStore: bob.store)
          ..setStoreEncryptionKey(_key(7));

    test('after a restart a copy still finds it', () async {
      await handshake();
      final path = await storePath();
      final m = await send('survives');
      await open(m, keep: _key(0x43));
      expect(await bob.signal.saveSessionStore(path), isTrue);

      final restarted = restart();
      await restarted.loadSessionStore(path);
      await expectLater(
          open(m, via: restarted), throwsA(isA<DuplicateMessageException>()));
      expect(utf8.decode((await restarted.openedFor(_key(0x43)))!), 'survives');
    });

    test('a forgotten entry is gone from the next saved store', () async {
      await handshake();
      final path = await storePath();
      await open(await send('a'), keep: _key(0x50));
      await open(await send('b'), keep: _key(0x51));
      expect(bob.signal.forgetOpened(_key(0x50)), isTrue);
      expect(bob.signal.hasUnsavedChanges, isTrue);
      expect(await bob.signal.saveSessionStore(path), isTrue);

      final restarted = restart();
      await restarted.loadSessionStore(path);
      expect(await restarted.openedFor(_key(0x50)), isNull);
      expect(utf8.decode((await restarted.openedFor(_key(0x51)))!), 'b');
    });

    test('a save that fails keeps the "needs saving" flag', () async {
      await handshake();
      await open(await send('a'), keep: _key(0x53));
      bob.signal.forgetOpened(_key(0x53));
      expect(bob.signal.hasUnsavedChanges, isTrue);
      bob.signal.setStoreEncryptionKey(_key(7));
      expect(
          await bob.signal
              .saveSessionStore('/nonexistent-dir-for-test/x/store.bin'),
          isFalse);
      expect(bob.signal.hasUnsavedChanges, isTrue);
    });

    test('an entry past its lifetime is not found after a load', () async {
      await handshake();
      final path = await storePath();
      await open(await send('old'), keep: _key(0x52));
      expect(await bob.signal.saveSessionStore(path), isTrue);
      setTestTime(_start.add(const Duration(days: 8, seconds: 1)));
      final restarted = restart();
      await restarted.loadSessionStore(path);
      expect(await restarted.openedFor(_key(0x52)), isNull);
    });
  });

  group('bounded (F-11)', () {
    test('lifetime: the largest Sealed Sender window (8 days)', () async {
      await setUpPair();
      expect(const OpenedJournalLimits().lifetime, isNull);
      expect(bob.signal.openedJournalLifetime, const Duration(days: 8));
      await handshake();
      await open(await send('ages'), keep: _key(0x44));
      setTestTime(_start.add(const Duration(days: 7, hours: 23)));
      expect(await bob.signal.openedFor(_key(0x44)), isNotNull);
      setTestTime(_start.add(const Duration(days: 8, seconds: 1)));
      expect(await bob.signal.openedFor(_key(0x44)), isNull);
    });

    test('by entries: the oldest goes first', () async {
      await setUpPair(limits: const OpenedJournalLimits(maxEntries: 2));
      await handshake();
      for (var i = 0; i < 3; i++) {
        await open(await send('m$i'), keep: _key(0x60 + i));
      }
      expect(await bob.signal.openedFor(_key(0x60)), isNull);
      expect(utf8.decode((await bob.signal.openedFor(_key(0x61)))!), 'm1');
      expect(utf8.decode((await bob.signal.openedFor(_key(0x62)))!), 'm2');
    });

    test('by bytes: the oldest goes first; one larger than the cap is not kept',
        () async {
      await setUpPair(limits: const OpenedJournalLimits(maxBytes: 100));
      await handshake();
      await open(await send('a' * 40), keep: _key(0x70));
      await open(await send('b' * 40), keep: _key(0x71));
      await open(await send('c' * 40), keep: _key(0x72));
      expect(await bob.signal.openedFor(_key(0x70)), isNull);
      expect(await bob.signal.openedFor(_key(0x71)), isNotNull);
      expect(await bob.signal.openedFor(_key(0x72)), isNotNull);
      await open(await send('d' * 101), keep: _key(0x73));
      expect(await bob.signal.openedFor(_key(0x73)), isNull);
      expect(await bob.signal.openedFor(_key(0x72)), isNotNull);
    });

    test('defaults: 2,000 entries and 4 MiB', () {
      const limits = OpenedJournalLimits();
      expect(limits.maxEntries, 2000);
      expect(limits.maxBytes, 4 * 1024 * 1024);
    });

    test('limits that keep nothing are refused', () {
      for (final limits in const [
        OpenedJournalLimits(maxEntries: 0),
        OpenedJournalLimits(maxBytes: 0),
        OpenedJournalLimits(lifetime: Duration.zero),
      ]) {
        expect(
            () => SignalProtocolService(
                identityStore: InMemoryVerifiedIdentityStore(),
                openedJournal: limits),
            throwsArgumentError);
      }
    });
  });
}
