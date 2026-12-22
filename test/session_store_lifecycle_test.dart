/// @file        session_store_lifecycle_test.dart
/// @description The session store and the signed-prekey lifecycle: the store is never read as plaintext (no key,
///              no load; a file that does not decrypt is refused whole), and the private key of a superseded
///              signed prekey is deleted 30 days after the next one was accepted — timers that survive a restart
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-09
/// @lastUpdated 2026-12-22 (0.7.0: preKeysAnswered(), loadSessionStore() says what it did, time is TrustedTime).
///              Earlier 2026-12-09
///
/// @functions
///  - _service(): a SignalProtocolService without a state store
///  - loadSessionStore: plaintext file refused, no key refused, wrong key refused, right key loads
///  - preKeysAnswered / retireSignedPreKeys / lastSignedPreKeyAcceptedAt, across save / load
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'signal_device.dart' show setTestTime;

final DateTime _start = DateTime.utc(2026, 12, 1, 12);

SignalProtocolService _service() =>
    SignalProtocolService(identityStore: InMemoryVerifiedIdentityStore());

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

void main() {
  late Directory dir;
  late String path;
  final key = Uint8List(32)..fillRange(0, 32, 5);

  setUp(() async {
    setTestTime(_start);
    dir = await Directory.systemTemp.createTemp('dsp_store_');
    path = '${dir.path}/store.bin';
  });
  tearDown(() {
    TrustedTime.reset();
    return dir.delete(recursive: true);
  });

  group('loadSessionStore never reads plaintext', () {
    test('a plaintext JSON store planted on disk is not loaded', () async {
      final donor = _service();
      final ik = await donor.generateIdentityKeyPair();
      await File(path).writeAsString(jsonEncode({
        'identityPublicKey': _hex(ik['publicKey'] as Uint8List),
        'identityPrivateKey': _hex(ik['privateKey'] as Uint8List),
        'sessions': <String, dynamic>{},
      }));

      final s = _service()..setStoreEncryptionKey(key);
      expect((await s.loadSessionStore(path)).status,
          SessionStoreStatus.cannotBeOpened);
      expect(s.hasIdentityKey, isFalse);
    });

    test('without a store key nothing is loaded', () async {
      final a = _service()..setStoreEncryptionKey(key);
      await a.generateIdentityKeyPair();
      expect(await a.saveSessionStore(path), isTrue);

      final s = _service();
      expect((await s.loadSessionStore(path)).status, SessionStoreStatus.noKey);
      expect(s.hasIdentityKey, isFalse);
    });

    test('a store that does not decrypt under the key is refused', () async {
      final a = _service()..setStoreEncryptionKey(key);
      await a.generateIdentityKeyPair();
      expect(await a.saveSessionStore(path), isTrue);

      final s = _service()
        ..setStoreEncryptionKey(Uint8List(32)..fillRange(0, 32, 6));
      expect((await s.loadSessionStore(path)).status,
          SessionStoreStatus.cannotBeOpened);
      expect(s.hasIdentityKey, isFalse);
    });

    test('the right key loads it', () async {
      final a = _service()..setStoreEncryptionKey(key);
      await a.generateIdentityKeyPair();
      expect(await a.saveSessionStore(path), isTrue);

      final s = _service()..setStoreEncryptionKey(key);
      expect(
          (await s.loadSessionStore(path)).status, SessionStoreStatus.loaded);
      expect(s.identityPublicKey, a.identityPublicKey);
    });
  });

  group('signed-prekey retirement', () {
    final accepted2 = _start.add(const Duration(days: 7));
    void after(int days) => setTestTime(accepted2.add(Duration(days: days)));
    final Matcher isAccepted2 = predicate<DateTime?>(
        (at) => at!.difference(accepted2).inSeconds == 0, 'accepted then');

    Future<SignalProtocolService> twoKeys() async {
      final s = _service()..setStoreEncryptionKey(key);
      await s.generateIdentityKeyPair();
      await s.generateSignedPreKey(1);
      await s.preKeysAnswered(signedPreKeyId: 1, accepted: true);
      setTestTime(accepted2);
      await s.generateSignedPreKey(2);
      await s.preKeysAnswered(signedPreKeyId: 2, accepted: true);
      return s;
    }

    test('a superseded key goes 30 days after the next one was accepted',
        () async {
      final s = await twoKeys();
      expect(s.lastSignedPreKeyAcceptedAt, isAccepted2);

      after(29);
      expect(await s.retireSignedPreKeys(), 0);
      expect(s.signedPreKeyPublicKey(1), isNotNull);

      after(31);
      expect(await s.retireSignedPreKeys(), 1);
      expect(s.signedPreKeyPublicKey(1), isNull);
      expect(s.signedPreKeyPublicKey(2), isNotNull,
          reason: 'the current key is never retired');
    });

    test('the timers survive a save / load', () async {
      final s = await twoKeys();
      expect(await s.saveSessionStore(path), isTrue);

      final r = _service()..setStoreEncryptionKey(key);
      await r.loadSessionStore(path);
      expect(r.lastSignedPreKeyAcceptedAt, isAccepted2);
      after(31);
      expect(await r.retireSignedPreKeys(), 1);
      expect(r.signedPreKeyPublicKey(1), isNull);
      expect(r.signedPreKeyPublicKey(2), isNotNull);
    });

    test('a retired key is gone from the store on disk', () async {
      final s = await twoKeys();
      after(31);
      expect(await s.retireSignedPreKeys(), 1);
      expect(await s.saveSessionStore(path), isTrue);

      final r = _service()..setStoreEncryptionKey(key);
      await r.loadSessionStore(path);
      expect(r.signedPreKeyPublicKey(1), isNull);
    });

    test('a key accepted again is current, not superseded', () async {
      final s = await twoKeys();
      // The server took key 1 back.
      await s.preKeysAnswered(signedPreKeyId: 1, accepted: true);
      after(31);
      expect(await s.retireSignedPreKeys(), 1);
      expect(s.signedPreKeyPublicKey(1), isNotNull);
      expect(s.signedPreKeyPublicKey(2), isNull);
    });
  });
}
