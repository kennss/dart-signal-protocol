/// @file        v0_6_0_compat_test.dart
/// @description What version 0.6.0 left: its session-store file loads (sessions, archive, base keys, prekeys and their dates,
///              identity keys, opened plaintext), into memory or into a state store, and the messages it sent open. The wire
///              format is the same.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - main(): the cases above
///  - _Fixture: test/fixtures/v0_6_0/store_and_messages.json, written by the 0.6.0 code (test/README.md)
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'memory_state_store.dart';
import 'signal_device.dart' show outcome, setTestTime;

typedef _Json = Map<String, dynamic>;

class _Fixture {
  final _Json json;
  _Fixture()
      : json = jsonDecode(File('test/fixtures/v0_6_0/store_and_messages.json')
            .readAsStringSync()) as _Json;

  DateTime get savedAt =>
      DateTime.fromMillisecondsSinceEpoch(json['savedAtMs'] as int,
          isUtc: true);
  _Json party(String name) => (json['parties'] as _Json)[name] as _Json;
  String id(String name) => party(name)['peerId'] as String;
  String device(String name) => party(name)['deviceId'] as String;
  Uint8List identityKey(String name) =>
      base64Decode(party(name)['identityKey'] as String);
  List<_Json> messages(String field) => (json[field] as List).cast<_Json>();

  /// What the identity store of [name] held.
  Future<InMemoryVerifiedIdentityStore> identities(String name) async {
    final store = InMemoryVerifiedIdentityStore();
    for (final MapEntry(key: peerId, :value)
        in ((json[name] as _Json)['identities'] as _Json).entries) {
      final kept = value as _Json;
      store.putRawRecordForTesting(peerId, jsonEncode(kept['record']));
      await store.raiseLatch(peerId, kept['latch'] as int);
    }
    return store;
  }

  /// The saved file of [name], in [dir].
  Future<String> file(String name, Directory dir) async {
    final path = '${dir.path}/$name.bin';
    await File(path)
        .writeAsBytes(base64Decode((json[name] as _Json)['store'] as String));
    return path;
  }

  Uint8List key(String name) =>
      base64Decode((json[name] as _Json)['storeKey'] as String);
}

void main() {
  final fixture = _Fixture();
  late Directory dir;

  setUp(() async {
    setTestTime(fixture.savedAt);
    dir = await Directory.systemTemp.createTemp('dsp_v060_');
  });
  tearDown(() {
    TrustedTime.reset();
    return dir.delete(recursive: true);
  });

  Future<(SignalProtocolService, SessionStoreLoad)> load(String name,
      {SignalStateStore? into}) async {
    final service = SignalProtocolService(
        identityStore: await fixture.identities(name), stateStore: into)
      ..setStoreEncryptionKey(fixture.key(name));
    return (
      service,
      await service.loadSessionStore(await fixture.file(name, dir))
    );
  }

  String nameOf(_Json message) => (fixture.json['parties'] as _Json)
      .entries
      .firstWhere((e) => (e.value as _Json)['peerId'] == message['from'])
      .key;

  Future<Object?> open(SignalProtocolService service, _Json message) {
    final from = nameOf(message);
    final ciphertext = base64Decode(message['ciphertext'] as String);
    return outcome(service
        .decryptMessage(
          senderId: fixture.id(from),
          deviceId: fixture.device(from),
          ciphertext: ciphertext,
          messageType: service.resolveSealedMessageType(
              ciphertext, fixture.identityKey(from)),
          certifiedIdentityKey: fixture.identityKey(from),
          envelopeDeviceId: fixture.device(from),
        )
        .then(utf8.decode));
  }

  Future<Map<String, dynamic>> say(
          SignalProtocolService from, String to, String text) =>
      from.encryptMessage(
          recipientId: fixture.id(to),
          deviceId: fixture.device(to),
          plaintext: Uint8List.fromList(utf8.encode(text)));

  Future<void> expectAllOfIt(SignalProtocolService bob) async {
    expect(bob.identityPublicKey, fixture.identityKey('bob'));
    expect(bob.signingKeySeed, hasLength(32));
    expect(bob.registrationId, isNotNull);
    // The dates of the signed prekeys, which 0.6.0 kept apart.
    expect(bob.signedPreKeyPublicKey(1), isNotNull);
    expect(bob.lastSignedPreKeyAcceptedAt!.isAtSameMomentAs(fixture.savedAt),
        isTrue);
    expect([
      for (final id in [1, 2, 3]) bob.hasOneTimePreKey(id)
    ], [
      false,
      true,
      true
    ]);
    expect(bob.getRemoteIdentityKey(fixture.id('alice')),
        fixture.identityKey('alice'));
    // The opened plaintext.
    final opened = fixture.json['opened'] as _Json;
    final key = base64Decode(opened['key'] as String);
    expect(utf8.decode((await bob.openedFor(key))!), opened['text']);

    // First messages opened before: whether their session is active, archived,
    // kept or deleted.
    for (final replay in fixture.messages('replays')) {
      expect(
          await open(bob, replay),
          isA<DuplicatePreKeyMessageException>()
              .having((e) => e.alreadySeen, 'alreadySeen', isTrue),
          reason: nameOf(replay));
    }
    // A skipped message, the next ones of an active, an archived and a kept
    // session, and a new first message with a one-time prekey.
    for (final message in fixture.messages('toBob')) {
      expect(await open(bob, message), message['text'],
          reason: nameOf(message));
    }
    expect(bob.hasOneTimePreKey(2), isFalse);

    // 30 days after it was superseded the old signed prekey goes.
    setTestTime(fixture.savedAt.add(const Duration(days: 31)));
    expect(await bob.retireSignedPreKeys(), 1);
    expect(bob.signedPreKeyPublicKey(1), isNull);
    expect(bob.signedPreKeyPublicKey(2), isNotNull);
  }

  test('its file loads whole, and what 0.6.0 sent opens', () async {
    final (bob, result) = await load('bob');
    expect((result.status, result.droppedRecords, result.identity),
        (SessionStoreStatus.loaded, 0, null));
    await expectAllOfIt(bob);
  });

  test('saved again by this version and loaded: the same', () async {
    final (first, _) = await load('bob');
    final path = '${dir.path}/bob.bin';
    expect(await first.saveSessionStore(path), isTrue);
    final bob =
        SignalProtocolService(identityStore: await fixture.identities('bob'))
          ..setStoreEncryptionKey(fixture.key('bob'));
    expect(
        (await bob.loadSessionStore(path)).status, SessionStoreStatus.loaded);
    await expectAllOfIt(bob);
  });

  test('moved into a state store, and read from there by the next run',
      () async {
    final store = MemorySignalStateStore();
    final (first, result) = await load('bob', into: store);
    expect(result.status, SessionStoreStatus.loaded);
    expect(result.identity!.publicKey, fixture.identityKey('bob'));
    expect(store.commits, 1);
    expect(await first.bindIdentity(fixture.identityKey('bob')), isFalse,
        reason: 'the records belong to this identity');

    final keys = result.identity!;
    final bob = SignalProtocolService(
        identityStore: await fixture.identities('bob'),
        stateStore: store.copy())
      ..setIdentityKeyPair(keys.publicKey!, keys.privateKey!)
      ..setSigningKey(keys.signingKeySeed!, keys.verifyKey!)
      ..setRegistrationId(keys.registrationId!);
    await bob.load();
    await expectAllOfIt(bob);
  });

  test('a base key of its file is known in another spelling too', () async {
    final (bob, _) = await load('bob');
    final replay = fixture.messages('replays').first;
    final wire =
        jsonDecode(utf8.decode(base64Decode(replay['ciphertext'] as String)))
            as _Json;
    final hex = wire['ephemeralKey'] as String;
    final top = int.parse(hex.substring(62), radix: 16) ^ 0x80;
    wire['ephemeralKey'] =
        hex.substring(0, 62) + top.toRadixString(16).padLeft(2, '0');
    expect(
        await open(bob, {
          ...replay,
          'ciphertext': base64Encode(utf8.encode(jsonEncode(wire))),
        }),
        isA<DuplicatePreKeyMessageException>());
  });

  test('both sides updated: the session goes on, late messages included',
      () async {
    final (bob, _) = await load('bob');
    final (alice, _) = await load('alice');
    expect(await open(alice, fixture.messages('toAlice').single), 'b late');
    for (var i = 0; i < 6; i++) {
      final (from, to, name) =
          i.isEven ? (alice, bob, 'alice') : (bob, alice, 'bob');
      final m = await say(from, i.isEven ? 'bob' : 'alice', 'm$i');
      final wire = {
        'from': fixture.id(name),
        'ciphertext': base64Encode(m['ciphertext'] as Uint8List),
      };
      expect(await open(to, wire), 'm$i');
    }
  });

  test('the wire format: the fields of 0.6.0, with values of the same shape',
      () async {
    /// The name, and the type or length, of each field in order.
    List<Object> shape(Uint8List ciphertext) => [
          for (final e
              in (jsonDecode(utf8.decode(ciphertext)) as _Json).entries)
            (e.key, e.value is String ? (e.value as String).length : 'int'),
        ];
    final (alice, _) = await load('alice');
    final old = fixture
        .messages('toBob')
        .firstWhere((m) => m['text'] == 'a4' && m['type'] == 1);
    final now = await say(alice, 'bob', 'n4');
    expect(now['messageType'], 1);
    expect(shape(now['ciphertext'] as Uint8List),
        shape(base64Decode(old['ciphertext'] as String)));
  });
}
