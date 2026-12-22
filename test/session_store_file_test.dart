/// @file        session_store_file_test.dart
/// @description The state in one encrypted file: saves one after another, what a load says, a file that could not be read is
///              never replaced, a load takes the place of what is in memory, records that do not parse, temporary files, the
///              key, and moving the file into a state store.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - main(): the cases above
///  - _open() / _seal(): the content of a file, to damage it
///  - _FirstWriteSlow / _SlowFile: a disk whose first write takes long
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:pinenacl/x25519.dart' as nacl;
import 'package:test/test.dart';

import 'identity_test_support.dart';
import 'memory_state_store.dart';
import 'signal_device.dart' show outcome, testPeer, testEpoch;

final Uint8List _key = Uint8List(32)..fillRange(0, 32, 5);

Map<String, dynamic> _open(File file) => jsonDecode(utf8.decode(
        nacl.SecretBox(_key)
            .decrypt(nacl.EncryptedMessage.fromList(file.readAsBytesSync()))))
    as Map<String, dynamic>;

void _seal(File file, Object? content) =>
    file.writeAsBytesSync(Uint8List.fromList(
        nacl.SecretBox(_key).encrypt(utf8.encode(jsonEncode(content)))));

/// A disk whose first write takes until [goOn].
base class _FirstWriteSlow extends IOOverrides {
  final Completer<void> _begun = Completer<void>(), _goOn = Completer<void>();
  Future<void> get begun => _begun.future;
  void goOn() => _goOn.complete();

  @override
  File createFile(String path) => _SlowFile(super.createFile(path), this);
}

class _SlowFile implements File {
  _SlowFile(this._file, this._disk);
  final File _file;
  final _FirstWriteSlow _disk;

  @override
  File get absolute => _SlowFile(_file.absolute, _disk);
  @override
  String get path => _file.path;
  @override
  Uri get uri => _file.uri;
  @override
  Directory get parent => _file.parent;
  @override
  Future<bool> exists() => _file.exists();
  @override
  Future<File> rename(String newPath) => _file.rename(newPath);

  @override
  Future<File> writeAsBytes(List<int> bytes,
      {FileMode mode = FileMode.write, bool flush = false}) async {
    if (!_disk._begun.isCompleted) {
      _disk._begun.complete();
      await _disk._goOn.future;
    }
    return _file.writeAsBytes(bytes, mode: mode, flush: flush);
  }

  @override
  Object? noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

void main() {
  late Directory dir;
  late File file;
  late TestParty me, peer;

  setUp(() async {
    dir = await Directory.systemTemp.createTemp('dsp_file_');
    file = File('${dir.path}/store.bin');
    me = await testPeer(1);
    peer = await testPeer(2);
    me.signal.setStoreEncryptionKey(_key);
  });
  tearDown(() => dir.delete(recursive: true));

  Future<SessionStoreStatus> load(SignalProtocolService s) async =>
      (await s.loadSessionStore(file.path)).status;

  Future<void> connect(TestParty from, TestParty to) =>
      from.signal.createSession(
          recipientId: to.peerId,
          deviceId: to.deviceId,
          preKeyBundle: to.bundle(
              binding: to.bindingFor(epoch: testEpoch),
              accountPublicKey: to.accountPub));

  Future<Uint8List> say(
          SignalProtocolService from, TestParty to, String text) async =>
      (await from.encryptMessage(
              recipientId: to.peerId,
              deviceId: to.deviceId,
              plaintext: Uint8List.fromList(utf8.encode(text))))['ciphertext']
          as Uint8List;

  Future<String> hear(
          SignalProtocolService to, TestParty from, Uint8List c) async =>
      utf8.decode(await to.decryptMessage(
          senderId: from.peerId,
          deviceId: from.deviceId,
          ciphertext: c,
          messageType: to.resolveSealedMessageType(c, from.identityKey),
          certifiedIdentityKey: from.identityKey,
          envelopeDeviceId: from.deviceId));

  /// The next run of [me].
  SignalProtocolService next({SignalStateStore? store}) =>
      SignalProtocolService(identityStore: me.store, stateStore: store)
        ..setStoreEncryptionKey(_key)
        ..setLocalIdentityBinding(me.localBinding(epoch: testEpoch));

  test('missing, then loaded: nothing is unsaved after a save or a load',
      () async {
    expect(await load(me.signal), SessionStoreStatus.missing);
    expect(me.signal.hasUnsavedChanges, isTrue);
    expect(await me.signal.saveSessionStore(file.path), isTrue);
    expect(me.signal.hasUnsavedChanges, isFalse);
    await connect(me, peer);
    expect(me.signal.hasUnsavedChanges, isTrue);
    expect(await me.signal.saveSessionStore(file.path), isTrue);

    final s = next();
    expect(await load(s), SessionStoreStatus.loaded);
    expect(s.hasUnsavedChanges, isFalse);
    expect(await hear(peer.signal, me, await say(s, peer, 'hello')), 'hello');
  });

  test('saves at once run one after another: the last state is on disk',
      () async {
    await connect(me, peer);
    final saves = <Future<bool>>[];
    for (var i = 0; i < 20; i++) {
      await say(me.signal, peer, 'm$i');
      saves.add(me.signal.saveSessionStore(file.path));
    }
    expect(await Future.wait(saves), everyElement(isTrue));
    expect([for (final f in dir.listSync()) f.path], [file.path]);

    final s = next();
    expect(await load(s), SessionStoreStatus.loaded);
    // A counter that went back would use a message key twice.
    final wire = jsonDecode(utf8.decode(await say(s, peer, 'next'))) as Map;
    expect(wire['messageNumber'], 20);
  });

  test('a slow save does not land on top of a later one', () async {
    await connect(me, peer);
    final writes = _FirstWriteSlow();
    await IOOverrides.runWithIOOverrides(() async {
      await say(me.signal, peer, 'a');
      final slow = me.signal.saveSessionStore(file.path);
      await writes.begun;
      await say(me.signal, peer, 'b');
      final later = me.signal.saveSessionStore(file.path);
      await later.timeout(const Duration(milliseconds: 300),
          onTimeout: () => false);
      writes.goOn();
      expect(await Future.wait([slow, later]), [true, true]);
    }, writes);

    final s = next();
    await load(s);
    final wire = jsonDecode(utf8.decode(await say(s, peer, 'next'))) as Map;
    expect(wire['messageNumber'], 2);
  });

  test('a save during operations holds whole steps only', () async {
    await connect(me, peer);
    final work = [
      for (var i = 0; i < 10; i++) ...[
        say(me.signal, peer, 'm$i'),
        me.signal.saveSessionStore(file.path),
      ],
    ];
    await Future.wait<Object>(work);
    expect(await me.signal.saveSessionStore(file.path), isTrue);
    final s = next();
    await load(s);
    final wire = jsonDecode(utf8.decode(await say(s, peer, 'next'))) as Map;
    expect(wire['messageNumber'], 10);
  });

  group('a file that was not loaded is not written over', () {
    late Uint8List before;
    setUp(() async {
      expect(await me.signal.saveSessionStore(file.path), isTrue);
      before = file.readAsBytesSync();
    });

    Future<void> refused(SignalProtocolService s) async {
      expect(await s.saveSessionStore(file.path), isFalse);
      expect(file.readAsBytesSync(), before);
    }

    test('never asked for', () async {
      final s = next();
      await s.generateIdentityKeyPair();
      await refused(s);
    });

    test('another key', () async {
      final s = next()..setStoreEncryptionKey(Uint8List(32));
      expect(await load(s), SessionStoreStatus.cannotBeOpened);
      await refused(s);
      s.setStoreEncryptionKey(_key);
      expect(await load(s), SessionStoreStatus.loaded);
      expect(await s.saveSessionStore(file.path), isTrue);
    });

    test('no key: neither read nor written', () async {
      final s = SignalProtocolService(identityStore: me.store);
      expect(await load(s), SessionStoreStatus.noKey);
      await refused(s);
      expect(await s.saveSessionStore('${dir.path}/other.bin'), isFalse);
      expect(File('${dir.path}/other.bin').existsSync(), isFalse);
    });

    test('damaged, also after an earlier load of the same path', () async {
      final s = next();
      expect(await load(s), SessionStoreStatus.loaded);
      before = Uint8List.fromList(before)..[40] ^= 1;
      file.writeAsBytesSync(before);
      final identity = s.identityPublicKey;
      expect(await load(s), SessionStoreStatus.cannotBeOpened);
      expect(s.identityPublicKey, identity, reason: 'memory is as it was');
      await refused(s);
    });

    test('empty, or not an object inside', () async {
      for (final write in [
        () => file.writeAsBytesSync(const []),
        () => _seal(file, [1, 2]),
      ]) {
        write();
        before = file.readAsBytesSync();
        final s = next();
        expect(await load(s), SessionStoreStatus.cannotBeOpened);
        await refused(s);
      }
    });

    test('it cannot be read', () async {
      file.deleteSync();
      Directory(file.path).createSync();
      final s = next();
      expect(await load(s), isNot(SessionStoreStatus.loaded));
      expect(await s.saveSessionStore(file.path), isFalse);
      expect(Directory(file.path).existsSync(), isTrue);
    });
  });

  test('a load takes the place of the state in memory', () async {
    await connect(me, peer);
    expect(await me.signal.saveSessionStore(file.path), isTrue);
    final third = await testPeer(3);
    await connect(me, third);
    await me.signal.generateSignedPreKey(7);
    expect(await load(me.signal), SessionStoreStatus.loaded);
    expect(await me.signal.hasSession(peer.peerId, peer.deviceId), isTrue);
    expect(await me.signal.hasSession(third.peerId, third.deviceId), isFalse);
    expect(me.signal.signedPreKeyPublicKey(7), isNull);
    expect(me.signal.getRemoteIdentityKey(third.peerId), isNull);
  });

  test('a record that does not parse is dropped and counted; the others load',
      () async {
    final third = await testPeer(3);
    await connect(me, peer);
    await connect(me, third);
    expect(await me.signal.saveSessionStore(file.path), isTrue);
    final content = _open(file);
    final sessions = content['sessions'] as Map<String, dynamic>;
    sessions['${third.peerId}:${third.deviceId}'] = [
      {'rootKey': 5}
    ];
    (content['signedPreKeys'] as Map<String, dynamic>)['1'] = {'keyId': 1};
    _seal(file, content);

    final s = next();
    final result = await s.loadSessionStore(file.path);
    expect((result.status, result.droppedRecords),
        (SessionStoreStatus.loadedWithDroppedRecords, 2));
    expect(await s.hasSession(peer.peerId, peer.deviceId), isTrue);
    expect(await s.hasSession(third.peerId, third.deviceId), isFalse);
    expect(s.hasIdentityKey, isTrue);
  });

  test('temporary files of a killed save go; other files stay', () async {
    final left = File('${file.path}.0123abcd.tmp')..writeAsStringSync('x');
    final others = [
      File('${file.path}.bak'),
      File('${dir.path}/store2.bin.0123abcd.tmp'),
    ]..forEach((f) => f.writeAsStringSync('x'));
    expect(await me.signal.saveSessionStore(file.path), isTrue);
    expect(left.existsSync(), isFalse);
    expect([for (final f in others) f.existsSync()], [true, true]);
  });

  test('a write that fails says so, and the state stays unsaved', () async {
    expect(await me.signal.saveSessionStore('${dir.path}/none/store.bin'),
        isFalse);
    expect(me.signal.hasUnsavedChanges, isTrue);
  });

  test('the store key: 32 bytes, copied', () async {
    for (final length in [0, 31, 33]) {
      expect(() => me.signal.setStoreEncryptionKey(Uint8List(length)),
          throwsArgumentError);
    }
    final key = Uint8List.fromList(_key);
    me.signal.setStoreEncryptionKey(key);
    key.fillRange(0, 32, 0);
    expect(await me.signal.saveSessionStore(file.path), isTrue);
    expect(await load(next()), SessionStoreStatus.loaded);
  });

  group('into a state store', () {
    setUp(() async {
      await connect(me, peer);
      expect(await me.signal.saveSessionStore(file.path), isTrue);
    });

    test('once: the state goes on from the store', () async {
      final store = MemorySignalStateStore();
      final s = next(store: store);
      final result = await s.loadSessionStore(file.path);
      expect(result.status, SessionStoreStatus.loaded);
      expect(result.identity!.publicKey, me.identityKey);
      expect(result.identity!.privateKey, me.identityPrivateKey);
      expect(await hear(peer.signal, me, await say(s, peer, 'hello')), 'hello');
      expect(await load(s), SessionStoreStatus.stateStoreNotEmpty);
      expect(await hear(peer.signal, me, await say(s, peer, 'again')), 'again');
      expect(s.hasUnsavedChanges, isFalse);
      expect(() => s.saveSessionStore(file.path), throwsStateError);
    });

    for (final at in [Fault.write, Fault.afterCommit]) {
      test('a commit that fails (${at.name}) moves all or nothing', () async {
        final store = MemorySignalStateStore()..arm(at);
        final s = next(store: store);
        await expectLater(s.loadSessionStore(file.path),
            throwsA(isA<SignalStoreUnavailable>()));
        final again = await s.loadSessionStore(file.path);
        expect(
            again.status,
            at == Fault.write
                ? SessionStoreStatus.loaded
                : SessionStoreStatus.stateStoreNotEmpty);
        expect(again.identity!.publicKey, me.identityKey,
            reason: 'the identity is needed either way');
        expect(await s.hasSession(peer.peerId, peer.deviceId), isTrue);
      });
    }
  });

  test('saves and clearIdentity at once: no file without its key', () async {
    await connect(me, peer);
    final save = outcome(me.signal.saveSessionStore(file.path));
    await me.signal.clearIdentity();
    expect(await save, isFalse);
    expect(file.existsSync(), isFalse);
  });
}
