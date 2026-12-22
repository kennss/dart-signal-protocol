/// @file        identity_admission_race_test.dart
/// @description Admitting a peer's identity while something else happens: the peer's old and new install at once with an identity store that is slow or fails, a kill before
///              the commit, and a first message that does not open.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - main(): the cases above
///  - _Storage: an identity store whose calls can be slow or fail, and which lists the writes
///  - _Peer: one account, before and after a reinstall
library;

import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'identity_test_support.dart';
import 'memory_state_store.dart';
import 'signal_device.dart';

/// What the identity store keeps of an account.
enum _Part { record, digest, latch }

/// The keychain said no.
class _StorageError implements Exception {}

class _Storage extends InMemoryVerifiedIdentityStore {
  /// The call with this number (from 0) answers late.
  int? slowCall;
  int _calls = 0;

  /// The next read / write of this part fails; [written]: the write had been
  /// done.
  _Part? failRead, failWrite;
  bool written = false;

  /// The parts written, in order.
  final List<_Part> writes = [];

  Future<void> _wait() async {
    if (slowCall != null && _calls++ == slowCall) {
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
  }

  Future<T> _read<T>(_Part part, Future<T> Function() read) async {
    if (failRead == part) {
      failRead = null;
      throw _StorageError();
    }
    final value = await read();
    await _wait();
    return value;
  }

  Future<void> _write(_Part part, Future<void> Function() write) async {
    await _wait();
    final fails = failWrite == part;
    if (fails) failWrite = null;
    if (!fails || written) {
      await write();
      writes.add(part);
    }
    if (fails) throw _StorageError();
  }

  @override
  Future<VerifiedIdentityRecord?> readRecord(String peerId,
          {bool fresh = false}) =>
      _read(_Part.record, () => super.readRecord(peerId, fresh: fresh));

  @override
  Future<void> writeRecord(VerifiedIdentityRecord record) =>
      _write(_Part.record, () => super.writeRecord(record));

  @override
  Future<int?> readLatch(String peerId, {bool fresh = false}) =>
      _read(_Part.latch, () => super.readLatch(peerId, fresh: fresh));

  @override
  Future<void> writeLatch(String peerId, int epoch) =>
      _write(_Part.latch, () => super.writeLatch(peerId, epoch));

  @override
  Future<String?> readLatchKeys(String peerId) =>
      _read(_Part.digest, () => super.readLatchKeys(peerId));

  @override
  Future<void> writeLatchKeys(String peerId, String value) =>
      _write(_Part.digest, () => super.writeLatchKeys(peerId, value));
}

class _Peer {
  /// The install the account left (epoch 1000), and the one it has (epoch 2000).
  final TestParty old, now;
  _Peer._(this.old, this.now);

  static Future<_Peer> of(SignalDevice me) async {
    final bundle = await me.bundle();
    Future<TestParty> install(String device, int epoch) async {
      final p =
          await TestParty.create(seedByte: 1, deviceId: device, opkCount: 1);
      p.signal.setLocalIdentityBinding(p.localBinding(epoch: epoch));
      await p.startSession(me, bundle);
      return p;
    }

    return _Peer._(await install('00000000-2222-4222-8222-0000000000a1', 1000),
        await install('00000000-2222-4222-8222-0000000000a2', 2000));
  }

  String get peerId => now.peerId;
}

final Matcher _refused = isA<IdentityBindingInvalidException>()
    .having((e) => e.reason, 'reason', IdentityBindingFailure.epochRegression);
final Matcher _deviceFailure = anyOf(
    isA<_StorageError>(),
    isA<SignalStoreUnavailable>(),
    isA<SignalProtocolException>()
        .having((e) => e.code, 'code', identityStoreTransientCode));

void main() {
  late _Storage storage;
  late SignalDevice me;
  late _Peer peer;

  setUp(() async {
    storage = _Storage();
    me = await SignalDevice.make(identities: storage);
    peer = await _Peer.of(me);
  });
  Future<Object?> hear(TestParty p, Uint8List c) => outcome(me.hear(p, c));
  Future<void> restart() => me.restart();

  /// What is stored: the epoch of the record, the latch, whether the digest is of the latched epoch.
  Future<(int?, int?, bool)> stored() async {
    final latch = await storage.latchedEpoch(peer.peerId);
    return (
      (await storage.get(peer.peerId))?.epoch,
      latch,
      (await storage.readLatchKeys(peer.peerId))?.startsWith('$latch:') ?? false
    );
  }

  Future<void> admit(
      VerifiedIdentityStore store, TestParty p, int epoch) async {
    await IdentityAdmission(store).admitBound(
      peerId: p.peerId,
      deviceId: p.deviceId,
      identityKey: p.identityKey,
      ed25519: p.ed25519,
      accountPublicKey: p.accountPub,
      epoch: epoch,
      signature: p.bindingFor(epoch: epoch).signature,
    );
  }

  group('the old and the new install at once', () {
    for (final known in [false, true]) {
      for (final oldFirst in [true, false]) {
        test(
            'every call of the storage slow in turn; the old one ${known ? 'known' : 'not known'}, '
            '${oldFirst ? 'first' : 'second'} to come', () async {
          for (var slow = 0; slow < 16; slow++) {
            storage = _Storage();
            me = await SignalDevice.make(identities: storage);
            peer = await _Peer.of(me);
            if (known) {
              expect(await hear(peer.old, await peer.old.say(me, 'hello')),
                  'hello');
            }
            final late = await peer.old.say(me, 'late'),
                fresh = await peer.now.say(me, 'fresh');
            storage.slowCall = slow;
            final both = await Future.wait(oldFirst
                ? [hear(peer.old, late), hear(peer.now, fresh)]
                : [hear(peer.now, fresh), hear(peer.old, late)]);
            storage.slowCall = null;
            final (gotOld, gotNew) =
                oldFirst ? (both[0], both[1]) : (both[1], both[0]);
            final why = 'call $slow, got $both';
            expect(gotNew, 'fresh', reason: why);
            expect(gotOld, anyOf('late', _refused), reason: why);
            expect(await stored(), (2000, 2000, true), reason: why);
            expect(await hear(peer.now, await peer.now.say(me, 'second')),
                'second',
                reason: why);
            expect(
                await hear(peer.old, await peer.old.say(me, 'again')), _refused,
                reason: why);
          }
        });
      }
    }

    test('two bare admissions: the newer stays, whichever call is slow',
        () async {
      for (var slow = 0; slow < 10; slow++) {
        final store = _Storage()..slowCall = slow;
        final both = await Future.wait([
          outcome(admit(store, peer.now, 10)),
          outcome(admit(store, peer.old, 5)),
        ]);
        expect(both, [null, _refused], reason: 'call $slow');
        expect((
          (await store.get(peer.peerId))!.epoch,
          await store.latchedEpoch(peer.peerId)
        ), (
          10,
          10
        ));
      }
    });

    test(
        'the account key pinned during an admission does not bring the old record back',
        () async {
      expect(await hear(peer.old, await peer.old.say(me, 'hello')), 'hello');
      final fresh = await peer.now.say(me, 'fresh');
      for (var slow = 0; slow < 8; slow++) {
        storage
          .._calls = 0
          ..slowCall = slow;
        final both = await Future.wait([
          me.signal.identityStore
              .pinAccountKey(peer.peerId, peer.old.accountPub),
          if (slow == 0)
            hear(peer.now, fresh)
          else
            hear(peer.now, await peer.now.say(me, 'more')),
        ]);
        expect(both, [true, slow == 0 ? 'fresh' : 'more']);
        expect(await stored(), (2000, 2000, true));
      }
    });
  });

  group('a call of the storage fails', () {
    test('the order is record, digest, latch', () async {
      storage.writes.clear();
      expect(await hear(peer.now, await peer.now.say(me, 'fresh')), 'fresh');
      expect(storage.writes, _Part.values);
    });

    for (final part in _Part.values) {
      for (final written in [false, true]) {
        for (final restarts in [false, true]) {
          test(
              'the write of the ${part.name}${written ? ', though it was done' : ''}${restarts ? ', then a restart' : ''}: '
              'nothing is lost, and there is no way back', () async {
            expect(
                await hear(peer.old, await peer.old.say(me, 'hello')), 'hello');
            final before = me.rows(StateKind.session);
            final fresh = await peer.now.say(me, 'fresh');
            storage
              ..failWrite = part
              ..written = written;
            expect(await hear(peer.now, fresh), _deviceFailure);
            expect(storage.failWrite, isNull);
            expect(me.rows(StateKind.session), before,
                reason: 'the message changed no state');
            if (restarts) await restart();

            // The record alone is enough to refuse the old install.
            if (part != _Part.record || written) {
              expect(await hear(peer.old, await peer.old.say(me, 'late')),
                  _refused);
            }
            expect(await hear(peer.now, fresh), 'fresh');
            final (record, latch, _) = await stored();
            expect((record, latch), (2000, 2000));
            await storage.remove(peer.peerId);
            await restart();
            expect(await hear(peer.old, await peer.old.say(me, 'later')),
                _refused);
          });
        }
      }
    }

    test(
        'the latch stayed behind the record: an epoch between them is refused, and the next admission raises it',
        () async {
      await admit(storage, peer.old, 1000);
      storage.failWrite = _Part.latch;
      expect(await outcome(admit(storage, peer.now, 2000)), _deviceFailure);
      final (record, latch, _) = await stored();
      expect((record, latch), (2000, 1000));
      expect(await outcome(admit(storage, peer.old, 1500)), _refused);
      await admit(storage, peer.now, 2000);
      expect(await storage.latchedEpoch(peer.peerId), 2000);
    });

    for (final part in _Part.values) {
      test('the read of the ${part.name}: tried again, the message opens',
          () async {
        // Only an epoch that is known already asks for the digest.
        if (part == _Part.digest) {
          expect(
              await hear(peer.now, await peer.now.say(me, 'hello')), 'hello');
          await me.signal.identityStore.remove(peer.peerId);
        }
        final fresh = await peer.now.say(me, 'fresh');
        storage.failRead = part;
        expect(await hear(peer.now, fresh), _deviceFailure);
        expect(storage.failRead, isNull);
        expect(await hear(peer.now, fresh), 'fresh');
        expect(await stored(), (2000, 2000, true));
      });
    }

    test(
        'killed between the identity and the commit: the message opens after the restart',
        () async {
      expect(await hear(peer.old, await peer.old.say(me, 'hello')), 'hello');
      final fresh = await peer.now.say(me, 'fresh');
      me.store.arm(Fault.write, kill: true);
      hear(peer.now, fresh).ignore();
      await me.store.killed;
      expect(await stored(), (2000, 2000, true),
          reason: 'the identity is ahead');
      await restart();
      expect(await hear(peer.now, fresh), 'fresh');
      expect(await hear(peer.old, await peer.old.say(me, 'late')), _refused);
    });
  });

  group('a first message that does not open', () {
    /// [p] starts over with a one-time prekey this device never had.
    Future<Uint8List> unopenable(TestParty p) async {
      final [key, ...] = (await p.signal.generateOneTimePreKeys(900, 1)).keys;
      await p.signal.archiveSession(me.peerId, me.deviceId);
      await p.startSession(me, await me.bundle(oneTimePreKey: key));
      return p.say(me, 'lost');
    }

    test('changes neither the identity nor the sessions of the old install',
        () async {
      expect(await hear(peer.old, await peer.old.say(me, 'hello')), 'hello');
      final before = me.rows(StateKind.session), writes = storage.writes.length;
      expect(await hear(peer.now, await unopenable(peer.now)),
          isA<SignalProtocolException>());
      expect(await stored(), (1000, 1000, true));
      expect(storage.writes, hasLength(writes));
      expect(me.rows(StateKind.session), before);
      expect(await hear(peer.old, await peer.old.say(me, 'more')), 'more');
    });

    test(
        'of an account not known yet: it is the sender\'s failure, and nothing is recorded',
        () async {
      expect(await hear(peer.now, await unopenable(peer.now)),
          isA<SignalProtocolException>());
      expect(
          await me.signal.attributeFailure(peer.peerId, peer.now.identityKey),
          isTrue);
      expect(
          await me.signal.attributeFailure(peer.peerId, peer.old.identityKey),
          isFalse);
      expect(await stored(), (null, null, false));
    });

    test(
        'a late one of the install the account left does not replace the newer '
        'proof', () async {
      for (final from in [peer.now, peer.old]) {
        expect(await hear(from, await unopenable(from)),
            isA<SignalProtocolException>());
      }
      expect(
          await me.signal.attributeFailure(peer.peerId, peer.now.identityKey),
          isTrue);
      expect(
          await me.signal.attributeFailure(peer.peerId, peer.old.identityKey),
          isFalse);
    });

    test('of the new install of a known account: it is the sender\'s failure',
        () async {
      expect(await hear(peer.old, await peer.old.say(me, 'hello')), 'hello');
      expect(await hear(peer.now, await unopenable(peer.now)),
          isA<SignalProtocolException>());
      expect(
          await me.signal.attributeFailure(peer.peerId, peer.now.identityKey),
          isTrue);
    });

    test(
        'of the install the account left, after a bundle of the new one: not the sender\'s failure',
        () async {
      expect(await hear(peer.old, await peer.old.say(me, 'hello')), 'hello');
      expect(
          await me.signal.attributeFailure(peer.peerId, peer.old.identityKey),
          isTrue);
      await admit(
          storage, peer.now, 2000); // what createSession and the directory do
      expect(
          await me.signal.attributeFailure(peer.peerId, peer.old.identityKey),
          isFalse);
      expect(
          await me.signal.attributeFailure(peer.peerId, peer.now.identityKey),
          isTrue);
    });

    test('of the install the account left: refused, not the sender\'s failure',
        () async {
      expect(await hear(peer.now, await peer.now.say(me, 'fresh')), 'fresh');
      expect(await hear(peer.old, await unopenable(peer.old)), _refused);
      expect(
          await me.signal.attributeFailure(peer.peerId, peer.old.identityKey),
          isFalse);
    });
  });

  test(
      'the sessions of the old install go when the new one is admitted, kept ones too',
      () async {
    expect(await hear(peer.old, await peer.old.say(me, 'one')), 'one');
    expect(await peer.old.hear(me, await me.say(peer.old, 'answer')), 'answer');
    final answered = await peer.old.say(me, 'on the active session');
    for (var i = 0; i < SignalLimits.activePerDevice; i++) {
      await peer.old.signal.archiveSession(me.peerId, me.deviceId);
      await peer.old.startSession(me, await me.bundle());
      expect(await hear(peer.old, await peer.old.say(me, 'x')), 'x');
    }
    await me.signal.archiveSessionsOf(peer.peerId);
    expect((me.archivedWith(peer.old), me.statesOf(peer.old)),
        (SignalLimits.activePerDevice, 1));

    expect(await hear(peer.now, await peer.now.say(me, 'fresh')), 'fresh');
    expect((
      me.activeWith(peer.old),
      me.archivedWith(peer.old),
      me.statesOf(peer.old)
    ), (
      0,
      0,
      0
    ));
    expect(me.basesOf(peer.old), hasLength(SignalLimits.activePerDevice + 2),
        reason: 'the hashes stay');
    expect(await hear(peer.old, answered), isA<SignalProtocolException>());
    expect(me.activeWith(peer.now), 1);
  });

  group('the record is gone, the chat was deleted', () {
    test(
        'other keys with the latched epoch are refused, the same ones are taken',
        () async {
      expect(await hear(peer.now, await peer.now.say(me, 'fresh')), 'fresh');
      await storage.remove(peer.peerId);
      expect(await outcome(admit(storage, peer.old, 2000)), _refused);
      expect(await outcome(admit(storage, peer.old, 1999)), _refused);
      expect(await outcome(admit(storage, peer.now, 2000)), isNull);
      expect(await stored(), (2000, 2000, true));
    });

    test('a record of 0.6.0, without a digest, leaves one when it is removed',
        () async {
      await admit(storage, peer.now, 2000);
      await storage.writeLatchKeys(peer.peerId, '');
      await storage.remove(peer.peerId);
      expect(await outcome(admit(storage, peer.old, 2000)), _refused);
      expect(await outcome(admit(storage, peer.now, 2000)), isNull);
    });

    for (final written in [false, true]) {
      final name = written
          ? 'a record of 0.6.0, which wrote none'
          : 'a write that failed';
      test(
          'the digest is made up for by the next admission of the same keys, after $name',
          () async {
        if (written) {
          await admit(storage, peer.now, 2000);
          await storage.writeLatchKeys(peer.peerId, '');
        } else {
          storage.failWrite = _Part.digest;
          expect(await outcome(admit(storage, peer.now, 2000)), _deviceFailure);
        }
        await admit(storage, peer.now, 2000);
        expect(await stored(), (2000, 2000, true));
        await storage.remove(peer.peerId);
        expect(await outcome(admit(storage, peer.old, 2000)), _refused);
      });
    }

    test('a digest of another epoch says nothing', () async {
      await admit(storage, peer.now, 2000);
      await storage.remove(peer.peerId);
      await storage.raiseLatch(peer.peerId, 3000);
      expect(await outcome(admit(storage, peer.old, 3000)), isNull);
      expect(await stored(), (3000, 3000, true));
    });
  });
}
