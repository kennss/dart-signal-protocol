/// @file        session_duplicates_test.dart
/// @description The service layer under copies, lost keys, junk and races (backport SnowChat 61d016d, Sealed Sender
///              v3 design §7.2, §8, §15.4), over the real SignalProtocolService: a copy of a message already opened is
///              a DuplicateMessageException out of decryptMessage — the trial loops (active and archived) do not
///              swallow it — and moves nothing; a message whose skipped key was pushed out is a
///              MessageKeyEvictedException; a prekey message that does not decrypt leaves the one-time prekey; two
///              first messages of one base key opened at once make one session; malformed input is a typed
///              MalformedMessageException, never an Error; the base-key retention follows the Sealed Sender windows.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-10
/// @lastUpdated 2026-12-10 (created for 0.6.0)
///
/// @functions
///  - _send() / _open(): thin encrypt / decrypt wrappers (the transport certifies the sender's identity key)
///  - _handshake(): first message and reply, both sides hold the session
///  - main(): the cases above
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'identity_test_support.dart';

const _devA = '11111111-1111-4111-8111-111111111111';
const _devB = '22222222-2222-4222-8222-222222222222';
const _epoch = 1000;

Uint8List _bytes(String text) => Uint8List.fromList(utf8.encode(text));

Future<Map<String, dynamic>> _send(TestParty from, TestParty to, String t) =>
    from.signal.encryptMessage(
        recipientId: to.peerId, deviceId: to.deviceId, plaintext: _bytes(t));

Future<String> _open(
        TestParty at, TestParty from, Map<String, dynamic> message) async =>
    utf8.decode(await at.signal.decryptMessage(
      senderId: from.peerId,
      deviceId: from.deviceId,
      ciphertext: message['ciphertext'] as Uint8List,
      messageType: message['messageType'] as int,
      certifiedIdentityKey: from.identityKey,
      envelopeDeviceId: from.deviceId,
    ));

final _isDuplicate = throwsA(isA<DuplicateMessageException>());
final _isMalformed = throwsA(isA<MalformedMessageException>());

void main() {
  late TestParty alice;
  late TestParty bob;

  setUp(() async {
    alice = await TestParty.create(seedByte: 1, deviceId: _devA);
    bob = await TestParty.create(seedByte: 2, deviceId: _devB);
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
  });

  Future<void> handshake() async {
    expect(await _open(bob, alice, await _send(alice, bob, 'first')), 'first');
    expect(await _open(alice, bob, await _send(bob, alice, 'reply')), 'reply');
  }

  group('a copy of a message already opened', () {
    test(
        'opened twice: DuplicateMessageException, and the session does not move',
        () async {
      await handshake();
      final m = await _send(alice, bob, 'once');
      expect(m['messageType'], 1);
      expect(await _open(bob, alice, m), 'once');
      await expectLater(_open(bob, alice, m), _isDuplicate);
      expect(await _open(bob, alice, await _send(alice, bob, 'next')), 'next');
    });

    test('out of order: each opens once; the skipped one again is a copy',
        () async {
      await handshake();
      final a = await _send(alice, bob, 'a');
      final b = await _send(alice, bob, 'b');
      expect(await _open(bob, alice, b), 'b');
      expect(await _open(bob, alice, a), 'a');
      await expectLater(_open(bob, alice, a), _isDuplicate);
      await expectLater(_open(bob, alice, b), _isDuplicate);
    });

    test('a message of a chain before the last ratchet turn is a copy',
        () async {
      await handshake();
      final old = await _send(alice, bob, 'old chain');
      expect(await _open(bob, alice, old), 'old chain');
      expect(await _open(alice, bob, await _send(bob, alice, 'turn')), 'turn');
      expect(await _open(bob, alice, await _send(alice, bob, 'new chain')),
          'new chain');
      await expectLater(_open(bob, alice, old), _isDuplicate);
      expect(
          await _open(bob, alice, await _send(alice, bob, 'after')), 'after');
    });

    test('a copy opened by an archived session is a copy too', () async {
      await handshake();
      final m = await _send(alice, bob, 'before reset');
      expect(await _open(bob, alice, m), 'before reset');
      await bob.signal.archiveSession(alice.peerId, alice.deviceId);
      await expectLater(_open(bob, alice, m), _isDuplicate);
    });
  });

  test('a message whose skipped key was pushed out: MessageKeyEvictedException',
      () async {
    await handshake();
    final early = <Map<String, dynamic>>[];
    for (var i = 0; i < 400; i++) {
      early.add(await _send(alice, bob, 'a$i'));
    }
    expect(await _open(bob, alice, early.last), 'a399');
    expect(await _open(alice, bob, await _send(bob, alice, 'turn')), 'turn');
    final later = <Map<String, dynamic>>[];
    for (var i = 0; i < 200; i++) {
      later.add(await _send(alice, bob, 'b$i'));
    }
    expect(await _open(bob, alice, later.last), 'b199');
    await expectLater(_open(bob, alice, early.first),
        throwsA(isA<MessageKeyEvictedException>()));
    expect(await _open(bob, alice, early[300]), 'a300');
    await expectLater(_open(bob, alice, early[300]), _isDuplicate);
  });

  group('the one-time prekey', () {
    test(
        'a prekey message that does not decrypt leaves it; the real one uses it',
        () async {
      final opkId = bob.oneTimePreKeys[0]['keyId'] as int;
      final first = await _send(alice, bob, 'first');
      expect(first['messageType'], 2);
      final json = jsonDecode(utf8.decode(first['ciphertext'] as Uint8List))
          as Map<String, dynamic>;
      final body = json['ciphertext'] as String;
      final flipped =
          (int.parse(body.substring(body.length - 2), radix: 16) ^ 0x01)
              .toRadixString(16)
              .padLeft(2, '0');
      json['ciphertext'] = body.substring(0, body.length - 2) + flipped;
      final garbage = {
        'ciphertext': _bytes(jsonEncode(json)),
        'messageType': 2,
      };

      await expectLater(
          _open(bob, alice, garbage), throwsA(isA<SignalProtocolException>()));
      expect(bob.signal.hasOneTimePreKey(opkId), isTrue);
      expect(
          await bob.signal.hasSession(alice.peerId, alice.deviceId), isFalse);

      expect(await _open(bob, alice, first), 'first');
      expect(bob.signal.hasOneTimePreKey(opkId), isFalse);
    });

    test(
        'two first messages of one base key opened at once: both open, one session',
        () async {
      final opkId = bob.oneTimePreKeys[0]['keyId'] as int;
      final p1 = await _send(alice, bob, 'p1');
      final p2 = await _send(alice, bob, 'p2');
      expect([p1['messageType'], p2['messageType']], [2, 2]);
      final opened =
          await Future.wait([_open(bob, alice, p1), _open(bob, alice, p2)]);
      expect(opened, ['p1', 'p2']);
      expect(bob.signal.hasOneTimePreKey(opkId), isFalse);
      expect(
          await _open(alice, bob, await _send(bob, alice, 'reply')), 'reply');
      expect(
          await _open(bob, alice, await _send(alice, bob, 'after')), 'after');
    });
  });

  group('malformed input is a MalformedMessageException, never an Error', () {
    Future<Uint8List> raw(Object body, int type, {Uint8List? bytes}) =>
        bob.signal.decryptMessage(
          senderId: alice.peerId,
          deviceId: alice.deviceId,
          ciphertext: bytes ?? _bytes(jsonEncode(body)),
          messageType: type,
          certifiedIdentityKey: alice.identityKey,
          envelopeDeviceId: alice.deviceId,
        );

    late Map<String, dynamic> prekey;
    late Map<String, dynamic> normal;
    setUp(() async {
      await handshake();
      final p = await _send(alice, bob, 'x');
      normal = jsonDecode(utf8.decode(p['ciphertext'] as Uint8List))
          as Map<String, dynamic>;
      final other = await TestParty.create(seedByte: 3, deviceId: _devA);
      other.signal.setLocalIdentityBinding(other.localBinding(epoch: _epoch));
      await other.signal.createSession(
        recipientId: bob.peerId,
        deviceId: bob.deviceId,
        preKeyBundle: bob.bundle(
            binding: bob.bindingFor(epoch: _epoch),
            accountPublicKey: bob.accountPub,
            opkIndex: 1),
      );
      final q = await _send(other, bob, 'y');
      prekey = jsonDecode(utf8.decode(q['ciphertext'] as Uint8List))
          as Map<String, dynamic>;
      // Present it as Alice's key so the certified-identity check passes and
      // the parser is what refuses.
      prekey['identityKey'] = hexLower(alice.identityKey);
    });

    test('not UTF-8, not JSON, not an object', () async {
      for (final type in [1, 2]) {
        await expectLater(
            raw('', type, bytes: Uint8List.fromList([0xff, 0xfe])),
            _isMalformed);
        await expectLater(raw('', type, bytes: _bytes('{')), _isMalformed);
        await expectLater(raw([1, 2, 3], type), _isMalformed);
      }
    });

    test('a missing or mistyped field', () async {
      for (final field in [
        'ciphertext',
        'ratchetPublicKey',
        'messageNumber',
        'previousChainLength',
      ]) {
        await expectLater(
            raw(Map<String, dynamic>.from(normal)..remove(field), 1),
            _isMalformed,
            reason: 'normal without $field');
        await expectLater(
            raw(Map<String, dynamic>.from(normal)..[field] = true, 1),
            _isMalformed,
            reason: 'normal with a bool $field');
      }
      for (final field in ['identityKey', 'ephemeralKey', 'ciphertext']) {
        await expectLater(
            raw(Map<String, dynamic>.from(prekey)..remove(field), 2),
            _isMalformed,
            reason: 'prekey without $field');
      }
    });

    test('bad hex, a wrong key length, a counter out of range', () async {
      await expectLater(
          raw(Map<String, dynamic>.from(normal)..['ratchetPublicKey'] = 'zz',
              1),
          _isMalformed);
      await expectLater(
          raw(Map<String, dynamic>.from(normal)..['ratchetPublicKey'] = '-1',
              1),
          _isMalformed);
      await expectLater(
          raw(Map<String, dynamic>.from(normal)..['ratchetPublicKey'] = 'aa',
              1),
          _isMalformed);
      await expectLater(
          raw(Map<String, dynamic>.from(normal)..['ciphertext'] = 'aabb', 1),
          _isMalformed);
      await expectLater(
          raw(Map<String, dynamic>.from(normal)..['messageNumber'] = -1, 1),
          _isMalformed);
      await expectLater(
          raw(Map<String, dynamic>.from(normal)..['messageNumber'] = 1 << 32,
              1),
          _isMalformed);
      await expectLater(
          raw(Map<String, dynamic>.from(prekey)..['ephemeralKey'] = 'abcd', 2),
          _isMalformed);
    });

    test('resolveSealedMessageType: a prekey header with bad hex is malformed',
        () {
      final body = _bytes(jsonEncode(
          Map<String, dynamic>.from(prekey)..['identityKey'] = 'xyz'));
      expect(() => bob.signal.resolveSealedMessageType(body, alice.identityKey),
          throwsA(isA<MalformedMessageException>()));
    });

    test('the session still works after all of it', () async {
      await expectLater(raw('', 1, bytes: _bytes('{')), _isMalformed);
      expect(await _open(bob, alice, await _send(alice, bob, 'fine')), 'fine');
    });
  });

  group('the base-key retention follows the Sealed Sender windows (F-09)', () {
    test('default: twice the largest window — 16 days', () {
      expect(const SealedTimeWindows().maxWindow, const Duration(days: 8));
      final s =
          SignalProtocolService(identityStore: InMemoryVerifiedIdentityStore());
      expect(s.baseKeyRetention, const Duration(days: 16));
    });

    test('derived from the windows given', () {
      final s = SignalProtocolService(
        identityStore: InMemoryVerifiedIdentityStore(),
        sealedWindows: const SealedTimeWindows(
            offlineRetention: Duration(days: 2),
            clockSkew: Duration(hours: 12)),
      );
      expect(s.baseKeyRetention, const Duration(days: 5));
    });

    test('a longer retention is accepted; a shorter one is refused', () {
      expect(
        SignalProtocolService(
          identityStore: InMemoryVerifiedIdentityStore(),
          baseKeyRetention: const Duration(days: 30),
        ).baseKeyRetention,
        const Duration(days: 30),
      );
      expect(
        () => SignalProtocolService(
          identityStore: InMemoryVerifiedIdentityStore(),
          baseKeyRetention: const Duration(days: 15),
        ),
        throwsArgumentError,
      );
    });
  });
}
