/// @file        double_ratchet_duplicate_test.dart
/// @description Double Ratchet copies and lost keys (backport SnowChat 61d016d, Sealed Sender v3 design §7.2, §15.4):
///              a message already opened — of the current chain below its counter, or of one of the last 5 peer
///              ratchet keys with no skipped key left — is a DuplicateMessageException thrown before any state
///              moves; a message whose skipped key was pushed out by the 500-key limit is a
///              MessageKeyEvictedException (lost, not a copy); out-of-order messages still open, each once; the
///              new fields persist, and a 0.4.x session JSON (without them) loads.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-10
/// @lastUpdated 2026-12-10 (created for 0.6.0)
///
/// @functions
///  - _pair(): a matched sender / receiver pair over X3DH
///  - _text() / _bytes(): UTF-8 helpers
///  - _state(): a session's state as a JSON string (to compare before / after)
///  - main(): the cases above
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

({DoubleRatchetSession alice, DoubleRatchetSession bob}) _pair() {
  final aliceIK = X25519KeyPair.generate();
  final bobIK = X25519KeyPair.generate();
  final bobSPK = X25519KeyPair.generate();
  final x3dh = X3DH.initiateSession(
    identityKeyPrivate: aliceIK.privateKey,
    remoteIdentityKey: bobIK.publicKey,
    remoteSignedPreKey: bobSPK.publicKey,
  );
  final bobSecret = X3DH.receiveSession(
    identityKeyPrivate: bobIK.privateKey,
    signedPreKeyPrivate: bobSPK.privateKey,
    remoteIdentityKey: aliceIK.publicKey,
    remoteEphemeralKey: x3dh.ephemeralPublicKey,
  );
  return (
    alice: DoubleRatchetSession.initSender(x3dh.sharedSecret, bobSPK.publicKey),
    bob: DoubleRatchetSession.initReceiver(
        bobSecret, bobSPK.privateKey, bobSPK.publicKey),
  );
}

Uint8List _bytes(String t) => Uint8List.fromList(utf8.encode(t));
String _text(Uint8List b) => utf8.decode(b);
String _state(DoubleRatchetSession s) => jsonEncode(s.toJson());

final _isDuplicate = throwsA(isA<DuplicateMessageException>());
final _isEvicted = throwsA(isA<MessageKeyEvictedException>());

void main() {
  group('a copy of a message already opened', () {
    test('opened twice: DuplicateMessageException, and the state does not move',
        () {
      final s = _pair();
      final m = s.alice.encrypt(_bytes('once'));
      expect(_text(s.bob.decrypt(m)), 'once');
      final before = _state(s.bob);
      expect(() => s.bob.decrypt(m), _isDuplicate);
      expect(_state(s.bob), before);
      expect(_text(s.bob.decrypt(s.alice.encrypt(_bytes('next')))), 'next');
    });

    test('out of order: each opens once; the skipped one again is a copy', () {
      final s = _pair();
      final a = s.alice.encrypt(_bytes('a'));
      final b = s.alice.encrypt(_bytes('b'));
      final c = s.alice.encrypt(_bytes('c'));
      expect(_text(s.bob.decrypt(c)), 'c');
      expect(_text(s.bob.decrypt(a)), 'a');
      expect(() => s.bob.decrypt(a), _isDuplicate);
      expect(_text(s.bob.decrypt(b)), 'b');
      expect(() => s.bob.decrypt(b), _isDuplicate);
      expect(() => s.bob.decrypt(c), _isDuplicate);
    });

    test('a message of a chain before the last ratchet turn is a copy', () {
      final s = _pair();
      final old = s.alice.encrypt(_bytes('old chain'));
      expect(_text(s.bob.decrypt(old)), 'old chain');
      expect(_text(s.alice.decrypt(s.bob.encrypt(_bytes('turn')))), 'turn');
      expect(_text(s.bob.decrypt(s.alice.encrypt(_bytes('new chain')))),
          'new chain');
      final before = _state(s.bob);
      expect(() => s.bob.decrypt(old), _isDuplicate);
      expect(_state(s.bob), before);
      expect(_text(s.bob.decrypt(s.alice.encrypt(_bytes('after')))), 'after');
    });

    test('a skipped message of an earlier chain still opens once', () {
      final s = _pair();
      final first = s.alice.encrypt(_bytes('first'));
      final late = s.alice.encrypt(_bytes('late'));
      expect(_text(s.bob.decrypt(first)), 'first');
      expect(_text(s.alice.decrypt(s.bob.encrypt(_bytes('turn')))), 'turn');
      expect(_text(s.bob.decrypt(s.alice.encrypt(_bytes('new')))), 'new');
      expect(_text(s.bob.decrypt(late)), 'late');
      expect(() => s.bob.decrypt(late), _isDuplicate);
    });

    test('the last 5 peer ratchet keys are remembered, newest first', () {
      final s = _pair();
      final keys = <Uint8List>[];
      for (var turn = 0; turn < 7; turn++) {
        final m = s.alice.encrypt(_bytes('a$turn'));
        keys.add(m.ratchetPublicKey);
        s.bob.decrypt(m);
        s.alice.decrypt(s.bob.encrypt(_bytes('b$turn')));
      }
      expect(s.bob.previousRemoteRatchetKeys.length,
          DoubleRatchetSession.maxPreviousRemoteRatchetKeys);
      // The current one is keys.last; the remembered ones are the 5 before it.
      expect(s.bob.previousRemoteRatchetKeys.first, keys[5]);
      expect(s.bob.previousRemoteRatchetKeys.last, keys[1]);
    });
  });

  group('skipped keys pushed out by the limit', () {
    test('a message whose key was pushed out fails as lost, not as a copy', () {
      final s = _pair();
      final early = <EncryptedMessage>[];
      for (var i = 0; i < 400; i++) {
        early.add(s.alice.encrypt(_bytes('a$i')));
      }
      expect(_text(s.bob.decrypt(early.last)), 'a399');
      expect(_text(s.alice.decrypt(s.bob.encrypt(_bytes('turn')))), 'turn');
      final later = <EncryptedMessage>[];
      for (var i = 0; i < 200; i++) {
        later.add(s.alice.encrypt(_bytes('b$i')));
      }
      expect(_text(s.bob.decrypt(later.last)), 'b199');
      // 399 + 199 skipped keys > 500: the oldest of the first chain went.
      expect(s.bob.skippedKeys.length, maxSkippedKeys);
      expect(s.bob.evictedSkippedKeys.length, 399 + 199 - maxSkippedKeys);
      final before = _state(s.bob);
      expect(() => s.bob.decrypt(early.first), _isEvicted);
      expect(_state(s.bob), before);
      // A skipped key still held opens; then it is a copy.
      expect(_text(s.bob.decrypt(early[300])), 'a300');
      expect(() => s.bob.decrypt(early[300]), _isDuplicate);

      // The markers persist.
      final reloaded = DoubleRatchetSession.fromJson(
          jsonDecode(jsonEncode(s.bob.toJson())) as Map<String, dynamic>);
      expect(() => reloaded.decrypt(early[1]), _isEvicted);
    });

    test('at most maxEvictedSkippedKeys markers are kept, oldest out first',
        () {
      final s = _pair();
      s.bob.decrypt(s.alice.encrypt(_bytes('start')));
      final json = s.bob.toJson();
      json['evictedSkippedKeys'] = [
        for (var i = 0; i < DoubleRatchetSession.maxEvictedSkippedKeys; i++)
          '00000000000000aa:$i',
      ];
      final bob = DoubleRatchetSession.fromJson(
          jsonDecode(jsonEncode(json)) as Map<String, dynamic>);
      // 501 skipped keys in one go: one eviction.
      for (var i = 0; i < maxSkippedKeys; i++) {
        s.alice.encrypt(_bytes('skip'));
      }
      // 500 skipped keys held: at the limit, nothing pushed out yet.
      expect(_text(bob.decrypt(s.alice.encrypt(_bytes('far')))), 'far');
      expect(bob.evictedSkippedKeys.length,
          DoubleRatchetSession.maxEvictedSkippedKeys);
      // One more skipped key pushes out the oldest; its marker goes in, the
      // oldest marker goes out.
      s.alice.encrypt(_bytes('gap'));
      bob.decrypt(s.alice.encrypt(_bytes('x')));
      expect(bob.evictedSkippedKeys.length,
          DoubleRatchetSession.maxEvictedSkippedKeys);
      expect(bob.evictedSkippedKeys.first, '00000000000000aa:1');
    });
  });

  group('persistence', () {
    test('the new fields round-trip through toJson / fromJson', () {
      final s = _pair();
      final old = s.alice.encrypt(_bytes('old'));
      s.bob.decrypt(old);
      s.alice.decrypt(s.bob.encrypt(_bytes('turn')));
      s.bob.decrypt(s.alice.encrypt(_bytes('new')));
      final json =
          jsonDecode(jsonEncode(s.bob.toJson())) as Map<String, dynamic>;
      expect(json['previousRemoteRatchetKeys'], hasLength(1));
      final bob = DoubleRatchetSession.fromJson(json);
      expect(bob.previousRemoteRatchetKeys.single, old.ratchetPublicKey);
      expect(() => bob.decrypt(old), _isDuplicate);
    });

    test('a 0.4.x session JSON (no new fields) loads and keeps working', () {
      final s = _pair();
      s.bob.decrypt(s.alice.encrypt(_bytes('first')));
      final json = s.bob.toJson()
        ..remove('previousRemoteRatchetKeys')
        ..remove('evictedSkippedKeys');
      final bob = DoubleRatchetSession.fromJson(
          jsonDecode(jsonEncode(json)) as Map<String, dynamic>);
      expect(bob.previousRemoteRatchetKeys, isEmpty);
      expect(bob.evictedSkippedKeys, isEmpty);
      expect(_text(bob.decrypt(s.alice.encrypt(_bytes('second')))), 'second');
      expect(_text(s.alice.decrypt(bob.encrypt(_bytes('reply')))), 'reply');
    });
  });
}
