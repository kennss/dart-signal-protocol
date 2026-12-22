/// @file        refused_message_state_test.dart
/// @description V-01: a message that does not authenticate changes nothing. The whole encoded session state is compared
///              before and after a refused message on every decrypt path (active, archived, retained for a base key):
///              the header of a message in flight, a longer previous chain, a flood that pushes skipped keys out. And
///              with honest traffic only: a late message of an older session leaves the newest session as it was, so
///              a replay stays a copy
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - _connect() / _send() / _open(): a session from the peer's bundle, encrypt, decrypt as the certified sender
///  - _states(): every ratchet state the service would save (active, archived, retained)
///  - _expectRefused(): deliver a message that must fail and leave every state as it was
///  - main(): the cases above
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:pinenacl/x25519.dart' as nacl;
import 'package:test/test.dart';

import 'identity_test_support.dart';

const _devA = '0a0a0a0a-0000-4000-8000-00000000000a';
const _devB = '0b0b0b0b-0000-4000-8000-00000000000b';

final _rng = Random.secure();

Uint8List _random(int n) => Uint8List.fromList(List.generate(n, (_) => _rng.nextInt(256)));

String _hex(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

/// A ciphertext field that parses (at least nonce + tag) and authenticates under no key.
String _junk() => _hex(_random(64));

String _freshRatchetKey() => _hex(X25519KeyPair.generate().publicKey);

Map<String, dynamic> _wire(Map<String, dynamic> message) =>
    jsonDecode(utf8.decode(message['ciphertext'] as Uint8List)) as Map<String, dynamic>;

int _counter(Map<String, dynamic> message) => _wire(message)['messageNumber'] as int;

Map<String, dynamic> _message(Map<String, dynamic> wire, {int type = 1}) =>
    {'ciphertext': Uint8List.fromList(utf8.encode(jsonEncode(wire))), 'messageType': type};

Future<void> _connect(TestParty from, TestParty to, {int? opkIndex = 0}) => from.signal.createSession(
      recipientId: to.peerId,
      deviceId: to.deviceId,
      preKeyBundle: to.bundle(
        binding: to.bindingFor(epoch: 1000),
        accountPublicKey: to.accountPub,
        opkIndex: opkIndex,
      ),
    );

Future<Map<String, dynamic>> _send(TestParty from, TestParty to, String text) => from.signal.encryptMessage(
      recipientId: to.peerId,
      deviceId: to.deviceId,
      plaintext: Uint8List.fromList(utf8.encode(text)),
    );

Future<String> _open(TestParty at, TestParty from, Map<String, dynamic> message) async =>
    utf8.decode(await at.signal.decryptMessage(
      senderId: from.peerId,
      deviceId: from.deviceId,
      ciphertext: message['ciphertext'] as Uint8List,
      messageType: message['messageType'] as int,
      certifiedIdentityKey: from.identityKey,
      envelopeDeviceId: from.deviceId,
    ));

/// Every ratchet state [party] would write now. The digests remembered per base key are left out: a refused prekey
/// message is remembered on purpose, so that it is reported once.
Future<Map<String, List<Object?>>> _states(TestParty party) async {
  final dir = await Directory.systemTemp.createTemp('refused_state_');
  try {
    final key = _random(32);
    party.signal.setStoreEncryptionKey(key);
    final path = '${dir.path}/store.bin';
    expect(await party.signal.saveSessionStore(path), isTrue);
    final raw = await File(path).readAsBytes();
    final plain = nacl.SecretBox(key)
        .decrypt(nacl.EncryptedMessage(nonce: raw.sublist(0, 24), cipherText: raw.sublist(24)));
    final store = jsonDecode(utf8.decode(plain)) as Map<String, dynamic>;
    List<Object?> all(String field, Object? Function(Map<String, dynamic>) pick) => [
          for (final list in (store[field] as Map<String, dynamic>? ?? const {}).values)
            for (final item in list as List) pick(item as Map<String, dynamic>),
        ];
    return {
      'active': all('sessions', (s) => s),
      'archived': all('archivedSessions', (a) => a['sessionJson']),
      'retained': all('retainedBaseKeys', (r) => r['sessionJson']),
    };
  } finally {
    await dir.delete(recursive: true);
  }
}

Future<void> _expectRefused(TestParty at, TestParty from, Map<String, dynamic> message) async {
  final before = jsonEncode(await _states(at));
  await expectLater(
    _open(at, from, message),
    throwsA(isA<SignalProtocolException>().having((e) => e is MalformedMessageException, 'malformed', isFalse)),
  );
  expect(jsonEncode(await _states(at)), before, reason: 'a refused message changed a stored ratchet state');
}

void main() {
  late TestParty alice;
  late TestParty bob;

  setUp(() async {
    alice = await TestParty.create(seedByte: 1, deviceId: _devA);
    bob = await TestParty.create(seedByte: 2, deviceId: _devB);
    for (final p in [alice, bob]) {
      p.signal.setLocalIdentityBinding(p.localBinding(epoch: 1000));
    }
    await _connect(alice, bob);
  });

  /// One message each way: both sides are past the prekey state.
  Future<void> handshake() async {
    expect(await _open(bob, alice, await _send(alice, bob, 'first')), 'first');
    expect(await _open(alice, bob, await _send(bob, alice, 'reply')), 'reply');
  }

  test('toJson() shares no container with the session', () {
    final session = DoubleRatchetSession.initSender(_random(32), X25519KeyPair.generate().publicKey);
    final snapshot = session.toJson();
    session.skippedKeys['aa:1'] = 'bb';
    expect(snapshot['skippedKeys'], isEmpty);
  });

  group('active session', () {
    test('a junk message under the header of one in flight does not cost it its key', () async {
      await handshake();
      final inFlight = await _send(alice, bob, 'in flight');
      expect(await _open(bob, alice, await _send(alice, bob, 'arrives first')), 'arrives first');

      await _expectRefused(bob, alice, _message({..._wire(inFlight), 'ciphertext': _junk()}));

      expect(await _open(bob, alice, inFlight), 'in flight');
    });

    test('a junk message that claims a longer previous chain parks no key', () async {
      await handshake();
      final x0 = await _send(alice, bob, 'x0');
      expect(await _open(bob, alice, x0), 'x0');

      await _expectRefused(
          bob,
          alice,
          _message({
            'ciphertext': _junk(),
            'ratchetPublicKey': _freshRatchetKey(),
            'messageNumber': 0,
            'previousChainLength': _counter(x0) + 1 + 3,
          }));

      final x1 = await _send(alice, bob, 'x1');
      expect(await _open(bob, alice, x1), 'x1');
      await expectLater(_open(bob, alice, x1), throwsA(isA<DuplicateMessageException>()));
    });

    test('a junk message that fills the skipped-key limit pushes no key out', () async {
      await handshake();
      final d0 = await _send(alice, bob, 'd0');
      final d1 = await _send(alice, bob, 'd1');
      final d2 = await _send(alice, bob, 'd2');
      expect(await _open(bob, alice, d2), 'd2');

      await _expectRefused(
          bob,
          alice,
          _message({
            'ciphertext': _junk(),
            'ratchetPublicKey': _freshRatchetKey(),
            'messageNumber': maxSkippedKeys,
            'previousChainLength': _counter(d2) + 1 + maxSkippedKeys,
          }));

      expect(await _open(bob, alice, d0), 'd0');
      expect(await _open(bob, alice, d1), 'd1');
    });
  });

  test('archived session: a refused message changes nothing, the one in flight opens', () async {
    await handshake();
    final inFlight = await _send(alice, bob, 'in flight');
    expect(await _open(bob, alice, await _send(alice, bob, 'arrives first')), 'arrives first');
    await bob.signal.archiveSession(alice.peerId, alice.deviceId);
    expect((await _states(bob))['archived'], isNotEmpty);

    await _expectRefused(bob, alice, _message({..._wire(inFlight), 'ciphertext': _junk()}));

    expect(await _open(bob, alice, inFlight), 'in flight');
  });

  test('state retained for a base key: a refused prekey message changes nothing, the one in flight opens', () async {
    final inFlight = await _send(alice, bob, 'in flight');
    expect(inFlight['messageType'], 2);
    expect(await _open(bob, alice, await _send(alice, bob, 'arrives first')), 'arrives first');
    await bob.signal.archiveSession(alice.peerId, alice.deviceId);
    // Later resets push it out of the archive; its state stays with its base key.
    for (var i = 0; (await _states(bob))['retained']!.whereType<Map<String, dynamic>>().isEmpty; i++) {
      expect(i, lessThan(20), reason: 'the archive has a cap per peer');
      await _connect(alice, bob, opkIndex: null);
      expect(await _open(bob, alice, await _send(alice, bob, 'reset $i')), 'reset $i');
      await bob.signal.archiveSession(alice.peerId, alice.deviceId);
    }

    await _expectRefused(bob, alice, _message({..._wire(inFlight), 'ciphertext': _junk()}, type: 2));

    expect(await _open(bob, alice, inFlight), 'in flight');
  });

  test('honest traffic: a late message of an older session leaves the newest one as it was', () async {
    // Session 1: four messages, an answer, and the first message of Alice's next chain held back.
    for (final text in ['a1', 'a2', 'a3', 'a4']) {
      expect(await _open(bob, alice, await _send(alice, bob, text)), text);
    }
    expect(await _open(alice, bob, await _send(bob, alice, 'r1')), 'r1');
    final late = await _send(alice, bob, 'late');
    expect(late['messageType'], 1);

    // Session 2 (a reset on Alice's side, or both sides starting at once).
    await _connect(alice, bob, opkIndex: 1);
    expect(await _open(bob, alice, await _send(alice, bob, 'n1')), 'n1');
    expect(await _open(alice, bob, await _send(bob, alice, 'r2')), 'r2');
    expect(await _open(bob, alice, await _send(alice, bob, 'm1')), 'm1');

    // Bob tries session 2 first; the late message fails there and opens on session 1.
    expect(await _open(bob, alice, late), 'late');

    final m2 = await _send(alice, bob, 'm2');
    expect(await _open(bob, alice, m2), 'm2');
    await expectLater(_open(bob, alice, m2), throwsA(isA<DuplicateMessageException>()),
        reason: 'the replay opened a second time');
  });
}
