/// @file        certified_identity_test.dart
/// @description decryptMessage(certifiedIdentityKey:) — the identity key the transport authenticated (the Sealed
///              Sender certificate's) decides which sessions may open a message: a prekey message whose X3DH
///              identity differs is refused before anything is touched, and a session established with another
///              identity is never tried (active or archived), so its ratchet does not move
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-09
/// @lastUpdated 2026-12-09
///
/// @functions
///  - _peer() / _connect() / _send() / _recv(): bound parties and thin wrappers
///  - prekey message with a foreign certified identity: refused, no session, one-time prekey kept
///  - normal message with a foreign certified identity: not opened, the session unchanged
///  - archived session with a foreign certified identity: not opened
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'identity_test_support.dart';

const _devA = '0a0a0a0a-0000-4000-8000-00000000000a';
const _devB = '0b0b0b0b-0000-4000-8000-00000000000b';
const _devM = '0c0c0c0c-0000-4000-8000-00000000000c';

Future<TestParty> _peer(int seedByte, String deviceId) async {
  final p = await TestParty.create(seedByte: seedByte, deviceId: deviceId);
  p.signal.setLocalIdentityBinding(p.localBinding(epoch: 1000));
  return p;
}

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

/// [to] opens [enc] from [from], the transport having certified [certified].
Future<String> _recv(TestParty to, TestParty from, Map<String, dynamic> enc,
    Uint8List certified) async {
  final pt = await to.signal.decryptMessage(
    senderId: from.peerId,
    deviceId: from.deviceId,
    ciphertext: enc['ciphertext'] as Uint8List,
    messageType: enc['messageType'] as int,
    certifiedIdentityKey: certified,
    envelopeDeviceId: from.deviceId,
  );
  return utf8.decode(pt);
}

void main() {
  late TestParty alice, bob, mallory;

  setUp(() async {
    alice = await _peer(1, _devA);
    bob = await _peer(2, _devB);
    mallory = await _peer(3, _devM);
  });

  test(
      'a prekey message whose X3DH identity is not the certified one is '
      'refused before any prekey is used', () async {
    await _connect(alice, bob, withOpk: true);
    final m1 = await _send(alice, bob, 'hello');
    expect(m1['messageType'], 2);

    await expectLater(
      _recv(bob, alice, m1, mallory.identityKey),
      throwsA(isA<SignalProtocolException>()
          .having((e) => e.code, 'code', 'IDENTITY_NOT_CERTIFIED')),
    );
    expect(await bob.signal.hasSession(alice.peerId, _devA), isFalse);
    expect(await bob.store.get(alice.peerId), isNull,
        reason: 'refused before identity admission records anything');

    // The one-time prekey is still there: the honest delivery opens.
    expect(await _recv(bob, alice, m1, alice.identityKey), 'hello');
  });

  test(
      'a normal message is not tried on a session with another identity — '
      'the session does not move', () async {
    await _connect(alice, bob);
    expect(
        await _recv(
            bob, alice, await _send(alice, bob, 'one'), alice.identityKey),
        'one');
    expect(
        await _recv(alice, bob, await _send(bob, alice, 'r1'), bob.identityKey),
        'r1');
    final m2 = await _send(alice, bob, 'two');
    expect(m2['messageType'], 1);

    await expectLater(_recv(bob, alice, m2, mallory.identityKey),
        throwsA(isA<SignalProtocolException>()));
    expect(await _recv(bob, alice, m2, alice.identityKey), 'two');
  });

  test('an archived session with another identity is not tried', () async {
    await _connect(alice, bob);
    expect(
        await _recv(
            bob, alice, await _send(alice, bob, 'one'), alice.identityKey),
        'one');
    expect(
        await _recv(alice, bob, await _send(bob, alice, 'r1'), bob.identityKey),
        'r1');
    final inFlight = await _send(alice, bob, 'in flight');
    await bob.signal.archiveSession(alice.peerId, _devA);

    await expectLater(_recv(bob, alice, inFlight, mallory.identityKey),
        throwsA(isA<SignalProtocolException>()));
    expect(await _recv(bob, alice, inFlight, alice.identityKey), 'in flight');
  });
}
