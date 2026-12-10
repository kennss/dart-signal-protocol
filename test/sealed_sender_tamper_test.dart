/// @file        sealed_sender_tamper_test.dart
/// @description A sealed envelope changed on its way is refused whole
///              (ported from SnowChat, adversarial server). The server holds
///              the envelope between sender and recipient and may flip, cut,
///              extend, splice or replay it. Every one of those must fail to
///              unseal, with the same opaque error.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-11-23
/// @lastUpdated 2026-12-10 (0.6.0: envelope v3 — seal(sender:), unseal(receiver:, expectedContext:); a delivered
///              copy is the caller's to drop: isConsumed after markConsumed). Earlier 2026-12-09 (replay: an envelope
///              counts as consumed once markConsumed ran)
///
/// @functions
///  - main(): the cases above
library;

import 'dart:math';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:pinenacl/ed25519.dart' as ed;
import 'package:test/test.dart';

import 'identity_test_support.dart';

void main() {
  final serverKey = ed.SigningKey(seed: Uint8List.fromList(List.filled(32, 7)));
  final serverVerifyKey = Uint8List.fromList(serverKey.verifyKey);
  late TestParty sender;
  late X25519KeyPair recipient;
  late Uint8List payload;
  late Uint8List envelope;

  SealedSenderService service() => SealedSenderService(
      trustedServerKeys: [serverVerifyKey],
      consumedStore: InMemoryConsumedEnvelopeStore());

  Uint8List sealOne(Uint8List recipientKey) => service().seal(
        recipientIdentityPubKey: recipientKey,
        sender: sender.signal.sealingIdentity!,
        drCiphertext: payload,
        certificate: testSenderCertificate(serverKey, sender),
        messageContext: sealedType1to1,
      );

  setUp(() async {
    sender = await TestParty.create(
      seedByte: 2,
      deviceId: '22222222-2222-4222-8222-222222222222',
    );
    recipient = X25519KeyPair.generate();
    final random = Random.secure();
    payload =
        Uint8List.fromList(List.generate(180, (_) => random.nextInt(256)));
    envelope = sealOne(recipient.publicKey);
  });

  UnsealedMessage open(Uint8List bytes, {SealedSenderService? by}) =>
      (by ?? service()).unseal(
        receiver: KeyPairSealingIdentity(recipient),
        sealedEnvelope: bytes,
        expectedContext: sealedType1to1,
      );

  Matcher rejected() => throwsA(isA<StateError>()
      .having((e) => e.message, 'message', 'Sealed message rejected'));

  test('the envelope as sent opens, with its sender and its payload', () {
    final opened = open(envelope);
    expect(opened.senderSnowchatId, sender.peerId);
    expect(opened.senderDeviceId, sender.deviceId);
    expect(opened.senderIdentityKey, sender.identityKey);
    expect(opened.drCiphertext, payload);
  });

  test(
      'one flipped bit anywhere in it — version, ephemeral key, static box, '
      'content box, certificate, payload, padding — and it does not open', () {
    for (var i = 0; i < envelope.length; i++) {
      final changed = Uint8List.fromList(envelope)..[i] ^= 0x01;
      expect(() => open(changed), rejected(), reason: 'byte $i');
    }
  });

  test(
      'cut short, extended, or with its box swapped onto another ephemeral '
      'key, it does not open', () {
    expect(() => open(envelope.sublist(0, envelope.length - 1)), rejected());
    expect(() => open(Uint8List.fromList([...envelope, 0])), rejected());
    final other = sealOne(recipient.publicKey);
    final spliced = Uint8List.fromList(envelope)
      ..setRange(1, 33, other.sublist(1, 33));
    expect(() => open(spliced), rejected());
    // The static box of one envelope on the content box of another.
    final mixed = Uint8List.fromList(envelope)
      ..setRange(33, 81, other.sublist(33, 81));
    expect(() => open(mixed), rejected());
  });

  test(
      'the same envelope delivered twice: the caller sees it consumed once '
      'recorded', () async {
    final s = service();
    expect(await s.isConsumed(envelope), isFalse);
    await s.markConsumed(open(envelope, by: s));
    expect(await s.isConsumed(envelope), isTrue);
  });

  test('sealed for someone else, it does not open here', () {
    final elsewhere = sealOne(X25519KeyPair.generate().publicKey);
    expect(() => open(elsewhere), rejected());
  });
}
