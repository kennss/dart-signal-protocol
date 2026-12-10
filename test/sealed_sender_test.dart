/// @file        sealed_sender_test.dart
/// @description Sealed Sender service tests (envelope v3): seal/unseal round trip, the sender's identity recovered
///              and proved by the static layer, consumed records (the caller checks before unseal and records once
///              the outcome is final), timestamp window, envelope layout and sizes, error conditions with one
///              opaque error
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-04-10
/// @lastUpdated 2026-12-10 (0.6.0: envelope v3 — seal(sender:), unseal(receiver:, expectedContext:), the consumed
///              record moved to the caller (isConsumed / markConsumed over a ConsumedEnvelopeStore, async); layout
///              0x03 || E_pub || C_static(48) || C_content). Earlier 2026-12-09 (replay: an envelope counts as consumed
///              once markConsumed ran; one whose inner decrypt failed opens again). Earlier 2026-11-23 (English-only
///              comments; library directive; analyzer clean). Earlier 2026-04-10
///
/// @functions
///  - _createTestCert(): a certificate for an identity key, signed by a server key
///  - Seal -> unseal round-trip; sender identity, context and timestamp recovered
///  - Wrong recipient key -> rejected
///  - Consumed records: isConsumed after markConsumed; not recorded -> opens again
///  - Version byte, truncation, expired certificate, untrusted server key -> rejected, one opaque error
///  - Envelope layout: version 0x03, E_pub at offset 1, unique ephemeral key, size
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:pinenacl/ed25519.dart' as ed;
import 'package:test/test.dart';

/// A valid certificate for [identityKey], signed by [serverKey].
SenderCertificate _createTestCert({
  required ed.SigningKey serverKey,
  required Uint8List identityKey,
  String snowchatId = 'snow05a3b2c4d6e8f0112233445566778899',
  String deviceId = '12345678-1234-1234-1234-123456789012',
  int? expiryMs,
}) {
  final expiry =
      expiryMs ?? (DateTime.now().millisecondsSinceEpoch + 3600 * 1000);
  SenderCertificate make(Uint8List sig) => SenderCertificate(
        version: 0x01,
        senderSnowchatId: snowchatId,
        senderDeviceId: deviceId,
        senderIdentityKey: identityKey,
        expiryMs: expiry,
        serverSignature: sig,
      );
  final unsigned = make(Uint8List(64)).toBytes();
  return make(Uint8List.fromList(
      serverKey.sign(unsigned.sublist(0, 113)).signature.asTypedList));
}

void main() {
  late ed.SigningKey serverSigningKey;
  late Uint8List serverVerifyKeyBytes;
  late X25519KeyPair senderIK;
  late X25519KeyPair recipientIK;
  late SealedSenderService senderService;
  late SealedSenderService recipientService;

  setUp(() {
    serverSigningKey = ed.SigningKey.generate();
    serverVerifyKeyBytes =
        Uint8List.fromList(serverSigningKey.verifyKey.toList());
    senderIK = X25519KeyPair.generate();
    recipientIK = X25519KeyPair.generate();
    senderService = SealedSenderService(
        trustedServerKeys: [serverVerifyKeyBytes],
        consumedStore: InMemoryConsumedEnvelopeStore());
    recipientService = SealedSenderService(
        trustedServerKeys: [serverVerifyKeyBytes],
        consumedStore: InMemoryConsumedEnvelopeStore());
  });

  SenderCertificate cert(
          {String? snowchatId, String? deviceId, int? expiryMs}) =>
      _createTestCert(
        serverKey: serverSigningKey,
        identityKey: senderIK.publicKey,
        snowchatId: snowchatId ?? 'snow05a3b2c4d6e8f0112233445566778899',
        deviceId: deviceId ?? '12345678-1234-1234-1234-123456789012',
        expiryMs: expiryMs,
      );

  Uint8List seal(Uint8List dr,
          {SenderCertificate? certificate, int context = sealedType1to1}) =>
      senderService.seal(
        recipientIdentityPubKey: recipientIK.publicKey,
        sender: KeyPairSealingIdentity(senderIK),
        drCiphertext: dr,
        certificate: certificate ?? cert(),
        messageContext: context,
      );

  UnsealedMessage unseal(Uint8List envelope,
          {X25519KeyPair? as,
          SealedSenderService? by,
          int context = sealedType1to1}) =>
      (by ?? recipientService).unseal(
        receiver: KeyPairSealingIdentity(as ?? recipientIK),
        sealedEnvelope: envelope,
        expectedContext: context,
      );

  group('Sealed Sender — seal/unseal round-trip', () {
    test('seal -> unseal recovers drCiphertext', () {
      final dr = Uint8List.fromList(utf8.encode('encrypted-dr-message'));
      expect(unseal(seal(dr)).drCiphertext, equals(dr));
    });

    test(
        'sender identity recovered: the certificate, proved by the static layer',
        () {
      final unsealed = unseal(seal(Uint8List.fromList([1, 2, 3]),
          certificate: cert(
            snowchatId: 'snowabcdef0123456789abcdef012345ab01',
            deviceId: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
          )));
      expect(unsealed.senderSnowchatId, 'snowabcdef0123456789abcdef012345ab01');
      expect(unsealed.senderDeviceId, 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee');
      expect(unsealed.senderIdentityKey, senderIK.publicKey);
    });

    test('messageContext preserved through seal/unseal', () {
      final sealed = seal(Uint8List.fromList([1]), context: sealedTypeGroup);
      expect(unseal(sealed, context: sealedTypeGroup).messageContext,
          sealedTypeGroup);
    });

    test('timestamp is within recent window', () {
      final now = DateTime.now().millisecondsSinceEpoch;
      final unsealed = unseal(seal(Uint8List.fromList([1])));
      expect((unsealed.timestampMs - now).abs(), lessThan(5000));
    });
  });

  group('Sealed Sender — consumed records (the caller checks and records)', () {
    test('recorded once the outcome is final: isConsumed is true', () async {
      final sealed = seal(Uint8List.fromList([1, 2, 3]));
      expect(await recipientService.isConsumed(sealed), isFalse);
      await recipientService.markConsumed(unseal(sealed));
      expect(await recipientService.isConsumed(sealed), isTrue);
    });

    test(
        'unseal itself records nothing: an envelope not recorded opens again '
        '(a retry after a failed inner decrypt)', () async {
      final sealed = seal(Uint8List.fromList([4, 5, 6]));
      unseal(sealed);
      expect(await recipientService.isConsumed(sealed), isFalse);
      expect(unseal(sealed).drCiphertext, [4, 5, 6]);
    });
  });

  group('Sealed Sender — error conditions', () {
    test('wrong recipient key fails to unseal', () {
      expect(
          () => unseal(seal(Uint8List.fromList([1, 2, 3])),
              as: X25519KeyPair.generate()),
          throwsStateError);
    });

    test('unknown version byte rejected', () {
      final sealed = seal(Uint8List.fromList([1, 2, 3]))..[0] = 0xFF;
      expect(() => unseal(sealed), throwsStateError);
    });

    test('truncated envelope rejected', () {
      expect(() => unseal(Uint8List(10)), throwsStateError);
    });

    test('expired certificate in envelope rejected', () {
      final sealed = seal(Uint8List.fromList([1, 2, 3]),
          certificate:
              cert(expiryMs: DateTime.now().millisecondsSinceEpoch - 1000));
      expect(() => unseal(sealed), throwsStateError);
    });

    test('wrong server verify key in recipient rejects certificate', () {
      final sealed = seal(Uint8List.fromList([1, 2, 3]));
      final wrongService = SealedSenderService(
        trustedServerKeys: [
          Uint8List.fromList(ed.SigningKey.generate().verifyKey.toList()),
        ],
        consumedStore: InMemoryConsumedEnvelopeStore(),
      );
      expect(() => unseal(sealed, by: wrongService), throwsStateError);
    });

    test('generic error messages for security (no oracle leakage)', () {
      final sealed = seal(Uint8List.fromList([1, 2, 3]));
      sealed[sealed.length - 1] ^= 0xFF;
      try {
        unseal(sealed);
        fail('Should have thrown');
      } on StateError catch (e) {
        expect(e.message, 'Sealed message rejected');
      }
    });
  });

  group('Sealed Sender — envelope format', () {
    test('envelope starts with version byte 0x03', () {
      expect(seal(Uint8List.fromList([1, 2, 3]))[0], 0x03);
    });

    test('envelope contains the 32-byte ephemeral key at offset 1', () {
      final sealed = seal(Uint8List.fromList([1, 2, 3]));
      final ekSeal = sealed.sublist(1, 33);
      expect(ekSeal.any((b) => b != 0), isTrue);
      expect(unseal(sealed).ekSeal, ekSeal);
    });

    test('each seal produces different envelope (unique ephemeral key)', () {
      final dr = Uint8List.fromList([1, 2, 3]);
      expect(seal(dr).sublist(1, 33), isNot(seal(dr).sublist(1, 33)));
    });

    test('envelope size: header (1 + 32 + 48) + inner (512 minimum) + tag (16)',
        () {
      expect(seal(Uint8List.fromList([1])).length, 81 + 512 + 16);
    });
  });
}
