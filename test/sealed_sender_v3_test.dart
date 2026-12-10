/// @file        sealed_sender_v3_test.dart
/// @description Sealed Sender v3 at the envelope level (backport SnowChat 61d016d, design 2026-12-09 §11, §15): the
///              golden vectors of test/fixtures/sealed_sender_v3.json (byte-identical to the SnowChat app's copy —
///              checked by its SHA-256), made again here by an independent construction (HKDF over package:crypto,
///              SecretBox from pinenacl) and by sealWithForTesting, and opened by unseal; a round trip in each
///              context and the context matrix; the forgeries the static layer stops; the seal guard; one rejection
///              for everything; the windows per context and the timestamp range; the certificate's expiry judged at
///              the server's receive time clamped to [envelope time - skew, now] (F-20); unknown contexts; the
///              consumed-record store (per-sender cap, expiry = timestamp + window, store failures propagate — F-08).
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-10
/// @lastUpdated 2026-12-10 (created for 0.6.0)
///
/// @functions
///  - _Vector: the fixed inputs of a golden vector and the independent construction of its envelope
///  - _hkdf(): RFC 5869 HKDF-SHA256 over package:crypto (not the package's hkdf.dart)
///  - _certificate(): a sender certificate for an identity key, signed by a test server key
///  - _RecordingStore / _FlakyStore: consumed-record stores that record their calls / fail on demand
///  - main(): the cases above
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as hash;
import 'package:dart_signal_protocol/dart_signal_protocol.dart';
// Deterministic sealing is for the vectors only; it is not exported by the package.
import 'package:dart_signal_protocol/src/sealed_sender.dart'
    show sealWithForTesting;
import 'package:pinenacl/ed25519.dart' as ed;
import 'package:pinenacl/x25519.dart' as nacl;
import 'package:test/test.dart';

/// SHA-256 of test/fixtures/sealed_sender_v3.json — the same file as the
/// SnowChat app's app/test/fixtures/sealed_sender_v3.json (test/README.md).
const _fixtureSha256 =
    'b961b0d2b9fca5354b4e72af3de6c1dc8259552e1ed5c5838a63605d8dd0b49d';

String _hex(List<int> b) =>
    b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

Uint8List _unhex(String s) => Uint8List.fromList([
      for (var i = 0; i < s.length; i += 2)
        int.parse(s.substring(i, i + 2), radix: 16),
    ]);

X25519KeyPair _pair(int fill) {
  final priv = Uint8List.fromList(List.filled(32, fill));
  return X25519KeyPair(
    privateKey: priv,
    publicKey: Uint8List.fromList(
        nacl.PrivateKey(Uint8List.fromList(priv)).publicKey.toList()),
  );
}

Uint8List _hkdf(Uint8List ikm, Uint8List salt, String info, int length) {
  final prk = hash.Hmac(hash.sha256, salt).convert(ikm).bytes;
  final out = <int>[];
  var previous = <int>[];
  for (var i = 1; out.length < length; i++) {
    previous = hash.Hmac(hash.sha256, prk)
        .convert([...previous, ...utf8.encode(info), i]).bytes;
    out.addAll(previous);
  }
  return Uint8List.fromList(out.sublist(0, length));
}

Uint8List _box(Uint8List key, Uint8List nonce, Uint8List plaintext) =>
    Uint8List.fromList(nacl.SecretBox(key)
        .encrypt(plaintext, nonce: nonce)
        .cipherText
        .toList());

Uint8List _u64(int v) => Uint8List(8)..buffer.asByteData().setUint64(0, v);
Uint8List _u32(int v) => Uint8List(4)..buffer.asByteData().setUint32(0, v);

SenderCertificate _certificate(
  ed.SigningKey server, {
  required Uint8List identityKey,
  required int expiryMs,
  String snowId = 'snow55555555555555555555555555555555',
  String deviceId = '55555555-5555-4555-8555-555555555555',
}) {
  SenderCertificate make(Uint8List sig) => SenderCertificate(
        version: 1,
        senderSnowchatId: snowId,
        senderDeviceId: deviceId,
        senderIdentityKey: identityKey,
        expiryMs: expiryMs,
        serverSignature: sig,
      );
  final unsigned = make(Uint8List(64)).toBytes();
  return make(Uint8List.fromList(
      server.sign(unsigned.sublist(0, 113)).signature.asTypedList));
}

/// Records every call; consumed when recorded and not expired.
class _RecordingStore implements ConsumedEnvelopeStore {
  final List<({Uint8List key, String sender, int expiresAtMs})> records = [];
  int reads = 0;

  @override
  Future<bool> isConsumed(Uint8List recordKey, int nowMs) async {
    reads++;
    return records
        .any((r) => _hex(r.key) == _hex(recordKey) && r.expiresAtMs > nowMs);
  }

  @override
  Future<void> record(
      Uint8List recordKey, String senderId, int expiresAtMs) async {
    records.add((
      key: Uint8List.fromList(recordKey),
      sender: senderId,
      expiresAtMs: expiresAtMs
    ));
  }
}

/// Fails the next [failures] writes, then works.
class _FlakyStore extends InMemoryConsumedEnvelopeStore {
  int failures;
  _FlakyStore(this.failures);

  @override
  Future<void> record(Uint8List recordKey, String senderId, int expiresAtMs) {
    if (failures > 0) {
      failures--;
      return Future.error(const FileSystemException('disk full'));
    }
    return super.record(recordKey, senderId, expiresAtMs);
  }
}

/// The fixed inputs of a golden vector.
class _Vector {
  final int context;
  final X25519KeyPair ephemeral = _pair(0x11);
  final X25519KeyPair sender = _pair(0x22);
  final X25519KeyPair recipient = _pair(0x33);
  final ed.SigningKey server =
      ed.SigningKey(seed: Uint8List.fromList(List.filled(32, 0x44)));
  final int expiryMs = 1799999999000;
  final int timestampMs = 1799990000000;
  final Uint8List dr = Uint8List.fromList(
      utf8.encode('SnowChat sealed sender v3 golden vector'));

  _Vector(this.context);

  late final SenderCertificate certificate =
      _certificate(server, identityKey: sender.publicKey, expiryMs: expiryMs);
  Uint8List get serverPublic =>
      Uint8List.fromList(server.verifyKey.asTypedList);
  late final Uint8List padding = Uint8List.fromList(List.generate(
      SealedSenderService.paddingLengthFor(dr.length), (i) => i & 0xff));

  SealingIdentity get senderIdentity => KeyPairSealingIdentity(sender);
  SealingIdentity get recipientIdentity => KeyPairSealingIdentity(recipient);

  /// The envelope by the design's construction, with what it went through.
  Map<String, Uint8List> build(
      {Uint8List? staticPublic, X25519KeyPair? staticPair}) {
    final sPub = staticPublic ?? sender.publicKey;
    final sPair = staticPair ?? sender;
    final okmE = _hkdf(
        x25519Dh(ephemeral.privateKey, recipient.publicKey),
        Uint8List.fromList([...recipient.publicKey, ...ephemeral.publicKey]),
        'SnowChat_SealedSender_v3_ephemeral',
        88);
    final cStatic = _box(okmE.sublist(32, 64), okmE.sublist(64, 88), sPub);
    final okmS = _hkdf(
        x25519Dh(sPair.privateKey, recipient.publicKey),
        Uint8List.fromList([...okmE.sublist(0, 32), ...cStatic]),
        'SnowChat_SealedSender_v3_static',
        56);
    final inner = Uint8List.fromList([
      context,
      ...certificate.toBytes(),
      ..._u64(timestampMs),
      ..._u32(dr.length),
      ...dr,
      ...padding,
    ]);
    final cContent = _box(okmS.sublist(0, 32), okmS.sublist(32, 56), inner);
    return {
      'okm_e': okmE,
      'c_static': cStatic,
      'okm_s': okmS,
      'inner': inner,
      'envelope': Uint8List.fromList(
          [0x03, ...ephemeral.publicKey, ...cStatic, ...cContent]),
    };
  }

  Uint8List sealWith({int? timestampMs, SenderCertificate? cert}) =>
      sealWithForTesting(
        recipientIdentityPubKey: recipient.publicKey,
        sender: senderIdentity,
        drCiphertext: dr,
        certificate: cert ?? certificate,
        messageContext: context,
        ephemeral: ephemeral,
        timestampMs: timestampMs ?? this.timestampMs,
        padding: padding,
      );

  SealedSenderService service(
          {int? nowMs,
          ConsumedEnvelopeStore? store,
          SealedTimeWindows windows = const SealedTimeWindows()}) =>
      SealedSenderService(
        trustedServerKeys: [serverPublic],
        consumedStore: store ?? InMemoryConsumedEnvelopeStore(),
        windows: windows,
        clock: () => DateTime.fromMillisecondsSinceEpoch(nowMs ?? timestampMs),
      );

  UnsealedMessage open(Uint8List envelope,
          {SealedSenderService? by, int? expected, int? receivedAtMs}) =>
      (by ?? service()).unseal(
        receiver: recipientIdentity,
        sealedEnvelope: envelope,
        expectedContext: expected ?? context,
        receivedAtMs: receivedAtMs,
      );
}

Matcher get _rejected => throwsA(isA<StateError>()
    .having((e) => e.message, 'message', 'Sealed message rejected'));

void main() {
  final fixtureFile = File('test/fixtures/sealed_sender_v3.json');
  final fixture =
      jsonDecode(fixtureFile.readAsStringSync()) as Map<String, dynamic>;

  group('golden vectors (shared with the SnowChat app)', () {
    test('the fixture is byte-identical to the app copy (SHA-256)', () {
      expect(hash.sha256.convert(fixtureFile.readAsBytesSync()).toString(),
          _fixtureSha256);
    });

    for (final entry
        in (fixture['vectors'] as List).cast<Map<String, dynamic>>()) {
      final context = entry['context'] as int;
      test(
          'context $context: the fixture, the independent construction and '
          'sealWithForTesting agree; unseal opens it', () {
        final v = _Vector(context);
        expect(_hex(v.ephemeral.publicKey), entry['e_pub']);
        expect(_hex(v.sender.publicKey), entry['ik_s_pub']);
        expect(_hex(v.recipient.publicKey), entry['ik_r_pub']);
        expect(_hex(v.serverPublic), entry['server_pub']);
        expect(v.timestampMs, entry['timestamp_ms']);
        expect(v.expiryMs, entry['expiry_ms']);
        expect(_hex(v.dr), entry['dr']);
        expect(_hex(v.padding), entry['padding']);
        expect(_hex(v.certificate.toBytes()), entry['certificate']);
        final built = v.build();
        for (final k in ['okm_e', 'c_static', 'okm_s', 'inner', 'envelope']) {
          expect(_hex(built[k]!), entry[k], reason: k);
        }
        expect(_hex(v.sealWith()), entry['envelope']);

        final opened = v.open(_unhex(entry['envelope'] as String));
        expect(opened.senderSnowchatId, v.certificate.senderSnowchatId);
        expect(opened.senderDeviceId, v.certificate.senderDeviceId);
        expect(opened.senderIdentityKey, v.sender.publicKey);
        expect(opened.timestampMs, v.timestampMs);
        expect(opened.drCiphertext, v.dr);
        expect(opened.messageContext, context);
        expect(opened.ekSeal, v.ephemeral.publicKey);
        expect(opened.recordKey, sha256(v.ephemeral.publicKey));
      });
    }

    test('sealWithForTesting leaves the given ephemeral key as it was', () {
      final v = _Vector(sealedType1to1);
      v.sealWith();
      expect(v.ephemeral.privateKey, List.filled(32, 0x11));
    });
  });

  group('contexts', () {
    const contexts = [sealedType1to1, sealedTypeGroup, sealedTypeCall];
    for (final sealedAs in contexts) {
      for (final openedAs in contexts) {
        test('sealed as $sealedAs, opened as $openedAs', () {
          final v = _Vector(sealedAs);
          final envelope = v.sealWith();
          if (sealedAs == openedAs) {
            expect(v.open(envelope, expected: openedAs).drCiphertext, v.dr);
          } else {
            expect(() => v.open(envelope, expected: openedAs), _rejected);
          }
        });
      }
    }

    test('seal draws a new ephemeral key and padding each time; both open', () {
      final v = _Vector(sealedType1to1);
      final service = v.service();
      Uint8List seal() => service.seal(
            recipientIdentityPubKey: v.recipient.publicKey,
            sender: v.senderIdentity,
            drCiphertext: v.dr,
            certificate: v.certificate,
            messageContext: sealedType1to1,
          );
      final a = seal();
      final b = seal();
      expect(a, isNot(b));
      expect(a.length, b.length);
      for (final e in [a, b]) {
        expect(v.open(e, by: service).drCiphertext, v.dr);
      }
    });

    test('an unknown context is refused by seal and unseal (ArgumentError)',
        () {
      final v = _Vector(sealedType1to1);
      final service = v.service();
      expect(
          () => service.seal(
                recipientIdentityPubKey: v.recipient.publicKey,
                sender: v.senderIdentity,
                drCiphertext: v.dr,
                certificate: v.certificate,
                messageContext: 0x09,
              ),
          throwsArgumentError);
      expect(() => v.open(v.sealWith(), by: service, expected: 0x09),
          throwsArgumentError);
    });

    test('a caller-defined context 0x10..0xFF with its own window', () {
      const windows = SealedTimeWindows(custom: {0x42: Duration(seconds: 30)});
      final v = _Vector(0x42);
      final envelope = v.sealWith();
      expect(
          v
              .open(envelope, by: v.service(windows: windows), expected: 0x42)
              .drCiphertext,
          v.dr);
      expect(
          () => v.open(envelope,
              by: v.service(
                  windows: windows, nowMs: v.timestampMs + 30 * 1000 + 1),
              expected: 0x42),
          _rejected);
      expect(
          () => v.service(
              windows: const SealedTimeWindows(
                  custom: {0x04: Duration(seconds: 30)})),
          throwsArgumentError);
    });
  });

  group('forgery', () {
    test(
        "S's certificate over M's static key: the static layer proves M, not "
        'S — rejected', () {
      final v = _Vector(sealedType1to1);
      final mallory = _pair(0x66);
      final forged = v.build(
          staticPublic: mallory.publicKey, staticPair: mallory)['envelope']!;
      expect(() => v.open(forged), _rejected);
    });

    test(
        "S's certificate and S's public key in C_static, but the second layer "
        'keyed by M — rejected', () {
      final v = _Vector(sealedType1to1);
      final forged = v.build(staticPair: _pair(0x66))['envelope']!;
      expect(() => v.open(forged), _rejected);
    });

    test('the honest construction over the same parts opens', () {
      final v = _Vector(sealedType1to1);
      expect(
          v.open(v.build()['envelope']!).senderIdentityKey, v.sender.publicKey);
    });

    test(
        "seal refuses a sealing identity that is not the certificate's — "
        'SealingIdentityMismatch, before any work', () {
      final v = _Vector(sealedType1to1);
      expect(
        () => v.service().seal(
              recipientIdentityPubKey: v.recipient.publicKey,
              sender: KeyPairSealingIdentity(_pair(0x66)),
              drCiphertext: v.dr,
              certificate: v.certificate,
              messageContext: sealedType1to1,
            ),
        throwsA(isA<SealingIdentityMismatch>()),
      );
      expect(v.certificate.isFor(v.sender.publicKey), isTrue);
      expect(v.certificate.isFor(_pair(0x66).publicKey), isFalse);
    });
  });

  group('one rejection for everything', () {
    late _Vector v;
    late Uint8List envelope;
    setUp(() {
      v = _Vector(sealedType1to1);
      envelope = v.sealWith();
    });
    // As a queued row: the server took the envelope in when it was sealed.
    UnsealedMessage open(Uint8List e,
            {SealedSenderService? by, X25519KeyPair? as}) =>
        (by ?? v.service()).unseal(
          receiver: KeyPairSealingIdentity(as ?? v.recipient),
          sealedEnvelope: e,
          expectedContext: sealedType1to1,
          receivedAtMs: v.timestampMs,
        );

    test('every flipped bit', () {
      final service = v.service();
      for (var i = 0; i < envelope.length; i++) {
        for (final bit in [0x01, 0x80]) {
          expect(
              () => open(Uint8List.fromList(envelope)..[i] ^= bit, by: service),
              _rejected,
              reason: 'byte $i bit $bit');
        }
      }
    });

    test('a v1 envelope, a group-v2 envelope byte, cut short, extended, empty',
        () {
      expect(() => open(Uint8List.fromList(envelope)..[0] = 0x01), _rejected);
      expect(() => open(Uint8List.fromList(envelope)..[0] = 0x02), _rejected);
      expect(() => open(envelope.sublist(0, 81)), _rejected);
      expect(() => open(envelope.sublist(0, envelope.length - 1)), _rejected);
      expect(() => open(Uint8List.fromList([...envelope, 0])), _rejected);
      expect(() => open(Uint8List(0)), _rejected);
    });

    test('for another recipient', () {
      expect(() => open(envelope, as: _pair(0x77)), _rejected);
    });

    test('a small-order ephemeral key (all zero) is refused, not computed with',
        () {
      final zero = Uint8List.fromList(envelope)..fillRange(1, 33, 0);
      expect(() => open(zero), _rejected);
    });

    test('the 1:1 window is 7-day retention + 1 day of skew, either way', () {
      final w = const SealedTimeWindows().windowFor(sealedType1to1);
      expect(w, const Duration(days: 8));
      final ms = w.inMilliseconds;
      expect(() => open(envelope, by: v.service(nowMs: v.timestampMs + ms + 1)),
          _rejected);
      expect(() => open(envelope, by: v.service(nowMs: v.timestampMs - ms - 1)),
          _rejected);
      expect(
          open(envelope, by: v.service(nowMs: v.timestampMs + ms)).drCiphertext,
          v.dr);
      expect(
          open(envelope, by: v.service(nowMs: v.timestampMs + 7 * 86400 * 1000))
              .drCiphertext,
          v.dr);
    });

    test(
        'the group window is the same; a call signal older than 5 minutes is refused',
        () {
      expect(const SealedTimeWindows().windowFor(sealedTypeGroup),
          const Duration(days: 8));
      final c = _Vector(sealedTypeCall);
      final callEnvelope = c.sealWith();
      final w = const SealedTimeWindows().windowFor(sealedTypeCall);
      expect(w, const Duration(minutes: 5));
      expect(
          c
              .open(callEnvelope,
                  by: c.service(nowMs: c.timestampMs + w.inMilliseconds))
              .drCiphertext,
          c.dr);
      expect(
          () => c.open(callEnvelope,
              by: c.service(nowMs: c.timestampMs + w.inMilliseconds + 1)),
          _rejected);
    });

    test(
        'a timestamp outside (0, 2^53) is refused — no overflow of the window '
        'arithmetic', () {
      for (final ts in [0, -1, 9007199254740992, -9223372036854775808]) {
        final odd = v.sealWith(timestampMs: ts);
        expect(() => open(odd, by: v.service(nowMs: ts)), _rejected,
            reason: '$ts');
      }
    });

    test('a certificate signed by a key this build does not trust', () {
      final other = SealedSenderService(
        trustedServerKeys: [
          Uint8List.fromList(
              ed.SigningKey(seed: Uint8List(32)).verifyKey.asTypedList)
        ],
        consumedStore: InMemoryConsumedEnvelopeStore(),
        clock: () => DateTime.fromMillisecondsSinceEpoch(v.timestampMs),
      );
      expect(() => open(envelope, by: other), _rejected);
    });
  });

  group(
      "the certificate's expiry: at the receive time, clamped to "
      '[envelope time - skew, now] (F-20)', () {
    const hour = 3600 * 1000;
    const day = 24 * hour;

    UnsealedMessage openAt(_Vector v,
            {required int sealedAtMs, required int nowMs, int? receivedAtMs}) =>
        v.open(v.sealWith(timestampMs: sealedAtMs),
            by: v.service(nowMs: nowMs), receivedAtMs: receivedAtMs);

    test("queued before the expiry, delivered days after it: the sender's", () {
      final v = _Vector(sealedType1to1);
      expect(
          openAt(v,
                  sealedAtMs: v.expiryMs - hour,
                  nowMs: v.expiryMs + 3 * day,
                  receivedAtMs: v.expiryMs - hour)
              .drCiphertext,
          v.dr);
    });

    test('dated back to before the expiry but taken in after it: rejected', () {
      final v = _Vector(sealedType1to1);
      expect(
          () => openAt(v,
              sealedAtMs: v.expiryMs - hour,
              nowMs: v.expiryMs + hour,
              receivedAtMs: v.expiryMs + hour),
          _rejected);
    });

    test('a live delivery (no receive time) is judged now', () {
      final v = _Vector(sealedType1to1);
      expect(
          openAt(v, sealedAtMs: v.expiryMs - 2 * hour, nowMs: v.expiryMs - hour)
              .drCiphertext,
          v.dr);
      expect(
          () => openAt(v,
              sealedAtMs: v.expiryMs - hour, nowMs: v.expiryMs + hour),
          _rejected);
    });

    test(
        'a receive time rewritten far into the past buys at most the skew: '
        'within it the envelope opens, beyond it it is rejected', () {
      final v = _Vector(sealedType1to1);
      // Sealed 12 h after the expiry, "received" at day 0: judged at
      // ts - 1 day = 12 h before the expiry.
      expect(
          openAt(v,
                  sealedAtMs: v.expiryMs + 12 * hour,
                  nowMs: v.expiryMs + 13 * hour,
                  receivedAtMs: 0)
              .drCiphertext,
          v.dr);
      // Sealed 2 days after the expiry: ts - 1 day is still after it.
      expect(
          () => openAt(v,
              sealedAtMs: v.expiryMs + 2 * day,
              nowMs: v.expiryMs + 2 * day + hour,
              receivedAtMs: 0),
          _rejected);
    });

    test('a receive time in the future is judged now', () {
      final v = _Vector(sealedType1to1);
      expect(
          () => openAt(v,
              sealedAtMs: v.expiryMs - hour,
              nowMs: v.expiryMs + hour,
              receivedAtMs: v.expiryMs + 10 * day),
          _rejected);
      expect(
          openAt(v,
                  sealedAtMs: v.expiryMs - 2 * hour,
                  nowMs: v.expiryMs - hour,
                  receivedAtMs: v.expiryMs + 10 * day)
              .drCiphertext,
          v.dr);
    });
  });

  group('the version byte and the record key', () {
    test('is 0x03 — neither v1 nor the group v2 envelope (0x02)', () {
      final v = _Vector(sealedTypeGroup);
      final envelope = v.sealWith();
      expect(envelope[0], sealedSenderVersion);
      expect(sealedSenderVersion, 0x03);
    });

    test('recordKeyOf: SHA-256 of E_pub without unsealing; null when not v3',
        () {
      final v = _Vector(sealedType1to1);
      final envelope = v.sealWith();
      expect(SealedSenderService.recordKeyOf(envelope),
          sha256(v.ephemeral.publicKey));
      expect(SealedSenderService.recordKeyOf(envelope),
          v.open(envelope).recordKey);
      expect(
          SealedSenderService.recordKeyOf(
              Uint8List.fromList(envelope)..[0] = 0x01),
          isNull);
      expect(SealedSenderService.recordKeyOf(envelope.sublist(0, 20)), isNull);
    });
  });

  group('consumed records', () {
    test(
        'isConsumed after markConsumed, until the timestamp plus the window '
        'of its context', () async {
      final v = _Vector(sealedTypeCall);
      var now = v.timestampMs;
      final service = SealedSenderService(
        trustedServerKeys: [v.serverPublic],
        consumedStore: InMemoryConsumedEnvelopeStore(),
        clock: () => DateTime.fromMillisecondsSinceEpoch(now),
      );
      final envelope = v.sealWith();
      final opened = v.open(envelope, by: service);
      expect(await service.isConsumed(envelope), isFalse);
      await service.markConsumed(opened);
      expect(await service.isConsumed(envelope), isTrue);
      // unseal still accepts at ts + window: the record holds through it.
      now = v.timestampMs + 5 * 60 * 1000;
      expect(await service.isConsumed(envelope), isTrue);
      expect(v.open(envelope, by: service).drCiphertext, v.dr);
      now = v.timestampMs + 5 * 60 * 1000 + 1;
      expect(await service.isConsumed(envelope), isFalse);
      expect(() => v.open(envelope, by: service), _rejected);
    });

    test(
        "the store gets the record key, the certificate's sender and "
        'timestamp + window + 1 ms', () async {
      final store = _RecordingStore();
      final v = _Vector(sealedType1to1);
      final service = v.service(store: store);
      final envelope = v.sealWith();
      await service.markConsumed(v.open(envelope, by: service));
      final r = store.records.single;
      expect(r.key, sha256(v.ephemeral.publicKey));
      expect(r.sender, v.certificate.senderSnowchatId);
      expect(r.expiresAtMs, v.timestampMs + 8 * 86400 * 1000 + 1);
      expect(await service.isConsumed(envelope), isTrue);
    });

    test('isConsumed of a non-v3 envelope is false and asks the store nothing',
        () async {
      final store = _RecordingStore();
      final service = _Vector(sealedType1to1).service(store: store);
      expect(await service.isConsumed(Uint8List.fromList([1, 2, 3])), isFalse);
      expect(store.reads, 0);
    });

    test(
        'a store write that fails makes markConsumed fail (do not acknowledge); '
        'the next one is tried again (F-08)', () async {
      final store = _FlakyStore(1);
      final v = _Vector(sealedType1to1);
      final service = v.service(store: store);
      final envelope = v.sealWith();
      final opened = v.open(envelope, by: service);
      await expectLater(
          service.markConsumed(opened), throwsA(isA<FileSystemException>()));
      expect(await service.isConsumed(envelope), isFalse);
      await service.markConsumed(opened);
      expect(await service.isConsumed(envelope), isTrue);
    });

    test("one sender's flood pushes out only its own records", () async {
      final v = _Vector(sealedTypeCall);
      final service = v.service();
      final honest = v.sealWith();
      await service.markConsumed(v.open(honest, by: service));
      final flooder = _pair(0x66);
      final floodCert = _certificate(v.server,
          identityKey: flooder.publicKey,
          expiryMs: v.expiryMs,
          snowId: 'snow66666666666666666666666666666666');
      final first = <Uint8List>[];
      for (var i = 0; i < 600; i++) {
        final e = sealWithForTesting(
          recipientIdentityPubKey: v.recipient.publicKey,
          sender: KeyPairSealingIdentity(flooder),
          drCiphertext: v.dr,
          certificate: floodCert,
          messageContext: sealedTypeCall,
          ephemeral: X25519KeyPair.generate(),
          timestampMs: v.timestampMs,
          padding: v.padding,
        );
        if (i < 2) first.add(e);
        await service.markConsumed(v.open(e, by: service));
      }
      expect(await service.isConsumed(honest), isTrue);
      // The flooder's oldest went (512 per sender).
      expect(await service.isConsumed(first[0]), isFalse);
    });
  });

  test('the service copies its trusted keys and validates its windows', () {
    final v = _Vector(sealedType1to1);
    expect(
        () => SealedSenderService(
              trustedServerKeys: [v.serverPublic],
              consumedStore: InMemoryConsumedEnvelopeStore(),
              windows: const SealedTimeWindows(callWindow: Duration.zero),
            ),
        throwsArgumentError);
    expect(v.service().windows.maxWindow, const Duration(days: 8));
  });

  test('windows longer than a year are refused (no retention overflow)', () {
    final v = _Vector(sealedType1to1);
    for (final w in [
      const SealedTimeWindows(offlineRetention: Duration(days: 400)),
      const SealedTimeWindows(callWindow: Duration(days: 366)),
      const SealedTimeWindows(custom: {0x20: Duration(days: 200000 * 365)}),
    ]) {
      expect(() => v.service(windows: w), throwsArgumentError);
    }
  });

  test("the service keeps a frozen copy of the caller's custom windows", () {
    final v = _Vector(0x42);
    final custom = <int, Duration>{0x42: const Duration(seconds: 30)};
    final service = v.service(windows: SealedTimeWindows(custom: custom));
    custom[0x42] = const Duration(days: 300);
    custom[0x43] = const Duration(days: 300);
    expect(service.windows.windowFor(0x42), const Duration(seconds: 30));
    expect(service.windows.knows(0x43), isFalse);
    expect(() => service.windows.custom[0x44] = Duration.zero,
        throwsUnsupportedError);
  });

  test('KeyPairSealingIdentity.dispose wipes its copy; dh fails afterwards',
      () {
    final identity = KeyPairSealingIdentity(_pair(0x22));
    final peer = _pair(0x33).publicKey;
    expect(identity.dh(peer), isNot(Uint8List(32)));
    identity.dispose();
    expect(() => identity.dh(peer), throwsStateError);
  });
}
