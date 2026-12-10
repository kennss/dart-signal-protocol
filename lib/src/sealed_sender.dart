/// @file        sealed_sender.dart
/// @description Sealed Sender, envelope format v3: two layers — an ephemeral layer that hides the sender's identity
///              key, and a static layer keyed by the sender's identity key, so only the holder of the certificate's
///              identity key can make an envelope in its name. seal() / unseal(), the time windows per context, the
///              consumed-record store interface (the caller records, the library never does), padding.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-04-11
/// @lastUpdated 2026-12-10 (0.6.0, backport SnowChat 61d016d — design 2026-12-09 §3-§7, §15: envelope v3 (0x03 ||
///              E_pub || C_static || C_content; v1 refused), nonces derived and never read from the wire, the call
///              context 0x03 and expectedContext on every unseal, windows per context (SealedTimeWindows: 8 days for
///              1:1 / group, 5 minutes for calls), timestamps outside (0, 2^53) refused, the certificate's expiry
///              judged at the server's receive time clamped to [timestamp - skew, now] (F-20), one rejection error
///              for every failure, key material wiped; SealingIdentity keeps the identity private key inside its
///              owner and seal refuses an identity that is not the certificate's (SealingIdentityMismatch); the
///              replay check moved to the caller over a required ConsumedEnvelopeStore — isConsumed() before unseal,
///              markConsumed() once the outcome is final, whose failure propagates (F-08); recordKey = SHA-256(E_pub);
///              sealWithForTesting for the golden vectors, not exported; review fixes: the consumed record lasts until
///              timestamp + window + 1 ms (unseal accepts the edge), windows at most a year and kept as a frozen
///              copy, KeyPairSealingIdentity.dispose()). Earlier 2026-12-09 (markConsumed after the
///              inner decrypt). Earlier 2026-11-23 (trustedServerKeys pinned in the caller's build, strict Ed25519).
///              Earlier 2026-11-10 (Step 9 comment)
///
/// @functions
///  - SealingIdentity / KeyPairSealingIdentity: an X25519 identity — its public key and DH with it
///  - SealingIdentityMismatch: seal refused — the sealing identity is not the certificate's
///  - SealedTimeWindows: time windows per message context (windowFor, maxWindow, validate)
///  - UnsealedMessage: the unsealed result (sender, context, timestamp, inner ciphertext, ekSeal, recordKey)
///  - ConsumedEnvelopeStore: the caller's consumed-record store (isConsumed, record)
///  - InMemoryConsumedEnvelopeStore: process-lifetime store, per-sender cap — loses its records on restart
///  - SealedSenderService.seal(): envelope v3 for a recipient identity key, in the name of [sender]
///  - SealedSenderService.unseal(): open, check the context, the window, the certificate and the static-layer proof
///  - SealedSenderService.isConsumed() / markConsumed(): the consumed record (caller-driven)
///  - SealedSenderService.recordKeyOf(): the record key of an envelope without unsealing
///  - SealedSenderService.paddingLengthFor(): the padding rule
///  - sealWithForTesting(): deterministic seal for golden vectors (hidden from the package barrel)
///
/// Notes:
///  - Wire: 0x03 || E_pub(32) || C_static(48 = 32 + tag) || C_content(|inner| + tag). Layer keys:
///      okm_e = HKDF(DH(e, IK_R), salt = IK_R || E_pub, "SnowChat_SealedSender_v3_ephemeral", 88)
///              -> chain(32) || K_e(32) || N_e(24);  C_static = secretbox(K_e, N_e, IK_S)
///      okm_s = HKDF(DH(IK_S, IK_R), salt = chain || C_static, "SnowChat_SealedSender_v3_static", 56)
///              -> K_s(32) || N_s(24);  C_content = secretbox(K_s, N_s, inner)
///    The HKDF info labels are part of the wire format (interop with SnowChat): never configurable.
///  - inner = context(1) || certificate(177) || timestamp(8, ms, BE) || len(4, BE) || ciphertext || padding.
///  - Every unseal failure is the same StateError('Sealed message rejected'), with no side effect. An
///    expectedContext without a window is a programming error (ArgumentError).
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pinenacl/x25519.dart' as nacl_api;

import 'ed25519_strict.dart';
import 'hkdf.dart' show hkdfDerive, sha256;
import 'sender_certificate.dart';
import 'x25519.dart';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Sealed Sender envelope version. Never 0x02: that is the first byte of the
/// SnowChat group protocol v2 envelope, and its inbox tells the two apart by
/// it. Envelope v1 (0x01) is refused.
const int sealedSenderVersion = 0x03;

/// Message context: 1:1 direct message.
const int sealedType1to1 = 0x01;

/// Message context: group pairwise message.
const int sealedTypeGroup = 0x02;

/// Message context: call signal.
const int sealedTypeCall = 0x03;

final Uint8List _infoEphemeral =
    Uint8List.fromList(utf8.encode('SnowChat_SealedSender_v3_ephemeral'));
final Uint8List _infoStatic =
    Uint8List.fromList(utf8.encode('SnowChat_SealedSender_v3_static'));

const int _keyLength = 32;
const int _x25519KeyLength = 32;
const int _nonceLength = 24;
const int _tagLength = 16;

/// The static layer: the sender's identity key (32) + tag.
const int _staticBoxLength = _x25519KeyLength + _tagLength;

/// version (1) + E_pub (32) + C_static (48).
const int _envelopeHeaderLength = 1 + _x25519KeyLength + _staticBoxLength;

const int _minInnerPayloadSize = 512;
const int _paddingGranularity = 64;
const int _maxPaddingBytes = 256;

/// messageContext (1) + certificate (177) + timestamp (8) + ciphertextLen (4).
const int _innerHeaderLength = 1 + senderCertificateLength + 8 + 4;

/// header (81) + inner header (190) + content tag (16).
const int _minEnvelopeSize =
    _envelopeHeaderLength + _innerHeaderLength + _tagLength;

/// Envelope timestamps outside (0, 2^53) are refused — a value near 2^63
/// overflowed the window arithmetic.
const int _maxTimestampMs = 9007199254740992;

// ---------------------------------------------------------------------------
// SealingIdentity
// ---------------------------------------------------------------------------

/// This device's X25519 identity as sealing and unsealing use it: the public
/// key, and Diffie-Hellman with the private key — which never leaves the
/// object that holds it. [SignalProtocolService.sealingIdentity] is one;
/// [KeyPairSealingIdentity] wraps a key pair the caller holds itself.
abstract interface class SealingIdentity {
  /// The 32-byte X25519 identity public key (a copy).
  Uint8List get publicKey;

  /// X25519(private key, [peerPublic]), rejecting an all-zero result
  /// ([ArgumentError]). The caller wipes what it gets.
  Uint8List dh(Uint8List peerPublic);
}

/// A [SealingIdentity] over an X25519 key pair the caller holds (not through
/// [SignalProtocolService]). The pair is copied at construction.
class KeyPairSealingIdentity implements SealingIdentity {
  KeyPairSealingIdentity(X25519KeyPair pair)
      : _pair = X25519KeyPair(
          privateKey: Uint8List.fromList(pair.privateKey),
          publicKey: Uint8List.fromList(pair.publicKey),
        );

  final X25519KeyPair _pair;

  @override
  Uint8List get publicKey => Uint8List.fromList(_pair.publicKey);

  bool _disposed = false;

  @override
  Uint8List dh(Uint8List peerPublic) {
    if (_disposed) throw StateError('KeyPairSealingIdentity disposed');
    return x25519Dh(_pair.privateKey, peerPublic);
  }

  /// Wipe this object's copy of the private key. Afterwards [dh] throws
  /// [StateError].
  void dispose() {
    _disposed = true;
    _pair.privateKey.fillRange(0, _pair.privateKey.length, 0);
  }
}

/// [SealedSenderService.seal] refused: the sealing identity's public key is not
/// the certificate's identity key. Thrown before any work. Check
/// [SenderCertificate.isFor] before encrypting, or the ratchet step that
/// produced the ciphertext is burnt.
class SealingIdentityMismatch implements Exception {
  const SealingIdentityMismatch();

  @override
  String toString() =>
      'SealingIdentityMismatch: the sealing identity is not the certificate\'s';
}

// ---------------------------------------------------------------------------
// Time windows
// ---------------------------------------------------------------------------

/// The time windows of Sealed Sender envelopes, per message context: an
/// envelope whose timestamp is further than its context's window from the
/// receiver's clock (either way) is refused.
///
/// Defaults (SnowChat's): 1:1 and group = [offlineRetention] (how long the
/// server keeps an undelivered envelope, 7 days) + [clockSkew] (1 day) = 8
/// days, so an envelope the server kept for its whole retention still opens;
/// calls = [callWindow] (5 minutes) — a later call signal is of no use, and the
/// short window bounds replays of call envelopes. Contexts 0x10..0xFF are the
/// caller's ([custom]); any other context is refused.
///
/// Give the SAME object to [SealedSenderService] and [SignalProtocolService]:
/// the base-key retention of the latter is derived from [maxWindow] (at least
/// twice it), so a replay the window still lets through always meets its base
/// key.
class SealedTimeWindows {
  /// How long the server keeps an undelivered envelope.
  final Duration offlineRetention;

  /// Clock difference allowed between the sender's and the receiver's device.
  /// Also bounds how far a certificate's expiry may be judged before the
  /// envelope's timestamp (see [SealedSenderService.unseal]).
  final Duration clockSkew;

  /// The window of [sealedTypeCall].
  final Duration callWindow;

  /// Windows of caller-defined contexts 0x10..0xFF.
  final Map<int, Duration> custom;

  const SealedTimeWindows({
    this.offlineRetention = const Duration(days: 7),
    this.clockSkew = const Duration(days: 1),
    this.callWindow = const Duration(minutes: 5),
    this.custom = const <int, Duration>{},
  });

  /// Whether [context] has a window (1:1, group, call, or a custom one).
  bool knows(int context) =>
      context == sealedType1to1 ||
      context == sealedTypeGroup ||
      context == sealedTypeCall ||
      custom.containsKey(context);

  /// The window of [context]; [ArgumentError] for a context without one.
  Duration windowFor(int context) {
    if (context == sealedType1to1 || context == sealedTypeGroup) {
      return offlineRetention + clockSkew;
    }
    if (context == sealedTypeCall) return callWindow;
    final window = custom[context];
    if (window == null) {
      throw ArgumentError.value(
          context, 'context', 'no Sealed Sender time window for this context');
    }
    return window;
  }

  /// The largest window — drives the default base-key retention (twice it) and
  /// the opened-journal lifetime of [SignalProtocolService].
  Duration get maxWindow {
    var m = offlineRetention + clockSkew;
    if (callWindow > m) m = callWindow;
    for (final w in custom.values) {
      if (w > m) m = w;
    }
    return m;
  }

  /// The longest window accepted (a year) — far beyond any message queue, and
  /// small enough that the retention arithmetic (twice the window) cannot
  /// overflow.
  static const Duration maxAllowedWindow = Duration(days: 365);

  /// Throws [ArgumentError] unless every window is positive and at most
  /// [maxAllowedWindow], the skew and the retention are not negative, and
  /// every custom context is in 0x10..0xFF.
  void validate() {
    if (offlineRetention.isNegative || clockSkew.isNegative) {
      throw ArgumentError('SealedTimeWindows: negative retention or skew');
    }
    if (offlineRetention > maxAllowedWindow || clockSkew > maxAllowedWindow) {
      throw ArgumentError('SealedTimeWindows: retention or skew too long');
    }
    for (final w in [offlineRetention + clockSkew, callWindow]) {
      if (w <= Duration.zero || w > maxAllowedWindow) {
        throw ArgumentError.value(
            w, 'window', 'must be positive and at most $maxAllowedWindow');
      }
    }
    for (final e in custom.entries) {
      if (e.key < 0x10 || e.key > 0xFF) {
        throw ArgumentError.value(
            e.key, 'custom', 'caller-defined contexts are 0x10..0xFF');
      }
      if (e.value <= Duration.zero || e.value > maxAllowedWindow) {
        throw ArgumentError.value(e.value, 'custom',
            'must be positive and at most $maxAllowedWindow');
      }
    }
  }

  /// A validated copy whose [custom] map cannot change afterwards — what the
  /// services keep, so a caller changing its map later changes nothing.
  SealedTimeWindows frozen() {
    validate();
    return SealedTimeWindows(
      offlineRetention: offlineRetention,
      clockSkew: clockSkew,
      callWindow: callWindow,
      custom: Map<int, Duration>.unmodifiable(custom),
    );
  }
}

// ---------------------------------------------------------------------------
// UnsealedMessage
// ---------------------------------------------------------------------------

/// Result of successfully unsealing an envelope. The sender's identity key is
/// the one the static layer proved, and the certificate binds it to
/// [senderSnowchatId] / [senderDeviceId].
class UnsealedMessage {
  /// Sender's id (from the certificate).
  final String senderSnowchatId;

  /// Sender's device id (from the certificate).
  final String senderDeviceId;

  /// Sender's X25519 identity public key (certificate = static layer).
  final Uint8List senderIdentityKey;

  /// [sealedType1to1], [sealedTypeGroup], [sealedTypeCall] or a custom one.
  final int messageContext;

  /// Sender's timestamp in milliseconds (from the authenticated inner payload).
  final int timestampMs;

  /// The inner Double Ratchet (or other) ciphertext.
  final Uint8List drCiphertext;

  /// The envelope's ephemeral public key E_pub.
  final Uint8List ekSeal;

  /// SHA-256(E_pub): THE key of this envelope's consumed record and of its
  /// opened-journal entry (`decryptMessage(keepOpenedAs:)`) — one key for
  /// both, so they cannot drift apart.
  final Uint8List recordKey;

  const UnsealedMessage({
    required this.senderSnowchatId,
    required this.senderDeviceId,
    required this.senderIdentityKey,
    required this.messageContext,
    required this.timestampMs,
    required this.drCiphertext,
    required this.ekSeal,
    required this.recordKey,
  });
}

// ---------------------------------------------------------------------------
// Consumed records
// ---------------------------------------------------------------------------

/// The caller's record of consumed envelopes, keyed by
/// [UnsealedMessage.recordKey]. A durable store (a database table, written
/// before the message is acknowledged) keeps the replay check across
/// restarts; [InMemoryConsumedEnvelopeStore] does not.
///
/// Implementers: store a keyed tag of the sender (for example an HMAC under a
/// device key), not the sender id itself, and cap the records per sender,
/// never globally — so one sender's traffic pushes out only its own records.
abstract interface class ConsumedEnvelopeStore {
  /// True when [recordKey] was recorded with an expiry strictly after [nowMs]
  /// (a record is expired once `expiresAtMs <= nowMs`).
  Future<bool> isConsumed(Uint8List recordKey, int nowMs);

  /// Record [recordKey] for [senderId] until [expiresAtMs] (exclusive). Keep
  /// every record until then: a record dropped early (a per-sender cap below
  /// the sender's message rate, a restart of an in-memory store) lets a
  /// re-delivered envelope reach the decrypt again, where a copy older than
  /// the session's last 5 ratchet turns reads as a failure, not as a copy. When the future
  /// completes, the record is durable; when it cannot be written the future
  /// fails — and the caller must then NOT acknowledge the message.
  Future<void> record(Uint8List recordKey, String senderId, int expiresAtMs);
}

/// A process-lifetime [ConsumedEnvelopeStore]: at most [maxPerSender] records
/// per sender (oldest of that sender out first), expired records purged.
///
/// It LOSES EVERY RECORD ON RESTART: an envelope consumed before a restart
/// opens again after it, within its window. Use it only where that is
/// acceptable (call signals with their 5-minute window, tests); persist the
/// records of 1:1 and group messages.
class InMemoryConsumedEnvelopeStore implements ConsumedEnvelopeStore {
  InMemoryConsumedEnvelopeStore({this.maxPerSender = 512}) {
    if (maxPerSender < 1) {
      throw ArgumentError.value(maxPerSender, 'maxPerSender', 'must be >= 1');
    }
  }

  /// Records kept per sender.
  final int maxPerSender;

  final Map<String, ({String sender, int expiresAtMs})> _byKey = {};
  final Map<String, List<String>> _bySender = {};

  @override
  Future<bool> isConsumed(Uint8List recordKey, int nowMs) async {
    _evictExpired(nowMs);
    return _byKey.containsKey(_hex(recordKey));
  }

  @override
  Future<void> record(
      Uint8List recordKey, String senderId, int expiresAtMs) async {
    final key = _hex(recordKey);
    final previous = _byKey[key];
    if (previous != null) _bySender[previous.sender]?.remove(key);
    _byKey[key] = (sender: senderId, expiresAtMs: expiresAtMs);
    final keys = _bySender.putIfAbsent(senderId, () => <String>[])..add(key);
    while (keys.length > maxPerSender) {
      _byKey.remove(keys.removeAt(0));
    }
  }

  void _evictExpired(int nowMs) {
    final gone = [
      for (final e in _byKey.entries)
        if (e.value.expiresAtMs <= nowMs) e.key,
    ];
    for (final key in gone) {
      final entry = _byKey.remove(key)!;
      final keys = _bySender[entry.sender];
      keys?.remove(key);
      if (keys != null && keys.isEmpty) _bySender.remove(entry.sender);
    }
  }

  static String _hex(Uint8List bytes) =>
      bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
}

// ---------------------------------------------------------------------------
// SealedSenderService
// ---------------------------------------------------------------------------

/// Internal rejection; [SealedSenderService.unseal] turns every failure into
/// one StateError.
class _Rejected implements Exception {
  const _Rejected();
}

/// Sealed Sender envelope v3: [seal] / [unseal], and the caller-driven
/// consumed record ([isConsumed] / [markConsumed]).
///
/// Receive order (README "Receiving a sealed message"):
///  1. [isConsumed] -> drop and acknowledge.
///  2. [unseal] -> on rejection acknowledge, record nothing (the sender is
///     unknown).
///  3. `decryptMessage(..., keepOpenedAs: unsealed.recordKey)`; a copy
///     ([DuplicateMessageException] / `alreadySeen: true`) -> use
///     `openedFor(recordKey)` if it returns a plaintext, else drop.
///  4. Commit the effect durably and idempotently, then `forgetOpened`.
///  5. `await markConsumed(unsealed)` — only for an outcome that is final and
///     attributed (decrypted, or a failure `attributeFailure` returned true
///     for, handled).
///  6. Acknowledge only after step 5 completed; if it failed, do not.
class SealedSenderService {
  /// The server Ed25519 verify keys this build trusts to sign sender
  /// certificates. They MUST be pinned in the application build (constants,
  /// or configuration shipped with the binary) and NEVER taken from the
  /// server at run time: a compromised server that could hand out its own
  /// key could sign a certificate for any account and so impersonate any
  /// sender. Several keys are accepted during a key rotation.
  final List<Uint8List> trustedServerKeys;

  /// The time windows per context — a frozen copy of the ones given. Give the
  /// same windows to [SignalProtocolService]: its base-key retention is
  /// derived from them.
  final SealedTimeWindows windows;

  final ConsumedEnvelopeStore _consumedStore;
  final DateTime Function() _clock;

  static final _rng = Random.secure();

  /// [consumedStore] is required: the caller decides where consumed records
  /// live (a durable store, or [InMemoryConsumedEnvelopeStore] knowingly).
  /// Throws [ArgumentError] when [trustedServerKeys] is empty or holds a key
  /// that is not a strict Ed25519 public key, or when [windows] is invalid.
  SealedSenderService({
    required List<Uint8List> trustedServerKeys,
    required ConsumedEnvelopeStore consumedStore,
    SealedTimeWindows windows = const SealedTimeWindows(),
    DateTime Function()? clock,
  })  : trustedServerKeys = List.unmodifiable(
            trustedServerKeys.map((k) => Uint8List.fromList(k))),
        windows = windows.frozen(),
        _consumedStore = consumedStore,
        _clock = clock ?? DateTime.now {
    if (trustedServerKeys.isEmpty) {
      throw ArgumentError('SealedSenderService: no trusted server key');
    }
    for (final key in trustedServerKeys) {
      if (!isAcceptableEd25519PublicKey(key)) {
        throw ArgumentError(
            'SealedSenderService: a trusted server key is not a valid '
            'Ed25519 public key');
      }
    }
  }

  int _nowMs() => _clock().millisecondsSinceEpoch;

  /// Seal [drCiphertext] for the holder of [recipientIdentityPubKey], in the
  /// name of [sender] — whose public key must be the certificate's identity
  /// key ([SealingIdentityMismatch] otherwise, before any work; check
  /// [SenderCertificate.isFor] before encrypting). [messageContext] must have
  /// a window ([ArgumentError] otherwise).
  Uint8List seal({
    required Uint8List recipientIdentityPubKey,
    required SealingIdentity sender,
    required Uint8List drCiphertext,
    required SenderCertificate certificate,
    required int messageContext,
  }) {
    if (!certificate.isFor(sender.publicKey)) {
      throw const SealingIdentityMismatch();
    }
    if (!windows.knows(messageContext)) {
      throw ArgumentError.value(messageContext, 'messageContext',
          'no Sealed Sender time window for this context');
    }
    final padding = Uint8List(paddingLengthFor(drCiphertext.length));
    for (var i = 0; i < padding.length; i++) {
      padding[i] = _rng.nextInt(256);
    }
    return _sealEnvelope(
      recipientIdentityPubKey: recipientIdentityPubKey,
      sender: sender,
      drCiphertext: drCiphertext,
      certificate: certificate,
      messageContext: messageContext,
      ephemeral: X25519KeyPair.generate(),
      timestampMs: _nowMs(),
      padding: padding,
    );
  }

  /// The padding length for a ciphertext of [ciphertextLength] bytes: the
  /// inner payload rounded up to 64, at least 512, at most 256 bytes of
  /// padding above the minimum.
  static int paddingLengthFor(int ciphertextLength) {
    final rawLen = _innerHeaderLength + ciphertextLength;
    final alignedLen =
        ((max(rawLen, _minInnerPayloadSize) + _paddingGranularity - 1) ~/
                _paddingGranularity) *
            _paddingGranularity;
    var paddingLen = alignedLen - rawLen;
    if (alignedLen > _minInnerPayloadSize && paddingLen > _maxPaddingBytes) {
      paddingLen = _maxPaddingBytes;
    }
    return paddingLen;
  }

  /// Open [sealedEnvelope] addressed to [receiver], expecting
  /// [expectedContext]: length, version, the ephemeral layer (giving the
  /// sender's identity key), the static layer, the inner payload, the context,
  /// the timestamp range and window, the certificate's signature and its
  /// expiry, and that the certificate's identity key is the one the static
  /// layer proved. Every failure is the same `StateError('Sealed message
  /// rejected')`, with no side effect. An [expectedContext] without a window
  /// is an [ArgumentError] (a programming error).
  ///
  /// [receivedAtMs] is when the server took the envelope in (a queued row's
  /// receive time); null — a live delivery — means now. The certificate's
  /// expiry is judged at it, clamped to [timestamp - clockSkew, now]: a
  /// message that waited in the queue past the expiry is still its sender's,
  /// a rewritten receive time buys at most the skew before the envelope's own
  /// timestamp, and a receive time in the future counts as now (F-20).
  ///
  /// The consumed-record check is the caller's ([isConsumed]).
  UnsealedMessage unseal({
    required SealingIdentity receiver,
    required Uint8List sealedEnvelope,
    required int expectedContext,
    int? receivedAtMs,
  }) {
    if (!windows.knows(expectedContext)) {
      throw ArgumentError.value(expectedContext, 'expectedContext',
          'no Sealed Sender time window for this context');
    }
    try {
      return _unseal(receiver, sealedEnvelope, expectedContext, receivedAtMs);
    } catch (_) {
      throw StateError('Sealed message rejected');
    }
  }

  UnsealedMessage _unseal(SealingIdentity receiver, Uint8List envelope,
      int expectedContext, int? receivedAtMs) {
    if (envelope.length < _minEnvelopeSize) throw const _Rejected();
    if (envelope[0] != sealedSenderVersion) throw const _Rejected();
    final ePub = Uint8List.fromList(
        Uint8List.sublistView(envelope, 1, 1 + _x25519KeyLength));
    final cStatic = Uint8List.fromList(Uint8List.sublistView(
        envelope, 1 + _x25519KeyLength, _envelopeHeaderLength));
    final cContent = Uint8List.sublistView(envelope, _envelopeHeaderLength);

    final List<Uint8List> wipe = [];
    final Uint8List senderIk;
    final Uint8List inner;
    try {
      final ikmE = receiver.dh(ePub);
      wipe.add(ikmE);
      final okmE = hkdfDerive(
        ikm: ikmE,
        salt: _concat([receiver.publicKey, ePub]),
        info: _infoEphemeral,
        length: _keyLength + _keyLength + _nonceLength,
      );
      wipe.add(okmE);
      senderIk = _open(
        Uint8List.sublistView(okmE, _keyLength, 2 * _keyLength),
        Uint8List.sublistView(okmE, 2 * _keyLength),
        cStatic,
      );
      if (senderIk.length != _x25519KeyLength) throw const _Rejected();

      final ikmS = receiver.dh(senderIk);
      wipe.add(ikmS);
      final salt2 =
          _concat([Uint8List.sublistView(okmE, 0, _keyLength), cStatic]);
      wipe.add(salt2);
      final okmS = hkdfDerive(
          ikm: ikmS,
          salt: salt2,
          info: _infoStatic,
          length: _keyLength + _nonceLength);
      wipe.add(okmS);
      inner = _open(Uint8List.sublistView(okmS, 0, _keyLength),
          Uint8List.sublistView(okmS, _keyLength), cContent);
    } finally {
      for (final b in wipe) {
        b.fillRange(0, b.length, 0);
      }
    }

    if (inner.length < _innerHeaderLength) throw const _Rejected();
    var offset = 0;
    final messageContext = inner[offset];
    offset += 1;
    if (messageContext != expectedContext) throw const _Rejected();
    final certBytes = Uint8List.fromList(
        Uint8List.sublistView(inner, offset, offset + senderCertificateLength));
    offset += senderCertificateLength;
    final timestampMs = _getUint64BE(inner, offset);
    offset += 8;
    final ciphertextLen = _getUint32BE(inner, offset);
    offset += 4;
    if (offset + ciphertextLen > inner.length) throw const _Rejected();
    final drCiphertext = Uint8List.fromList(
        Uint8List.sublistView(inner, offset, offset + ciphertextLen));

    if (timestampMs <= 0 || timestampMs >= _maxTimestampMs) {
      throw const _Rejected();
    }
    final nowMs = _nowMs();
    if ((nowMs - timestampMs).abs() >
        windows.windowFor(messageContext).inMilliseconds) {
      throw const _Rejected();
    }

    final certificate = SenderCertificate.fromBytes(certBytes);
    final earliest = timestampMs - windows.clockSkew.inMilliseconds;
    final judgedAt = min(max(receivedAtMs ?? nowMs, earliest), nowMs);
    certificate.verify(trustedServerKeys, atMs: judgedAt);
    if (!certificate.isFor(senderIk)) throw const _Rejected();

    return UnsealedMessage(
      senderSnowchatId: certificate.senderSnowchatId,
      senderDeviceId: certificate.senderDeviceId,
      senderIdentityKey: Uint8List.fromList(senderIk),
      messageContext: messageContext,
      timestampMs: timestampMs,
      drCiphertext: drCiphertext,
      ekSeal: ePub,
      recordKey: sha256(ePub),
    );
  }

  /// The record key (SHA-256 of E_pub) of [envelope] without unsealing it, or
  /// null when it is not a v3 envelope.
  static Uint8List? recordKeyOf(Uint8List envelope) {
    if (envelope.length < 1 + _x25519KeyLength ||
        envelope[0] != sealedSenderVersion) {
      return null;
    }
    return sha256(Uint8List.fromList(Uint8List.sublistView(envelope, 1, 33)));
  }

  /// True when [envelope] was recorded consumed and the record has not
  /// expired. Check it before [unseal]; a consumed envelope is dropped (and
  /// acknowledged). False for an envelope that is not v3 ([unseal] refuses
  /// it), without asking the store.
  Future<bool> isConsumed(Uint8List envelope) async {
    final key = recordKeyOf(envelope);
    if (key == null) return false;
    return _consumedStore.isConsumed(key, _nowMs());
  }

  /// Record [message]'s envelope as consumed, until its timestamp plus its
  /// context's window — it expires at timestamp + window + 1 ms, the first moment the
  /// window refuses the envelope. Call it only
  /// for an outcome that is final AND attributed to the sender: decrypted, or
  /// a failure `attributeFailure` returned true for, handled — never an
  /// unattributed failure (a forged sender would fill the store). The future
  /// fails when the store could not write the record: then do NOT acknowledge
  /// the message (F-08).
  Future<void> markConsumed(UnsealedMessage message) => _consumedStore.record(
        message.recordKey,
        message.senderSnowchatId,
        // unseal accepts |now - ts| <= window, so the record must still hold
        // at now == ts + window: it expires one millisecond later.
        message.timestampMs +
            windows.windowFor(message.messageContext).inMilliseconds +
            1,
      );

  // -------------------------------------------------------------------------
  // Helpers
  // -------------------------------------------------------------------------

  static Uint8List _open(Uint8List key, Uint8List nonce, Uint8List ciphertext) {
    final k = Uint8List.fromList(key);
    try {
      return Uint8List.fromList(nacl_api.SecretBox(k).decrypt(
        nacl_api.EncryptedMessage(
            nonce: Uint8List.fromList(nonce),
            cipherText: Uint8List.fromList(ciphertext)),
      ));
    } finally {
      k.fillRange(0, k.length, 0);
    }
  }

  static int _getUint64BE(Uint8List buffer, int offset) {
    var v = 0;
    for (var i = 0; i < 8; i++) {
      v = (v << 8) | buffer[offset + i];
    }
    return v;
  }

  static int _getUint32BE(Uint8List buffer, int offset) {
    var v = 0;
    for (var i = 0; i < 4; i++) {
      v = (v << 8) | buffer[offset + i];
    }
    return v;
  }
}

// ---------------------------------------------------------------------------
// Sealing
// ---------------------------------------------------------------------------

/// [SealedSenderService.seal] with a given ephemeral key pair, timestamp and
/// padding — deterministic, for golden vectors only. [ephemeral] is copied
/// (and the copy wiped); [padding] must be
/// [SealedSenderService.paddingLengthFor] bytes long. Not exported by the
/// package barrel: a caller-chosen ephemeral key in production would invite
/// ephemeral reuse.
Uint8List sealWithForTesting({
  required Uint8List recipientIdentityPubKey,
  required SealingIdentity sender,
  required Uint8List drCiphertext,
  required SenderCertificate certificate,
  required int messageContext,
  required X25519KeyPair ephemeral,
  required int timestampMs,
  required Uint8List padding,
}) =>
    _sealEnvelope(
      recipientIdentityPubKey: recipientIdentityPubKey,
      sender: sender,
      drCiphertext: drCiphertext,
      certificate: certificate,
      messageContext: messageContext,
      ephemeral: X25519KeyPair(
        privateKey: Uint8List.fromList(ephemeral.privateKey),
        publicKey: Uint8List.fromList(ephemeral.publicKey),
      ),
      timestampMs: timestampMs,
      padding: padding,
    );

/// The v3 construction. Wipes the ephemeral private key, the DH outputs, both
/// OKMs and the second salt.
Uint8List _sealEnvelope({
  required Uint8List recipientIdentityPubKey,
  required SealingIdentity sender,
  required Uint8List drCiphertext,
  required SenderCertificate certificate,
  required int messageContext,
  required X25519KeyPair ephemeral,
  required int timestampMs,
  required Uint8List padding,
}) {
  final List<Uint8List> wipe = [];
  try {
    final senderPublic = sender.publicKey;
    if (!certificate.isFor(senderPublic)) {
      throw const SealingIdentityMismatch();
    }
    if (messageContext < 0 || messageContext > 0xFF) {
      throw ArgumentError.value(messageContext, 'messageContext');
    }
    if (padding.length !=
        SealedSenderService.paddingLengthFor(drCiphertext.length)) {
      throw ArgumentError('wrong padding length');
    }

    // Layer 1 — ephemeral.
    final ikmE = x25519Dh(ephemeral.privateKey, recipientIdentityPubKey);
    wipe.add(ikmE);
    final okmE = hkdfDerive(
      ikm: ikmE,
      salt: _concat([recipientIdentityPubKey, ephemeral.publicKey]),
      info: _infoEphemeral,
      length: _keyLength + _keyLength + _nonceLength,
    );
    wipe.add(okmE);
    final chain = Uint8List.sublistView(okmE, 0, _keyLength);
    final cStatic = _box(
      Uint8List.sublistView(okmE, _keyLength, 2 * _keyLength),
      Uint8List.sublistView(okmE, 2 * _keyLength),
      senderPublic,
    );

    // Layer 2 — the sender's static identity key.
    final ikmS = sender.dh(recipientIdentityPubKey);
    wipe.add(ikmS);
    final salt2 = _concat([chain, cStatic]);
    wipe.add(salt2);
    final okmS = hkdfDerive(
        ikm: ikmS,
        salt: salt2,
        info: _infoStatic,
        length: _keyLength + _nonceLength);
    wipe.add(okmS);
    final inner = _buildInnerPayload(
        messageContext, certificate, timestampMs, drCiphertext, padding);
    final cContent = _box(Uint8List.sublistView(okmS, 0, _keyLength),
        Uint8List.sublistView(okmS, _keyLength), inner);

    final envelope = Uint8List(_envelopeHeaderLength + cContent.length);
    envelope[0] = sealedSenderVersion;
    envelope.setAll(1, ephemeral.publicKey);
    envelope.setAll(1 + _x25519KeyLength, cStatic);
    envelope.setAll(_envelopeHeaderLength, cContent);
    return envelope;
  } finally {
    ephemeral.privateKey.fillRange(0, ephemeral.privateKey.length, 0);
    for (final b in wipe) {
      b.fillRange(0, b.length, 0);
    }
  }
}

Uint8List _box(Uint8List key, Uint8List nonce, Uint8List plaintext) {
  final k = Uint8List.fromList(key);
  try {
    final encrypted = nacl_api.SecretBox(k)
        .encrypt(plaintext, nonce: Uint8List.fromList(nonce));
    return Uint8List.fromList(encrypted.cipherText.toList());
  } finally {
    k.fillRange(0, k.length, 0);
  }
}

Uint8List _concat(List<Uint8List> parts) {
  final out = Uint8List(parts.fold(0, (n, p) => n + p.length));
  var offset = 0;
  for (final p in parts) {
    out.setAll(offset, p);
    offset += p.length;
  }
  return out;
}

/// messageContext (1) | certificate (177) | timestamp (8) | ciphertextLen (4) |
/// ciphertext (N) | padding (P)
Uint8List _buildInnerPayload(int messageContext, SenderCertificate certificate,
    int timestampMs, Uint8List drCiphertext, Uint8List padding) {
  final buffer =
      Uint8List(_innerHeaderLength + drCiphertext.length + padding.length);
  var offset = 0;
  buffer[offset] = messageContext;
  offset += 1;
  buffer.setAll(offset, certificate.toBytes());
  offset += senderCertificateLength;
  for (var i = 0; i < 8; i++) {
    buffer[offset + i] = (timestampMs >> (56 - 8 * i)) & 0xFF;
  }
  offset += 8;
  for (var i = 0; i < 4; i++) {
    buffer[offset + i] = (drCiphertext.length >> (24 - 8 * i)) & 0xFF;
  }
  offset += 4;
  buffer.setAll(offset, drCiphertext);
  offset += drCiphertext.length;
  buffer.setAll(offset, padding);
  return buffer;
}
