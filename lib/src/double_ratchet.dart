/// @file        double_ratchet.dart
/// @description Double Ratchet algorithm. Per-message forward secrecy and post-compromise security
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-03-30
/// @lastUpdated 2026-12-22 (0.7.0: MessageGapException — a message further ahead than the skipped-key limit says so;
///              evictedWith(); hex of a stored session is strict; toJson() copies skippedKeys — a snapshot taken before a
///              refused message kept following the session, so the restore brought its changes back). Earlier 2026-12-10 (0.6.0, backport SnowChat 61d016d — Sealed Sender v3 design §7.2, §15.4:
///              DuplicateMessageException — a message of the current chain below its counter, or of one of the last
///              5 peer ratchet keys (previousRemoteRatchetKeys, persisted), with no skipped key, is refused before
///              any state moves, never a reason to ratchet with an old key; skipped keys pushed out by the 500-key
///              limit are remembered (evictedSkippedKeys, at most 2,000, persisted) and such a message is a
///              MessageKeyEvictedException — lost, not a copy; EncryptedMessage.fromJson validates every field and
///              throws FormatException). Earlier 2026-12-09 (remoteBaseKey: the sender's X3DH base key on a session made from an incoming
///              prekey message, persisted — the replay check of SignalProtocolService; backport SnowChat 3d744a8).
///              Earlier 2026-11-23 (remoteIdentityKey comment: a session without it is purged — no
///              inference; English-only comments; library directive). Earlier 2026-11-10 (Identity Binding v1: sessions persist remoteIdentityKey — the peer X25519 identity key used in X3DH — so sessions can be checked against a peer's account-bound identity; header translated to English)
///
/// @functions
///  - EncryptedMessage: encrypted message data class (ciphertext + ratchet key + message number)
///  - DoubleRatchetSession: Double Ratchet session state and encrypt/decrypt
///  - DoubleRatchetSession.initSender(): initialize the sender session from the X3DH shared secret
///  - DoubleRatchetSession.initReceiver(): initialize the receiver session from the X3DH shared secret
///  - DoubleRatchetSession.encrypt(): encrypt plaintext into an EncryptedMessage
///  - DoubleRatchetSession.decrypt(): decrypt an EncryptedMessage into plaintext
///  - DoubleRatchetSession.toJson(): serialize session state
///  - DoubleRatchetSession.fromJson(): deserialize session state (fields added in 0.6.0 default to empty)
///  - DoubleRatchetSession.evictedWith(): the record of dropped skipped keys, with more of them
///  - DuplicateMessageException: a copy of a message this session already opened
///  - MessageGapException: a message further ahead than the skipped-key limit
///  - MessageKeyEvictedException: a message whose skipped key was dropped (lost)
///  - EncryptedMessage.fromJson(): strict parsing of a received message (FormatException on any malformed field)
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:pinenacl/x25519.dart' as nacl_api;

import 'hkdf.dart';
import 'x25519.dart';

/// Maximum number of skipped message keys to store (per the E2EE protocol doc).
const int maxSkippedKeys = 500;

/// Info strings for HKDF domain separation.
final Uint8List _rkInfo = Uint8List.fromList(utf8.encode('SnowChat_Ratchet'));

// ---------------------------------------------------------------------------
// EncryptedMessage
// ---------------------------------------------------------------------------

/// A message encrypted by the Double Ratchet.
class EncryptedMessage {
  /// Encrypted ciphertext (includes 24-byte nonce prefix for XSalsa20-Poly1305).
  final Uint8List ciphertext;

  /// Sender's current DH ratchet public key.
  final Uint8List ratchetPublicKey;

  /// Message number in the current sending chain.
  final int messageNumber;

  /// Length of the previous sending chain (for skipped key calculation).
  final int previousChainLength;

  const EncryptedMessage({
    required this.ciphertext,
    required this.ratchetPublicKey,
    required this.messageNumber,
    required this.previousChainLength,
  });

  /// Serialize header fields to bytes for AEAD Associated Data binding.
  /// Format: ratchetPublicKey (32B) || messageNumber (4B BE) || prevChainLen (4B BE)
  Uint8List serializeHeader() {
    final header = Uint8List(32 + 4 + 4);
    header.setAll(0, ratchetPublicKey);
    header[32] = (messageNumber >> 24) & 0xFF;
    header[33] = (messageNumber >> 16) & 0xFF;
    header[34] = (messageNumber >> 8) & 0xFF;
    header[35] = messageNumber & 0xFF;
    header[36] = (previousChainLength >> 24) & 0xFF;
    header[37] = (previousChainLength >> 16) & 0xFF;
    header[38] = (previousChainLength >> 8) & 0xFF;
    header[39] = previousChainLength & 0xFF;
    return header;
  }

  /// Serialize to JSON-compatible map (keys hex-encoded).
  Map<String, dynamic> toJson() => {
        'ciphertext': _bytesToHex(ciphertext),
        'ratchetPublicKey': _bytesToHex(ratchetPublicKey),
        'messageNumber': messageNumber,
        'previousChainLength': previousChainLength,
      };

  /// Deserialize from a JSON map received from a peer. Strict: the ciphertext
  /// is hex of at least nonce + tag (40 bytes), the ratchet key hex of 32
  /// bytes, both counters integers in 0..2^32-1 — anything else is a
  /// [FormatException] (never a [TypeError] or [RangeError] later on).
  factory EncryptedMessage.fromJson(Map<String, dynamic> json) {
    final ciphertext = _strictHex(json['ciphertext'], 'ciphertext');
    if (ciphertext.length < _minCiphertextLength) {
      throw const FormatException('ciphertext shorter than nonce + tag');
    }
    final ratchetPublicKey =
        _strictHex(json['ratchetPublicKey'], 'ratchetPublicKey');
    if (ratchetPublicKey.length != 32) {
      throw const FormatException('ratchetPublicKey is not 32 bytes');
    }
    return EncryptedMessage(
      ciphertext: ciphertext,
      ratchetPublicKey: ratchetPublicKey,
      messageNumber: _uint32(json['messageNumber'], 'messageNumber'),
      previousChainLength:
          _uint32(json['previousChainLength'], 'previousChainLength'),
    );
  }

  /// Nonce (24) + Poly1305 tag (16): the shortest XSalsa20-Poly1305 box.
  static const int _minCiphertextLength = 24 + 16;

  static Uint8List _strictHex(Object? value, String field) {
    if (value is! String ||
        value.length.isOdd ||
        !_hexPattern.hasMatch(value)) {
      throw FormatException('$field is not a hex string');
    }
    return _hexToBytes(value);
  }

  static int _uint32(Object? value, String field) {
    if (value is! int || value < 0 || value > 0xFFFFFFFF) {
      throw FormatException('$field is not an integer in 0..2^32-1');
    }
    return value;
  }
}

// ---------------------------------------------------------------------------
// Key for skipped messages
// ---------------------------------------------------------------------------

/// Composite key for the skipped-messages map: (ratchetPublicKey, messageNumber).
class _SkippedKey {
  final String ratchetKeyHex;
  final int messageNumber;

  _SkippedKey(this.ratchetKeyHex, this.messageNumber);

  String get mapKey => '$ratchetKeyHex:$messageNumber';
}

// ---------------------------------------------------------------------------
// Exceptions
// ---------------------------------------------------------------------------

/// A copy of a message this session already opened: its counter is below the
/// current receiving chain's, or its ratchet key is one of the peer's last
/// [DoubleRatchetSession.maxPreviousRemoteRatchetKeys] earlier keys, and no
/// skipped key is left for it. Thrown before any state moves. Not a failure:
/// drop the message (or use the plaintext the caller kept for it) — never reset
/// the session over it.
class DuplicateMessageException implements Exception {
  const DuplicateMessageException();

  @override
  String toString() => 'DuplicateMessageException';
}

/// The message is more than [maxSkippedKeys] messages ahead of the session. Its
/// header is not authenticated at that point, and a session the message does
/// not belong to says it too: it means something only when no other session
/// opens the message. When it is real, this direction of the session is over —
/// every later message is as far ahead — until a new session is made.
class MessageGapException extends StateError implements Exception {
  MessageGapException(int gap)
      : super('Too many skipped messages ($gap > $maxSkippedKeys)');
}

/// A message of this session whose skipped message key was dropped, by the
/// [maxSkippedKeys] limit or (in [SignalProtocolService]) by its age: it can no
/// longer be opened here. Not a copy — the message is lost on this device.
/// Thrown before any state moves. Never reset the session over it.
class MessageKeyEvictedException implements Exception {
  const MessageKeyEvictedException();

  @override
  String toString() => 'MessageKeyEvictedException';
}

// ---------------------------------------------------------------------------
// DoubleRatchetSession
// ---------------------------------------------------------------------------

/// Double Ratchet session state, implementing symmetric-key ratchet and
/// DH ratchet per the Signal specification.
///
/// Encryption uses XSalsa20-Poly1305 (pinenacl's SecretBox) which provides
/// AEAD semantics equivalent to AES-256-GCM in security properties.
///
/// ## ⚠️ Security note: decrypt-time state mutation
///
/// [decrypt] advances ratchet state **before** the AEAD check succeeds — a
/// forged message with a valid serialized header but a tampered ciphertext
/// will still roll [receivingChainKey] forward (and, in the DH-ratchet
/// branch, replace [rootKey] and [receivingChainKey] with values derived
/// from an attacker-chosen ratchet public key). If the caller does nothing
/// else, a single forged message can permanently desynchronise the chain.
///
/// [SignalProtocolService] handles this above this class: every attempt runs
/// on a copy made with [fromJson], and the copy takes the place of the session
/// only after the message opened and the new state was stored.
///
/// **If you call [decrypt] directly** (i.e. bypass [SignalProtocolService]),
/// you MUST implement equivalent snapshot/restore semantics or a single
/// adversarial message will break your session. At minimum:
/// ```dart
/// final snapshot = session.toJson();
/// try {
///   return session.decrypt(msg);
/// } catch (_) {
///   // Replace the corrupted in-memory state with the snapshot.
///   restore(session, snapshot);
///   rethrow;
/// }
/// ```
class DoubleRatchetSession {
  /// Root key — updated on each DH ratchet step.
  Uint8List rootKey;

  /// Current sending chain key.
  Uint8List? sendingChainKey;

  /// Current receiving chain key.
  Uint8List? receivingChainKey;

  /// Our current DH ratchet key pair (private).
  Uint8List sendingRatchetPrivate;

  /// Our current DH ratchet public key.
  Uint8List sendingRatchetPublic;

  /// Their current DH ratchet public key.
  Uint8List? remoteRatchetKey;

  /// Number of messages sent in the current sending chain.
  int sendMessageNumber;

  /// Number of messages received in the current receiving chain.
  int receiveMessageNumber;

  /// Previous sending chain length (sent in message headers).
  int previousSendChainLength;

  /// Skipped message keys for out-of-order delivery.
  /// Key: "ratchetKeyHex:messageNumber", Value: hex-encoded message key.
  final Map<String, String> skippedKeys;

  /// The peer's last [maxPreviousRemoteRatchetKeys] ratchet keys before the
  /// current one, newest first: a message under one of them that has no
  /// skipped key left is a copy of one this session already opened — never a
  /// reason to ratchet with an old key.
  final List<Uint8List> previousRemoteRatchetKeys;

  /// How many earlier peer ratchet keys a session remembers (libsignal keeps 5
  /// receiving chains, the current one included).
  static const int maxPreviousRemoteRatchetKeys = 5;

  /// Skipped keys dropped (by [maxSkippedKeys] or by age), as "first 16 hex characters
  /// of the ratchet key:counter", oldest first, at most
  /// [maxEvictedSkippedKeys]. Such a message is not a copy: it is one this
  /// session can no longer open ([MessageKeyEvictedException]).
  final List<String> evictedSkippedKeys;

  /// Cap on [evictedSkippedKeys] (storage guard). Past it the oldest marker
  /// goes; a message of that marker then reads as a copy.
  static const int maxEvictedSkippedKeys = 2000;

  static String _evictedMarker(String ratchetKeyHex, int counter) =>
      '${ratchetKeyHex.substring(0, 16)}:$counter';

  /// The marker of a skipped key by its name in [skippedKeys].
  static String _markerOf(String skippedKey) {
    final sep = skippedKey.lastIndexOf(':');
    return _evictedMarker(
        skippedKey.substring(0, sep), int.parse(skippedKey.substring(sep + 1)));
  }

  /// [evicted] with the skipped keys [gone] (their names in [skippedKeys])
  /// added.
  static List<String> evictedWith(
      List<String> evicted, Iterable<String> gone) {
    final all = [...evicted, for (final key in gone) _markerOf(key)];
    return all.length > maxEvictedSkippedKeys
        ? all.sublist(all.length - maxEvictedSkippedKeys)
        : all;
  }

  bool _wasEvicted(Uint8List ratchetKey, int counter) => evictedSkippedKeys
      .contains(_evictedMarker(_bytesToHex(ratchetKey), counter));

  DoubleRatchetSession._({
    required this.rootKey,
    this.sendingChainKey,
    this.receivingChainKey,
    required this.sendingRatchetPrivate,
    required this.sendingRatchetPublic,
    this.remoteRatchetKey,
    this.sendMessageNumber = 0,
    this.receiveMessageNumber = 0,
    this.previousSendChainLength = 0,
    Map<String, String>? skippedKeys,
    List<Uint8List>? previousRemoteRatchetKeys,
    List<String>? evictedSkippedKeys,
  })  : skippedKeys = skippedKeys ?? {},
        previousRemoteRatchetKeys = previousRemoteRatchetKeys ?? [],
        evictedSkippedKeys = evictedSkippedKeys ?? [];

  /// Initialize a session for the initiator (Alice) after X3DH.
  ///
  /// [sharedSecret] — 32-byte SK from X3DH.
  /// [remoteRatchetKey] — Bob's signed prekey (used as initial ratchet key).
  factory DoubleRatchetSession.initSender(
    Uint8List sharedSecret,
    Uint8List remoteRatchetKey,
  ) {
    // Generate our first sending ratchet key pair
    final sendingKp = X25519KeyPair.generate();

    // Perform initial DH ratchet step
    final dhOutput = x25519Dh(sendingKp.privateKey, remoteRatchetKey);
    final derived = _kdfRk(sharedSecret, dhOutput);

    return DoubleRatchetSession._(
      rootKey: derived.rootKey,
      sendingChainKey: derived.chainKey,
      receivingChainKey: null,
      sendingRatchetPrivate: sendingKp.privateKey,
      sendingRatchetPublic: sendingKp.publicKey,
      remoteRatchetKey: Uint8List.fromList(remoteRatchetKey),
      sendMessageNumber: 0,
      receiveMessageNumber: 0,
      previousSendChainLength: 0,
    );
  }

  /// Initialize a session for the receiver (Bob) after X3DH.
  ///
  /// [sharedSecret] — 32-byte SK from X3DH.
  /// [ratchetKeyPrivate] — Bob's signed prekey private (used as initial ratchet).
  /// [ratchetKeyPublic] — Bob's signed prekey public.
  factory DoubleRatchetSession.initReceiver(
    Uint8List sharedSecret,
    Uint8List ratchetKeyPrivate,
    Uint8List ratchetKeyPublic,
  ) {
    return DoubleRatchetSession._(
      rootKey: sharedSecret,
      sendingChainKey: null,
      receivingChainKey: null,
      sendingRatchetPrivate: ratchetKeyPrivate,
      sendingRatchetPublic: ratchetKeyPublic,
      remoteRatchetKey: null,
      sendMessageNumber: 0,
      receiveMessageNumber: 0,
      previousSendChainLength: 0,
    );
  }

  // ---------------------------------------------------------------------------
  // Encrypt
  // ---------------------------------------------------------------------------

  /// Encrypt [plaintext] and advance the sending chain.
  EncryptedMessage encrypt(Uint8List plaintext) {
    if (sendingChainKey == null) {
      throw StateError(
        'Sending chain not initialized. Receiver must decrypt first.',
      );
    }

    // Derive message key from chain key
    final ckResult = _kdfCk(sendingChainKey!);
    sendingChainKey = ckResult.chainKey;
    final messageKey = ckResult.messageKey;

    final msgNum = sendMessageNumber;
    sendMessageNumber++;

    // Build header bytes for AD binding
    final headerMsg = EncryptedMessage(
      ciphertext: Uint8List(0), // placeholder
      ratchetPublicKey: Uint8List.fromList(sendingRatchetPublic),
      messageNumber: msgNum,
      previousChainLength: previousSendChainLength,
    );
    final headerBytes = headerMsg.serializeHeader();

    // Encrypt with XSalsa20-Poly1305 + header bound as AD
    final ciphertext = _encrypt(messageKey, plaintext, header: headerBytes);

    return EncryptedMessage(
      ciphertext: ciphertext,
      ratchetPublicKey: Uint8List.fromList(sendingRatchetPublic),
      messageNumber: msgNum,
      previousChainLength: previousSendChainLength,
    );
  }

  // ---------------------------------------------------------------------------
  // Decrypt
  // ---------------------------------------------------------------------------

  /// Decrypt an [EncryptedMessage] and advance the receiving chain.
  ///
  /// Handles DH ratchet steps and out-of-order messages. Throws
  /// [DuplicateMessageException] for a copy of a message already opened and
  /// [MessageKeyEvictedException] for one whose skipped key was dropped — both
  /// before any state moves — and [MessageGapException] for one too far ahead.
  Uint8List decrypt(EncryptedMessage message) {
    // Build header bytes for AD verification
    final headerBytes = message.serializeHeader();

    // 1. Check skipped keys first
    final skipKey =
        '${_bytesToHex(message.ratchetPublicKey)}:${message.messageNumber}';
    if (skippedKeys.containsKey(skipKey)) {
      final mk = _hexToBytes(skippedKeys.remove(skipKey)!);
      return _decrypt(mk, message.ciphertext, header: headerBytes);
    }

    // 1b. A message of the current receiving chain below its counter, or of an
    //     earlier chain, with no skipped key left, was opened already — a
    //     copy (libsignal double_ratchet.rs). Refused before any state moves.
    final current = remoteRatchetKey;
    final belowCurrent = current != null &&
        _bytesEqual(message.ratchetPublicKey, current) &&
        message.messageNumber < receiveMessageNumber;
    final ofEarlierChain = previousRemoteRatchetKeys
        .any((old) => _bytesEqual(message.ratchetPublicKey, old));
    if (belowCurrent || ofEarlierChain) {
      // Its skipped key was pushed out by the limit: lost here, not a copy.
      if (_wasEvicted(message.ratchetPublicKey, message.messageNumber)) {
        throw const MessageKeyEvictedException();
      }
      throw const DuplicateMessageException();
    }

    // 2. If the ratchet public key changed, perform a DH ratchet step
    if (remoteRatchetKey == null ||
        !_bytesEqual(message.ratchetPublicKey, remoteRatchetKey!)) {
      // Skip any remaining messages in the current receiving chain.
      // C-1 FIX: Use the OLD remoteRatchetKey (not the new one from the message)
      // so that skipped keys are stored under the correct ratchet public key.
      // Out-of-order messages from the previous chain carry the old ratchet key
      // in their header, so lookup must match.
      if (remoteRatchetKey != null) {
        _skipMessageKeys(
          remoteRatchetKey!,
          message.previousChainLength,
        );
      }

      // DH Ratchet step
      _dhRatchet(message.ratchetPublicKey);
    }

    // 3. Skip ahead if needed in the current receiving chain
    _skipMessageKeys(
      message.ratchetPublicKey,
      message.messageNumber,
    );

    // 4. Derive the message key
    if (receivingChainKey == null) {
      throw StateError('Receiving chain key is null after ratchet step');
    }
    final ckResult = _kdfCk(receivingChainKey!);
    receivingChainKey = ckResult.chainKey;
    final messageKey = ckResult.messageKey;
    receiveMessageNumber++;

    return _decrypt(messageKey, message.ciphertext, header: headerBytes);
  }

  // ---------------------------------------------------------------------------
  // DH Ratchet
  // ---------------------------------------------------------------------------

  void _dhRatchet(Uint8List newRemoteRatchetKey) {
    previousSendChainLength = sendMessageNumber;
    sendMessageNumber = 0;
    receiveMessageNumber = 0;
    final old = remoteRatchetKey;
    if (old != null) {
      previousRemoteRatchetKeys.insert(0, Uint8List.fromList(old));
      if (previousRemoteRatchetKeys.length > maxPreviousRemoteRatchetKeys) {
        previousRemoteRatchetKeys.removeRange(
            maxPreviousRemoteRatchetKeys, previousRemoteRatchetKeys.length);
      }
    }
    remoteRatchetKey = Uint8List.fromList(newRemoteRatchetKey);

    // Receiving chain: DH(our current private, their new public)
    final dhRecv = x25519Dh(sendingRatchetPrivate, newRemoteRatchetKey);
    final recvDerived = _kdfRk(rootKey, dhRecv);
    rootKey = recvDerived.rootKey;
    receivingChainKey = recvDerived.chainKey;

    // Generate new sending ratchet key pair
    final newKp = X25519KeyPair.generate();
    sendingRatchetPrivate = newKp.privateKey;
    sendingRatchetPublic = newKp.publicKey;

    // Sending chain: DH(our new private, their public)
    final dhSend = x25519Dh(newKp.privateKey, newRemoteRatchetKey);
    final sendDerived = _kdfRk(rootKey, dhSend);
    rootKey = sendDerived.rootKey;
    sendingChainKey = sendDerived.chainKey;
  }

  // ---------------------------------------------------------------------------
  // Skipped keys
  // ---------------------------------------------------------------------------

  void _skipMessageKeys(Uint8List ratchetKey, int until) {
    if (receivingChainKey == null) return;

    if (until - receiveMessageNumber > maxSkippedKeys) {
      throw MessageGapException(until - receiveMessageNumber);
    }

    while (receiveMessageNumber < until) {
      final ckResult = _kdfCk(receivingChainKey!);
      receivingChainKey = ckResult.chainKey;
      final key = _SkippedKey(
        _bytesToHex(ratchetKey),
        receiveMessageNumber,
      );
      skippedKeys[key.mapKey] = _bytesToHex(ckResult.messageKey);
      receiveMessageNumber++;

      // Enforce max skipped keys limit
      if (skippedKeys.length > maxSkippedKeys) {
        // Remove the oldest entry (first key in insertion order), remembering
        // it: its message is then lost, not a copy.
        final gone = skippedKeys.keys.first;
        skippedKeys.remove(gone);
        evictedSkippedKeys.add(_markerOf(gone));
        if (evictedSkippedKeys.length > maxEvictedSkippedKeys) {
          evictedSkippedKeys.removeAt(0);
        }
      }
    }
  }

  // ---------------------------------------------------------------------------
  // Serialization
  // ---------------------------------------------------------------------------

  /// Serialize session state to a JSON-compatible map.
  /// PreKey session metadata (persisted for first message serialization).
  bool isPreKeySession = false;
  Uint8List? ephemeralPublicKey;
  int? preKeySignedPreKeyId;
  int? preKeyOneTimePreKeyId;

  /// The remote X25519 identity key this session was established with
  /// (X3DH). Set by every session SignalProtocolService makes or restores
  /// since 0.3.0; a session without it (persisted before 0.3.0) does not
  /// match a peer's account-bound identity key and is purged, never labelled
  /// by inference (Identity Binding v1).
  Uint8List? remoteIdentityKey;

  /// On a session made from an incoming prekey message, the sender's X3DH
  /// base key (its ephemeral). A later prekey message with the same base key
  /// is handled by this session only — a replay never makes a new one
  /// (SignalProtocolService). Absent on initiator sessions and on sessions
  /// persisted before 0.6.0.
  Uint8List? remoteBaseKey;

  Map<String, dynamic> toJson() => {
        'rootKey': _bytesToHex(rootKey),
        'sendingChainKey':
            sendingChainKey != null ? _bytesToHex(sendingChainKey!) : null,
        'receivingChainKey':
            receivingChainKey != null ? _bytesToHex(receivingChainKey!) : null,
        'sendingRatchetPrivate': _bytesToHex(sendingRatchetPrivate),
        'sendingRatchetPublic': _bytesToHex(sendingRatchetPublic),
        'remoteRatchetKey':
            remoteRatchetKey != null ? _bytesToHex(remoteRatchetKey!) : null,
        'sendMessageNumber': sendMessageNumber,
        'receiveMessageNumber': receiveMessageNumber,
        'previousSendChainLength': previousSendChainLength,
        // A copy: the caller's snapshot must not follow the session. decrypt()
        // moves skipped keys before the AEAD check, and a refused message is
        // undone from this snapshot (V-01).
        'skippedKeys': Map<String, String>.of(skippedKeys),
        'isPreKeySession': isPreKeySession,
        if (ephemeralPublicKey != null)
          'ephemeralPublicKey': _bytesToHex(ephemeralPublicKey!),
        if (preKeySignedPreKeyId != null)
          'preKeySignedPreKeyId': preKeySignedPreKeyId,
        if (preKeyOneTimePreKeyId != null)
          'preKeyOneTimePreKeyId': preKeyOneTimePreKeyId,
        if (remoteIdentityKey != null)
          'remoteIdentityKey': _bytesToHex(remoteIdentityKey!),
        if (remoteBaseKey != null) 'remoteBaseKey': _bytesToHex(remoteBaseKey!),
        if (previousRemoteRatchetKeys.isNotEmpty)
          'previousRemoteRatchetKeys': [
            for (final k in previousRemoteRatchetKeys) _bytesToHex(k),
          ],
        if (evictedSkippedKeys.isNotEmpty)
          'evictedSkippedKeys': List<String>.from(evictedSkippedKeys),
      };

  /// Deserialize session state from a JSON map. A map written before 0.6.0
  /// (no previousRemoteRatchetKeys / evictedSkippedKeys) loads with both empty.
  factory DoubleRatchetSession.fromJson(Map<String, dynamic> json) {
    return DoubleRatchetSession._(
      rootKey: _hexToBytes(json['rootKey'] as String),
      sendingChainKey: json['sendingChainKey'] != null
          ? _hexToBytes(json['sendingChainKey'] as String)
          : null,
      receivingChainKey: json['receivingChainKey'] != null
          ? _hexToBytes(json['receivingChainKey'] as String)
          : null,
      sendingRatchetPrivate:
          _hexToBytes(json['sendingRatchetPrivate'] as String),
      sendingRatchetPublic:
          _hexToBytes(json['sendingRatchetPublic'] as String),
      remoteRatchetKey: json['remoteRatchetKey'] != null
          ? _hexToBytes(json['remoteRatchetKey'] as String)
          : null,
      sendMessageNumber: json['sendMessageNumber'] as int,
      receiveMessageNumber: json['receiveMessageNumber'] as int,
      previousSendChainLength: json['previousSendChainLength'] as int,
      skippedKeys:
          Map<String, String>.from(json['skippedKeys'] as Map? ?? {}),
      previousRemoteRatchetKeys: [
        for (final k in json['previousRemoteRatchetKeys'] as List? ?? const [])
          _hexToBytes(k as String),
      ],
      evictedSkippedKeys: [
        for (final m in json['evictedSkippedKeys'] as List? ?? const [])
          m as String,
      ],
    )
      ..isPreKeySession = json['isPreKeySession'] as bool? ?? false
      ..ephemeralPublicKey = json['ephemeralPublicKey'] != null
          ? _hexToBytes(json['ephemeralPublicKey'] as String)
          : null
      ..preKeySignedPreKeyId = json['preKeySignedPreKeyId'] as int?
      ..preKeyOneTimePreKeyId = json['preKeyOneTimePreKeyId'] as int?
      ..remoteIdentityKey = json['remoteIdentityKey'] != null
          ? _hexToBytes(json['remoteIdentityKey'] as String)
          : null
      ..remoteBaseKey = json['remoteBaseKey'] != null
          ? _hexToBytes(json['remoteBaseKey'] as String)
          : null;
  }
}

// =============================================================================
// KDF functions
// =============================================================================

class _RkResult {
  final Uint8List rootKey;
  final Uint8List chainKey;
  _RkResult(this.rootKey, this.chainKey);
}

class _CkResult {
  final Uint8List chainKey;
  final Uint8List messageKey;
  _CkResult(this.chainKey, this.messageKey);
}

/// KDF_RK: Derive new root key and chain key from current root key and DH output.
_RkResult _kdfRk(Uint8List rootKey, Uint8List dhOutput) {
  final derived = hkdfDerive(
    ikm: dhOutput,
    salt: rootKey,
    info: _rkInfo,
    length: 64,
  );
  return _RkResult(
    Uint8List.sublistView(derived, 0, 32),
    Uint8List.sublistView(derived, 32, 64),
  );
}

/// KDF_CK: Derive new chain key and message key from current chain key.
///
/// Uses HMAC-SHA256 with different constants:
/// - chainKey  = HMAC(ck, 0x02)
/// - messageKey = HMAC(ck, 0x01)
_CkResult _kdfCk(Uint8List chainKey) {
  final messageKey = hmacSha256(chainKey, Uint8List.fromList([0x01]));
  final newChainKey = hmacSha256(chainKey, Uint8List.fromList([0x02]));
  return _CkResult(newChainKey, messageKey);
}

// =============================================================================
// Symmetric encryption (XSalsa20-Poly1305 via pinenacl SecretBox)
// =============================================================================

final _rng = Random.secure();

/// Encrypt [plaintext] with [messageKey] using XSalsa20-Poly1305.
/// [header] is prepended to plaintext before encryption to bind it
/// as Associated Data (AD). Signal spec requires header authentication
/// to prevent header manipulation attacks.
/// Returns nonce (24 bytes) || ciphertext+tag.
Uint8List _encrypt(Uint8List messageKey, Uint8List plaintext,
    {Uint8List? header}) {
  final box = nacl_api.SecretBox(messageKey);
  final nonce = Uint8List(nacl_api.EncryptedMessage.nonceLength);
  for (var i = 0; i < nonce.length; i++) {
    nonce[i] = _rng.nextInt(256);
  }
  // Bind header as AD by prepending: [4-byte header length][header][plaintext]
  // XSalsa20-Poly1305 doesn't support AD natively, so we include it in plaintext
  Uint8List payload;
  if (header != null) {
    payload = Uint8List(4 + header.length + plaintext.length);
    final hLen = header.length;
    payload[0] = (hLen >> 24) & 0xFF;
    payload[1] = (hLen >> 16) & 0xFF;
    payload[2] = (hLen >> 8) & 0xFF;
    payload[3] = hLen & 0xFF;
    payload.setAll(4, header);
    payload.setAll(4 + header.length, plaintext);
  } else {
    payload = plaintext;
  }
  final encrypted = box.encrypt(payload, nonce: nonce);
  // encrypted includes nonce prefix already in pinenacl
  return Uint8List.fromList(encrypted.toList());
}

/// Decrypt [ciphertextWithNonce] with [messageKey] using XSalsa20-Poly1305.
/// If [header] is provided, verifies it matches the header bound during encryption.
Uint8List _decrypt(Uint8List messageKey, Uint8List ciphertextWithNonce,
    {Uint8List? header}) {
  final box = nacl_api.SecretBox(messageKey);
  final decrypted = box.decrypt(
    nacl_api.EncryptedMessage(
      nonce: ciphertextWithNonce.sublist(0, nacl_api.EncryptedMessage.nonceLength),
      cipherText: ciphertextWithNonce.sublist(nacl_api.EncryptedMessage.nonceLength),
    ),
  );
  final raw = Uint8List.fromList(decrypted.toList());
  // Strip and verify bound header
  if (header != null) {
    if (raw.length <= 4) {
      throw StateError('Double Ratchet: payload too short for header binding');
    }
    final hLen = (raw[0] << 24) | (raw[1] << 16) | (raw[2] << 8) | raw[3];
    if (hLen != header.length || raw.length < 4 + hLen) {
      throw StateError('Double Ratchet: header length mismatch — tampered');
    }
    // Constant-time header verification (no timing leak)
    var diff = 0;
    for (var i = 0; i < hLen; i++) {
      diff |= raw[4 + i] ^ header[i];
    }
    if (diff != 0) {
      throw StateError('Double Ratchet header mismatch — message tampered');
    }
    return raw.sublist(4 + hLen);
  }
  return raw;
}

// =============================================================================
// Utility
// =============================================================================

final RegExp _hexPattern = RegExp(r'^[0-9a-fA-F]*$');

String _bytesToHex(Uint8List bytes) {
  return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
}

/// Strict hex, else [FormatException].
Uint8List _hexToBytes(String hex) {
  if (hex.length.isOdd || !_hexPattern.hasMatch(hex)) {
    throw const FormatException('not an even-length hex string');
  }
  final bytes = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < bytes.length; i++) {
    bytes[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return bytes;
}

bool _bytesEqual(Uint8List a, Uint8List b) {
  if (a.length != b.length) return false;
  var result = 0;
  for (var i = 0; i < a.length; i++) {
    result |= a[i] ^ b[i];
  }
  return result == 0;
}
