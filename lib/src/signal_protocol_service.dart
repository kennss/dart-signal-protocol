/// @file        signal_protocol_service.dart
/// @description Pure Dart implementation of the Signal Protocol 1:1 layer: X3DH, Double Ratchet, PreKey management and Identity Binding v1 admission, built on pinenacl. (Sender Key group messaging is the standalone SenderKeyManager.)
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-03-29
/// @lastUpdated 2026-12-22 (backport of SnowChat f239fb4..ca4c419: clearIdentity() — the whole Signal identity leaves
///              memory, its Ed25519 key included, so the next identity does not reuse it; a prekey message no
///              session opens carries prekeyNotDecryptedCode; no list of held one-time prekey ids in an error
///              text. With it: setIdentityKeyPair copies, signingKeySeed returns a copy, a sealing identity of a
///              cleared key throws). Earlier 2026-12-10 (0.6.0, backport SnowChat f3d2573 / 61d016d: a copy of a message already opened is a
///              DuplicateMessageException that the trial loops (active, archived, base-key) never swallow, and a
///              message whose skipped key was pushed out a MessageKeyEvictedException; each retained base key
///              remembers up to 256 digests of the prekey messages seen under it — DuplicatePreKeyMessageException
///              (alreadySeen) tells a plain copy from a message its state cannot open, reported once; the one-time
///              prekey is spent only once the first message decrypted, and base-key check -> prekey read ->
///              decrypt -> prekey spend -> base-key record is one synchronous step; a prekey message without a
///              binding is refused with no directory lookup (identityDirectoryLookup removed); the base-key
///              retention is derived from the Sealed Sender windows (default 16 days = 2 x 8, a shorter one
///              refused — F-09); malformed input is a MalformedMessageException, never an Error;
///              hasOneTimePreKey(); the opened journal (keepOpenedAs, openedFor, forgetOpened) bounded by
///              OpenedJournalLimits — 2,000 entries, 4 MiB, 8 days (F-11); attributeFailure(); sealingIdentity
///              replaces identityPrivateKey — no getter hands the private key out; review fixes: a transient
///              identity-store failure carries identityStoreTransientCode, resolveSealedMessageType's identity
///              mismatch is a typed IDENTITY_NOT_CERTIFIED, journal plaintexts are wiped when cleared, the
///              windows are kept as a frozen copy, archiveDecryptDirty survives a failed save).
///              Earlier 2026-12-09 (backport SnowChat 3d744a8 / 3f53704 — the 2026-11-30 audit: decryptMessage() takes
///              certifiedIdentityKey (required, nullable): when the transport authenticates the sender's identity key
///              (the Sealed Sender certificate) only sessions established with it are tried and a prekey message
///              whose X3DH identity differs is refused; a session made from an incoming prekey message records the
///              sender's base key and only that state may open a later prekey message with the same base key — it is
///              kept 48 h from its creation through LRU eviction, the archive cap and the archive TTL, and what it
///              cannot open throws DuplicatePreKeyMessageException (a replayed OPK-less first message never makes a
///              new session); markSignedPreKeyAccepted() / retireSignedPreKeys() delete the private key of a
///              superseded signed prekey 30 days on; archiveAllSessions(); the session store is never read as
///              plaintext — no key, no load; a store that does not decrypt is refused (no migration branch,
///              isStoreEncrypted / markStoreEncrypted removed); an injectable clock). Earlier 2026-11-23 (backport SnowChat f137f43 / Part 3 E: no Sender Key manager, SKDM tracker,
///              group encrypt/decrypt or message send log here — SenderKeyManager is standalone and the
///              caller persists it; the session store no longer writes `senderKeys` /
///              `messageSendLog` and ignores them on load. Backport SnowChat 3df0cc5 / 0aa549b — bindings mandatory, legacy TOFU
///              removed: identityStore is required; the deprecated IdentityPinStore, the
///              senderIdentityKeyEd25519 receive path, admitUnbound / IdentityKeyChangedException, the
///              one-time legacy IK seeding and remoteIdentityKeySnapshot() are gone; a peer without a
///              binding is refused at every admission point; a session without a stored remote IK
///              never matches a bound identity (no inference / labelling of pre-0.3.0 sessions);
///              archiveSessionsOf(). English-only comments; library directive). Earlier 2026-11-10 (Identity Binding v1 (SnowChat 1f90c4e): optional VerifiedIdentityStore replaces the TOFU IdentityPinStore — createSession() verifies the bundle's account-signed binding (or applies the Signal-style legacy policy) BEFORE X3DH; type-2 messages embed our binding and decryptMessage() verifies the sender's binding offline BEFORE any SPK/OPK is touched; sessions record remoteIdentityKey and sessions not matching a bound peer's IK are purged and never used. Earlier same day: backport SnowChat c062a09/dc71736/591d0b9/ddfbe6d: resolveSealedMessageType() + Sealed Sender Step 9, persistent PreKey until first inbound decrypt, type-2 archive fallback, OPK fail-loud, saveSessionStore -> Future<bool> with atomic write, signedPreKeyPublicKey()/hasAnySignedPreKey for SPK self-heal; header translated to English)
///
/// @functions
///  - SignalProtocolService: Pure Dart Signal Protocol implementation class
///  - SignalProtocolService.generateIdentityKeyPair(): Generate X25519 identity keypair
///  - SignalProtocolService.clearIdentity(): drop the identity, prekeys, sessions, binding and store key from memory
///  - SignalProtocolService.generateSignedPreKey(): Generate a signed prekey
///  - SignalProtocolService.generateOneTimePreKeys(): Generate a batch of one-time prekeys (optional Isolate offload)
///  - SignalProtocolService.hasOneTimePreKey(keyId): whether a one-time prekey is still held
///  - SignalProtocolService.baseKeyRetention: how long the base key of an incoming prekey message is kept
///  - SignalProtocolService.sealingIdentity: this device's identity for Sealed Sender (no getter hands out the private key)
///  - SignalProtocolService.openedFor(key) / forgetOpened(key): the opened journal (decryptMessage(keepOpenedAs:))
///  - SignalProtocolService.attributeFailure(senderId, certifiedIdentityKey): whether a failure is the sender's
///  - OpenedJournalLimits: bounds of the opened journal (entries, bytes, lifetime)
///  - SignalProtocolService.getPreKeyBundle(): Get the server-upload PreKey bundle
///  - SignalProtocolService.signedPreKeyPublicKey(): Public key of a locally-held signed prekey (SPK self-heal reconcile)
///  - SignalProtocolService.hasAnySignedPreKey: Whether any signed prekey private key is held locally
///  - SignalProtocolService.createSession(): Create a new session via X3DH (identity admission first — a peer without a valid binding is refused)
///  - SignalProtocolService.hasSession(): Check whether a session exists
///  - SignalProtocolService.deleteSession(): Delete a session
///  - SignalProtocolService.archiveSession(): Archive a session (temporary retention instead of delete, 1h TTL)
///  - SignalProtocolService.archiveSessionsOf(): Archive the sessions with every device of a peer
///  - SignalProtocolService.archiveAllSessions(): Archive the sessions with every peer
///  - SignalProtocolService.markSignedPreKeyAccepted(): Record that the server accepted a signed prekey (supersedes the others)
///  - SignalProtocolService.retireSignedPreKeys(): Delete the private keys of signed prekeys superseded more than 30 days ago
///  - SignalProtocolService.encryptMessage(): Double Ratchet message encryption (keeps emitting PreKey/type-2 until the peer replies)
///  - SignalProtocolService.decryptMessage(): Double Ratchet decryption — trial-decrypt + archived-session fallback; retires pending-PreKey state on inbound success
///  - SignalProtocolService.resolveSealedMessageType(): Recover Signal messageType from an unsealed DR ciphertext + Sealed Sender Step 9 identity cross-check
///  - SignalProtocolService.saveSessionStore(): Atomically save encrypted session state (including archived sessions); returns whether bytes reached disk
///  - SignalProtocolService.loadSessionStore(): Load session state (restore archived sessions + TTL check)
///  - SignalProtocolService.setLocalIdentityBinding(): install our binding for type-2 embedding
///  - SignalProtocolService.enforceBoundSessions(): purge sessions not matching a bound peer IK
///  - SignalProtocolException: Signal Protocol exception class
///  - DuplicatePreKeyMessageException: a prekey message whose base key already made a session and that session cannot open it (alreadySeen: a plain copy)
///  - MalformedMessageException: a Double Ratchet or prekey message that does not parse
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:pinenacl/ed25519.dart' as ed;
import 'package:pinenacl/x25519.dart' as nacl_api;

import 'double_ratchet.dart';
import 'hkdf.dart' show sha256;
import 'identity_admission.dart';
import 'identity_binding.dart';
import 'identity_binding_exception.dart';
import 'identity_bytes.dart' show constantTimeEquals;
import 'logger.dart';
import 'prekey_bundle.dart';
import 'sealed_sender.dart'
    show SealedSenderService, SealedTimeWindows, SealingIdentity, UnsealedMessage;
import 'verified_identity_store.dart';
import 'x25519.dart';
import 'x3dh.dart';

/// Pure-Dart implementation of the Signal Protocol, replacing Platform
/// Channel / native bridge approaches.
///
/// Uses pinenacl for all cryptographic primitives:
/// - X25519 for Diffie-Hellman key exchange
/// - Ed25519 for signing prekeys
/// - XSalsa20-Poly1305 for message encryption (via Double Ratchet)
/// - HMAC-SHA256 HKDF for key derivation
///
/// ## Defense against Double Ratchet state-corruption attacks
///
/// The low-level [DoubleRatchetSession.decrypt] mutates ratchet state
/// before the AEAD check, which on its own is vulnerable to a single
/// tampered message permanently desynchronising the chain. This service
/// wraps every decrypt attempt in [_trialDecrypt], which snapshots the
/// session state via [DoubleRatchetSession.toJson] and restores it on
/// failure (see `_trialDecrypt`). In addition, archived session copies
/// are kept in [_archivedSessions] for up to 1 hour so that in-flight
/// messages encrypted under a superseded ratchet are still decryptable
/// (see [archiveSession] / [_tryDecryptFromArchive]).
///
/// Callers that invoke [DoubleRatchetSession.decrypt] directly
/// **without** going through this service must implement equivalent
/// snapshot/restore semantics themselves. The [DoubleRatchetSession]
/// class documents this requirement.
class SignalProtocolService {
  /// Multi-session storage. Each peer can have multiple Double Ratchet
  /// sessions to handle X3DH concurrent initiation.
  /// Key: "recipientId:deviceId" → list of sessions, MRU at the end.
  /// On decrypt, every session is tried (snapshot/restore on failure) until
  /// one succeeds. On encrypt, [list.last] (most recently used) is selected.
  final Map<String, List<DoubleRatchetSession>> _sessions = {};

  /// Maximum sessions kept per peer. Older sessions are LRU-evicted.
  /// 5 covers concurrent X3DH bursts; in normal sequential use this is 1-2.
  static const int _maxSessionsPerPeer = 5;

  // ---------------------------------------------------------------------------
  // Session Archiving
  // ---------------------------------------------------------------------------

  /// Archived sessions for in-flight message decryption after session reset.
  /// Key: "recipientId:deviceId" → list of archived session entries.
  /// Signal pattern: archive instead of hard-delete, allowing in-flight
  /// messages encrypted under the old ratchet to still be decryptable.
  /// TTL: 1 hour from archive time. Purged on load and periodically.
  final Map<String, List<_ArchivedSessionEntry>> _archivedSessions = {};

  /// Flag: archived session ratchet was advanced during decrypt — needs persist.
  bool _archiveDecryptDirty = false;

  /// Whether an archived session was advanced since the last `saveSessionStore`
  /// call. Callers can check this to decide whether to persist immediately.
  bool get archiveDecryptDirty => _archiveDecryptDirty;

  /// Maximum time an archived session is kept before purge (1 hour).
  static const Duration _archiveTtl = Duration(hours: 1);

  // ---------------------------------------------------------------------------
  // Base keys of incoming prekey messages (replay protection)
  // ---------------------------------------------------------------------------

  /// How long the state made from an incoming prekey message is kept, from
  /// its creation: at least twice the largest Sealed Sender window (default
  /// 2 x 8 days = 16 days). The state is made at receipt t0 with
  /// |t0 - ts| <= W, and a replay of the same envelope (same ts) is accepted
  /// by the window until ts + W <= t0 + 2W — so a replay always meets its base
  /// key. A transport with no such window must refuse prekey messages older
  /// than half this retention itself.
  final Duration _baseKeyRetention;

  /// The base-key retention in force (see the constructor).
  Duration get baseKeyRetention => _baseKeyRetention;

  /// Per-peer cap on retained states (storage guard only). Past it the oldest
  /// keeps just its base-key hash until its retention ends — that base key's
  /// prekey messages are then dropped as duplicates.
  static const int _maxRetainedBaseKeyStates = 64;

  /// "recipientId:deviceId" → the base keys of incoming prekey messages that
  /// made a session, newest last. While its session is active or archived the
  /// entry is only the hash; once the session leaves both (LRU eviction,
  /// archive cap or archive TTL) its state moves here, so nothing within the
  /// retention can be dropped and a replay can never make a new session.
  final Map<String, List<_RetainedBaseKey>> _retainedBaseKeys = {};

  /// Time source of the archive TTL, the base-key retention and the
  /// signed-prekey timers (injected by tests).
  final DateTime Function() _clock;

  DateTime _now() => _clock();

  static String _baseKeyHash(Uint8List baseKey) => _bytesToHex(sha256(baseKey));

  /// Record the base key of a session just made from an incoming prekey
  /// message, with the message it [opened] (a later copy of it is a plain
  /// duplicate).
  void _recordBaseKey(String sessionKey, DoubleRatchetSession session,
      {required EncryptedMessage opened}) {
    final baseKey = session.remoteBaseKey;
    if (baseKey == null) return;
    final list = _retainedBaseKeys.putIfAbsent(sessionKey, () => []);
    list.add(_RetainedBaseKey(hash: _baseKeyHash(baseKey), createdAt: _now())
      ..remember(_messageDigest(opened)));
    _purgeExpiredBaseKeys();
  }

  /// What names one prekey message under its base key: the hex SHA-256 of its
  /// ratchet key, counters (big-endian uint32) and ciphertext.
  static String _messageDigest(EncryptedMessage m) {
    final counters = ByteData(8)
      ..setUint32(0, m.messageNumber)
      ..setUint32(4, m.previousChainLength);
    return _bytesToHex(sha256(Uint8List.fromList([
      ...m.ratchetPublicKey,
      ...counters.buffer.asUint8List(),
      ...m.ciphertext,
    ])));
  }

  /// A session is leaving the active list or the archive: inside its base
  /// key's retention, its state is kept here.
  void _retainLeaving(String sessionKey, Map<String, dynamic> sessionJson) {
    final hex = sessionJson['remoteBaseKey'];
    if (hex is! String) return;
    final hash = _baseKeyHash(_hexToBytes(hex));
    final entry = _retainedBaseKeys[sessionKey]
        ?.where((e) => e.hash == hash)
        .firstOrNull;
    if (entry == null || entry.expired(_baseKeyRetention, _now())) return;
    entry.sessionJson = Map<String, dynamic>.from(sessionJson);
    final kept = _retainedBaseKeys[sessionKey]!
        .where((e) => e.sessionJson != null)
        .toList();
    for (var i = 0; i < kept.length - _maxRetainedBaseKeyStates; i++) {
      kept[i].sessionJson = null;
    }
  }

  void _purgeExpiredBaseKeys() {
    final now = _now();
    final empty = <String>[];
    for (final entry in _retainedBaseKeys.entries) {
      entry.value.removeWhere((e) => e.expired(_baseKeyRetention, now));
      if (entry.value.isEmpty) empty.add(entry.key);
    }
    for (final key in empty) {
      _retainedBaseKeys.remove(key);
    }
  }

  /// The prekey message with base key [baseKey] arrived again (or for the
  /// first time after its state was made): only that state may open it.
  /// Returns the plaintext, or throws [DuplicatePreKeyMessageException] —
  /// never a new session. Null when no state was ever made from this base
  /// key within the retention (the caller goes on as usual).
  ///
  /// The exception says whether this exact message was seen under the base
  /// key before (opened, or already reported) — a plain copy, dropped
  /// silently (alreadySeen: true) — or not: a real message the state could not
  /// open (out of order past the skipped-key window, a state kept only as its
  /// hash), which the caller shows as lost (alreadySeen: false). Either way it
  /// is remembered, so it is reported once.
  ///
  /// Not "was this key used already": the Double Ratchet knows one receiving
  /// chain plus skipped keys, so a replay after the ratchet moved on looks
  /// like any other decrypt failure. And not "base keys seen" alone: the
  /// initiator keeps sending prekey messages with the same base key until it
  /// hears back, so a receiver that lost the state would drop every honest
  /// retransmission for good.
  Uint8List? _decryptWithBaseKeyState(
    String sessionKey,
    Uint8List baseKey,
    EncryptedMessage encrypted,
    Uint8List? certifiedIdentityKey,
  ) {
    final hash = _baseKeyHash(baseKey);
    final now = _now();
    final entry = _retainedBaseKeys[sessionKey]
        ?.where((e) => e.hash == hash && !e.expired(_baseKeyRetention, now))
        .firstOrNull;
    if (entry == null) return null;
    bool same(Uint8List? k) => k != null && _baseKeyHash(k) == hash;
    final digest = _messageDigest(encrypted);
    if (entry.seen.contains(digest)) {
      throw const DuplicatePreKeyMessageException(alreadySeen: true);
    }
    // From here the message is remembered whatever happens to it.
    entry.remember(digest);
    _archiveDecryptDirty = true;

    // Active: the state itself, with snapshot / restore on failure.
    final active = _sessions[sessionKey];
    if (active != null) {
      final i = active.indexWhere((s) => same(s.remoteBaseKey));
      if (i >= 0) {
        // _trialDecrypt restores a failed attempt in the list it is given:
        // give it a one-element list and put that element back, so a replay
        // that advanced a DH ratchet step before the AEAD check failed leaves
        // the live session as it was.
        final probe = [active[i]];
        final _TrialDecryptResult? result;
        try {
          result = _trialDecrypt(probe, encrypted, certifiedIdentityKey);
        } on DuplicateMessageException {
          active[i] = probe.single;
          throw const DuplicatePreKeyMessageException(alreadySeen: true);
        } on MessageKeyEvictedException {
          active[i] = probe.single;
          throw const DuplicatePreKeyMessageException(alreadySeen: false);
        }
        active[i] = probe.single;
        if (result != null) {
          _markMostRecentlyUsed(sessionKey, result.session);
          return result.plaintext;
        }
        throw const DuplicatePreKeyMessageException(alreadySeen: false);
      }
    }
    // Archived (a fresh copy is decrypted; the entry changes only on success).
    final archived = _archivedSessions[sessionKey];
    if (archived != null) {
      for (var i = archived.length - 1; i >= 0; i--) {
        final hex = archived[i].sessionJson['remoteBaseKey'];
        if (hex is! String || _baseKeyHash(_hexToBytes(hex)) != hash) continue;
        final session = DoubleRatchetSession.fromJson(archived[i].sessionJson);
        if (!_sessionIsCertified(session, certifiedIdentityKey)) {
          throw const DuplicatePreKeyMessageException(alreadySeen: false);
        }
        try {
          final plaintext = session.decrypt(encrypted);
          archived[i] = _ArchivedSessionEntry(
            sessionJson: session.toJson(),
            archivedAt: archived[i].archivedAt,
          );
          _archiveDecryptDirty = true;
          return plaintext;
        } on DuplicateMessageException {
          throw const DuplicatePreKeyMessageException(alreadySeen: true);
        } catch (_) {
          throw const DuplicatePreKeyMessageException(alreadySeen: false);
        }
      }
    }
    // Retained here after it left both.
    final json = entry.sessionJson;
    if (json != null) {
      final session = DoubleRatchetSession.fromJson(json);
      if (!_sessionIsCertified(session, certifiedIdentityKey)) {
        throw const DuplicatePreKeyMessageException(alreadySeen: false);
      }
      try {
        final plaintext = session.decrypt(encrypted);
        entry.sessionJson = session.toJson();
        _archiveDecryptDirty = true;
        return plaintext;
      } on DuplicateMessageException {
        throw const DuplicatePreKeyMessageException(alreadySeen: true);
      } catch (_) {
        throw const DuplicatePreKeyMessageException(alreadySeen: false);
      }
    }
    throw const DuplicatePreKeyMessageException(alreadySeen: false);
  }

  /// Archive all sessions for [recipientId]:[deviceId] instead of deleting.
  /// The archived sessions are kept for [_archiveTtl] to decrypt in-flight
  /// messages that were encrypted under the old ratchet state.
  ///
  /// After archiving, the active session list for this peer is cleared,
  /// ready for a fresh X3DH session to be created by the caller.
  Future<void> archiveSession(String recipientId, String deviceId) async {
    final sessionKey = '$recipientId:$deviceId';
    final activeSessions = _sessions.remove(sessionKey);
    if (activeSessions == null || activeSessions.isEmpty) {
      debugPrint('[SignalProtocolService] archiveSession: no active sessions '
          'for ${_maskSessionKey(sessionKey)} — nothing to archive');
      return;
    }

    final now = _now();
    final archived = _archivedSessions.putIfAbsent(sessionKey, () => []);
    for (final session in activeSessions) {
      archived.add(_ArchivedSessionEntry(
        sessionJson: session.toJson(),
        archivedAt: now,
      ));
    }
    // Per-peer cap: keep only the 5 most recent entries
    const maxArchivedPerPeer = 5;
    if (archived.length > maxArchivedPerPeer) {
      for (final dropped
          in archived.sublist(0, archived.length - maxArchivedPerPeer)) {
        _retainLeaving(sessionKey, dropped.sessionJson);
      }
      archived.removeRange(0, archived.length - maxArchivedPerPeer);
    }

    debugPrint('[SignalProtocolService] Archived ${activeSessions.length} '
        'sessions for ${_maskSessionKey(sessionKey)} (total archived: ${archived.length})');

    // Cleanup expired entries across all peers while we're at it
    _cleanupExpiredArchives();
  }

  /// Archive the sessions with EVERY device of [recipientId] (see
  /// [archiveSession]) — for when the peer states that its sessions are gone
  /// and the device id it now uses is not known. Returns how many devices had
  /// sessions. Peer ids of an [IdentityIdScheme] have a fixed length, so the
  /// `"<peerId>:"` prefix matches that peer only.
  Future<int> archiveSessionsOf(String recipientId) async {
    final prefix = '$recipientId:';
    final keys = [
      for (final key in _sessions.keys)
        if (key.startsWith(prefix)) key,
    ];
    for (final key in keys) {
      await archiveSession(recipientId, key.substring(prefix.length));
    }
    return keys.length;
  }

  /// Purge archived sessions older than [_archiveTtl].
  /// Called on archive, on load, and can be called periodically.
  void _cleanupExpiredArchives() {
    final now = _now();
    final expiredKeys = <String>[];
    for (final entry in _archivedSessions.entries) {
      for (final a in entry.value) {
        if (now.difference(a.archivedAt) > _archiveTtl) {
          _retainLeaving(entry.key, a.sessionJson);
        }
      }
      entry.value.removeWhere(
        (a) => now.difference(a.archivedAt) > _archiveTtl,
      );
      if (entry.value.isEmpty) {
        expiredKeys.add(entry.key);
      }
    }
    for (final key in expiredKeys) {
      _archivedSessions.remove(key);
    }
    if (expiredKeys.isNotEmpty) {
      debugPrint('[SignalProtocolService] Purged archived sessions for '
          '${expiredKeys.length} peers (TTL expired)');
    }
  }

  /// Try decrypting [encrypted] using archived sessions for [sessionKey].
  /// Uses snapshot/restore to avoid corrupting archived session state on
  /// failed attempts. Returns the plaintext on success, null if no archived
  /// session could decrypt. With a [certifiedIdentityKey], only sessions
  /// established with that identity are tried. A session that recognises the
  /// message as its own copy ([DuplicateMessageException]) or as lost
  /// ([MessageKeyEvictedException]) stops the search: no other session may
  /// open it, and the exception reaches the caller.
  Uint8List? _tryDecryptFromArchive(
    String sessionKey,
    EncryptedMessage encrypted,
    Uint8List? certifiedIdentityKey,
  ) {
    final archived = _archivedSessions[sessionKey];
    if (archived == null || archived.isEmpty) return null;

    for (var i = archived.length - 1; i >= 0; i--) {
      final entry = archived[i];
      try {
        final session = DoubleRatchetSession.fromJson(entry.sessionJson);
        if (!_sessionIsCertified(session, certifiedIdentityKey)) continue;
        final plaintext = session.decrypt(encrypted);
        // Success — update the archived entry's session state (ratchet advanced)
        archived[i] = _ArchivedSessionEntry(
          sessionJson: session.toJson(),
          archivedAt: entry.archivedAt,
        );
        debugPrint('[SignalProtocolService] Decrypted using archived session '
            'for ${_maskSessionKey(sessionKey)} (archived ${_now().difference(entry.archivedAt).inSeconds}s ago)');
        return plaintext;
      } on DuplicateMessageException {
        rethrow;
      } on MessageKeyEvictedException {
        rethrow;
      } catch (_) {
        // This archived session couldn't decrypt — try next
        continue;
      }
    }
    return null;
  }

  /// Local identity key pair (X25519).
  X25519KeyPair? _identityKeyPair;

  /// Whether an identity key pair has been loaded or generated.
  bool get hasIdentityKey => _identityKeyPair != null;

  /// X25519 identity public key (for comparison).
  Uint8List? get identityPublicKey =>
      _identityKeyPair != null ? Uint8List.fromList(_identityKeyPair!.publicKey) : null;

  /// This device's identity for Sealed Sender seal / unseal — its public key
  /// and DH with it. No getter hands out the private key (it is returned once
  /// by [generateIdentityKeyPair], for the caller's backup, and written to the
  /// encrypted session store). Null before the identity exists.
  SealingIdentity? get sealingIdentity {
    final pair = _identityKeyPair;
    return pair == null ? null : _ServiceSealingIdentity(pair);
  }

  /// Remote identity keys learned during X3DH session establishment.
  /// Key: recipientId → their X25519 identity public key (32 bytes).
  /// Used by Sealed Sender seal() to encrypt the outer envelope.
  final Map<String, Uint8List> _remoteIdentityKeys = {};

  /// Get a remote peer's X25519 identity public key (learned during session creation).
  Uint8List? getRemoteIdentityKey(String recipientId) =>
      _remoteIdentityKeys[recipientId];

  /// Identity Binding v1: our own account-signed binding, embedded in every
  /// type-2 (PreKey) message so receivers can verify us offline.
  LocalIdentityBinding? _localBinding;

  /// Install (or clear) our binding (see [IdentityBindingV1.sign]). It is
  /// only embedded while it covers the CURRENT identity + Ed25519 keys; a
  /// stale binding is never sent. Re-install after rotating either key.
  void setLocalIdentityBinding(LocalIdentityBinding? binding) {
    _localBinding = binding;
  }

  LocalIdentityBinding? get localIdentityBinding => _localBinding;

  /// A copy of the Ed25519 signing seed (for secure storage backup).
  Uint8List? get signingKeySeed {
    final seed = _identitySigningKeySeed;
    return seed == null ? null : Uint8List.fromList(seed);
  }

  /// Access Ed25519 verify key (for secure storage backup).
  Uint8List? get verifyKey => _identityVerifyKey;

  /// Access registration ID (for secure storage backup).
  int? get registrationId => _registrationId;

  /// Restore identity key pair from external storage (secure storage). Both
  /// keys are copied.
  void setIdentityKeyPair(Uint8List publicKey, Uint8List privateKey) {
    _identityKeyPair = X25519KeyPair(
      publicKey: Uint8List.fromList(publicKey),
      privateKey: Uint8List.fromList(privateKey),
    );
  }

  /// Restore registration ID from external storage.
  void setRegistrationId(int id) {
    _registrationId = id;
  }

  /// Clear all sessions (but keep PreKeys for incoming prekey messages).
  /// Called when identity keys change and all sessions become invalid.
  void clearAllSessions() {
    _sessions.clear();
    _archivedSessions.clear();
    _retainedBaseKeys.clear();
    _clearOpenedJournal();
    // Do NOT clear _signedPreKeys and _oneTimePreKeys — they are needed
    // by _deriveReceivedSession() to process incoming prekey messages.
    debugPrint('[SignalProtocolService] All sessions cleared (prekeys kept)');
  }

  /// Drop this device's Signal identity from memory: the X25519 pair and the
  /// Ed25519 signing key (private parts zeroed), the registration id, every
  /// signed and one-time prekey with its acceptance record, every session and
  /// the peer keys learned from them, our binding, and the store key.
  ///
  /// Call it when an account is deleted or switched on this install, or when
  /// the server refuses the identity key. Without it the next
  /// [generateIdentityKeyPair] makes a new X25519 key but keeps the Ed25519
  /// key held here, and the directory could link the two identities.
  ///
  /// Memory only: delete the session-store file and any copy of the keys in
  /// secure storage yourself, and let no other call of this service be in
  /// flight. Then make a new identity, set a new store key and install a new
  /// binding. A [sealingIdentity] taken before throws [StateError] from now
  /// on. The [identityStore] (what is known about peers) is not touched.
  void clearIdentity() {
    clearAllSessions();
    _remoteIdentityKeys.clear();
    _signedPreKeys.clear();
    _spkAcceptedAtMs.clear();
    _spkSupersededAtMs.clear();
    _oneTimePreKeys.clear();
    final pair = _identityKeyPair;
    pair?.privateKey.fillRange(0, pair.privateKey.length, 0);
    _identityKeyPair = null;
    final seed = _identitySigningKeySeed;
    seed?.fillRange(0, seed.length, 0);
    _identitySigningKeySeed = null;
    _identityVerifyKey = null;
    _registrationId = null;
    _localBinding = null;
    // Not zeroed: setStoreEncryptionKey keeps the caller's own buffer.
    _storeEncryptionKey = null;
    _archiveDecryptDirty = false;
    debugPrint('[SignalProtocolService] Identity cleared');
  }

  // ---------------------------------------------------------------------------
  // Multi-session helpers
  // ---------------------------------------------------------------------------

  /// Append a new session to the peer's list, evicting oldest if over limit.
  /// Used by both [createSession] (outgoing X3DH) and [_adoptReceivedSession]
  /// (incoming prekey message).
  void _appendSession(String sessionKey, DoubleRatchetSession session) {
    final list = _sessions.putIfAbsent(sessionKey, () => []);
    list.add(session);
    while (list.length > _maxSessionsPerPeer) {
      // LRU eviction (oldest at front); a state made from an incoming prekey
      // message stays retained for its base key's window.
      _retainLeaving(sessionKey, list.removeAt(0).toJson());
    }
  }

  /// Move [session] to the back of [sessionKey]'s list (most recently used).
  /// Called after a successful encrypt/decrypt so the next encrypt picks it.
  void _markMostRecentlyUsed(String sessionKey, DoubleRatchetSession session) {
    final list = _sessions[sessionKey];
    if (list == null) return;
    if (!list.remove(session)) return;
    list.add(session);
  }

  /// Constant-time byte comparison (identity keys), so a timing side-channel
  /// cannot leak which prefix of a forged key matches the expected one.
  static bool _constantTimeBytesEqual(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  /// Mask sessionKey ("recipientId:deviceId") for log + exception messages
  /// so PII (full identifiers) does not leak into stack traces, crash
  /// reports, or device logs.
  ///
  /// Format: first 8 chars + "..." + last 4 chars.
  static String _maskSessionKey(String sessionKey) {
    if (sessionKey.length <= 12) return sessionKey;
    return '${sessionKey.substring(0, 8)}...${sessionKey.substring(sessionKey.length - 4)}';
  }

  // ---------------------------------------------------------------------------
  // Identity Binding v1 — admission + bound-session enforcement
  // ---------------------------------------------------------------------------

  /// Send-side admission for the bundle of [peerId]:[deviceId].
  ///
  /// Bundle keys read here (all optional): `identityBinding`
  /// ([IdentityBinding]), `identityBindingUnparseable` (bool — the server sent
  /// a binding object that failed [IdentityBinding.tryParseWire]) and
  /// `accountPublicKey` (Uint8List).
  Future<AdmittedIdentity> _admitForSend({
    required String peerId,
    required String deviceId,
    required Uint8List identityKey,
    required Uint8List ed25519,
    required Map<String, dynamic> bundle,
  }) async {
    final store = _identityStore;
    final admission = IdentityAdmission(store);
    try {
      if (bundle['identityBindingUnparseable'] == true) {
        throw admission.reject(peerId, IdentityBindingFailure.badFormat);
      }
      final rawBinding = bundle['identityBinding'];
      if (rawBinding != null && rawBinding is! IdentityBinding) {
        // Fail loud: a raw wire map here means the caller forgot to parse it
        // with IdentityBinding.tryParseWire — never treat it as "absent".
        throw ArgumentError(
            "preKeyBundle['identityBinding'] must be an IdentityBinding "
            '(parse the wire form with IdentityBinding.tryParseWire)');
      }
      final binding = rawBinding as IdentityBinding?;
      final account = bundle['accountPublicKey'] as Uint8List?;
      if (binding != null) {
        final acct = account ?? (await store.getFresh(peerId))?.accountPublicKey;
        if (acct == null) {
          throw admission.reject(peerId, IdentityBindingFailure.badFormat);
        }
        return await admission.admitBound(
          peerId: peerId,
          deviceId: deviceId,
          identityKey: identityKey,
          ed25519: ed25519,
          accountPublicKey: acct,
          epoch: binding.epoch,
          signature: binding.signature,
        );
      }
      throw await admission.refuseUnbound(peerId);
    } on SignalProtocolException {
      rethrow;
    } on ArgumentError {
      rethrow;
    } catch (e) {
      throw SignalProtocolException(
        'Identity store failure for ${_maskSessionKey('$peerId:$deviceId')} '
        '(transient): ${e.runtimeType}',
        code: identityStoreTransientCode,
      );
    }
  }

  /// Receive-side admission for a PreKey message: the embedded binding,
  /// verified offline. A prekey message without one is refused at once
  /// (downgrade when the sender is latched, else bindingRequired) — asking an
  /// identity directory about the sender would tell its server whether this
  /// device knows that account. Never leaves the process.
  Future<AdmittedIdentity> _admitForReceive({
    required String peerId,
    required String sessionDeviceId,
    required String? envelopeDeviceId,
    required _PreKeyMessageData parsed,
  }) async {
    final store = _identityStore;
    final admission = IdentityAdmission(store);
    final headerIk = parsed.identityKey;
    try {
      if (parsed.bindingUnparseable) {
        throw admission.reject(peerId, IdentityBindingFailure.badFormat);
      }
      final emb = parsed.binding;
      if (emb != null) {
        // The binding must name the device the envelope / sealed certificate
        // names. Without a transport deviceId there is nothing to compare;
        // the signature and the epoch latch still apply.
        if (envelopeDeviceId != null &&
            envelopeDeviceId.isNotEmpty &&
            emb.deviceId != envelopeDeviceId) {
          throw admission.reject(peerId, IdentityBindingFailure.deviceMismatch);
        }
        // The signature is checked over the X3DH HEADER IK: a header carrying
        // any IK other than the one the account signed fails here.
        return await admission.admitBound(
          peerId: peerId,
          deviceId: emb.deviceId,
          identityKey: headerIk,
          ed25519: emb.ed25519,
          accountPublicKey: emb.accountPublicKey,
          epoch: emb.epoch,
          signature: emb.signature,
        );
      }
      // No embedded binding: refused — no directory lookup.
      throw await admission.refuseUnbound(peerId);
    } on SignalProtocolException {
      rethrow;
    } catch (e) {
      throw SignalProtocolException(
        'Identity store failure for '
        '${_maskSessionKey('$peerId:$sessionDeviceId')} (transient): '
        '${e.runtimeType}',
        code: identityStoreTransientCode,
      );
    }
  }

  /// If [peerId] is bound (Identity Binding v1), purge every session —
  /// active and archived — whose remote IK differs from the bound IK, so it
  /// can never be used to encrypt or decrypt. Returns the purge count.
  /// Store read failures are non-fatal here (nothing is purged).
  ///
  /// Called automatically by [hasSession], [encryptMessage] and
  /// [decryptMessage]; integrators may also call it after an out-of-band
  /// admission (e.g. [IdentityAdmission.admitDirectory]).
  Future<int> enforceBoundSessions(String peerId) async {
    final store = _identityStore;
    try {
      final rec = await store.get(peerId);
      if (rec == null || !rec.bound || rec.identityKey == null) return 0;
      if (!_hasSessionsNotMatching(peerId, rec.identityKey!)) return 0;
      // Destructive path: confirm against storage, not a cache — another
      // process / isolate may have accepted a newer bound identity.
      final fresh = await store.getFresh(peerId);
      if (fresh == null || !fresh.bound || fresh.identityKey == null) return 0;
      return _purgeSessionsNotMatching(peerId, fresh.identityKey!);
    } catch (e) {
      debugPrint('[SignalProtocolService] enforceBoundSessions skipped: '
          '${e.runtimeType}');
      return 0;
    }
  }

  /// Whether a session's stored remote IK is the bound IK. A session with no
  /// stored remote IK does not match: every session made or restored since
  /// 0.3.0 stores it (createSession / _deriveReceivedSession, toJson /
  /// fromJson);
  /// only sessions from before identity bindings lack it, and they are
  /// purged, never labelled by inference.
  static bool _sessionMatchesBound(Uint8List? sessionIk, Uint8List boundIk) =>
      sessionIk != null && _constantTimeBytesEqual(sessionIk, boundIk);

  static Uint8List? _archivedIk(_ArchivedSessionEntry a) {
    final hex = a.sessionJson['remoteIdentityKey'];
    return hex is String ? _hexToBytes(hex) : null;
  }

  bool _hasSessionsNotMatching(String peerId, Uint8List boundIk) {
    final prefix = '$peerId:';
    for (final e in _sessions.entries) {
      if (!e.key.startsWith(prefix)) continue;
      for (final sess in e.value) {
        if (!_sessionMatchesBound(sess.remoteIdentityKey, boundIk)) return true;
      }
    }
    for (final e in _archivedSessions.entries) {
      if (!e.key.startsWith(prefix)) continue;
      for (final a in e.value) {
        if (!_sessionMatchesBound(_archivedIk(a), boundIk)) return true;
      }
    }
    return false;
  }

  /// Purge for a bound peer: every session (active or archived) whose stored
  /// remote IK is not the bound IK is removed.
  int _purgeSessionsNotMatching(String peerId, Uint8List boundIk) {
    final prefix = '$peerId:';
    var removed = 0;
    for (final key in _sessions.keys.toList()) {
      if (!key.startsWith(prefix)) continue;
      final list = _sessions[key]!;
      final before = list.length;
      list.removeWhere(
          (sess) => !_sessionMatchesBound(sess.remoteIdentityKey, boundIk));
      removed += before - list.length;
      if (list.isEmpty) _sessions.remove(key);
    }
    for (final key in _archivedSessions.keys.toList()) {
      if (!key.startsWith(prefix)) continue;
      final list = _archivedSessions[key]!;
      final before = list.length;
      list.removeWhere((a) => !_sessionMatchesBound(_archivedIk(a), boundIk));
      removed += before - list.length;
      if (list.isEmpty) _archivedSessions.remove(key);
    }
    if (removed > 0) {
      // Removals must reach disk: reuse the "needs persist" flag.
      _archiveDecryptDirty = true;
      _remoteIdentityKeys[peerId] = Uint8List.fromList(boundIk);
      debugPrint('[SignalProtocolService] Purged $removed session(s) not '
          'matching the bound identity of ${_maskSessionKey(prefix)}');
    }
    return removed;
  }

  /// Try every session in [sessions] (newest first) to decrypt [encrypted].
  ///
  /// Uses snapshot/restore via [DoubleRatchetSession.toJson]/[fromJson] to
  /// roll back state mutations from failed attempts — this is the primary
  /// defense against a single tampered message corrupting ratchet state
  /// (see class-level docstring).
  ///
  /// Returns [_TrialDecryptResult] on success or null if no session worked.
  /// With a [certifiedIdentityKey], a session established with another
  /// identity is never tried — its ratchet does not move for a message it
  /// must not open.
  ///
  /// A session that recognises the message as a copy of one it opened
  /// ([DuplicateMessageException]) or as one whose key it dropped
  /// ([MessageKeyEvictedException]) stops the loop: the message is that
  /// session's, no other may open it, and it is no decrypt failure. Its state
  /// is restored (the check runs before anything moves) and the exception is
  /// rethrown.
  _TrialDecryptResult? _trialDecrypt(
    List<DoubleRatchetSession> sessions,
    EncryptedMessage encrypted,
    Uint8List? certifiedIdentityKey,
  ) {
    for (var i = sessions.length - 1; i >= 0; i--) {
      final session = sessions[i];
      if (!_sessionIsCertified(session, certifiedIdentityKey)) continue;
      final snapshot = session.toJson();
      try {
        final plaintext = session.decrypt(encrypted);
        return _TrialDecryptResult(session, plaintext);
      } on DuplicateMessageException {
        sessions[i] = DoubleRatchetSession.fromJson(snapshot);
        rethrow;
      } on MessageKeyEvictedException {
        sessions[i] = DoubleRatchetSession.fromJson(snapshot);
        rethrow;
      } catch (_) {
        // Restore the mutated state in-place. The freshly deserialized
        // instance replaces the corrupted one at the same index.
        sessions[i] = DoubleRatchetSession.fromJson(snapshot);
        continue;
      }
    }
    return null;
  }

  /// Whether [session] may open a message whose sender identity the transport
  /// authenticated as [certifiedIdentityKey]: its remote X25519 identity key
  /// equals it (constant time). A session without a stored remote identity
  /// key never qualifies. Null — the transport authenticates no identity key
  /// — leaves every session eligible.
  static bool _sessionIsCertified(
    DoubleRatchetSession session,
    Uint8List? certifiedIdentityKey,
  ) {
    if (certifiedIdentityKey == null) return true;
    final ik = session.remoteIdentityKey;
    return ik != null &&
        ik.length == certifiedIdentityKey.length &&
        _constantTimeBytesEqual(ik, certifiedIdentityKey);
  }

  /// Generate Ed25519 signing key ONLY if missing. Does NOT touch _identityKeyPair.
  void generateSigningKeyIfMissing() {
    if (_identitySigningKeySeed != null) return;
    final signingKey = ed.SigningKey.generate();
    _identitySigningKeySeed = Uint8List.fromList(signingKey.seed);
    _identityVerifyKey = Uint8List.fromList(signingKey.verifyKey.toList());
    _registrationId ??= _rng.nextInt(0xFFFF);
  }

  /// Ed25519 identity key seed (for signing prekeys).
  Uint8List? _identitySigningKeySeed;

  /// Ed25519 identity public key (for prekey bundle).
  Uint8List? _identityVerifyKey;

  /// Generated signed prekeys (private keys kept for session establishment).
  final Map<int, SignedPreKey> _signedPreKeys = {};

  /// When the server accepted each signed prekey, and when a later one was
  /// accepted. The private key of a superseded signed prekey is deleted
  /// [_spkRetireAfter] after that. Without it every old private key stays,
  /// and a recorded first message without a one-time prekey plus a later
  /// device extraction would open.
  final Map<int, int> _spkAcceptedAtMs = {};
  final Map<int, int> _spkSupersededAtMs = {};
  static const Duration _spkRetireAfter = Duration(days: 30);

  /// The server accepted signed prekey [keyId] at [at] (call it once the
  /// upload succeeded, then save the store): every other signed prekey not
  /// yet superseded is superseded now, and [keyId] itself is current.
  void markSignedPreKeyAccepted(int keyId, DateTime at) {
    final ms = at.millisecondsSinceEpoch;
    _spkAcceptedAtMs[keyId] = ms;
    _spkSupersededAtMs.remove(keyId);
    for (final id in _signedPreKeys.keys) {
      if (id != keyId) _spkSupersededAtMs.putIfAbsent(id, () => ms);
    }
  }

  /// When the newest accepted signed prekey was accepted (null: none
  /// recorded). Callers rotate the signed prekey when this is older than
  /// their rotation period (SnowChat: 7 days).
  DateTime? get lastSignedPreKeyAcceptedAt {
    if (_spkAcceptedAtMs.isEmpty) return null;
    return DateTime.fromMillisecondsSinceEpoch(
        _spkAcceptedAtMs.values.reduce(max));
  }

  /// Delete the private keys of signed prekeys superseded more than
  /// [_spkRetireAfter] before [now]. Returns how many went; the caller saves
  /// the store.
  int retireSignedPreKeys(DateTime now) {
    final cutoff = now.subtract(_spkRetireAfter).millisecondsSinceEpoch;
    final retired = [
      for (final e in _spkSupersededAtMs.entries)
        if (e.value < cutoff) e.key,
    ];
    for (final id in retired) {
      _signedPreKeys.remove(id);
      _spkSupersededAtMs.remove(id);
      _spkAcceptedAtMs.remove(id);
    }
    return retired.length;
  }

  /// Archive the sessions with every peer (see [archiveSession]) — for when
  /// this device learns that its peers may hold sessions it no longer matches.
  /// Returns how many peer devices had sessions.
  Future<int> archiveAllSessions() async {
    final keys = _sessions.keys.toList();
    for (final key in keys) {
      final i = key.lastIndexOf(':');
      if (i <= 0) continue;
      await archiveSession(key.substring(0, i), key.substring(i + 1));
    }
    return keys.length;
  }

  /// Generated one-time prekeys (private keys kept for session establishment).
  final Map<int, OneTimePreKey> _oneTimePreKeys = {};

  /// Public key of the locally-held signed prekey [keyId], or `null` if we do
  /// not hold its private key.
  ///
  /// Used for signed-prekey self-heal: on startup the caller compares the
  /// signed prekey its server currently ADVERTISES (id + public key) against
  /// the local store. If the local store lacks that exact public key, the
  /// device is advertising a prekey it can no longer decrypt with, and every
  /// receive-first X3DH from a new contact would fail with "Signed prekey N
  /// not found". The caller should then generate + persist + re-advertise a
  /// fresh signed prekey. Compare by public key, not id, so a same-id /
  /// different-key collision is also caught.
  Uint8List? signedPreKeyPublicKey(int keyId) =>
      _signedPreKeys[keyId]?.publicKey;

  /// Whether any signed prekey private key is held locally. Fallback signal
  /// for signed-prekey self-heal when the server cannot report which signed
  /// prekey it advertises.
  bool get hasAnySignedPreKey => _signedPreKeys.isNotEmpty;

  /// Registration ID for this device.
  int? _registrationId;

  /// Random generator for registration IDs.
  static final _rng = Random.secure();

  /// Identity Binding v1 store. Required: every new session (send and
  /// receive) goes through [IdentityAdmission] BEFORE X3DH, a peer without a
  /// valid binding is refused, and sessions that do not match a bound peer's
  /// identity key are purged. There is no configuration without it.
  final VerifiedIdentityStore _identityStore;

  /// [identityStore] must be a persistent [VerifiedIdentityStore] in
  /// production (records AND latches); [InMemoryVerifiedIdentityStore] is
  /// for tests and tools only. [clock] is the time source of the archive TTL,
  /// the base-key retention and the signed-prekey timers (default
  /// [DateTime.now]; tests move it).
  ///
  /// [sealedWindows] must be the same windows the caller gives its
  /// [SealedSenderService]. [baseKeyRetention] defaults to twice their
  /// [SealedTimeWindows.maxWindow] (16 days with the defaults); a shorter one
  /// is refused with [ArgumentError] (F-09). The retention follows the windows
  /// given HERE: give the same windows to the [SealedSenderService], or a
  /// wider window there reopens the gap.
  /// [openedJournal] bounds the opened journal (see [openedFor]); its lifetime
  /// defaults to [SealedTimeWindows.maxWindow].
  SignalProtocolService({
    required VerifiedIdentityStore identityStore,
    DateTime Function()? clock,
    SealedTimeWindows sealedWindows = const SealedTimeWindows(),
    Duration? baseKeyRetention,
    OpenedJournalLimits openedJournal = const OpenedJournalLimits(),
  })  : _identityStore = identityStore,
        _clock = clock ?? DateTime.now,
        _sealedWindows = sealedWindows.frozen(),
        _baseKeyRetention = baseKeyRetention ?? sealedWindows.maxWindow * 2,
        _journalLimits = openedJournal,
        _journalLifetime = openedJournal.lifetime ?? sealedWindows.maxWindow {
    openedJournal.validate();
    if (_baseKeyRetention < sealedWindows.maxWindow * 2) {
      throw ArgumentError.value(
          baseKeyRetention,
          'baseKeyRetention',
          'must be at least twice the largest Sealed Sender window '
              '(${sealedWindows.maxWindow * 2})');
    }
  }

  /// The Sealed Sender windows this service's retention is derived from.
  final SealedTimeWindows _sealedWindows;

  /// The Sealed Sender windows given to the constructor.
  SealedTimeWindows get sealedWindows => _sealedWindows;

  /// The Identity Binding v1 store.
  VerifiedIdentityStore get identityStore => _identityStore;

  // ---------------------------------------------------------------------------
  // Key Management
  // ---------------------------------------------------------------------------

  /// Generate a new X25519 identity key pair.
  /// Also generates an Ed25519 signing key for prekey signatures.
  ///
  /// Returns { 'publicKey': Uint8List, 'privateKey': Uint8List }.
  Future<Map<String, dynamic>> generateIdentityKeyPair() async {
    _identityKeyPair = X25519KeyPair.generate();
    _registrationId ??= _rng.nextInt(0xFFFF);

    // Also generate an Ed25519 key pair for signing prekeys.
    // In production, this would be the user's identity Ed25519 key from a
    // key derivation layer — but for the Signal layer we generate a fresh
    // one. The caller can override with setSigningKey().
    if (_identitySigningKeySeed == null) {
      final signingKey = ed.SigningKey.generate();
      _identitySigningKeySeed = Uint8List.fromList(signingKey.seed);
      _identityVerifyKey =
          Uint8List.fromList(signingKey.verifyKey.toList());
    }

    return {
      'publicKey': Uint8List.fromList(_identityKeyPair!.publicKey),
      'privateKey': Uint8List.fromList(_identityKeyPair!.privateKey),
    };
  }

  /// Set the Ed25519 signing key seed from the caller's identity layer.
  /// Call this after identity creation to link the Signal keys to the user
  /// identity.
  void setSigningKey(Uint8List ed25519Seed, Uint8List ed25519PublicKey) {
    _identitySigningKeySeed = Uint8List.fromList(ed25519Seed);
    _identityVerifyKey = Uint8List.fromList(ed25519PublicKey);
  }

  /// Generate a signed pre-key with the given [keyId].
  /// Returns { 'keyId': int, 'publicKey': Uint8List, 'signature': Uint8List }.
  Future<Map<String, dynamic>> generateSignedPreKey(int keyId) async {
    _ensureIdentity();

    final spk = PreKeyGenerator.generateSignedPreKey(
      keyId,
      _identitySigningKeySeed!,
    );
    _signedPreKeys[keyId] = spk;

    return {
      'keyId': keyId,
      'publicKey': Uint8List.fromList(spk.publicKey),
      'signature': Uint8List.fromList(spk.signature),
    };
  }

  /// Generate a batch of one-time pre-keys starting from [startId].
  ///
  /// Perf: ~7.9s for 100 keys on a mid-range phone. Offloaded to a
  /// background isolate via [Isolate.run] so the calling isolate stays
  /// responsive. Callers that need a different offload mechanism (e.g.
  /// Flutter's `compute()`) can call
  /// [generateOneTimePreKeysIsolateWorker] directly.
  Future<List<Map<String, dynamic>>> generateOneTimePreKeys(
    int startId,
    int count,
  ) async {
    final opks = await Isolate.run(
      () => generateOneTimePreKeysIsolateWorker((startId, count)),
    );

    final result = <Map<String, dynamic>>[];
    for (final opk in opks) {
      _oneTimePreKeys[opk.keyId] = opk;
      result.add({
        'keyId': opk.keyId,
        'publicKey': Uint8List.fromList(opk.publicKey),
      });
    }
    return result;
  }

  /// Whether the one-time prekey [keyId] is still held. It goes only when the
  /// first message that used it decrypts — a junk prekey message naming it
  /// does not burn it.
  bool hasOneTimePreKey(int keyId) => _oneTimePreKeys.containsKey(keyId);

  // ---------------------------------------------------------------------------
  // Opened journal
  // ---------------------------------------------------------------------------

  /// Plaintexts of messages opened but whose result the caller has not stored
  /// yet, keyed by the hex of the caller's key (with Sealed Sender,
  /// [UnsealedMessage.recordKey]), oldest first. Written in the same
  /// synchronous step as the ratchet state that produced the plaintext and
  /// saved with it, so a copy that arrives after a crash between "decrypted"
  /// and "stored" still finds its plaintext ([openedFor]) instead of reading as
  /// a plain duplicate. Bounded by [OpenedJournalLimits].
  final Map<String, _OpenedEntry> _openedJournal = {};
  int _openedJournalBytes = 0;
  final OpenedJournalLimits _journalLimits;
  final Duration _journalLifetime;

  /// How long an entry of the opened journal is kept.
  Duration get openedJournalLifetime => _journalLifetime;

  void _keepOpened(Uint8List key, Uint8List plaintext) {
    final nowMs = _now().millisecondsSinceEpoch;
    _purgeOpenedJournal(nowMs);
    final hex = _bytesToHex(key);
    _dropOpened(hex);
    // Larger than the whole cap: not kept (a copy then reads as a plain
    // duplicate).
    if (plaintext.length > _journalLimits.maxBytes) return;
    _openedJournal[hex] =
        _OpenedEntry(Uint8List.fromList(plaintext), nowMs);
    _openedJournalBytes += plaintext.length;
    _enforceJournalCaps();
  }

  bool _dropOpened(String hex) {
    final gone = _openedJournal.remove(hex);
    if (gone == null) return false;
    _openedJournalBytes -= gone.plaintext.length;
    gone.plaintext.fillRange(0, gone.plaintext.length, 0);
    return true;
  }

  void _clearOpenedJournal() {
    for (final e in _openedJournal.values) {
      e.plaintext.fillRange(0, e.plaintext.length, 0);
    }
    _openedJournal.clear();
    _openedJournalBytes = 0;
  }

  void _enforceJournalCaps() {
    while (_openedJournal.length > _journalLimits.maxEntries ||
        _openedJournalBytes > _journalLimits.maxBytes) {
      _dropOpened(_openedJournal.keys.first);
    }
  }

  void _purgeOpenedJournal(int nowMs) {
    final lifetimeMs = _journalLifetime.inMilliseconds;
    final expired = [
      for (final e in _openedJournal.entries)
        if (nowMs - e.value.keptAtMs >= lifetimeMs) e.key,
    ];
    expired.forEach(_dropOpened);
  }

  /// The plaintext kept for [key] by `decryptMessage(keepOpenedAs: key)`, or
  /// null (never kept, forgotten, expired or pushed out). A copy.
  ///
  /// For a copy of a message ([DuplicateMessageException] or
  /// `DuplicatePreKeyMessageException(alreadySeen: true)`): a plaintext here
  /// means the first delivery was opened but its result never stored — use
  /// it, idempotently (the effect may have been applied once already); null
  /// means the result was stored — drop the copy.
  Uint8List? openedFor(Uint8List key) {
    _purgeOpenedJournal(_now().millisecondsSinceEpoch);
    final entry = _openedJournal[_bytesToHex(key)];
    return entry == null ? null : Uint8List.fromList(entry.plaintext);
  }

  /// The caller stored the result of [key]'s message: drop its kept plaintext.
  /// Call it on EVERY terminal branch (stored, refused after decrypt, payload
  /// unparseable), before recording the envelope consumed and acknowledging.
  /// Returns whether there was one; then the change must reach disk
  /// ([archiveDecryptDirty] is set — save the store).
  bool forgetOpened(Uint8List key) {
    final removed = _dropOpened(_bytesToHex(key));
    if (removed) _archiveDecryptDirty = true;
    return removed;
  }

  /// Build a PreKey bundle suitable for uploading to the server.
  Future<Map<String, dynamic>> getPreKeyBundle() async {
    _ensureIdentity();

    // Use the latest signed prekey
    final latestSpk = _signedPreKeys.values.isNotEmpty
        ? _signedPreKeys.values.last
        : null;

    if (latestSpk == null) {
      throw const SignalProtocolException(
        'No signed prekey available. Call generateSignedPreKey() first.',
      );
    }

    return {
      'identityKey': Uint8List.fromList(_identityKeyPair!.publicKey),
      'identityKeyEd25519': _identityVerifyKey != null
          ? Uint8List.fromList(_identityVerifyKey!)
          : null,
      'signedPreKey': {
        'keyId': latestSpk.keyId,
        'publicKey': Uint8List.fromList(latestSpk.publicKey),
        'signature': Uint8List.fromList(latestSpk.signature),
      },
      'registrationId': _registrationId,
    };
  }

  // ---------------------------------------------------------------------------
  // Session Management (X3DH)
  // ---------------------------------------------------------------------------

  /// Create a new session with [recipientId]:[deviceId] using the
  /// provided [preKeyBundle] fetched from the server.
  ///
  /// Performs X3DH as the initiator (Alice). Fails closed if the remote
  /// Ed25519 identity key is missing (prevents MITM via bundle omission) and
  /// verifies the signed prekey signature (strict Ed25519). Then, BEFORE
  /// X3DH, identity admission. Bundle keys `identityBinding`
  /// ([IdentityBinding], parsed with [IdentityBinding.tryParseWire]),
  /// `identityBindingUnparseable` (bool) and `accountPublicKey` (Uint8List).
  /// A valid binding is verified and recorded (choose the device with
  /// [IdentityAdmission.selectDevice] when the server lists several); a
  /// bundle without a binding is refused (bindings are mandatory). Throws
  /// [IdentityBindingInvalidException] (terminal: `bindingRequired`,
  /// `downgrade`, `signatureInvalid`, …). Store I/O failures surface as a
  /// transient [SignalProtocolException].
  ///
  /// Admitting from a non-consuming identity directory first
  /// ([IdentityAdmission.admitDirectory]) avoids consuming a one-time prekey
  /// for a peer that will be refused.
  Future<void> createSession({
    required String recipientId,
    required String deviceId,
    required Map<String, dynamic> preKeyBundle,
  }) async {
    assert(recipientId.isNotEmpty, 'recipientId must not be empty');
    assert(deviceId.isNotEmpty, 'deviceId must not be empty');
    _ensureIdentity();

    final sessionKey = '$recipientId:$deviceId';

    // Extract keys from prekey bundle
    final remoteIdentityKey = preKeyBundle['identityKey'] as Uint8List;
    final signedPreKeyData =
        preKeyBundle['signedPreKey'] as Map<String, dynamic>;
    final remoteSignedPreKey = signedPreKeyData['publicKey'] as Uint8List;
    final signedPreKeySignature = signedPreKeyData['signature'] as Uint8List;

    // Fail-closed: the server can omit the Ed25519 key to bypass signature
    // verification. Refuse the session and let retry pressure repair the
    // bundle upstream.
    final remoteIdentityKeyEd25519 =
        preKeyBundle['identityKeyEd25519'] as Uint8List?;
    if (remoteIdentityKeyEd25519 == null) {
      throw SignalProtocolException(
        'PreKey bundle missing Ed25519 identity key — refusing session '
        'establishment for ${_maskSessionKey(sessionKey)} (fail-closed)',
      );
    }
    final bundle = PreKeyBundle(
      identityKey: remoteIdentityKey,
      signedPreKey: remoteSignedPreKey,
      signedPreKeySignature: signedPreKeySignature,
      signedPreKeyId: signedPreKeyData['keyId'] as int,
      registrationId: preKeyBundle['registrationId'] as int? ?? 0,
    );
    // Ed25519 key present — MUST verify SPK signature (fail-closed on bad sig)
    if (!bundle.verifySignature(remoteIdentityKeyEd25519)) {
      throw SignalProtocolException(
        'Signed prekey signature verification failed for '
        '${_maskSessionKey(sessionKey)}',
      );
    }

    // Identity Binding v1 admission BEFORE X3DH: a valid account-signed
    // binding is verified and recorded; a missing one is refused. The typed
    // failure propagates untouched.
    final admitted = await _admitForSend(
      peerId: recipientId,
      deviceId: deviceId,
      identityKey: remoteIdentityKey,
      ed25519: remoteIdentityKeyEd25519,
      bundle: preKeyBundle,
    );
    _purgeSessionsNotMatching(recipientId, admitted.identityKey);

    // Extract optional one-time prekey
    Uint8List? remoteOneTimePreKey;
    final opkData = preKeyBundle['oneTimePreKey'] as Map<String, dynamic>?;
    if (opkData != null) {
      remoteOneTimePreKey = opkData['publicKey'] as Uint8List;
    }

    // Perform X3DH
    final x3dhResult = X3DH.initiateSession(
      identityKeyPrivate: _identityKeyPair!.privateKey,
      remoteIdentityKey: remoteIdentityKey,
      remoteSignedPreKey: remoteSignedPreKey,
      remoteOneTimePreKey: remoteOneTimePreKey,
    );

    // Initialize Double Ratchet as sender
    final session = DoubleRatchetSession.initSender(
      x3dhResult.sharedSecret,
      remoteSignedPreKey,
    );

    // Store prekey message metadata for the first encrypted message.
    session.ephemeralPublicKey = x3dhResult.ephemeralPublicKey;
    session.isPreKeySession = true;
    session.preKeySignedPreKeyId = signedPreKeyData['keyId'] as int;
    session.preKeyOneTimePreKeyId = opkData?['keyId'] as int?;
    session.remoteIdentityKey = Uint8List.fromList(remoteIdentityKey);

    // Append to multi-session list (LRU eviction inside).
    _appendSession(sessionKey, session);

    // Cache remote identity key for Sealed Sender seal().
    _remoteIdentityKeys[recipientId] = Uint8List.fromList(remoteIdentityKey);

    debugPrint(
      '[SignalProtocolService] Session created with '
      '${_maskSessionKey(sessionKey)} via X3DH '
      '(total ${_sessions[sessionKey]!.length} for peer)',
    );
  }

  /// Derive the session an incoming pre-key message asks for, as receiver —
  /// with no side effect: the session is not kept and the one-time prekey is
  /// only read. [_adoptReceivedSession] keeps both once the first message
  /// decrypted (libsignal's order), so a junk prekey message burns nothing.
  ///
  /// Identity admission has already run in [decryptMessage] BEFORE this
  /// method touches any SPK/OPK material.
  _ReceivedSession _deriveReceivedSession({
    required Uint8List remoteIdentityKey,
    required Uint8List remoteEphemeralKey,
    required int signedPreKeyId,
    int? oneTimePreKeyId,
  }) {
    _ensureIdentity();

    final spk = _signedPreKeys[signedPreKeyId];
    if (spk == null) {
      throw SignalProtocolException(
        'Signed prekey $signedPreKeyId not found',
      );
    }

    Uint8List? opkPrivate;
    if (oneTimePreKeyId != null) {
      final opk = _oneTimePreKeys[oneTimePreKeyId];
      if (opk != null) {
        opkPrivate = opk.privateKey;
      } else {
        // Fail loud: the sender's bundle named a one-time prekey we no longer
        // hold. Going ahead with opkPrivate=null would silently drop X3DH from
        // 5-DH to 4-DH while the sender ran the 5-DH path, so both sides would
        // derive different shared secrets and every message would stay
        // undecryptable until a session reset. The text names the id the
        // sender asked for, never the ids held here.
        throw SignalProtocolException(
          'One-time prekey #$oneTimePreKeyId requested by sender but not in '
          'local store. '
          'Refusing X3DH 4-DH fallthrough — would yield a mismatched shared '
          'secret.',
        );
      }
    }

    final sharedSecret = X3DH.receiveSession(
      identityKeyPrivate: _identityKeyPair!.privateKey,
      signedPreKeyPrivate: spk.privateKey,
      oneTimePreKeyPrivate: opkPrivate,
      remoteIdentityKey: remoteIdentityKey,
      remoteEphemeralKey: remoteEphemeralKey,
    );

    final session = DoubleRatchetSession.initReceiver(
      sharedSecret,
      spk.privateKey,
      spk.publicKey,
    )
      ..remoteIdentityKey = Uint8List.fromList(remoteIdentityKey)
      ..remoteBaseKey = Uint8List.fromList(remoteEphemeralKey);
    return _ReceivedSession(session, oneTimePreKeyId);
  }

  /// Keep a session derived by [_deriveReceivedSession] whose first message
  /// decrypted: append it (existing sessions are KEPT for in-flight messages
  /// of an older shared secret, LRU at the limit), spend its one-time prekey,
  /// cache the peer's identity key for Sealed Sender seal().
  void _adoptReceivedSession(String sessionKey, _ReceivedSession received) {
    _appendSession(sessionKey, received.session);
    final opkId = received.oneTimePreKeyId;
    if (opkId != null) _oneTimePreKeys.remove(opkId);
    final peerId = sessionKey.substring(0, sessionKey.lastIndexOf(':'));
    _remoteIdentityKeys[peerId] =
        Uint8List.fromList(received.session.remoteIdentityKey!);
    debugPrint(
      '[SignalProtocolService] Session received from '
      '${_maskSessionKey(sessionKey)} via X3DH '
      '(total ${_sessions[sessionKey]!.length} for peer)',
    );
  }

  /// Check whether we already have an active session with the given device.
  /// Returns true if at least one session exists in the peer's list.
  ///
  /// Sessions that do not match the peer's bound identity key are purged
  /// first (so they do not count and the caller re-runs X3DH).
  Future<bool> hasSession(String recipientId, String deviceId) async {
    await enforceBoundSessions(recipientId);
    final list = _sessions['$recipientId:$deviceId'];
    return list != null && list.isNotEmpty;
  }

  /// Delete ALL sessions for the given device (full peer wipe).
  Future<void> deleteSession(String recipientId, String deviceId) async {
    _sessions.remove('$recipientId:$deviceId');
  }

  // ---------------------------------------------------------------------------
  // Message Encryption / Decryption (Double Ratchet)
  // ---------------------------------------------------------------------------

  /// Encrypt [plaintext] for the session with [recipientId]:[deviceId].
  /// Returns { 'ciphertext': Uint8List, 'messageType': int }.
  ///
  /// messageType: 1 = normal ciphertext, 2 = pre-key message (first message).
  ///
  /// PreKey (type-2) messages carry our [LocalIdentityBinding] (see
  /// [setLocalIdentityBinding]) while it covers the current identity keys.
  ///
  /// IMPORTANT: Never log the plaintext content.
  Future<Map<String, dynamic>> encryptMessage({
    required String recipientId,
    required String deviceId,
    required Uint8List plaintext,
  }) async {
    final sessionKey = '$recipientId:$deviceId';
    // Never encrypt on a session whose remote IK differs from the peer's
    // bound identity key.
    await enforceBoundSessions(recipientId);
    // Use the most recently used session (list.last).
    final list = _sessions[sessionKey];
    if (list == null || list.isEmpty) {
      throw SignalProtocolException(
        'No session for ${_maskSessionKey(sessionKey)}. '
        'Call createSession() first.',
      );
    }
    final session = list.last;

    final encrypted = session.encrypt(plaintext);
    final isPreKey = session.isPreKeySession;

    // Embed our account-signed binding in every PreKey message, but only
    // while it covers our CURRENT identity + Ed25519 keys.
    EmbeddedIdentityBinding? embedded;
    final local = _localBinding;
    final ikNow = _identityKeyPair?.publicKey;
    final edNow = _identityVerifyKey;
    if (isPreKey &&
        local != null &&
        ikNow != null &&
        edNow != null &&
        constantTimeEquals(local.identityKey, ikNow) &&
        constantTimeEquals(local.ed25519, edNow)) {
      embedded = local.embedded;
    }

    // Serialize the encrypted message into a transport format
    final payload = _serializeEncryptedMessage(
      encrypted,
      isPreKey: isPreKey,
      identityKey: isPreKey ? _identityKeyPair?.publicKey : null,
      ephemeralKey: isPreKey ? session.ephemeralPublicKey : null,
      signedPreKeyId: isPreKey ? session.preKeySignedPreKeyId : null,
      oneTimePreKeyId: isPreKey ? session.preKeyOneTimePreKeyId : null,
      identityBinding: embedded,
    );

    // Do NOT clear the prekey state here. libsignal keeps emitting PreKey
    // (type-2) messages until the initiator DECRYPTS an inbound message from
    // the peer (proof the peer bootstrapped the session) — see
    // _clearPrekeyState, called from decryptMessage's inbound-success paths.
    // Clearing after the first SEND (the pre-0.3.0 behavior) made every later
    // message type-1, so a receive-first peer whose only bootstrap-capable
    // (type-2) message was lost could never establish the inbound session.
    // Emitting the same X3DH header repeatedly is safe: the receiver consumes
    // the one-time prekey exactly once (decryptMessage trials the existing
    // session before deriving a new one) and the send chain advances normally —
    // only the wire wrapper differs.

    return {
      'ciphertext': payload,
      'messageType': isPreKey ? 2 : 1,
    };
  }

  /// Retire a session's pending-PreKey state once the peer has proven they
  /// bootstrapped it (i.e. we successfully decrypted an INBOUND message on
  /// it). After this, [encryptMessage] emits normal (type-1) messages for the
  /// session. Idempotent: a no-op on receiver / already-established sessions.
  ///
  /// MUST be called ONLY on the specific session that decrypted the inbound
  /// message (never a blanket clear across a peer's sessions): in a
  /// concurrent-initiation (glare) race, blanket-clearing would flip an
  /// initiator session the peer has not yet received to type-1 and make it
  /// permanently undecryptable.
  void _clearPrekeyState(DoubleRatchetSession session) {
    if (!session.isPreKeySession) return;
    session.isPreKeySession = false;
    session.ephemeralPublicKey = null;
    session.preKeySignedPreKeyId = null;
    session.preKeyOneTimePreKeyId = null;
  }

  /// Decrypt [ciphertext] from [senderId]:[deviceId].
  /// [messageType] indicates the Signal message type
  /// (1 = ciphertext, 2 = pre-key message).
  ///
  /// Identity Binding v1 — for type 2, BEFORE any new session is derived:
  ///  - the sender's embedded binding is verified offline: signature over
  ///    ([senderId], binding deviceId, epoch, X3DH header IK, binding Ed),
  ///    binding deviceId == [envelopeDeviceId] (the device named by the
  ///    envelope / sealed sender certificate — pass it whenever the
  ///    transport authenticates one), and the epoch latch;
  ///  - no embedded binding: refused at once (downgrade when the sender is
  ///    latched, else bindingRequired). There is no directory lookup on the
  ///    receive path: it would tell the server whether this device knows the
  ///    sender.
  /// For a bound sender, sessions whose remote IK differs from the bound IK
  /// are purged before any trial decrypt, including archived ones.
  ///
  /// [keepOpenedAs] (with Sealed Sender, [UnsealedMessage.recordKey]): keep
  /// the plaintext in the opened journal under this key until [forgetOpened]
  /// — see [openedFor].
  ///
  /// [certifiedIdentityKey] is the X25519 identity key the transport
  /// authenticated for the sender — with Sealed Sender, the certificate's
  /// `senderIdentityKey` (pass it on every sealed message). When given, only
  /// sessions established with that identity are tried (active, archived and
  /// retained), and a prekey message whose X3DH identity differs is refused
  /// before anything else. It is required so that leaving it out is a
  /// decision: pass `null` only for a transport that authenticates no
  /// identity key.
  ///
  /// Outcomes besides the plaintext — none of them is a reason to reset a
  /// session:
  ///  - [DuplicateMessageException]: a copy of a message a session already
  ///    opened. Drop it (or use the plaintext kept under [keepOpenedAs], see
  ///    [openedFor]).
  ///  - [MessageKeyEvictedException]: a message of a session whose skipped
  ///    key was pushed out by the limit — lost on this device.
  ///  - [DuplicatePreKeyMessageException]: a prekey message whose base key
  ///    already made a state (kept [baseKeyRetention] from its creation, across
  ///    LRU eviction, the archive and restarts) and that state did not open
  ///    it. `alreadySeen: true` — a plain copy, drop it; `false` — a real
  ///    message nobody can open, reported once.
  ///  - [MalformedMessageException]: the message does not parse.
  ///  - [IdentityBindingInvalidException]: the sender's identity is refused.
  ///  - any other [SignalProtocolException]: no session could decrypt it.
  ///
  /// The one-time prekey a first message names is spent only once that
  /// message decrypted; the base-key check, the prekey read, the decrypt, the
  /// prekey spend and the base-key record run in one synchronous step after
  /// the last await, so two first messages of one base key never make two
  /// sessions.
  ///
  /// IMPORTANT: Never log the returned plaintext.
  Future<Uint8List> decryptMessage({
    required String senderId,
    required String deviceId,
    required Uint8List ciphertext,
    required int messageType,
    required Uint8List? certifiedIdentityKey,
    String? envelopeDeviceId,
    Uint8List? keepOpenedAs,
  }) async {
    final sessionKey = '$senderId:$deviceId';
    // The plaintext goes into the opened journal in the same synchronous step
    // as the ratchet state that produced it, so no saved store holds the one
    // without the other.
    Uint8List kept(Uint8List plaintext) {
      if (keepOpenedAs != null) _keepOpened(keepOpenedAs, plaintext);
      return plaintext;
    }

    if (messageType == 2) {
      // Pre-key message handling:
      // 1. The state made from this base key, if any, alone may open it.
      // 2. Else every existing session (snapshot/restore on failure) — the
      //    sender re-sends prekey messages until it hears back.
      // 3. Else a new session is derived; it is kept, and its one-time
      //    prekey spent, only if the message decrypts.
      final parsed = _parsePreKeyMessage(ciphertext, sessionKey);

      // The X3DH initiator is the identity the transport certified (Sealed
      // Sender Step 9, enforced here as well as by resolveSealedMessageType).
      if (certifiedIdentityKey != null &&
          (parsed.identityKey.length != certifiedIdentityKey.length ||
              !_constantTimeBytesEqual(
                  parsed.identityKey, certifiedIdentityKey))) {
        throw SignalProtocolException(
          'Pre-key message identity is not the certified sender identity '
          '(${_maskSessionKey(sessionKey)})',
          code: 'IDENTITY_NOT_CERTIFIED',
        );
      }

      // Identity Binding v1: offline admission (embedded binding) — a prekey
      // message without one is refused here. This is the last await.
      final admitted = await _admitForReceive(
        peerId: senderId,
        sessionDeviceId: deviceId,
        envelopeDeviceId: envelopeDeviceId,
        parsed: parsed,
      );

      // From here to the end of this branch nothing awaits: the base-key
      // check, the one-time prekey read, the decrypt, the prekey spend and the
      // base-key record are one step, so two first messages of the same base
      // key cannot both make a session.
      _purgeSessionsNotMatching(senderId, admitted.identityKey);

      // A state was already made from this base key — only it may open the
      // message; anything it cannot open is a duplicate (a replay, or a copy
      // after the ratchet moved on) and is dropped.
      final byBaseKey = _decryptWithBaseKeyState(sessionKey,
          parsed.ephemeralKey, parsed.encryptedMessage, certifiedIdentityKey);
      if (byBaseKey != null) return kept(byBaseKey);

      final existing = _sessions[sessionKey];
      if (existing != null && existing.isNotEmpty) {
        final result = _trialDecrypt(
            existing, parsed.encryptedMessage, certifiedIdentityKey);
        if (result != null) {
          _markMostRecentlyUsed(sessionKey, result.session);
          // Defensive prekey retire on the specific decrypting session only.
          // In practice this is a no-op: a session that decrypts an INBOUND
          // type-2 is a receiver session (isPreKeySession=false); an initiator
          // prekey session cannot derive the peer's type-2 send chain. Kept
          // for symmetry with the type-1 primary retire point below.
          _clearPrekeyState(result.session);
          return kept(result.plaintext);
        }
      }

      // Persistent-PreKey reset-race guard: a re-sent type-2 can arrive after
      // we archived/reset the session AND its one-time prekey was already
      // spent by the first copy — deriving then throws (OPK gone). Consult the
      // archive before giving up, as type-1 does. Identity rejections never
      // reach this point (admission ran above).
      final _ReceivedSession received;
      try {
        received = _deriveReceivedSession(
          remoteIdentityKey: parsed.identityKey,
          remoteEphemeralKey: parsed.ephemeralKey,
          signedPreKeyId: parsed.signedPreKeyId,
          oneTimePreKeyId: parsed.oneTimePreKeyId,
        );
      } catch (e) {
        final archivedResult = _tryDecryptFromArchive(
            sessionKey, parsed.encryptedMessage, certifiedIdentityKey);
        if (archivedResult != null) {
          _archiveDecryptDirty = true;
          return kept(archivedResult);
        }
        if (e is SignalProtocolException) rethrow;
        // X3DH refused a key of the header (a small-order point).
        throw MalformedMessageException(
          'Pre-key message for ${_maskSessionKey(sessionKey)} carries an '
          'invalid X3DH key (${e.runtimeType})',
        );
      }

      try {
        final plaintext = received.session.decrypt(parsed.encryptedMessage);
        _adoptReceivedSession(sessionKey, received);
        _recordBaseKey(sessionKey, received.session,
            opened: parsed.encryptedMessage);
        return kept(plaintext);
      } catch (_) {
        // The newly derived session cannot decrypt — it was never kept, and
        // its one-time prekey stays. Try archived sessions before giving up.
        final archivedResult = _tryDecryptFromArchive(
            sessionKey, parsed.encryptedMessage, certifiedIdentityKey);
        if (archivedResult != null) {
          _archiveDecryptDirty = true;
          return kept(archivedResult);
        }
        throw SignalProtocolException(
          'Pre-key message for ${_maskSessionKey(sessionKey)} did not '
          'decrypt (a new session and every archived session tried).',
          code: prekeyNotDecryptedCode,
        );
      }
    }

    // Normal ciphertext message. A bound peer's sessions with a different
    // remote IK (active or archived) are purged first — never used.
    await enforceBoundSessions(senderId);

    // Short-circuit if there is nothing to try.
    final list = _sessions[sessionKey];
    final archived = _archivedSessions[sessionKey];
    final hasActive = list != null && list.isNotEmpty;
    final hasArchived = archived != null && archived.isNotEmpty;
    if (!hasActive && !hasArchived) {
      throw SignalProtocolException(
        'No session for ${_maskSessionKey(sessionKey)}. Cannot decrypt.',
      );
    }

    // Deserialize (after the cheap session-presence check).
    final encrypted = _parseNormalMessage(ciphertext, sessionKey);

    // Trial decrypt across all active sessions (MRU first).
    if (hasActive) {
      final result = _trialDecrypt(list, encrypted, certifiedIdentityKey);
      if (result != null) {
        _markMostRecentlyUsed(sessionKey, result.session);
        // Persistent-PreKey PRIMARY retire point: decrypting an INBOUND
        // normal (type-1) message on this session is proof the peer
        // bootstrapped it and now sends normal messages — so our initiator
        // prekey session no longer needs to advertise X3DH material. Retire
        // the pending-prekey state on THIS session only (never a blanket
        // per-peer clear: in a glare race that would flip an initiator
        // session the peer has not yet received to type-1, making it
        // permanently undecryptable). Idempotent on established sessions.
        _clearPrekeyState(result.session);
        return kept(result.plaintext);
      }
    }

    // Active sessions failed — try archived sessions as fallback. Handles
    // in-flight messages encrypted under a ratchet state that has since
    // been archived due to a session reset.
    final archivedResult =
        _tryDecryptFromArchive(sessionKey, encrypted, certifiedIdentityKey);
    if (archivedResult != null) {
      _archiveDecryptDirty = true;
      return kept(archivedResult);
    }

    // Both active and archived sessions failed.
    final activeCount = list?.length ?? 0;
    final archivedCount = archived?.length ?? 0;
    throw SignalProtocolException(
      'No session in ${_maskSessionKey(sessionKey)} could decrypt the message '
      '($activeCount active + $archivedCount archived sessions tried).',
    );
  }

  /// Whether a failure to open a sealed message from [senderId], whose
  /// certificate (and static layer) named [certifiedIdentityKey], may be
  /// attributed to that account: only when this device's record of it is
  /// bound and its identity key is [certifiedIdentityKey] (constant time). A
  /// bound record with another key (a reinstall whose old envelope came late,
  /// or a server's own key) and no bound record at all are not attributed —
  /// do nothing in that account's name and record no consumed envelope.
  /// Judged from the identity store (no network: a lookup would tell the
  /// server whether this device knows the account) when the failure happens —
  /// a prekey message's admission has bound the record by then. A store that
  /// cannot be read is a transient [SignalProtocolException]: do not
  /// acknowledge the message then.
  Future<bool> attributeFailure(
      String senderId, Uint8List certifiedIdentityKey) async {
    final VerifiedIdentityRecord? record;
    try {
      record = await _identityStore.getFresh(senderId);
    } catch (e) {
      throw SignalProtocolException(
        'Identity store failure for ${_maskSessionKey(senderId)} '
        '(transient): ${e.runtimeType}',
        code: identityStoreTransientCode,
      );
    }
    final ik = record?.identityKey;
    return record != null &&
        record.bound &&
        ik != null &&
        ik.length == certifiedIdentityKey.length &&
        constantTimeEquals(ik, certifiedIdentityKey);
  }

  // ---------------------------------------------------------------------------
  // Session Store Persistence
  // ---------------------------------------------------------------------------

  /// Serialize all session state and save to [path].
  ///
  /// Plaintext fallback is DISABLED: if no encryption key has been installed
  /// via [setStoreEncryptionKey], the save is skipped entirely. This prevents
  /// identity keys + ratchet material from being written to disk in the
  /// clear when the caller forgets to wire up encryption.
  ///
  /// Returns `true` iff the encrypted bytes actually reached disk. Returns
  /// `false` when no store encryption key is set or when the write fails.
  /// Callers that upload prekeys MUST persist first and fail closed on
  /// `false` (persist-before-advertise): advertising a signed / one-time
  /// prekey whose private key never reached disk makes every later
  /// receive-first X3DH against it undecryptable after a restart.
  ///
  /// The write is atomic: bytes go to a uniquely-named temp file next to
  /// [path] which is then renamed over [path], so a process kill mid-write
  /// leaves either the previous store or the new one — never a torn
  /// ciphertext that would fail to decrypt and lose every session.
  Future<bool> saveSessionStore(String path) async {
    // Cleared now (a change made while the write is in flight sets it again)
    // and put back when the bytes do not reach disk.
    final wasDirty = _archiveDecryptDirty;
    _archiveDecryptDirty = false;
    final store = <String, dynamic>{};

    // Sessions are stored as List<DoubleRatchetSession> per peer.
    // Serialize as a JSON array. fromJson handles both legacy (single Map)
    // and new (array) formats for backward compat.
    final sessionsMap = <String, dynamic>{};
    for (final entry in _sessions.entries) {
      sessionsMap[entry.key] =
          entry.value.map((s) => s.toJson()).toList();
    }
    store['sessions'] = sessionsMap;

    // Persist archived sessions with archivedAt timestamps so they survive
    // app kill/restart within TTL.
    _cleanupExpiredArchives();
    final archivedMap = <String, dynamic>{};
    for (final entry in _archivedSessions.entries) {
      archivedMap[entry.key] = entry.value
          .map((a) => {
                'sessionJson': a.sessionJson,
                'archivedAt': a.archivedAt.millisecondsSinceEpoch,
              })
          .toList();
    }
    if (archivedMap.isNotEmpty) {
      store['archivedSessions'] = archivedMap;
    }

    // Base keys of incoming prekey messages (and the states retained for
    // them) — a replay after a restart must still be refused.
    _purgeExpiredBaseKeys();
    final baseKeyMap = <String, dynamic>{};
    for (final entry in _retainedBaseKeys.entries) {
      baseKeyMap[entry.key] = entry.value.map((e) => e.toJson()).toList();
    }
    if (baseKeyMap.isNotEmpty) {
      store['retainedBaseKeys'] = baseKeyMap;
    }

    // The opened journal, with the ratchet state that produced it.
    _purgeOpenedJournal(_now().millisecondsSinceEpoch);
    if (_openedJournal.isNotEmpty) {
      store['openedJournal'] = [
        for (final e in _openedJournal.entries)
          {
            'k': e.key,
            'p': base64Encode(e.value.plaintext),
            't': e.value.keptAtMs,
          },
      ];
    }

    // Identity
    if (_identityKeyPair != null) {
      store['identityPublicKey'] = _bytesToHex(_identityKeyPair!.publicKey);
      store['identityPrivateKey'] = _bytesToHex(_identityKeyPair!.privateKey);
    }
    if (_identitySigningKeySeed != null) {
      store['identitySigningKeySeed'] = _bytesToHex(_identitySigningKeySeed!);
    }
    if (_identityVerifyKey != null) {
      store['identityVerifyKey'] = _bytesToHex(_identityVerifyKey!);
    }
    store['registrationId'] = _registrationId;

    // Signed prekeys
    final spkMap = <String, dynamic>{};
    for (final entry in _signedPreKeys.entries) {
      spkMap[entry.key.toString()] = {
        'keyId': entry.value.keyId,
        'privateKey': _bytesToHex(entry.value.privateKey),
        'publicKey': _bytesToHex(entry.value.publicKey),
        'signature': _bytesToHex(entry.value.signature),
      };
    }
    store['signedPreKeys'] = spkMap;

    // When each signed prekey was accepted / superseded (retirement timers).
    store['signedPreKeyMeta'] = {
      for (final id in {..._spkAcceptedAtMs.keys, ..._spkSupersededAtMs.keys})
        id.toString(): {
          if (_spkAcceptedAtMs[id] != null) 'acceptedAt': _spkAcceptedAtMs[id],
          if (_spkSupersededAtMs[id] != null)
            'supersededAt': _spkSupersededAtMs[id],
        },
    };

    // One-time prekeys
    final opkMap = <String, dynamic>{};
    for (final entry in _oneTimePreKeys.entries) {
      opkMap[entry.key.toString()] = {
        'keyId': entry.value.keyId,
        'privateKey': _bytesToHex(entry.value.privateKey),
        'publicKey': _bytesToHex(entry.value.publicKey),
      };
    }
    store['oneTimePreKeys'] = opkMap;

    // Remote identity keys for Sealed Sender
    final remoteIdMap = <String, String>{};
    for (final entry in _remoteIdentityKeys.entries) {
      remoteIdMap[entry.key] = _bytesToHex(entry.value);
    }
    store['remoteIdentityKeys'] = remoteIdMap;

    try {
      final jsonBytes = Uint8List.fromList(utf8.encode(jsonEncode(store)));
      if (_storeEncryptionKey != null) {
        // Zero-Knowledge: encrypt store with the caller-supplied key.
        final box = nacl_api.SecretBox(_storeEncryptionKey!);
        final nonce = Uint8List(nacl_api.EncryptedMessage.nonceLength);
        final rng = Random.secure();
        for (var i = 0; i < nonce.length; i++) {
          nonce[i] = rng.nextInt(256);
        }
        final encrypted = box.encrypt(jsonBytes, nonce: nonce);
        // Atomic write: write to a UNIQUE temp file then rename over the
        // target. rename() is atomic on the same filesystem. The temp name
        // MUST be unique per call: saveSessionStore may run concurrently
        // (e.g. a debounced save firing while a prekey upload's persist is in
        // flight), and a shared temp path would let two writers interleave on
        // one file and publish a torn ciphertext anyway. With unique temps
        // each writer produces a complete, valid ciphertext and the last
        // rename wins.
        final suffix =
            List.generate(8, (_) => rng.nextInt(16).toRadixString(16)).join();
        final tmp = File('$path.$suffix.tmp');
        await tmp.writeAsBytes(encrypted.toList(), flush: true);
        try {
          await tmp.rename(path);
        } catch (_) {
          await tmp.delete().catchError((_) => tmp);
          rethrow;
        }
        return true;
      } else {
        // Plaintext fallback is refused. The previous behaviour wrote plain
        // JSON to disk if `setStoreEncryptionKey` had not yet been called
        // — exposing identity + ratchet material on any code path that
        // called saveSessionStore before initialize().
        debugPrint('[SignalProtocolService] saveSessionStore SKIPPED — '
            'no encryption key set. Caller must invoke '
            'setStoreEncryptionKey() before persisting.');
        if (wasDirty) _archiveDecryptDirty = true;
      return false;
      }
    } catch (e) {
      debugPrint('[SignalProtocolService] Failed to save session store: $e');
      if (wasDirty) _archiveDecryptDirty = true;
      return false;
    }
  }

  /// Set the encryption key used for session store file protection.
  /// Should be derived from device-specific secure storage.
  Uint8List? _storeEncryptionKey;

  /// Whether a store encryption key has been installed (does not require
  /// a successful save). Useful for short-circuiting setup flows once the
  /// key is in memory.
  bool get hasStoreEncryptionKey => _storeEncryptionKey != null;

  void setStoreEncryptionKey(Uint8List key) {
    _storeEncryptionKey = key;
  }

  /// Load previously saved session state from [path].
  ///
  /// The store is never read as plaintext: without a store encryption key
  /// nothing is loaded, and a file that does not decrypt under the key is
  /// refused whole. (Before 0.6.0 a store that failed to decrypt was read as
  /// plaintext JSON on the first load of a process — a file planted on disk
  /// could install identity keys and sessions.)
  Future<void> loadSessionStore(String path) async {
    try {
      final file = File(path);
      if (!await file.exists()) return;

      final key = _storeEncryptionKey;
      if (key == null) {
        debugPrint('[SignalProtocolService] Session store not loaded — '
            'no encryption key set');
        return;
      }
      final Map<String, dynamic> store;
      final rawData = await file.readAsBytes();
      try {
        final box = nacl_api.SecretBox(key);
        const nonceLen = nacl_api.EncryptedMessage.nonceLength;
        final decrypted = box.decrypt(nacl_api.EncryptedMessage(
          nonce: rawData.sublist(0, nonceLen),
          cipherText: rawData.sublist(nonceLen),
        ));
        store = jsonDecode(utf8.decode(decrypted)) as Map<String, dynamic>;
      } catch (_) {
        debugPrint('[SignalProtocolService] Session store does not decrypt '
            'under the store key — refused');
        return;
      }

      // Identity
      if (store['identityPublicKey'] != null &&
          store['identityPrivateKey'] != null) {
        _identityKeyPair = X25519KeyPair(
          publicKey: _hexToBytes(store['identityPublicKey'] as String),
          privateKey: _hexToBytes(store['identityPrivateKey'] as String),
        );
      }
      if (store['identitySigningKeySeed'] != null) {
        _identitySigningKeySeed =
            _hexToBytes(store['identitySigningKeySeed'] as String);
      }
      if (store['identityVerifyKey'] != null) {
        _identityVerifyKey =
            _hexToBytes(store['identityVerifyKey'] as String);
      }
      _registrationId = store['registrationId'] as int?;

      // Sessions deserialization with backward compat.
      // Legacy format: { "key": <single session JSON object> }
      // New format:    { "key": [<session JSON>, ...] }
      final sessionsMap = store['sessions'] as Map<String, dynamic>?;
      if (sessionsMap != null) {
        for (final entry in sessionsMap.entries) {
          final value = entry.value;
          if (value is List) {
            // New multi-session format
            _sessions[entry.key] = value
                .map((s) => DoubleRatchetSession.fromJson(
                    Map<String, dynamic>.from(s as Map)))
                .toList();
          } else if (value is Map) {
            // Legacy single-session format → wrap in list
            _sessions[entry.key] = [
              DoubleRatchetSession.fromJson(
                  Map<String, dynamic>.from(value)),
            ];
          }
        }
      }

      // Restore archived sessions + TTL expiry check.
      _archivedSessions.clear();
      final archivedMap = store['archivedSessions'] as Map<String, dynamic>?;
      if (archivedMap != null) {
        final now = _now();
        for (final entry in archivedMap.entries) {
          final entryList = entry.value as List<dynamic>;
          final validEntries = <_ArchivedSessionEntry>[];
          for (final item in entryList) {
            final map = Map<String, dynamic>.from(item as Map);
            final archivedAt = DateTime.fromMillisecondsSinceEpoch(
              map['archivedAt'] as int,
            );
            if (now.difference(archivedAt) <= _archiveTtl) {
              validEntries.add(_ArchivedSessionEntry(
                sessionJson:
                    Map<String, dynamic>.from(map['sessionJson'] as Map),
                archivedAt: archivedAt,
              ));
            }
          }
          if (validEntries.isNotEmpty) {
            _archivedSessions[entry.key] = validEntries;
          }
        }
        if (_archivedSessions.isNotEmpty) {
          final totalArchived = _archivedSessions.values
              .fold<int>(0, (sum, list) => sum + list.length);
          debugPrint('[SignalProtocolService] Restored $totalArchived archived '
              'sessions across ${_archivedSessions.length} peers');
        }
      }

      // Base keys of incoming prekey messages (replay protection).
      _retainedBaseKeys.clear();
      final baseKeyMap = store['retainedBaseKeys'] as Map<String, dynamic>?;
      if (baseKeyMap != null) {
        for (final entry in baseKeyMap.entries) {
          final list = [
            for (final item in entry.value as List<dynamic>)
              _RetainedBaseKey.fromJson(
                  Map<String, dynamic>.from(item as Map)),
          ];
          if (list.isNotEmpty) _retainedBaseKeys[entry.key] = list;
        }
        _purgeExpiredBaseKeys();
      }

      // The opened journal.
      _clearOpenedJournal();
      final journal = store['openedJournal'];
      if (journal is List) {
        for (final item in journal) {
          if (item is! Map) continue;
          final k = item['k'], p = item['p'], t = item['t'];
          if (k is! String || p is! String || t is! int) continue;
          final Uint8List plaintext;
          try {
            plaintext = base64Decode(p);
          } on FormatException {
            continue; // one bad entry must not stop the rest of the load
          }
          _dropOpened(k); // a repeated key must not count its bytes twice
          _openedJournal[k] = _OpenedEntry(plaintext, t);
          _openedJournalBytes += plaintext.length;
        }
        _purgeOpenedJournal(_now().millisecondsSinceEpoch);
        _enforceJournalCaps();
      }

      // Signed prekeys
      final spkMap = store['signedPreKeys'] as Map<String, dynamic>?;
      if (spkMap != null) {
        for (final entry in spkMap.entries) {
          final data = entry.value as Map<String, dynamic>;
          _signedPreKeys[int.parse(entry.key)] = SignedPreKey(
            keyId: data['keyId'] as int,
            privateKey: _hexToBytes(data['privateKey'] as String),
            publicKey: _hexToBytes(data['publicKey'] as String),
            signature: _hexToBytes(data['signature'] as String),
          );
        }
      }

      // Signed-prekey retirement timers.
      _spkAcceptedAtMs.clear();
      _spkSupersededAtMs.clear();
      final spkMeta = store['signedPreKeyMeta'] as Map<String, dynamic>?;
      if (spkMeta != null) {
        for (final entry in spkMeta.entries) {
          final id = int.parse(entry.key);
          final m = Map<String, dynamic>.from(entry.value as Map);
          final accepted = m['acceptedAt'];
          final superseded = m['supersededAt'];
          if (accepted is int) _spkAcceptedAtMs[id] = accepted;
          if (superseded is int) _spkSupersededAtMs[id] = superseded;
        }
      }

      // One-time prekeys
      final opkMap = store['oneTimePreKeys'] as Map<String, dynamic>?;
      if (opkMap != null) {
        for (final entry in opkMap.entries) {
          final data = entry.value as Map<String, dynamic>;
          _oneTimePreKeys[int.parse(entry.key)] = OneTimePreKey(
            keyId: data['keyId'] as int,
            privateKey: _hexToBytes(data['privateKey'] as String),
            publicKey: _hexToBytes(data['publicKey'] as String),
          );
        }
      }

      // Stores written before 0.4.0 may hold `senderKeys` (Sender Key state,
      // now persisted by the caller from SenderKeyManager.toJson) and
      // `messageSendLog` (plaintexts kept for retries — removed). Neither is
      // read; the next save drops them.

      // Restore remote identity keys for Sealed Sender
      final remoteIdMap =
          store['remoteIdentityKeys'] as Map<String, dynamic>?;
      if (remoteIdMap != null) {
        for (final entry in remoteIdMap.entries) {
          _remoteIdentityKeys[entry.key] =
              _hexToBytes(entry.value as String);
        }
      }

      // Sessions persisted before 0.3.0 carry no remoteIdentityKey: they never
      // match a bound identity and are purged the first time the peer's
      // bound sessions are enforced (enforceBoundSessions).

      final totalSessions =
          _sessions.values.fold<int>(0, (sum, list) => sum + list.length);
      debugPrint(
        '[SignalProtocolService] Loaded $totalSessions sessions across '
        '${_sessions.length} peers from store',
      );
    } catch (e) {
      debugPrint('[SignalProtocolService] Failed to load session store: $e');
    }
  }

  // ---------------------------------------------------------------------------
  // Internal: Message serialization
  // ---------------------------------------------------------------------------

  /// Serialize an encrypted message for transport.
  /// Pre-key messages include extra headers for X3DH.
  Uint8List _serializeEncryptedMessage(
    EncryptedMessage encrypted, {
    bool isPreKey = false,
    Uint8List? identityKey,
    Uint8List? ephemeralKey,
    int? signedPreKeyId,
    int? oneTimePreKeyId,
    EmbeddedIdentityBinding? identityBinding,
  }) {
    final msgJson = encrypted.toJson();
    if (isPreKey && identityKey != null && ephemeralKey != null) {
      msgJson['identityKey'] = _bytesToHex(identityKey);
      msgJson['ephemeralKey'] = _bytesToHex(ephemeralKey);
      if (signedPreKeyId != null) {
        msgJson['signedPreKeyId'] = signedPreKeyId;
      }
      if (oneTimePreKeyId != null) {
        msgJson['oneTimePreKeyId'] = oneTimePreKeyId;
      }
      // Our account-signed binding. Receivers before 0.3.0 ignore unknown
      // keys.
      if (identityBinding != null) {
        msgJson['identityBinding'] = identityBinding.toJson();
      }
    }
    return Uint8List.fromList(utf8.encode(jsonEncode(msgJson)));
  }

  /// Parse a pre-key message: X3DH parameters and the inner encrypted
  /// message. Anything malformed is a [MalformedMessageException].
  _PreKeyMessageData _parsePreKeyMessage(Uint8List data, String sessionKey) {
    try {
      final json = _decodeObject(data);
      final rawBinding = json['identityBinding'];
      final binding = rawBinding == null
          ? null
          : EmbeddedIdentityBinding.tryParse(rawBinding);
      final spkId = json['signedPreKeyId'];
      final opkId = json['oneTimePreKeyId'];
      if ((spkId != null && spkId is! int) ||
          (opkId != null && opkId is! int)) {
        throw const FormatException('prekey id is not an integer');
      }
      return _PreKeyMessageData(
        binding: binding,
        bindingUnparseable: rawBinding != null && binding == null,
        identityKey: _strictKey(json['identityKey'], 'identityKey'),
        ephemeralKey: _strictKey(json['ephemeralKey'], 'ephemeralKey'),
        signedPreKeyId: spkId as int? ?? 1,
        oneTimePreKeyId: opkId as int?,
        encryptedMessage: EncryptedMessage.fromJson(json),
      );
    } on FormatException catch (e) {
      throw MalformedMessageException(
          'Malformed pre-key message for ${_maskSessionKey(sessionKey)}: '
          '${e.message}');
    }
  }

  /// Parse a normal (non-prekey) encrypted message; anything malformed is a
  /// [MalformedMessageException].
  EncryptedMessage _parseNormalMessage(Uint8List data, String sessionKey) {
    try {
      return EncryptedMessage.fromJson(_decodeObject(data));
    } on FormatException catch (e) {
      throw MalformedMessageException(
          'Malformed ciphertext for ${_maskSessionKey(sessionKey)}: '
          '${e.message}');
    }
  }

  /// UTF-8 JSON object, or [FormatException] (not UTF-8, not JSON, not an
  /// object).
  static Map<String, dynamic> _decodeObject(Uint8List data) {
    final Object? decoded = jsonDecode(utf8.decode(data));
    if (decoded is! Map<String, dynamic>) {
      throw const FormatException('not a JSON object');
    }
    return decoded;
  }

  static final RegExp _hexPattern = RegExp(r'^[0-9a-fA-F]*$');

  /// A 32-byte key as strict hex, or [FormatException].
  static Uint8List _strictKey(Object? value, String field) {
    if (value is! String || value.length != 64 || !_hexPattern.hasMatch(value)) {
      throw FormatException('$field is not a 32-byte hex key');
    }
    return _hexToBytes(value);
  }

  /// Recover the Signal message type (1 = normal, 2 = prekey) from an
  /// unsealed Double Ratchet ciphertext WITHOUT trusting any
  /// transport-supplied field, and cross-check the sender's X3DH identity
  /// against the Sealed Sender certificate.
  ///
  /// Call this on [UnsealedMessage.drCiphertext] with
  /// [UnsealedMessage.senderIdentityKey] and pass the result as
  /// `messageType` to [decryptMessage].
  ///
  /// Why not read messageType off the wire: Sealed Sender deliberately hides
  /// the inner message type from the transport, so a relay server never
  /// learns it and cannot be trusted to supply it. A receiver that defaulted
  /// to type-1 misrouted every first-contact prekey message as a normal
  /// message: the X3DH responder branch never ran, no session was built, and
  /// the very first message to a brand-new contact was lost. The DR
  /// ciphertext is self-describing JSON: a prekey message (X3DH bootstrap)
  /// carries both `identityKey` and `ephemeralKey` (see
  /// [_serializeEncryptedMessage]); a normal message never does
  /// ([EncryptedMessage.toJson] emits only ciphertext / ratchetPublicKey /
  /// messageNumber / previousChainLength — a disjoint key set). Presence of
  /// BOTH keys therefore identifies a prekey message with no false
  /// positives.
  ///
  /// Sealed Sender Step 9: for a prekey message the X25519 identity key
  /// embedded in the X3DH header MUST equal [certIdentityKey] (the identity
  /// the server-signed sender certificate vouches for), compared in constant
  /// time. A mismatch means the authenticated sender and the X3DH initiator
  /// identity disagree — a [SignalProtocolException] with code
  /// `IDENTITY_NOT_CERTIFIED`, the same refusal [decryptMessage] gives.
  /// Normal messages have no X3DH header to cross-check; their session
  /// lookup is already keyed on the certificate-authenticated sender, so a
  /// wrong-identity certificate cannot decrypt a victim's session.
  ///
  /// Robustness: a non-JSON / structurally-unparseable ciphertext degrades
  /// to messageType 1 (it then rides the normal trial-decrypt + retry path).
  /// A structurally-valid prekey header that fails validation throws instead:
  /// an `identityKey` that is not a 32-byte hex key is a
  /// [MalformedMessageException], an identity failing the Step 9 cross-check
  /// `IDENTITY_NOT_CERTIFIED` — a genuine rejection, not a normal message.
  /// Callers should invoke this inside the same `try` as [decryptMessage] so
  /// any such throw lands on their normal decrypt-failure path.
  int resolveSealedMessageType(
    Uint8List drCiphertext,
    Uint8List certIdentityKey,
  ) {
    final Map<String, dynamic> json;
    try {
      json = jsonDecode(utf8.decode(drCiphertext)) as Map<String, dynamic>;
    } catch (_) {
      // Malformed / non-JSON: treat as normal so it stays on the existing
      // session trial-decrypt + retry path instead of being rejected here.
      return 1;
    }
    final idHex = json['identityKey'];
    final ephHex = json['ephemeralKey'];
    if (idHex is! String || ephHex is! String) {
      return 1; // Normal message — no X3DH header present.
    }
    // Prekey message: bind the X3DH initiator identity to the certificate.
    final Uint8List x3dhIdentity;
    try {
      x3dhIdentity = _strictKey(idHex, 'identityKey');
    } on FormatException catch (e) {
      throw MalformedMessageException(
          'Malformed pre-key header: ${e.message}');
    }
    if (x3dhIdentity.length != certIdentityKey.length ||
        !_constantTimeBytesEqual(x3dhIdentity, certIdentityKey)) {
      throw const SignalProtocolException(
        'Pre-key message identity is not the certified sender identity',
        code: 'IDENTITY_NOT_CERTIFIED',
      );
    }
    return 2;
  }

  // ---------------------------------------------------------------------------
  // Internal helpers
  // ---------------------------------------------------------------------------

  void _ensureIdentity() {
    if (_identityKeyPair == null) {
      throw const SignalProtocolException(
        'Identity key pair not generated. Call generateIdentityKeyPair() first.',
      );
    }
    if (_identitySigningKeySeed == null) {
      throw const SignalProtocolException(
        'Ed25519 signing key not set. Call setSigningKey() or '
        'generateIdentityKeyPair() first.',
      );
    }
  }

  static String _bytesToHex(Uint8List bytes) {
    return bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
  }

  static Uint8List _hexToBytes(String hex) {
    final bytes = Uint8List(hex.length ~/ 2);
    for (var i = 0; i < bytes.length; i++) {
      bytes[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return bytes;
  }
}

// =============================================================================
// Internal data classes
// =============================================================================

/// An archived session entry with its timestamp. Stored in
/// [SignalProtocolService._archivedSessions] for in-flight message
/// decryption after session reset. Purged after 1 hour TTL.
class _ArchivedSessionEntry {
  /// Serialized session state (from DoubleRatchetSession.toJson()). Stored
  /// as a JSON map rather than a live object to avoid holding references to
  /// mutable ratchet state. Deserialized on-demand during decrypt attempts.
  final Map<String, dynamic> sessionJson;

  /// When this session was archived. Used for TTL expiry checks.
  final DateTime archivedAt;

  _ArchivedSessionEntry({
    required this.sessionJson,
    required this.archivedAt,
  });
}

class _PreKeyMessageData {
  /// Sender's embedded binding (null when absent or unparseable).
  final EmbeddedIdentityBinding? binding;

  /// True when an `identityBinding` field was present but malformed.
  final bool bindingUnparseable;
  final Uint8List identityKey;
  final Uint8List ephemeralKey;
  final int signedPreKeyId;
  final int? oneTimePreKeyId;
  final EncryptedMessage encryptedMessage;

  _PreKeyMessageData({
    required this.binding,
    required this.bindingUnparseable,
    required this.identityKey,
    required this.ephemeralKey,
    required this.signedPreKeyId,
    this.oneTimePreKeyId,
    required this.encryptedMessage,
  });
}

/// The base key of an incoming prekey message that made a session, kept for
/// [SignalProtocolService._baseKeyRetention] from its creation. [sessionJson]
/// holds the session's state once the session left the active list and the
/// archive; null while it is still there, or when the per-peer cap reduced
/// the entry to its hash.
class _RetainedBaseKey {
  _RetainedBaseKey({
    required this.hash,
    required this.createdAt,
    this.sessionJson,
    List<String>? seen,
  }) : seen = seen ?? <String>[];

  /// Messages remembered per base key: a prekey message is re-sent until the
  /// first reply, so a burst before it fits. Past it the oldest is forgotten
  /// — a copy of it would then be reported once more.
  static const int maxSeen = 256;

  /// Hex SHA-256 of the base key.
  final String hash;
  final DateTime createdAt;
  Map<String, dynamic>? sessionJson;

  /// Digests ([SignalProtocolService._messageDigest]) of the prekey messages
  /// seen under this base key — opened or reported lost — oldest first.
  final List<String> seen;

  void remember(String digest) {
    if (seen.contains(digest)) return;
    seen.add(digest);
    if (seen.length > maxSeen) seen.removeAt(0);
  }

  bool expired(Duration retention, DateTime now) =>
      now.difference(createdAt) > retention;

  Map<String, dynamic> toJson() => {
        'hash': hash,
        'createdAt': createdAt.millisecondsSinceEpoch,
        if (sessionJson != null) 'sessionJson': sessionJson,
        if (seen.isNotEmpty) 'seen': seen,
      };

  factory _RetainedBaseKey.fromJson(Map<String, dynamic> json) =>
      _RetainedBaseKey(
        hash: json['hash'] as String,
        createdAt:
            DateTime.fromMillisecondsSinceEpoch(json['createdAt'] as int),
        sessionJson: json['sessionJson'] == null
            ? null
            : Map<String, dynamic>.from(json['sessionJson'] as Map),
        seen: (json['seen'] as List?)?.whereType<String>().toList(),
      );
}

/// [SealingIdentity] over the service's identity key pair — the private key
/// stays here.
class _ServiceSealingIdentity implements SealingIdentity {
  _ServiceSealingIdentity(this._pair);

  final X25519KeyPair _pair;

  @override
  Uint8List get publicKey => Uint8List.fromList(_pair.publicKey);

  @override
  Uint8List dh(Uint8List peerPublic) {
    // clearIdentity() zeroes the key of a pair handed out before. An all-zero
    // scalar would still give a DH output — one anybody can compute.
    if (_pair.privateKey.every((b) => b == 0)) {
      throw StateError('The identity of this SealingIdentity was cleared');
    }
    return x25519Dh(_pair.privateKey, peerPublic);
  }
}

/// One entry of the opened journal.
class _OpenedEntry {
  _OpenedEntry(this.plaintext, this.keptAtMs);

  final Uint8List plaintext;
  final int keptAtMs;
}

/// Bounds of the opened journal ([SignalProtocolService.openedFor]): at most
/// [maxEntries] entries and [maxBytes] bytes of plaintext (oldest out first),
/// each kept at most [lifetime] (null: the largest Sealed Sender window, 8
/// days by default — the journal is needed only between decrypt and commit,
/// and a redelivery older than the window is refused by unseal anyway).
class OpenedJournalLimits {
  const OpenedJournalLimits({
    this.maxEntries = 2000,
    this.maxBytes = 4 * 1024 * 1024,
    this.lifetime,
  });

  final int maxEntries;
  final int maxBytes;
  final Duration? lifetime;

  /// Throws [ArgumentError] for limits that keep nothing.
  void validate() {
    if (maxEntries < 1) {
      throw ArgumentError.value(maxEntries, 'maxEntries', 'must be >= 1');
    }
    if (maxBytes < 1) {
      throw ArgumentError.value(maxBytes, 'maxBytes', 'must be >= 1');
    }
    final l = lifetime;
    if (l != null && l <= Duration.zero) {
      throw ArgumentError.value(l, 'lifetime', 'must be positive');
    }
  }
}

/// A session derived from an incoming prekey message, not kept yet, and the
/// one-time prekey it used ([SignalProtocolService._deriveReceivedSession]).
class _ReceivedSession {
  _ReceivedSession(this.session, this.oneTimePreKeyId);

  final DoubleRatchetSession session;
  final int? oneTimePreKeyId;
}

/// Result of [SignalProtocolService._trialDecrypt] — the session that
/// successfully decrypted plus the resulting plaintext. Caller is expected
/// to call `_markMostRecentlyUsed` with the returned session.
class _TrialDecryptResult {
  final DoubleRatchetSession session;
  final Uint8List plaintext;
  _TrialDecryptResult(this.session, this.plaintext);
}

// =============================================================================
// Exceptions
// =============================================================================

/// [SignalProtocolException.code] of a transient identity-store failure (the
/// store could not be read or written): nothing was decided about the peer.
/// Retry later; do not acknowledge, record or report the message.
const String identityStoreTransientCode = 'IDENTITY_STORE_TRANSIENT';

/// [SignalProtocolException.code] of a well-formed prekey message that neither
/// a new session nor an archived one can open. The sender's state and this
/// device's disagree; a session reset cannot change what this message was
/// encrypted with, so do not reset for it.
const String prekeyNotDecryptedCode = 'PREKEY_NOT_DECRYPTED';

class SignalProtocolException implements Exception {
  final String message;
  final String? code;
  final dynamic details;

  const SignalProtocolException(this.message, {this.code, this.details});

  @override
  String toString() => 'SignalProtocolException($code): $message';
}

/// A prekey message whose base key already made a session, and that session
/// cannot open it: a replay, or a copy after the ratchet moved on. Never a new
/// session, a reset or a receipt.
///
/// [alreadySeen]: this exact message was opened (or reported) under its base
/// key before — a plain copy, dropped silently. Otherwise it is a message
/// nobody read: the caller may show it as lost (once — it is remembered now,
/// so the next copy is `alreadySeen: true`).
class DuplicatePreKeyMessageException extends SignalProtocolException {
  const DuplicatePreKeyMessageException({required this.alreadySeen})
      : super('Duplicate prekey message', code: 'DUPLICATE_PREKEY');

  /// True for a plain copy of a message seen under the base key before.
  final bool alreadySeen;
}

/// A Double Ratchet or prekey message that does not parse (not UTF-8 JSON, a
/// field missing or of the wrong type, bad hex, a wrong key length, a counter
/// out of range, an invalid X3DH key). Nothing moved. It says nothing about
/// its claimed sender: treat it as unattributed.
class MalformedMessageException extends SignalProtocolException {
  const MalformedMessageException(super.message)
      : super(code: 'MALFORMED_MESSAGE');
}
