/// @file        signal_protocol_service.dart
/// @description Pure Dart implementation of the Signal Protocol 1:1 layer: X3DH, Double Ratchet, PreKey management and
///              Identity Binding v1 admission, built on pinenacl. (Sender Key group messaging is the standalone
///              SenderKeyManager.)
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-03-29
/// @lastUpdated 2026-12-22 (0.7.0: an operation computes on copies (PeerWork), commits them to a SignalStateStore, then
///              publishes and returns; operations wait for each other (gate, peer, prekeys, identity); limits
///              (SignalLimits) and ages by two clocks (TrustedTime); a base key is known in every spelling; an identity
///              is recorded after its first message opened; one-time prekeys belong to batches; deleteSession really
///              deletes; the file API writes one file at a time and never over a file that was not read)
///
/// @functions
///  - SignalProtocolService: Pure Dart Signal Protocol implementation class
///  - load(): read the state store; every operation waits for it
///  - bindIdentity(): what the stored state belongs to; another identity's sessions are removed
///  - close(): refuse every later operation (account deletion)
///  - sweep(): what goes by age and by the device-wide limit
///  - generateIdentityKeyPair() / setIdentityKeyPair() / setSigningKey() / clearIdentity() / forgetUnstoredIdentity():
///    this device's identity
///  - sealingIdentity: this device's identity for Sealed Sender (no getter hands out the private key)
///  - generateSignedPreKey() / generateOneTimePreKeys() / signedPreKeyToSendAgain / oneTimePreKeysToSendAgain /
///    preKeysAnswered() / retireSignedPreKeys(): this device's prekeys, stored before they are returned
///  - createSession() / hasSession() / deleteSession(): sessions
///  - archiveSession() / archiveSessionsOf() / archiveAllSessions() / clearAllSessions(): sessions put aside or removed
///  - encryptMessage() / decryptMessage(): Double Ratchet messages
///  - refusalShown(): a refused first message was shown as lost — later copies are plain copies
///  - openedFor() / forgetOpened(): opened plaintexts (decryptMessage(keepOpenedAs:))
///  - enforceBoundSessions(): purge sessions not matching a bound peer identity key
///  - provedIdentity() / attributeFailure(): whether a failure is the sender's
///  - resolveSealedMessageType(): the message type, from the ciphertext itself
///  - setStoreEncryptionKey() / saveSessionStore() / loadSessionStore(): the state as one encrypted file
///  - OpenedJournalLimits / OneTimePreKeyBatch / RefusedFirstMessage
///  - SignalProtocolException / MalformedMessageException / DuplicatePreKeyMessageException
///
/// Notes:
///  - Lock order: gate, peer lane, prekeys lane, identity lane (lanes.dart). Public functions take the locks; the
///    private ones expect them. No network inside.
///  - After a failed commit it is not known whether it happened: what it touched is read again before it is used.
library;

import 'dart:async';
import 'dart:convert';
import 'dart:isolate';
import 'dart:math';
import 'dart:typed_data';

import 'package:pinenacl/ed25519.dart' as ed;

import 'double_ratchet.dart';
import 'ed25519_strict.dart';
import 'hkdf.dart' show sha256;
import 'identity_admission.dart';
import 'identity_binding.dart';
import 'identity_binding_exception.dart';
import 'identity_bytes.dart' show bytesToHexLower, constantTimeEquals;
import 'lanes.dart';
import 'logger.dart';
import 'prekey_bundle.dart';
import 'sealed_sender.dart'
    show
        SealedSenderService,
        SealedTimeWindows,
        SealingIdentity,
        UnsealedMessage;
import 'session_store_file.dart';
import 'signal_peer_state.dart';
import 'signal_state_records.dart';
import 'signal_state_store.dart';
import 'trusted_time.dart';
import 'verified_identity_store.dart';
import 'x25519.dart';
import 'x3dh.dart';

/// Pure-Dart implementation of the Signal Protocol over pinenacl: X25519,
/// Ed25519, XSalsa20-Poly1305, HMAC-SHA256.
///
/// ## Where the state is
///
/// With a [SignalStateStore] the store is the original and this object a copy
/// of it: a step of the ratchet is in the store before the function that made
/// it returns, so a ciphertext or a plaintext never gets ahead of the state it
/// came from. The identity keys are not in the store — keep them in secure
/// storage and give them back at each start ([setIdentityKeyPair],
/// [setSigningKey], [setRegistrationId], then [bindIdentity]).
///
/// Without one the state is in memory only, and [saveSessionStore] /
/// [loadSessionStore] keep it in one encrypted file. Then the CALLER keeps the
/// order: save after [encryptMessage] and before the ciphertext is sent, and
/// after [decryptMessage] and before the message is acknowledged.
///
/// ## Refused messages change nothing
///
/// [DoubleRatchetSession.decrypt] moves the ratchet before the AEAD check. Here
/// every attempt runs on a copy, which takes the place of the session only
/// after the message opened. Callers that use [DoubleRatchetSession] without
/// this service must do the same (see that class).
class SignalProtocolService {
  /// [identityStore] must be a persistent [VerifiedIdentityStore] in production
  /// (records, latches and latch keys); [InMemoryVerifiedIdentityStore] is for
  /// tests and tools only.
  ///
  /// [stateStore]: where the state is kept; null: in memory, with the file API.
  ///
  /// [sealedWindows] must be the same windows the caller gives its
  /// [SealedSenderService]. [baseKeyRetention] defaults to twice their
  /// [SealedTimeWindows.maxWindow] (16 days with the defaults); a shorter one
  /// is refused with [ArgumentError]. A wider window at the
  /// [SealedSenderService] reopens the gap the retention closes.
  /// [openedJournal] bounds the opened journal (see [openedFor]); its lifetime
  /// defaults to [SealedTimeWindows.maxWindow].
  ///
  /// Ages are measured with [TrustedTime]: nothing is deleted by age before
  /// [TrustedTime.sawServer] was called in this run.
  SignalProtocolService({
    required VerifiedIdentityStore identityStore,
    SignalStateStore? stateStore,
    SealedTimeWindows sealedWindows = const SealedTimeWindows(),
    Duration? baseKeyRetention,
    OpenedJournalLimits openedJournal = const OpenedJournalLimits(),
  })  : _identityStore = identityStore,
        _store = stateStore ?? _NoStateStore(),
        _sealedWindows = sealedWindows.frozen(),
        _ages = SignalAges(sealedWindows,
            baseKey: baseKeyRetention, opened: openedJournal.lifetime),
        _journalLimits = openedJournal {
    openedJournal.validate();
  }

  /// Every session goes through identity admission — there is no configuration
  /// without it.
  final VerifiedIdentityStore _identityStore;
  final SignalStateStore _store;
  final SealedTimeWindows _sealedWindows;
  final SignalAges _ages;
  final OpenedJournalLimits _journalLimits;

  /// The state is in memory, and in the caller's file.
  bool get _fileMode => _store is _NoStateStore;

  /// The Identity Binding v1 store.
  VerifiedIdentityStore get identityStore => _identityStore;

  /// The Sealed Sender windows given to the constructor.
  SealedTimeWindows get sealedWindows => _sealedWindows;

  /// How long the base key of an incoming prekey message is kept: a replay of
  /// the message within it never makes another session. The Sealed Sender
  /// timestamp check is symmetric (|t0 - ts| <= W at receipt t0), so a replay
  /// passes the window until ts + W <= t0 + 2W. A transport without such a
  /// window must refuse prekey messages older than half this retention itself.
  Duration get baseKeyRetention => _ages.baseKey;

  /// How long an entry of the opened journal is kept.
  Duration get openedJournalLifetime => _ages.opened;

  // ---------------------------------------------------------------------------
  // State: what the store holds
  // ---------------------------------------------------------------------------

  final Map<String, PeerState> _peers = {};
  final Map<int, SignedPreKeyRecord> _signedPreKeys = {};
  final Map<int, OneTimePreKeyRecord> _oneTimePreKeys = {};
  List<PreKeyBatch> _batches = const [];
  final Map<String, OpenedPlaintext> _opened = {};
  int _openedBytes = 0;

  /// The identity public key (hex) the records belong to.
  String? _storedIdentity;

  final OperationGate _gate = OperationGate();
  final OperationLanes _peerLanes = OperationLanes(LockRank.peer);
  final OperationLanes _preKeyLane = OperationLanes(LockRank.prekeys);

  /// Accounts and one-time prekeys of a commit that failed: read again before
  /// they are used.
  final Set<String> _unreadPeers = {};
  final Set<int> _unreadOneTimePreKeys = {};

  /// False: the store is read (again) before the next operation.
  bool _loaded = false;
  bool _closed = false;
  Future<void>? _loading;

  /// Changes of the state in memory, and how many of them the file has.
  int _changes = 0;
  int _savedChanges = 0;

  /// Whether the state was read. The getters that answer at once
  /// ([hasOneTimePreKey], [hasAnySignedPreKey], [signedPreKeyPublicKey],
  /// [lastSignedPreKeyAcceptedAt], [getRemoteIdentityKey],
  /// [signedPreKeyToSendAgain], [oneTimePreKeysToSendAgain]) know nothing
  /// before it.
  bool get isLoaded => _loaded;

  /// Read the state store, once; a failed attempt is tried again by the next
  /// call. Every operation waits for it; call it at the start of the
  /// application to have the getters answer. Throws [SignalNotReady].
  Future<void> load() async {
    if (_closed) throw const SignalNotReady();
    if (_loaded) return;
    final running = _loading ??= _gate.alone(_loadAll);
    try {
      await running;
    } finally {
      if (identical(_loading, running)) _loading = null;
    }
  }

  Future<void> _loadAll() async {
    if (_loaded) return;
    final List<StateRecord> rows;
    try {
      rows = await _store.loadAll();
    } catch (e) {
      throw SignalNotReady(e);
    }
    final bad = _takeIn(rows);
    _loaded = true;
    debugPrint('[SignalProtocolService] state read: ${_peers.length} accounts, '
        '${_oneTimePreKeys.length} one-time prekeys, '
        '$bad record(s) did not parse');
  }

  /// Memory becomes what [rows] say. Returns how many of them did not parse.
  int _takeIn(Iterable<StateRecord> rows) {
    _forgetRecords();
    var bad = 0;
    final byPeer = <String, List<StateRecord>>{};
    final opened = <(String, OpenedPlaintext)>[];
    for (final r in rows) {
      try {
        switch (r.kind) {
          case StateKind.session ||
                StateKind.archive ||
                StateKind.base ||
                StateKind.remote:
            (byPeer[r.peer!] ??= []).add(r);
          case StateKind.spk:
            final id = int.parse(r.key);
            _signedPreKeys[id] = SignedPreKeyRecord.decode(id, r.value);
          case StateKind.opk:
            final id = int.parse(r.key);
            _oneTimePreKeys[id] = OneTimePreKeyRecord.decode(id, r.value);
          case StateKind.opened when !_openedGone.contains(r.key):
            opened.add((r.key, OpenedPlaintext.decode(r.value)));
          case StateKind.meta when r.key == preKeyBatchesKey:
            _batches = PreKeyBatch.decodeAll(r.value);
          case StateKind.meta when r.key == identityKeyName:
            _storedIdentity = r.value;
        }
      } catch (_) {
        bad++;
      }
    }
    for (final e in byPeer.entries) {
      final (state, n) = PeerState.decode(e.value);
      _peers[e.key] = state;
      bad += n;
    }
    _states = _peers.values.fold(0, (n, p) => n + p.states);
    opened.sort((a, b) => a.$2.at.ms.compareTo(b.$2.at.ms));
    for (final (key, value) in opened) {
      _keepOpened(key, value);
    }
    return bad;
  }

  void _forgetRecords() {
    _peers.clear();
    _states = 0;
    _signedPreKeys.clear();
    _oneTimePreKeys.clear();
    _batches = const [];
    _opened.keys.toList().forEach(_dropOpened);
    _unreadPeers.clear();
    _unreadOneTimePreKeys.clear();
    _storedIdentity = null;
  }

  /// Refuse every later operation: the state of this account is being erased.
  /// Waits for the running ones.
  Future<void> close() async {
    _closed = true;
    await _gate.alone(() async => _store.raiseGeneration());
  }

  /// [body] inside the gate, with the state read. [clearIdentity] and a commit
  /// that failed can ask for another read between the read and the gate.
  Future<T> _whenLoaded<T>(
      Future<(T,)?> Function(Future<(T,)?> Function() entered) enter,
      Future<T> Function() body) async {
    for (;;) {
      await load();
      final done = await enter(() async {
        if (_closed) throw const SignalNotReady();
        return _loaded ? (await body(),) : null;
      });
      if (done != null) return done.$1;
    }
  }

  Future<T> _shared<T>(Future<T> Function() body) =>
      _whenLoaded(_gate.shared, body);

  /// [body] with nothing else running.
  Future<T> _alone<T>(Future<T> Function() body) =>
      _whenLoaded(_gate.alone, () async {
        for (final peerId in _unreadPeers.toList()) {
          await _readPeer(peerId);
        }
        return body();
      });

  /// One operation with [peerId]: [body] changes a copy, which is committed,
  /// then published.
  Future<T> _withPeer<T>(
      String peerId, Future<T> Function(PeerWork work) body) async {
    final result = await _shared(() => _peerLanes.run(peerId, () async {
          if (_unreadPeers.contains(peerId)) await _readPeer(peerId);
          final work = PeerWork(peerId, _peers[peerId] ?? const PeerState(),
              _store.generation, _ages);
          try {
            final value = await body(work);
            await _commit(work);
            return value;
          } catch (_) {
            if (work.keepOnFailure) await _commit(work);
            rethrow;
          }
        }));
    _sweepWhenDue();
    return result;
  }

  Future<void> _readPeer(String peerId) async {
    final rows = await _store.loadPeer(peerId);
    final (state, _) =
        PeerState.decode(rows.where((r) => r.kind != StateKind.opened));
    _states += state.states - (_peers[peerId]?.states ?? 0);
    _peers[peerId] = state;
    for (final r in rows) {
      if (r.kind != StateKind.opened || _openedGone.contains(r.key)) continue;
      try {
        _keepOpened(r.key, OpenedPlaintext.decode(r.value));
      } catch (_) {
        // A record that does not parse is as good as none.
      }
    }
    _unreadPeers.remove(peerId);
  }

  /// Write [work] and publish it, once. Throws [SignalStoreUnavailable].
  Future<void> _commit(PeerWork work) async {
    if (work.committed) return;
    work.committed = true;
    work.tidy();
    if (!work.hasChanges) return;
    final batch = StateBatch();
    work.writeTo(batch);
    try {
      await _store.apply(batch, generation: work.generation);
    } catch (_) {
      _unreadPeers.add(work.peerId);
      _unreadOneTimePreKeys.addAll(work.spentOneTimePreKeys);
      rethrow;
    }
    _publish(work);
  }

  void _publish(PeerWork work) {
    final before = _peers[work.peerId]?.states ?? 0;
    final after = _peers[work.peerId] = work.result;
    _states += after.states - before;
    work.spentOneTimePreKeys.forEach(_oneTimePreKeys.remove);
    work.opened.forEach(_keepOpened);
    _changes++;
  }

  /// Write [batch], which is not about one account. When that fails, the whole
  /// state is read again.
  Future<void> _apply(StateBatch batch) async {
    if (batch.isEmpty) return;
    try {
      await _store.apply(batch, generation: _store.generation);
    } catch (_) {
      _loaded = false;
      rethrow;
    }
    _changes++;
  }

  // ---------------------------------------------------------------------------
  // Whole-store operations
  // ---------------------------------------------------------------------------

  /// Change every account of [works], in one commit.
  Future<void> _commitAll(Iterable<PeerWork> works, StateBatch batch) async {
    for (final work in works) {
      work.writeTo(batch);
    }
    await _apply(batch);
    works.forEach(_publish);
  }

  PeerWork _workOf(String peerId) =>
      PeerWork(peerId, _peers[peerId]!, _store.generation, _ages);

  /// The stored state belongs to the identity [publicKey] (X25519). That of
  /// another identity — sessions, opened plaintexts, prekeys: none of them
  /// opens anything any more — is removed. Returns whether it was.
  ///
  /// Call it at each start after [setIdentityKeyPair], and after a new identity
  /// was made.
  Future<bool> bindIdentity(Uint8List publicKey) => _alone(() async {
        final hex = bytesToHexLower(publicKey);
        if (_storedIdentity == hex) return false;
        final other = _storedIdentity != null;
        final batch = StateBatch()..put(StateKind.meta, identityKeyName, hex);
        if (other) {
          batch
            ..deletedKinds.addAll(const {
              StateKind.session, StateKind.archive, StateKind.base, //
              StateKind.opened, StateKind.spk, StateKind.opk,
            })
            ..delete(StateKind.meta, preKeyBatchesKey);
        }
        await _apply(batch);
        _storedIdentity = hex;
        if (other) {
          for (final e in _peers.entries.toList()) {
            _peers[e.key] = PeerState(identityKey: e.value.identityKey);
          }
          _states = 0;
          _clearOpened();
          _signedPreKeys.clear();
          _oneTimePreKeys.clear();
          _batches = const [];
          _store.raiseGeneration();
        }
        return other;
      });

  /// Remove all sessions and opened plaintexts, but keep the prekeys (they open
  /// incoming prekey messages) and the base keys of the first messages that
  /// were opened: a replay of one of them must not make a session again.
  Future<void> clearAllSessions() => _alone(() async {
        final works = [
          for (final peerId in _peers.keys) _workOf(peerId)..removeSessions(),
        ];
        await _commitAll(works.where((w) => w.hasChanges).toList(),
            StateBatch()..deletedKinds.add(StateKind.opened));
        _clearOpened();
        _store.raiseGeneration();
        debugPrint('[SignalProtocolService] All sessions cleared '
            '(prekeys and base keys kept)');
      });

  /// Drop this device's Signal identity, in memory and in the state store: the
  /// X25519 pair and the Ed25519 signing key (both zeroed), the registration
  /// id, every prekey, every session and the peer keys learned from them, our
  /// binding, and the key of the session-store file (zeroed).
  ///
  /// Call it when an account is deleted or switched on this install, or when
  /// the server refuses the identity key. Without it the next
  /// [generateIdentityKeyPair] makes a new X25519 key but keeps the Ed25519
  /// key held here, and the directory could link the two identities.
  ///
  /// The identity leaves memory before this returns; the rest once the
  /// operations that run are done — await it. Memory is cleared whatever
  /// happens to the store. Delete the session-store file and any copy of the
  /// keys in secure storage yourself. A [sealingIdentity] taken before throws
  /// [StateError] from now on. The [identityStore] (what is known about peers)
  /// is not touched.
  Future<void> clearIdentity() {
    _dropIdentityKeys();
    _storeEncryptionKey?.fillRange(0, 32, 0);
    _storeEncryptionKey = null;
    return _gate.alone(() async {
      _forgetRecords();
      _openedGone.clear();
      _provedIdentities.clear();
      _changes++;
      _store.raiseGeneration();
      if (!_closed) {
        // Read again: a store that could not be cleared must not be taken for
        // empty.
        _loaded = false;
        await _store.apply(
            StateBatch()
              ..deletedKinds.addAll(const {
                StateKind.session, StateKind.archive, StateKind.base, //
                StateKind.opened, StateKind.remote, StateKind.spk,
                StateKind.opk,
              })
              ..delete(StateKind.meta, preKeyBatchesKey)
              ..delete(StateKind.meta, identityKeyName),
            generation: _store.generation);
      }
      debugPrint('[SignalProtocolService] Identity cleared');
    });
  }

  /// Archive the sessions with every peer (see [archiveSession]) — for when
  /// this device learns that its peers may hold sessions it no longer matches.
  /// Returns how many peer devices had sessions.
  Future<int> archiveAllSessions() => _alone(() async {
        var n = 0;
        final works = <PeerWork>[];
        for (final peerId in _peers.keys) {
          final work = _workOf(peerId);
          for (final device in work.devices.toList()) {
            if (work.archive(device) > 0) n++;
          }
          if (work.hasChanges) works.add(work..tidy());
        }
        await _commitAll(works, StateBatch());
        return n;
      });

  // ---------------------------------------------------------------------------
  // Age and the device-wide limit
  // ---------------------------------------------------------------------------

  /// States kept under base keys, of all accounts.
  int _states = 0;

  final Stopwatch _sinceSweep = Stopwatch();
  bool _sweeping = false;
  static const Duration _sweepEvery = Duration(minutes: 10);

  void _sweepWhenDue() {
    if (_sweeping || _closed) return;
    final due = TrustedTime.serverKnown &&
        (!_sinceSweep.isRunning || _sinceSweep.elapsed >= _sweepEvery);
    if (!due && _states <= SignalLimits.statesPerDevice) return;
    _sweeping = true;
    // Not part of the caller's operation.
    Zone.root.run(() => unawaited(() async {
          try {
            await sweep();
          } catch (e) {
            debugPrint(
                '[SignalProtocolService] sweep put off: ${e.runtimeType}');
          } finally {
            _sweeping = false;
          }
        }()));
  }

  /// What goes by age, everywhere: archived sessions, base keys, skipped keys,
  /// opened plaintexts, superseded signed prekeys. And the device-wide limit of
  /// kept states: accounts that were not chosen
  /// ([VerifiedIdentityStore.isVouched]) lose theirs first, then those that
  /// have the most.
  ///
  /// It runs by itself after an operation, at most every ten minutes once the
  /// server's time is known ([TrustedTime]).
  Future<void> sweep() => _alone(() async {
        final works = {
          for (final peerId in _peers.keys)
            peerId: _workOf(peerId)..tidy(all: true),
        };
        var states = works.values.fold(0, (n, w) => n + w.result.states);
        if (states > SignalLimits.statesPerDevice) {
          final kept = <String, List<BaseKeyRecord>>{
            for (final w in works.values)
              w.peerId: [
                for (final b in w.result.bases.values)
                  if (b.session != null) b,
              ]..sort((a, b) => a.at.ms.compareTo(b.at.ms)),
          }..removeWhere((_, l) => l.isEmpty);
          final vouched = {
            for (final peerId in kept.keys)
              peerId: await _identityStore.isVouched(peerId),
          };
          for (; states > SignalLimits.statesPerDevice; states--) {
            final from = kept.keys.reduce((a, b) => vouched[a] != vouched[b]
                ? (vouched[a]! ? b : a)
                : (kept[a]!.length >= kept[b]!.length ? a : b));
            works[from]!.putBase(kept[from]!.removeAt(0).withSession(null));
            if (kept[from]!.isEmpty) kept.remove(from);
          }
        }
        final batch = StateBatch();
        final openedGone = <String>[];
        final openedDated = <String, (OpenedPlaintext, OpenedPlaintext)>{};
        for (final MapEntry(:key, :value) in _opened.entries) {
          final at = value.at.settled();
          if (at.olderThan(_ages.opened)) {
            openedGone.add(key);
            batch.delete(StateKind.opened, key);
          } else if (!identical(at, value.at)) {
            final dated = OpenedPlaintext(value.plaintext, at);
            openedDated[key] = (value, dated);
            batch.put(StateKind.opened, key, dated.encode());
          }
        }
        await _commitAll(
            works.values.where((w) => w.hasChanges).toList(), batch);
        openedGone.forEach(_dropOpened);
        openedDated.forEach((key, change) {
          // forgetOpened() takes no lock: an entry that went meanwhile stays
          // gone. Its row, written again here, goes when this is done: the
          // deletion waits for the gate.
          if (identical(_opened[key], change.$1)) _opened[key] = change.$2;
        });
        await _preKeyLane.run('', _retireLocked);
        if (TrustedTime.serverKnown) {
          _sinceSweep
            ..reset()
            ..start();
        }
      });

  // ---------------------------------------------------------------------------
  // This device's identity
  // ---------------------------------------------------------------------------

  /// Local identity key pair (X25519).
  X25519KeyPair? _identityKeyPair;

  /// Ed25519 identity key seed (for signing prekeys).
  Uint8List? _identitySigningKeySeed;

  /// Ed25519 identity public key (for prekey bundle).
  Uint8List? _identityVerifyKey;

  /// Registration ID for this device.
  int? _registrationId;

  static final _rng = Random.secure();

  /// Whether an identity key pair has been loaded or generated.
  bool get hasIdentityKey => _identityKeyPair != null;

  /// X25519 identity public key (for comparison).
  Uint8List? get identityPublicKey {
    final pair = _identityKeyPair;
    return pair == null ? null : Uint8List.fromList(pair.publicKey);
  }

  /// This device's identity for Sealed Sender seal / unseal — its public key
  /// and DH with it. No getter hands out the private key: it is returned once
  /// by [generateIdentityKeyPair], for the caller's secure storage, and by
  /// [loadSessionStore] when a file is moved into a state store. Null before
  /// the identity exists.
  SealingIdentity? get sealingIdentity {
    final pair = _identityKeyPair;
    return pair == null ? null : _ServiceSealingIdentity(pair);
  }

  /// Get a remote peer's X25519 identity public key (learned during session
  /// creation), for Sealed Sender seal().
  Uint8List? getRemoteIdentityKey(String recipientId) =>
      _peers[recipientId]?.identityKey;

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
  /// keys are copied. With a state store, call [bindIdentity] after it.
  void setIdentityKeyPair(Uint8List publicKey, Uint8List privateKey) {
    _identityKeyPair = X25519KeyPair(
      publicKey: Uint8List.fromList(publicKey),
      privateKey: Uint8List.fromList(privateKey),
    );
    _changes++;
  }

  /// Restore registration ID from external storage.
  void setRegistrationId(int id) {
    _registrationId = id;
    _changes++;
  }

  /// Forget the identity keys (zeroed), the registration id and our binding in
  /// memory only: secure storage did not take them, and an identity that is
  /// only here must not be used — the next start would make another. The stored
  /// state is untouched, unlike with [clearIdentity]. For use with a state
  /// store.
  void forgetUnstoredIdentity() {
    _dropIdentityKeys();
    _changes++;
  }

  void _dropIdentityKeys() {
    final pair = _identityKeyPair;
    pair?.privateKey.fillRange(0, pair.privateKey.length, 0);
    _identityKeyPair = null;
    final seed = _identitySigningKeySeed;
    seed?.fillRange(0, seed.length, 0);
    _identitySigningKeySeed = null;
    _identityVerifyKey = null;
    _registrationId = null;
    _localBinding = null;
  }

  /// Generate Ed25519 signing key ONLY if missing. Does NOT touch the X25519
  /// identity.
  void generateSigningKeyIfMissing() {
    if (_identitySigningKeySeed != null) return;
    final signingKey = ed.SigningKey.generate();
    _identitySigningKeySeed = Uint8List.fromList(signingKey.seed);
    _identityVerifyKey = Uint8List.fromList(signingKey.verifyKey.toList());
    _registrationId ??= _rng.nextInt(0xFFFF);
    _changes++;
  }

  /// Generate a new X25519 identity key pair.
  /// Also generates an Ed25519 signing key for prekey signatures, unless one is
  /// held (see [clearIdentity]).
  ///
  /// Returns { 'publicKey': Uint8List, 'privateKey': Uint8List }. With a state
  /// store, keep them — and [signingKeySeed], [verifyKey], [registrationId] —
  /// in secure storage, then call [bindIdentity].
  Future<Map<String, dynamic>> generateIdentityKeyPair() async {
    final pair = _identityKeyPair = X25519KeyPair.generate();
    _changes++;
    generateSigningKeyIfMissing();
    _registrationId ??= _rng.nextInt(0xFFFF);
    return {
      'publicKey': Uint8List.fromList(pair.publicKey),
      'privateKey': Uint8List.fromList(pair.privateKey),
    };
  }

  /// Set the Ed25519 signing key seed from the caller's identity layer. Both
  /// keys are copied.
  void setSigningKey(Uint8List ed25519Seed, Uint8List ed25519PublicKey) {
    _identitySigningKeySeed = Uint8List.fromList(ed25519Seed);
    _identityVerifyKey = Uint8List.fromList(ed25519PublicKey);
    _changes++;
  }

  /// The identity keys. Asked for where they are used and not before:
  /// [clearIdentity] can come while an operation waits.
  (X25519KeyPair, Uint8List) _ensureIdentity() {
    final pair = _identityKeyPair, seed = _identitySigningKeySeed;
    if (pair == null) {
      throw const SignalProtocolException(
        'Identity key pair not generated. Call generateIdentityKeyPair() first.',
      );
    }
    if (seed == null) {
      throw const SignalProtocolException(
        'Ed25519 signing key not set. Call setSigningKey() or '
        'generateIdentityKeyPair() first.',
      );
    }
    return (pair, seed);
  }

  // ---------------------------------------------------------------------------
  // Prekeys
  // ---------------------------------------------------------------------------

  /// One operation on this device's prekeys.
  Future<T> _withPreKeys<T>(Future<T> Function() body) =>
      _shared(() => _preKeyLane.run('', () async {
            await _readOneTimePreKeys();
            return body();
          }));

  /// One-time prekeys of a commit that failed: those that are gone from the
  /// store are spent.
  Future<void> _readOneTimePreKeys() async {
    if (_unreadOneTimePreKeys.isEmpty) return;
    final ids = _unreadOneTimePreKeys.toSet();
    final rows = await _store.loadKeys(StateKind.opk, ids.map((i) => '$i'));
    final there = {for (final r in rows) int.parse(r.key)};
    for (final id in ids) {
      if (!there.contains(id)) _oneTimePreKeys.remove(id);
    }
    _unreadOneTimePreKeys.removeAll(ids);
  }

  static const Duration _spkRetireAfter = Duration(days: 30);

  /// Generate a signed pre-key with the given [keyId], stored when this returns
  /// (in the state store; without one, save the file before you upload it).
  /// Give each new key a higher id: the highest is the current one.
  /// Returns { 'keyId': int, 'publicKey': Uint8List, 'signature': Uint8List }.
  Future<Map<String, dynamic>> generateSignedPreKey(int keyId) =>
      _withPreKeys(() async {
        final spk =
            PreKeyGenerator.generateSignedPreKey(keyId, _ensureIdentity().$2);
        final record = SignedPreKeyRecord(spk);
        await _apply(
            StateBatch()..put(StateKind.spk, '$keyId', record.encode()));
        _signedPreKeys[keyId] = record;
        return _signedPreKeyJson(spk);
      });

  static Map<String, dynamic> _signedPreKeyJson(SignedPreKey spk) => {
        'keyId': spk.keyId,
        'publicKey': Uint8List.fromList(spk.publicKey),
        'signature': Uint8List.fromList(spk.signature),
      };

  /// The newest signed prekey, when the server never accepted it (an upload
  /// without an answer): send it again instead of making one more. Null when
  /// there is none, or when another signing key made it.
  Map<String, dynamic>? get signedPreKeyToSendAgain {
    final verifyKey = _identityVerifyKey;
    if (_signedPreKeys.isEmpty || verifyKey == null) return null;
    final newest = _signedPreKeys[_signedPreKeys.keys.reduce(max)]!;
    if (newest.acceptedAtMs != null || newest.supersededAt != null) return null;
    final ours = verifyEd25519Strict(
        verifyKey, newest.key.publicKey, newest.key.signature);
    return ours ? _signedPreKeyJson(newest.key) : null;
  }

  /// Generate a batch of one-time pre-keys starting from [startId], stored when
  /// this returns (in the state store; without one, save the file before you
  /// upload them). An id is never used twice.
  ///
  /// Perf: ~7.9s for 100 keys on a mid-range phone. Offloaded to a background
  /// isolate via [Isolate.run] so the calling isolate stays responsive.
  Future<OneTimePreKeyBatch> generateOneTimePreKeys(
      int startId, int count) async {
    final keys = await _newOneTimePreKeys(startId, count);
    return _withPreKeys(() async {
      final id = _batches.fold(PreKeyBatch.none, (n, b) => max(n, b.id)) + 1;
      final batches = [
        ..._batches,
        PreKeyBatch(id, PreKeyBatchState.unconfirmed),
      ];
      final batch = StateBatch()
        ..put(StateKind.meta, preKeyBatchesKey, PreKeyBatch.encodeAll(batches));
      final records = [for (final key in keys) OneTimePreKeyRecord(key, id)];
      for (final r in records) {
        batch.put(StateKind.opk, '${r.key.keyId}', r.encode());
      }
      await _apply(batch);
      _batches = batches;
      for (final r in records) {
        _oneTimePreKeys[r.key.keyId] = r;
      }
      return OneTimePreKeyBatch._(id, records);
    });
  }

  /// Static: the closure that goes to the isolate must not hold the service.
  static Future<List<OneTimePreKey>> _newOneTimePreKeys(
          int startId, int count) =>
      Isolate.run(() => generateOneTimePreKeysIsolateWorker((startId, count)));

  /// The batch to send again instead of making one: the newest, when the server
  /// refused it (it does not have it), or when [SignalLimits.unansweredBatches]
  /// have no answer. Null: make one.
  OneTimePreKeyBatch? get oneTimePreKeysToSendAgain {
    final newest = _batches.lastOrNull;
    if (newest == null) return null;
    final unanswered =
        _batches.where((b) => b.state == PreKeyBatchState.unconfirmed).length;
    final again = newest.state == PreKeyBatchState.refused ||
        (newest.state == PreKeyBatchState.unconfirmed &&
            unanswered >= SignalLimits.unansweredBatches);
    if (!again) return null;
    final records = [
      for (final r in _oneTimePreKeys.values)
        if (r.batch == newest.id) r,
    ]..sort((a, b) => a.key.keyId.compareTo(b.key.keyId));
    return records.isEmpty ? null : OneTimePreKeyBatch._(newest.id, records);
  }

  /// The server answered an upload of signed prekey [signedPreKeyId] and of the
  /// one-time prekeys [batch] ([OneTimePreKeyBatch.id]; none: null). Without an
  /// answer call nothing: the server may have them.
  ///
  /// [accepted]: the signed prekeys before it are superseded
  /// ([retireSignedPreKeys]), and the batches before [batch] replaced — this
  /// expects a server that drops the unused one-time prekeys of an account when
  /// it takes a new batch. A key of a replaced batch can still be in a message
  /// on its way: the newest [SignalLimits.replacedPreKeys] of them stay.
  Future<void> preKeysAnswered(
          {required int signedPreKeyId, int? batch, required bool accepted}) =>
      _withPreKeys(() async {
        final changes = StateBatch();
        final signed = <int, SignedPreKeyRecord>{};
        if (accepted) {
          final now = Stamp.now();
          for (final r in _signedPreKeys.values) {
            final id = r.key.keyId;
            if (id == signedPreKeyId) {
              // The current one again, whatever was before.
              signed[id] = SignedPreKeyRecord(r.key, acceptedAtMs: now.ms);
            } else if (r.supersededAt == null) {
              signed[id] = SignedPreKeyRecord(r.key,
                  acceptedAtMs: r.acceptedAtMs, supersededAt: now);
            }
          }
          signed.forEach(
              (id, r) => changes.put(StateKind.spk, '$id', r.encode()));
        }
        var batches = _batches;
        var gone = const <int>[];
        if (batch != null) {
          batches = [
            for (final b in _batches)
              if (b.id == batch)
                PreKeyBatch(
                    b.id,
                    accepted
                        ? PreKeyBatchState.confirmed
                        : PreKeyBatchState.refused)
              else if (accepted && b.id < batch)
                PreKeyBatch(b.id, PreKeyBatchState.replaced)
              else
                b,
          ];
          final replaced = {
            for (final b in batches)
              if (b.state == PreKeyBatchState.replaced) b.id,
          };
          final old = [
            for (final r in _oneTimePreKeys.values)
              if (replaced.contains(r.batch)) r.key.keyId,
          ]..sort();
          if (old.length > SignalLimits.replacedPreKeys) {
            gone = old.sublist(0, old.length - SignalLimits.replacedPreKeys);
          }
          final goneIds = gone.toSet();
          final left = {
            for (final r in _oneTimePreKeys.values)
              if (!goneIds.contains(r.key.keyId)) r.batch,
          };
          batches = [
            for (final b in batches)
              if (b.state != PreKeyBatchState.replaced || left.contains(b.id))
                b,
          ];
          for (final id in gone) {
            changes.delete(StateKind.opk, '$id');
          }
          changes.put(
              StateKind.meta, preKeyBatchesKey, PreKeyBatch.encodeAll(batches));
        }
        await _apply(changes);
        _signedPreKeys.addAll(signed);
        _batches = batches;
        gone.forEach(_oneTimePreKeys.remove);
      });

  /// Delete the private keys of signed prekeys superseded more than 30 days
  /// ago (by [TrustedTime]). Without it every old private key stays, and a
  /// recorded first message without a one-time prekey plus a later device
  /// extraction would open. Returns how many went. [sweep] does it too.
  Future<int> retireSignedPreKeys() => _withPreKeys(_retireLocked);

  Future<int> _retireLocked() async {
    final batch = StateBatch();
    final gone = <int>[], dated = <int, SignedPreKeyRecord>{};
    for (final r in _signedPreKeys.values) {
      final superseded = r.supersededAt;
      if (superseded == null) continue;
      final id = r.key.keyId;
      final at = superseded.settled();
      if (at.olderThan(_spkRetireAfter)) {
        gone.add(id);
        batch.delete(StateKind.spk, '$id');
      } else if (!identical(at, superseded)) {
        final record = dated[id] = SignedPreKeyRecord(r.key,
            acceptedAtMs: r.acceptedAtMs, supersededAt: at);
        batch.put(StateKind.spk, '$id', record.encode());
      }
    }
    await _apply(batch);
    gone.forEach(_signedPreKeys.remove);
    _signedPreKeys.addAll(dated);
    return gone.length;
  }

  /// When the newest accepted signed prekey was accepted (null: none
  /// recorded). Callers rotate the signed prekey when this is older than their
  /// rotation period (7 days is common).
  DateTime? get lastSignedPreKeyAcceptedAt {
    final times = [
      for (final r in _signedPreKeys.values)
        if (r.acceptedAtMs != null) r.acceptedAtMs!,
    ];
    return times.isEmpty
        ? null
        : DateTime.fromMillisecondsSinceEpoch(times.reduce(max));
  }

  /// Public key of the locally-held signed prekey [keyId], or `null` if we do
  /// not hold its private key.
  ///
  /// Used for signed-prekey self-heal: on startup the caller compares the
  /// signed prekey its server currently ADVERTISES (id + public key) against
  /// the local store. If the local store lacks that exact public key, the
  /// device is advertising a prekey it can no longer decrypt with, and every
  /// first message of a new contact fails ([signedPreKeyNotHeldCode]). The
  /// caller should then generate + persist + re-advertise a fresh signed
  /// prekey. Compare by public key, not id, so a same-id / different-key
  /// collision is also caught.
  Uint8List? signedPreKeyPublicKey(int keyId) =>
      _signedPreKeys[keyId]?.key.publicKey;

  /// Whether any signed prekey private key is held locally. Fallback signal
  /// for signed-prekey self-heal when the server cannot report which signed
  /// prekey it advertises.
  bool get hasAnySignedPreKey => _signedPreKeys.isNotEmpty;

  /// Whether the one-time prekey [keyId] is still held. It goes only when the
  /// first message that used it decrypts — a junk prekey message naming it
  /// does not burn it.
  bool hasOneTimePreKey(int keyId) => _oneTimePreKeys.containsKey(keyId);

  /// Build a PreKey bundle suitable for uploading to the server, with the
  /// newest signed prekey (the highest id).
  Future<Map<String, dynamic>> getPreKeyBundle() => _shared(() async {
        final (pair, _) = _ensureIdentity();
        if (_signedPreKeys.isEmpty) {
          throw const SignalProtocolException(
            'No signed prekey available. Call generateSignedPreKey() first.',
          );
        }
        final verifyKey = _identityVerifyKey;
        return {
          'identityKey': Uint8List.fromList(pair.publicKey),
          'identityKeyEd25519':
              verifyKey == null ? null : Uint8List.fromList(verifyKey),
          'signedPreKey': _signedPreKeyJson(
              _signedPreKeys[_signedPreKeys.keys.reduce(max)]!.key),
          'registrationId': _registrationId,
        };
      });

  // ---------------------------------------------------------------------------
  // Opened journal
  // ---------------------------------------------------------------------------
  //
  // Plaintexts of messages opened but not handled yet, keyed by the hex of the
  // caller's key (with Sealed Sender, UnsealedMessage.recordKey). Written in the
  // same commit as the ratchet step that opened them; one goes when its result
  // is stored (forgetOpened), after its lifetime, or beyond OpenedJournalLimits
  // (oldest first). A dropped plaintext is zeroed.

  /// Rows to delete.
  final Set<String> _openedGone = {};
  bool _deletingOpened = false;

  /// Into memory: the row is in the store.
  void _keepOpened(String key, OpenedPlaintext value) {
    _openedGone.remove(key);
    _dropOpened(key);
    _opened[key] = value;
    _openedBytes += value.plaintext.length;
    while (_opened.length > _journalLimits.maxEntries ||
        _openedBytes > _journalLimits.maxBytes) {
      final oldest = _opened.keys.first;
      _dropOpened(oldest);
      _deleteOpenedRow(oldest);
    }
  }

  /// Out of memory, zeroed. Returns whether it was there.
  bool _dropOpened(String key) {
    final gone = _opened.remove(key);
    if (gone == null) return false;
    _openedBytes -= gone.plaintext.length;
    gone.plaintext.fillRange(0, gone.plaintext.length, 0);
    return true;
  }

  void _clearOpened() {
    _opened.keys.toList().forEach(_dropOpened);
    _openedGone.clear();
  }

  /// Delete the row soon, with others. A failed attempt is made up for by the
  /// next one; what is left when the process ends goes by its age.
  void _deleteOpenedRow(String key) {
    _openedGone.add(key);
    if (_deletingOpened) return;
    _deletingOpened = true;
    Zone.root.run(() => scheduleMicrotask(() async {
          try {
            await _gate.shared(() async {
              while (_openedGone.isNotEmpty && !_closed) {
                final gone = _openedGone.toList();
                final batch = StateBatch();
                for (final key in gone) {
                  batch.delete(StateKind.opened, key);
                }
                await _store.apply(batch, generation: _store.generation);
                _openedGone.removeAll(gone);
              }
            });
          } catch (e) {
            debugPrint('[SignalProtocolService] opened rows not deleted yet: '
                '${e.runtimeType}');
          } finally {
            _deletingOpened = false;
          }
        }));
  }

  /// The plaintext kept for [key] by `decryptMessage(keepOpenedAs: key)`, or
  /// null (never kept, forgotten, expired or pushed out). A copy.
  ///
  /// Ask it BEFORE [decryptMessage]: a plaintext here means an earlier delivery
  /// of this message was opened but its result never stored — use it,
  /// idempotently (the effect may have been applied once already), and do not
  /// decrypt again. Waits for the state, and reads again what a failed commit
  /// left unknown. Throws [SignalNotReady] or [SignalStoreUnavailable].
  Future<Uint8List?> openedFor(Uint8List key) => _shared(() async {
        for (final peerId in _unreadPeers.toList()) {
          await _peerLanes.run(peerId, () async {
            if (_unreadPeers.contains(peerId)) await _readPeer(peerId);
          });
        }
        final entry = _opened[bytesToHexLower(key)];
        if (entry == null || entry.at.olderThan(_ages.opened)) return null;
        return Uint8List.fromList(entry.plaintext);
      });

  /// The caller stored the result of [key]'s message: drop its kept plaintext.
  /// Call it on EVERY terminal branch (stored, refused after decrypt, payload
  /// unparseable), before recording the envelope consumed and acknowledging.
  /// Returns whether there was one in memory. Its row goes soon after.
  bool forgetOpened(Uint8List key) {
    final hex = bytesToHexLower(key);
    final held = _dropOpened(hex);
    // Not read yet: there may be a row.
    if (held || !_loaded) _deleteOpenedRow(hex);
    if (held) _changes++;
    return held;
  }

  // ---------------------------------------------------------------------------
  // Archiving
  // ---------------------------------------------------------------------------

  /// Archive all sessions for [recipientId]:[deviceId] instead of deleting
  /// them: they open in-flight messages of the old ratchet state for an hour,
  /// and those made from a first message of the peer go on under its base key
  /// after it. A fresh X3DH session can follow.
  Future<void> archiveSession(String recipientId, String deviceId) =>
      _withPeer(recipientId, (work) async => work.archive(deviceId));

  /// Archive the sessions with EVERY device of [recipientId] (see
  /// [archiveSession]) — for when the peer states that its sessions are gone
  /// and the device id it now uses is not known. Returns how many devices had
  /// sessions.
  Future<int> archiveSessionsOf(String recipientId) =>
      _withPeer(recipientId, (work) async {
        return work.devices
            .toList()
            .where((device) => work.archive(device) > 0)
            .length;
      });

  /// Delete every session with the given device: active, archived and kept for
  /// its first messages. The hashes of the base keys stay, so a replayed first
  /// message still makes no session.
  ///
  /// After it no message of the peer opens until THIS side starts a new session
  /// ([createSession], then a message): the peer goes on with the old one, and
  /// even its prekey messages under a known base key are refused.
  Future<void> deleteSession(String recipientId, String deviceId) =>
      _withPeer(recipientId, (work) async => work.removeSessions(deviceId));

  // ---------------------------------------------------------------------------
  // Identity Binding v1 — admission + bound-session enforcement
  // ---------------------------------------------------------------------------

  /// Mask sessionKey ("recipientId:deviceId") for log + exception messages so
  /// full identifiers do not leak into stack traces, crash reports, or device
  /// logs. Format: first 8 chars + "..." + last 4 chars.
  static String _maskSessionKey(String sessionKey) => sessionKey.length < 24
      ? '(masked)'
      : '${sessionKey.substring(0, 8)}...'
          '${sessionKey.substring(sessionKey.length - 4)}';

  /// The identity store could not be read or written: nothing is known, and
  /// nothing was decided. The text names the kind of the error only.
  static SignalProtocolException _identityStoreFailure(
          String peerId, Object e) =>
      SignalProtocolException(
        'Identity store failure for ${_maskSessionKey(peerId)} (transient): '
        '${e.runtimeType}',
        code: identityStoreTransientCode,
      );

  /// Send-side admission for the bundle of [peerId]:[deviceId].
  Future<AdmittedIdentity> _admitForSend({
    required String peerId,
    required String deviceId,
    required _Bundle bundle,
  }) async {
    final store = _identityStore;
    final admission = IdentityAdmission(store);
    try {
      if (bundle.bindingUnparseable) {
        throw admission.reject(peerId, IdentityBindingFailure.badFormat);
      }
      final binding = bundle.binding;
      if (binding == null) throw await admission.refuseUnbound(peerId);
      final account = bundle.accountPublicKey ??
          (await store.getFresh(peerId))?.accountPublicKey;
      if (account == null) {
        throw admission.reject(peerId, IdentityBindingFailure.badFormat);
      }
      return await admission.admitBound(
        peerId: peerId,
        deviceId: deviceId,
        identityKey: bundle.identityKey,
        ed25519: bundle.ed25519,
        accountPublicKey: account,
        epoch: binding.epoch,
        signature: binding.signature,
      );
    } on SignalProtocolException {
      rethrow;
    } catch (e) {
      throw _identityStoreFailure(peerId, e);
    }
  }

  /// Receive-side admission for a PreKey message: the embedded binding,
  /// verified offline. A prekey message without one is refused at once
  /// (downgrade when the sender is latched, else bindingRequired) — asking an
  /// identity directory about the sender would tell its server whether this
  /// device knows that account. Never leaves the process. [commit]: false only
  /// checks — the identity is recorded once the message opened.
  Future<AdmittedIdentity> _admitForReceive({
    required String peerId,
    required String sessionDeviceId,
    required String? envelopeDeviceId,
    required _PreKeyMessageData parsed,
    required bool commit,
  }) async {
    final admission = IdentityAdmission(_identityStore);
    try {
      if (parsed.bindingUnparseable) {
        throw admission.reject(peerId, IdentityBindingFailure.badFormat);
      }
      final emb = parsed.binding;
      if (emb == null) throw await admission.refuseUnbound(peerId);
      // The binding must name the device whose session this becomes, and the
      // device the envelope / sealed certificate names when the transport
      // carries one.
      if (emb.deviceId != sessionDeviceId ||
          (envelopeDeviceId != null &&
              envelopeDeviceId.isNotEmpty &&
              emb.deviceId != envelopeDeviceId)) {
        throw admission.reject(peerId, IdentityBindingFailure.deviceMismatch);
      }
      // The signature is checked over the X3DH HEADER IK: a header carrying
      // any IK other than the one the account signed fails here.
      return await admission.admitBound(
        peerId: peerId,
        deviceId: emb.deviceId,
        identityKey: parsed.identityKey,
        ed25519: emb.ed25519,
        accountPublicKey: emb.accountPublicKey,
        epoch: emb.epoch,
        signature: emb.signature,
        commit: commit,
      );
    } on SignalProtocolException {
      rethrow;
    } catch (e) {
      throw _identityStoreFailure(peerId, e);
    }
  }

  /// Accounts whose prekey message carried a binding that verified in this run,
  /// the identity key it named and its epoch.
  final Map<String, (Uint8List, int)> _provedIdentities = {};
  static const int _provedMax = 500;

  void _noteProved(String peerId, Uint8List identityKey, int epoch) {
    // A late message of an earlier identity does not replace the newer proof.
    if ((_provedIdentities[peerId]?.$2 ?? epoch) > epoch) return;
    _provedIdentities.remove(peerId);
    _provedIdentities[peerId] = (Uint8List.fromList(identityKey), epoch);
    if (_provedIdentities.length > _provedMax) {
      _provedIdentities.remove(_provedIdentities.keys.first);
    }
  }

  /// Whether the account [peerId] proved [identityKey] to this device in this
  /// run. An identity is recorded only once its first message opened: this
  /// says who a message that did not open is from.
  bool provedIdentity(String peerId, Uint8List identityKey) =>
      constantTimeEquals(_provedIdentities[peerId]?.$1, identityKey);

  /// Whether a failure to open a sealed message from [senderId], whose
  /// certificate (and static layer) named [certifiedIdentityKey], may be
  /// attributed to that account: when this device's record of it is bound to
  /// that identity key (constant time), or when a prekey message of the account
  /// proved that key in this run with a binding newer than the record (a first
  /// contact or a reinstall whose first message did not open). A bound record
  /// with another key (a reinstall whose old envelope came late, or a server's
  /// own key) and nothing at all are not attributed — do nothing in that
  /// account's name and record no consumed envelope.
  ///
  /// No network: a lookup would tell the server whether this device knows the
  /// account. A store that cannot be read is a transient
  /// [SignalProtocolException] ([identityStoreTransientCode]): do not
  /// acknowledge the message then.
  Future<bool> attributeFailure(
      String senderId, Uint8List certifiedIdentityKey) async {
    final VerifiedIdentityRecord? record;
    try {
      record = await _identityStore.getFresh(senderId);
    } catch (e) {
      throw _identityStoreFailure(senderId, e);
    }
    final bound = record != null && record.bound;
    if (bound && constantTimeEquals(record.identityKey, certifiedIdentityKey)) {
      return true;
    }
    return provedIdentity(senderId, certifiedIdentityKey) &&
        (!bound || _provedIdentities[senderId]!.$2 > record.epoch!);
  }

  /// If [peerId] is bound (Identity Binding v1), purge every session — active,
  /// archived, kept under a base key — whose remote IK differs from the bound
  /// IK, so it can never be used to encrypt or decrypt. Returns the purge
  /// count. When the identity store cannot be read it is not known which
  /// sessions may be used: a transient [SignalProtocolException]
  /// ([identityStoreTransientCode]).
  ///
  /// Called automatically by [hasSession], [encryptMessage] and
  /// [decryptMessage]; integrators may also call it after an out-of-band
  /// admission (e.g. [IdentityAdmission.admitDirectory]).
  Future<int> enforceBoundSessions(String peerId) =>
      _withPeer(peerId, _enforceBound);

  Future<int> _enforceBound(PeerWork work) async {
    if (work.result.isEmpty) return 0;
    try {
      final rec = await _identityStore.get(work.peerId);
      if (rec == null || !rec.bound || !work.hasNotMatching(rec.identityKey!)) {
        return 0;
      }
      // Destructive path: confirm against storage, not a cache — another
      // process / isolate may have accepted a newer bound identity.
      final fresh = await _identityStore.getFresh(work.peerId);
      if (fresh == null || !fresh.bound) return 0;
      return work.purgeNotMatching(fresh.identityKey!);
    } catch (e) {
      throw _identityStoreFailure(work.peerId, e);
    }
  }

  // ---------------------------------------------------------------------------
  // Session Management (X3DH)
  // ---------------------------------------------------------------------------

  /// Create a new session with [recipientId]:[deviceId] using the
  /// provided [preKeyBundle] fetched from the server. Returns whether one was
  /// made: false only with [unlessActive], when there is a session by now (the
  /// bundle was fetched meanwhile).
  ///
  /// Performs X3DH as the initiator (Alice). Fails closed if the remote
  /// Ed25519 identity key is missing (prevents MITM via bundle omission) and
  /// verifies the signed prekey signature (strict Ed25519). Then, BEFORE
  /// X3DH, identity admission. Bundle keys `identityBinding`
  /// ([IdentityBinding], parsed with [IdentityBinding.tryParseWire]),
  /// `identityBindingUnparseable` (bool) and `accountPublicKey` (Uint8List).
  /// A valid binding is verified and recorded (choose the device with
  /// [IdentityAdmission.selectDevice] when the server lists several); a
  /// bundle without a binding is refused (bindings are mandatory).
  ///
  /// Throws a [SignalProtocolException]: [badPreKeyBundleCode] when the bundle
  /// has a field missing, of the wrong type or length, a key X3DH refuses, or a
  /// signature that does not verify; [IdentityBindingInvalidException]
  /// (terminal: `bindingRequired`, `downgrade`, `signatureInvalid`, …);
  /// [identityStoreTransientCode].
  ///
  /// Admitting from a non-consuming identity directory first
  /// ([IdentityAdmission.admitDirectory]) avoids consuming a one-time prekey
  /// for a peer that will be refused.
  Future<bool> createSession({
    required String recipientId,
    required String deviceId,
    required Map<String, dynamic> preKeyBundle,
    bool unlessActive = false,
  }) async {
    assert(recipientId.isNotEmpty, 'recipientId must not be empty');
    assert(deviceId.isNotEmpty, 'deviceId must not be empty');
    _ensureIdentity();
    final bundle = _Bundle.parse(preKeyBundle);
    if (!verifyEd25519Strict(
        bundle.ed25519, bundle.signedPreKey, bundle.signedPreKeySignature)) {
      throw const SignalProtocolException(
          'Prekey bundle refused: the signature of the signed prekey does not '
          'verify',
          code: badPreKeyBundleCode);
    }

    return _withPeer(recipientId, (work) async {
      if (unlessActive) {
        await _enforceBound(work);
        if (work.sessionsWith(deviceId).isNotEmpty) return false;
      }
      // Identity Binding v1 admission BEFORE X3DH: a valid account-signed
      // binding is verified and recorded; a missing one is refused. The typed
      // failure propagates untouched.
      final admitted = await _admitForSend(
          peerId: recipientId, deviceId: deviceId, bundle: bundle);
      work.purgeNotMatching(admitted.identityKey);

      final (pair, _) = _ensureIdentity();
      final X3DHResult x3dhResult;
      try {
        x3dhResult = X3DH.initiateSession(
          identityKeyPrivate: pair.privateKey,
          remoteIdentityKey: bundle.identityKey,
          remoteSignedPreKey: bundle.signedPreKey,
          remoteOneTimePreKey: bundle.oneTimePreKey,
        );
      } catch (_) {
        throw const SignalProtocolException(
            'Prekey bundle refused: X3DH does not take one of its keys',
            code: badPreKeyBundleCode);
      }

      // Initialize Double Ratchet as sender
      final session = DoubleRatchetSession.initSender(
        x3dhResult.sharedSecret,
        bundle.signedPreKey,
      )
        // Prekey message metadata, until the peer answers.
        ..ephemeralPublicKey = x3dhResult.ephemeralPublicKey
        ..isPreKeySession = true
        ..preKeySignedPreKeyId = bundle.signedPreKeyId
        ..preKeyOneTimePreKeyId = bundle.oneTimePreKeyId
        ..remoteIdentityKey = Uint8List.fromList(bundle.identityKey);

      work
        ..setSessions(
            deviceId, [...work.sessionsWith(deviceId), session.toJson()])
        // The remote identity key, for Sealed Sender seal().
        ..identityKey = bundle.identityKey;
      debugPrint('[SignalProtocolService] Session created with '
          '${_maskSessionKey('$recipientId:$deviceId')} via X3DH');
      return true;
    });
  }

  /// Whether there is an active session with the device. One that does not
  /// match the peer's bound identity key does not count (it is purged here, so
  /// the caller re-runs X3DH).
  Future<bool> hasSession(String recipientId, String deviceId) =>
      _withPeer(recipientId, (work) async {
        await _enforceBound(work);
        return work.sessionsWith(deviceId).isNotEmpty;
      });

  // ---------------------------------------------------------------------------
  // Message Encryption / Decryption (Double Ratchet)
  // ---------------------------------------------------------------------------

  /// [session], which came from [before] (a new one: from nothing), as it is
  /// stored.
  SessionJson _stored(DoubleRatchetSession session, [SessionJson? before]) =>
      ageSkippedKeys(session.toJson(),
          before: before, lifetime: _ages.skippedKey);

  /// Encrypt [plaintext] for the session with [recipientId]:[deviceId].
  /// Returns { 'ciphertext': Uint8List, 'messageType': int }.
  ///
  /// messageType: 1 = normal ciphertext, 2 = pre-key message (first message).
  ///
  /// The step of the ratchet is in the state store when this returns: a
  /// ciphertext whose step could not be written never leaves. Without a state
  /// store, call [saveSessionStore] BEFORE you send the ciphertext, and do not
  /// send it when that returned false: after a crash the next message would use
  /// the same message key again, and the receiver drops it as a copy.
  ///
  /// PreKey (type-2) messages carry our [LocalIdentityBinding] (see
  /// [setLocalIdentityBinding]) while it covers the current identity keys.
  ///
  /// IMPORTANT: Never log the plaintext content.
  Future<Map<String, dynamic>> encryptMessage({
    required String recipientId,
    required String deviceId,
    required Uint8List plaintext,
  }) =>
      _withPeer(recipientId, (work) async {
        // Never encrypt on a session whose remote IK differs from the peer's
        // bound identity key.
        await _enforceBound(work);
        final sessions = work.sessionsWith(deviceId);
        if (sessions.isEmpty) {
          throw SignalProtocolException(
            'No session for ${_maskSessionKey('$recipientId:$deviceId')}. '
            'Call createSession() first.',
          );
        }
        // The most recently used session.
        final before = sessions.last;
        final session = DoubleRatchetSession.fromJson(before);
        final isPreKey = session.isPreKeySession;
        // A prekey message without our identity key is one nobody can read.
        final ikNow = isPreKey ? _ensureIdentity().$1.publicKey : null;
        final encrypted = session.encrypt(plaintext);
        work.setSessions(deviceId, [
          ...sessions.take(sessions.length - 1),
          _stored(session, before),
        ]);

        // Embed our account-signed binding in every PreKey message, but only
        // while it covers our CURRENT identity + Ed25519 keys.
        final local = _localBinding;
        final embedded = local != null &&
                constantTimeEquals(local.identityKey, ikNow) &&
                constantTimeEquals(local.ed25519, _identityVerifyKey)
            ? local.embedded
            : null;

        // Serialize the encrypted message into a transport format
        final payload = _serializeEncryptedMessage(
          encrypted,
          isPreKey: isPreKey,
          identityKey: ikNow,
          ephemeralKey: isPreKey ? session.ephemeralPublicKey : null,
          signedPreKeyId: isPreKey ? session.preKeySignedPreKeyId : null,
          oneTimePreKeyId: isPreKey ? session.preKeyOneTimePreKeyId : null,
          identityBinding: embedded,
        );

        // Do NOT clear the prekey state here. libsignal keeps emitting PreKey
        // (type-2) messages until the initiator DECRYPTS an inbound message
        // from the peer (proof the peer bootstrapped the session) — see
        // _clearPrekeyState, called when a session opened an inbound message.
        // Clearing after the first SEND made every later message type-1, so a
        // receive-first peer whose only bootstrap-capable (type-2) message was
        // lost could never establish the inbound session. Emitting the same
        // X3DH header repeatedly is safe: the receiver consumes the one-time
        // prekey exactly once and the send chain advances normally — only the
        // wire wrapper differs.

        return {
          'ciphertext': payload,
          'messageType': isPreKey ? 2 : 1,
        };
      });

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
  static void _clearPrekeyState(DoubleRatchetSession session) {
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
  /// The state it leaves — and, with [keepOpenedAs], the plaintext under that
  /// key ([openedFor]) — is in the state store when this returns. Without a
  /// state store, call [saveSessionStore] before you acknowledge the message.
  ///
  /// Identity Binding v1 — for type 2, BEFORE any new session is derived:
  ///  - the sender's embedded binding is verified offline: signature over
  ///    ([senderId], binding deviceId, epoch, X3DH header IK, binding Ed),
  ///    binding deviceId == [deviceId] and == [envelopeDeviceId] (the device
  ///    named by the envelope / sealed sender certificate — pass it whenever
  ///    the transport authenticates one), and the epoch latch. It is recorded
  ///    once the message opened;
  ///  - no embedded binding: refused at once (downgrade when the sender is
  ///    latched, else bindingRequired). There is no directory lookup on the
  ///    receive path: it would tell the server whether this device knows the
  ///    sender.
  /// For a bound sender, sessions whose remote IK differs from the bound IK
  /// are purged and never used.
  ///
  /// [keepOpenedAs] (with Sealed Sender, [UnsealedMessage.recordKey]): keep
  /// the plaintext in the opened journal under this key until [forgetOpened].
  /// Ask [openedFor] BEFORE this function.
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
  /// session, unless it says so:
  ///  - [DuplicateMessageException]: a copy of a message a session already
  ///    opened. Drop it.
  ///  - [MessageKeyEvictedException]: a message of a session whose skipped
  ///    key was dropped — lost on this device.
  ///  - [MessageGapException]: the message is more than [maxSkippedKeys]
  ///    ahead, and so is every later one of this session: this direction is
  ///    over. Start a new session from this side ([archiveSession],
  ///    [createSession], a message), within a rate limit.
  ///  - [DuplicatePreKeyMessageException]: a prekey message whose base key
  ///    already made a state (kept [baseKeyRetention] from its creation, across
  ///    LRU eviction, the archive and restarts) and that state did not open
  ///    it. `alreadySeen: true` — a plain copy, drop it; `false` — a real
  ///    message nobody can open: show it as lost, then call [refusalShown].
  ///  - [MalformedMessageException]: the message does not parse.
  ///  - [IdentityBindingInvalidException]: the sender's identity is refused.
  ///  - [identityStoreTransientCode], [SignalStoreUnavailable],
  ///    [SignalNotReady]: THIS DEVICE could not do its part. Nothing is known
  ///    about the message: do not acknowledge, record or report it; it comes
  ///    again.
  ///  - [signedPreKeyNotHeldCode]: the prekeys the server hands out for this
  ///    device are not the ones held here; upload new ones.
  ///  - [prekeyNotDecryptedCode], [noSessionOpensCode], any other
  ///    [SignalProtocolException]: no session could decrypt it.
  ///
  /// The one-time prekey a first message names is spent only once that message
  /// decrypted; from the prekey read to the commit nothing else uses the
  /// prekeys, so two first messages never make two sessions of one key.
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
    // The plaintext is written in the same commit as the ratchet state that
    // produced it, so the store never holds the one without the other.
    void keep(PeerWork work, Uint8List plaintext) {
      if (keepOpenedAs == null || plaintext.length > _journalLimits.maxBytes) {
        return;
      }
      work.opened[bytesToHexLower(keepOpenedAs)] =
          OpenedPlaintext(Uint8List.fromList(plaintext), Stamp.now());
    }

    final sessionKey = '$senderId:$deviceId';
    if (messageType != 2) {
      final encrypted = _parseNormalMessage(ciphertext, sessionKey);
      return _withPeer(senderId, (work) async {
        // A bound peer's sessions with a different remote IK are purged before
        // decrypting — never used.
        await _enforceBound(work);
        final why = _WhyNot();
        final plaintext = _openActive(
                work, deviceId, encrypted, certifiedIdentityKey, why) ??
            _openArchived(work, deviceId, encrypted, certifiedIdentityKey, why);
        if (plaintext == null) {
          why.throwIfKnown();
          throw SignalProtocolException(
            'No session in ${_maskSessionKey(sessionKey)} could decrypt the '
            'message (${work.sessionsWith(deviceId).length} active + '
            '${work.archivedWith(deviceId).length} archived sessions tried).',
            code: noSessionOpensCode,
          );
        }
        keep(work, plaintext);
        return plaintext;
      });
    }

    final parsed = _parsePreKeyMessage(ciphertext, sessionKey);
    // The X3DH initiator is the identity the transport certified (Sealed
    // Sender Step 9, enforced here as well as by resolveSealedMessageType).
    if (certifiedIdentityKey != null &&
        !constantTimeEquals(parsed.identityKey, certifiedIdentityKey)) {
      _notCertified();
    }
    return _withPeer(senderId, (work) async {
      Future<void> admit({required bool commit}) async {
        final admitted = await _admitForReceive(
          peerId: senderId,
          sessionDeviceId: deviceId,
          envelopeDeviceId: envelopeDeviceId,
          parsed: parsed,
          commit: commit,
        );
        if (commit) work.purgeNotMatching(admitted.identityKey);
      }

      await admit(commit: false);
      _noteProved(senderId, parsed.identityKey, parsed.binding!.epoch);

      final message = parsed.encryptedMessage;
      final digest = _messageDigest(message);
      final why = _WhyNot();
      // A state was already made from this base key — only it may open the
      // message; anything it cannot open is a duplicate (a replay, or a copy
      // after the ratchet moved on). Not "was this key used already": the
      // initiator keeps sending prekey messages with the same base key until
      // it hears back.
      final base = work.baseFor(parsed.ephemeralKey);
      // Only sessions with the identity this binding proved, whatever the
      // transport certifies.
      final plaintext = base != null
          ? _openWithBaseKey(work, base, message, digest, parsed.identityKey)
          : _openActive(work, deviceId, message, parsed.identityKey, why);
      if (plaintext != null) {
        await admit(commit: true);
        keep(work, plaintext);
        return plaintext;
      }

      if (work.baseKeyCount >= SignalLimits.baseKeysPerAccount) {
        throw const SignalProtocolException(
            'Too many first messages of one account',
            code: prekeyNotDecryptedCode);
      }

      // From reading the one-time prekey to the commit that spends it nothing
      // else uses the prekeys: two first messages cannot both make a session of
      // one key.
      return _preKeyLane.run('', () async {
        await _readOneTimePreKeys();
        // Persistent-PreKey reset-race guard: a re-sent type-2 can arrive after
        // this device archived the session AND its one-time prekey was already
        // spent by the first copy. The archive is asked before giving up, as
        // type-1 does.
        Future<Uint8List> fromArchiveOr(Object Function() failure) async {
          final plaintext =
              _openArchived(work, deviceId, message, parsed.identityKey, why);
          if (plaintext == null) {
            why.throwIfKnown();
            throw failure();
          }
          await admit(commit: true);
          keep(work, plaintext);
          return plaintext;
        }

        final DoubleRatchetSession session;
        try {
          session = _deriveReceivedSession(parsed);
        } catch (e) {
          return fromArchiveOr(() => e is SignalProtocolException
              ? e
              // X3DH refused a key of the header (a small-order point).
              : MalformedMessageException(
                  'Pre-key message for ${_maskSessionKey(sessionKey)} carries '
                  'an invalid X3DH key (${e.runtimeType})'));
        }
        final Uint8List plaintext;
        try {
          plaintext = session.decrypt(message);
        } catch (e) {
          // The new session was never kept, and its one-time prekey stays.
          why.note(e);
          return fromArchiveOr(() => SignalProtocolException(
                'Pre-key message for ${_maskSessionKey(sessionKey)} did not '
                'decrypt (a new session and every archived session tried)',
                code: prekeyNotDecryptedCode,
              ));
        }
        await admit(commit: true);
        work
          ..putBase(BaseKeyRecord(
            hash: baseKeyHash(parsed.ephemeralKey),
            point: baseKeyPoint(parsed.ephemeralKey),
            device: deviceId,
            at: Stamp.now(),
            seen: [digest],
          ))
          // Existing sessions are KEPT for in-flight messages of an older
          // shared secret.
          ..setSessions(
              deviceId, [...work.sessionsWith(deviceId), _stored(session)])
          ..identityKey = parsed.identityKey;
        final opkId = parsed.oneTimePreKeyId;
        if (opkId != null) work.spentOneTimePreKeys.add(opkId);
        keep(work, plaintext);
        await _commit(work);
        debugPrint('[SignalProtocolService] Session received from '
            '${_maskSessionKey(sessionKey)} via X3DH');
        return plaintext;
      });
    });
  }

  /// The session as receiver of [parsed]. Changes nothing: identity admission
  /// has run, and the one-time prekey is spent only by the commit of a first
  /// message that opened.
  DoubleRatchetSession _deriveReceivedSession(_PreKeyMessageData parsed) {
    final (pair, _) = _ensureIdentity();
    final spk = _signedPreKeys[parsed.signedPreKeyId]?.key;
    if (spk == null) {
      throw SignalProtocolException(
          'Signed prekey #${parsed.signedPreKeyId} of this message is not held',
          code: signedPreKeyNotHeldCode);
    }
    final opkId = parsed.oneTimePreKeyId;
    final opk = opkId == null ? null : _oneTimePreKeys[opkId]?.key;
    if (opkId != null && opk == null) {
      // Fail loud: the sender ran the 5-DH path. Going ahead without the
      // one-time prekey would run 4-DH, both sides would derive different
      // shared secrets and every message would stay undecryptable.
      throw SignalProtocolException(
          'One-time prekey #$opkId of this message is not held');
    }
    final sharedSecret = X3DH.receiveSession(
      identityKeyPrivate: pair.privateKey,
      signedPreKeyPrivate: spk.privateKey,
      oneTimePreKeyPrivate: opk?.privateKey,
      remoteIdentityKey: parsed.identityKey,
      remoteEphemeralKey: parsed.ephemeralKey,
    );
    return DoubleRatchetSession.initReceiver(
        sharedSecret, spk.privateKey, spk.publicKey)
      ..remoteIdentityKey = Uint8List.fromList(parsed.identityKey)
      ..remoteBaseKey = Uint8List.fromList(parsed.ephemeralKey);
  }

  /// Open [message] with a copy of [session]: the session after it and the
  /// plaintext, or null. A copy of a message this session opened is a
  /// [DuplicateMessageException]: no other session may open it, and it is no
  /// failure.
  ///
  /// Only a session established with [identityKey] is tried (constant time).
  /// Null: the transport authenticates none, and every session is eligible.
  (SessionJson, Uint8List)? _tryOpen(SessionJson session,
      EncryptedMessage message, Uint8List? identityKey, _WhyNot why) {
    final copy = DoubleRatchetSession.fromJson(session);
    if (identityKey != null &&
        !constantTimeEquals(copy.remoteIdentityKey, identityKey)) {
      return null;
    }
    try {
      final plaintext = copy.decrypt(message);
      _clearPrekeyState(copy);
      return (_stored(copy, session), plaintext);
    } on DuplicateMessageException {
      rethrow;
    } catch (e) {
      why.note(e);
      return null;
    }
  }

  /// Newest first; the session that opened it becomes the most recently used.
  Uint8List? _openActive(PeerWork work, String device, EncryptedMessage message,
      Uint8List? identityKey, _WhyNot why,
      {bool Function(SessionJson session)? only}) {
    final list = work.sessionsWith(device);
    for (var i = list.length - 1; i >= 0; i--) {
      if (only != null && !only(list[i])) continue;
      final result = _tryOpen(list[i], message, identityKey, why);
      if (result == null) continue;
      work.setSessions(
          device, [...list.take(i), ...list.skip(i + 1), result.$1]);
      return result.$2;
    }
    return null;
  }

  /// In-flight messages of a ratchet state archived since.
  Uint8List? _openArchived(PeerWork work, String device,
      EncryptedMessage message, Uint8List? identityKey, _WhyNot why,
      {bool Function(SessionJson session)? only}) {
    final list = work.archivedWith(device);
    for (var i = list.length - 1; i >= 0; i--) {
      if (only != null && !only(list[i].session)) continue;
      final result = _tryOpen(list[i].session, message, identityKey, why);
      if (result == null) continue;
      work.setArchived(device, [
        ...list.take(i),
        ArchivedSession(result.$1, list[i].at),
        ...list.skip(i + 1),
      ]);
      return result.$2;
    }
    return null;
  }

  /// What names one prekey message under its base key: the hex SHA-256 of its
  /// ratchet key, counters (big-endian uint32) and ciphertext.
  static String _messageDigest(EncryptedMessage m) {
    final counters = ByteData(8)
      ..setUint32(0, m.messageNumber)
      ..setUint32(4, m.previousChainLength);
    return bytesToHexLower(sha256(Uint8List.fromList([
      ...m.ratchetPublicKey,
      ...counters.buffer.asUint8List(),
      ...m.ciphertext,
    ])));
  }

  /// A prekey message whose base key made a state before: only that state may
  /// open it — never a new session, a reset or a receipt.
  ///
  /// The [DuplicatePreKeyMessageException] says whether this exact message was
  /// seen under the base key (opened, or refused and shown as lost — a plain
  /// copy, dropped silently) or refused: a real message the state could not
  /// open, which the caller shows as lost and then reports with
  /// [refusalShown]. Until then it is refused again each time it comes, without
  /// being tried.
  Uint8List _openWithBaseKey(PeerWork work, BaseKeyRecord base,
      EncryptedMessage message, String digest, Uint8List identityKey) {
    if (base.seen.contains(digest)) {
      throw const DuplicatePreKeyMessageException(alreadySeen: true);
    }
    final refusal = RefusedFirstMessage._(work.peerId, base.hash, digest);
    if (base.refused.contains(digest)) {
      throw DuplicatePreKeyMessageException(
          alreadySeen: false, refusal: refusal);
    }

    bool made(SessionJson session) {
      final hex = session['remoteBaseKey'];
      return hex is String && baseKeyHash(hexToBytesStrict(hex)) == base.hash;
    }

    final why = _WhyNot();
    Uint8List? plaintext;
    try {
      plaintext = _openActive(work, base.device, message, identityKey, why,
              only: made) ??
          _openArchived(work, base.device, message, identityKey, why,
              only: made);
      if (plaintext == null && base.session != null) {
        final result = _tryOpen(base.session!, message, identityKey, why);
        if (result != null) {
          work.putBase(base.withSession(result.$1));
          plaintext = result.$2;
        }
      }
    } on DuplicateMessageException {
      work
        ..putBase(base.withSeen(digest))
        ..keepOnFailure = true;
      throw const DuplicatePreKeyMessageException(alreadySeen: true);
    }
    if (plaintext != null) {
      work.putBase(work.base(base.hash)!.withSeen(digest));
      return plaintext;
    }
    why.throwIfKnown();
    work
      ..putBase(base.withRefused(digest))
      ..keepOnFailure = true;
    throw DuplicatePreKeyMessageException(alreadySeen: false, refusal: refusal);
  }

  /// The message of [refusal] was shown as lost: later copies of it are
  /// `alreadySeen: true`.
  Future<void> refusalShown(RefusedFirstMessage refusal) =>
      _withPeer(refusal._peerId, (work) async {
        final base = work.base(refusal._baseKeyHash);
        if (base != null) work.putBase(base.withSeen(refusal._digest));
      });

  // ---------------------------------------------------------------------------
  // The state as one encrypted file (without a state store)
  // ---------------------------------------------------------------------------

  Uint8List? _storeEncryptionKey;

  /// Saves and loads run one after another.
  Future<void> _lastFileTurn = Future.value();

  /// The files this service loaded or wrote: only these are written over.
  final Set<String> _ownFiles = {};

  /// Whether a store encryption key has been installed (does not require
  /// a successful save). Useful for short-circuiting setup flows once the
  /// key is in memory.
  bool get hasStoreEncryptionKey => _storeEncryptionKey != null;

  /// Install the key of the session-store file: 32 bytes, else [ArgumentError].
  /// It is copied; wipe your own buffer when you like.
  /// Should be derived from device-specific secure storage.
  void setStoreEncryptionKey(Uint8List key) {
    if (key.length != 32) {
      throw ArgumentError.value(key.length, 'key', 'must be 32 bytes long');
    }
    _storeEncryptionKey = Uint8List.fromList(key);
  }

  /// Without a state store: whether something changed since the last
  /// [saveSessionStore] or [loadSessionStore]. With one it is always false.
  bool get hasUnsavedChanges => _fileMode && _changes != _savedChanges;

  @Deprecated('Use hasUnsavedChanges')
  bool get archiveDecryptDirty => hasUnsavedChanges;

  Future<T> _inFileTurn<T>(Future<T> Function() body) {
    final result = _lastFileTurn.then((_) => body());
    _lastFileTurn = result.then<void>((_) {}, onError: (Object _) {});
    return result;
  }

  /// Save the state to [path], encrypted with the key of
  /// [setStoreEncryptionKey]. Only without a [SignalStateStore]
  /// ([StateError]).
  ///
  /// Returns whether the bytes reached the disk. False: no key is installed
  /// (nothing is ever written in the clear), the write failed, or there is a
  /// file at [path] that this service neither loaded nor wrote — it is never
  /// replaced, because it may hold the only copy of a state
  /// ([loadSessionStore] says why it was not loaded; delete the file to start
  /// anew).
  ///
  /// Saves run one after another, and each writes the state as it is when its
  /// turn comes: when this returns true, everything done before the call is in
  /// the file. The write is atomic (a temporary file renamed over [path]).
  ///
  /// The order matters:
  ///  - prekeys: save, and only then upload them — a prekey the server hands
  ///    out and this device forgot makes every first message with it
  ///    unreadable;
  ///  - [encryptMessage]: save, and only then send;
  ///  - [decryptMessage]: save, and only then acknowledge.
  Future<bool> saveSessionStore(String path) {
    if (!_fileMode) {
      throw StateError('The state is in the SignalStateStore');
    }
    return _inFileTurn(() => _save(SessionStoreFile(path)));
  }

  Future<bool> _save(SessionStoreFile file) async {
    try {
      if (!_ownFiles.contains(file.path) && await file.exists()) {
        debugPrint('[SignalProtocolService] saveSessionStore refused: the file '
            'that is there was not loaded');
        return false;
      }
      await file.deleteTemporaries();
      var changes = 0;
      final bytes = await _alone(() async {
        final key = _storeEncryptionKey;
        if (key == null) return null;
        changes = _changes;
        return SessionStoreFile.seal(
            SessionStoreContent.toJson(
              peers: _peers,
              signedPreKeys: _signedPreKeys.values,
              oneTimePreKeys: _oneTimePreKeys.values,
              batches: _batches,
              opened: _opened,
              identity: SessionStoreIdentity(
                publicKey: _identityKeyPair?.publicKey,
                privateKey: _identityKeyPair?.privateKey,
                signingKeySeed: _identitySigningKeySeed,
                verifyKey: _identityVerifyKey,
                registrationId: _registrationId,
              ),
              storedIdentity: _storedIdentity,
            ),
            key);
      });
      if (bytes == null) {
        debugPrint('[SignalProtocolService] saveSessionStore refused: '
            'setStoreEncryptionKey() was not called');
        return false;
      }
      await file.replace(bytes);
      _ownFiles.add(file.path);
      _savedChanges = changes;
      return true;
    } catch (e) {
      debugPrint(
          '[SignalProtocolService] session store not saved: ${e.runtimeType}');
      return false;
    }
  }

  /// Load the state saved at [path] (by this version or 0.6.0). It takes the
  /// place of the state in memory, the identity keys included when the file has
  /// them. When nothing could be loaded, nothing in memory changes, and saves
  /// over the file are refused until a load succeeds.
  ///
  /// Look at the result: only [SessionStoreStatus.missing] means a new install.
  ///
  /// With a [SignalStateStore] this moves the file into it, once: only while
  /// the store holds no sessions and no prekeys (otherwise
  /// [SessionStoreStatus.stateStoreNotEmpty]). The store does not hold the
  /// identity keys: put [SessionStoreLoad.identity] into secure storage, then
  /// delete the file. A failed commit throws [SignalStoreUnavailable].
  ///
  /// The file is never read as plaintext: without a store encryption key
  /// nothing is loaded, and a file that does not decrypt under the key is
  /// refused whole.
  Future<SessionStoreLoad> loadSessionStore(String path) =>
      _inFileTurn(() => _load(SessionStoreFile(path)));

  Future<SessionStoreLoad> _load(SessionStoreFile file) async {
    final Uint8List bytes;
    try {
      if (!await file.exists()) {
        return const SessionStoreLoad(SessionStoreStatus.missing);
      }
      // From here until it is loaded the file is not written over.
      _ownFiles.remove(file.path);
      bytes = await file.read();
    } catch (e) {
      debugPrint(
          '[SignalProtocolService] session store not read: ${e.runtimeType}');
      return const SessionStoreLoad(SessionStoreStatus.cannotBeRead);
    }
    final key = _storeEncryptionKey;
    if (key == null) return const SessionStoreLoad(SessionStoreStatus.noKey);
    final content = SessionStoreFile.open(bytes, key);
    if (content == null) {
      debugPrint('[SignalProtocolService] the session store does not open '
          'under the store key');
      return const SessionStoreLoad(SessionStoreStatus.cannotBeOpened);
    }
    final SessionStoreIdentity identity;
    try {
      identity = SessionStoreContent.identityOf(content);
    } catch (_) {
      return const SessionStoreLoad(SessionStoreStatus.cannotBeOpened);
    }
    final (batch, bad) = SessionStoreContent.records(content);

    return _alone(() async {
      if (!_fileMode) {
        final empty = _peers.values.every((p) => p.isEmpty) &&
            _signedPreKeys.isEmpty &&
            _oneTimePreKeys.isEmpty &&
            _opened.isEmpty;
        if (!empty) {
          return SessionStoreLoad(SessionStoreStatus.stateStoreNotEmpty,
              identity: identity);
        }
        await _apply(batch);
      }
      final dropped = bad +
          _takeIn([
            for (final MapEntry(key: (kind, key), :value) in batch.puts.entries)
              (kind: kind, key: key, peer: value.peer, value: value.value),
          ]);
      _useIdentity(identity);
      if (_fileMode) {
        _ownFiles.add(file.path);
        _savedChanges = _changes;
      }
      debugPrint('[SignalProtocolService] session store loaded: '
          '${_peers.length} accounts, $dropped record(s) did not parse');
      return SessionStoreLoad(
        dropped == 0
            ? SessionStoreStatus.loaded
            : SessionStoreStatus.loadedWithDroppedRecords,
        droppedRecords: dropped,
        identity: _fileMode ? null : identity,
      );
    });
  }

  /// The keys the file has; the others stay.
  void _useIdentity(SessionStoreIdentity identity) {
    final publicKey = identity.publicKey, privateKey = identity.privateKey;
    if (publicKey != null && privateKey != null) {
      setIdentityKeyPair(publicKey, privateKey);
    }
    final seed = identity.signingKeySeed;
    if (seed != null) _identitySigningKeySeed = Uint8List.fromList(seed);
    final verifyKey = identity.verifyKey;
    if (verifyKey != null) _identityVerifyKey = Uint8List.fromList(verifyKey);
    _registrationId = identity.registrationId ?? _registrationId;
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
      msgJson['identityKey'] = bytesToHexLower(identityKey);
      msgJson['ephemeralKey'] = bytesToHexLower(ephemeralKey);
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

  /// A 32-byte key as strict hex, or [FormatException].
  static Uint8List _strictKey(Object? value, String field) {
    if (value is! String || value.length != 64) {
      throw FormatException('$field is not a 32-byte hex key');
    }
    return hexToBytesStrict(value);
  }

  static Never _notCertified() => throw const SignalProtocolException(
        'Pre-key message identity is not the certified sender identity',
        code: 'IDENTITY_NOT_CERTIFIED',
      );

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
      throw MalformedMessageException('Malformed pre-key header: ${e.message}');
    }
    if (!constantTimeEquals(x3dhIdentity, certIdentityKey)) _notCertified();
    return 2;
  }
}

// =============================================================================
// Internal data classes
// =============================================================================

/// Without a state store: nothing to read, and every write is in memory only.
class _NoStateStore implements SignalStateStore {
  @override
  int get generation => _generation;
  int _generation = 0;

  @override
  void raiseGeneration() => _generation++;

  @override
  Future<List<StateRecord>> loadAll() async => const [];

  @override
  Future<List<StateRecord>> loadPeer(String peer) async => const [];

  @override
  Future<List<StateRecord>> loadKeys(
          String kind, Iterable<String> keys) async =>
      const [];

  @override
  Future<void> apply(StateBatch batch, {required int generation}) async {}
}

/// A peer's prekey bundle, checked field by field.
class _Bundle {
  final Uint8List identityKey;
  final Uint8List ed25519;
  final Uint8List signedPreKey;
  final Uint8List signedPreKeySignature;
  final int signedPreKeyId;
  final Uint8List? oneTimePreKey;
  final int? oneTimePreKeyId;
  final IdentityBinding? binding;

  /// The server sent a binding that did not parse.
  final bool bindingUnparseable;
  final Uint8List? accountPublicKey;

  _Bundle._({
    required this.identityKey,
    required this.ed25519,
    required this.signedPreKey,
    required this.signedPreKeySignature,
    required this.signedPreKeyId,
    required this.oneTimePreKey,
    required this.oneTimePreKeyId,
    required this.binding,
    required this.bindingUnparseable,
    required this.accountPublicKey,
  });

  static Never _bad(String why) =>
      throw SignalProtocolException('Prekey bundle refused: $why',
          code: badPreKeyBundleCode);

  static Uint8List _bytes(Object? value, int length, String field) {
    if (value is! Uint8List || value.length != length) {
      _bad('$field is not a Uint8List of $length bytes');
    }
    return Uint8List.fromList(value);
  }

  static int _id(Object? value, String field) {
    if (value is! int || value < 0) _bad('$field is not a prekey id');
    return value;
  }

  static Map<Object?, Object?> _map(Object? value, String field) {
    if (value is! Map) _bad('$field is not a map');
    return value;
  }

  /// Everything a server controls ends here as one kind of error.
  factory _Bundle.parse(Map<String, dynamic> json) {
    final signed = _map(json['signedPreKey'], 'signedPreKey');
    final oneTime = json['oneTimePreKey'] == null
        ? null
        : _map(json['oneTimePreKey'], 'oneTimePreKey');
    final binding = json['identityBinding'];
    if (binding is! IdentityBinding?) {
      // A raw wire map: never treated as "absent".
      _bad('identityBinding is not an IdentityBinding '
          '(parse the wire form with IdentityBinding.tryParseWire)');
    }
    final account = json['accountPublicKey'];
    return _Bundle._(
      identityKey: _bytes(json['identityKey'], 32, 'identityKey'),
      // The server can leave it out to have the signature not verified.
      ed25519: _bytes(json['identityKeyEd25519'], 32, 'identityKeyEd25519'),
      signedPreKey: _bytes(signed['publicKey'], 32, 'signedPreKey.publicKey'),
      signedPreKeySignature:
          _bytes(signed['signature'], 64, 'signedPreKey.signature'),
      signedPreKeyId: _id(signed['keyId'], 'signedPreKey.keyId'),
      oneTimePreKey: oneTime == null
          ? null
          : _bytes(oneTime['publicKey'], 32, 'oneTimePreKey.publicKey'),
      oneTimePreKeyId:
          oneTime == null ? null : _id(oneTime['keyId'], 'oneTimePreKey.keyId'),
      binding: binding,
      bindingUnparseable: json['identityBindingUnparseable'] == true,
      accountPublicKey:
          account == null ? null : _bytes(account, 32, 'accountPublicKey'),
    );
  }
}

/// Why healthy sessions did not open a message: remembered while the others are
/// tried.
class _WhyNot {
  MessageGapException? _gap;
  MessageKeyEvictedException? _evicted;

  void note(Object e) {
    if (e is MessageGapException) _gap ??= e;
    if (e is MessageKeyEvictedException) _evicted ??= e;
  }

  /// A dropped key first: that one is this message's own.
  void throwIfKnown() {
    final evicted = _evicted, gap = _gap;
    if (evicted != null) throw evicted;
    if (gap != null) throw gap;
  }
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

/// One-time prekeys made together, as uploaded.
class OneTimePreKeyBatch {
  /// For [SignalProtocolService.preKeysAnswered].
  final int id;

  /// { 'keyId': int, 'publicKey': Uint8List } each.
  final List<Map<String, dynamic>> keys;

  OneTimePreKeyBatch._(this.id, List<OneTimePreKeyRecord> records)
      : keys = [
          for (final r in records)
            {
              'keyId': r.key.keyId,
              'publicKey': Uint8List.fromList(r.key.publicKey),
            },
        ];
}

/// A first message this device refused, for
/// [SignalProtocolService.refusalShown].
class RefusedFirstMessage {
  final String _peerId;
  final String _baseKeyHash;
  final String _digest;
  const RefusedFirstMessage._(this._peerId, this._baseKeyHash, this._digest);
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

// =============================================================================
// Exceptions
// =============================================================================

/// [SignalProtocolException.code] of a transient identity-store failure (the
/// store could not be read or written): nothing was decided about the peer.
/// Retry later; do not acknowledge, record or report the message.
const String identityStoreTransientCode = 'IDENTITY_STORE_TRANSIENT';

/// [SignalProtocolException.code] of a prekey bundle that is not usable: a field
/// missing, of the wrong type or length, a key X3DH refuses, or a signature that
/// does not verify. The server handed it out; no session was made.
const String badPreKeyBundleCode = 'BAD_PREKEY_BUNDLE';

/// [SignalProtocolException.code] of a well-formed prekey message that neither
/// a new session nor an archived one can open. The sender's state and this
/// device's disagree; a session reset cannot change what this message was
/// encrypted with, so do not reset for it.
const String prekeyNotDecryptedCode = 'PREKEY_NOT_DECRYPTED';

/// [SignalProtocolException.code] of a prekey message that names a signed prekey
/// this device does not hold: what the server hands out for it is not its own.
/// Upload new prekeys.
const String signedPreKeyNotHeldCode = 'SIGNED_PREKEY_NOT_HELD';

/// [SignalProtocolException.code] of a message that no session with the sender
/// opens: the two sides' states have parted, or it is not the sender's.
const String noSessionOpensCode = 'NO_SESSION_OPENS';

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
/// [alreadySeen]: this exact message was opened (or shown as lost) under its
/// base key before — a plain copy, dropped silently. Otherwise it is a message
/// nobody read: show it as lost, then call [SignalProtocolService.refusalShown]
/// with [refusal]. Until then every copy of it is refused the same way.
class DuplicatePreKeyMessageException extends SignalProtocolException {
  const DuplicatePreKeyMessageException(
      {required this.alreadySeen, this.refusal})
      : super('Duplicate prekey message', code: 'DUPLICATE_PREKEY');

  /// True for a plain copy of a message seen under the base key before.
  final bool alreadySeen;

  /// Not null when [alreadySeen] is false.
  final RefusedFirstMessage? refusal;
}

/// A Double Ratchet or prekey message that does not parse (not UTF-8 JSON, a
/// field missing or of the wrong type, bad hex, a wrong key length, a counter
/// out of range, an invalid X3DH key). Nothing moved. It says nothing about
/// its claimed sender: treat it as unattributed.
class MalformedMessageException extends SignalProtocolException {
  const MalformedMessageException(super.message)
      : super(code: 'MALFORMED_MESSAGE');
}
