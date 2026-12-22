# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.0] - 2026-12-22

The 1:1 session layer is new. `SignalProtocolService` computes every operation
on a copy, writes all of its changes in one commit, and only then changes its
memory and returns. The state can live in a transactional database of yours
(`SignalStateStore`) or, as before, in memory and one encrypted file.

**The wire format does not change: 0.6.0 and 0.7.0 devices talk to each other,
and a session-store file written by 0.6.0 loads. The API changes; every break is
listed below with what to write instead.**

This release resolves the findings of an internal audit of the whole library
(L-01 to L-31), except L-01 and L-09, which need a new protocol version and are
described in the README (§3) and SECURITY.md (M-3, R-11).

### Breaking — and what to write instead

| 0.6.0 | 0.7.0 |
|---|---|
| `SignalProtocolService(clock: …)` | Removed. Call `TrustedTime.sawServer(ms)` with the server's time. **Until it was called in a run nothing is deleted by age.** Tests move `TrustedTime.phone` |
| `markSignedPreKeyAccepted(id, at)` | `await preKeysAnswered(signedPreKeyId: id, batch: batch.id, accepted: true)`; also for a refusal (`accepted: false`) |
| `int retireSignedPreKeys(now)` | `await retireSignedPreKeys()` |
| `generateOneTimePreKeys` returns `List<Map>` | It returns a `OneTimePreKeyBatch`: `.keys` is that list, `.id` goes to `preKeysAnswered` |
| `Uint8List? openedFor(key)` | `await openedFor(key)` — and ask it **before** `decryptMessage` |
| `void clearAllSessions()` | `await clearAllSessions()`. The base keys stay: a replay of an old first message still makes no session |
| `void clearIdentity()` | `await clearIdentity()`. The keys leave memory before it returns, as before |
| `Future<void> loadSessionStore(path)` | It returns a `SessionStoreLoad`: look at `.status`. It replaces what is in memory; before, it was merged into it |
| `saveSessionStore(path)` writes over any file | It returns `false` when there is a file this service neither loaded nor wrote. Load it first, or delete it |
| `archiveDecryptDirty` | `hasUnsavedChanges`; the old name is deprecated |
| `setStoreEncryptionKey(key)` | The same; another length than 32 bytes is an `ArgumentError`, and the key is copied |
| `deleteSession` leaves sessions that still open | It removes every session with the device: active, archived and kept under a base key. To keep reading messages under way, use `archiveSession` |
| `createSession`: a malformed bundle ends with several kinds of errors | One: `SignalProtocolException` with `badPreKeyBundleCode`. Keys must be `Uint8List` of the exact length |
| A message more than 500 ahead: `SignalProtocolException` | `MessageGapException`. It is not a `SignalProtocolException`: catch it as well |
| `DuplicatePreKeyMessageException(alreadySeen: false)` once, then `true` | `false` each time, until you call `await refusalShown(e.refusal!)` |
| — | `SignalStoreUnavailable` and `SignalNotReady` can come out of every operation (with a state store): retry later, never acknowledge |
| `hasSession`, `encryptMessage`, `decryptMessage` go on when the identity store cannot be read | They throw with `identityStoreTransientCode` |
| `ed25519PublicKeyToX25519` | Removed: nothing here used it, and it converted small-order and mixed-order keys without an error. There is no replacement |
| `FileEncryptor.decryptFile` throws a `String` or a `RangeError` | `ArgumentError` for a key that is not 32 bytes, else `StateError` |
| `SenderKeyFailure` | A new value, `evicted`: add it to an exhaustive `switch`. Such a message is lost, not a copy |
| Any Sender Key group id | A **new** group id must not contain `':'` (`ArgumentError` / `false`): it could not be told from the sender id. Stored groups go on |
| `VerifiedIdentityStore` subclass | The primitives now run inside a lock per account: they must not call the store's other methods or the service. New and optional: `readLatchKeys` / `writeLatchKeys` (recommended) and `isVouched` |

### Added

- **`SignalStateStore`** and `StateRecord`, `StateBatch`, `StateKind`,
  `SignalStoreUnavailable`, `SignalNotReady`, `StaleSignalGeneration`. The
  README says how to implement it; `test/state_store_contract_test.dart` has the
  rules as tests. `SignalStateStoreForTesting` is a map, for tests and examples.
- `SignalProtocolService(stateStore:)`, `load()`, `isLoaded`, `close()`,
  `bindIdentity(publicKey)` (removes the state of another identity), `sweep()`.
- `loadSessionStore` on a service with a state store moves the file into it, in
  one commit; `SessionStoreLoad.identity` has the identity keys, which the state
  store does not hold.
- `signedPreKeyToSendAgain`, `oneTimePreKeysToSendAgain`: what an upload without
  an answer, or a refused one, left behind.
- `createSession(unlessActive: true)` returns `false` when a session is there by
  now. `createSession` returns `Future<bool>`.
- `refusalShown`, `provedIdentity`, `forgetUnstoredIdentity`,
  `hasUnsavedChanges`, `baseKeyRetention`, `openedJournalLifetime`.
- Codes: `badPreKeyBundleCode`, `signedPreKeyNotHeldCode`,
  `noSessionOpensCode`, `prekeyNotDecryptedCode` (it was `null`).
- `MessageGapException`, `SignalLimits`, `TrustedTime`.
- `IdentityBindingV1.nextEpoch(unprovenFloors:)`: an epoch only a server claims
  counts up to 24 hours ahead.
- `IdentityAdmission.admitBound(commit: false)` checks without recording.
- **`clearIdentity()`** drops the whole Signal identity: X25519 and Ed25519 keys,
  registration id, prekeys, sessions, binding, store key. Call it when an account
  is deleted or switched. `generateIdentityKeyPair()` alone keeps the Ed25519 key
  it finds, so the next account on the same install shared that key with the
  deleted one and a directory could link the two.

### Security

- **No step is used before it is stored** (L-10). With a state store,
  `encryptMessage` returns only after the commit. Without one the order is yours:
  save, then send (README, "Where the 1:1 state lives"). After a crash an
  unsaved step was taken again, and the receiver dropped the new message as a
  copy.
- **Operations no longer overlap** (L-02, L-03, L-26). One operation per account
  at a time, saves one after another. Overlapping admissions could bring an older
  identity record back or leave the latch low; the older of two overlapping saves
  could be the one that stayed on disk. A first message records its sender's
  identity only once it opened.
- **A replayed first message is recognised in every spelling of its base key**
  (L-04). One X25519 point has several encodings; the memory of base keys compared
  bytes. It now also compares the point. For base keys of a 0.6.0 file whose
  session is gone only the hash of the bytes is known: another spelling of those
  can pass until their 16 days are over.
- **Sessions kept under a base key are subject to the bound identity too**
  (L-05), and an identity store that cannot be read stops the operation (L-19).
- **A server cannot use up the epochs of an account** (L-06): see
  `unprovenFloors`.
- **The device a binding names must be the device of the session** (L-21), also
  when no `envelopeDeviceId` is given.
- **Two bindings with one epoch cannot be swapped after `remove()`** (L-23), if
  the store implements `writeLatchKeys`.
- **What one account can make this device keep is bounded** (L-11):
  `SignalLimits`. Keys of messages that did not come are dropped after the
  largest Sealed Sender window, 8 days by default (L-15).
- **One wrong clock no longer deletes anything early** (L-14): ages are measured
  with the earlier of the device's and the server's time.
- **A file that could not be read is never replaced** (L-08); temporary files of
  a save that was cut off are deleted (L-28).
- **A replaced Sender Key chain of ours loses its signing seed**, also those that
  earlier versions stored.
- **A refused message no longer changes the session's skipped message keys.**
  `DoubleRatchetSession.toJson()` returned the session's own `skippedKeys` map,
  so the snapshot that `SignalProtocolService` (and the README recipe for direct
  callers) restores from had followed the failed attempt. After a message that
  did not authenticate, a message still in flight could be reported as a copy
  and dropped, and a later message could be opened a second time when replayed;
  two sessions with one peer and a late message of the older one were enough,
  without any forged message. `toJson()` now copies the map. Keys a stored
  session already kept by mistake stay until they are used, pushed out by the
  limit or too old. Affects 0.6.0 and earlier.
- **pinenacl `^0.7.0`.** Upstream released the fixes of R-9 (Ed25519 signing
  gave a wrong S for large secret scalars; `crypto_verify_64` compared 32 of
  64 bytes) and R-10 (field-arithmetic carries and the Salsa20 state not
  constant-time under Flutter's arm64 AOT) as pinenacl 0.7.0 (PRs #25 and #26,
  2026-12-19), code identical to the fork tag `v0.6.0+calidalab.2`. The
  `dependency_overrides` on the fork is no longer needed; on 0.6.0 of this
  package, override `pinenacl: 0.7.0` (SECURITY.md R-9).

### Changed

- An archived session whose hour is over goes on under its base key, also when it
  ended while the application was closed (L-13); before, it was dropped at load
  and the peer could not be read until this side wrote.
- A message refused under a known base key is refused at once when it comes again
  (L-29).
- The newest 500 one-time prekeys that a later batch replaced are kept for first
  messages on their way (L-25).
- `attributeFailure` is also true for an identity a first message proved in this
  run with a binding newer than the record.
- `setIdentityKeyPair` and `setSigningKey` copy the keys, and `signingKeySeed`
  returns a copy, so `clearIdentity()` never wipes a buffer of the caller. A
  `sealingIdentity` taken before `clearIdentity()` throws `StateError`.
- The error for a one-time prekey that is no longer held names only the id the
  sender asked for, not the ids still in the store.
- `SenderCertificate.fromBytes` throws `ArgumentError` for an id that is not
  UTF-8; an expiry that no date has is no longer a `RangeError`.
- Sender Key: the README said 25,000 late messages can be read; the keys of the
  last 2,000 skipped messages of a chain are kept (L-30).

## [0.6.0] - 2026-12-10

Fourth backport from the reference SnowChat deployment: what the app's copy of
the crypto code gained between 2026-11-23 (0.4.x) and SnowChat `61d016d` — the
fixes of its 2026-11-30 security review (`3f53704`, `3d744a8`), the
replay-cache change of 2026-12-09 (`46dcacd`) — Sealed Sender v3, copy detection in the Double Ratchet, the
consumed-record and opened-journal contracts, the one-time-prekey spend
order, the F-14 per-base-key digests (`f3d2573`) — plus the library-side
fixes of findings F-08 to F-11 and F-20 of the SnowChat 2026-12-10 security
report, and the hand-rolled SHA-256 / HMAC replaced by `package:crypto`.

**This release is wire- and API-breaking: 0.6.0 and 0.4.x peers do not
interoperate on Sealed Sender. Upgrade all peers together; read "Migration
from 0.4.x" below.** X3DH, the Double Ratchet message, the prekey message,
Sender Key v4, Identity Binding v1 and file encryption are unchanged. The
Sealed Sender v3 envelope is byte-identical to SnowChat's: the shared golden
vectors (`test/fixtures/sealed_sender_v3.json`, the app's file copied
unchanged) are opened and reproduced by the library.

### Security

- **A replayed prekey message never makes a new session.** A session made
  from an incoming prekey message now records the sender's base key (its
  X3DH ephemeral, `DoubleRatchetSession.remoteBaseKey`). A later prekey
  message with the same base key is opened by that state only — whether it
  is active, archived, or retained by the service (16 days by default, see
  F-09 below) through LRU eviction, the archive cap and the archive TTL — and
  one it cannot open throws the new `DuplicatePreKeyMessageException`.
  Before, a replayed first message without a one-time prekey (the X3DH is
  then reproducible from the signed prekey alone) derived a fresh session
  each time it arrived after the original had left the active list, and
  the replay was accepted as a new message. The retained base keys persist
  in the session store, so a restart does not reopen the window.
- **A replay cannot corrupt the live session.** Found while porting the
  check above: trying the state of a known base key went through
  `_trialDecrypt` with a one-element copy of the session list, so the
  rollback of a failed attempt landed in the copy. A replay that the
  ratchet had moved past advanced a DH ratchet step on the live session
  before the AEAD check failed, and the next honest message could not be
  read. The state is now put back in place; a test replays a first message
  after both sides ratcheted and keeps talking.
- **`decryptMessage` takes `certifiedIdentityKey`** (required, nullable).
  With Sealed Sender it is the certificate's `senderIdentityKey`: only
  sessions established with that identity are tried (active, archived and
  retained), so a session with another identity never moves its ratchet
  for a message it must not open, and a prekey message whose X3DH identity
  differs is refused (`IDENTITY_NOT_CERTIFIED`) before identity admission
  or any prekey is touched. `null` is for a transport that authenticates
  no identity key; it must be written out.
- **The session store is never read as plaintext.** `loadSessionStore`
  read the file as plaintext JSON when no store key was set, and also when
  the file did not decrypt under the key on the first load of a process (a
  one-time "migration" branch guarded only by an in-memory flag). A file
  planted on disk could install identity keys and sessions. Now: no key, no
  load; a file that does not decrypt is refused whole. `isStoreEncrypted`
  and `markStoreEncrypted` are removed.
- **Superseded signed prekeys are deleted.** `markSignedPreKeyAccepted`
  records when the server accepted a signed prekey (the others are
  superseded then) and `retireSignedPreKeys` deletes the private key of a
  signed prekey superseded more than 30 days ago;
  `lastSignedPreKeyAcceptedAt` tells the caller when to rotate. Without it
  every old signed-prekey private key stayed in the store, and a recorded
  first message without a one-time prekey plus a later device extraction
  would open. The timers persist in the session store.
- **Sealed Sender v3 — only the holder of the certificate's identity key can
  seal in its name.** v1 encrypted to the recipient with an ephemeral key
  only, so anyone holding a valid certificate of another account (a
  certificate is not secret) could make an envelope in that account's name.
  v3 adds a static layer: `0x03 || E_pub || C_static || C_content`, where
  `C_static` carries the sender's identity key under the ephemeral layer and
  `C_content` is keyed by `DH(IK_S, IK_R)`; unseal checks that the
  certificate's identity key is the one the static layer proved. Nonces are
  derived (HKDF), never read from the wire. Envelope v1 (0x01) is refused.
  Every failure is one `StateError('Sealed message rejected')` with no side
  effect; DH outputs, OKMs, layer keys and the ephemeral private key are wiped.
- **Contexts are checked.** A call context (`sealedTypeCall` = 0x03) joins
  1:1 and group, and `unseal(expectedContext:)` refuses an envelope sealed
  for another context — no cross-path injection between 1:1, group and call.
- **Windows per context** (`SealedTimeWindows`): 1:1 and group = 7-day
  offline retention + 1-day skew = 8 days, calls = 5 minutes, caller contexts
  0x10..0xFF configurable; timestamps outside (0, 2^53) are refused (a value
  near 2^63 overflowed the window arithmetic).
- **Certificate expiry at the receive time, bounded (F-20).** `unseal(
  receivedAtMs:)` judges the expiry when the server took the envelope in, so
  a queued message that outlived its sender's certificate still opens — at a
  time clamped to [envelope timestamp - skew, now]: a rewritten receive time
  buys at most the skew, and one in the future counts as now.
- **The replay record is the caller's, and it is never silently lost
  (F-08).** The in-memory replay cache is gone. `SealedSenderService` takes a
  required `ConsumedEnvelopeStore`; `isConsumed(envelope)` is checked before
  unseal and `markConsumed(unsealed)` records only outcomes that are final
  and attributed. `markConsumed` returns the store's future and fails when
  the record was not written — the caller must not acknowledge then.
  `InMemoryConsumedEnvelopeStore` (512 per sender) is offered and documented
  as losing its records on restart.
- **The sealing identity stays inside.** `SealingIdentity` (public key + DH)
  replaces handing out the identity private key;
  `SignalProtocolService.identityPrivateKey` is removed. `seal` refuses an
  identity that is not the certificate's (`SealingIdentityMismatch`), and
  `SenderCertificate.isFor` lets the caller check before it encrypts.
- **A copy of a message is a copy, not a failure.** The Double Ratchet throws
  `DuplicateMessageException` for a message of the current chain below its
  counter or of one of the peer's last 5 ratchet keys with no skipped key
  left — before any state moves, never ratcheting with an old key — and the
  service's trial loops (active, archived, base-key) stop on it instead of
  turning it into "no session could decrypt", which callers answered with a
  session reset. A message whose skipped key was pushed out by the 500-key
  limit is remembered and fails as `MessageKeyEvictedException` (lost), not
  as a copy.
- **Copies of prekey messages are told apart (F-14).** Each retained base key
  remembers up to 256 digests of the prekey messages seen under it;
  `DuplicatePreKeyMessageException.alreadySeen` is true for a plain copy and
  false for a real message its state cannot open — reported once.
- **Base keys outlive the Sealed Sender window (F-09).** The base-key
  retention was 48 h while the window became 8 days, so a replayed first
  message could make a new session after 48 h. The retention is now derived
  from the windows — default 16 days = 2 x the largest window — and a shorter
  explicit `baseKeyRetention` is refused.
- **One-time prekeys are spent only by a message that decrypts.** The
  session derived from a prekey message is kept, and its one-time prekey
  removed, only after the first message decrypted (libsignal's order); a junk
  prekey message no longer burns the key. Base-key check, prekey read,
  decrypt, prekey spend and base-key record run in one synchronous step after
  the last await, so two first messages of one base key never make two
  sessions.
- **No directory lookup on receive.** A prekey message without an embedded
  binding is refused at once (`downgrade` when latched, else
  `bindingRequired`): asking an identity directory about the sender told its
  server whether this device knows the account.
- **The opened journal (F-11 limits).** `decryptMessage(keepOpenedAs:)` keeps
  the plaintext in the same synchronous step as the ratchet state that
  produced it, saved with the session store, so a copy that arrives after a
  crash between "decrypted" and "stored" finds it (`openedFor`) instead of
  being dropped. Bounded by `OpenedJournalLimits`: 2,000 entries, 4 MiB,
  lifetime = the largest window (8 days); `forgetOpened` drops an entry,
  also from the next saved store (F-10, F-11).
- **Failure attribution.** `SignalProtocolService.attributeFailure` says
  whether a failure may be put on the certificate's account: only when this
  device's bound record of it has that identity key. No network.
- **No home-made primitives.** SHA-256 and HMAC-SHA256 come from
  `package:crypto` (dart-lang); HKDF (RFC 5869) stays here over it and wipes
  the buffers it owns (PRK, every T(i) and its input, the expanded block);
  `hkdfExpand` returns a copy, not a view that kept the tail of the last
  block, and refuses a length outside 1..8160. The RFC 4231 (1-7), RFC 5869
  (1-3) and NIST SHA-256 vectors are tests; the old and new implementations
  were checked to agree on 1,000 random inputs before the swap.
- **Malformed input is typed.** A Double Ratchet or prekey message that does
  not parse (not UTF-8 JSON, a missing or mistyped field, bad hex, a wrong key
  length, a counter outside 0..2^32-1, an invalid X3DH key) is a
  `MalformedMessageException` — never a `TypeError`, `RangeError` or
  `FormatException`; a prekey message that a new session cannot open is a
  `SignalProtocolException`.

### Breaking

- Sealed Sender envelope v3 (wire): v1 refused, +24 bytes per envelope.
- `decryptMessage(certifiedIdentityKey:)` is required (nullable).
- `isStoreEncrypted` / `markStoreEncrypted` removed; a store must be
  encrypted to load.
- `SealedSenderService({trustedServerKeys, required consumedStore, windows,
  clock})`; `seal(sender:)`; `unseal(receiver:, expectedContext:,
  receivedAtMs:)`; `isConsumed` / `markConsumed` are async and go through the
  store; `UnsealedMessage` gains `recordKey` (SHA-256 of E_pub).
- `SignalProtocolService.identityPrivateKey` removed — use `sealingIdentity`.
- `decryptMessage(identityDirectoryLookup:)` removed; `keepOpenedAs` added.
- `DuplicatePreKeyMessageException({required alreadySeen})`.
- `SenderCertificate.verify(keys, atMs:)`.
- New exceptions: `DuplicateMessageException`, `MessageKeyEvictedException`,
  `SealingIdentityMismatch`, `MalformedMessageException`.
- `EncryptedMessage.fromJson` validates every field (`FormatException`).
- `hkdfExpand` throws `ArgumentError` for a length outside 1..255*32.
- `resolveSealedMessageType`: a prekey header whose identity is not the
  certificate's is a `SignalProtocolException` with code
  `IDENTITY_NOT_CERTIFIED` (was `StateError`).
- A transient identity-store failure (admission, `attributeFailure`) carries
  `code: identityStoreTransientCode`.
- Dependencies: `crypto ^3.0.7`; SDK `>=3.4.0 <4.0.0`.

### Added

- `SignalProtocolService(clock:)` — the time source of the archive TTL, the
  base-key retention and the signed-prekey timers (tests move it);
  `archiveAllSessions()`; `markSignedPreKeyAccepted`, `retireSignedPreKeys`,
  `lastSignedPreKeyAcceptedAt`.
- `SealedTimeWindows`, `ConsumedEnvelopeStore`,
  `InMemoryConsumedEnvelopeStore`, `SealingIdentity`,
  `KeyPairSealingIdentity`, `SealedSenderService.recordKeyOf`,
  `SenderCertificate.isFor`, `OpenedJournalLimits`,
  `identityStoreTransientCode`, `KeyPairSealingIdentity.dispose`,
  `SealedTimeWindows.frozen` / `maxAllowedWindow`.
- `SignalProtocolService(sealedWindows:, baseKeyRetention:, openedJournal:)`,
  `sealingIdentity`, `openedFor`, `forgetOpened`, `attributeFailure`,
  `hasOneTimePreKey`, `baseKeyRetention`, `openedJournalLifetime`.
- `DoubleRatchetSession.previousRemoteRatchetKeys` and
  `evictedSkippedKeys`, persisted. A session store written by 0.4.x loads
  (the new fields start empty); downgrade is not supported.

- **Found in the review of this port and fixed before release:** a consumed
  record expired at exactly the moment unseal still accepted the envelope
  (timestamp + window) — it now lasts one millisecond longer; a window
  longer than a year could overflow the retention arithmetic and switch off
  the F-09 check — windows are capped at a year, and both services keep a
  frozen copy of the windows they were given; `saveSessionStore` cleared
  "needs saving" even when the write failed; journal plaintexts were not
  zeroed by `clearAllSessions` / a reload.

### Not in this release

- **F-29, identity keys in the Double Ratchet associated data.** Kept out so
  0.6.0 stays byte-identical to SnowChat's v3 and the shared vectors prove
  interop; planned as one coordinated "DR message v2" with the app in 0.7.0
  (SECURITY.md, R-2).

### Migration from 0.4.x

1. Upgrade all peers together (Sealed Sender v3). Envelopes still queued in
   v1 are lost.
2. Provide a `ConsumedEnvelopeStore` — durable for 1:1 and group messages —
   and follow the receive order (README "Receiving a sealed message"):
   `isConsumed` -> `unseal` -> `decryptMessage(keepOpenedAs: recordKey)` ->
   commit -> `forgetOpened` -> `await markConsumed` -> acknowledge. Do not
   acknowledge when `markConsumed` failed.
3. Replace `identityPrivateKey` with `sealingIdentity` in `seal` /
   `unseal`.
4. Pass `expectedContext` on every unseal, and `receivedAtMs` (the server's
   receive time) for queued deliveries.
5. Before encrypting, obtain a certificate for exactly
   `sealingIdentity.publicKey` (`certificate.isFor(...)`); otherwise `seal`
   throws `SealingIdentityMismatch` after the ratchet step was spent.
6. Handle `DuplicateMessageException` and
   `DuplicatePreKeyMessageException(alreadySeen: true)` as silent copies (use
   `openedFor` when it returns a plaintext); `alreadySeen: false` and
   `MessageKeyEvictedException` as a lost message (shown once, and only when
   `attributeFailure` is true). Never reset a session on any of them.
7. Call `attributeFailure` before doing anything in the sender's name after a
   failed decrypt; record the envelope consumed only when it is true.
8. Remove `identityDirectoryLookup` arguments: a binding-less prekey message
   is refused.
9. If you keep opened plaintexts, call `forgetOpened` on every terminal
   branch (stored, refused after decrypt, unparseable payload) before
   `markConsumed`, and make effects replayed from `openedFor` idempotent.
10. Give the same `SealedTimeWindows` to `SealedSenderService` and
    `SignalProtocolService`; a custom `baseKeyRetention` must be at least
    twice their largest window.
11. Pass `certifiedIdentityKey:` to every `decryptMessage` call —
    `unsealed.senderIdentityKey` for a Sealed Sender message, `null` for a
    transport that authenticates no identity key.
12. After every accepted signed-prekey upload call
    `markSignedPreKeyAccepted(keyId, now)`, then `retireSignedPreKeys(now)`
    and save the store; rotate the signed prekey when
    `lastSignedPreKeyAcceptedAt` is older than your period (SnowChat: 7 days).
13. Remove `isStoreEncrypted` / `markStoreEncrypted`. A store must be
    encrypted to load: install the store key before `loadSessionStore`; a
    plaintext store from before 0.2.0 is no longer read.

## [0.4.1] - 2026-11-23

### License

- **Relicensed from AGPL-3.0 to Apache-2.0.** The library is an independent
  implementation written from the Signal Protocol specifications by its sole
  author, with no code from `libsignal`, so it can be offered under a
  permissive license: usable in closed-source apps and in apps distributed
  through the App Store and Google Play. Added a `NOTICE` file. Versions up
  to and including 0.4.0 remain available under the AGPL-3.0.
- No code changes.

## [0.4.0] - 2026-11-23

Third backport from the reference SnowChat deployment, covering what the
app's copy of the crypto code gained between 2026-11-10 and 2026-11-23
(SnowChat commits `3df0cc5`, `0aa549b`, `966a884`, `f137f43`, `7a882d0`,
`53c4560` and the Sealed Sender changes of 2026-11-22). It closes the
remaining paths by which a malicious server could get its own keys
accepted, makes every trust-deciding signature strict, and replaces the
v1 group machinery with the Sender Key wire format v4.

**This release is wire- and API-breaking. Read "Migration from 0.3.x"
below before upgrading; upgrade all peers together.**

### Security

- **Strict Ed25519 for every trust-deciding signature.** 0.3.0 verified
  Identity Binding v1 signatures strictly (canonical scalar S < L,
  small-order and non-canonical account keys refused), but the
  signed-prekey signature (`PreKeyBundle.verifySignature`, used by
  `createSession`), the Sealed Sender certificate
  (`SenderCertificate.verify`) and Sender Key messages used pinenacl's
  plain TweetNaCl `VerifyKey.verify`. That accepts a second, malleated
  signature (S + L) for any signed message and, for a small-order public
  key, a single forged signature (R = identity, S = 0) that verifies for
  every message. The SnowChat reference refuses both (`verifyEd25519Strict`
  on its server, `ed25519_strict.dart` in its app), so a signature one
  side accepted and the other refused could split their views. All three
  checks now use the new `verifyEd25519Strict`; `SealedSenderService`
  refuses a non-strict trusted key and `processSenderKey` refuses a
  non-strict signing key. Honest peers are unaffected: TweetNaCl always
  produces reduced signatures and random keys are never of small order.
  Tests show each input accepted by plain TweetNaCl and refused by the
  library.
- **Identity bindings are mandatory** (SnowChat `3df0cc5`, `0aa549b`).
  In 0.3.x a peer that presented no binding was admitted under a
  Signal-style TOFU policy, so a compromised server could strip the
  binding of a peer this device had never seen bound and substitute its
  own keys on first contact; without an `identityStore` there were no
  identity checks at all. Now every admission point (send-side bundle,
  receive-side PreKey message, directory pre-admission) refuses a peer
  without a valid binding — `IdentityBindingFailure.bindingRequired`, or
  `downgrade` for a latched peer — and records nothing for it.
- **Unproven 0.3.x identity records are not trusted.** An unbound record
  read from a `VerifiedIdentityStore` keeps only its account key; keys a
  0.3.x store recorded under TOFU (and its `edLegacy` / `pending*`
  fields) are dropped. Sessions persisted without a remote identity key
  (before 0.3.0) never match a bound identity and are purged; 0.3.0's
  inference that labelled such sessions and kept them is gone.
- **Sealed Sender server keys must be pinned** (SnowChat SC-06).
  `SealedSenderService` takes `trustedServerKeys`, meant to be pinned in
  the application build and never fetched from the server at run time —
  a server that can hand out its own key can sign a sender certificate
  for any account and impersonate any sender.
- **Sender Key messages are bound to their context and read once**
  (wire format v4). The signature covers a caller-supplied 32-byte
  binding plus the message's own chain id and iteration, so a member or
  the server cannot re-wrap a message under another header or push a
  receiver's chain forward with a forged iteration; a message key reads
  one message, so a replayed group message fails (`expired`) instead of
  returning plaintext again (this closes the Sender Key row of the
  in-memory replay-cache residual risk C-2).
- **No message plaintexts at rest in the session store.** The removed
  `MessageSendLog` kept sent plaintexts for 24 hours inside the session
  store to answer retry requests.
- **`SenderCertificate.toString` names no account or device** (SnowChat
  `logRef`): a certificate printed into a log no longer reveals the
  sender Sealed Sender hides.

### Breaking

- **`SignalProtocolService({required VerifiedIdentityStore identityStore})`.**
  The store is required; `identityPinStore:` and the unused
  `useMockFallback:` parameters are gone; `identityStore` is non-null.
- **`createSession` refuses a bundle without a binding** and
  **`decryptMessage` refuses a binding-less PreKey message** unless the
  `identityDirectoryLookup` returns a server-held binding for the header
  identity key — `IdentityBindingInvalidException(bindingRequired)`.
  `decryptMessage(senderIdentityKeyEd25519:)` is removed.
- **Identity API.** `IdentityAdmission.admitUnbound()` →
  `refuseUnbound()` (returns the exception to throw);
  `promotionNotice()` → `keyChangeNotice()` (bool, bound records only);
  `AdmittedIdentity` is `{identityKey, ed25519}` (no `bound`,
  `boundIdentityKey`, `boundDeviceId`).
  `VerifiedIdentityStore.pinFromInviteLink()` → `pinAccountKey()`;
  `rememberAccountKey()` only fills a missing record. The abstract store
  no longer has `readMetadata` / `writeMetadata` / `isPeerVerified`;
  `IdentityEventKind` is `{deviceKeysChanged, bindingRejected}`;
  `IdentityBindingFailure` gains `bindingRequired`.
- **Sealed Sender.** `SealedSenderService(serverVerifyKey:)` →
  `SealedSenderService(trustedServerKeys: [...])` (non-empty, strict
  Ed25519 keys, copied). `SenderCertificate.verify(Uint8List)` →
  `verify(List<Uint8List>)`.
- **Sender Key wire format v4** (wire-breaking: 0.3.x and 0.4.0 members
  cannot read each other's group messages or distribution messages).
  - `encryptGroupMessage` / `decryptGroupMessage` →
    `encryptBoundGroupMessage` / `decryptBoundGroupMessage`, which take a
    32-byte `binding` and throw `SenderKeyException(SenderKeyFailure)`.
  - `SenderKeyDistributionMessage.serialize()` is a fixed 72-byte body
    (chainId ‖ iteration ‖ chainKey ‖ signingKey, the SnowChat body);
    `deserialize(bytes, groupId:, senderId:)` takes the group and sender
    from the caller's authenticated context and returns `null` on a
    malformed body. The JSON form is gone.
  - `processSenderKey` returns `bool`; a chain already held is never
    replaced.
  - `SignalProtocolService` no longer exposes `createSenderKey`,
    `processSenderKey`, `encryptGroupMessage`, `decryptGroupMessage`,
    `senderKeyManager`, `skdmTracker` or `messageSendLog`. Use a
    `SenderKeyManager` directly and persist `toJson()` yourself; the
    session store no longer writes `senderKeys` (ignored on load, dropped
    on the next save).

### Added

- `verifyEd25519Strict()` and `isAcceptableEd25519PublicKey()`
  (`ed25519_strict.dart`).
- `encodeSealedPlaintext()` / `sealedPlaintextBlock`
  (`sealed_plaintext.dart`, SnowChat security review S4): opt-in padding
  of a JSON message plaintext with JSON whitespace to a multiple of a
  block (512 bytes by default) before Double Ratchet encryption, so
  messages that fit one block travel in Sealed Sender envelopes of one
  size (PreKey messages with their identity binding included). A plain
  JSON decoder reads it back; byte-identical to the SnowChat app.
- `SignalProtocolService.archiveSessionsOf(peerId)` — archive the
  sessions with every device of a peer (the peer says its sessions are
  gone and its current device is not known).
- `IdentityBindingFailure.bindingRequired`.
- Sender Key v4: `senderKeyWireV4`, `senderKeyBindingLength`,
  `senderKeyMessageOverhead`, `senderKeyMessageLength()`,
  `senderKeyDistributionLength`, `SenderKeyException`,
  `SenderKeyFailure`, `SenderKeyManager.fromJson()`.
- Tests: `ed25519_strict_test`, `identity_binding_mandatory_test`,
  `session_archive_test`, `sealed_trusted_keys_test`, `sealed_sender_tamper_test`,
  `sealed_padding_test`, a rewritten `sender_key_test` (with a v4 golden
  vector computed by the SnowChat app's code), and new refusal /
  migration cases in the session, store and service tests.

### Removed

- **`IdentityPinStore`** (`identity_pin_store.dart`) and
  **`IdentityKeyChangedException`** (`identity_key_changed_exception.dart`)
  — the TOFU identity model, deprecated in 0.3.0, removed as in the
  app (`0aa549b`). With bindings mandatory there is no unverified key to
  pin and no "verified legacy peer changed keys" state to block on.
- The legacy admission machinery: `admitUnbound`, pending key changes and
  `acceptPendingChange`, `importLegacyPin`, `seedLegacyIdentityKeys`
  (and the one-time IK seeding in `loadSessionStore`),
  `remoteIdentityKeySnapshot()`, `edLegacySourced`, `isPeerVerified` /
  `InMemoryVerifiedIdentityStore.verifiedLookup`, the
  `legacyKeyChanged` / `legacyKeyChangeBlocked` / `interceptionSuspected`
  events.
- **`MessageSendLog`** (`message_send_log.dart`). Not a Signal-protocol
  primitive: an application retry log that kept sent plaintexts for
  24 hours inside the session store so a retry request could be answered
  by re-encrypting them. Plaintext at rest is a liability, and whether
  and how to resend is application policy (libsignal leaves it to the
  app too). The reference app removed it with its retry path
  (2026-11-22).
- **`SenderKeyDistributionTracker`** (`sender_key_tracker.dart`). Not a
  Signal-protocol primitive: bookkeeping of which members hold the
  current Sender Key, i.e. application distribution policy. It was only
  meaningful together with the v1 group design the app removed
  (`f137f43`); who receives a key belongs to the application's
  membership logic.
- Sender Key v3 / v1 message formats, `rotateSenderKey()` and rotation
  versions (call `createSenderKey()` again and distribute the result),
  the origin-SKDM cache and `getExistingSKDM()`, `needsResave` and the
  legacy record migrations, `maxGroupSize` (a group-size limit is
  application policy).

### Migration from 0.3.x

1. **Identity.** Construct every `SignalProtocolService` with a
   persistent `VerifiedIdentityStore` (records AND latches). Every peer
   must publish an Identity Binding v1 (`IdentityBindingV1.sign` +
   upload) before it can be reached or can reach you; peers that relied
   on TOFU are now refused with `bindingRequired`. Remove
   `senderIdentityKeyEd25519:` from `decryptMessage` calls and pass
   `envelopeDeviceId` / `identityDirectoryLookup` instead. Rename
   `pinFromInviteLink` → `pinAccountKey`; drop your `readMetadata` /
   `writeMetadata` / `isPeerVerified` overrides and any handling of
   `IdentityKeyChangedException`, `acceptPendingChange` and the removed
   events. Existing 0.3.x records keep working: bound records are read
   as before; unbound ones are read as account-key pins (their TOFU keys
   are dropped).
2. **Sealed Sender.** Pin your server's Sealed Sender verify key(s) in
   the application build and pass them as
   `SealedSenderService(trustedServerKeys: [...])`; never take the key
   from a server response. Rotate by shipping the next key in the list
   before switching the server.
3. **Sender Key.** v4 is a wire break: upgrade every member, then have
   each member call `createSenderKey()` and distribute the 72-byte
   `serialize()` body over its 1:1 sessions; the receiver calls
   `SenderKeyDistributionMessage.deserialize(bytes, groupId:, senderId:)`
   with the group and the sender taken from the authenticated 1:1
   context. Compute the same 32-byte `binding` on both sides (e.g.
   `sha256(groupId ‖ messageId)` with the library's `sha256`). Persist
   `SenderKeyManager.toJson()` yourself (encrypted); the group state that
   0.3.x kept inside the session store is no longer loaded.
4. **Retries.** If you used `messageSendLog` to answer retry requests,
   keep any such log in your application (or, better, let the sender
   re-send from its own outbox).
5. **Sessions.** Sessions created by 0.3.x keep working. Sessions
   persisted before 0.3.0 (no remote identity key) are purged the first
   time the peer's bound sessions are enforced; the next send runs X3DH
   again.

### Not included

- SnowChat group protocol v2 (signed membership log, zkgroup credentials,
  the sealed group envelope), account-deletion proofs, the
  `EncryptedMessageHandler` orchestration, contact notices, the vouching
  marks of its `VerifiedIdentityStore` (`vouch` / `isVouched` — the
  app's group-picker policy) and the app's pinned production / dev
  Sealed Sender keys: application or SnowChat-specific. The v4 signature
  label stays byte-identical to the app (`SnowChat_GV2_Msg_v1`, see the
  hardcoded-labels risk) so the golden vector is shared.

## [0.3.0-alpha.1] - 2026-11-10

Second backport from the reference SnowChat deployment. These fixes had been
running in the SnowChat app since May–August 2026 but were only present in
the app's copy of the crypto code; this release brings the published library
back in line with it. Each fix is covered by a new regression test in
`test/signal_protocol_service_test.dart`.

This release also ships **Identity Binding v1** (SnowChat `1f90c4e`,
November 2026): account-signed Signal identities that a malicious server
cannot substitute, with Safety Number v2 over account keys. It replaces the
TOFU-only identity model of 0.2.x (see Added / Deprecated). Tests:
`test/identity_binding_test.dart`, `test/verified_identity_store_test.dart`,
`test/identity_binding_session_test.dart` (shared golden vectors in
`test/fixtures/identity_binding_v1.json`).

### ⚠️ Breaking

- **X3DH HKDF info is now domain-separated by path** (SnowChat `ddfbe6d`).
  The unified `SnowChat_X3DH` info string is replaced by
  `SnowChat_X3DH_4DH` (no one-time prekey) and `SnowChat_X3DH_5DH` (with a
  one-time prekey). A silent mismatch between initiator and responder on
  whether an OPK was used now fails on the first AEAD check instead of
  deriving a quietly wrong shared secret. **0.2.x and 0.3.x peers cannot
  establish NEW sessions with each other.** Existing Double Ratchet sessions
  are unaffected (the ratchet never re-runs X3DH HKDF). Upgrade all peers
  together.
- **`saveSessionStore` returns `Future<bool>`** (was `Future<void>`) — see
  Changed. Callers that ignore the result keep compiling.
- **`decryptMessage(senderIdentityKeyEd25519: …)` throws `ArgumentError`
  when the service has an `identityStore`.** In that mode the sender is
  verified from its binding (or via `identityDirectoryLookup`); a
  server-supplied Ed25519 key is exactly what the binding replaces, so it is
  refused loudly instead of being silently ignored. Unchanged without an
  `identityStore`.
- **`SignalProtocolService(identityPinStore:, identityStore:)` together
  throws `ArgumentError`.** Pick one identity model.

### Fixed

- **First-contact Sealed Sender messages were lost** (SnowChat `c062a09`).
  Sealed Sender hides the inner Signal message type from the transport, so a
  receiver that took `messageType` from the transport (defaulting to 1)
  misrouted the first prekey message from a new contact as a normal message;
  the X3DH responder branch never ran and the message could never be
  decrypted. New `SignalProtocolService.resolveSealedMessageType(drCiphertext,
  certIdentityKey)` derives the type from the self-describing DR ciphertext
  (prekey messages carry `identityKey` + `ephemeralKey`; normal messages
  never do). Non-JSON input degrades to type 1.
- **Receive-first bootstrap failed if the first PreKey message was lost**
  (SnowChat `dc71736`). `encryptMessage` used to clear the pending-PreKey
  state after the first send, so every later message was type-1 and a peer
  that never received the first one could not build the inbound session.
  The initiator now keeps emitting PreKey (type-2) messages until it
  successfully decrypts an inbound message on that specific session
  (libsignal behavior). The retire is per-session, never per-peer, so
  concurrent-initiation (glare) sessions are not flipped to type-1
  prematurely. The pending state is persisted in the session store.
- **Re-sent PreKey message after a reset was undecryptable** (SnowChat
  `dc71736`). A type-2 message whose one-time prekey was already consumed
  now falls back to archived sessions (as type-1 messages already did)
  before failing. `IdentityKeyChangedException` still propagates untouched.
- **Missing one-time prekey silently downgraded X3DH to 4-DH** (SnowChat
  `ddfbe6d`). When a PreKey message names a one-time prekey that is not in
  the local store, `decryptMessage` now throws `SignalProtocolException`
  instead of deriving a mismatched shared secret and installing a
  permanently broken session.
- **Torn session-store writes** (SnowChat `591d0b9`). `saveSessionStore`
  now writes to a uniquely-named temp file and renames it over the target,
  so a crash mid-write or two concurrent saves can no longer leave a
  corrupt ciphertext that loses every session on the next load.

### Added

- **Identity Binding v1** (SnowChat `1f90c4e`). A device's X25519 identity
  key and Ed25519 signing key are signed by the user's long-term ACCOUNT
  key, from which the peer id is derived, so anyone who knows a peer id can
  verify that peer's keys offline.
  - `IdentityBindingV1`: 172-byte message (`0xFF` prefix — no UTF-8 string
    signer can produce it — fixed-length fields), fail-closed `verify()`
    (canonical signature scalar S < L, small-order / non-canonical account
    keys rejected, constant-time id derivation check), `sign()` from an
    account seed, `nextEpoch()` minting rule, strict parsers. Byte-identical
    to the SnowChat server/app golden vectors.
  - `IdentityIdScheme` (pluggable account-key -> peer-id derivation; ids
    are 36 ASCII chars) with the SnowChat-compatible default
    `SnowChatIdScheme`.
  - `IdentityBinding` (server wire form), `EmbeddedIdentityBinding` (inside
    PreKey messages), `LocalIdentityBinding` (our own).
  - `VerifiedIdentityStore` (abstract: storage primitives + policy —
    monotonic epoch latch that survives `remove()`, invite-link pinning,
    pending-change re-verification, legacy pin import, one-time IK seeding,
    identity events) and `InMemoryVerifiedIdentityStore` (reference, tests).
  - `IdentityAdmission`: bound / unbound admission, highest-valid-epoch
    device selection, non-consuming directory pre-admission
    (`admitDirectory`), promotion notices (`deviceKeysChanged` vs
    `interceptionSuspected`).
  - `IdentityBindingInvalidException` (typed, non-retryable, with
    `IdentityBindingFailure` reason).
  - `SignalProtocolService(identityStore: …)`: `createSession` admits the
    bundle before X3DH (`identityBinding` / `identityBindingUnparseable` /
    `accountPublicKey` bundle keys); PreKey messages embed our binding
    (`setLocalIdentityBinding`); `decryptMessage` verifies the sender's
    binding offline — over the X3DH header identity key, against
    `envelopeDeviceId`, against the latch — before any signed / one-time
    prekey is used, with `identityDirectoryLookup` for binding-less senders;
    sessions record `remoteIdentityKey`, and sessions (active + archived)
    that do not match a bound peer's key are purged
    (`enforceBoundSessions`); legacy records are seeded once from the
    persisted remote identity keys on `loadSessionStore`.
  - Legacy (binding-less) peers follow a Signal-style policy: unverified ->
    keys updated + `legacyKeyChanged` event; verified -> held as pending and
    `IdentityKeyChangedException` until `acceptPendingChange`.
- **Safety Number v2** — `SafetyNumber.forAccountKeys()` hashes both users'
  account keys (version 2), so both peers always see the same 60 digits and
  a device reinstall does not change them. Byte-compatible with SnowChat.
- **`DoubleRatchetSession.remoteIdentityKey`** — persisted in `toJson()`;
  absent for sessions saved by earlier versions.
- **`IdentityKeyChangedException.peerId`** — alias of `peerSnowchatId`.
- **Sealed Sender Step 9 identity cross-check** (SnowChat `c062a09`).
  `resolveSealedMessageType` rejects a prekey message whose X3DH identity
  key does not equal the identity in the server-signed sender certificate
  (constant-time compare, opaque `StateError('Sealed message rejected')`).
  This check was documented in `sealed_sender.dart` but never implemented
  before.
- **Signed-prekey self-heal accessors** (SnowChat `591d0b9`):
  `signedPreKeyPublicKey(keyId)` and `hasAnySignedPreKey`. They let the
  caller detect that the signed prekey its server advertises is not held
  locally (which makes every receive-first X3DH fail with "Signed prekey N
  not found") and re-arm it. The reconcile policy itself (when to rotate,
  server comparison, counters) stays in the application, because it needs
  the caller's server API and secure storage.
- **`MessageSendLog.addAlias(primaryId, aliasId)`** (SnowChat `faf645d`).
  Registers a second lookup key (typically the server-assigned message id)
  for an existing entry so retry requests that reference the server id can
  be answered.

### Deprecated

- **`IdentityPinStore`** and the `identityPinStore:` constructor parameter.
  TOFU on the Signal Ed25519 key, keyed by device id, cannot detect a server
  substituting keys on first contact or after a reinstall. Still honoured
  when no `identityStore` is set; carry existing pins over with
  `VerifiedIdentityStore.importLegacyPin`.

### Changed

- **`saveSessionStore` returns whether bytes reached disk.** `false` when no
  store encryption key is set or the write failed. Callers that upload
  prekeys should persist first and refuse to upload on `false`
  (persist-before-advertise).

### Not included

- Application-side Identity Binding pieces stay in the SnowChat app: the
  migration of its pre-binding SecureStorage key layout
  (`signal_identity_pin:*`), keychain-locked (BFU) deferral and
  cross-isolate caching of its store implementation, account-key storage and
  the purpose-bound auth-challenge signer, binding upload / self-check /
  re-sign against its server, invite-link (`?k=`) parsing, held-message
  queueing and UI. They depend on the app's storage, server API and UI; the
  library exposes the hooks they build on (`VerifiedIdentityStore`
  primitives, `importLegacyPin`, `IdentityBindingV1.sign` / `nextEpoch`,
  `IdentityAdmission.admitDirectory`, identity events).
- App-only orchestration from the same SnowChat commits (session-manager
  signed-prekey reconcile, prekey upload mutex, message-queue placeholders,
  server-side atomic OPK consume / replace) is application or server logic
  and is intentionally not in this library.

## [0.2.0-alpha.1] - 2026-04-20

Backport of hardening work done on the reference SnowChat deployment
(`~/Developments/SnowChat-voip`) that was previously only applied at the
application layer.

### Added

- **`SignalProtocolService` — archived sessions.** Superseded sessions are
  kept for a 1-hour TTL instead of being hard-deleted so that in-flight
  messages encrypted under an old ratchet remain decryptable. New methods:
  `archiveSession()`, `archiveDecryptDirty` getter, `_tryDecryptFromArchive`
  (internal), TTL-aware persistence via `saveSessionStore` /
  `loadSessionStore`.
- **`SignalProtocolService` — multi-session per peer.** Each peer now holds
  a `List<DoubleRatchetSession>` (MRU at tail, LRU-evicted beyond 5) to
  handle X3DH concurrent initiation. Encrypt picks `list.last`; decrypt
  trial-decrypts all sessions newest-first.
- **`SignalProtocolService` — trial-decrypt with snapshot/restore.** Every
  decrypt attempt snapshots the session via `DoubleRatchetSession.toJson`
  before calling `decrypt` and restores it on failure. This is the primary
  defense against forged messages corrupting ratchet state (see the security
  note on `DoubleRatchetSession`). Direct callers of
  `DoubleRatchetSession.decrypt` must implement equivalent semantics.
- **`SignalProtocolService` — TOFU identity pinning.** New optional
  constructor parameter `identityPinStore: IdentityPinStore?`. When
  supplied, a peer's Ed25519 verify key is pinned on first encounter and
  constant-time compared on subsequent encounters. Mismatches raise
  `IdentityKeyChangedException` so the caller can run their Safety Number
  workflow. Runs on both send-side (`createSession`) and receive-side
  (`_receiveSession` / prekey envelope decrypt), fail-closed when the
  sender's Ed25519 key is missing from the envelope.
- **`SignalProtocolService` — remote identity key cache.** Learned X25519
  identity keys are cached in `_remoteIdentityKeys` and persisted inside
  the session store so `SealedSenderService.seal()` has them available
  without re-fetching the prekey bundle.
- **`SignalProtocolService` — `hasStoreEncryptionKey` getter.** Allows
  callers to short-circuit key-derivation setup once the key is installed.
- **`SignalProtocolService` — session key PII masking.** Log and exception
  messages mask session keys to `first8...last4` so full identifiers do
  not leak into stack traces, crash reports, or device logs.
- **`IdentityPinStore`** (new) — abstract TOFU pin interface. The library
  does not prescribe persistence; callers supply an implementation backed
  by platform-secure storage (Keychain, Keystore, etc.).
- **`IdentityKeyChangedException`** (new) — typed exception for TOFU
  mismatches, with expected/actual keys exposed.
- **`SenderKeyDistributionMessage.chainId`** (new field, backward-compat).
  Receivers can now align state generation to the wire chainId when the
  sender rotates keys. Legacy SKDMs (without the field) deserialize as
  `chainId = 0`.
- **`SenderKeyManager` — origin SKDM cache.** `createSenderKey()` caches
  the iter=0 SKDM in `_originSKDMs` so that `getExistingSKDM()` returns a
  decryptable SKDM covering all past messages in the current generation.
  Persisted inside the session store.
- **`SenderKeyManager.removeSenderKeyForMember()`** — escape hatch to
  break out of permanent decrypt failure loops caused by stale / corrupt
  remote sender key state.
- **`SenderKeyManager.needsResave` flag** — `fromJson()` drops malformed
  legacy `"<groupId>:"` entries and sets this flag so the caller can
  immediately persist a clean store.
- **`MessageSendLog` — 1:1 + group retry.** Redesigned API:
  `record(messageId, plaintext, {conversationId, isGroup})`. Retention
  raised to 500 entries / 24 hours. `fromJson` is backward-compatible
  with the legacy `groupId`-only schema.
- **`generateOneTimePreKeysIsolateWorker`** (new top-level) — isolate-safe
  worker for `PreKeyGenerator.generateOneTimePreKeys`. Compatible with
  both Flutter's `compute()` and pure-Dart `Isolate.run()`. The bundled
  `SignalProtocolService.generateOneTimePreKeys` now uses `Isolate.run()`
  automatically so ~7.9s X25519 batches no longer block the calling
  isolate.

### Changed

- **`SenderKeyManager.processSenderKey()` — chainId-aware replay.** Same
  chainId drops duplicate SKDMs. Different chainId triggers state
  replacement (rotation or legacy-0 migration). Legacy `chainId = 0`
  records are cleared on first real SKDM arrival so they don't waste
  decrypt-loop cycles.
- **`SenderKeyManager.decryptGroupMessage` — drift-retry safety.** Caches
  the current message key BEFORE ratcheting so a caller's durable INSERT
  failing after `decrypt` returned can re-fetch the key on retry instead
  of hitting "no cached key".
- **`SenderKeyManager` — empty senderId / myId rejected at the producer.**
  `createSenderKey`, `getExistingSKDM`, `encryptGroupMessage`,
  `rotateSenderKey` now throw `ArgumentError` rather than silently
  creating state at map key `"<groupId>:"`.
- **`SignalProtocolService.saveSessionStore` — plaintext fallback
  removed.** If no encryption key has been installed via
  `setStoreEncryptionKey`, the save is **skipped entirely** rather than
  writing identity + ratchet material to disk in the clear. Tamper
  protection (refusing plaintext fallback once a store was ever
  encrypted) was already present; this change closes the first-save
  window.
- **`SignalProtocolService.decryptMessage`** now accepts an optional
  `senderIdentityKeyEd25519` parameter for receive-side TOFU on prekey
  envelopes. Ignored for `messageType == 1` and for prekey envelopes
  that match an already-existing session.

### Documentation

- **`DoubleRatchetSession`** — class-level security note added explaining
  that `decrypt()` mutates state before the AEAD check and that direct
  callers must implement snapshot/restore. Links to
  `SignalProtocolService._trialDecrypt` as the reference pattern.

### Migration notes

- **Wire format**: `SenderKeyDistributionMessage` gains a `chainId` field
  but remains byte-compatible with 0.1.x peers — missing field
  deserializes as `0`. Mixed-version group conversations continue to
  work as long as at least one SKDM round trip happens after 0.2.0
  rolls out.
- **Session store**: new `archivedSessions` and `remoteIdentityKeys`
  keys are written on save. Legacy stores load cleanly (missing keys
  treated as empty).

### Known limitations / deliberate non-changes

- `DoubleRatchetSession.decrypt` itself is **not** changed in this
  release. The state-mutation-before-AEAD behaviour is documented and
  defended at the service layer via `_trialDecrypt`, which is how the
  SnowChat production deployment handles it. Direct callers of
  `DoubleRatchetSession` must mirror that pattern.
- No external third-party audit has been performed. The `SECURITY.md`
  audit history reflects internal reviews only.

## [0.2.0-alpha] - 2026-04-12

### Added

#### Sealed Sender (sender anonymity)
- `sealed_sender.dart` -- Core Sealed Sender cryptographic service.
  - `SealedSenderService.seal()`: Wraps a DR/SK ciphertext in an anonymous
    envelope using ephemeral X25519 DH with the recipient's identity key,
    HKDF key derivation, and XSalsa20-Poly1305 AEAD encryption. Includes
    random padding (64-byte aligned, 512-byte minimum) to resist traffic
    analysis.
  - `SealedSenderService.unseal()`: Decrypts the envelope, verifies the
    sender certificate (Ed25519 signature + expiry), performs replay
    detection (EK_seal-based LRU cache, 10K entries, 24h TTL), and
    validates timestamp window (24h).
  - `UnsealedMessage`: Result data class containing sender identity,
    message context, timestamp, and inner DR ciphertext.
  - Defense-in-depth: ephemeral private keys zeroed after use, DH results
    zeroed after HKDF derivation, OKM zeroed after key extraction.

- `sender_certificate.dart` -- Server-signed sender certificate.
  - `SenderCertificate`: 177-byte fixed-size binary format binding
    SnowChat ID, device UUID, X25519 identity key, and expiry with an
    Ed25519 server signature.
  - `SenderCertificate.toBytes()` / `SenderCertificate.fromBytes()`:
    Deterministic serialization/deserialization.
  - `SenderCertificate.verify()`: Version check + expiry check + Ed25519
    signature verification against server's verify key.

### Security notes

- Sealed Sender error messages are intentionally uniform ("Sealed message
  rejected") to prevent oracle attacks that could distinguish between
  decryption failure, certificate failure, or replay detection.
- Replay protection operates at two levels: EK_seal uniqueness check
  (before DH computation to save CPU on replays) and timestamp window
  validation (24-hour tolerance).
- Inner payload padding uses CSPRNG random bytes (not zeros) to resist
  compression-based side channels.

---

## [0.1.0-alpha.1] - 2026-04-07

### Added

- Initial alpha release extracted from the SnowChat messenger project.
- Pure Dart implementation of the Signal Protocol with zero native
  dependencies.

#### Cryptographic primitives
- `x25519.dart` — X25519 Diffie-Hellman key exchange via TweetNaCl's
  `crypto_scalarmult` (raw, no HSalsa20). Includes Ed25519 ↔ X25519 key
  conversion via TweetNaClExt.
- `hkdf.dart` — Pure Dart SHA-256, HMAC-SHA256, and HKDF (RFC 5869)
  implementations.

#### Signal Protocol — 1:1 messaging
- `prekey_bundle.dart` — PreKey bundle data class with Ed25519 signature
  verification.
- `x3dh.dart` — Extended Triple Diffie-Hellman key agreement
  (Signal X3DH specification).
- `double_ratchet.dart` — Double Ratchet algorithm with header AEAD
  binding, forward secrecy, post-compromise security, and
  out-of-order message handling via skipped message keys.

#### Signal Protocol — group messaging
- `sender_key.dart` — Sender Key implementation for group messaging.
  Supports Multi-State SenderKeyRecord (5 generations), out-of-order
  cache (up to 25,000 messages forward), and 31-bit random chain_id
  for generation identification.
- `sender_key_tracker.dart` — Distribution tracker that records which
  members have received the current sender key, enabling O(K) instead
  of O(N) SKDM redistribution.
- `message_send_log.dart` — 24-hour message log infrastructure for
  retry-request handling.

#### File encryption
- `file_encryptor.dart` — XSalsa20-Poly1305 file body encryption with
  per-file keys derived via HKDF.

#### Service layer
- `signal_protocol_service.dart` — High-level orchestrator combining
  X3DH session establishment, Double Ratchet messaging, and Sender Key
  group messaging.

#### Logging
- `logger.dart` — Optional debug logging facade. By default the library
  produces no log output. Users can register a callback via
  `setSignalProtocolLogger()` to receive internal debug messages.

### Security audit history (inherited from SnowChat)

This implementation has undergone three rounds of internal security
review prior to extraction:

- Round 1: 7 issues found (C-1, C-2, C-3, H-1 ~ H-4) — all resolved.
- Round 2: 4 additional issues — all resolved.
- Round 3: 2 actionable issues (N-5, N-7) — resolved.

Notable security fixes:
- Use raw `crypto_scalarmult` instead of `Box.sharedKey` (the latter
  applies HSalsa20 on top, which is incompatible with Signal Protocol).
- Reject all-zero X25519 DH outputs to prevent small-subgroup attacks.
- Header AEAD binding in Double Ratchet to prevent message reordering
  across rachet steps.
- 64-bit big-endian SHA-256 length encoding (FIPS 180-4 compliance).
- Explicit Ed25519 signature verification on signed prekeys.

### Known limitations

- **No external security audit.** This is an alpha-quality library
  extracted from an in-development project. Do not use in production
  without independent cryptographic review.
- **Wire format compatibility with libsignal not verified.** This
  implementation has been tested against itself only. Do not assume
  it can interoperate with other Signal Protocol implementations.
- **No Sealed Sender, PNI, or ZKGroup.** These features are not
  implemented.
- **No persistence layer.** Storage interfaces are not provided —
  callers must implement their own session/identity stores.
- **Side-channel resistance.** Dart VM/JIT execution may exhibit
  timing characteristics that differ from native implementations.
  No formal side-channel analysis has been performed.

### Notes

- Extracted from the SnowChat messenger project (private repository).
- The original codebase contains additional integration code
  (storage, networking, UI, business logic) that is not part of this
  library.
