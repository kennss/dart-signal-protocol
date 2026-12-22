# dart_signal_protocol

> **A Pure Dart implementation of the Signal protocol family — X3DH, Double Ratchet, Sender Key and Sealed Sender — with two Pure Dart dependencies and no native code.**

[![Pub Version](https://img.shields.io/badge/pub-0.7.0-orange.svg)](#)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-iOS%20%7C%20Android%20%7C%20Desktop%20%7C%20Dart%20VM-blue.svg)](#)

`dart_signal_protocol` delivers the **full Signal Protocol stack in Pure Dart**: X3DH key agreement, Double Ratchet messaging, Sender Key group encryption, and **Sealed Sender** (sender anonymity). No Platform Channels, no native binaries, no JNI/Swift bridges — one codebase that runs identically on iOS, Android, Desktop, and Dart VM targets.

This library is the extracted cryptographic core of **[SnowChat](https://snowchat.calidalab.ai)**, an end-to-end encrypted messenger whose server keeps no social graph. SnowChat has been running the hardened service-layer version of this code in production. The public package contains the backport of those hardenings. `0.7.0` keeps the 1:1 session state in a transactional store you provide: every operation computes on a copy, commits it, and only then returns (see [`§ Where the 1:1 state lives`](#where-the-11-state-lives)). `0.6.0` brought **Sealed Sender v3** (a static layer keyed by the sender's identity key, so a certificate alone no longer lets anyone seal in its account's name; contexts and per-context windows checked), **copies told from failures** in the Double Ratchet, **consumed records and an opened journal under the caller's control**, one-time prekeys spent only by a message that decrypts, **replayed prekey messages refused by base key**, **sessions tried only for the certified sender identity**, **retirement of superseded signed prekeys**, **a session store that is never read as plaintext** and SHA-256 / HMAC from `package:crypto`, after **mandatory Identity Binding v1** (account-signed Signal identities that a malicious server cannot substitute; peers without one are refused, no TOFU fallback), **strict Ed25519** for every signature that decides trust, **pinned Sealed Sender server keys** and the **Sender Key wire format v4** (0.4.0) — plus documentation of the residual risks. Please read [`§ Known Risks Before You Use`](#known-risks-before-you-use) before adopting, and [`§ Migrating from 0.6.x`](#migrating-from-06x) if you are upgrading.

**Two Pure Dart dependencies. ~10,000 lines (with doc comments).**

---

## Security Status

| Review | Status |
|--------|--------|
| Internal security audits (multiple rounds, 2026-03 ~ 2026-12) | Findings of the 1:1 session layer resolved in 0.7.0; residual risks documented below |
| Sealed Sender 6-stage internal audit pipeline; Sealed Sender v3 (SnowChat, 2026-12) | Resolved within scope; since 0.6.0 consumed records live in the caller's store (durable recommended) |
| Production deployment — **SnowChat application** (service-layer code) | ✅ Active |
| Production deployment — **this pub package**, directly consumed | ❌ None verified |
| External third-party firm audit | Planned, no timeline |

### What this means in plain language

- ✅ The cryptographic primitives (X25519 DH, Ed25519, XSalsa20-Poly1305) come from `pinenacl`, a Pure Dart port of TweetNaCl; SHA-256 and HMAC-SHA256 from the dart-lang `crypto` package; HKDF (RFC 5869) is implemented here over it. No hand-rolled hash or MAC. Every signature that decides trust is verified with **strict Ed25519** (`verifyEd25519Strict`: canonical scalar S < L, no small-order or non-canonical keys) — plain TweetNaCl verification accepts both.
- ✅ X3DH, Double Ratchet, Sender Key, and Sealed Sender have been internally reviewed end-to-end.
- ⚠️ The **service layer** (`SignalProtocolService`) is what was battle-tested inside SnowChat. The lower-level classes (`DoubleRatchetSession`, `SenderKeyManager`, `SealedSenderService`) have known caller-responsibility contracts — see [`§ Known Risks`](#known-risks-before-you-use).
- ⚠️ **No external third-party audit** has been conducted. Do not deploy to high-stakes adversaries without additional review.
- ⚠️ The wire format uses `SnowChat_*` HKDF info labels and is **not compatible with libsignal**.
- ⚠️ Dart VM timing is not constant-time guaranteed; side-channel attacks on hostile multi-tenant environments are out of scope.

For security-sensitive disclosures, please email the maintainer directly (see [`SECURITY.md`](SECURITY.md)).

---

## Known Risks Before You Use

This library ships with a set of **caller-responsibility contracts** that you must honour to get the security guarantees advertised. Most of these are not enforceable at compile time; ignoring them will silently weaken your deployment.

### Where the 1:1 state lives

`SignalProtocolService` keeps sessions, base keys, prekeys and opened plaintexts in one of two places:

| | `stateStore:` given (recommended) | no `stateStore` |
|---|---|---|
| Where | your database, one record per session list / prekey / base key | in memory, and in one encrypted file you save and load |
| When is a step durable | when the operation returns: `encryptMessage` and `decryptMessage` commit first | when `saveSessionStore` returned `true` |
| Crash between two steps | nothing is lost | everything since the last save |

**Without a state store the order is yours to keep:**

- **Before you send:** `encryptMessage`, `saveSessionStore`, then send — and do not send when the save returned `false`. After a crash an unsaved step is taken again: the next message uses the same message key, and the receiver drops it as a copy (`DuplicateMessageException`, or `alreadySeen: true`), so a real message is lost without a word. Two different plaintexts are then also encrypted under one message key (the nonces are random, so the ciphertexts are not combinable, but the key is no longer used once).
- **Before you acknowledge:** `decryptMessage`, `saveSessionStore`, then acknowledge.
- **Before you upload prekeys:** generate, `saveSessionStore`, then upload.

`loadSessionStore` returns a `SessionStoreLoad`; look at its `status`. Only `missing` means a new install. `noKey`, `cannotBeRead` and `cannotBeOpened` mean that there is a state you did not get: do not make a new identity over it. `saveSessionStore` refuses (returns `false`) to replace a file this service neither loaded nor wrote.

#### Implementing `SignalStateStore`

One table is enough — `(kind, key, peer, value)`, primary key `(kind, key)`, an index on `peer` — in an **encrypted**, transactional database. Values hold private keys and plaintext in the clear; store them unchanged and never log one, nor the text of a database error.

```dart
class MyStateStore implements SignalStateStore {
  MyStateStore(this.db);
  final MyDatabase db; // your database wrapper

  int _generation = 0;
  @override
  int get generation => _generation;
  @override
  void raiseGeneration() => _generation++;

  @override
  Future<List<StateRecord>> loadAll() => _read('SELECT * FROM signal_state');
  @override
  Future<List<StateRecord>> loadPeer(String peer) =>
      _read('SELECT * FROM signal_state WHERE peer = ?', [peer]);
  @override
  Future<List<StateRecord>> loadKeys(String kind, Iterable<String> keys) async => [
        for (final key in keys)
          ...await _read('SELECT * FROM signal_state WHERE kind = ? AND key = ?', [kind, key]),
      ];

  @override
  Future<void> apply(StateBatch batch, {required int generation}) async {
    if (db.isInTransaction) throw StateError('apply() inside a transaction');
    try {
      await db.transaction((tx) async {
        for (final kind in batch.deletedKinds) {
          await tx.execute('DELETE FROM signal_state WHERE kind = ?', [kind]);
        }
        for (final (kind, key) in batch.deletes) {
          await tx.execute('DELETE FROM signal_state WHERE kind = ? AND key = ?', [kind, key]);
        }
        for (final MapEntry(key: (kind, key), value: put) in batch.puts.entries) {
          await tx.execute('INSERT OR REPLACE INTO signal_state (kind, key, peer, value) '
              'VALUES (?, ?, ?, ?)', [kind, key, put.peer, put.value]);
        }
        if (generation != _generation) throw const StaleSignalGeneration(); // rolls back
      });
    } catch (e) {
      throw SignalStoreUnavailable(e); // never print the cause
    }
  }

  Future<List<StateRecord>> _read(String sql, [List<Object?> args = const []]) async {
    try {
      return [
        for (final r in await db.select(sql, args))
          (kind: r['kind'] as String, key: r['key'] as String,
           peer: r['peer'] as String?, value: r['value'] as String),
      ];
    } catch (e) {
      throw SignalStoreUnavailable(e);
    }
  }
}
```

What `apply` must guarantee:

1. **All or nothing, and durable when it returns.** A ciphertext leaves the device because `apply` returned.
2. **Its own transaction, never one of the caller's.** Inside an outer transaction your commit is a savepoint, and the caller's rollback would take back a ratchet step whose ciphertext is already out. Throw a `StateError`.
3. **A throw means "unknown whether it was written".** A database can fail after the commit. Do not retry inside `apply`: the service reads the records again before it uses them.
4. **The generation is compared inside the transaction, last.** If it was raised meanwhile, write nothing.

One service per store: two isolates over one store would each go on from their own copy of a ratchet. [`test/state_store_contract_test.dart`](test/state_store_contract_test.dart) has these rules as tests; copy them for your implementation. `SignalStateStoreForTesting` is a map that is gone with the process — for tests and examples only.

`SignalStoreUnavailable` and `SignalNotReady` mean that **this device** could not do its part. They say nothing about the message in hand: do not acknowledge, record, report or answer it, and do not reset a session. It comes again.

At each start: `setIdentityKeyPair` / `setSigningKey` / `setRegistrationId` from your secure storage, `setLocalIdentityBinding`, then `await bindIdentity(publicKey)` (it removes the state of another identity) and `await load()`. Before you erase an account's database call `close()`. The identity keys are never in the state store.

#### Give the service the time: `TrustedTime.sawServer`

Archived sessions, base keys, skipped message keys, opened plaintexts and superseded signed prekeys are deleted by age. The age is measured with the earlier of the device's clock and the server's, so neither alone can make the device delete something early. **Until `TrustedTime.sawServer(ms)` was called in a run, nothing is deleted by age.** Call it with the time of a server answer (a `Date` header, a field of your API). Without a server time, `TrustedTime.sawServer(DateTime.now().millisecondsSinceEpoch)` trusts the device's clock alone.

### 1. Direct `DoubleRatchetSession.decrypt()` callers MUST implement snapshot/restore

[`DoubleRatchetSession.decrypt`](lib/src/double_ratchet.dart) advances ratchet state **before** the AEAD check succeeds. A forged message with a valid serialised header but a tampered ciphertext will roll `receivingChainKey` (and, in the DH-ratchet branch, `rootKey` + the whole receiving chain) forward, then throw on the Poly1305 check. A **single adversarial message can permanently desynchronise the chain** if the caller does nothing else.

[`SignalProtocolService`](lib/src/signal_protocol_service.dart) runs every attempt on a copy of the session; the copy takes its place only after the message opened and the new state was stored. **If you use `SignalProtocolService` you are covered.** If you call `DoubleRatchetSession.decrypt()` directly, you must implement the equivalent:

```dart
final snapshot = session.toJson();
try {
  return session.decrypt(message);
} catch (_) {
  restoreFromSnapshot(session, snapshot); // or replace with DoubleRatchetSession.fromJson(snapshot)
  rethrow;
}
```

The class-level docstring on `DoubleRatchetSession` carries this same warning.

### 2. Sealed Sender: the consumed record is yours — follow the receive order

The library keeps no replay cache. `SealedSenderService` requires a `ConsumedEnvelopeStore`: make it **durable** for 1:1 and group messages (a database table written before you acknowledge). `InMemoryConsumedEnvelopeStore` loses its records on restart — fine for tests and for call signals with their 5-minute window, not for messages.

#### Receiving a sealed message

```dart
// 1. Consumed already? Drop it (and acknowledge).
if (await sealed.isConsumed(envelope)) return ack();

// 2. Unseal. A rejection: acknowledge, record nothing, nothing in anyone's name.
final UnsealedMessage opened;
try {
  opened = sealed.unseal(
    receiver: bob.sealingIdentity!,
    sealedEnvelope: envelope,
    expectedContext: sealedType1to1,
    receivedAtMs: serverReceivedAtMs, // a queued delivery; null when live
  );
} on StateError {
  return ack();
}

// 3. Opened by an earlier delivery whose result was never stored? Use that
//    plaintext and do not decrypt again. Ask BEFORE decryptMessage: a copy is
//    not always reported as one (a session past its last 5 ratchet turns calls
//    it a failure), and the plaintext would be dropped as "lost".
Uint8List? plaintext;
try {
  plaintext = await bob.openedFor(opened.recordKey);
  // 4. Decrypt, keeping the plaintext with the ratchet state.
  plaintext ??= await bob.decryptMessage(
    senderId: opened.senderSnowchatId,
    deviceId: opened.senderDeviceId,
    ciphertext: opened.drCiphertext,
    messageType: bob.resolveSealedMessageType(opened.drCiphertext, opened.senderIdentityKey),
    certifiedIdentityKey: opened.senderIdentityKey,
    envelopeDeviceId: opened.senderDeviceId,
    keepOpenedAs: opened.recordKey,
  );
} on SignalStoreUnavailable {
  return retryLater(); // this device could not store or read: no ack, no record
} on SignalNotReady {
  return retryLater();
} on DuplicateMessageException {
  plaintext = null; // a plain copy: its result was stored
} on DuplicatePreKeyMessageException catch (e) {
  if (!e.alreadySeen) return lost(opened, refusal: e.refusal); // nobody can read it
  plaintext = null;
} on MessageKeyEvictedException {
  return lost(opened); // its key was dropped (the 500-key limit, or its age)
} on MessageGapException {
  startNewSessionFromThisSide(opened); // rate-limited: this direction is over
  return lost(opened);
} on MalformedMessageException {
  return ack(); // unparseable: unattributed — no record, nothing in anyone's name
} on SignalProtocolException catch (e) {
  if (e.code == identityStoreTransientCode) return retryLater(); // no ack, no record
  return lost(opened); // includes IDENTITY_NOT_CERTIFIED from resolveSealedMessageType
}

// 5. Without a SignalStateStore: the ratchet step is only in memory so far.
//    if (!await bob.saveSessionStore(path)) return retryLater();

// 6. Commit durably and idempotently (the effect may be applied once already),
//    then drop the kept plaintext — on EVERY terminal branch.
if (plaintext != null) await commitOnce(opened.recordKey, plaintext);
bob.forgetOpened(opened.recordKey);

// 7. Record, 8. acknowledge only once recorded. If markConsumed throws, do not acknowledge.
await sealed.markConsumed(opened);
return ack();

// A failure is put on the sender only when attributeFailure says so; only then is it recorded.
Future<void> lost(UnsealedMessage opened, {RefusedFirstMessage? refusal}) async {
  bob.forgetOpened(opened.recordKey);
  if (await bob.attributeFailure(opened.senderSnowchatId, opened.senderIdentityKey)) {
    await showLostOnce(opened); // stored
    if (refusal != null) await bob.refusalShown(refusal); // later copies: alreadySeen
    await sealed.markConsumed(opened);
  }
  return ack(); // unattributed: nothing in that account's name, no record
}
```

Never reset a session automatically on `DuplicateMessageException`, `DuplicatePreKeyMessageException`, `MessageKeyEvictedException` or a `SignalProtocolException` with `prekeyNotDecryptedCode`: a server can cause each of them at will. What does need a new session, and always from **this** side (`createSession`, then a message):

- `MessageGapException` that no other session answered: every later message of that session is as far ahead (see §2a).
- After `deleteSession`, or when your state was lost: the peer goes on with the old session, and its prekey messages under a known base key are refused. It learns of it only when you write first.
- First messages that keep failing with `prekeyNotDecryptedCode` or name a prekey you do not hold — the server handed out a wrong or an old prekey (see "Replaced one-time prekeys" in §2a). Every message of the peer in that session fails until it hears from you.

`attributeFailure` itself throws a transient `SignalProtocolException` (`identityStoreTransientCode`) when the identity store cannot be read — do not acknowledge then either.

Keep every record until it expires: store a keyed tag of the sender, not the sender id, and cap records per sender — but never below what an honest sender sends within the window. What the layers below still catch when a record is missing: the Double Ratchet reports a copy only within the session's last 5 ratchet turns (an older copy reads as a failure — and, attributed, as a "lost" message in the sender's name — unless `openedFor` still has it), a prekey message meets its base key, a Sender Key v4 message key reads once.

#### Sending a sealed message

Obtain a certificate for exactly `sealingIdentity.publicKey` (`certificate.isFor(...)`) **before** `encryptMessage`: `seal` refuses another identity (`SealingIdentityMismatch`), and by then the ratchet step is spent.

#### Windows

`SealedTimeWindows`: 1:1 and group envelopes within 8 days of now (7-day server retention + 1 day of skew), calls within 5 minutes, your own contexts 0x10..0xFF as configured. Give the **same** windows to `SealedSenderService` and `SignalProtocolService` — the base-key retention is derived from them (at least twice the largest window).

### 2a. Pass the certified identity key; drop duplicate prekey messages

- **`certifiedIdentityKey`** (required argument of `decryptMessage`): with Sealed Sender, pass the certificate's `senderIdentityKey`. Only sessions established with that identity are tried, and a prekey message whose X3DH identity differs is refused before anything is touched. Pass `null` only when your transport authenticates no identity key.
- **`DuplicatePreKeyMessageException`**: a prekey message whose base key already made a session, and that session cannot open it — a replay, or a copy after the ratchet moved on. No new session, no reset, no receipt. `alreadySeen: true` is a copy; `false` is a message this device cannot open. It is refused the same way each time it comes until you call `refusalShown(e.refusal)` — do that once you have stored that it was lost.
- **`DuplicateMessageException`** / **`MessageKeyEvictedException`**: a copy of a message a session already opened / a message whose skipped key was dropped, by the 500-key limit or because it was older than the largest Sealed Sender window (lost). Neither is a reason to reset. "Copy" is what this side can tell: a sender that crashed before it stored its ratchet step sends a **new** message with a used key, and it is reported as a copy too — which is why the sender must store before it sends.
- **`MessageGapException`**: the message is more than 500 messages ahead of the session. The header is not authenticated at that point, so a sender (or whoever can send in its name) can claim it; but when it is real, that direction of the session has ended — every later message is as far ahead. Start a new session from this side, within a rate limit.
- **`MalformedMessageException`**: the message does not parse; it says nothing about its claimed sender.
- **`attributeFailure(senderId, certifiedIdentityKey)`**: whether a failure may be put on that account — only when this device's bound record of it has that identity key. Ask it before doing anything in the sender's name.
- **Freshness window.** The service keeps the base key of every incoming prekey message for `baseKeyRetention` — by default twice the largest Sealed Sender window, 16 days; a shorter value is refused. Sealed Sender refuses 1:1 envelopes more than 8 days from now in either direction, so within that time a replay meets the base key — in every spelling of the key, after `clearAllSessions` and after `deleteSession`. It does not after `clearIdentity`, after the state was lost, or when more than 2,000 base keys of one account are known (new first messages of the account are then refused). If your transport has no such window, refuse prekey messages older than half the retention yourself.
- **Uploading prekeys.** Prekeys are stored when `generateSignedPreKey` / `generateOneTimePreKeys` return (with a state store; else save first). Report every answer of the server with `preKeysAnswered(signedPreKeyId:, batch:, accepted:)`; with no answer (timeout) report nothing — the server may have them. Before you make new ones ask `signedPreKeyToSendAgain` and `oneTimePreKeysToSendAgain`: what the server never accepted is sent again instead. Rotate the signed prekey when `lastSignedPreKeyAcceptedAt` is older than your period; a superseded private key is deleted 30 days after the next key was accepted (`sweep` or `retireSignedPreKeys`).
- **Replaced one-time prekeys.** `preKeysAnswered` expects a server that drops the unused one-time prekeys of an account when it takes a new batch. A key it handed out just before can still be in a message on its way: the newest 500 replaced keys stay. A first message that names an older one cannot be opened (`SignalProtocolException`, lost), and neither can the later ones of that session until you write to the peer from a new session.
- **Archived sessions.** `archiveSession` puts sessions aside for an hour. One that was made from a first message of the peer then stays under its base key for the rest of the base-key retention (16 days by default), so messages under way still open: a device extracted in that time holds those receiving states. At most 16 such states per account and 500 per device; `deleteSession` removes them at once.
- **Limits.** `SignalLimits` has them all: 5 active and 5 archived sessions per device, 500 skipped keys per session, 1,000 in the archived and kept states of one account, 2,000 known base keys per account.

### 3. Identity Binding v1 is **mandatory** — you must provide a persistent `VerifiedIdentityStore`

`SignalProtocolService(identityStore: …)` requires an identity store. Every new session — send side and receive side — goes through identity admission before X3DH, and a peer that does not present a valid account-signed binding is **refused**: there is no TOFU fallback and no configuration without identity checks (since 0.4.0).

| Threat from a hostile server | Outcome |
|---|---|
| Substitutes a peer's bundle (send side) | ❌ refused — `signatureInvalid` / `accountKeyMismatch` |
| Swaps the X3DH header identity key of a PreKey message | ❌ refused — the binding is verified over the header key, before any prekey is touched |
| Strips the binding of a peer (first contact or later) | ❌ refused — `bindingRequired`, or `downgrade` for a latched peer |
| Replays an older, validly signed binding | ❌ refused (`epochRegression`) once this device accepted a newer one of that account. ⚠️ A device that never met the newer binding accepts the older one (see below) |
| Works together with a malicious contact that bound another person's device keys to its own account | ⚠️ messages can appear in the wrong conversation (see below) |
| Signs bindings with a stolen account key (leaked recovery phrase) | ⚠️ accepted; surfaced as a `deviceKeysChanged` notice |

**How Identity Binding v1 works.** Each user has a long-term Ed25519 **account key**, and the peer id is *derived* from it (`IdentityIdScheme`; the default `SnowChatIdScheme` is `"snow" + hex(key[0..16])`). Every device signs a 172-byte binding — `0xFF || "SnowChat_IdentityBinding_v1" || peerId || deviceId || epoch || X25519 identity key || Ed25519 key` — with the account key. Anyone who knows the peer id can verify a bundle **offline**; the server is only a relay. The receiver also verifies the binding embedded in PreKey (type-2) messages *before* any signed/one-time prekey is touched, so a rejected sender cannot burn your one-time prekeys. A per-peer **latch** (highest accepted epoch) is never deleted: once a peer has proven a binding, bindings older than it are refused.

**What a binding does not prove.** Two limits need a new protocol version; 0.7.0, which keeps the wire format, does not remove them:

- **That the account holds the device keys.** The binding is a signature of the account key over device keys, not a proof of possession of them, and neither X3DH nor the Double Ratchet names the two peer ids. A malicious *contact* can bind your friend's public device keys to its own account. What you then write to that contact can be passed on by it and opens at your friend as a message from you to your friend; with the help of the server, your friend's answer can be shown to you as written by the contact. No text is invented and nobody reads what they could not read anyway, but words appear in the wrong conversation. Put the intended receiver's peer id into your plaintext payload and check it when you open a message; compare Safety Numbers.
- **That it is the latest one.** A device that never saw the newer binding of an account accepts an older one the server hands it. Whoever holds the keys of that older install (a sold or extracted phone) can then read what is sent there. The peer finds out when it meets the newer binding.

**What you must provide** (the library cannot do these for you):

1. **A persistent `VerifiedIdentityStore`** subclass on platform-secure storage, implementing `readRecord` / `writeRecord` / `deleteRecord` / `readLatch` / `writeLatch`, and — since 0.7.0, optional but recommended — `readLatchKeys` / `writeLatchKeys`. Persist the record *and* the latch; the latch must survive contact deletion and must never decrease. Without the latch keys, once a record was removed two bindings the account signed with the *same* epoch can be swapped. The primitives run inside the store's lock for that account: they must not call the store's other methods or the service. `InMemoryVerifiedIdentityStore` is a reference for tests only.
2. **Peer ids derived from account keys.** If your ids are not a function of an account key, bindings cannot be verified against them — supply your own `IdentityIdScheme` (36 ASCII chars, ≥ 128 bits of the key).
3. **A binding for every device.** Sign with `IdentityBindingV1.sign()` (it can only sign 0xFF-prefixed binding messages), install it with `setLocalIdentityBinding()` so it is embedded in your PreKey messages, and upload it next to your prekey bundle. Keep every other use of the account key purpose-bound — never expose a "sign arbitrary bytes" API backed by it. Mint epochs with `IdentityBindingV1.nextEpoch()`: your local high-water mark goes into `exclusiveFloors`; the maximum a server reports goes into `unprovenFloors`, where a value more than 24 hours ahead is ignored — otherwise a server could push your epoch to the end of the range and lock the account out. Persist the epoch before signing.
4. **Server cooperation.** Store and serve `binding.wire` and the account public key next to the prekey bundle, and pass them to `createSession` as `identityBinding` (parsed with `IdentityBinding.tryParseWire`; a present-but-unparseable binding must be flagged with `identityBindingUnparseable: true`, never dropped) and `accountPublicKey`. Prefer a **non-consuming** identity directory endpoint and pre-admit with `IdentityAdmission.admitDirectory()` before fetching a bundle, so a refused peer never costs a one-time prekey. Pick among multiple devices with `IdentityAdmission.selectDevice()`.
5. **Receive side.** Pass `envelopeDeviceId` (the device your authenticated envelope / sealed-sender certificate names) to `decryptMessage`. There is no directory lookup on the receive path (since 0.6.0): a PreKey message without an embedded binding is refused — asking a directory would tell its server whether this device knows the sender.
6. **Error handling.** `IdentityBindingInvalidException` is terminal — show it, do not retry (retries only burn one-time prekeys). Surface `VerifiedIdentityStore.events` (`deviceKeysChanged`, `bindingRejected`) to the user.
7. **Safety Numbers over account keys.** Use `SafetyNumber.forAccountKeys()`; it is stable across device reinstalls and identical on both sides.

Optional hardening: `VerifiedIdentityStore.pinAccountKey()` pins a peer's account key from an out-of-band source (invite link, QR code, the user's own authenticated backup) and latches the peer immediately.

### 3a. Sealed Sender server keys must be **pinned in your build**

`SealedSenderService(trustedServerKeys: [...])` accepts a sender certificate only when one of the listed Ed25519 keys signed it. Ship the key(s) inside the application (constants or bundled configuration) and **never take them from a server response**: a server that can hand out its own key can sign a certificate for any account and impersonate any sender. Rotate by releasing a build that trusts the current **and** the next key, then switching the server, then dropping the old key in a later release.

### 4. `SignalProtocolService` imports `dart:io`; Flutter Web builds WILL fail

`SignalProtocolService.saveSessionStore` / `loadSessionStore` use `dart:io`'s `File` class. This means:

- ✅ iOS, Android, macOS, Windows, Linux, Dart VM — full support.
- ❌ Flutter Web — `dart:io` is unavailable; build fails.

A `SignalStateStore` removes the need for the file, but the service still imports `dart:io` for it. If you need Web today, you can use the lower-level classes (`DoubleRatchetSession`, `SenderKeyManager`, `X3DH`, `PreKeyGenerator`) directly and implement persistence yourself — those modules do not import `dart:io`. `SealedSenderService` and `SenderCertificate` read and write 64-bit big-endian timestamps with integer shifts, which dart2js computes in 32 bits: they are not usable on Web as they stand (VM and AOT only). The `Platform` badge above reflects this reality (previous badges incorrectly listed Web as supported).

### 5. HKDF `info` labels are hardcoded to `SnowChat_*`

All domain-separation labels are constants:

```dart
_x3dhInfo4DH     = "SnowChat_X3DH_4DH"   // X3DH without one-time prekey
_x3dhInfo5DH     = "SnowChat_X3DH_5DH"   // X3DH with one-time prekey (since 0.3.0)
_rkInfo          = "SnowChat_Ratchet"
_infoEphemeral   = "SnowChat_SealedSender_v3_ephemeral" // Sealed Sender v3 (since 0.6.0)
_infoStatic      = "SnowChat_SealedSender_v3_static"
IdentityBindingV1.label = "SnowChat_IdentityBinding_v1" // binding format label (since 0.3.0)
_boundSignatureLabel = "SnowChat_GV2_Msg_v1"            // Sender Key v4 signature label (since 0.4.0)
```

If you use this library as the cryptographic core of a non-SnowChat product, your keys are derived under SnowChat's domain separation. Two consequences:

1. Forensically your keys are traceable to this library's brand — acceptable for most use cases, but note it.
2. A future version may accept these labels via a config object; that would be a **wire-breaking** change. Track the [`CHANGELOG`](CHANGELOG.md) before upgrading.

---

## Migrating from 0.6.x

0.7.0 does not change the wire format: 0.6.0 and 0.7.0 devices talk to each other. A session-store file written by 0.6.0 loads. The API changes; the full list, with what to write instead, is in the [`CHANGELOG`](CHANGELOG.md).

1. **Decide where the state lives** ([above](#where-the-11-state-lives)). To move a file into your database: construct the service with `stateStore:`, `setStoreEncryptionKey(key)`, `final r = await service.loadSessionStore(path)`. It writes the whole state in one commit, once, and only into an empty store. Put `r.identity` (the identity keys; the state store does not hold them) into secure storage, then delete the file. `stateStoreNotEmpty` means an earlier run moved it and was interrupted before the deletion: `r.identity` is there again.
2. **Call `TrustedTime.sawServer`** — without it nothing is deleted by age.
3. **Ask `await openedFor(recordKey)` before `decryptMessage`**, and handle `SignalStoreUnavailable` / `SignalNotReady` as "retry later".
4. **`markSignedPreKeyAccepted(id, now)`** → `await preKeysAnswered(signedPreKeyId: id, batch: batch.id, accepted: true)`; `generateOneTimePreKeys` returns a `OneTimePreKeyBatch` (`.keys` is the old list).
5. **`await`** `clearIdentity()`, `clearAllSessions()`, `retireSignedPreKeys()` and `openedFor()`: they are futures now.

## Migrating from 0.4.x

0.6.0 is wire-breaking for Sealed Sender (envelope v3; v1 is refused) and API-breaking; upgrade all peers together. Names below are those of 0.6.0; see the section above for what 0.7.0 changed. Full list in the [`CHANGELOG`](CHANGELOG.md).

1. **`SealedSenderService(trustedServerKeys:, consumedStore:)`** — the store is required (durable for messages), and the receive order of [§2](#2-sealed-sender-the-consumed-record-is-yours--follow-the-receive-order) applies: acknowledge only after `await markConsumed(...)` completed.
2. **`identityPrivateKey` is gone** — `seal(sender: service.sealingIdentity!)`, `unseal(receiver: service.sealingIdentity!, expectedContext: ...)`.
3. **`receivedAtMs`** for queued deliveries; **`isFor`** before encrypting.
4. **`decryptMessage(certifiedIdentityKey:)`** is required: `unsealed.senderIdentityKey` for a Sealed Sender message, `null` for a transport that authenticates no identity key. **`identityDirectoryLookup` is removed.**
5. **Copies**: `DuplicateMessageException`, `DuplicatePreKeyMessageException(alreadySeen:)`, `MessageKeyEvictedException` — never a reset; `attributeFailure` before acting in the sender's name.
6. **Signed prekeys**: `markSignedPreKeyAccepted` / `retireSignedPreKeys` / `lastSignedPreKeyAcceptedAt` (see §2a).
7. **Session store**: `isStoreEncrypted` and `markStoreEncrypted` are removed; a store loads only when it decrypts under the store key — plaintext stores are never read.
8. **Dependencies**: `crypto`; Dart SDK 3.4 or later.

## Migrating from 0.3.x

0.4.0 is wire- and API-breaking; upgrade all peers together. Full list in the [`CHANGELOG`](CHANGELOG.md).

1. **TOFU is gone.** `SignalProtocolService` requires `identityStore:`; `IdentityPinStore`, `IdentityKeyChangedException`, `acceptPendingChange`, `importLegacyPin`, `seedLegacyIdentityKeys`, `isPeerVerified` and the legacy events are removed. Every peer needs an Identity Binding v1; peers without one are refused (`bindingRequired`). Drop `senderIdentityKeyEd25519:` from `decryptMessage`. `pinFromInviteLink` is now `pinAccountKey`. Existing bound records keep working; unbound 0.3.x records are read as account-key pins (their TOFU keys are dropped).
2. **Sealed Sender keys are pinned.** `SealedSenderService(serverVerifyKey: k)` → `SealedSenderService(trustedServerKeys: [k])`, with `k` shipped in your build; `SenderCertificate.verify(k)` → `verify([k])`.
3. **Sender Key wire format v4.** `encryptGroupMessage` / `decryptGroupMessage` → `encryptBoundGroupMessage` / `decryptBoundGroupMessage` with a 32-byte binding; the distribution message is a 72-byte body whose group and sender come from your context; the service no longer holds group state (use `SenderKeyManager` and persist `toJson()`); after upgrading, every member creates and distributes a new key. `MessageSendLog`, `SenderKeyDistributionTracker`, `rotateSenderKey` and `getExistingSKDM` are removed.
4. **Strict Ed25519** needs no change from honest peers; malleated signatures and small-order keys are now refused.

---

## Why this library?

Every other path to Signal Protocol in Flutter is painful:

| Approach | Problem |
|----------|---------|
| Platform Channels + libsignal (Rust/C) | JNI for Android, Swift bridge for iOS, no Flutter Web |
| FFI wrapper (e.g., `libsignal_dart`) | Requires Rust toolchain per platform, heavy builds |
| `libsignal_protocol_dart` (MixinNetwork) | No Sealed Sender |
| Roll your own | Months of work, high risk of cryptographic bugs |
| Weaker E2EE scheme | No forward secrecy, no post-compromise security |

**`dart_signal_protocol` gives you X3DH, Double Ratchet, Sender Key and Sealed Sender in Pure Dart with two dependencies** — at the price of an independent wire format and no external audit yet (see below).

---

## Features

| Feature | Status |
|---|---|
| X25519 Diffie-Hellman | ✅ via TweetNaCl `crypto_scalarmult` (raw, no HSalsa20) |
| Ed25519 signatures | ✅ via pinenacl; **strict** verification (S < L, no small-order keys) for every trust decision |
| HKDF-SHA256 (RFC 5869) | ✅ over `package:crypto` HMAC-SHA256; wipes its own buffers |
| X3DH key agreement | ✅ |
| Double Ratchet | ✅ with header AEAD binding; copies detected before any state moves |
| Forward Secrecy | ✅ 1:1 — a message key is gone once used. Keys of messages that did not come stay until they come, for at most 8 days by default. Sender Key: forward only, by its chain |
| Post-Compromise Security | ✅ 1:1, once both sides have answered. ❌ Sender Key: a stolen sender key reads on until its owner makes a new one |
| Out-of-order message handling | ✅ up to 500 messages ahead; a larger gap ends that direction of the session (see §2a) |
| Sender Key (group messaging), wire format v4 | ✅ signature bound to the caller's context + header; one read per message key |
| Multi-State SenderKeyRecord (5 chains) | ✅ |
| Out-of-order group messages | ✅ up to 25,000 ahead; the keys of the last 2,000 skipped messages of a chain are kept, older ones are lost (`evicted`) |
| 31-bit random chain_id | ✅ |
| File encryption (XSalsa20-Poly1305) | ✅ |
| Small-subgroup attack mitigation | ✅ all-zero DH check |
| Sealed Sender v3 (ephemeral layer + static layer keyed by the sender's identity key) | ✅ contexts (1:1, group, call, custom) and windows per context |
| Sender Certificate (Ed25519 server-signed) | ✅ 177-byte fixed format; pinned trusted keys, rotation (see §3a) |
| Sealed plaintext padding (opt-in, JSON) | ✅ `encodeSealedPlaintext` |
| Identity Binding v1 — account-signed Signal identities, **mandatory** (see §3) | ✅ verify / sign / admission policy / store interface; caller provides storage + server support |
| Downgrade + replay protection for bound peers (latch, epochs) | ✅ against anything older than what this device accepted; it cannot tell that a binding is the latest (see §3) |
| Safety Number v2 over account keys | ✅ `SafetyNumber.forAccountKeys` |
| Compute on a copy, commit, then publish (service layer) | ✅ `SignalProtocolService` over your `SignalStateStore` |
| Archived sessions | ✅ 1 hour archived, then kept under their base key for messages under way — up to 16 days by default (see §2a) |
| Optional debug logging | ✅ user-provided callback |
| Sealed Sender consumed records | ✅ caller's `ConsumedEnvelopeStore` (durable recommended; see §2) |
| Opened journal (plaintext kept with the ratchet state until committed) | ✅ `keepOpenedAs` / `openedFor` / `forgetOpened` |
| Identity keys in the Double Ratchet associated data | ❌ needs a new protocol version (SECURITY R-2) |
| Flutter Web support | ❌ `SignalProtocolService` imports `dart:io` (see §4) |
| Configurable HKDF info labels | ❌ hardcoded `SnowChat_*` (see §5) |
| PNI (Phone Number Identity) | ❌ not implemented |
| ZKGroup credentials | ❌ not implemented (SnowChat's group protocol v2 uses libsignal's zkgroup outside this library) |
| Wire format compatibility with libsignal | ❌ independent implementation |
| External security audit | ❌ none |
| Bundled persistence layer | One encrypted file; a `SignalStateStore` over your database is yours to write |

---

## Installation

```sh
dart pub add dart_signal_protocol
```

or in `pubspec.yaml`:

```yaml
dependencies:
  dart_signal_protocol: ^0.7.0
```

Before `1.0.0` a minor version (0.6 → 0.7) may break the wire format and the API, so `^0.7.0` never moves you across one. Commit your app's `pubspec.lock`, and upgrade by changing the constraint after reading the [`CHANGELOG`](CHANGELOG.md).

> ⚠️ Published before an external audit. Read [`§ Known Risks Before You Use`](#known-risks-before-you-use) and [`SECURITY.md`](SECURITY.md) first; `1.0.0` waits for the external audit (see [`§ Status & roadmap`](#status--roadmap)).

## Quick Start

```dart
import 'package:dart_signal_protocol/dart_signal_protocol.dart';

// Optional: forward debug messages to your logger.
// (By default the library produces no output.)
setSignalProtocolLogger(print);

// Your account-key management supplies each user's 32-byte Ed25519 account
// seed; each install has a lowercase-UUID device id.
final Uint8List aliceSeed = loadAccountSeed('alice'), bobSeed = loadAccountSeed('bob');
const aliceDevice = 'aaaaaaaa-1111-4111-8111-111111111111';
const bobDevice = 'bbbbbbbb-2222-4222-8222-222222222222';

// Each side: a Signal service backed by a persistent VerifiedIdentityStore.
// (InMemoryVerifiedIdentityStore is for tests only — persist records AND latches.)
// The state store is for tests only too: implement SignalStateStore over your
// encrypted database (see "Where the 1:1 state lives").
final alice = SignalProtocolService(
    identityStore: InMemoryVerifiedIdentityStore(),
    stateStore: SignalStateStoreForTesting());
final bob = SignalProtocolService(
    identityStore: InMemoryVerifiedIdentityStore(),
    stateStore: SignalStateStoreForTesting());

// Without a server's time nothing is deleted by age: pass it whenever you see it.
TrustedTime.sawServer(serverTimeMs);

for (final s in [alice, bob]) {
  final identity = await s.generateIdentityKeyPair(); // -> your secure storage
  await s.bindIdentity(identity['publicKey'] as Uint8List);
  await s.generateSignedPreKey(1);
}
final bobOpks = await bob.generateOneTimePreKeys(200, 5);
// …after the server took the upload:
await bob.preKeysAnswered(signedPreKeyId: 1, batch: bobOpks.id, accepted: true);

// Bind each device's Signal keys to the user's ACCOUNT key (32-byte Ed25519
// seed from your key management). The peer id is derived from that key.
LocalIdentityBinding bind(SignalProtocolService s, Uint8List seed, String dev) =>
    IdentityBindingV1.sign(
      accountSeed: seed,
      deviceId: dev, // lowercase UUID
      // Strictly above every epoch this account ever signed:
      epoch: IdentityBindingV1.nextEpoch(
        nowMs: DateTime.now().millisecondsSinceEpoch,
        exclusiveFloors: [/* last minted locally */],
        unprovenFloors: [/* the maximum the server reports */],
      ),
      identityKey: s.identityPublicKey!,
      ed25519: s.verifyKey!,
    );
final aliceBinding = bind(alice, aliceSeed, aliceDevice);
final bobBinding = bind(bob, bobSeed, bobDevice);
alice.setLocalIdentityBinding(aliceBinding); // embedded in type-2 messages
bob.setLocalIdentityBinding(bobBinding);

// Bob uploads his bundle + bobBinding.wire.toWireJson() + accountPublicKey.
// Alice fetches it and parses the binding strictly:
final bobBundle = await bob.getPreKeyBundle()
  ..['oneTimePreKey'] = bobOpks.keys.first
  ..['identityBinding'] = IdentityBinding.tryParseWire(bobBinding.wire.toWireJson())
  ..['accountPublicKey'] = bobBinding.accountPublicKey;

// Verified against bobBinding.peerId BEFORE X3DH runs.
await alice.createSession(
  recipientId: bobBinding.peerId,
  deviceId: bobDevice,
  preKeyBundle: bobBundle,
);

final enc = await alice.encryptMessage(
  recipientId: bobBinding.peerId,
  deviceId: bobDevice,
  plaintext: Uint8List.fromList('Hello, Bob!'.codeUnits),
);

// Bob verifies Alice's embedded binding offline, before touching any prekey.
final plaintext = await bob.decryptMessage(
  senderId: aliceBinding.peerId,
  deviceId: aliceDevice,
  ciphertext: enc['ciphertext'] as Uint8List,
  messageType: enc['messageType'] as int,
  // This transport authenticates no identity key; with Sealed Sender pass
  // the certificate's (see below).
  certifiedIdentityKey: null,
  envelopeDeviceId: aliceDevice, // device named by your authenticated envelope
);
print(String.fromCharCodes(plaintext)); // "Hello, Bob!"
```

> **Note**: Prekey bundle distribution, session storage encryption key derivation, account-key management and the `VerifiedIdentityStore` persistence are your responsibility — see [`§ Known Risks #3`](#3-identity-binding-v1-is-mandatory--you-must-provide-a-persistent-verifiedidentitystore). A bundle or a PreKey message without a valid binding is refused with `IdentityBindingInvalidException`.

### Sealed Sender

```dart
// Pinned in your build — never fetched from the server (see §3a). The
// consumed store is yours: durable for messages (see §2).
const windows = SealedTimeWindows(); // give the same windows to SignalProtocolService
final sealed = SealedSenderService(
  trustedServerKeys: [serverSealedKey],
  consumedStore: myDurableConsumedStore,
  windows: windows,
);

// A certificate for exactly this device's identity key, BEFORE encrypting.
assert(myServerIssuedCertificate.isFor(alice.sealingIdentity!.publicKey));

// Optional: pad the JSON plaintext so messages that fit one block look alike.
final enc2 = await alice.encryptMessage(
  recipientId: bobBinding.peerId,
  deviceId: bobDevice,
  plaintext: encodeSealedPlaintext({'type': 'text', 'body': 'hi'}),
);
final envelope = sealed.seal(
  recipientIdentityPubKey: alice.getRemoteIdentityKey(bobBinding.peerId)!,
  sender: alice.sealingIdentity!,
  drCiphertext: enc2['ciphertext'] as Uint8List,
  certificate: myServerIssuedCertificate,
  messageContext: sealedType1to1,
);

// Bob: the receive order of §2 — isConsumed, unseal, decrypt with
// keepOpenedAs, commit, forgetOpened, markConsumed, then acknowledge.
```

### Group messaging (Sender Key v4)

```dart
// Persist aliceGroups.toJson() yourself — after encryptBoundGroupMessage and
// BEFORE you send: a step that is lost in a crash makes the next message use
// the same key, and receivers drop it as already read. A new group id must not
// contain ':'.
final aliceGroups = SenderKeyManager();
final bobGroups = SenderKeyManager();

// Alice gives her key to each member over the 1:1 session (72 bytes).
final skdm = aliceGroups.createSenderKey(groupId, alicePeerId);
// …encryptMessage(plaintext: skdm.serialize()) to Bob…
// Bob names the group and the sender from his authenticated context:
bobGroups.processSenderKey(SenderKeyDistributionMessage.deserialize(
    received, groupId: groupId, senderId: alicePeerId)!);

// Both sides compute the same 32-byte binding for a message.
final binding = sha256(Uint8List.fromList(utf8.encode('$groupId|$messageId')));
final ct = aliceGroups.encryptBoundGroupMessage(groupId, alicePeerId, plaintext, binding);
final pt = bobGroups.decryptBoundGroupMessage(groupId, alicePeerId, ct, binding);
// Failures throw SenderKeyException (malformed / noKey / signature / expired /
// tooFarAhead / evicted / decrypt); the stored key is never changed by a failure.
// After a member leaves: createSenderKey() again and distribute it.
```

---

## Project structure

```
lib/
├── dart_signal_protocol.dart               # public API entry (export)
└── src/
    ├── x25519.dart                         # X25519 DH wrapper
    ├── hkdf.dart                           # SHA-256 / HMAC (package:crypto), HKDF (RFC 5869)
    ├── ed25519_strict.dart                 # strict Ed25519 verification (S < L, no small-order keys)
    ├── prekey_bundle.dart                  # PreKey bundle + strict signature verify
    ├── x3dh.dart                           # Extended Triple Diffie-Hellman
    ├── double_ratchet.dart                 # Double Ratchet (see §1 on direct use)
    ├── sender_key.dart                     # Sender Key, wire format v4 (group messaging)
    ├── file_encryptor.dart                 # File body encryption
    ├── sealed_sender.dart                  # Sealed Sender v3, windows, consumed-store interface (see §2, §3a)
    ├── sealed_plaintext.dart               # opt-in JSON plaintext padding
    ├── sender_certificate.dart             # Ed25519 server-signed sender certificate
    ├── identity_binding.dart               # Identity Binding v1: format, verify, sign, IdentityIdScheme
    ├── identity_binding_exception.dart     # typed, non-retryable binding rejection
    ├── identity_admission.dart             # admission policy (bound only; device selection)
    ├── verified_identity_store.dart        # store interface + in-memory reference (see §3)
    ├── safety_number.dart                  # Safety Number v2 over account keys
    ├── identity_bytes.dart                 # internal byte helpers (not exported)
    ├── signal_protocol_service.dart        # high-level 1:1 orchestrator (Flutter-free but dart:io)
    ├── signal_state_store.dart             # SignalStateStore: the interface you implement
    ├── signal_peer_state.dart              # SignalLimits; the working copy of one account's state (internal)
    ├── signal_state_records.dart           # what the records hold (internal)
    ├── session_store_file.dart             # the state as one encrypted file; SessionStoreLoad
    ├── trusted_time.dart                   # TrustedTime: ages by the device's and the server's clock
    ├── lanes.dart                          # locks between operations (internal)
    └── logger.dart                         # optional debug logging facade
```

Total: ~10,000 lines of Dart code (including doc comments).

---

## Dependencies

This library has **two** runtime dependencies, both Pure Dart:

```yaml
dependencies:
  crypto: ^3.0.7     # dart-lang team: SHA-256, HMAC-SHA256 (HKDF is built over it here)
  pinenacl: ^0.7.0   # TweetNaCl Pure Dart port (Curve25519, Ed25519, XSalsa20-Poly1305)
```

`pinenacl` is a Pure Dart port of the well-vetted TweetNaCl library; `crypto` is maintained by the Dart team (it brings `typed_data`). No native binaries are linked, no Platform Channels are used. Dart SDK 3.4 or later.

The library does **not** depend on Flutter. `SignalProtocolService` imports `dart:io` for the session-store file — see [`§ Known Risks #4`](#4-signalprotocolservice-imports-dartio-flutter-web-builds-will-fail).

---

## What's implemented vs. what's missing

### Implemented

- **Cryptographic primitives**: X25519, Ed25519, XSalsa20-Poly1305 (via pinenacl); SHA-256, HMAC-SHA256 (via `crypto`); HKDF-SHA256 (here).
- **Signal Protocol algorithms**: X3DH, Double Ratchet, Sender Key.
- **Security mitigations**: small-subgroup DH attack defense, header AEAD binding, strict Ed25519 for signed prekeys / sender certificates / Sender Key messages / identity bindings, all-zero DH rejection, fail-closed on a missing sender Ed25519 key.
- **Identity Binding v1** (0.3.0, mandatory since 0.4.0): account-signed Signal identities verified offline against the peer id on both send and receive paths, refusal of peers without a binding, downgrade latch, epoch anti-replay, canonical-signature / small-order key checks, bound-session purge, Safety Number v2 over account keys.
- **Group messaging** (Sender Key wire format v4, 0.4.0): signature bound to a caller-supplied context hash and the message header, one read per message key, typed failures that never change the stored key, multi-state records (5 chains), out-of-order cache, 72-byte distribution body.
- **Sealed Sender v3** (0.6.0): an ephemeral layer that hides the sender's identity key and a static layer keyed by it (only the holder of the certificate's identity key can seal in its name), derived nonces, contexts and windows per context, certificate expiry at the (clamped) receive time, consumed records over the caller's store, Ed25519 server-signed sender certificates checked against pinned keys, random padding, opt-in plaintext padding; byte-identical to SnowChat's v3 (shared golden vectors).
- **1:1 state** (0.7.0): every operation computes on a copy, writes one commit through a `SignalStateStore` and then publishes; locks between operations; limits per account and per device; dates by two clocks; or one encrypted file with typed load results.
- **Receive-first robustness** (backported in 0.3.0-alpha.1): persistent PreKey messages until the peer replies, sealed messageType recovery + Sealed Sender Step 9 identity cross-check, one-time-prekey fail-loud, 4DH/5DH X3DH domain separation, atomic session-store writes, signed-prekey self-heal accessors.

### Not implemented

- **Persistence back-ends**: the `SignalStateStore` over your database (or the key of the session-store file), the persistent `VerifiedIdentityStore` and Sender Key record persistence (`SenderKeyManager.toJson`) are left to the caller.
- **Account-key management and binding upload**: storing the account seed, the epoch high-water marks and uploading / re-uploading the binding are application concerns.
- **Networking**: prekey bundle fetch, message delivery, etc., must be handled externally.
- **PNI (Phone Number Identity)**: Signal's phone-number-decoupled identity system.
- **ZKGroup / group membership**: zero-knowledge group credentials and membership management (who may receive a Sender Key) are application concerns.
- **Wire format compatibility with libsignal**: not a goal. The AEAD, the KDF labels and the message encoding differ, so neither side can read the other's messages or sessions.
- **A durable consumed-record store**: the interface and the contract are here; the storage is yours (see [`§ Known Risks #2`](#2-sealed-sender-the-consumed-record-is-yours--follow-the-receive-order)).
- **Identity keys in the Double Ratchet associated data** (needs a new protocol version; SECURITY R-2).
- **Both peer ids bound into the session, and knowing that a binding is the latest one** (need a new protocol version; §3).
- **Flutter Web support** (see [`§ Known Risks #4`](#4-signalprotocolservice-imports-dartio-flutter-web-builds-will-fail)).
- **Configurable HKDF info labels** (see [`§ Known Risks #5`](#5-hkdf-info-labels-are-hardcoded-to-snowchat_)).

The original SnowChat project provides storage, networking, identity-store and group-membership implementations layered on top of this library. They are not included here because they depend on Flutter, drift, secure_storage, libsignal's zkgroup and other SnowChat-specific infrastructure.

---

## Comparison with libsignal

|  | dart_signal_protocol | libsignal (official) |
|---|---|---|
| **Language** | Pure Dart | Rust + bindings |
| **Native dependencies** | None | JNI / Swift / Node bindings |
| **Size** | ~10,000 lines of Dart (with doc comments) | A much larger Rust code base |
| **External audit** | ❌ | ✅ multiple |
| **Production users (direct consumption)** | 0 (alpha) | ~2 billion (via Signal) |
| **Sealed Sender** | ✅ | ✅ |
| **PNI** | ❌ | ✅ |
| **ZKGroup** | ❌ | ✅ |
| **Server-proof identity keys** | ✅ Identity Binding v1 (account-signed, mandatory) | Safety Numbers / key transparency |
| **Wire format** | self-compatible | libsignal canonical |

**Key takeaway**: libsignal has the audit pedigree, 2 billion users, and features (PNI, ZKGroup) we do not offer. We provide **Pure Dart portability and Sealed Sender support without native bindings**. Choose based on your platform constraints and threat model. This library is Apache-2.0; libsignal is AGPL-3.0.

---

## Contributing

Contributions are welcome — especially from developers with cryptography or security backgrounds.

High-impact contributions:

- **Security review** of any algorithm implementation
- **Unit tests** for cryptographic edge cases (tampered headers, out-of-order bursts, state-rollback proofs)
- **Behaviour comparison with libsignal**: the same schedule of sends, losses, reordering, copies and resets should give the same outcome per message. The bytes cannot match (see [`§ Known Risks #5`](#5-hkdf-info-labels-are-hardcoded-to-snowchat_)). A harness that links libsignal (AGPL-3.0) has to live outside this repository
- **Side-channel analysis** of timing-sensitive operations
- **A durable `ConsumedEnvelopeStore`** reference implementation (addresses `§ Known Risks #2`)
- **More runnable examples** (the `example/` directory)
- **A `SignalStateStore`** over a common Dart database package, as a package of its own
- **`SignalProtocolService` without `dart:io`** (addresses `§ Known Risks #4`)
- **Configurable HKDF info labels** (addresses `§ Known Risks #5`)
- **Bug reports** and fixes

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for details.

---

## Security policy

Please open a GitHub issue for general bug reports.

For security-sensitive vulnerabilities, please follow [`SECURITY.md`](SECURITY.md).

---

## License

[Apache License 2.0](LICENSE) — see also [`NOTICE`](NOTICE).

Copyright (C) 2026 Kennt Kim, Calida Lab.

Since 0.4.1 this library is released under the Apache-2.0 license, so it can be used in open-source and closed-source applications alike, including apps distributed through the App Store and Google Play. Versions up to and including 0.4.0 were published under the GNU AGPL-3.0 and remain available under those terms.

This is an independent implementation written from the Signal Protocol specifications; it contains no code from Signal's `libsignal` (which is AGPL-3.0).

---

## Acknowledgments

This library is built on the shoulders of:

- **[Signal Foundation](https://signal.org)** — for designing the Signal Protocol and publishing the specifications. The protocol documents at https://signal.org/docs/ are the canonical reference.
- **[pinenacl](https://github.com/ilap/pinenacl-dart)** by ilap — the Pure Dart port of TweetNaCl that provides our cryptographic primitives. Without pinenacl, this library would not be possible.
- **[TweetNaCl](https://tweetnacl.cr.yp.to/)** by Daniel J. Bernstein et al. — the original C library that pinenacl is ported from.
- **[libsignal](https://github.com/signalapp/libsignal)** — the reference implementation we tried to match (where possible).

---

## Status & roadmap

- [x] Initial extraction from SnowChat (`0.1.0-alpha.1`)
- [x] Sealed Sender support (`0.2.0-alpha`)
- [x] Service-layer hardenings backport (`0.2.0-alpha.1`) — archived sessions, trial-decrypt, TOFU pin interface, plaintext-save refusal
- [x] Public disclosure of residual risks (this README update)
- [x] Receive-first / Sealed Sender first-contact fixes backport (`0.3.0-alpha.1`) — **wire-breaking for new X3DH sessions with 0.2.x peers**
- [x] Identity Binding v1 + Safety Number v2 (`0.3.0-alpha.1`) — `IdentityPinStore` deprecated
- [x] Mandatory identity bindings, strict Ed25519, pinned Sealed Sender keys, Sender Key wire format v4 (`0.4.0`) — **wire- and API-breaking**, TOFU removed
- [x] Sealed Sender v3, prekey replays refused by base key, certified sender identity, signed-prekey retirement, no plaintext session store, copy detection, caller-owned consumed records, opened journal, one-time prekeys spent after decrypt, `package:crypto` (`0.6.0`) — **wire- and API-breaking**
- [x] 1:1 state in a transactional store of the integrator, one commit per operation, limits, ages by two clocks (`0.7.0`) — **API-breaking, same wire format**
- [ ] Identity keys in the Double Ratchet associated data (a new protocol version)
- [ ] `SignalProtocolService` without `dart:io` (Flutter Web unblock)
- [ ] Configurable HKDF info labels
- [ ] External third-party security audit
- [ ] Unit test coverage > 80%
- [ ] Behaviour comparison with libsignal (same message schedule, same outcome; harness outside this repository)
- [x] pub.dev publication (`0.6.0`)
- [ ] `1.0.0` after the external audit
- [ ] Stable `1.0.0` release

There is no fixed timeline. Progress depends on community interest and contributor availability.

---

## About SnowChat

[SnowChat](https://snowchat.calidalab.ai) is an end-to-end encrypted messenger built by Calida Lab: no phone number, a server that keeps no social graph (friend lists stay on the phone, group membership is hidden), and a server you can run yourself. Its messaging protocols (X3DH, Double Ratchet, Sender Key, Sealed Sender) are this Pure Dart code; its group membership uses libsignal's zkgroup, which is not part of this library.

This library is the extracted cryptographic core. SnowChat adds the application layer: Flutter UI, encrypted drift persistence, Socket.IO transport, group protocol v2 and the on-device contact list. Where this library's caller-responsibility contracts require storage-layer decisions (replay dedup, identity store, session-store encryption), SnowChat's application layer supplies them.

For inquiries: kennt@calidalab.ai
