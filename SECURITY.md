# Security Policy

## Reporting Vulnerabilities

**This is a cryptographic library. Security vulnerabilities have serious consequences.**

If you discover a security vulnerability, please report it responsibly:

- **Email**: kennt@calidalab.ai
- **DO NOT** open public GitHub issues for security vulnerabilities
- **Response time**: 72 hours
- **Disclosure window**: 90 days before public disclosure

### What to include

- Description of the vulnerability
- Reproduction steps (proof-of-concept code if applicable)
- Affected files and line numbers
- Potential impact and attack scenarios
- Suggested fix (if any)

---

## Security Audit History

All audits to date have been **internal**. No external third-party firm audit has been conducted. Findings marked "Resolved" were resolved within the scope of that internal audit; residual risks that extend beyond that scope are listed in [`§ Residual Risks & Caller Contracts`](#residual-risks--caller-contracts) below.

| Date | Scope | Performed by | Result |
|------|-------|--------------|--------|
| 2026-12-22 | Whole library, from zero (findings L-01 to L-31), and the new 1:1 session layer of 0.7.0 | Internal | The 1:1 state had no owner: operations changed memory between awaits and the file was written when the caller thought of it, so overlapping operations, overlapping saves and crashes could use a message key twice, bring an older identity record back or leave sessions that no longer worked. Resolved in 0.7.0: one commit per operation over a `SignalStateStore`, locks in one order, saves one after another, a file that cannot be read is never replaced. Also resolved: a base key in another spelling was not recognised; `deleteSession` left sessions that still opened; `clearAllSessions` forgot the base keys; an identity-store failure read as "nothing to purge"; a server could push the identity epoch to its end; limits for what one account can make this device keep; ages that one wrong clock could cut short. Not resolved, because they need a new protocol version: R-2, R-11, and that a binding cannot be known to be the latest (M-3). |
| 2026-12-10 | 0.6.0 backport (library vs. SnowChat `46dcacd..61d016d` — Sealed Sender v3 — and the SnowChat 2026-12-10 security report F-08..F-11, F-14, F-20, F-31) | Internal (AI-assisted) | Backported: Sealed Sender v3 (static layer — a certificate alone no longer lets anyone seal in its account's name; contexts checked; windows per context; expiry at the receive time), Double Ratchet copy detection (copies were turned into decrypt failures that callers answered with session resets), evicted skipped keys, F-14 per-base-key digests, one-time prekey spent only after decrypt in one synchronous step, no directory lookup on receive, opened journal, failure attribution, the identity private key kept inside the service. Library-side fixes of the report: `markConsumed` propagates a store failure and the store is a required argument (F-08), base-key retention derived from the window (48 h < 8 days; F-09), opened-journal byte cap and 8-day lifetime (F-11), expiry time clamped to [timestamp - skew, now] (F-20), hand-rolled SHA-256 / HMAC replaced by `package:crypto` (F-31, partly). Not in this release: F-29 (R-2 below). |
| 2026-12-09 | Backport review, first part — released in 0.6.0 (library vs. the SnowChat reference after 2026-11-23, its 2026-11-30 security review) | Internal (AI-assisted) | Backported: prekey replays refused by base key (an OPK-less first message could be replayed into a new session), sessions tried only for the certified sender identity, retirement of superseded signed-prekey private keys, no plaintext session-store load (a file that did not decrypt was read as plaintext JSON on the first load of a process), Sealed Sender replay cache filled only after the inner decrypt. Found during the port and fixed before release: a replay checked against a known base key could leave the live session advanced by one DH ratchet step (the rollback landed in a copy of the session list). |
| 2026-11-23 | 0.4.0 backport review (library vs. the SnowChat reference after 2026-11-10) | Internal (AI-assisted) | Found that the signed-prekey signature, the sender certificate and Sender Key messages were verified with plain TweetNaCl (accepting S ≥ L and small-order keys) while the reference refuses both — fixed with `verifyEd25519Strict`. Backported: mandatory bindings (TOFU first-contact substitution closed), pinned Sealed Sender keys (SnowChat SC-06), Sender Key v4 (context binding, signed header, one read per key), removal of the plaintext retry log. |
| 2026-11-10 | Identity Binding v1 (design + implementation review, SnowChat B-2) | Internal (AI-assisted, multi-pass) | Server key-substitution (SC-02) closed for bound peers; review findings (signing-oracle prefix, canonical S, small-order account keys, epoch floor, legacy-Ed weakness, notice-once, non-consuming pre-admission, strict parsing) resolved before release. |
| 2026-04-22 | Full protocol + service layer (Claude Opus 4.7 reconnaissance pass) | Internal (AI-assisted) | C-1, H-1, H-2, M-3, M-4 — resolved at service layer in v0.2.0-alpha.1 backport. C-2 documented as open limitation. |
| 2026-04 | Sealed Sender 6-stage review (design → code → critical audit → verification → fix → trace) | Internal | Resolved within scope (P0: 1, P1: 5). Replay-cache persistence carried forward as known limitation. |
| 2026-04 | Phase 8.7 E2EE stabilization (8 rounds, multi-agent reproduction + cross-verification) | Internal | 13 defects resolved. Zero plaintext leak paths found. |
| 2026-03 | Signal Protocol core (X3DH, Double Ratchet, Sender Key) — 3 internal reviews | Internal | Resolved within scope. |

**External audit — Planned.** Expected scope: side-channel analysis, deployment + opsec review, attestation. Targeted pre-`1.0.0`. If you are a cryptography auditor interested in reviewing this library, please reach out.

---

## Cryptographic Invariants

These MUST hold at all times. Violations are security bugs:

1. **X25519 DH all-zero check**: `x25519Dh()` rejects zero output (small-subgroup attack defense).
2. **No HSalsa20 on DH**: Uses `TweetNaCl.crypto_scalarmult()` directly, NOT `Box.sharedKey()`.
3. **Ephemeral keys zeroed after use**: the Sealed Sender ephemeral private key is zeroed in a `finally` block.
4. **Key material zeroed after use**: Sealed Sender wipes both DH outputs, both OKMs, the layer keys and the second salt; HKDF wipes its PRK, every T(i) and its input and the expanded block, and returns a copy.
5. **Domain separation**: Each protocol uses unique info strings / signature labels (`SnowChat_X3DH_4DH` / `SnowChat_X3DH_5DH`, `SnowChat_Ratchet`, `SnowChat_SealedSender_v3_ephemeral` / `SnowChat_SealedSender_v3_static`, `0xFF ‖ SnowChat_IdentityBinding_v1`, `0xFE ‖ SnowChat_GV2_Msg_v1`).
6. **The certificate names the key that sealed**: unseal accepts an envelope only when the certificate (strictly signed by a pinned key, not expired at the clamped receive time) names the identity key the static layer proved, the context is the expected one and the timestamp is in (0, 2^53) and within its context's window — all before the inner ciphertext is handed out. Every failure is one opaque error with no side effect.
7. **Consumed records are the caller's, and only for attributed outcomes**: `unseal` never records; the caller records with `markConsumed` (a required `ConsumedEnvelopeStore`) only outcomes that are final and attributed to the certificate's account, and acknowledges only after the record was written — `markConsumed` fails when it was not.
8. **Fail-closed on a missing or bad signed-prekey signature**: `createSession` refuses a bundle without the Ed25519 identity key or whose signed prekey does not verify (strictly), before identity admission or X3DH.
9. **No plaintext session-store file, either way, and none is lost**: `saveSessionStore` writes nothing if no encryption key is installed, and `loadSessionStore` loads nothing without a key and refuses a file that does not decrypt under it — a plaintext file is never read. A file that this service neither loaded nor wrote is never replaced. Saves run one after another, each through a temporary file renamed over the target. (A `SignalStateStore` gets the values in the clear: the database must be encrypted.)
10. **Identity admission before key material is used, always**: an identity store is required; bundles are admitted before X3DH; PreKey messages are admitted before any signed / one-time prekey is read or consumed, and the identity they prove is recorded only once the message opened. A peer without a valid binding is refused (`bindingRequired` / `downgrade`) and nothing is recorded for it — there is no TOFU path.
11. **Binding verification is fail-closed and never throws**: account key 32 B, canonical, not small-order; account key derives the peer id (constant time); canonical signature scalar (S < L); lowercase-UUID device id; 0xFF-prefixed fixed-length message, so no UTF-8 string signer can produce a valid binding.
12. **Latch never decreases and survives `remove()`**: a peer that once proved a binding can never be accepted unbound again; an epoch below the latch (or the same epoch for different keys) is rejected.
13. **Bound sessions only**: sessions (active, archived and kept under a base key) whose recorded remote identity key differs from a bound peer's key — or that recorded none — are purged before encrypt / decrypt and never used. When the identity store cannot be read, nothing is encrypted or decrypted (`identityStoreTransientCode`).
14. **Strict Ed25519 for every trust decision**: identity bindings, signed prekeys, sender certificates and Sender Key messages are verified with a canonical scalar (S < L) under a canonical, non-small-order key (`verifyEd25519Strict`). Plain `VerifyKey.verify` is never used to decide trust.
15. **Sealed Sender keys come from the build**: `SealedSenderService` verifies certificates only against the `trustedServerKeys` it was constructed with (non-empty, strict keys, copied); the library never accepts a key from the network.
16. **Sender Key messages are bound and read once**: the v4 signature covers the caller's 32-byte binding, the version, chain id and iteration, and the ciphertext; a message key is dropped once it has read its message; a failed read changes no stored key.
17. **Plaintext in the stored state only through the opened journal**: the state holds key material and ratchet state, plus — only when the caller asks for it with `keepOpenedAs` — the opened journal: plaintexts of messages opened but not yet committed, bounded by `OpenedJournalLimits` (2,000 entries, 4 MiB, 8 days by default) and dropped by `forgetOpened` (R-6). The 0.3.x retry log of sent plaintexts is gone.
18. **Certified identity only**: given a `certifiedIdentityKey`, `decryptMessage` tries only sessions whose recorded remote identity key equals it (constant time; active, archived and retained), and refuses a prekey message whose X3DH identity differs before identity admission or any prekey is touched.
19. **A base key makes one session**: a prekey message whose base key already made a session (within the base-key retention — at least twice the largest Sealed Sender window, 16 days by default) is opened by that state only; one it cannot open is a `DuplicatePreKeyMessageException` and changes no session — no new session, and the live session is restored when the attempt fails. The only state it changes is the message's digest, remembered under the base key: such a message is refused the same way each time until the caller says it was shown (`refusalShown`). A base key is recognised by its bytes and by the curve point it names, so another spelling of the same point is the same base key. `archiveSession`, `deleteSession` and `clearAllSessions` keep the hashes; `clearIdentity` and `bindIdentity` with another identity do not (a first message for the old identity cannot open under the new one).
20. **Superseded signed prekeys die**: the private key of a signed prekey superseded by an accepted newer one is deleted by `retireSignedPreKeys` / `sweep` 30 days later (measured as in 27).
21. **A copy is never a failure**: a message a session already opened is a `DuplicateMessageException` (or `DuplicatePreKeyMessageException(alreadySeen: true)`), detected before any state moves; no trial loop turns it into "no session could decrypt", and a session never ratchets with one of the peer's earlier keys.
22. **A one-time prekey is spent by a message that decrypts**: the session derived from a prekey message is kept, and its one-time prekey removed, only after the first message decrypted; session, base key, prekey and (if asked for) the plaintext are written in one commit, and nothing else uses the prekeys between the read and that commit.
23. **No network on receive**: `decryptMessage` and `attributeFailure` never call out; a prekey message without an embedded binding is refused.
24. **No getter hands out the identity private key**: Sealed Sender uses a `SealingIdentity` (public key + DH); the service returns the private key only once, from `generateIdentityKeyPair` (for the caller's secure storage) and from `loadSessionStore` when a file is moved into a state store, and writes it only to the encrypted session-store file, never to a `SignalStateStore`; `seal` refuses an identity that is not the certificate's.
25. **No home-made hash or MAC**: SHA-256 and HMAC-SHA256 come from `package:crypto`; the library's own HKDF is checked against RFC 5869, and HMAC against RFC 4231.
26. **Commit before use**: with a `SignalStateStore`, `encryptMessage` returns a ciphertext, and `decryptMessage` a plaintext, only after `apply` returned for the whole step. Memory changes only after the commit. After a commit whose outcome is unknown, the records are read again before they are used.
27. **Two clocks**: a record is dated with the later of the device's and the server's time, an age is measured with the earlier. Nothing is deleted by age before `TrustedTime.sawServer` was called in the run.
28. **One account cannot fill the device**: `SignalLimits` bounds sessions, archived sessions, kept states, skipped keys and base keys per account, and kept states per device. Over a limit of kept states the oldest go, their base keys stay known; past 2,000 base keys new first messages of that account are refused.
29. **A failure of this device is not a failure of a message**: `SignalStoreUnavailable`, `SignalNotReady` and `identityStoreTransientCode` change nothing and are never put on the sender.

---

## Cryptographic Implementation Policy

- **This library implements protocols, not primitives.** X3DH, the Double Ratchet, Sender Key, Sealed Sender and Identity Binding are our code, and we are responsible for them; they have had internal reviews only (see Security Audit History).
- **A primitive enters only as an existing implementation that has been publicly audited or formally verified and is maintained** — never written or ported here.
- **Present exception, stated:** the primitives come from pinenacl (a Dart port of TweetNaCl; no public audit known to us) and `package:crypto`. No other primitive is added on these terms; R-3 plans a native backend.
- **Post-quantum: no pure-Dart ML-KEM, or any other post-quantum primitive in Dart — ours or a third party's.** ML-KEM is where timing leaks have been exploited in practice (KyberSlash: secret-dependent division in many implementations, the reference code included), and the Dart VM gives no constant-time guarantee (R-3). Post-quantum key agreement comes only as a verified native implementation behind the primitive backend; it is a wire change, made together with SnowChat (R-8).

---

## Residual Risks & Caller Contracts

These are the risks the library cannot, on its own, eliminate. Addressing them is the caller's responsibility until the items listed in [`Roadmap`](#roadmap) are completed.

### C-1b — Direct `DoubleRatchetSession.decrypt()` callers can have sessions destroyed by a single forged message

**Description.** [`DoubleRatchetSession.decrypt`](lib/src/double_ratchet.dart) advances ratchet state (`receivingChainKey`, `receiveMessageNumber`, and in the DH-ratchet branch `rootKey` + `sendingChain*`) before the AEAD check runs. An attacker who delivers a message with a valid serialised header but a tampered ciphertext will push the ratchet forward by one step and then trigger the Poly1305 failure. Without rollback, a single adversarial message can permanently desynchronise the chain — all subsequent legitimate messages fail to decrypt because the receiver's key material has already moved past.

**Scope.** Any caller that invokes `DoubleRatchetSession.decrypt()` directly, bypassing `SignalProtocolService`.

**Mitigation (if you use `SignalProtocolService`).** [`SignalProtocolService`](lib/src/signal_protocol_service.dart) runs every attempt on a copy of the session, which takes its place only after the message opened and the new state was stored. **Callers of `SignalProtocolService` are protected by default.**

**Mitigation (if you use `DoubleRatchetSession` directly).** Implement the same pattern:

```dart
final snapshot = session.toJson();
try {
  return session.decrypt(message);
} catch (e) {
  // Replace the mutated session with a fresh deserialised copy.
  session = DoubleRatchetSession.fromJson(snapshot);
  rethrow;
}
```

**Status.** Documented in the class-level docstring on `DoubleRatchetSession` and in this file. No runtime enforcement at the low-level API.

### C-2 — Sealed Sender replay protection is as durable as the caller's consumed store

**Description.** Since 0.6.0 the library keeps no replay cache of its own. `SealedSenderService` requires a `ConsumedEnvelopeStore`; the caller checks `isConsumed(envelope)` before `unseal` and records with `markConsumed(unsealed)`. A record lives until the envelope's timestamp plus its context's window (8 days for 1:1 / group, 5 minutes for calls) — after that the window refuses the envelope anyway. `InMemoryConsumedEnvelopeStore` loses its records on restart: with it, an envelope captured earlier can be re-delivered after a restart, within its window, and unsealed again.

**Impact of a re-delivery that passes the record check.** The layers below still refuse it: the Double Ratchet reports a copy (`DuplicateMessageException`; `openedFor`, asked before, has the plaintext if the result was never stored), a prekey message meets its base key (`DuplicatePreKeyMessageException`, retention ≥ 2 x the window), a Sender Key v4 message key reads once. Effects the caller re-applies from `openedFor` must be idempotent.

**Caller contract — the receive order** (README "Receiving a sealed message"):

1. `isConsumed(envelope)` -> drop and acknowledge.
2. `unseal` -> on rejection acknowledge; nothing in anyone's name, **no record** (the sender is unknown; recording would let forged senders fill the store).
3. `openedFor(recordKey)`: a plaintext here is one an earlier delivery opened and nobody stored — go to 4 with it, without decrypting. It is asked **before** the decrypt, because a copy older than the session's last 5 ratchet turns is reported as a failure, not as a copy. Else `decryptMessage(..., keepOpenedAs: unsealed.recordKey)`; drop a copy. Without a `SignalStateStore`, save the file before 4.
4. Commit the effect durably and idempotently, then `forgetOpened(recordKey)` — on **every** terminal branch, including "refused after decrypt" (F-10, F-11).
5. `await markConsumed(unsealed)` — only for an outcome that is final **and** attributed (decrypted, or a failure `attributeFailure` returned true for, handled).
6. Acknowledge **only after step 5 completed**; if it failed, do not acknowledge (F-08).

**Storage notes for implementers.** Store a keyed tag of the sender (an HMAC under a device key), not the sender id; cap records per sender, never globally — and never below what an honest sender sends within the window (R-7); keep each record until `expiresAtMs` (exclusive: consumed while `expiresAtMs > now`); persist the record before the acknowledgement. A failure of this device (`identityStoreTransientCode`, `SignalStoreUnavailable`, `SignalNotReady`) is neither acknowledged nor recorded.

**Status.** Contract documented; the durable store is the caller's. Calls with the in-memory store are bounded by their 5-minute window (R-5).

### R-1 — Prekey replay protection depends on the transport's freshness window and on `certifiedIdentityKey`

**Description.** The base key of an incoming prekey message is kept for `baseKeyRetention` from the session it made — by default twice the largest Sealed Sender window (16 days), and never less (a shorter value is refused). It is kept across restarts only as well as the state is: with the session-store file, what was not saved is not known after a crash. Past that, a replay of a first message without a one-time prekey derives a new session again. Sealed Sender bounds the window (the envelope's timestamp within 8 days of now for 1:1, either direction: at most 16 days after first arrival). A transport without such a window must bound it itself. Separately, the certified-identity check (invariant 18) only runs when the caller passes `certifiedIdentityKey`.

**Mitigation.** Use Sealed Sender with the same `SealedTimeWindows` given to both services, or refuse prekey messages older than half the retention in your transport. Pass the certificate's `senderIdentityKey` on every sealed message; `null` is only for a transport that authenticates no identity key (the argument is required, so it is never left out by accident).

**Status.** Caller contract, documented in README `§ Known Risks #2a`.

### M-3 — Identity Binding v1 depends on the account key and on the caller's latch persistence

**Description.** Since 0.4.0 identity bindings are mandatory: `SignalProtocolService` requires a `VerifiedIdentityStore`, and a peer that presents no valid account-signed binding is refused (`bindingRequired`, or `downgrade` once latched) — the 0.3.x TOFU path for binding-less peers, through which a hostile server could substitute a never-bound peer's keys on first contact, is gone. What remains depends on things the library cannot see.

| Threat | Covered? |
|---|---|
| Server substitutes a peer's bundle (send side) | ✅ `signatureInvalid` / `accountKeyMismatch` |
| Server swaps the X3DH header identity key of a PreKey message | ✅ signature is verified over the header key, before prekeys are touched |
| Server strips a peer's binding (first contact or later) | ✅ `bindingRequired` / `downgrade` |
| Server replays an older, validly signed binding to a device that accepted a newer one | ✅ `epochRegression` |
| Server hands an older, validly signed binding to a device that never met the newer one | ❌ accepted: nothing tells a device which binding is the latest. Only the holder of the older install's keys can read what is sent to it. Needs a new protocol version |
| Two bindings signed with the same epoch, after `remove(peer)` | ✅ if the store implements `readLatchKeys` / `writeLatchKeys`; ❌ otherwise |
| Server hands out a peer id whose account key it controls (wrong id) | ❌ the id is the trust root — verify it out of band (`pinAccountKey`, Safety Numbers) |
| A malicious contact binds another person's public device keys to its own account | ❌ accepted: see R-11 |
| Account-key compromise (leaked recovery phrase) | ❌ an attacker can sign new bindings; surfaced only as a `deviceKeysChanged` notice |
| Integrator persists the latch unreliably | ❌ the downgrade check for a known peer degrades to `bindingRequired` only — still refused, but an older binding could be replayed; the latch MUST be persisted durably |

**Mitigation.** Inject a persistent `VerifiedIdentityStore` subclass, derive peer ids from account keys (`IdentityIdScheme`), upload bindings, pass `envelopeDeviceId` on receive (there is no directory lookup on the receive path since 0.6.0), treat `IdentityBindingInvalidException` as terminal, and show Safety Numbers over account keys (`SafetyNumber.forAccountKeys`). README `§ Known Risks #3` lists every caller obligation.

**Status.** Identity Binding v1 shipped in 0.3.0-alpha.1 and is mandatory since 0.4.0 (`IdentityPinStore` removed).

### M-4 — Sealed Sender trusts the keys the caller pins

**Description.** A sender certificate proves the sender's identity only as far as the server key that signed it is trusted. `SealedSenderService(trustedServerKeys: …)` accepts any listed key. If an application fetched the key from its server at run time, a compromised server could sign certificates for any account.

**Mitigation.** Pin the keys in the application build; rotate by shipping the next key in the list before switching the server (README `§ Known Risks #3a`).

**Status.** Enforced by API shape since 0.4.0 (no key-fetch path in the library); the pinning itself is the caller's.

### R-2 — The Double Ratchet does not bind the identity keys (F-29)

**Description.** The AEAD-bound header of a Double Ratchet message is `ratchet key || n || pn`; X3DH's associated data `AD = IK_initiator || IK_responder` is not bound to the messages, and the DR message carries no version field. With Sealed Sender v3 the envelope binds the sender's identity key (static layer) and `decryptMessage(certifiedIdentityKey:)` tries only sessions established with it; **a caller that passes `certifiedIdentityKey: null` (no Sealed Sender) has no other identity binding on Double Ratchet messages.**

**Mitigation.** Use Sealed Sender v3 and pass the certificate's identity key on every message.

**Status.** Not in 0.7.0, which keeps the wire format of 0.6.0. Planned as one coordinated "DR message v2" (AD bound into the message key or the bound header, a version field, sessions reset) in a later release, before the external audit.

### R-3 — Constant time and wiping below the library (F-31)

**Description.** The library has no secret-dependent branches in code it owns (constant-time comparisons for keys, headers and certificates). SHA-256 / HMAC-SHA256 now come from `package:crypto` and X25519 / Ed25519 / XSalsa20-Poly1305 from pinenacl: neither claims constant-time execution, and their internal buffers (message schedule, padded key, ipad / opad) cannot be wiped from here.

**Status.** Residual; part of the external audit's side-channel scope.

**Plan.** A primitive-backend interface: the pure-Dart backend (pinenacl, `package:crypto`) stays the default; a libsodium backend — the same NaCl primitives, byte-identical on the wire, keys in guarded native memory and wiped with `sodium_memzero` — is offered for production use, and both run side by side in differential tests. To be completed before the external audit.

### R-4 — Key-compromise impersonation and the sender-chosen timestamp

**Description.** (a) The static layer is keyed by `DH(IK_S, IK_R)`: whoever holds the **recipient's** identity private key can compute it for any sender and so make envelopes that open at that recipient in any sender's name (given a certificate of that sender, which is not secret) — inherent to a DH-authenticated design, as in Signal's sealed sender. (b) The certificate's expiry is judged at the server's receive time clamped to [envelope timestamp - skew, now] (F-20); the timestamp itself is chosen by the sender. A sender holding an expired certificate can date an envelope back within its window, and a front service that also rewrites the receive time can then get it accepted; the clamp bounds what a rewritten receive time alone can buy to the skew.

**Mitigation.** Protect the identity private key (it never leaves `SignalProtocolService`); keep certificate lifetimes short and the window no wider than the server's retention needs.

**Status.** Residual, documented.

### R-5 — Call-signal replays without a durable store

**Description.** Call signals (`sealedTypeCall`) have a 5-minute window. With `InMemoryConsumedEnvelopeStore` a restart forgets their records, so a captured call signal can be re-delivered within those 5 minutes after a restart.

**Mitigation.** Treat call signalling as a state machine that refuses stale or repeated signals, or record call envelopes durably.

**Status.** Caller contract.

### R-6 — The opened journal keeps plaintexts at rest

**Description.** With `decryptMessage(keepOpenedAs:)` the plaintext of each opened message is kept in the state store (or the session-store file) until the caller's `forgetOpened` (or the journal's lifetime / caps). It is as well encrypted as the store is, and wiped from memory when dropped, but a device extraction with the store's key reads whatever the journal still holds — and whatever the database keeps of deleted rows (SQLite: `PRAGMA secure_delete`).

**Mitigation.** Call `forgetOpened` on every terminal branch, right after the commit; keep `OpenedJournalLimits` small; do not pass `keepOpenedAs` if you commit in the same step.

**Status.** Bounded (F-11); caller contract.

### R-7 — What the session layer cannot tell apart

**Description.** (a) The Double Ratchet recognises a copy only within the session's current chain and its last 5 peer ratchet keys (as libsignal). A copy of an older message reaches the decrypt as a failure; with a consumed record dropped early (a per-sender cap below the sender's rate, a restart of an in-memory store) a server can re-deliver such an envelope within its window, and an attributed failure shows a false "lost" message in the sender's name — no plaintext, no reset. With the opened journal (`openedFor` asked first) a copy whose result was not stored yet is found before that. (b) Under a known base key a prekey message's digest is remembered before its ciphertext is authenticated, so that a message nobody can open is reported once (F-14; since 0.7.0 only after `refusalShown`). Whoever can send prekey messages under that base key — with Sealed Sender only the sender's identity-key holder, without it (`certifiedIdentityKey: null`) the relay — can make one false "lost" report per junk message, and 256 of them push out the digests of other refused messages (opened ones are kept apart). (c) A sender that crashed after it sent and before it stored its ratchet step uses the message key again for its next message: that new message is reported as a copy. The sender prevents it by storing before it sends. (d) A message more than 500 ahead ends a direction of a session (`MessageGapException`); the header that says so is not authenticated at that point.

**Mitigation.** Durable consumed records kept for the whole window; Sealed Sender with the certificate's identity key on every message.

**Status.** Residual, documented.

### R-8 — No post-quantum key agreement

**Description.** X3DH and the Double Ratchet use X25519 only. Traffic recorded today could be decrypted by a future quantum adversary (harvest now, decrypt later).

**Status.** Known gap. Planned under the Cryptographic Implementation Policy. Whether the pure-Dart default backend can take part in post-quantum sessions is decided at that time.

### R-9 — pinenacl's Ed25519 signing can produce a wrong S for large secret scalars

**Description.** pinenacl 0.6.0 accumulates the signature scalar in an `Int32List(64)` (TweetNaCl keeps it as `i64`). In `_modL`, `16 * x[i] * L[k]` can exceed 2^31 before it is stored, so it wraps and the carry is taken from the wrapped value. Measured (2026-12-16): with the largest clamped scalar about 0.04% of signatures are wrong; for keys derived from a seed (how `SigningKey(seed: …)` and this library make them) none in 10,000,000 sampled, largest stored value 2^30.83. A wrong signature fails verification (pinenacl and `verifyEd25519Strict`) — the effect is a signature that does not verify, not a forgery. Whether a wrong S reveals anything about the scalar has not been assessed.

**Fix.** pinenacl **0.7.0** (pub.dev, released 2026-12-19): upstream merged the fix (https://github.com/ilap/pinenacl-dart/pull/25 — computed in a local integer; correct signatures byte-identical) together with R-10's (https://github.com/ilap/pinenacl-dart/pull/26). Reported in https://github.com/ilap/pinenacl-dart/issues/24. This package requires `pinenacl ^0.7.0` since 0.7.0; its code is identical to the fork tag `v0.6.0+calidalab.2` (https://github.com/kennss/pinenacl-dart) that carried the fixes until then. An application on dart_signal_protocol 0.6.0 (which allows only `^0.6.0`) takes the fix with:

```yaml
dependency_overrides:
  pinenacl: 0.7.0
```

The R-3 native backend removes the dependency on this code path.

### R-10 — pinenacl's field-arithmetic carries and Salsa20 state are not constant-time under Flutter's arm64 AOT

**Description.** Found in the machine code Flutter 3.47.9 builds for arm64 (Android and iOS, 2026-12-16). pinenacl 0.6.0 takes the carries of the Curve25519 field arithmetic (`_car25519`, `_M`) with `~/ 0x10000` on secret limbs; Dart's `~/` rounds toward zero, so the compiler emits a hardware `SDIV` on the secret value (35 of them; X25519, Ed25519 signing and key generation), and division latency can depend on its operands on many arm64 cores. `_core_salsa20` / `_core_hsalsa20` (XSalsa20-Poly1305) first put the key, nonce and constant words in a `List<int>` literal; on Android arm64 (compressed pointers, 31-bit Smi) each word >= 2^30 takes a branch and a heap allocation, so both depend on key bits. Values are correct either way. Whether the differences can be measured on a phone has not been assessed.

**Fix.** pinenacl **0.7.0** (upstream PR #26, see R-9): the carries are an arithmetic shift natively (floating-point division with floor under dart2js), the Salsa20 words go straight into an `Int32List(16)`. No `SDIV` on a secret value and no boxing remain in the AOT output; outputs are byte-identical to pinenacl 0.6.0 apart from the R-9 fix. Same requirement / `dependency_overrides` as R-9.

### R-11 — A session names the device keys, not the accounts (unknown key-share)

**Description.** An identity binding proves that the account signed the device keys, not that it holds them, and no peer id enters X3DH or the Double Ratchet's associated data. An account can therefore bind the public device keys of another account. (a) With an honest server: Bob writes to Mallory, who bound Alice's keys; Mallory passes the sealed envelope on, and it opens at Alice as a message from Bob to Alice. (b) With the server's help, Alice's answer to Bob is shown to Bob as written by Mallory. No plaintext reaches anyone who could not read it anyway and no text is invented; messages appear in the wrong conversation.

**Mitigation.** Put the intended receiver's peer id into the plaintext payload and check it after opening. Compare Safety Numbers over account keys.

**Status.** Not closed in 0.7.0: both peer ids have to enter the key derivation or the associated data, which changes the wire format. Binding the identity keys alone (R-2) does not close it; both belong in the same message version.

### A-2 — `SignalProtocolService` imports `dart:io`; Flutter Web builds fail

**Description.** `saveSessionStore` / `loadSessionStore` use `dart:io`'s `File`. On Dart-to-JS compilation (Flutter Web), this fails.

**Mitigation.** Use the lower-level classes (`DoubleRatchetSession`, `SenderKeyManager`, `X3DH`, `PreKeyGenerator`) directly and implement storage yourself; those modules do not import `dart:io`. `SealedSenderService` / `SenderCertificate` use 64-bit integer shifts for timestamps, which dart2js computes in 32 bits — not usable on Web as they stand.

**Status.** Since 0.7.0 the state can be kept in a `SignalStateStore`, which needs no file; the service still imports `dart:io` and `dart:isolate`. Roadmap.

### A-1 — HKDF `info` labels hardcoded to `SnowChat_*`

**Description.** Domain-separation labels are constants (`SnowChat_X3DH_4DH` / `SnowChat_X3DH_5DH`, `SnowChat_Ratchet`, `SnowChat_SealedSender_v3_ephemeral` / `SnowChat_SealedSender_v3_static`, the Identity Binding v1 format label `SnowChat_IdentityBinding_v1` and the Sender Key v4 signature label `SnowChat_GV2_Msg_v1`). Products using this library as their cryptographic core inherit SnowChat's domain separation. The binding label is part of the fixed 172-byte v1 format shared with the SnowChat golden vectors; a dedicated account key per product keeps bindings from different products apart.

**Impact.** Not a security weakening; domain separation is still effective. Non-interoperable with forks that alter these labels.

**Status.** Roadmap item "Configurable HKDF info labels" will make these injectable. This will be a wire-breaking change for existing deployments.

---

## Side-channel and VM-level limitations

- **Dart VM timing**: No constant-time execution guarantee from the VM. Comparisons that must be constant-time are implemented with XOR-accumulate patterns (e.g. `_constantTimeBytesEqual`), but the underlying VM can still leak via allocation patterns, garbage collection pauses, or JIT warm-up.
- **Dart VM memory**: Key material in `Uint8List` can be zeroed explicitly (done for the DH outputs, OKMs and layer keys of Sealed Sender and the buffers HKDF owns) but the GC can create transient copies outside our control, and the internal buffers of `package:crypto` and pinenacl are not reachable (R-3).
- **Multi-tenant hostile environments**: Running this library inside an adversarial OS sandbox or shared memory environment is out of scope for the current threat model.

---

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.7.x | Yes — current |
| 0.6.x | Security fixes only (same wire format as 0.7.x) |
| 0.4.x | Security fixes only (not interoperable with 0.6.x on Sealed Sender — envelope v1 vs v3) |
| 0.3.x | Security fixes only (not interoperable with 0.4.x for groups — Sender Key v4 — and refused by 0.4.x peers when it publishes no binding) |
| 0.2.x | No (cannot establish new sessions with 0.3.x+ — X3DH info change) |
| 0.1.x | No |
| < 0.1 | No |

---

## Dependencies

| Library | Algorithms | Notes |
|---------|-----------|-------|
| `pinenacl ^0.7.0` | X25519, Ed25519, XSalsa20-Poly1305 | Pure Dart port of TweetNaCl. 0.7.0 fixes the Ed25519 signing overflow for large scalars (R-9) and the field-arithmetic carries and Salsa20 state that were not constant-time under Flutter's arm64 AOT (R-10); 0.6.0 has both. |
| `crypto ^3.0.7` | SHA-256, HMAC-SHA256 | dart-lang team (since 0.6.0; HKDF is built over it here). Brings `typed_data`. |

---

## Roadmap

Ordered by priority:

1. **Double Ratchet message v2 — identity keys and peer ids bound into the session** — addresses [R-2](#r-2--the-double-ratchet-does-not-bind-the-identity-keys-f-29) and [R-11](#r-11--a-session-names-the-device-keys-not-the-accounts-unknown-key-share).
2. **`SignalProtocolService` without `dart:io`** — unblocks Flutter Web ([A-2](#a-2--signalprotocolservice-imports-dartio-flutter-web-builds-fail)).
3. **Configurable HKDF info labels** — addresses [A-1](#a-1--hkdf-info-labels-hardcoded-to-snowchat_).
4. **External third-party security audit** — scope TBD, pre-`1.0.0`; includes R-3.
5. **`1.0.0`** — gated on (1)-(4). The package is on pub.dev since 0.6.0, published before the external audit; a 0.x minor version may break the wire format and the API.
