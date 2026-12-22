# Tests

Unit and integration tests for every module:

- `x25519_test.dart` — X25519 DH and Ed25519 ↔ X25519 conversion
- `primitives/wycheproof_test.dart` — the Wycheproof edge cases (Ed25519, X25519,
  HKDF-SHA256, HMAC-SHA256, Ed25519 → X25519), vectors and their source in
  `fixtures/wycheproof/`
- `hkdf_test.dart` — SHA-256 (NIST vectors), HMAC-SHA256 (RFC 4231 cases
  1-7), HKDF (RFC 5869 cases 1-3, PRK and OKM), the buffers HKDF wipes
- `x3dh_test.dart` — key agreement (4-DH / 5-DH)
- `double_ratchet_test.dart` — encryption/decryption, out-of-order messages,
  skipped message keys
- `double_ratchet_duplicate_test.dart` — copies of opened messages
  (`DuplicateMessageException`, state unchanged), evicted skipped keys
  (`MessageKeyEvictedException`), the new fields persisted, a 0.4.x session
  JSON loads
- `ed25519_strict_test.dart` — strict Ed25519: each input plain TweetNaCl
  accepts (S + L, small-order keys) is refused by the primitive, the
  signed-prekey check and the sender certificate
- `sender_key_test.dart` — Sender Key wire format v4: binding, signed header,
  one read per key, typed failures, chains by id, the 72-byte distribution
  body, persistence, and a golden vector computed by the SnowChat app
- `file_encryptor_test.dart` — file body encryption
- `sealed_sender_test.dart`, `sender_certificate_test.dart` — Sealed Sender
  (envelope v3), certificate expiry at a given time, `isFor`
- `sealed_sender_v3_test.dart` — the shared golden vectors in
  `fixtures/sealed_sender_v3.json` (made again by an independent
  construction and by `sealWithForTesting`, and opened), the context matrix,
  forgeries, the seal guard, one rejection for everything, windows,
  timestamp range, expiry at the clamped receive time (F-20), consumed
  records over the store (F-08)
- `sealed_receive_recipe_test.dart` — the receive order end to end: copies,
  crashes before the commit, a failed record write (not acknowledged, effect
  applied once), attributed and unattributed failures
- `sealed_trusted_keys_test.dart` — pinned server keys, rotation, invalid keys
- `sealed_sender_tamper_test.dart` — every changed envelope is refused whole
  (including the static box of one envelope on another)
- `sealed_padding_test.dart` — `encodeSealedPlaintext` and envelope sizes over
  real sessions
- `signal_protocol_service_test.dart`, `integration_test.dart` — service
  layer end to end (bound parties)
- `identity_binding_test.dart` — Identity Binding v1 primitive, including the
  shared golden vectors in `fixtures/identity_binding_v1.json` (the same
  vectors as the SnowChat server and app — only the `note` line differs from
  the app's file; do not edit them by hand)
- `verified_identity_store_test.dart` — store latch / account-key pin /
  record codec (unbound records keep only the account key)
- `identity_binding_session_test.dart` — identity admission over real X3DH /
  Double Ratchet sessions, refusals, session purge, Safety Number v2
- `session_archive_test.dart` — `archiveSessionsOf`: one peer's sessions put
  aside, in-flight messages still open, other peers untouched
- `prekey_replay_test.dart` — replays of prekey messages: duplicate while
  active, after the ratchet moved on (the live session untouched), after LRU
  eviction, the archive cap and TTL, a restart and `deleteSession`; an honest
  re-send still opens; `alreadySeen` (a copy vs a message the state cannot
  open, reported once, across a restart); a replay at +47 h, +49 h and +15
  days is still refused; past the 16-day retention the base key is forgotten
- `session_duplicates_test.dart` — the service under copies (active and
  archived), evicted keys, a junk prekey message (the one-time prekey stays),
  two first messages of one base key at once, malformed input
  (`MalformedMessageException`), the base-key retention derived from the
  Sealed Sender windows (F-09)
- `opened_journal_test.dart` — `keepOpenedAs` / `openedFor` /
  `forgetOpened`: kept with the ratchet step, saved and loaded, bounded by
  entries, bytes and lifetime (F-11)
- `attribute_failure_test.dart` — `attributeFailure` and `sealingIdentity`
- `certified_identity_test.dart` — `decryptMessage(certifiedIdentityKey:)`:
  a foreign identity is refused before any prekey is used and never moves a
  session (active or archived)
- `session_store_lifecycle_test.dart` — the store is never read as plaintext
  (no key, wrong key, planted JSON); signed-prekey retirement and its timers
  across save / load
- `identity_binding_mandatory_test.dart` — a peer without a binding is refused
  on both paths and leaves nothing behind
- `identity_test_support.dart` — shared helpers (not a test file)

## Shared fixtures

`fixtures/sealed_sender_v3.json` is the SnowChat app's
`app/test/fixtures/sealed_sender_v3.json` copied unchanged. Its SHA-256 is
checked by `sealed_sender_v3_test.dart`:

```
b961b0d2b9fca5354b4e72af3de6c1dc8259552e1ed5c5838a63605d8dd0b49d  fixtures/sealed_sender_v3.json
```

Before a release, compare it with the app's copy
(`shasum -a 256` on both files); when the app's vectors change, copy the file
again and update the hash in the test and here.

Contributions of tests are highly welcomed — see
[CONTRIBUTING.md](../CONTRIBUTING.md) for details.

Run everything from the package root (the fixture path is relative to it):

```bash
dart test
```

Or a specific file:

```bash
dart test test/double_ratchet_test.dart
```
