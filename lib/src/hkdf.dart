/// @file        hkdf.dart
/// @description SHA-256 and HMAC-SHA256 from package:crypto, and HKDF (RFC 5869) over them — every key derivation
///              of the protocol (X3DH, Double Ratchet, Sealed Sender, Sender Key) goes through here
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-03-30
/// @lastUpdated 2026-12-10 (0.6.0: the hand-rolled SHA-256 / HMAC replaced by package:crypto (dart-lang) — no
///              home-made primitive left in the audit scope; HKDF wipes the buffers it owns (PRK, every T(i) and its
///              input, the expanded block) and hkdfExpand returns a copy, not a view; hkdfDebugOnWipe, a test
///              observation point not exported by the package). Earlier 2026-11-23 (English-only comments; library
///              directive; analyzer clean). Earlier 2026-03-30
///
/// @functions
///  - sha256(data): SHA-256 digest (32 bytes)
///  - hmacSha256(key, data): HMAC-SHA256 (32 bytes)
///  - hkdfExtract(salt, ikm): HKDF Extract step (empty salt = 32 zero bytes)
///  - hkdfExpand(prk, info, length): HKDF Expand step (1..255*32 bytes, a fresh buffer)
///  - hkdfDerive(ikm, salt, info, length): HKDF Extract + Expand, PRK wiped
///  - hkdfDebugOnWipe: test observation point of HKDF's own wipes (hidden from the package barrel)
///
/// Notes:
///  - The internal buffers of package:crypto (message schedule, padded key, ipad / opad) cannot be wiped from
///    here; neither package:crypto nor pinenacl claims constant-time execution (SECURITY.md, residuals).
///  - The caller's inputs are never modified; the caller wipes what it gets back.
library;

import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;

/// SHA-256 output length in bytes (HashLen of RFC 5869).
const int _hashLength = 32;

/// The longest HKDF-Expand output: 255 blocks (RFC 5869 §2.3).
const int _maxExpandLength = 255 * _hashLength;

/// Test observation point: called with every buffer HKDF wiped, right after the wipe, so a test can check that
/// each one is still zero when the function returns. Null in production. Not exported by
/// `package:dart_signal_protocol/dart_signal_protocol.dart`.
void Function(Uint8List buffer)? hkdfDebugOnWipe;

/// Zero [buffer] (it held key material or a value derived from it).
void _wipe(Uint8List buffer) {
  buffer.fillRange(0, buffer.length, 0);
  hkdfDebugOnWipe?.call(buffer);
}

/// SHA-256 of [data] (FIPS 180-4), 32 bytes.
Uint8List sha256(Uint8List data) =>
    Uint8List.fromList(crypto.sha256.convert(data).bytes);

/// HMAC-SHA256(key, data) (RFC 2104), 32 bytes. A key longer than the 64-byte
/// block is hashed first, as the RFC says.
Uint8List hmacSha256(Uint8List key, Uint8List data) =>
    Uint8List.fromList(crypto.Hmac(crypto.sha256, key).convert(data).bytes);

/// HKDF-Extract: PRK = HMAC-SHA256(salt, IKM). An empty [salt] is HashLen
/// zero bytes (RFC 5869 §2.2). The caller wipes the returned PRK.
Uint8List hkdfExtract(Uint8List salt, Uint8List ikm) {
  final effectiveSalt = salt.isEmpty ? Uint8List(_hashLength) : salt;
  return hmacSha256(effectiveSalt, ikm);
}

/// HKDF-Expand: OKM = T(1) || T(2) || ... truncated to [length] bytes, with
/// T(i) = HMAC-SHA256(PRK, T(i-1) || info || i).
///
/// [length] must be 1..255*32 ([ArgumentError] otherwise). The result is a new
/// buffer of exactly [length] bytes; every intermediate buffer is wiped.
Uint8List hkdfExpand(Uint8List prk, Uint8List info, int length) {
  if (length <= 0 || length > _maxExpandLength) {
    throw ArgumentError.value(length, 'length', 'must be 1..$_maxExpandLength');
  }
  final n = (length + _hashLength - 1) ~/ _hashLength;
  final okm = Uint8List(n * _hashLength);
  var previous = Uint8List(0);
  for (var i = 1; i <= n; i++) {
    final input = Uint8List(previous.length + info.length + 1)
      ..setAll(0, previous)
      ..setAll(previous.length, info);
    input[input.length - 1] = i;
    final next = hmacSha256(prk, input);
    _wipe(input);
    _wipe(previous);
    previous = next;
    okm.setAll((i - 1) * _hashLength, previous);
  }
  _wipe(previous);
  final out = Uint8List.fromList(Uint8List.sublistView(okm, 0, length));
  _wipe(okm);
  return out;
}

/// Full HKDF: Extract then Expand; the PRK is wiped.
///
/// [ikm] — input key material
/// [salt] — salt (empty: 32 zero bytes)
/// [info] — context / application-specific info
/// [length] — output length in bytes (1..255*32)
Uint8List hkdfDerive({
  required Uint8List ikm,
  required Uint8List salt,
  required Uint8List info,
  required int length,
}) {
  final prk = hkdfExtract(salt, ikm);
  try {
    return hkdfExpand(prk, info, length);
  } finally {
    _wipe(prk);
  }
}
