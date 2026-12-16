/// @file        bigint_reference.dart
/// @description Independent BigInt reference implementations used as test oracles
///              for pinenacl's primitives, written from the RFC text (not from
///              pinenacl): X25519 (RFC 7748 section 5, Montgomery ladder),
///              Poly1305 (RFC 8439 section 2.5) and the Ed25519 signature scalar
///              S = (r + k * a) mod L (RFC 8032 section 5.1.6). Slow and not
///              constant time: test and verification use only, never shipped.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-16
/// @lastUpdated 2026-12-16
///
/// Notes:
///  - Field and group constants: p = 2^255 - 19, L = 2^252 +
///    27742317777372353535851937790883648493, Poly1305 prime 2^130 - 5.
///  - BigInt % in Dart is Euclidean (never negative), which the ladder relies on.
///
/// @functions
///  - decodeLittleEndian(bytes) / encodeLittleEndian(value, length): integer codecs
///  - hexToBytes(hex) / bytesToHex(bytes): hex codecs
///  - x25519Reference(scalar, u): RFC 7748 X25519
///  - poly1305Reference(key, message): RFC 8439 Poly1305 tag
///  - expandEd25519Seed(seed): clamped scalar a and nonce prefix from SHA-512(seed)
///  - ed25519ReducedHash(bytes): SHA-512(bytes) mod L as 32 little-endian bytes
///  - ed25519SignatureScalarReference(...): S = (r + k * a) mod L
library;

import 'dart:math' show min;
import 'dart:typed_data';

import 'package:crypto/crypto.dart' show sha512;

final BigInt _p25519 = (BigInt.one << 255) - BigInt.from(19);
final BigInt _p1305 = (BigInt.one << 130) - BigInt.from(5);
final BigInt _a24 = BigInt.from(121665);
final BigInt _mask128 = (BigInt.one << 128) - BigInt.one;
final BigInt _poly1305Clamp =
    BigInt.parse('0ffffffc0ffffffc0ffffffc0fffffff', radix: 16);

/// The Ed25519 group order L.
final BigInt ed25519L = (BigInt.one << 252) +
    BigInt.parse('27742317777372353535851937790883648493');

/// Little-endian bytes to a non-negative integer.
BigInt decodeLittleEndian(List<int> bytes) {
  var value = BigInt.zero;
  for (var i = bytes.length - 1; i >= 0; i--) {
    value = (value << 8) | BigInt.from(bytes[i] & 0xff);
  }
  return value;
}

/// A non-negative integer to exactly [length] little-endian bytes (the value
/// must fit).
Uint8List encodeLittleEndian(BigInt value, int length) {
  final out = Uint8List(length);
  var rest = value;
  final byteMask = BigInt.from(0xff);
  for (var i = 0; i < length; i++) {
    out[i] = (rest & byteMask).toInt();
    rest = rest >> 8;
  }
  if (rest != BigInt.zero) {
    throw ArgumentError('value does not fit in $length bytes');
  }
  return out;
}

Uint8List hexToBytes(String hex) {
  final clean = hex.replaceAll(RegExp(r'\s'), '');
  final out = Uint8List(clean.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    out[i] = int.parse(clean.substring(2 * i, 2 * i + 2), radix: 16);
  }
  return out;
}

String bytesToHex(List<int> bytes) =>
    bytes.map((b) => (b & 0xff).toRadixString(16).padLeft(2, '0')).join();

/// X25519(k, u) exactly as RFC 7748 section 5 writes it: clamp the scalar,
/// mask the top bit of u, accept a non-canonical u (reduced mod p), ladder
/// over bits 254..0, one inversion at the end.
Uint8List x25519Reference(List<int> scalar, List<int> uCoordinate) {
  final k = Uint8List.fromList(scalar);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  final kInt = decodeLittleEndian(k);
  final u = Uint8List.fromList(uCoordinate);
  u[31] &= 127;
  final p = _p25519;
  final x1 = decodeLittleEndian(u) % p;
  var x2 = BigInt.one, z2 = BigInt.zero, x3 = x1, z3 = BigInt.one;
  var swap = 0;
  for (var t = 254; t >= 0; t--) {
    final kt = ((kInt >> t) & BigInt.one).toInt();
    swap ^= kt;
    if (swap == 1) {
      final tx = x2;
      x2 = x3;
      x3 = tx;
      final tz = z2;
      z2 = z3;
      z3 = tz;
    }
    swap = kt;
    final a = (x2 + z2) % p;
    final aa = (a * a) % p;
    final b = (x2 - z2) % p;
    final bb = (b * b) % p;
    final e = (aa - bb) % p;
    final c = (x3 + z3) % p;
    final d = (x3 - z3) % p;
    final da = (d * a) % p;
    final cb = (c * b) % p;
    final sum = (da + cb) % p;
    final diff = (da - cb) % p;
    x3 = (sum * sum) % p;
    z3 = (x1 * ((diff * diff) % p)) % p;
    x2 = (aa * bb) % p;
    z2 = (e * ((aa + _a24 * e) % p)) % p;
  }
  if (swap == 1) {
    final tx = x2;
    x2 = x3;
    x3 = tx;
    final tz = z2;
    z2 = z3;
    z3 = tz;
  }
  final result = (x2 * z2.modPow(p - BigInt.two, p)) % p;
  return encodeLittleEndian(result, 32);
}

/// Poly1305 tag of [message] under the 32-byte one-time [key] (r || s),
/// RFC 8439 section 2.5.1.
Uint8List poly1305Reference(List<int> key, List<int> message) {
  final r = decodeLittleEndian(key.sublist(0, 16)) & _poly1305Clamp;
  final s = decodeLittleEndian(key.sublist(16, 32));
  var acc = BigInt.zero;
  for (var i = 0; i < message.length; i += 16) {
    final block = <int>[...message.sublist(i, min(i + 16, message.length)), 1];
    acc = ((acc + decodeLittleEndian(block)) * r) % _p1305;
  }
  return encodeLittleEndian((acc + s) & _mask128, 16);
}

/// SHA-512(seed) split as RFC 8032 section 5.1.5: the clamped scalar a (first
/// half) and the nonce prefix (second half).
({Uint8List clampedScalar, Uint8List prefix}) expandEd25519Seed(
    List<int> seed) {
  final h = Uint8List.fromList(sha512.convert(seed).bytes);
  final a = Uint8List.fromList(h.sublist(0, 32));
  a[0] &= 248;
  a[31] &= 127;
  a[31] |= 64;
  return (clampedScalar: a, prefix: Uint8List.fromList(h.sublist(32, 64)));
}

/// SHA-512([bytes]) mod L, 32 little-endian bytes.
Uint8List ed25519ReducedHash(List<int> bytes) => encodeLittleEndian(
    decodeLittleEndian(sha512.convert(bytes).bytes) % ed25519L, 32);

/// The S half of an Ed25519 signature, RFC 8032 section 5.1.6 steps 2-6:
/// r = SHA-512(prefix || M) mod L, k = SHA-512(R || A || M) mod L,
/// S = (r + k * a) mod L. [encodedR] is taken from the signature under test
/// (R does not go through the code path this oracle checks).
Uint8List ed25519SignatureScalarReference({
  required List<int> clampedScalar,
  required List<int> prefix,
  required List<int> encodedR,
  required List<int> publicKey,
  required List<int> message,
}) {
  final r = decodeLittleEndian(sha512.convert([...prefix, ...message]).bytes) %
      ed25519L;
  final k = decodeLittleEndian(
          sha512.convert([...encodedR, ...publicKey, ...message]).bytes) %
      ed25519L;
  final a = decodeLittleEndian(clampedScalar);
  return encodeLittleEndian((r + k * a) % ed25519L, 32);
}
