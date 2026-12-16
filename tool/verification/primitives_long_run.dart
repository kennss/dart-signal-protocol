/// @file        primitives_long_run.dart
/// @description Long verification runs for pinenacl, compiled AOT
///              (dart compile exe) so the shipped code generation is what runs.
///              Sections (pass names as arguments, none = all):
///                h1-model   the _modL model reproduces pinenacl (32-bit) and
///                           the reference (64-bit) on random honest signatures
///                h1-tail    honest keys: distribution of the largest value
///                           stored into pinenacl's Int32List x
///                h1-maxd    largest clamped scalar, random hashes: how often a
///                           store leaves the 32-bit range
///                h1-real    real pinenacl crypto_sign (extended key, largest
///                           scalar): wrong S vs the reference, and verification
///                x25519     RFC 7748 5.2 iterated test to 1,000,000
///                roundtrip  100,000 Ed25519 sign-verify round trips
///                poly       1,000,000 Poly1305 tags vs the reference
///              Design: SnowChat Documentation/TO-DO/2026-12-16-pinenacl-verification-design.md
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-16
/// @lastUpdated 2026-12-16
///
/// Notes:
///  - Imports the test oracles from test/primitives/support/ (not part of the
///    package's public library).
///  - Random(seed) is used for sampling statistics (reproducible); key material
///    for round trips uses Random.secure().
///
/// @functions
///  - main(args): runs the selected sections and prints one report block each
library;

import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:pinenacl/ed25519.dart' as ed;
import 'package:pinenacl/tweetnacl.dart';

import '../../test/primitives/support/bigint_reference.dart';
import '../../test/primitives/support/modl_model.dart';

final Uint8List _lBytes = encodeLittleEndian(ed25519L, 32);

void _log(String line) => stdout.writeln(line);

/// Uniform 32-byte value below L by rejection.
Uint8List _belowL(Random rng) {
  while (true) {
    final b = Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));
    b[31] &= 0x1f;
    var less = false;
    for (var i = 31; i >= 0; i--) {
      if (b[i] != _lBytes[i]) {
        less = b[i] < _lBytes[i];
        break;
      }
    }
    if (less) return b;
  }
}

Uint8List _clampedRandom(Random rng) {
  final d = Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));
  d[0] &= 248;
  d[31] &= 127;
  d[31] |= 64;
  return d;
}

Uint8List _maxClamped() {
  final d = Uint8List(32)..fillRange(0, 32, 0xff);
  d[0] &= 248;
  d[31] &= 127;
  d[31] |= 64;
  return d;
}

int _bits(int v) => v <= 0 ? 0 : v.bitLength;

bool _pinenaclVerifies(Uint8List pk, Uint8List message, Uint8List sig) {
  try {
    return ed.VerifyKey(pk)
        .verify(signature: ed.Signature(sig), message: message);
  } catch (_) {
    return false;
  }
}

void _h1Model() {
  final sw = Stopwatch()..start();
  final rng = Random.secure();
  const n = 20000;
  var narrowAgree = 0, wideAgree = 0;
  for (var k = 0; k < n; k++) {
    final seed = Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));
    final message = Uint8List.fromList(
        List.generate(rng.nextInt(64), (_) => rng.nextInt(256)));
    final key = ed.SigningKey(seed: seed);
    final pk = Uint8List.fromList(key.verifyKey.asTypedList);
    final sig = Uint8List.fromList(key.sign(message).signature.asTypedList);
    final e = expandEd25519Seed(seed);
    final r = ed25519ReducedHash([...e.prefix, ...message]);
    final h = ed25519ReducedHash([...sig.sublist(0, 32), ...pk, ...message]);
    final narrow = runSignTailModel(
        rReduced: r, hReduced: h, clampedScalar: e.clampedScalar, wide: false);
    final wide = runSignTailModel(
        rReduced: r, hReduced: h, clampedScalar: e.clampedScalar, wide: true);
    final ref = ed25519SignatureScalarReference(
        clampedScalar: e.clampedScalar,
        prefix: e.prefix,
        encodedR: sig.sublist(0, 32),
        publicKey: pk,
        message: message);
    if (bytesToHex(narrow.s) == bytesToHex(sig.sublist(32))) narrowAgree++;
    if (bytesToHex(wide.s) == bytesToHex(ref)) wideAgree++;
  }
  _log('[h1-model] n=$n  32-bit model == pinenacl S: $narrowAgree  '
      '64-bit model == reference S: $wideAgree  (${sw.elapsed.inSeconds}s)');
}

void _h1Distribution(String label, int n, Uint8List Function(Random) scalar) {
  final sw = Stopwatch()..start();
  final rng = Random(20261216);
  final histogram = <int, int>{};
  var outOfRange = 0;
  var maxSeen = 0;
  final rows = <int, int>{};
  for (var k = 0; k < n; k++) {
    final res = runSignTailModel(
        rReduced: _belowL(rng),
        hReduced: _belowL(rng),
        clampedScalar: scalar(rng),
        wide: true);
    final b = _bits(res.maxAbsStored);
    histogram[b] = (histogram[b] ?? 0) + 1;
    if (res.maxAbsStored > maxSeen) maxSeen = res.maxAbsStored;
    if (res.outOfRangeStores > 0) {
      outOfRange++;
      rows[res.outOfRangeRow!] = (rows[res.outOfRangeRow!] ?? 0) + 1;
    }
  }
  final keys = histogram.keys.toList()..sort();
  _log('[$label] n=$n  out-of-range runs: $outOfRange  '
      'largest |stored| = $maxSeen (2^${(log(maxSeen) / ln2).toStringAsFixed(3)})  '
      '(${sw.elapsed.inSeconds}s)');
  _log('[$label] bit length of largest |stored| per run: '
      '${keys.map((k) => '$k:${histogram[k]}').join('  ')}');
  if (rows.isNotEmpty) {
    final rk = rows.keys.toList()..sort();
    _log(
        '[$label] first out-of-range row: ${rk.map((k) => 'i=$k:${rows[k]}').join('  ')}');
  }
}

void _h1Real() {
  final sw = Stopwatch()..start();
  final rng = Random(20261216);
  final d = _maxClamped();
  final prefix = Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));
  final pk = Uint8List(32);
  TweetNaClExt.crypto_scalar_base(pk, d);
  final sk = Uint8List(96)
    ..setRange(0, 32, d)
    ..setRange(32, 64, prefix)
    ..setRange(64, 96, pk);
  const cap = 200000, wantHits = 20;
  var tried = 0, predicted = 0, wrong = 0, agree = 0;
  var wrongVerifiedPinenacl = 0, wrongVerifiedStrict = 0;
  String? example;
  for (; tried < cap && wrong < wantHits; tried++) {
    final message = Uint8List(8)..buffer.asByteData().setUint64(0, tried);
    final sm = Uint8List(message.length + 64);
    TweetNaCl.crypto_sign(sm, -1, message, 0, message.length, sk,
        extended: true);
    final sig = Uint8List.fromList(sm.sublist(0, 64));
    final ref = ed25519SignatureScalarReference(
        clampedScalar: d,
        prefix: prefix,
        encodedR: sig.sublist(0, 32),
        publicKey: pk,
        message: message);
    final model = runSignTailModel(
        rReduced: ed25519ReducedHash([...prefix, ...message]),
        hReduced:
            ed25519ReducedHash([...sig.sublist(0, 32), ...pk, ...message]),
        clampedScalar: d,
        wide: false);
    final isWrong = bytesToHex(sig.sublist(32)) != bytesToHex(ref);
    final isPredicted = model.outOfRangeStores > 0;
    if (isPredicted) predicted++;
    if (isWrong) {
      wrong++;
      if (_pinenaclVerifies(pk, message, sig)) wrongVerifiedPinenacl++;
      if (verifyEd25519Strict(pk, message, sig)) wrongVerifiedStrict++;
      example ??= 'message=${bytesToHex(message)} row=${model.outOfRangeRow} '
          'S=${bytesToHex(sig.sublist(32))} reference=${bytesToHex(ref)}';
    }
    if (isWrong == isPredicted) agree++;
  }
  _log('[h1-real] extended key, largest clamped scalar: signed $tried  '
      'wrong S: $wrong  model predicted out-of-range: $predicted  '
      'model agrees with outcome: $agree/$tried  (${sw.elapsed.inSeconds}s)');
  _log('[h1-real] wrong signatures accepted by pinenacl verify: '
      '$wrongVerifiedPinenacl, by verifyEd25519Strict: $wrongVerifiedStrict');
  if (example != null) _log('[h1-real] first: $example');
}

void _x25519() {
  final sw = Stopwatch()..start();
  var k = Uint8List(32)..[0] = 9;
  var u = Uint8List(32)..[0] = 9;
  const want = {
    1: '422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079',
    1000: '684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51',
    1000000: '7c3911e0ab2586fd864497297e575e6f3bc601c0883c30df5f4dd2d24f665424',
  };
  for (var i = 1; i <= 1000000; i++) {
    final q = Uint8List(32);
    TweetNaCl.crypto_scalarmult(q, k, u);
    u = k;
    k = q;
    final w = want[i];
    if (w != null) {
      _log(
          '[x25519] after $i: ${bytesToHex(k) == w ? 'match' : 'MISMATCH ${bytesToHex(k)}'}  '
          '(${sw.elapsed.inSeconds}s)');
    }
  }
}

void _roundtrip() {
  final sw = Stopwatch()..start();
  final rng = Random.secure();
  const n = 100000;
  var sOk = 0, vOk = 0, strictOk = 0;
  for (var k = 0; k < n; k++) {
    final seed = Uint8List.fromList(List.generate(32, (_) => rng.nextInt(256)));
    final message = Uint8List.fromList(
        List.generate(rng.nextInt(200), (_) => rng.nextInt(256)));
    final key = ed.SigningKey(seed: seed);
    final pk = Uint8List.fromList(key.verifyKey.asTypedList);
    final sig = Uint8List.fromList(key.sign(message).signature.asTypedList);
    final e = expandEd25519Seed(seed);
    final ref = ed25519SignatureScalarReference(
        clampedScalar: e.clampedScalar,
        prefix: e.prefix,
        encodedR: sig.sublist(0, 32),
        publicKey: pk,
        message: message);
    if (bytesToHex(sig.sublist(32)) == bytesToHex(ref)) sOk++;
    if (_pinenaclVerifies(pk, message, sig)) vOk++;
    if (verifyEd25519Strict(pk, message, sig)) strictOk++;
  }
  _log('[roundtrip] n=$n  S == reference: $sOk  pinenacl verify: $vOk  '
      'strict verify: $strictOk  (${sw.elapsed.inSeconds}s)');
}

void _poly() {
  final sw = Stopwatch()..start();
  final rng = Random(20261216);
  const n = 1000000;
  var ok = 0;
  int edgeByte() {
    switch (rng.nextInt(4)) {
      case 0:
        return 0;
      case 1:
      case 2:
        return 0xff;
      default:
        return rng.nextInt(256);
    }
  }

  for (var k = 0; k < n; k++) {
    final edge = k.isOdd;
    int byte() => edge ? edgeByte() : rng.nextInt(256);
    final key = Uint8List.fromList(List.generate(32, (_) => byte()));
    final message =
        Uint8List.fromList(List.generate(rng.nextInt(130), (_) => byte()));
    final out = Uint8List(16);
    TweetNaCl.crypto_onetimeauth(out, message, message.length, key);
    if (bytesToHex(out) == bytesToHex(poly1305Reference(key, message))) ok++;
  }
  _log('[poly] n=$n  tag == reference: $ok  (${sw.elapsed.inSeconds}s)');
}

void main(List<String> args) {
  final all = args.isEmpty;
  bool on(String name) => all || args.contains(name);
  if (on('h1-model')) _h1Model();
  if (on('h1-tail')) _h1Distribution('h1-tail', 10000000, _clampedRandom);
  if (on('h1-maxd')) _h1Distribution('h1-maxd', 1000000, (_) => _maxClamped());
  if (on('h1-real')) _h1Real();
  if (on('x25519')) _x25519();
  if (on('roundtrip')) _roundtrip();
  if (on('poly')) _poly();
}
