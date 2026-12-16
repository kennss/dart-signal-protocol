/// @file        modl_model.dart
/// @description A line-for-line model of pinenacl 0.6.0's Ed25519 signing tail —
///              the accumulation x[i + j] += h[i] * d[j] in crypto_sign and
///              _modL (lib/src/tweetnacl/tweetnacl.dart) — instrumented to record
///              every value right before it is stored into x. Run with a 32-bit
///              array (as pinenacl declares x: Int32List(64)) it must give
///              pinenacl's S byte for byte; run with a 64-bit array (as
///              TweetNaCl's C original declares it: i64 x[64]) it must give the
///              BigInt reference S. Verification use only, never shipped.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-16
/// @lastUpdated 2026-12-16
///
/// Provenance: adapted from pinenacl 0.6.0 (https://github.com/ilap/pinenacl-dart),
/// MIT License, Copyright (c) 2018 Pal Dorogi. Permission is hereby granted, free
/// of charge, to any person obtaining a copy of this software and associated
/// documentation files (the "Software"), to deal in the Software without
/// restriction, including without limitation the rights to use, copy, modify,
/// merge, publish, distribute, sublicense, and/or sell copies of the Software,
/// and to permit persons to whom the Software is furnished to do so, subject to
/// the following conditions: The above copyright notice and this permission
/// notice shall be included in all copies or substantial portions of the
/// Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
/// EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
/// MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO
/// EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES
/// OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
/// ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
/// DEALINGS IN THE SOFTWARE.
///
/// Notes:
///  - "Out of range" means the value about to be stored is outside
///    [-2^31, 2^31 - 1]: an Int32List keeps only its low 32 bits (two's
///    complement wrap, no error).
///  - outOfRangeRow is the _modL row i (63..32) of the first out-of-range
///    store, -1 for the accumulation, 0 for the final passes, null if none.
///
/// @functions
///  - runSignTailModel(rReduced, hReduced, clampedScalar, wide): S and the store trace summary
library;

import 'dart:typed_data';

/// pinenacl's _L: the group order L as 32 little-endian bytes.
const List<int> _l = [
  0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, //
  0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, //
  0, 0, 0, 0, 0, 0, 0, 0, //
  0, 0, 0, 0, 0, 0, 0, 0x10,
];

const int _int32Max = 0x7fffffff;
const int _int32Min = -0x80000000;

class SignTailResult {
  SignTailResult(
      this.s, this.maxAbsStored, this.outOfRangeStores, this.outOfRangeRow);

  /// The 32-byte S the model produced.
  final Uint8List s;

  /// Largest |value| about to be stored into x, over the whole run.
  final int maxAbsStored;

  /// How many stores were out of the 32-bit range.
  final int outOfRangeStores;

  /// Row of the first out-of-range store (see the file notes).
  final int? outOfRangeRow;
}

/// Runs pinenacl's signing tail on [rReduced] (r mod L, 32 bytes),
/// [hReduced] (k mod L, 32 bytes) and [clampedScalar] (d[0..31] after
/// clamping). [wide] false stores into an Int32List exactly as pinenacl does;
/// true stores into an Int64List as TweetNaCl's C code does.
SignTailResult runSignTailModel({
  required Uint8List rReduced,
  required Uint8List hReduced,
  required Uint8List clampedScalar,
  required bool wide,
}) {
  final List<int> x = wide ? Int64List(64) : Int32List(64);
  var maxAbs = 0;
  var outOfRange = 0;
  int? firstRow;

  void store(int index, int value, int row) {
    final magnitude = value < 0 ? -value : value;
    if (magnitude > maxAbs) maxAbs = magnitude;
    if (value > _int32Max || value < _int32Min) {
      outOfRange++;
      firstRow ??= row;
    }
    x[index] = value;
  }

  int i, j, carry;

  // crypto_sign: x = r, then x[i + j] += h[i] * d[j].
  for (i = 0; i < 32; i++) {
    x[i] = rReduced[i];
  }
  for (i = 0; i < 32; i++) {
    for (j = 0; j < 32; j++) {
      store(i + j, x[i + j] + hReduced[i] * clampedScalar[j], -1);
    }
  }

  // _modL(sm, 32, x), statement by statement.
  for (i = 63; i >= 32; --i) {
    carry = 0;
    for (j = i - 32; j < i - 12; ++j) {
      store(j, x[j] + carry - 16 * x[i] * _l[j - (i - 32)], i);
      carry = (x[j] + 128) >> 8;
      store(j, x[j] - (carry << 8), i);
    }
    store(j, x[j] + carry, i);
    x[i] = 0;
  }
  carry = 0;
  for (j = 0; j < 32; j++) {
    store(j, x[j] + carry - (x[31] >> 4) * _l[j], 0);
    carry = x[j] >> 8;
    store(j, x[j] & 255, 0);
  }
  for (j = 0; j < 32; j++) {
    store(j, x[j] - carry * _l[j], 0);
  }
  final s = Uint8List(32);
  for (i = 0; i < 32; i++) {
    store(i + 1, x[i + 1] + (x[i] >> 8), 0);
    s[i] = x[i] & 255;
  }
  return SignTailResult(s, maxAbs, outOfRange, firstRow);
}
