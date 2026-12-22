/// @file        signal_state_records.dart
/// @description What the records of SignalStateStore hold, and their JSON: archived sessions, base keys of first messages,
///              opened plaintexts, prekeys and one-time prekey batches. Not exported.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - SessionJson / encodeSessions / decodeSessions: Double Ratchet sessions
///  - ageSkippedKeys / skippedKeysIn: the skipped message keys of a session, with their dates
///  - ArchivedSession: a session put aside, with its date
///  - BaseKeyRecord: the base key of a first message, what was seen under it, the state kept for it
///  - OpenedPlaintext: a plaintext opened and not handled yet
///  - SignedPreKeyRecord / OneTimePreKeyRecord / PreKeyBatch: this device's prekeys
///  - preKeyBatchesKey / identityKeyName: the names of the meta records
///  - baseKeyHash / baseKeyPoint / baseRowKey: what names a base key
///  - hexToBytesStrict: strict hex
///
/// Notes:
///  - Every value here is immutable: an operation works on copies and publishes them after the commit. A SessionJson is
///    what DoubleRatchetSession.toJson() returned (plus skippedAt) and is never changed in place.
///  - skippedAt: when each skipped message key was kept, "ratchet key:counter" → ms; negative while the date is not sure.
///  - The decoders throw on anything malformed: the caller drops that record alone.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto_hash;

import 'double_ratchet.dart';
import 'identity_bytes.dart' show bytesToHexLower;
import 'prekey_bundle.dart';
import 'trusted_time.dart';
import 'x25519.dart';

typedef SessionJson = Map<String, dynamic>;

final RegExp _hexPattern = RegExp(r'^[0-9a-fA-F]*$');

/// Strict hex: an even number of hex digits — no sign, no odd tail — else [FormatException].
Uint8List hexToBytesStrict(String hex) {
  if (hex.length.isOdd || !_hexPattern.hasMatch(hex)) {
    throw const FormatException('not an even-length hex string');
  }
  final bytes = Uint8List(hex.length ~/ 2);
  for (var i = 0; i < bytes.length; i++) {
    bytes[i] = int.parse(hex.substring(i * 2, i * 2 + 2), radix: 16);
  }
  return bytes;
}

Uint8List _key32(Object? hex) {
  final bytes = hexToBytesStrict(hex as String);
  if (bytes.length != 32) throw const FormatException('not a 32-byte key');
  return bytes;
}

Map<String, dynamic> _object(String value) =>
    jsonDecode(value) as Map<String, dynamic>;

// ---------------------------------------------------------------------------
// Dates
// ---------------------------------------------------------------------------

Map<String, dynamic> _stampJson(String name, Stamp at) =>
    {name: at.ms, if (!at.sure) 'unsure': true};

Stamp _stampOf(Map<String, dynamic> json, String name) =>
    Stamp(json[name] as int, sure: json['unsure'] != true);

// ---------------------------------------------------------------------------
// Sessions
// ---------------------------------------------------------------------------

String encodeSessions(List<SessionJson> sessions) => jsonEncode(sessions);

/// The sessions of a record that parse, and how many did not.
(List<SessionJson>, int) decodeSessions(Object? decoded) {
  // The oldest session-store files hold one object.
  final items = decoded is List ? decoded : [decoded];
  final good = <SessionJson>[];
  for (final item in items) {
    try {
      final json = Map<String, dynamic>.from(item as Map);
      DoubleRatchetSession.fromJson(json);
      good.add(json);
    } catch (_) {
      // Counted by the caller.
    }
  }
  return (good, items.length - good.length);
}

int skippedKeysIn(SessionJson? session) =>
    (session?['skippedKeys'] as Map?)?.length ?? 0;

/// [session] with its skipped keys dated ([before]: the session it came from) and those older than [lifetime] gone.
/// A key dropped by age is remembered as one dropped by the limit: its message is lost, not a copy.
SessionJson ageSkippedKeys(SessionJson session,
    {SessionJson? before, required Duration lifetime}) {
  final keys = (session['skippedKeys'] as Map?)?.cast<String, String>() ??
      const <String, String>{};
  final had = ((before ?? session)['skippedAt'] as Map?)?.cast<String, int>() ??
      const <String, int>{};
  if (keys.isEmpty) {
    return session.containsKey('skippedAt')
        ? ({...session}..remove('skippedAt'))
        : session;
  }
  final kept = <String, String>{}, dates = <String, int>{}, gone = <String>[];
  final now = Stamp.now();
  for (final MapEntry(:key, :value) in keys.entries) {
    final raw = had[key];
    final at = (raw == null ? now : Stamp(raw.abs(), sure: raw > 0)).settled();
    if (at.olderThan(lifetime)) {
      gone.add(key);
      continue;
    }
    kept[key] = value;
    dates[key] = at.sure ? at.ms : -at.ms;
  }
  return {
    ...session,
    'skippedKeys': kept,
    'skippedAt': dates,
    if (gone.isNotEmpty)
      'evictedSkippedKeys': DoubleRatchetSession.evictedWith(
          (session['evictedSkippedKeys'] as List?)?.cast<String>() ?? const [],
          gone),
  };
}

class ArchivedSession {
  final SessionJson session;
  final Stamp at;
  const ArchivedSession(this.session, this.at);

  Map<String, dynamic> toJson() =>
      {'sessionJson': session, ..._stampJson('archivedAt', at)};

  factory ArchivedSession.fromJson(Map<String, dynamic> json) {
    final session = Map<String, dynamic>.from(json['sessionJson'] as Map);
    DoubleRatchetSession.fromJson(session);
    return ArchivedSession(session, _stampOf(json, 'archivedAt'));
  }

  static (List<ArchivedSession>, int) decodeAll(Object? decoded) {
    final items = decoded as List;
    final good = <ArchivedSession>[];
    for (final item in items) {
      try {
        good.add(
            ArchivedSession.fromJson(Map<String, dynamic>.from(item as Map)));
      } catch (_) {
        // Counted by the caller.
      }
    }
    return (good, items.length - good.length);
  }
}

// ---------------------------------------------------------------------------
// Base keys of first messages
// ---------------------------------------------------------------------------

String baseKeyHash(List<int> baseKey) =>
    crypto_hash.sha256.convert(baseKey).toString();

final Uint8List _pointScalar = Uint8List.fromList(crypto_hash.sha256
    .convert(utf8.encode('SnowChat base key point v1'))
    .bytes);

/// The same for every byte string that names one curve point: X25519 with a fixed scalar, hashed. Null for a
/// point of small order, which X3DH refuses.
String? baseKeyPoint(Uint8List baseKey) {
  try {
    return crypto_hash.sha256
        .convert(x25519Dh(_pointScalar, baseKey))
        .toString();
  } catch (_) {
    return null;
  }
}

String baseRowKey(String peerId, String hash) => '$peerId:$hash';

/// The base key of a first message this device opened. Kept for the base-key retention (16 days by default) from [at]:
/// within it, no message with this base key makes another session.
class BaseKeyRecord {
  final String hash;

  /// [baseKeyPoint]; null in a record of a 0.6.0 file whose base key was no longer there when it was loaded.
  final String? point;

  /// The sender's device whose session it made.
  final String device;
  final Stamp at;

  /// The session, once it left the active and the archived ones.
  final SessionJson? session;

  /// Digests of the messages seen under this base key, oldest first: opened, or refused and shown as lost.
  final List<String> seen;

  /// Digests of the messages its session could not open, refused each time they come, oldest first.
  final List<String> refused;

  const BaseKeyRecord({
    required this.hash,
    required this.point,
    required this.device,
    required this.at,
    this.session,
    this.seen = const [],
    this.refused = const [],
  });

  /// Messages remembered per list: a prekey message is sent until the first reply, so a burst before it fits.
  static const int maxDigests = 256;

  static List<String> _with(List<String> list, String digest) => [
        ...list.length < maxDigests
            ? list
            : list.sublist(list.length - maxDigests + 1),
        digest
      ];

  BaseKeyRecord withSeen(String digest) => seen.contains(digest)
      ? this
      : _copy(seen: _with(seen, digest), refused: [
          for (final d in refused)
            if (d != digest) d
        ]);

  BaseKeyRecord withRefused(String digest) =>
      refused.contains(digest) || seen.contains(digest)
          ? this
          : _copy(refused: _with(refused, digest));

  BaseKeyRecord withSession(SessionJson? session) => BaseKeyRecord(
      hash: hash,
      point: point,
      device: device,
      at: at,
      session: session,
      seen: seen,
      refused: refused);

  BaseKeyRecord withDate(Stamp at) => BaseKeyRecord(
      hash: hash,
      point: point,
      device: device,
      at: at,
      session: session,
      seen: seen,
      refused: refused);

  BaseKeyRecord _copy({List<String>? seen, List<String>? refused}) =>
      BaseKeyRecord(
          hash: hash,
          point: point,
          device: device,
          at: at,
          session: session,
          seen: seen ?? this.seen,
          refused: refused ?? this.refused);

  String encode() => jsonEncode({
        'hash': hash,
        if (point != null) 'point': point,
        'device': device,
        ..._stampJson('createdAt', at),
        if (session != null) 'sessionJson': session,
        if (seen.isNotEmpty) 'seen': seen,
        if (refused.isNotEmpty) 'refused': refused,
      });

  factory BaseKeyRecord.decode(String value) =>
      BaseKeyRecord.fromJson(_object(value));

  factory BaseKeyRecord.fromJson(Map<String, dynamic> json,
      {String? device, String? point}) {
    final session = json['sessionJson'] == null
        ? null
        : Map<String, dynamic>.from(json['sessionJson'] as Map);
    if (session != null) DoubleRatchetSession.fromJson(session);
    return BaseKeyRecord(
      hash: json['hash'] as String,
      point: point ?? json['point'] as String?,
      device: device ?? json['device'] as String,
      at: _stampOf(json, 'createdAt'),
      session: session,
      seen: (json['seen'] as List?)?.whereType<String>().toList() ?? const [],
      refused:
          (json['refused'] as List?)?.whereType<String>().toList() ?? const [],
    );
  }
}

// ---------------------------------------------------------------------------
// Opened plaintexts
// ---------------------------------------------------------------------------

class OpenedPlaintext {
  final Uint8List plaintext;
  final Stamp at;
  const OpenedPlaintext(this.plaintext, this.at);

  String encode() =>
      jsonEncode({'p': base64Encode(plaintext), ..._stampJson('t', at)});

  factory OpenedPlaintext.decode(String value) {
    final json = _object(value);
    return OpenedPlaintext(
        base64Decode(json['p'] as String), _stampOf(json, 't'));
  }
}

// ---------------------------------------------------------------------------
// Prekeys
// ---------------------------------------------------------------------------

class SignedPreKeyRecord {
  final SignedPreKey key;

  /// When the server accepted it, and when it accepted a later one.
  final int? acceptedAtMs;
  final Stamp? supersededAt;
  const SignedPreKeyRecord(this.key, {this.acceptedAtMs, this.supersededAt});

  String encode() => jsonEncode({
        'privateKey': bytesToHexLower(key.privateKey),
        'publicKey': bytesToHexLower(key.publicKey),
        'signature': bytesToHexLower(key.signature),
        if (acceptedAtMs != null) 'acceptedAt': acceptedAtMs,
        if (supersededAt != null) ..._stampJson('supersededAt', supersededAt!),
      });

  factory SignedPreKeyRecord.decode(int id, String value) =>
      SignedPreKeyRecord.fromJson(id, _object(value));

  factory SignedPreKeyRecord.fromJson(int id, Map<String, dynamic> json) =>
      SignedPreKeyRecord(
        SignedPreKey(
          keyId: id,
          privateKey: _key32(json['privateKey']),
          publicKey: _key32(json['publicKey']),
          signature: hexToBytesStrict(json['signature'] as String),
        ),
        acceptedAtMs: json['acceptedAt'] as int?,
        supersededAt: json['supersededAt'] == null
            ? null
            : _stampOf(json, 'supersededAt'),
      );
}

class OneTimePreKeyRecord {
  final OneTimePreKey key;

  /// The [PreKeyBatch] it was made in.
  final int batch;
  const OneTimePreKeyRecord(this.key, this.batch);

  String encode() => jsonEncode({
        'privateKey': bytesToHexLower(key.privateKey),
        'publicKey': bytesToHexLower(key.publicKey),
        'batch': batch,
      });

  factory OneTimePreKeyRecord.decode(int id, String value) =>
      OneTimePreKeyRecord.fromJson(id, _object(value));

  factory OneTimePreKeyRecord.fromJson(int id, Map<String, dynamic> json) =>
      OneTimePreKeyRecord(
        OneTimePreKey(
            keyId: id,
            privateKey: _key32(json['privateKey']),
            publicKey: _key32(json['publicKey'])),
        json['batch'] as int? ?? PreKeyBatch.none,
      );
}

/// What the server said about a batch of one-time prekeys. It replaces every unused one when it takes a batch.
enum PreKeyBatchState {
  /// Sent, or about to be: the server may have it.
  unconfirmed,

  /// The server refused it: it does not have it.
  refused,

  /// The server took it, and no later one.
  confirmed,

  /// The server took a later one. A key can still be in a message on its way.
  replaced,
}

/// [StateKind.meta] keys.
const String preKeyBatchesKey = 'preKeyBatches';

/// This device's X25519 identity public key (hex) — the one the records belong to.
const String identityKeyName = 'identityPublicKey';

class PreKeyBatch {
  final int id;
  final PreKeyBatchState state;
  const PreKeyBatch(this.id, this.state);

  /// The batch of the keys of a 0.6.0 file, which knew no batches.
  static const int none = 0;

  static String encodeAll(List<PreKeyBatch> batches) => jsonEncode([
        for (final b in batches) {'id': b.id, 'state': b.state.name}
      ]);

  static List<PreKeyBatch> decodeAll(String value) => [
        for (final b in jsonDecode(value) as List)
          PreKeyBatch((b as Map)['id'] as int,
              PreKeyBatchState.values.byName(b['state'] as String)),
      ];
}
