/// @file        session_store_file.dart
/// @description The Signal state as one encrypted file, for a SignalProtocolService without a SignalStateStore. The format
///              is the one of 0.6.0 with more fields.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - SessionStoreStatus / SessionStoreLoad / SessionStoreIdentity: what loadSessionStore() found (exported)
///  - SessionStoreFile.exists / read / replace / deleteTemporaries: the file
///  - SessionStoreFile.seal / open: its encryption (XSalsa20-Poly1305: nonce, then ciphertext)
///  - SessionStoreContent.toJson: the state as the file holds it
///  - SessionStoreContent.records: the file's content as records, each item that does not parse left out
///
/// Notes:
///  - A write goes to a temporary file next to the target, renamed over it. Temporary files of writes that were cut off
///    hold old secrets: they are deleted before the next read or write.
///  - The file holds the identity private keys; a SignalStateStore does not.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:pinenacl/x25519.dart' as nacl_api;

import 'identity_bytes.dart' show bytesToHexLower;
import 'signal_peer_state.dart';
import 'signal_state_records.dart';
import 'signal_state_store.dart';

/// How [SignalProtocolService.loadSessionStore] ended.
enum SessionStoreStatus {
  /// There is no file: a new install. The service starts empty.
  missing,

  /// Everything in the file was loaded.
  loaded,

  /// The file was loaded without the records that did not parse ([SessionStoreLoad.droppedRecords]). The next save
  /// writes the file without them: copy it first if you want to look at them.
  loadedWithDroppedRecords,

  /// There is a file, but [SignalProtocolService.setStoreEncryptionKey] was not called. Nothing was loaded.
  noKey,

  /// The file could not be read now (the operating system refused). Nothing was loaded; try again.
  cannotBeRead,

  /// The file does not open under the key: another key, or damaged. Nothing was loaded.
  cannotBeOpened,

  /// The service has a [SignalStateStore] that already holds a state: the file was moved before. Nothing was changed.
  stateStoreNotEmpty,
}

/// What [SignalProtocolService.loadSessionStore] found. While the file was not loaded, saves over it are refused.
class SessionStoreLoad {
  final SessionStoreStatus status;

  /// Records (sessions, prekeys, ...) of the file that did not parse and were left out.
  final int droppedRecords;

  /// This device's identity keys as the file holds them — only when the service has a [SignalStateStore], which does
  /// not hold them: keep them in secure storage and delete the file after that. Null otherwise.
  final SessionStoreIdentity? identity;

  const SessionStoreLoad(this.status, {this.droppedRecords = 0, this.identity});

  /// Whether the state of the file is in the service now.
  bool get loaded =>
      status == SessionStoreStatus.loaded ||
      status == SessionStoreStatus.loadedWithDroppedRecords;

  @override
  String toString() =>
      'SessionStoreLoad(${status.name}, dropped: $droppedRecords)';
}

/// The identity keys in a session-store file; null what the file does not have. Secret; never log them.
class SessionStoreIdentity {
  /// X25519: for [SignalProtocolService.setIdentityKeyPair]. Both or none.
  final Uint8List? publicKey;
  final Uint8List? privateKey;

  /// Ed25519: for [SignalProtocolService.setSigningKey].
  final Uint8List? signingKeySeed;
  final Uint8List? verifyKey;

  /// For [SignalProtocolService.setRegistrationId].
  final int? registrationId;

  const SessionStoreIdentity({
    this.publicKey,
    this.privateKey,
    this.signingKeySeed,
    this.verifyKey,
    this.registrationId,
  });
}

class SessionStoreFile {
  final File _file;
  SessionStoreFile(String path) : _file = File(path).absolute;

  String get path => _file.path;

  static final Random _rng = Random.secure();

  Future<bool> exists() => _file.exists();
  Future<Uint8List> read() => _file.readAsBytes();

  /// Atomic: the file is the old one or the new one, never a part of either.
  Future<void> replace(Uint8List bytes) async {
    final suffix =
        List.generate(8, (_) => _rng.nextInt(16).toRadixString(16)).join();
    final temporary = File('$path.$suffix.tmp');
    try {
      await temporary.writeAsBytes(bytes, flush: true);
      await temporary.rename(path);
    } catch (_) {
      if (await temporary.exists()) await temporary.delete();
      rethrow;
    }
  }

  /// What writes that were cut off left.
  Future<void> deleteTemporaries() async {
    if (!await _file.parent.exists()) return;
    final name = RegExp('^${RegExp.escape(_file.uri.pathSegments.last)}'
        r'\.[0-9a-f]{8}\.tmp$');
    await for (final entry in _file.parent.list(followLinks: false)) {
      if (entry is File && name.hasMatch(entry.uri.pathSegments.last)) {
        await entry.delete();
      }
    }
  }

  static Uint8List seal(Map<String, dynamic> content, Uint8List key) {
    final nonce = Uint8List(nacl_api.EncryptedMessage.nonceLength);
    for (var i = 0; i < nonce.length; i++) {
      nonce[i] = _rng.nextInt(256);
    }
    final json = Uint8List.fromList(utf8.encode(jsonEncode(content)));
    return Uint8List.fromList(
        nacl_api.SecretBox(key).encrypt(json, nonce: nonce));
  }

  /// The content, or null when [bytes] do not open under [key].
  static Map<String, dynamic>? open(Uint8List bytes, Uint8List key) {
    try {
      const nonceLength = nacl_api.EncryptedMessage.nonceLength;
      final json = nacl_api.SecretBox(key).decrypt(nacl_api.EncryptedMessage(
          nonce: bytes.sublist(0, nonceLength),
          cipherText: bytes.sublist(nonceLength)));
      return jsonDecode(utf8.decode(json)) as Map<String, dynamic>;
    } catch (_) {
      return null;
    }
  }
}

/// The names of what is in the file.
abstract final class SessionStoreContent {
  static Map<String, dynamic> toJson({
    required Map<String, PeerState> peers,
    required Iterable<SignedPreKeyRecord> signedPreKeys,
    required Iterable<OneTimePreKeyRecord> oneTimePreKeys,
    required List<PreKeyBatch> batches,
    required Map<String, OpenedPlaintext> opened,
    required SessionStoreIdentity identity,
    required String? storedIdentity,
  }) {
    String? hex(Uint8List? key) => key == null ? null : bytesToHexLower(key);
    final sessions = <String, dynamic>{}, archives = <String, dynamic>{};
    final bases = <String, List<Map<String, dynamic>>>{};
    final remotes = <String, String>{};
    peers.forEach((peer, state) {
      state.sessions
          .forEach((device, list) => sessions['$peer:$device'] = list);
      state.archives
          .forEach((device, list) => archives['$peer:$device'] = list);
      for (final base in state.bases.values) {
        (bases['$peer:${base.device}'] ??= []).add(_object(base.encode()));
      }
      final key = state.identityKey;
      if (key != null) remotes[peer] = bytesToHexLower(key);
    });
    return {
      'sessions': sessions,
      'archivedSessions': archives,
      'retainedBaseKeys': bases,
      'openedJournal': [
        for (final MapEntry(:key, :value) in opened.entries)
          {'k': key, ..._object(value.encode())},
      ],
      'identityPublicKey': hex(identity.publicKey),
      'identityPrivateKey': hex(identity.privateKey),
      'identitySigningKeySeed': hex(identity.signingKeySeed),
      'identityVerifyKey': hex(identity.verifyKey),
      'registrationId': identity.registrationId,
      'recordsOfIdentity': storedIdentity,
      'signedPreKeys': {
        for (final r in signedPreKeys)
          '${r.key.keyId}': {'keyId': r.key.keyId, ..._object(r.encode())},
      },
      'oneTimePreKeys': {
        for (final r in oneTimePreKeys)
          '${r.key.keyId}': {'keyId': r.key.keyId, ..._object(r.encode())},
      },
      'preKeyBatches': jsonDecode(PreKeyBatch.encodeAll(batches)),
      'remoteIdentityKeys': remotes,
    };
  }

  static Map<String, dynamic> _object(String json) =>
      jsonDecode(json) as Map<String, dynamic>;

  /// The identity keys in [content]; a [FormatException] or [TypeError] when one does not parse.
  static SessionStoreIdentity identityOf(Map<String, dynamic> content) {
    Uint8List? key(String name) {
      final hex = content[name] as String?;
      if (hex == null) return null;
      final bytes = hexToBytesStrict(hex);
      if (bytes.length != 32) throw const FormatException('not a 32-byte key');
      return bytes;
    }

    final publicKey = key('identityPublicKey');
    final privateKey = key('identityPrivateKey');
    final both = publicKey != null && privateKey != null;
    return SessionStoreIdentity(
      publicKey: both ? publicKey : null,
      privateKey: both ? privateKey : null,
      signingKeySeed: key('identitySigningKeySeed'),
      verifyKey: key('identityVerifyKey'),
      registrationId: content['registrationId'] as int?,
    );
  }

  /// [content] as the records of a [SignalStateStore], and how many of its items did not parse.
  static (StateBatch, int) records(Map<String, dynamic> content) {
    final batch = StateBatch();
    var bad = 0;

    void each(Object? map, void Function(String key, Object? value) use) {
      if (map is! Map) return;
      for (final e in map.entries) {
        try {
          use(e.key as String, e.value);
        } catch (_) {
          bad++;
        }
      }
    }

    /// "peer:device" — the device id has no colon.
    (String, String) split(String key) {
      final i = key.lastIndexOf(':');
      if (i <= 0) throw const FormatException('not a session key');
      return (key.substring(0, i), key.substring(i + 1));
    }

    // The second name of the base keys that are still there: a 0.6.0 file has only their hash.
    final points = <String, String?>{};
    void notePoint(SessionJson? session) {
      final hex = session?['remoteBaseKey'];
      if (hex is! String) return;
      final key = hexToBytesStrict(hex);
      points.putIfAbsent(baseKeyHash(key), () => baseKeyPoint(key));
    }

    each(content['sessions'], (key, value) {
      final (peer, _) = split(key);
      final (good, n) = decodeSessions(value);
      bad += n;
      good.forEach(notePoint);
      if (good.isNotEmpty) {
        batch.put(StateKind.session, key, encodeSessions(good), peer: peer);
      }
    });
    each(content['archivedSessions'], (key, value) {
      final (peer, _) = split(key);
      final (good, n) = ArchivedSession.decodeAll(value);
      bad += n;
      for (final a in good) {
        notePoint(a.session);
      }
      if (good.isNotEmpty) {
        batch.put(StateKind.archive, key, jsonEncode(good), peer: peer);
      }
    });
    each(content['retainedBaseKeys'], (key, value) {
      final (peer, device) = split(key);
      for (final item in value as List) {
        try {
          final json = Map<String, dynamic>.from(item as Map);
          final session = json['sessionJson'];
          notePoint(session == null
              ? null
              : Map<String, dynamic>.from(session as Map));
          var record = BaseKeyRecord.fromJson(json,
              device: device, point: points[json['hash']]);
          // 0.6.0 knew a base key per device; it is one per account now.
          final rowKey = baseRowKey(peer, record.hash);
          final other = batch.puts[(StateKind.base, rowKey)];
          if (other != null) {
            var before = BaseKeyRecord.decode(other.value);
            if (record.session == null) (before, record) = (record, before);
            for (final digest in before.seen) {
              record = record.withSeen(digest);
            }
          }
          batch.put(StateKind.base, rowKey, record.encode(), peer: peer);
        } catch (_) {
          bad++;
        }
      }
    });
    final opened = content['openedJournal'];
    for (final item in opened is List ? opened : const <Object?>[]) {
      try {
        final json = Map<String, dynamic>.from(item as Map);
        final record = OpenedPlaintext.decode(jsonEncode(json));
        batch.put(StateKind.opened, json['k'] as String, record.encode());
      } catch (_) {
        bad++;
      }
    }
    // 0.6.0 kept the dates of the signed prekeys apart.
    final dates = content['signedPreKeyMeta'];
    each(content['signedPreKeys'], (key, value) {
      final record = SignedPreKeyRecord.fromJson(int.parse(key), {
        ...Map<String, dynamic>.from(value as Map),
        if (dates is Map && dates[key] is Map)
          ...Map<String, dynamic>.from(dates[key] as Map),
      });
      batch.put(StateKind.spk, key, record.encode());
    });
    var oneTime = 0;
    each(content['oneTimePreKeys'], (key, value) {
      final record = OneTimePreKeyRecord.fromJson(
          int.parse(key), Map<String, dynamic>.from(value as Map));
      batch.put(StateKind.opk, key, record.encode());
      oneTime++;
    });
    final batches = content['preKeyBatches'];
    if (batches != null) {
      each({'preKeyBatches': batches}, (_, value) {
        final all = PreKeyBatch.decodeAll(jsonEncode(value));
        batch.put(StateKind.meta, preKeyBatchesKey, PreKeyBatch.encodeAll(all));
      });
    } else if (oneTime > 0) {
      batch.put(
          StateKind.meta,
          preKeyBatchesKey,
          PreKeyBatch.encodeAll(const [
            PreKeyBatch(PreKeyBatch.none, PreKeyBatchState.confirmed)
          ]));
    }
    each(content['remoteIdentityKeys'], (key, value) {
      if (hexToBytesStrict(value as String).length != 32) {
        throw const FormatException('not a 32-byte key');
      }
      batch.put(StateKind.remote, key, value, peer: key);
    });
    final identity =
        content['recordsOfIdentity'] ?? content['identityPublicKey'];
    if (identity is String) {
      batch.put(StateKind.meta, identityKeyName, identity.toLowerCase());
    }
    return (batch, bad);
  }
}
