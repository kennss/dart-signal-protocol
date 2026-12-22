/// @file        signal_state_store.dart
/// @description The Signal state of this device as records in a database of the integrator — sessions, archived sessions,
///              base keys seen, peers' identity keys, prekeys and opened plaintexts. The database is the original, the
///              service's memory a copy: SignalProtocolService computes on copies, writes one [StateBatch], and only
///              then publishes to memory and returns.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - StateKind: the kinds of records
///  - StateRecord: one record as read
///  - StateBatch.put / delete / deletedKinds / isEmpty: the changes of one operation
///  - SignalStateStore: loadAll, loadPeer, loadKeys, apply, generation, raiseGeneration — implement it over a
///    transactional database
///  - SignalStateStoreForTesting: the store over a map, gone with the process
///  - SignalStoreUnavailable / SignalNotReady: the device could not do its part — nothing about any message
///  - StaleSignalGeneration: the store was cleared while the operation ran
///
/// Notes:
///  - A record's value holds private keys and plaintext in the clear: the database must be encrypted. Never log a
///    value, nor the text of a database error (it can name the bound values).
library;

/// The kinds of records. The strings are stored: they do not change.
abstract final class StateKind {
  /// "peer:device" → the active sessions with the device.
  static const session = 'session';

  /// "peer:device" → the archived sessions (apart from the active ones, so that a message does not write them again).
  static const archive = 'archive';

  /// "peer:hash of the base key" → the base key of a first message: when it came, the messages seen under it, the state
  /// kept for it.
  static const base = 'base';

  /// peer → the account's X25519 identity key.
  static const remote = 'remote';

  /// key id → signed prekey / one-time prekey with its private key.
  static const spk = 'spk';
  static const opk = 'opk';

  /// The caller's key of an envelope → the plaintext opened and not handled yet ([StateRecord.peer]: its sender).
  static const opened = 'opened';

  /// name → this device's identity public key, the batches of one-time prekeys.
  static const meta = 'meta';
}

/// One record as read. [peer]: the account it is about; null for this device's own. (kind, key) is unique.
typedef StateRecord = ({String kind, String key, String? peer, String value});

/// The changes one operation makes: all of them are written, or none. In this order: [deletedKinds], [deletes],
/// [puts].
class StateBatch {
  /// (kind, key) → the record, in place of the one that is there.
  final Map<(String, String), ({String? peer, String value})> puts = {};

  /// (kind, key) of records that go; one that is not there is no error.
  final Set<(String, String)> deletes = {};

  /// Every record of these kinds goes, before [puts].
  final Set<String> deletedKinds = {};

  bool get isEmpty => puts.isEmpty && deletes.isEmpty && deletedKinds.isEmpty;

  void put(String kind, String key, String value, {String? peer}) {
    deletes.remove((kind, key));
    puts[(kind, key)] = (peer: peer, value: value);
  }

  void delete(String kind, String key) {
    puts.remove((kind, key));
    deletes.add((kind, key));
  }
}

/// This device could not read or write the Signal state. It says nothing about any message: retry later — do not
/// acknowledge, record, report or answer the message in hand, and do not reset a session.
class SignalStoreUnavailable implements Exception {
  /// The cause, for code that looks at its type. Never print it: a database error's text can hold what was written.
  final Object cause;
  const SignalStoreUnavailable(this.cause);

  @override
  String toString() => 'SignalStoreUnavailable(${cause.runtimeType})';
}

/// The Signal state is not loaded: loading it failed (the next operation tries again), or the service was closed. Treat
/// it like [SignalStoreUnavailable].
class SignalNotReady implements Exception {
  /// Why loading it failed; null: the service was closed. Never print it (see [SignalStoreUnavailable.cause]).
  final Object? cause;
  const SignalNotReady([this.cause]);

  @override
  String toString() => 'SignalNotReady';
}

/// The store was cleared while the operation ran: what it computed belongs to a state that is gone.
class StaleSignalGeneration implements Exception {
  const StaleSignalGeneration();

  @override
  String toString() => 'StaleSignalGeneration';
}

/// Where [SignalProtocolService] keeps the Signal state of this device. Implement it over a transactional, encrypted
/// database — one table (kind, key, peer, value) with the primary key (kind, key) and an index on peer is enough.
///
/// What an implementation must guarantee:
///
///  - **[apply] is atomic and durable.** It writes the whole batch or nothing, in one transaction, and returns only
///    after the commit. The service returns a ciphertext or a plaintext because apply returned: a step of the ratchet
///    that is lost afterwards makes the next message reuse a message key.
///  - **[apply] never runs inside a transaction of the caller.** Its commit would be a savepoint, and the caller's
///    rollback would take back a ratchet step whose ciphertext is already out. Throw a [StateError] when the database is
///    already in one.
///  - **A throw from [apply] means: unknown whether it was written.** A database can fail after the commit. The service
///    reads the records again before it uses them; do not retry inside apply.
///  - **[generation] is compared inside the transaction**, as its last step. When it is not the one given, nothing is
///    written and the throw carries [StaleSignalGeneration].
///  - **Reads see every batch whose [apply] returned**, and return each record once, in any order.
///  - Every failure is a [SignalStoreUnavailable]. Its cause is never printed.
///  - The values are opaque: store them unchanged, do not parse, log or index them.
///  - One [SignalProtocolService] at a time uses a store. Two of them (two isolates) would each go on from their own
///    copy of a ratchet and use one message key twice.
///
/// Nothing here may call the [SignalProtocolService] that uses the store: it holds its locks while it waits.
abstract interface class SignalStateStore {
  /// Raised at the end of every operation on the whole store (clear, account deletion). In memory; it starts at any
  /// value.
  int get generation;
  void raiseGeneration();

  Future<List<StateRecord>> loadAll();

  /// Every record about the account [peer].
  Future<List<StateRecord>> loadPeer(String peer);

  /// The records of [keys] that exist.
  Future<List<StateRecord>> loadKeys(String kind, Iterable<String> keys);

  /// All of [batch], or none of it. [generation]: the one the caller computed under — nothing is written when it was
  /// raised meanwhile. Throws [SignalStoreUnavailable].
  Future<void> apply(StateBatch batch, {required int generation});
}

/// A [SignalStateStore] over a map, FOR TESTS AND EXAMPLES. It is gone with the process: an application that uses it
/// loses every session and prekey at each start, and its peers cannot write to it any more.
class SignalStateStoreForTesting implements SignalStateStore {
  final Map<(String, String), StateRecord> records;

  /// [records]: what an earlier store left (its [records], copied).
  SignalStateStoreForTesting(
      [Map<(String, String), StateRecord> records = const {}])
      : records = Map.of(records);

  @override
  int get generation => _generation;
  int _generation = 0;

  @override
  void raiseGeneration() => _generation++;

  @override
  Future<List<StateRecord>> loadAll() async => records.values.toList();

  @override
  Future<List<StateRecord>> loadPeer(String peer) async => [
        for (final r in records.values)
          if (r.peer == peer) r
      ];

  @override
  Future<List<StateRecord>> loadKeys(String kind, Iterable<String> keys) async {
    return [
      for (final key in keys)
        if (records[(kind, key)] case final StateRecord record) record,
    ];
  }

  @override
  Future<void> apply(StateBatch batch, {required int generation}) async {
    if (generation != _generation) {
      throw const SignalStoreUnavailable(StaleSignalGeneration());
    }
    records.removeWhere((name, _) =>
        batch.deletedKinds.contains(name.$1) || batch.deletes.contains(name));
    batch.puts.forEach((name, put) => records[name] =
        (kind: name.$1, key: name.$2, peer: put.peer, value: put.value));
  }
}
