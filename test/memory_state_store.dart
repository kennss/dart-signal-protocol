/// @file        memory_state_store.dart
/// @description SignalStateStore over a map, for tests: what a commit leaves is what the next process reads. A commit can
///              fail before or after it happened, as a real database does, and the process can be killed at one.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - MemorySignalStateStore: records, of(), arm(), commits, killed, copy()
///  - Fault: where a fault strikes
library;

import 'dart:async';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';

/// [write]: before anything is written. [afterCommit]: written, and reported
/// as failed. [read]: a load.
enum Fault { write, afterCommit, read }

class MemorySignalStateStore extends SignalStateStoreForTesting {
  MemorySignalStateStore([super.records]);

  int commits = 0;

  /// Faults that struck.
  int fired = 0;

  Fault? _at;
  int _after = 0;
  int _times = 0;
  bool _kill = false;

  /// The process is gone: no call answers any more.
  bool dead = false;
  final Completer<void> _killed = Completer<void>();
  Future<void> get killed => _killed.future;

  /// Strike [at], once [after] such calls went well, [times] times in a row.
  /// [kill]: the process ends there.
  void arm(Fault at, {int after = 0, int times = 1, bool kill = false}) {
    _at = at;
    _after = after;
    _times = times;
    _kill = kill;
  }

  void disarm() => _at = null;

  /// The process ends now.
  void die() {
    dead = true;
    if (!_killed.isCompleted) _killed.complete();
  }

  /// What a process started now would read.
  MemorySignalStateStore copy() => MemorySignalStateStore(records);

  Iterable<StateRecord> of(String kind) =>
      records.values.where((r) => r.kind == kind);

  Future<bool> _strikes(Set<Fault> here) async {
    await null;
    if (dead) await Completer<void>().future;
    if (!here.contains(_at)) return false;
    if (_after-- > 0) return false;
    if (--_times <= 0) {
      final kill = _kill;
      if (!kill) _at = null;
    }
    fired++;
    return true;
  }

  Future<T> _read<T>(Future<T> Function() read) async {
    if (await _strikes(const {Fault.read})) {
      if (_kill) {
        die();
        await Completer<void>().future;
      }
      throw const SignalStoreUnavailable('read');
    }
    return read();
  }

  @override
  Future<List<StateRecord>> loadAll() => _read(super.loadAll);

  @override
  Future<List<StateRecord>> loadPeer(String peer) =>
      _read(() => super.loadPeer(peer));

  @override
  Future<List<StateRecord>> loadKeys(String kind, Iterable<String> keys) =>
      _read(() => super.loadKeys(kind, keys));

  @override
  Future<void> apply(StateBatch batch, {required int generation}) async {
    if (batch.isEmpty) return;
    final at = _at, kill = _kill;
    final strikes = await _strikes(const {Fault.write, Fault.afterCommit});
    if (!strikes || at == Fault.afterCommit) {
      await super.apply(batch, generation: generation);
      commits++;
    }
    if (!strikes) return;
    if (kill) {
      die();
      await Completer<void>().future;
    }
    throw SignalStoreUnavailable(at!.name);
  }
}
