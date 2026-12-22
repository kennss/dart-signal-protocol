/// @file        lanes.dart
/// @description Locks between asynchronous operations of one isolate, in one fixed order: a gate (many operations
///              together, or one alone) and lanes (one operation at a time per key). Not exported.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - LockRank: the order in which the locks are taken
///  - OperationGate.shared / alone: enter with others, or alone
///  - OperationLanes.run(key, body): one body at a time per key, in the order of the calls
///
/// Notes:
///  - A lock is taken only while every lock held has a lower rank. Anything else — a second entry into the same lane,
///    two lanes of one kind, a gate from inside a lane — could wait for itself, so it throws a StateError at once.
///  - What is held is known from the zone. Work that a lock's holder starts but does not wait for belongs in the root
///    zone.
library;

import 'dart:async';

/// Taken from the first to the last.
enum LockRank { gate, peer, prekeys, identity }

/// A lock held by the running zone; [released] once its body ended, whatever still runs in the zone.
class _Held {
  final LockRank rank;
  bool released = false;
  _Held(this.rank);
}

final Object _heldKey = Object();

Future<T> _holding<T>(LockRank rank, Future<T> Function() body) async {
  final held = _Held(rank);
  try {
    return await runZoned(body, zoneValues: {
      _heldKey: [...?(Zone.current[_heldKey] as List<_Held>?), held],
    });
  } finally {
    held.released = true;
  }
}

void _checkOrder(LockRank rank) {
  final held = Zone.current[_heldKey] as List<_Held>?;
  if (held == null) return;
  for (final h in held) {
    if (!h.released && h.rank.index >= rank.index) {
      throw StateError(
          'lock order: ${rank.name} asked for while ${h.rank.name} is held');
    }
  }
}

/// Operations that may run together, and operations that need everything still. First come, first served: a waiting
/// [alone] holds back the [shared] after it.
class OperationGate {
  int _inside = 0;
  bool _aloneInside = false;
  final List<(bool, Completer<void>)> _waiting = [];

  Future<T> shared<T>(Future<T> Function() body) => _enter(false, body);
  Future<T> alone<T>(Future<T> Function() body) => _enter(true, body);

  Future<T> _enter<T>(bool alone, Future<T> Function() body) async {
    _checkOrder(LockRank.gate);
    final turn = Completer<void>();
    _waiting.add((alone, turn));
    _next();
    await turn.future;
    try {
      return await _holding(LockRank.gate, body);
    } finally {
      alone ? _aloneInside = false : _inside--;
      _next();
    }
  }

  void _next() {
    while (_waiting.isNotEmpty && !_aloneInside) {
      final (alone, turn) = _waiting.first;
      if (alone && _inside > 0) return;
      _waiting.removeAt(0);
      alone ? _aloneInside = true : _inside++;
      turn.complete();
    }
  }
}

class OperationLanes {
  final LockRank rank;
  OperationLanes(this.rank);

  final Map<String, Future<void>> _last = {};

  Future<T> run<T>(String key, Future<T> Function() body) async {
    _checkOrder(rank);
    final before = _last[key];
    final done = Completer<void>();
    _last[key] = done.future;
    try {
      if (before != null) await before;
      return await _holding(rank, body);
    } finally {
      if (identical(_last[key], done.future)) _last.remove(key);
      done.complete();
    }
  }
}
