/// @file        state_store_contract_test.dart
/// @description What an implementation of SignalStateStore must do, as tests: copy stateStoreContract() for your own. It runs
///              here over SignalStateStoreForTesting and over an implementation that uses the public library only.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - stateStoreContract(): the cases, for the store that [open] makes; [reopen]: the next process over its data
///  - _TableStore: a table with transactions, written as one over a database is
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:test/test.dart';

import 'identity_test_support.dart';

typedef _Row = ({String? peer, String value});

/// The "database": rows that were committed.
class _Table {
  Map<(String, String), _Row> rows = {};
  bool inTransaction = false;

  Future<T> transaction<T>(
      Future<T> Function(Map<(String, String), _Row> rows) body) async {
    if (inTransaction) throw StateError('Nested transaction');
    inTransaction = true;
    try {
      final staged = Map.of(rows);
      final result = await body(staged);
      rows = staged;
      return result;
    } finally {
      inTransaction = false;
    }
  }
}

class _TableStore implements SignalStateStore {
  final _Table _table;
  _TableStore(this._table);

  @override
  int get generation => _generation;
  int _generation = 0;

  @override
  void raiseGeneration() => _generation++;

  Iterable<StateRecord> _where(
          bool Function((String, String) key, _Row row) test) =>
      [
        for (final MapEntry(:key, value: row) in _table.rows.entries)
          if (test(key, row))
            (kind: key.$1, key: key.$2, peer: row.peer, value: row.value),
      ];

  @override
  Future<List<StateRecord>> loadAll() async => [..._where((_, __) => true)];

  @override
  Future<List<StateRecord>> loadPeer(String peer) async =>
      [..._where((_, row) => row.peer == peer)];

  @override
  Future<List<StateRecord>> loadKeys(String kind, Iterable<String> keys) async {
    final wanted = keys.toSet();
    return [..._where((key, _) => key.$1 == kind && wanted.contains(key.$2))];
  }

  @override
  Future<void> apply(StateBatch batch, {required int generation}) async {
    if (_table.inTransaction) {
      throw StateError('apply() inside a transaction of the caller');
    }
    try {
      await _table.transaction((rows) async {
        rows.removeWhere((key, _) => batch.deletedKinds.contains(key.$1));
        batch.deletes.forEach(rows.remove);
        batch.puts.forEach((key, put) => rows[key] = put);
        await null;
        if (generation != _generation) throw const StaleSignalGeneration();
      });
    } catch (e) {
      throw SignalStoreUnavailable(e);
    }
  }
}

void stateStoreContract(String name, SignalStateStore Function() open,
    SignalStateStore Function(SignalStateStore) reopen) {
  group(name, () {
    late SignalStateStore store;
    setUp(() => store = open());

    Future<Set<StateRecord>> all([SignalStateStore? from]) async {
      final rows = await (from ?? store).loadAll();
      expect(rows.toSet(), hasLength(rows.length), reason: 'each once');
      return rows.toSet();
    }

    Future<void> apply(void Function(StateBatch b) fill) {
      final batch = StateBatch();
      fill(batch);
      return store.apply(batch, generation: store.generation);
    }

    const a = (kind: 'session', key: 'a:1', peer: 'a', value: 'one');
    const b = (kind: 'archive', key: 'a:1', peer: 'a', value: '{"é":"✓"}');
    const c = (kind: 'session', key: 'c:1', peer: 'c', value: '');
    const own = (kind: 'spk', key: '1', peer: null, value: 'key');

    Future<void> fill() => apply((batch) {
          for (final r in [a, b, c, own]) {
            batch.put(r.kind, r.key, r.value, peer: r.peer);
          }
        });

    test('what was written is read back, unchanged, by the next process too',
        () async {
      expect(await all(), isEmpty);
      await fill();
      expect(await all(), {a, b, c, own});
      expect(await all(reopen(store)), {a, b, c, own});
    });

    test('by account, and by key', () async {
      await fill();
      expect((await store.loadPeer('a')).toSet(), {a, b});
      expect(await store.loadPeer('nobody'), isEmpty);
      expect(await store.loadKeys('session', ['a:1', 'x']), [a]);
      expect(await store.loadKeys('session', const []), isEmpty);
    });

    test('a put takes the place of a record; the kinds go first, then deletes',
        () async {
      await fill();
      const now = (kind: 'session', key: 'a:1', peer: 'a', value: 'two');
      await apply((batch) => batch
        ..deletedKinds.add('session')
        ..delete('archive', 'a:1')
        ..delete('archive', 'not there')
        ..put(now.kind, now.key, now.value, peer: now.peer));
      expect(await all(), {now, own});
    });

    test('raised meanwhile: nothing is written, and the throw says why',
        () async {
      await fill();
      final before = store.generation;
      store.raiseGeneration();
      expect(store.generation, isNot(before));
      await expectLater(
          store.apply(StateBatch()..deletedKinds.add('session'),
              generation: before),
          throwsA(isA<SignalStoreUnavailable>()
              .having((e) => e.cause, 'cause', isA<StaleSignalGeneration>())));
      expect(await all(), {a, b, c, own});
    });
  });
}

void main() {
  stateStoreContract(
      'SignalStateStoreForTesting',
      SignalStateStoreForTesting.new,
      (s) => SignalStateStoreForTesting(
          (s as SignalStateStoreForTesting).records));
  stateStoreContract(
      'an implementation of an integrator',
      () => _TableStore(_Table()),
      (s) => _TableStore((s as _TableStore)._table));

  test('StateBatch: the last word about a record counts', () {
    final batch = StateBatch();
    expect(batch.isEmpty, isTrue);
    batch
      ..put('k', '1', 'v')
      ..delete('k', '1');
    expect((batch.puts.length, batch.deletes.length), (0, 1));
    batch.put('k', '1', 'w');
    expect((batch.puts.length, batch.deletes.length), (1, 0));
    expect((StateBatch()..deletedKinds.add('k')).isEmpty, isFalse);
  });

  test('two devices over it talk, over restarts at every message', () async {
    final parties = [
      for (final (i, n) in const [(1, '1'), (2, '2')])
        await TestParty.create(
            seedByte: i, deviceId: n * 8 + '-1111-4111-8111-111111111111'),
    ];
    final tables = [_Table(), _Table()];
    Future<SignalProtocolService> run(int i) async {
      final p = parties[i];
      final service = SignalProtocolService(
          identityStore: p.store, stateStore: _TableStore(tables[i]))
        ..setIdentityKeyPair(p.identityKey, p.identityPrivateKey)
        ..setSigningKey(p.signal.signingKeySeed!, p.ed25519)
        ..setLocalIdentityBinding(p.localBinding(epoch: 1));
      await service.bindIdentity(p.identityKey);
      return service;
    }

    final spk = await (await run(1)).generateSignedPreKey(1);
    await (await run(0)).createSession(
        recipientId: parties[1].peerId,
        deviceId: parties[1].deviceId,
        preKeyBundle: {
          ...parties[1].bundle(
              binding: parties[1].bindingFor(epoch: 1),
              accountPublicKey: parties[1].accountPub,
              opkIndex: null),
          'signedPreKey': spk,
        });
    for (var i = 0; i < 6; i++) {
      final from = parties[i % 2], to = parties[1 - i % 2];
      final sent = await (await run(i % 2)).encryptMessage(
          recipientId: to.peerId,
          deviceId: to.deviceId,
          plaintext: Uint8List.fromList(utf8.encode('m$i')));
      final opened = await (await run(1 - i % 2)).decryptMessage(
          senderId: from.peerId,
          deviceId: from.deviceId,
          ciphertext: sent['ciphertext'] as Uint8List,
          messageType: sent['messageType'] as int,
          certifiedIdentityKey: from.identityKey,
          envelopeDeviceId: from.deviceId);
      expect(utf8.decode(opened), 'm$i');
    }
  });
}
