/// @file        lanes_test.dart
/// @description The locks of lanes.dart: who waits for whom, in which order, and that taking
///              them in another order is an error at once and never a wait without an end.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - main(): the gate, the lanes, the order
library;

import 'dart:async';
import 'dart:math';

import 'package:dart_signal_protocol/src/lanes.dart';
import 'package:test/test.dart';

void main() {
  late List<String> log;
  setUp(() => log = []);

  /// Notes its begin and end, with a wait of [turns] event-loop turns between them.
  Future<String> work(String name, {int turns = 3}) async {
    log.add('$name+');
    for (var i = 0; i < turns; i++) {
      await Future<void>.delayed(Duration.zero);
    }
    log.add('$name-');
    return name;
  }

  final Matcher orderError = isA<StateError>()
      .having((e) => e.message, 'message', startsWith('lock order'));

  group('OperationGate', () {
    late OperationGate gate;
    setUp(() => gate = OperationGate());

    test(
        'shared ones run together; alone waits for them and holds back those after it',
        () async {
      final all = [
        gate.shared(() => work('a', turns: 5)),
        gate.shared(() => work('b')),
        gate.alone(() => work('X')),
        gate.shared(() => work('c')),
        gate.shared(() => work('d')),
        gate.alone(() => work('Y')),
      ];
      expect(await Future.wait(all), ['a', 'b', 'X', 'c', 'd', 'Y']);
      expect(log, [
        'a+',
        'b+',
        'b-',
        'a-',
        'X+',
        'X-',
        'c+',
        'd+',
        'c-',
        'd-',
        'Y+',
        'Y-'
      ]);
    });

    test(
        'a body that throws lets the next one in, and its error reaches the caller',
        () async {
      final failed =
          gate.alone<void>(() async => throw const FormatException('x'));
      final sync = gate.shared<void>(() => throw const FormatException('y'));
      final after = gate.alone(() => work('after'));
      await expectLater(failed, throwsFormatException);
      await expectLater(sync, throwsFormatException);
      expect(await after, 'after');
    });

    test('entering again from inside is an error, not a wait', () async {
      for (final outer in [gate.shared<void>, gate.alone<void>]) {
        for (final inner in [gate.shared<void>, gate.alone<void>]) {
          await expectLater(
              outer(() => inner(() async {})), throwsA(orderError));
        }
      }
      expect(await gate.alone(() => work('free')), 'free');
    });
  });

  group('OperationLanes', () {
    late OperationLanes lanes;
    setUp(() => lanes = OperationLanes(LockRank.peer));

    test(
        'one at a time per key, in the order of the calls; other keys do not wait',
        () async {
      await Future.wait([
        lanes.run('k', () => work('1', turns: 6)),
        lanes.run('k', () => work('2')),
        lanes.run('other', () => work('o', turns: 1)),
        lanes.run('k', () => work('3')),
      ]);
      expect([
        for (final l in log)
          if (!l.startsWith('o')) l
      ], [
        '1+',
        '1-',
        '2+',
        '2-',
        '3+',
        '3-'
      ]);
      expect(log.indexOf('o-'), lessThan(log.indexOf('1-')));
    });

    test('one that throws does not stop the lane', () async {
      final failed =
          lanes.run<void>('k', () => throw const FormatException('x'));
      final next = lanes.run('k', () => work('next'));
      await expectLater(failed, throwsFormatException);
      expect(await next, 'next');
      expect(await lanes.run('k', () => work('later')), 'later');
    });

    test('many at random: never two of one key at once, and each key in order',
        () async {
      final random = Random(5),
          running = <String>{},
          order = <String, List<int>>{};
      await Future.wait([
        for (var i = 0; i < 300; i++)
          () async {
            final key = 'k${random.nextInt(5)}',
                turns = random.nextInt(4),
                fails = random.nextInt(5) == 0;
            await _ended(lanes.run(key, () async {
              expect(running.add(key), isTrue);
              (order[key] ??= []).add(i);
              for (var t = 0; t < turns; t++) {
                await Future<void>.delayed(Duration.zero);
              }
              running.remove(key);
              if (fails) throw const FormatException('x');
            }));
          }(),
      ]);
      expect(order.values.expand((l) => l), hasLength(300));
      for (final l in order.values) {
        expect(l, [...l]..sort());
      }
    });
  });

  group('the order of the locks', () {
    Future<void> take(LockRank rank, Future<void> Function() body) =>
        rank == LockRank.gate
            ? OperationGate().shared(body)
            : OperationLanes(rank).run('k', body);

    test('only from the first to the last; everything else throws', () async {
      for (final outer in LockRank.values) {
        for (final inner in LockRank.values) {
          var ran = false;
          final both = take(outer, () => take(inner, () async => ran = true));
          inner.index > outer.index
              ? await both
              : await expectLater(both, throwsA(orderError));
          expect(ran, inner.index > outer.index,
              reason: '${outer.name} then ${inner.name}');
        }
      }
    });

    test('a lock two levels up counts too', () async {
      await expectLater(
          take(
              LockRank.gate,
              () => take(
                  LockRank.identity, () => take(LockRank.peer, () async {}))),
          throwsA(orderError));
    });

    test(
        'two peers from inside one lane is an error: two of them could wait for each other',
        () async {
      final lanes = OperationLanes(LockRank.peer);
      await expectLater(lanes.run('a', () => lanes.run('b', () async {})),
          throwsA(orderError));
    });

    test('work left running after its lock was released may take locks again',
        () async {
      final lanes = OperationLanes(LockRank.identity),
          done = Completer<String>();
      await lanes.run('k', () async {
        unawaited(Future<void>.delayed(const Duration(milliseconds: 5))
            .then((_) => lanes.run('k', () => work('later')))
            .then(done.complete, onError: done.completeError));
      });
      expect(await done.future, 'later');
    });

    test('an operation started outside is not bound by the locks of another',
        () async {
      final peers = OperationLanes(LockRank.peer),
          identities = OperationLanes(LockRank.identity);
      final inside = Completer<void>(), go = Completer<void>();
      final held = identities.run('k', () async {
        inside.complete();
        await go.future;
      });
      await inside.future;
      expect(await peers.run('k', () => work('free')), 'free');
      go.complete();
      await held;
    });
  });
}

Future<void> _ended(Future<void> body) =>
    body.then((_) {}, onError: (Object e) {
      if (e is TestFailure) throw e;
    });
