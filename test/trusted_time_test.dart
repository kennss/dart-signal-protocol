/// @file        trusted_time_test.dart
/// @description The time secrets are deleted by: the later clock dates, the earlier one
///              deletes, and nothing goes before the server's time was seen.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - main(): TrustedTime and Stamp
library;

import 'package:dart_signal_protocol/src/trusted_time.dart';
import 'package:test/test.dart';

void main() {
  final noon = DateTime.utc(2026, 12, 22, 12),
      noonMs = noon.millisecondsSinceEpoch;
  const hour = Duration.millisecondsPerHour, day = Duration.millisecondsPerDay;

  void phoneAt(int offsetMs) =>
      TrustedTime.phone = () => noon.add(Duration(milliseconds: offsetMs));

  /// The server's clock goes on while a test runs.
  Matcher about(int ms) => inInclusiveRange(ms, ms + 2000);

  setUp(TrustedTime.reset);
  tearDown(TrustedTime.reset);

  test('before the server\'s time is seen: dated by the phone, nothing deleted',
      () {
    phoneAt(0);
    expect(TrustedTime.serverKnown, isFalse);
    expect(TrustedTime.stampMs, noonMs);
    expect(TrustedTime.deletionMs, isNull);
  });

  test('the later clock dates, the earlier one deletes, whichever is ahead',
      () {
    for (final (phone, server) in [
      (0, -day),
      (0, day),
      (400 * day, 0),
      (-400 * day, 0)
    ]) {
      phoneAt(phone);
      TrustedTime.sawServer(noonMs + server);
      final (early, late) = phone < server ? (phone, server) : (server, phone);
      expect(TrustedTime.stampMs, about(noonMs + late));
      expect(TrustedTime.deletionMs, about(noonMs + early));
    }
  });

  test('the server\'s clock goes on by itself, whatever the phone\'s does',
      () async {
    phoneAt(day);
    TrustedTime.sawServer(noonMs);
    await Future<void>.delayed(const Duration(milliseconds: 40));
    expect(
        TrustedTime.deletionMs, inInclusiveRange(noonMs + 35, noonMs + 5000));
    phoneAt(2 * day);
    expect(
        TrustedTime.deletionMs, inInclusiveRange(noonMs + 35, noonMs + 5000));
  });

  test(
      'a later answer replaces the time of the one before, also when it is earlier',
      () {
    phoneAt(day);
    TrustedTime.sawServer(noonMs + hour);
    TrustedTime.sawServer(noonMs);
    expect(TrustedTime.deletionMs, about(noonMs));
  });

  group('Stamp', () {
    test('now: sure only when the server\'s time is known', () {
      phoneAt(0);
      final before = Stamp.now();
      expect((before.ms, before.sure), (noonMs, false));
      TrustedTime.sawServer(noonMs + day);
      final after = Stamp.now();
      expect(after.ms, about(noonMs + day));
      expect(after.sure, isTrue);
    });

    test('settled: stays while the server\'s time is not known', () {
      phoneAt(0);
      for (final stamp in [
        Stamp(noonMs - day, sure: false),
        Stamp(noonMs + day)
      ]) {
        expect(stamp.settled(), same(stamp));
      }
    });

    test('settled: one that is not sure, or ahead of both clocks, becomes now',
        () {
      phoneAt(0);
      TrustedTime.sawServer(noonMs - hour);
      for (final stamp in [
        Stamp(noonMs - 300 * day, sure: false),
        Stamp(noonMs + day, sure: false),
        Stamp(noonMs + 1),
      ]) {
        final settled = stamp.settled();
        expect((settled.ms, settled.sure), (noonMs, true));
      }
    });

    test('settled: a sure one up to the later clock stays', () {
      phoneAt(0);
      TrustedTime.sawServer(noonMs - hour);
      for (final ms in [noonMs - 300 * day, noonMs - hour, noonMs]) {
        final stamp = Stamp(ms);
        expect(stamp.settled(), same(stamp));
      }
    });

    test('olderThan: by the earlier clock, and only past the age', () {
      const age = Duration(days: 8);
      final stamp = Stamp(noonMs);
      bool at(int phone, int server) {
        phoneAt(phone);
        TrustedTime.sawServer(noonMs + server);
        return stamp.olderThan(age);
      }

      expect(at(8 * day - 5000, 8 * day - 5000), isFalse);
      expect(at(8 * day, 9 * day), isFalse,
          reason: 'the age itself is not past it');
      expect(at(8 * day + 1, 9 * day), isTrue);
      expect(at(400 * day, 0), isFalse);
      expect(at(0, 400 * day), isFalse);
      expect(at(-day, -day), isFalse);
    });

    test(
        'olderThan: never before the server\'s time is known, nor for a date that is not sure',
        () {
      phoneAt(400 * day);
      expect(Stamp(noonMs).olderThan(Duration.zero), isFalse);
      TrustedTime.sawServer(noonMs + 400 * day);
      expect(Stamp(noonMs, sure: false).olderThan(Duration.zero), isFalse);
      expect(Stamp(noonMs).olderThan(Duration.zero), isTrue);
    });
  });
}
