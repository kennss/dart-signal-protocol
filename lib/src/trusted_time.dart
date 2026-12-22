/// @file        trusted_time.dart
/// @description The time that secrets kept by age go by: this device's clock and the server's, so that neither alone can
///              make the device delete something early.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - TrustedTime.sawServer(ms): the server's time, from an answer of this run
///  - TrustedTime.stampMs: the later of the two clocks — what a record is dated with
///  - TrustedTime.deletionMs: the earlier of the two — what an age is measured with; null before a server time was seen
///  - Stamp.now / settled / olderThan: the date of one record (not exported)
///
/// Notes:
///  - NOTHING is deleted by age before [TrustedTime.sawServer] was called in this run.
///  - Between answers the server's time goes on with a monotonic clock. Where that clock stands still while the device
///    sleeps, ages come out shorter — later deletion, never earlier.
///  - A date written before the server's time was known is not sure: it is written again once it is.
///  - One time for the whole isolate.
library;

/// The two clocks that [SignalProtocolService] deletes by.
///
/// Call [sawServer] with the server's time whenever an answer carries one (a `Date` header, a field of your API). Until
/// the first call of a run nothing is deleted by age: no archived session, base key, skipped message key, opened
/// plaintext or superseded signed prekey. An application without a server time can pass its own clock —
/// `TrustedTime.sawServer(DateTime.now().millisecondsSinceEpoch)` — and then trusts the device's clock alone.
abstract final class TrustedTime {
  /// The device's clock. For tests: they move it.
  static DateTime Function() phone = DateTime.now;

  static int? _serverMs;
  static final Stopwatch _sinceServer = Stopwatch();

  /// The server's time now is [ms] (since the epoch).
  static void sawServer(int ms) {
    _serverMs = ms;
    _sinceServer
      ..reset()
      ..start();
  }

  /// Whether [sawServer] was called in this run.
  static bool get serverKnown => _serverMs != null;

  static int get _phoneMs => phone().millisecondsSinceEpoch;
  static int? get _serverNowMs =>
      _serverMs == null ? null : _serverMs! + _sinceServer.elapsedMilliseconds;

  /// The later of the two clocks: what a record is dated with.
  static int get stampMs {
    final server = _serverNowMs, own = _phoneMs;
    return server != null && server > own ? server : own;
  }

  /// The earlier of the two clocks: what an age is measured with. Null before a server time was seen.
  static int? get deletionMs {
    final server = _serverNowMs, own = _phoneMs;
    return server == null || server < own ? server : own;
  }

  /// Forget the server's time and take [DateTime.now] again. For tests.
  static void reset() {
    phone = DateTime.now;
    _serverMs = null;
    _sinceServer
      ..stop()
      ..reset();
  }
}

/// The date of a record that is deleted by its age.
class Stamp {
  final int ms;

  /// False: written before the server's time was known.
  final bool sure;

  const Stamp(this.ms, {this.sure = true});

  factory Stamp.now() =>
      Stamp(TrustedTime.stampMs, sure: TrustedTime.serverKnown);

  /// This date once the server's time is known: one that was not sure, or lies ahead of both clocks, becomes now.
  Stamp settled() {
    if (!TrustedTime.serverKnown) return this;
    final now = TrustedTime.stampMs;
    return !sure || ms > now ? Stamp(now) : this;
  }

  bool olderThan(Duration age) {
    final now = TrustedTime.deletionMs;
    return sure && now != null && now - ms > age.inMilliseconds;
  }
}
