/// @file        signal_device.dart
/// @description Support for tests of the Signal state of this device: a device over a state store that outlives its runs,
///              and test parties as its peers. A run ends as a killed process does.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - SignalDevice.make() / restart(): a device with an account; the next run over what the store holds
///  - SignalDevice.rows() / basesOf() / statesOf() / activeWith() / archivedWith(): what is stored
///  - SignalDevice.connect() / say() / hear() / bundle(): this device's side of a conversation
///  - PeerOfDevice.startSession() / say() / hear(): a test party's side of it
///  - testPeer(): a party whose first messages carry its identity binding
///  - setTestTime(): both clocks
///  - outcome(), envelopeKey(), settle(), skippedIn()
///
/// Notes:
///  - The identity store and the identity keys are what secure storage would hold: they stay over a restart.
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';
import 'package:dart_signal_protocol/src/signal_state_records.dart';

import 'identity_test_support.dart';
import 'memory_state_store.dart';

/// The epoch of every identity binding here.
const int testEpoch = 1000;

class SignalDevice {
  final TestParty _account;
  final VerifiedIdentityStore identities;
  MemorySignalStateStore store;
  SignalProtocolService signal;

  SignalDevice._(this._account, this.identities, this.store, this.signal);

  String get peerId => _account.peerId;
  String get deviceId => _account.deviceId;
  Uint8List get identityKey => _account.identityKey;

  /// A device with an account, a Signal identity and one signed prekey the
  /// server took.
  static Future<SignalDevice> make({VerifiedIdentityStore? identities}) async {
    final account = await TestParty.create(
        seedByte: 21,
        deviceId: 'aaaaaaaa-1111-4111-8111-111111111111',
        opkCount: 1);
    final store = MemorySignalStateStore();
    final kept = identities ?? InMemoryVerifiedIdentityStore();
    final device =
        SignalDevice._(account, kept, store, _run(account, kept, store));
    await device.signal.bindIdentity(account.identityKey);
    await device.signal.generateSignedPreKey(1);
    await device.signal.preKeysAnswered(signedPreKeyId: 1, accepted: true);
    return device;
  }

  static SignalProtocolService _run(TestParty account,
          VerifiedIdentityStore identities, SignalStateStore store) =>
      SignalProtocolService(identityStore: identities, stateStore: store)
        ..setIdentityKeyPair(account.identityKey, account.identityPrivateKey)
        ..setSigningKey(account.signal.signingKeySeed!, account.ed25519)
        ..setRegistrationId(account.signal.registrationId!)
        ..setLocalIdentityBinding(account.localBinding(epoch: testEpoch));

  /// The next run, over what the store holds.
  Future<void> restart({bool load = true}) async {
    store.die();
    store = store.copy();
    signal = _run(_account, identities, store);
    if (load) await signal.load();
  }

  /// The stored records of [kind].
  Map<String, String> rows(String kind) =>
      {for (final r in store.of(kind)) r.key: r.value};

  void insert(String kind, String key, String value, {String? peer}) =>
      store.records[(kind, key)] =
          (kind: kind, key: key, peer: peer, value: value);

  /// The base-key records of [peer], as stored.
  List<Map<String, dynamic>> basesOf(TestParty peer) => [
        for (final e in rows(StateKind.base).entries)
          if (e.key.startsWith(peer.peerId))
            jsonDecode(e.value) as Map<String, dynamic>,
      ];

  /// How many states are kept under base keys of [peer].
  int statesOf(TestParty peer) =>
      basesOf(peer).where((b) => b['sessionJson'] != null).length;

  int activeWith(TestParty peer) => _listOf(StateKind.session, peer);
  int archivedWith(TestParty peer) => _listOf(StateKind.archive, peer);
  int _listOf(String kind, TestParty peer) {
    final value = rows(kind)['${peer.peerId}:${peer.deviceId}'];
    return value == null ? 0 : (jsonDecode(value) as List).length;
  }

  /// A new session from this side.
  Future<void> connect(TestParty to, {int? opkIndex}) => signal.createSession(
        recipientId: to.peerId,
        deviceId: to.deviceId,
        preKeyBundle: to.bundle(
            binding: to.bindingFor(epoch: testEpoch),
            accountPublicKey: to.accountPub,
            opkIndex: opkIndex),
      );

  /// What this device sends [to].
  Future<Uint8List> say(TestParty to, String text) async =>
      (await signal.encryptMessage(
        recipientId: to.peerId,
        deviceId: to.deviceId,
        plaintext: Uint8List.fromList(utf8.encode(text)),
      ))['ciphertext'] as Uint8List;

  /// This device opens [ciphertext] of [from]. [as]: the envelope key its
  /// plaintext is kept under.
  Future<String> hear(TestParty from, Uint8List ciphertext,
          {Uint8List? as}) async =>
      utf8.decode(await signal.decryptMessage(
        senderId: from.peerId,
        deviceId: from.deviceId,
        ciphertext: ciphertext,
        messageType:
            signal.resolveSealedMessageType(ciphertext, from.identityKey),
        certifiedIdentityKey: from.identityKey,
        envelopeDeviceId: from.deviceId,
        keepOpenedAs: as,
      ));

  /// The plaintext kept under [key].
  Future<String?> kept(Uint8List key) async {
    final bytes = await signal.openedFor(key);
    return bytes == null ? null : utf8.decode(bytes);
  }

  /// The bundle a server hands out for this device. [oneTimePreKey]: one of an
  /// [OneTimePreKeyBatch].
  Future<Map<String, dynamic>> bundle(
          {Map<String, dynamic>? oneTimePreKey}) async =>
      {
        ...await signal.getPreKeyBundle(),
        'identityBinding': _account.bindingFor(epoch: testEpoch),
        'accountPublicKey': _account.accountPub,
        if (oneTimePreKey != null) 'oneTimePreKey': oneTimePreKey,
      };
}

extension PeerOfDevice on TestParty {
  /// A new session with [to] from this party's side, by the [bundle] of it.
  Future<void> startSession(SignalDevice to, Map<String, dynamic> bundle) =>
      signal.createSession(
          recipientId: to.peerId, deviceId: to.deviceId, preKeyBundle: bundle);

  Future<Uint8List> say(SignalDevice to, String text) async =>
      (await signal.encryptMessage(
        recipientId: to.peerId,
        deviceId: to.deviceId,
        plaintext: Uint8List.fromList(utf8.encode(text)),
      ))['ciphertext'] as Uint8List;

  /// This party opens [ciphertext] of [from].
  Future<String> hear(SignalDevice from, Uint8List ciphertext) async =>
      utf8.decode(await signal.decryptMessage(
        senderId: from.peerId,
        deviceId: from.deviceId,
        ciphertext: ciphertext,
        messageType:
            signal.resolveSealedMessageType(ciphertext, from.identityKey),
        certifiedIdentityKey: from.identityKey,
        envelopeDeviceId: from.deviceId,
      ));
}

/// Party number [i] (1 to 90).
Future<TestParty> testPeer(int i, {int opkCount = 1}) async {
  final n = i.toRadixString(16).padLeft(8, '0');
  final party = await TestParty.create(
      seedByte: 40 + i,
      deviceId: '$n-2222-4222-8222-222222222222',
      opkCount: opkCount);
  party.signal.setLocalIdentityBinding(party.localBinding(epoch: testEpoch));
  return party;
}

/// Skipped keys in all of [sessions].
int skippedIn(Iterable<Map<String, dynamic>?> sessions) =>
    sessions.fold(0, (n, s) => n + skippedKeysIn(s));

/// An envelope key.
Uint8List envelopeKey(int n) =>
    Uint8List(32)..buffer.asByteData().setUint32(0, n + 1);

/// What [body] ends with: its value, or its error.
Future<Object?> outcome(Future<Object?> body) =>
    body.then<Object?>((v) => v, onError: (Object e) => e);

/// Work started beside the caller's comes to its end.
Future<void> settle([int turns = 50]) async {
  for (var i = 0; i < turns; i++) {
    await Future<void>.delayed(Duration.zero);
  }
}

/// The phone's clock and the server's say [now].
void setTestTime(DateTime now) {
  TrustedTime.reset();
  TrustedTime.phone = () => now;
  TrustedTime.sawServer(now.millisecondsSinceEpoch);
}
