/// @file        dart_signal_protocol_example.dart
/// @description Two devices in one process: identities, a 1:1 session, messages both ways, a restart, a repeated
///              message, and a group message. Run: dart run example/dart_signal_protocol_example.dart
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-12-22
/// @lastUpdated 2026-12-22
///
/// @functions
///  - main(): the conversation, step by step
///  - Device.create() / restart(): an install with an account; its next run over what it stored
///  - Device.bundle(): what a server hands out for the device
///  - Device.send() / receive(): one message, in the order the README asks for
///
/// Notes:
///  - The stores of this example hold everything in memory and unencrypted. An application implements
///    SignalStateStore and VerifiedIdentityStore over its encrypted database, and keeps the keys in the secure storage
///    of the platform.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:dart_signal_protocol/dart_signal_protocol.dart';

/// What travels between two devices. A real transport also authenticates the
/// sender, or hides it (Sealed Sender).
typedef Envelope = ({
  String from,
  String device,
  int messageType,
  Uint8List ciphertext,
});

class Device {
  final String deviceId;

  // What the secure storage of the platform holds.
  final Uint8List _identityPublic;
  final Uint8List _identityPrivate;
  final Uint8List _signingSeed;
  final Uint8List _signingPublic;
  final LocalIdentityBinding binding;

  // What the encrypted database of the application holds.
  final SignalStateStore _state;
  final VerifiedIdentityStore _identities;
  final Map<String, String> inbox = {};

  SignalProtocolService signal;

  Device._(
    this.deviceId,
    this._identityPublic,
    this._identityPrivate,
    this._signingSeed,
    this._signingPublic,
    this.binding,
    this._state,
    this._identities,
    this.signal,
  );

  String get peerId => binding.peerId;

  static Future<Device> create(String deviceId) async {
    final random = Random.secure();
    final accountSeed =
        Uint8List.fromList(List.generate(32, (_) => random.nextInt(256)));
    final state = SignalStateStoreForTesting();
    final identities = InMemoryVerifiedIdentityStore();
    final signal =
        SignalProtocolService(identityStore: identities, stateStore: state);

    final identity = await signal.generateIdentityKeyPair();
    final identityPublic = identity['publicKey'] as Uint8List;
    await signal.bindIdentity(identityPublic);
    await signal.generateSignedPreKey(1);

    // The account key signs the keys of this device. The peer id is derived
    // from the account key.
    final binding = IdentityBindingV1.sign(
      accountSeed: accountSeed,
      deviceId: deviceId,
      epoch: IdentityBindingV1.nextEpoch(
          nowMs: DateTime.now().millisecondsSinceEpoch),
      identityKey: identityPublic,
      ed25519: signal.verifyKey!,
    );
    signal.setLocalIdentityBinding(binding);

    return Device._(
      deviceId,
      identityPublic,
      identity['privateKey'] as Uint8List,
      signal.signingKeySeed!,
      signal.verifyKey!,
      binding,
      state,
      identities,
      signal,
    );
  }

  /// The next run of the application: a new service over the same stores.
  Future<void> restart() async {
    signal =
        SignalProtocolService(identityStore: _identities, stateStore: _state)
          ..setIdentityKeyPair(_identityPublic, _identityPrivate)
          ..setSigningKey(_signingSeed, _signingPublic)
          ..setLocalIdentityBinding(binding);
    await signal.bindIdentity(_identityPublic);
    await signal.load();
  }

  /// The prekeys go to the server, and its answer is recorded. Returns what
  /// the server hands to somebody who wants to write to this device.
  Future<Map<String, dynamic>> bundle() async {
    final batch = await signal.generateOneTimePreKeys(1, 10);
    final bundle = await signal.getPreKeyBundle();
    await signal.preKeysAnswered(
        signedPreKeyId: 1, batch: batch.id, accepted: true);
    return {
      ...bundle,
      'oneTimePreKey': batch.keys.first,
      'identityBinding':
          IdentityBinding.tryParseWire(binding.wire.toWireJson()),
      'accountPublicKey': binding.accountPublicKey,
    };
  }

  /// The step of the ratchet is stored when encryptMessage returns: the
  /// message may go out.
  Future<Envelope> send(Device to, String text) async {
    final encrypted = await signal.encryptMessage(
      recipientId: to.peerId,
      deviceId: to.deviceId,
      plaintext: utf8.encode(text),
    );
    return (
      from: peerId,
      device: deviceId,
      messageType: encrypted['messageType'] as int,
      ciphertext: encrypted['ciphertext'] as Uint8List,
    );
  }

  /// Opens [envelope], stores its text and only then lets go of the copy the
  /// service kept. Returns what happened. An error it throws (a store that
  /// cannot be read or written now) means: keep the envelope and try later.
  Future<String> receive(Envelope envelope) async {
    final key = sha256(envelope.ciphertext);
    final id = base64.encode(key);
    if (inbox.containsKey(id)) return 'a copy, already stored';

    // Opened in an earlier run that ended before the text was stored?
    var plaintext = await signal.openedFor(key);
    try {
      plaintext ??= await signal.decryptMessage(
        senderId: envelope.from,
        deviceId: envelope.device,
        ciphertext: envelope.ciphertext,
        messageType: envelope.messageType,
        // This transport authenticates no identity key. With Sealed Sender,
        // pass the one of the certificate.
        certifiedIdentityKey: null,
        envelopeDeviceId: envelope.device,
        keepOpenedAs: key,
      );
    } on MessageGapException {
      return 'lost: too many messages before it are missing';
    } on SignalProtocolException catch (e) {
      if (e.code == identityStoreTransientCode) rethrow;
      // The README (§2) says what each code asks for.
      return 'refused (${e.code ?? 'no code'})';
    }
    final text = utf8.decode(plaintext);
    inbox[id] = text;
    signal.forgetOpened(key);
    return '"$text"';
  }
}

Future<void> main() async {
  // The time of your server, whenever an answer of it carries one. Nothing is
  // deleted by age before the first call.
  TrustedTime.sawServer(DateTime.now().millisecondsSinceEpoch);

  final alice = await Device.create('aaaaaaaa-1111-4111-8111-111111111111');
  final bob = await Device.create('bbbbbbbb-2222-4222-8222-222222222222');

  // 1. Alice starts a session with the bundle of Bob. The binding in it is
  // verified against Bob's peer id before any key agreement.
  await alice.signal.createSession(
    recipientId: bob.peerId,
    deviceId: bob.deviceId,
    preKeyBundle: await bob.bundle(),
  );
  final first = await alice.send(bob, 'Hello, Bob!');
  stdout.writeln('Bob reads ${await bob.receive(first)}');
  stdout.writeln(
      'Alice reads ${await alice.receive(await bob.send(alice, 'Hi, Alice!'))}');

  // 2. Messages may arrive in another order, and more than once.
  final second = await alice.send(bob, 'second');
  final third = await alice.send(bob, 'third');
  stdout.writeln('Bob reads ${await bob.receive(third)}');
  stdout.writeln('Bob reads ${await bob.receive(second)}');
  stdout.writeln('The third again: ${await bob.receive(third)}');

  // 3. The session goes on after a restart.
  await bob.restart();
  final later = await alice.send(bob, 'still there?');
  stdout.writeln('Bob, restarted, reads ${await bob.receive(later)}');

  // 4. Both see the same Safety Number.
  final numbers = [
    SafetyNumber.forAccountKeys(
      myId: alice.peerId,
      myAccountKey: alice.binding.accountPublicKey,
      theirId: bob.peerId,
      theirAccountKey: bob.binding.accountPublicKey,
    ),
    SafetyNumber.forAccountKeys(
      myId: bob.peerId,
      myAccountKey: bob.binding.accountPublicKey,
      theirId: alice.peerId,
      theirAccountKey: alice.binding.accountPublicKey,
    ),
  ];
  stdout.writeln('Same Safety Number: ${numbers[0] == numbers[1]}');

  // 5. A group: every member gets the Sender Key of Alice as the plaintext of a
  // 1:1 message (left out here); then one ciphertext is for all of them.
  const group = 'friends';
  final aliceGroups = SenderKeyManager();
  final bobGroups = SenderKeyManager();
  final handed = aliceGroups.createSenderKey(group, alice.peerId).serialize();
  final skdm = SenderKeyDistributionMessage.deserialize(handed,
      groupId: group, senderId: alice.peerId);
  bobGroups.processSenderKey(skdm!);

  // Both sides compute the binding of a message from what they know of it.
  final about = sha256(utf8.encode('$group|message-1'));
  final toGroup = aliceGroups.encryptBoundGroupMessage(
      group, alice.peerId, utf8.encode('Hello, all!'), about);
  final read =
      bobGroups.decryptBoundGroupMessage(group, alice.peerId, toGroup, about);
  stdout.writeln('Bob reads in the group "${utf8.decode(read)}"');
}
