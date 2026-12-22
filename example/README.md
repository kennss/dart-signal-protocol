# Example

`dart_signal_protocol_example.dart` runs two devices in one process:

```bash
dart run example/dart_signal_protocol_example.dart
```

It shows, in this order:

1. identities: an account key that signs the keys of a device, and the peer id
   derived from it
2. a 1:1 session from a prekey bundle, and messages both ways
3. messages in another order, and one that comes twice
4. a restart in the middle of the conversation
5. the Safety Number both sides compute
6. a group message with a Sender Key

Each message is received in the order the main README asks for: look for a kept
plaintext first, open, store the text, then let go of the kept copy.

The stores in it are for tests and examples: they hold everything in memory and
unencrypted. How to write your own is in the main
[README](../README.md#where-the-11-state-lives); the rules an implementation has
to follow are written as tests in
[`test/state_store_contract_test.dart`](../test/state_store_contract_test.dart).
Sealed Sender is not part of the example; see "Sealed Sender" in the README.
