/// @file        dart_signal_protocol.dart
/// @description Pure Dart implementation of the Signal Protocol
///              (X3DH + Double Ratchet + Sender Key) with zero native
///              dependencies. Public API entry point.
/// @author      Kennt Kim
/// @company     Calida Lab
/// @created     2026-04-07
/// @lastUpdated 2026-12-22 (0.7.0: signal_state_store, trusted_time, SignalLimits and the result types of the
///              session-store file). Earlier 2026-12-10 (0.6.0: hkdf exported without the test hook hkdfDebugOnWipe, sealed_sender without
///              sealWithForTesting — both reachable from the package's own tests through src/). Earlier 2026-11-23 (ed25519_strict and sealed_plaintext exports; identity_pin_store and
///              identity_key_changed_exception removed with the legacy TOFU model;
///              message_send_log and sender_key_tracker removed with the v1 group machinery). Earlier 2026-11-10 (Identity Binding v1 exports: binding, admission, verified identity store, Safety Number)

library dart_signal_protocol;

// Exports are kept in alphabetical order (directives_ordering). Areas:
//  - primitives:      ed25519_strict, hkdf, x25519
//  - 1:1 messaging:   double_ratchet, prekey_bundle, x3dh
//  - group messaging: sender_key (wire format v4)
//  - files:           file_encryptor
//  - Sealed Sender:   sealed_plaintext, sealed_sender, sender_certificate
//  - identity:        identity_admission, identity_binding,
//                     identity_binding_exception, safety_number,
//                     verified_identity_store
//  - orchestrator:    signal_protocol_service, signal_peer_state (SignalLimits)
//  - its state:       signal_state_store, session_store_file (result types),
//                     trusted_time (TrustedTime)
//  - logging:         logger (setSignalProtocolLogger only)
export 'src/double_ratchet.dart';
export 'src/ed25519_strict.dart';
export 'src/file_encryptor.dart';
export 'src/hkdf.dart' hide hkdfDebugOnWipe;
export 'src/identity_admission.dart';
export 'src/identity_binding.dart';
export 'src/identity_binding_exception.dart';
export 'src/logger.dart' show setSignalProtocolLogger;
export 'src/prekey_bundle.dart';
export 'src/safety_number.dart';
export 'src/sealed_plaintext.dart';
export 'src/sealed_sender.dart' hide sealWithForTesting;
export 'src/sender_certificate.dart';
export 'src/sender_key.dart';
export 'src/session_store_file.dart'
    show SessionStoreIdentity, SessionStoreLoad, SessionStoreStatus;
export 'src/signal_peer_state.dart' show SignalLimits;
export 'src/signal_protocol_service.dart';
export 'src/signal_state_store.dart';
export 'src/trusted_time.dart' show TrustedTime;
export 'src/verified_identity_store.dart';
export 'src/x25519.dart';
export 'src/x3dh.dart';
