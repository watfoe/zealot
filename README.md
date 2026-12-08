# zealot

A Rust implementation of the Signal Protocol for secure, end-to-end encrypted messaging, including hybrid post-quantum key agreement (PQXDH: X25519 + ML-KEM-1024) and the Double Ratchet algorithm for message encryption.

## Features

- **Hybrid Post-Quantum Key Agreement (PQXDH)**: Establishes shared secrets between parties asynchronously using X25519 combined with ML-KEM-1024 (FIPS 203)
- **Double Ratchet Algorithm**: Provides forward secrecy, break-in recovery, and encrypted message headers
- **Bound Identity Keys**: Ed25519 signing keys cryptographically self-certify their paired X25519 identity keys without breaking plausible deniability
- **Hybrid Pre-Key Bundles**: Signed pre-keys (X25519 + last-resort ML-KEM-1024) and signed one-time pre-keys (X25519 + ML-KEM-1024)
- **Independent Session Management**: Sessions can be managed separately from accounts
- **Granular Serialization**: Accounts and sessions can be serialized independently
- **Concurrent Message Processing**: Multiple sessions can encrypt/decrypt concurrently

## Security Properties

This implementation provides:

- **Post-Quantum Handshake Confidentiality**: Protects initial session establishment against harvest-now-decrypt-later attacks via hybrid X25519 + ML-KEM-1024
- **Forward Secrecy**: Compromise of current keys doesn't compromise past messages
- **Break-in Recovery**: Compromise of current keys doesn't compromise future messages
- **Authentication**: Verification of message sender identity (Ed25519-to-X25519 binding + authenticated initial message)
- **Asynchronous Operation**: Secure communication even when recipients are offline
- **Plausible Deniability**: Messages cannot be cryptographically proven to come from a specific sender

## Usage Example

```rust
use zealot::{Account, AccountConfig, PreKeyBundle};
use std::time::Duration;

// Create Alice's account
let config = AccountConfig {
    spk_rotation_interval: Duration::from_secs(7 * 24 * 60 * 60), // 1 week
    min_otpks: 5,
    max_otpks: 10,
    otpk_lifetime: Duration::from_secs(14 * 24 * 60 * 60), // 2 weeks
    max_spks: 2,
    max_skipped_messages: 10,
    protocol_info: b"com.example.secureapp".to_vec(),
};
let alice = Account::new(Some(config.clone()));

// Create Bob's account
let mut bob = Account::new(Some(config));

// Bob publishes his pre-key bundle: his self-certified public identity, his
// hybrid signed pre-key (X25519 + last-resort ML-KEM-1024), and his pool of
// unpublished signed hybrid one-time pre-keys.
let bob_bundle = bob.prekey_bundle();

// A server holds that bundle and answers each fetch with a single one-time
// pre-key claimed from the pool, never handing the same one out twice. That
// allocation is what makes a one-time pre-key one-time, and it belongs to
// your transport rather than to this crate, so you assemble the result here.
let claimed_otpk = bob_bundle
    .otpks
    .values()
    .next()
    .expect("Bob published at least one one-time pre-key");

let bob_prekey_bundle = PreKeyBundle::try_from_bytes(
    (
        bob_bundle.identity.dh_public.to_bytes(),
        bob_bundle.identity.signing_public.to_bytes(),
        bob_bundle.identity.binding_signature.to_bytes(),
    ),
    (
        bob_bundle.spk.id,
        bob_bundle.spk.dh_public.to_bytes(),
        bob_bundle.spk.kem_public.as_bytes(),
        bob_bundle.spk.signature.to_bytes(),
    ),
    Some((
        claimed_otpk.id,
        claimed_otpk.dh_public.to_bytes(),
        claimed_otpk.kem_public.as_bytes(),
        claimed_otpk.signature.to_bytes(),
    )),
)
.expect("Bob's bundle should be well formed");

// Alice creates a session with Bob and encrypts her initial message.
let mut alice_session = alice
    .create_outbound_session(&bob_prekey_bundle)
    .expect("Failed to create session");
let message = "Hello Bob! This is a secure message.";
let encrypted_message = alice_session
    .encrypt(message.as_bytes())
    .expect("Encryption failed");

// Bob authenticates Alice's identity binding and decrypts the initial message
// BEFORE consuming the one-time pre-key.
let outbound_keys = alice_session.handshake_keys().unwrap().clone();
let (mut bob_session, decrypted_message) = bob
    .create_inbound_session(
        &alice.identity_public(),
        &outbound_keys,
        &encrypted_message,
    )
    .expect("Inbound session creation failed");

assert_eq!(String::from_utf8(decrypted_message).unwrap(), message);

// Subsequent messages flow over the established Double Ratchet session.
let reply = bob_session.encrypt(b"Hi Alice!").expect("Reply failed");
assert_eq!(alice_session.decrypt(&reply).unwrap(), b"Hi Alice!");
```

## Protocol Details

This implementation follows the Signal Protocol specifications:

- [PQXDH Key Agreement Protocol](https://signal.org/docs/specifications/pqxdh/)
- [Double Ratchet Algorithm](https://signal.org/docs/specifications/doubleratchet/)

## Security Considerations

While this library implements the cryptographic protocols correctly, secure messaging applications should also consider:

- **Key Verification**: Out-of-band verification of identity keys. An account's Ed25519 signing key (`signing_key_public`) cryptographically self-certifies its paired X25519 key (`ik_public`) via `IdentityKeyPublic::binding_signature`, which both sides verify during session setup. A safety number should still pin `Session::peer_signing_key_public` (and optionally `Session::peer_ik_public`) against the expected contact.
- **Last-Resort Replay Deduplication**: When a handshake falls back to the signed pre-key (`otpk_id` is `None`), no one-time key is consumed. Applications must deduplicate incoming handshakes by `Session::session_id` for at least the signed pre-key retention window.
- **One-Time Pre-Key Replenishment**: Pass the server's remaining unclaimed key count into `Account::replenish_otpks(server_remaining)` so abandoned claims never starve the pool.
- **Secure Storage**: Protection of private keys and session state.
- **Metadata Protection**: Encrypting or minimizing transport metadata.

## End-to-End Encryption Architecture

This library implements all the cryptographic components needed for a secure messaging application, but you will need to provide:

1. **Network Transport**: Sending and receiving encrypted messages
2. **Key Distribution**: Publishing and retrieving pre-key bundles
3. **Message Serialization**: Converting messages to/from wire format
4. **User Authentication**: Verifying user identities
5. **Key Storage**: Securely storing private keys and session state

## Why this library exists

Zealot is not an attempt to replace established Signal Protocol implementations such as [libsignal](https://github.com/signalapp/libsignal) or [vodozemac](https://github.com/matrix-org/vodozemac), nor is it a claim that writing one’s own crypto is generally advisable. In fact, experience with this project has reinforced how easy it is to make subtle, security-relevant mistakes.

The primary motivation behind Zealot was deep, end-to-end understanding of the protocol that sits at the absolute core of a secure messaging system. Because encryption is tightly coupled to session state, durability, failure handling, and client behavior in real applications, treating it purely as a black-box dependency was not sufficient for the goals of our project.

Zealot follows the official Signal specifications and pseudocode, relies on standard cryptographic primitives (rather than inventing new ones), and is best understood as an engineering implementation of a well-documented protocol rather than a novel cryptosystem.

## ⚠️ Security Notice

**THIS LIBRARY HAS NOT UNDERGONE A SECURITY AUDIT. USE AT YOUR OWN RISK!**
