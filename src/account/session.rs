use crate::{DoubleRatchet, Error, MlKem1024Ciphertext, RatchetMessage, X25519PublicKey};
use ed25519_dalek::VerifyingKey;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Initial handshake key material produced by Alice when establishing an
/// outbound session.
///
/// Share this with the recipient (Bob) so they can create the matching inbound
/// session. Once Bob has responded and the session is established, clear it
/// with:
///
/// ```text
/// session.mark_as_established();
/// ```
///
/// Clearing the handshake keys shrinks the serialized session by ~1.6 KB and
/// allows subsequent messages to omit the initial setup payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboundSessionKeys {
    /// ID of Bob's signed pre-key used in the handshake.
    pub spk_id: u32,
    /// ID of Bob's one-time pre-key used in the handshake, if one was available.
    pub otpk_id: Option<u32>,
    /// Initiator's ephemeral X25519 public key.
    pub ephemeral_key_public: X25519PublicKey,
    /// ML-KEM-1024 ciphertext encapsulated to Bob's one-time pre-key (when
    /// `otpk_id` is `Some`) or last-resort signed pre-key (when `otpk_id` is `None`).
    pub kem_ciphertext: MlKem1024Ciphertext,
}

/// Represents an established secure communication channel using the Signal Protocol.
///
/// Encapsulates a Double Ratchet instance along with metadata about the session.
/// Sessions are created after a successful hybrid PQXDH handshake and are used
/// to encrypt and decrypt messages between the two parties.
pub struct Session {
    /// A probabilistically globally unique identifier for this session.
    pub(crate) session_id: String,
    /// Peer's public X25519 identity key used to establish this session.
    pub(crate) peer_ik_public: X25519PublicKey,
    /// Peer's public Ed25519 identity key this session is bound to.
    pub(crate) peer_signing_key_public: VerifyingKey,
    pub(crate) ratchet: DoubleRatchet,
    /// Handshake material used to establish this outbound session by Alice.
    pub(crate) handshake_keys: Option<OutboundSessionKeys>,
}

impl Session {
    /// Creates a new session with the given parameters.
    pub(crate) fn new(
        session_id: String,
        peer_ik_public: X25519PublicKey,
        peer_signing_key_public: VerifyingKey,
        ratchet: DoubleRatchet,
        handshake_keys: Option<OutboundSessionKeys>,
    ) -> Self {
        Self {
            session_id,
            peer_ik_public,
            peer_signing_key_public,
            ratchet,
            handshake_keys,
        }
    }

    /// Encrypts a message using this session.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<RatchetMessage, Error> {
        self.ratchet.encrypt(plaintext)
    }

    /// Decrypts a message using this session.
    pub fn decrypt(&mut self, message: &RatchetMessage) -> Result<Vec<u8>, Error> {
        self.ratchet.decrypt(message)
    }

    /// Marks this session as established end-to-end, discarding the initial
    /// handshake material.
    pub fn mark_as_established(&mut self) {
        self.handshake_keys = None;
    }

    /// Returns the identifier for this session.
    pub fn session_id(&self) -> String {
        self.session_id.clone()
    }

    /// Returns the peer's public X25519 identity key used to establish this
    /// session.
    ///
    /// This is only half of the peer's identity; see
    /// [`Self::peer_signing_key_public`].
    pub fn peer_ik_public(&self) -> X25519PublicKey {
        self.peer_ik_public
    }

    /// Returns the peer's public Ed25519 identity key this session is bound
    /// to.
    ///
    /// For an outbound session this is the key that signed the pre-keys the
    /// session was built from, taken from the bundle as it was received. For
    /// an inbound session it is the key the initiator was said to hold. Either
    /// way the session only works if the peer bound the same keys, but that
    /// alone does not tell you the keys belong to the person you meant to
    /// reach: check this key and [`Self::peer_ik_public`] together against
    /// the identity you expect.
    pub fn peer_signing_key_public(&self) -> VerifyingKey {
        self.peer_signing_key_public
    }

    /// Returns the initial handshake key material produced when creating this
    /// outbound session, if it has not yet been marked as established.
    pub fn handshake_keys(&self) -> Option<&OutboundSessionKeys> {
        self.handshake_keys.as_ref()
    }
}

impl Zeroize for Session {
    fn zeroize(&mut self) {
        self.session_id.zeroize();
        self.ratchet.zeroize();
        self.handshake_keys = None;
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Session {}
