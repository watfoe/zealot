/// Errors that can occur during Signal Protocol operations.
#[derive(thiserror::Error, Debug, Clone, Eq, PartialEq)]
pub enum Error {
    /// A cryptographic operation failed.
    #[error("Cryptographic operation failed: {0}")]
    Crypto(String),

    /// A protocol rule was violated.
    #[error("Protocol Violation: {0}")]
    Protocol(String),

    /// A message header could not be decrypted with the current or next
    /// receiving header key.
    ///
    /// Usually benign: a replayed message, a message belonging to a different
    /// or already-rotated session, or random garbage. Callers should normally
    /// drop the message. Persistent mismatches can indicate the peer is using a
    /// session this side no longer holds and a new session should be negotiated.
    #[error("Message header does not match the current or next receiving header key")]
    HeaderKeyMismatch,

    /// A message whose number was already processed on its chain was received
    /// again.
    ///
    /// A duplicate or late re-delivery; callers should drop it.
    #[error("Message was already processed (duplicate or delayed)")]
    DuplicateMessage,

    /// Decrypting a message would require skipping more messages than
    /// `max_skip` permits.
    ///
    /// Callers should drop the message. A large gap may signal heavy loss or an
    /// attempt to exhaust the skipped-message-key store.
    #[error("Too many skipped messages")]
    TooManySkipped,

    /// The message header authenticated but the message body failed
    /// authenticated decryption.
    ///
    /// Indicates a corrupted or tampered ciphertext; callers should drop it.
    #[error("Message decryption failed")]
    MessageDecryptionFailed,

    /// A group message's signature did not verify against the sender key of
    /// the group session it names.
    ///
    /// Every member of a group holds the keys needed to encrypt for it, so the
    /// signature is what ties a message to one sender. A failure means the
    /// message was forged or altered, or that it was signed by someone other
    /// than the member this group session was accepted from. Callers should
    /// drop it.
    #[error("Group message signature verification failed")]
    SignatureVerificationFailed,

    /// An outbound group session has encrypted as many messages as its
    /// counter can express and must be replaced with a new one.
    #[error("Group session is exhausted and must be rotated")]
    GroupSessionExhausted,

    /// Session is in an invalid state.
    #[error("Session state error")]
    Session,

    /// Identity key operation failed.
    #[error("Identity key error")]
    Identity(String),

    /// Pre-key operation failed.
    #[error("Pre-key error")]
    PreKey(String),

    /// Random number generation failed.
    #[error("Random number generation failed")]
    Random,

    /// Serialization or deserialization failed.
    #[error("Serialization/deserialization failed: {0}")]
    Serde(String),
}

impl From<aes_gcm_siv::Error> for Error {
    fn from(value: aes_gcm_siv::Error) -> Self {
        Self::Crypto(value.to_string())
    }
}
