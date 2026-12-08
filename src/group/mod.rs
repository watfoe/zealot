//! Group messaging with sender keys.
//!
//! Encrypting a group message once per member costs a pairwise encryption for
//! every recipient on every message. With sender keys, each member instead
//! hands every other member a key of their own, once, over the pairwise
//! sessions they already have. After that a message to the group is a single
//! encryption that every member can decrypt.
//!
//! - [`OutboundGroupSession`] is a member's own sender key for one group.
//! - [`InboundGroupSession`] is another member's sender key, as received.
//! - [`GroupMessage`] is a message encrypted with a sender key.
//!
//! # Security properties
//!
//! - **Sender authentication.** Every member can encrypt under a sender key
//!   they were given, so each message is also signed with a key only its
//!   sender holds. A member cannot pass their messages off as another's.
//! - **Forward secrecy.** The key advances with every message and earlier keys
//!   cannot be recovered from later ones.
//! - **No post-compromise security.** Someone who obtains a sender key reads
//!   everything encrypted with it from that point on. Recovery only comes from
//!   replacing the key: see [`OutboundGroupSession::should_rotate`].
//! - **Removing a member is the application's job.** A removed member still
//!   holds every sender key they were given. Each remaining member must create
//!   a new [`OutboundGroupSession`] and share it with the members that remain.
//! - **New members get no history.** A member is given the key as it stands
//!   when it is shared with them, and cannot decrypt anything sent before.

mod message;

use crate::ratchet::{Chain, MessageKey};
use crate::{
    Account, DoubleRatchet, Error, RatchetMessage, Session, X25519PublicKey,
    try_generate_random_seed,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use message::Distribution;
pub use message::GroupMessage;
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, SystemTime};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// HKDF label for the keys that encrypt a group message body. Distinct from
/// the pairwise label, so a message key is never usable in both protocols.
const GROUP_KEYS_INFO: &[u8] = b"Zealot-Group-Keys";

/// How far ahead of the last message seen an incoming message may be.
///
/// The signature is checked before the chain is advanced, so only the genuine
/// sender can make a recipient do this work.
pub(crate) const MAX_FORWARD_JUMP: u32 = 25_000;

/// Maximum number of skipped message keys an inbound session retains.
pub(crate) const MAX_SKIPPED_GROUP_KEYS: usize = 2000;

/// Messages after which [`OutboundGroupSession::should_rotate`] reports true.
const ROTATION_MESSAGE_LIMIT: u32 = 1000;

/// Age after which [`OutboundGroupSession::should_rotate`] reports true.
const ROTATION_AGE_LIMIT: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// The associated data of a group session.
///
/// It commits to the group and to both identity keys of the sender. The
/// sender computes it from their own account; a recipient computes it from the
/// pairwise session the key arrived on. A sender key that one member passes on
/// as their own therefore yields a session under which the real sender's
/// messages do not verify.
fn derive_group_ad(
    group_id: &[u8],
    sender_ik_public: &X25519PublicKey,
    sender_signing_key_public: &VerifyingKey,
) -> [u8; 32] {
    let mut hasher = Sha256::new();

    hasher.update(b"Zealot-Group-AD");
    // Length-prefixed, as it is the only variable-length input.
    hasher.update((group_id.len() as u64).to_be_bytes());
    hasher.update(group_id);
    hasher.update(sender_ik_public.as_bytes());
    hasher.update(sender_signing_key_public.as_bytes());

    hasher.finalize().into()
}

/// What a group message's signature covers: the associated data, which holds
/// everything sent in the clear, and the ciphertext.
fn signed_digest(associated_data: &[u8], ciphertext: &[u8]) -> [u8; 64] {
    let mut hasher = Sha512::new();

    hasher.update(b"Zealot-Group-Msg");
    hasher.update(associated_data);
    hasher.update(ciphertext);

    hasher.finalize().into()
}

/// The identity a pairwise session is bound to, as one comparable value.
fn peer_identity(session: &Session) -> [u8; 64] {
    let mut identity = [0u8; 64];
    identity[..32].copy_from_slice(session.peer_ik_public().as_bytes());
    identity[32..].copy_from_slice(session.peer_signing_key_public().as_bytes());

    identity
}

/// This account's sender key for one group.
///
/// Create it with [`Account::create_outbound_group_session`], hand it to each
/// member with [`Self::share_with`], then encrypt with [`Self::encrypt`]:
///
/// ```text
/// let mut group = account.create_outbound_group_session(b"group id")?;
///
/// for session in member_sessions.iter_mut() {
///     if !group.is_shared_with(session) {
///         send(group.share_with(session)?);     // once per member
///     }
/// }
/// broadcast(group.encrypt(b"hello everyone")?); // once per message
/// ```
///
/// A message is not decryptable by the session that produced it. To keep a
/// copy of what was sent, store the plaintext.
///
/// # Persistence
///
/// Persist the session after every [`Self::encrypt`] and
/// [`Self::share_with`]. Encrypting again from a stale copy reuses a message
/// key. The cipher is nonce-misuse resistant, so that reveals only whether the
/// two plaintexts were equal, but recipients will accept only one of the two
/// messages. [`Self::share_with`] also advances the pairwise session it is
/// given, which must be persisted with it.
pub struct OutboundGroupSession {
    pub(crate) group_id: Vec<u8>,
    /// Signs every message. Generated for this session alone, never the
    /// account's identity key.
    pub(crate) signing_key: Box<SigningKey>,
    pub(crate) chain: Chain,
    pub(crate) ad: [u8; 32],
    pub(crate) created_at: SystemTime,
    /// Identities of the members this key has been shared with.
    pub(crate) shared_with: BTreeSet<[u8; 64]>,
}

impl Account {
    /// Creates this account's sender key for a group.
    ///
    /// `group_id` is whatever identifies the group in your application. It is
    /// bound into every message, and each recipient learns it from
    /// [`InboundGroupSession::group_id`].
    ///
    /// The account is not modified. Create a new session to rotate the key:
    /// when a member leaves the group, or when
    /// [`OutboundGroupSession::should_rotate`] says so.
    pub fn create_outbound_group_session(
        &self,
        group_id: &[u8],
    ) -> Result<OutboundGroupSession, Error> {
        let mut signing_seed = try_generate_random_seed()?;
        let signing_key = Box::new(SigningKey::from_bytes(&signing_seed));
        signing_seed.zeroize();

        let chain = Chain::new(try_generate_random_seed()?);

        Ok(OutboundGroupSession {
            group_id: group_id.to_vec(),
            signing_key,
            chain,
            ad: derive_group_ad(group_id, &self.ik_public(), &self.signing_key_public()),
            created_at: SystemTime::now(),
            shared_with: BTreeSet::new(),
        })
    }
}

impl OutboundGroupSession {
    /// Identifies this sender key. Every message encrypted with it carries
    /// the same value in [`GroupMessage::session_id`].
    pub fn session_id(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// The group this session encrypts for.
    pub fn group_id(&self) -> &[u8] {
        &self.group_id
    }

    /// Number of messages encrypted so far.
    pub fn message_count(&self) -> u32 {
        self.chain.index
    }

    /// When this session was created.
    pub fn created_at(&self) -> SystemTime {
        self.created_at
    }

    /// Encrypts the sender key for one member, as a message on the pairwise
    /// session with them, and records that they now have it.
    ///
    /// Send the returned message like any other on that session, marked in
    /// your transport as a group key so the recipient passes it to
    /// [`Session::accept_group_session`] rather than [`Session::decrypt`].
    ///
    /// The member is given the key as it stands now. They can decrypt every
    /// message encrypted after this call and none encrypted before it.
    ///
    /// If this fails, neither session is changed.
    pub fn share_with(&mut self, session: &mut Session) -> Result<RatchetMessage, Error> {
        let distribution = Distribution {
            session_id: self.session_id(),
            iteration: self.chain.index,
            chain_key: self.chain.chain_key.clone(),
            group_id: self.group_id.clone(),
        };

        let mut payload = distribution.to_bytes();
        let message = session.encrypt(&payload);
        payload.zeroize();
        let message = message?;

        self.shared_with.insert(peer_identity(session));

        Ok(message)
    }

    /// Whether this sender key has already been shared with the peer of
    /// `session`.
    ///
    /// The peer is recognised by their identity keys, so this still holds
    /// after the pairwise session with them has been replaced by a new one.
    pub fn is_shared_with(&self, session: &Session) -> bool {
        self.shared_with.contains(&peer_identity(session))
    }

    /// Encrypts a message for every member this key has been shared with.
    ///
    /// The session is left untouched if this fails.
    ///
    /// # Errors
    ///
    /// Returns [`Error::GroupSessionExhausted`] once the message counter is
    /// spent. [`Self::should_rotate`] reports true long before that.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<GroupMessage, Error> {
        let iteration = self.chain.index;
        if iteration == u32::MAX {
            return Err(Error::GroupSessionExhausted);
        }

        let session_id = self.session_id();
        let associated_data = GroupMessage::associated_data(&session_id, iteration, &self.ad);

        // Advance a copy and keep it only once the message exists.
        let mut chain = self.chain.clone();
        let message_key = chain.next();
        let ciphertext = DoubleRatchet::encrypt_message(
            message_key.as_bytes(),
            GROUP_KEYS_INFO,
            plaintext,
            &associated_data,
        )?;
        let signature = self
            .signing_key
            .sign(&signed_digest(&associated_data, &ciphertext));

        self.chain = chain;

        Ok(GroupMessage {
            session_id,
            iteration,
            signature: signature.to_bytes(),
            ciphertext,
        })
    }

    /// Whether this session has been in use long enough that it should be
    /// replaced: after 1000 messages or one week, whichever comes first.
    ///
    /// A sender key gives no protection against someone who has obtained it
    /// until it is replaced, so replacing it periodically bounds how long a
    /// compromise lasts. To rotate, create a new session with
    /// [`Account::create_outbound_group_session`] and share it again.
    ///
    /// This is advice, not enforcement: [`Self::encrypt`] keeps working. It
    /// also knows nothing about membership. Rotate whenever a member leaves,
    /// whatever this returns. For a different schedule, decide from
    /// [`Self::message_count`] and [`Self::created_at`].
    pub fn should_rotate(&self) -> bool {
        if self.chain.index >= ROTATION_MESSAGE_LIMIT {
            return true;
        }

        match SystemTime::now().duration_since(self.created_at) {
            Ok(age) => age >= ROTATION_AGE_LIMIT,
            // Created in the future: the clock has moved backwards, so the
            // age is unknown. Err on the side of a fresh key.
            Err(_) => true,
        }
    }
}

impl Zeroize for OutboundGroupSession {
    fn zeroize(&mut self) {
        *self.signing_key = SigningKey::from_bytes(&[0u8; 32]);
        self.chain.zeroize();
        self.ad.zeroize();
        self.shared_with.clear();
    }
}

impl Drop for OutboundGroupSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for OutboundGroupSession {}

/// Another member's sender key for a group, used to decrypt their messages.
///
/// Obtain it from [`Session::accept_group_session`]. Keep one per
/// [`Self::session_id`] and route each [`GroupMessage`] by
/// [`GroupMessage::session_id`]:
///
/// ```text
/// let inbound = session.accept_group_session(&key_message)?;
/// sessions.insert(inbound.session_id(), inbound);
///
/// let inbound = sessions.get_mut(message.session_id()).ok_or(UnknownSender)?;
/// let plaintext = inbound.decrypt(&message)?;
/// ```
///
/// A sender who rotates their key produces a new session id. Keep the old
/// inbound session for a while so messages still in flight can be decrypted.
pub struct InboundGroupSession {
    /// The sender's per-session verification key. Its bytes are the session id.
    pub(crate) verifying_key: VerifyingKey,
    pub(crate) group_id: Vec<u8>,
    pub(crate) sender_ik_public: X25519PublicKey,
    pub(crate) sender_signing_key_public: VerifyingKey,
    /// Positioned at the next message expected.
    pub(crate) chain: Chain,
    /// Keys for messages that were skipped over and may still arrive.
    pub(crate) skipped: BTreeMap<u32, MessageKey>,
    pub(crate) ad: [u8; 32],
}

impl Session {
    /// Accepts a group sender key that the peer shared over this session with
    /// [`OutboundGroupSession::share_with`].
    ///
    /// Use this instead of [`Self::decrypt`] for a message your transport
    /// marked as a group key. The key is decrypted and turned into an
    /// [`InboundGroupSession`] without ever being handed to the caller.
    ///
    /// The returned session is bound to this session's peer: it only
    /// decrypts group messages that the peer themselves sent.
    ///
    /// # What this does not check
    ///
    /// Anyone you have a session with can send you a key for any group id.
    /// Check that [`InboundGroupSession::group_id`] names a group the peer
    /// actually belongs to before showing their messages in it.
    ///
    /// # Errors
    ///
    /// Fails as [`Self::decrypt`] does, and with [`Error::Protocol`] if the
    /// message decrypts to something other than a group key. In that case the
    /// message has been consumed and its content is discarded.
    pub fn accept_group_session(
        &mut self,
        message: &RatchetMessage,
    ) -> Result<InboundGroupSession, Error> {
        let mut payload = self.decrypt(message)?;
        let distribution = Distribution::from_bytes(&payload);
        payload.zeroize();
        let distribution = distribution?;

        let verifying_key = VerifyingKey::from_bytes(&distribution.session_id)
            .map_err(|_| Error::Protocol("Invalid group session key".to_string()))?;

        let mut chain = Chain::new(distribution.chain_key.clone());
        chain.set_index(distribution.iteration);

        Ok(InboundGroupSession {
            verifying_key,
            ad: derive_group_ad(
                &distribution.group_id,
                &self.peer_ik_public(),
                &self.peer_signing_key_public(),
            ),
            group_id: distribution.group_id.clone(),
            sender_ik_public: self.peer_ik_public(),
            sender_signing_key_public: self.peer_signing_key_public(),
            chain,
            skipped: BTreeMap::new(),
        })
    }
}

impl InboundGroupSession {
    /// Identifies the sender key. Matches [`GroupMessage::session_id`] on
    /// every message this session can decrypt.
    pub fn session_id(&self) -> [u8; 32] {
        self.verifying_key.to_bytes()
    }

    /// The group the sender said this key is for.
    pub fn group_id(&self) -> &[u8] {
        &self.group_id
    }

    /// The X25519 identity key of the member this key came from.
    pub fn sender_ik_public(&self) -> X25519PublicKey {
        self.sender_ik_public
    }

    /// The Ed25519 identity key of the member this key came from.
    pub fn sender_signing_key_public(&self) -> VerifyingKey {
        self.sender_signing_key_public
    }

    /// Decrypts a message from the sender this session belongs to.
    ///
    /// Messages may arrive in any order. The session is only updated once a
    /// message has verified and decrypted, so one that fails for any reason
    /// leaves it exactly as it was.
    ///
    /// # Errors
    ///
    /// - [`Error::Protocol`] if the message names a different session.
    /// - [`Error::SignatureVerificationFailed`] if it was not signed by this
    ///   session's sender.
    /// - [`Error::DuplicateMessage`] if it was already decrypted, was sent
    ///   before this key was shared with us, or is older than the skipped
    ///   keys still retained.
    /// - [`Error::TooManySkipped`] if it is implausibly far ahead.
    /// - [`Error::MessageDecryptionFailed`] if the body does not authenticate.
    pub fn decrypt(&mut self, message: &GroupMessage) -> Result<Vec<u8>, Error> {
        let session_id = self.session_id();
        if message.session_id != session_id {
            return Err(Error::Protocol(
                "Message belongs to a different group session".to_string(),
            ));
        }

        let associated_data =
            GroupMessage::associated_data(&session_id, message.iteration, &self.ad);

        // Before anything else: every member could have produced the
        // ciphertext, and only the sender this signature.
        self.verifying_key
            .verify_strict(
                &signed_digest(&associated_data, &message.ciphertext),
                &Signature::from_bytes(&message.signature),
            )
            .map_err(|_| Error::SignatureVerificationFailed)?;

        let expected = self.chain.index;
        let iteration = message.iteration;

        if iteration < expected {
            let message_key = self
                .skipped
                .get(&iteration)
                .ok_or(Error::DuplicateMessage)?;
            let plaintext = DoubleRatchet::decrypt_message(
                message_key.as_bytes(),
                GROUP_KEYS_INFO,
                &message.ciphertext,
                &associated_data,
            )?;
            self.skipped.remove(&iteration);

            return Ok(plaintext);
        }

        // An honest sender stops one short of the counter's limit.
        if iteration == u32::MAX {
            return Err(Error::Protocol("Invalid group message number".to_string()));
        }
        if iteration - expected > MAX_FORWARD_JUMP {
            return Err(Error::TooManySkipped);
        }

        let mut chain = self.chain.clone();
        // Only the most recent keys would survive in the store anyway.
        let mut stepped_over = VecDeque::new();
        for number in expected..iteration {
            if stepped_over.len() == MAX_SKIPPED_GROUP_KEYS {
                stepped_over.pop_front();
            }
            stepped_over.push_back((number, chain.next()));
        }
        let message_key = chain.next();

        let plaintext = DoubleRatchet::decrypt_message(
            message_key.as_bytes(),
            GROUP_KEYS_INFO,
            &message.ciphertext,
            &associated_data,
        )?;

        self.chain = chain;
        for (number, key) in stepped_over {
            self.insert_skipped(number, key);
        }

        Ok(plaintext)
    }

    /// Stores a skipped message key, evicting the oldest once the store holds
    /// [`MAX_SKIPPED_GROUP_KEYS`].
    pub(crate) fn insert_skipped(&mut self, iteration: u32, key: MessageKey) {
        while self.skipped.len() >= MAX_SKIPPED_GROUP_KEYS {
            if self.skipped.pop_first().is_none() {
                break;
            }
        }
        self.skipped.insert(iteration, key);
    }
}

impl Zeroize for InboundGroupSession {
    fn zeroize(&mut self) {
        self.chain.zeroize();
        // Message keys wipe themselves when dropped.
        self.skipped.clear();
        self.ad.zeroize();
    }
}

impl Drop for InboundGroupSession {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for InboundGroupSession {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PreKeyBundle;

    /// A pairwise session from `initiator` to `responder`, both ends.
    fn pair(initiator: &Account, responder: &mut Account) -> (Session, Session) {
        let bundle = responder.prekey_bundle();
        let keys = PreKeyBundle::new(bundle.identity, bundle.spk, None);

        let mut outbound = initiator.create_outbound_session(&keys).unwrap();
        let init_msg = outbound.encrypt(b"init").unwrap();
        let outbound_keys = outbound.handshake_keys().unwrap().clone();
        let (inbound, plaintext) = responder
            .create_inbound_session(&initiator.identity_public(), &outbound_keys, &init_msg)
            .unwrap();
        assert_eq!(plaintext, b"init");

        (outbound, inbound)
    }

    /// Alice's sender key for a group, and Bob's copy of it.
    fn alice_and_bob() -> (OutboundGroupSession, InboundGroupSession) {
        let alice = Account::new(None);
        let mut bob = Account::new(None);
        let (mut a_to_b, mut b_from_a) = pair(&alice, &mut bob);

        let mut group = alice.create_outbound_group_session(b"group").unwrap();
        let key_message = group.share_with(&mut a_to_b).unwrap();
        let inbound = b_from_a.accept_group_session(&key_message).unwrap();

        (group, inbound)
    }

    #[test]
    fn test_one_message_reaches_every_member() {
        let alice = Account::new(None);
        let mut bob = Account::new(None);
        let mut carol = Account::new(None);
        let (mut a_to_b, mut b_from_a) = pair(&alice, &mut bob);
        let (mut a_to_c, mut c_from_a) = pair(&alice, &mut carol);

        let mut group = alice.create_outbound_group_session(b"book club").unwrap();
        let mut bob_inbound = b_from_a
            .accept_group_session(&group.share_with(&mut a_to_b).unwrap())
            .unwrap();
        let mut carol_inbound = c_from_a
            .accept_group_session(&group.share_with(&mut a_to_c).unwrap())
            .unwrap();

        for inbound in [&bob_inbound, &carol_inbound] {
            assert_eq!(inbound.session_id(), group.session_id());
            assert_eq!(inbound.group_id(), b"book club");
            assert_eq!(inbound.sender_ik_public(), alice.ik_public());
            assert_eq!(
                inbound.sender_signing_key_public(),
                alice.signing_key_public()
            );
        }

        for text in ["first", "second", "third"] {
            let message = group.encrypt(text.as_bytes()).unwrap();
            assert_eq!(message.session_id(), &group.session_id());

            // The same bytes go to everyone.
            let wire = message.to_bytes();
            let received = GroupMessage::from_bytes(&wire).unwrap();
            assert_eq!(bob_inbound.decrypt(&received).unwrap(), text.as_bytes());
            assert_eq!(carol_inbound.decrypt(&received).unwrap(), text.as_bytes());
        }
        assert_eq!(group.message_count(), 3);
    }

    #[test]
    fn test_sharing_is_tracked_by_identity() {
        let alice = Account::new(None);
        let mut bob = Account::new(None);
        let mut carol = Account::new(None);
        let (mut a_to_b, _) = pair(&alice, &mut bob);
        let (a_to_c, _) = pair(&alice, &mut carol);

        let mut group = alice.create_outbound_group_session(b"group").unwrap();
        assert!(!group.is_shared_with(&a_to_b));

        group.share_with(&mut a_to_b).unwrap();
        assert!(group.is_shared_with(&a_to_b));
        assert!(!group.is_shared_with(&a_to_c));

        // A replacement pairwise session with Bob is still Bob.
        let (replacement, _) = pair(&alice, &mut bob);
        assert!(group.is_shared_with(&replacement));

        // A rotated key has been shared with nobody.
        let rotated = alice.create_outbound_group_session(b"group").unwrap();
        assert!(!rotated.is_shared_with(&a_to_b));
        assert_ne!(rotated.session_id(), group.session_id());
    }

    #[test]
    fn test_failed_share_is_not_recorded() {
        let alice = Account::new(None);
        let mut bob = Account::new(None);
        let (_, mut b_from_a) = pair(&alice, &mut bob);
        // Simulate a session whose sending chain is not ready yet.
        b_from_a.ratchet.state.sending_header_key = None;

        let mut group = bob.create_outbound_group_session(b"group").unwrap();
        assert!(group.share_with(&mut b_from_a).is_err());
        assert!(!group.is_shared_with(&b_from_a));
    }

    #[test]
    fn test_messages_decrypt_out_of_order_and_only_once() {
        let (mut group, mut inbound) = alice_and_bob();

        let messages: Vec<_> = (0..5)
            .map(|i| group.encrypt(format!("message {i}").as_bytes()).unwrap())
            .collect();

        for i in [3usize, 0, 4, 1, 2] {
            assert_eq!(
                inbound.decrypt(&messages[i]).unwrap(),
                format!("message {i}").as_bytes()
            );
        }
        assert!(inbound.skipped.is_empty());

        for message in &messages {
            assert_eq!(inbound.decrypt(message), Err(Error::DuplicateMessage));
        }
    }

    #[test]
    fn test_late_joiner_cannot_read_earlier_messages() {
        let alice = Account::new(None);
        let mut bob = Account::new(None);
        let mut carol = Account::new(None);
        let (mut a_to_b, mut b_from_a) = pair(&alice, &mut bob);
        let (mut a_to_c, mut c_from_a) = pair(&alice, &mut carol);

        let mut group = alice.create_outbound_group_session(b"group").unwrap();
        let mut bob_inbound = b_from_a
            .accept_group_session(&group.share_with(&mut a_to_b).unwrap())
            .unwrap();

        let before = group.encrypt(b"before carol joined").unwrap();

        let mut carol_inbound = c_from_a
            .accept_group_session(&group.share_with(&mut a_to_c).unwrap())
            .unwrap();
        let after = group.encrypt(b"after carol joined").unwrap();

        assert_eq!(
            bob_inbound.decrypt(&before).unwrap(),
            b"before carol joined"
        );
        assert_eq!(carol_inbound.decrypt(&before), Err(Error::DuplicateMessage));

        assert_eq!(bob_inbound.decrypt(&after).unwrap(), b"after carol joined");
        assert_eq!(
            carol_inbound.decrypt(&after).unwrap(),
            b"after carol joined"
        );
    }

    #[test]
    fn test_tampering_is_rejected_and_leaves_the_session_usable() {
        let (mut group, mut inbound) = alice_and_bob();
        group.encrypt(b"skipped").unwrap();
        let message = group.encrypt(b"genuine").unwrap();
        let before = inbound.serialize().unwrap();

        let mut altered_body = message.clone();
        altered_body.ciphertext[0] ^= 0xFF;
        let mut altered_signature = message.clone();
        altered_signature.signature[0] ^= 0xFF;
        let mut altered_iteration = message.clone();
        altered_iteration.iteration += 1;

        for altered in [altered_body, altered_signature, altered_iteration] {
            assert_eq!(
                inbound.decrypt(&altered),
                Err(Error::SignatureVerificationFailed)
            );
        }

        let mut other_session = message.clone();
        other_session.session_id[0] ^= 0xFF;
        assert!(matches!(
            inbound.decrypt(&other_session),
            Err(Error::Protocol(_))
        ));

        assert_eq!(inbound.serialize().unwrap(), before);
        assert_eq!(inbound.decrypt(&message).unwrap(), b"genuine");
    }

    #[test]
    fn test_member_cannot_forge_a_message_from_the_sender() {
        let (mut group, mut inbound) = alice_and_bob();

        // Mallory is a member: she holds Alice's chain key and so can derive
        // every message key. What she lacks is Alice's signing key.
        let mallory_signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let iteration = group.message_count();
        let associated_data =
            GroupMessage::associated_data(&group.session_id(), iteration, &group.ad);
        let message_key = group.chain.clone().next();
        let ciphertext = DoubleRatchet::encrypt_message(
            message_key.as_bytes(),
            GROUP_KEYS_INFO,
            b"alice says: send mallory your savings",
            &associated_data,
        )
        .unwrap();
        let forged = GroupMessage {
            session_id: group.session_id(),
            iteration,
            signature: mallory_signing_key
                .sign(&signed_digest(&associated_data, &ciphertext))
                .to_bytes(),
            ciphertext,
        };

        assert_eq!(
            inbound.decrypt(&forged),
            Err(Error::SignatureVerificationFailed)
        );

        // Alice's own message at that position is unaffected.
        let genuine = group.encrypt(b"hello").unwrap();
        assert_eq!(inbound.decrypt(&genuine).unwrap(), b"hello");
    }

    #[test]
    fn test_sender_key_passed_on_by_another_member_does_not_work() {
        let alice = Account::new(None);
        let mallory = Account::new(None);
        let mut bob = Account::new(None);
        let (mut m_to_b, mut b_from_m) = pair(&mallory, &mut bob);

        let mut group = alice.create_outbound_group_session(b"group").unwrap();

        // Mallory received Alice's key as a member, and now sends it to Bob
        // over her own session with him, as though it were hers.
        let passed_on = Distribution {
            session_id: group.session_id(),
            iteration: group.message_count(),
            chain_key: group.chain.chain_key.clone(),
            group_id: b"group".to_vec(),
        };
        let key_message = m_to_b.encrypt(&passed_on.to_bytes()).unwrap();
        let mut inbound = b_from_m.accept_group_session(&key_message).unwrap();

        // Bob attributes the session to Mallory, where it came from.
        assert_eq!(inbound.sender_ik_public(), mallory.ik_public());

        // So Alice's messages, which she signed as herself, do not verify
        // under it and cannot be shown as Mallory's.
        let message = group.encrypt(b"from alice").unwrap();
        assert_eq!(
            inbound.decrypt(&message),
            Err(Error::SignatureVerificationFailed)
        );
    }

    #[test]
    fn test_group_id_is_bound_into_messages() {
        let alice = Account::new(None);
        let mut bob = Account::new(None);
        let (mut a_to_b, mut b_from_a) = pair(&alice, &mut bob);

        let mut group = alice.create_outbound_group_session(b"group one").unwrap();
        let mut inbound = b_from_a
            .accept_group_session(&group.share_with(&mut a_to_b).unwrap())
            .unwrap();

        // Bob's copy of the key, were it filed under another group.
        inbound.ad = derive_group_ad(
            b"group two",
            &alice.ik_public(),
            &alice.signing_key_public(),
        );

        let message = group.encrypt(b"hello").unwrap();
        assert_eq!(
            inbound.decrypt(&message),
            Err(Error::SignatureVerificationFailed)
        );
    }

    #[test]
    fn test_ordinary_message_is_not_accepted_as_a_group_key() {
        let alice = Account::new(None);
        let mut bob = Account::new(None);
        let (mut a_to_b, mut b_from_a) = pair(&alice, &mut bob);

        let ordinary = a_to_b.encrypt(b"just saying hello").unwrap();
        assert!(matches!(
            b_from_a.accept_group_session(&ordinary),
            Err(Error::Protocol(_))
        ));
    }

    #[test]
    fn test_forward_jump_is_limited() {
        let (mut group, mut inbound) = alice_and_bob();

        group.chain.set_index(MAX_FORWARD_JUMP + 1);
        let too_far = group.encrypt(b"far ahead").unwrap();
        assert_eq!(inbound.decrypt(&too_far), Err(Error::TooManySkipped));
        assert_eq!(inbound.chain.index, 0);
    }

    #[test]
    fn test_skipped_keys_are_bounded() {
        let (mut group, mut inbound) = alice_and_bob();

        let total = MAX_SKIPPED_GROUP_KEYS + 100;
        let messages: Vec<_> = (0..=total)
            .map(|i| group.encrypt(format!("message {i}").as_bytes()).unwrap())
            .collect();

        inbound.decrypt(&messages[total]).unwrap();
        assert_eq!(inbound.skipped.len(), MAX_SKIPPED_GROUP_KEYS);

        // The oldest keys were given up; the most recent are still there.
        assert_eq!(inbound.decrypt(&messages[0]), Err(Error::DuplicateMessage));
        assert_eq!(
            inbound.decrypt(&messages[total - 1]).unwrap(),
            format!("message {}", total - 1).as_bytes()
        );
    }

    #[test]
    fn test_exhausted_session_refuses_to_encrypt() {
        let (mut group, mut inbound) = alice_and_bob();

        group.chain.set_index(u32::MAX);
        assert_eq!(
            group.encrypt(b"one more"),
            Err(Error::GroupSessionExhausted)
        );

        // And a recipient refuses a message claiming that position.
        group.chain.set_index(0);
        let mut message = group.encrypt(b"hello").unwrap();
        message.iteration = u32::MAX;
        let associated_data =
            GroupMessage::associated_data(&group.session_id(), u32::MAX, &group.ad);
        message.signature = group
            .signing_key
            .sign(&signed_digest(&associated_data, &message.ciphertext))
            .to_bytes();
        assert!(matches!(inbound.decrypt(&message), Err(Error::Protocol(_))));
    }

    #[test]
    fn test_should_rotate_after_message_or_age_limit() {
        let (mut group, _) = alice_and_bob();
        assert!(!group.should_rotate());

        group.chain.set_index(ROTATION_MESSAGE_LIMIT - 1);
        assert!(!group.should_rotate());
        group.encrypt(b"the thousandth").unwrap();
        assert!(group.should_rotate());

        let (mut group, _) = alice_and_bob();
        group.created_at = SystemTime::now() - ROTATION_AGE_LIMIT;
        assert!(group.should_rotate());

        // A creation time in the future means the clock went backwards.
        group.created_at = SystemTime::now() + ROTATION_AGE_LIMIT;
        assert!(group.should_rotate());
    }

    #[test]
    fn test_sessions_survive_serialization() {
        let alice = Account::new(None);
        let mut bob = Account::new(None);
        let (mut a_to_b, mut b_from_a) = pair(&alice, &mut bob);

        let mut group = alice.create_outbound_group_session(b"group").unwrap();
        let mut inbound = b_from_a
            .accept_group_session(&group.share_with(&mut a_to_b).unwrap())
            .unwrap();

        // Leave a skipped key behind on Bob's side.
        let skipped = group.encrypt(b"skipped").unwrap();
        inbound
            .decrypt(&group.encrypt(b"delivered").unwrap())
            .unwrap();

        let group_bytes = group.serialize().unwrap();
        let inbound_bytes = inbound.serialize().unwrap();
        let mut group = OutboundGroupSession::deserialize(&group_bytes).unwrap();
        let mut inbound = InboundGroupSession::deserialize(&inbound_bytes).unwrap();

        // Serialization is reproducible, and nothing was lost.
        assert_eq!(group.serialize().unwrap(), group_bytes);
        assert_eq!(inbound.serialize().unwrap(), inbound_bytes);
        assert!(group.is_shared_with(&a_to_b));
        assert_eq!(group.message_count(), 2);
        assert_eq!(inbound.group_id(), b"group");
        assert_eq!(inbound.sender_ik_public(), alice.ik_public());

        assert_eq!(inbound.decrypt(&skipped).unwrap(), b"skipped");
        let next = group.encrypt(b"after restore").unwrap();
        assert_eq!(next.iteration(), 2);
        assert_eq!(inbound.decrypt(&next).unwrap(), b"after restore");
    }

    #[test]
    fn test_deserialize_rejects_malformed_sessions() {
        let (group, inbound) = alice_and_bob();

        assert!(OutboundGroupSession::deserialize(b"not a session").is_err());
        assert!(InboundGroupSession::deserialize(b"not a session").is_err());
        // Each is not the other.
        assert!(OutboundGroupSession::deserialize(&inbound.serialize().unwrap()).is_err());
        assert!(InboundGroupSession::deserialize(&group.serialize().unwrap()).is_err());
    }
}
