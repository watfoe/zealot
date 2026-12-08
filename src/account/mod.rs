mod config;
pub use config::*;
mod session;
pub use session::*;

use crate::{
    DoubleRatchet, Error, Handshake, IdentityKey, IdentityKeyPublic, OneTimePreKeyPublic,
    OneTimePreKeyStore, PreKeyBundle, RatchetMessage, SignedPreKey, SignedPreKeyPublic,
    SignedPreKeyStore, X25519PublicKey,
};
use base64::Engine;
use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A bundle containing an account's public keys for server publication.
///
/// Returned by [`Account::prekey_bundle`]. Only one-time pre-keys that have not
/// yet been returned for publication are included, preventing callers from
/// accidentally re-listing keys that were already handed out to peers.
pub struct AccountPreKeyBundle {
    /// Self-certified public identity (X25519 + Ed25519 + binding signature).
    pub identity: IdentityKeyPublic,
    /// Current hybrid signed pre-key (X25519 + last-resort ML-KEM-1024) and its signature.
    pub spk: SignedPreKeyPublic,
    /// Newly unpublished signed hybrid one-time pre-keys (X25519 + ML-KEM-1024).
    pub otpks: HashMap<u32, OneTimePreKeyPublic>,
}

/// A user account in the Signal Protocol ecosystem.
///
/// Manages identity keys, hybrid pre-keys, and session establishment.
pub struct Account {
    pub(crate) ik: IdentityKey,
    pub(crate) spk_last_rotation: SystemTime,
    pub(crate) spk_store: SignedPreKeyStore,
    pub(crate) otpk_store: OneTimePreKeyStore,
    pub(crate) config: AccountConfig,
}

impl Account {
    /// Creates a new account with the given configuration.
    ///
    /// If no configuration is provided, default values are used.
    pub fn new(config: Option<AccountConfig>) -> Self {
        let config = config.unwrap_or_default();

        let ik = IdentityKey::new();
        let now = SystemTime::now();

        let spk_store = SignedPreKeyStore::new(config.max_spks);

        let mut otpk_store = OneTimePreKeyStore::new(config.max_otpks);
        otpk_store.populate(config.max_otpks);

        Self {
            ik,
            spk_store,
            spk_last_rotation: now,
            otpk_store,
            config,
        }
    }

    /// Returns the account's public identity, current signed pre-key, and any
    /// not-yet-published one-time pre-keys, marking those one-time pre-keys as
    /// published.
    ///
    /// Calling this method a second time will return an empty `otpks` map so
    /// already-handed-out keys cannot be accidentally re-listed on the server.
    /// To upload fresh one-time pre-keys later, call [`Self::replenish_otpks`].
    /// Persist the account once the returned bundle is accepted by the server.
    pub fn prekey_bundle(&mut self) -> AccountPreKeyBundle {
        let spk = self.spk().public(&self.ik);
        let identity = self.ik.public();
        let otpks = self.otpk_store.take_unpublished_public_keys(&self.ik);

        AccountPreKeyBundle {
            identity,
            spk,
            otpks,
        }
    }

    /// Returns the current signed pre-key.
    pub(crate) fn spk(&self) -> &SignedPreKey {
        self.spk_store.get_current()
    }

    /// Returns the configuration for this account.
    pub fn config(&self) -> &AccountConfig {
        &self.config
    }

    /// Returns the self-certified public identity for this account, binding
    /// its Ed25519 signing key to its X25519 Diffie-Hellman key.
    #[inline]
    pub fn identity_public(&self) -> IdentityKeyPublic {
        self.ik.public()
    }

    /// Returns the X25519 public key component of this account's identity key.
    #[inline]
    pub fn ik_public(&self) -> X25519PublicKey {
        self.ik.dh_key_public()
    }

    /// Returns the Ed25519 public key component of this account's identity key.
    #[inline]
    pub fn signing_key_public(&self) -> VerifyingKey {
        self.ik.signing_key_public()
    }

    /// Initiates a new session with another user.
    ///
    /// Implements the initiator's (Alice's) side of the hybrid PQXDH handshake
    /// using the responder's pre-key bundle.
    ///
    /// # Identity binding
    ///
    /// The bundle's identity binding signature is verified to confirm that the
    /// responder's Ed25519 key vouches for their X25519 key and signed pre-keys.
    /// Out-of-band verification (such as a safety number) must still compare
    /// [`Session::peer_signing_key_public`] (and [`Session::peer_ik_public`])
    /// against the expected peer before trusting the session.
    pub fn create_outbound_session(&self, peer_bundle: &PreKeyBundle) -> Result<Session, Error> {
        let handshake_result = Handshake::new(&self.config.protocol_info)
            .initiate_for_alice(&self.ik, peer_bundle)?;

        let (shared_secret, ephemeral_key_public, kem_ciphertext) = handshake_result.into_parts();

        let outbound_keys = OutboundSessionKeys {
            spk_id: peer_bundle.spk().id,
            ephemeral_key_public,
            otpk_id: peer_bundle.otpk().map(|otpk| otpk.id),
            kem_ciphertext,
        };

        let session_id = Self::derive_session_id(
            &self.ik_public(),
            &self.signing_key_public(),
            &peer_bundle.ik_public(),
            &peer_bundle.signing_key_public(),
            &outbound_keys,
        );

        let ad = Self::derive_session_ad(
            &self.ik_public(),
            &self.signing_key_public(),
            &peer_bundle.ik_public(),
            &peer_bundle.signing_key_public(),
            &outbound_keys,
        );

        let ratchet = DoubleRatchet::initialize_for_alice(
            shared_secret,
            &peer_bundle.spk().dh_public,
            self.config.max_skipped_messages,
            ad,
        )?;

        let session = Session::new(
            session_id,
            peer_bundle.ik_public(),
            peer_bundle.signing_key_public(),
            ratchet,
            Some(outbound_keys),
        );

        Ok(session)
    }

    /// Processes an incoming session initiation and decrypts the initiator's
    /// first message, returning the established [`Session`] and decrypted
    /// plaintext.
    ///
    /// # Authentication and pre-key protection
    ///
    /// 1. Verifies `alice_identity` so the initiator cannot pair their own
    ///    X25519 key with another user's Ed25519 signing key.
    /// 2. Validates canonical X25519 keys and rejects low-order points.
    /// 3. Binds the full handshake transcript (`outbound_keys`) and all four
    ///    identity keys into the session associated data.
    /// 4. Decrypts `initial_message` **before** consuming any one-time pre-key.
    ///
    /// If any check or decryption fails, the account is left completely
    /// untouched — an unauthenticated or forged handshake cannot drain Bob's
    /// one-time pre-key pool.
    ///
    /// # Replay deduplication
    ///
    /// When `outbound_keys.otpk_id` is `Some`, consuming the one-time pre-key
    /// after decryption prevents replays of the handshake. When `otpk_id` is
    /// `None` (last-resort signed pre-key fallback), no one-time key is
    /// consumed; applications **must** deduplicate incoming handshakes by
    /// [`Session::session_id`] (retained for at least the signed pre-key
    /// retention window) to reject verbatim replays. Canonical X25519 checks
    /// and transcript-bound associated data prevent malleable replays under an
    /// altered `session_id`.
    ///
    /// # Persistence contract
    ///
    /// When `outbound_keys.otpk_id` is `Some`, the returned [`Session`] and
    /// mutated [`Account`] **must be persisted together atomically** in a
    /// single transaction.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Identity`] if `alice_identity` fails verification,
    /// [`Error::Crypto`] if a key is non-canonical or low-order,
    /// [`Error::PreKey`] if the referenced signed or one-time pre-key is
    /// missing or already spent, or a decryption error if `initial_message`
    /// fails to authenticate.
    pub fn create_inbound_session(
        &mut self,
        alice_identity: &IdentityKeyPublic,
        outbound_keys: &OutboundSessionKeys,
        initial_message: &RatchetMessage,
    ) -> Result<(Session, Vec<u8>), Error> {
        alice_identity.verify()?;
        outbound_keys.ephemeral_key_public.validate()?;

        let spk = self
            .spk_store
            .get(outbound_keys.spk_id)
            .ok_or_else(|| Error::PreKey("Invalid signed pre-key Id".to_string()))?;

        let otpk = match outbound_keys.otpk_id {
            Some(id) => Some(
                self.otpk_store
                    .get(id)
                    .ok_or_else(|| Error::PreKey("One-time pre-key not found".to_string()))?,
            ),
            None => None,
        };

        let ad = Self::derive_session_ad(
            &alice_identity.dh_public,
            &alice_identity.signing_public,
            &self.ik_public(),
            &self.signing_key_public(),
            outbound_keys,
        );

        let shared_secret = Handshake::new(&self.config.protocol_info).initiate_for_bob(
            &self.ik,
            spk,
            otpk,
            alice_identity,
            &outbound_keys.ephemeral_key_public,
            &outbound_keys.kem_ciphertext,
        )?;

        let mut ratchet = DoubleRatchet::initialize_for_bob(
            shared_secret,
            spk.dh_key_pair(),
            self.config.max_skipped_messages,
            ad,
        );

        // Authenticate and decrypt the initial message BEFORE consuming the
        // one-time pre-key, per Signal's PQXDH specification.
        let plaintext = ratchet.decrypt(initial_message)?;

        if let Some(id) = outbound_keys.otpk_id {
            let _ = self.otpk_store.take(id);
        }

        let session_id = Self::derive_session_id(
            &alice_identity.dh_public,
            &alice_identity.signing_public,
            &self.ik_public(),
            &self.signing_key_public(),
            outbound_keys,
        );
        let session = Session::new(
            session_id,
            alice_identity.dh_public,
            alice_identity.signing_public,
            ratchet,
            None,
        );

        Ok((session, plaintext))
    }

    /// Rotates the hybrid signed pre-key if the rotation interval has passed,
    /// returning the newly signed public key to publish.
    pub fn rotate_spk(&mut self) -> Option<SignedPreKeyPublic> {
        let now = SystemTime::now();
        match now.duration_since(self.spk_last_rotation) {
            Ok(elapsed) if elapsed >= self.config.spk_rotation_interval => {
                let (_, spk) = self.spk_store.renew_key();
                self.spk_last_rotation = now;

                Some(spk.public(&self.ik))
            }
            Ok(_) => None,
            Err(_) => {
                self.spk_last_rotation = now;
                None
            }
        }
    }

    /// Expires stale local one-time pre-keys older than
    /// [`AccountConfig::otpk_lifetime`] and, if the server reports fewer than
    /// [`AccountConfig::min_otpks`] unclaimed keys remaining, generates enough
    /// fresh signed one-time pre-keys to refill the server up to
    /// [`AccountConfig::max_otpks`].
    ///
    /// Pass `server_remaining` from the server's pre-key count rather than
    /// relying on local private key count, so abandoned claims never block
    /// restocking. Returned keys are marked as published immediately.
    pub fn replenish_otpks(
        &mut self,
        server_remaining: usize,
    ) -> HashMap<u32, OneTimePreKeyPublic> {
        self.otpk_store.replenish(
            server_remaining,
            self.config.min_otpks,
            self.config.otpk_lifetime.as_secs(),
            &self.ik,
        )
    }

    /// Purges unused local one-time pre-keys older than
    /// [`AccountConfig::otpk_lifetime`], returning how many keys were removed.
    pub fn expire_otpks(&mut self) -> usize {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.otpk_store
            .expire_stale(now_secs, self.config.otpk_lifetime.as_secs())
    }

    /// Derives a unique session ID from both parties' identity keys and the
    /// initiator's handshake transcript.
    ///
    /// Uses the SHA-256 hash of both identity keys of both parties, the signed
    /// pre-key ID, the optional one-time pre-key ID, the initiator's ephemeral
    /// X25519 public key, and the ML-KEM-1024 ciphertext.
    pub fn derive_session_id(
        initiator_ik: &X25519PublicKey,
        initiator_signing_key: &VerifyingKey,
        responder_ik: &X25519PublicKey,
        responder_signing_key: &VerifyingKey,
        outbound_keys: &OutboundSessionKeys,
    ) -> String {
        let mut hasher = Sha256::new();

        hasher.update(initiator_ik.as_bytes());
        hasher.update(initiator_signing_key.as_bytes());
        hasher.update(responder_ik.as_bytes());
        hasher.update(responder_signing_key.as_bytes());
        hasher.update(outbound_keys.spk_id.to_be_bytes());
        match outbound_keys.otpk_id {
            Some(id) => {
                hasher.update([1u8]);
                hasher.update(id.to_be_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.update(outbound_keys.ephemeral_key_public.as_bytes());
        hasher.update(outbound_keys.kem_ciphertext.as_bytes());

        let bytes = hasher.finalize();
        let engine = base64::engine::general_purpose::STANDARD;

        engine.encode(bytes)
    }

    /// Derives the associated data authenticated with every message of a
    /// session.
    ///
    /// Commits to both identity keys of both parties and the full handshake
    /// transcript (`spk_id`, `otpk_id`, `ephemeral_key_public`, and
    /// `kem_ciphertext`), so altering any handshake field breaks AEAD
    /// authentication on every message in the session.
    fn derive_session_ad(
        initiator_ik: &X25519PublicKey,
        initiator_signing_key: &VerifyingKey,
        responder_ik: &X25519PublicKey,
        responder_signing_key: &VerifyingKey,
        outbound_keys: &OutboundSessionKeys,
    ) -> Box<[u8; 64]> {
        let mut hasher = Sha512::new();

        hasher.update(b"Zealot-Session-AD-v4");
        hasher.update(initiator_ik.as_bytes());
        hasher.update(initiator_signing_key.as_bytes());
        hasher.update(responder_ik.as_bytes());
        hasher.update(responder_signing_key.as_bytes());
        hasher.update(outbound_keys.spk_id.to_be_bytes());
        match outbound_keys.otpk_id {
            Some(id) => {
                hasher.update([1u8]);
                hasher.update(id.to_be_bytes());
            }
            None => hasher.update([0u8]),
        }
        hasher.update(outbound_keys.ephemeral_key_public.as_bytes());
        hasher.update(outbound_keys.kem_ciphertext.as_bytes());

        let mut ad = Box::new([0u8; 64]);
        ad.copy_from_slice(&hasher.finalize());

        ad
    }
}

impl Zeroize for Account {
    fn zeroize(&mut self) {
        self.ik.zeroize();
        self.spk_store.zeroize();
        self.otpk_store.zeroize();
    }
}

impl Drop for Account {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for Account {}

#[cfg(test)]
mod tests {
    use crate::{
        Account, AccountConfig, Error, IdentityKeyPublic, MlKem1024Ciphertext, OutboundSessionKeys,
        PreKeyBundle, RatchetMessage, X25519PublicKey,
    };
    use std::time::{Duration, SystemTime};

    fn create_test_pkb_with_otpk(account: &mut Account) -> (PreKeyBundle, u32) {
        let pkb = account.prekey_bundle();
        let (otpk_id, otpk) = pkb
            .otpks
            .iter()
            .next()
            .map(|(id, key)| (*id, key.clone()))
            .unwrap();
        let bundle = PreKeyBundle::new(pkb.identity, pkb.spk, Some(otpk));
        (bundle, otpk_id)
    }

    fn create_test_pkb_without_otpk(account: &mut Account) -> PreKeyBundle {
        let pkb = account.prekey_bundle();
        PreKeyBundle::new(pkb.identity, pkb.spk, None)
    }

    #[test]
    fn test_account_pkb_generation_and_no_relisting() {
        let mut a = Account::new(None);

        let first = a.prekey_bundle();
        assert!(!first.otpks.is_empty(), "otpks should have been generated");
        let otpk = first.otpks.values().next().cloned();
        let pkb = PreKeyBundle::new(first.identity, first.spk, otpk);
        assert!(pkb.verify().is_ok(), "pkb should have valid signatures");

        // A second call must not re-list already published one-time pre-keys.
        let second = a.prekey_bundle();
        assert!(
            second.otpks.is_empty(),
            "published one-time pre-keys must not be re-listed"
        );
    }

    #[test]
    fn test_spk_key_rotation() {
        let config = AccountConfig {
            spk_rotation_interval: Duration::from_millis(1),
            ..AccountConfig::default()
        };

        let mut account = Account::new(Some(config));

        let pkb = account.prekey_bundle();
        let spk_id_1 = pkb.spk.id;
        let spk_kem_1 = pkb.spk.kem_public;

        std::thread::sleep(Duration::from_millis(10));

        let rotated = account.rotate_spk().unwrap();

        assert_ne!(spk_id_1, rotated.id, "spk id should have rotated");
        assert_ne!(
            spk_kem_1, rotated.kem_public,
            "spk KEM half should have rotated"
        );
        assert!(rotated.verify(&account.signing_key_public()).is_ok());
    }

    #[test]
    fn test_session_consistency_and_identity_binding() {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);

        let (b_pkb, _) = create_test_pkb_with_otpk(&mut b_acc);

        let mut a_ses = a_acc.create_outbound_session(&b_pkb).unwrap();
        let first_msg = a_ses.encrypt(b"hello bob").unwrap();
        let handshake_keys = a_ses
            .handshake_keys()
            .expect("a should have handshake keys")
            .clone();

        let (b_ses, plaintext) = b_acc
            .create_inbound_session(&a_acc.identity_public(), &handshake_keys, &first_msg)
            .unwrap();
        assert_eq!(plaintext, b"hello bob");

        assert_eq!(
            a_ses.session_id(),
            b_ses.session_id(),
            "session id mismatch"
        );
        assert_eq!(
            a_ses.ratchet.state.ad, b_ses.ratchet.state.ad,
            "associated-data (AD) mismatch"
        );

        assert_eq!(a_ses.peer_ik_public(), b_acc.ik_public());
        assert_eq!(a_ses.peer_signing_key_public(), b_acc.signing_key_public());
        assert_eq!(b_ses.peer_ik_public(), a_acc.ik_public());
        assert_eq!(b_ses.peer_signing_key_public(), a_acc.signing_key_public());
    }

    #[test]
    fn test_session_ad_commits_to_identity_keys_and_transcript() {
        let a = Account::new(None);
        let mut b = Account::new(None);
        let other = Account::new(None);

        let (b_pkb, _) = create_test_pkb_with_otpk(&mut b);
        let a_ses = a.create_outbound_session(&b_pkb).unwrap();
        let keys = a_ses.handshake_keys().unwrap().clone();

        let ad = |a_ik: &Account, a_sk: &Account, b_ik: &Account, b_sk: &Account, k: &OutboundSessionKeys| {
            Account::derive_session_ad(
                &a_ik.ik_public(),
                &a_sk.signing_key_public(),
                &b_ik.ik_public(),
                &b_sk.signing_key_public(),
                k,
            )
        };

        let honest = ad(&a, &a, &b, &b, &keys);
        assert_eq!(ad(&a, &a, &b, &b, &keys), honest);

        // Replacing any of the four identity keys or swapping roles changes AD.
        assert_ne!(ad(&other, &a, &b, &b, &keys), honest);
        assert_ne!(ad(&a, &other, &b, &b, &keys), honest);
        assert_ne!(ad(&a, &a, &other, &b, &keys), honest);
        assert_ne!(ad(&a, &a, &b, &other, &keys), honest);
        assert_ne!(ad(&b, &b, &a, &a, &keys), honest);

        // Mutating any handshake transcript field changes AD.
        let mut flipped_ek = keys.clone();
        let mut ek_bytes = flipped_ek.ephemeral_key_public.to_bytes();
        ek_bytes[31] ^= 0x80;
        flipped_ek.ephemeral_key_public = X25519PublicKey::from(ek_bytes);
        assert_ne!(ad(&a, &a, &b, &b, &flipped_ek), honest);

        let mut altered_ct = keys.clone();
        let mut ct_bytes = altered_ct.kem_ciphertext.to_bytes();
        ct_bytes[0] ^= 0x01;
        altered_ct.kem_ciphertext = MlKem1024Ciphertext::from(ct_bytes);
        assert_ne!(ad(&a, &a, &b, &b, &altered_ct), honest);

        let mut altered_otpk = keys.clone();
        altered_otpk.otpk_id = None;
        assert_ne!(ad(&a, &a, &b, &b, &altered_otpk), honest);
    }

    #[test]
    fn test_hostile_flood_cannot_wipe_one_time_prekeys() {
        let alice = Account::new(None);
        let mallory = Account::new(None);
        let mut bob = Account::new(None);

        let published = bob.prekey_bundle();
        let all_otpk_ids: Vec<u32> = published.otpks.keys().copied().collect();
        let initial_count = bob.otpk_store.count();
        assert_eq!(initial_count, bob.config.max_otpks);

        // Honest Alice claims one OTPK before Mallory's flood arrives.
        let honest_otpk_id = all_otpk_ids[0];
        let honest_bundle = PreKeyBundle::new(
            published.identity,
            published.spk.clone(),
            published.otpks.get(&honest_otpk_id).cloned(),
        );
        let mut alice_session = alice.create_outbound_session(&honest_bundle).unwrap();
        let alice_msg = alice_session.encrypt(b"from honest alice").unwrap();
        let alice_keys = alice_session.handshake_keys().unwrap().clone();

        // Mallory floods Bob with garbage handshakes targeting EVERY OTPK ID.
        let junk_msg = RatchetMessage {
            header: vec![0xAAu8; 68],
            ciphertext: vec![0xBBu8; 32],
        };
        for &id in &all_otpk_ids {
            let forged_keys = OutboundSessionKeys {
                spk_id: published.spk.id,
                otpk_id: Some(id),
                ephemeral_key_public: mallory.ik_public(),
                kem_ciphertext: MlKem1024Ciphertext::from([0u8; 1568]),
            };
            let result = bob.create_inbound_session(
                &mallory.identity_public(),
                &forged_keys,
                &junk_msg,
            );
            assert!(result.is_err(), "forged handshake must fail");
        }

        // Bob's entire OTPK pool survived untouched.
        assert_eq!(bob.otpk_store.count(), initial_count);

        // Honest Alice's initiation still succeeds and consumes only her key.
        let (_bob_session, plaintext) = bob
            .create_inbound_session(&alice.identity_public(), &alice_keys, &alice_msg)
            .unwrap();
        assert_eq!(plaintext, b"from honest alice");
        assert_eq!(bob.otpk_store.count(), initial_count - 1);
    }

    #[test]
    fn test_mallory_cannot_impersonate_alice_signing_key() {
        let alice = Account::new(None);
        let mallory = Account::new(None);
        let mut bob = Account::new(None);

        let (bob_bundle, _) = create_test_pkb_with_otpk(&mut bob);
        let otpk_count_before = bob.otpk_store.count();

        // Case A: Mallory pairs her own X25519 key with Alice's Ed25519 signing key.
        let mut mallory_ses = mallory.create_outbound_session(&bob_bundle).unwrap();
        let mallory_msg = mallory_ses.encrypt(b"i am alice").unwrap();
        let mallory_keys = mallory_ses.handshake_keys().unwrap().clone();

        let forged_identity = IdentityKeyPublic {
            dh_public: mallory.ik_public(),
            signing_public: alice.signing_key_public(),
            binding_signature: mallory.identity_public().binding_signature,
        };
        assert!(matches!(
            bob.create_inbound_session(&forged_identity, &mallory_keys, &mallory_msg),
            Err(Error::Identity(_))
        ));

        // Case B: Mallory replays Alice's genuine self-certified IdentityKeyPublic,
        // but encrypted with Mallory's own X25519 private key (lacking Alice's DH secret).
        assert!(
            bob.create_inbound_session(&alice.identity_public(), &mallory_keys, &mallory_msg)
                .is_err()
        );

        // Neither attempt consumed Bob's one-time pre-key.
        assert_eq!(bob.otpk_store.count(), otpk_count_before);
    }

    #[test]
    fn test_substituted_bundle_mixing_victim_dh_and_attacker_signing_key_is_rejected() {
        let alice = Account::new(None);
        let mut bob = Account::new(None);
        let mut mallory = Account::new(None);

        let bob_pkb = bob.prekey_bundle();
        let mallory_pkb = mallory.prekey_bundle();

        let mixed_identity = IdentityKeyPublic {
            dh_public: bob_pkb.identity.dh_public,
            signing_public: mallory_pkb.identity.signing_public,
            binding_signature: mallory_pkb.identity.binding_signature,
        };
        let mixed_bundle = PreKeyBundle::new(mixed_identity, mallory_pkb.spk, None);

        assert!(mixed_bundle.verify().is_err());
        assert!(alice.create_outbound_session(&mixed_bundle).is_err());
    }

    #[test]
    fn test_top_bit_flipped_ephemeral_replay_is_rejected() {
        let alice = Account::new(None);
        let mut bob = Account::new(None);

        // Last-resort fallback (no OTPK consumed).
        let bob_bundle = create_test_pkb_without_otpk(&mut bob);
        let mut alice_ses = alice.create_outbound_session(&bob_bundle).unwrap();
        let first_msg = alice_ses.encrypt(b"wire transfer").unwrap();
        let honest_keys = alice_ses.handshake_keys().unwrap().clone();

        // Honest delivery succeeds.
        let (_, plaintext) = bob
            .create_inbound_session(&alice.identity_public(), &honest_keys, &first_msg)
            .unwrap();
        assert_eq!(plaintext, b"wire transfer");

        // Flipping bit 255 on the captured ephemeral key must be rejected rather
        // than creating a duplicate session under a new session_id.
        let mut replayed_keys = honest_keys;
        let mut ek = replayed_keys.ephemeral_key_public.to_bytes();
        ek[31] ^= 0x80;
        replayed_keys.ephemeral_key_public = X25519PublicKey::from(ek);

        assert!(
            bob.create_inbound_session(&alice.identity_public(), &replayed_keys, &first_msg)
                .is_err()
        );
    }

    #[test]
    fn test_inbound_session_success_consumes_otpk() {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);

        let (b_pkb, otpk_id) = create_test_pkb_with_otpk(&mut b_acc);
        let mut a_ses = a_acc.create_outbound_session(&b_pkb).unwrap();
        let message = a_ses.encrypt(b"hello, world!").unwrap();
        let handshake_keys = a_ses.handshake_keys().unwrap().clone();

        assert_eq!(handshake_keys.otpk_id, Some(otpk_id));

        let otpk_count = b_acc.otpk_store.count();
        let (mut b_sess, plaintext) = b_acc
            .create_inbound_session(&a_acc.identity_public(), &handshake_keys, &message)
            .unwrap();

        assert_eq!(plaintext, b"hello, world!");
        assert_eq!(b_acc.otpk_store.count(), otpk_count - 1);
        assert!(!b_acc.otpk_store.keys.contains_key(&otpk_id));

        let follow_up = a_ses.encrypt(b"second message").unwrap();
        assert_eq!(b_sess.decrypt(&follow_up).unwrap(), b"second message");
    }

    #[test]
    fn test_inbound_session_failure_preserves_otpk() {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);

        let (b_pkb, otpk_id) = create_test_pkb_with_otpk(&mut b_acc);
        let mut a_ses = a_acc.create_outbound_session(&b_pkb).unwrap();
        let mut tampered_msg = a_ses.encrypt(b"hello").unwrap();
        tampered_msg.ciphertext[0] ^= 0xFF;
        let handshake_keys = a_ses.handshake_keys().unwrap().clone();

        let otpk_count = b_acc.otpk_store.count();

        let result =
            b_acc.create_inbound_session(&a_acc.identity_public(), &handshake_keys, &tampered_msg);
        assert!(result.is_err());

        assert_eq!(b_acc.otpk_store.count(), otpk_count);
        assert!(b_acc.otpk_store.keys.contains_key(&otpk_id));
    }

    #[test]
    fn test_abandoned_claims_do_not_block_replenishment() {
        let mut bob = Account::new(None);
        let max_otpks = bob.config().max_otpks;
        let min_otpks = bob.config().min_otpks;

        // Publish initial batch of 55 keys; assume all 55 were claimed and abandoned.
        let initial = bob.prekey_bundle();
        assert_eq!(initial.otpks.len(), max_otpks);
        assert_eq!(bob.otpk_store.count(), max_otpks);

        // Above threshold -> no refill needed.
        assert!(bob.replenish_otpks(min_otpks).is_empty());

        // Server is empty (0 remaining) even though Bob still retains 55 local keys.
        let refill = bob.replenish_otpks(0);
        assert_eq!(refill.len(), max_otpks);
        for key in refill.values() {
            assert!(key.verify(&bob.signing_key_public()).is_ok());
        }
    }

    #[test]
    fn test_session_still_works_when_pool_is_exhausted() {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);

        let b_pkb = create_test_pkb_without_otpk(&mut b_acc);
        assert!(b_pkb.otpk().is_none());

        let mut a_ses = a_acc.create_outbound_session(&b_pkb).unwrap();
        let message = a_ses.encrypt(b"hello, world!").unwrap();
        let handshake_keys = a_ses.handshake_keys().unwrap().clone();
        assert_eq!(handshake_keys.otpk_id, None);

        let (_b_ses, plaintext) = b_acc
            .create_inbound_session(&a_acc.identity_public(), &handshake_keys, &message)
            .unwrap();
        assert_eq!(plaintext, b"hello, world!");
    }

    #[test]
    fn test_spk_rotation_reanchors_when_clock_moves_backwards() {
        let mut account = Account::new(None);
        let interval = account.config.spk_rotation_interval;

        let future = SystemTime::now() + interval * 52;
        account.spk_last_rotation = future;

        assert!(account.rotate_spk().is_none());
        assert!(
            account.spk_last_rotation < future,
            "a future rotation timestamp must be re-anchored, not left in place"
        );

        account.spk_last_rotation = SystemTime::now() - interval * 2;
        assert!(
            account.rotate_spk().is_some(),
            "rotation must resume once the interval has genuinely elapsed"
        );
    }

    #[test]
    fn test_otpk_cannot_be_claimed_twice() {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);

        let (b_pkb, _) = create_test_pkb_with_otpk(&mut b_acc);
        let mut a_ses = a_acc.create_outbound_session(&b_pkb).unwrap();
        let message = a_ses.encrypt(b"once").unwrap();
        let handshake_keys = a_ses.handshake_keys().unwrap().clone();

        assert!(handshake_keys.otpk_id.is_some());

        b_acc
            .create_inbound_session(&a_acc.identity_public(), &handshake_keys, &message)
            .unwrap();

        assert!(
            b_acc
                .create_inbound_session(&a_acc.identity_public(), &handshake_keys, &message)
                .is_err(),
            "a spent otpk must not be reusable"
        );
    }
}
