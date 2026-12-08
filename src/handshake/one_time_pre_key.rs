use crate::types::{ML_KEM_1024_SEED_LEN, MlKem1024Secret, MlKemSharedSecret};
use crate::{
    Error, IdentityKey, ML_KEM_1024_PUBLIC_KEY_LEN, MlKem1024Ciphertext, MlKem1024PublicKey,
    X25519PublicKey, X25519Secret, generate_random_bytes, generate_random_seed,
};
use ed25519_dalek::ed25519::SignatureBytes;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};
use x25519_dalek::SharedSecret;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Serialized byte length of a [`OneTimePreKey`]:
/// 4-byte ID + 1-byte flags + 8-byte creation timestamp + 32-byte X25519 secret + 64-byte ML-KEM-1024 seed.
pub(crate) const ONE_TIME_PRE_KEY_BYTES_LEN: usize = 4 + 1 + 8 + 32 + ML_KEM_1024_SEED_LEN;

/// Serialized byte length of a [`OneTimePreKeyPublic`]:
/// 4-byte ID + 32-byte X25519 public key + 64-byte Ed25519 signature + 1,568-byte ML-KEM-1024 public key.
pub const ONE_TIME_PRE_KEY_PUBLIC_LEN: usize = 4 + 32 + 64 + ML_KEM_1024_PUBLIC_KEY_LEN;

const FLAG_USED: u8 = 0x01;
const FLAG_PUBLISHED: u8 = 0x02;

/// Domain tag separating one-time pre-key signatures from signed pre-key
/// signatures and other Ed25519 signatures made by the same identity key.
const OTPK_SIGNATURE_DOMAIN: &[u8] = b"Zealot-OTPK-v2";

/// Cap on locally retained private one-time pre-keys as a multiple of `max_keys`,
/// bounding memory and serialized account size when server claims are abandoned.
const MAX_RETAINED_MULTIPLIER: usize = 4;

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn signed_digest(
    id: u32,
    dh_public: &X25519PublicKey,
    kem_public: &MlKem1024PublicKey,
) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(OTPK_SIGNATURE_DOMAIN);
    hasher.update(id.to_be_bytes());
    hasher.update(dh_public.as_bytes());
    hasher.update(kem_public.as_bytes());
    hasher.finalize().into()
}

/// The public half of a [`OneTimePreKey`] together with its identity signature.
///
/// Signal's PQXDH specification requires post-quantum one-time pre-keys to be
/// signed by the owner's identity key. Signing the key ID, X25519 public key,
/// and ML-KEM-1024 public key together authenticates both halves and binds them
/// to a single atomic pre-key allocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OneTimePreKeyPublic {
    /// Unique identifier for this one-time pre-key.
    pub id: u32,
    /// X25519 public key used for the optional fourth DH agreement (`DH4`).
    pub dh_public: X25519PublicKey,
    /// ML-KEM-1024 public key used for one-time post-quantum encapsulation.
    pub kem_public: MlKem1024PublicKey,
    /// Identity signature covering `id`, `dh_public`, and `kem_public`.
    pub signature: Signature,
}

impl OneTimePreKeyPublic {
    /// Serializes this public one-time pre-key to a 1,668-byte array.
    ///
    /// The layout is:
    /// - `0..4`: ID (big-endian `u32`)
    /// - `4..36`: X25519 public key (`dh_public`)
    /// - `36..100`: Ed25519 signature (`signature`)
    /// - `100..1668`: ML-KEM-1024 public key (`kem_public`)
    pub fn to_bytes(&self) -> [u8; ONE_TIME_PRE_KEY_PUBLIC_LEN] {
        let mut bytes = [0u8; ONE_TIME_PRE_KEY_PUBLIC_LEN];
        bytes[0..4].copy_from_slice(&self.id.to_be_bytes());
        bytes[4..36].copy_from_slice(self.dh_public.as_bytes());
        bytes[36..100].copy_from_slice(&self.signature.to_bytes());
        bytes[100..ONE_TIME_PRE_KEY_PUBLIC_LEN].copy_from_slice(self.kem_public.as_bytes());
        bytes
    }

    /// Deserializes a [`OneTimePreKeyPublic`] from a byte slice, validating both
    /// the X25519 canonical encoding and the ML-KEM-1024 public key encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::try_from(bytes)
    }

    /// Verifies that `dh_public` is canonical and non-zero, and that this
    /// one-time pre-key was signed by `signing_key`.
    pub fn verify(&self, signing_key: &VerifyingKey) -> Result<(), Error> {
        self.dh_public.validate()?;
        let digest = signed_digest(self.id, &self.dh_public, &self.kem_public);
        signing_key
            .verify_strict(&digest, &self.signature)
            .map_err(|err| Error::PreKey(err.to_string()))
    }
}

impl TryFrom<[u8; ONE_TIME_PRE_KEY_PUBLIC_LEN]> for OneTimePreKeyPublic {
    type Error = Error;

    /// Deserializes a [`OneTimePreKeyPublic`] from a 1,668-byte array, validating
    /// both the X25519 canonical encoding and the ML-KEM-1024 public key encoding.
    fn try_from(bytes: [u8; ONE_TIME_PRE_KEY_PUBLIC_LEN]) -> Result<Self, Self::Error> {
        let mut id_bytes = [0u8; 4];
        id_bytes.copy_from_slice(&bytes[0..4]);
        let id = u32::from_be_bytes(id_bytes);

        let dh_public = X25519PublicKey::try_from(&bytes[4..36])?;

        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&bytes[36..100]);
        let signature = Signature::from_bytes(&SignatureBytes::from(sig_bytes));

        let kem_public = MlKem1024PublicKey::try_from(&bytes[100..ONE_TIME_PRE_KEY_PUBLIC_LEN])?;

        Ok(Self {
            id,
            dh_public,
            kem_public,
            signature,
        })
    }
}

impl TryFrom<&[u8]> for OneTimePreKeyPublic {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let array: [u8; ONE_TIME_PRE_KEY_PUBLIC_LEN] = bytes
            .try_into()
            .map_err(|_| Error::Serde("Invalid one-time pre-key length".to_string()))?;
        Self::try_from(array)
    }
}

/// A hybrid one-time pre-key combining X25519 and ML-KEM-1024.
///
/// One-time pre-keys provide immediate classical and post-quantum forward
/// secrecy for the initial handshake message. Each key is consumed once and
/// discarded after the initial message authenticates.
#[derive(Clone)]
pub struct OneTimePreKey {
    dh_key: X25519Secret,
    kem_key: MlKem1024Secret,
    id: u32,
    used: bool,
    published: bool,
    pub(crate) created_at: u64,
}

impl OneTimePreKey {
    /// Creates a new hybrid one-time pre-key with the given ID.
    pub fn new(id: u32) -> Self {
        Self::new_at(id, now_unix_secs(), false)
    }

    pub(crate) fn new_at(id: u32, created_at: u64, published: bool) -> Self {
        Self {
            dh_key: X25519Secret::from(generate_random_seed()),
            kem_key: MlKem1024Secret::from(generate_random_bytes::<ML_KEM_1024_SEED_LEN>()),
            id,
            used: false,
            published,
            created_at,
        }
    }

    /// Returns the X25519 public component of this one-time pre-key.
    pub fn dh_public(&self) -> X25519PublicKey {
        self.dh_key.public_key()
    }

    /// Returns the ML-KEM-1024 public component of this one-time pre-key.
    pub fn kem_public(&self) -> MlKem1024PublicKey {
        self.kem_key.public_key()
    }

    /// Returns the unique identifier for this one-time pre-key.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Checks if this pre-key has been used.
    pub fn is_used(&self) -> bool {
        self.used
    }

    /// Checks if this pre-key has already been returned for publication to a server.
    pub fn is_published(&self) -> bool {
        self.published
    }

    /// Marks this pre-key as used, preventing future use.
    pub fn mark_as_used(&mut self) {
        self.used = true;
    }

    pub(crate) fn mark_as_published(&mut self) {
        self.published = true;
    }

    /// Generates a domain-separated signature covering this pre-key's ID,
    /// X25519 public key, and ML-KEM-1024 public key.
    pub fn signature(&self, identity_key: &IdentityKey) -> Signature {
        let digest = signed_digest(self.id, &self.dh_public(), &self.kem_public());
        identity_key.sign(&digest)
    }

    /// Returns the signed public view of this one-time pre-key ready for publication.
    pub fn public(&self, identity_key: &IdentityKey) -> OneTimePreKeyPublic {
        let dh_public = self.dh_public();
        let kem_public = self.kem_public();
        let digest = signed_digest(self.id, &dh_public, &kem_public);
        let signature = identity_key.sign(&digest);

        OneTimePreKeyPublic {
            id: self.id,
            dh_public,
            kem_public,
            signature,
        }
    }

    /// Performs validated X25519 DH and ML-KEM-1024 decapsulation without
    /// consuming `self`, so callers can verify the initial message before
    /// deleting the key.
    pub(crate) fn agree_ref(
        &self,
        ephemeral_public: &X25519PublicKey,
        kem_ciphertext: &MlKem1024Ciphertext,
    ) -> Result<(SharedSecret, MlKemSharedSecret), Error> {
        if self.used {
            return Err(Error::PreKey("Pre-key already used".to_string()));
        }

        let dh = self.dh_key.dh_checked(ephemeral_public)?;
        let kem = self.kem_key.decapsulate(kem_ciphertext);

        Ok((dh, kem))
    }

    /// Performs both X25519 Diffie-Hellman and ML-KEM-1024 decapsulation,
    /// consuming the pre-key to prevent reuse.
    #[cfg(test)]
    pub(crate) fn agree(
        self,
        ephemeral_public: &X25519PublicKey,
        kem_ciphertext: &MlKem1024Ciphertext,
    ) -> Result<(SharedSecret, MlKemSharedSecret), Error> {
        self.agree_ref(ephemeral_public, kem_ciphertext)
    }

    /// Serializes the one-time pre-key to a 109-byte array.
    ///
    /// The format is:
    /// - 4 bytes: ID (big-endian `u32`)
    /// - 1 byte: flags (bit 0 = used, bit 1 = published)
    /// - 8 bytes: creation timestamp (big-endian Unix seconds `u64`)
    /// - 32 bytes: X25519 private key
    /// - 64 bytes: ML-KEM-1024 generation seed (`d || z`)
    pub fn to_bytes(&self) -> [u8; ONE_TIME_PRE_KEY_BYTES_LEN] {
        let mut result = [0u8; ONE_TIME_PRE_KEY_BYTES_LEN];

        let mut flags = 0u8;
        if self.used {
            flags |= FLAG_USED;
        }
        if self.published {
            flags |= FLAG_PUBLISHED;
        }

        result[0..4].copy_from_slice(&self.id.to_be_bytes());
        result[4] = flags;
        result[5..13].copy_from_slice(&self.created_at.to_be_bytes());
        result[13..45].copy_from_slice(self.dh_key.as_bytes());
        result[45..109].copy_from_slice(self.kem_key.seed_bytes());

        result
    }
}

impl From<[u8; ONE_TIME_PRE_KEY_BYTES_LEN]> for OneTimePreKey {
    /// Deserializes a one-time pre-key from a 109-byte array.
    fn from(mut bytes: [u8; ONE_TIME_PRE_KEY_BYTES_LEN]) -> Self {
        let mut id_bytes = [0u8; 4];
        id_bytes.copy_from_slice(&bytes[0..4]);
        let id = u32::from_be_bytes(id_bytes);

        let flags = bytes[4];
        let used = (flags & FLAG_USED) != 0;
        let published = (flags & FLAG_PUBLISHED) != 0;

        let mut created_bytes = [0u8; 8];
        created_bytes.copy_from_slice(&bytes[5..13]);
        let created_at = u64::from_be_bytes(created_bytes);

        let mut dh_bytes = Box::new([0u8; 32]);
        dh_bytes.copy_from_slice(&bytes[13..45]);

        let mut kem_seed = Box::new([0u8; ML_KEM_1024_SEED_LEN]);
        kem_seed.copy_from_slice(&bytes[45..109]);

        bytes.zeroize();

        Self {
            dh_key: X25519Secret::from(dh_bytes),
            kem_key: MlKem1024Secret::from(kem_seed),
            id,
            used,
            published,
            created_at,
        }
    }
}

impl Zeroize for OneTimePreKey {
    fn zeroize(&mut self) {
        self.dh_key.zeroize();
        self.kem_key.zeroize();
        self.id = 0;
        self.used = false;
        self.published = false;
        self.created_at = 0;
    }
}

impl Drop for OneTimePreKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for OneTimePreKey {}

/// Storage for one-time pre-keys with unpredictable IDs, publication tracking,
/// expiration, and bounded retention.
pub(crate) struct OneTimePreKeyStore {
    pub(crate) keys: HashMap<u32, OneTimePreKey>,
    pub(crate) next_id: u32,
    pub(crate) max_keys: usize,
}

impl OneTimePreKeyStore {
    /// Creates a new one-time pre-key store with the specified target pool size.
    pub(crate) fn new(max_keys: usize) -> Self {
        Self {
            keys: HashMap::with_capacity(max_keys),
            next_id: 1,
            max_keys,
        }
    }

    /// Picks a random, non-zero ID not currently in the store.
    fn next_unique_id(&self) -> u32 {
        loop {
            let bytes = generate_random_bytes::<4>();
            let id = u32::from_be_bytes(*bytes);
            if id != 0 && !self.keys.contains_key(&id) {
                return id;
            }
        }
    }

    /// Generates `count` new unpublished one-time pre-keys without expanding
    /// or signing their public halves up front.
    pub(crate) fn populate(&mut self, count: usize) {
        let now = now_unix_secs();
        for _ in 0..count {
            let id = self.next_unique_id();
            let key = OneTimePreKey::new_at(id, now, false);
            self.keys.insert(id, key);
        }
    }

    /// Generates `count` new one-time pre-keys, marks them as published, and
    /// returns their signed public views for server upload.
    pub(crate) fn generate_published_keys(
        &mut self,
        count: usize,
        identity_key: &IdentityKey,
    ) -> HashMap<u32, OneTimePreKeyPublic> {
        let now = now_unix_secs();
        let mut keys = HashMap::with_capacity(count);
        for _ in 0..count {
            let id = self.next_unique_id();
            let key = OneTimePreKey::new_at(id, now, true);
            let public = key.public(identity_key);
            self.keys.insert(id, key);
            keys.insert(id, public);
        }
        self.evict_excess();

        keys
    }

    /// Returns signed public views for all not-yet-published one-time pre-keys
    /// and marks them as published so a later call will not re-list them.
    pub(crate) fn take_unpublished_public_keys(
        &mut self,
        identity_key: &IdentityKey,
    ) -> HashMap<u32, OneTimePreKeyPublic> {
        let mut indexed_pks = HashMap::new();
        for (idx, otpk) in self.keys.iter_mut() {
            if !otpk.is_published() {
                otpk.mark_as_published();
                indexed_pks.insert(*idx, otpk.public(identity_key));
            }
        }

        indexed_pks
    }

    /// Borrows a one-time pre-key by its ID without removing it.
    pub(crate) fn get(&self, id: u32) -> Option<&OneTimePreKey> {
        self.keys.get(&id)
    }

    /// Removes and returns a one-time pre-key by its ID.
    pub(crate) fn take(&mut self, id: u32) -> Option<OneTimePreKey> {
        self.keys.remove(&id)
    }

    /// Returns the current number of locally retained private pre-keys.
    #[cfg(test)]
    pub(crate) fn count(&self) -> usize {
        self.keys.len()
    }

    /// Expires local one-time pre-keys older than `max_age_secs` and returns
    /// how many keys were purged.
    ///
    /// Keys whose timestamps lie in the future (e.g., after a backwards clock
    /// jump) are re-anchored to `now_secs` rather than dropped prematurely.
    pub(crate) fn expire_stale(&mut self, now_secs: u64, max_age_secs: u64) -> usize {
        let mut expired_ids = Vec::new();
        for (&id, key) in self.keys.iter_mut() {
            if key.created_at > now_secs {
                key.created_at = now_secs;
            } else if now_secs.saturating_sub(key.created_at) >= max_age_secs {
                expired_ids.push(id);
            }
        }
        let removed = expired_ids.len();
        for id in expired_ids {
            self.keys.remove(&id);
        }
        removed
    }

    /// Bounds the number of locally retained private keys so abandoned claims
    /// cannot grow account storage without limit. Evicts the oldest published
    /// keys first (deterministically by `(created_at, id)`).
    fn evict_excess(&mut self) {
        let cap = self
            .max_keys
            .saturating_mul(MAX_RETAINED_MULTIPLIER)
            .max(self.max_keys);
        while self.keys.len() > cap {
            let oldest = self
                .keys
                .values()
                .min_by_key(|key| (!key.published, key.created_at, key.id))
                .map(|key| key.id);
            match oldest {
                Some(id) => {
                    self.keys.remove(&id);
                }
                None => break,
            }
        }
    }

    /// Purges expired local keys and, if the server holds fewer than `min_keys`
    /// unclaimed pre-keys (`server_remaining < min_keys`), generates enough new
    /// signed keys to bring the server back up to `max_keys`.
    pub(crate) fn replenish(
        &mut self,
        server_remaining: usize,
        min_keys: usize,
        max_age_secs: u64,
        identity_key: &IdentityKey,
    ) -> HashMap<u32, OneTimePreKeyPublic> {
        self.expire_stale(now_unix_secs(), max_age_secs);

        if server_remaining >= min_keys {
            return HashMap::new();
        }

        let needed = self.max_keys.saturating_sub(server_remaining);
        self.generate_published_keys(needed, identity_key)
    }
}

impl Zeroize for OneTimePreKeyStore {
    fn zeroize(&mut self) {
        for key in self.keys.values_mut() {
            key.zeroize();
        }
        self.keys.clear();
        self.next_id = 0;
        self.max_keys = 0;
    }
}

impl Drop for OneTimePreKeyStore {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for OneTimePreKeyStore {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_one_time_pre_key_creation() {
        let pre_key = OneTimePreKey::new(13);

        assert_eq!(pre_key.id(), 13);
        assert!(!pre_key.is_used());
        assert!(!pre_key.is_published());
        assert!(!pre_key.dh_public().as_bytes().iter().all(|&b| b == 0));
        assert!(!pre_key.kem_public().as_bytes().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_one_time_pre_key_marking_as_used() {
        let mut pre_key = OneTimePreKey::new(1);
        assert!(!pre_key.is_used());

        pre_key.mark_as_used();
        assert!(pre_key.is_used());
    }

    #[test]
    fn test_one_time_pre_key_serialization() {
        let mut original_key = OneTimePreKey::new_at(123, 1_700_000_000, true);
        original_key.mark_as_used();
        let serialized = original_key.to_bytes();

        assert_eq!(serialized.len(), ONE_TIME_PRE_KEY_BYTES_LEN);

        let deserialized_key = OneTimePreKey::from(serialized);
        assert_eq!(deserialized_key.id(), original_key.id());
        assert_eq!(deserialized_key.is_used(), original_key.is_used());
        assert_eq!(deserialized_key.is_published(), original_key.is_published());
        assert_eq!(deserialized_key.created_at, original_key.created_at);
        assert_eq!(
            deserialized_key.dh_public().as_bytes(),
            original_key.dh_public().as_bytes()
        );
        assert_eq!(
            deserialized_key.kem_public().as_bytes(),
            original_key.kem_public().as_bytes()
        );
    }

    #[test]
    fn test_one_time_pre_key_cannot_be_reused() {
        let mut key = OneTimePreKey::new(1);
        let other_dh = OneTimePreKey::new(2).dh_public();
        let mut rand = [1u8; 32];
        let (ct, _) = key.kem_public().encapsulate(&mut rand);

        key.mark_as_used();

        assert!(key.agree(&other_dh, &ct).is_err());
    }

    #[test]
    fn test_one_time_pre_key_signature_verification() {
        let ik = IdentityKey::new();
        let otpk = OneTimePreKey::new(7);
        let public = otpk.public(&ik);

        assert!(public.verify(&ik.signing_key_public()).is_ok());

        let other_ik = IdentityKey::new();
        assert!(public.verify(&other_ik.signing_key_public()).is_err());
    }

    #[test]
    fn test_one_time_pre_key_public_to_bytes_and_try_from() {
        let ik = IdentityKey::new();
        let original = OneTimePreKey::new(99).public(&ik);

        let bytes = original.to_bytes();
        assert_eq!(bytes.len(), ONE_TIME_PRE_KEY_PUBLIC_LEN);
        assert_eq!(&bytes[0..4], &original.id.to_be_bytes());
        assert_eq!(&bytes[4..36], original.dh_public.as_bytes());
        assert_eq!(&bytes[36..100], &original.signature.to_bytes());
        assert_eq!(&bytes[100..], original.kem_public.as_bytes());

        let parsed = OneTimePreKeyPublic::try_from(bytes).unwrap();
        assert_eq!(parsed, original);
        assert_eq!(OneTimePreKeyPublic::from_bytes(&bytes).unwrap(), original);
        assert!(parsed.verify(&ik.signing_key_public()).is_ok());

        // Truncated slice rejected.
        assert!(OneTimePreKeyPublic::try_from(&bytes[..100]).is_err());

        // Non-canonical X25519 key rejected.
        let mut bad_dh = bytes;
        bad_dh[35] |= 0x80;
        assert!(OneTimePreKeyPublic::try_from(bad_dh).is_err());

        // Invalid ML-KEM encoding rejected.
        let mut bad_kem = bytes;
        bad_kem[100..].fill(0xFF);
        assert!(OneTimePreKeyPublic::try_from(bad_kem).is_err());
    }

    #[test]
    fn test_store_replenishes_after_abandoned_claims_and_caps_retention() {
        let ik = IdentityKey::new();
        let mut store = OneTimePreKeyStore::new(5);
        store.populate(5);

        // First publication marks all 5 as published; second call returns none.
        assert_eq!(store.take_unpublished_public_keys(&ik).len(), 5);
        assert!(store.take_unpublished_public_keys(&ik).is_empty());

        // Above min_keys (2), replenish produces nothing.
        assert!(store.replenish(2, 2, 3600, &ik).is_empty());

        // All 5 were claimed on the server and abandoned; local store still holds 5.
        let batch = store.replenish(0, 2, 3600, &ik);
        assert_eq!(batch.len(), 5);
        assert_eq!(store.count(), 10);

        // Repeated abandoned refills never exceed max_keys * MAX_RETAINED_MULTIPLIER.
        for _ in 0..6 {
            let batch = store.replenish(0, 2, 3600, &ik);
            assert_eq!(batch.len(), 5);
        }
        assert_eq!(store.count(), 5 * MAX_RETAINED_MULTIPLIER);
    }

    #[test]
    fn test_store_expires_stale_keys_and_reanchors_future_timestamps() {
        let mut store = OneTimePreKeyStore::new(4);
        store.keys.insert(10, OneTimePreKey::new_at(10, 1000, true));
        store.keys.insert(20, OneTimePreKey::new_at(20, 2000, true));
        store.keys.insert(30, OneTimePreKey::new_at(30, 5000, true));

        let removed = store.expire_stale(2500, 1000);
        assert_eq!(removed, 1);
        assert!(!store.keys.contains_key(&10));
        assert!(store.keys.contains_key(&20));
        // Future timestamp re-anchored rather than dropped.
        assert_eq!(store.keys.get(&30).unwrap().created_at, 2500);
    }
}
