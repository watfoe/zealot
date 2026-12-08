use crate::types::{ML_KEM_1024_SEED_LEN, MlKem1024Secret, MlKemSharedSecret};
use crate::{
    Error, IdentityKey, ML_KEM_1024_PUBLIC_KEY_LEN, MlKem1024Ciphertext, MlKem1024PublicKey,
    X25519PublicKey, X25519Secret, generate_random_bytes, generate_random_seed,
};
use ed25519_dalek::ed25519::SignatureBytes;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use x25519_dalek::SharedSecret;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Serialized byte length of a [`SignedPreKey`]:
/// 4-byte ID + 32-byte X25519 private key + 64-byte ML-KEM-1024 seed.
pub(crate) const SIGNED_PRE_KEY_BYTES_LEN: usize = 4 + 32 + ML_KEM_1024_SEED_LEN;

/// Serialized byte length of a [`SignedPreKeyPublic`]:
/// 4-byte ID + 32-byte X25519 public key + 64-byte Ed25519 signature + 1,568-byte ML-KEM-1024 public key.
pub const SIGNED_PRE_KEY_PUBLIC_LEN: usize = 4 + 32 + 64 + ML_KEM_1024_PUBLIC_KEY_LEN;

/// Domain tag separating signed pre-key signatures from one-time pre-key
/// signatures and other Ed25519 signatures made by the same identity key.
const SPK_SIGNATURE_DOMAIN: &[u8] = b"Zealot-SPK-v2";

fn signed_digest(
    id: u32,
    dh_public: &X25519PublicKey,
    kem_public: &MlKem1024PublicKey,
) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(SPK_SIGNATURE_DOMAIN);
    hasher.update(id.to_be_bytes());
    hasher.update(dh_public.as_bytes());
    hasher.update(kem_public.as_bytes());
    hasher.finalize().into()
}

/// The public half of a [`SignedPreKey`] together with its identity signature.
///
/// Combines the classical X25519 signed pre-key with the last-resort
/// ML-KEM-1024 encapsulation key used when a peer's one-time pre-key pool is
/// exhausted. Both keys and the key ID are covered by a single domain-separated
/// Ed25519 signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedPreKeyPublic {
    /// Unique identifier for this signed pre-key.
    pub id: u32,
    /// X25519 public key used for DH agreement and initial ratchet setup.
    pub dh_public: X25519PublicKey,
    /// Last-resort ML-KEM-1024 public key used when no one-time pre-key is available.
    pub kem_public: MlKem1024PublicKey,
    /// Identity signature covering `id`, `dh_public`, and `kem_public`.
    pub signature: Signature,
}

impl SignedPreKeyPublic {
    /// Serializes this public signed pre-key to a 1,668-byte array.
    ///
    /// The layout is:
    /// - `0..4`: ID (big-endian `u32`)
    /// - `4..36`: X25519 public key (`dh_public`)
    /// - `36..100`: Ed25519 signature (`signature`)
    /// - `100..1668`: ML-KEM-1024 public key (`kem_public`)
    pub fn to_bytes(&self) -> [u8; SIGNED_PRE_KEY_PUBLIC_LEN] {
        let mut bytes = [0u8; SIGNED_PRE_KEY_PUBLIC_LEN];
        bytes[0..4].copy_from_slice(&self.id.to_be_bytes());
        bytes[4..36].copy_from_slice(self.dh_public.as_bytes());
        bytes[36..100].copy_from_slice(&self.signature.to_bytes());
        bytes[100..SIGNED_PRE_KEY_PUBLIC_LEN].copy_from_slice(self.kem_public.as_bytes());
        bytes
    }

    /// Deserializes a [`SignedPreKeyPublic`] from a byte slice, validating both
    /// the X25519 canonical encoding and the ML-KEM-1024 public key encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::try_from(bytes)
    }

    /// Verifies that `dh_public` is canonical and non-zero, and that this
    /// signed pre-key was signed by `signing_key`.
    pub fn verify(&self, signing_key: &VerifyingKey) -> Result<(), Error> {
        self.dh_public.validate()?;
        let digest = signed_digest(self.id, &self.dh_public, &self.kem_public);
        signing_key
            .verify_strict(&digest, &self.signature)
            .map_err(|err| Error::PreKey(err.to_string()))
    }
}

impl TryFrom<[u8; SIGNED_PRE_KEY_PUBLIC_LEN]> for SignedPreKeyPublic {
    type Error = Error;

    /// Deserializes a [`SignedPreKeyPublic`] from a 1,668-byte array, validating
    /// both the X25519 canonical encoding and the ML-KEM-1024 public key encoding.
    fn try_from(bytes: [u8; SIGNED_PRE_KEY_PUBLIC_LEN]) -> Result<Self, Self::Error> {
        let mut id_bytes = [0u8; 4];
        id_bytes.copy_from_slice(&bytes[0..4]);
        let id = u32::from_be_bytes(id_bytes);

        let dh_public = X25519PublicKey::try_from(&bytes[4..36])?;

        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&bytes[36..100]);
        let signature = Signature::from_bytes(&SignatureBytes::from(sig_bytes));

        let kem_public = MlKem1024PublicKey::try_from(&bytes[100..SIGNED_PRE_KEY_PUBLIC_LEN])?;

        Ok(Self {
            id,
            dh_public,
            kem_public,
            signature,
        })
    }
}

impl TryFrom<&[u8]> for SignedPreKeyPublic {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let array: [u8; SIGNED_PRE_KEY_PUBLIC_LEN] = bytes
            .try_into()
            .map_err(|_| Error::Serde("Invalid signed pre-key length".to_string()))?;
        Self::try_from(array)
    }
}

/// A medium-term hybrid signed pre-key combining X25519 and last-resort ML-KEM-1024.
///
/// Signed pre-keys are rotated periodically (e.g., weekly) and signed with the
/// user's identity key. The X25519 half is used for Diffie-Hellman agreement
/// and initial Double Ratchet setup; the ML-KEM-1024 half acts as the
/// last-resort post-quantum pre-key when no one-time pre-key is available.
pub struct SignedPreKey {
    dh_key: X25519Secret,
    kem_key: MlKem1024Secret,
    id: u32,
}

impl SignedPreKey {
    /// Creates a new hybrid signed pre-key with the given ID.
    pub fn new(id: u32) -> Self {
        Self {
            dh_key: X25519Secret::from(generate_random_seed()),
            kem_key: MlKem1024Secret::from(generate_random_bytes::<ML_KEM_1024_SEED_LEN>()),
            id,
        }
    }

    /// Returns the X25519 public component of this signed pre-key.
    pub fn dh_public(&self) -> X25519PublicKey {
        self.dh_key.public_key()
    }

    /// Returns the last-resort ML-KEM-1024 public component of this signed pre-key.
    pub fn kem_public(&self) -> MlKem1024PublicKey {
        self.kem_key.public_key()
    }

    /// Returns a clone of the X25519 key pair for initial Double Ratchet setup.
    pub fn dh_key_pair(&self) -> X25519Secret {
        self.dh_key.clone()
    }

    /// Returns the unique identifier for this signed pre-key.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Performs X25519 Diffie-Hellman key agreement with the peer's public key.
    pub fn dh(&self, public_key: &X25519PublicKey) -> SharedSecret {
        self.dh_key.dh(public_key)
    }

    /// Performs validated X25519 Diffie-Hellman, rejecting non-canonical and
    /// low-order peer public keys.
    pub(crate) fn dh_checked(&self, public_key: &X25519PublicKey) -> Result<SharedSecret, Error> {
        self.dh_key.dh_checked(public_key)
    }

    /// Decapsulates an ML-KEM-1024 ciphertext using this key's last-resort KEM secret.
    pub(crate) fn decapsulate(&self, ciphertext: &MlKem1024Ciphertext) -> MlKemSharedSecret {
        self.kem_key.decapsulate(ciphertext)
    }

    /// Generates a domain-separated signature covering this pre-key's ID,
    /// X25519 public key, and ML-KEM-1024 public key.
    pub fn signature(&self, identity_key: &IdentityKey) -> Signature {
        let digest = signed_digest(self.id, &self.dh_public(), &self.kem_public());
        identity_key.sign(&digest)
    }

    /// Returns the signed public view of this pre-key ready for publication.
    pub fn public(&self, identity_key: &IdentityKey) -> SignedPreKeyPublic {
        let dh_public = self.dh_public();
        let kem_public = self.kem_public();
        let digest = signed_digest(self.id, &dh_public, &kem_public);
        let signature = identity_key.sign(&digest);

        SignedPreKeyPublic {
            id: self.id,
            dh_public,
            kem_public,
            signature,
        }
    }

    /// Serializes the signed pre-key to a 100-byte array.
    ///
    /// The format is:
    /// - 4 bytes: ID (big-endian `u32`)
    /// - 32 bytes: X25519 private key
    /// - 64 bytes: ML-KEM-1024 generation seed (`d || z`)
    pub fn to_bytes(&self) -> [u8; SIGNED_PRE_KEY_BYTES_LEN] {
        let mut result = [0u8; SIGNED_PRE_KEY_BYTES_LEN];

        result[0..4].copy_from_slice(&self.id.to_be_bytes());
        result[4..36].copy_from_slice(self.dh_key.as_bytes());
        result[36..100].copy_from_slice(self.kem_key.seed_bytes());

        result
    }
}

impl From<[u8; SIGNED_PRE_KEY_BYTES_LEN]> for SignedPreKey {
    /// Deserializes a signed pre-key from a 100-byte array.
    fn from(mut bytes: [u8; SIGNED_PRE_KEY_BYTES_LEN]) -> Self {
        let mut id_bytes = [0u8; 4];
        id_bytes.copy_from_slice(&bytes[0..4]);
        let id = u32::from_be_bytes(id_bytes);

        let mut dh_bytes = Box::new([0u8; 32]);
        dh_bytes.copy_from_slice(&bytes[4..36]);

        let mut kem_seed = Box::new([0u8; ML_KEM_1024_SEED_LEN]);
        kem_seed.copy_from_slice(&bytes[36..100]);

        bytes.zeroize();

        Self {
            dh_key: X25519Secret::from(dh_bytes),
            kem_key: MlKem1024Secret::from(kem_seed),
            id,
        }
    }
}

impl Zeroize for SignedPreKey {
    fn zeroize(&mut self) {
        self.dh_key.zeroize();
        self.kem_key.zeroize();
        self.id = 0;
    }
}

impl Drop for SignedPreKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SignedPreKey {}

/// Storage for signed pre-keys with automatic rotation and ID management.
///
/// The current key is held apart from the retired ones, so a store without a
/// current key cannot be represented.
pub struct SignedPreKeyStore {
    pub(crate) current: SignedPreKey,
    /// Retired keys, kept so a delayed inbound handshake message that
    /// referenced a recently rotated key can still be processed.
    pub(crate) previous: HashMap<u32, SignedPreKey>,
    pub(crate) next_id: u32,
    pub(crate) max_keys: usize,
}

impl SignedPreKeyStore {
    pub(crate) fn new(max_keys: usize) -> Self {
        let id = 1;

        Self {
            current: SignedPreKey::new(id),
            previous: HashMap::new(),
            next_id: id + 1,
            max_keys,
        }
    }

    /// Rebuilds a store from its serialized parts.
    ///
    /// The current key is the one issued last, `next_id - 1`. Returns `None`
    /// if `keys` does not contain it.
    pub(crate) fn from_parts(
        mut keys: HashMap<u32, SignedPreKey>,
        next_id: u32,
        max_keys: usize,
    ) -> Option<Self> {
        let current = keys.remove(&next_id.wrapping_sub(1))?;

        Some(Self {
            current,
            previous: keys,
            next_id,
            max_keys,
        })
    }

    pub(crate) fn renew_key(&mut self) -> (u32, &SignedPreKey) {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);

        let retired = std::mem::replace(&mut self.current, SignedPreKey::new(id));
        self.previous.insert(retired.id(), retired);

        self.evict_stale_keys();

        (id, &self.current)
    }

    /// Evicts the oldest signed pre-keys until at most `max_keys` remain.
    ///
    /// Old signed pre-keys are deliberately retained for a while so a delayed
    /// inbound handshake referencing a recently-rotated key can still be
    /// processed. Because rotation is gated by `spk_rotation_interval`, keeping
    /// the most recent `max_keys` keys bounds retention to roughly
    /// `max_keys * spk_rotation_interval` of history instead of growing without
    /// bound. At least the current key is always kept.
    fn evict_stale_keys(&mut self) {
        // The current key counts towards `max_keys`.
        let retain = self.max_keys.max(1) - 1;
        while self.previous.len() > retain {
            // Ids increase monotonically with each rotation, so the smallest id
            // is the oldest key.
            let oldest_id = match self.previous.keys().min() {
                Some(id) => *id,
                None => break,
            };
            self.previous.remove(&oldest_id);
        }
    }

    pub(crate) fn get(&self, id: u32) -> Option<&SignedPreKey> {
        if self.current.id() == id {
            Some(&self.current)
        } else {
            self.previous.get(&id)
        }
    }

    /// Returns the most recently created signed pre-key.
    pub(crate) fn get_current(&self) -> &SignedPreKey {
        &self.current
    }

    /// Every stored key, current and retired, in no particular order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &SignedPreKey> {
        std::iter::once(&self.current).chain(self.previous.values())
    }

    /// Total number of stored keys, including the current one.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        1 + self.previous.len()
    }
}

impl Zeroize for SignedPreKeyStore {
    fn zeroize(&mut self) {
        self.current.zeroize();
        for key in self.previous.values_mut() {
            key.zeroize();
        }
        self.previous.clear();
        self.next_id = 0;
        self.max_keys = 0;
    }
}

impl Drop for SignedPreKeyStore {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SignedPreKeyStore {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::IdentityKey;

    #[test]
    fn test_signed_pre_key_creation() {
        let pre_key = SignedPreKey::new(13);

        assert_eq!(pre_key.id(), 13);
        assert!(!pre_key.dh_public().as_bytes().iter().all(|&b| b == 0));
        assert!(!pre_key.kem_public().as_bytes().iter().all(|&b| b == 0));
    }

    #[test]
    fn test_pre_key_serialization() {
        let original_key = SignedPreKey::new(21);
        let serialized = original_key.to_bytes();

        assert_eq!(serialized.len(), SIGNED_PRE_KEY_BYTES_LEN);

        let deserialized_key = SignedPreKey::from(serialized);
        assert_eq!(deserialized_key.id(), original_key.id());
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
    fn test_signed_pre_key_store_evicts_beyond_max_keys() {
        let max_keys = 3;
        let mut store = SignedPreKeyStore::new(max_keys);

        let mut ids = vec![1];
        for _ in 0..5 {
            let (id, _) = store.renew_key();
            ids.push(id);
        }

        assert_eq!(store.len(), max_keys);

        let newest = *ids.last().unwrap();
        for &id in &ids {
            let should_be_retained = id > newest - max_keys as u32;
            assert_eq!(
                store.get(id).is_some(),
                should_be_retained,
                "unexpected retention for id {id}"
            );
        }

        assert_eq!(store.get_current().id(), newest);
    }

    #[test]
    fn test_signature_consistency_and_binding() {
        let identity_key = IdentityKey::new();
        let pre_key = SignedPreKey::new(13);

        let signature1 = pre_key.signature(&identity_key);
        let signature2 = pre_key.signature(&identity_key);
        assert_eq!(signature1.to_bytes(), signature2.to_bytes());

        let public = pre_key.public(&identity_key);
        assert!(public.verify(&identity_key.signing_key_public()).is_ok());

        // Modifying the ID invalidates the signature.
        let mut altered_id = public.clone();
        altered_id.id += 1;
        assert!(
            altered_id
                .verify(&identity_key.signing_key_public())
                .is_err()
        );

        // Swapping the KEM key invalidates the signature.
        let mut altered_kem = public.clone();
        altered_kem.kem_public = SignedPreKey::new(99).kem_public();
        assert!(
            altered_kem
                .verify(&identity_key.signing_key_public())
                .is_err()
        );
    }

    #[test]
    fn test_signed_pre_key_public_to_bytes_and_from_bytes() {
        let ik = IdentityKey::new();
        let original = SignedPreKey::new(42).public(&ik);

        let bytes = original.to_bytes();
        assert_eq!(bytes.len(), SIGNED_PRE_KEY_PUBLIC_LEN);
        assert_eq!(&bytes[0..4], &original.id.to_be_bytes());
        assert_eq!(&bytes[4..36], original.dh_public.as_bytes());
        assert_eq!(&bytes[36..100], &original.signature.to_bytes());
        assert_eq!(&bytes[100..], original.kem_public.as_bytes());

        let parsed = SignedPreKeyPublic::from_bytes(&bytes).unwrap();
        assert_eq!(parsed, original);
        assert_eq!(SignedPreKeyPublic::try_from(bytes).unwrap(), original);
        assert!(parsed.verify(&ik.signing_key_public()).is_ok());

        // Truncated slice rejected.
        assert!(SignedPreKeyPublic::from_bytes(&bytes[..100]).is_err());

        // Non-canonical X25519 key rejected.
        let mut bad_dh = bytes;
        bad_dh[35] |= 0x80;
        assert!(SignedPreKeyPublic::try_from(bad_dh).is_err());

        // Invalid ML-KEM encoding rejected.
        let mut bad_kem = bytes;
        bad_kem[100..].fill(0xFF);
        assert!(SignedPreKeyPublic::try_from(bad_kem).is_err());
    }
}
