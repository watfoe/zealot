use crate::Error;
use libcrux_ml_kem::mlkem1024;
use std::fmt;
use std::sync::OnceLock;
use x25519_dalek::{PublicKey, SharedSecret, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length in bytes of an ML-KEM-1024 public (encapsulation) key.
pub const ML_KEM_1024_PUBLIC_KEY_LEN: usize = mlkem1024::MlKem1024PublicKey::len();

/// Length in bytes of an ML-KEM-1024 ciphertext.
pub const ML_KEM_1024_CIPHERTEXT_LEN: usize = mlkem1024::MlKem1024Ciphertext::len();

/// Length in bytes of a FIPS 203 ML-KEM-1024 key-generation seed (`d || z`).
pub(crate) const ML_KEM_1024_SEED_LEN: usize = libcrux_ml_kem::KEY_GENERATION_SEED_SIZE;

/// A public key for X25519 elliptic curve Diffie-Hellman key exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X25519PublicKey(PublicKey);

impl X25519PublicKey {
    /// Parses an X25519 public key from a byte slice, rejecting wrong lengths,
    /// non-canonical field encodings (`u >= 2^255 - 19`), and all-zero keys.
    pub fn try_from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let array: [u8; 32] = bytes
            .try_into()
            .map_err(|_| Error::Crypto("Invalid X25519 public key length".to_string()))?;
        let key = Self::from(array);
        key.validate()?;
        Ok(key)
    }

    /// Returns `true` if this key's little-endian u-coordinate is strictly less
    /// than the Curve25519 prime `p = 2^255 - 19` (in particular, bit 255 is 0).
    #[inline]
    pub fn is_canonical(&self) -> bool {
        let bytes = self.as_bytes();
        if bytes[31] > 0x7F {
            return false;
        }
        if bytes[31] == 0x7F && bytes[1..31].iter().all(|&b| b == 0xFF) && bytes[0] >= 0xED {
            return false;
        }
        true
    }

    /// Validates that this key is canonically encoded (`u < 2^255 - 19`) and
    /// not the all-zero key.
    pub fn validate(&self) -> Result<(), Error> {
        if !self.is_canonical() {
            return Err(Error::Crypto("Non-canonical X25519 public key".to_string()));
        }
        if self.as_bytes().iter().all(|&b| b == 0) {
            return Err(Error::Crypto(
                "Invalid all-zero X25519 public key".to_string(),
            ));
        }
        Ok(())
    }

    /// Returns the public key as a byte array reference.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; 32] {
        self.0.as_bytes()
    }

    /// Returns the public key as an owned byte array.
    #[inline]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }
}

impl From<[u8; 32]> for X25519PublicKey {
    fn from(bytes: [u8; 32]) -> Self {
        Self(PublicKey::from(bytes))
    }
}

impl From<PublicKey> for X25519PublicKey {
    fn from(value: PublicKey) -> Self {
        Self(value)
    }
}

impl AsRef<PublicKey> for X25519PublicKey {
    fn as_ref(&self) -> &PublicKey {
        &self.0
    }
}

#[derive(Clone)]
pub struct X25519Secret {
    secret: Box<StaticSecret>,
    public: OnceLock<X25519PublicKey>,
}

impl X25519Secret {
    #[inline]
    pub(crate) fn dh(&self, public_key: &X25519PublicKey) -> SharedSecret {
        self.secret.diffie_hellman(public_key.as_ref())
    }

    /// Performs X25519 DH after verifying `public_key` is canonical and
    /// rejecting non-contributory (low-order) shared secrets.
    pub(crate) fn dh_checked(&self, public_key: &X25519PublicKey) -> Result<SharedSecret, Error> {
        public_key.validate()?;
        let shared = self.dh(public_key);
        if !shared.was_contributory() {
            return Err(Error::Crypto(
                "Non-contributory Diffie-Hellman output".to_string(),
            ));
        }
        
        Ok(shared)
    }

    pub(crate) fn public_key(&self) -> X25519PublicKey {
        *self
            .public
            .get_or_init(|| PublicKey::from(self.secret.as_ref()).into())
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        self.secret.as_bytes()
    }

    pub(crate) fn to_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }
}

impl From<[u8; 32]> for X25519Secret {
    fn from(bytes: [u8; 32]) -> Self {
        Self {
            secret: Box::new(StaticSecret::from(bytes)),
            public: OnceLock::new(),
        }
    }
}

impl From<Box<[u8; 32]>> for X25519Secret {
    fn from(mut bytes: Box<[u8; 32]>) -> Self {
        let secret = StaticSecret::from(*bytes);
        bytes.zeroize();
        Self {
            secret: Box::new(secret),
            public: OnceLock::new(),
        }
    }
}

impl AsRef<StaticSecret> for X25519Secret {
    fn as_ref(&self) -> &StaticSecret {
        &self.secret
    }
}

impl Zeroize for X25519Secret {
    fn zeroize(&mut self) {
        *self.secret = StaticSecret::from([0u8; 32]);
        self.public = OnceLock::new();
    }
}

impl ZeroizeOnDrop for X25519Secret {}

/// A validated public (encapsulation) key for ML-KEM-1024 key encapsulation.
///
/// Every instance has passed the FIPS 203 encapsulation-key validation check
/// (`validate_public_key`), ensuring its encoded polynomial coefficients are in
/// range before encapsulation.
#[derive(Clone)]
pub struct MlKem1024PublicKey(Box<mlkem1024::MlKem1024PublicKey>);

impl MlKem1024PublicKey {
    /// Parses and validates an ML-KEM-1024 public key from raw bytes.
    pub fn try_from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let array: [u8; ML_KEM_1024_PUBLIC_KEY_LEN] = bytes
            .try_into()
            .map_err(|_| Error::Crypto("Invalid ML-KEM-1024 public key length".to_string()))?;
        Self::try_from(array)
    }

    /// Returns the public key as a byte array reference.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; ML_KEM_1024_PUBLIC_KEY_LEN] {
        self.0.as_slice()
    }

    /// Returns the public key as an owned byte array.
    #[inline]
    pub fn to_bytes(&self) -> [u8; ML_KEM_1024_PUBLIC_KEY_LEN] {
        *self.0.as_slice()
    }

    /// Encapsulates a fresh 32-byte shared secret to this public key using
    /// caller-supplied randomness.
    pub(crate) fn encapsulate(
        &self,
        randomness: &mut [u8; libcrux_ml_kem::SHARED_SECRET_SIZE],
    ) -> (MlKem1024Ciphertext, MlKemSharedSecret) {
        let mut rand_copy = *randomness;
        randomness.zeroize();

        let (ciphertext, mut shared_secret) = mlkem1024::encapsulate(&self.0, rand_copy);
        rand_copy.zeroize();

        let secret = MlKemSharedSecret(Box::new(shared_secret));
        shared_secret.zeroize();

        (MlKem1024Ciphertext(Box::new(ciphertext)), secret)
    }
}

impl TryFrom<[u8; ML_KEM_1024_PUBLIC_KEY_LEN]> for MlKem1024PublicKey {
    type Error = Error;

    fn try_from(bytes: [u8; ML_KEM_1024_PUBLIC_KEY_LEN]) -> Result<Self, Self::Error> {
        let pk = Box::new(mlkem1024::MlKem1024PublicKey::from(bytes));
        if !mlkem1024::validate_public_key(&pk) {
            return Err(Error::Crypto(
                "Invalid ML-KEM-1024 public key encoding".to_string(),
            ));
        }
        Ok(Self(pk))
    }
}

impl TryFrom<&[u8]> for MlKem1024PublicKey {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::try_from_bytes(bytes)
    }
}

impl PartialEq for MlKem1024PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for MlKem1024PublicKey {}

impl fmt::Debug for MlKem1024PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("MlKem1024PublicKey")
            .field(&format_args!("{} bytes", ML_KEM_1024_PUBLIC_KEY_LEN))
            .finish()
    }
}

/// An ML-KEM-1024 ciphertext produced during key encapsulation.
#[derive(Clone)]
pub struct MlKem1024Ciphertext(Box<mlkem1024::MlKem1024Ciphertext>);

impl MlKem1024Ciphertext {
    /// Parses an ML-KEM-1024 ciphertext from raw bytes.
    pub fn try_from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let array: [u8; ML_KEM_1024_CIPHERTEXT_LEN] = bytes
            .try_into()
            .map_err(|_| Error::Crypto("Invalid ML-KEM-1024 ciphertext length".to_string()))?;
        Ok(Self::from(array))
    }

    /// Returns the ciphertext as a byte array reference.
    #[inline]
    pub fn as_bytes(&self) -> &[u8; ML_KEM_1024_CIPHERTEXT_LEN] {
        self.0.as_slice()
    }

    /// Returns the ciphertext as an owned byte array.
    #[inline]
    pub fn to_bytes(&self) -> [u8; ML_KEM_1024_CIPHERTEXT_LEN] {
        *self.0.as_slice()
    }
}

impl From<[u8; ML_KEM_1024_CIPHERTEXT_LEN]> for MlKem1024Ciphertext {
    fn from(bytes: [u8; ML_KEM_1024_CIPHERTEXT_LEN]) -> Self {
        Self(Box::new(mlkem1024::MlKem1024Ciphertext::from(bytes)))
    }
}

impl TryFrom<&[u8]> for MlKem1024Ciphertext {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        Self::try_from_bytes(bytes)
    }
}

impl PartialEq for MlKem1024Ciphertext {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for MlKem1024Ciphertext {}

impl fmt::Debug for MlKem1024Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("MlKem1024Ciphertext")
            .field(&format_args!("{} bytes", ML_KEM_1024_CIPHERTEXT_LEN))
            .finish()
    }
}

/// A 32-byte shared secret produced by ML-KEM-1024 encapsulation or decapsulation.
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct MlKemSharedSecret(Box<[u8; libcrux_ml_kem::SHARED_SECRET_SIZE]>);

impl MlKemSharedSecret {
    #[inline]
    pub(crate) fn as_bytes(&self) -> &[u8; libcrux_ml_kem::SHARED_SECRET_SIZE] {
        &self.0
    }
}

/// Seed-backed ML-KEM-1024 private key.
///
/// Storing the 64-byte FIPS 203 generation seed (`d || z`) instead of the
/// 3,168-byte expanded decapsulation key keeps pre-key storage compact and
/// ensures all expanded private key material is scrubbed immediately after each
/// operation.
#[derive(Clone)]
pub(crate) struct MlKem1024Secret {
    seed: Box<[u8; ML_KEM_1024_SEED_LEN]>,
    public: OnceLock<MlKem1024PublicKey>,
}

impl MlKem1024Secret {
    pub(crate) fn public_key(&self) -> MlKem1024PublicKey {
        self.public
            .get_or_init(|| {
                let mut seed_copy = *self.seed;
                let key_pair = mlkem1024::generate_key_pair(seed_copy);
                seed_copy.zeroize();

                let (mut sk, pk) = key_pair.into_parts();
                sk[0..].zeroize();

                MlKem1024PublicKey(Box::new(pk))
            })
            .clone()
    }

    pub(crate) fn decapsulate(&self, ciphertext: &MlKem1024Ciphertext) -> MlKemSharedSecret {
        let mut seed_copy = *self.seed;
        let key_pair = mlkem1024::generate_key_pair(seed_copy);
        seed_copy.zeroize();

        let (mut sk, _pk) = key_pair.into_parts();
        let mut shared_secret = mlkem1024::decapsulate(&sk, &ciphertext.0);
        sk[0..].zeroize();

        let secret = MlKemSharedSecret(Box::new(shared_secret));
        shared_secret.zeroize();

        secret
    }

    #[inline]
    pub(crate) fn seed_bytes(&self) -> &[u8; ML_KEM_1024_SEED_LEN] {
        &self.seed
    }
}

impl From<[u8; ML_KEM_1024_SEED_LEN]> for MlKem1024Secret {
    fn from(mut seed: [u8; ML_KEM_1024_SEED_LEN]) -> Self {
        let boxed = Box::new(seed);
        seed.zeroize();
        Self {
            seed: boxed,
            public: OnceLock::new(),
        }
    }
}

impl From<Box<[u8; ML_KEM_1024_SEED_LEN]>> for MlKem1024Secret {
    fn from(seed: Box<[u8; ML_KEM_1024_SEED_LEN]>) -> Self {
        Self {
            seed,
            public: OnceLock::new(),
        }
    }
}

impl Zeroize for MlKem1024Secret {
    fn zeroize(&mut self) {
        self.seed.zeroize();
        self.public = OnceLock::new();
    }
}

impl Drop for MlKem1024Secret {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for MlKem1024Secret {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_secret_zeroize_clears_key_material() {
        let mut secret = X25519Secret::from([7u8; 32]);
        assert_eq!(secret.as_bytes(), &[7u8; 32]);

        secret.zeroize();

        assert_eq!(
            secret.as_bytes(),
            &[0u8; 32],
            "zeroize must clear the secret bytes"
        );
    }

    #[test]
    fn test_cached_public_key_matches_uncached_derivation() {
        let secret = X25519Secret::from([11u8; 32]);
        let expected = PublicKey::from(secret.as_ref());

        // First call populates the cache, later calls must return the same value.
        assert_eq!(secret.public_key().as_bytes(), expected.as_bytes());
        assert_eq!(secret.public_key().as_bytes(), expected.as_bytes());

        // A clone carries the cache but represents the same secret.
        let cloned = secret.clone();
        assert_eq!(cloned.public_key().as_bytes(), expected.as_bytes());
    }

    #[test]
    fn test_zeroize_drops_cached_public_key() {
        let mut secret = X25519Secret::from([11u8; 32]);
        let before = secret.public_key().to_bytes();

        secret.zeroize();

        let after = secret.public_key().to_bytes();
        assert_ne!(before, after, "stale public key survived zeroize");
        assert_eq!(
            after,
            PublicKey::from(secret.as_ref()).to_bytes(),
            "public key must match the zeroized secret"
        );
    }

    #[test]
    fn test_ml_kem_1024_round_trip() {
        let secret = MlKem1024Secret::from([42u8; ML_KEM_1024_SEED_LEN]);
        let public = secret.public_key();
        let reparsed = MlKem1024PublicKey::try_from_bytes(public.as_bytes()).unwrap();
        assert_eq!(public, reparsed);

        let mut rand = [9u8; 32];
        let (ciphertext, sender_ss) = reparsed.encapsulate(&mut rand);
        assert_eq!(rand, [0u8; 32], "encapsulate must wipe caller randomness");
        let receiver_ss = secret.decapsulate(&ciphertext);

        assert_eq!(sender_ss.as_bytes(), receiver_ss.as_bytes());
    }

    #[test]
    fn test_ml_kem_1024_rejects_invalid_public_key_encoding() {
        // All-0xFF bytes encode 12-bit coefficients of 4095 >= q (3329).
        let invalid = [0xFFu8; ML_KEM_1024_PUBLIC_KEY_LEN];
        assert!(MlKem1024PublicKey::try_from(invalid).is_err());

        // Wrong lengths are rejected.
        assert!(MlKem1024PublicKey::try_from_bytes(&[0u8; 32]).is_err());
        assert!(MlKem1024Ciphertext::try_from_bytes(&[0u8; 32]).is_err());
    }

    #[test]
    fn test_ml_kem_1024_zeroize_clears_seed_and_cache() {
        let mut secret = MlKem1024Secret::from([19u8; ML_KEM_1024_SEED_LEN]);
        let before = secret.public_key();

        secret.zeroize();

        assert_eq!(secret.seed_bytes(), &[0u8; ML_KEM_1024_SEED_LEN]);
        let after = secret.public_key();
        assert_ne!(before, after, "stale ML-KEM public key survived zeroize");
    }

    #[test]
    fn test_x25519_canonical_and_low_order_validation() {
        let secret = X25519Secret::from([13u8; 32]);
        let valid_pub = secret.public_key();
        assert!(valid_pub.is_canonical());
        assert!(valid_pub.validate().is_ok());

        // Top bit flipped (RFC 7748 masks bit 255) must be rejected.
        let mut flipped = valid_pub.to_bytes();
        flipped[31] |= 0x80;
        let flipped_key = X25519PublicKey::from(flipped);
        assert!(!flipped_key.is_canonical());
        assert!(flipped_key.validate().is_err());
        assert!(secret.dh_checked(&flipped_key).is_err());

        // Boundary around p = 2^255 - 19:
        // p - 1 = [0xEC, 0xFF, ..., 0xFF, 0x7F] is canonical.
        let mut p_minus_1 = [0xFFu8; 32];
        p_minus_1[0] = 0xEC;
        p_minus_1[31] = 0x7F;
        assert!(X25519PublicKey::from(p_minus_1).is_canonical());

        // p = [0xED, 0xFF, ..., 0xFF, 0x7F] and p + 1 are non-canonical.
        let mut p = [0xFFu8; 32];
        p[0] = 0xED;
        p[31] = 0x7F;
        assert!(!X25519PublicKey::from(p).is_canonical());
        assert!(X25519PublicKey::try_from_bytes(&p).is_err());

        let mut p_plus_1 = p;
        p_plus_1[0] = 0xEE;
        assert!(!X25519PublicKey::from(p_plus_1).is_canonical());

        // All-zero and known Curve25519 low-order points must be rejected.
        let low_order_points: [[u8; 32]; 4] = [
            [0u8; 32],
            [
                1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0,
            ],
            [
                0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
                0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
                0x5f, 0x49, 0xb8, 0x00,
            ],
            [
                0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83,
                0xef, 0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd,
                0xd0, 0x9f, 0x11, 0x57,
            ],
        ];
        for point in low_order_points {
            assert!(
                secret.dh_checked(&X25519PublicKey::from(point)).is_err(),
                "low-order X25519 point must be rejected"
            );
        }
    }
}
