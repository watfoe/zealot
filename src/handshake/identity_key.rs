use crate::{Error, X25519PublicKey, X25519Secret};
use ed25519_dalek::ed25519::SignatureBytes;
use ed25519_dalek::{SecretKey, Signature, Signer, SigningKey, VerifyingKey, ed25519};
use rand::TryRng;
use rand::rngs::SysRng;
use sha2::{Digest, Sha512};
use x25519_dalek::SharedSecret;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Domain tag for the static signature binding an account's Ed25519 signing
/// key to its X25519 Diffie-Hellman identity key.
const IDENTITY_BINDING_DOMAIN: &[u8] = b"Zealot-Identity-Binding-v1";

fn identity_binding_digest(dh_public: &X25519PublicKey) -> [u8; 64] {
    let mut hasher = Sha512::new();
    hasher.update(IDENTITY_BINDING_DOMAIN);
    hasher.update(dh_public.as_bytes());
    hasher.finalize().into()
}

/// The public half of an [`IdentityKey`], carrying a self-signature from the
/// Ed25519 signing key over the static X25519 identity key.
///
/// Because the signature covers only the account's own static X25519 public
/// key (never an ephemeral key or session transcript), it binds the two
/// identity halves without compromising message plausible deniability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityKeyPublic {
    /// Public X25519 key for Diffie-Hellman key agreement.
    pub dh_public: X25519PublicKey,
    /// Public Ed25519 key for verifying pre-keys and this identity binding.
    pub signing_public: VerifyingKey,
    /// Ed25519 signature by `signing_public` over `dh_public`.
    pub binding_signature: Signature,
}

impl IdentityKeyPublic {
    /// Serializes this public identity to a 128-byte array.
    ///
    /// The layout is:
    /// - `0..32`: X25519 public key (`dh_public`)
    /// - `32..64`: Ed25519 verifying key (`signing_public`)
    /// - `64..128`: Ed25519 binding signature (`binding_signature`)
    pub fn to_bytes(&self) -> [u8; 128] {
        let mut bytes = [0u8; 128];
        bytes[0..32].copy_from_slice(self.dh_public.as_bytes());
        bytes[32..64].copy_from_slice(self.signing_public.as_bytes());
        bytes[64..128].copy_from_slice(&self.binding_signature.to_bytes());
        bytes
    }

    /// Deserializes a public identity from a 128-byte slice, validating the
    /// X25519 canonical encoding and the Ed25519 verifying key.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::try_from(bytes)
    }

    /// Verifies that `dh_public` is canonical and non-zero, and that
    /// `signing_public` signed `dh_public` under the identity-binding domain.
    pub fn verify(&self) -> Result<(), Error> {
        self.dh_public.validate()?;
        let digest = identity_binding_digest(&self.dh_public);
        self.signing_public
            .verify_strict(&digest, &self.binding_signature)
            .map_err(|err| Error::Identity(err.to_string()))
    }
}

impl TryFrom<[u8; 128]> for IdentityKeyPublic {
    type Error = Error;

    /// Deserializes a public identity from a 128-byte array, validating the
    /// X25519 canonical encoding and the Ed25519 verifying key.
    fn try_from(bytes: [u8; 128]) -> Result<Self, Self::Error> {
        let dh_public = X25519PublicKey::try_from(&bytes[0..32])?;

        let mut signing_bytes = [0u8; 32];
        signing_bytes.copy_from_slice(&bytes[32..64]);
        let signing_public = VerifyingKey::from_bytes(&signing_bytes)
            .map_err(|err| Error::Serde(err.to_string()))?;

        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&bytes[64..128]);
        let binding_signature = Signature::from_bytes(&SignatureBytes::from(sig_bytes));

        Ok(Self {
            dh_public,
            signing_public,
            binding_signature,
        })
    }
}

impl TryFrom<&[u8]> for IdentityKeyPublic {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let array: [u8; 128] = bytes
            .try_into()
            .map_err(|_| Error::Serde("Invalid public identity length".to_string()))?;
        Self::try_from(array)
    }
}

/// Generates `N` cryptographically secure random bytes, reporting a failure of
/// the operating system's random number generator as [`Error::Random`].
pub(crate) fn try_generate_random_bytes<const N: usize>() -> Result<Box<[u8; N]>, Error> {
    let mut bytes = Box::new([0u8; N]);
    SysRng
        .try_fill_bytes(bytes.as_mut_slice())
        .map_err(|_| Error::Random)?;
    Ok(bytes)
}

/// Generates `N` cryptographically secure random bytes.
///
/// # Panics
///
/// Panics if the operating system's random number generator fails. This is
/// only used by constructors whose signatures are infallible; anything that
/// handles data from the network uses [`try_generate_random_bytes`] instead.
#[expect(
    clippy::expect_used,
    reason = "key generation cannot continue without the OS random number generator, and these constructors are infallible"
)]
pub(crate) fn generate_random_bytes<const N: usize>() -> Box<[u8; N]> {
    try_generate_random_bytes().expect("Zealot: Random number generator should not fail")
}

/// Generates a cryptographically secure random 32-byte seed, reporting a
/// failure of the operating system's random number generator as
/// [`Error::Random`].
pub(crate) fn try_generate_random_seed() -> Result<Box<[u8; 32]>, Error> {
    try_generate_random_bytes::<32>()
}

/// Generates a cryptographically secure random 32-byte seed.
pub(crate) fn generate_random_seed() -> Box<[u8; 32]> {
    generate_random_bytes::<32>()
}

/// Long-term identity key pair that combines signing and key agreement capabilities.
///
/// An `IdentityKey` contains an independent Ed25519 signing key for
/// authentication and an X25519 key for Diffie-Hellman key agreement. The
/// Ed25519 key signs the static X25519 public key (see [`Self::public`]) so
/// peers can verify that both halves belong to the same identity.
pub struct IdentityKey {
    signing_key: Box<SigningKey>,
    dh_key: X25519Secret,
}

impl IdentityKey {
    /// Creates a new identity key with independently generated signing and DH components.
    pub fn new() -> Self {
        let mut signing_seed = generate_random_seed();
        let signing_key = Box::new(SigningKey::from(SecretKey::from(*signing_seed)));
        signing_seed.zeroize();

        let dh_seed = generate_random_seed();
        let dh_key = X25519Secret::from(dh_seed);

        Self {
            signing_key,
            dh_key,
        }
    }

    /// Signs a message using the Ed25519 signing key.
    #[inline]
    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }

    /// Verifies a signature using this identity's public key.
    pub fn verify(&self, message: &[u8], signature: &Signature) -> Result<(), ed25519::Error> {
        let verifying_key = self.signing_key.verifying_key();
        verifying_key.verify_strict(message, signature)
    }

    /// Returns the public Ed25519 signing key for this identity.
    #[inline]
    pub fn signing_key_public(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Returns the public X25519 key for Diffie-Hellman operations.
    #[inline]
    pub fn dh_key_public(&self) -> X25519PublicKey {
        self.dh_key.public_key()
    }

    /// Signs this identity's static X25519 public key with its Ed25519 signing key.
    pub fn binding_signature(&self) -> Signature {
        let digest = identity_binding_digest(&self.dh_key_public());
        self.sign(&digest)
    }

    /// Returns the self-certified public identity combining both public keys
    /// and their binding signature.
    pub fn public(&self) -> IdentityKeyPublic {
        let dh_public = self.dh_key_public();
        let digest = identity_binding_digest(&dh_public);
        IdentityKeyPublic {
            dh_public,
            signing_public: self.signing_key_public(),
            binding_signature: self.sign(&digest),
        }
    }

    /// Performs Diffie-Hellman key agreement with another party's public key.
    #[inline]
    pub fn dh(&self, public_key: &X25519PublicKey) -> SharedSecret {
        self.dh_key.dh(public_key)
    }

    /// Performs validated X25519 Diffie-Hellman, rejecting non-canonical and
    /// low-order peer public keys.
    pub(crate) fn dh_checked(&self, public_key: &X25519PublicKey) -> Result<SharedSecret, Error> {
        self.dh_key.dh_checked(public_key)
    }

    /// Serializes the identity key to a 64-byte array.
    ///
    /// The first 32 bytes contain the Ed25519 private key,
    /// and the last 32 bytes contain the X25519 private key.
    pub fn to_bytes(&self) -> [u8; 64] {
        let mut bytes = [0u8; 64];
        bytes[0..32].copy_from_slice(self.signing_key.as_bytes().as_slice());
        bytes[32..64].copy_from_slice(self.dh_key.as_bytes());

        bytes
    }
}

impl Default for IdentityKey {
    fn default() -> Self {
        Self::new()
    }
}

impl From<[u8; 64]> for IdentityKey {
    /// Deserializes an identity key from a 64-byte array.
    fn from(mut bytes: [u8; 64]) -> Self {
        let mut private_sk_bytes = Box::new([0u8; 32]);
        private_sk_bytes.copy_from_slice(&bytes[0..32]);
        let signing_key_private = SecretKey::from(*private_sk_bytes);
        let signing_key = Box::new(SigningKey::from_bytes(&signing_key_private));
        private_sk_bytes.zeroize();

        let mut private_dh_bytes = Box::new([0u8; 32]);
        private_dh_bytes.copy_from_slice(&bytes[32..64]);
        let dh_key = X25519Secret::from(private_dh_bytes);

        bytes.zeroize();

        Self {
            signing_key,
            dh_key,
        }
    }
}

impl Zeroize for IdentityKey {
    fn zeroize(&mut self) {
        *self.signing_key = SigningKey::from_bytes(&SecretKey::from([0u8; 32]));
        self.dh_key.zeroize();
    }
}

impl Drop for IdentityKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for IdentityKey {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signing_and_verification() {
        let identity_key = IdentityKey::new();
        let message = b"This is a test message";

        let signature = identity_key.sign(message);
        assert!(identity_key.verify(message, &signature).is_ok());

        let modified_message = b"This is a modified message";
        assert!(identity_key.verify(modified_message, &signature).is_err());
    }

    #[test]
    fn test_signing_and_dh_keys_have_independent_secrets() {
        let identity_key = IdentityKey::new();
        assert_ne!(
            identity_key.signing_key.as_bytes(),
            identity_key.dh_key.as_bytes(),
            "Ed25519 signing seed and X25519 secret must be generated independently"
        );
    }

    #[test]
    fn test_identity_binding_verification() {
        let alice = IdentityKey::new();
        let mallory = IdentityKey::new();

        let alice_pub = alice.public();
        assert!(alice_pub.verify().is_ok());

        // Pairing Mallory's X25519 key with Alice's Ed25519 key fails binding verification.
        let spoofed_dh = IdentityKeyPublic {
            dh_public: mallory.dh_key_public(),
            signing_public: alice_pub.signing_public,
            binding_signature: alice_pub.binding_signature,
        };
        assert!(spoofed_dh.verify().is_err());

        // Even with Mallory's own signature over Mallory's DH key, Alice's verifying key rejects it.
        let spoofed_sig = IdentityKeyPublic {
            dh_public: mallory.dh_key_public(),
            signing_public: alice_pub.signing_public,
            binding_signature: mallory.binding_signature(),
        };
        assert!(spoofed_sig.verify().is_err());
    }

    #[test]
    fn test_identity_key_public_to_bytes_and_try_from() {
        let alice = IdentityKey::new();
        let original = alice.public();

        let bytes: [u8; 128] = original.to_bytes();
        assert_eq!(&bytes[0..32], original.dh_public.as_bytes());
        assert_eq!(&bytes[32..64], original.signing_public.as_bytes());
        assert_eq!(&bytes[64..128], &original.binding_signature.to_bytes());

        let parsed = IdentityKeyPublic::try_from(bytes).unwrap();
        assert_eq!(parsed, original);
        assert!(parsed.verify().is_ok());

        let parsed_slice = IdentityKeyPublic::try_from(bytes.as_slice()).unwrap();
        assert_eq!(parsed_slice, original);

        // Wrong slice length rejected.
        assert!(IdentityKeyPublic::try_from(&bytes[..127]).is_err());

        // Non-canonical X25519 key (top bit set) rejected.
        let mut non_canonical = bytes;
        non_canonical[31] |= 0x80;
        assert!(IdentityKeyPublic::try_from(non_canonical).is_err());

        // All-zero X25519 key rejected.
        let mut all_zero_dh = bytes;
        all_zero_dh[0..32].fill(0);
        assert!(IdentityKeyPublic::try_from(all_zero_dh).is_err());
    }

    #[test]
    fn test_serialization_deserialization() {
        let original_key = IdentityKey::new();
        let serialized = original_key.to_bytes();

        assert_eq!(serialized.len(), 64);

        let deserialized_key = IdentityKey::from(serialized);

        assert_eq!(
            original_key.signing_key.as_bytes(),
            deserialized_key.signing_key.as_bytes()
        );
        assert_eq!(
            original_key.dh_key.as_bytes(),
            deserialized_key.dh_key.as_bytes()
        );
    }
}
