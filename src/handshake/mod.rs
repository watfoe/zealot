mod identity_key;
pub use identity_key::*;
mod one_time_pre_key;
pub use one_time_pre_key::*;
mod pre_key;
pub use pre_key::*;

use crate::types::MlKemSharedSecret;
use crate::{Error, MlKem1024Ciphertext, X25519PublicKey, X25519Secret};
use ed25519_dalek::VerifyingKey;
use hkdf::Hkdf;
use sha2::Sha512;
use x25519_dalek::SharedSecret;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Parameter suffix appended to the application protocol info in the HKDF-SHA512
/// key derivation, following Signal's PQXDH specification.
const HANDSHAKE_KDF_PARAMS: &[u8] = b"_CURVE25519_SHA-512_ML-KEM-1024";

/// A shared secret derived from the hybrid PQXDH handshake.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HandshakeSharedSecret(pub(crate) Box<[u8; 32]>);

/// The result of a handshake initiated by Alice.
///
/// Contains the derived shared secret along with Alice's ephemeral X25519
/// public key and ML-KEM-1024 ciphertext that must be transmitted to Bob.
pub struct HandshakeInitializationResult {
    shared_secret: HandshakeSharedSecret,
    ephemeral_public: X25519PublicKey,
    kem_ciphertext: MlKem1024Ciphertext,
}

impl HandshakeInitializationResult {
    /// Returns the ephemeral X25519 public key that needs to be sent to the responder.
    pub fn ephemeral_public(&self) -> X25519PublicKey {
        self.ephemeral_public
    }

    /// Returns the ML-KEM-1024 ciphertext that needs to be sent to the responder.
    pub fn kem_ciphertext(&self) -> &MlKem1024Ciphertext {
        &self.kem_ciphertext
    }

    /// Consumes the result and returns all three outputs.
    pub fn into_parts(self) -> (HandshakeSharedSecret, X25519PublicKey, MlKem1024Ciphertext) {
        (
            self.shared_secret,
            self.ephemeral_public,
            self.kem_ciphertext,
        )
    }

    /// Consumes the result and returns only the shared secret.
    pub fn shared_secret(self) -> HandshakeSharedSecret {
        self.shared_secret
    }
}

/// Raw wire-level components of a public pre-key:
/// `(id, x25519_public, ml_kem_1024_public, ed25519_signature)`.
pub type PreKeyBytes<'a> = (u32, [u8; 32], &'a [u8], [u8; 64]);

/// A peer's public pre-key bundle used to initiate an asynchronous session.
///
/// Contains all the public key material needed to run the hybrid PQXDH
/// handshake with an offline responder:
/// - Self-certified public identity (`IdentityKeyPublic`, binding Ed25519 to X25519)
/// - Signed pre-key (X25519 + last-resort ML-KEM-1024, signed by the identity key)
/// - Optional one-time pre-key (X25519 + one-time ML-KEM-1024, signed by the identity key)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreKeyBundle {
    pub(crate) identity: IdentityKeyPublic,
    pub(crate) spk: SignedPreKeyPublic,
    pub(crate) otpk: Option<OneTimePreKeyPublic>,
}

impl PreKeyBundle {
    /// Creates a pre-key bundle from validated key components.
    pub fn new(
        identity: IdentityKeyPublic,
        spk: SignedPreKeyPublic,
        otpk: Option<OneTimePreKeyPublic>,
    ) -> Self {
        Self {
            identity,
            spk,
            otpk,
        }
    }

    /// Creates a pre-key bundle from raw byte arrays and slices, validating
    /// canonical X25519 keys, the Ed25519 verifying key, and ML-KEM-1024 public
    /// key encodings.
    pub fn try_from_bytes(
        identity: IdentityKeyBytes,
        spk: PreKeyBytes<'_>,
        otpk: Option<PreKeyBytes<'_>>,
    ) -> Result<Self, Error> {
        let identity = IdentityKeyPublic::try_from_bytes(identity.0, identity.1, identity.2)?;
        let spk = SignedPreKeyPublic::try_from_bytes(spk.0, spk.1, spk.2, spk.3)?;
        let otpk = otpk
            .map(|(id, dh, kem, sig)| OneTimePreKeyPublic::try_from_bytes(id, dh, kem, sig))
            .transpose()?;

        Ok(Self {
            identity,
            spk,
            otpk,
        })
    }

    /// Verifies the bundle's identity binding and pre-key signatures.
    ///
    /// Verifies:
    /// 1. The peer's Ed25519 identity key signed their static X25519 identity key
    /// 2. The signed pre-key signature (and canonical X25519 encoding)
    /// 3. If present, the one-time pre-key signature (and canonical X25519 encoding)
    pub fn verify(&self) -> Result<(), Error> {
        self.identity.verify()?;
        self.spk.verify(&self.identity.signing_public)?;
        if let Some(ref otpk) = self.otpk {
            otpk.verify(&self.identity.signing_public)?;
        }
        Ok(())
    }

    /// Returns the self-certified public identity from this bundle.
    #[inline]
    pub fn identity(&self) -> IdentityKeyPublic {
        self.identity
    }

    /// Returns the public signed pre-key from this bundle.
    #[inline]
    pub fn spk(&self) -> &SignedPreKeyPublic {
        &self.spk
    }

    /// Returns the public identity key for DH operations.
    #[inline]
    pub fn ik_public(&self) -> X25519PublicKey {
        self.identity.dh_public
    }

    /// Returns the public verification key for the identity.
    #[inline]
    pub fn signing_key_public(&self) -> VerifyingKey {
        self.identity.signing_public
    }

    /// Returns the optional one-time pre-key from this bundle.
    #[inline]
    pub fn otpk(&self) -> Option<&OneTimePreKeyPublic> {
        self.otpk.as_ref()
    }
}

/// Hybrid post-quantum key agreement implementing Signal's PQXDH protocol.
///
/// Combines classical X25519 Diffie-Hellman (`DH1`–`DH3`, plus `DH4` when a
/// one-time pre-key is available) with ML-KEM-1024 key encapsulation (`SS`,
/// encapsulated to the one-time pre-key or falling back to the last-resort
/// signed pre-key) and derives a 32-byte shared secret via HKDF-SHA512.
pub struct Handshake {
    info: Vec<u8>,
}

impl Handshake {
    /// Creates a new handshake instance bound to the given application info.
    ///
    /// The KDF info string concatenates `info` with the PQXDH parameter tag
    /// `_CURVE25519_SHA-512_ML-KEM-1024`, ensuring domain separation across
    /// applications and cryptographic parameter sets.
    pub fn new(info: &[u8]) -> Self {
        let mut full_info = Vec::with_capacity(info.len() + HANDSHAKE_KDF_PARAMS.len());
        full_info.extend_from_slice(info);
        full_info.extend_from_slice(HANDSHAKE_KDF_PARAMS);
        Self { info: full_info }
    }

    /// Initiates key agreement with a responder's pre-key bundle (Alice's side).
    ///
    /// 1. Verifies Bob's identity binding, signed pre-key, and optional one-time pre-key
    /// 2. Generates an ephemeral X25519 key pair and ML-KEM encapsulation randomness
    /// 3. Computes validated `DH1`–`DH3` (and `DH4` if a one-time pre-key is present)
    /// 4. Encapsulates an ML-KEM-1024 shared secret to Bob's one-time pre-key,
    ///    or falls back to Bob's last-resort signed pre-key when the pool is exhausted
    /// 5. Derives the hybrid shared secret via HKDF-SHA512
    pub fn initiate_for_alice(
        &self,
        a_ik: &IdentityKey,
        b_bundle: &PreKeyBundle,
    ) -> Result<HandshakeInitializationResult, Error> {
        let dh_seed = try_generate_random_seed()?;
        let mut kem_randomness = try_generate_random_seed()?;
        self.initiate_for_alice_with_randomness(a_ik, b_bundle, dh_seed, &mut kem_randomness)
    }

    fn initiate_for_alice_with_randomness(
        &self,
        a_ik: &IdentityKey,
        b_bundle: &PreKeyBundle,
        dh_seed: Box<[u8; 32]>,
        kem_randomness: &mut [u8; 32],
    ) -> Result<HandshakeInitializationResult, Error> {
        b_bundle
            .verify()
            .map_err(|_| Error::PreKey("Failed to verify pre-key bundle".to_string()))?;

        let a_ephemeral = X25519Secret::from(dh_seed);

        // DH1 = DH(IKa, SPKb)
        let dh1 = a_ik.dh_checked(&b_bundle.spk().dh_public)?;
        // DH2 = DH(EKa, IKb)
        let dh2 = a_ephemeral.dh_checked(&b_bundle.ik_public())?;
        // DH3 = DH(EKa, SPKb)
        let dh3 = a_ephemeral.dh_checked(&b_bundle.spk().dh_public)?;

        // When a one-time pre-key is present, use both its X25519 (DH4) and
        // ML-KEM-1024 halves; otherwise omit DH4 and encapsulate to the
        // signed pre-key's last-resort ML-KEM-1024 key.
        let (dh4_opt, kem_ciphertext, kem_shared_secret) = match b_bundle.otpk() {
            Some(otpk) => {
                let dh4 = a_ephemeral.dh_checked(&otpk.dh_public)?;
                let (ct, ss) = otpk.kem_public.encapsulate(kem_randomness);
                (Some(dh4), ct, ss)
            }
            None => {
                let (ct, ss) = b_bundle.spk().kem_public.encapsulate(kem_randomness);
                (None, ct, ss)
            }
        };

        let shared_secret =
            self.calculate_shared_secret(dh1, dh2, dh3, dh4_opt, kem_shared_secret)?;

        Ok(HandshakeInitializationResult {
            shared_secret,
            ephemeral_public: a_ephemeral.public_key(),
            kem_ciphertext,
        })
    }

    /// Processes an initiation from the initiator (Bob's side).
    ///
    /// Borrows `b_otpk` rather than consuming it so the caller can verify and
    /// decrypt the initial application message before deleting the one-time
    /// pre-key.
    pub fn initiate_for_bob(
        &self,
        b_ik: &IdentityKey,
        b_spk: &SignedPreKey,
        b_otpk: Option<&OneTimePreKey>,
        a_identity: &IdentityKeyPublic,
        a_ephemeral_public: &X25519PublicKey,
        kem_ciphertext: &MlKem1024Ciphertext,
    ) -> Result<HandshakeSharedSecret, Error> {
        a_identity.verify()?;
        a_ephemeral_public.validate()?;

        // DH1 = DH(SPKb, IKa)
        let dh1 = b_spk.dh_checked(&a_identity.dh_public)?;
        // DH2 = DH(IKb, EKa)
        let dh2 = b_ik.dh_checked(a_ephemeral_public)?;
        // DH3 = DH(SPKb, EKa)
        let dh3 = b_spk.dh_checked(a_ephemeral_public)?;

        let (dh4_opt, kem_shared_secret) = match b_otpk {
            Some(otpk) => {
                let (dh4, ss) = otpk.agree_ref(a_ephemeral_public, kem_ciphertext)?;
                (Some(dh4), ss)
            }
            None => {
                let ss = b_spk.decapsulate(kem_ciphertext);
                (None, ss)
            }
        };

        self.calculate_shared_secret(dh1, dh2, dh3, dh4_opt, kem_shared_secret)
    }

    fn calculate_shared_secret(
        &self,
        dh1: SharedSecret,
        dh2: SharedSecret,
        dh3: SharedSecret,
        dh4: Option<SharedSecret>,
        kem_shared_secret: MlKemSharedSecret,
    ) -> Result<HandshakeSharedSecret, Error> {
        // 32 bytes of 0xFF for X25519 per Signal's PQXDH specification.
        const F: [u8; 32] = [0xFF; 32];
        // Zero salt with length equal to the SHA-512 hash output length (64 bytes).
        const SALT: [u8; 64] = [0u8; 64];

        // F (32) + DH1 (32) + DH2 (32) + DH3 (32) + optional DH4 (32) + SS (32)
        let capacity = 32 + 32 + 32 + 32 + if dh4.is_some() { 32 } else { 0 } + 32;

        // IKM = F || DH1 || DH2 || DH3 || [DH4] || SS
        let mut key_material = Vec::with_capacity(capacity);
        key_material.extend_from_slice(&F);
        key_material.extend_from_slice(dh1.as_bytes());
        key_material.extend_from_slice(dh2.as_bytes());
        key_material.extend_from_slice(dh3.as_bytes());
        if let Some(dh4_secret) = dh4 {
            key_material.extend_from_slice(dh4_secret.as_bytes());
        }
        key_material.extend_from_slice(kem_shared_secret.as_bytes());

        let hkdf = Hkdf::<Sha512>::new(Some(&SALT), &key_material);
        key_material.zeroize();

        let mut shared_secret = Box::new([0u8; 32]);
        hkdf.expand(&self.info, shared_secret.as_mut_slice())
            .map_err(|_| Error::Crypto("HKDF expansion failed".to_string()))?;

        Ok(HandshakeSharedSecret(shared_secret))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handshake_key_agreement_with_otpk() {
        let a_ik = IdentityKey::new();
        let b_ik = IdentityKey::new();
        let b_spk = SignedPreKey::new(1);
        let b_otpk = OneTimePreKey::new(1);

        let b_bundle = PreKeyBundle::new(
            b_ik.public(),
            b_spk.public(&b_ik),
            Some(b_otpk.public(&b_ik)),
        );
        assert!(b_bundle.verify().is_ok());

        // Different protocol infos produce different shared secrets.
        let hs1 = Handshake::new(b"Protocol-Info-1");
        let a_result_1 = hs1.initiate_for_alice(&a_ik, &b_bundle).unwrap();
        let hs2 = Handshake::new(b"Protocol-Info-2");
        let a_result_2 = hs2.initiate_for_alice(&a_ik, &b_bundle).unwrap();
        assert_ne!(a_result_1.shared_secret.0, a_result_2.shared_secret.0);

        let hs = Handshake::new(b"Test-Protocol-Info");
        let a_result = hs.initiate_for_alice(&a_ik, &b_bundle).unwrap();

        let b_secret = hs
            .initiate_for_bob(
                &b_ik,
                &b_spk,
                Some(&b_otpk),
                &a_ik.public(),
                &a_result.ephemeral_public(),
                a_result.kem_ciphertext(),
            )
            .unwrap();

        assert_eq!(a_result.shared_secret.0, b_secret.0);
    }

    #[test]
    fn test_handshake_agreement_without_otpk_uses_last_resort_kem() {
        let a_ik = IdentityKey::new();
        let b_ik = IdentityKey::new();
        let b_spk = SignedPreKey::new(1);

        let b_bundle = PreKeyBundle::new(b_ik.public(), b_spk.public(&b_ik), None);
        assert!(b_bundle.verify().is_ok());

        let hs = Handshake::new(b"Test-Protocol-Info");
        let a_result = hs.initiate_for_alice(&a_ik, &b_bundle).unwrap();

        let b_secret = hs
            .initiate_for_bob(
                &b_ik,
                &b_spk,
                None,
                &a_ik.public(),
                &a_result.ephemeral_public(),
                a_result.kem_ciphertext(),
            )
            .unwrap();

        assert_eq!(a_result.shared_secret.0, b_secret.0);
    }

    #[test]
    fn test_bundle_verification_rejects_mismatched_and_cross_type_signatures() {
        let b_ik = IdentityKey::new();
        let other_ik = IdentityKey::new();
        let b_spk = SignedPreKey::new(1);
        let b_otpk = OneTimePreKey::new(1);

        // Mixing Bob's X25519 identity key with another account's Ed25519 signing key fails.
        let mixed_identity = IdentityKeyPublic {
            dh_public: b_ik.dh_key_public(),
            signing_public: other_ik.signing_key_public(),
            binding_signature: other_ik.binding_signature(),
        };
        let bad_binding = PreKeyBundle::new(mixed_identity, b_spk.public(&other_ik), None);
        assert!(bad_binding.verify().is_err());

        // Valid identity + SPK, but OTPK signed by another identity.
        let bad_otpk_sig = PreKeyBundle::new(
            b_ik.public(),
            b_spk.public(&b_ik),
            Some(b_otpk.public(&other_ik)),
        );
        assert!(bad_otpk_sig.verify().is_err());

        // Replaying an SPK's fields + signature as an OTPK fails domain separation.
        let spk_pub = b_spk.public(&b_ik);
        let spoofed_otpk = OneTimePreKeyPublic {
            id: spk_pub.id,
            dh_public: spk_pub.dh_public,
            kem_public: spk_pub.kem_public.clone(),
            signature: spk_pub.signature,
        };
        let cross_type = PreKeyBundle::new(b_ik.public(), spk_pub, Some(spoofed_otpk));
        assert!(cross_type.verify().is_err());
    }

    #[test]
    fn test_tampered_kem_ciphertext_produces_different_shared_secret() {
        let a_ik = IdentityKey::new();
        let b_ik = IdentityKey::new();
        let b_spk = SignedPreKey::new(1);
        let b_otpk = OneTimePreKey::new(1);

        let b_bundle = PreKeyBundle::new(
            b_ik.public(),
            b_spk.public(&b_ik),
            Some(b_otpk.public(&b_ik)),
        );

        let hs = Handshake::new(b"Test-Protocol-Info");
        let a_result = hs.initiate_for_alice(&a_ik, &b_bundle).unwrap();

        let mut tampered_bytes = a_result.kem_ciphertext().to_bytes();
        tampered_bytes[0] ^= 0xFF;
        let tampered_ct = MlKem1024Ciphertext::from(tampered_bytes);

        let b_secret = hs
            .initiate_for_bob(
                &b_ik,
                &b_spk,
                Some(&b_otpk),
                &a_ik.public(),
                &a_result.ephemeral_public(),
                &tampered_ct,
            )
            .unwrap();

        assert_ne!(
            a_result.shared_secret.0, b_secret.0,
            "ML-KEM implicit rejection must prevent deriving the same shared secret"
        );
    }

    #[test]
    fn test_bob_rejects_non_canonical_and_all_zero_ephemeral_keys() {
        let a_ik = IdentityKey::new();
        let b_ik = IdentityKey::new();
        let b_spk = SignedPreKey::new(1);

        let b_bundle = PreKeyBundle::new(b_ik.public(), b_spk.public(&b_ik), None);
        let hs = Handshake::new(b"Test-Protocol-Info");
        let a_result = hs.initiate_for_alice(&a_ik, &b_bundle).unwrap();

        let mut flipped_ek = a_result.ephemeral_public().to_bytes();
        flipped_ek[31] |= 0x80;
        assert!(
            hs.initiate_for_bob(
                &b_ik,
                &b_spk,
                None,
                &a_ik.public(),
                &X25519PublicKey::from(flipped_ek),
                a_result.kem_ciphertext(),
            )
            .is_err()
        );

        assert!(
            hs.initiate_for_bob(
                &b_ik,
                &b_spk,
                None,
                &a_ik.public(),
                &X25519PublicKey::from([0u8; 32]),
                a_result.kem_ciphertext(),
            )
            .is_err()
        );
    }

    #[test]
    fn test_fixed_kat_vectors_match_independent_openssl_implementation() {
        use sha2::{Digest, Sha256};

        // Fixed deterministic test vectors independently computed with OpenSSL 3.6.1
        // (X25519 + FIPS 203 ML-KEM-1024 + HKDF-SHA512).
        const EXPECTED_A_EK_PUB: [u8; 32] = [
            0x19, 0x7f, 0xc2, 0xc5, 0x67, 0xdc, 0x03, 0xee, 0x2a, 0xad, 0xf0, 0xed, 0x86, 0x68,
            0x1d, 0xac, 0x24, 0xda, 0xa7, 0x6e, 0x83, 0xca, 0x55, 0x58, 0x75, 0xdd, 0x3b, 0xe7,
            0x37, 0x6e, 0x53, 0x06,
        ];
        const EXPECTED_CT_OTPK_SHA256: [u8; 32] = [
            0xcd, 0x17, 0x36, 0x92, 0xc0, 0xa2, 0x40, 0x4d, 0x80, 0xe9, 0x2d, 0x4e, 0xc2, 0x8c,
            0x65, 0x0b, 0xd3, 0xed, 0xd1, 0xf3, 0xfe, 0x12, 0xd0, 0xf0, 0x13, 0x35, 0x04, 0xa3,
            0x2e, 0xdc, 0xd1, 0xfc,
        ];
        const EXPECTED_CT_SPK_SHA256: [u8; 32] = [
            0x1e, 0x07, 0x1b, 0x06, 0x33, 0x8a, 0x1a, 0x27, 0xa8, 0xef, 0x21, 0x55, 0x40, 0x21,
            0x5e, 0x13, 0xc2, 0x9f, 0xd5, 0xad, 0xf6, 0x14, 0x87, 0xa7, 0x95, 0x30, 0x84, 0xc7,
            0x04, 0xb2, 0xbf, 0x7b,
        ];
        const EXPECTED_SK_WITH_OTPK: [u8; 32] = [
            0xdf, 0x34, 0x45, 0x18, 0xa7, 0xc3, 0x56, 0xeb, 0x68, 0xce, 0x93, 0x80, 0x99, 0x3f,
            0xa3, 0x40, 0x72, 0x9f, 0x9d, 0x54, 0xca, 0x81, 0x9a, 0xea, 0x8c, 0x1c, 0xde, 0x8f,
            0x47, 0x90, 0x15, 0xb3,
        ];
        const EXPECTED_SK_WITHOUT_OTPK: [u8; 32] = [
            0xab, 0xf6, 0xae, 0x64, 0x21, 0xc2, 0x05, 0x9f, 0x88, 0x76, 0x55, 0x21, 0x45, 0x3c,
            0xd9, 0xa3, 0x5a, 0x36, 0x57, 0x6c, 0x68, 0x23, 0xc9, 0xb5, 0x51, 0x78, 0x75, 0xfd,
            0xb7, 0x90, 0x8d, 0x64,
        ];

        let mut a_ik_bytes = [0u8; 64];
        a_ik_bytes[0..32].fill(0x11);
        a_ik_bytes[32..64].fill(0x12);
        let a_ik = IdentityKey::from(a_ik_bytes);

        let mut b_ik_bytes = [0u8; 64];
        b_ik_bytes[0..32].fill(0x21);
        b_ik_bytes[32..64].fill(0x22);
        let b_ik = IdentityKey::from(b_ik_bytes);

        let mut spk_bytes = [0u8; SIGNED_PRE_KEY_BYTES_LEN];
        spk_bytes[0..4].copy_from_slice(&1u32.to_be_bytes());
        spk_bytes[4..36].fill(0x23);
        spk_bytes[36..100].fill(0x24);
        let b_spk = SignedPreKey::from(spk_bytes);

        let mut otpk_bytes = [0u8; ONE_TIME_PRE_KEY_BYTES_LEN];
        otpk_bytes[0..4].copy_from_slice(&7u32.to_be_bytes());
        otpk_bytes[4] = 0; // unused, unpublished
        otpk_bytes[5..13].copy_from_slice(&1_700_000_000u64.to_be_bytes());
        otpk_bytes[13..45].fill(0x25);
        otpk_bytes[45..109].fill(0x26);
        let b_otpk = OneTimePreKey::from(otpk_bytes);

        let hs = Handshake::new(b"Zealot-KAT-v1");

        // 1. With one-time pre-key (DH1..DH4 + ML-KEM-1024 on OTPK)
        let bundle_with = PreKeyBundle::new(
            b_ik.public(),
            b_spk.public(&b_ik),
            Some(b_otpk.public(&b_ik)),
        );
        let mut kem_rand = [0x14u8; 32];
        let alice_with = hs
            .initiate_for_alice_with_randomness(
                &a_ik,
                &bundle_with,
                Box::new([0x13u8; 32]),
                &mut kem_rand,
            )
            .unwrap();
        assert_eq!(alice_with.ephemeral_public().to_bytes(), EXPECTED_A_EK_PUB);
        let ct_otpk_hash: [u8; 32] = Sha256::digest(alice_with.kem_ciphertext().as_bytes()).into();
        assert_eq!(ct_otpk_hash, EXPECTED_CT_OTPK_SHA256);
        assert_eq!(*alice_with.shared_secret.0, EXPECTED_SK_WITH_OTPK);

        let bob_with = hs
            .initiate_for_bob(
                &b_ik,
                &b_spk,
                Some(&b_otpk),
                &a_ik.public(),
                &alice_with.ephemeral_public(),
                alice_with.kem_ciphertext(),
            )
            .unwrap();
        assert_eq!(*bob_with.0, EXPECTED_SK_WITH_OTPK);

        // 2. Without one-time pre-key (DH1..DH3 + last-resort ML-KEM-1024 on SPK)
        let bundle_without = PreKeyBundle::new(b_ik.public(), b_spk.public(&b_ik), None);
        let mut kem_rand = [0x14u8; 32];
        let alice_without = hs
            .initiate_for_alice_with_randomness(
                &a_ik,
                &bundle_without,
                Box::new([0x13u8; 32]),
                &mut kem_rand,
            )
            .unwrap();
        let ct_spk_hash: [u8; 32] =
            Sha256::digest(alice_without.kem_ciphertext().as_bytes()).into();
        assert_eq!(ct_spk_hash, EXPECTED_CT_SPK_SHA256);
        assert_eq!(*alice_without.shared_secret.0, EXPECTED_SK_WITHOUT_OTPK);

        let bob_without = hs
            .initiate_for_bob(
                &b_ik,
                &b_spk,
                None,
                &a_ik.public(),
                &alice_without.ephemeral_public(),
                alice_without.kem_ciphertext(),
            )
            .unwrap();
        assert_eq!(*bob_without.0, EXPECTED_SK_WITHOUT_OTPK);
    }
}
