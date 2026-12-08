use crate::handshake::{ONE_TIME_PRE_KEY_BYTES_LEN, SIGNED_PRE_KEY_BYTES_LEN};
use crate::ratchet::{Chain, MessageKey, RatchetState, SkippedKeys};
use crate::types::X25519Secret;
use crate::{
    Account, AccountConfig, DoubleRatchet, Error, IdentityKey, InboundGroupSession,
    ML_KEM_1024_CIPHERTEXT_LEN, MlKem1024Ciphertext, OneTimePreKey, OutboundGroupSession,
    OutboundSessionKeys, Session, SignedPreKey, X25519PublicKey,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use prost::Message;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, UNIX_EPOCH};
use zeroize::Zeroize;

include!(concat!(env!("OUT_DIR"), "/zealot.rs"));

/// Current serialization schema version for [`Account`].
const ACCOUNT_SCHEMA_VERSION: u32 = 2;

/// Current serialization schema version for [`Session`].
const SESSION_SCHEMA_VERSION: u32 = 2;

impl Account {
    /// Serialize the account to Protocol Buffers format
    pub fn serialize(&self) -> Result<Vec<u8>, Error> {
        let mut ik_bytes = self.ik.to_bytes();
        let spk_rotation_secs = self
            .spk_last_rotation
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut spk_keys = BTreeMap::new();
        for key in self.spk_store.iter() {
            let mut key_bytes = key.to_bytes();
            spk_keys.insert(key.id(), key_bytes.to_vec());
            key_bytes.zeroize();
        }

        let spk_store = SignedPreKeyStoreProto {
            next_id: self.spk_store.next_id,
            max_keys: self.spk_store.max_keys as u64,
            keys: spk_keys,
        };

        let mut otpk_keys = BTreeMap::new();
        for (id, key) in self.otpk_store.keys.iter() {
            let mut key_bytes = key.to_bytes();
            otpk_keys.insert(*id, key_bytes.to_vec());
            key_bytes.zeroize();
        }

        let otpk_store = OneTimePreKeyStoreProto {
            next_id: self.otpk_store.next_id,
            max_keys: self.otpk_store.max_keys as u64,
            keys: otpk_keys,
        };

        let config = AccountConfigProto {
            max_skipped_messages: self.config().max_skipped_messages,
            spk_rotation_interval_secs: self.config().spk_rotation_interval.as_secs(),
            min_otpks: self.config().min_otpks as u64,
            max_otpks: self.config().max_otpks as u64,
            max_spks: self.config().max_spks as u64,
            protocol_info: self.config().protocol_info.clone(),
            otpk_lifetime_secs: self.config().otpk_lifetime.as_secs(),
        };

        let mut account_proto = AccountProto {
            version: ACCOUNT_SCHEMA_VERSION,
            ik: ik_bytes.to_vec(),
            spk_store: Some(spk_store),
            spk_last_rotation: spk_rotation_secs,
            otpk_store: Some(otpk_store),
            config: Some(config),
        };
        ik_bytes.zeroize();

        let mut buf = Vec::new();
        let encoded = account_proto.encode(&mut buf);
        zeroize_account_proto(&mut account_proto);
        encoded.map_err(|err| Error::Serde(format!("Failed to encode account: {err:?}")))?;

        Ok(buf)
    }

    /// Deserialize an account from Protocol Buffers format
    pub fn deserialize(bytes: &[u8]) -> Result<Self, Error> {
        let mut account_proto = AccountProto::decode(bytes)
            .map_err(|err| Error::Serde(format!("Failed to decode account: {err:?}")))?;

        let result = deserialize_account_proto(&mut account_proto);
        zeroize_account_proto(&mut account_proto);
        result
    }
}

fn zeroize_account_proto(proto: &mut AccountProto) {
    proto.ik.zeroize();
    if let Some(store) = proto.spk_store.as_mut() {
        for bytes in store.keys.values_mut() {
            bytes.zeroize();
        }
    }
    if let Some(store) = proto.otpk_store.as_mut() {
        for bytes in store.keys.values_mut() {
            bytes.zeroize();
        }
    }
}

fn deserialize_account_proto(account_proto: &mut AccountProto) -> Result<Account, Error> {
    if account_proto.version != ACCOUNT_SCHEMA_VERSION {
        return Err(Error::Serde(format!(
            "Unsupported schema version: {}",
            account_proto.version
        )));
    }

    let ik_bytes = stored_bytes::<64>(&account_proto.ik, "identity key")?;
    let ik = IdentityKey::from(ik_bytes);

    let config = if let Some(config_proto) = account_proto.config.take() {
        AccountConfig {
            max_skipped_messages: config_proto.max_skipped_messages,
            spk_rotation_interval: Duration::from_secs(config_proto.spk_rotation_interval_secs),
            min_otpks: stored_count(config_proto.min_otpks)?,
            max_otpks: stored_count(config_proto.max_otpks)?,
            otpk_lifetime: Duration::from_secs(config_proto.otpk_lifetime_secs),
            max_spks: stored_count(config_proto.max_spks)?,
            protocol_info: config_proto.protocol_info,
        }
    } else {
        return Err(Error::Serde("Missing account config".to_string()));
    };

    let spk_store = if let Some(store) = account_proto.spk_store.as_mut() {
        let mut keys = HashMap::with_capacity(store.keys.len());
        for (&id, key_bytes) in store.keys.iter_mut() {
            let spk_bytes =
                stored_bytes::<SIGNED_PRE_KEY_BYTES_LEN>(key_bytes, "signed pre-key")?;
            key_bytes.zeroize();
            keys.insert(id, SignedPreKey::from(spk_bytes));
        }

        crate::SignedPreKeyStore::from_parts(keys, store.next_id, stored_count(store.max_keys)?)
            .ok_or_else(|| {
                Error::Serde("Signed pre-key store is missing its current key".to_string())
            })?
    } else {
        return Err(Error::Serde("Missing signed-pre-key store".to_string()));
    };

    let spk_last_rotation = UNIX_EPOCH
        .checked_add(Duration::from_secs(account_proto.spk_last_rotation))
        .ok_or_else(|| {
            Error::Serde("Signed pre-key rotation timestamp out of range".to_string())
        })?;

    let otpk_store = if let Some(store) = account_proto.otpk_store.as_mut() {
        let mut keys = HashMap::with_capacity(store.keys.len());
        for (&id, key_bytes) in store.keys.iter_mut() {
            let otpk_bytes =
                stored_bytes::<ONE_TIME_PRE_KEY_BYTES_LEN>(key_bytes, "one-time pre-key")?;
            key_bytes.zeroize();
            keys.insert(id, OneTimePreKey::from(otpk_bytes));
        }

        crate::OneTimePreKeyStore {
            keys,
            next_id: store.next_id,
            max_keys: stored_count(store.max_keys)?,
        }
    } else {
        return Err(Error::Serde("Missing one-time pre-key store".to_string()));
    };

    Ok(Account {
        ik,
        spk_store,
        spk_last_rotation,
        otpk_store,
        config,
    })
}

/// Converts a count read from a serialized blob, rejecting one that does not
/// fit in `usize` instead of silently truncating it on 32-bit targets.
fn stored_count(value: u64) -> Result<usize, Error> {
    usize::try_from(value).map_err(|_| Error::Serde("Stored count out of range".to_string()))
}

impl Session {
    pub fn serialize(&self) -> Result<Vec<u8>, Error> {
        let session_proto = SessionProto {
            version: SESSION_SCHEMA_VERSION,
            session_id: self.session_id.clone(),
            peer_ik_public: self.peer_ik_public.to_bytes().to_vec(),
            ratchet: Some(serialize_ratchet(&self.ratchet)),
            handshake_keys: self.handshake_keys.as_ref().map(|keys| keys.serialize()),
            peer_signing_key_public: self.peer_signing_key_public.to_bytes().to_vec(),
        };

        let mut buf = Vec::new();
        session_proto
            .encode(&mut buf)
            .map_err(|err| Error::Serde(format!("Failed to encode session: {err:?}")))?;

        Ok(buf)
    }

    pub fn deserialize(bytes: &[u8]) -> Result<Self, Error> {
        let session_proto = SessionProto::decode(bytes)
            .map_err(|err| Error::Serde(format!("Failed to decode session: {err:?}")))?;

        if session_proto.version != SESSION_SCHEMA_VERSION {
            return Err(Error::Serde(format!(
                "Unsupported session schema version: {}",
                session_proto.version
            )));
        }

        let peer_ik_public = X25519PublicKey::from(stored_bytes::<32>(
            &session_proto.peer_ik_public,
            "public peer identity key",
        )?);
        let peer_signing_key_public =
            stored_verifying_key(&session_proto.peer_signing_key_public, "peer signing key")?;

        let ratchet = if let Some(ratchet_proto) = session_proto.ratchet {
            deserialize_ratchet(ratchet_proto)?
        } else {
            return Err(Error::Serde("Missing ratchet data".to_string()));
        };

        let handshake_keys = session_proto
            .handshake_keys
            .map(OutboundSessionKeys::deserialize)
            .transpose()?;

        Ok(Session {
            session_id: session_proto.session_id,
            peer_ik_public,
            peer_signing_key_public,
            ratchet,
            handshake_keys,
        })
    }
}

impl OutboundSessionKeys {
    pub fn serialize(&self) -> OutboundSessionKeysProto {
        OutboundSessionKeysProto {
            spk_id: self.spk_id,
            otpk_id: self.otpk_id,
            ephemeral_key_public: self.ephemeral_key_public.to_bytes().to_vec(),
            kem_ciphertext: self.kem_ciphertext.as_bytes().to_vec(),
        }
    }

    pub fn deserialize(proto: OutboundSessionKeysProto) -> Result<Self, Error> {
        let ephemeral_bytes =
            stored_bytes::<32>(&proto.ephemeral_key_public, "ephemeral public key")?;
        let kem_ciphertext = MlKem1024Ciphertext::from(stored_bytes::<ML_KEM_1024_CIPHERTEXT_LEN>(
            &proto.kem_ciphertext,
            "ML-KEM-1024 ciphertext",
        )?);

        Ok(OutboundSessionKeys {
            spk_id: proto.spk_id,
            otpk_id: proto.otpk_id,
            ephemeral_key_public: X25519PublicKey::from(ephemeral_bytes),
            kem_ciphertext,
        })
    }
}

fn serialize_ratchet(ratchet: &DoubleRatchet) -> RatchetProto {
    let dh_pair_bytes = ratchet.state.dh_pair.to_bytes().to_vec();

    let state_proto = RatchetStateProto {
        remote_dh_key_public: match &ratchet.state.remote_dh_key_public {
            Some(pk) => pk.as_bytes().to_vec(),
            None => Vec::new(),
        },
        root_key: ratchet.state.root_key.to_vec(),
        sending_chain: Some(ChainProto {
            chain_key: ratchet.state.sending_chain.chain_key.to_vec(),
            index: ratchet.state.sending_chain.index,
        }),
        receiving_chain: Some(ChainProto {
            chain_key: ratchet.state.receiving_chain.chain_key.to_vec(),
            index: ratchet.state.receiving_chain.index,
        }),
        previous_sending_chain_length: ratchet.state.previous_sending_chain_length,
        sending_message_number: ratchet.state.sending_message_number,
        receiving_message_number: ratchet.state.receiving_message_number,
        sending_header_key: ratchet
            .state
            .sending_header_key
            .as_ref()
            .map(|k| k.to_vec()),
        receiving_header_key: ratchet
            .state
            .receiving_header_key
            .as_ref()
            .map(|k| k.to_vec()),
        next_sending_header_key: ratchet.state.next_sending_header_key.to_vec(),
        next_receiving_header_key: ratchet
            .state
            .next_receiving_header_key
            .as_ref()
            .map(|k| k.to_vec()),
        ad: ratchet.state.ad.to_vec(),
        dh_pair: dh_pair_bytes,
    };

    // Serialize in storage order so the oldest-first eviction ordering
    // survives a persist/restore round-trip.
    let skipped_keys = ratchet
        .skipped_message_keys
        .iter()
        .map(
            |(header_key, message_number, message_key)| SkippedMessageKeyProto {
                header_key: header_key.to_vec(),
                message_number,
                message_key: message_key.as_bytes().to_vec(),
            },
        )
        .collect();

    RatchetProto {
        state: Some(state_proto),
        skipped_message_keys: skipped_keys,
        max_skip: ratchet.max_skip,
    }
}

fn deserialize_ratchet(proto: RatchetProto) -> Result<DoubleRatchet, Error> {
    let state_proto = proto
        .state
        .ok_or_else(|| Error::Serde("Missing ratchet state".to_string()))?;

    if state_proto.dh_pair.len() != 32 {
        return Err(Error::Serde("Invalid DH key pair length".to_string()));
    }

    let mut dh_pair_bytes = [0u8; 32];
    dh_pair_bytes.copy_from_slice(&state_proto.dh_pair);
    let dh_pair = X25519Secret::from(dh_pair_bytes);

    let remote_dh_key_public = if !state_proto.remote_dh_key_public.is_empty() {
        if state_proto.remote_dh_key_public.len() != 32 {
            return Err(Error::Serde("Invalid remote public key length".to_string()));
        }
        let mut pk_bytes = [0u8; 32];
        pk_bytes.copy_from_slice(&state_proto.remote_dh_key_public);
        Some(X25519PublicKey::from(pk_bytes))
    } else {
        None
    };

    if state_proto.root_key.len() != 32 {
        return Err(Error::Serde("Invalid root key length".to_string()));
    }
    let mut root_key = Box::new([0u8; 32]);
    root_key.copy_from_slice(&state_proto.root_key);

    if state_proto.ad.len() != 64 {
        return Err(Error::Serde("Invalid associated data length".to_string()));
    }
    let mut ad = Box::new([0u8; 64]);
    ad.copy_from_slice(&state_proto.ad);

    let sending_chain_proto = state_proto
        .sending_chain
        .ok_or_else(|| Error::Serde("Missing sending chain".to_string()))?;
    let receiving_chain_proto = state_proto
        .receiving_chain
        .ok_or_else(|| Error::Serde("Missing receiving chain".to_string()))?;

    if sending_chain_proto.chain_key.len() != 32 || receiving_chain_proto.chain_key.len() != 32 {
        return Err(Error::Serde("Invalid chain key length".to_string()));
    }

    let mut sending_chain_key = Box::new([0u8; 32]);
    let mut receiving_chain_key = Box::new([0u8; 32]);
    sending_chain_key.copy_from_slice(&sending_chain_proto.chain_key);
    receiving_chain_key.copy_from_slice(&receiving_chain_proto.chain_key);

    let mut sending_chain = Chain::new(sending_chain_key);
    sending_chain.set_index(sending_chain_proto.index);
    let mut receiving_chain = Chain::new(receiving_chain_key);
    receiving_chain.set_index(receiving_chain_proto.index);

    let sending_header_key = state_proto
        .sending_header_key
        .map(|proto_key| {
            if proto_key.len() != 32 {
                return Err(Error::Serde(
                    "Invalid sending header key length".to_string(),
                ));
            }
            let mut key = Box::new([0u8; 32]);
            key.copy_from_slice(&proto_key);

            Ok(key)
        })
        .transpose()?;

    let receiving_header_key = state_proto
        .receiving_header_key
        .map(|proto_key| {
            if proto_key.len() != 32 {
                return Err(Error::Serde(
                    "Invalid receiving header key length".to_string(),
                ));
            }
            let mut key = Box::new([0u8; 32]);
            key.copy_from_slice(&proto_key);

            Ok(key)
        })
        .transpose()?;

    if state_proto.next_sending_header_key.len() != 32 {
        return Err(Error::Serde(
            "Invalid next sending header key length".to_string(),
        ));
    }
    let mut next_sending_header_key = Box::new([0u8; 32]);
    next_sending_header_key.copy_from_slice(&state_proto.next_sending_header_key);

    let next_receiving_header_key = state_proto
        .next_receiving_header_key
        .map(|proto_key| {
            if proto_key.len() != 32 {
                return Err(Error::Serde(
                    "Invalid next receiving header key length".to_string(),
                ));
            }
            let mut key = Box::new([0u8; 32]);
            key.copy_from_slice(&proto_key);

            Ok(key)
        })
        .transpose()?;

    let state = RatchetState {
        ad,
        dh_pair,
        remote_dh_key_public,
        root_key,
        sending_chain,
        receiving_chain,
        previous_sending_chain_length: state_proto.previous_sending_chain_length,
        sending_message_number: state_proto.sending_message_number,
        receiving_message_number: state_proto.receiving_message_number,
        sending_header_key,
        receiving_header_key,
        next_sending_header_key,
        next_receiving_header_key,
    };

    let mut skipped_message_keys = SkippedKeys::default();
    for key in proto.skipped_message_keys {
        if key.header_key.len() != 32 {
            return Err(Error::Serde(
                "Invalid skipped message header key length".to_string(),
            ));
        }
        let mut header_key = Box::new([0u8; 32]);
        header_key.copy_from_slice(&key.header_key);

        if key.message_key.len() != 32 {
            return Err(Error::Serde(
                "Invalid skipped message key length".to_string(),
            ));
        }
        let mut message_key = Box::new([0u8; 32]);
        message_key.copy_from_slice(&key.message_key);

        skipped_message_keys.insert(
            &header_key,
            key.message_number,
            MessageKey::from(message_key),
        );
        header_key.zeroize();
    }

    Ok(DoubleRatchet {
        state,
        skipped_message_keys,
        max_skip: proto.max_skip,
    })
}

/// Schema version written into serialized group sessions.
const GROUP_SESSION_VERSION: u32 = 1;

/// Reads a fixed-length field of a serialized blob.
fn stored_bytes<const N: usize>(bytes: &[u8], what: &str) -> Result<[u8; N], Error> {
    <[u8; N]>::try_from(bytes).map_err(|_| Error::Serde(format!("Invalid {what} length")))
}

fn stored_verifying_key(bytes: &[u8], what: &str) -> Result<VerifyingKey, Error> {
    VerifyingKey::from_bytes(&stored_bytes(bytes, what)?)
        .map_err(|_| Error::Serde(format!("Invalid {what}")))
}

fn stored_chain(proto: Option<ChainProto>) -> Result<Chain, Error> {
    let mut proto = proto.ok_or_else(|| Error::Serde("Missing chain".to_string()))?;
    let chain_key = stored_bytes::<32>(&proto.chain_key, "chain key").map(Box::new);
    proto.chain_key.zeroize();

    let mut chain = Chain::new(chain_key?);
    chain.set_index(proto.index);

    Ok(chain)
}

fn check_group_session_version(version: u32) -> Result<(), Error> {
    if version == GROUP_SESSION_VERSION {
        Ok(())
    } else {
        Err(Error::Serde(format!(
            "Unsupported group session version: {version}"
        )))
    }
}

impl OutboundGroupSession {
    /// Serialize the session to Protocol Buffers format
    pub fn serialize(&self) -> Result<Vec<u8>, Error> {
        let created_at = self
            .created_at
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut proto = OutboundGroupSessionProto {
            version: GROUP_SESSION_VERSION,
            group_id: self.group_id.clone(),
            signing_key: self.signing_key.to_bytes().to_vec(),
            chain: Some(ChainProto {
                chain_key: self.chain.chain_key.to_vec(),
                index: self.chain.index,
            }),
            ad: self.ad.to_vec(),
            created_at,
            // A `BTreeSet`, so the order and therefore the output is stable.
            shared_with: self.shared_with.iter().map(|id| id.to_vec()).collect(),
        };

        let mut buf = Vec::new();
        let encoded = proto.encode(&mut buf);
        proto.signing_key.zeroize();
        if let Some(chain) = proto.chain.as_mut() {
            chain.chain_key.zeroize();
        }
        encoded.map_err(|err| Error::Serde(format!("Failed to encode group session: {err:?}")))?;

        Ok(buf)
    }

    /// Deserialize a session from Protocol Buffers format
    pub fn deserialize(bytes: &[u8]) -> Result<Self, Error> {
        let mut proto = OutboundGroupSessionProto::decode(bytes)
            .map_err(|err| Error::Serde(format!("Failed to decode group session: {err:?}")))?;
        check_group_session_version(proto.version)?;

        let signing_seed = stored_bytes::<32>(&proto.signing_key, "group signing key");
        proto.signing_key.zeroize();
        let mut signing_seed = signing_seed?;
        let signing_key = Box::new(SigningKey::from_bytes(&signing_seed));
        signing_seed.zeroize();

        let chain = stored_chain(proto.chain.take())?;

        let created_at = UNIX_EPOCH
            .checked_add(Duration::from_secs(proto.created_at))
            .ok_or_else(|| Error::Serde("Group session timestamp out of range".to_string()))?;

        let mut shared_with = BTreeSet::new();
        for identity in &proto.shared_with {
            shared_with.insert(stored_bytes::<64>(identity, "group member identity")?);
        }

        Ok(OutboundGroupSession {
            group_id: proto.group_id,
            signing_key,
            chain,
            ad: stored_bytes(&proto.ad, "group associated data")?,
            created_at,
            shared_with,
        })
    }
}

impl InboundGroupSession {
    /// Serialize the session to Protocol Buffers format
    pub fn serialize(&self) -> Result<Vec<u8>, Error> {
        let mut proto = InboundGroupSessionProto {
            version: GROUP_SESSION_VERSION,
            group_id: self.group_id.clone(),
            verifying_key: self.verifying_key.to_bytes().to_vec(),
            chain: Some(ChainProto {
                chain_key: self.chain.chain_key.to_vec(),
                index: self.chain.index,
            }),
            sender_ik_public: self.sender_ik_public.to_bytes().to_vec(),
            sender_signing_key_public: self.sender_signing_key_public.to_bytes().to_vec(),
            skipped_keys: self
                .skipped
                .iter()
                .map(|(iteration, key)| GroupSkippedKeyProto {
                    iteration: *iteration,
                    message_key: key.as_bytes().to_vec(),
                })
                .collect(),
            ad: self.ad.to_vec(),
        };

        let mut buf = Vec::new();
        let encoded = proto.encode(&mut buf);
        if let Some(chain) = proto.chain.as_mut() {
            chain.chain_key.zeroize();
        }
        for key in proto.skipped_keys.iter_mut() {
            key.message_key.zeroize();
        }
        encoded.map_err(|err| Error::Serde(format!("Failed to encode group session: {err:?}")))?;

        Ok(buf)
    }

    /// Deserialize a session from Protocol Buffers format
    pub fn deserialize(bytes: &[u8]) -> Result<Self, Error> {
        let mut proto = InboundGroupSessionProto::decode(bytes)
            .map_err(|err| Error::Serde(format!("Failed to decode group session: {err:?}")))?;
        check_group_session_version(proto.version)?;

        let mut session = InboundGroupSession {
            verifying_key: stored_verifying_key(&proto.verifying_key, "group session key")?,
            group_id: std::mem::take(&mut proto.group_id),
            sender_ik_public: X25519PublicKey::from(stored_bytes::<32>(
                &proto.sender_ik_public,
                "sender identity key",
            )?),
            sender_signing_key_public: stored_verifying_key(
                &proto.sender_signing_key_public,
                "sender signing key",
            )?,
            chain: stored_chain(proto.chain.take())?,
            skipped: BTreeMap::new(),
            ad: stored_bytes(&proto.ad, "group associated data")?,
        };

        for mut key in proto.skipped_keys {
            let message_key = stored_bytes::<32>(&key.message_key, "skipped group message key");
            key.message_key.zeroize();
            // Goes through the bounded insert, so a blob cannot grow the
            // store past its limit.
            session.insert_skipped(key.iteration, MessageKey::from(Box::new(message_key?)));
        }

        Ok(session)
    }
}

#[cfg(test)]
mod tests {
    use super::{AccountProto, SessionProto};
    use crate::{Account, AccountConfig, Error, PreKeyBundle, Session};
    use prost::Message;
    use std::time::Duration;

    fn create_test_bundle(account: &mut Account) -> PreKeyBundle {
        let bundle = account.prekey_bundle();
        let otpk = bundle.otpks.values().next().cloned();
        PreKeyBundle::new(bundle.identity, bundle.spk, otpk)
    }

    fn create_a_b_sessions() -> (Session, Session) {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);

        let b_bundle = create_test_bundle(&mut b_acc);

        let mut a_ses = a_acc.create_outbound_session(&b_bundle).unwrap();
        let first_msg = a_ses.encrypt(b"init").unwrap();
        let outbound_keys = a_ses.handshake_keys().unwrap().clone();

        let (b_ses, plaintext) = b_acc
            .create_inbound_session(&a_acc.identity_public(), &outbound_keys, &first_msg)
            .unwrap();
        assert_eq!(plaintext, b"init");

        (a_ses, b_ses)
    }

    #[test]
    fn test_account_serde() {
        let config = AccountConfig {
            max_skipped_messages: 25,
            spk_rotation_interval: Duration::from_secs(24 * 60 * 60 * 3), // 3 days
            min_otpks: 15,
            max_otpks: 75,
            otpk_lifetime: Duration::from_secs(24 * 60 * 60 * 10),
            max_spks: 20,
            protocol_info: b"Test-Protocol".to_vec(),
        };
        let mut account = Account::new(Some(config));
        let published = account.prekey_bundle();
        assert_eq!(published.otpks.len(), 75);

        let ser = account.serialize().unwrap();
        let mut deser = Account::deserialize(&ser).unwrap();

        assert_eq!(account.ik_public().as_bytes(), deser.ik_public().as_bytes());
        assert_eq!(account.config().protocol_info, deser.config().protocol_info);
        assert_eq!(account.config().otpk_lifetime, deser.config().otpk_lifetime);
        assert_eq!(account.otpk_store.count(), deser.otpk_store.count());

        // Published flag survives round-trip so prekey_bundle() does not re-list old OTPKs.
        let deser_bundle = deser.prekey_bundle();
        assert!(deser_bundle.otpks.is_empty());
        assert_eq!(published.spk.kem_public, deser_bundle.spk.kem_public);
    }

    #[test]
    fn test_account_deserialize_rejects_v1_schema() {
        let account = Account::new(None);
        let v1 = reencode(&account, |proto| {
            proto.version = 1;
        });
        assert!(matches!(Account::deserialize(&v1), Err(Error::Serde(_))));
    }

    #[test]
    fn test_session_deserialize_rejects_unknown_version() {
        let (a_ses, _) = create_a_b_sessions();
        let mut proto = SessionProto::decode(a_ses.serialize().unwrap().as_slice()).unwrap();
        proto.version = 1;
        let mut tampered = Vec::new();
        proto.encode(&mut tampered).unwrap();

        assert!(matches!(
            Session::deserialize(&tampered),
            Err(Error::Serde(_))
        ));
    }

    #[test]
    fn test_session_serde_preserves_functionality() {
        let (mut a_ses, mut b_ses) = create_a_b_sessions();

        let msg1 = "Hello!";
        let ciphertext1 = a_ses.encrypt(msg1.as_bytes()).unwrap();
        let plaintext1 = b_ses.decrypt(&ciphertext1).unwrap();
        assert_eq!(String::from_utf8(plaintext1).unwrap(), msg1);

        let a_ser_ses = a_ses.serialize().unwrap();
        let b_ser_ses = b_ses.serialize().unwrap();

        let mut a_deser_ses = Session::deserialize(&a_ser_ses).unwrap();
        let mut b_deser_ses = Session::deserialize(&b_ser_ses).unwrap();

        let msg2 = "Hello again";
        let ciphertext2 = a_deser_ses.encrypt(msg2.as_bytes()).unwrap();
        let plaintext2 = b_deser_ses.decrypt(&ciphertext2).unwrap();
        assert_eq!(String::from_utf8(plaintext2).unwrap(), msg2);
    }

    #[test]
    fn test_out_of_order_messages_with_serde() {
        let (mut a_ses, mut b_ses) = create_a_b_sessions();

        let msgs = ["Message 1", "Message 2", "Message 3"];
        let ciphertexts: Vec<_> = msgs
            .iter()
            .map(|msg| a_ses.encrypt(msg.as_bytes()).unwrap())
            .collect();

        let _ = b_ses.decrypt(&ciphertexts[0]).unwrap();

        let b_ser_ses = b_ses.serialize().unwrap();
        let mut b_deser_ses = Session::deserialize(&b_ser_ses).unwrap();

        let plaintext3 = b_deser_ses.decrypt(&ciphertexts[2]).unwrap();
        assert_eq!(String::from_utf8(plaintext3).unwrap(), msgs[2]);

        let plaintext2 = b_deser_ses.decrypt(&ciphertexts[1]).unwrap();
        assert_eq!(String::from_utf8(plaintext2).unwrap(), msgs[1]);
    }

    #[test]
    fn test_session_handshake_keys_lifecycle() {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);
        let b_bundle = create_test_bundle(&mut b_acc);

        let a_ses = a_acc.create_outbound_session(&b_bundle).unwrap();
        assert!(a_ses.handshake_keys().is_some());

        let a_ser_ses = a_ses.serialize().unwrap();
        let mut a_deser_ses = Session::deserialize(&a_ser_ses).unwrap();
        assert_eq!(a_deser_ses.handshake_keys(), a_ses.handshake_keys());

        a_deser_ses.mark_as_established();
        assert!(a_deser_ses.handshake_keys().is_none());
    }

    #[test]
    fn test_deserialized_session_rejects_bad_kem_ciphertext_length() {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);
        let a_ses = a_acc
            .create_outbound_session(&create_test_bundle(&mut b_acc))
            .unwrap();

        let mut proto = SessionProto::decode(a_ses.serialize().unwrap().as_slice()).unwrap();
        proto.handshake_keys.as_mut().unwrap().kem_ciphertext = vec![0u8; 32];
        let mut tampered = Vec::new();
        proto.encode(&mut tampered).unwrap();

        assert!(matches!(
            Session::deserialize(&tampered),
            Err(Error::Serde(_))
        ));
    }

    #[test]
    fn test_deserialized_ratchet_rejects_bad_skipped_key_lengths() {
        use super::{ChainProto, RatchetProto, RatchetStateProto, SkippedMessageKeyProto};

        let valid_state = || RatchetStateProto {
            remote_dh_key_public: Vec::new(),
            root_key: vec![0u8; 32],
            sending_chain: Some(ChainProto {
                chain_key: vec![0u8; 32],
                index: 0,
            }),
            receiving_chain: Some(ChainProto {
                chain_key: vec![0u8; 32],
                index: 0,
            }),
            previous_sending_chain_length: 0,
            sending_message_number: 0,
            receiving_message_number: 0,
            sending_header_key: None,
            receiving_header_key: None,
            next_sending_header_key: vec![0u8; 32],
            next_receiving_header_key: None,
            ad: vec![0u8; 64],
            dh_pair: vec![0u8; 32],
        };

        assert!(
            super::deserialize_ratchet(RatchetProto {
                state: Some(valid_state()),
                skipped_message_keys: Vec::new(),
                max_skip: 0,
            })
            .is_ok()
        );

        assert!(
            super::deserialize_ratchet(RatchetProto {
                state: Some(valid_state()),
                skipped_message_keys: vec![SkippedMessageKeyProto {
                    header_key: vec![0u8; 16],
                    message_number: 0,
                    message_key: vec![0u8; 32],
                }],
                max_skip: 0,
            })
            .is_err()
        );

        assert!(
            super::deserialize_ratchet(RatchetProto {
                state: Some(valid_state()),
                skipped_message_keys: vec![SkippedMessageKeyProto {
                    header_key: vec![0u8; 32],
                    message_number: 0,
                    message_key: vec![0u8; 10],
                }],
                max_skip: 0,
            })
            .is_err()
        );
    }

    #[test]
    fn test_deserialize_rejects_out_of_range_rotation_timestamp() {
        let bytes = Account::new(None).serialize().unwrap();

        let mut proto = AccountProto::decode(bytes.as_slice()).unwrap();
        proto.spk_last_rotation = u64::MAX;
        let mut tampered = Vec::new();
        proto.encode(&mut tampered).unwrap();

        assert!(matches!(
            Account::deserialize(&tampered),
            Err(Error::Serde(_))
        ));
    }

    #[test]
    fn test_account_serde_output_is_deterministic() {
        let account = Account::new(None);

        let first = account.serialize().unwrap();
        let second = account.serialize().unwrap();
        let third = account.serialize().unwrap();

        assert_eq!(first, second, "account serialization is not reproducible");
        assert_eq!(first, third, "account serialization is not reproducible");
    }

    #[test]
    fn test_session_serde_output_is_deterministic() {
        let (mut a_ses, mut b_ses) = create_a_b_sessions();

        let msgs: Vec<_> = (0..5)
            .map(|i| a_ses.encrypt(format!("m{i}").as_bytes()).unwrap())
            .collect();
        b_ses.decrypt(&msgs[4]).unwrap();

        let first = b_ses.serialize().unwrap();
        let second = b_ses.serialize().unwrap();

        assert_eq!(first, second, "session serialization is not reproducible");
    }

    fn reencode(account: &Account, edit: impl FnOnce(&mut AccountProto)) -> Vec<u8> {
        let bytes = account.serialize().unwrap();
        let mut proto = AccountProto::decode(bytes.as_slice()).unwrap();
        edit(&mut proto);
        let mut edited = Vec::new();
        proto.encode(&mut edited).unwrap();
        edited
    }

    #[test]
    fn test_deserialize_does_not_allocate_from_stored_capacities() {
        let account = Account::new(None);

        let spk = reencode(&account, |proto| {
            proto.spk_store.as_mut().unwrap().max_keys = u64::MAX;
        });
        let restored = Account::deserialize(&spk).unwrap();
        assert_eq!(restored.ik_public(), account.ik_public());

        let otpk = reencode(&account, |proto| {
            proto.config.as_mut().unwrap().max_otpks = u64::MAX;
        });
        let restored = Account::deserialize(&otpk).unwrap();
        assert_eq!(restored.otpk_store.count(), account.otpk_store.count());
    }

    #[test]
    fn test_deserialize_rejects_spk_store_without_its_current_key() {
        let account = Account::new(None);

        for next_id in [0, 1, 100] {
            let tampered = reencode(&account, |proto| {
                proto.spk_store.as_mut().unwrap().next_id = next_id;
            });
            assert!(
                matches!(Account::deserialize(&tampered), Err(Error::Serde(_))),
                "next_id {next_id} names a current key the store does not hold"
            );
        }
    }

    #[test]
    fn test_account_serde_keeps_retired_signed_pre_keys() {
        let mut account = Account::new(Some(AccountConfig {
            spk_rotation_interval: Duration::ZERO,
            ..AccountConfig::default()
        }));
        let first = account.prekey_bundle().spk;
        let second = account.rotate_spk().unwrap();

        let mut restored = Account::deserialize(&account.serialize().unwrap()).unwrap();

        assert_eq!(restored.prekey_bundle().spk, second);
        assert_eq!(
            restored.spk_store.get(first.id).map(|spk| spk.dh_public()),
            Some(first.dh_public),
            "a retired signed pre-key must survive a round trip"
        );
        assert_eq!(
            restored.spk_store.get(first.id).map(|spk| spk.kem_public()),
            Some(first.kem_public),
            "a retired signed pre-key's KEM half must survive a round trip"
        );
    }

    #[test]
    fn test_failed_decrypt_leaves_the_session_untouched() {
        let (mut a_ses, mut b_ses) = create_a_b_sessions();

        b_ses.decrypt(&a_ses.encrypt(b"hello").unwrap()).unwrap();
        a_ses.decrypt(&b_ses.encrypt(b"hi").unwrap()).unwrap();
        let skipped = a_ses.encrypt(b"skipped").unwrap();
        b_ses
            .decrypt(&a_ses.encrypt(b"delivered").unwrap())
            .unwrap();

        let tamper = |message: &crate::RatchetMessage| {
            let mut message = message.clone();
            message.ciphertext[0] ^= 0xFF;
            message
        };

        a_ses.encrypt(b"gap").unwrap();
        a_ses.encrypt(b"gap").unwrap();
        let ahead = a_ses.encrypt(b"ahead").unwrap();
        let late = skipped.clone();

        let before = b_ses.serialize().unwrap();
        assert_eq!(
            b_ses.decrypt(&tamper(&ahead)),
            Err(Error::MessageDecryptionFailed)
        );
        assert_eq!(
            b_ses.decrypt(&tamper(&late)),
            Err(Error::MessageDecryptionFailed)
        );
        assert_eq!(
            b_ses.decrypt(&crate::RatchetMessage {
                header: vec![7u8; 68],
                ciphertext: vec![1u8; 32],
            }),
            Err(Error::HeaderKeyMismatch)
        );
        assert_eq!(b_ses.serialize().unwrap(), before);

        let ratchets = b_ses.encrypt(b"new chain").unwrap();
        let before = a_ses.serialize().unwrap();
        assert_eq!(
            a_ses.decrypt(&tamper(&ratchets)),
            Err(Error::MessageDecryptionFailed)
        );
        assert_eq!(a_ses.serialize().unwrap(), before);

        assert_eq!(a_ses.decrypt(&ratchets).unwrap(), b"new chain");
        assert_eq!(b_ses.decrypt(&ahead).unwrap(), b"ahead");
        assert_eq!(b_ses.decrypt(&late).unwrap(), b"skipped");
    }

    #[test]
    fn test_session_serde_preserves_peer_identity() {
        let (a_ses, b_ses) = create_a_b_sessions();

        for session in [&a_ses, &b_ses] {
            let restored = Session::deserialize(&session.serialize().unwrap()).unwrap();
            assert_eq!(restored.peer_ik_public(), session.peer_ik_public());
            assert_eq!(
                restored.peer_signing_key_public(),
                session.peer_signing_key_public()
            );
        }
    }

    #[test]
    fn test_deserialize_rejects_malformed_peer_signing_key() {
        let (a_ses, _) = create_a_b_sessions();
        let mut proto = SessionProto::decode(a_ses.serialize().unwrap().as_slice()).unwrap();
        for bytes in [Vec::new(), vec![0u8; 31]] {
            proto.peer_signing_key_public = bytes;
            let mut tampered = Vec::new();
            proto.encode(&mut tampered).unwrap();

            assert!(matches!(
                Session::deserialize(&tampered),
                Err(Error::Serde(_))
            ));
        }
    }
}
