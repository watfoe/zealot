use crate::Error;
use zeroize::Zeroize;

/// Wire format version of a [`GroupMessage`].
const MESSAGE_VERSION: u8 = 1;
/// version, session id, iteration and signature.
const MESSAGE_HEADER_LEN: usize = 1 + 32 + 4 + 64;

/// Marks a pairwise message payload as a sender key distribution, followed by
/// the distribution format version.
const DISTRIBUTION_MAGIC: &[u8; 5] = b"ZGSK\x01";
/// magic, session id, iteration and chain key. The group id follows.
const DISTRIBUTION_HEADER_LEN: usize = DISTRIBUTION_MAGIC.len() + 32 + 4 + 32;

/// A message encrypted once for every member of a group.
///
/// The session id and iteration travel in the clear so a recipient can find
/// the right [`InboundGroupSession`](crate::InboundGroupSession) and message
/// key without trial decryption. Both are covered by the signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupMessage {
    pub(crate) session_id: [u8; 32],
    pub(crate) iteration: u32,
    pub(crate) signature: [u8; 64],
    pub(crate) ciphertext: Vec<u8>,
}

impl GroupMessage {
    /// Identifies the sender's group session this message was encrypted with.
    ///
    /// Use it to look up the matching
    /// [`InboundGroupSession`](crate::InboundGroupSession).
    pub fn session_id(&self) -> &[u8; 32] {
        &self.session_id
    }

    /// Position of this message in the sender's chain.
    pub fn iteration(&self) -> u32 {
        self.iteration
    }

    /// Serializes the message to bytes for transmission.
    ///
    /// Format: `[version (1)][session id (32)][iteration (4)][signature (64)][ciphertext]`
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(MESSAGE_HEADER_LEN + self.ciphertext.len());
        bytes.push(MESSAGE_VERSION);
        bytes.extend_from_slice(&self.session_id);
        bytes.extend_from_slice(&self.iteration.to_be_bytes());
        bytes.extend_from_slice(&self.signature);
        bytes.extend_from_slice(&self.ciphertext);

        bytes
    }

    /// Deserializes a message from bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Self::try_from(bytes)
    }

    /// The data authenticated alongside the ciphertext: everything in the
    /// message that is not encrypted, plus the session's own associated data.
    pub(crate) fn associated_data(
        session_id: &[u8; 32],
        iteration: u32,
        session_ad: &[u8; 32],
    ) -> [u8; 69] {
        let mut ad = [0u8; 69];
        ad[0] = MESSAGE_VERSION;
        ad[1..33].copy_from_slice(session_id);
        ad[33..37].copy_from_slice(&iteration.to_be_bytes());
        ad[37..69].copy_from_slice(session_ad);

        ad
    }
}

impl TryFrom<&[u8]> for GroupMessage {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let invalid = || Error::Protocol("Invalid group message format".to_string());

        let (header, ciphertext) = bytes
            .split_at_checked(MESSAGE_HEADER_LEN)
            .ok_or_else(invalid)?;
        let (version, rest) = header.split_at(1);
        if version != [MESSAGE_VERSION] {
            return Err(Error::Protocol(
                "Unsupported group message version".to_string(),
            ));
        }
        let (session_id, rest) = rest.split_at(32);
        let (iteration, signature) = rest.split_at(4);

        Ok(Self {
            session_id: session_id.try_into().map_err(|_| invalid())?,
            iteration: u32::from_be_bytes(iteration.try_into().map_err(|_| invalid())?),
            signature: signature.try_into().map_err(|_| invalid())?,
            ciphertext: ciphertext.to_vec(),
        })
    }
}

/// A sender key as it is handed to a group member: enough to decrypt the
/// sender's messages from `iteration` onwards, and nothing earlier.
///
/// It only ever exists as the payload of a pairwise message.
pub(crate) struct Distribution {
    /// The public half of the sender's per-session signing key.
    pub(crate) session_id: [u8; 32],
    pub(crate) iteration: u32,
    pub(crate) chain_key: Box<[u8; 32]>,
    pub(crate) group_id: Vec<u8>,
}

impl Distribution {
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(DISTRIBUTION_HEADER_LEN + self.group_id.len());
        bytes.extend_from_slice(DISTRIBUTION_MAGIC);
        bytes.extend_from_slice(&self.session_id);
        bytes.extend_from_slice(&self.iteration.to_be_bytes());
        bytes.extend_from_slice(self.chain_key.as_slice());
        bytes.extend_from_slice(&self.group_id);

        bytes
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let invalid = || Error::Protocol("Message is not a group session key".to_string());

        let (header, group_id) = bytes
            .split_at_checked(DISTRIBUTION_HEADER_LEN)
            .ok_or_else(invalid)?;
        let (magic, rest) = header.split_at(DISTRIBUTION_MAGIC.len());
        if magic != DISTRIBUTION_MAGIC {
            return Err(invalid());
        }
        let (session_id, rest) = rest.split_at(32);
        let (iteration, key) = rest.split_at(4);

        let mut chain_key = Box::new([0u8; 32]);
        chain_key.copy_from_slice(key);

        Ok(Self {
            session_id: session_id.try_into().map_err(|_| invalid())?,
            iteration: u32::from_be_bytes(iteration.try_into().map_err(|_| invalid())?),
            chain_key,
            group_id: group_id.to_vec(),
        })
    }
}

impl Drop for Distribution {
    fn drop(&mut self) {
        self.chain_key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> GroupMessage {
        GroupMessage {
            session_id: [7; 32],
            iteration: 0x0102_0304,
            signature: [9; 64],
            ciphertext: vec![1, 2, 3],
        }
    }

    #[test]
    fn test_message_round_trip() {
        let bytes = message().to_bytes();

        assert_eq!(bytes.len(), MESSAGE_HEADER_LEN + 3);
        assert_eq!(GroupMessage::from_bytes(&bytes).unwrap(), message());
    }

    #[test]
    fn test_message_rejects_truncated_and_unknown_versions() {
        let bytes = message().to_bytes();

        assert!(GroupMessage::from_bytes(&bytes[..MESSAGE_HEADER_LEN - 1]).is_err());
        assert!(GroupMessage::from_bytes(&[]).is_err());

        let mut unknown = bytes;
        unknown[0] = 2;
        assert!(GroupMessage::from_bytes(&unknown).is_err());
    }

    #[test]
    fn test_distribution_round_trip() {
        let distribution = Distribution {
            session_id: [3; 32],
            iteration: 41,
            chain_key: Box::new([5; 32]),
            group_id: b"book club".to_vec(),
        };
        let decoded = Distribution::from_bytes(&distribution.to_bytes()).unwrap();

        assert_eq!(decoded.session_id, [3; 32]);
        assert_eq!(decoded.iteration, 41);
        assert_eq!(decoded.chain_key.as_ref(), &[5; 32]);
        assert_eq!(decoded.group_id, b"book club");
    }

    #[test]
    fn test_distribution_rejects_ordinary_payloads() {
        assert!(Distribution::from_bytes(b"hello").is_err());
        assert!(Distribution::from_bytes(&[0u8; DISTRIBUTION_HEADER_LEN]).is_err());
        assert!(Distribution::from_bytes(&DISTRIBUTION_MAGIC[..]).is_err());
    }
}
