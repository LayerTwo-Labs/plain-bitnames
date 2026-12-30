//! Optional payloads that nodes gossip outside of blocks

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

use serde::{Deserialize, Serialize};
use serde_with::{DeserializeAs, SerializeAs};
use thiserror::Error;
use utoipa::ToSchema;

use crate::{Hash, PublicKey, util::serde::hexstr_human_readable};

pub const FIRST_PAYLOAD_SIZE: usize = 320;
pub const BODY_SIZE: usize = 287;
pub const SECOND_PAYLOAD_SIZE: usize = 512;
pub const SECOND_BODY_SIZE: usize = 479;

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum PayloadError {
    #[error("a payload must be {expected} bytes, not {received}")]
    WrongSize { expected: usize, received: usize },
    #[error("the payload is {0} bytes too long")]
    TooLong(usize),
    #[error("`{0}` is longer than 255 bytes")]
    FieldTooLong(&'static str),
    #[error("malformed payload field of type {0}")]
    InvalidField(u8),
}

macro_rules! payload {
    ($(#[$outer:meta])* $ident:ident, $size:expr, $body_size:expr) => {
        $(#[$outer])*
        #[derive(borsh::BorshSerialize, Clone, Debug, Eq, PartialEq)]
        pub struct $ident {
            /// Layout of `body`
            pub version: u8,
            pub body: Box<[u8; $body_size]>,
            /// BLAKE3 of the next payload. All zeros means none.
            pub next_hash: Hash,
        }

        impl $ident {
            pub fn to_bytes(&self) -> [u8; $size] {
                let mut res = [0; $size];
                res[0] = self.version;
                res[1..1 + $body_size].copy_from_slice(self.body.as_slice());
                res[1 + $body_size..].copy_from_slice(&self.next_hash);
                res
            }

            pub fn from_bytes(bytes: &[u8]) -> Result<Self, PayloadError> {
                let bytes: &[u8; $size] = bytes.try_into().map_err(|_| {
                    PayloadError::WrongSize {
                        expected: $size,
                        received: bytes.len(),
                    }
                })?;
                Ok(Self {
                    version: bytes[0],
                    body: Box::new(
                        bytes[1..1 + $body_size].try_into().unwrap(),
                    ),
                    next_hash: bytes[1 + $body_size..].try_into().unwrap(),
                })
            }

            /// Payload with a body that is padded with zeros
            pub fn new(
                version: u8,
                body: &[u8],
                next_hash: Hash,
            ) -> Result<Self, PayloadError> {
                let mut padded = [0; $body_size];
                padded
                    .get_mut(..body.len())
                    .ok_or(PayloadError::TooLong(
                        body.len().saturating_sub($body_size),
                    ))?
                    .copy_from_slice(body);
                Ok(Self {
                    version,
                    body: Box::new(padded),
                    next_hash,
                })
            }

            pub fn hash(&self) -> Hash {
                blake3::hash(&self.to_bytes()).into()
            }
        }

        impl Serialize for $ident {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                if serializer.is_human_readable() {
                    const_hex::encode(self.to_bytes()).serialize(serializer)
                } else {
                    serde_with::Bytes::serialize_as(
                        &self.to_bytes(),
                        serializer,
                    )
                }
            }
        }

        impl<'de> Deserialize<'de> for $ident {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                use serde::de::Error as _;
                let bytes: Vec<u8> = if deserializer.is_human_readable() {
                    const_hex::decode(String::deserialize(deserializer)?)
                        .map_err(D::Error::custom)?
                } else {
                    serde_with::Bytes::deserialize_as(deserializer)?
                };
                Self::from_bytes(&bytes).map_err(D::Error::custom)
            }
        }
    };
}

payload!(
    /// The payload in table 2, whose hash is in table 1
    FirstPayload,
    FIRST_PAYLOAD_SIZE,
    BODY_SIZE
);
payload!(
    /// The payload in table 3, whose hash is in the first payload
    SecondPayload,
    SECOND_PAYLOAD_SIZE,
    SECOND_BODY_SIZE
);

/// Fields of a version 1 body
#[derive(
    Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema,
)]
#[serde(default)]
pub struct PayloadFields {
    #[schema(value_type = Option<String>)]
    pub ipv4: Option<SocketAddrV4>,
    #[schema(value_type = Option<String>)]
    pub ipv6: Option<SocketAddrV6>,
    /// Minimum fee for a PayMail message, in sats
    pub paymail_fee_sats: Option<u64>,
    /// Encryption key, if it isn't the owner key
    pub encryption_key: Option<PublicKey>,
    pub greeting: Option<String>,
    pub z_address: Option<String>,
    pub contacts: Option<String>,
    /// Required for names over 32 bytes
    pub full_name: Option<String>,
    /// .onion address for a multisig name
    pub onion: Option<String>,
    /// Hash of a second payload
    #[schema(value_type = String)]
    #[serde(with = "hexstr_human_readable")]
    pub next_hash: Hash,
}

impl PayloadFields {
    pub const VERSION: u8 = 1;

    const IPV4: u8 = 1;
    const IPV6: u8 = 2;
    const PAYMAIL_FEE: u8 = 3;
    const ENCRYPTION_KEY: u8 = 4;
    const GREETING: u8 = 5;
    const Z_ADDRESS: u8 = 6;
    const CONTACTS: u8 = 7;
    const FULL_NAME: u8 = 8;
    const ONION: u8 = 9;

    /// Encode as fields with a 1-byte type, a 1-byte length and a value.
    /// Type 0 ends the list.
    pub fn encode(&self) -> Result<FirstPayload, PayloadError> {
        let Self {
            ipv4,
            ipv6,
            paymail_fee_sats,
            encryption_key,
            greeting,
            z_address,
            contacts,
            full_name,
            onion,
            next_hash,
        } = self;
        let mut body = Vec::new();
        let mut push = |field: u8, value: &[u8]| {
            body.extend([field, value.len() as u8]);
            body.extend(value);
        };
        if let Some(addr) = ipv4 {
            let port = addr.port().to_be_bytes();
            push(Self::IPV4, &[&addr.ip().octets()[..], &port].concat());
        }
        if let Some(addr) = ipv6 {
            let port = addr.port().to_be_bytes();
            push(Self::IPV6, &[&addr.ip().octets()[..], &port].concat());
        }
        if let Some(fee) = paymail_fee_sats {
            push(Self::PAYMAIL_FEE, &fee.to_be_bytes());
        }
        if let Some(key) = encryption_key {
            push(Self::ENCRYPTION_KEY, key.compress().0.as_bytes());
        }
        for (field, label, value) in [
            (Self::FULL_NAME, "full name", full_name),
            (Self::ONION, "onion", onion),
            (Self::Z_ADDRESS, "z-address", z_address),
            (Self::CONTACTS, "contacts", contacts),
            (Self::GREETING, "greeting", greeting),
        ] {
            if let Some(value) = value {
                if value.len() > u8::MAX as usize {
                    return Err(PayloadError::FieldTooLong(label));
                }
                push(field, value.as_bytes());
            }
        }
        FirstPayload::new(Self::VERSION, &body, *next_hash)
    }

    /// Decode a payload. A version 0 body is plain text, and becomes the
    /// greeting. Unknown fields and versions are ignored.
    pub fn decode(payload: &FirstPayload) -> Result<Self, PayloadError> {
        let mut res = Self {
            next_hash: payload.next_hash,
            ..Self::default()
        };
        match payload.version {
            0 => {
                let text = String::from_utf8_lossy(payload.body.as_slice());
                let text = text.trim_end_matches('\0');
                if !text.is_empty() {
                    res.greeting = Some(text.to_owned());
                }
                return Ok(res);
            }
            Self::VERSION => (),
            _ => return Ok(res),
        }
        let mut rest = payload.body.as_slice();
        while let [field, len, tail @ ..] = rest
            && *field != 0
        {
            let field = *field;
            let invalid = || PayloadError::InvalidField(field);
            let (value, tail) =
                tail.split_at_checked(*len as usize).ok_or_else(invalid)?;
            rest = tail;
            let text = || {
                std::str::from_utf8(value)
                    .map(|text| Some(text.to_owned()))
                    .map_err(|_| invalid())
            };
            match field {
                Self::IPV4 => {
                    let (ip, port) =
                        value.split_first_chunk::<4>().ok_or_else(invalid)?;
                    let port = port.try_into().map_err(|_| invalid())?;
                    res.ipv4 = Some(SocketAddrV4::new(
                        Ipv4Addr::from(*ip),
                        u16::from_be_bytes(port),
                    ));
                }
                Self::IPV6 => {
                    let (ip, port) =
                        value.split_first_chunk::<16>().ok_or_else(invalid)?;
                    let port = port.try_into().map_err(|_| invalid())?;
                    res.ipv6 = Some(SocketAddrV6::new(
                        Ipv6Addr::from(*ip),
                        u16::from_be_bytes(port),
                        0,
                        0,
                    ));
                }
                Self::PAYMAIL_FEE => {
                    let fee = value.try_into().map_err(|_| invalid())?;
                    res.paymail_fee_sats = Some(u64::from_be_bytes(fee));
                }
                Self::ENCRYPTION_KEY => {
                    let key: [u8; 32] =
                        value.try_into().map_err(|_| invalid())?;
                    res.encryption_key =
                        Some(PublicKey::try_from(key).map_err(|_| invalid())?);
                }
                Self::GREETING => res.greeting = text()?,
                Self::Z_ADDRESS => res.z_address = text()?,
                Self::CONTACTS => res.contacts = text()?,
                Self::FULL_NAME => res.full_name = text()?,
                Self::ONION => res.onion = text()?,
                _ => (),
            }
        }
        Ok(res)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn sizes() {
        let first = FirstPayload::new(0, b"hello", [1; 32]).unwrap();
        assert_eq!(first.to_bytes().len(), 320);
        assert_eq!(FirstPayload::from_bytes(&first.to_bytes()), Ok(first));
        let second = SecondPayload::new(0, &[7; 479], [1; 32]).unwrap();
        assert_eq!(second.to_bytes().len(), 512);
        assert_eq!(SecondPayload::from_bytes(&second.to_bytes()), Ok(second));
        assert_eq!(
            FirstPayload::new(0, &[1; 288], [0; 32]),
            Err(PayloadError::TooLong(1))
        );
    }

    #[test]
    fn fields_roundtrip() {
        let fields = PayloadFields {
            ipv4: Some("1.2.3.4:80".parse().unwrap()),
            ipv6: Some("[::1]:8080".parse().unwrap()),
            paymail_fee_sats: Some(1000),
            encryption_key: Some(PublicKey::from_secret_key(
                &curve25519_dalek::Scalar::from(5u64),
            )),
            greeting: Some("héllo".to_owned()),
            z_address: Some("zs1".to_owned()),
            contacts: Some("me@example.com".to_owned()),
            full_name: Some("a".repeat(40)),
            onion: Some("abc.onion".to_owned()),
            next_hash: [9; 32],
        };
        let payload = fields.encode().unwrap();
        assert_eq!(PayloadFields::decode(&payload), Ok(fields));
        let text = FirstPayload::new(0, b"hi", [0; 32]).unwrap();
        assert_eq!(
            PayloadFields::decode(&text).unwrap().greeting.as_deref(),
            Some("hi")
        );
        let malformed = FirstPayload::new(1, &[1, 200, 1], [0; 32]).unwrap();
        assert_eq!(
            PayloadFields::decode(&malformed),
            Err(PayloadError::InvalidField(1))
        );
    }
}
