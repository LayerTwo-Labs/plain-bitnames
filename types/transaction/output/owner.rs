//! Owners of coins

use borsh::BorshSerialize;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    BitNameSeqId, Hash,
    address::Address,
    error::ParseAddress as ParseAddressError,
    util::serde::{display_fromstr_human_readable, hexstr_human_readable},
};

/// How a coin held by a BitName can be spent. Other versions are reserved, so
/// they can't be decoded.
#[derive(
    BorshSerialize,
    Clone,
    Copy,
    Debug,
    Default,
    Deserialize,
    Eq,
    Hash,
    PartialEq,
    Serialize,
    ToSchema,
)]
pub enum CoinVersion {
    /// The live key can spend it at once
    #[default]
    Spending,
    /// The live key can spend it after a wait, or at once together with the
    /// deepest vault
    Savings,
    /// Announced withdrawal from savings, which anyone can complete after the
    /// wait
    WithdrawalWaiting {
        /// Hash of the announced destinations
        #[schema(value_type = String)]
        #[serde(with = "hexstr_human_readable")]
        destinations_hash: Hash,
    },
}

#[derive(
    BorshSerialize,
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    Hash,
    PartialEq,
    Serialize,
    ToSchema,
)]
pub enum CoinOwner {
    Address(#[serde(with = "display_fromstr_human_readable")] Address),
    /// Whoever controls the BitName with this ID
    Name {
        id: BitNameSeqId,
        #[serde(default)]
        version: CoinVersion,
    },
}

impl CoinOwner {
    pub const fn spending(id: BitNameSeqId) -> Self {
        Self::Name {
            id,
            version: CoinVersion::Spending,
        }
    }

    pub const fn savings(id: BitNameSeqId) -> Self {
        Self::Name {
            id,
            version: CoinVersion::Savings,
        }
    }

    pub fn address(&self) -> Option<Address> {
        match self {
            Self::Address(address) => Some(*address),
            Self::Name { .. } => None,
        }
    }

    /// Format for a deposit from the mainchain, without prefix and checksum.
    /// For a BitName, this is one byte for the version and 4 for the ID. A coin
    /// that waits to be withdrawn has no format, because it can't be deposited.
    pub fn as_base58(&self) -> Option<String> {
        match self {
            Self::Address(address) => Some(address.as_base58()),
            Self::Name { id, version } => {
                let version = match version {
                    CoinVersion::Spending => 0,
                    CoinVersion::Savings => 1,
                    CoinVersion::WithdrawalWaiting { .. } => return None,
                };
                let mut bytes = vec![version];
                bytes.extend(id.to_u32().to_be_bytes());
                Some(bitcoin::base58::encode(&bytes))
            }
        }
    }

    /// Format with `s{sidechain_number}_` prefix and a checksum postfix
    pub fn format_for_deposit(&self) -> Option<String> {
        self.as_base58()
            .map(|encoded| crate::address::format_for_deposit(&encoded))
    }

    pub fn name(&self) -> Option<(BitNameSeqId, CoinVersion)> {
        match self {
            Self::Address(_) => None,
            Self::Name { id, version } => Some((*id, *version)),
        }
    }
}

impl From<Address> for CoinOwner {
    fn from(address: Address) -> Self {
        Self::Address(address)
    }
}

/// Parses the format of [`CoinOwner::as_base58`]
impl std::str::FromStr for CoinOwner {
    type Err = ParseAddressError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bytes = bitcoin::base58::decode(s)?;
        if let Ok([version, id @ ..]) = <[u8; 5]>::try_from(bytes.as_slice()) {
            let id = BitNameSeqId::new(u32::from_be_bytes(id));
            return match version {
                0 if id != BitNameSeqId::NONE => Ok(Self::spending(id)),
                1 if id != BitNameSeqId::NONE => Ok(Self::savings(id)),
                _ => Err(ParseAddressError::UnknownNameFormat),
            };
        }
        s.parse::<Address>().map(Self::Address)
    }
}

impl std::fmt::Display for CoinOwner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address(address) => address.fmt(f),
            Self::Name { id, version } => {
                let version = match version {
                    CoinVersion::Spending => "spending",
                    CoinVersion::Savings => "savings",
                    CoinVersion::WithdrawalWaiting { .. } => {
                        "waiting to be withdrawn"
                    }
                };
                write!(f, "{id} ({version})")
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn deposit_format() {
        let id = BitNameSeqId::new(1012);
        for owner in [
            CoinOwner::spending(id),
            CoinOwner::savings(id),
            CoinOwner::spending(BitNameSeqId::FIRST),
            Address([7; 20]).into(),
            Address::ALL_ZEROS.into(),
        ] {
            let encoded = owner.as_base58().unwrap();
            assert_eq!(encoded.parse::<CoinOwner>().unwrap(), owner);
            let deposit = owner.format_for_deposit().unwrap();
            assert_eq!(deposit.split('_').nth(1), Some(encoded.as_str()));
        }
        let encode = |bytes: &[u8]| bitcoin::base58::encode(bytes);
        for invalid in [
            encode(&[2, 0, 0, 0, 1]),
            encode(&[0, 0, 0, 0, 0]),
            encode(&[1; 19]),
        ] {
            assert!(invalid.parse::<CoinOwner>().is_err());
        }
    }
}
