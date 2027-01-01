//! How people refer to BitNames and to those who are paid

use serde_with::{DeserializeFromStr, SerializeDisplay};
use thiserror::Error;
use utoipa::{PartialSchema, ToSchema, openapi};

use crate::{
    Address, BitNameSeqId, PublicKey,
    name::{GroupKind, PlainNameError, parse_plain_name},
};

#[derive(Clone, Debug, Error, Eq, PartialEq)]
#[error("`{text}` isn't a BitName ID or a valid name")]
pub struct ParseNameRefError {
    text: String,
    source: PlainNameError,
}

/// An ID such as `1739-0129`, or a plaintext name. Text that looks like an ID
/// is always an ID, unless it starts with `name:` or has an ending.
#[derive(
    Clone,
    Debug,
    DeserializeFromStr,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    SerializeDisplay,
)]
pub enum NameRef {
    Id(BitNameSeqId),
    Name(String),
}

impl NameRef {
    const NAME_PREFIX: &str = "name:";
}

impl std::str::FromStr for NameRef {
    type Err = ParseNameRefError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let name = match s.strip_prefix(Self::NAME_PREFIX) {
            Some(name) => name,
            None => {
                if let Ok(id) = s.parse() {
                    return Ok(Self::Id(id));
                }
                s
            }
        };
        let name =
            parse_plain_name(name).map_err(|source| ParseNameRefError {
                text: s.to_owned(),
                source,
            })?;
        Ok(Self::Name(name))
    }
}

impl std::fmt::Display for NameRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Id(id) => id.fmt(f),
            Self::Name(name) => {
                let ambiguous = name.starts_with(Self::NAME_PREFIX)
                    || name.parse::<BitNameSeqId>().is_ok();
                if ambiguous {
                    f.write_str(Self::NAME_PREFIX)?;
                }
                f.write_str(name)
            }
        }
    }
}

impl From<BitNameSeqId> for NameRef {
    fn from(id: BitNameSeqId) -> Self {
        Self::Id(id)
    }
}

/// Who a payment goes to: an address, a BitName such as `alice`, or its
/// savings, such as `alice (savings)`. Names have no spaces, so this isn't
/// ambiguous.
#[derive(Clone, Debug, DeserializeFromStr, Eq, PartialEq, SerializeDisplay)]
pub enum Destination {
    Address(Address),
    Name { name: NameRef, savings: bool },
}

impl Destination {
    const SAVINGS: &str = " (savings)";
}

impl std::str::FromStr for Destination {
    type Err = ParseNameRefError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(address) = s.parse() {
            return Ok(Self::Address(address));
        }
        let (name, savings) = match s.strip_suffix(Self::SAVINGS) {
            Some(name) => (name, true),
            None => (s, false),
        };
        Ok(Self::Name {
            name: name.parse()?,
            savings,
        })
    }
}

impl std::fmt::Display for Destination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Address(address) => address.fmt(f),
            Self::Name { name, savings } => {
                name.fmt(f)?;
                if *savings {
                    f.write_str(Self::SAVINGS)?;
                }
                Ok(())
            }
        }
    }
}

impl From<Address> for Destination {
    fn from(address: Address) -> Self {
        Self::Address(address)
    }
}

/// A key, or a group such as `2-of-3:alice,bob,carol`
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OwnerRef {
    Key(PublicKey),
    Group {
        kind: GroupKind,
        members: Vec<NameRef>,
    },
}

impl std::str::FromStr for OwnerRef {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let Some((kind, members)) = s.split_once(':') else {
            return s
                .parse()
                .map(Self::Key)
                .map_err(|err| format!("invalid key: {err}"));
        };
        let members = members
            .split(',')
            .map(|member| member.trim().parse())
            .collect::<Result<_, _>>()
            .map_err(|err: ParseNameRefError| err.to_string())?;
        Ok(Self::Group {
            kind: kind.trim().parse()?,
            members,
        })
    }
}

/// A friend with units, such as `alice=100`
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FriendRef {
    pub name: NameRef,
    pub units: u8,
}

impl std::str::FromStr for FriendRef {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (name, units) = s
            .split_once('=')
            .ok_or_else(|| "expected `<BitName>=<units>`".to_owned())?;
        Ok(Self {
            name: name
                .trim()
                .parse()
                .map_err(|err: ParseNameRefError| err.to_string())?,
            units: units
                .trim()
                .parse()
                .map_err(|err| format!("invalid units: {err}"))?,
        })
    }
}

macro_rules! string_schema {
    ($($ident:ident),+) => {$(
        impl PartialSchema for $ident {
            fn schema() -> openapi::RefOr<openapi::schema::Schema> {
                <String as PartialSchema>::schema()
            }
        }

        impl ToSchema for $ident {
            fn name() -> std::borrow::Cow<'static, str> {
                std::borrow::Cow::Borrowed(stringify!($ident))
            }
        }
    )+};
}

string_schema!(NameRef, Destination);

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn roundtrip() {
        let id = BitNameSeqId::FIRST;
        let name = |name: &str| NameRef::Name(name.to_owned());
        for (text, expected) in [
            ("1739-0129", NameRef::Id(id)),
            ("alice", name("alice")),
            ("name:1739-0129", name("1739-0129")),
        ] {
            let parsed: NameRef = text.parse().unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), text);
            for savings in [false, true] {
                let dest = Destination::Name {
                    name: parsed.clone(),
                    savings,
                };
                assert_eq!(dest.to_string().parse(), Ok(dest));
            }
        }
        assert_eq!("Alice".parse(), Ok(name("alice")));
        assert_eq!("alice.bit".parse(), Ok(name("alice")));
        // A name that looks like an ID can also be written with an ending
        assert_eq!("1739-0129.p2p".parse(), Ok(name("1739-0129")));
        assert!("a b".parse::<Destination>().is_err());
        assert_eq!(
            "2-of-3:alice, 1739-0129,name:bob".parse(),
            Ok(OwnerRef::Group {
                kind: GroupKind::TwoOfThree,
                members: vec![name("alice"), NameRef::Id(id), name("bob")],
            })
        );
        assert_eq!(
            "alice=95".parse(),
            Ok(FriendRef {
                name: name("alice"),
                units: 95
            })
        );
        let address = Address([9; 20]);
        assert_eq!(address.to_string().parse(), Ok(Destination::from(address)));
    }
}
