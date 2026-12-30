//! Plaintext names

use std::{collections::HashSet, sync::LazyLock};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::BitName;

/// ICANN endings, one per line. Internationalized endings are in punycode.
static ICANN_ENDINGS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    include_str!("../../res/names/icann_endings.txt")
        .lines()
        .collect()
});

/// Suffixes that table 2 can store as an index, starting from 1.
/// Only ever append to this list.
// PLACEHOLDER: the full list hasn't been decided
const SUFFIXES: &[&str] = &[".p2p"];

/// Marks a name that was cut. Names are ASCII, so this can't be part of one.
const ELLIPSIS: &str = "…";
const NAME_SIZE: usize = 32;
/// Longest name whose text is accepted, which is also what fits in a payload
/// field
const MAX_NAME_LEN: usize = 255;

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum PlainNameError {
    #[error("a name can't be empty")]
    Empty,
    #[error("a name can have at most {MAX_NAME_LEN} characters")]
    TooLong,
    #[error("names can only have visible ASCII characters, without spaces")]
    NotAscii,
    #[error("names must be in lowercase")]
    NotLowercase,
    #[error("unknown suffix {0}")]
    UnknownSuffix(u8),
    #[error("malformed name field")]
    Malformed,
    #[error("the name was cut, and its payload has no full name")]
    MissingFullName,
    #[error("the name doesn't match its hash in table 1")]
    WrongHash,
}

/// Check the text of a full name, including its suffix
pub fn check_plain_name(name: &str) -> Result<(), PlainNameError> {
    if name.is_empty() {
        Err(PlainNameError::Empty)
    } else if name.len() > MAX_NAME_LEN {
        Err(PlainNameError::TooLong)
    } else if !name.bytes().all(|byte| byte.is_ascii_graphic()) {
        Err(PlainNameError::NotAscii)
    } else if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
        Err(PlainNameError::NotLowercase)
    } else {
        Ok(())
    }
}

/// Hash of a full name. The name is turned into lowercase first, so that
/// "Alice" finds "alice".
pub fn name_hash(name: &str) -> BitName {
    BitName(blake3::hash(name.to_ascii_lowercase().as_bytes()).into())
}

/// `true` for names like `example.com`, which the ICANN Superkey can assign
pub fn is_icann_name(name: &str) -> bool {
    let Some((label, ending)) = name.split_once('.') else {
        return false;
    };
    check_plain_name(name).is_ok()
        && (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        && ICANN_ENDINGS.contains(ending)
}

/// A name as it is stored in table 2
#[derive(
    borsh::BorshSerialize,
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    PartialEq,
    Serialize,
)]
pub struct PlainName {
    /// Padded with zeros
    pub name: [u8; NAME_SIZE],
    /// Index into the suffix list, from 1. 0 means that the suffix is written
    /// in `name`.
    pub suffix: u8,
}

impl PlainName {
    pub fn new(full_name: &str) -> Result<Self, PlainNameError> {
        let () = check_plain_name(full_name)?;
        let (suffix, stem) = SUFFIXES
            .iter()
            .zip(1..)
            .find_map(|(suffix, index)| {
                full_name
                    .strip_suffix(suffix)
                    .filter(|stem| !stem.is_empty())
                    .map(|stem| (index, stem))
            })
            .unwrap_or((0, full_name));
        let mut name = [0; NAME_SIZE];
        if stem.len() <= NAME_SIZE {
            name[..stem.len()].copy_from_slice(stem.as_bytes());
        } else {
            let (head, tail) = name.split_at_mut(NAME_SIZE - ELLIPSIS.len());
            head.copy_from_slice(&stem.as_bytes()[..head.len()]);
            tail.copy_from_slice(ELLIPSIS.as_bytes());
        }
        Ok(Self { name, suffix })
    }

    pub fn is_cut(&self) -> bool {
        self.name.ends_with(ELLIPSIS.as_bytes())
    }

    /// Name and suffix as text. This is a shortened name if it was cut.
    pub fn text(&self) -> Result<String, PlainNameError> {
        let suffix = match self.suffix {
            0 => "",
            index => SUFFIXES
                .get(index as usize - 1)
                .ok_or(PlainNameError::UnknownSuffix(index))?,
        };
        let len = self
            .name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(NAME_SIZE);
        if self.name[len..].iter().any(|byte| *byte != 0) {
            return Err(PlainNameError::Malformed);
        }
        let stem = std::str::from_utf8(&self.name[..len])
            .map_err(|_| PlainNameError::NotAscii)?;
        Ok(format!("{stem}{suffix}"))
    }

    /// Full name, checked against its hash. `full_name` comes from the
    /// payload, and is required if the name was cut.
    pub fn verify(
        &self,
        hash: &BitName,
        full_name: Option<&str>,
    ) -> Result<String, PlainNameError> {
        let full_name = if self.is_cut() {
            let full_name = full_name.ok_or(PlainNameError::MissingFullName)?;
            if Self::new(full_name)? != *self {
                return Err(PlainNameError::Malformed);
            }
            full_name.to_owned()
        } else {
            self.text()?
        };
        let () = check_plain_name(&full_name)?;
        if name_hash(&full_name) != *hash {
            return Err(PlainNameError::WrongHash);
        }
        Ok(full_name)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn icann_names() {
        for name in ["google.com", "a-b.org", "1.co", "xn--bcher-kva.de"] {
            assert!(is_icann_name(name), "{name}");
        }
        // a bare ending such as "apple" is an ordinary name
        for name in [
            "apple",
            "com",
            "Google.com",
            "a.b.com",
            ".com",
            "-a.com",
            "a-.com",
            "a_b.com",
            "alice.p2p",
            "alice.onion",
            "",
        ] {
            assert!(!is_icann_name(name), "{name}");
        }
    }

    #[test]
    fn plain_name_roundtrip() {
        for name in ["alice", "google.com", "alice.p2p", ".p2p"] {
            let plain = PlainName::new(name).unwrap();
            assert_eq!(plain.verify(&name_hash(name), None).unwrap(), name);
        }
        assert_eq!(PlainName::new("alice.p2p").unwrap().suffix, 1);
        assert_eq!(name_hash("Alice"), name_hash("alice"));
        assert_eq!(PlainName::new("Alice"), Err(PlainNameError::NotLowercase));
    }

    #[test]
    fn long_names_are_cut() {
        let full = "a".repeat(33);
        let hash = name_hash(&full);
        let plain = PlainName::new(&full).unwrap();
        assert!(plain.is_cut());
        assert_eq!(plain.text().unwrap(), format!("{}…", "a".repeat(29)));
        assert_eq!(
            plain.verify(&hash, None),
            Err(PlainNameError::MissingFullName)
        );
        assert_eq!(plain.verify(&hash, Some(&full)).unwrap(), full);
        assert_eq!(
            plain.verify(&hash, Some(&"a".repeat(34))),
            Err(PlainNameError::WrongHash)
        );
        assert!(!PlainName::new(&"a".repeat(32)).unwrap().is_cut());
    }
}
