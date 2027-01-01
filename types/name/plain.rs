//! Plaintext names

use std::{collections::HashSet, sync::LazyLock};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::BitName;

/// Endings that all mean the same BitName, so that `alice.p2p`, `alice.bit` and
/// plain `alice` are one name. Names that were registered with an ending that
/// is added or removed later would change, so this list must be final before
/// the chain is activated. An ending in this list never counts as an ICANN one.
const BITNAME_ENDINGS: &[&str] = &[
    "p2p", "alt", "bit", "i2p", "ecx", "ecash", "sat", "anarchy", "punk",
];

/// ICANN endings, one per line. Internationalized endings are in punycode.
/// The list is frozen: endings that ICANN adds later are ordinary parts of a
/// name.
static ICANN_ENDINGS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    include_str!("../../res/names/icann_endings.txt")
        .lines()
        .filter(|ending| !BITNAME_ENDINGS.contains(ending))
        .collect()
});

/// Index in table 2 for all of `BITNAME_ENDINGS`
const BITNAME_SUFFIX: u8 = 1;
/// Common ICANN endings, which table 2 can store as an index after
/// `BITNAME_SUFFIX`. Other endings are written out in the name field.
/// Only ever append to this list.
const ICANN_SUFFIXES: &[&str] = &[
    "com", "org", "net", "edu", "gov", "mil", "int", "info", "biz", "io", "co",
    "ai", "app", "dev", "xyz", "me", "tv", "cc", "eu", "us", "uk", "ca", "au",
    "de", "fr", "nl", "ch", "it", "es", "se", "pl", "ru", "jp", "cn", "kr",
    "in", "br", "mx",
];

/// Marks a name that was cut. Names are ASCII, so this can't be part of one.
const ELLIPSIS: &str = "…";
const NAME_SIZE: usize = 32;
/// Longest name whose text is accepted, which is also what fits in a payload
/// field
const MAX_NAME_LEN: usize = 255;
/// Limit of DNS for the part of a name before the ending
const MAX_ICANN_LABEL_LEN: usize = 63;

#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum PlainNameError {
    #[error("a name can't be empty, or have nothing before or after the dot")]
    Empty,
    #[error(
        "a name can have at most {MAX_NAME_LEN} characters, or \
         {MAX_ICANN_LABEL_LEN} before an ICANN ending"
    )]
    TooLong,
    #[error("names can only have the characters a-z, 0-9 and hyphen")]
    InvalidCharacter,
    #[error(
        "a name can't have a hyphen at the start, at the end, or next to a dot"
    )]
    OuterHyphen,
    #[error("a name can have only one dot")]
    TooManyDots,
    #[error("unknown suffix {0}")]
    UnknownSuffix(u8),
    #[error("malformed name field")]
    Malformed,
    #[error("the name was cut, and its payload has no full name")]
    MissingFullName,
    #[error("the name doesn't match its hash in table 1")]
    WrongHash,
}

/// Check the canonical form of a name: a-z, 0-9 and hyphen, with at most one
/// dot. An ending that is neither a BitName nor an ICANN one is just a part of
/// the name, so `alice.bob` is an ordinary name, separate from `alice`.
pub fn check_plain_name(name: &str) -> Result<(), PlainNameError> {
    let (label, ending) = match name.split_once('.') {
        Some((label, ending)) => (label, Some(ending)),
        None => (name, None),
    };
    if ending.is_some_and(|ending| ending.contains('.')) {
        return Err(PlainNameError::TooManyDots);
    }
    for part in std::iter::once(label).chain(ending) {
        if part.is_empty() {
            return Err(PlainNameError::Empty);
        }
        if !part
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
        {
            return Err(PlainNameError::InvalidCharacter);
        }
        if part.starts_with('-') || part.ends_with('-') {
            return Err(PlainNameError::OuterHyphen);
        }
    }
    let is_icann = ending.is_some_and(|ending| ICANN_ENDINGS.contains(ending));
    if name.len() > MAX_NAME_LEN
        || (is_icann && label.len() > MAX_ICANN_LABEL_LEN)
    {
        return Err(PlainNameError::TooLong);
    }
    Ok(())
}

fn strip_ending<'a>(name: &'a str, ending: &str) -> Option<&'a str> {
    name.strip_suffix(ending)?
        .strip_suffix('.')
        .filter(|label| !label.is_empty() && !label.contains('.'))
}

/// The one form of a name that is hashed, stored and shown: in lowercase, and
/// without a BitName ending. `google.com.p2p` isn't a name, so it stays as it
/// is, and can't be mistaken for `google.com`.
pub fn canonical_name(name: &str) -> String {
    let name = name.to_ascii_lowercase();
    BITNAME_ENDINGS
        .iter()
        .find_map(|ending| strip_ending(&name, ending))
        .map(str::to_owned)
        .unwrap_or(name)
}

/// Turn what someone typed into the canonical name, if it is valid
pub fn parse_plain_name(name: &str) -> Result<String, PlainNameError> {
    let name = canonical_name(name);
    let () = check_plain_name(&name)?;
    Ok(name)
}

/// Hash of a full name. "Alice" and "alice.p2p" have the hash of "alice".
pub fn name_hash(name: &str) -> BitName {
    BitName(blake3::hash(canonical_name(name).as_bytes()).into())
}

/// `true` for names like `example.com`, which the ICANN Superkey can assign
pub fn is_icann_name(name: &str) -> bool {
    name.split_once('.')
        .is_some_and(|(_, ending)| ICANN_ENDINGS.contains(ending))
        && check_plain_name(name).is_ok()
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
    /// 1 for a BitName, or the index of a common ICANN ending after that.
    /// 0 means that the ending is written in `name`.
    pub suffix: u8,
}

impl PlainName {
    pub fn new(full_name: &str) -> Result<Self, PlainNameError> {
        let full_name = parse_plain_name(full_name)?;
        let (suffix, stem) = if full_name.contains('.') {
            ICANN_SUFFIXES
                .iter()
                .zip(BITNAME_SUFFIX + 1..)
                .find_map(|(ending, index)| {
                    strip_ending(&full_name, ending).map(|stem| (index, stem))
                })
                .unwrap_or((0, full_name.as_str()))
        } else {
            (BITNAME_SUFFIX, full_name.as_str())
        };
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
        let len = self
            .name
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(NAME_SIZE);
        if self.name[len..].iter().any(|byte| *byte != 0) {
            return Err(PlainNameError::Malformed);
        }
        let stem = std::str::from_utf8(&self.name[..len])
            .map_err(|_| PlainNameError::Malformed)?;
        let ending = match self.suffix {
            0 | BITNAME_SUFFIX => return Ok(stem.to_owned()),
            index => ICANN_SUFFIXES
                .get((index - BITNAME_SUFFIX - 1) as usize)
                .ok_or(PlainNameError::UnknownSuffix(index))?,
        };
        Ok(format!("{stem}.{ending}"))
    }

    /// Full name, checked against its hash. `full_name` comes from the
    /// payload, and is required if the name was cut.
    pub fn verify(
        &self,
        hash: &BitName,
        full_name: Option<&str>,
    ) -> Result<String, PlainNameError> {
        let full_name = if self.is_cut() {
            full_name.ok_or(PlainNameError::MissingFullName)?.to_owned()
        } else {
            self.text()?
        };
        // There is only one way to store a name
        if canonical_name(&full_name) != full_name
            || Self::new(&full_name)? != *self
        {
            return Err(PlainNameError::Malformed);
        }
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
    fn icann_list_is_frozen() {
        let list = include_str!("../../res/names/icann_endings.txt");
        assert_eq!(
            blake3::hash(list.as_bytes()).to_string(),
            "14f5914649a8a33b6d7e1d3da5f3c26970440a4faab7fcbb77a49ad40edb0265"
        );
        for ending in ICANN_SUFFIXES {
            assert!(ICANN_ENDINGS.contains(ending), "{ending}");
        }
        assert!(ICANN_SUFFIXES.len() < 254);
    }

    #[test]
    fn bitname_endings_are_interchangeable() {
        for ending in BITNAME_ENDINGS {
            for name in ["alice", "1739-0129", "com", "p2p"] {
                let with_ending = format!("{name}.{ending}");
                assert_eq!(parse_plain_name(&with_ending).unwrap(), name);
                assert_eq!(name_hash(&with_ending), name_hash(name));
                assert!(!is_icann_name(&with_ending), "{with_ending}");
            }
            for name in ["google.com", "www.alice", "alice.p2p", ""] {
                let name = format!("{name}.{ending}");
                assert!(parse_plain_name(&name).is_err(), "{name}");
                assert!(PlainName::new(&name).is_err(), "{name}");
            }
        }
        assert_eq!(parse_plain_name("Alice.P2P").unwrap(), "alice");
        assert_ne!(name_hash("google.com"), name_hash("google.com.p2p"));
        assert_ne!(name_hash("google.com"), name_hash("google"));
        assert_ne!(name_hash("alice.bob"), name_hash("alice"));
        assert!(!is_icann_name("alice.bob"));
    }

    #[test]
    fn allowed_characters() {
        for name in ["a", "0", "luke-jr", "a--b", "a.id", "alice.bob", "a.1-2"]
        {
            assert_eq!(check_plain_name(name), Ok(()), "{name}");
        }
        for name in
            ["Alice", "a_b", "a b", "a!", "a:b", "ä", "a_b.com", "a.b_c"]
        {
            assert_eq!(
                check_plain_name(name),
                Err(PlainNameError::InvalidCharacter),
                "{name}"
            );
        }
        for name in ["-a", "a-", "-", "-a.com", "a-.bob", "a.-b", "a.b-"] {
            assert_eq!(
                check_plain_name(name),
                Err(PlainNameError::OuterHyphen),
                "{name}"
            );
        }
        for name in ["bbc.co.uk", "google.com.p2p", "a..b"] {
            assert_eq!(
                check_plain_name(name),
                Err(PlainNameError::TooManyDots),
                "{name}"
            );
        }
        for name in ["", ".com", ".p2p", ".", "a."] {
            assert_eq!(
                check_plain_name(name),
                Err(PlainNameError::Empty),
                "{name}"
            );
        }
        for (n, ending, is_ok) in [
            (255, "", true),
            (256, "", false),
            (63, ".com", true),
            (64, ".com", false),
            (251, ".bob", true),
            (252, ".bob", false),
        ] {
            let name = format!("{}{ending}", "a".repeat(n));
            assert_eq!(check_plain_name(&name).is_ok(), is_ok, "{n}{ending}");
        }
    }

    #[test]
    fn plain_name_roundtrip() {
        for name in ["alice", "google.com", "example.pizza", "alice.bob"] {
            let plain = PlainName::new(name).unwrap();
            assert_eq!(plain.verify(&name_hash(name), None).unwrap(), name);
        }
        for (name, suffix) in [
            ("alice", 1),
            ("alice.p2p", 1),
            ("google.com", 2),
            ("example.pizza", 0),
            ("alice.bob", 0),
        ] {
            assert_eq!(PlainName::new(name).unwrap().suffix, suffix, "{name}");
        }
        // The same name, stored differently
        for (name, suffix) in [("alice", 0), ("google.com", 0)] {
            let mut field = [0; NAME_SIZE];
            field[..name.len()].copy_from_slice(name.as_bytes());
            let plain = PlainName {
                name: field,
                suffix,
            };
            assert_eq!(
                plain.verify(&name_hash(name), None),
                Err(PlainNameError::Malformed)
            );
        }
        assert_eq!(name_hash("Alice"), name_hash("alice"));
        assert_eq!(PlainName::new("Alice"), PlainName::new("alice"));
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
