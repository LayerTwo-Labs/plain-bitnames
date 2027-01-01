//! The starting list of names, which is in table 1 before the first block.
//!
//! The files in `res/names` are made by
//! `cargo run -p plain_bitnames_types --example build_starting_names`.

use curve25519_dalek::Scalar;
use hex_literal::hex;
use thiserror::Error;

use crate::{
    BitNameSeqId, Hash, Network, PublicKey,
    authorization::SigningKey,
    constants,
    name::{
        GroupKind, NameRow, NameSetup, PlainNameError, Slot, Status,
        StoredState, UnitsNeeded, canonical_name, check_plain_name, name_hash,
    },
};

#[derive(Debug, Error)]
#[error(
    "the starting list of names has hash {}, not {}",
    const_hex::encode(.computed),
    const_hex::encode(.expected)
)]
pub struct WrongHash {
    pub expected: Hash,
    pub computed: Hash,
}

/// Ready-made rows, and the plaintext of each one
#[derive(Clone, Copy, Debug)]
pub struct StartingNames {
    /// 136-byte rows in ID order
    pub rows: &'static [u8],
    /// One name per line, in ID order
    pub plain_names: &'static str,
}

/// Plaintext of the Admin names, in ID order
// PLACEHOLDER: what the Admin names are called hasn't been decided
pub const ADMIN_NAMES: [&str; constants::LAST_ADMIN_ID as usize] = [
    "bitnames-icann-superkey",
    "bitnames-pre-registered",
    "bitnames-admin-3",
    "bitnames-admin-4",
    "bitnames-admin-5",
    "bitnames-admin-6",
    "bitnames-admin-7",
    "bitnames-admin-8",
    "bitnames-admin-9",
    "bitnames-admin-10",
    "bitnames-admin-11",
];

/// Admin rows 3 to 11 have one key each
pub const N_ADMIN_KEYS: usize = 9;

/// BLAKE3 of the starting rows. Rows 3 to 11 hold no key yet on these
/// networks, so nobody can sign for them.
// PLACEHOLDER: the Admin keys haven't been chosen
const PLACEHOLDER_ROWS_HASH: Hash =
    hex!("63b65030be66b513a2be41a39effa5168448d61bcf4097b127eb31a551ad2085");
/// BLAKE3 of the starting rows on regtest, where the Admin keys are public
const REGTEST_ROWS_HASH: Hash =
    hex!("da2c54ed53e6a7d079d5dab40a4fcf4c036b098119349bc94e459ad3f76540d9");

/// The starting list, if it has the expected hash
pub fn starting_names(network: Network) -> Result<StartingNames, WrongHash> {
    let (rows, expected): (&'static [u8], _) = match network {
        Network::Forknet | Network::Mainnet | Network::Signet => (
            include_bytes!("../../res/names/placeholder_rows.bin"),
            PLACEHOLDER_ROWS_HASH,
        ),
        Network::Regtest => (
            include_bytes!("../../res/names/regtest_rows.bin"),
            REGTEST_ROWS_HASH,
        ),
    };
    let computed = blake3::hash(rows).into();
    if computed != expected {
        return Err(WrongHash { expected, computed });
    }
    Ok(StartingNames {
        rows,
        plain_names: include_str!("../../res/names/plain_names.txt"),
    })
}

/// Public keys for testing, so that tests can sign for Admin names on regtest
pub fn regtest_admin_signing_key(id: BitNameSeqId) -> SigningKey {
    let mut hasher =
        blake3::Hasher::new_derive_key("BitNames regtest Admin key");
    hasher.update(&id.to_u32().to_be_bytes());
    let mut key_material = [0u8; 64];
    hasher.finalize_xof().fill(&mut key_material);
    SigningKey::from_scalar(Scalar::from_bytes_mod_order_wide(&key_material))
        .expect("regtest Admin scalar should be non-zero")
}

/// Compressed keys of rows 3 to 11 on regtest
pub fn regtest_admin_keys() -> [[u8; 32]; N_ADMIN_KEYS] {
    std::array::from_fn(|index| {
        let id = BitNameSeqId::new(index as u32 + 3);
        PublicKey::from_secret_key(&regtest_admin_signing_key(id).to_scalar())
            .compress()
            .0
            .to_bytes()
    })
}

/// Admin rows: 1 and 2 are the same 2-of-3 group of rows 3 to 5, whose vaults
/// are rows 6 to 8, whose vaults are rows 9 to 11.
pub fn admin_rows(keys: &[[u8; 32]; N_ADMIN_KEYS]) -> Vec<NameRow> {
    (1..=constants::LAST_ADMIN_ID)
        .map(|n| {
            let mut slots: [Slot; crate::name::N_SLOTS] = Default::default();
            let mut owner_key = NameRow::NO_KEY;
            if n <= 2 {
                for (slot, member) in slots.iter_mut().zip(3..=5) {
                    *slot = Slot::Member(
                        GroupKind::TwoOfThree,
                        BitNameSeqId::new(member),
                    );
                }
            } else {
                owner_key = keys[n as usize - 3];
                if n <= 8 {
                    slots[0] = Slot::Vault(BitNameSeqId::new(n + 3));
                }
            }
            NameRow {
                id: BitNameSeqId::new(n),
                name_hash: name_hash(ADMIN_NAMES[n as usize - 1]),
                owner_key,
                payload_hash: Hash::default(),
                slots,
                status: Status {
                    state: StoredState::Locked,
                    icann: false,
                    units_needed: UnitsNeeded::default(),
                },
            }
        })
        .collect()
}

#[derive(Debug, Error)]
pub enum BuildError {
    #[error("`{name}`")]
    Name {
        name: String,
        source: PlainNameError,
    },
    #[error("`{0}` has an ending that isn't part of the name, or capitals")]
    NotCanonical(String),
    #[error("`{0}` is listed twice")]
    Duplicate(String),
    #[error("invalid key for `{0}`")]
    Key(String),
}

/// Build the starting rows and plaintext names: Admin names, then names with
/// existing keys, then Pre-Registered names.
pub fn build(
    admin_keys: &[[u8; 32]; N_ADMIN_KEYS],
    existing: &[(String, PublicKey)],
    pre_registered: &[String],
) -> Result<(Vec<u8>, String), BuildError> {
    let mut rows = admin_rows(admin_keys);
    let mut names: Vec<String> =
        ADMIN_NAMES.iter().map(|name| (*name).to_owned()).collect();
    for (name, key) in existing {
        let id = BitNameSeqId::new(rows.len() as u32 + 1);
        let row = NameRow::new(
            id,
            name_hash(name),
            Hash::default(),
            &NameSetup::key(*key),
        )
        .map_err(|_| BuildError::Key(name.clone()))?;
        rows.push(row);
        names.push(name.clone());
    }
    for name in pre_registered {
        rows.push(NameRow::pre_registered(
            BitNameSeqId::new(rows.len() as u32 + 1),
            name_hash(name),
            constants::PRE_REGISTERED_OWNER_ID,
        ));
        names.push(name.clone());
    }
    let mut seen = std::collections::HashSet::new();
    for name in &names {
        let () = check_plain_name(name).map_err(|source| BuildError::Name {
            name: name.clone(),
            source,
        })?;
        if canonical_name(name) != *name {
            return Err(BuildError::NotCanonical(name.clone()));
        }
        if !seen.insert(name) {
            return Err(BuildError::Duplicate(name.clone()));
        }
    }
    let rows = rows.iter().flat_map(NameRow::to_bytes).collect();
    let mut plain_names = names.join("\n");
    plain_names.push('\n');
    Ok((rows, plain_names))
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::name::ROW_SIZE;

    #[test]
    fn starting_files_are_consistent() {
        for network in [
            Network::Forknet,
            Network::Mainnet,
            Network::Regtest,
            Network::Signet,
        ] {
            let start = starting_names(network).unwrap();
            let mut names = start.plain_names.lines();
            let mut n = 0;
            for bytes in start.rows.chunks(ROW_SIZE) {
                n += 1;
                let row = NameRow::from_bytes(bytes).unwrap();
                assert_eq!(row.id, BitNameSeqId::new(n));
                let name = names.next().unwrap();
                check_plain_name(name).unwrap();
                assert_eq!(canonical_name(name), name);
                assert_eq!(name_hash(name), row.name_hash);
            }
            assert_eq!(names.next(), None);
            assert!(n > constants::LAST_ADMIN_ID);
            let keys = match network {
                Network::Regtest => regtest_admin_keys(),
                _ => [NameRow::NO_KEY; N_ADMIN_KEYS],
            };
            let admin: Vec<u8> = admin_rows(&keys)
                .iter()
                .flat_map(NameRow::to_bytes)
                .collect();
            assert!(start.rows.starts_with(&admin));
        }
    }
}
