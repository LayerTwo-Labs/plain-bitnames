//! Derivation of the keys of a wallet from its seed

use bip32ish::{ChildIndex, U31};

use super::bip32;
use crate::types::{THIS_SIDECHAIN, authorization::SigningKey};

/// The seed of a BIP39 mnemonic. Wallets have no BIP39 passphrase.
pub fn seed(mnemonic: &bip39::Mnemonic) -> [u8; 64] {
    bip39::Seed::new(mnemonic, "")
        .as_bytes()
        .try_into()
        .unwrap()
}

/// Derive via path m/43'/1899'/0'/<SIDECHAIN_NUMBER>'/0'/<PURPOSE>'
/// (m / bip43 purpose / eCash Token / purpose (0) / sidechain number /
/// account / purpose)
fn account(seed: &[u8], purpose: u32) -> Result<bip32::Xpriv, bip32::Error> {
    let mut xpriv = bip32::new_master_xpriv(seed);
    for index in [43, 1899, 0, THIS_SIDECHAIN as u32, 0, purpose] {
        xpriv = xpriv.derive_hardened(U31::new(index).unwrap())?;
    }
    Ok(xpriv)
}

pub fn child(
    xpriv: bip32::Xpriv,
    index: u32,
) -> Result<bip32::Xpriv, bip32::Error> {
    let res = match ChildIndex::from(index) {
        ChildIndex::Hardened { index } => xpriv.derive_hardened(index)?,
        ChildIndex::NonHardened { index } => {
            xpriv.derive_non_hardened(index)?
        }
    };
    Ok(res)
}

/// Key of the address with this index
pub fn tx_signing_key(
    seed: &[u8],
    index: u32,
) -> Result<SigningKey, bip32::Error> {
    let xpriv = child(account(seed, 0)?, index)?;
    let sk = SigningKey::from_scalar(xpriv.secret_scalar)
        .expect("expected secret scalar to be non-zero");
    Ok(sk)
}

/// Parent of the keys that own BitNames
pub fn master_xsk(seed: &[u8]) -> Result<bip32::Xpriv, bip32::Error> {
    account(seed, 1)
}
