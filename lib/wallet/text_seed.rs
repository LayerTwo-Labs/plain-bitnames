//! Seed words and keys from text, such as random typing

use bitcoin::hashes::{Hash as _, sha256};

use super::{bip32, derive};
use crate::types::{Address, PublicKey, authorization::get_address};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WordCount {
    Twelve,
    #[default]
    TwentyFour,
}

impl WordCount {
    /// Number of bytes of the hash that the words encode
    pub fn entropy_len(self) -> usize {
        match self {
            Self::Twelve => 16,
            Self::TwentyFour => 32,
        }
    }
}

/// What a text leads to. The same text always gives the same result.
// Doesn't implement `Debug`, so that the words can't end up in a log
pub struct TextSeed {
    /// SHA-256 of the text
    pub hash: [u8; 32],
    /// BIP39 words of the first bytes of the hash, as in BitWindow
    pub mnemonic: String,
    /// The first key that a wallet with these words uses to own a BitName
    pub public_key: PublicKey,
    /// The first address of a wallet with these words
    pub address: Address,
}

impl TextSeed {
    pub fn new(text: &str, words: WordCount) -> Result<Self, bip32::Error> {
        let hash = sha256::Hash::hash(text.as_bytes()).to_byte_array();
        let mnemonic = bip39::Mnemonic::from_entropy(
            &hash[..words.entropy_len()],
            bip39::Language::English,
        )
        .expect("16 and 32 bytes are valid entropy sizes");
        let seed = derive::seed(&mnemonic);
        let owner_key = derive::child(derive::master_xsk(&seed)?, 0)?;
        let signing_key = derive::tx_signing_key(&seed, 0)?;
        Ok(Self {
            hash,
            mnemonic: mnemonic.phrase().to_owned(),
            public_key: PublicKey(owner_key.xpub().pubkey),
            address: get_address(signing_key.into()),
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::wallet::Wallet;

    #[test]
    fn restored_wallet_has_the_same_keys() -> anyhow::Result<()> {
        for (text, words) in [
            ("asdf jkl; 1234", WordCount::Twelve),
            ("asdf jkl; 1234", WordCount::TwentyFour),
            ("\u{fc}n\u{ef}code\n", WordCount::TwentyFour),
        ] {
            let res = TextSeed::new(text, words)?;
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos();
            let dir = std::env::temp_dir()
                .join(format!("bitnames_test_text_seed_{nanos}"));
            let wallet = Wallet::new(&dir)?;
            wallet.set_seed_from_mnemonic(&res.mnemonic)?;
            let public_key = wallet.get_new_xpubkey()?.pubkey;
            let address = wallet.get_new_address()?;
            drop(wallet);
            std::fs::remove_dir_all(&dir)?;
            assert_eq!(public_key, res.public_key);
            assert_eq!(address, res.address);
        }
        Ok(())
    }

    /// The words were computed by another program
    #[test]
    fn known_words() -> anyhow::Result<()> {
        let res = TextSeed::new("abc", WordCount::Twelve)?;
        assert_eq!(
            const_hex::encode(res.hash),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            res.mnemonic,
            "risk scheme quiz bulk brother vivid agree chimney \
             tattoo uniform mass elbow"
        );
        let res = TextSeed::new("abc", WordCount::TwentyFour)?;
        assert_eq!(
            res.mnemonic,
            "risk scheme quiz bulk brother vivid agree chimney \
             tattoo uniform mass electric ability radio mixture seed \
             kind toss aerobic yard busy abandon find prepare"
        );
        Ok(())
    }
}
