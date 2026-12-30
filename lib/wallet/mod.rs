use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
    sync::Arc,
};

use bip32ish::U31;
use bitcoin::Amount;
use fallible_iterator::FallibleIterator as _;
use futures::{Stream, StreamExt};
use heed::{
    EnvFlags,
    byteorder::BigEndian,
    types::{Bytes, SerdeBincode, Str, U8, U32},
};
use parking_lot::RwLock;
use rayon::prelude::ParallelSliceMut;
use serde::{Deserialize, Serialize};
use sneed::{DbError, Env, UnitKey};
use tokio_stream::{StreamMap, wrappers::WatchStream};

use crate::{
    types::{
        Address, AmountOverflowError, BitNameSeqId, BitcoinOutputContent,
        BlockHash, CoinOwner, CoinVersion, CoinbaseTxid, FilledOutput,
        GetValue, Hash, InPoint, OutPoint, OutPointKey, Output, OutputContent,
        SpentOutput, THIS_SIDECHAIN, Transaction, TxData, Txid, VERSION,
        Version, WithdrawalOutputContent,
        authorization::{
            self, Authorization, Signature, SigningKey, VerifyingKey,
            get_address, rand_core::CryptoRng,
        },
        bitname_data::XPublicKey,
        constants::{MAX_RESERVATION_AGE, MIN_RESERVATION_AGE},
        ecies,
        hashes::BitName,
        keys::{PublicKey, SecretKey},
        name::{RevealedName, check_plain_name, name_hash},
        state::BitNameReservationPosition,
        transaction::{
            NameSignature, PartialTransaction,
            outpoint::{COINBASE_MATURITY, DEPOSIT_MATURITY},
        },
        wallet::Balance,
    },
    util::Watchable,
};

pub mod bip32;
pub mod error;
pub use error::Error;
mod names;
pub use crate::types::wallet::NameRole;

/// Marker type for Wallet Env
pub struct WalletEnv;

type DatabaseUnique<KC, DC> = sneed::DatabaseUnique<KC, DC, WalletEnv>;
type RoTxn<'a> = sneed::RoTxn<'a, heed::AnyTls, WalletEnv>;

/// Up to where a wallet has looked for its BitNames
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NameScan {
    pub tip: BlockHash,
    pub last_id: BitNameSeqId,
}

#[derive(Clone)]
pub struct Wallet {
    pub env: sneed::Env<heed::WithoutTls, WalletEnv>,
    /// Map each address to it's index
    address_to_index: DatabaseUnique<SerdeBincode<Address>, U32<BigEndian>>,
    /// Sidechain and mainchain heights for each reservation txid
    bitname_reservation_heights: DatabaseUnique<
        SerdeBincode<Txid>,
        SerdeBincode<BitNameReservationPosition>,
    >,
    /// Associates reservation commitments with plaintext BitNames
    bitname_reservations: DatabaseUnique<SerdeBincode<[u8; 32]>, Str>,
    /// Sidechain heights for each coinbase txid
    coinbase_height:
        DatabaseUnique<SerdeBincode<CoinbaseTxid>, SerdeBincode<u32>>,
    /// Mainchain heights for each deposit txid
    deposit_mainchain_height:
        DatabaseUnique<SerdeBincode<bitcoin::Txid>, SerdeBincode<u32>>,
    /// Map each address index to an address
    index_to_address: DatabaseUnique<U32<BigEndian>, SerdeBincode<Address>>,
    /// Map each public key index to a public key
    index_to_pubkey: DatabaseUnique<U32<BigEndian>, SerdeBincode<PublicKey>>,
    /// Associates BitNames with plaintext names
    known_bitnames: DatabaseUnique<SerdeBincode<BitName>, Str>,
    /// BitNames that this wallet has something to do with
    names: DatabaseUnique<U32<BigEndian>, SerdeBincode<NameRole>>,
    name_scan: DatabaseUnique<UnitKey, SerdeBincode<NameScan>>,
    /// Payloads of this wallet's BitNames by their hash, so that they can be
    /// sent again
    payloads: DatabaseUnique<SerdeBincode<Hash>, Bytes>,
    /// Map each public key to it's index
    pubkey_to_index: DatabaseUnique<SerdeBincode<PublicKey>, U32<BigEndian>>,
    // Seed is always [u8; 64], but due to serde not implementing serialize
    // for [T; 64], use heed's `Bytes`
    // TODO: Don't store the seed in plaintext.
    seed: DatabaseUnique<U8, Bytes>,
    stxos: DatabaseUnique<OutPointKey, SerdeBincode<SpentOutput>>,
    utxos: DatabaseUnique<OutPointKey, SerdeBincode<FilledOutput>>,
    /// Coins that a transaction in the mempool already spends
    in_mempool: Arc<RwLock<HashSet<OutPoint>>>,
    /// Owner keys that were derived to look for names. This is slow.
    derived_keys: Arc<RwLock<HashMap<u32, [u8; 32]>>>,
    _version: DatabaseUnique<UnitKey, SerdeBincode<Version>>,
}

/// Whether the wallet can use a coin without waiting or asking anyone
fn can_spend_freely(
    owner: &CoinOwner,
    names: &BTreeMap<BitNameSeqId, NameRole>,
) -> bool {
    match owner {
        CoinOwner::Address(_) => true,
        CoinOwner::Name {
            id,
            version: CoinVersion::Spending,
        } => names.get(id) == Some(&NameRole::Owner),
        CoinOwner::Name {
            id: _,
            version:
                CoinVersion::Savings | CoinVersion::WithdrawalWaiting { .. },
        } => false,
    }
}

impl Wallet {
    pub const NUM_DBS: u32 = 16;

    pub fn new(path: &Path) -> Result<Self, Error> {
        std::fs::create_dir_all(path)?;
        // Wallet data includes the BIP39 seed in plaintext today. Restrict the
        // directory so only the node user can read it (best-effort on Unix).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = std::fs::Permissions::from_mode(0o700);
            std::fs::set_permissions(path, perms)?;
        }
        let env = {
            let mut env_open_options =
                heed::EnvOpenOptions::new().read_txn_without_tls();
            env_open_options
                .map_size(64 * 1024 * 1024) // 64MB
                .max_dbs(Self::NUM_DBS);
            // Wallet durability flags:
            // - WRITE_MAP reduces copy overhead for writes.
            // - NO_READ_AHEAD improves random access on SSDs.
            //
            // Unlike the node state DB, we deliberately do NOT set NO_SYNC /
            // NO_META_SYNC / MAP_ASYNC here. The wallet stores the BIP39 seed
            // and spendable UTXO metadata that cannot be reconstructed from
            // the public chain alone after a crash; fsync on commit is the
            // correct durability trade-off.
            //
            // TODO: Don't store the seed in plaintext (encrypt at rest).
            #[cfg(not(windows))]
            let durable_flags = EnvFlags::WRITE_MAP | EnvFlags::NO_READ_AHEAD;
            // With WRITE_MAP, LMDB opens no sync handle for the meta page, but
            // a Windows commit without NO_SYNC writes the meta page to it.
            #[cfg(windows)]
            let durable_flags = EnvFlags::empty();
            unsafe { env_open_options.flags(durable_flags) };
            unsafe { Env::open(&env_open_options, path) }?
        };
        let mut rwtxn = env.write_txn()?;
        let address_to_index =
            DatabaseUnique::create(&env, &mut rwtxn, "address_to_index")?;
        let bitname_reservation_heights = DatabaseUnique::create(
            &env,
            &mut rwtxn,
            "bitname_reservation_heights",
        )?;
        let bitname_reservations =
            DatabaseUnique::create(&env, &mut rwtxn, "bitname_reservations")?;
        let coinbase_height =
            DatabaseUnique::create(&env, &mut rwtxn, "coinbase_height")?;
        let deposit_mainchain_height = DatabaseUnique::create(
            &env,
            &mut rwtxn,
            "deposit_mainchain_height",
        )?;
        let index_to_address =
            DatabaseUnique::create(&env, &mut rwtxn, "index_to_address")?;
        let index_to_pubkey =
            DatabaseUnique::create(&env, &mut rwtxn, "index_to_pubkey")?;
        let known_bitnames =
            DatabaseUnique::create(&env, &mut rwtxn, "known_bitnames")?;
        let names = DatabaseUnique::create(&env, &mut rwtxn, "names")?;
        let name_scan = DatabaseUnique::create(&env, &mut rwtxn, "name_scan")?;
        let payloads = DatabaseUnique::create(&env, &mut rwtxn, "payloads")?;
        let pubkey_to_index =
            DatabaseUnique::create(&env, &mut rwtxn, "pubkey_to_index")?;
        let seed_db = DatabaseUnique::create(&env, &mut rwtxn, "seed")?;
        let stxos = DatabaseUnique::create(&env, &mut rwtxn, "stxos")?;
        let utxos = DatabaseUnique::create(&env, &mut rwtxn, "utxos")?;
        let version = DatabaseUnique::create(&env, &mut rwtxn, "version")?;
        match version.try_get(&rwtxn, &())? {
            Some(db_version)
                if db_version
                    < Version {
                        major: 0,
                        minor: 22,
                        patch: 0,
                    } =>
            {
                return Err(Error::IncompatibleVersion {
                    version: db_version,
                    db_path: env.path().to_path_buf(),
                });
            }
            Some(_) => (),
            None => version.put(&mut rwtxn, &(), &*VERSION)?,
        }
        rwtxn.commit()?;
        Ok(Self {
            env,
            address_to_index,
            bitname_reservation_heights,
            bitname_reservations,
            coinbase_height,
            deposit_mainchain_height,
            index_to_address,
            index_to_pubkey,
            known_bitnames,
            names,
            name_scan,
            payloads,
            pubkey_to_index,
            seed: seed_db,
            stxos,
            utxos,
            in_mempool: Arc::default(),
            derived_keys: Default::default(),
            _version: version,
        })
    }

    fn get_tx_signing_key(
        &self,
        rotxn: &RoTxn,
        index: u32,
    ) -> Result<SigningKey, error::GetTxSigningKey> {
        let seed = self.seed.try_get(rotxn, &0)?.ok_or(error::NoSeed)?;
        let mut xpriv = bip32::new_master_xpriv(seed);
        // derive via path m/43'/1899'/0'/<SIDECHAIN_NUMBER>'/0'/0'/index
        // (m / bip43 purpose / eCash Token / purpose (0) / sidechain number /
        // account /  purpose (0) / index)
        {
            xpriv = xpriv.derive_hardened(U31::new(43).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(1899).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(0).unwrap())?;
            xpriv = xpriv
                .derive_hardened(U31::new(THIS_SIDECHAIN as u32).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(0).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(0).unwrap())?;
            match bip32ish::ChildIndex::from(index) {
                bip32ish::ChildIndex::Hardened { index } => {
                    xpriv = xpriv.derive_hardened(index)?;
                }
                bip32ish::ChildIndex::NonHardened { index } => {
                    xpriv = xpriv.derive_non_hardened(index)?;
                }
            }
        }
        let sk = SigningKey::from_scalar(xpriv.secret_scalar)
            .expect("expected secret scalar to be non-zero");
        Ok(sk)
    }

    /// Get the tx signing key that corresponds to the provided address
    fn get_tx_signing_key_for_addr(
        &self,
        rotxn: &RoTxn,
        address: &Address,
    ) -> Result<SigningKey, Error> {
        let addr_idx = self
            .address_to_index
            .try_get(rotxn, address)?
            .ok_or(Error::AddressDoesNotExist { address: *address })?;
        let signing_key = self.get_tx_signing_key(rotxn, addr_idx)?;
        // sanity check that signing key corresponds to address
        {
            let vk = VerifyingKey::from(&signing_key);
            assert_eq!(*address, get_address(vk));
        }
        Ok(signing_key)
    }

    // Get master secret key
    fn get_master_xsk(
        &self,
        rotxn: &RoTxn,
    ) -> Result<bip32::Xpriv, error::GetSecretKey> {
        let seed = self.seed.try_get(rotxn, &0)?.ok_or(error::NoSeed)?;
        let mut xpriv = bip32::new_master_xpriv(seed);
        // derive via path m/43'/1899'/0'/<SIDECHAIN_NUMBER>'/0'/1'
        // (m / bip43 purpose / eCash Token / purpose (0) / sidechain number /
        // account /  purpose (1))
        {
            xpriv = xpriv.derive_hardened(U31::new(43).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(1899).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(0).unwrap())?;
            xpriv = xpriv
                .derive_hardened(U31::new(THIS_SIDECHAIN as u32).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(0).unwrap())?;
            xpriv = xpriv.derive_hardened(U31::new(1).unwrap())?;
        }
        Ok(xpriv)
    }

    // Get master public key
    pub fn get_master_xpk(
        &self,
        rotxn: &RoTxn,
    ) -> Result<XPublicKey, error::GetSecretKey> {
        let master_xsk = self.get_master_xsk(rotxn)?;
        let master_xpk = master_xsk.xpub();
        let master_xpk = XPublicKey {
            pubkey: PublicKey(master_xpk.pubkey),
            chaincode: master_xpk.chaincode.0,
        };
        Ok(master_xpk)
    }

    fn get_xsecret_key(
        &self,
        rotxn: &RoTxn,
        index: u32,
    ) -> Result<bip32::Xpriv, error::GetSecretKey> {
        let mut xsk = self.get_master_xsk(rotxn)?;
        match bip32ish::ChildIndex::from(index) {
            bip32ish::ChildIndex::Hardened { index } => {
                xsk = xsk.derive_hardened(index)?;
            }
            bip32ish::ChildIndex::NonHardened { index } => {
                xsk = xsk.derive_non_hardened(index)?;
            }
        }
        Ok(xsk)
    }

    /// Get the secret key that corresponds to the provided public key
    fn get_secret_key_for_pubkey(
        &self,
        rotxn: &RoTxn,
        pubkey: &PublicKey,
    ) -> Result<SecretKey, Error> {
        let pubkey_idx = self.pubkey_to_index.try_get(rotxn, pubkey)?.ok_or(
            error::PubkeyDoesNotExist {
                cpk: pubkey.compress(),
            },
        )?;
        let xsecret_key = self.get_xsecret_key(rotxn, pubkey_idx)?;
        let secret_key = xsecret_key.secret_scalar;
        // sanity check that secret key corresponds to pubkey
        {
            assert_eq!(*pubkey, PublicKey::from_secret_key(&secret_key));
        }
        Ok(secret_key)
    }

    pub fn get_new_address(&self) -> Result<Address, Error> {
        let mut rwtxn = self.env.write_txn()?;
        let next_index = self
            .index_to_address
            .last(&rwtxn)?
            .map(|(idx, _)| idx + 1)
            .unwrap_or(0);
        let tx_signing_key = self.get_tx_signing_key(&rwtxn, next_index)?;
        let address = get_address(tx_signing_key.into());
        self.index_to_address
            .put(&mut rwtxn, &next_index, &address)?;
        self.address_to_index
            .put(&mut rwtxn, &address, &next_index)?;
        rwtxn.commit()?;
        Ok(address)
    }

    pub fn get_new_xpubkey(&self) -> Result<XPublicKey, Error> {
        let mut rwtxn = self.env.write_txn()?;
        let next_index = self
            .index_to_pubkey
            .last(&rwtxn)?
            .map(|(idx, _)| idx + 1)
            .unwrap_or(0);
        let xsecret_key = self.get_xsecret_key(&rwtxn, next_index)?;
        let xpubkey = {
            let xpk = xsecret_key.xpub();
            XPublicKey {
                pubkey: PublicKey(xpk.pubkey),
                chaincode: xpk.chaincode.0,
            }
        };
        self.index_to_pubkey
            .put(&mut rwtxn, &next_index, &xpubkey.pubkey)?;
        self.pubkey_to_index
            .put(&mut rwtxn, &xpubkey.pubkey, &next_index)?;
        rwtxn.commit()?;
        Ok(xpubkey)
    }

    /// Keys that this wallet can sign for BitNames with, and the next `lookahead`
    /// ones that it would use. A wallet that was restored from its seed finds
    /// its names with these.
    pub fn owner_keys(
        &self,
        lookahead: u32,
    ) -> Result<HashMap<[u8; 32], u32>, Error> {
        let has_seed = self.has_seed()?;
        let rotxn = self.env.read_txn()?;
        let mut res: HashMap<[u8; 32], u32> = self
            .index_to_pubkey
            .iter(&rotxn)?
            .map(|(index, key)| Ok((key.compress().0.to_bytes(), index)))
            .collect()?;
        if !has_seed {
            return Ok(res);
        }
        let next = self
            .index_to_pubkey
            .last(&rotxn)?
            .map_or(0, |(index, _)| index + 1);
        let mut derived = self.derived_keys.write();
        derived.retain(|index, _| *index >= next);
        for index in next..next.saturating_add(lookahead) {
            let key = match derived.get(&index) {
                Some(key) => *key,
                None => {
                    let xpub = self.get_xsecret_key(&rotxn, index)?.xpub();
                    let key = PublicKey(xpub.pubkey).compress().0.to_bytes();
                    derived.insert(index, key);
                    key
                }
            };
            res.insert(key, index);
        }
        Ok(res)
    }

    /// Make sure that every key up to `index` is in the wallet
    pub fn generate_owner_keys_through(&self, index: u32) -> Result<(), Error> {
        loop {
            let last = {
                let rotxn = self.env.read_txn()?;
                self.index_to_pubkey.last(&rotxn)?.map(|(last, _)| last)
            };
            if last.is_some_and(|last| last >= index) {
                return Ok(());
            }
            self.get_new_xpubkey()?;
        }
    }

    /// Keep coins that a transaction in the mempool already spends out of new
    /// transactions
    pub fn set_spent_in_mempool(&self, outpoints: HashSet<OutPoint>) {
        *self.in_mempool.write() = outpoints;
    }

    pub fn is_spent_in_mempool(&self, outpoint: &OutPoint) -> bool {
        self.in_mempool.read().contains(outpoint)
    }

    /// Whether this wallet has the secret key for `key`
    pub fn has_pubkey(&self, key: &PublicKey) -> Result<bool, Error> {
        let rotxn = self.env.read_txn()?;
        Ok(self.pubkey_to_index.try_get(&rotxn, key)?.is_some())
    }

    pub fn name_scan(&self) -> Result<Option<NameScan>, Error> {
        let rotxn = self.env.read_txn()?;
        Ok(self.name_scan.try_get(&rotxn, &())?)
    }

    /// BitNames that this wallet has something to do with
    pub fn names(&self) -> Result<BTreeMap<BitNameSeqId, NameRole>, Error> {
        let rotxn = self.env.read_txn()?;
        let names = self
            .names
            .iter(&rotxn)?
            .map(|(id, role)| Ok((BitNameSeqId::new(id), role)))
            .collect()?;
        Ok(names)
    }

    pub fn set_names(
        &self,
        names: &BTreeMap<BitNameSeqId, NameRole>,
        scan: &NameScan,
    ) -> Result<(), Error> {
        let mut rwtxn = self.env.write_txn()?;
        let old: Vec<u32> = self.names.iter_keys(&rwtxn)?.collect()?;
        for id in old {
            if !names.contains_key(&BitNameSeqId::new(id)) {
                self.names.delete(&mut rwtxn, &id)?;
            }
        }
        for (id, role) in names {
            self.names.put(&mut rwtxn, &id.to_u32(), role)?;
        }
        self.name_scan.put(&mut rwtxn, &(), scan)?;
        rwtxn.commit()?;
        Ok(())
    }

    /// Remember the text of a name
    pub fn put_plain_name(&self, plain_name: &str) -> Result<(), Error> {
        let mut rwtxn = self.env.write_txn()?;
        self.known_bitnames.put(
            &mut rwtxn,
            &name_hash(plain_name),
            &plain_name.to_ascii_lowercase(),
        )?;
        rwtxn.commit()?;
        Ok(())
    }

    /// Keep a payload, in order to send it again
    pub fn put_payload(&self, payload: &[u8]) -> Result<Hash, Error> {
        let hash = blake3::hash(payload).into();
        let mut rwtxn = self.env.write_txn()?;
        self.payloads.put(&mut rwtxn, &hash, payload)?;
        rwtxn.commit()?;
        Ok(hash)
    }

    pub fn get_payload(&self, hash: &Hash) -> Result<Option<Vec<u8>>, Error> {
        let rotxn = self.env.read_txn()?;
        let payload = self.payloads.try_get(&rotxn, hash)?;
        Ok(payload.map(<[u8]>::to_vec))
    }

    /// Overwrite the seed, or set it if it does not already exist.
    pub fn overwrite_seed(&self, seed: &[u8; 64]) -> Result<(), Error> {
        let mut rwtxn = self.env.write_txn()?;
        self.seed.put(&mut rwtxn, &0, seed)?;
        self.address_to_index.clear(&mut rwtxn)?;
        self.index_to_address.clear(&mut rwtxn)?;
        self.pubkey_to_index.clear(&mut rwtxn)?;
        self.index_to_pubkey.clear(&mut rwtxn)?;
        self.names.clear(&mut rwtxn)?;
        self.name_scan.clear(&mut rwtxn)?;
        self.utxos.clear(&mut rwtxn)?;
        self.stxos.clear(&mut rwtxn)?;
        self.bitname_reservations.clear(&mut rwtxn)?;
        rwtxn.commit()?;
        self.derived_keys.write().clear();
        Ok(())
    }

    pub fn has_seed(&self) -> Result<bool, Error> {
        let rotxn = self.env.read_txn()?;
        Ok(self
            .seed
            .try_get(&rotxn, &0)
            .map_err(DbError::from)?
            .is_some())
    }

    /// Set the seed, if it does not already exist
    pub fn set_seed(&self, seed: &[u8; 64]) -> Result<(), Error> {
        let rotxn = self.env.read_txn()?;
        match self.seed.try_get(&rotxn, &0).map_err(DbError::from)? {
            Some(current_seed) => {
                if current_seed == seed {
                    Ok(())
                } else {
                    Err(Error::SeedAlreadyExists)
                }
            }
            None => {
                drop(rotxn);
                self.overwrite_seed(seed)
            }
        }
    }

    /// Set the seed from a mnemonic seed phrase,
    /// if the seed does not already exist
    pub fn set_seed_from_mnemonic(&self, mnemonic: &str) -> Result<(), Error> {
        let mnemonic =
            bip39::Mnemonic::from_phrase(mnemonic, bip39::Language::English)
                .map_err(Error::ParseMnemonic)?;
        let seed = bip39::Seed::new(&mnemonic, "");
        let seed_bytes: [u8; 64] = seed.as_bytes().try_into().unwrap();
        self.set_seed(&seed_bytes)
    }

    pub fn decrypt_msg(
        &self,
        pubkey: &PublicKey,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        let rotxn = self.env.read_txn()?;
        let secret_key = self.get_secret_key_for_pubkey(&rotxn, pubkey)?;
        let res = ecies::decrypt(&secret_key, ciphertext)?;
        Ok(res)
    }

    /// Create a transaction with a fee only.
    pub fn create_regular_transaction(
        &self,
        spend_height: u32,
        main_height: u32,
        fee: bitcoin::Amount,
    ) -> Result<Transaction, Error> {
        self.create_regular_transaction_without(
            spend_height,
            main_height,
            fee,
            &HashSet::new(),
        )
    }

    /// Create a transaction with a fee only, which doesn't spend the `excluded`
    /// coins
    pub fn create_regular_transaction_without(
        &self,
        spend_height: u32,
        main_height: u32,
        fee: bitcoin::Amount,
        excluded: &HashSet<OutPoint>,
    ) -> Result<Transaction, Error> {
        // An operation on a BitName must spend at least one coin
        let (total, coins) = self.select_coins_without(
            spend_height,
            main_height,
            fee.max(Amount::from_sat(1)),
            excluded,
        )?;
        let change = total - fee;
        let inputs = coins.into_keys().collect::<Vec<_>>();
        let outputs = vec![Output::new(
            self.get_new_address()?,
            OutputContent::Bitcoin(BitcoinOutputContent(change)),
        )];
        Ok(Transaction::new(inputs.into(), outputs.into()))
    }

    pub fn create_withdrawal(
        &self,
        spend_height: u32,
        main_height: u32,
        main_address: bitcoin::Address<bitcoin::address::NetworkUnchecked>,
        value: bitcoin::Amount,
        main_fee: bitcoin::Amount,
        fee: bitcoin::Amount,
    ) -> Result<Transaction, Error> {
        tracing::trace!(
            fee = %fee.display_dynamic(),
            ?main_address,
            main_fee = %main_fee.display_dynamic(),
            value = %value.display_dynamic(),
            "Creating withdrawal"
        );
        let (total, coins) = self.select_coins(
            spend_height,
            main_height,
            value
                .checked_add(fee)
                .ok_or(AmountOverflowError)?
                .checked_add(main_fee)
                .ok_or(AmountOverflowError)?,
        )?;
        let change = total - value - fee - main_fee;
        let inputs = coins.into_keys().collect::<Vec<_>>();
        let outputs = vec![
            Output::new(
                self.get_new_address()?,
                OutputContent::Withdrawal(WithdrawalOutputContent {
                    value,
                    main_fee,
                    main_address,
                }),
            ),
            Output::new(
                self.get_new_address()?,
                OutputContent::Bitcoin(BitcoinOutputContent(change)),
            ),
        ];
        Ok(Transaction::new(inputs.into(), outputs.into()))
    }

    /// Pay each destination, and pay the change to a new address
    pub fn create_transfer(
        &self,
        spend_height: u32,
        main_height: u32,
        dests: &[(CoinOwner, bitcoin::Amount)],
        fee: bitcoin::Amount,
        memo: Option<Vec<u8>>,
    ) -> Result<Transaction, Error> {
        if dests.is_empty() {
            return Err(Error::NoTransferDestination);
        }
        let value = dests
            .iter()
            .try_fold(bitcoin::Amount::ZERO, |total, (_, value)| {
                total.checked_add(*value)
            })
            .ok_or(AmountOverflowError)?;
        let (total, coins) = self.select_coins(
            spend_height,
            main_height,
            value.checked_add(fee).ok_or(AmountOverflowError)?,
        )?;
        let change = total - value - fee;
        let inputs = coins.into_keys().collect::<Vec<_>>();
        let mut outputs: Vec<Output> = dests
            .iter()
            .map(|(owner, value)| {
                Output::new(
                    *owner,
                    OutputContent::Bitcoin(BitcoinOutputContent(*value)),
                )
            })
            .collect();
        if change != Amount::ZERO {
            outputs.push(Output::new(
                self.get_new_address()?,
                OutputContent::Bitcoin(BitcoinOutputContent(change)),
            ))
        }
        Ok(Transaction {
            memo: memo.unwrap_or_default(),
            ..Transaction::new(inputs.into(), outputs.into())
        })
    }

    /// The address of the last output if it belongs to this wallet, or else a
    /// new one
    fn last_own_address(&self, tx: &Transaction) -> Result<Address, Error> {
        if let Some(address) = tx
            .outputs
            .as_slice()
            .last()
            .and_then(|output| output.owner.address())
        {
            let rotxn = self.env.read_txn()?;
            if self.address_to_index.try_get(&rotxn, &address)?.is_some() {
                return Ok(address);
            }
        }
        self.get_new_address()
    }

    /// The reserved name and its nonce, for a reservation that belongs to
    /// `address`
    fn reveal_name(
        &self,
        rotxn: &RoTxn,
        address: &Address,
        plain_name: &str,
    ) -> Result<RevealedName, Error> {
        let signing_key = self.get_tx_signing_key_for_addr(rotxn, address)?;
        let hmac_key = blake3::hash(signing_key.to_scalar().as_bytes()).into();
        let name_hash = name_hash(plain_name);
        Ok(RevealedName {
            name_hash,
            nonce: blake3::keyed_hash(&hmac_key, &name_hash.0).into(),
        })
    }

    /// given a regular transaction, add a bitname reservation.
    /// given a bitname reservation tx, change the reserved name.
    /// panics if the tx is not regular or a bitname reservation tx.
    pub fn reserve_bitname(
        &self,
        tx: &mut Transaction,
        plain_name: &str,
    ) -> Result<(), Error> {
        assert!(
            tx.is_regular() || tx.is_reservation(),
            "this function only accepts a regular or bitname reservation tx"
        );
        let plain_name = &plain_name.to_ascii_lowercase();
        let () = check_plain_name(plain_name)?;
        // if the tx is already a reservation, re-use its address
        let reserved_address = tx
            .is_reservation()
            .then(|| tx.reservation_outputs().next_back())
            .flatten()
            .and_then(|output| output.owner.address());
        let reservation_addr = match reserved_address {
            Some(address) => address,
            None => self.last_own_address(tx)?,
        };
        let commitment = {
            let rotxn = self.env.read_txn()?;
            self.reveal_name(&rotxn, &reservation_addr, plain_name)?
                .commitment()
        };
        // store reservation data
        let mut rwtxn = self.env.write_txn()?;
        self.bitname_reservations
            .put(&mut rwtxn, &commitment, plain_name)?;
        self.known_bitnames.put(
            &mut rwtxn,
            &name_hash(plain_name),
            plain_name,
        )?;
        rwtxn.commit()?;
        // if the tx is regular, add a reservation output
        if tx.is_regular() {
            let reservation_output = Output::new(
                reservation_addr,
                OutputContent::BitNameReservation,
            );
            tx.outputs.push(reservation_output);
        };
        tx.data = Some(TxData::BitNameReservation { commitment });
        Ok(())
    }

    /// Find the oldest coin that reserves a name and can be used now
    pub fn find_reservation(
        &self,
        plain_name: &str,
        spend_height: u32,
        main_height: u32,
    ) -> Result<(OutPoint, RevealedName), Error> {
        // Search for the oldest valid reservation utxo by the following procedure:
        // For each reservation:
        // Ignore immature and expired reservations.
        // Get the corresponding signing key
        // Compute a reservation commitment for the bitname to be registered
        // If the computed commitment is the same as the reservation commitment,
        // then use this utxo if it is older than the current candidate.
        struct ReservationOutpointInfo {
            name: RevealedName,
            outpoint: OutPoint,
            position: BitNameReservationPosition,
        }
        let mut best_reservation_outpoint_info: Option<
            ReservationOutpointInfo,
        > = None;
        for (outpoint, filled_output) in self.get_utxos()?.into_iter() {
            let Some((reservation_txid, reservation_commitment)) =
                filled_output.reservation_data()
            else {
                continue;
            };
            if self.in_mempool.read().contains(&outpoint) {
                continue;
            }
            let rotxn = self.env.read_txn()?;
            let Some(reservation_heights) = self
                .bitname_reservation_heights
                .try_get(&rotxn, reservation_txid)?
            else {
                continue;
            };
            if spend_height
                .checked_sub(reservation_heights.sidechain)
                .is_none_or(|age| age < MIN_RESERVATION_AGE)
                || main_height
                    .checked_sub(reservation_heights.mainchain)
                    .is_none_or(|age| age > MAX_RESERVATION_AGE)
            {
                continue;
            }
            let Some(address) = filled_output.owner.address() else {
                continue;
            };
            let name = self.reveal_name(&rotxn, &address, plain_name)?;
            let commitment: blake3::Hash = name.commitment().into();
            // WARNING: This comparison MUST be done in constant time.
            // `blake3::Hash` handles this; DO NOT compare as byte arrays
            if commitment == *reservation_commitment {
                let replace = match &best_reservation_outpoint_info {
                    None => true,
                    Some(best) => {
                        let candidate_order = (
                            reservation_heights.sidechain,
                            reservation_heights.tx_index,
                        );
                        let best_order =
                            (best.position.sidechain, best.position.tx_index);
                        candidate_order < best_order
                            || (candidate_order == best_order
                                && outpoint < best.outpoint)
                    }
                };
                if replace {
                    best_reservation_outpoint_info =
                        Some(ReservationOutpointInfo {
                            name,
                            outpoint,
                            position: reservation_heights,
                        });
                }
            }
        }
        let info = best_reservation_outpoint_info.ok_or_else(|| {
            Error::NoBitnameReservation {
                plain_name: plain_name.to_owned(),
            }
        })?;
        Ok((info.outpoint, info.name))
    }

    /// Select coins worth at least `value`, which will be spendable after the
    /// sidechain height and prev_main_height are greater than or equal to
    /// the specified heights.
    pub fn select_coins(
        &self,
        spend_height: u32,
        main_height: u32,
        value: bitcoin::Amount,
    ) -> Result<(bitcoin::Amount, HashMap<OutPoint, FilledOutput>), Error> {
        self.select_coins_without(
            spend_height,
            main_height,
            value,
            &HashSet::new(),
        )
    }

    fn select_coins_without(
        &self,
        spend_height: u32,
        main_height: u32,
        value: bitcoin::Amount,
        excluded: &HashSet<OutPoint>,
    ) -> Result<(bitcoin::Amount, HashMap<OutPoint, FilledOutput>), Error> {
        let names = self.names()?;
        let rotxn = self.env.read_txn()?;
        let mut utxos: Vec<_> = self.utxos.iter(&rotxn)?.collect()?;
        // Parallel sort by value to accelerate coin selection on large wallets
        utxos.par_sort_unstable_by_key(|(_, output)| output.get_value());

        let mut selected = HashMap::new();
        let mut total = bitcoin::Amount::ZERO;
        // Value of coins that a transaction in the mempool already spends
        let mut in_mempool = bitcoin::Amount::ZERO;
        for (outpoint_key, output) in &utxos {
            let outpoint: OutPoint = outpoint_key.into();
            match outpoint {
                OutPoint::Coinbase { txid, vout: _ } => {
                    let coinbase_height =
                        self.coinbase_height.get(&rotxn, &txid)?;
                    if spend_height.checked_sub(coinbase_height).is_none_or(
                        |height_diff| height_diff < COINBASE_MATURITY,
                    ) {
                        continue;
                    }
                }
                OutPoint::Deposit(bitcoin::OutPoint { txid, vout: _ }) => {
                    let deposit_height =
                        self.deposit_mainchain_height.get(&rotxn, &txid)?;
                    if main_height.checked_sub(deposit_height).is_none_or(
                        |height_diff| height_diff < DEPOSIT_MATURITY,
                    ) {
                        continue;
                    }
                }
                OutPoint::Regular { .. }
                | OutPoint::UnsuccessfulWithdrawal { .. } => (),
            }
            if output.content.is_withdrawal()
                || !can_spend_freely(&output.owner, &names)
                || output.is_reservation()
                || output.get_value() == bitcoin::Amount::ZERO
            {
                continue;
            }
            if total >= value {
                break;
            }
            if excluded.contains(&outpoint) {
                continue;
            }
            if self.in_mempool.read().contains(&outpoint) {
                in_mempool = in_mempool
                    .checked_add(output.get_value())
                    .ok_or(AmountOverflowError)?;
                continue;
            }
            total = total
                .checked_add(output.get_value())
                .ok_or(AmountOverflowError)?;
            selected.insert(outpoint, output.clone());
        }
        if total < value {
            let with_mempool =
                total.checked_add(in_mempool).ok_or(AmountOverflowError)?;
            return Err(if with_mempool < value {
                Error::NotEnoughFunds
            } else {
                Error::FundsInMempool
            });
        }
        Ok((total, selected))
    }

    pub fn spend_utxos(
        &self,
        spent: &[(OutPoint, InPoint)],
    ) -> Result<(), Error> {
        let mut rwtxn = self.env.write_txn()?;
        for (outpoint, inpoint) in spent {
            let key = OutPointKey::from(outpoint);
            if let Some(output) = self.utxos.try_get(&rwtxn, &key)? {
                self.utxos.delete(&mut rwtxn, &key)?;
                let spent_output = SpentOutput {
                    output,
                    inpoint: *inpoint,
                };
                self.stxos.put(&mut rwtxn, &key, &spent_output)?;
            }
        }
        rwtxn.commit()?;
        Ok(())
    }

    pub fn prune_utxos(&self, pruned: &[OutPoint]) -> Result<(), Error> {
        let mut rwtxn = self.env.write_txn()?;
        for outpoint in pruned {
            self.utxos
                .delete(&mut rwtxn, &OutPointKey::from(outpoint))?;
        }
        rwtxn.commit()?;
        Ok(())
    }

    pub fn put_utxos(
        &self,
        coinbase_heights: &HashMap<CoinbaseTxid, u32>,
        deposit_main_heights: &HashMap<bitcoin::Txid, u32>,
        reservation_heights: &HashMap<Txid, BitNameReservationPosition>,
        utxos: &HashMap<OutPoint, FilledOutput>,
    ) -> Result<(), Error> {
        let mut rwtxn = self.env.write_txn()?;
        for (coinbase_txid, height) in coinbase_heights {
            self.coinbase_height
                .put(&mut rwtxn, coinbase_txid, height)?;
        }
        for (deposit_txid, height) in deposit_main_heights {
            self.deposit_mainchain_height.put(
                &mut rwtxn,
                deposit_txid,
                height,
            )?;
        }
        for (reservation_txid, heights) in reservation_heights {
            self.bitname_reservation_heights.put(
                &mut rwtxn,
                reservation_txid,
                heights,
            )?;
        }
        for (outpoint, output) in utxos {
            let key = OutPointKey::from(outpoint);
            self.utxos
                .put(&mut rwtxn, &key, output)
                .map_err(DbError::from)?;
        }
        rwtxn.commit()?;
        Ok(())
    }

    pub fn get_balance(&self) -> Result<Balance, Error> {
        let mut balance = Balance::default();
        let names = self.names()?;
        let rotxn = self.env.read_txn()?;
        let () = self
            .utxos
            .iter(&rotxn)
            .map_err(DbError::from)?
            .map_err(|err| DbError::from(err).into())
            .for_each(|(_, utxo)| {
                let value = utxo.get_value();
                balance.total = balance
                    .total
                    .checked_add(value)
                    .ok_or(AmountOverflowError)?;
                if !utxo.content.is_withdrawal()
                    && can_spend_freely(&utxo.owner, &names)
                {
                    balance.available = balance
                        .available
                        .checked_add(value)
                        .ok_or(AmountOverflowError)?;
                }
                Ok::<_, Error>(())
            })?;
        Ok(balance)
    }

    /// gets the plaintext name associated with a bitname reservation
    /// commitment, if it is known by the wallet.
    pub fn get_bitname_reservation_plaintext(
        &self,
        commitment: &Hash,
    ) -> Result<Option<String>, Error> {
        let rotxn = self.env.read_txn()?;
        let res = self.bitname_reservations.try_get(&rotxn, commitment)?;
        Ok(res.map(String::from))
    }

    /// gets the plaintext name associated with a bitname,
    /// if it is known by the wallet.
    pub fn get_bitname_plaintext(
        &self,
        bitname: &BitName,
    ) -> Result<Option<String>, Error> {
        let rotxn = self.env.read_txn()?;
        let res = self.known_bitnames.try_get(&rotxn, bitname)?;
        Ok(res.map(String::from))
    }

    pub fn get_utxos(&self) -> Result<HashMap<OutPoint, FilledOutput>, Error> {
        let rotxn = self.env.read_txn()?;
        let utxos: HashMap<OutPoint, FilledOutput> = self
            .utxos
            .iter(&rotxn)
            .map_err(DbError::from)?
            .map(|(key, output)| Ok((key.to_outpoint(), output)))
            .collect()
            .map_err(DbError::from)?;
        Ok(utxos)
    }

    pub fn get_stxos(&self) -> Result<HashMap<OutPoint, SpentOutput>, Error> {
        let rotxn = self.env.read_txn()?;
        let stxos: HashMap<OutPoint, SpentOutput> = self
            .stxos
            .iter(&rotxn)?
            .map(|(key, spent_output)| Ok((key.to_outpoint(), spent_output)))
            .collect()?;
        Ok(stxos)
    }

    pub fn get_addresses(&self) -> Result<HashSet<Address>, Error> {
        let rotxn = self.env.read_txn()?;
        let addresses: HashSet<_> = self
            .index_to_address
            .iter(&rotxn)
            .map_err(DbError::from)?
            .map(|(_, address)| Ok(address))
            .collect()
            .map_err(DbError::from)?;
        Ok(addresses)
    }

    /// Add every signature that this wallet can make. `spent_utxos` are the
    /// outputs that the inputs spend, and `name_keys` are the keys of the
    /// BitNames that approve the transaction.
    pub fn sign_partial<R>(
        &self,
        mut rng: R,
        tx: &mut PartialTransaction,
        spent_utxos: &[FilledOutput],
        name_keys: &[PublicKey],
    ) -> Result<(), Error>
    where
        R: CryptoRng,
    {
        let rotxn = self.env.read_txn()?;
        let addresses: HashSet<_> = spent_utxos
            .iter()
            .filter_map(|output| output.owner.address())
            .collect();
        for address in addresses {
            let Some(index) =
                self.address_to_index.try_get(&rotxn, &address)?
            else {
                continue;
            };
            let signing_key = self.get_tx_signing_key(&rotxn, index)?;
            let verifying_key = VerifyingKey::from(&signing_key);
            if tx
                .authorizations
                .iter()
                .any(|signed| signed.verifying_key == verifying_key)
            {
                continue;
            }
            let signature = authorization::sign_tx(
                &mut rng,
                &signing_key,
                &tx.transaction,
            )?;
            tx.authorizations.push(Authorization {
                verifying_key,
                signature,
            });
        }
        for key in name_keys {
            if tx.name_signatures.iter().any(|signed| signed.key == *key)
                || self.pubkey_to_index.try_get(&rotxn, key)?.is_none()
            {
                continue;
            }
            let secret_key = self.get_secret_key_for_pubkey(&rotxn, key)?;
            let signing_key = SigningKey::from_scalar(secret_key)
                .expect("expected secret scalar to be non-zero");
            let signature = authorization::sign_tx(
                &mut rng,
                &signing_key,
                &tx.transaction,
            )?;
            tx.name_signatures.push(NameSignature {
                key: *key,
                signature,
            });
        }
        Ok(())
    }

    /// Gets the latest generated address
    pub fn try_get_last_address(&self) -> Result<Option<Address>, Error> {
        let rotxn = self.env.read_txn()?;
        let last = self.index_to_address.last(&rotxn)?;
        Ok(last.map(|(_, address)| address))
    }

    /// Gets the latest generated address, or generates a new one if no
    /// addresses have already been generated
    pub fn get_or_generate_last_address(&self) -> Result<Address, Error> {
        if let Some(address) = self.try_get_last_address()? {
            Ok(address)
        } else {
            self.get_new_address()
        }
    }

    pub fn get_num_addresses(&self) -> Result<u32, Error> {
        let rotxn = self.env.read_txn()?;
        let res = self.index_to_address.len(&rotxn)? as u32;
        Ok(res)
    }

    pub fn sign_arbitrary_msg<R>(
        &self,
        rng: R,
        public_key: &PublicKey,
        msg: &str,
    ) -> Result<Signature, Error>
    where
        R: CryptoRng,
    {
        use authorization::Dst;
        let rotxn = self.env.read_txn()?;
        let secret_key = self.get_secret_key_for_pubkey(&rotxn, public_key)?;
        let signing_key = SigningKey::from_scalar(secret_key)
            .expect("expected secret scalar to be non-zero");
        let res = authorization::sign(
            rng,
            &signing_key,
            Dst::Arbitrary,
            msg.as_bytes(),
        );
        Ok(res)
    }

    pub fn sign_arbitrary_msg_as_addr<R>(
        &self,
        rng: R,
        address: &Address,
        msg: &str,
    ) -> Result<Authorization, Error>
    where
        R: CryptoRng,
    {
        use authorization::Dst;
        let rotxn = self.env.read_txn()?;
        let signing_key = self.get_tx_signing_key_for_addr(&rotxn, address)?;
        let signature = authorization::sign(
            rng,
            &signing_key,
            Dst::Arbitrary,
            msg.as_bytes(),
        );
        let verifying_key = VerifyingKey::from(&signing_key);
        Ok(Authorization {
            verifying_key,
            signature,
        })
    }
}

impl Watchable<()> for Wallet {
    type WatchStream = std::pin::Pin<Box<dyn Stream<Item = ()> + Send>>;

    /// Get a signal that notifies whenever the wallet changes
    fn watch(&self) -> Self::WatchStream {
        let Self {
            env: _,
            seed,
            address_to_index,
            bitname_reservation_heights: _,
            bitname_reservations,
            coinbase_height: _,
            deposit_mainchain_height: _,
            index_to_address,
            index_to_pubkey,
            known_bitnames,
            names,
            name_scan: _,
            payloads: _,
            pubkey_to_index,
            stxos,
            utxos,
            in_mempool: _,
            derived_keys: _,
            _version: _,
        } = self;
        let watchables = [
            seed.watch().clone(),
            address_to_index.watch().clone(),
            bitname_reservations.watch().clone(),
            index_to_address.watch().clone(),
            index_to_pubkey.watch().clone(),
            known_bitnames.watch().clone(),
            names.watch().clone(),
            pubkey_to_index.watch().clone(),
            stxos.watch().clone(),
            utxos.watch().clone(),
        ];
        let streams = StreamMap::from_iter(
            watchables.into_iter().map(WatchStream::new).enumerate(),
        );
        let streams_len = streams.len();
        Box::pin(streams.ready_chunks(streams_len).map(|signals| {
            assert_ne!(signals.len(), 0);
            #[allow(clippy::unused_unit)]
            ()
        }))
    }
}

#[cfg(test)]
mod test {
    use crate::wallet::Wallet;

    #[test]
    fn test_get_or_generate_last_address() -> anyhow::Result<()> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos();
        let test_dir =
            std::env::temp_dir().join(format!("bitnames_test_wallet_{nanos}"));

        // Ensure clean state
        if test_dir.exists() {
            let _unused = std::fs::remove_dir_all(&test_dir);
        }

        let wallet = Wallet::new(&test_dir)?;

        // Seed must be set before we can generate addresses
        assert!(!wallet.has_seed()?);
        let seed = [1u8; 64];
        wallet.set_seed(&seed)?;
        assert!(wallet.has_seed()?);

        // Get last address when none have been generated
        let last = wallet.try_get_last_address()?;
        assert!(last.is_none());

        // The first call should generate the first address.
        let addr1 = wallet.get_or_generate_last_address()?;

        let last = wallet.try_get_last_address()?;
        assert_eq!(last, Some(addr1));

        let addr2 = wallet.get_or_generate_last_address()?;
        assert_eq!(addr1, addr2);

        let addr3 = wallet.get_new_address()?;
        assert_ne!(addr1, addr3);

        let last = wallet.try_get_last_address()?;
        assert_eq!(last, Some(addr3));

        let addr4 = wallet.get_or_generate_last_address()?;
        assert_eq!(addr3, addr4);

        // Clean up
        let _unused = std::fs::remove_dir_all(&test_dir);
        Ok(())
    }
}
