//! Tables 2 and 3: plaintext names and payloads.
//!
//! Consensus never reads these. Every entry is proved genuine by a hash in
//! table 1, so they can come from anyone, and an entry that no longer matches
//! table 1 is ignored.

use std::{collections::BTreeSet, sync::Arc};

use fallible_iterator::FallibleIterator as _;
use heed::{
    byteorder::BigEndian,
    types::{Bytes, SerdeBincode, U32, Unit},
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sneed::{
    DatabaseUnique, DbError, EnvError, RoTxn, RwTxn, RwTxnError, UnitKey, db,
    env, rwtxn,
};

use crate::types::{
    BitNameSeqId, Hash, Network, constants,
    name::{
        FirstPayload, NameRow, PayloadFields, PlainName, SecondPayload, start,
    },
};

#[allow(clippy::duplicated_attributes)]
#[derive(Debug, thiserror::Error, transitive::Transitive)]
#[transitive(
    from(db::error::Clear, DbError),
    from(db::error::Delete, DbError),
    from(db::error::First, DbError),
    from(db::error::IterInit, DbError),
    from(db::error::IterItem, DbError),
    from(db::error::Put, DbError),
    from(db::error::RangeInit, DbError),
    from(db::error::TryGet, DbError),
    from(env::error::CreateDb, EnvError),
    from(env::error::ReadTxn, EnvError),
    from(env::error::WriteTxn, EnvError),
    from(rwtxn::error::Commit, RwTxnError)
)]
pub enum Error {
    #[error(transparent)]
    Db(#[from] DbError),
    #[error("Database env error")]
    DbEnv(#[from] EnvError),
    #[error("Database write error")]
    DbWrite(#[from] RwTxnError),
    #[error("node level must be 1, 2 or 3, not {0}")]
    InvalidLevel(u8),
    #[error(transparent)]
    StartingNames(#[from] start::WrongHash),
}

/// Which tables a node keeps
#[derive(
    borsh::BorshSerialize,
    Clone,
    Copy,
    Debug,
    Default,
    Deserialize,
    Eq,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
)]
#[serde(into = "u8", try_from = "u8")]
pub enum NodeLevel {
    /// Table 1
    Minimum,
    /// Tables 1 and 2: names and first payloads
    #[default]
    Names,
    /// Tables 1, 2 and 3: second payloads too
    SecondPayloads,
}

impl From<NodeLevel> for u8 {
    fn from(level: NodeLevel) -> Self {
        level as u8 + 1
    }
}

impl TryFrom<u8> for NodeLevel {
    type Error = Error;

    fn try_from(level: u8) -> Result<Self, Error> {
        match level {
            1 => Ok(Self::Minimum),
            2 => Ok(Self::Names),
            3 => Ok(Self::SecondPayloads),
            _ => Err(Error::InvalidLevel(level)),
        }
    }
}

impl std::str::FromStr for NodeLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<u8>()
            .map_err(|err| err.to_string())
            .and_then(|level| {
                Self::try_from(level).map_err(|err| err.to_string())
            })
    }
}

/// What tables 2 and 3 hold about a name
#[derive(
    borsh::BorshSerialize, Clone, Debug, Deserialize, Eq, PartialEq, Serialize,
)]
pub struct NameData {
    pub id: BitNameSeqId,
    pub name: Option<PlainName>,
    pub first: Option<FirstPayload>,
    pub second: Option<SecondPayload>,
}

impl NameData {
    /// Upper bound for the serialized size
    pub const MAX_SIZE: usize = 1024;

    fn fields(&self) -> Option<PayloadFields> {
        self.first
            .as_ref()
            .and_then(|payload| PayloadFields::decode(payload).ok())
    }

    /// The full name, if it is known and matches the name hash
    pub fn plain_name(&self, row: &NameRow) -> Option<String> {
        let fields = self.fields();
        let full_name = fields
            .as_ref()
            .and_then(|fields| fields.full_name.as_deref());
        self.name?.verify(&row.name_hash, full_name).ok()
    }

    /// Drop everything that table 1 doesn't prove
    fn keep_genuine(&mut self, row: &NameRow) {
        self.first
            .take_if(|payload| payload.hash() != row.payload_hash);
        let next_hash = self.first.as_ref().map(|payload| payload.next_hash);
        self.second
            .take_if(|payload| Some(payload.hash()) != next_hash);
        if self.plain_name(row).is_none() {
            self.name = None;
        }
    }

    /// Whether a node of this level has everything about the name
    fn is_complete(&self, row: &NameRow, level: NodeLevel) -> bool {
        let next_hash = match &self.first {
            Some(first) => first.next_hash,
            None if row.payload_hash == Hash::default() => Hash::default(),
            None => return false,
        };
        self.name.is_some()
            && (level < NodeLevel::SecondPayloads
                || next_hash == Hash::default()
                || self.second.is_some())
    }
}

type Table2Entry = (Option<PlainName>, Option<FirstPayload>);

#[derive(Clone)]
pub struct PayloadStore {
    level: DatabaseUnique<UnitKey, SerdeBincode<NodeLevel>>,
    table_2: DatabaseUnique<U32<BigEndian>, SerdeBincode<Table2Entry>>,
    table_3: DatabaseUnique<U32<BigEndian>, SerdeBincode<SecondPayload>>,
    /// Payloads that were replaced, or that a waiting transaction sets, by hash
    cache: DatabaseUnique<SerdeBincode<Hash>, Bytes>,
    /// Mainchain height, hash of a payload that was cached at that height
    cache_ages: DatabaseUnique<SerdeBincode<([u8; 4], Hash)>, Unit>,
    /// Names that this node doesn't have everything about
    missing: DatabaseUnique<U32<BigEndian>, Unit>,
    /// Names that were added to `missing` since the last look
    newly_missing: Arc<Mutex<BTreeSet<BitNameSeqId>>>,
}

impl PayloadStore {
    pub const NUM_DBS: u32 = 6;

    pub fn new<Tls>(
        env: &sneed::Env<Tls>,
        rwtxn: &mut RwTxn,
    ) -> Result<Self, Error> {
        Ok(Self {
            level: DatabaseUnique::create(env, rwtxn, "payload_level")?,
            table_2: DatabaseUnique::create(env, rwtxn, "payload_table_2")?,
            table_3: DatabaseUnique::create(env, rwtxn, "payload_table_3")?,
            cache: DatabaseUnique::create(env, rwtxn, "payload_cache")?,
            cache_ages: DatabaseUnique::create(
                env,
                rwtxn,
                "payload_cache_ages",
            )?,
            missing: DatabaseUnique::create(env, rwtxn, "payload_missing")?,
            newly_missing: Arc::default(),
        })
    }

    /// The level that this node keeps. `None` before it was set.
    pub fn stored_level(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<NodeLevel>, Error> {
        Ok(self.level.try_get(rotxn, &())?)
    }

    pub fn level(&self, rotxn: &RoTxn) -> Result<NodeLevel, Error> {
        Ok(self.stored_level(rotxn)?.unwrap_or_default())
    }

    /// Change which tables this node keeps. `rows` is all of table 1.
    pub fn set_level<Err>(
        &self,
        rwtxn: &mut RwTxn,
        network: Network,
        level: NodeLevel,
        mut rows: impl FnMut(&RwTxn, BitNameSeqId) -> Result<Vec<NameRow>, Err>,
    ) -> Result<(), Err>
    where
        Err: From<Error>,
    {
        let old_level = self.stored_level(rwtxn)?;
        if old_level == Some(level) {
            return Ok(());
        }
        self.level
            .put(rwtxn, &(), &level)
            .map_err(|err| Error::from(err).into())?;
        self.missing
            .clear(rwtxn)
            .map_err(|err| Error::from(err).into())?;
        if level < NodeLevel::SecondPayloads {
            self.table_3
                .clear(rwtxn)
                .map_err(|err| Error::from(err).into())?;
        }
        if level < NodeLevel::Names {
            self.table_2
                .clear(rwtxn)
                .map_err(|err| Error::from(err).into())?;
            return Ok(());
        }
        let mut starting_names = start::starting_names(network)
            .map_err(|err| Error::from(err).into())?
            .plain_names
            .lines();
        let mut start = BitNameSeqId::FIRST;
        loop {
            let chunk = rows(rwtxn, start)?;
            let Some(last) = chunk.last() else {
                return Ok(());
            };
            start = last.id.next();
            for row in chunk {
                let mut data = self.get(rwtxn, &row)?;
                // The starting list has the first IDs, in order
                if let Some(name) = starting_names.next()
                    && data.name.is_none()
                {
                    data.name = PlainName::new(name).ok();
                    data.keep_genuine(&row);
                }
                self.write(rwtxn, &row, &data, level)?;
            }
        }
    }

    fn stored(
        &self,
        rotxn: &RoTxn,
        id: BitNameSeqId,
    ) -> Result<NameData, Error> {
        let (name, first) = self
            .table_2
            .try_get(rotxn, &id.to_u32())?
            .unwrap_or_default();
        Ok(NameData {
            id,
            name,
            first,
            second: self.table_3.try_get(rotxn, &id.to_u32())?,
        })
    }

    /// What this node knows about a name. Everything in it matches table 1.
    pub fn get(&self, rotxn: &RoTxn, row: &NameRow) -> Result<NameData, Error> {
        let mut data = self.stored(rotxn, row.id)?;
        data.keep_genuine(row);
        if data.first.is_none() {
            data.first = self
                .cache
                .try_get(rotxn, &row.payload_hash)?
                .and_then(|bytes| FirstPayload::from_bytes(bytes).ok());
        }
        if data.second.is_none()
            && let Some(first) = &data.first
        {
            data.second = self
                .cache
                .try_get(rotxn, &first.next_hash)?
                .and_then(|bytes| SecondPayload::from_bytes(bytes).ok());
        }
        // The full name can be in a payload that comes from the cache
        if data.name.is_none() {
            data.name = self.stored(rotxn, row.id)?.name;
            data.keep_genuine(row);
        }
        Ok(data)
    }

    fn write(
        &self,
        rwtxn: &mut RwTxn,
        row: &NameRow,
        data: &NameData,
        level: NodeLevel,
    ) -> Result<(), Error> {
        let id = row.id.to_u32();
        if data.name.is_some() || data.first.is_some() {
            self.table_2
                .put(rwtxn, &id, &(data.name, data.first.clone()))?;
        } else {
            self.table_2.delete(rwtxn, &id)?;
        }
        match &data.second {
            Some(second) => self.table_3.put(rwtxn, &id, second)?,
            None => {
                self.table_3.delete(rwtxn, &id)?;
            }
        }
        if level >= NodeLevel::Names && !data.is_complete(row, level) {
            self.missing.put(rwtxn, &id, &())?;
            self.newly_missing.lock().insert(row.id);
        } else {
            self.missing.delete(rwtxn, &id)?;
        }
        Ok(())
    }

    /// Returns `true` if the payload is new
    fn put_cache(
        &self,
        rwtxn: &mut RwTxn,
        hash: Hash,
        payload: &[u8],
        main_height: u32,
    ) -> Result<bool, Error> {
        if self.cache.try_get(rwtxn, &hash)?.is_some() {
            return Ok(false);
        }
        self.cache.put(rwtxn, &hash, payload)?;
        self.cache_ages
            .put(rwtxn, &(main_height.to_be_bytes(), hash), &())?;
        Ok(true)
    }

    /// Add what is genuine in `new`. `waiting_hash` is the payload hash that a
    /// waiting transaction sets. Returns `true` if any of it is new, so that
    /// it should be passed on.
    pub fn add(
        &self,
        rwtxn: &mut RwTxn,
        row: &NameRow,
        waiting_hash: Option<Hash>,
        new: &NameData,
        main_height: u32,
    ) -> Result<bool, Error> {
        let mut added = false;
        if let Some(first) = &new.first
            && Some(first.hash()) == waiting_hash
        {
            added |= self.put_cache(
                rwtxn,
                first.hash(),
                &first.to_bytes(),
                main_height,
            )?;
            if let Some(second) = &new.second
                && second.hash() == first.next_hash
            {
                added |= self.put_cache(
                    rwtxn,
                    second.hash(),
                    &second.to_bytes(),
                    main_height,
                )?;
            }
        }
        let old = self.get(rwtxn, row)?;
        let mut data = NameData {
            id: row.id,
            name: old.name.or(new.name),
            first: old.first.clone().or_else(|| {
                new.first
                    .clone()
                    .filter(|payload| payload.hash() == row.payload_hash)
            }),
            second: old.second.clone().or_else(|| new.second.clone()),
        };
        data.keep_genuine(row);
        if data != old {
            let level = self.level(rwtxn)?;
            self.write(rwtxn, row, &data, level)?;
            added = true;
        }
        Ok(added)
    }

    /// Bring the entries of a name up to date after its row changed. Replaced
    /// payloads are kept for a while, in case of a reorg.
    pub fn refresh(
        &self,
        rwtxn: &mut RwTxn,
        row: &NameRow,
        main_height: u32,
    ) -> Result<(), Error> {
        let stored = self.stored(rwtxn, row.id)?;
        let data = self.get(rwtxn, row)?;
        if let Some(first) = &stored.first
            && data.first != stored.first
        {
            self.put_cache(
                rwtxn,
                first.hash(),
                &first.to_bytes(),
                main_height,
            )?;
        }
        if let Some(second) = &stored.second
            && data.second != stored.second
        {
            self.put_cache(
                rwtxn,
                second.hash(),
                &second.to_bytes(),
                main_height,
            )?;
        }
        let level = self.level(rwtxn)?;
        self.write(rwtxn, row, &data, level)
    }

    /// Drop payloads that were replaced too long ago to matter in a reorg
    pub fn prune_cache(
        &self,
        rwtxn: &mut RwTxn,
        main_height: u32,
    ) -> Result<(), Error> {
        while let Some(((height, hash), ())) = self.cache_ages.first(rwtxn)?
            && u32::from_be_bytes(height).saturating_add(constants::UNDO_KEPT)
                < main_height
        {
            self.cache.delete(rwtxn, &hash)?;
            self.cache_ages.delete(rwtxn, &(height, hash))?;
        }
        Ok(())
    }

    pub fn is_missing(
        &self,
        rotxn: &RoTxn,
        id: BitNameSeqId,
    ) -> Result<bool, Error> {
        Ok(self.missing.try_get(rotxn, &id.to_u32())?.is_some())
    }

    /// Up to `limit` names from `start` that this node doesn't have everything
    /// about
    pub fn missing_from(
        &self,
        rotxn: &RoTxn,
        start: BitNameSeqId,
        limit: usize,
    ) -> Result<Vec<BitNameSeqId>, Error> {
        let ids = self
            .missing
            .range(rotxn, &(start.to_u32()..))?
            .map(|(id, ())| Ok(BitNameSeqId::new(id)))
            .take(limit)
            .collect()?;
        Ok(ids)
    }

    pub fn take_newly_missing(&self) -> BTreeSet<BitNameSeqId> {
        std::mem::take(&mut self.newly_missing.lock())
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::types::{
        PublicKey,
        name::{NameSetup, name_hash},
    };

    fn first(greeting: &str, next_hash: Hash) -> FirstPayload {
        PayloadFields {
            greeting: Some(greeting.to_owned()),
            next_hash,
            ..PayloadFields::default()
        }
        .encode()
        .unwrap()
    }

    #[test]
    fn payloads_follow_table_1() {
        let dir = temp_dir::TempDir::new().unwrap();
        let mut opts = heed::EnvOpenOptions::new();
        opts.map_size(16 * 1024 * 1024)
            .max_dbs(PayloadStore::NUM_DBS);
        let env = unsafe { sneed::Env::open(&opts, dir.path()) }.unwrap();
        let mut rwtxn = env.write_txn().unwrap();
        let store = PayloadStore::new(&env, &mut rwtxn).unwrap();
        let set_level = |rwtxn: &mut RwTxn, level| {
            store
                .set_level(rwtxn, Network::Regtest, level, |_, _| {
                    Ok::<_, Error>(vec![])
                })
                .unwrap()
        };
        set_level(&mut rwtxn, NodeLevel::SecondPayloads);

        let second = SecondPayload::new(0, b"more", [0; 32]).unwrap();
        let old = first("old", second.hash());
        let new = first("new", [0; 32]);
        let id = BitNameSeqId::new(5_000);
        let key = PublicKey::from_secret_key(&5u64.into());
        let mut row = NameRow::new(
            id,
            name_hash("alice"),
            old.hash(),
            &NameSetup::key(key),
        )
        .unwrap();
        store.refresh(&mut rwtxn, &row, 1).unwrap();
        assert_eq!(store.take_newly_missing(), BTreeSet::from([id]));

        let full = NameData {
            id,
            name: PlainName::new("alice").ok(),
            first: Some(old.clone()),
            second: Some(second),
        };
        // Nothing is stored unless a hash proves it
        let fake = NameData {
            name: PlainName::new("mallory").ok(),
            first: Some(new.clone()),
            ..full.clone()
        };
        assert!(!store.add(&mut rwtxn, &row, None, &fake, 1).unwrap());
        assert!(store.add(&mut rwtxn, &row, None, &full, 1).unwrap());
        assert!(!store.add(&mut rwtxn, &row, None, &full, 1).unwrap());
        assert!(!store.is_missing(&rwtxn, id).unwrap());

        // A payload can arrive before its transaction is in a block
        let update = NameData {
            first: Some(new.clone()),
            second: None,
            ..full.clone()
        };
        let waiting = Some(new.hash());
        assert!(store.add(&mut rwtxn, &row, waiting, &update, 1).unwrap());
        assert_eq!(store.get(&rwtxn, &row).unwrap(), full);
        row.payload_hash = new.hash();
        store.refresh(&mut rwtxn, &row, 2).unwrap();
        assert_eq!(store.get(&rwtxn, &row).unwrap(), update);

        // Reorg
        row.payload_hash = old.hash();
        store.refresh(&mut rwtxn, &row, 2).unwrap();
        assert_eq!(store.get(&rwtxn, &row).unwrap(), full);

        // Lower the level
        set_level(&mut rwtxn, NodeLevel::Names);
        assert!(store.stored(&rwtxn, id).unwrap().second.is_none());

        let late = 3 + constants::UNDO_KEPT;
        store.prune_cache(&mut rwtxn, late).unwrap();
        assert!(store.cache.first(&rwtxn).unwrap().is_none());
    }
}
