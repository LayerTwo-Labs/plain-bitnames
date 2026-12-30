//! Tables for BitNames, and the changes that a block makes to them

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Bound,
    sync::Arc,
};

use borsh::BorshDeserialize as _;
use fallible_iterator::FallibleIterator as _;
use heed::{
    byteorder::BigEndian,
    types::{Bytes, SerdeBincode, U32},
};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sneed::{DatabaseUnique, RoTxn, RwTxn, env};

use super::{NameError, index::NameIndex};
use crate::{
    state::Error,
    types::{
        BitName, BitNameSeqId, FilledOutput, Network, OutPoint, OutPointKey,
        Txid, constants,
        name::{NameRow, NameSide, ROW_SIZE, WaitingWithdrawal, start},
        state::BitNameReservationPosition,
    },
};

/// Tables that a block can change. Numbers in keys are big-endian, so that
/// keys sort in numeric order.
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize,
)]
pub(super) enum Table {
    /// Table 1: ID -> 136-byte row
    Rows,
    /// ID -> [`NameSide`]
    Sides,
    /// Mainchain height, ID -> (). Something about this name is due at this
    /// height.
    Due,
    /// Name hash -> ID of the BitName that is changing its name to it
    Claims,
    /// ID, outpoint -> [`WaitingWithdrawal`]
    Waiting,
    /// First ID that was registered in a block -> mainchain height. Keys are
    /// inverted, so that a range from an ID starts with the block before it.
    Registered,
    /// Txid -> [`BitNameReservationPosition`]
    Reservations,
    /// Mainchain height of a reservation, outpoint that holds it -> txid
    ReservationOutpoints,
}

impl Table {
    pub const ALL: [Self; 8] = [
        Self::Rows,
        Self::Sides,
        Self::Due,
        Self::Claims,
        Self::Waiting,
        Self::Registered,
        Self::Reservations,
        Self::ReservationOutpoints,
    ];

    pub fn db_name(self) -> &'static str {
        match self {
            Self::Rows => "name_rows",
            Self::Sides => "name_sides",
            Self::Due => "name_due",
            Self::Claims => "name_claims",
            Self::Waiting => "name_waiting_withdrawals",
            Self::Registered => "name_registered_heights",
            Self::Reservations => "name_reservations",
            Self::ReservationOutpoints => "name_reservation_outpoints",
        }
    }
}

type Key = (Table, Vec<u8>);

/// A reservation output that expired
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(in crate::state) struct PrunedReservation {
    pub outpoint: OutPoint,
    pub output: FilledOutput,
}

/// Everything needed to undo a block's changes
#[derive(Debug, Deserialize, Serialize)]
struct Undo {
    main_height: u32,
    /// Values before the block
    previous: Vec<(Table, Vec<u8>, Option<Vec<u8>>)>,
    pruned_reservations: Vec<PrunedReservation>,
}

/// Changes made by a block, ready to be written
#[derive(Debug)]
pub(in crate::state) struct BlockChanges {
    changes: BTreeMap<Key, Option<Vec<u8>>>,
    main_height: u32,
}

#[derive(Clone)]
pub struct Dbs {
    tables: [DatabaseUnique<Bytes, Bytes>; Table::ALL.len()],
    /// Sidechain height -> undo data
    undo: DatabaseUnique<U32<BigEndian>, SerdeBincode<Undo>>,
    index: Arc<RwLock<NameIndex>>,
}

fn decode<T>(bytes: &[u8]) -> Result<T, Error>
where
    T: DeserializeOwned,
{
    bincode::deserialize(bytes)
        .map_err(|err| NameError::CorruptDb(err.to_string()).into())
}

fn encode<T>(value: &T) -> Result<Vec<u8>, Error>
where
    T: Serialize,
{
    bincode::serialize(value)
        .map_err(|err| NameError::CorruptDb(err.to_string()).into())
}

fn id_key(id: BitNameSeqId) -> Vec<u8> {
    id.to_u32().to_be_bytes().to_vec()
}

fn inverted_id_key(id: BitNameSeqId) -> Vec<u8> {
    (!id.to_u32()).to_be_bytes().to_vec()
}

/// Read an outpoint that was written as an [`OutPointKey`]
fn read_outpoint(mut bytes: &[u8]) -> Result<OutPoint, Error> {
    OutPoint::deserialize_reader(&mut bytes)
        .map_err(|err| NameError::CorruptDb(err.to_string()).into())
}

fn read_u32(bytes: &[u8]) -> Result<u32, Error> {
    let bytes = bytes
        .first_chunk()
        .ok_or_else(|| NameError::CorruptDb("short key".to_owned()))?;
    Ok(u32::from_be_bytes(*bytes))
}

impl Dbs {
    pub const NUM_DBS: u32 = Table::ALL.len() as u32 + 1;

    pub(in crate::state) fn new<Tls>(
        env: &sneed::Env<Tls>,
        rwtxn: &mut RwTxn,
    ) -> Result<Self, env::error::CreateDb> {
        let mut tables = Vec::with_capacity(Table::ALL.len());
        for table in Table::ALL {
            tables.push(DatabaseUnique::create(env, rwtxn, table.db_name())?);
        }
        let Ok(tables) = tables.try_into() else {
            unreachable!("there is one database for each table")
        };
        let undo = DatabaseUnique::create(env, rwtxn, "name_undo")?;
        Ok(Self {
            tables,
            undo,
            index: Arc::new(RwLock::new(NameIndex::new(0))),
        })
    }

    pub(super) fn table(&self, table: Table) -> &DatabaseUnique<Bytes, Bytes> {
        &self.tables[table as usize]
    }

    /// Load the starting list of names into an empty database
    pub(in crate::state) fn load_starting_names(
        &self,
        rwtxn: &mut RwTxn,
        network: Network,
    ) -> Result<(), Error> {
        let start =
            start::starting_names(network).map_err(NameError::StartingNames)?;
        for bytes in start.rows.chunks(ROW_SIZE) {
            let row = NameRow::from_bytes(bytes).map_err(NameError::Row)?;
            self.table(Table::Rows).put(rwtxn, &id_key(row.id), bytes)?;
        }
        Ok(())
    }

    /// Build the in-memory index from table 1
    pub(in crate::state) fn build_index(
        &self,
        rotxn: &RoTxn,
    ) -> Result<(), Error> {
        let rows = self.table(Table::Rows);
        let mut index = NameIndex::new(rows.len(rotxn)? as usize);
        rows.iter(rotxn)?
            .map_err(Error::from)
            .for_each(|(_, bytes)| {
                let row = NameRow::from_bytes(bytes).map_err(NameError::Row)?;
                index.insert(&row.name_hash, row.id);
                Ok(())
            })?;
        *self.index.write() = index;
        Ok(())
    }

    /// Write the changes made by a block
    pub(in crate::state) fn connect(
        &self,
        rwtxn: &mut RwTxn,
        height: u32,
        changes: BlockChanges,
        pruned_reservations: Vec<PrunedReservation>,
    ) -> Result<(), Error> {
        let BlockChanges {
            changes,
            main_height,
        } = changes;
        let mut previous = Vec::with_capacity(changes.len());
        for ((table, key), value) in changes {
            let old =
                self.table(table).try_get(rwtxn, &key)?.map(<[u8]>::to_vec);
            if old != value {
                self.write(rwtxn, table, &key, value.as_deref())?;
                previous.push((table, key, old));
            }
        }
        let undo = Undo {
            main_height,
            previous,
            pruned_reservations,
        };
        self.undo.put(rwtxn, &height, &undo)?;
        // Prune undo data that is too old
        while let Some((old_height, undo)) = self.undo.first(rwtxn)?
            && undo.main_height.saturating_add(constants::UNDO_KEPT)
                < main_height
        {
            self.undo.delete(rwtxn, &old_height)?;
        }
        Ok(())
    }

    /// Undo the changes made by a block. Returns the reservations that expired
    /// in it.
    pub(in crate::state) fn disconnect(
        &self,
        rwtxn: &mut RwTxn,
        height: u32,
    ) -> Result<Vec<PrunedReservation>, Error> {
        let undo = self
            .undo
            .try_get(rwtxn, &height)?
            .ok_or(NameError::UndoDataPruned { height })?;
        for (table, key, value) in undo.previous {
            self.write(rwtxn, table, &key, value.as_deref())?;
        }
        self.undo.delete(rwtxn, &height)?;
        Ok(undo.pruned_reservations)
    }

    fn write(
        &self,
        rwtxn: &mut RwTxn,
        table: Table,
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<(), Error> {
        match value {
            Some(value) => {
                self.table(table).put(rwtxn, key, value)?;
                if table == Table::Rows {
                    let row =
                        NameRow::from_bytes(value).map_err(NameError::Row)?;
                    self.index.write().insert(&row.name_hash, row.id);
                }
            }
            None => {
                self.table(table).delete(rwtxn, key)?;
            }
        }
        Ok(())
    }

    /// IDs whose rows or side records changed in a block. `None` if the undo
    /// data was pruned.
    pub fn changed_ids(
        &self,
        rotxn: &RoTxn,
        height: u32,
    ) -> Result<Option<Vec<BitNameSeqId>>, Error> {
        let Some(undo) = self.undo.try_get(rotxn, &height)? else {
            return Ok(None);
        };
        let mut ids = undo
            .previous
            .iter()
            .filter(|(table, _, _)| matches!(table, Table::Rows | Table::Sides))
            .map(|(_, key, _)| read_u32(key).map(BitNameSeqId::new))
            .collect::<Result<Vec<_>, _>>()?;
        ids.sort_unstable();
        ids.dedup();
        Ok(Some(ids))
    }
}

/// Table 1 and its side tables, together with changes that haven't been
/// written yet
pub struct Session<'a> {
    dbs: &'a Dbs,
    rotxn: &'a RoTxn<'a>,
    changes: BTreeMap<Key, Option<Vec<u8>>>,
    /// Earlier values of `changes`, to revert a transaction that fails
    journal: Vec<(Key, Option<Option<Vec<u8>>>)>,
    /// IDs of rows in `changes`, by name hash. Can have outdated entries.
    changed_names: HashMap<BitName, Vec<BitNameSeqId>>,
    /// Names whose recoveries can win at the end of the block. Can have names
    /// from transactions that failed.
    pub(super) settle: BTreeSet<BitNameSeqId>,
}

/// A point to which a [`Session`] can be reverted
#[derive(Clone, Copy)]
pub(super) struct Savepoint(usize);

impl<'a> Session<'a> {
    pub(super) fn new(dbs: &'a Dbs, rotxn: &'a RoTxn<'a>) -> Self {
        Self {
            dbs,
            rotxn,
            changes: BTreeMap::new(),
            journal: Vec::new(),
            changed_names: HashMap::new(),
            settle: BTreeSet::new(),
        }
    }

    pub(super) fn savepoint(&self) -> Savepoint {
        Savepoint(self.journal.len())
    }

    pub(super) fn revert_to(&mut self, savepoint: Savepoint) {
        for (key, value) in self.journal.drain(savepoint.0..).rev() {
            match value {
                Some(value) => self.changes.insert(key, value),
                None => self.changes.remove(&key),
            };
        }
    }

    pub(super) fn into_changes(self, main_height: u32) -> BlockChanges {
        BlockChanges {
            changes: self.changes,
            main_height,
        }
    }

    fn get(
        &self,
        table: Table,
        key: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, Error> {
        let key = (table, key);
        if let Some(value) = self.changes.get(&key) {
            return Ok(value.clone());
        }
        let value = self.dbs.table(table).try_get(self.rotxn, &key.1)?;
        Ok(value.map(<[u8]>::to_vec))
    }

    fn set(&mut self, table: Table, key: Vec<u8>, value: Option<Vec<u8>>) {
        let key = (table, key);
        let old = self.changes.insert(key.clone(), value);
        self.journal.push((key, old));
    }

    /// Entries with keys from `start` through `end`. An empty `start` means the
    /// first key.
    fn range(
        &self,
        table: Table,
        start: &[u8],
        end: &[u8],
    ) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, Error> {
        // LMDB doesn't allow empty keys
        let lower = if start.is_empty() {
            Bound::Unbounded
        } else {
            Bound::Included(start)
        };
        let bounds = (lower, Bound::Included(end));
        let mut res: BTreeMap<Vec<u8>, Vec<u8>> = self
            .dbs
            .table(table)
            .range(self.rotxn, &bounds)?
            .map(|(key, value)| Ok((key.to_vec(), value.to_vec())))
            .collect()?;
        for ((_, key), value) in self
            .changes
            .range((table, start.to_vec())..=(table, end.to_vec()))
        {
            match value {
                Some(value) => res.insert(key.clone(), value.clone()),
                None => res.remove(key),
            };
        }
        Ok(res)
    }

    pub fn row(&self, id: BitNameSeqId) -> Result<Option<NameRow>, Error> {
        self.get(Table::Rows, id_key(id))?
            .map(|bytes| {
                NameRow::from_bytes(&bytes)
                    .map_err(|err| NameError::Row(err).into())
            })
            .transpose()
    }

    pub fn get_row(&self, id: BitNameSeqId) -> Result<NameRow, Error> {
        self.row(id)?.ok_or_else(|| NameError::Missing(id).into())
    }

    pub(super) fn put_row(&mut self, row: &NameRow) {
        self.changed_names
            .entry(row.name_hash)
            .or_default()
            .push(row.id);
        self.set(Table::Rows, id_key(row.id), Some(row.to_bytes().to_vec()));
    }

    pub fn row_by_name(
        &self,
        name_hash: &BitName,
    ) -> Result<Option<NameRow>, Error> {
        let mut candidates = self.dbs.index.read().candidates(name_hash);
        candidates
            .extend(self.changed_names.get(name_hash).into_iter().flatten());
        for id in candidates {
            if let Some(row) = self.row(id)?
                && row.name_hash == *name_hash
            {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    /// Rows with IDs from `start`, up to `limit` of them
    pub fn rows_from(
        &self,
        start: BitNameSeqId,
        limit: u32,
    ) -> Result<Vec<NameRow>, Error> {
        let Some(last) = limit
            .checked_sub(1)
            .map(|n| BitNameSeqId::new(start.to_u32().saturating_add(n)))
        else {
            return Ok(Vec::new());
        };
        self.range(Table::Rows, &id_key(start), &id_key(last))?
            .values()
            .map(|bytes| {
                NameRow::from_bytes(bytes)
                    .map_err(|err| NameError::Row(err).into())
            })
            .collect()
    }

    /// The last ID that was given out
    pub fn last_id(&self) -> Result<BitNameSeqId, Error> {
        let stored = match self.dbs.table(Table::Rows).last(self.rotxn)? {
            Some((key, _)) => read_u32(key)?,
            None => 0,
        };
        // Rows are never deleted
        let changed = self
            .changes
            .range(..(Table::Sides, Vec::new()))
            .next_back()
            .map(|((_, key), _)| read_u32(key))
            .transpose()?
            .unwrap_or(0);
        Ok(BitNameSeqId::new(stored.max(changed)))
    }

    /// Give out the next ID
    pub(super) fn allocate_id(
        &mut self,
        main_height: u32,
    ) -> Result<BitNameSeqId, Error> {
        let id = self.last_id()?.next();
        // Only the first ID in each block needs a height
        let has_height = self
            .changes
            .range((Table::Registered, Vec::new())..)
            .next()
            .is_some_and(|((table, _), _)| *table == Table::Registered);
        if !has_height {
            self.put_registered(id, main_height);
        }
        Ok(id)
    }

    /// Record the mainchain height at which `first` and later IDs were
    /// registered
    pub(super) fn put_registered(
        &mut self,
        first: BitNameSeqId,
        main_height: u32,
    ) {
        self.set(
            Table::Registered,
            inverted_id_key(first),
            Some(main_height.to_be_bytes().to_vec()),
        );
    }

    /// Mainchain height at which a name was registered. `None` before the
    /// first block.
    pub fn registered(&self, id: BitNameSeqId) -> Result<Option<u32>, Error> {
        let key = inverted_id_key(id);
        let changed = self
            .changes
            .range((Table::Registered, key.clone())..)
            .next()
            .filter(|((table, _), _)| *table == Table::Registered)
            .and_then(|((_, first), height)| {
                Some((first.clone(), height.clone()?))
            });
        let bounds = (Bound::Included(key.as_slice()), Bound::Unbounded);
        let stored = self
            .dbs
            .table(Table::Registered)
            .range(self.rotxn, &bounds)?
            .next()?
            .map(|(first, height)| (first.to_vec(), height.to_vec()));
        // The smallest inverted key belongs to the closest earlier ID
        changed
            .into_iter()
            .chain(stored)
            .min()
            .map(|(_, height)| read_u32(&height))
            .transpose()
    }

    pub fn side(&self, id: BitNameSeqId) -> Result<NameSide, Error> {
        match self.get(Table::Sides, id_key(id))? {
            Some(bytes) => decode(&bytes),
            None => Ok(NameSide::default()),
        }
    }

    /// Store a side record, and make sure that it is looked at when the next
    /// thing in it is due
    pub(super) fn put_side(
        &mut self,
        id: BitNameSeqId,
        side: &NameSide,
        main_height: u32,
    ) -> Result<(), Error> {
        if *side == NameSide::default() {
            if self.get(Table::Sides, id_key(id))?.is_some() {
                self.set(Table::Sides, id_key(id), None);
            }
            return Ok(());
        }
        self.set(Table::Sides, id_key(id), Some(encode(side)?));
        if let Some(due) = super::due::next_due(side) {
            self.schedule(id, due.max(main_height + 1));
        }
        Ok(())
    }

    /// Look at a name again at the start of the first block with this
    /// mainchain height
    pub(super) fn schedule(&mut self, id: BitNameSeqId, main_height: u32) {
        let key = [main_height.to_be_bytes(), id.to_u32().to_be_bytes()];
        self.set(Table::Due, key.concat(), Some(Vec::new()));
    }

    /// Take the names that are due, in the order in which they became due
    pub(super) fn take_due(
        &mut self,
        main_height: u32,
    ) -> Result<Vec<BitNameSeqId>, Error> {
        let end = [main_height.to_be_bytes(), [u8::MAX; 4]].concat();
        let due = self.range(Table::Due, &[], &end)?;
        due.into_keys()
            .map(|key| {
                let id = BitNameSeqId::new(read_u32(&key[4..])?);
                self.set(Table::Due, key, None);
                Ok(id)
            })
            .collect()
    }

    /// The BitName that is changing its name to `name_hash`
    pub fn claim(
        &self,
        name_hash: &BitName,
    ) -> Result<Option<BitNameSeqId>, Error> {
        self.get(Table::Claims, name_hash.0.to_vec())?
            .map(|bytes| read_u32(&bytes).map(BitNameSeqId::new))
            .transpose()
    }

    pub(super) fn put_claim(
        &mut self,
        name_hash: &BitName,
        id: Option<BitNameSeqId>,
    ) {
        self.set(Table::Claims, name_hash.0.to_vec(), id.map(id_key));
    }

    fn waiting_key(id: BitNameSeqId, outpoint: &OutPoint) -> Vec<u8> {
        let outpoint = OutPointKey::from(outpoint);
        [id_key(id).as_slice(), outpoint.as_bytes()].concat()
    }

    pub fn waiting(
        &self,
        id: BitNameSeqId,
        outpoint: &OutPoint,
    ) -> Result<Option<WaitingWithdrawal>, Error> {
        self.get(Table::Waiting, Self::waiting_key(id, outpoint))?
            .map(|bytes| decode(&bytes))
            .transpose()
    }

    pub(super) fn put_waiting(
        &mut self,
        id: BitNameSeqId,
        outpoint: &OutPoint,
        waiting: Option<&WaitingWithdrawal>,
    ) -> Result<(), Error> {
        let value = waiting.map(encode).transpose()?;
        self.set(Table::Waiting, Self::waiting_key(id, outpoint), value);
        Ok(())
    }

    /// Announced withdrawals from a name's savings
    pub fn waiting_withdrawals(
        &self,
        id: BitNameSeqId,
    ) -> Result<Vec<(OutPoint, WaitingWithdrawal)>, Error> {
        let start = id_key(id);
        let end = id_key(id.next());
        self.range(Table::Waiting, &start, &end)?
            .into_iter()
            .map(|(key, value)| {
                let outpoint = read_outpoint(&key[start.len()..])?;
                Ok((outpoint, decode(&value)?))
            })
            .collect()
    }

    pub fn reservation(
        &self,
        txid: &Txid,
    ) -> Result<Option<BitNameReservationPosition>, Error> {
        self.get(Table::Reservations, txid.0.to_vec())?
            .map(|bytes| decode(&bytes))
            .transpose()
    }

    pub(super) fn put_reservation(
        &mut self,
        txid: &Txid,
        position: Option<&BitNameReservationPosition>,
    ) -> Result<(), Error> {
        let value = position.map(encode).transpose()?;
        self.set(Table::Reservations, txid.0.to_vec(), value);
        Ok(())
    }

    /// Record that `outpoint` holds the reservation `txid` that was made at
    /// `main_height`, or that it no longer holds one
    pub(super) fn put_reservation_outpoint(
        &mut self,
        main_height: u32,
        outpoint: &OutPoint,
        txid: Option<&Txid>,
    ) {
        let key = [
            main_height.to_be_bytes().as_slice(),
            OutPointKey::from(outpoint).as_bytes(),
        ]
        .concat();
        let value = txid.map(|txid| txid.0.to_vec());
        self.set(Table::ReservationOutpoints, key, value);
    }

    /// Drop the reservations made at or before `main_height`. Returns the
    /// outpoints that hold them.
    pub(super) fn take_old_reservations(
        &mut self,
        main_height: u32,
    ) -> Result<Vec<OutPoint>, Error> {
        let end = main_height.saturating_add(1).to_be_bytes();
        self.range(Table::ReservationOutpoints, &[], &end)?
            .into_iter()
            .map(|(key, txid)| {
                let outpoint = read_outpoint(&key[4..])?;
                self.set(Table::ReservationOutpoints, key, None);
                self.set(Table::Reservations, txid, None);
                Ok(outpoint)
            })
            .collect()
    }
}
