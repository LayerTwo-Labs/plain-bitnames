//! In-memory index from name hashes to IDs

use std::hash::{BuildHasher as _, RandomState};

use crate::types::{BitName, BitNameSeqId};

/// Open-addressing table of IDs. 0 marks an empty entry.
struct IndexTable {
    entries: Vec<u32>,
    len: usize,
}

impl IndexTable {
    fn new(capacity: usize) -> Self {
        Self {
            entries: vec![0; capacity],
            len: 0,
        }
    }

    /// At most 80% of the entries are used, which keeps probes short
    fn is_full(&self) -> bool {
        self.len * 5 >= self.entries.len() * 4
    }

    /// Used entries that could belong to `hash`, then the first free one.
    ///
    /// The places are scattered over the table instead of next to each other.
    /// Each candidate costs a row lookup, so fewer candidates matter more than
    /// reading memory in order. A full table has 5 per name on average.
    /// The table always has free entries, so the search ends.
    fn probe(&self, hash: u64) -> impl Iterator<Item = usize> + '_ {
        // SplitMix64
        const STEP: u64 = 0x9e37_79b9_7f4a_7c15;
        let capacity = self.entries.len() as u128;
        std::iter::successors(Some(hash), |state| {
            Some(state.wrapping_add(STEP))
        })
        .map(move |state| {
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            ((u128::from(z) * capacity) >> u64::BITS) as usize
        })
    }
}

/// Finds candidate IDs for a name hash with 4 bytes per entry. Entries hold no
/// hash, so callers must compare the hash in the row. An outdated entry is
/// therefore harmless, and entries are never removed.
///
/// Hashes are salted randomly, so that nobody can craft names that collide.
pub(super) struct NameIndex {
    salt: RandomState,
    /// A full table can't be resized without reading every row, so another
    /// table is added instead
    tables: Vec<IndexTable>,
}

impl NameIndex {
    const MIN_CAPACITY: usize = 1 << 12;

    /// Index with space for `n_names`
    pub fn new(n_names: usize) -> Self {
        let capacity = (n_names * 5 / 4 + 1).max(Self::MIN_CAPACITY);
        Self {
            salt: RandomState::new(),
            tables: vec![IndexTable::new(capacity)],
        }
    }

    pub fn candidates(&self, name: &BitName) -> Vec<BitNameSeqId> {
        let hash = self.salt.hash_one(name);
        self.tables
            .iter()
            .flat_map(|table| {
                table
                    .probe(hash)
                    .map(|index| table.entries[index])
                    .take_while(|entry| *entry != 0)
            })
            .map(BitNameSeqId::new)
            .collect()
    }

    pub fn insert(&mut self, name: &BitName, id: BitNameSeqId) {
        if self.candidates(name).contains(&id) {
            return;
        }
        if self.tables.last().is_none_or(IndexTable::is_full) {
            let capacity = self
                .tables
                .last()
                .map_or(Self::MIN_CAPACITY, |table| table.entries.len() * 2);
            self.tables.push(IndexTable::new(capacity));
        }
        let hash = self.salt.hash_one(name);
        if let Some(table) = self.tables.last_mut() {
            let free =
                table.probe(hash).find(|index| table.entries[*index] == 0);
            if let Some(free) = free {
                table.entries[free] = id.to_u32();
                table.len += 1;
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::types::name::name_hash;

    #[test]
    fn finds_every_name_as_it_grows() {
        let mut index = NameIndex::new(0);
        const N: u32 = 20_000;
        for id in 1..=N {
            index.insert(&name_hash(&id.to_string()), BitNameSeqId::new(id));
        }
        assert!(index.tables.len() > 1);
        let mut n_candidates = 0;
        for id in 1..=N {
            let candidates = index.candidates(&name_hash(&id.to_string()));
            assert!(candidates.contains(&BitNameSeqId::new(id)));
            n_candidates += candidates.len();
        }
        assert!(n_candidates < 20 * N as usize);
        // inserting again changes nothing
        let len: usize = index.tables.iter().map(|table| table.len).sum();
        index.insert(&name_hash("1"), BitNameSeqId::new(1));
        assert_eq!(
            len,
            index.tables.iter().map(|table| table.len).sum::<usize>()
        );
    }
}
