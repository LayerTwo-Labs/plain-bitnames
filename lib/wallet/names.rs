//! Finding the BitNames that a wallet has something to do with

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::{Error, NameRole, NameScan, Wallet};
use crate::{
    state::{self, names::Session},
    types::{
        BitNameSeqId, BlockHash,
        name::{NameRow, StoredState},
    },
};

type Roles = BTreeMap<BitNameSeqId, NameRole>;

/// Owner keys after the last used one that are also looked for
const LOOKAHEAD: u32 = 20;

fn signs(roles: &Roles, id: &BitNameSeqId) -> bool {
    matches!(roles.get(id), Some(NameRole::Owner | NameRole::Member))
}

/// The role in a name, given the roles in the names that it lists
fn role(
    row: &NameRow,
    keys: &HashMap<[u8; 32], u32>,
    roles: &Roles,
) -> Option<NameRole> {
    if row.status.state == StoredState::Previous || row.owned_by().is_some() {
        None
    } else if keys.contains_key(&row.owner_key) {
        Some(NameRole::Owner)
    } else if row
        .owner()
        .is_some_and(|owner| owner.members().iter().any(|id| signs(roles, id)))
    {
        Some(NameRole::Member)
    } else if row.vault().is_some_and(|id| signs(roles, &id))
        || row.friends().iter().any(|friend| signs(roles, &friend.id))
    {
        Some(NameRole::VaultOrFriend)
    } else {
        None
    }
}

/// Update the roles in `rows`, until they no longer change. A group can be a
/// member of another group, so one pass isn't enough.
fn update_roles(
    roles: &mut Roles,
    rows: &[NameRow],
    keys: &HashMap<[u8; 32], u32>,
) {
    for row in rows {
        roles.remove(&row.id);
    }
    loop {
        let mut changed = false;
        for row in rows {
            let role = role(row, keys, roles);
            if role != roles.get(&row.id).copied() {
                changed = true;
                match role {
                    Some(role) => roles.insert(row.id, role),
                    None => roles.remove(&row.id),
                };
            }
        }
        if !changed {
            return;
        }
    }
}

/// Every row that could matter to a wallet
fn relevant_rows(
    names: &Session<'_>,
    keys: &HashMap<[u8; 32], u32>,
) -> Result<Vec<NameRow>, state::Error> {
    const CHUNK: u32 = 1 << 12;
    let mut res = Vec::new();
    let mut start = BitNameSeqId::FIRST;
    loop {
        let rows = names.rows_from(start, CHUNK)?;
        let Some(last) = rows.last() else {
            return Ok(res);
        };
        start = last.id.next();
        res.extend(rows.into_iter().filter(|row| {
            keys.contains_key(&row.owner_key)
                || row.owned_by().is_none()
                    && row.slots.iter().any(|slot| slot.id().is_some())
        }));
    }
}

/// Update the roles after a few names changed. Returns `false` if every name
/// has to be looked at.
fn update_changed(
    names: &Session<'_>,
    changed: &BTreeSet<BitNameSeqId>,
    scan: &NameScan,
    keys: &HashMap<[u8; 32], u32>,
    roles: &mut Roles,
) -> Result<bool, state::Error> {
    let old_roles = roles.clone();
    let rows = changed
        .iter()
        .filter_map(|id| names.row(*id).transpose())
        .collect::<Result<Vec<_>, _>>()?;
    update_roles(roles, &rows, keys);
    // Names that didn't change can list one that was gained or lost, unless it
    // is new
    Ok(changed.iter().all(|id| {
        *id > scan.last_id || signs(&old_roles, id) == signs(roles, id)
    }))
}

impl Wallet {
    /// Update which names this wallet has something to do with. `changed` are
    /// the names that changed since the last scan, or `None` if that isn't
    /// known.
    pub fn sync_names(
        &self,
        names: &Session<'_>,
        tip: BlockHash,
        changed: Option<&BTreeSet<BitNameSeqId>>,
    ) -> Result<(), Error> {
        let keys = self.owner_keys(LOOKAHEAD)?;
        let mut roles = self.names()?;
        let updated = match (changed, self.name_scan()?) {
            (Some(changed), Some(scan)) => {
                update_changed(names, changed, &scan, &keys, &mut roles)?
            }
            _ => false,
        };
        if !updated {
            tracing::debug!("looking at every BitName");
            roles.clear();
            update_roles(&mut roles, &relevant_rows(names, &keys)?, &keys);
        }
        // Keys that are in use must be known, even if the wallet was restored
        let mut last_key = None;
        for (id, role) in &roles {
            if *role == NameRole::Owner {
                let row = names.get_row(*id)?;
                last_key = last_key.max(keys.get(&row.owner_key).copied());
            }
        }
        if let Some(last_key) = last_key {
            self.generate_owner_keys_through(last_key)?;
        }
        let scan = NameScan {
            tip,
            last_id: names.last_id()?,
        };
        self.set_names(&roles, &scan)
    }
}

#[cfg(test)]
mod test {
    use curve25519_dalek::Scalar;

    use super::*;
    use crate::types::{
        BitName, PublicKey,
        name::{Friend, GroupKind, NameSetup, Owner},
    };

    fn id(n: u32) -> BitNameSeqId {
        BitNameSeqId::new(n)
    }

    fn row(n: u32, owner: Owner, friends: &[u32]) -> NameRow {
        let friends = friends
            .iter()
            .map(|n| Friend {
                id: id(*n),
                units: 10,
            })
            .collect();
        let setup = NameSetup {
            owner,
            vault: None,
            friends,
            units_needed: Default::default(),
        };
        NameRow::new(id(n), BitName([n as u8; 32]), [0; 32], &setup).unwrap()
    }

    #[test]
    fn roles_reach_through_groups() {
        let key =
            |n: u64| Owner::Key(PublicKey::from_secret_key(&Scalar::from(n)));
        let group = |members: [u32; 2]| Owner::Group {
            kind: GroupKind::TwoOfTwo,
            members: members.map(id).to_vec(),
        };
        let rows = [
            row(20, group([21, 30]), &[]),
            row(21, group([22, 31]), &[]),
            row(22, key(1), &[]),
            row(23, key(2), &[20]),
            row(24, key(2), &[23]),
            NameRow::previous(id(25), BitName([25; 32]), id(22)),
        ];
        let keys = HashMap::from([(rows[2].owner_key, 0)]);
        let mut roles = Roles::new();
        update_roles(&mut roles, &rows, &keys);
        assert_eq!(
            roles,
            Roles::from([
                (id(20), NameRole::Member),
                (id(21), NameRole::Member),
                (id(22), NameRole::Owner),
                (id(23), NameRole::VaultOrFriend),
            ])
        );
        update_roles(&mut roles, &rows, &HashMap::new());
        assert!(roles.is_empty());
    }
}
