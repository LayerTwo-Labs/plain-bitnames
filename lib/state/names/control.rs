//! Shared steps that change who controls a name

use super::Session;
use crate::{
    state::Error,
    types::{
        BitName, BitNameSeqId, constants,
        name::{
            Change, NameRow, NameSide, Owner, PendingKind, RecentChange,
            RecentChangeKind, StoredState,
        },
    },
};

/// Store a row and its side record. The stored state of a name that isn't
/// Unlocked follows from its side record.
pub(super) fn store(
    session: &mut Session<'_>,
    row: &mut NameRow,
    side: &NameSide,
    now: u32,
) -> Result<(), Error> {
    match row.status.state {
        StoredState::Unlocked | StoredState::Previous => (),
        StoredState::Locked
        | StoredState::Unlocking
        | StoredState::Compromised
        | StoredState::Disputed => row.status.state = side.locked_state(),
    }
    session.put_row(row);
    session.put_side(row.id, side, now)
}

/// Drop pending changes, and release a name that one of them was waiting for
pub(super) fn drop_pending(
    session: &mut Session<'_>,
    side: &mut NameSide,
    mut keep: impl FnMut(PendingKind) -> bool,
) {
    side.pending.retain(|pending| {
        if keep(pending.change.kind()) {
            return true;
        }
        if let Change::Name { name_hash, .. } = &pending.change {
            session.put_claim(name_hash, None);
        }
        false
    });
}

/// Coins that waited to be withdrawn count as savings again
pub(super) fn cancel_withdrawals(
    session: &mut Session<'_>,
    id: BitNameSeqId,
) -> Result<(), Error> {
    for (outpoint, _) in session.waiting_withdrawals(id)? {
        session.put_waiting(id, &outpoint, None)?;
    }
    Ok(())
}

/// Record that a name has a new live key or new members
pub(super) fn owner_changed(
    session: &mut Session<'_>,
    id: BitNameSeqId,
    side: &mut NameSide,
    old_owner: Option<&Owner>,
    new_owner: &Owner,
    kind: RecentChangeKind,
    now: u32,
) -> Result<(), Error> {
    let is_group = |owner: &Owner| matches!(owner, Owner::Group { .. });
    if old_owner.is_some_and(is_group) || is_group(new_owner) {
        side.vault_changed = Some(now);
    }
    side.recent.push(RecentChange { kind, height: now });
    cancel_withdrawals(session, id)
}

/// Drop everything in progress. What stays belongs to the ID: the previous
/// name, the last name change, and recent changes.
pub(super) fn reset_side(
    session: &mut Session<'_>,
    id: BitNameSeqId,
    side: &mut NameSide,
) -> Result<(), Error> {
    drop_pending(session, side, |_| false);
    cancel_withdrawals(session, id)?;
    let NameSide {
        previous_name,
        last_name_change,
        vault_changed,
        recent,
        ..
    } = std::mem::take(side);
    *side = NameSide {
        previous_name,
        last_name_change,
        vault_changed,
        recent,
        ..NameSide::default()
    };
    Ok(())
}

/// Give a name its new name, and keep the old one as its previous name
pub(super) fn rename(
    session: &mut Session<'_>,
    row: &mut NameRow,
    side: &mut NameSide,
    name_hash: BitName,
    now: u32,
) -> Result<(), Error> {
    session.put_claim(&name_hash, None);
    let previous_id = match side.previous_name {
        Some(id) => id,
        None => session.allocate_id(now)?,
    };
    // This releases an older previous name, because it reuses the row
    session.put_row(&NameRow::previous(previous_id, row.name_hash, row.id));
    row.name_hash = name_hash;
    // The ICANN Superkey assigned the old name, not this one
    row.status.icann = false;
    side.previous_name = Some(previous_id);
    side.last_name_change = Some(now);
    side.recent.push(RecentChange {
        kind: RecentChangeKind::NameChange,
        height: now,
    });
    Ok(())
}

/// Replace the live key after friends reached the units needed
pub(super) fn settle_recovery(
    session: &mut Session<'_>,
    id: BitNameSeqId,
    now: u32,
) -> Result<(), Error> {
    let mut row = session.get_row(id)?;
    let mut side = session.side(id)?;
    let needed = row.status.units_needed.units();
    // The highest total wins, then the one that began first
    let Some(winner) = side
        .recoveries
        .iter()
        .filter(|recovery| recovery.total_units() >= needed)
        .rev()
        .max_by_key(|recovery| recovery.total_units())
        .cloned()
    else {
        return Ok(());
    };
    let fought = |friend: BitNameSeqId| {
        !winner.has_contribution(friend)
            && (side.recoveries.iter().any(|rival| {
                rival.owner != winner.owner && rival.has_contribution(friend)
            }) || side.recovery_withdrawals.iter().any(|withdrawal| {
                withdrawal.friend == friend
                    && withdrawal.owner != winner.owner
                    && now.saturating_sub(withdrawal.height)
                        < constants::RECENT_WITHDRAWAL
            }))
    };
    let vault = row.vault();
    let mut friends = winner.friends_at_start.clone();
    for friend in &mut friends {
        if fought(friend.id) {
            friend.units = 0;
        }
    }
    // The vault and the new members keep their slots
    friends.retain(|friend| {
        Some(friend.id) != vault && !winner.owner.members().contains(&friend.id)
    });
    let old_owner = row.owner();
    while let Err(err) = row.set_control(&winner.owner, vault, &friends) {
        if friends.pop().is_none() {
            // The new owner can't be combined with a vault that was set later.
            // Nothing can win against that, so the recovery is dropped.
            tracing::debug!(%id, %err, "dropping a recovery that can't win");
            side.recoveries
                .retain(|recovery| recovery.owner != winner.owner);
            return store(session, &mut row, &side, now);
        }
    }
    reset_recovered(session, &mut side);
    side.housekeeping_since = Some(now);
    owner_changed(
        session,
        id,
        &mut side,
        old_owner.as_ref(),
        &winner.owner,
        RecentChangeKind::Recovery,
        now,
    )?;
    row.status.state = StoredState::Locked;
    store(session, &mut row, &side, now)
}

fn reset_recovered(session: &mut Session<'_>, side: &mut NameSide) {
    drop_pending(session, side, |_| false);
    side.marks.clear();
    side.recoveries.clear();
    side.recovery_withdrawals.clear();
}
