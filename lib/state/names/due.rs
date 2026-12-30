//! Changes that happen because time passes

use super::{Session, control};
use crate::{
    state::Error,
    types::{
        BitNameSeqId, constants,
        name::{
            Change, NameSide, PendingKind, RecentChangeKind, Recovery,
            StoredState,
        },
    },
};

fn lapses_at(recovery: &Recovery) -> u32 {
    recovery
        .last_signed
        .saturating_add(constants::RECOVERY_LAPSE)
}

/// The next mainchain height at which something in a side record happens or
/// can be forgotten
pub(super) fn next_due(side: &NameSide) -> Option<u32> {
    let after = |height: u32, period: u32| height.saturating_add(period);
    let NameSide {
        contest,
        pending,
        marks: _,
        recoveries,
        recovery_withdrawals,
        friend_messages,
        unit_changes,
        housekeeping_since,
        recent,
        vault_changed,
        previous_name: _,
        last_name_change,
    } = side;
    contest
        .iter()
        .map(|contest| after(contest.frozen_through, 1))
        .chain(pending.iter().map(|pending| pending.due))
        .chain(recoveries.iter().map(lapses_at))
        .chain(recovery_withdrawals.iter().map(|withdrawal| {
            after(withdrawal.height, constants::RECENT_WITHDRAWAL)
        }))
        .chain(friend_messages.iter().map(|message| {
            after(message.height, constants::FRIEND_MESSAGE_GAP)
        }))
        .chain(
            unit_changes
                .iter()
                .map(|change| after(change.height, constants::WEEK)),
        )
        .chain(
            housekeeping_since
                .iter()
                .map(|since| after(*since, constants::WEEK)),
        )
        .chain(
            recent.iter().map(|recent| {
                after(recent.height, constants::RECENT_CHANGES_KEPT)
            }),
        )
        .chain(
            vault_changed
                .iter()
                .map(|height| after(*height, constants::RECENT_VAULT_CHANGE)),
        )
        .chain(
            last_name_change
                .iter()
                .map(|height| after(*height, constants::MIN_NAME_CHANGE_GAP)),
        )
        .min()
}

/// Forget entries that no longer matter at `now`
fn forget_old(side: &mut NameSide, now: u32) {
    let recent = |height: u32, period: u32| now < height.saturating_add(period);
    side.contest.take_if(|contest| now > contest.frozen_through);
    side.recovery_withdrawals.retain(|withdrawal| {
        recent(withdrawal.height, constants::RECENT_WITHDRAWAL)
    });
    side.friend_messages.retain(|message| {
        recent(message.height, constants::FRIEND_MESSAGE_GAP)
    });
    side.unit_changes
        .retain(|change| recent(change.height, constants::WEEK));
    side.housekeeping_since
        .take_if(|since| !recent(*since, constants::WEEK));
    side.recent
        .retain(|change| recent(change.height, constants::RECENT_CHANGES_KEPT));
    side.vault_changed
        .take_if(|height| !recent(*height, constants::RECENT_VAULT_CHANGE));
    side.last_name_change
        .take_if(|height| !recent(*height, constants::MIN_NAME_CHANGE_GAP));
}

/// Apply everything that is due for a name at the start of a block
pub(super) fn tick(
    session: &mut Session<'_>,
    id: BitNameSeqId,
    now: u32,
) -> Result<(), Error> {
    let mut row = session.get_row(id)?;
    let mut side = session.side(id)?;
    side.recoveries.retain(|recovery| now < lapses_at(recovery));

    // Withdrawals from savings, before an unlock drops the recoveries
    for (outpoint, mut waiting) in session.waiting_withdrawals(id)? {
        if !waiting.first_wait_ended && now >= waiting.ready {
            waiting.first_wait_ended = true;
            if !side.recoveries.is_empty() {
                waiting.ready = waiting
                    .announced
                    .saturating_add(constants::CONTESTED_SAVINGS_DELAY);
            }
            session.put_waiting(id, &outpoint, Some(&waiting))?;
            session.schedule(id, waiting.expires().max(now) + 1);
        } else if now > waiting.expires() {
            session.put_waiting(id, &outpoint, None)?;
        }
    }

    side.pending
        .sort_by_key(|pending| (pending.due, pending.change.kind()));
    let (due, pending) = std::mem::take(&mut side.pending)
        .into_iter()
        .partition(|pending| pending.due <= now);
    side.pending = pending;
    let due: Vec<_> = due;
    for change in due {
        // A change that no longer fits is dropped, because the slots can have
        // changed while it waited
        match change.change {
            Change::Unlock => {
                row.status.state = StoredState::Unlocked;
                side.marks.clear();
                side.recoveries.clear();
            }
            Change::Owner(owner) => {
                let friends = row.friends();
                let vault = row.vault();
                let old_owner = row.owner();
                if row.set_control(&owner, vault, &friends).is_ok() {
                    control::owner_changed(
                        session,
                        id,
                        &mut side,
                        old_owner.as_ref(),
                        &owner,
                        RecentChangeKind::OwnerChange,
                        now,
                    )?;
                }
            }
            Change::Vault(vault) => {
                let friends = row.friends();
                let old_vault = row.vault();
                if let Some(owner) = row.owner()
                    && row.set_control(&owner, vault, &friends).is_ok()
                {
                    side.vault_changed = Some(now);
                    // A vault that leaves the list takes its mark with it
                    side.marks.retain(|mark| Some(mark.by) != old_vault);
                }
            }
            Change::UnitsNeeded(units_needed) => {
                row.status.units_needed = units_needed;
            }
            Change::Name {
                name_hash,
                reservation: _,
            } => {
                control::rename(session, &mut row, &mut side, name_hash, now)?;
            }
        }
    }
    forget_old(&mut side, now);
    control::store(session, &mut row, &side, now)
}

/// Whether a kind of change survives a mark or a recovery
pub(super) fn survives_warning(kind: PendingKind) -> bool {
    match kind {
        PendingKind::Unlock => true,
        PendingKind::Owner
        | PendingKind::Vault
        | PendingKind::UnitsNeeded
        | PendingKind::Name => false,
    }
}
