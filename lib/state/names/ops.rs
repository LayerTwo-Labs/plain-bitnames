//! Operations on BitNames

use super::{NameError, Session, approvals::Approvals, control, due};
use crate::{
    state::Error,
    types::{
        BitName, BitNameSeqId, FilledTransaction, Hash, constants,
        name::{
            Change, Contest, Contribution, Friend, FriendChange, FriendMessage,
            Mark, NameOp, NameRow, NameSetup, NameSide, Owner, PendingChange,
            PendingKind, RecentChange, RecentChangeKind, Recovery,
            RecoveryWithdrawal, RevealedName, StoredState, UnitChange,
            check_plain_name, is_icann_name, name_hash,
        },
        state::BitNameReservationPosition,
    },
};

/// Everything that an operation needs to know about its transaction
pub(super) struct Context<'a> {
    pub tx: &'a FilledTransaction,
    pub approvals: &'a Approvals,
    /// Mainchain height that all periods are measured with
    pub now: u32,
}

/// A name that an operation changes
struct Target {
    row: NameRow,
    side: NameSide,
}

impl Target {
    fn load(session: &Session<'_>, id: BitNameSeqId) -> Result<Self, Error> {
        Ok(Self {
            row: session.get_row(id)?,
            side: session.side(id)?,
        })
    }

    fn is_unlocked(&self) -> bool {
        self.row.is_unlocked()
    }

    fn require_locked(&self) -> Result<(), Error> {
        if self.is_unlocked() {
            Err(NameError::Unlocked(self.row.id).into())
        } else {
            Ok(())
        }
    }

    fn require_unlocked(&self) -> Result<(), Error> {
        if self.is_unlocked() {
            Ok(())
        } else {
            Err(NameError::NotUnlocked(self.row.id).into())
        }
    }

    /// While a name is Compromised or Disputed, the live key can only edit the
    /// payload, change friends by the weekly limit, or unlock
    fn require_no_warning(&self) -> Result<(), Error> {
        if self.side.marks.is_empty() && self.side.recoveries.is_empty() {
            Ok(())
        } else {
            Err(NameError::CompromisedOrDisputed(self.row.id).into())
        }
    }

    fn require_vault(&self) -> Result<BitNameSeqId, Error> {
        self.row
            .vault()
            .ok_or_else(|| NameError::NoVault(self.row.id).into())
    }

    /// Announce a change that takes effect after `delay`
    fn announce(
        &mut self,
        change: Change,
        delay: u32,
        now: u32,
    ) -> Result<(), Error> {
        let kind = change.kind();
        if self.side.pending(kind).is_some() {
            return Err(NameError::AlreadyPending(kind).into());
        }
        self.side.pending.push(PendingChange {
            change,
            started: now,
            due: now.saturating_add(delay),
        });
        Ok(())
    }

    /// The vault can stop what began while it was the vault
    fn stop_by_vault(&mut self, vault: BitNameSeqId) {
        self.side
            .marks
            .retain(|mark| mark.vault_at_start != Some(vault));
        self.side
            .recoveries
            .retain(|recovery| recovery.vault_at_start != Some(vault));
    }

    /// Set a new live key or group at once
    fn set_owner(
        &mut self,
        session: &mut Session<'_>,
        owner: &Owner,
        kind: RecentChangeKind,
        now: u32,
    ) -> Result<(), Error> {
        let old_owner = self.row.owner();
        self.row
            .set_control(owner, self.row.vault(), &self.row.friends())
            .map_err(NameError::Row)?;
        control::owner_changed(
            session,
            self.row.id,
            &mut self.side,
            old_owner.as_ref(),
            owner,
            kind,
            now,
        )
    }

    /// The vault replaces the live key, and stops everything that it can. The
    /// name is always Locked afterwards.
    fn vault_reset(
        &mut self,
        session: &mut Session<'_>,
        vault: BitNameSeqId,
        owner: &Owner,
        now: u32,
    ) -> Result<(), Error> {
        self.set_owner(session, owner, RecentChangeKind::VaultReset, now)?;
        self.stop_by_vault(vault);
        control::drop_pending(session, &mut self.side, |_| false);
        self.side.housekeeping_since = None;
        self.row.status.state = StoredState::Locked;
        Ok(())
    }

    fn store(
        mut self,
        session: &mut Session<'_>,
        now: u32,
    ) -> Result<(), Error> {
        control::store(session, &mut self.row, &self.side, now)
    }
}

/// Require that a name can be listed as a vault, friend or member
fn require_listable(
    session: &Session<'_>,
    id: BitNameSeqId,
    now: u32,
) -> Result<(), Error> {
    let row = session.get_row(id)?;
    if row.owned_by().is_some() {
        Err(NameError::PreRegistered(id).into())
    } else if row.renamed_to().is_some() {
        Err(NameError::Previous(id).into())
    } else if session.side(id)?.is_frozen(now) {
        Err(NameError::Frozen(id).into())
    } else {
        Ok(())
    }
}

/// Require that a new vault or friend can be listed, and agreed to it
fn require_listed_key(
    session: &Session<'_>,
    ctx: &Context<'_>,
    listed: BitNameSeqId,
    target: BitNameSeqId,
) -> Result<(), Error> {
    require_listable(session, listed, ctx.now)?;
    ctx.approvals.require_for(session, listed, target, ctx.now)
}

fn require_members(
    session: &Session<'_>,
    owner: &Owner,
    now: u32,
) -> Result<(), Error> {
    owner
        .members()
        .iter()
        .try_for_each(|member| require_listable(session, *member, now))
}

/// Check the names listed in a registration, sale or assignment
fn require_setup(
    session: &Session<'_>,
    ctx: &Context<'_>,
    setup: &NameSetup,
    target: BitNameSeqId,
) -> Result<(), Error> {
    require_members(session, &setup.owner, ctx.now)?;
    let friends = setup.friends.iter().map(|friend| friend.id);
    for listed in setup.vault.into_iter().chain(friends) {
        require_listed_key(session, ctx, listed, target)?;
    }
    Ok(())
}

/// Replace everything about who controls a name
fn apply_setup(
    session: &mut Session<'_>,
    target: &mut Target,
    setup: &NameSetup,
    kind: RecentChangeKind,
    now: u32,
) -> Result<(), Error> {
    control::reset_side(session, target.row.id, &mut target.side)?;
    target
        .row
        .set_control(&setup.owner, setup.vault, &setup.friends)
        .map_err(NameError::Row)?;
    target.row.status.units_needed = setup.units_needed;
    target.row.status.state = setup.initial_state();
    target.side.vault_changed = Some(now);
    target.side.recent.push(RecentChange { kind, height: now });
    Ok(())
}

/// Position of the reservation that this transaction burns for a name.
/// The input checks already made sure that it isn't too new or too old.
fn burned_reservation(
    session: &mut Session<'_>,
    tx: &FilledTransaction,
    name: &RevealedName,
) -> Result<BitNameReservationPosition, Error> {
    let commitment = name.commitment();
    let txid = tx
        .spent_reservations()
        .find_map(|(_, output)| {
            let (txid, reserved) = output.reservation_data()?;
            (*reserved == commitment).then_some(*txid)
        })
        .ok_or(NameError::NoReservation(name.name_hash))?;
    let position = session
        .reservation(&txid)?
        .ok_or(NameError::MissingReservation(txid))?;
    session.put_reservation(&txid, None)?;
    Ok(position)
}

fn contest(reservation: BitNameReservationPosition) -> Contest {
    Contest {
        reservation,
        frozen_through: reservation
            .mainchain
            .saturating_add(constants::MAX_RESERVATION_AGE),
    }
}

/// If a BitName is changing its name to `name_hash`, an older reservation can
/// still take that name from it for a while
fn contest_claim(
    session: &mut Session<'_>,
    name_hash: BitName,
    reservation: &BitNameReservationPosition,
    now: u32,
) -> Result<(), Error> {
    let Some(claimant) = session.claim(&name_hash)? else {
        return Ok(());
    };
    let mut target = Target::load(session, claimant)?;
    if let Some(PendingChange {
        change:
            Change::Name {
                reservation: claimed,
                ..
            },
        ..
    }) = target.side.pending(PendingKind::Name)
    {
        if now > contest(*claimed).frozen_through {
            return Err(NameError::AlreadyRegistered(name_hash).into());
        }
        if !reservation.is_older_than(claimed) {
            return Err(NameError::ReservationNotOlder(name_hash).into());
        }
    }
    control::drop_pending(session, &mut target.side, |kind| {
        kind != PendingKind::Name
    });
    target.store(session, now)
}

fn register(
    session: &mut Session<'_>,
    ctx: &Context<'_>,
    name: &RevealedName,
    payload_hash: Hash,
    setup: &NameSetup,
) -> Result<(), Error> {
    let now = ctx.now;
    let reservation = burned_reservation(session, ctx.tx, name)?;
    let id = match session.row_by_name(&name.name_hash)? {
        Some(incumbent) => {
            let mut side = session.side(incumbent.id)?;
            match &side.contest {
                Some(contest) if now <= contest.frozen_through => {
                    if !reservation.is_older_than(&contest.reservation) {
                        return Err(NameError::ReservationNotOlder(
                            name.name_hash,
                        )
                        .into());
                    }
                }
                Some(_) | None => {
                    return Err(
                        NameError::AlreadyRegistered(name.name_hash).into()
                    );
                }
            }
            // The ID stays, but nothing else does
            control::drop_pending(session, &mut side, |_| false);
            control::cancel_withdrawals(session, incumbent.id)?;
            incumbent.id
        }
        None => {
            contest_claim(session, name.name_hash, &reservation, now)?;
            session.allocate_id(now)?
        }
    };
    require_setup(session, ctx, setup, id)?;
    let row = NameRow::new(id, name.name_hash, payload_hash, setup)
        .map_err(NameError::Row)?;
    let side = NameSide {
        contest: Some(contest(reservation)),
        ..NameSide::default()
    };
    Target { row, side }.store(session, now)
}

fn assign_icann(
    session: &mut Session<'_>,
    ctx: &Context<'_>,
    plain_name: &str,
    setup: &NameSetup,
) -> Result<(), Error> {
    let now = ctx.now;
    ctx.approvals.require(constants::ICANN_SUPERKEY_ID)?;
    check_plain_name(plain_name).map_err(|source| NameError::PlainName {
        name: plain_name.to_owned(),
        source,
    })?;
    if !is_icann_name(plain_name) {
        return Err(NameError::NotIcannName(plain_name.to_owned()).into());
    }
    let name_hash = name_hash(plain_name);
    let Some(mut row) = session.row_by_name(&name_hash)? else {
        // Nobody can keep a claim to a name that the superkey assigns
        if let Some(claimant) = session.claim(&name_hash)? {
            let mut target = Target::load(session, claimant)?;
            control::drop_pending(session, &mut target.side, |kind| {
                kind != PendingKind::Name
            });
            target.store(session, now)?;
        }
        let id = session.allocate_id(now)?;
        require_setup(session, ctx, setup, id)?;
        let mut row = NameRow::new(id, name_hash, Hash::default(), setup)
            .map_err(NameError::Row)?;
        row.status.icann = true;
        let side = NameSide::default();
        return Target { row, side }.store(session, now);
    };
    require_setup(session, ctx, setup, row.id)?;
    if let Some(renamed) = row.renamed_to() {
        // It can no longer be someone's previous name
        let mut renamed = Target::load(session, renamed)?;
        renamed.side.previous_name = None;
        renamed.store(session, now)?;
    }
    row.payload_hash = Hash::default();
    row.status.icann = true;
    let mut target = Target {
        side: session.side(row.id)?,
        row,
    };
    apply_setup(
        session,
        &mut target,
        setup,
        RecentChangeKind::IcannAssignment,
        now,
    )?;
    // The new owner has to wait to sell it
    target.row.status.state = StoredState::Locked;
    target.store(session, now)
}

fn change_friends(
    session: &Session<'_>,
    ctx: &Context<'_>,
    target: &mut Target,
    changes: &[FriendChange],
) -> Result<(), Error> {
    let now = ctx.now;
    if changes.is_empty() {
        return Err(NameError::NoChange.into());
    }
    let owner = target
        .row
        .owner()
        .ok_or(NameError::NobodyCanSign(target.row.id))?;
    let housekeeping = target.side.in_housekeeping(now);
    let had_friends = !target.row.friends().is_empty();
    let mut friends = target.row.friends();
    for change in changes {
        let index = friends.iter().position(|friend| friend.id == change.id);
        let old_units = index.map(|index| friends[index].units);
        if old_units == change.units {
            return Err(NameError::NoChange.into());
        }
        match (index, change.units) {
            (Some(index), Some(units)) => friends[index].units = units,
            (Some(index), None) => {
                friends.remove(index);
            }
            (None, Some(units)) => {
                require_listed_key(session, ctx, change.id, target.row.id)?;
                friends.push(Friend {
                    id: change.id,
                    units,
                });
            }
            (None, None) => return Err(NameError::NoChange.into()),
        }
        let units = old_units
            .unwrap_or_default()
            .abs_diff(change.units.unwrap_or_default());
        if units != 0 {
            target.side.unit_changes.push(UnitChange {
                friend: change.id,
                height: now,
                units,
                housekeeping,
            });
        }
        if change.units.is_none_or(|units| units == 0) {
            // A friend without units can't warn others
            target.side.marks.retain(|mark| mark.by != change.id);
        }
    }
    // Limits over the last week
    let recent_units = |filter: &dyn Fn(&UnitChange) -> bool| -> u32 {
        target
            .side
            .unit_changes
            .iter()
            .filter(|change| {
                now.saturating_sub(change.height) < constants::WEEK
                    && filter(change)
            })
            .map(|change| u32::from(change.units))
            .sum()
    };
    for change in changes {
        let total = recent_units(&|recent| recent.friend == change.id);
        if total > constants::WEEKLY_UNITS_PER_FRIEND {
            return Err(NameError::TooManyUnits {
                allowed: constants::WEEKLY_UNITS_PER_FRIEND,
                total,
            }
            .into());
        }
    }
    let total = recent_units(&|recent| !recent.housekeeping);
    // Changes with 0 units don't count, so they are always possible
    if !housekeeping && total > constants::WEEKLY_UNITS {
        return Err(NameError::TooManyUnits {
            allowed: constants::WEEKLY_UNITS,
            total,
        }
        .into());
    }
    target
        .row
        .set_control(&owner, target.row.vault(), &friends)
        .map_err(NameError::Row)?;
    if target.is_unlocked() && !had_friends && !friends.is_empty() {
        // Setting up friends locks a name
        target.row.status.state = StoredState::Locked;
    }
    Ok(())
}

/// Require that `by` is the vault or a friend with units, and signed
fn require_vault_or_friend(
    session: &Session<'_>,
    ctx: &Context<'_>,
    target: &Target,
    by: BitNameSeqId,
) -> Result<(), Error> {
    let listed = target.row.vault() == Some(by)
        || target.row.friend_units(by).is_some_and(|units| units > 0);
    if !listed {
        return Err(NameError::NotListed(by).into());
    }
    ctx.approvals
        .require_for(session, by, target.row.id, ctx.now)
}

/// Take back a friend's units from any recovery other than the one for
/// `except`. Returns whether there was one.
fn withdraw_support(
    side: &mut NameSide,
    friend: BitNameSeqId,
    except: Option<&Owner>,
    now: u32,
) -> bool {
    let mut withdrew = false;
    for recovery in &mut side.recoveries {
        if Some(&recovery.owner) != except && recovery.has_contribution(friend)
        {
            recovery
                .contributions
                .retain(|contribution| contribution.friend != friend);
            side.recovery_withdrawals.push(RecoveryWithdrawal {
                friend,
                owner: recovery.owner.clone(),
                height: now,
            });
            withdrew = true;
        }
    }
    side.recoveries
        .retain(|recovery| !recovery.contributions.is_empty());
    withdrew
}

fn sign_recovery(
    session: &mut Session<'_>,
    ctx: &Context<'_>,
    target: &mut Target,
    by: BitNameSeqId,
    owner: &Owner,
) -> Result<(), Error> {
    let now = ctx.now;
    target.require_locked()?;
    let units = target
        .row
        .friend_units(by)
        .filter(|units| *units > 0)
        .ok_or(NameError::NotListed(by))?;
    ctx.approvals.require_for(session, by, target.row.id, now)?;
    let last_message = target
        .side
        .friend_messages
        .iter()
        .find(|message| message.friend == by);
    if let Some(message) = last_message {
        let next = message.height.saturating_add(constants::FRIEND_MESSAGE_GAP);
        if now < next {
            return Err(
                NameError::FriendSignedRecently { friend: by, next }.into()
            );
        }
    }
    if target.row.owner().as_ref() == Some(owner) {
        return Err(NameError::NoChange.into());
    }
    owner.validate().map_err(NameError::Row)?;
    require_members(session, owner, now)?;
    // It must fit with the vault, but can displace friends
    target
        .row
        .clone()
        .set_control(owner, target.row.vault(), &[])
        .map_err(NameError::Row)?;

    withdraw_support(&mut target.side, by, Some(owner), now);
    let side = &mut target.side;
    side.friend_messages.retain(|message| message.friend != by);
    side.friend_messages.push(FriendMessage {
        friend: by,
        height: now,
    });
    let index = side
        .recoveries
        .iter()
        .position(|recovery| recovery.owner == *owner)
        .unwrap_or_else(|| {
            side.recoveries.push(Recovery {
                owner: owner.clone(),
                started_by: by,
                started: now,
                last_signed: now,
                vault_at_start: target.row.vault(),
                friends_at_start: target.row.friends(),
                contributions: Vec::new(),
            });
            side.recoveries.len() - 1
        });
    let recovery = &mut side.recoveries[index];
    recovery.last_signed = now;
    let contribution = recovery
        .contributions
        .iter_mut()
        .find(|contribution| contribution.friend == by);
    match contribution {
        Some(contribution) => contribution.units += u32::from(units),
        None => recovery.contributions.push(Contribution {
            friend: by,
            units: u32::from(units),
        }),
    }
    control::drop_pending(session, side, due::survives_warning);
    for pending in &mut side.pending {
        // Contesting an unlock extends it to 60 days in total
        pending.due = pending.due.max(
            pending
                .started
                .saturating_add(constants::CONTESTED_UNLOCK_DELAY),
        );
    }
    session.settle.insert(target.row.id);
    Ok(())
}

/// Apply an operation. Coins were checked before this.
pub(super) fn apply(
    session: &mut Session<'_>,
    ctx: &Context<'_>,
    op: &NameOp,
) -> Result<(), Error> {
    let now = ctx.now;
    let approvals = ctx.approvals;
    let mut target = match op {
        NameOp::Register {
            name,
            payload_hash,
            setup,
        } => return register(session, ctx, name, *payload_hash, setup),
        NameOp::AssignIcann { plain_name, setup } => {
            return assign_icann(session, ctx, plain_name, setup);
        }
        // Everything about this was checked with the coins
        NameOp::CompleteWithdrawal { .. } => return Ok(()),
        NameOp::Release { id, owner } => {
            let mut target = Target::load(session, *id)?;
            let admin = target
                .row
                .owned_by()
                .ok_or(NameError::NotPreRegistered(*id))?;
            approvals.require_for(session, admin, *id, now)?;
            require_members(session, owner, now)?;
            target
                .row
                .set_control(owner, None, &[])
                .map_err(NameError::Row)?;
            target.row.status.state = StoredState::Unlocked;
            return target.store(session, now);
        }
        NameOp::SetPayload { id, .. }
        | NameOp::SetFirstFriends { id, .. }
        | NameOp::ChangeFriends { id, .. }
        | NameOp::ChangeUnitsNeeded { id, .. }
        | NameOp::ChangeVault { id, .. }
        | NameOp::ChangeOwner { id, .. }
        | NameOp::ChangeName { id, .. }
        | NameOp::CancelChange { id, .. }
        | NameOp::Mark { id, .. }
        | NameOp::WithdrawMark { id, .. }
        | NameOp::ClearMarks { id }
        | NameOp::VaultReset { id, .. }
        | NameOp::SignRecovery { id, .. }
        | NameOp::WithdrawRecovery { id, .. }
        | NameOp::StopRecovery { id, .. }
        | NameOp::Unlock { id, .. }
        | NameOp::Lock { id }
        | NameOp::Sell { id, .. }
        | NameOp::AnnounceWithdrawal { id, .. }
        | NameOp::CancelWithdrawal { id } => {
            // Frozen, Pre-Registered and Previous names can't be changed
            require_listable(session, *id, now)?;
            Target::load(session, *id)?
        }
    };
    let id = target.row.id;
    match op {
        NameOp::Register { .. }
        | NameOp::AssignIcann { .. }
        | NameOp::CompleteWithdrawal { .. }
        | NameOp::Release { .. } => unreachable!("handled above"),
        NameOp::SetPayload { payload_hash, .. } => {
            approvals.require(id)?;
            target.row.payload_hash = *payload_hash;
        }
        NameOp::SetFirstFriends { friends, vault, .. } => {
            approvals.require(id)?;
            target.require_unlocked()?;
            if !target.row.friends().is_empty() {
                return Err(NameError::AlreadyHasFriends(id).into());
            }
            if friends.is_empty() {
                return Err(NameError::NoFriends.into());
            }
            for listed in
                vault.iter().chain(friends.iter().map(|friend| &friend.id))
            {
                require_listed_key(session, ctx, *listed, id)?;
            }
            let owner =
                target.row.owner().ok_or(NameError::NobodyCanSign(id))?;
            let old_vault = target.row.vault();
            target
                .row
                .set_control(&owner, vault.or(old_vault), friends)
                .map_err(NameError::Row)?;
            if target.row.vault() != old_vault {
                target.side.vault_changed = Some(now);
            }
            target.row.status.state = StoredState::Locked;
        }
        NameOp::ChangeFriends { changes, .. } => {
            approvals.require(id)?;
            change_friends(session, ctx, &mut target, changes)?;
        }
        NameOp::ChangeUnitsNeeded { units_needed, .. } => {
            approvals.require(id)?;
            if target.row.status.units_needed == *units_needed {
                return Err(NameError::NoChange.into());
            }
            if target.is_unlocked() {
                target.row.status.units_needed = *units_needed;
            } else {
                target.require_no_warning()?;
                target.announce(
                    Change::UnitsNeeded(*units_needed),
                    constants::UNITS_NEEDED_DELAY,
                    now,
                )?;
            }
        }
        NameOp::ChangeVault {
            vault,
            with_deepest_vault,
            ..
        } => {
            approvals.require(id)?;
            if target.row.vault() == *vault {
                return Err(NameError::NoChange.into());
            }
            if let Some(vault) = vault {
                require_listed_key(session, ctx, *vault, id)?;
            }
            let owner =
                target.row.owner().ok_or(NameError::NobodyCanSign(id))?;
            let mut changed = target.row.clone();
            changed
                .set_control(&owner, *vault, &target.row.friends())
                .map_err(NameError::Row)?;
            if *with_deepest_vault
                && !approvals.has_deepest_vault(session, id, now)?
            {
                return Err(NameError::DeepestVaultMustSign(id).into());
            }
            if target.is_unlocked() || *with_deepest_vault {
                // A vault that leaves the list takes its mark with it
                let old_vault = target.row.vault();
                target.side.marks.retain(|mark| Some(mark.by) != old_vault);
                target.row = changed;
                target.side.vault_changed = Some(now);
                control::drop_pending(session, &mut target.side, |kind| {
                    kind != PendingKind::Vault
                });
                if target.is_unlocked() && vault.is_some() {
                    // Setting up a vault locks a name
                    target.row.status.state = StoredState::Locked;
                }
            } else {
                target.require_no_warning()?;
                target.announce(
                    Change::Vault(*vault),
                    constants::CHANGE_DELAY,
                    now,
                )?;
            }
        }
        NameOp::ChangeOwner {
            owner, with_vault, ..
        } => {
            approvals.require(id)?;
            if target.row.owner().as_ref() == Some(owner) {
                return Err(NameError::NoChange.into());
            }
            require_members(session, owner, now)?;
            let direct_vault = match target.row.vault() {
                Some(vault)
                    if *with_vault
                        && approvals.signs_for(session, vault, id, now)? =>
                {
                    Some(vault)
                }
                Some(_) | None => None,
            };
            if *with_vault
                && direct_vault.is_none()
                && !approvals.has_deepest_vault(session, id, now)?
            {
                return Err(match target.row.vault() {
                    Some(vault) => NameError::MustSign(vault).into(),
                    None => NameError::NoVault(id).into(),
                });
            }
            if let Some(vault) = direct_vault
                && !target.is_unlocked()
            {
                target.vault_reset(session, vault, owner, now)?;
            } else if target.is_unlocked() || *with_vault {
                target.set_owner(
                    session,
                    owner,
                    RecentChangeKind::OwnerChange,
                    now,
                )?;
                control::drop_pending(session, &mut target.side, |kind| {
                    kind != PendingKind::Owner
                });
            } else {
                target.require_no_warning()?;
                // It must fit now, even though it is checked again when it is
                // due
                target
                    .row
                    .clone()
                    .set_control(
                        owner,
                        target.row.vault(),
                        &target.row.friends(),
                    )
                    .map_err(NameError::Row)?;
                target.announce(
                    Change::Owner(owner.clone()),
                    constants::CHANGE_DELAY,
                    now,
                )?;
            }
        }
        NameOp::ChangeName { name, .. } => {
            approvals.require(id)?;
            target.require_no_warning()?;
            let due = now.saturating_add(constants::CHANGE_DELAY);
            if target.side.last_name_change.is_some_and(|height| {
                due.saturating_sub(height) < constants::MIN_NAME_CHANGE_GAP
            }) {
                return Err(NameError::NameChangedRecently.into());
            }
            let reservation = burned_reservation(session, ctx.tx, name)?;
            // An owner can take their previous name back only once it is
            // released, like anyone else
            if session.row_by_name(&name.name_hash)?.is_some() {
                return Err(NameError::AlreadyRegistered(name.name_hash).into());
            }
            if session.claim(&name.name_hash)? == Some(id) {
                return Err(NameError::NoChange.into());
            }
            contest_claim(session, name.name_hash, &reservation, now)?;
            target.announce(
                Change::Name {
                    name_hash: name.name_hash,
                    reservation,
                },
                constants::CHANGE_DELAY,
                now,
            )?;
            session.put_claim(&name.name_hash, Some(id));
        }
        NameOp::CancelChange { change, .. } => {
            let by_vault = match target.row.vault() {
                Some(vault) => approvals.signs_for(session, vault, id, now)?,
                None => false,
            };
            if !by_vault {
                approvals.require(id)?;
            }
            if target.side.pending(*change).is_none() {
                return Err(NameError::NotPending(*change).into());
            }
            control::drop_pending(session, &mut target.side, |kind| {
                kind != *change
            });
        }
        NameOp::Mark { by, .. } => {
            target.require_locked()?;
            require_vault_or_friend(session, ctx, &target, *by)?;
            if target.side.marks.iter().any(|mark| mark.by == *by) {
                return Err(NameError::AlreadyMarked(*by).into());
            }
            target.side.marks.push(Mark {
                by: *by,
                vault_at_start: target.row.vault(),
            });
            control::drop_pending(
                session,
                &mut target.side,
                due::survives_warning,
            );
        }
        NameOp::WithdrawMark { by, .. } => {
            approvals.require(*by)?;
            let n_marks = target.side.marks.len();
            target.side.marks.retain(|mark| mark.by != *by);
            if target.side.marks.len() == n_marks {
                return Err(NameError::NotMarked(*by).into());
            }
        }
        NameOp::ClearMarks { .. } => {
            let vault = target.require_vault()?;
            approvals.require_for(session, vault, id, now)?;
            let n_marks = target.side.marks.len();
            target
                .side
                .marks
                .retain(|mark| mark.vault_at_start != Some(vault));
            if target.side.marks.len() == n_marks {
                return Err(NameError::NothingToStop.into());
            }
        }
        NameOp::VaultReset { owner, .. } => {
            let vault = target.require_vault()?;
            approvals.require_for(session, vault, id, now)?;
            require_members(session, owner, now)?;
            target.vault_reset(session, vault, owner, now)?;
        }
        NameOp::SignRecovery { by, owner, .. } => {
            sign_recovery(session, ctx, &mut target, *by, owner)?;
        }
        NameOp::WithdrawRecovery { by, .. } => {
            approvals.require(*by)?;
            if !withdraw_support(&mut target.side, *by, None, now) {
                return Err(NameError::NotBacking(*by).into());
            }
        }
        NameOp::StopRecovery { owner, .. } => {
            let vault = target.require_vault()?;
            approvals.require_for(session, vault, id, now)?;
            let n_recoveries = target.side.recoveries.len();
            target.side.recoveries.retain(|recovery| {
                recovery.vault_at_start != Some(vault)
                    || owner
                        .as_ref()
                        .is_some_and(|owner| recovery.owner != *owner)
            });
            if target.side.recoveries.len() == n_recoveries {
                return Err(NameError::NothingToStop.into());
            }
        }
        NameOp::Unlock {
            with_deepest_vault, ..
        } => {
            approvals.require(id)?;
            target.require_locked()?;
            if target.row.is_admin() {
                return Err(NameError::AdminName.into());
            }
            if *with_deepest_vault {
                if !approvals.has_deepest_vault(session, id, now)? {
                    return Err(NameError::DeepestVaultMustSign(id).into());
                }
                control::drop_pending(session, &mut target.side, |_| false);
                target.side.marks.clear();
                target.side.recoveries.clear();
                target.side.recent.push(RecentChange {
                    kind: RecentChangeKind::UnlockedByBothKeys,
                    height: now,
                });
                target.row.status.state = StoredState::Unlocked;
            } else {
                let delay = if target.side.recoveries.is_empty() {
                    constants::UNLOCK_DELAY
                } else {
                    constants::CONTESTED_UNLOCK_DELAY
                };
                target.announce(Change::Unlock, delay, now)?;
            }
        }
        NameOp::Lock { .. } => {
            approvals.require(id)?;
            target.require_unlocked()?;
            target.row.status.state = StoredState::Locked;
        }
        NameOp::Sell { setup, .. } => {
            approvals.require(id)?;
            target.require_unlocked()?;
            if target.row.is_admin() {
                return Err(NameError::AdminName.into());
            }
            require_setup(session, ctx, setup, id)?;
            apply_setup(
                session,
                &mut target,
                setup,
                RecentChangeKind::Sale,
                now,
            )?;
        }
        // The destinations and amounts were checked with the coins
        NameOp::AnnounceWithdrawal { .. } => approvals.require(id)?,
        NameOp::CancelWithdrawal { .. } => {
            let by_vault = match target.row.vault() {
                Some(vault) => approvals.signs_for(session, vault, id, now)?,
                None => false,
            };
            if !by_vault {
                approvals.require(id)?;
            }
        }
    }
    target.store(session, now)
}
