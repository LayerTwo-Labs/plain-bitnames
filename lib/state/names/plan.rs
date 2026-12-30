//! Which BitNames have to approve a transaction, for wallets that build one

use std::collections::{HashMap, HashSet};

use super::{
    NameError, Session,
    approvals::{NextVault, can_sign_for, next_vault},
};
use crate::{
    state::Error,
    types::{
        BitNameSeqId, FilledOutput, Transaction, constants,
        name::{NameOp, NameSetup, Owner},
    },
};

/// Chooses who approves, so that as few others as possible have to sign
struct Planner<'a, 'b> {
    session: &'a Session<'b>,
    now: u32,
    /// Names with a single key that the wallet has
    own: &'a HashSet<BitNameSeqId>,
    approvals: Vec<BitNameSeqId>,
    vaults: Vec<BitNameSeqId>,
    /// Signatures that others must make for a name to approve. `None` if it
    /// can't. These don't depend on the target, except in `can_sign_for`.
    costs: HashMap<BitNameSeqId, Option<usize>>,
    deepest_costs: HashMap<BitNameSeqId, Option<usize>>,
}

/// Sum of the lowest costs, if there are enough of them
fn lowest(mut costs: Vec<usize>, threshold: usize) -> Option<usize> {
    costs.sort_unstable();
    costs.get(..threshold).map(|costs| costs.iter().sum())
}

/// The members with the lowest costs, in their original order
fn choose(
    costs: Vec<(BitNameSeqId, usize)>,
    threshold: usize,
) -> Option<Vec<BitNameSeqId>> {
    let mut sorted: Vec<_> = costs.iter().copied().enumerate().collect();
    sorted.sort_by_key(|(_, (_, cost))| *cost);
    let mut chosen = sorted.get(..threshold)?.to_vec();
    chosen.sort_unstable_by_key(|(index, _)| *index);
    Some(chosen.into_iter().map(|(_, (id, _))| id).collect())
}

impl Planner<'_, '_> {
    fn can_sign_for(
        &self,
        signer: BitNameSeqId,
        target: BitNameSeqId,
    ) -> Result<bool, Error> {
        Ok(can_sign_for(
            &self.session.get_row(signer)?,
            &self.session.side(signer)?,
            target,
            self.now,
        ))
    }

    /// Members of a group that can approve it, with their costs
    fn member_costs(
        &mut self,
        group: BitNameSeqId,
        members: &[BitNameSeqId],
    ) -> Result<Vec<(BitNameSeqId, usize)>, Error> {
        let mut res = Vec::new();
        for member in members {
            if self.can_sign_for(*member, group)?
                && let Some(cost) = self.cost(*member)?
            {
                res.push((*member, cost));
            }
        }
        Ok(res)
    }

    fn cost(&mut self, id: BitNameSeqId) -> Result<Option<usize>, Error> {
        if let Some(cost) = self.costs.get(&id) {
            return Ok(*cost);
        }
        // A group can't approve itself through its members
        self.costs.insert(id, None);
        let cost = match self.session.get_row(id)?.owner() {
            Some(Owner::Key(_)) => Some(usize::from(!self.own.contains(&id))),
            Some(Owner::Group { kind, members }) => {
                let costs = self
                    .member_costs(id, &members)?
                    .into_iter()
                    .map(|(_, cost)| cost)
                    .collect();
                lowest(costs, kind.threshold())
            }
            None => None,
        };
        self.costs.insert(id, cost);
        Ok(cost)
    }

    fn approve(&mut self, id: BitNameSeqId) -> Result<(), Error> {
        if self.approvals.contains(&id) {
            return Ok(());
        }
        if self.cost(id)?.is_none() {
            return Err(NameError::NobodyCanSign(id).into());
        }
        if let Some(Owner::Group { kind, members }) =
            self.session.get_row(id)?.owner()
        {
            let costs = self.member_costs(id, &members)?;
            let members = choose(costs, kind.threshold())
                .ok_or(NameError::NobodyCanSign(id))?;
            for member in members {
                self.approve(member)?;
            }
        }
        self.approvals.push(id);
        Ok(())
    }

    fn approve_for(
        &mut self,
        id: BitNameSeqId,
        target: BitNameSeqId,
    ) -> Result<(), Error> {
        if !self.can_sign_for(id, target)? {
            return Err(NameError::CantSignForOthers(id).into());
        }
        self.approve(id)
    }

    /// Like `cost`, for the deepest vault above `id`
    fn deepest_cost(
        &mut self,
        id: BitNameSeqId,
        target: BitNameSeqId,
    ) -> Result<Option<usize>, Error> {
        if let Some(cost) = self.deepest_costs.get(&id) {
            return Ok(*cost);
        }
        self.deepest_costs.insert(id, None);
        let cost = match next_vault(self.session, id, self.now)? {
            NextVault::Above(vault) => self.deepest_cost(vault, target)?,
            NextVault::Deepest if self.can_sign_for(id, target)? => {
                self.cost(id)?
            }
            NextVault::DeepestGroup { threshold, members } => {
                let mut costs = Vec::new();
                for member in members {
                    costs.extend(self.deepest_cost(member, target)?);
                }
                lowest(costs, threshold)
            }
            NextVault::Deepest | NextVault::NotAllowed => None,
        };
        self.deepest_costs.insert(id, cost);
        Ok(cost)
    }

    fn approve_deepest(
        &mut self,
        id: BitNameSeqId,
        target: BitNameSeqId,
    ) -> Result<(), Error> {
        if self.deepest_cost(id, target)?.is_none() {
            return Err(NameError::DeepestVaultMustSign(target).into());
        }
        match next_vault(self.session, id, self.now)? {
            NextVault::Above(vault) => {
                self.vaults.push(id);
                self.approve_deepest(vault, target)
            }
            NextVault::Deepest => self.approve(id),
            NextVault::DeepestGroup { threshold, members } => {
                self.vaults.push(id);
                let mut costs = Vec::new();
                for member in members {
                    if let Some(cost) = self.deepest_cost(member, target)? {
                        costs.push((member, cost));
                    }
                }
                let members = choose(costs, threshold)
                    .ok_or(NameError::DeepestVaultMustSign(target))?;
                members
                    .into_iter()
                    .try_for_each(|id| self.approve_deepest(id, target))
            }
            NextVault::NotAllowed => {
                Err(NameError::DeepestVaultMustSign(target).into())
            }
        }
    }

    fn approve_deepest_vault_of(
        &mut self,
        id: BitNameSeqId,
    ) -> Result<(), Error> {
        let vault = self.vault(id)?;
        self.approve_deepest(vault, id)
    }

    fn vault(&self, id: BitNameSeqId) -> Result<BitNameSeqId, Error> {
        let row = self.session.get_row(id)?;
        row.vault().ok_or_else(|| NameError::NoVault(id).into())
    }

    fn approve_vault_of(&mut self, id: BitNameSeqId) -> Result<(), Error> {
        let vault = self.vault(id)?;
        self.approve_for(vault, id)
    }

    /// The owner or the vault, whichever needs fewer signatures by others
    fn approve_owner_or_vault(
        &mut self,
        id: BitNameSeqId,
    ) -> Result<(), Error> {
        let owner_cost = self.cost(id)?;
        if let Some(vault) = self.session.get_row(id)?.vault()
            && self.can_sign_for(vault, id)?
            && let Some(vault_cost) = self.cost(vault)?
            && owner_cost.is_none_or(|owner_cost| vault_cost < owner_cost)
        {
            return self.approve(vault);
        }
        self.approve(id)
    }

    /// New vaults and friends have to agree
    fn approve_setup(
        &mut self,
        setup: &NameSetup,
        target: BitNameSeqId,
    ) -> Result<(), Error> {
        let friends = setup.friends.iter().map(|friend| friend.id);
        setup
            .vault
            .into_iter()
            .chain(friends)
            .try_for_each(|listed| self.approve_for(listed, target))
    }

    fn approve_op(&mut self, op: &NameOp) -> Result<(), Error> {
        match op {
            NameOp::CompleteWithdrawal { .. } => Ok(()),
            NameOp::Register { name, setup, .. } => {
                // Listed names can't be frozen, so the target only matters for
                // a name that is registered again
                let target = self
                    .session
                    .row_by_name(&name.name_hash)?
                    .map_or(BitNameSeqId::NONE, |row| row.id);
                self.approve_setup(setup, target)
            }
            NameOp::AssignIcann { setup, .. } => {
                self.approve(constants::ICANN_SUPERKEY_ID)?;
                self.approve_setup(setup, BitNameSeqId::NONE)
            }
            NameOp::Release { id, .. } => {
                let admin = self
                    .session
                    .get_row(*id)?
                    .owned_by()
                    .ok_or(NameError::NotPreRegistered(*id))?;
                self.approve_for(admin, *id)
            }
            NameOp::Sell { id, setup } => {
                self.approve(*id)?;
                self.approve_setup(setup, *id)
            }
            NameOp::SetFirstFriends { id, friends, vault } => {
                self.approve(*id)?;
                let friends = friends.iter().map(|friend| friend.id);
                vault
                    .iter()
                    .copied()
                    .chain(friends)
                    .try_for_each(|listed| self.approve_for(listed, *id))
            }
            NameOp::ChangeFriends { id, changes } => {
                self.approve(*id)?;
                let row = self.session.get_row(*id)?;
                for change in changes {
                    if change.units.is_some()
                        && row.friend_units(change.id).is_none()
                    {
                        self.approve_for(change.id, *id)?;
                    }
                }
                Ok(())
            }
            NameOp::ChangeVault {
                id,
                vault,
                with_deepest_vault,
            } => {
                self.approve(*id)?;
                if let Some(vault) = vault {
                    self.approve_for(*vault, *id)?;
                }
                if *with_deepest_vault {
                    self.approve_deepest_vault_of(*id)?;
                }
                Ok(())
            }
            NameOp::ChangeOwner { id, with_vault, .. } => {
                self.approve(*id)?;
                if *with_vault {
                    // If the vault can't sign, the deepest vault still can
                    let vault = self.vault(*id)?;
                    let cost = if self.can_sign_for(vault, *id)? {
                        self.cost(vault)?
                    } else {
                        None
                    };
                    let deepest_cost = self.deepest_cost(vault, *id)?;
                    match (cost, deepest_cost) {
                        (Some(cost), Some(deepest_cost))
                            if deepest_cost < cost =>
                        {
                            self.approve_deepest(vault, *id)
                        }
                        (None, Some(_)) => self.approve_deepest(vault, *id),
                        (Some(_), _) | (None, None) => {
                            self.approve_for(vault, *id)
                        }
                    }?;
                }
                Ok(())
            }
            NameOp::Unlock {
                id,
                with_deepest_vault,
            } => {
                self.approve(*id)?;
                if *with_deepest_vault {
                    self.approve_deepest_vault_of(*id)?;
                }
                Ok(())
            }
            NameOp::SetPayload { id, .. }
            | NameOp::ChangeUnitsNeeded { id, .. }
            | NameOp::ChangeName { id, .. }
            | NameOp::Lock { id }
            | NameOp::AnnounceWithdrawal { id, .. } => self.approve(*id),
            NameOp::CancelChange { id, .. }
            | NameOp::CancelWithdrawal { id } => {
                self.approve_owner_or_vault(*id)
            }
            NameOp::Mark { id, by } | NameOp::SignRecovery { id, by, .. } => {
                self.approve_for(*by, *id)
            }
            NameOp::WithdrawMark { by, .. }
            | NameOp::WithdrawRecovery { by, .. } => self.approve(*by),
            NameOp::ClearMarks { id }
            | NameOp::VaultReset { id, .. }
            | NameOp::StopRecovery { id, .. } => self.approve_vault_of(*id),
        }
    }
}

impl Session<'_> {
    /// Fill in `tx.approvals` and `tx.vaults`. `own` are the names with a
    /// single key that the wallet has. `skip_wait` are names whose savings the
    /// transaction spends at once, together with their deepest vaults.
    pub fn plan_approvals(
        &self,
        tx: &mut Transaction,
        spent_utxos: &[FilledOutput],
        own: &HashSet<BitNameSeqId>,
        skip_wait: &[BitNameSeqId],
        now: u32,
    ) -> Result<(), Error> {
        let mut planner = Planner {
            session: self,
            now,
            own,
            approvals: Vec::new(),
            vaults: Vec::new(),
            costs: HashMap::new(),
            deepest_costs: HashMap::new(),
        };
        if let Some(op) = tx.name_op() {
            planner.approve_op(op)?;
        }
        let waiting_op = matches!(
            tx.name_op(),
            Some(
                NameOp::CompleteWithdrawal { .. }
                    | NameOp::CancelWithdrawal { .. }
            )
        );
        for output in spent_utxos {
            let Some((id, version)) = output.owner.name() else {
                continue;
            };
            let is_waiting = matches!(
                version,
                crate::types::CoinVersion::WithdrawalWaiting { .. }
            );
            if !(waiting_op && is_waiting) {
                planner.approve(id)?;
            }
        }
        for id in skip_wait {
            planner.approve_deepest_vault_of(*id)?;
        }
        let approvals = planner.approvals;
        tx.vaults = planner.vaults;
        tx.vaults.retain(|id| !approvals.contains(id));
        tx.approvals = approvals;
        Ok(())
    }
}
