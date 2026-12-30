//! Which BitNames approved a transaction

use std::collections::{HashMap, HashSet};

use super::{NameError, Session};
use crate::{
    state::Error,
    types::{
        AuthorizedTransaction, BitNameSeqId, PublicKey,
        authorization::{SignatureCheck, VerifyingKey},
        constants,
        name::{NameRow, NameSide, Owner, StoredState},
    },
};

pub(super) struct Approvals {
    approved: HashSet<BitNameSeqId>,
    /// Vaults that the transaction lists, in addition to `approved`
    vaults: HashSet<BitNameSeqId>,
    /// Keys that must have signed, in the order of the signatures
    pub keys: Vec<PublicKey>,
}

/// Whether a name with this row and side record can sign for `target`.
/// Every name can sign for itself. For others, it can't while it is frozen,
/// Compromised or Disputed, but `target` can't cause that itself.
pub(super) fn can_sign_for(
    row: &NameRow,
    side: &NameSide,
    target: BitNameSeqId,
    now: u32,
) -> bool {
    row.id == target
        || row.status.state != StoredState::Previous
            && row.owned_by().is_none()
            && !side.is_frozen(now)
            && side.marks.iter().all(|mark| mark.by == target)
            && side
                .recoveries
                .iter()
                .all(|recovery| recovery.started_by == target)
}

/// Where to look for a deepest vault next
pub(super) enum NextVault {
    Above(BitNameSeqId),
    /// A single key without a vault
    Deepest,
    /// A group without a vault
    DeepestGroup {
        threshold: usize,
        members: Vec<BitNameSeqId>,
    },
    /// This name changed its own vault or members recently, or nobody can sign
    /// for it
    NotAllowed,
}

pub(super) fn next_vault(
    session: &Session<'_>,
    id: BitNameSeqId,
    now: u32,
) -> Result<NextVault, Error> {
    let changed_recently =
        session.side(id)?.vault_changed.is_some_and(|height| {
            now.saturating_sub(height) < constants::RECENT_VAULT_CHANGE
        });
    if changed_recently {
        return Ok(NextVault::NotAllowed);
    }
    let row = session.get_row(id)?;
    let res = match (row.vault(), row.owner()) {
        (Some(vault), _) => NextVault::Above(vault),
        (None, Some(Owner::Key(_))) => NextVault::Deepest,
        (None, Some(Owner::Group { kind, members })) => {
            NextVault::DeepestGroup {
                threshold: kind.threshold(),
                members,
            }
        }
        (None, None) => NextVault::NotAllowed,
    };
    Ok(res)
}

impl Approvals {
    /// Go through the listed approvals in order. The signatures themselves are
    /// checked later, in a batch.
    pub fn new(
        session: &Session<'_>,
        tx: &crate::types::Transaction,
        n_name_signatures: usize,
        n_authorizations: usize,
        now: u32,
    ) -> Result<Self, Error> {
        let n_signatures_and_names = tx.approvals.len()
            + tx.vaults.len()
            + n_name_signatures
            + n_authorizations;
        if n_signatures_and_names > constants::MAX_TX_SIGNATURES_AND_NAMES {
            return Err(NameError::TooManySignaturesInTx.into());
        }
        let mut res = Self {
            approved: HashSet::with_capacity(tx.approvals.len()),
            vaults: tx.vaults.iter().copied().collect(),
            keys: Vec::with_capacity(n_name_signatures),
        };
        for id in &tx.approvals {
            let row = session.get_row(*id)?;
            match row.owner() {
                Some(Owner::Key(key)) => res.keys.push(key),
                Some(Owner::Group { kind, members }) => {
                    let mut approved = 0;
                    for member in members {
                        if res.signs_for(session, member, *id, now)? {
                            approved += 1;
                        }
                    }
                    if approved < kind.threshold() {
                        return Err(NameError::GroupNotApproved {
                            id: *id,
                            kind,
                            approved,
                        }
                        .into());
                    }
                }
                None => return Err(NameError::NobodyCanSign(*id).into()),
            }
            if !res.approved.insert(*id) {
                return Err(NameError::DuplicateApproval(*id).into());
            }
        }
        if res.keys.len() != n_name_signatures {
            return Err(NameError::WrongNumberOfSignatures {
                expected: res.keys.len(),
                received: n_name_signatures,
            }
            .into());
        }
        Ok(res)
    }

    pub fn is_empty(&self) -> bool {
        self.approved.is_empty()
    }

    /// Whether `signer` approved, and can sign for `target`
    pub fn signs_for(
        &self,
        session: &Session<'_>,
        signer: BitNameSeqId,
        target: BitNameSeqId,
        now: u32,
    ) -> Result<bool, Error> {
        Ok(self.approved.contains(&signer)
            && can_sign_for(
                &session.get_row(signer)?,
                &session.side(signer)?,
                target,
                now,
            ))
    }

    /// Require that a name approved an operation on itself
    pub fn require(&self, id: BitNameSeqId) -> Result<(), Error> {
        if self.approved.contains(&id) {
            Ok(())
        } else {
            Err(NameError::MustSign(id).into())
        }
    }

    /// Require that `signer` approved an operation on `target`
    pub fn require_for(
        &self,
        session: &Session<'_>,
        signer: BitNameSeqId,
        target: BitNameSeqId,
        now: u32,
    ) -> Result<(), Error> {
        let () = self.require(signer)?;
        if self.signs_for(session, signer, target, now)? {
            Ok(())
        } else {
            Err(NameError::CantSignForOthers(signer).into())
        }
    }

    /// Whether the deepest vault of `id` approved, so that a wait can be
    /// skipped
    pub fn has_deepest_vault(
        &self,
        session: &Session<'_>,
        id: BitNameSeqId,
        now: u32,
    ) -> Result<bool, Error> {
        let Some(vault) = session.get_row(id)?.vault() else {
            return Ok(false);
        };
        let mut visited = HashMap::from([(id, false)]);
        self.deepest_approved(session, vault, id, now, &mut visited)
    }

    /// Whether the deepest vault above `id`, or `id` itself if it has none,
    /// approved. A name that is still being visited counts as not approved, so
    /// that a loop can never approve itself.
    ///
    /// Every visited name must be listed in the transaction, so the limit on
    /// listed names bounds both the work and the depth.
    fn deepest_approved(
        &self,
        session: &Session<'_>,
        id: BitNameSeqId,
        target: BitNameSeqId,
        now: u32,
        visited: &mut HashMap<BitNameSeqId, bool>,
    ) -> Result<bool, Error> {
        if let Some(res) = visited.get(&id) {
            return Ok(*res);
        }
        if !self.approved.contains(&id) && !self.vaults.contains(&id) {
            return Ok(false);
        }
        visited.insert(id, false);
        let res = match next_vault(session, id, now)? {
            NextVault::Above(vault) => {
                self.deepest_approved(session, vault, target, now, visited)?
            }
            NextVault::Deepest => self.signs_for(session, id, target, now)?,
            NextVault::DeepestGroup { threshold, members } => {
                let mut approved = 0;
                for member in members {
                    if self.deepest_approved(
                        session, member, target, now, visited,
                    )? {
                        approved += 1;
                    }
                }
                approved >= threshold
            }
            NextVault::NotAllowed => false,
        };
        visited.insert(id, res);
        Ok(res)
    }
}

/// Pair the signatures of a transaction with the keys that must have made them
pub(in crate::state) fn signature_checks(
    tx: &AuthorizedTransaction,
    keys: Vec<PublicKey>,
) -> Vec<SignatureCheck> {
    let coins = tx
        .authorizations
        .iter()
        .map(|authorization| SignatureCheck {
            verifying_key: authorization.verifying_key,
            signature: authorization.signature,
            tx_index: 0,
        });
    let names =
        keys.into_iter()
            .zip(&tx.name_signatures)
            .map(|(key, signature)| SignatureCheck {
                verifying_key: VerifyingKey::new(key.0),
                signature: *signature,
                tx_index: 0,
            });
    coins.chain(names).collect()
}
