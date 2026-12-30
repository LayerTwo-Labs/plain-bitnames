//! Coins held by BitNames

use std::collections::BTreeMap;

use super::{NameError, Session, approvals::Approvals};
use crate::{
    state::Error,
    types::{
        AmountOverflowError, BitNameSeqId, CoinVersion, FilledTransaction,
        GetValue as _, Output, OutputContent, constants,
        name::{NameOp, WaitingWithdrawal, destinations_hash},
        transaction::OutPoint,
    },
};

/// Check that the owner of an output can be paid
pub(super) fn check_owner(
    session: &Session<'_>,
    output: &Output,
) -> Result<(), Error> {
    let Some((id, _)) = output.owner.name() else {
        return Ok(());
    };
    match output.content {
        OutputContent::Bitcoin(_) | OutputContent::Withdrawal(_) => (),
        OutputContent::BitNameReservation => {
            return Err(NameError::OnlyBitcoin.into());
        }
    }
    let row = session.get_row(id)?;
    if row.owned_by().is_some() || row.renamed_to().is_some() {
        return Err(NameError::CantBePaid(id).into());
    }
    Ok(())
}

fn is_waiting(output: &Output) -> bool {
    matches!(
        output.owner.name(),
        Some((_, CoinVersion::WithdrawalWaiting { .. }))
    )
}

/// Check outputs, other than the waiting output of an announcement
pub(super) fn check_outputs(
    session: &Session<'_>,
    outputs: &[Output],
) -> Result<(), Error> {
    for output in outputs {
        if is_waiting(output) {
            return Err(NameError::InvalidWaitingOutput.into());
        }
        check_owner(session, output)?;
    }
    Ok(())
}

/// Check an announcement. The first output must be the coin that waits.
fn check_announcement(
    session: &Session<'_>,
    tx: &FilledTransaction,
    id: BitNameSeqId,
    destinations: &[Output],
) -> Result<bitcoin::Amount, Error> {
    if destinations.is_empty() {
        return Err(NameError::WrongDestinations.into());
    }
    check_outputs(session, destinations)?;
    let mut total = bitcoin::Amount::ZERO;
    for destination in destinations {
        match destination.content {
            OutputContent::Bitcoin(_) => (),
            // If the withdrawal fails, the coins return to savings
            OutputContent::Withdrawal(_) => {
                if destination.owner.name() != Some((id, CoinVersion::Savings))
                {
                    return Err(NameError::WithdrawalMustReturnToSavings.into());
                }
            }
            OutputContent::BitNameReservation => {
                return Err(NameError::OnlyBitcoin.into());
            }
        }
        total = total
            .checked_add(destination.get_value())
            .ok_or(AmountOverflowError)?;
    }
    let version = CoinVersion::WithdrawalWaiting {
        destinations_hash: destinations_hash(destinations),
    };
    match tx.outputs().as_slice().first() {
        Some(output)
            if output.owner.name() == Some((id, version))
                && matches!(output.content, OutputContent::Bitcoin(_))
                && output.get_value() == total =>
        {
            Ok(total)
        }
        Some(_) | None => Err(NameError::InvalidWaitingOutput.into()),
    }
}

/// Check that a transaction can spend its coins and create its outputs, and
/// update the withdrawals that are waiting. This looks at the names as they
/// are before the transaction's own operation.
pub(super) fn apply_coins(
    session: &mut Session<'_>,
    tx: &FilledTransaction,
    approvals: &Approvals,
    now: u32,
) -> Result<(), Error> {
    let op = tx.name_op();
    let mut waiting_out = BTreeMap::new();
    let rest = match op {
        Some(NameOp::AnnounceWithdrawal { id, destinations }) => {
            let total = check_announcement(session, tx, *id, destinations)?;
            waiting_out.insert(*id, total);
            &tx.outputs().as_slice()[1..]
        }
        _ => tx.outputs().as_slice(),
    };
    check_outputs(session, rest)?;

    // Coins that must stay in savings, or be announced
    let mut savings_in: BTreeMap<BitNameSeqId, bitcoin::Amount> =
        BTreeMap::new();
    // Outputs that can hold those coins. The destinations of a completed
    // withdrawal are already paid for by the coin that waited.
    let mut kept = rest;
    let mut n_waiting = 0;
    for (outpoint, spent) in tx.spent_inputs() {
        let Some((id, version)) = spent.owner.name() else {
            continue;
        };
        let live = match version {
            CoinVersion::Spending => {
                approvals.require(id)?;
                continue;
            }
            CoinVersion::Savings => None,
            CoinVersion::WithdrawalWaiting { destinations_hash } => session
                .waiting(id, outpoint)?
                .filter(|waiting| now <= waiting.expires())
                .map(|waiting| (waiting, destinations_hash)),
        };
        if let CoinVersion::WithdrawalWaiting { .. } = version {
            session.put_waiting(id, outpoint, None)?;
        }
        let mut must_stay = true;
        if let Some((waiting, hash)) = live {
            match op {
                Some(NameOp::CompleteWithdrawal {
                    id: completed_id,
                    n_destinations,
                }) if *completed_id == id => {
                    if now < waiting.ready {
                        return Err(NameError::WithdrawalNotReady(
                            waiting.ready,
                        )
                        .into());
                    }
                    let destinations = tx
                        .outputs()
                        .as_slice()
                        .get(..*n_destinations as usize)
                        .ok_or(NameError::WrongDestinations)?;
                    if destinations_hash(destinations) != hash {
                        return Err(NameError::WrongDestinations.into());
                    }
                    n_waiting += 1;
                    kept = &rest[destinations.len()..];
                    must_stay = false;
                }
                // Signatures for this are checked with the operation
                Some(NameOp::CancelWithdrawal { id: cancelled_id })
                    if *cancelled_id == id =>
                {
                    n_waiting += 1;
                }
                _ => return Err(NameError::CoinIsWaiting(*outpoint).into()),
            }
        } else {
            approvals.require(id)?;
            must_stay = !session.get_row(id)?.is_unlocked()
                && !approvals.has_deepest_vault(session, id, now)?;
        }
        if must_stay {
            let total = savings_in.entry(id).or_default();
            *total = total
                .checked_add(spent.get_value())
                .ok_or(AmountOverflowError)?;
        }
    }
    match op {
        Some(NameOp::CompleteWithdrawal { .. }) if n_waiting != 1 => {
            return Err(NameError::NoWaitingCoin.into());
        }
        Some(NameOp::CancelWithdrawal { .. }) if n_waiting == 0 => {
            return Err(NameError::NoWaitingCoin.into());
        }
        _ => (),
    }
    for (id, total_in) in savings_in {
        let mut total_out = waiting_out.remove(&id).unwrap_or_default();
        for output in kept {
            // A withdrawal to the mainchain leaves savings, even though it
            // returns there if it fails
            if output.owner.name() == Some((id, CoinVersion::Savings))
                && matches!(output.content, OutputContent::Bitcoin(_))
            {
                total_out = total_out
                    .checked_add(output.get_value())
                    .ok_or(AmountOverflowError)?;
            }
        }
        if total_out < total_in {
            return Err(NameError::SavingsMustWait {
                id,
                in_sats: total_in.to_sat(),
                out_sats: total_out.to_sat(),
            }
            .into());
        }
    }
    if let Some(NameOp::AnnounceWithdrawal {
        id,
        destinations: _,
    }) = op
    {
        let outpoint = OutPoint::Regular {
            txid: tx.txid(),
            vout: 0,
        };
        let ready = now.saturating_add(constants::SAVINGS_DELAY);
        let waiting = WaitingWithdrawal {
            announced: now,
            ready,
            first_wait_ended: false,
        };
        session.put_waiting(*id, &outpoint, Some(&waiting))?;
        session.schedule(*id, ready);
    }
    Ok(())
}
