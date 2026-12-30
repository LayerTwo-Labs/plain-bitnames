//! Table 1 and its rules
//!
//! A block is validated by a [`BlockSession`], which collects every change to
//! the tables in memory. The changes are then written together with the values
//! that they replaced, so that a reorg can restore them. The mempool and block
//! templates use the same code, and discard the changes.

use sneed::RoTxn;

use crate::{
    state::{Error, error::ImmatureOutPoint},
    types::{
        Authorized, BitNameSeqId, FilledTransaction, OutPoint, Output,
        PublicKey, TxData, constants,
        name::{Friend, NameInfo, NameRowInfo, PlainName, name_states},
        state::BitNameReservationPosition,
    },
};

mod approvals;
mod coins;
mod control;
mod due;
mod error;
mod index;
mod ops;
mod plan;
mod store;

use approvals::Approvals;
pub(super) use approvals::signature_checks;
pub use error::NameError;
#[cfg(test)]
use store::Table;
pub(super) use store::{BlockChanges, PrunedReservation};
pub use store::{Dbs, Session};

/// Applies the transactions of a block to the tables, in memory
pub struct BlockSession<'a> {
    session: Session<'a>,
    /// Mainchain height that all periods are measured with
    now: u32,
    /// Sidechain height of the block
    height: u32,
    n_signatures: usize,
}

impl<'a> BlockSession<'a> {
    /// Start a block at sidechain height `height`, and apply what is due
    pub(super) fn begin(
        dbs: &'a Dbs,
        rotxn: &'a RoTxn<'a>,
        height: u32,
        now: u32,
    ) -> Result<Self, Error> {
        let mut session = Session::new(dbs, rotxn);
        if height == 0 {
            // Names in the starting list count their age from the first block
            session.put_registered(BitNameSeqId::FIRST, now);
        }
        for id in session.take_due(now)? {
            due::tick(&mut session, id, now)?;
        }
        Ok(Self {
            session,
            now,
            height,
            n_signatures: 0,
        })
    }

    /// Validate a transaction and apply its changes. Nothing changes if it is
    /// invalid.
    ///
    /// Returns the keys that must have made `tx.name_signatures`, in order.
    /// The caller must check these signatures, and those for coins that belong
    /// to addresses.
    pub(super) fn apply(
        &mut self,
        tx: &Authorized<FilledTransaction>,
        tx_index: u32,
    ) -> Result<Vec<PublicKey>, Error> {
        let savepoint = self.session.savepoint();
        let res = self.try_apply(tx, tx_index);
        if res.is_err() {
            self.session.revert_to(savepoint);
        }
        res
    }

    fn try_apply(
        &mut self,
        tx: &Authorized<FilledTransaction>,
        tx_index: u32,
    ) -> Result<Vec<PublicKey>, Error> {
        let session = &mut self.session;
        let filled = &tx.transaction;
        let n_signatures = self.n_signatures
            + tx.authorizations.len()
            + tx.name_signatures.len();
        if n_signatures > constants::MAX_BLOCK_SIGNATURES {
            return Err(NameError::TooManySignaturesInBlock.into());
        }
        let approvals = Approvals::new(
            session,
            &filled.transaction,
            tx.name_signatures.len(),
            tx.authorizations.len(),
            self.now,
        )?;
        // Signatures could be used again if they didn't cover a coin
        if filled.inputs().is_empty()
            && (filled.name_op().is_some() || !approvals.is_empty())
        {
            return Err(NameError::NoInputs.into());
        }
        apply_reservations(session, filled, tx_index, self.height, self.now)?;
        coins::apply_coins(session, filled, &approvals, self.now)?;
        if let Some(op) = filled.name_op() {
            let ctx = ops::Context {
                tx: filled,
                approvals: &approvals,
                now: self.now,
            };
            ops::apply(session, &ctx, op)?;
        }
        self.n_signatures = n_signatures;
        Ok(approvals.keys)
    }

    /// Check the outputs of a coinbase
    pub(super) fn check_coinbase(
        &self,
        outputs: &[Output],
    ) -> Result<(), Error> {
        coins::check_outputs(&self.session, outputs)
    }

    /// Settle recoveries, and expire reservations. Returns the changes, and
    /// the outpoints of the expired reservations.
    pub(super) fn finish(self) -> Result<(BlockChanges, Vec<OutPoint>), Error> {
        let Self {
            mut session, now, ..
        } = self;
        for id in std::mem::take(&mut session.settle) {
            if session.row(id)?.is_some() {
                control::settle_recovery(&mut session, id, now)?;
            }
        }
        let expired = match now.checked_sub(constants::MAX_RESERVATION_AGE) {
            Some(oldest) => session.take_old_reservations(oldest)?,
            None => Vec::new(),
        };
        Ok((session.into_changes(now), expired))
    }
}

/// Check the age of spent reservations, and keep track of which outputs hold
/// reservations
fn apply_reservations(
    session: &mut Session<'_>,
    tx: &FilledTransaction,
    tx_index: u32,
    height: u32,
    now: u32,
) -> Result<(), Error> {
    let reveals_name = tx.implied_reservation_commitment().is_some();
    for (outpoint, output) in tx.spent_reservations() {
        let Some((txid, _)) = output.reservation_data() else {
            continue;
        };
        let position = session
            .reservation(txid)?
            .ok_or(NameError::MissingReservation(*txid))?;
        let too_new = reveals_name
            && height
                .checked_sub(position.sidechain)
                .is_none_or(|age| age < constants::MIN_RESERVATION_AGE);
        let Some(age) =
            now.checked_sub(position.mainchain).filter(|_| !too_new)
        else {
            return Err(ImmatureOutPoint::BitNameReservation.into());
        };
        if age > constants::MAX_RESERVATION_AGE {
            return Err(Error::BitNameReservationExpired { txid: *txid });
        }
        session.put_reservation_outpoint(position.mainchain, outpoint, None);
    }
    let new_txid = tx.txid();
    if let Some(TxData::BitNameReservation { .. }) = tx.data() {
        let position = BitNameReservationPosition {
            mainchain: now,
            sidechain: height,
            tx_index,
        };
        session.put_reservation(&new_txid, Some(&position))?;
    }
    let outputs = tx
        .filled_outputs()
        .ok_or(Error::FillTxOutputContentsFailed)?;
    for (output, vout) in outputs.iter().zip(0..) {
        let Some((txid, _)) = output.reservation_data() else {
            continue;
        };
        let position = session
            .reservation(txid)?
            .ok_or(NameError::MissingReservation(*txid))?;
        let outpoint = OutPoint::Regular {
            txid: new_txid,
            vout,
        };
        session.put_reservation_outpoint(
            position.mainchain,
            &outpoint,
            Some(txid),
        );
    }
    Ok(())
}

impl Dbs {
    /// Read names as they are after the last block
    pub fn view<'a>(&'a self, rotxn: &'a RoTxn<'a>) -> Session<'a> {
        Session::new(self, rotxn)
    }
}

impl Session<'_> {
    /// Everything that is known about a name, with its states at `now`
    pub fn info(
        &self,
        id: BitNameSeqId,
        now: u32,
        plain_name: Option<&PlainName>,
        full_name: Option<&str>,
    ) -> Result<NameInfo, Error> {
        let row = self.get_row(id)?;
        let side = self.side(id)?;
        let registered = self.registered(id)?;
        let plain_name = plain_name
            .and_then(|plain| plain.verify(&row.name_hash, full_name).ok());
        Ok(NameInfo {
            states: name_states(
                &row,
                &side,
                registered,
                now,
                plain_name.as_deref(),
            ),
            plain_name,
            row: NameRowInfo::from(&row),
            registered,
            main_height: now,
            side,
        })
    }

    /// Names that list `id` as their vault, a friend or a member. This reads
    /// every row.
    pub fn listed_by(
        &self,
        id: BitNameSeqId,
    ) -> Result<Vec<BitNameSeqId>, Error> {
        const CHUNK: u32 = 1 << 12;
        let last = self.last_id()?.to_u32();
        let mut res = Vec::new();
        let mut start = 1;
        while start <= last {
            for row in self.rows_from(BitNameSeqId::new(start), CHUNK)? {
                let listed = row.vault() == Some(id)
                    || row
                        .friends()
                        .iter()
                        .any(|friend: &Friend| friend.id == id)
                    || row
                        .owner()
                        .is_some_and(|owner| owner.members().contains(&id));
                if listed {
                    res.push(row.id);
                }
            }
            start += CHUNK;
        }
        Ok(res)
    }
}

#[cfg(test)]
mod test;
