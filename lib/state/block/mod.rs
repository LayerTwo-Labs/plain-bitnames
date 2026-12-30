//! Connect and disconnect blocks

use std::collections::{BTreeMap, HashSet};

use sneed::{RoTxn, RwTxn};

use crate::{
    state::{
        Error, PrevalidatedBlock, State, error,
        names::{BlockSession, PrunedReservation, signature_checks},
    },
    types::{
        AmountOverflowError, Authorized, AuthorizedTransaction, Body,
        FilledOutput, FilledOutputContent, FilledTransaction, GetAddress as _,
        GetValue as _, Header, InPoint, MerkleRoot, OutPoint, OutPointKey,
        OutputContent, SpentOutput, Transaction,
        authorization::{self, BatchVerificationContext, SignatureCheck},
        transaction::outpoint::{COINBASE_MATURITY, DEPOSIT_MATURITY},
    },
};

/// A valid transaction, apart from its signatures
pub struct ValidatedTransaction {
    pub filled: FilledTransaction,
    pub fee: bitcoin::Amount,
    /// Signatures that still have to be checked
    pub signatures: Vec<SignatureCheck>,
}

/// Validates the transactions of a block in order
pub struct BlockValidator<'a> {
    state: &'a State,
    rotxn: &'a RoTxn<'a>,
    names: BlockSession<'a>,
    /// Outpoints that were spent earlier in the block
    spent: HashSet<OutPoint>,
    /// Sidechain height of the block
    height: u32,
    prev_main_height: u32,
    n_txs: u32,
}

/// Check the number of reservations in the outputs:
/// * A tx that makes a reservation has one more than in its inputs
/// * A tx that reveals a name has one less than in its inputs
/// * Any other tx has as many as in its inputs
fn validate_reservations(tx: &FilledTransaction) -> Result<(), Error> {
    let n_reservation_inputs: usize = tx.spent_reservations().count();
    let n_reservation_outputs: usize = tx.reservation_outputs().count();
    let n_made = usize::from(tx.is_reservation());
    let n_burned = usize::from(tx.implied_reservation_commitment().is_some());
    if n_reservation_inputs + n_made == n_reservation_outputs + n_burned {
        Ok(())
    } else {
        Err(Error::UnbalancedReservations {
            n_reservation_inputs,
            n_reservation_outputs,
        })
    }
}

impl<'a> BlockValidator<'a> {
    pub(in crate::state) fn new(
        state: &'a State,
        rotxn: &'a RoTxn<'a>,
        prev_main_height: u32,
    ) -> Result<Self, Error> {
        let height = state.try_get_height(rotxn)?.map_or(0, |h| h + 1);
        let names =
            BlockSession::begin(&state.names, rotxn, height, prev_main_height)?;
        Ok(Self {
            state,
            rotxn,
            names,
            spent: HashSet::new(),
            height,
            prev_main_height,
            n_txs: 0,
        })
    }

    fn validate_maturity(&self, outpoint: &OutPoint) -> Result<(), Error> {
        match outpoint {
            OutPoint::Coinbase { txid, vout: _ } => {
                let coinbase_height =
                    self.state.coinbase_height.get(self.rotxn, txid)?;
                if self
                    .height
                    .checked_sub(coinbase_height)
                    .is_none_or(|age| age < COINBASE_MATURITY)
                {
                    return Err(error::ImmatureOutPoint::Coinbase.into());
                }
            }
            OutPoint::Deposit(bitcoin::OutPoint { txid, vout: _ }) => {
                let deposit_height = self
                    .state
                    .deposit_mainchain_height
                    .get(self.rotxn, txid)?;
                if self
                    .prev_main_height
                    .checked_sub(deposit_height)
                    .is_none_or(|age| age < DEPOSIT_MATURITY)
                {
                    return Err(error::ImmatureOutPoint::Deposit.into());
                }
            }
            OutPoint::Regular { .. }
            | OutPoint::UnsuccessfulWithdrawal { .. } => (),
        }
        Ok(())
    }

    /// Validate the next transaction, and apply its changes for later ones.
    /// Nothing changes if it is invalid. Coins can only be spent if they
    /// existed before the block.
    ///
    /// The caller must check the returned signatures.
    pub fn apply(
        &mut self,
        tx: &AuthorizedTransaction,
    ) -> Result<ValidatedTransaction, Error> {
        let mut inputs = HashSet::with_capacity(tx.transaction.inputs.len());
        for input in &tx.transaction.inputs {
            if !inputs.insert(*input) || self.spent.contains(input) {
                return Err(Error::UtxoDoubleSpent);
            }
        }
        let filled =
            self.state.fill_transaction(self.rotxn, &tx.transaction)?;
        validate_reservations(&filled)?;
        for input in &inputs {
            self.validate_maturity(input)?;
        }
        let fee = filled.fee()?;
        // Coins of BitNames are authorized by the approvals instead
        let addresses: Vec<_> = filled
            .spent_utxos
            .iter()
            .filter_map(|output| output.owner.address())
            .collect();
        if tx.authorizations.len() != addresses.len() {
            return Err(Error::WrongNumberOfAuthorizations {
                expected: addresses.len(),
                received: tx.authorizations.len(),
            });
        }
        for (authorization, address) in tx.authorizations.iter().zip(addresses)
        {
            if authorization.get_address() != address {
                return Err(Error::WrongPubKeyForAddress);
            }
        }
        let authorized = Authorized {
            transaction: filled,
            authorizations: tx.authorizations.clone(),
            name_signatures: tx.name_signatures.clone(),
        };
        let keys = self.names.apply(&authorized, self.n_txs)?;
        self.spent.extend(inputs);
        self.n_txs += 1;
        Ok(ValidatedTransaction {
            filled: authorized.transaction,
            fee,
            signatures: signature_checks(tx, keys),
        })
    }
}

fn filled_coinbase_outputs(body: &Body) -> Result<Vec<FilledOutput>, Error> {
    body.coinbase
        .outputs
        .iter()
        .map(|output| {
            let content = match output.content.clone() {
                OutputContent::Bitcoin(value) => {
                    FilledOutputContent::Bitcoin(value)
                }
                OutputContent::Withdrawal(withdrawal) => {
                    FilledOutputContent::BitcoinWithdrawal(withdrawal)
                }
                OutputContent::BitNameReservation => {
                    return Err(Error::BadCoinbaseOutputContent);
                }
            };
            Ok(FilledOutput {
                owner: output.owner,
                content,
                memo: output.memo.clone(),
            })
        })
        .collect()
}

/// Validate a block, returning the merkle root and fees
pub fn validate<'a>(
    batch_verification_context: &BatchVerificationContext,
    state: &'a State,
    rotxn: &'a RoTxn<'a>,
    header: &Header,
    prev_main_height: u32,
    body: &Body,
) -> Result<(bitcoin::Amount, MerkleRoot), Error> {
    let prevalidated = prevalidate(
        batch_verification_context,
        state,
        rotxn,
        header,
        prev_main_height,
        body,
    )?;
    Ok((prevalidated.total_fees, prevalidated.computed_merkle_root))
}

/// Prevalidate a block, returning a PrevalidatedBlock with computed values
/// to avoid redundant computation during connection
pub fn prevalidate<'a>(
    batch_verification_ctxt: &BatchVerificationContext,
    state: &'a State,
    rotxn: &'a RoTxn<'a>,
    header: &Header,
    prev_main_height: u32,
    body: &Body,
) -> Result<PrevalidatedBlock, Error> {
    let body_size =
        borsh::object_length(&body).map_err(Error::BorshSerialize)?;
    if body_size > Body::MAX_SIZE {
        return Err(Error::BodyTooLarge);
    }

    let tip_hash = state.try_get_tip(rotxn)?;
    if header.prev_side_hash != tip_hash {
        let err = error::InvalidHeader::PrevSideHash {
            expected: tip_hash,
            received: header.prev_side_hash,
        };
        return Err(Error::InvalidHeader(err));
    };
    let next_height = state.try_get_height(rotxn)?.map_or(0, |h| h + 1);

    let mut coinbase_value = bitcoin::Amount::ZERO;
    for output in &body.coinbase.outputs {
        coinbase_value = coinbase_value
            .checked_add(output.get_value())
            .ok_or(AmountOverflowError)?;
    }

    if body.witnesses.len() != body.transactions.len() {
        return Err(Error::WrongNumberOfWitnesses {
            expected: body.transactions.len(),
            received: body.witnesses.len(),
        });
    }
    let mut validator = state.begin_block(rotxn, prev_main_height)?;
    let () = validator
        .names
        .check_coinbase(body.coinbase.outputs.as_slice())?;
    let mut filled_transactions = Vec::with_capacity(body.transactions.len());
    let mut signatures = Vec::new();
    let mut total_fees = bitcoin::Amount::ZERO;
    for (tx_index, tx) in body.authorized_transactions().iter().enumerate() {
        let validated = validator.apply(tx)?;
        total_fees = total_fees
            .checked_add(validated.fee)
            .ok_or(AmountOverflowError)?;
        filled_transactions.push(validated.filled);
        signatures.extend(
            validated
                .signatures
                .into_iter()
                .map(|check| SignatureCheck { tx_index, ..check }),
        );
    }
    if coinbase_value > total_fees {
        return Err(Error::NotEnoughFees);
    }
    let computed_merkle_root = Body::compute_merkle_root(
        &body.coinbase,
        filled_transactions.as_slice(),
        &body.witnesses,
    )?;
    if computed_merkle_root != header.merkle_root {
        let err = Error::InvalidBody {
            expected: header.merkle_root,
            computed: computed_merkle_root,
        };
        return Err(err);
    }
    let (name_changes, expired_reservations) = validator.names.finish()?;
    let transactions: Vec<&Transaction> = body.transactions.iter().collect();
    let () = authorization::verify_signatures(
        batch_verification_ctxt,
        &transactions,
        &signatures,
    )?;
    Ok(PrevalidatedBlock {
        filled_transactions,
        computed_merkle_root,
        total_fees,
        coinbase_value,
        next_height,
        name_changes,
        expired_reservations,
    })
}

/// Connect a prevalidated block using precomputed values
/// to avoid redundant computation
pub fn connect_prevalidated(
    state: &State,
    rwtxn: &mut RwTxn,
    header: &Header,
    body: &Body,
    prevalidated: PrevalidatedBlock,
) -> Result<MerkleRoot, Error> {
    let PrevalidatedBlock {
        filled_transactions,
        computed_merkle_root: merkle_root,
        total_fees: _,
        coinbase_value: _,
        next_height: height,
        name_changes,
        expired_reservations,
    } = prevalidated;
    let coinbase_txid = header.compute_coinbase_txid();

    // Accumulate DB mutations to apply in sorted key order for better locality
    let mut stxo_puts: BTreeMap<OutPointKey, SpentOutput> = BTreeMap::new();
    let mut utxo_puts: BTreeMap<OutPointKey, FilledOutput> = BTreeMap::new();

    for (output, vout) in filled_coinbase_outputs(body)?.into_iter().zip(0..) {
        let outpoint = OutPoint::Coinbase {
            txid: coinbase_txid,
            vout,
        };
        utxo_puts.insert(OutPointKey::from(&outpoint), output);
    }
    for filled_tx in &filled_transactions {
        let txid = filled_tx.txid();
        for ((input, output), vin) in filled_tx.spent_inputs().zip(0..) {
            let spent_output = SpentOutput {
                output: output.clone(),
                inpoint: InPoint::Regular { txid, vin },
            };
            stxo_puts.insert(OutPointKey::from(input), spent_output);
        }
        let filled_outputs = filled_tx
            .filled_outputs()
            .ok_or(Error::FillTxOutputContentsFailed)?;
        for (output, vout) in filled_outputs.into_iter().zip(0..) {
            let outpoint = OutPoint::Regular { txid, vout };
            utxo_puts.insert(OutPointKey::from(&outpoint), output);
        }
    }

    // Apply accumulated DB mutations in sorted key order
    for key in stxo_puts.keys() {
        state.utxos.delete(rwtxn, key)?;
    }
    for (key, spent_output) in &stxo_puts {
        state.stxos.put(rwtxn, key, spent_output)?;
    }
    for (key, output) in &utxo_puts {
        state.utxos.put(rwtxn, key, output)?;
    }
    // Reservations that expired can't be spent, so they are deleted
    let mut pruned = Vec::with_capacity(expired_reservations.len());
    for outpoint in expired_reservations {
        let key = OutPointKey::from(&outpoint);
        let output = state
            .utxos
            .try_get(rwtxn, &key)?
            .ok_or(error::NoUtxo { outpoint })?;
        state.utxos.delete(rwtxn, &key)?;
        pruned.push(PrunedReservation { outpoint, output });
    }
    let () = state.names.connect(rwtxn, height, name_changes, pruned)?;

    // NOTE: the tip, height, and coinbase height are NOT updated here;
    // that happens after the block's transactions, in `connect_header`.

    Ok(merkle_root)
}

/// Connect a block header: update the tip, height, and coinbase
/// height.
/// MUST be applied AFTER the block's transactions, and BEFORE
/// withdrawal bundle construction.
pub fn connect_header(
    state: &State,
    rwtxn: &mut RwTxn,
    header: &Header,
) -> Result<(), Error> {
    let block_hash = header.hash();
    let height = state.try_get_height(rwtxn)?.map_or(0, |height| height + 1);
    state.tip.put(rwtxn, &(), &block_hash)?;
    let coinbase_txid = header.compute_coinbase_txid();
    state.coinbase_height.put(rwtxn, &coinbase_txid, &height)?;
    state.height.put(rwtxn, &(), &height)?;
    Ok(())
}

pub fn disconnect_tip_body(
    state: &State,
    rwtxn: &mut RwTxn,
    header: &Header,
    body: &Body,
) -> Result<(), Error> {
    let tip_hash = state.tip.try_get(rwtxn, &())?.ok_or(Error::NoTip)?;
    let block_hash = header.hash();
    if tip_hash != block_hash {
        let err = error::InvalidHeader::BlockHash {
            expected: tip_hash,
            computed: block_hash,
        };
        return Err(Error::InvalidHeader(err));
    }
    let height = state
        .try_get_height(rwtxn)?
        .expect("Height should not be None");
    // Expired reservations are pruned after transactions during connection, so restore
    // pruned reservations before reverting transactions.
    for PrunedReservation { outpoint, output } in
        state.names.disconnect(rwtxn, height)?
    {
        state
            .utxos
            .put(rwtxn, &OutPointKey::from(&outpoint), &output)?;
    }
    // revert txs, last-to-first
    let mut filled_txs: Vec<FilledTransaction> = Vec::new();
    body.transactions.iter().rev().try_for_each(|tx| {
        let txid = tx.txid();
        let filled_tx = state.fill_transaction_from_stxos(rwtxn, tx.clone())?;
        filled_txs.push(filled_tx);
        // delete UTXOs, last-to-first
        tx.outputs.iter().enumerate().rev().try_for_each(
            |(vout, _output)| {
                let outpoint = OutPoint::Regular {
                    txid,
                    vout: vout as u32,
                };
                if state.utxos.delete(rwtxn, &OutPointKey::from(&outpoint))? {
                    Ok::<_, Error>(())
                } else {
                    Err(error::NoUtxo { outpoint }.into())
                }
            },
        )?;
        // unspend STXOs, last-to-first
        tx.inputs.iter().rev().try_for_each(|outpoint| {
            if let Some(spent_output) =
                state.stxos.try_get(rwtxn, &OutPointKey::from(outpoint))?
            {
                state.stxos.delete(rwtxn, &OutPointKey::from(outpoint))?;
                state.utxos.put(
                    rwtxn,
                    &OutPointKey::from(outpoint),
                    &spent_output.output,
                )?;
                Ok(())
            } else {
                Err(Error::NoStxo {
                    outpoint: *outpoint,
                })
            }
        })
    })?;
    filled_txs.reverse();
    {
        let coinbase_txid = header.compute_coinbase_txid();
        // delete coinbase UTXOs, last-to-first
        body.coinbase
            .outputs
            .iter()
            .enumerate()
            .rev()
            .try_for_each(|(vout, _output)| {
                let outpoint = OutPoint::Coinbase {
                    txid: coinbase_txid,
                    vout: vout as u32,
                };
                if state.utxos.delete(rwtxn, &OutPointKey::from(&outpoint))? {
                    Ok::<_, Error>(())
                } else {
                    Err(error::NoUtxo { outpoint }.into())
                }
            })?;
    }
    let merkle_root = Body::compute_merkle_root(
        &body.coinbase,
        filled_txs.as_slice(),
        &body.witnesses,
    )?;
    if merkle_root != header.merkle_root {
        let err = Error::InvalidBody {
            expected: header.merkle_root,
            computed: merkle_root,
        };
        return Err(err);
    }
    // NOTE: the tip, height, and coinbase height are NOT rolled back
    // here; that happens after 2WPD is disconnected, in
    // `disconnect_tip_header`.
    Ok(())
}

/// Disconnect the tip block's header: roll back the coinbase height,
/// tip, and height.
/// MUST be applied AFTER disconnecting the block's transactions and
/// 2WPD.
pub fn disconnect_tip_header(
    state: &State,
    rwtxn: &mut RwTxn,
    header: &Header,
) -> Result<(), Error> {
    let coinbase_txid = header.compute_coinbase_txid();
    state.coinbase_height.delete(rwtxn, &coinbase_txid)?;
    let height = state
        .try_get_height(rwtxn)?
        .expect("Height should not be None");
    match (header.prev_side_hash, height) {
        (None, 0) => {
            state.tip.delete(rwtxn, &())?;
            state.height.delete(rwtxn, &())?;
        }
        (None, _) | (_, 0) => return Err(Error::NoTip),
        (Some(prev_side_hash), height) => {
            state.tip.put(rwtxn, &(), &prev_side_hash)?;
            state.height.put(rwtxn, &(), &(height - 1))?;
        }
    }
    Ok(())
}
