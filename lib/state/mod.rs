//! Sidechain state as of the current sidechain tip

use std::collections::{HashMap, HashSet};

use fallible_iterator::FallibleIterator as _;
use heed::types::SerdeBincode;
use sneed::{
    DatabaseUnique, RoDatabaseUnique, RoTxn, RwTxn, UnitKey,
    db::error as db_error,
};

use crate::{
    types::{
        Address, AmountOverflowError, Authorized, AuthorizedTransaction,
        BitNameSeqId, BlockHash, Body, CoinOwner, CoinbaseTxid, FilledOutput,
        FilledTransaction, GetValue as _, Header, InPoint, M6id, MerkleRoot,
        Network, OutPoint, OutPointKey, SpentOutput, Transaction, VERSION,
        Version, WithdrawalBundle, WithdrawalBundleStatus,
        authorization::{self, BatchVerificationContext},
        proto::mainchain::TwoWayPegData,
        state::WithdrawalBundleInfo,
    },
    util::Watchable,
};

mod block;
pub mod error;
pub mod names;
mod rollback;
mod two_way_peg_data;

pub use block::BlockValidator;
pub use error::Error;
use rollback::{HeightStamped, RollBack};

/// Gap (in sidechain blocks) between an unsuccessful withdrawal bundle
/// (one that failed, or a stale pending bundle that was dropped without
/// being submitted) and the construction of the next bundle.
/// Also used as the submission timeout for pending bundles.
pub const WITHDRAWAL_BUNDLE_FAILURE_GAP: u32 = 4;

/// Addresses and BitNames whose coins to look for
#[derive(Clone, Debug, Default)]
pub struct OwnerSet {
    pub addresses: HashSet<Address>,
    pub names: HashSet<BitNameSeqId>,
}

impl OwnerSet {
    pub fn contains(&self, owner: &CoinOwner) -> bool {
        match owner {
            CoinOwner::Address(address) => self.addresses.contains(address),
            CoinOwner::Name { id, version: _ } => self.names.contains(id),
        }
    }
}

/// Prevalidated block data containing computed values from validation
/// to avoid redundant computation during connection
pub struct PrevalidatedBlock {
    pub filled_transactions: Vec<FilledTransaction>,
    pub computed_merkle_root: MerkleRoot,
    pub total_fees: bitcoin::Amount,
    pub coinbase_value: bitcoin::Amount,
    pub next_height: u32, // Precomputed next height to avoid DB read in write txn
    /// Changes to BitNames
    name_changes: names::BlockChanges,
    /// Outpoints that hold reservations which expire in this block
    expired_reservations: Vec<OutPoint>,
}

type WithdrawalBundlesDb = DatabaseUnique<
    SerdeBincode<M6id>,
    SerdeBincode<(
        WithdrawalBundleInfo,
        RollBack<HeightStamped<WithdrawalBundleStatus>>,
    )>,
>;

#[derive(Clone)]
pub struct State {
    names: names::Dbs,
    /// Sidechain heights for each coinbase txid
    pub coinbase_height:
        DatabaseUnique<SerdeBincode<CoinbaseTxid>, SerdeBincode<u32>>,
    /// deposit blocks and the height at which they were applied, keyed sequentially
    deposit_blocks: DatabaseUnique<
        SerdeBincode<u32>,
        SerdeBincode<(bitcoin::BlockHash, u32)>,
    >,
    /// Mainchain heights for each deposit txid
    pub deposit_mainchain_height:
        DatabaseUnique<SerdeBincode<bitcoin::Txid>, SerdeBincode<u32>>,
    /// Dropped pending withdrawal bundles (most recent last)
    dropped_withdrawal_bundles:
        DatabaseUnique<UnitKey, SerdeBincode<RollBack<HeightStamped<M6id>>>>,
    /// Current height
    height: DatabaseUnique<UnitKey, SerdeBincode<u32>>,
    /// Latest failed (known) withdrawal bundle
    latest_failed_withdrawal_bundle:
        DatabaseUnique<UnitKey, SerdeBincode<RollBack<HeightStamped<M6id>>>>,
    /// Pending withdrawal bundle. MUST exist in withdrawal_bundles
    pending_withdrawal_bundle: DatabaseUnique<UnitKey, SerdeBincode<M6id>>,
    pub stxos: DatabaseUnique<OutPointKey, SerdeBincode<SpentOutput>>,
    /// Current tip
    tip: DatabaseUnique<UnitKey, SerdeBincode<BlockHash>>,
    pub utxos: DatabaseUnique<OutPointKey, SerdeBincode<FilledOutput>>,
    _version: DatabaseUnique<UnitKey, SerdeBincode<Version>>,
    /// withdrawal bundle event blocks and the height at which they were applied, keyed sequentially
    withdrawal_bundle_event_blocks: DatabaseUnique<
        SerdeBincode<u32>,
        SerdeBincode<(bitcoin::BlockHash, u32)>,
    >,
    /// Withdrawal bundles and their status.
    /// Some withdrawal bundles may be unknown.
    /// in which case they are `None`.
    withdrawal_bundles: WithdrawalBundlesDb,
}

impl State {
    pub const NUM_DBS: u32 = names::Dbs::NUM_DBS + 13;

    pub fn new<Tls>(
        env: &sneed::Env<Tls>,
        network: Network,
    ) -> Result<Self, Error> {
        let mut rwtxn = env.write_txn()?;
        let names = names::Dbs::new(env, &mut rwtxn)?;
        let coinbase_height =
            DatabaseUnique::create(env, &mut rwtxn, "coinbase_height")?;
        let deposit_blocks =
            DatabaseUnique::create(env, &mut rwtxn, "deposit_blocks")?;
        let deposit_mainchain_height = DatabaseUnique::create(
            env,
            &mut rwtxn,
            "deposit_mainchain_height",
        )?;
        let dropped_withdrawal_bundles = DatabaseUnique::create(
            env,
            &mut rwtxn,
            "dropped_withdrawal_bundles",
        )?;
        let height = DatabaseUnique::create(env, &mut rwtxn, "height")?;
        let latest_failed_withdrawal_bundle = DatabaseUnique::create(
            env,
            &mut rwtxn,
            "latest_failed_withdrawal_bundle",
        )?;
        let pending_withdrawal_bundle = DatabaseUnique::create(
            env,
            &mut rwtxn,
            "pending_withdrawal_bundle",
        )?;
        let stxos = DatabaseUnique::create(env, &mut rwtxn, "stxos")?;
        let tip = DatabaseUnique::create(env, &mut rwtxn, "tip")?;
        let utxos = DatabaseUnique::create(env, &mut rwtxn, "utxos")?;
        let version = DatabaseUnique::create(env, &mut rwtxn, "state_version")?;
        match version.try_get(&rwtxn, &())? {
            Some(db_version)
                if db_version
                    < Version {
                        major: 0,
                        minor: 22,
                        patch: 0,
                    } =>
            {
                return Err(Error::IncompatibleVersion {
                    version: db_version,
                    db_path: env.path().to_path_buf(),
                });
            }
            Some(_) => (),
            None => {
                let () = names.load_starting_names(&mut rwtxn, network)?;
                version.put(&mut rwtxn, &(), &*VERSION)?;
            }
        };
        let withdrawal_bundle_event_blocks = DatabaseUnique::create(
            env,
            &mut rwtxn,
            "withdrawal_bundle_event_blocks",
        )?;
        let withdrawal_bundles =
            DatabaseUnique::create(env, &mut rwtxn, "withdrawal_bundles")?;
        let () = names.build_index(&rwtxn)?;
        rwtxn.commit()?;
        Ok(Self {
            names,
            coinbase_height,
            deposit_blocks,
            deposit_mainchain_height,
            dropped_withdrawal_bundles,
            height,
            latest_failed_withdrawal_bundle,
            pending_withdrawal_bundle,
            stxos,
            tip,
            utxos,
            _version: version,
            withdrawal_bundle_event_blocks,
            withdrawal_bundles,
        })
    }

    pub fn names(&self) -> &names::Dbs {
        &self.names
    }

    pub fn deposit_blocks(
        &self,
    ) -> &RoDatabaseUnique<
        SerdeBincode<u32>,
        SerdeBincode<(bitcoin::BlockHash, u32)>,
    > {
        &self.deposit_blocks
    }

    pub fn stxos(
        &self,
    ) -> &RoDatabaseUnique<OutPointKey, SerdeBincode<SpentOutput>> {
        &self.stxos
    }

    pub fn withdrawal_bundle_event_blocks(
        &self,
    ) -> &RoDatabaseUnique<
        SerdeBincode<u32>,
        SerdeBincode<(bitcoin::BlockHash, u32)>,
    > {
        &self.withdrawal_bundle_event_blocks
    }

    pub fn try_get_tip(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<BlockHash>, Error> {
        let tip = self.tip.try_get(rotxn, &())?;
        Ok(tip)
    }

    pub fn try_get_height(&self, rotxn: &RoTxn) -> Result<Option<u32>, Error> {
        let height = self.height.try_get(rotxn, &())?;
        Ok(height)
    }

    pub fn get_stxos(
        &self,
        rotxn: &RoTxn,
    ) -> Result<HashMap<OutPoint, SpentOutput>, Error> {
        let stxos = self
            .stxos
            .iter(rotxn)?
            .map(|(outpoint_key, spent_output)| {
                Ok((outpoint_key.into(), spent_output))
            })
            .collect()?;
        Ok(stxos)
    }

    pub fn get_stxos_by_owners(
        &self,
        rotxn: &RoTxn,
        owners: &OwnerSet,
    ) -> Result<HashMap<OutPoint, SpentOutput>, db_error::Iter> {
        let stxos: HashMap<OutPoint, _> = self
            .stxos
            .iter(rotxn)?
            .filter_map(|(key, output)| {
                if owners.contains(&output.output.owner) {
                    Ok(Some((key.into(), output)))
                } else {
                    Ok(None)
                }
            })
            .collect()?;
        Ok(stxos)
    }

    pub fn get_utxos(
        &self,
        rotxn: &RoTxn,
    ) -> Result<HashMap<OutPoint, FilledOutput>, Error> {
        let utxos: HashMap<OutPoint, FilledOutput> = self
            .utxos
            .iter(rotxn)?
            .map(|(outpoint_key, output)| {
                Ok((OutPoint::from(outpoint_key), output))
            })
            .collect()?;
        Ok(utxos)
    }

    pub fn get_utxos_by_owners(
        &self,
        rotxn: &RoTxn,
        owners: &OwnerSet,
    ) -> Result<HashMap<OutPoint, FilledOutput>, Error> {
        let utxos: HashMap<OutPoint, FilledOutput> = self
            .utxos
            .iter(rotxn)?
            .filter(|(_, output)| Ok(owners.contains(&output.owner)))
            .map(|(outpoint_key, output)| {
                Ok((OutPoint::from(outpoint_key), output))
            })
            .collect()?;
        Ok(utxos)
    }

    /// Get the latest failed withdrawal bundle, and the height at which it failed
    pub fn get_latest_failed_withdrawal_bundle(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<(u32, M6id)>, Error> {
        let Some(latest_failed_m6id) =
            self.latest_failed_withdrawal_bundle.try_get(rotxn, &())?
        else {
            return Ok(None);
        };
        let latest_failed_m6id = latest_failed_m6id.latest().value;
        let (_bundle, bundle_status) = self.withdrawal_bundles.try_get(rotxn, &latest_failed_m6id)?
            .unwrap_or_else(||
                panic!("Inconsistent DBs: latest failed m6id {latest_failed_m6id} should exist in withdrawal_bundles")
            );
        let failed_height = bundle_status
            .iter()
            .rev()
            .find_map(|status| match status.value {
                WithdrawalBundleStatus::Failed => Some(status.height),
                WithdrawalBundleStatus::Confirmed
                | WithdrawalBundleStatus::Dropped
                | WithdrawalBundleStatus::Pending
                | WithdrawalBundleStatus::Submitted
                | WithdrawalBundleStatus::SubmittedUnexpected => None,
            })
            .unwrap_or_else(|| {
                panic!("missing failure status for {latest_failed_m6id}")
            });
        Ok(Some((failed_height, latest_failed_m6id)))
    }

    pub fn try_get_withdrawal_bundle(
        &self,
        rotxn: &RoTxn,
        m6id: &M6id,
    ) -> Result<
        Option<(WithdrawalBundleInfo, WithdrawalBundleStatus)>,
        db_error::TryGet,
    > {
        let Some((bundle_info, bundle_status)) =
            self.withdrawal_bundles.try_get(rotxn, m6id)?
        else {
            return Ok(None);
        };
        Ok(Some((bundle_info, bundle_status.latest().value)))
    }

    pub fn fill_transaction(
        &self,
        rotxn: &RoTxn,
        transaction: &Transaction,
    ) -> Result<FilledTransaction, Error> {
        let mut spent_utxos = vec![];
        for input in &transaction.inputs {
            let utxo = self
                .utxos
                .try_get(rotxn, &OutPointKey::from(input))?
                .ok_or(error::NoUtxo { outpoint: *input })?;
            spent_utxos.push(utxo);
        }
        Ok(FilledTransaction {
            spent_utxos,
            transaction: transaction.clone(),
        })
    }

    /// Fill a transaction that has already been applied
    pub fn fill_transaction_from_stxos(
        &self,
        rotxn: &RoTxn,
        tx: Transaction,
    ) -> Result<FilledTransaction, Error> {
        let txid = tx.txid();
        let mut spent_utxos = vec![];
        // fill inputs last-to-first
        for (vin, input) in tx.inputs.iter().enumerate().rev() {
            let stxo = self
                .stxos
                .try_get(rotxn, &OutPointKey::from(input))?
                .ok_or(Error::NoStxo { outpoint: *input })?;
            assert_eq!(
                stxo.inpoint,
                InPoint::Regular {
                    txid,
                    vin: vin as u32
                }
            );
            spent_utxos.push(stxo.output);
        }
        spent_utxos.reverse();
        Ok(FilledTransaction {
            spent_utxos,
            transaction: tx,
        })
    }

    pub fn fill_authorized_transaction(
        &self,
        txn: &RoTxn,
        transaction: AuthorizedTransaction,
    ) -> Result<Authorized<FilledTransaction>, Error> {
        let filled_tx = self.fill_transaction(txn, &transaction.transaction)?;
        Ok(Authorized {
            transaction: filled_tx,
            authorizations: transaction.authorizations,
            name_signatures: transaction.name_signatures,
        })
    }

    /// Get pending withdrawal bundle and block height
    pub fn try_get_pending_withdrawal_bundle(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<(WithdrawalBundle, u32)>, Error> {
        let Some(m6id) = self.pending_withdrawal_bundle.try_get(rotxn, &())?
        else {
            return Ok(None);
        };
        let (bundle_info, bundle_status) =
            self.withdrawal_bundles.get(rotxn, &m6id)?;
        let bundle = match bundle_info {
            WithdrawalBundleInfo::Known(bundle) => bundle,
            WithdrawalBundleInfo::Unknown
            | WithdrawalBundleInfo::UnknownConfirmed { spend_utxos: _ } => {
                return Err(error::PendingWithdrawalBundleUnknown(m6id).into());
            }
        };
        let height = bundle_status.latest().height;
        Ok(Some((bundle, height)))
    }

    /// Start validating transactions for a block on top of the current tip
    pub fn begin_block<'a>(
        &'a self,
        rotxn: &'a RoTxn<'a>,
        prev_main_height: u32,
    ) -> Result<BlockValidator<'a>, Error> {
        BlockValidator::new(self, rotxn, prev_main_height)
    }

    /// Validate a transaction as if it was the only one in the next block.
    /// Returns the fee.
    pub fn validate_transaction<'a>(
        &'a self,
        rotxn: &'a RoTxn<'a>,
        batch_verification_ctxt: &BatchVerificationContext,
        prev_main_height: u32,
        transaction: &AuthorizedTransaction,
    ) -> Result<bitcoin::Amount, Error> {
        let mut validator = self.begin_block(rotxn, prev_main_height)?;
        let validated = validator.apply(transaction)?;
        let () = authorization::verify_signatures(
            batch_verification_ctxt,
            &[&transaction.transaction],
            &validated.signatures,
        )?;
        Ok(validated.fee)
    }

    pub fn get_last_deposit_block_hash(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<bitcoin::BlockHash>, Error> {
        let block_hash = self
            .deposit_blocks
            .last(rotxn)?
            .map(|(_, (block_hash, _))| block_hash);
        Ok(block_hash)
    }

    pub fn get_last_withdrawal_bundle_event_block_hash(
        &self,
        rotxn: &RoTxn,
    ) -> Result<Option<bitcoin::BlockHash>, Error> {
        let block_hash = self
            .withdrawal_bundle_event_blocks
            .last(rotxn)?
            .map(|(_, (block_hash, _))| block_hash);
        Ok(block_hash)
    }

    /// Get total sidechain wealth in Bitcoin
    pub fn sidechain_wealth(
        &self,
        rotxn: &RoTxn,
    ) -> Result<bitcoin::Amount, Error> {
        // Outpoints that bring value into the sidechain: mainchain
        // deposits, and outputs recreated from unsuccessful withdrawal
        // bundles, which re-enter the sidechain's accounting there.
        fn is_inflow_outpoint(outpoint: &OutPoint) -> bool {
            matches!(
                outpoint,
                OutPoint::Deposit(_) | OutPoint::UnsuccessfulWithdrawal { .. }
            )
        }
        let mut total_inflow_utxo_value = bitcoin::Amount::ZERO;
        self.utxos.iter(rotxn)?.map_err(Error::from).for_each(
            |(outpoint_key, output)| {
                let outpoint: OutPoint = outpoint_key.into();
                if is_inflow_outpoint(&outpoint) {
                    total_inflow_utxo_value = total_inflow_utxo_value
                        .checked_add(output.get_value())
                        .ok_or(AmountOverflowError)?;
                }
                Ok::<_, Error>(())
            },
        )?;
        let mut total_inflow_stxo_value = bitcoin::Amount::ZERO;
        let mut total_withdrawal_stxo_value = bitcoin::Amount::ZERO;
        self.stxos.iter(rotxn)?.map_err(Error::from).for_each(
            |(outpoint_key, spent_output)| {
                let outpoint: OutPoint = outpoint_key.into();
                if is_inflow_outpoint(&outpoint) {
                    total_inflow_stxo_value = total_inflow_stxo_value
                        .checked_add(spent_output.output.get_value())
                        .ok_or(AmountOverflowError)?;
                }
                if let InPoint::Withdrawal { .. } = spent_output.inpoint {
                    total_withdrawal_stxo_value = total_withdrawal_stxo_value
                        .checked_add(spent_output.output.get_value())
                        .ok_or(AmountOverflowError)?;
                }
                Ok::<_, Error>(())
            },
        )?;

        let total_wealth: bitcoin::Amount = total_inflow_utxo_value
            .checked_add(total_inflow_stxo_value)
            .ok_or(AmountOverflowError)?
            .checked_sub(total_withdrawal_stxo_value)
            .ok_or(AmountOverflowError)?;
        Ok(total_wealth)
    }

    #[inline(always)]
    pub fn validate_block(
        &self,
        rotxn: &RoTxn,
        batch_verification_ctxt: &BatchVerificationContext,
        header: &Header,
        prev_main_height: u32,
        body: &Body,
    ) -> Result<(bitcoin::Amount, MerkleRoot), Error> {
        block::validate(
            batch_verification_ctxt,
            self,
            rotxn,
            header,
            prev_main_height,
            body,
        )
    }

    /// Prevalidate a block and return computed values for efficient connection
    #[inline(always)]
    pub fn prevalidate_block(
        &self,
        rotxn: &RoTxn,
        batch_verification_ctxt: &BatchVerificationContext,
        header: &Header,
        prev_main_height: u32,
        body: &Body,
    ) -> Result<PrevalidatedBlock, Error> {
        block::prevalidate(
            batch_verification_ctxt,
            self,
            rotxn,
            header,
            prev_main_height,
            body,
        )
    }

    /// Connect a block using prevalidated data to avoid recomputation.
    #[inline(always)]
    pub fn connect_prevalidated_block(
        &self,
        rwtxn: &mut RwTxn,
        header: &Header,
        body: &Body,
        prevalidated: PrevalidatedBlock,
    ) -> Result<MerkleRoot, Error> {
        block::connect_prevalidated(self, rwtxn, header, body, prevalidated)
    }

    /// Convenience: prevalidate then connect using the same write
    /// transaction, in production order: the block's transactions, then
    /// the header, then withdrawal bundle construction.
    /// 2WPD events MUST be connected BEFORE calling this function.
    pub fn apply_block(
        &self,
        rwtxn: &mut RwTxn,
        batch_verification_ctxt: &BatchVerificationContext,
        header: &Header,
        prev_main_height: u32,
        body: &Body,
    ) -> Result<(), Error> {
        let prevalidated = self.prevalidate_block(
            rwtxn,
            batch_verification_ctxt,
            header,
            prev_main_height,
            body,
        )?;
        let _: MerkleRoot =
            self.connect_prevalidated_block(rwtxn, header, body, prevalidated)?;
        let () = self.connect_header(rwtxn, header)?;
        let () = self.maybe_create_withdrawal_bundle(rwtxn)?;
        Ok(())
    }

    /// Connect a block header: update the tip, height, and coinbase
    /// height.
    /// MUST be applied AFTER the block's transactions, and BEFORE
    /// withdrawal bundle construction.
    pub fn connect_header(
        &self,
        rwtxn: &mut RwTxn,
        header: &Header,
    ) -> Result<(), Error> {
        block::connect_header(self, rwtxn, header)
    }

    /// Disconnect the tip block's body (txs and coinbase).
    /// The tip, height, and coinbase height are NOT rolled back here;
    /// see `disconnect_tip_header`.
    pub fn disconnect_tip_body(
        &self,
        rwtxn: &mut RwTxn,
        header: &Header,
        body: &Body,
    ) -> Result<(), Error> {
        block::disconnect_tip_body(self, rwtxn, header, body)
    }

    /// Disconnect the tip block's header: roll back the coinbase
    /// height, tip, and height.
    /// MUST be applied AFTER disconnecting the block's transactions and
    /// 2WPD.
    pub fn disconnect_tip_header(
        &self,
        rwtxn: &mut RwTxn,
        header: &Header,
    ) -> Result<(), Error> {
        block::disconnect_tip_header(self, rwtxn, header)
    }

    /// Connect 2WPD events (deposits, withdrawal bundle events, and
    /// dropping stale pending bundles).
    /// MUST be applied BEFORE the block's transactions.
    pub fn connect_two_way_peg_data(
        &self,
        rwtxn: &mut RwTxn,
        two_way_peg_data: &TwoWayPegData,
    ) -> Result<(), Error> {
        two_way_peg_data::connect(self, rwtxn, two_way_peg_data)
    }

    /// Disconnect 2WPD events.
    /// MUST be applied AFTER disconnecting the block's transactions.
    pub fn disconnect_two_way_peg_data(
        &self,
        rwtxn: &mut RwTxn,
        two_way_peg_data: &TwoWayPegData,
    ) -> Result<(), Error> {
        two_way_peg_data::disconnect(self, rwtxn, two_way_peg_data)
    }

    /// Construct a new pending withdrawal bundle if due, spending the
    /// selected withdrawal outputs.
    /// MUST be applied AFTER the block's transactions.
    pub fn maybe_create_withdrawal_bundle(
        &self,
        rwtxn: &mut RwTxn,
    ) -> Result<(), Error> {
        two_way_peg_data::maybe_create_withdrawal_bundle(self, rwtxn)
    }

    /// Undo a withdrawal bundle constructed at the current height,
    /// unspending its selected outputs.
    /// MUST be applied BEFORE disconnecting the block's transactions.
    pub fn disconnect_withdrawal_bundle_creation(
        &self,
        rwtxn: &mut RwTxn,
    ) -> Result<(), Error> {
        two_way_peg_data::disconnect_withdrawal_bundle_creation(self, rwtxn)
    }

    /// Check whether a stale pending bundle would be dropped while
    /// connecting 2WPD events at `block_height`.
    pub fn stale_pending_bundle_drop_due(
        &self,
        rotxn: &RoTxn,
        block_height: u32,
    ) -> Result<bool, Error> {
        let Some((_bundle, pending_height)) =
            self.try_get_pending_withdrawal_bundle(rotxn)?
        else {
            return Ok(false);
        };
        Ok(block_height - pending_height >= WITHDRAWAL_BUNDLE_FAILURE_GAP)
    }
}

impl Watchable<()> for State {
    type WatchStream = tokio_stream::wrappers::WatchStream<()>;

    /// Get a signal that notifies whenever the tip changes
    fn watch(&self) -> Self::WatchStream {
        tokio_stream::wrappers::WatchStream::new(self.tip.watch().clone())
    }
}

#[cfg(test)]
mod test;
