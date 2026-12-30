//! Everything that the wallet can do with BitNames

use std::collections::{HashMap, HashSet};

use bitcoin::Amount;
use plain_bitnames::{
    payloads::{NameData, NodeLevel},
    state::OwnerSet,
    types::{
        Address, BitNameSeqId, BitcoinOutputContent, CoinOwner, CoinVersion,
        FilledOutput, FilledTransaction, GetAddress as _, GetValue as _,
        OutPoint, Output, OutputContent, PublicKey, Transaction, TxData, Txid,
        constants, ecies,
        name::{
            Change, Destination, FirstPayload, Friend, FriendRef, NameInfo,
            NameOp, NameRef, NameSetup, Owner, OwnerRef, PayloadFields,
            PlainName, RecentChangeKind, SecondPayload, StoredState,
            check_plain_name, name_hash, onion_address,
        },
        transaction::{
            PartialTransaction,
            outpoint::{COINBASE_MATURITY, DEPOSIT_MATURITY},
        },
        wallet::NameRole,
    },
    wallet::Wallet,
};
use plain_bitnames_app_rpc_api::names::{
    BitNameDetails, Control, MyBitName, NameAlert, NameLabel, PaymailMessage,
    ResolvedDestination, SendResult, TransactionReview, WaitingCoin,
};

use crate::app::{App, Error, Node};

/// Most names in a page
const MAX_PAGE: u32 = 1_000;
const DEFAULT_PAGE: u32 = 100;

/// Mainchain blocks as a duration
fn show_blocks(blocks: u32) -> String {
    match blocks.div_ceil(constants::DAY) {
        0 | 1 => "less than a day".to_owned(),
        days => format!("about {days} days"),
    }
}

fn bitcoin_output(owner: CoinOwner, value: Amount) -> Output {
    Output::new(owner, OutputContent::Bitcoin(BitcoinOutputContent(value)))
}

fn sum(values: impl Iterator<Item = Amount>) -> Result<Amount, Error> {
    use bitcoin::amount::CheckedSum as _;
    values
        .checked_sum()
        .ok_or_else(|| plain_bitnames::types::AmountOverflowError.into())
}

/// The plaintext name, from table 2 or from what the wallet remembers
fn plain_name(
    node: &Node,
    wallet: &Wallet,
    id: BitNameSeqId,
) -> Result<Option<String>, Error> {
    let row = node.with_names(|names, _| names.get_row(id))?;
    match node.name_data(id)?.plain_name(&row) {
        Some(name) => Ok(Some(name)),
        None => Ok(wallet.get_bitname_plaintext(&row.name_hash)?),
    }
}

/// Send plaintext names and payloads of this wallet's BitNames that the node
/// doesn't have yet. `sent` are the ones that were sent since the app started,
/// for nodes that don't keep them.
pub fn publish_own_names(
    node: &Node,
    wallet: &Wallet,
    sent: &mut HashSet<(BitNameSeqId, [u8; 32], [u8; 32])>,
) -> Result<(), Error> {
    let keeps_names = node.level()? >= NodeLevel::Names;
    for (id, role) in wallet.names()? {
        if role != NameRole::Owner {
            continue;
        }
        let row = node.with_names(|names, _| names.get_row(id))?;
        let old = node.name_data(id)?;
        let mut new = old.clone();
        if new.name.is_none()
            && let Some(name) = wallet.get_bitname_plaintext(&row.name_hash)?
        {
            new.name = PlainName::new(&name).ok();
        }
        if new.first.is_none()
            && let Some(payload) = wallet.get_payload(&row.payload_hash)?
        {
            new.first = FirstPayload::from_bytes(&payload).ok();
        }
        if new.second.is_none()
            && let Some(first) = &new.first
            && let Some(payload) = wallet.get_payload(&first.next_hash)?
        {
            new.second = SecondPayload::from_bytes(&payload).ok();
        }
        let is_new = new != old
            && (sent.insert((id, row.name_hash.0, row.payload_hash))
                || keeps_names);
        if is_new {
            node.publish_name_data(&new)?;
        }
    }
    Ok(())
}

impl App {
    pub fn resolve_name(
        &self,
        name: &NameRef,
    ) -> Result<Option<BitNameSeqId>, Error> {
        let res = self.node.with_names(|names, _| match name {
            NameRef::Id(id) => Ok(names.row(*id)?.map(|row| row.id)),
            NameRef::Name(name) => {
                Ok(names.row_by_name(&name_hash(name))?.map(|row| row.id))
            }
        })?;
        Ok(res)
    }

    pub fn get_name(&self, name: &NameRef) -> Result<BitNameSeqId, Error> {
        self.resolve_name(name)?
            .ok_or_else(|| Error::NoSuchName(name.clone()))
    }

    pub fn resolve_owner(&self, owner: &OwnerRef) -> Result<Owner, Error> {
        match owner {
            OwnerRef::Key(key) => Ok(Owner::Key(*key)),
            OwnerRef::Group { kind, members } => Ok(Owner::Group {
                kind: *kind,
                members: members
                    .iter()
                    .map(|member| self.get_name(member))
                    .collect::<Result<_, _>>()?,
            }),
        }
    }

    pub fn resolve_friend(&self, friend: &FriendRef) -> Result<Friend, Error> {
        Ok(Friend {
            id: self.get_name(&friend.name)?,
            units: friend.units,
        })
    }

    pub fn resolve_destination(
        &self,
        dest: &Destination,
    ) -> Result<ResolvedDestination, Error> {
        let owner = match dest {
            Destination::Address(address) => CoinOwner::Address(*address),
            Destination::Name { name, savings } => {
                let id = self.get_name(name)?;
                if *savings {
                    CoinOwner::savings(id)
                } else {
                    CoinOwner::spending(id)
                }
            }
        };
        Ok(ResolvedDestination {
            owner,
            deposit_address: owner.format_for_deposit(),
        })
    }

    pub fn label(&self, id: BitNameSeqId) -> NameLabel {
        let name = plain_name(&self.node, &self.wallet, id)
            .inspect_err(|err| tracing::warn!("{err}"))
            .ok()
            .flatten();
        NameLabel { id, name }
    }

    /// Sidechain and mainchain heights for a transaction in the next block
    pub fn next_heights(&self) -> Result<(u32, u32), Error> {
        let spend_height = self
            .node
            .try_get_tip_height()?
            .map_or(0, |height| height + 1);
        let main_height =
            self.node.try_get_mainchain_tip_height()?.unwrap_or(0);
        Ok((spend_height, main_height))
    }

    /// BitNames that this wallet can sign for with a single key
    fn own_names(&self) -> Result<HashSet<BitNameSeqId>, Error> {
        let names = self.wallet.names()?;
        Ok(names
            .into_iter()
            .filter(|(_, role)| *role == NameRole::Owner)
            .map(|(id, _)| id)
            .collect())
    }

    // Details

    fn info(
        &self,
        id: BitNameSeqId,
    ) -> Result<(NameInfo, NameData, Option<PayloadFields>), Error> {
        let data = self.node.name_data(id)?;
        let payload = data
            .first
            .as_ref()
            .and_then(|payload| PayloadFields::decode(payload).ok());
        let own_text = plain_name(&self.node, &self.wallet, id)?;
        let plain = own_text
            .as_deref()
            .and_then(|name| PlainName::new(name).ok());
        let info = self.node.with_names(|names, now| {
            names.info(id, now, plain.as_ref(), own_text.as_deref())
        })?;
        Ok((info, data, payload))
    }

    pub fn details(
        &self,
        ids: &[BitNameSeqId],
    ) -> Result<Vec<BitNameDetails>, Error> {
        let coins = self.node.get_utxos_by_owners(&OwnerSet {
            addresses: HashSet::new(),
            names: ids.iter().copied().collect(),
        })?;
        ids.iter()
            .map(|id| {
                let (info, data, payload) = self.info(*id)?;
                let waiting = self
                    .node
                    .with_names(|names, _| names.waiting_withdrawals(*id))?;
                let total = |savings: bool| {
                    sum(coins
                        .values()
                        .filter(|output| {
                            output.owner.name().is_some_and(
                                |(owner, version)| {
                                    owner == *id
                                        && savings
                                            == (version
                                                != CoinVersion::Spending)
                                },
                            )
                        })
                        .map(|output| output.get_value()))
                };
                let owner_key = match &info.row.owner {
                    Some(Owner::Key(key)) => Some(*key),
                    Some(Owner::Group { .. }) | None => None,
                };
                let payload_ref = payload.as_ref();
                Ok(BitNameDetails {
                    onion: owner_key
                        .as_ref()
                        .map(onion_address)
                        .or_else(|| payload_ref?.onion.clone()),
                    encryption_key: payload_ref
                        .and_then(|payload| payload.encryption_key)
                        .or(owner_key),
                    second_payload: data
                        .second
                        .map(|payload| const_hex::encode(payload.to_bytes())),
                    spending_sats: total(false)?.to_sat(),
                    savings_sats: total(true)?.to_sat(),
                    waiting_withdrawals: waiting
                        .into_iter()
                        .map(|(outpoint, waiting)| WaitingCoin {
                            value_sats: coins
                                .get(&outpoint)
                                .map_or(0, |coin| coin.get_value().to_sat()),
                            outpoint,
                            waiting,
                        })
                        .collect(),
                    info,
                    payload,
                })
            })
            .collect()
    }

    pub fn detail(&self, id: BitNameSeqId) -> Result<BitNameDetails, Error> {
        let mut details = self.details(&[id])?;
        Ok(details.remove(0))
    }

    pub fn list_names(
        &self,
        start: Option<BitNameSeqId>,
        limit: Option<u32>,
    ) -> Result<Vec<BitNameDetails>, Error> {
        let start = start.unwrap_or(BitNameSeqId::FIRST);
        let limit = limit.unwrap_or(DEFAULT_PAGE).min(MAX_PAGE);
        let ids: Vec<_> = self
            .node
            .with_names(|names, _| names.rows_from(start, limit))?
            .into_iter()
            .map(|row| row.id)
            .collect();
        self.details(&ids)
    }

    pub fn my_names(&self) -> Result<Vec<MyBitName>, Error> {
        let roles = self.wallet.names()?;
        let ids: Vec<_> = roles.keys().copied().collect();
        let details = self.details(&ids)?;
        Ok(roles
            .into_values()
            .zip(details)
            .map(|(role, details)| MyBitName { role, details })
            .collect())
    }

    pub fn names_listing(
        &self,
        name: &NameRef,
    ) -> Result<Vec<NameLabel>, Error> {
        let id = self.get_name(name)?;
        let ids = self.node.with_names(|names, _| names.listed_by(id))?;
        Ok(ids.into_iter().map(|id| self.label(id)).collect())
    }

    // Signing

    /// Keys of the names that approve a transaction, in the order of the
    /// signatures
    fn name_keys(
        &self,
        tx: &Transaction,
    ) -> Result<Vec<(BitNameSeqId, PublicKey)>, Error> {
        let keys = self.node.with_names(|names, _| {
            let mut keys = Vec::new();
            for id in &tx.approvals {
                if let Some(Owner::Key(key)) = names.get_row(*id)?.owner() {
                    keys.push((*id, key));
                }
            }
            Ok(keys)
        })?;
        Ok(keys)
    }

    fn missing_signatures(
        &self,
        partial: &PartialTransaction,
        spent: &[FilledOutput],
        keys: &[(BitNameSeqId, PublicKey)],
    ) -> (Vec<BitNameSeqId>, Vec<Address>) {
        let names = keys
            .iter()
            .filter(|(_, key)| {
                !partial
                    .name_signatures
                    .iter()
                    .any(|signature| signature.key == *key)
            })
            .map(|(id, _)| *id)
            .collect();
        let mut addresses: Vec<_> = spent
            .iter()
            .filter_map(|output| output.owner.address())
            .filter(|address| {
                !partial
                    .authorizations
                    .iter()
                    .any(|signed| signed.get_address() == *address)
            })
            .collect();
        addresses.sort_unstable();
        addresses.dedup();
        (names, addresses)
    }

    /// Add every signature that this wallet can make, and send the transaction
    /// if it is complete
    pub fn sign_partial(
        &self,
        mut partial: PartialTransaction,
        broadcast: bool,
    ) -> Result<SendResult, Error> {
        let spent = self.node.spent_outputs(&partial.transaction)?;
        let ids_and_keys = self.name_keys(&partial.transaction)?;
        let keys: Vec<_> = ids_and_keys.iter().map(|(_, key)| *key).collect();
        self.wallet
            .sign_partial(rand::rng(), &mut partial, &spent, &keys)?;
        match partial.complete(&spent, &keys) {
            Some(transaction) if broadcast => {
                self.submit_transaction(&transaction)?;
                Ok(SendResult::Sent {
                    txid: transaction.transaction.txid(),
                })
            }
            Some(_) => Ok(SendResult::Signed {
                transaction: partial,
            }),
            None => {
                let (missing, missing_addresses) =
                    self.missing_signatures(&partial, &spent, &ids_and_keys);
                Ok(SendResult::NeedsSignatures {
                    missing: missing
                        .into_iter()
                        .map(|id| self.label(id))
                        .collect(),
                    missing_addresses,
                    transaction: partial,
                })
            }
        }
    }

    /// Fill in who has to approve, sign, and send if that completes the
    /// transaction. `skip_wait` are names whose savings are spent at once.
    pub fn sign_transaction(
        &self,
        mut tx: Transaction,
        skip_wait: &[BitNameSeqId],
        broadcast: bool,
    ) -> Result<SendResult, Error> {
        if tx.approvals.is_empty() && tx.vaults.is_empty() {
            let spent = self.node.spent_outputs(&tx)?;
            let own = self.own_names()?;
            self.node.with_names(|names, now| {
                names.plan_approvals(&mut tx, &spent, &own, skip_wait, now)
            })?;
        }
        self.sign_partial(PartialTransaction::new(tx), broadcast)
    }

    pub fn review(
        &self,
        partial: &PartialTransaction,
    ) -> Result<TransactionReview, Error> {
        let tx = &partial.transaction;
        let spends = self.node.spent_outputs(tx)?;
        let keys = self.name_keys(tx)?;
        let (missing, missing_addresses) =
            self.missing_signatures(partial, &spends, &keys);
        let own = self.own_names()?;
        let owners = OwnerSet {
            addresses: self.wallet.get_addresses()?,
            names: own.clone(),
        };
        let received = sum(tx
            .outputs
            .iter()
            .filter(|output| owners.contains(&output.owner))
            .map(|output| output.get_value()))?;
        let spent = sum(spends
            .iter()
            .filter(|output| owners.contains(&output.owner))
            .map(|output| output.get_value()))?;
        let fee = FilledTransaction {
            transaction: tx.clone(),
            spent_utxos: spends.clone(),
        }
        .fee()?;
        let (would_sign, missing): (Vec<_>, Vec<_>) =
            missing.into_iter().partition(|id| own.contains(id));
        let labels =
            |ids: Vec<_>| ids.into_iter().map(|id| self.label(id)).collect();
        Ok(TransactionReview {
            spends,
            fee_sats: fee.to_sat(),
            wallet_change_sats: received.to_sat() as i64
                - spent.to_sat() as i64,
            would_sign: labels(would_sign),
            missing: labels(missing),
            missing_addresses,
        })
    }

    /// A transaction that pays the fee, and has an operation
    fn op_transaction(
        &self,
        op: NameOp,
        fee: Amount,
    ) -> Result<Transaction, Error> {
        let (spend_height, main_height) = self.next_heights()?;
        let mut tx = self.wallet.create_regular_transaction(
            spend_height,
            main_height,
            fee,
        )?;
        tx.data = Some(TxData::BitName(Box::new(op)));
        Ok(tx)
    }

    pub fn name_op(
        &self,
        op: NameOp,
        fee: Amount,
    ) -> Result<SendResult, Error> {
        let tx = self.op_transaction(op, fee)?;
        self.sign_transaction(tx, &[], true)
    }

    // Registration and payloads

    fn setup(&self, control: Control) -> Result<NameSetup, Error> {
        let Control {
            owner,
            vault,
            friends,
            units_needed,
        } = control;
        let owner = match owner {
            Some(owner) => owner,
            None => self.new_owner()?,
        };
        Ok(NameSetup {
            owner,
            vault,
            friends,
            units_needed,
        })
    }

    /// A new key for a BitName
    pub fn new_owner(&self) -> Result<Owner, Error> {
        Ok(Owner::Key(self.wallet.get_new_xpubkey()?.pubkey))
    }

    /// Prepare a payload for a name, and remember it. Names that don't fit into
    /// table 2 must be in the payload.
    fn prepare_payload(
        &self,
        plain_name: Option<&str>,
        mut fields: PayloadFields,
        second: Option<&SecondPayload>,
    ) -> Result<Option<FirstPayload>, Error> {
        if let Some(name) = plain_name
            && PlainName::new(name)?.is_cut()
        {
            fields.full_name = Some(name.to_owned());
        }
        if let Some(second) = second {
            fields.next_hash = self.wallet.put_payload(&second.to_bytes())?;
        }
        if fields == PayloadFields::default() {
            return Ok(None);
        }
        let payload = fields.encode()?;
        self.wallet.put_payload(&payload.to_bytes())?;
        Ok(Some(payload))
    }

    pub fn reserve_name(
        &self,
        plain_name: &str,
        fee: Amount,
    ) -> Result<Txid, Error> {
        let name = NameRef::Name(plain_name.to_ascii_lowercase());
        if self.resolve_name(&name)?.is_some() {
            return Err(Error::NameTaken(plain_name.to_owned()));
        }
        let mut tx = if fee == Amount::ZERO {
            Transaction::default()
        } else {
            let (spend_height, main_height) = self.next_heights()?;
            self.wallet.create_regular_transaction(
                spend_height,
                main_height,
                fee,
            )?
        };
        self.wallet.reserve_bitname(&mut tx, plain_name)?;
        self.sign_and_send(tx)
    }

    pub fn register_name(
        &self,
        plain_name: &str,
        payload: PayloadFields,
        control: Control,
        fee: Amount,
    ) -> Result<SendResult, Error> {
        let plain_name = plain_name.to_ascii_lowercase();
        check_plain_name(&plain_name)?;
        let (spend_height, main_height) = self.next_heights()?;
        let (reservation, name) = self.wallet.find_reservation(
            &plain_name,
            spend_height,
            main_height,
        )?;
        let payload = self.prepare_payload(Some(&plain_name), payload, None)?;
        self.wallet.put_plain_name(&plain_name)?;
        let op = NameOp::Register {
            name,
            payload_hash: payload
                .map(|payload| payload.hash())
                .unwrap_or_default(),
            setup: self.setup(control)?,
        };
        let mut tx = if fee == Amount::ZERO {
            Transaction {
                data: Some(TxData::BitName(Box::new(op))),
                ..Transaction::default()
            }
        } else {
            self.op_transaction(op, fee)?
        };
        tx.inputs.push(reservation);
        self.sign_transaction(tx, &[], true)
    }

    pub fn set_payload(
        &self,
        id: BitNameSeqId,
        fields: PayloadFields,
        second: Option<&[u8]>,
        fee: Amount,
    ) -> Result<SendResult, Error> {
        let name = plain_name(&self.node, &self.wallet, id)?;
        let second = second
            .map(|body| SecondPayload::new(0, body, Default::default()))
            .transpose()?;
        let first =
            self.prepare_payload(name.as_deref(), fields, second.as_ref())?;
        let op = NameOp::SetPayload {
            id,
            payload_hash: first
                .as_ref()
                .map(FirstPayload::hash)
                .unwrap_or_default(),
        };
        let res = self.name_op(op, fee)?;
        if matches!(res, SendResult::Sent { .. }) {
            self.node.publish_name_data(&NameData {
                id,
                name: None,
                first,
                second,
            })?;
        }
        Ok(res)
    }

    /// Announce a change to a name that was reserved
    pub fn change_name(
        &self,
        id: BitNameSeqId,
        new_name: &str,
        fee: Amount,
    ) -> Result<SendResult, Error> {
        let new_name = new_name.to_ascii_lowercase();
        check_plain_name(&new_name)?;
        let (spend_height, main_height) = self.next_heights()?;
        let (reservation, name) = self.wallet.find_reservation(
            &new_name,
            spend_height,
            main_height,
        )?;
        self.wallet.put_plain_name(&new_name)?;
        let mut tx =
            self.op_transaction(NameOp::ChangeName { id, name }, fee)?;
        tx.inputs.push(reservation);
        self.sign_transaction(tx, &[], true)
    }

    /// Offer to buy an Unlocked name. The seller has to sign too.
    pub fn buy_name(
        &self,
        id: BitNameSeqId,
        price: Amount,
        pay_to: CoinOwner,
        control: Control,
        fee: Amount,
    ) -> Result<SendResult, Error> {
        if pay_to.name().is_some_and(|(payee, _)| payee == id) {
            return Err(Error::PaysSoldName);
        }
        let (is_unlocked, is_frozen) = self.node.with_names(|names, now| {
            let is_unlocked = names.get_row(id)?.is_unlocked();
            Ok((is_unlocked, names.side(id)?.is_frozen(now)))
        })?;
        if !is_unlocked {
            return Err(Error::NotForSale(self.label(id)));
        }
        if is_frozen {
            return Err(Error::Frozen(self.label(id)));
        }
        let (spend_height, main_height) = self.next_heights()?;
        let mut tx = self.wallet.create_transfer(
            spend_height,
            main_height,
            &[(pay_to, price)],
            fee,
            None,
        )?;
        let setup = self.setup(control)?;
        tx.data = Some(TxData::BitName(Box::new(NameOp::Sell { id, setup })));
        self.sign_transaction(tx, &[], true)
    }

    // Coins of names

    fn is_mature(
        &self,
        outpoint: &OutPoint,
        spend_height: u32,
        main_height: u32,
    ) -> Result<bool, Error> {
        use plain_bitnames::{node, state};
        let rotxn = self.node.env().read_txn().map_err(node::Error::from)?;
        let state = self.node.state();
        let (height, now, maturity) = match outpoint {
            OutPoint::Coinbase { txid, .. } => (
                state.coinbase_height.get(&rotxn, txid).map_err(|err| {
                    node::Error::from(state::Error::from(err))
                })?,
                spend_height,
                COINBASE_MATURITY,
            ),
            OutPoint::Deposit(outpoint) => (
                state
                    .deposit_mainchain_height
                    .get(&rotxn, &outpoint.txid)
                    .map_err(|err| {
                        node::Error::from(state::Error::from(err))
                    })?,
                main_height,
                DEPOSIT_MATURITY,
            ),
            OutPoint::Regular { .. }
            | OutPoint::UnsuccessfulWithdrawal { .. } => return Ok(true),
        };
        Ok(now.checked_sub(height).is_some_and(|age| age >= maturity))
    }

    /// Choose coins of a name worth at least `value`
    fn select_name_coins(
        &self,
        id: BitNameSeqId,
        savings: bool,
        value: Amount,
    ) -> Result<(Amount, Vec<OutPoint>), Error> {
        let (spend_height, main_height) = self.next_heights()?;
        let coins = self.node.get_utxos_by_owners(&OwnerSet {
            addresses: HashSet::new(),
            names: HashSet::from([id]),
        })?;
        // A withdrawal that wasn't completed in time counts as savings again
        let waiting: HashMap<_, _> = self
            .node
            .with_names(|names, _| names.waiting_withdrawals(id))?
            .into_iter()
            .filter(|(_, waiting)| main_height <= waiting.expires())
            .collect();
        let mut coins: Vec<_> = coins
            .into_iter()
            .filter(|(outpoint, output)| {
                let is_savings =
                    output.owner.name().is_some_and(|(_, version)| {
                        version != CoinVersion::Spending
                    });
                is_savings == savings
                    && !output.content.is_withdrawal()
                    && !waiting.contains_key(outpoint)
                    && !self.wallet.is_spent_in_mempool(outpoint)
            })
            .collect();
        coins.sort_by_key(|(_, output)| output.get_value());
        let mut total = Amount::ZERO;
        let mut res = Vec::new();
        for (outpoint, output) in coins {
            if total >= value && !res.is_empty() {
                break;
            }
            if self.is_mature(&outpoint, spend_height, main_height)? {
                total = sum([total, output.get_value()].into_iter())?;
                res.push(outpoint);
            }
        }
        if total < value || res.is_empty() {
            return Err(Error::NotEnoughNameFunds {
                name: self.label(id),
                available: total,
            });
        }
        Ok((total, res))
    }

    /// Spend coins that a name holds. The wallet pays the fee. Coins in savings
    /// are announced first, unless the name is Unlocked or the deepest vault
    /// signs too.
    pub fn spend_name_coins(
        &self,
        id: BitNameSeqId,
        from_savings: bool,
        payments: &[(CoinOwner, Amount)],
        fee: Amount,
        skip_wait: bool,
    ) -> Result<SendResult, Error> {
        let (spend_height, main_height) = self.next_heights()?;
        let value = sum(payments.iter().map(|(_, value)| *value))?;
        if payments.is_empty() {
            return Err(Error::NoPayments);
        }
        let destinations: Vec<_> = payments
            .iter()
            .map(|(owner, value)| bitcoin_output(*owner, *value))
            .collect();
        let (total, coins) = self.select_name_coins(id, from_savings, value)?;
        // The wallet's own coins can include the ones of this name
        let fee_tx = if fee == Amount::ZERO {
            Transaction::default()
        } else {
            self.wallet.create_regular_transaction_without(
                spend_height,
                main_height,
                fee,
                &coins.iter().copied().collect(),
            )?
        };
        let mut change = Vec::new();
        if total > value {
            let owner = if from_savings {
                CoinOwner::savings(id)
            } else {
                CoinOwner::spending(id)
            };
            change.push(bitcoin_output(owner, total - value));
        }
        change.extend(fee_tx.outputs);
        let inputs: Vec<_> = coins
            .into_iter()
            .chain(fee_tx.inputs.iter().copied())
            .collect();
        let must_wait = from_savings
            && !self
                .node
                .with_names(|names, _| Ok(names.get_row(id)?.is_unlocked()))?;
        let (outputs, data) = if must_wait && !skip_wait {
            let waiting = bitcoin_output(
                CoinOwner::Name {
                    id,
                    version: CoinVersion::WithdrawalWaiting {
                        destinations_hash:
                            plain_bitnames::types::name::destinations_hash(
                                &destinations,
                            ),
                    },
                },
                value,
            );
            let op = NameOp::AnnounceWithdrawal { id, destinations };
            ([vec![waiting], change].concat(), Some(op))
        } else {
            ([destinations, change].concat(), None)
        };
        let mut tx = Transaction::new(inputs.into(), outputs.into());
        tx.data = data.map(|op| TxData::BitName(Box::new(op)));
        let skip_wait: &[_] = if must_wait && skip_wait { &[id] } else { &[] };
        self.sign_transaction(tx, skip_wait, true)
    }

    /// Complete a withdrawal that was announced
    pub fn complete_withdrawal(
        &self,
        outpoint: OutPoint,
        fee: Amount,
    ) -> Result<SendResult, Error> {
        let OutPoint::Regular { txid, vout: _ } = outpoint else {
            return Err(Error::NoWaitingWithdrawal);
        };
        // The destinations are in the transaction that announced it
        let destinations = match self
            .node
            .try_get_transaction(txid)?
            .and_then(|(tx, _)| tx.data)
        {
            Some(TxData::BitName(op)) => match *op {
                NameOp::AnnounceWithdrawal { id, destinations } => {
                    Some((id, destinations))
                }
                _ => None,
            },
            Some(TxData::BitNameReservation { .. }) | None => None,
        };
        let (id, destinations) =
            destinations.ok_or(Error::NoWaitingWithdrawal)?;
        let op = NameOp::CompleteWithdrawal {
            id,
            n_destinations: destinations.len() as u32,
        };
        // The withdrawn coins make sure that there is an input
        let mut tx = if fee == Amount::ZERO {
            Transaction::default()
        } else {
            self.op_transaction(op.clone(), fee)?
        };
        tx.data = Some(TxData::BitName(Box::new(op)));
        tx.inputs.push(outpoint);
        let change: Vec<_> = tx.outputs.into_iter().collect();
        tx.outputs = [destinations, change].concat().into();
        self.sign_transaction(tx, &[], true)
    }

    /// Return every waiting withdrawal of a name to its savings
    pub fn cancel_withdrawals(
        &self,
        id: BitNameSeqId,
        fee: Amount,
    ) -> Result<SendResult, Error> {
        let (_, main_height) = self.next_heights()?;
        let waiting: Vec<_> = self
            .node
            .with_names(|names, _| names.waiting_withdrawals(id))?
            .into_iter()
            .filter(|(_, waiting)| main_height <= waiting.expires())
            .map(|(outpoint, _)| outpoint)
            .collect();
        if waiting.is_empty() {
            return Err(Error::NoWaitingWithdrawal);
        }
        let mut tx = if fee == Amount::ZERO {
            Transaction::default()
        } else {
            self.op_transaction(NameOp::CancelWithdrawal { id }, fee)?
        };
        tx.data =
            Some(TxData::BitName(Box::new(NameOp::CancelWithdrawal { id })));
        let waiting_tx = Transaction::new(waiting.into(), vec![].into());
        let total = sum(self
            .node
            .spent_outputs(&waiting_tx)?
            .iter()
            .map(|output| output.get_value()))?;
        for outpoint in &waiting_tx.inputs {
            tx.inputs.push(*outpoint);
        }
        tx.outputs
            .push(bitcoin_output(CoinOwner::savings(id), total));
        self.sign_transaction(tx, &[], true)
    }

    // PayMail

    pub fn send_paymail(
        &self,
        id: BitNameSeqId,
        message: &str,
        value: Option<Amount>,
        fee: Amount,
    ) -> Result<Txid, Error> {
        let details = self.detail(id)?;
        if details.payload.is_none() && details.info.row.payload_hash != [0; 32]
        {
            // It can ask for a higher fee, or have another encryption key
            self.node.fetch_name_data(id);
            return Err(Error::PayloadMissing(self.label(id)));
        }
        let key = details
            .encryption_key
            .ok_or_else(|| Error::NoEncryptionKey(self.label(id)))?;
        let min_value = details
            .payload
            .and_then(|payload| payload.paymail_fee_sats)
            .unwrap_or_default()
            .max(1);
        let memo = ecies::encrypt(rand::rng(), &key, message.as_bytes())
            .map_err(|err| Error::Encrypt(format!("{err:?}")))?;
        let (spend_height, main_height) = self.next_heights()?;
        let value = value.unwrap_or(Amount::from_sat(min_value));
        let mut tx = self.wallet.create_transfer(
            spend_height,
            main_height,
            &[(CoinOwner::spending(id), value)],
            fee,
            None,
        )?;
        // The message goes with the coin, so that the receiver finds both
        let mut outputs: Vec<_> = tx.outputs.into_iter().collect();
        outputs[0].memo = memo;
        tx.outputs = outputs.into();
        self.sign_and_send(tx)
    }

    /// Decrypt with the keys of a name, or any other key of this wallet
    fn decrypt_paymail(
        &self,
        memo: &[u8],
        likely_keys: &[PublicKey],
        all_keys: &[PublicKey],
    ) -> Option<String> {
        likely_keys
            .iter()
            .chain(all_keys)
            .find_map(|key| self.wallet.decrypt_msg(key, memo).ok())
            .map(|message| String::from_utf8_lossy(&message).into_owned())
    }

    /// Messages to this wallet's names, latest first
    pub fn get_paymail(&self) -> Result<Vec<PaymailMessage>, Error> {
        // The names' minimum fees and keys
        let mut names = HashMap::new();
        for id in self.own_names()? {
            let (info, _, payload) = self.info(id)?;
            let payload = payload.unwrap_or_default();
            let mut keys = Vec::from_iter(payload.encryption_key);
            if let Some(Owner::Key(key)) = info.row.owner {
                keys.push(key);
            }
            names.insert(
                id,
                (payload.paymail_fee_sats.unwrap_or_default(), keys),
            );
        }
        let all_keys: Vec<_> = self
            .wallet
            .owner_keys(0)?
            .into_keys()
            .filter_map(|key| PublicKey::try_from(key).ok())
            .collect();
        let spent = self
            .wallet
            .get_stxos()?
            .into_iter()
            .map(|(outpoint, spent)| (outpoint, spent.output));
        let mut res = Vec::new();
        for (outpoint, output) in
            self.wallet.get_utxos()?.into_iter().chain(spent)
        {
            let Some((id, _)) = output.owner.name() else {
                continue;
            };
            let Some((min_value, keys)) = names.get(&id) else {
                continue;
            };
            let value_sats = output.get_value().to_sat();
            if output.memo.is_empty() || value_sats < *min_value {
                continue;
            }
            let height = match outpoint {
                OutPoint::Regular { txid, vout: _ } => {
                    self.transaction_height(txid)?
                }
                _ => None,
            };
            res.push(PaymailMessage {
                outpoint,
                to: self.label(id),
                value_sats,
                height,
                message: self.decrypt_paymail(&output.memo, keys, &all_keys),
                memo: const_hex::encode(&output.memo),
            });
        }
        res.sort_by_key(|message| {
            (std::cmp::Reverse(message.height), message.value_sats)
        });
        Ok(res)
    }

    /// Height of the block in the active chain that has a transaction
    fn transaction_height(&self, txid: Txid) -> Result<Option<u32>, Error> {
        match self.node.try_get_transaction(txid)? {
            Some((_, Some(block_hash))) => {
                Ok(Some(self.node.get_height(block_hash)?))
            }
            Some((_, None)) | None => Ok(None),
        }
    }

    // Warnings

    pub fn alerts(&self) -> Result<Vec<NameAlert>, Error> {
        let mut res = Vec::new();
        for (id, role) in self.wallet.names()? {
            let (info, _, payload) = self.info(id)?;
            let label = NameLabel {
                id,
                name: info.plain_name.clone(),
            };
            let mut push = |urgent: bool, message: String| {
                res.push(NameAlert {
                    name: label.clone(),
                    role,
                    urgent,
                    message,
                });
            };
            let now = info.main_height;
            let wait = |height: u32| show_blocks(height.saturating_sub(now));
            for mark in &info.side.marks {
                push(
                    true,
                    format!("marked Compromised by {}", self.label(mark.by)),
                );
            }
            for recovery in &info.side.recoveries {
                let new_owner = match &recovery.owner {
                    Owner::Key(key) if self.wallet.has_pubkey(key)? => {
                        "a key of this wallet".to_owned()
                    }
                    Owner::Key(key) => key.to_string(),
                    Owner::Group { kind, members } => {
                        let members: Vec<_> = members
                            .iter()
                            .map(|id| self.label(*id).to_string())
                            .collect();
                        format!("a {kind} group of {}", members.join(", "))
                    }
                };
                push(
                    true,
                    format!(
                        "friends want to give this name to {new_owner}: they \
                         have {} of {} units",
                        recovery.total_units(),
                        info.row.status.units_needed.units(),
                    ),
                );
            }
            for pending in &info.side.pending {
                let what = match &pending.change {
                    Change::Unlock => "will be Unlocked",
                    Change::Owner(_) => "will get a new owner key or group",
                    Change::Vault(Some(_)) => "will get a new vault",
                    Change::Vault(None) => "will lose its vault",
                    Change::UnitsNeeded(_) => {
                        "will need another number of units for a recovery"
                    }
                    Change::Name { .. } => "will get a new name",
                };
                push(
                    true,
                    format!(
                        "{what} in {}. The owner or the vault can cancel this.",
                        wait(pending.due)
                    ),
                );
            }
            let waiting = self
                .node
                .with_names(|names, _| names.waiting_withdrawals(id))?;
            for (outpoint, waiting) in waiting {
                if now > waiting.expires() {
                    continue;
                }
                let message = if now < waiting.ready {
                    format!(
                        "coins can leave savings in {}. The owner or the vault \
                         can cancel this.",
                        wait(waiting.ready)
                    )
                } else {
                    format!(
                        "the withdrawal of {outpoint} from savings can be \
                         completed. It lapses in {}.",
                        wait(waiting.expires())
                    )
                };
                push(true, message);
            }
            for recent in &info.side.recent {
                let what = match recent.kind {
                    RecentChangeKind::Sale => "was sold",
                    RecentChangeKind::NameChange => "changed its name",
                    RecentChangeKind::OwnerChange => {
                        "changed its owner key or group"
                    }
                    RecentChangeKind::VaultReset => {
                        "got a new owner from its vault"
                    }
                    RecentChangeKind::Recovery => "was recovered by friends",
                    RecentChangeKind::UnlockedByBothKeys => {
                        "was Unlocked together with its deepest vault"
                    }
                    RecentChangeKind::IcannAssignment => {
                        "was assigned by the ICANN Superkey"
                    }
                };
                let age = now.saturating_sub(recent.height);
                if age < constants::MONTH {
                    push(false, format!("{what} {} ago", show_blocks(age)));
                }
            }
            if role != NameRole::Owner {
                continue;
            }
            if let Some(contest) = &info.side.contest
                && now <= contest.frozen_through
            {
                push(
                    false,
                    format!(
                        "frozen for {}, because an older reservation could \
                         still claim the name",
                        wait(contest.frozen_through + 1)
                    ),
                );
            }
            if let Some(name) = &info.plain_name
                && PlainName::new(name)?.is_cut()
                && payload.and_then(|payload| payload.full_name).as_ref()
                    != Some(name)
            {
                push(
                    false,
                    "others can't see the name, because it is longer than 32 \
                     characters and isn't in the payload. Set the payload \
                     again to fix this."
                        .to_owned(),
                );
            }
            if info.row.status.state == StoredState::Unlocked
                && info.row.vault.is_none()
                && info.row.friends.is_empty()
            {
                push(
                    false,
                    "Unlocked: whoever has the owner key can sell it at once. \
                     Set up a vault or friends to protect it."
                        .to_owned(),
                );
            }
        }
        res.sort_by_key(|alert| !alert.urgent);
        Ok(res)
    }
}
