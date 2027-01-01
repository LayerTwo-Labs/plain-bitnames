//! Every block in these tests is connected, disconnected and connected again,
//! to check that a reorg restores all tables exactly.

use std::collections::{BTreeMap, HashMap};

use bitcoin::hashes::Hash as _;
use fallible_iterator::FallibleIterator as _;

use super::{NameError, Table};
use crate::{
    state::{Error, State},
    types::{
        Address, AuthorizedTransaction, BitNameSeqId, BitcoinOutputContent,
        Body, CoinOwner, CoinVersion, Coinbase, FilledOutput, Hash, Header,
        Network, OutPoint, OutPointKey, Output, OutputContent, PublicKey,
        Transaction, TxData, Txid,
        authorization::{
            BatchVerificationContext, SigningKey, VerifyingKey, get_address,
        },
        constants::{self, DAY, MONTH, WEEK},
        name::{
            Friend, FriendChange, GroupKind, NameOp, NameRow, NameSetup,
            NameSide, Owner, PendingKind, RevealedName, StoredState,
            UnitsNeeded, destinations_hash, name_hash, start,
        },
        transaction::PartialTransaction,
    },
};

const COIN: u64 = 1_000;
/// Enough mainchain blocks for older reservations to expire
const FROZEN: u32 = constants::MAX_RESERVATION_AGE + 1;

fn id(id: u32) -> BitNameSeqId {
    BitNameSeqId::new(id)
}

fn key(signing_key: &SigningKey) -> PublicKey {
    PublicKey::from_secret_key(&signing_key.clone().to_scalar())
}

type Dump = BTreeMap<&'static str, Vec<(Vec<u8>, Vec<u8>)>>;

struct Chain {
    _dir: temp_dir::TempDir,
    env: sneed::Env,
    state: State,
    ctxt: BatchVerificationContext,
    main_height: u32,
    /// Signing keys by public key
    keys: HashMap<[u8; 32], SigningKey>,
    coin_key: SigningKey,
    n_coins: u32,
    n_names: u32,
}

impl Chain {
    fn new() -> Self {
        let dir =
            temp_dir::TempDir::with_prefix("bitnames-names-test").unwrap();
        let mut opts = heed::EnvOpenOptions::new();
        opts.map_size(64 * 1024 * 1024).max_dbs(State::NUM_DBS);
        let env = unsafe { sneed::Env::open(&opts, dir.path()) }.unwrap();
        let state = State::new(&env, Network::Regtest).unwrap();
        let mut res = Self {
            _dir: dir,
            env,
            state,
            ctxt: BatchVerificationContext::new(&mut rand::rng()),
            main_height: 1_000,
            keys: HashMap::new(),
            coin_key: SigningKey::new(&mut rand::rng()),
            n_coins: 0,
            n_names: 0,
        };
        for admin in 3..=constants::LAST_ADMIN_ID {
            res.add_key(start::regtest_admin_signing_key(id(admin)));
        }
        // Height 0
        res.block(vec![]);
        res
    }

    fn add_key(&mut self, signing_key: SigningKey) -> Owner {
        let public_key = key(&signing_key);
        self.keys
            .insert(public_key.compress().0.to_bytes(), signing_key);
        Owner::Key(public_key)
    }

    fn new_key(&mut self) -> Owner {
        self.add_key(SigningKey::new(&mut rand::rng()))
    }

    fn address(&self) -> Address {
        get_address(VerifyingKey::from(&self.coin_key))
    }

    /// Add a coin from nowhere
    fn coin(&mut self, owner: CoinOwner, sats: u64) -> OutPoint {
        self.n_coins += 1;
        let mut txid = [0xff; 32];
        txid[..4].copy_from_slice(&self.n_coins.to_be_bytes());
        let outpoint = OutPoint::Regular {
            txid: Txid(txid),
            vout: 0,
        };
        let output = FilledOutput::new_bitcoin_value(
            owner,
            bitcoin::Amount::from_sat(sats),
        );
        let mut rwtxn = self.env.write_txn().unwrap();
        self.state
            .utxos
            .put(&mut rwtxn, &OutPointKey::from(&outpoint), &output)
            .unwrap();
        rwtxn.commit().unwrap();
        outpoint
    }

    /// Transaction that spends a new coin and has no outputs
    fn tx(&mut self) -> Transaction {
        let address = self.address();
        let input = self.coin(address.into(), COIN);
        Transaction::new(vec![input].into(), vec![].into())
    }

    fn op(&mut self, op: NameOp, approvals: &[u32]) -> Transaction {
        let mut tx = self.tx();
        tx.data = Some(TxData::BitName(Box::new(op)));
        tx.approvals = approvals.iter().map(|n| id(*n)).collect();
        tx
    }

    /// Add every signature
    fn sign(&self, tx: &Transaction) -> AuthorizedTransaction {
        use crate::types::{
            authorization::{Authorization, sign_tx},
            transaction::NameSignature,
        };
        let rotxn = self.env.read_txn().unwrap();
        let session = self.state.names.view(&rotxn);
        let mut partial = PartialTransaction::new(tx.clone());
        partial.authorizations.push(Authorization {
            verifying_key: VerifyingKey::from(&self.coin_key),
            signature: sign_tx(rand::rng(), &self.coin_key, tx).unwrap(),
        });
        let mut name_keys = Vec::new();
        for approval in &tx.approvals {
            if let Some(Owner::Key(public_key)) =
                session.get_row(*approval).unwrap().owner()
            {
                let signing_key =
                    &self.keys[&public_key.compress().0.to_bytes()];
                name_keys.push(public_key);
                partial.name_signatures.push(NameSignature {
                    key: public_key,
                    signature: sign_tx(rand::rng(), signing_key, tx).unwrap(),
                });
            }
        }
        let spent: Vec<_> = tx
            .inputs
            .iter()
            .filter_map(|input| {
                self.state
                    .utxos
                    .try_get(&rotxn, &OutPointKey::from(input))
                    .unwrap()
            })
            .collect();
        partial.complete(&spent, &name_keys).unwrap()
    }

    fn dump(&self) -> Dump {
        let rotxn = self.env.read_txn().unwrap();
        let mut res = Dump::new();
        for table in Table::ALL {
            let entries = self
                .state
                .names
                .table(table)
                .iter(&rotxn)
                .unwrap()
                .map(|(key, value)| Ok((key.to_vec(), value.to_vec())))
                .collect()
                .unwrap();
            res.insert(table.db_name(), entries);
        }
        let utxos = self
            .state
            .utxos
            .iter(&rotxn)
            .unwrap()
            .map(|(key, output)| {
                Ok((
                    key.as_bytes().to_vec(),
                    bincode::serialize(&output).unwrap(),
                ))
            })
            .collect()
            .unwrap();
        res.insert("utxos", utxos);
        res
    }

    fn try_authorized_block(
        &mut self,
        txs: Vec<AuthorizedTransaction>,
    ) -> Result<(), Error> {
        let before = self.dump();
        let mut rwtxn = self.env.write_txn().unwrap();
        let filled = txs
            .iter()
            .map(|tx| self.state.fill_transaction(&rwtxn, &tx.transaction))
            .collect::<Result<Vec<_>, _>>()?;
        let body = Body::new(txs, Coinbase::default());
        let header = Header {
            merkle_root: Body::compute_merkle_root(
                &body.coinbase,
                &filled,
                &body.witnesses,
            )?,
            prev_side_hash: self.state.try_get_tip(&rwtxn)?,
            prev_main_hash: bitcoin::BlockHash::all_zeros(),
        };
        let main_height = self.main_height;
        let connect = |rwtxn: &mut _| {
            self.state.apply_block(
                rwtxn,
                &self.ctxt,
                &header,
                main_height,
                &body,
            )
        };
        connect(&mut rwtxn)?;
        rwtxn.commit().unwrap();
        let after = self.dump();

        let mut rwtxn = self.env.write_txn().unwrap();
        self.state
            .disconnect_withdrawal_bundle_creation(&mut rwtxn)?;
        self.state.disconnect_tip_body(&mut rwtxn, &header, &body)?;
        self.state.disconnect_tip_header(&mut rwtxn, &header)?;
        rwtxn.commit().unwrap();
        assert_eq!(self.dump(), before);

        let mut rwtxn = self.env.write_txn().unwrap();
        connect(&mut rwtxn)?;
        rwtxn.commit().unwrap();
        assert_eq!(self.dump(), after);
        Ok(())
    }

    /// If a transaction is valid, it must also be valid with the approvals that
    /// a wallet would choose
    fn check_plan(&self, tx: &Transaction) {
        let is_valid = |tx: &Transaction| {
            let signed = self.sign(tx);
            let rotxn = self.env.read_txn().unwrap();
            self.state
                .validate_transaction(
                    &rotxn,
                    &self.ctxt,
                    self.main_height,
                    &signed,
                )
                .map(|_| ())
        };
        if is_valid(tx).is_err() {
            return;
        }
        let mut planned = tx.clone();
        {
            let rotxn = self.env.read_txn().unwrap();
            let session = self.state.names.view(&rotxn);
            let filled = self.state.fill_transaction(&rotxn, tx).unwrap();
            let own =
                (1..=session.last_id().unwrap().to_u32()).map(id).collect();
            let skip_wait: Vec<_> = filled
                .spent_utxos
                .iter()
                .filter_map(|output| output.owner.name())
                .filter(|(_, version)| *version == CoinVersion::Savings)
                .map(|(id, _)| id)
                .filter(|_| tx.data.is_none() && tx.approvals.len() > 1)
                .take(1)
                .collect();
            session
                .plan_approvals(
                    &mut planned,
                    &filled.spent_utxos,
                    &own,
                    &skip_wait,
                    self.main_height,
                )
                .unwrap();
        }
        is_valid(&planned).unwrap();
        assert!(planned.approvals.len() <= tx.approvals.len());
    }

    fn try_block(&mut self, txs: Vec<Transaction>) -> Result<(), Error> {
        for tx in &txs {
            self.check_plan(tx);
        }
        let txs = txs.iter().map(|tx| self.sign(tx)).collect();
        self.try_authorized_block(txs)
    }

    #[track_caller]
    fn block(&mut self, txs: Vec<Transaction>) {
        if let Err(err) = self.try_block(txs) {
            panic!("{err}: {err:?}");
        }
    }

    /// Mine an empty block, `n` mainchain blocks later
    fn wait(&mut self, n: u32) {
        self.main_height += n;
        self.block(vec![]);
    }

    #[track_caller]
    fn run(&mut self, op: NameOp, approvals: &[u32]) {
        let tx = self.op(op, approvals);
        self.block(vec![tx]);
    }

    fn try_run(&mut self, op: NameOp, approvals: &[u32]) -> Result<(), Error> {
        let tx = self.op(op, approvals);
        self.try_block(vec![tx])
    }

    #[track_caller]
    fn fails(&mut self, op: NameOp, approvals: &[u32]) -> NameError {
        match self.try_run(op, approvals) {
            Ok(()) => panic!("this should have failed"),
            Err(Error::BitName(err)) => err,
            Err(err) => panic!("{err}: {err:?}"),
        }
    }

    /// Reserve a name, and return the output that holds the reservation
    fn reserve(&mut self, name: &str, nonce: u8) -> (OutPoint, RevealedName) {
        let revealed = RevealedName {
            name_hash: name_hash(name),
            nonce: [nonce; 32],
        };
        let mut tx = self.tx();
        tx.outputs = vec![Output::new(
            self.address(),
            OutputContent::BitNameReservation,
        )]
        .into();
        tx.data = Some(TxData::BitNameReservation {
            commitment: revealed.commitment(),
        });
        let outpoint = OutPoint::Regular {
            txid: tx.txid(),
            vout: 0,
        };
        self.block(vec![tx]);
        (outpoint, revealed)
    }

    fn register_tx(
        &mut self,
        (outpoint, name): (OutPoint, RevealedName),
        setup: NameSetup,
        approvals: &[u32],
    ) -> Transaction {
        let op = NameOp::Register {
            name,
            payload_hash: Hash::default(),
            setup,
        };
        let mut tx = self.op(op, approvals);
        tx.inputs.push(outpoint);
        tx
    }

    fn last_id(&self) -> u32 {
        let rotxn = self.env.read_txn().unwrap();
        self.state.names.view(&rotxn).last_id().unwrap().to_u32()
    }

    /// Register a name, and wait until it is no longer frozen
    fn register(&mut self, setup: NameSetup, approvals: &[u32]) -> u32 {
        self.n_names += 1;
        let reservation = self.reserve(&format!("name{}", self.n_names), 0);
        let tx = self.register_tx(reservation, setup, approvals);
        self.block(vec![tx]);
        self.wait(FROZEN);
        self.last_id()
    }

    fn register_key(&mut self) -> u32 {
        let owner = self.new_key();
        self.register(setup(owner), &[])
    }

    /// Locked name with a vault and friends that have 20 units each
    fn protected(&mut self, vault: Option<u32>, friends: &[u32]) -> u32 {
        let owner = self.new_key();
        let setup = NameSetup {
            vault: vault.map(id),
            friends: friends
                .iter()
                .map(|n| Friend {
                    id: id(*n),
                    units: 20,
                })
                .collect(),
            ..setup(owner)
        };
        let approvals: Vec<u32> =
            vault.iter().chain(friends).copied().collect();
        self.register(setup, &approvals)
    }

    fn row(&self, n: u32) -> NameRow {
        let rotxn = self.env.read_txn().unwrap();
        self.state.names.view(&rotxn).get_row(id(n)).unwrap()
    }

    fn side(&self, n: u32) -> NameSide {
        let rotxn = self.env.read_txn().unwrap();
        self.state.names.view(&rotxn).side(id(n)).unwrap()
    }

    fn stored(&self, n: u32) -> StoredState {
        self.row(n).status.state
    }

    fn units(&self, n: u32, friend: u32) -> Option<u8> {
        self.row(n).friend_units(id(friend))
    }
}

fn setup(owner: Owner) -> NameSetup {
    NameSetup {
        owner,
        vault: None,
        friends: vec![],
        units_needed: UnitsNeeded::default(),
    }
}

fn group(kind: GroupKind, members: &[u32]) -> Owner {
    Owner::Group {
        kind,
        members: members.iter().map(|n| id(*n)).collect(),
    }
}

fn unlock(n: u32, with_deepest_vault: bool) -> NameOp {
    NameOp::Unlock {
        id: id(n),
        with_deepest_vault,
    }
}

fn sign_recovery(n: u32, by: u32, owner: &Owner) -> NameOp {
    NameOp::SignRecovery {
        id: id(n),
        by: id(by),
        owner: owner.clone(),
    }
}

fn change_units(n: u32, friend: u32, units: Option<u8>) -> NameOp {
    NameOp::ChangeFriends {
        id: id(n),
        changes: vec![FriendChange {
            id: id(friend),
            units,
        }],
    }
}

fn set_payload(n: u32, byte: u8) -> NameOp {
    NameOp::SetPayload {
        id: id(n),
        payload_hash: [byte; 32],
    }
}

fn mark(n: u32, by: u32) -> NameOp {
    NameOp::Mark {
        id: id(n),
        by: id(by),
    }
}

fn bitcoin_output(owner: impl Into<CoinOwner>, sats: u64) -> Output {
    Output::new(
        owner,
        OutputContent::Bitcoin(BitcoinOutputContent(
            bitcoin::Amount::from_sat(sats),
        )),
    )
}

/// Number of names in `res/names/plain_names.txt`
const N_STARTING_NAMES: u32 = 2_178;

#[test]
fn starting_names() {
    let chain = Chain::new();
    assert_eq!(
        chain.row(1).owner(),
        Some(group(GroupKind::TwoOfThree, &[3, 4, 5]))
    );
    assert_eq!(chain.row(3).vault(), Some(id(6)));
    assert_eq!(chain.row(12).owned_by(), Some(id(2)));
    assert_eq!(chain.last_id(), N_STARTING_NAMES);
    let rotxn = chain.env.read_txn().unwrap();
    let session = chain.state.names.view(&rotxn);
    assert_eq!(session.registered(id(500)).unwrap(), Some(1_000));
    // The index finds names after a restart too
    for _ in 0..2 {
        for n in [1, 12, N_STARTING_NAMES] {
            let hash = session.get_row(id(n)).unwrap().name_hash;
            let row = session.row_by_name(&hash).unwrap().unwrap();
            assert_eq!(row.id, id(n));
        }
        chain.state.names.build_index(&rotxn).unwrap();
    }
}

#[test]
fn register_and_update() {
    let mut chain = Chain::new();
    let alice = chain.register_key();
    assert_eq!(alice, N_STARTING_NAMES + 1);
    assert_eq!(chain.stored(alice), StoredState::Unlocked);
    chain.run(set_payload(alice, 7), &[alice]);
    assert_eq!(chain.row(alice).payload_hash, [7; 32]);

    // Someone else can't update it
    let bob = chain.register_key();
    assert!(matches!(
        chain.fails(set_payload(alice, 8), &[bob]),
        NameError::MustSign(_)
    ));
    // A wrong signature is rejected
    let tx = chain.op(set_payload(alice, 8), &[alice]);
    let other = chain.op(set_payload(alice, 9), &[alice]);
    let mut signed = chain.sign(&tx);
    signed.name_signatures = chain.sign(&other).name_signatures;
    assert!(matches!(
        chain.try_authorized_block(vec![signed]),
        Err(Error::Authorization(_))
    ));
    // Missing and surplus signatures too
    let mut signed = chain.sign(&tx);
    signed.name_signatures.push(signed.name_signatures[0]);
    assert!(chain.try_authorized_block(vec![signed]).is_err());
    let mut signed = chain.sign(&tx);
    signed.name_signatures.clear();
    assert!(chain.try_authorized_block(vec![signed]).is_err());
    let mut signed = chain.sign(&tx);
    signed.authorizations.clear();
    assert!(chain.try_authorized_block(vec![signed]).is_err());

    // An operation without a coin could be replayed
    let mut tx = chain.op(set_payload(alice, 8), &[alice]);
    tx.inputs = vec![].into();
    let mut signed = chain.sign(&tx);
    signed.authorizations.clear();
    assert!(matches!(
        chain.try_authorized_block(vec![signed]),
        Err(Error::BitName(NameError::NoInputs))
    ));

    // Several names in one block, which share one registration height
    let reservations = [chain.reserve("one", 1), chain.reserve("two", 1)];
    let mut txs = vec![];
    for reservation in reservations {
        let owner = chain.new_key();
        txs.push(chain.register_tx(reservation, setup(owner), &[]));
    }
    chain.main_height += 5;
    chain.block(txs);
    let rotxn = chain.env.read_txn().unwrap();
    let session = chain.state.names.view(&rotxn);
    for n in [bob + 1, bob + 2] {
        let registered = session.registered(id(n)).unwrap();
        assert_eq!(registered, Some(chain.main_height));
    }
    assert_ne!(
        session.registered(id(bob)).unwrap(),
        Some(chain.main_height)
    );
}

#[test]
fn older_reservation_wins() {
    let mut chain = Chain::new();
    let older = chain.reserve("alice", 1);
    let newer = chain.reserve("alice", 2);
    let newest = chain.reserve("alice", 3);
    let unused = chain.reserve("bob", 4);
    let (thief, owner) = (chain.new_key(), chain.new_key());
    let tx = chain.register_tx(newer, setup(thief.clone()), &[]);
    chain.block(vec![tx]);
    let alice = chain.last_id();
    // Nobody can use the name yet
    assert!(matches!(
        chain.fails(set_payload(alice, 1), &[alice]),
        NameError::Frozen(_)
    ));
    let tx = chain.register_tx(newest, setup(thief), &[]);
    assert!(matches!(
        chain.try_block(vec![tx]),
        Err(Error::BitName(NameError::ReservationNotOlder(_)))
    ));
    chain.main_height += constants::MAX_RESERVATION_AGE;
    let tx = chain.register_tx(older, setup(owner.clone()), &[]);
    chain.block(vec![tx]);
    assert_eq!(chain.last_id(), alice);
    assert_eq!(chain.row(alice).owner(), Some(owner));
    chain.wait(1);
    chain.run(set_payload(alice, 1), &[alice]);

    // The unused reservation expired, and its output is gone
    let owner = chain.new_key();
    let tx = chain.register_tx(unused, setup(owner), &[]);
    let rotxn = chain.env.read_txn().unwrap();
    assert!(matches!(
        chain.state.fill_transaction(&rotxn, &tx),
        Err(Error::NoUtxo(_))
    ));
    drop(rotxn);
    assert!(chain.dump()["name_reservations"].is_empty());
    assert!(chain.dump()["name_reservation_outpoints"].is_empty());
}

#[test]
fn friends_and_weekly_limits() {
    let mut chain = Chain::new();
    let [f1, f2, f3] = [(); 3].map(|()| chain.register_key());
    let alice = chain.register_key();
    let first_friends = NameOp::SetFirstFriends {
        id: id(alice),
        friends: [f1, f2]
            .map(|n| Friend {
                id: id(n),
                units: 20,
            })
            .to_vec(),
        vault: None,
    };
    // Each friend has to agree
    assert!(matches!(
        chain.fails(first_friends.clone(), &[alice, f1]),
        NameError::MustSign(_)
    ));
    chain.run(first_friends, &[alice, f1, f2]);
    assert_eq!(chain.stored(alice), StoredState::Locked);
    assert_eq!(chain.units(alice, f1), Some(20));

    chain.run(change_units(alice, f1, Some(15)), &[alice]);
    assert!(matches!(
        chain.fails(change_units(alice, f2, Some(15)), &[alice]),
        NameError::TooManyUnits { total: 10, .. }
    ));
    chain.main_height += WEEK - 1;
    assert!(
        chain
            .try_run(change_units(alice, f2, Some(15)), &[alice])
            .is_err()
    );
    chain.main_height += 1;
    chain.run(change_units(alice, f2, Some(15)), &[alice]);
    // Adding someone without units is free
    chain.run(change_units(alice, f3, Some(0)), &[alice, f3]);
    assert_eq!(chain.units(alice, f3), Some(0));
    chain.run(change_units(alice, f3, None), &[alice]);
    assert_eq!(chain.units(alice, f3), None);
    // The side tables are empty again after a while
    chain.wait(4 * MONTH);
    assert_eq!(chain.side(alice), NameSide::default());
}

#[test]
fn recovery_by_friends() {
    let mut chain = Chain::new();
    let friends = [(); 5].map(|()| chain.register_key());
    let alice = chain.protected(None, &friends);
    let new_owner = chain.new_key();
    let start = chain.main_height;
    for friend in friends {
        chain.run(sign_recovery(alice, friend, &new_owner), &[friend]);
    }
    assert_eq!(chain.stored(alice), StoredState::Disputed);
    assert!(matches!(
        chain
            .fails(sign_recovery(alice, friends[0], &new_owner), &[friends[0]]),
        NameError::FriendSignedRecently { .. }
    ));
    // A thief with the live key can cut 5 units per week, and nothing else
    chain.run(change_units(alice, friends[0], Some(15)), &[alice]);
    assert!(matches!(
        chain.fails(
            NameOp::ChangeUnitsNeeded {
                id: id(alice),
                units_needed: UnitsNeeded::N1000
            },
            &[alice]
        ),
        NameError::CompromisedOrDisputed(_)
    ));
    // Day 7: 100 + 15 + 3 * 20 = 175, then 195
    chain.main_height = start + WEEK;
    let txs = friends
        .iter()
        .take(4)
        .map(|n| chain.op(sign_recovery(alice, *n, &new_owner), &[*n]))
        .collect();
    chain.block(txs);
    assert_eq!(chain.side(alice).recoveries[0].total_units(), 175);
    chain.run(sign_recovery(alice, friends[4], &new_owner), &[friends[4]]);
    let row = chain.row(alice);
    assert_eq!(row.owner(), Some(new_owner));
    assert_eq!(row.status.state, StoredState::Locked);
    // The friends list goes back to what it was
    assert!(row.friends().iter().all(|friend| friend.units == 20));
    assert!(chain.side(alice).recoveries.is_empty());

    // Housekeeping week: 10 units per key
    let changes = |units| NameOp::ChangeFriends {
        id: id(alice),
        changes: friends
            .iter()
            .map(|n| FriendChange {
                id: id(*n),
                units: Some(units),
            })
            .collect(),
    };
    assert!(matches!(
        chain.fails(changes(35), &[alice]),
        NameError::TooManyUnits { allowed: 10, .. }
    ));
    chain.run(changes(30), &[alice]);
    assert!(
        chain
            .try_run(change_units(alice, friends[0], Some(25)), &[alice])
            .is_err()
    );
    chain.wait(WEEK);
    assert!(chain.try_run(changes(25), &[alice]).is_err());
    chain.run(change_units(alice, friends[0], Some(25)), &[alice]);
}

#[test]
fn rival_recoveries() {
    let mut chain = Chain::new();
    let friends = [(); 5].map(|()| chain.register_key());
    let [a, b, x, y, idle] = friends;
    let alice = chain.protected(None, &friends);
    let (good, bad) = (chain.new_key(), chain.new_key());
    // The hostile recovery starts first, but one friend changes sides
    for (friend, owner) in [(x, &bad), (y, &bad), (a, &bad), (b, &good)] {
        chain.run(sign_recovery(alice, friend, owner), &[friend]);
    }
    chain.run(
        NameOp::WithdrawRecovery {
            id: id(alice),
            by: id(a),
        },
        &[a],
    );
    assert_eq!(chain.side(alice).recoveries[0].total_units(), 40);
    // Withdrawing doesn't use up a message, but signing again needs one
    assert!(chain.try_run(sign_recovery(alice, a, &good), &[a]).is_err());
    for _ in 0..4 {
        chain.main_height += WEEK;
        let txs = [(x, &bad), (y, &bad), (a, &good), (b, &good)]
            .map(|(friend, owner)| {
                chain.op(sign_recovery(alice, friend, owner), &[friend])
            })
            .to_vec();
        chain.block(txs);
    }
    // Both reach 180 in the same block. The totals are 200 and 180.
    let row = chain.row(alice);
    assert_eq!(row.owner(), Some(bad));
    // Friends that fought the winner drop to 0
    for (friend, units) in [(a, 0), (b, 0), (x, 20), (y, 20), (idle, 20)] {
        assert_eq!(row.friend_units(id(friend)), Some(units));
    }
}

#[test]
fn recovery_lapses() {
    let mut chain = Chain::new();
    let friend = chain.register_key();
    let alice = chain.protected(None, &[friend]);
    let owner = chain.new_key();
    chain.run(sign_recovery(alice, friend, &owner), &[friend]);
    chain.wait(constants::RECOVERY_LAPSE - 1);
    assert_eq!(chain.stored(alice), StoredState::Disputed);
    chain.wait(1);
    assert_eq!(chain.stored(alice), StoredState::Locked);
    assert!(chain.side(alice).recoveries.is_empty());
}

#[test]
fn vault_powers() {
    let mut chain = Chain::new();
    let vault = chain.register_key();
    let friends = [(); 2].map(|()| chain.register_key());
    let alice = chain.protected(Some(vault), &friends);
    let bad = chain.new_key();
    chain.run(sign_recovery(alice, friends[0], &bad), &[friends[0]]);
    chain.run(mark(alice, friends[1]), &[friends[1]]);
    // Only the vault can stop this
    let stop = NameOp::StopRecovery {
        id: id(alice),
        owner: None,
    };
    assert!(chain.try_run(stop.clone(), &[alice]).is_err());
    chain.run(stop, &[vault]);
    assert_eq!(chain.stored(alice), StoredState::Compromised);
    chain.run(NameOp::ClearMarks { id: id(alice) }, &[vault]);
    assert_eq!(chain.stored(alice), StoredState::Locked);

    // The vault can cancel its own removal
    let remove_vault = NameOp::ChangeVault {
        id: id(alice),
        vault: None,
        with_deepest_vault: false,
    };
    chain.run(remove_vault.clone(), &[alice]);
    let cancel = NameOp::CancelChange {
        id: id(alice),
        change: PendingKind::Vault,
    };
    assert!(chain.try_run(cancel.clone(), &[friends[0]]).is_err());
    chain.run(cancel, &[vault]);
    chain.wait(MONTH);
    assert_eq!(chain.row(alice).vault(), Some(id(vault)));

    // A vault reset replaces the live key at once, and drops what is pending
    chain.run(remove_vault, &[alice]);
    let owner = chain.new_key();
    let reset = NameOp::VaultReset {
        id: id(alice),
        owner: owner.clone(),
    };
    assert!(chain.try_run(reset.clone(), &[friends[0]]).is_err());
    chain.run(reset, &[vault]);
    assert_eq!(chain.row(alice).owner(), Some(owner));
    assert!(chain.side(alice).pending.is_empty());

    // The live key and its only vault can unlock at once
    chain.run(unlock(alice, true), &[alice, vault]);
    assert_eq!(chain.stored(alice), StoredState::Unlocked);
}

#[test]
fn pending_changes() {
    let mut chain = Chain::new();
    let friend = chain.register_key();
    let vault = chain.register_key();
    let alice = chain.protected(None, &[friend]);
    let owner = chain.new_key();
    let change_owner = NameOp::ChangeOwner {
        id: id(alice),
        owner: owner.clone(),
        with_vault: false,
    };
    chain.run(change_owner.clone(), &[alice]);
    // A mark drops it
    chain.run(mark(alice, friend), &[friend]);
    assert!(chain.side(alice).pending.is_empty());
    assert!(chain.try_run(change_owner.clone(), &[alice]).is_err());
    chain.run(
        NameOp::WithdrawMark {
            id: id(alice),
            by: id(friend),
        },
        &[friend],
    );
    chain.run(change_owner, &[alice]);
    chain.run(
        NameOp::ChangeVault {
            id: id(alice),
            vault: Some(id(vault)),
            with_deepest_vault: false,
        },
        &[alice, vault],
    );
    chain.run(
        NameOp::ChangeUnitsNeeded {
            id: id(alice),
            units_needed: UnitsNeeded::N320,
        },
        &[alice],
    );
    chain.wait(MONTH - 1);
    assert_ne!(chain.row(alice).owner(), Some(owner.clone()));
    chain.wait(1);
    assert_eq!(chain.row(alice).owner(), Some(owner));
    assert_eq!(chain.row(alice).vault(), Some(id(vault)));
    assert_eq!(chain.row(alice).status.units_needed, UnitsNeeded::N180);
    chain.wait(constants::UNITS_NEEDED_DELAY - MONTH);
    assert_eq!(chain.row(alice).status.units_needed, UnitsNeeded::N320);
}

#[test]
fn unlocking() {
    let mut chain = Chain::new();
    let friend = chain.register_key();
    let alice = chain.protected(None, &[friend]);
    chain.run(unlock(alice, false), &[alice]);
    assert_eq!(chain.stored(alice), StoredState::Unlocking);
    // A friend extends it to 60 days in total
    let owner = chain.new_key();
    chain.wait(20 * DAY);
    for _ in 0..2 {
        chain.run(sign_recovery(alice, friend, &owner), &[friend]);
        chain.wait(15 * DAY);
    }
    assert_eq!(chain.stored(alice), StoredState::Disputed);
    chain.wait(10 * DAY - 1);
    assert_eq!(chain.stored(alice), StoredState::Disputed);
    chain.wait(1);
    assert_eq!(chain.stored(alice), StoredState::Unlocked);
    assert!(chain.side(alice).recoveries.is_empty());
    // Friends are switched off while a name is Unlocked
    assert!(matches!(
        chain.fails(sign_recovery(alice, friend, &owner), &[friend]),
        NameError::Unlocked(_)
    ));
    chain.run(NameOp::Lock { id: id(alice) }, &[alice]);
    assert_eq!(chain.stored(alice), StoredState::Locked);
}

#[test]
fn deepest_vault() {
    let mut chain = Chain::new();
    let deepest = chain.register_key();
    let middle = chain.protected(Some(deepest), &[]);
    let alice = chain.protected(Some(middle), &[]);
    let with_vaults = |chain: &mut Chain, op, approvals: &[u32]| {
        let mut tx = chain.op(op, approvals);
        tx.vaults = vec![id(middle)];
        chain.try_block(vec![tx])
    };
    // The middle vault isn't enough, and it has to be listed
    assert!(
        chain
            .try_run(unlock(alice, true), &[alice, middle])
            .is_err()
    );
    assert!(
        chain
            .try_run(unlock(alice, true), &[alice, deepest])
            .is_err()
    );
    assert!(with_vaults(&mut chain, unlock(alice, true), &[alice]).is_err());

    // A thief who removes the vault's vault has to wait
    let remove_vault = NameOp::ChangeVault {
        id: id(middle),
        vault: None,
        with_deepest_vault: true,
    };
    chain.run(remove_vault, &[middle, deepest]);
    assert_eq!(chain.row(middle).vault(), None);
    assert!(
        chain
            .try_run(unlock(alice, true), &[alice, middle])
            .is_err()
    );
    chain.wait(MONTH);
    chain.run(unlock(alice, true), &[alice, middle]);

    // A vault loop never skips a wait
    let a = chain.register_key();
    let b = chain.protected(Some(a), &[]);
    chain.run(
        NameOp::ChangeVault {
            id: id(a),
            vault: Some(id(b)),
            with_deepest_vault: false,
        },
        &[a, b],
    );
    chain.wait(MONTH);
    assert!(matches!(
        chain.fails(unlock(a, true), &[a, b]),
        NameError::DeepestVaultMustSign(_)
    ));
}

#[test]
fn silenced_names() {
    let mut chain = Chain::new();
    let watcher = chain.register_key();
    let vault = chain.protected(None, &[watcher]);
    let alice = chain.protected(Some(vault), &[]);
    // A marked vault can't sign for others
    chain.run(mark(vault, watcher), &[watcher]);
    let owner = chain.new_key();
    let reset = NameOp::VaultReset {
        id: id(alice),
        owner,
    };
    assert!(matches!(
        chain.fails(reset.clone(), &[vault]),
        NameError::CantSignForOthers(_)
    ));
    // It can still change itself
    chain.run(set_payload(vault, 1), &[vault]);

    // A name that is marked by a thief can still sign for the thief's name
    let a = chain.register_key();
    let b = chain.protected(None, &[a]);
    let c = chain.register_key();
    chain.run(
        NameOp::SetFirstFriends {
            id: id(a),
            friends: vec![Friend {
                id: id(b),
                units: 20,
            }],
            vault: None,
        },
        &[a, b],
    );
    chain.run(mark(b, a), &[a]);
    chain.run(mark(a, b), &[b]);
    assert!(chain.try_run(change_units(c, b, Some(5)), &[c, b]).is_err());
}

#[test]
fn multisig() {
    let mut chain = Chain::new();
    let members = [(); 3].map(|()| chain.register_key());
    let [m1, m2, m3] = members;
    let team =
        chain.register(setup(group(GroupKind::TwoOfThree, &members)), &[]);
    assert!(matches!(
        chain.fails(set_payload(team, 1), &[m1, team]),
        NameError::GroupNotApproved { approved: 1, .. }
    ));
    // Members have to be approved first
    assert!(
        chain
            .try_run(set_payload(team, 1), &[team, m1, m2])
            .is_err()
    );
    chain.run(set_payload(team, 1), &[m1, m3, team]);

    // Groups inside groups
    let outer =
        chain.register(setup(group(GroupKind::TwoOfTwo, &[team, m1])), &[]);
    assert!(chain.try_run(set_payload(outer, 1), &[m1, outer]).is_err());
    chain.run(set_payload(outer, 1), &[m1, m2, team, outer]);

    // Two members replace the third
    let m4 = chain.register_key();
    let owner = group(GroupKind::TwoOfThree, &[m1, m2, m4]);
    chain.run(
        NameOp::ChangeOwner {
            id: id(team),
            owner: owner.clone(),
            with_vault: false,
        },
        &[m1, m2, team],
    );
    assert_eq!(chain.row(team).owner(), Some(owner));
    assert!(
        chain
            .try_run(set_payload(team, 2), &[m1, m3, team])
            .is_err()
    );
    // A group can only spend its coins together
    let coin = chain.coin(CoinOwner::spending(id(team)), COIN);
    let mut tx = Transaction::new(vec![coin].into(), vec![].into());
    tx.approvals = vec![id(m1), id(team)];
    assert!(chain.try_block(vec![tx.clone()]).is_err());
    tx.approvals = vec![id(m1), id(m4), id(team)];
    chain.block(vec![tx]);
}

#[test]
fn selling() {
    let mut chain = Chain::new();
    let friend = chain.register_key();
    let alice = chain.protected(None, &[friend]);
    let buyer = chain.new_key();
    let sell = NameOp::Sell {
        id: id(alice),
        setup: setup(buyer.clone()),
    };
    assert!(matches!(
        chain.fails(sell.clone(), &[alice]),
        NameError::NotUnlocked(_)
    ));
    chain.run(unlock(alice, false), &[alice]);
    chain.wait(MONTH);
    assert!(chain.try_run(sell.clone(), &[friend]).is_err());
    chain.run(sell, &[alice]);
    let row = chain.row(alice);
    assert_eq!(row.owner(), Some(buyer));
    assert!(row.friends().is_empty());
    assert_eq!(row.status.state, StoredState::Unlocked);
}

#[test]
fn changing_names() {
    let mut chain = Chain::new();
    let alice = chain.register_key();
    let old_hash = chain.row(alice).name_hash;
    let rename = |chain: &mut Chain, name: &str, nonce| {
        let (outpoint, name) = chain.reserve(name, nonce);
        let op = NameOp::ChangeName {
            id: id(alice),
            name,
        };
        let mut tx = chain.op(op, &[alice]);
        tx.inputs.push(outpoint);
        tx
    };
    let rival = chain.reserve("second", 9);
    let late = chain.reserve("second", 10);
    let tx = rename(&mut chain, "second", 1);
    chain.block(vec![tx]);
    // A newer reservation can't take the name, but an older one can
    let mut later = chain.reserve("second", 11);
    let owner = chain.new_key();
    let tx = chain.register_tx(later, setup(owner.clone()), &[]);
    assert!(chain.try_block(vec![tx]).is_err());
    let tx = chain.register_tx(rival, setup(owner.clone()), &[]);
    chain.block(vec![tx]);
    assert!(chain.side(alice).pending.is_empty());
    assert_eq!(chain.last_id(), alice + 1);
    let tx = chain.register_tx(late, setup(owner.clone()), &[]);
    assert!(chain.try_block(vec![tx]).is_err());

    let tx = rename(&mut chain, "third", 1);
    chain.block(vec![tx]);
    later = chain.reserve("third", 2);
    chain.wait(FROZEN - 10);
    let tx = chain.register_tx(later, setup(owner.clone()), &[]);
    assert!(matches!(
        chain.try_block(vec![tx]),
        Err(Error::BitName(NameError::ReservationNotOlder(_)))
    ));
    chain.wait(MONTH);
    assert_eq!(chain.row(alice).name_hash, name_hash("third"));
    let previous = chain.last_id();
    assert_eq!(chain.row(previous).renamed_to(), Some(id(alice)));
    assert_eq!(chain.row(previous).name_hash, old_hash);
    // Nobody can register the previous name, or pay it
    let reservation = chain.reserve("name1", 3);
    let tx = chain.register_tx(reservation, setup(owner.clone()), &[]);
    assert!(matches!(
        chain.try_block(vec![tx]),
        Err(Error::BitName(NameError::AlreadyRegistered(_)))
    ));
    let mut tx = chain.tx();
    tx.outputs =
        vec![bitcoin_output(CoinOwner::spending(id(previous)), 1)].into();
    assert!(chain.try_block(vec![tx]).is_err());

    // The next change has to wait
    let tx = rename(&mut chain, "fourth", 1);
    assert!(matches!(
        chain.try_block(vec![tx]),
        Err(Error::BitName(NameError::NameChangedRecently))
    ));
    chain.wait(constants::MIN_NAME_CHANGE_GAP - MONTH);
    let tx = rename(&mut chain, "fourth", 2);
    chain.block(vec![tx]);
    chain.wait(MONTH);
    assert_eq!(chain.row(alice).name_hash, name_hash("fourth"));
    // It reuses the row, which releases the oldest name
    assert_eq!(chain.row(previous).name_hash, name_hash("third"));
    let reservation = chain.reserve("name1", 4);
    let tx = chain.register_tx(reservation, setup(owner), &[]);
    chain.block(vec![tx]);
    assert_eq!(chain.last_id(), previous + 1);
}

#[test]
fn special_names() {
    let mut chain = Chain::new();
    // Release a Pre-Registered name
    let owner = chain.new_key();
    let release = NameOp::Release {
        id: id(12),
        owner: owner.clone(),
    };
    assert!(chain.try_run(release.clone(), &[3, 2]).is_err());
    assert!(chain.try_run(set_payload(12, 1), &[3, 4, 2]).is_err());
    chain.run(release.clone(), &[3, 4, 2]);
    assert_eq!(chain.row(12).owner(), Some(owner));
    assert_eq!(chain.stored(12), StoredState::Unlocked);
    assert!(chain.try_run(release, &[3, 4, 2]).is_err());

    // The superkey can assign names, and take them back
    let friend = chain.register_key();
    let owner = chain.new_key();
    let assign = |plain_name: &str, setup| NameOp::AssignIcann {
        plain_name: plain_name.to_owned(),
        setup,
    };
    let with_friend = NameSetup {
        friends: vec![Friend {
            id: id(friend),
            units: 20,
        }],
        ..setup(owner.clone())
    };
    let op = assign("example-name.com", with_friend);
    assert!(chain.try_run(op.clone(), &[4, 5, 1]).is_err());
    chain.run(op, &[4, 5, 1, friend]);
    let site = chain.last_id();
    chain.run(set_payload(site, 1), &[site]);
    let new_owner = chain.new_key();
    let op = assign("example-name.com", setup(new_owner.clone()));
    assert!(chain.try_run(op.clone(), &[site]).is_err());
    chain.run(op, &[4, 5, 1]);
    let row = chain.row(site);
    assert_eq!(row.owner(), Some(new_owner));
    assert!(row.friends().is_empty() && row.status.icann);
    assert_eq!(row.payload_hash, Hash::default());
    assert_eq!(row.status.state, StoredState::Locked);
    for name in ["example", "example.p2p", "Example.com"] {
        let op = assign(name, setup(owner.clone()));
        assert!(chain.try_run(op, &[4, 5, 1]).is_err());
    }
    // Admin names stay locked
    assert!(matches!(
        chain.fails(unlock(3, false), &[3]),
        NameError::AdminName
    ));
}

#[test]
fn spending_coins() {
    let mut chain = Chain::new();
    let (alice, bob) = (chain.register_key(), chain.register_key());
    let coin = chain.coin(CoinOwner::spending(id(alice)), COIN);
    let mut tx = Transaction::new(
        vec![coin].into(),
        vec![bitcoin_output(CoinOwner::spending(id(bob)), COIN)].into(),
    );
    tx.approvals = vec![id(bob)];
    assert!(chain.try_block(vec![tx.clone()]).is_err());
    tx.approvals = vec![id(alice)];
    chain.block(vec![tx.clone()]);
    // Only registered names can be paid
    let coin = chain.coin(CoinOwner::spending(id(alice)), COIN);
    tx.inputs = vec![coin].into();
    for owner in [id(12), id(9_999)] {
        for version in [CoinVersion::Spending, CoinVersion::Savings] {
            tx.outputs =
                vec![bitcoin_output(CoinOwner::Name { id: owner, version }, 1)]
                    .into();
            assert!(chain.try_block(vec![tx.clone()]).is_err());
        }
    }
    // Nobody can create a coin that looks like an announced withdrawal
    let version = CoinVersion::WithdrawalWaiting {
        destinations_hash: [0; 32],
    };
    let owner = CoinOwner::Name {
        id: id(alice),
        version,
    };
    tx.outputs = vec![bitcoin_output(owner, 1)].into();
    assert!(matches!(
        chain.try_block(vec![tx]),
        Err(Error::BitName(NameError::InvalidWaitingOutput))
    ));
}

/// Announce a withdrawal of all but 100 sats
fn announce(
    chain: &mut Chain,
    n: u32,
    destinations: &[Output],
) -> (Transaction, OutPoint) {
    let savings = chain.coin(CoinOwner::savings(id(n)), COIN);
    let op = NameOp::AnnounceWithdrawal {
        id: id(n),
        destinations: destinations.to_vec(),
    };
    let mut tx = chain.op(op, &[n]);
    tx.inputs.push(savings);
    let waiting = CoinOwner::Name {
        id: id(n),
        version: CoinVersion::WithdrawalWaiting {
            destinations_hash: destinations_hash(destinations),
        },
    };
    tx.outputs = vec![
        bitcoin_output(waiting, COIN - 100),
        bitcoin_output(CoinOwner::savings(id(n)), 100),
    ]
    .into();
    let outpoint = OutPoint::Regular {
        txid: tx.txid(),
        vout: 0,
    };
    (tx, outpoint)
}

#[test]
fn savings() {
    let mut chain = Chain::new();
    let vault = chain.register_key();
    let friend = chain.register_key();
    let alice = chain.protected(Some(vault), &[friend]);
    let dest = bitcoin_output(chain.address(), COIN - 100);

    // The live key alone can't take savings, not even as a fee
    let coin = chain.coin(CoinOwner::savings(id(alice)), COIN);
    for output in [
        dest.clone(),
        bitcoin_output(CoinOwner::spending(id(alice)), COIN),
        bitcoin_output(CoinOwner::savings(id(friend)), COIN),
        bitcoin_output(CoinOwner::savings(id(alice)), COIN - 1),
    ] {
        let mut tx = Transaction::new(vec![coin].into(), vec![output].into());
        tx.approvals = vec![id(alice)];
        assert!(matches!(
            chain.try_block(vec![tx]),
            Err(Error::BitName(NameError::SavingsMustWait { .. }))
        ));
    }
    // Together with the deepest vault it can
    let mut tx = Transaction::new(vec![coin].into(), vec![dest.clone()].into());
    tx.approvals = vec![id(alice), id(vault)];
    chain.block(vec![tx]);

    // Announce, wait and complete
    let (mut tx, waiting) =
        announce(&mut chain, alice, std::slice::from_ref(&dest));
    chain.block(vec![tx.clone()]);
    let complete = |chain: &mut Chain, waiting, output: &Output| {
        let op = NameOp::CompleteWithdrawal {
            id: id(alice),
            n_destinations: 1,
        };
        let mut tx = chain.op(op, &[]);
        tx.inputs.push(waiting);
        tx.outputs = vec![output.clone()].into();
        tx
    };
    let early = complete(&mut chain, waiting, &dest);
    chain.main_height += MONTH - 1;
    assert!(matches!(
        chain.try_block(vec![early.clone()]),
        Err(Error::BitName(NameError::WithdrawalNotReady(_)))
    ));
    chain.main_height += 1;
    let wrong = bitcoin_output(Address::ALL_ZEROS, COIN - 100);
    let wrong = complete(&mut chain, waiting, &wrong);
    assert!(matches!(
        chain.try_block(vec![wrong]),
        Err(Error::BitName(NameError::WrongDestinations))
    ));
    chain.block(vec![early]);
    assert!(chain.dump()["name_waiting_withdrawals"].is_empty());

    // The first output must match the announcement
    (tx, _) = announce(&mut chain, alice, std::slice::from_ref(&dest));
    tx.outputs = vec![dest.clone()].into();
    assert!(chain.try_block(vec![tx]).is_err());

    // The vault can cancel
    let (tx, waiting) =
        announce(&mut chain, alice, std::slice::from_ref(&dest));
    chain.block(vec![tx]);
    let mut tx =
        chain.op(NameOp::CancelWithdrawal { id: id(alice) }, &[friend]);
    tx.inputs.push(waiting);
    tx.outputs =
        vec![bitcoin_output(CoinOwner::savings(id(alice)), COIN - 100)].into();
    assert!(chain.try_block(vec![tx.clone()]).is_err());
    tx.approvals = vec![id(vault)];
    let mut steal = tx.clone();
    steal.outputs = vec![dest.clone()].into();
    assert!(chain.try_block(vec![steal]).is_err());
    chain.block(vec![tx]);

    // A recovery extends the wait to 60 days
    let owner = chain.new_key();
    let (tx, waiting) =
        announce(&mut chain, alice, std::slice::from_ref(&dest));
    chain.block(vec![tx]);
    chain.wait(20 * DAY);
    chain.run(sign_recovery(alice, friend, &owner), &[friend]);
    chain.wait(10 * DAY);
    let tx = complete(&mut chain, waiting, &dest);
    assert!(chain.try_block(vec![tx.clone()]).is_err());
    chain.wait(30 * DAY - 1);
    assert!(chain.try_block(vec![tx.clone()]).is_err());
    chain.main_height += 1;
    chain.block(vec![tx]);

    // A new live key cancels it, and so does waiting too long
    let (tx, waiting) =
        announce(&mut chain, alice, std::slice::from_ref(&dest));
    chain.block(vec![tx]);
    chain.run(
        NameOp::VaultReset {
            id: id(alice),
            owner,
        },
        &[vault],
    );
    assert!(chain.dump()["name_waiting_withdrawals"].is_empty());
    chain.wait(MONTH);
    let tx = complete(&mut chain, waiting, &dest);
    assert!(chain.try_block(vec![tx]).is_err());
    let (tx, waiting) =
        announce(&mut chain, alice, std::slice::from_ref(&dest));
    chain.block(vec![tx]);
    chain.wait(2 * MONTH + 1);
    assert!(chain.dump()["name_waiting_withdrawals"].is_empty());
    // It counts as savings again
    let mut tx = Transaction::new(
        vec![waiting].into(),
        vec![bitcoin_output(CoinOwner::savings(id(alice)), COIN - 100)].into(),
    );
    tx.approvals = vec![id(alice)];
    chain.block(vec![tx]);
}
