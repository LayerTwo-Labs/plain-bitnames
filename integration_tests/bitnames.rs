//! Test BitNames between two nodes, and assignments by the ICANN Superkey

use std::time::Duration;

use bip300301_enforcer_integration_tests::{
    integration_test::{
        activate_sidechain, deposit, fund_enforcer, propose_sidechain,
        wait_for_wallet_sync,
    },
    mine,
    setup::{
        Mode, Network, PostSetup as EnforcerPostSetup,
        PreSetup as EnforcerPreSetup, SetupOpts as EnforcerSetupOpts,
        Sidechain as _,
    },
    util::{AsyncTrial, TestFailureCollector, TestFileRegistry},
};
use bip300301_enforcer_lib::proto::mainchain::{
    AckAllProposalsPolicy, WithdrawalBundlePolicy,
};
use futures::{
    FutureExt as _, StreamExt as _, channel::mpsc, future::BoxFuture,
};
use jsonrpsee::http_client::HttpClient;
use plain_bitnames::types::{
    BitNameSeqId, PublicKey, Txid, authorization, constants,
    name::{
        NameOp, NameRef, NameSetup, NameState, Owner, PayloadFields,
        start::regtest_admin_signing_key,
    },
    transaction::{NameSignature, outpoint::DEPOSIT_MATURITY},
    wallet::NameRole,
};
use plain_bitnames_app_rpc_api::{
    names::{Control, Payment, SendResult},
    node::{PrivateRpcClient as _, RpcClient as _},
    wallet::RpcClient as _,
};
use tokio::time::sleep;
use tracing::Instrument as _;

use crate::{
    setup::{Init, PostSetup},
    util::BinPaths,
};

const DEPOSIT_AMOUNT: bitcoin::Amount = bitcoin::Amount::from_sat(21_000_000);
const DEPOSIT_FEE: bitcoin::Amount = bitcoin::Amount::from_sat(1_000_000);
const TX_FEE: u64 = 1_000;

struct Nodes {
    alice: PostSetup,
    bob: PostSetup,
}

/// Mainchain blocks without sidechain blocks, to make time pass
async fn wait_main_blocks(
    enforcer: &mut EnforcerPostSetup,
    blocks: u32,
) -> anyhow::Result<()> {
    tracing::info!("Mining {blocks} mainchain blocks");
    let policy = mine::MiningPolicy {
        ack: AckAllProposalsPolicy::ACK_ALL_PROPOSALS_POLICY_ALL,
        bundle: WithdrawalBundlePolicy::WITHDRAWAL_BUNDLE_POLICY_ALL,
    };
    mine::mine::<PostSetup>(enforcer, blocks, policy).await?;
    Ok(())
}

/// Retry until `f` returns `Some`
async fn wait_for<T>(
    what: &str,
    mut f: impl AsyncFnMut() -> anyhow::Result<Option<T>>,
) -> anyhow::Result<T> {
    for _ in 0..100 {
        if let Some(value) = f().await? {
            return Ok(value);
        }
        sleep(Duration::from_millis(200)).await;
    }
    anyhow::bail!("timed out: {what}")
}

impl Nodes {
    /// Mine a block on Alice's node, and wait for Bob's node to follow
    async fn mine(
        &self,
        enforcer: &mut EnforcerPostSetup,
        blocks: u32,
    ) -> anyhow::Result<()> {
        self.alice.bmm(enforcer, blocks).await?;
        let tip = self
            .alice
            .rpc_client
            .get_best_sidechain_block_hash()
            .await?;
        wait_for("both nodes have the same tip", async || {
            let bob_tip =
                self.bob.rpc_client.get_best_sidechain_block_hash().await?;
            Ok((bob_tip == tip).then_some(()))
        })
        .await?;
        // The wallets update after the node
        sleep(Duration::from_secs(1)).await;
        Ok(())
    }

    /// Wait for a transaction of Bob to reach Alice's node, and mine it
    async fn mine_tx(
        &self,
        enforcer: &mut EnforcerPostSetup,
        txid: Txid,
    ) -> anyhow::Result<()> {
        wait_for("Alice's node has the transaction", async || {
            Ok(self.alice.rpc_client.get_transaction(txid).await?)
        })
        .await?;
        self.mine(enforcer, 1).await?;
        for node in [&self.alice, &self.bob] {
            let info = node.rpc_client.get_transaction(txid).await?;
            anyhow::ensure!(
                info.is_some_and(|info| info.block_hash.is_some()),
                "transaction {txid} wasn't mined"
            );
        }
        Ok(())
    }
}

fn sent(res: SendResult) -> anyhow::Result<Txid> {
    match res {
        SendResult::Sent { txid } => Ok(txid),
        res => anyhow::bail!("expected a complete transaction, got {res:?}"),
    }
}

fn name(name: &str) -> NameRef {
    NameRef::Name(name.to_owned())
}

async fn setup_enforcer(
    bin_paths: &BinPaths,
    res_tx: &mpsc::UnboundedSender<anyhow::Result<()>>,
) -> anyhow::Result<EnforcerPostSetup> {
    let pre_setup = EnforcerPreSetup::new(&bin_paths.others, Network::Regtest)?;
    let setup_opts: EnforcerSetupOpts = Default::default();
    let mut enforcer = pre_setup
        .setup(Mode::Mempool, setup_opts, res_tx.clone())
        .await?;
    propose_sidechain::<PostSetup>(&mut enforcer).await?;
    activate_sidechain::<PostSetup>(&mut enforcer).await?;
    fund_enforcer::<PostSetup>(&mut enforcer).await?;
    Ok(enforcer)
}

async fn setup_node(
    bin_paths: &BinPaths,
    enforcer: &EnforcerPostSetup,
    res_tx: &mpsc::UnboundedSender<anyhow::Result<()>>,
    suffix: &str,
) -> anyhow::Result<PostSetup> {
    let init = Init {
        data_dir_suffix: Some(suffix.to_owned()),
        ..Init::new(bin_paths.bitnames()?.clone())
    };
    Ok(PostSetup::setup(init, enforcer, res_tx.clone()).await?)
}

async fn register(
    rpc: &HttpClient,
    nodes: &Nodes,
    enforcer: &mut EnforcerPostSetup,
    plain_name: &str,
    payload: PayloadFields,
    control: Control,
) -> anyhow::Result<BitNameSeqId> {
    tracing::info!("Registering {plain_name}");
    let txid = rpc
        .reserve_bitname(plain_name.to_owned(), Some(TX_FEE))
        .await?;
    nodes.mine_tx(enforcer, txid).await?;
    let res = rpc
        .register_bitname(
            plain_name.to_owned(),
            Some(payload),
            Some(control),
            Some(TX_FEE),
        )
        .await?;
    // A vault has to agree
    let res = match res {
        SendResult::NeedsSignatures { transaction, .. } => {
            nodes
                .alice
                .rpc_client
                .sign_partial_transaction(transaction, None)
                .await?
        }
        res => res,
    };
    nodes.mine_tx(enforcer, sent(res)?).await?;
    rpc.bitname_id(name(plain_name))
        .await?
        .ok_or_else(|| anyhow::anyhow!("{plain_name} wasn't registered"))
}

async fn bitnames_task(
    bin_paths: BinPaths,
    res_tx: mpsc::UnboundedSender<anyhow::Result<()>>,
) -> anyhow::Result<()> {
    let mut enforcer = setup_enforcer(&bin_paths, &res_tx).await?;
    let mut nodes = Nodes {
        alice: setup_node(&bin_paths, &enforcer, &res_tx, "alice").await?,
        bob: setup_node(&bin_paths, &enforcer, &res_tx, "bob").await?,
    };
    nodes
        .bob
        .rpc_client
        .connect_peer(nodes.alice.net_addr().into())
        .await?;
    for node in [&mut nodes.alice, &mut nodes.bob] {
        let address = node.get_deposit_address().await?;
        deposit(&mut enforcer, node, &address, DEPOSIT_AMOUNT, DEPOSIT_FEE)
            .await?;
        wait_for_wallet_sync(&mut enforcer).await?;
    }
    nodes.mine(&mut enforcer, DEPOSIT_MATURITY).await?;
    let alice = &nodes.alice.rpc_client;
    let bob = &nodes.bob.rpc_client;

    // Bob's node learns the plaintext name and the payload from Alice's node
    let payload = PayloadFields {
        paymail_fee_sats: Some(5_000),
        greeting: Some("hello from alice".to_owned()),
        ..PayloadFields::default()
    };
    let id = register(
        alice,
        &nodes,
        &mut enforcer,
        "alice.bit",
        payload.clone(),
        Control::default(),
    )
    .await?;
    let details = wait_for("Bob's node has the payload", async || {
        let details = bob.bitname(name("alice")).await?;
        Ok(details.payload.is_some().then_some(details))
    })
    .await?;
    anyhow::ensure!(details.payload == Some(payload));
    anyhow::ensure!(details.info.plain_name.as_deref() == Some("alice"));
    anyhow::ensure!(details.info.row.id == id);
    anyhow::ensure!(details.info.states.contains(&NameState::New));
    anyhow::ensure!(details.onion.is_some());
    // Every BitName ending means the same name
    for other in ["alice.p2p", "Alice.ecash"] {
        anyhow::ensure!(bob.bitname_id(name(other)).await? == Some(id));
        let res = bob.reserve_bitname(other.to_owned(), Some(TX_FEE)).await;
        anyhow::ensure!(res.is_err(), "{other} is taken: {res:?}");
    }
    anyhow::ensure!(bob.bitname_id(name("alice.bob")).await?.is_none());

    tracing::info!("Checking PayMail");
    let txid = bob
        .send_paymail(name("alice"), "hi!".to_owned(), None, TX_FEE)
        .await?;
    nodes.mine_tx(&mut enforcer, txid).await?;
    let paymail = alice.get_paymail().await?;
    anyhow::ensure!(paymail.len() == 1, "expected 1 message: {paymail:?}");
    anyhow::ensure!(paymail[0].message.as_deref() == Some("hi!"));
    anyhow::ensure!(paymail[0].value_sats == 5_000);
    anyhow::ensure!(paymail[0].height.is_some());
    anyhow::ensure!(bob.get_paymail().await?.is_empty());

    tracing::info!("Checking coins that a BitName holds");
    let txid = bob
        .create_transfer("alice".parse()?, 100_000, TX_FEE, None)
        .await?;
    nodes.mine_tx(&mut enforcer, txid).await?;
    let details = alice.bitname(name("alice")).await?;
    anyhow::ensure!(details.spending_sats == 105_000);
    let bob_address = bob.get_new_address().await?;
    let payment = Payment {
        dest: bob_address.into(),
        value_sats: 104_000,
    };
    let res = alice
        .spend_bitname_coins(
            name("alice"),
            false,
            vec![payment.clone()],
            TX_FEE,
            None,
        )
        .await?;
    nodes.mine_tx(&mut enforcer, sent(res)?).await?;
    let details = bob.bitname(name("alice")).await?;
    anyhow::ensure!(details.spending_sats == 1_000);
    let received = bob.get_utxos([bob_address].into()).await?;
    anyhow::ensure!(received.len() == 1);
    // Bob can't spend Alice's coins
    let res = bob
        .spend_bitname_coins(
            name("alice"),
            false,
            vec![Payment {
                value_sats: 500,
                ..payment
            }],
            TX_FEE,
            None,
        )
        .await?;
    let SendResult::NeedsSignatures { missing, .. } = res else {
        anyhow::bail!("Alice should have to sign: {res:?}");
    };
    anyhow::ensure!(missing.len() == 1 && missing[0].id == id);

    // An older reservation can still claim the name, so it can't be sold yet
    let pay_to = alice.get_new_address().await?;
    let res = bob
        .buy_bitname(name("alice"), 1_000_000, pay_to.into(), None, TX_FEE)
        .await;
    anyhow::ensure!(res.is_err(), "a frozen name can't be sold: {res:?}");
    wait_main_blocks(&mut enforcer, constants::MAX_RESERVATION_AGE).await?;
    nodes.mine(&mut enforcer, 1).await?;

    tracing::info!("Selling alice to Bob");
    let res = bob
        .buy_bitname(name("alice"), 1_000_000, pay_to.into(), None, TX_FEE)
        .await?;
    let SendResult::NeedsSignatures { transaction, .. } = res else {
        anyhow::bail!("the seller should have to sign: {res:?}");
    };
    let review = alice.review_transaction(transaction.clone()).await?;
    anyhow::ensure!(review.wallet_change_sats == 1_000_000, "{review:?}");
    anyhow::ensure!(review.fee_sats == TX_FEE, "{review:?}");
    anyhow::ensure!(review.would_sign.len() == 1, "{review:?}");
    let res = alice.sign_partial_transaction(transaction, None).await?;
    nodes.mine_tx(&mut enforcer, sent(res)?).await?;
    anyhow::ensure!(alice.my_bitnames().await?.is_empty());
    let my_names = bob.my_bitnames().await?;
    anyhow::ensure!(my_names.len() == 1);
    anyhow::ensure!(my_names[0].role == NameRole::Owner);
    anyhow::ensure!(my_names[0].details.info.row.id == id);
    // Its coins went with it
    anyhow::ensure!(my_names[0].details.spending_sats == 1_000);

    // A name can only be a vault once its registration can't be contested
    let guard = register(
        alice,
        &nodes,
        &mut enforcer,
        "guard",
        PayloadFields::default(),
        Control::default(),
    )
    .await?;
    wait_main_blocks(&mut enforcer, constants::MAX_RESERVATION_AGE).await?;
    let safe = register(
        bob,
        &nodes,
        &mut enforcer,
        "safe",
        PayloadFields::default(),
        Control {
            vault: Some(guard),
            ..Control::default()
        },
    )
    .await?;
    let roles: Vec<_> = alice
        .my_bitnames()
        .await?
        .into_iter()
        .map(|name| (name.details.info.row.id, name.role))
        .collect();
    anyhow::ensure!(
        roles == [(guard, NameRole::Owner), (safe, NameRole::VaultOrFriend)],
        "{roles:?}"
    );
    // The contest over the new name has to end too
    wait_main_blocks(&mut enforcer, constants::MAX_RESERVATION_AGE).await?;
    nodes.mine(&mut enforcer, 1).await?;

    tracing::info!("Withdrawing from savings");
    let txid = bob
        .create_transfer("safe (savings)".parse()?, 200_000, TX_FEE, None)
        .await?;
    nodes.mine_tx(&mut enforcer, txid).await?;
    let payment = Payment {
        dest: bob.get_new_address().await?.into(),
        value_sats: 150_000,
    };
    let withdraw = async || {
        bob.spend_bitname_coins(
            name("safe"),
            true,
            vec![payment.clone()],
            TX_FEE,
            None,
        )
        .await
    };
    nodes
        .mine_tx(&mut enforcer, sent(withdraw().await?)?)
        .await?;
    let details = alice.bitname(name("safe")).await?;
    anyhow::ensure!(details.savings_sats == 200_000);
    anyhow::ensure!(details.waiting_withdrawals.len() == 1);
    let alerts = alice.bitname_alerts().await?;
    anyhow::ensure!(
        alerts
            .iter()
            .any(|alert| alert.urgent && alert.name.id == safe),
        "the vault should be warned: {alerts:?}"
    );
    // It is too early to complete it
    let outpoint = details.waiting_withdrawals[0].outpoint;
    anyhow::ensure!(
        bob.complete_savings_withdrawal(outpoint, TX_FEE)
            .await
            .is_err()
    );
    // The vault can cancel it without the owner
    let res = alice
        .cancel_savings_withdrawal(name("safe"), TX_FEE)
        .await?;
    nodes.mine_tx(&mut enforcer, sent(res)?).await?;
    let details = bob.bitname(name("safe")).await?;
    anyhow::ensure!(details.savings_sats == 200_000);
    anyhow::ensure!(details.waiting_withdrawals.is_empty());

    tracing::info!("Replacing the owner with the vault");
    let new_key = alice.get_new_xpubkey().await?.pubkey;
    let op = NameOp::ChangeOwner {
        id: safe,
        owner: Owner::Key(new_key),
        with_vault: true,
    };
    let res = bob.bitname_op(op, TX_FEE).await?;
    let SendResult::NeedsSignatures {
        missing,
        transaction,
        ..
    } = res
    else {
        anyhow::bail!("the vault should have to sign: {res:?}");
    };
    anyhow::ensure!(missing.len() == 1 && missing[0].id == guard);
    let res = alice.sign_partial_transaction(transaction, None).await?;
    nodes.mine_tx(&mut enforcer, sent(res)?).await?;
    let details = bob.bitname(name("safe")).await?;
    anyhow::ensure!(details.info.row.owner == Some(Owner::Key(new_key)));

    cleanup(enforcer, vec![nodes.alice, nodes.bob]).await
}

async fn icann_task(
    bin_paths: BinPaths,
    res_tx: mpsc::UnboundedSender<anyhow::Result<()>>,
) -> anyhow::Result<()> {
    const SQUATTED: &str = "squatted.com";
    let mut enforcer = setup_enforcer(&bin_paths, &res_tx).await?;
    let mut node = setup_node(&bin_paths, &enforcer, &res_tx, "icann").await?;
    let address = node.get_deposit_address().await?;
    deposit(
        &mut enforcer,
        &mut node,
        &address,
        DEPOSIT_AMOUNT,
        DEPOSIT_FEE,
    )
    .await?;
    node.bmm(&mut enforcer, DEPOSIT_MATURITY).await?;
    let rpc = &node.rpc_client;

    let _txid = rpc.reserve_bitname(SQUATTED.to_owned(), None).await?;
    node.bmm_single(&mut enforcer).await?;
    let payload = PayloadFields {
        greeting: Some("mine".to_owned()),
        ..PayloadFields::default()
    };
    let res = rpc
        .register_bitname(SQUATTED.to_owned(), Some(payload), None, None)
        .await?;
    let _txid = sent(res)?;
    node.bmm_single(&mut enforcer).await?;
    let squatted = rpc.bitname(name(SQUATTED)).await?;
    anyhow::ensure!(squatted.info.states.contains(&NameState::IcannFormatted));

    let assign = async |plain_name: &str| {
        let key = rpc.get_new_xpubkey().await?.pubkey;
        let op = NameOp::AssignIcann {
            plain_name: plain_name.to_owned(),
            setup: NameSetup::key(key),
        };
        let res = rpc.bitname_op(op, TX_FEE).await?;
        let SendResult::NeedsSignatures {
            missing,
            mut transaction,
            ..
        } = res
        else {
            anyhow::bail!("the ICANN Superkey should have to sign: {res:?}");
        };
        // The ICANN Superkey is a 2-of-3 group
        anyhow::ensure!(missing.len() == 2, "{missing:?}");
        let unsigned = transaction.clone();
        for member in missing {
            let signing_key = regtest_admin_signing_key(member.id);
            let signature = authorization::sign_tx(
                rand::rng(),
                &signing_key,
                &transaction.transaction,
            )?;
            transaction.name_signatures.push(NameSignature {
                key: PublicKey::from_secret_key(&signing_key.to_scalar()),
                signature,
            });
        }
        Ok((Owner::Key(key), unsigned, transaction))
    };
    tracing::info!("Assigning {SQUATTED}");
    let (owner, unsigned, signed) = assign(SQUATTED).await?;
    let res = rpc.sign_partial_transaction(unsigned, None).await?;
    anyhow::ensure!(
        matches!(res, SendResult::NeedsSignatures { .. }),
        "a wallet without the Superkey can't assign: {res:?}"
    );
    let _txid = sent(rpc.sign_partial_transaction(signed, None).await?)?;
    node.bmm_single(&mut enforcer).await?;
    let assigned = rpc.bitname(name(SQUATTED)).await?;
    anyhow::ensure!(assigned.info.row.id == squatted.info.row.id);
    anyhow::ensure!(assigned.info.row.owner == Some(owner));
    anyhow::ensure!(assigned.info.row.payload_hash == [0; 32]);

    let (owner, _, signed) = assign("fresh.org").await?;
    let _txid = sent(rpc.sign_partial_transaction(signed, None).await?)?;
    node.bmm_single(&mut enforcer).await?;
    let fresh = rpc.bitname(name("fresh.org")).await?;
    anyhow::ensure!(fresh.info.row.owner == Some(owner));

    tracing::info!("Undoing both assignments");
    for _ in 0..2 {
        let tip = rpc
            .get_best_sidechain_block_hash()
            .await?
            .ok_or_else(|| anyhow::anyhow!("missing sidechain tip"))?;
        rpc.invalidate_block(tip).await?;
    }
    anyhow::ensure!(rpc.bitname_id(name("fresh.org")).await?.is_none());
    let restored = rpc.bitname(name(SQUATTED)).await?;
    anyhow::ensure!(restored.info.row.owner == squatted.info.row.owner);
    anyhow::ensure!(restored.payload == squatted.payload);

    cleanup(enforcer, vec![node]).await
}

async fn cleanup(
    enforcer: EnforcerPostSetup,
    nodes: Vec<PostSetup>,
) -> anyhow::Result<()> {
    drop(nodes);
    drop(enforcer.tasks);
    // Wait for tasks to die
    sleep(Duration::from_secs(1)).await;
    enforcer.directories.base_dir.cleanup()?;
    Ok(())
}

/// Futures with async closures aren't `Send`, so this keeps them on one thread
async fn run<F, Fut>(bin_paths: BinPaths, task: F) -> anyhow::Result<()>
where
    F: FnOnce(BinPaths, mpsc::UnboundedSender<anyhow::Result<()>>) -> Fut
        + Send
        + 'static,
    Fut: Future<Output = anyhow::Result<()>>,
{
    let runtime = tokio::runtime::Handle::current();
    let span = tracing::Span::current();
    tokio::task::spawn_blocking(move || {
        let (res_tx, mut res_rx) = mpsc::unbounded();
        let task = task(bin_paths, res_tx).instrument(span);
        runtime.block_on(async move {
            tokio::select! {
                res = task => res,
                // A process that the test started has failed
                Some(res) = res_rx.next() => res,
            }
        })
    })
    .await?
}

pub fn bitnames_trial(
    bin_paths: BinPaths,
    file_registry: TestFileRegistry,
    failure_collector: TestFailureCollector,
) -> AsyncTrial<BoxFuture<'static, anyhow::Result<()>>> {
    AsyncTrial::new(
        "bitnames",
        run(bin_paths, bitnames_task).boxed(),
        file_registry,
        failure_collector,
    )
}

pub fn icann_trial(
    bin_paths: BinPaths,
    file_registry: TestFileRegistry,
    failure_collector: TestFailureCollector,
) -> AsyncTrial<BoxFuture<'static, anyhow::Result<()>>> {
    AsyncTrial::new(
        "assign_icann",
        run(bin_paths, icann_task).boxed(),
        file_registry,
        failure_collector,
    )
}
