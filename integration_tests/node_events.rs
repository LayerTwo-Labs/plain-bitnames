//! Test that a `subscribe_events` subscriber receives mempool and tip
//! changes, and that `list_mempool` and `get_block_index` agree with them

use std::time::Duration;

use bip300301_enforcer_integration_tests::{
    integration_test::{
        activate_sidechain, deposit, fund_enforcer, propose_sidechain,
    },
    setup::{
        Mode, Network, PreSetup as EnforcerPreSetup,
        SetupOpts as EnforcerSetupOpts, Sidechain as _,
    },
    util::{AbortOnDrop, AsyncTrial, TestFailureCollector, TestFileRegistry},
};
use bitcoin::Amount;
use futures::{
    FutureExt as _, StreamExt as _, channel::mpsc, future::BoxFuture,
};
use jsonrpsee::{core::client::Subscription, ws_client::WsClientBuilder};
use plain_bitnames::types::{
    NodeEvent, OutPoint, transaction::outpoint::DEPOSIT_MATURITY,
};
use plain_bitnames_app_rpc_api::{
    events::RpcClient as _, node::RpcClient as _, wallet::RpcClient as _,
};
use tokio::time::{sleep, timeout};
use tracing::Instrument as _;

use crate::{
    setup::{Init, PostSetup},
    util::BinPaths,
};

const DEPOSIT_AMOUNT: Amount = Amount::from_sat(21_000_000);
const DEPOSIT_FEE: Amount = Amount::from_sat(1_000_000);
const EVENT_TIMEOUT: Duration = Duration::from_secs(30);
const TRANSFER_AMOUNT: u64 = 1_000_000;
const TRANSFER_FEE: u64 = 1_000;

async fn next_event(
    events: &mut Subscription<NodeEvent>,
) -> anyhow::Result<NodeEvent> {
    let event = timeout(EVENT_TIMEOUT, events.next())
        .await?
        .ok_or_else(|| anyhow::anyhow!("the node closed the subscription"))??;
    Ok(event)
}

async fn node_events_task(
    bin_paths: BinPaths,
    res_tx: mpsc::UnboundedSender<anyhow::Result<()>>,
) -> anyhow::Result<()> {
    let mut enforcer_post_setup = {
        let enforcer_pre_setup =
            EnforcerPreSetup::new(&bin_paths.others, Network::Regtest)?;
        let setup_opts: EnforcerSetupOpts = Default::default();
        enforcer_pre_setup
            .setup(Mode::Mempool, setup_opts, res_tx.clone())
            .await?
    };
    let () = propose_sidechain::<PostSetup>(&mut enforcer_post_setup).await?;
    let () = activate_sidechain::<PostSetup>(&mut enforcer_post_setup).await?;
    let () = fund_enforcer::<PostSetup>(&mut enforcer_post_setup).await?;
    let mut sidechain = PostSetup::setup(
        Init::new(bin_paths.bitnames()?.clone()),
        &enforcer_post_setup,
        res_tx,
    )
    .await?;
    let deposit_address = sidechain.get_deposit_address().await?;
    let () = deposit(
        &mut enforcer_post_setup,
        &mut sidechain,
        &deposit_address,
        DEPOSIT_AMOUNT,
        DEPOSIT_FEE,
    )
    .await?;
    let () = sidechain
        .bmm(&mut enforcer_post_setup, DEPOSIT_MATURITY)
        .await?;
    tracing::info!("Deposited to sidechain successfully");

    let block_count = sidechain.rpc_client.getblockcount().await?;
    let mut deposits = Vec::new();
    for height in 0..block_count {
        let Some(block_hash) =
            sidechain.rpc_client.get_block_hash(height).await?
        else {
            anyhow::bail!("no block at height {height}");
        };
        let block_index =
            sidechain.rpc_client.get_block_index(block_hash).await?;
        deposits.extend(block_index.deposits);
    }
    let [deposit] = deposits.as_slice() else {
        anyhow::bail!("expected 1 deposit, found {}", deposits.len());
    };
    anyhow::ensure!(matches!(deposit.outpoint, OutPoint::Deposit(_)));
    tracing::info!("Found the deposit in the block index");

    let ws_client = WsClientBuilder::default()
        .build(format!(
            "ws://127.0.0.1:{}",
            sidechain.reserved_ports.rpc.port()
        ))
        .await?;
    let mut events = ws_client.subscribe_events().await?;

    let dest = sidechain.rpc_client.get_new_address().await?;
    let txid = sidechain
        .rpc_client
        .create_transfer(dest, TRANSFER_AMOUNT, TRANSFER_FEE, None)
        .await?;
    let NodeEvent::MempoolAdd { txid: added, tx } =
        next_event(&mut events).await?
    else {
        anyhow::bail!("expected MempoolAdd");
    };
    anyhow::ensure!(added == txid && tx.txid() == txid);
    let mempool = sidechain.rpc_client.list_mempool().await?;
    anyhow::ensure!(
        mempool.iter().map(|mempool_tx| mempool_tx.txid).eq([txid]),
        "expected only {txid} in the mempool"
    );
    tracing::info!(%txid, "Received the transfer as a mempool event");

    let () = sidechain.bmm_single(&mut enforcer_post_setup).await?;
    let (mut new_tip, mut removed) = (None, false);
    while !(new_tip.is_some() && removed) {
        match next_event(&mut events).await? {
            NodeEvent::NewTip { hash, height } => {
                anyhow::ensure!(height == block_count);
                new_tip = Some(hash);
            }
            NodeEvent::MempoolAdd { txid, .. } => {
                anyhow::bail!("unexpected MempoolAdd for {txid}")
            }
            NodeEvent::MempoolRemove { txid: removed_txid } => {
                anyhow::ensure!(removed_txid == txid);
                removed = true;
            }
        }
    }
    let Some(tip) = new_tip else {
        anyhow::bail!("expected NewTip");
    };
    let block_index = sidechain.rpc_client.get_block_index(tip).await?;
    anyhow::ensure!(
        block_index.txs.iter().map(|tx| tx.txid).eq([txid]),
        "expected only {txid} in the new tip"
    );
    anyhow::ensure!(sidechain.rpc_client.list_mempool().await?.is_empty());
    tracing::info!("Received the new tip and the mined transfer");

    drop(events);
    drop(ws_client);
    drop(sidechain);
    drop(enforcer_post_setup.tasks);
    // Wait for tasks to die
    sleep(Duration::from_secs(1)).await;
    enforcer_post_setup.directories.base_dir.cleanup()?;
    Ok(())
}

async fn node_events(bin_paths: BinPaths) -> anyhow::Result<()> {
    let (res_tx, mut res_rx) = mpsc::unbounded();
    let _test_task: AbortOnDrop<()> = tokio::task::spawn({
        let res_tx = res_tx.clone();
        async move {
            let res = node_events_task(bin_paths, res_tx.clone()).await;
            let _send_err: Result<(), _> = res_tx.unbounded_send(res);
        }
        .in_current_span()
    })
    .into();
    res_rx.next().await.ok_or_else(|| {
        anyhow::anyhow!("Unexpected end of test task result stream")
    })?
}

pub fn node_events_trial(
    bin_paths: BinPaths,
    file_registry: TestFileRegistry,
    failure_collector: TestFailureCollector,
) -> AsyncTrial<BoxFuture<'static, anyhow::Result<()>>> {
    AsyncTrial::new(
        "node_events",
        node_events(bin_paths).boxed(),
        file_registry,
        failure_collector,
    )
}
