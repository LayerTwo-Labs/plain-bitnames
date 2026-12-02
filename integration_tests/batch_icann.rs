//! Test batch ICANN BitName registration, implicit seizure, re-claim, and
//! rollback.

use std::time::Duration;

use bip300301_enforcer_integration_tests::{
    integration_test::{
        activate_sidechain, deposit, fund_enforcer, propose_sidechain,
    },
    setup::{
        Mode, Network, PostSetup as EnforcerPostSetup,
        PreSetup as EnforcerPreSetup, SetupOpts as EnforcerSetupOpts,
        Sidechain as _,
    },
    util::{AbortOnDrop, AsyncTrial, TestFailureCollector, TestFileRegistry},
};
use futures::{
    FutureExt as _, StreamExt as _, channel::mpsc, future::BoxFuture,
};
use plain_bitnames::types::{
    Address, AuthorizedTransaction, BatchIcannRegistrationData, BitName,
    BitNameDataUpdates, BitcoinOutputContent, FilledOutputContent, Hash,
    InPoint, MutableBitNameData, OutPoint, Output, OutputContent, Transaction,
    TxData, Txid, Update,
    authorization::{self, Dst, SigningKey},
    constants,
    nonempty::{NonEmpty, nonempty},
    transaction::outpoint::DEPOSIT_MATURITY,
};
use plain_bitnames_app_rpc_api::{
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
const TX_FEE: bitcoin::Amount = bitcoin::Amount::from_sat(1_000);

const SQUATTED_NAME: &str = "squatted.com";
const FRESH_NAME: &str = "fresh.org";

fn name_hash(plain_name: &str) -> BitName {
    BitName(Hash::from(blake3::hash(plain_name.as_bytes())))
}

fn build_batch_icann_tx(
    signing_key: &SigningKey,
    inputs: Vec<OutPoint>,
    extra_outputs: Vec<Output>,
    dests_and_names: NonEmpty<(Address, &str)>,
) -> Transaction {
    let mut outputs_vec = extra_outputs;
    let plain_names = dests_and_names.map(|(addr, name)| {
        outputs_vec.push(Output::new(addr, OutputContent::BitName));
        name.to_owned()
    });
    let inputs: plain_bitnames::types::transaction::Inputs<OutPoint> =
        inputs.into();
    let outputs: plain_bitnames::types::transaction::Outputs =
        outputs_vec.into();
    let msg_hash =
        BatchIcannRegistrationData::msg_hash(&inputs, &outputs, &plain_names);
    let signature = authorization::sign(
        rand::rng(),
        signing_key,
        Dst::Arbitrary,
        &msg_hash,
    );
    Transaction {
        inputs,
        outputs,
        memo: Vec::new(),
        data: Some(TxData::BatchIcann(BatchIcannRegistrationData {
            plain_names,
            signature: Box::new(signature),
        })),
    }
}

/// Wait briefly for the wallet task to observe `outpoint`.
async fn wait_for_wallet_utxo(
    rpc: &jsonrpsee::http_client::HttpClient,
    outpoint: OutPoint,
) -> anyhow::Result<()> {
    for _ in 0..20 {
        if rpc
            .my_utxos()
            .await?
            .iter()
            .any(|po| po.outpoint == outpoint)
        {
            return Ok(());
        }
        sleep(Duration::from_millis(100)).await;
    }
    anyhow::bail!("wallet did not observe UTXO {outpoint} in time")
}

/// Initial setup for the test
async fn setup(
    bin_paths: BinPaths,
    res_tx: mpsc::UnboundedSender<anyhow::Result<()>>,
) -> anyhow::Result<(EnforcerPostSetup, PostSetup)> {
    let enforcer_pre_setup =
        EnforcerPreSetup::new(&bin_paths.others, Network::Regtest)?;
    let mut enforcer_post_setup = {
        let setup_opts: EnforcerSetupOpts = Default::default();
        enforcer_pre_setup
            .setup(Mode::Mempool, setup_opts, res_tx.clone())
            .await?
    };
    let () = propose_sidechain::<PostSetup>(&mut enforcer_post_setup).await?;
    tracing::info!("Proposed sidechain successfully");
    let () = activate_sidechain::<PostSetup>(&mut enforcer_post_setup).await?;
    tracing::info!("Activated sidechain successfully");
    let () = fund_enforcer::<PostSetup>(&mut enforcer_post_setup).await?;
    let mut post_setup = PostSetup::setup(
        Init::new(bin_paths.bitnames()?.clone()),
        &enforcer_post_setup,
        res_tx,
    )
    .await?;
    let deposit_address = post_setup.get_deposit_address().await?;
    let () = deposit(
        &mut enforcer_post_setup,
        &mut post_setup,
        &deposit_address,
        DEPOSIT_AMOUNT,
        DEPOSIT_FEE,
    )
    .await?;
    tracing::info!("Deposited to sidechain successfully");
    // Mature the deposit UTXO so it can fund batch ICANN transactions.
    post_setup
        .bmm(&mut enforcer_post_setup, DEPOSIT_MATURITY)
        .await?;
    Ok((enforcer_post_setup, post_setup))
}

async fn batch_icann_task(
    bin_paths: BinPaths,
    res_tx: mpsc::UnboundedSender<anyhow::Result<()>>,
) -> anyhow::Result<()> {
    let (mut enforcer_post_setup, post_setup) =
        setup(bin_paths, res_tx.clone()).await?;
    let rpc = &post_setup.rpc_client;

    let squatted_hash = name_hash(SQUATTED_NAME);
    let fresh_hash = name_hash(FRESH_NAME);

    // 1. Reserve and register `squatted.com` with populated MutableBitNameData.
    tracing::info!("Reserving {SQUATTED_NAME}");
    let _: Txid = rpc.reserve_bitname(SQUATTED_NAME.to_owned()).await?;
    post_setup.bmm_single(&mut enforcer_post_setup).await?;

    let squatter_xpk = rpc.get_new_xpubkey().await?;
    let squatter_data = MutableBitNameData {
        commitment: Some([0xAB; 32]),
        paymail_fee_sats: Some(1_000),
        xpubkey: Some(squatter_xpk),
        ..Default::default()
    };
    tracing::info!("Registering {SQUATTED_NAME} with mutable data");
    let _: Txid = rpc
        .register_bitname(SQUATTED_NAME.to_owned(), Some(squatter_data.clone()))
        .await?;
    post_setup.bmm_single(&mut enforcer_post_setup).await?;

    let pre_seizure_data = rpc.bitname_data(squatted_hash).await?;
    anyhow::ensure!(pre_seizure_data.mutable_data == squatter_data);
    let squatter_seq_id = pre_seizure_data.seq_id;
    let squatter_outpoint = rpc
        .list_utxos()
        .await?
        .into_iter()
        .find_map(|po| {
            (po.output.content == FilledOutputContent::BitName(squatted_hash))
                .then_some(po.outpoint)
        })
        .ok_or_else(|| {
            anyhow::anyhow!("missing UTXO for registered {SQUATTED_NAME}")
        })?;

    // Find the mature Bitcoin deposit UTXO to fund our batch ICANN txs.
    let (fund_outpoint_1, fund_value_1) = rpc
        .my_utxos()
        .await?
        .into_iter()
        .find_map(|po| match po.output.content {
            FilledOutputContent::Bitcoin(BitcoinOutputContent(amount))
                if amount >= TX_FEE * 2 =>
            {
                Some((po.outpoint, amount))
            }
            _ => None,
        })
        .ok_or_else(|| anyhow::anyhow!("missing spendable funding UTXO"))?;
    let change_addr = rpc.get_new_address().await?;
    let change_output_1 = Output::new(
        change_addr,
        OutputContent::Bitcoin(BitcoinOutputContent(fund_value_1 - TX_FEE)),
    );

    // 2. Invalid batch ICANN transactions must be rejected.
    let addr_fresh = rpc.get_new_address().await?;
    let addr_seized = rpc.get_new_address().await?;
    let addr_reclaimed = rpc.get_new_address().await?;

    tracing::info!("Checking rejection of invalid batch ICANN transactions");
    {
        let no_input_tx = build_batch_icann_tx(
            &constants::regtest::BATCH_ICANN_SIGNING_KEY,
            Vec::new(),
            Vec::new(),
            NonEmpty::new((addr_fresh, FRESH_NAME)),
        );
        anyhow::ensure!(
            rpc.submit_transaction(AuthorizedTransaction {
                transaction: no_input_tx,
                authorizations: Vec::new(),
            })
            .await
            .is_err(),
            "zero-input batch ICANN tx must be rejected"
        );

        let wrong_key = SigningKey::new(&mut rand::rng());
        let bad_sig_tx = build_batch_icann_tx(
            &wrong_key,
            vec![fund_outpoint_1],
            vec![change_output_1.clone()],
            NonEmpty::new((addr_fresh, FRESH_NAME)),
        );
        anyhow::ensure!(
            rpc.sign_transaction(bad_sig_tx, Some(true)).await.is_err(),
            "batch ICANN signed with wrong key must be rejected"
        );

        let subdomain_tx = build_batch_icann_tx(
            &constants::regtest::BATCH_ICANN_SIGNING_KEY,
            vec![fund_outpoint_1],
            vec![change_output_1.clone()],
            NonEmpty::new((addr_fresh, "sub.example.com")),
        );
        anyhow::ensure!(
            rpc.sign_transaction(subdomain_tx, Some(true))
                .await
                .is_err(),
            "subdomain batch ICANN tx must be rejected"
        );

        let dup_tx = build_batch_icann_tx(
            &constants::regtest::BATCH_ICANN_SIGNING_KEY,
            vec![fund_outpoint_1],
            vec![change_output_1.clone()],
            nonempty![(addr_fresh, FRESH_NAME), (addr_seized, FRESH_NAME),],
        );
        anyhow::ensure!(
            rpc.sign_transaction(dup_tx, Some(true)).await.is_err(),
            "duplicate-name batch ICANN tx must be rejected"
        );
    }

    // 3. Submit a valid batch ICANN tx (funded by `fund_outpoint_1`) that
    //    claims unregistered `fresh.org` and implicitly seizes immature
    //    `squatted.com` without including `squatter_outpoint` in `inputs`.
    tracing::info!(
        "Submitting batch ICANN tx claiming {FRESH_NAME} and seizing {SQUATTED_NAME}"
    );
    let batch_tx_1 = build_batch_icann_tx(
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        vec![fund_outpoint_1],
        vec![change_output_1],
        nonempty![(addr_fresh, FRESH_NAME), (addr_seized, SQUATTED_NAME),],
    );
    let batch_tx_1_id = batch_tx_1.txid();
    let _auth_batch_1 = rpc.sign_transaction(batch_tx_1, Some(true)).await?;
    post_setup.bmm_single(&mut enforcer_post_setup).await?;

    let change_outpoint_1 = OutPoint::Regular {
        txid: batch_tx_1_id,
        vout: 0,
    };
    let fresh_outpoint = OutPoint::Regular {
        txid: batch_tx_1_id,
        vout: 1,
    };
    let seized_outpoint = OutPoint::Regular {
        txid: batch_tx_1_id,
        vout: 2,
    };

    // Verify UTXOs, STXOs (including InPoint::BatchIcann vs InPoint::Regular),
    // cleared MutableBitNameData, and preserved seq_id.
    let utxos = rpc.list_utxos().await?;
    anyhow::ensure!(
        !utxos.iter().any(|po| po.outpoint == squatter_outpoint),
        "squatter UTXO should have been implicitly spent"
    );
    anyhow::ensure!(
        utxos.iter().any(|po| po.outpoint == fresh_outpoint
            && po.output.address == addr_fresh
            && po.output.content == FilledOutputContent::BitName(fresh_hash)),
        "expected fresh.org UTXO at addr_fresh"
    );
    anyhow::ensure!(
        utxos.iter().any(|po| po.outpoint == seized_outpoint
            && po.output.address == addr_seized
            && po.output.content
                == FilledOutputContent::BitName(squatted_hash)),
        "expected squatted.com UTXO at addr_seized"
    );
    let stxos = rpc.list_stxos().await?;
    anyhow::ensure!(
        stxos.iter().any(|po| po.outpoint == squatter_outpoint
            && po.output.inpoint
                == InPoint::BatchIcann {
                    txid: batch_tx_1_id
                }),
        "squatter UTXO should appear in STXOs with InPoint::BatchIcann"
    );
    anyhow::ensure!(
        stxos.iter().any(|po| po.outpoint == fund_outpoint_1
            && po.output.inpoint
                == InPoint::Regular {
                    txid: batch_tx_1_id,
                    vin: 0,
                }),
        "funding UTXO should appear in STXOs with InPoint::Regular"
    );

    let post_seizure_data = rpc.bitname_data(squatted_hash).await?;
    anyhow::ensure!(post_seizure_data.seq_id == squatter_seq_id);
    anyhow::ensure!(
        post_seizure_data.mutable_data == MutableBitNameData::default(),
        "seizure must clear existing MutableBitNameData"
    );

    // 4. Verify `fresh.org` is immediately mature and can be updated right
    //    away without waiting MAX_RESERVATION_AGE blocks.
    tracing::info!("Updating newly claimed {FRESH_NAME} immediately");
    wait_for_wallet_utxo(rpc, fresh_outpoint).await?;
    let updated_commitment = [0xCD; 32];
    let update_tx = Transaction {
        inputs: vec![fresh_outpoint].into(),
        outputs: vec![Output::new(addr_fresh, OutputContent::BitName)].into(),
        memo: Vec::new(),
        data: Some(TxData::BitNameUpdate(Box::new(BitNameDataUpdates {
            commitment: Update::Set(updated_commitment),
            socket_addr_v4: Update::Retain,
            socket_addr_v6: Update::Retain,
            xpubkey: Update::Retain,
            paymail_fee_sats: Update::Retain,
        }))),
    };
    let _authorized_update =
        rpc.sign_transaction(update_tx, Some(true)).await?;
    post_setup.bmm_single(&mut enforcer_post_setup).await?;

    let fresh_data = rpc.bitname_data(fresh_hash).await?;
    anyhow::ensure!(
        fresh_data.mutable_data.commitment == Some(updated_commitment)
    );

    // 5. Re-claim `squatted.com` a second time to `addr_reclaimed`, funded by
    //    `change_outpoint_1`.
    tracing::info!("Re-claiming {SQUATTED_NAME} to a new address");
    wait_for_wallet_utxo(rpc, change_outpoint_1).await?;
    let change_output_2 = Output::new(
        change_addr,
        OutputContent::Bitcoin(BitcoinOutputContent(fund_value_1 - TX_FEE * 2)),
    );
    let batch_tx_2 = build_batch_icann_tx(
        &constants::regtest::BATCH_ICANN_SIGNING_KEY,
        vec![change_outpoint_1],
        vec![change_output_2],
        NonEmpty::new((addr_reclaimed, SQUATTED_NAME)),
    );
    let batch_tx_2_id = batch_tx_2.txid();
    let _auth_batch_2 = rpc.sign_transaction(batch_tx_2, Some(true)).await?;
    post_setup.bmm_single(&mut enforcer_post_setup).await?;

    let reclaimed_outpoint = OutPoint::Regular {
        txid: batch_tx_2_id,
        vout: 1,
    };
    let reclaim_block_hash = rpc
        .get_best_sidechain_block_hash()
        .await?
        .ok_or_else(|| anyhow::anyhow!("missing sidechain tip"))?;

    let utxos = rpc.list_utxos().await?;
    anyhow::ensure!(
        !utxos.iter().any(|po| po.outpoint == seized_outpoint),
        "previous seized UTXO should have been implicitly spent on re-claim"
    );
    anyhow::ensure!(
        utxos.iter().any(|po| po.outpoint == reclaimed_outpoint
            && po.output.address == addr_reclaimed
            && po.output.content
                == FilledOutputContent::BitName(squatted_hash)),
        "expected re-claimed squatted.com UTXO at addr_reclaimed"
    );

    // 6. Invalidate the re-claim block to exercise rollback of BatchIcann.
    tracing::info!("Invalidating re-claim block {reclaim_block_hash}");
    rpc.invalidate_block(reclaim_block_hash).await?;

    let utxos = rpc.list_utxos().await?;
    anyhow::ensure!(
        !utxos.iter().any(|po| po.outpoint == reclaimed_outpoint),
        "re-claimed UTXO should be removed after rollback"
    );
    anyhow::ensure!(
        utxos.iter().any(|po| po.outpoint == seized_outpoint
            && po.output.address == addr_seized
            && po.output.content
                == FilledOutputContent::BitName(squatted_hash)),
        "previous seized UTXO should be restored after rollback"
    );

    // Cleanup
    {
        drop(post_setup);
        tracing::info!(
            "Removing {}",
            enforcer_post_setup.directories.base_dir.path().display()
        );
        drop(enforcer_post_setup.tasks);
        // Wait for tasks to die
        sleep(Duration::from_secs(1)).await;
        enforcer_post_setup.directories.base_dir.cleanup()?;
    }
    Ok(())
}

async fn batch_icann(bin_paths: BinPaths) -> anyhow::Result<()> {
    let (res_tx, mut res_rx) = mpsc::unbounded();
    let _test_task: AbortOnDrop<()> = tokio::task::spawn({
        let res_tx = res_tx.clone();
        async move {
            let res = batch_icann_task(bin_paths, res_tx.clone()).await;
            let _send_err: Result<(), _> = res_tx.unbounded_send(res);
        }
        .in_current_span()
    })
    .into();
    res_rx.next().await.ok_or_else(|| {
        anyhow::anyhow!("Unexpected end of test task result stream")
    })?
}

pub fn batch_icann_trial(
    bin_paths: BinPaths,
    file_registry: TestFileRegistry,
    failure_collector: TestFailureCollector,
) -> AsyncTrial<BoxFuture<'static, anyhow::Result<()>>> {
    AsyncTrial::new(
        "batch_icann",
        batch_icann(bin_paths).boxed(),
        file_registry,
        failure_collector,
    )
}
