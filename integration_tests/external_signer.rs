//! Test a transfer and a BitName registration that a signer outside the
//! node wallet builds and signs

use std::collections::HashSet;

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
use plain_bitnames::types::{
    Address, BitName, BitcoinOutputContent, FilledOutputContent, GetValue as _,
    Hash, MutableBitNameData, OutPoint, Output, OutputContent, PointedOutput,
    Transaction, TxData, Txid, authorization, bip32, reservation,
    transaction::outpoint::DEPOSIT_MATURITY,
};
use plain_bitnames_app_rpc_api::{
    node::RpcClient as _, wallet::RpcClient as _,
};
use tokio::time::sleep;
use tracing::Instrument as _;

use crate::{
    setup::{Init, PostSetup},
    util::BinPaths,
};

const DEPOSIT_AMOUNT: Amount = Amount::from_sat(21_000_000);
const DEPOSIT_FEE: Amount = Amount::from_sat(1_000_000);
const EXTERNAL_SEED: [u8; 64] = [7; 64];
const EXTERNAL_KEY_INDEX: u32 = 1;
const FEE: Amount = Amount::from_sat(1_000);
const PLAINTEXT_NAME: &str = "external-signer";
const TRANSFER_AMOUNT: Amount = Amount::from_sat(10_000_000);

/// Sign `transaction`, with one authorization for each input, and submit it
async fn submit(
    sidechain: &PostSetup,
    address: Address,
    signing_key: &authorization::SigningKey,
    transaction: Transaction,
) -> anyhow::Result<Txid> {
    let expected_txid = transaction.txid();
    let addresses_signing_keys: Vec<_> = transaction
        .inputs
        .iter()
        .map(|_| (address, signing_key))
        .collect();
    let authorized = authorization::authorize(
        rand::rng(),
        &addresses_signing_keys,
        transaction,
    )?;
    let txid = sidechain.rpc_client.submit_transaction(authorized).await?;
    anyhow::ensure!(txid == expected_txid);
    Ok(txid)
}

fn bitcoin_output(address: Address, value: Amount) -> Output {
    Output::new(address, OutputContent::Bitcoin(BitcoinOutputContent(value)))
}

async fn external_signer_task(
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

    let signing_key =
        bip32::derive_signing_key(&EXTERNAL_SEED, EXTERNAL_KEY_INDEX)?;
    let address = authorization::get_address((&signing_key).into());
    let _: Txid = sidechain
        .rpc_client
        .create_transfer(address, TRANSFER_AMOUNT.to_sat(), FEE.to_sat(), None)
        .await?;
    let () = sidechain.bmm_single(&mut enforcer_post_setup).await?;
    let utxos = sidechain
        .rpc_client
        .get_utxos(HashSet::from([address]))
        .await?;
    let [PointedOutput { outpoint, output }] = utxos.as_slice() else {
        anyhow::bail!("expected 1 utxo, found {}", utxos.len());
    };
    anyhow::ensure!(output.get_value() == TRANSFER_AMOUNT);
    tracing::info!("Funded external address successfully");

    let name_hash: Hash = blake3::hash(PLAINTEXT_NAME.as_bytes()).into();
    let nonce = reservation::nonce(signing_key.clone(), &name_hash);
    let commitment = reservation::commitment(&nonce, &name_hash).into();
    let mut reservation_tx = Transaction::new(
        vec![*outpoint].into(),
        vec![
            bitcoin_output(address, TRANSFER_AMOUNT - FEE),
            Output::new(address, OutputContent::BitNameReservation),
        ]
        .into(),
    );
    reservation_tx.data = Some(TxData::BitNameReservation { commitment });
    let reservation_txid =
        submit(&sidechain, address, &signing_key, reservation_tx).await?;
    let () = sidechain.bmm_single(&mut enforcer_post_setup).await?;
    tracing::info!(%reservation_txid, "Reserved BitName successfully");

    let utxos = sidechain
        .rpc_client
        .get_utxos(HashSet::from([address]))
        .await?;
    let find_utxo = |is_content: fn(&FilledOutputContent) -> bool| {
        utxos
            .iter()
            .find(|utxo| is_content(&utxo.output.content))
            .ok_or_else(|| anyhow::anyhow!("missing utxo"))
    };
    let value_utxo = find_utxo(|content| {
        matches!(content, FilledOutputContent::Bitcoin(_))
    })?;
    let reservation_utxo = find_utxo(|content| {
        matches!(content, FilledOutputContent::BitNameReservation(..))
    })?;
    anyhow::ensure!(
        reservation_utxo.outpoint
            == OutPoint::Regular {
                txid: reservation_txid,
                vout: 1
            }
    );
    let mut registration_tx = Transaction::new(
        vec![value_utxo.outpoint, reservation_utxo.outpoint].into(),
        vec![
            bitcoin_output(address, value_utxo.output.get_value() - FEE),
            Output::new(address, OutputContent::BitName),
        ]
        .into(),
    );
    registration_tx.data = Some(TxData::BitNameRegistration {
        name_hash: BitName(name_hash),
        revealed_nonce: nonce,
        bitname_data: Box::new(MutableBitNameData::default()),
    });
    let registration_txid =
        submit(&sidechain, address, &signing_key, registration_tx).await?;
    let () = sidechain.bmm_single(&mut enforcer_post_setup).await?;
    let _bitname_data = sidechain
        .rpc_client
        .bitname_data(BitName(name_hash))
        .await?;
    tracing::info!(%registration_txid, "Registered BitName successfully");

    drop(sidechain);
    drop(enforcer_post_setup.tasks);
    // Wait for tasks to die
    sleep(std::time::Duration::from_secs(1)).await;
    enforcer_post_setup.directories.base_dir.cleanup()?;
    Ok(())
}

async fn external_signer(bin_paths: BinPaths) -> anyhow::Result<()> {
    let (res_tx, mut res_rx) = mpsc::unbounded();
    let _test_task: AbortOnDrop<()> = tokio::task::spawn({
        let res_tx = res_tx.clone();
        async move {
            let res = external_signer_task(bin_paths, res_tx.clone()).await;
            let _send_err: Result<(), _> = res_tx.unbounded_send(res);
        }
        .in_current_span()
    })
    .into();
    res_rx.next().await.ok_or_else(|| {
        anyhow::anyhow!("Unexpected end of test task result stream")
    })?
}

pub fn external_signer_trial(
    bin_paths: BinPaths,
    file_registry: TestFileRegistry,
    failure_collector: TestFailureCollector,
) -> AsyncTrial<BoxFuture<'static, anyhow::Result<()>>> {
    AsyncTrial::new(
        "external_signer",
        external_signer(bin_paths).boxed(),
        file_registry,
        failure_collector,
    )
}
