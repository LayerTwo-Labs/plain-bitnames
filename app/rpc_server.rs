use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    net::SocketAddr,
};

use bitcoin::Amount;
use jsonrpsee::{
    PendingSubscriptionSink, SubscriptionMessage,
    core::{
        RpcResult, SubscriptionResult, async_trait,
        middleware::RpcServiceBuilder,
    },
    server::Server,
    types::ErrorObject,
};
use plain_bitnames::types::{
    Address, Authorization, BitName, BitNameData, Block, BlockHash, BlockIndex,
    BlockIndexTx, FilledOutput, M6id, MempoolTx, MutableBitNameData, OutPoint,
    PointedOutput, SpentOutput, Transaction, Txid, WithdrawalBundle,
    authorization::{self, Dst, Signature, VerifyingKey},
    bitname_data::XPublicKey,
    ecies,
    keys::PublicKey,
    net::{Peer, PeerAddress},
    wallet::{Balance, TransferDests},
};
use plain_bitnames_app_rpc_api::{
    self as rpc_api, node::TxInfo, typewit::const_marker::Bool,
};
use tokio::sync::broadcast::error::RecvError;
use tower_http::{
    cors::CorsLayer,
    request_id::{
        MakeRequestId, PropagateRequestIdLayer, RequestId, SetRequestIdLayer,
    },
    trace::{DefaultOnFailure, DefaultOnResponse, TraceLayer},
};

use crate::app::App;

fn custom_err_msg(err_msg: impl Into<String>) -> ErrorObject<'static> {
    ErrorObject::owned(-1, err_msg.into(), Option::<()>::None)
}

fn custom_err<Error>(error: Error) -> ErrorObject<'static>
where
    anyhow::Error: From<Error>,
{
    let error = anyhow::Error::from(error);
    custom_err_msg(format!("{error:#}"))
}

pub struct PrivateOnlyRpcServerImpl;

#[async_trait]
impl rpc_api::open_api::RpcServer for PrivateOnlyRpcServerImpl {
    async fn openapi_schema(&self) -> RpcResult<utoipa::openapi::OpenApi> {
        use utoipa::OpenApi as _;
        let mut res = rpc_api::open_api::RpcDoc::openapi();
        res.merge(rpc_api::node::PrivateRpcDoc::openapi());
        res.merge(rpc_api::wallet::RpcDoc::openapi());
        Ok(res)
    }
}

#[derive(Clone)]
#[repr(transparent)]
pub struct RpcServerImpl<const ENABLE_PRIVATE_API: bool> {
    app: App,
}

#[async_trait]
impl rpc_api::open_api::RpcServer for RpcServerImpl<false> {
    async fn openapi_schema(&self) -> RpcResult<utoipa::openapi::OpenApi> {
        use utoipa::OpenApi as _;
        let mut res = rpc_api::open_api::RpcDoc::openapi();
        res.merge(rpc_api::node::RpcDoc::openapi());
        Ok(res)
    }
}

#[async_trait]
impl rpc_api::open_api::RpcServer for RpcServerImpl<true> {
    async fn openapi_schema(&self) -> RpcResult<utoipa::openapi::OpenApi> {
        use utoipa::OpenApi as _;
        let mut res = rpc_api::open_api::RpcDoc::openapi();
        res.merge(rpc_api::node::PrivateRpcDoc::openapi());
        res.merge(rpc_api::node::RpcDoc::openapi());
        res.merge(rpc_api::wallet::RpcDoc::openapi());
        Ok(res)
    }
}

#[async_trait]
impl rpc_api::node::PrivateRpcServer for RpcServerImpl<true> {
    async fn connect_peer(&self, addr: PeerAddress) -> RpcResult<()> {
        let resolved_addr = plain_bitnames::net::resolve_peer_address(
            self.app.node.dns_resolver(),
            addr,
        )
        .await
        .map_err(custom_err)?;
        self.app
            .node
            .connect_peer(resolved_addr)
            .map_err(custom_err)
    }

    async fn forget_peer(&self, addr: PeerAddress) -> RpcResult<()> {
        match self.app.node.forget_peer(&addr) {
            Ok(_) => Ok(()),
            Err(err) => Err(custom_err(err)),
        }
    }

    async fn invalidate_block(&self, block_hash: BlockHash) -> RpcResult<()> {
        self.app
            .node
            .invalidate_block(block_hash)
            .map_err(custom_err)
    }

    async fn remove_from_mempool(&self, txid: Txid) -> RpcResult<()> {
        self.app.node.remove_from_mempool(txid).map_err(custom_err)
    }

    async fn stop(&self) {
        std::process::exit(0);
    }
}

#[async_trait]
impl<const ENABLE_PRIVATE_API: bool>
    rpc_api::node::get_block::RpcServer<Bool<false>>
    for RpcServerImpl<ENABLE_PRIVATE_API>
{
    async fn get_block(
        &self,
        block_hash: BlockHash,
        _verbose: Bool<false>,
    ) -> RpcResult<
        Option<<Bool<false> as rpc_api::node::get_block::Verbosity>::Response>,
    > {
        let Some(header) = self
            .app
            .node
            .try_get_header(block_hash)
            .map_err(custom_err)?
        else {
            return Ok(None);
        };
        let body = self.app.node.get_body(block_hash).map_err(custom_err)?;
        let block = plain_bitnames::types::Block { header, body };
        Ok(Some(block))
    }
}

#[async_trait]
impl<const ENABLE_PRIVATE_API: bool>
    rpc_api::node::get_block::RpcServer<Bool<true>>
    for RpcServerImpl<ENABLE_PRIVATE_API>
{
    async fn get_block(
        &self,
        block_hash: BlockHash,
        _verbose: Bool<true>,
    ) -> RpcResult<
        Option<<Bool<true> as rpc_api::node::get_block::Verbosity>::Response>,
    > {
        let Some(header) = self
            .app
            .node
            .try_get_header(block_hash)
            .map_err(custom_err)?
        else {
            return Ok(None);
        };
        let plain_bitnames::types::Body {
            coinbase,
            transactions,
            authorizations,
        } = self.app.node.get_body(block_hash).map_err(custom_err)?;
        let transactions_verbose = transactions
            .into_iter()
            .map(|tx| {
                Ok(rpc_api::node::TransactionVerbose {
                    canonical_bytes: tx.canonical_bytes()?,
                    tx,
                })
            })
            .collect::<std::io::Result<_>>()
            .map_err(custom_err)?;
        let body = rpc_api::node::get_block::BodyVerbose {
            coinbase,
            transactions: transactions_verbose,
            authorizations,
        };
        let block_verbose =
            rpc_api::node::get_block::BlockVerbose { header, body };
        Ok(Some(block_verbose))
    }
}

#[async_trait]
impl<const ENABLE_PRIVATE_API: bool> rpc_api::node::RpcServer
    for RpcServerImpl<ENABLE_PRIVATE_API>
{
    async fn bitname_data(
        &self,
        bitname_id: BitName,
    ) -> RpcResult<BitNameData> {
        self.app
            .node
            .get_current_bitname_data(&bitname_id)
            .map_err(custom_err)
    }

    async fn bitnames(&self) -> RpcResult<Vec<(BitName, BitNameData)>> {
        self.app.node.bitnames().map_err(custom_err)
    }

    async fn connect_block(
        &self,
        block: Block,
        main_block_hash: bitcoin::BlockHash,
    ) -> RpcResult<bool> {
        self.app
            .local_pool
            .spawn_pinned({
                let app = self.app.clone();
                move || async move {
                    app.connect_block(block, main_block_hash)
                        .await
                        .map_err(custom_err)
                }
            })
            .await
            .unwrap()
    }

    async fn get_block_hash(
        &self,
        height: u32,
    ) -> RpcResult<Option<BlockHash>> {
        self.app.node.try_get_block_hash(height).map_err(custom_err)
    }

    async fn get_block_index(
        &self,
        block_hash: BlockHash,
    ) -> RpcResult<BlockIndex> {
        let (body, events) = self
            .app
            .node
            .get_block_index(block_hash)
            .map_err(custom_err)?;
        let txs = body
            .transactions
            .iter()
            .map(BlockIndexTx::new)
            .collect::<Result<_, _>>()
            .map_err(custom_err)?;
        Ok(BlockIndex::new(txs, events))
    }

    async fn get_best_sidechain_block_hash(
        &self,
    ) -> RpcResult<Option<BlockHash>> {
        self.app.node.try_get_tip().map_err(custom_err)
    }

    async fn get_best_mainchain_block_hash(
        &self,
    ) -> RpcResult<Option<bitcoin::BlockHash>> {
        let Some(sidechain_hash) =
            self.app.node.try_get_tip().map_err(custom_err)?
        else {
            // No sidechain tip, so no best mainchain block hash.
            return Ok(None);
        };
        let block_hash = self
            .app
            .node
            .get_best_main_verification(sidechain_hash)
            .map_err(custom_err)?;
        Ok(Some(block_hash))
    }

    async fn get_bmm_inclusions(
        &self,
        block_hash: plain_bitnames::types::BlockHash,
    ) -> RpcResult<Vec<bitcoin::BlockHash>> {
        self.app
            .node
            .get_bmm_inclusions(block_hash)
            .map_err(custom_err)
    }

    async fn get_paymail(&self) -> RpcResult<HashMap<OutPoint, FilledOutput>> {
        self.app.get_paymail(None).map_err(custom_err)
    }

    async fn get_stxos(
        &self,
        addresses: HashSet<Address>,
    ) -> RpcResult<Vec<PointedOutput<SpentOutput>>> {
        let res = self
            .app
            .node
            .get_stxos_by_addresses(&addresses)
            .map_err(custom_err)?
            .into_iter()
            .map(|(outpoint, output)| PointedOutput { outpoint, output })
            .collect();
        Ok(res)
    }

    async fn get_transaction(
        &self,
        txid: Txid,
    ) -> RpcResult<Option<rpc_api::node::GetTransactionResponse>> {
        let res =
            self.app
                .node
                .try_get_transaction(txid)
                .map_err(custom_err)?
                .map(|(tx, block_hash)| {
                    rpc_api::node::GetTransactionResponse { tx, block_hash }
                });
        Ok(res)
    }

    async fn get_transaction_info(
        &self,
        txid: Txid,
    ) -> RpcResult<Option<TxInfo>> {
        let Some((filled_tx, txin)) = self
            .app
            .node
            .try_get_filled_transaction(txid)
            .map_err(custom_err)?
        else {
            return Ok(None);
        };
        let confirmations = match txin {
            Some(txin) => {
                let tip_height = self
                    .app
                    .node
                    .try_get_tip_height()
                    .map_err(custom_err)?
                    .expect("Height should exist for tip");
                let height = self
                    .app
                    .node
                    .get_height(txin.block_hash)
                    .map_err(custom_err)?;
                Some(tip_height - height)
            }
            None => None,
        };
        let fee_sats =
            filled_tx.transaction.fee().map_err(custom_err)?.to_sat();
        let res = TxInfo {
            confirmations,
            fee_sats,
            txin,
        };
        Ok(Some(res))
    }

    async fn get_utxos(
        &self,
        addresses: HashSet<Address>,
    ) -> RpcResult<Vec<PointedOutput<FilledOutput>>> {
        let res = self
            .app
            .node
            .get_utxos_by_addresses(&addresses)
            .map_err(custom_err)?
            .into_iter()
            .map(|(outpoint, output)| PointedOutput { outpoint, output })
            .collect();
        Ok(res)
    }

    async fn get_withdrawal_bundle(
        &self,
        m6id: M6id,
    ) -> RpcResult<Option<rpc_api::node::GetWithdrawalBundleResponse>> {
        let Some((bundle_info, bundle_status)) = self
            .app
            .node
            .try_get_withdrawal_bundle(&m6id)
            .map_err(custom_err)?
        else {
            return Ok(None);
        };
        let response = rpc_api::node::GetWithdrawalBundleResponse {
            info: bundle_info,
            status: bundle_status,
        };
        Ok(Some(response))
    }

    async fn getblockcount(&self) -> RpcResult<u32> {
        let height = self.app.node.try_get_tip_height().map_err(custom_err)?;
        let block_count = height.map_or(0, |height| height + 1);
        Ok(block_count)
    }

    async fn latest_failed_withdrawal_bundle_height(
        &self,
    ) -> RpcResult<Option<u32>> {
        let height = self
            .app
            .node
            .get_latest_failed_withdrawal_bundle_height()
            .map_err(custom_err)?;
        Ok(height)
    }

    async fn list_mempool(&self) -> RpcResult<Vec<MempoolTx>> {
        let txs = self.app.node.get_all_transactions().map_err(custom_err)?;
        txs.into_iter()
            .map(|authorized| MempoolTx::new(authorized.transaction))
            .collect::<Result<_, _>>()
            .map_err(custom_err)
    }

    async fn list_peers(&self) -> RpcResult<Vec<Peer>> {
        let peers = self.app.node.get_active_peers();
        Ok(peers)
    }

    async fn list_stxos(&self) -> RpcResult<Vec<PointedOutput<SpentOutput>>> {
        let stxos = self.app.node.get_all_stxos().map_err(custom_err)?;
        let res = stxos
            .into_iter()
            .map(|(outpoint, output)| PointedOutput { outpoint, output })
            .collect();
        Ok(res)
    }

    async fn list_utxos(&self) -> RpcResult<Vec<PointedOutput<FilledOutput>>> {
        let utxos = self.app.node.get_all_utxos().map_err(custom_err)?;
        let res = utxos
            .into_iter()
            .map(|(outpoint, output)| PointedOutput { outpoint, output })
            .collect();
        Ok(res)
    }

    async fn pending_withdrawal_bundle(
        &self,
    ) -> RpcResult<Option<WithdrawalBundle>> {
        self.app
            .node
            .try_get_pending_withdrawal_bundle()
            .map_err(custom_err)
    }

    async fn sidechain_wealth_sats(&self) -> RpcResult<u64> {
        let sidechain_wealth =
            self.app.node.get_sidechain_wealth().map_err(custom_err)?;
        Ok(sidechain_wealth.to_sat())
    }

    async fn submit_transaction(
        &self,
        transaction: plain_bitnames::types::AuthorizedTransaction,
    ) -> RpcResult<Txid> {
        let () = self
            .app
            .submit_transaction(&transaction)
            .map_err(custom_err)?;
        Ok(transaction.transaction.txid())
    }
}

#[async_trait]
impl<const ENABLE_PRIVATE_API: bool> rpc_api::events::RpcServer
    for RpcServerImpl<ENABLE_PRIVATE_API>
{
    async fn subscribe_events(
        &self,
        pending: PendingSubscriptionSink,
    ) -> SubscriptionResult {
        let mut events_rx = self.app.node.subscribe_events();
        let sink = pending.accept().await?;
        loop {
            let event = tokio::select! {
                () = sink.closed() => return Ok(()),
                event = events_rx.recv() => event,
            };
            let event = match event {
                Ok(event) => event,
                Err(RecvError::Lagged(_)) => {
                    return Err("subscriber lagged behind the events".into());
                }
                Err(RecvError::Closed) => {
                    return Err("event channel closed".into());
                }
            };
            let msg = SubscriptionMessage::new(
                sink.method_name(),
                sink.subscription_id(),
                &event,
            )?;
            if sink.send(msg).await.is_err() {
                return Ok(());
            }
        }
    }
}

#[async_trait]
impl rpc_api::wallet::RpcServer for RpcServerImpl<true> {
    async fn balance(&self) -> RpcResult<Balance> {
        self.app.wallet.get_balance().map_err(custom_err)
    }

    async fn create_deposit(
        &self,
        address: Address,
        value_sats: u64,
        fee_sats: u64,
    ) -> RpcResult<bitcoin::Txid> {
        let app = self.app.clone();
        tokio::task::spawn_blocking(move || {
            app.deposit_blocking(
                address,
                bitcoin::Amount::from_sat(value_sats),
                bitcoin::Amount::from_sat(fee_sats),
            )
            .map_err(custom_err)
        })
        .await
        .unwrap()
    }

    async fn create_transfer(
        &self,
        dest: Address,
        value_sats: u64,
        fee_sats: u64,
        memo: Option<String>,
    ) -> RpcResult<Txid> {
        let memo = match memo {
            None => None,
            Some(memo) => {
                let hex = const_hex::decode(memo).map_err(custom_err)?;
                Some(hex)
            }
        };
        let spend_height = self
            .app
            .node
            .try_get_tip_height()
            .map_err(custom_err)?
            .map_or(0, |height| height + 1);
        let main_height = self
            .app
            .node
            .try_get_mainchain_tip_height()
            .map_err(custom_err)?
            .unwrap_or(0);
        let tx = self
            .app
            .wallet
            .create_transfer(
                spend_height,
                main_height,
                dest,
                Amount::from_sat(value_sats),
                Amount::from_sat(fee_sats),
                memo,
            )
            .map_err(custom_err)?;
        let txid = tx.txid();
        let () = self.app.sign_and_send(tx).map_err(custom_err)?;
        Ok(txid)
    }

    async fn create_transfer_many(
        &self,
        dests: TransferDests,
        fee_sats: u64,
        memo: Option<String>,
    ) -> RpcResult<Txid> {
        let memo = match memo {
            None => None,
            Some(memo) => {
                let hex = const_hex::decode(memo).map_err(custom_err)?;
                Some(hex)
            }
        };
        let dests = dests
            .0
            .into_iter()
            .map(|(address, value_sats)| {
                (address, Amount::from_sat(value_sats))
            })
            .collect();
        let spend_height = self
            .app
            .node
            .try_get_tip_height()
            .map_err(custom_err)?
            .map_or(0, |height| height + 1);
        let main_height = self
            .app
            .node
            .try_get_mainchain_tip_height()
            .map_err(custom_err)?
            .unwrap_or(0);
        let tx = self
            .app
            .wallet
            .create_transaction_many(
                spend_height,
                main_height,
                &dests,
                Amount::from_sat(fee_sats),
                memo,
            )
            .map_err(custom_err)?;
        let txid = tx.txid();
        let () = self.app.sign_and_send(tx).map_err(custom_err)?;
        Ok(txid)
    }

    async fn create_withdrawal(
        &self,
        mainchain_address: bitcoin::Address<bitcoin::address::NetworkUnchecked>,
        amount_sats: u64,
        fee_sats: u64,
        mainchain_fee_sats: u64,
    ) -> RpcResult<Txid> {
        let spend_height = self
            .app
            .node
            .try_get_tip_height()
            .map_err(custom_err)?
            .map_or(0, |height| height + 1);
        let main_height = self
            .app
            .node
            .try_get_mainchain_tip_height()
            .map_err(custom_err)?
            .unwrap_or(0);
        let tx = self
            .app
            .wallet
            .create_withdrawal(
                spend_height,
                main_height,
                mainchain_address,
                Amount::from_sat(amount_sats),
                Amount::from_sat(mainchain_fee_sats),
                Amount::from_sat(fee_sats),
            )
            .map_err(custom_err)?;
        let txid = tx.txid();
        let () = self.app.sign_and_send(tx).map_err(custom_err)?;
        Ok(txid)
    }

    async fn decrypt_msg(
        &self,
        pubkey: PublicKey,
        msg: String,
    ) -> RpcResult<String> {
        let ciphertext = const_hex::decode(msg).map_err(custom_err)?;
        self.app
            .wallet
            .decrypt_msg(&pubkey, &ciphertext)
            .map(const_hex::encode)
            .map_err(custom_err)
    }

    async fn encrypt_msg(
        &self,
        recipient_pubkey: PublicKey,
        msg: String,
    ) -> RpcResult<String> {
        ecies::encrypt(rand::rng(), &recipient_pubkey, msg.as_bytes())
            .map(const_hex::encode)
            .map_err(|err| custom_err(anyhow::anyhow!("{err:?}")))
    }

    async fn format_deposit_address(
        &self,
        address: Address,
    ) -> RpcResult<String> {
        let deposit_address = address.format_for_deposit();
        Ok(deposit_address)
    }

    async fn generate_mnemonic(&self) -> RpcResult<String> {
        let mnemonic = bip39::Mnemonic::new(
            bip39::MnemonicType::Words12,
            bip39::Language::English,
        );
        Ok(mnemonic.to_string())
    }

    async fn get_block_template(
        &self,
    ) -> RpcResult<rpc_api::wallet::GetBlockTemplateResponse> {
        let template = self
            .app
            .local_pool
            .spawn_pinned({
                let app = self.app.clone();
                move || async move {
                    app.get_block_template().await.map_err(custom_err)
                }
            })
            .await
            .unwrap()?;
        Ok(rpc_api::wallet::GetBlockTemplateResponse {
            critical_hash: template.header.hash(),
            block: Block {
                header: template.header,
                body: template.body,
            },
            fees_sats: template.fees.to_sat(),
        })
    }

    async fn get_new_address(&self) -> RpcResult<Address> {
        self.app.wallet.get_new_address().map_err(custom_err)
    }

    async fn get_new_xpubkey(&self) -> RpcResult<XPublicKey> {
        self.app.wallet.get_new_xpubkey().map_err(custom_err)
    }

    async fn get_wallet_addresses(&self) -> RpcResult<Vec<Address>> {
        let addrs = self.app.wallet.get_addresses().map_err(custom_err)?;
        let mut res: Vec<_> = addrs.into_iter().collect();
        res.sort_by_key(|addr| addr.as_base58());
        Ok(res)
    }

    async fn get_wallet_master_xpk(&self) -> RpcResult<XPublicKey> {
        let rotxn = self.app.wallet.env.read_txn().map_err(custom_err)?;
        let master_xpk =
            self.app.wallet.get_master_xpk(&rotxn).map_err(custom_err)?;
        Ok(master_xpk)
    }

    async fn get_wallet_utxos(
        &self,
    ) -> RpcResult<Vec<PointedOutput<FilledOutput>>> {
        let utxos = self.app.wallet.get_utxos().map_err(custom_err)?;
        let utxos = utxos
            .into_iter()
            .map(|(outpoint, output)| PointedOutput { outpoint, output })
            .collect();
        Ok(utxos)
    }

    async fn mine(&self, fee: Option<u64>) -> RpcResult<()> {
        let fee = fee.map(bitcoin::Amount::from_sat);
        self.app
            .local_pool
            .spawn_pinned({
                let app = self.app.clone();
                move || async move { app.mine(fee).await.map_err(custom_err) }
            })
            .await
            .unwrap()
    }

    async fn my_utxos(&self) -> RpcResult<Vec<PointedOutput<FilledOutput>>> {
        let utxos = self
            .app
            .wallet
            .get_utxos()
            .map_err(custom_err)?
            .into_iter()
            .map(|(outpoint, output)| PointedOutput { outpoint, output })
            .collect();
        Ok(utxos)
    }

    async fn register_bitname(
        &self,
        plain_name: String,
        bitname_data: Option<MutableBitNameData>,
    ) -> RpcResult<Txid> {
        let mut tx = Transaction::default();
        let bitname_data = Cow::Owned(bitname_data.unwrap_or_default());
        let spend_height = self
            .app
            .node
            .try_get_tip_height()
            .map_err(custom_err)?
            .map_or(0, |height| height + 1);
        let main_height = self
            .app
            .node
            .try_get_mainchain_tip_height()
            .map_err(custom_err)?
            .unwrap_or(0);
        let () = match self.app.wallet.register_bitname(
            &mut tx,
            &plain_name,
            bitname_data,
            spend_height,
            main_height,
        ) {
            Ok(()) => (),
            Err(err) => return Err(custom_err(err)),
        };
        let txid = tx.txid();
        let () = self.app.sign_and_send(tx).map_err(custom_err)?;
        Ok(txid)
    }

    async fn reserve_bitname(&self, plain_name: String) -> RpcResult<Txid> {
        let mut tx = Transaction::default();
        let () = match self.app.wallet.reserve_bitname(&mut tx, &plain_name) {
            Ok(()) => (),
            Err(err) => return Err(custom_err(err)),
        };
        let txid = tx.txid();
        self.app.sign_and_send(tx).map_err(custom_err)?;
        Ok(txid)
    }

    async fn set_seed_from_mnemonic(&self, mnemonic: String) -> RpcResult<()> {
        self.app
            .wallet
            .set_seed_from_mnemonic(mnemonic.as_str())
            .map_err(custom_err)
    }

    async fn sign_arbitrary_msg(
        &self,
        pubkey: PublicKey,
        msg: String,
    ) -> RpcResult<Signature> {
        self.app
            .wallet
            .sign_arbitrary_msg(rand::rng(), &pubkey, &msg)
            .map_err(custom_err)
    }

    async fn sign_arbitrary_msg_as_addr(
        &self,
        address: Address,
        msg: String,
    ) -> RpcResult<Authorization> {
        self.app
            .wallet
            .sign_arbitrary_msg_as_addr(rand::rng(), &address, &msg)
            .map_err(custom_err)
    }

    async fn sign_transaction(
        &self,
        transaction: plain_bitnames::types::Transaction,
        broadcast: Option<bool>,
    ) -> RpcResult<plain_bitnames::types::AuthorizedTransaction> {
        let authorized = self
            .app
            .wallet
            .authorize(rand::rng(), transaction)
            .map_err(custom_err)?;
        if let Some(true) = broadcast {
            let () = self
                .app
                .submit_transaction(&authorized)
                .map_err(custom_err)?;
        }
        Ok(authorized)
    }

    async fn verify_signature(
        &self,
        signature: Signature,
        pubkey: PublicKey,
        dst: Dst,
        msg: String,
    ) -> RpcResult<bool> {
        let verifying_key = VerifyingKey::new(pubkey.0);
        let res = authorization::verify(
            &signature,
            &verifying_key,
            dst,
            msg.as_bytes(),
        );
        Ok(res)
    }
}

#[derive(Clone, Debug)]
struct RequestIdMaker;

impl MakeRequestId for RequestIdMaker {
    fn make_request_id<B>(
        &mut self,
        _: &http::Request<B>,
    ) -> Option<RequestId> {
        use uuid::Uuid;
        // the 'simple' format renders the UUID with no dashes, which
        // makes for easier copy/pasting.
        let id = Uuid::new_v4();
        let id = id.as_simple();
        let id = format!("req_{id}"); // prefix all IDs with "req_", to make them easier to identify

        let Ok(header_value) = http::HeaderValue::from_str(&id) else {
            return None;
        };

        Some(RequestId::new(header_value))
    }
}

pub struct ServerAddesses {
    pub _rpc_addr: SocketAddr,
    pub _private_rpc_addr: SocketAddr,
}

pub async fn run_server(
    app: App,
    private_rpc_addr: SocketAddr,
    rpc_addr: SocketAddr,
) -> anyhow::Result<ServerAddesses> {
    const REQUEST_ID_HEADER: &str = "x-request-id";

    // Ordering here matters! Order here is from official docs on request IDs tracings
    // https://docs.rs/tower-http/latest/tower_http/request_id/index.html#using-trace
    let tracer = || {
        tower::ServiceBuilder::new()
            .layer(SetRequestIdLayer::new(
                http::HeaderName::from_static(REQUEST_ID_HEADER),
                RequestIdMaker,
            ))
            .layer(
                TraceLayer::new_for_http()
                    .make_span_with(move |request: &http::Request<_>| {
                        let request_id = request
                            .headers()
                            .get(http::HeaderName::from_static(
                                REQUEST_ID_HEADER,
                            ))
                            .and_then(|h| h.to_str().ok())
                            .filter(|s| !s.is_empty());

                        tracing::span!(
                            tracing::Level::DEBUG,
                            "request",
                            method = %request.method(),
                            uri = %request.uri(),
                            request_id , // this is needed for the record call below to work
                        )
                    })
                    .on_request(())
                    .on_eos(())
                    .on_response(
                        DefaultOnResponse::new().level(tracing::Level::INFO),
                    )
                    .on_failure(
                        DefaultOnFailure::new().level(tracing::Level::ERROR),
                    ),
            )
            .layer(PropagateRequestIdLayer::new(http::HeaderName::from_static(
                REQUEST_ID_HEADER,
            )))
            .into_inner()
    };

    let http_middleware = || {
        tower::ServiceBuilder::new()
            .layer(tracer())
            .layer(CorsLayer::permissive())
    };
    let rpc_middleware = || RpcServiceBuilder::new().rpc_logger(1024);

    let server = Server::builder()
        .set_http_middleware(http_middleware())
        .set_rpc_middleware(rpc_middleware())
        .build(rpc_addr)
        .await?;

    let rpc_server_addr = server.local_addr()?;

    let (_task_handle, server_addrs) = if private_rpc_addr != rpc_addr {
        let private_rpc_server = Server::builder()
            .set_http_middleware(http_middleware())
            .set_rpc_middleware(rpc_middleware())
            .build(private_rpc_addr)
            .await?;
        let private_rpc_server_addr = private_rpc_server.local_addr()?;

        let rpc_server_handle = {
            let rpc_server_impl = RpcServerImpl::<false> { app: app.clone() };
            let mut rpc_module =
                rpc_api::open_api::RpcServer::into_rpc(rpc_server_impl.clone());
            rpc_module.merge(
                rpc_api::node::get_block::untyped::RpcServer::into_rpc(
                    rpc_server_impl.clone(),
                ),
            )?;
            rpc_module.merge(rpc_api::events::RpcServer::into_rpc(
                rpc_server_impl.clone(),
            ))?;
            rpc_module
                .merge(rpc_api::node::RpcServer::into_rpc(rpc_server_impl))?;
            server.start(rpc_module)
        };
        let private_only_rpc_server_handle = {
            let rpc_server_impl = RpcServerImpl::<true> { app };
            let mut rpc_module = rpc_api::open_api::RpcServer::into_rpc(
                PrivateOnlyRpcServerImpl,
            );
            rpc_module.merge(
                rpc_api::node::get_block::untyped::RpcServer::into_rpc(
                    rpc_server_impl.clone(),
                ),
            )?;
            rpc_module.merge(rpc_api::node::PrivateRpcServer::into_rpc(
                rpc_server_impl.clone(),
            ))?;
            rpc_module
                .merge(rpc_api::wallet::RpcServer::into_rpc(rpc_server_impl))?;
            private_rpc_server.start(rpc_module)
        };
        let server_addrs = ServerAddesses {
            _rpc_addr: rpc_server_addr,
            _private_rpc_addr: private_rpc_server_addr,
        };
        let task_handle = tokio::spawn(async {
            tokio::select! {
                () = rpc_server_handle.stopped() => (),
                () = private_only_rpc_server_handle.stopped() => (),
            }
        });
        (task_handle, server_addrs)
    } else {
        let rpc_server_impl = RpcServerImpl::<true> { app };
        let mut rpc_module =
            rpc_api::open_api::RpcServer::into_rpc(rpc_server_impl.clone());
        rpc_module.merge(rpc_api::node::PrivateRpcServer::into_rpc(
            rpc_server_impl.clone(),
        ))?;
        rpc_module.merge(
            rpc_api::node::get_block::untyped::RpcServer::into_rpc(
                rpc_server_impl.clone(),
            ),
        )?;
        rpc_module.merge(rpc_api::events::RpcServer::into_rpc(
            rpc_server_impl.clone(),
        ))?;
        rpc_module.merge(rpc_api::node::RpcServer::into_rpc(
            rpc_server_impl.clone(),
        ))?;
        rpc_module
            .merge(rpc_api::wallet::RpcServer::into_rpc(rpc_server_impl))?;

        let server_addrs = ServerAddesses {
            _rpc_addr: rpc_server_addr,
            _private_rpc_addr: rpc_server_addr,
        };
        let handle = server.start(rpc_module);
        let task_handle = tokio::spawn(handle.stopped());
        (task_handle, server_addrs)
    };
    Ok(server_addrs)
}
