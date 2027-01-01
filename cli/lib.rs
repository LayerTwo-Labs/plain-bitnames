use std::{
    marker::PhantomData,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::LazyLock,
    time::Duration,
};

use clap::{Parser, Subcommand};
use http::HeaderMap;
use jsonrpsee::{core::client::ClientT, http_client::HttpClientBuilder};
use plain_bitnames_app_rpc_api::{
    self as rpc_api,
    node::{PrivateRpcClient as _, RpcClient as _, get_block::RpcClient as _},
    typewit::const_marker::Bool,
    wallet::RpcClient as _,
};
use plain_bitnames_types::{
    Address, BlockHash, M6id, PublicKey, THIS_SIDECHAIN, Txid,
    authorization::{Dst, Signature},
    name::Destination,
    net::PeerAddress,
    wallet::TransferDests,
};
use tracing_subscriber::layer::SubscriberExt as _;
use url::Url;

mod names;

pub use names::NameCommand;

struct JsonParser<T>(PhantomData<T>);

impl<T> JsonParser<T> {
    fn parse(
        s: &str,
    ) -> Result<T, serde_path_to_error::Error<serde_json::Error>>
    where
        T: serde::de::DeserializeOwned,
    {
        let mut deserializer = serde_json::Deserializer::from_str(s);
        serde_path_to_error::deserialize(&mut deserializer)
    }
}

#[derive(Clone, Debug, Subcommand)]
#[command(arg_required_else_help(true))]
pub enum Command {
    /// Get balance in sats
    Balance,
    #[command(flatten)]
    Names(NameCommand),
    /// Connect a block for which a BMM request was included in the specified
    /// mainchain block. The block is the JSON returned by `get-block-template`.
    ConnectBlock {
        block: String,
        main_block_hash: bitcoin::BlockHash,
    },
    /// Connect to a peer
    ConnectPeer { addr: PeerAddress },
    /// Deposit to an address, a BitName, or `<BitName> (savings)`
    CreateDeposit {
        address: Destination,
        #[arg(long)]
        value_sats: u64,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Create a tx that transfers funds to an address, a BitName, or
    /// `<BitName> (savings)`
    CreateTransfer {
        dest: Destination,
        #[arg(long)]
        value_sats: u64,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Create a tx that transfers funds to each address in a JSON map of
    /// address to value in sats, such as `{"<address>": 1000}`
    CreateTransferMany {
        #[arg(value_parser = JsonParser::<TransferDests>::parse)]
        dests: TransferDests,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Creates a tx that initiates a withdrawal to the specified mainchain
    /// address
    CreateWithdrawal {
        mainchain_address: bitcoin::Address<bitcoin::address::NetworkUnchecked>,
        #[arg(long)]
        amount_sats: u64,
        #[arg(long)]
        fee_sats: u64,
        #[arg(long)]
        mainchain_fee_sats: u64,
    },
    /// Decrypt a message with the secret key corresponding to
    /// the specified public key
    DecryptMsg {
        #[arg(long)]
        pubkey: PublicKey,
        #[arg(long)]
        msg: String,
        /// If set, decode as UTF-8
        #[arg(long)]
        utf8: bool,
    },
    /// Encrypt a message to the specified public key.
    /// Returns the ciphertext as a hex string.
    EncryptMsg {
        #[arg(long)]
        pubkey: PublicKey,
        #[arg(long)]
        msg: String,
    },
    /// Delete peer from known_peers DB.
    /// Connections to the peer are not terminated.
    ForgetPeer { addr: PeerAddress },
    /// Format a deposit address for an address, a BitName, or
    /// `<BitName> (savings)`
    FormatDepositAddress { address: Destination },
    /// Generate a mnemonic seed phrase
    GenerateMnemonic,
    /// Get the best mainchain block hash
    GetBestMainchainBlockHash,
    /// Get the best sidechain block hash
    GetBestSidechainBlockHash,
    /// Get the block with specified block hash, if it exists
    GetBlock {
        block_hash: BlockHash,
        verbose: Option<bool>,
    },
    /// Get the current block count
    GetBlockcount,
    /// Get the block hash at the specified height in the active chain, if it
    /// exists
    GetBlockHash { height: u32 },
    /// Assemble a block to blind merge mine, without requesting BMM for it
    GetBlockTemplate,
    /// Get mainchain blocks that commit to a specified block hash
    GetBmmInclusions {
        block_hash: plain_bitnames_types::BlockHash,
    },
    /// Get a new address
    GetNewAddress,
    /// Get a new public key, which can own a BitName. It starts with `bn-cpk1`.
    GetNewPublicKey,
    /// Get a new extended public key
    GetNewXpubkey,
    /// Get all paymail
    GetPaymail,
    /// Get stxos for addresses
    GetStxos {
        #[arg(required = true)]
        addresses: Vec<Address>,
    },
    /// Get utxos for addresses
    GetUtxos {
        #[arg(required = true)]
        addresses: Vec<Address>,
    },
    /// Get wallet addresses, sorted by base58 encoding
    GetWalletAddresses,
    /// Get wallet master XPublicKey
    #[command(name = "get-wallet-master-xpk")]
    GetWalletMasterXpk,
    /// Get wallet UTXOs
    GetWalletUtxos,
    /// Get withdrawal bundle by M6id
    GetWithdrawalBundle { m6id: M6id },
    /// Invalidate a block, potentially re-orging to a valid ancestor of the
    /// current tip.
    InvalidateBlock { block_hash: BlockHash },
    /// Get the height of the latest failed withdrawal bundle
    LatestFailedWithdrawalBundleHeight,
    /// List peers
    ListPeers,
    /// List all STXOs
    ListStxos,
    /// List all UTXOs
    ListUtxos,
    /// Attempt to mine a sidechain block
    Mine {
        #[arg(long)]
        fee_sats: Option<u64>,
    },
    /// List owned UTXOs
    MyUtxos,
    /// Show OpenAPI schema
    #[command(name = "openapi-schema")]
    OpenApiSchema,
    /// Get pending withdrawal bundle
    PendingWithdrawalBundle,
    /// Remove a tx from the mempool
    RemoveFromMempool { txid: Txid },
    /// Set the wallet seed from a mnemonic seed phrase
    SetSeedFromMnemonic { mnemonic: String },
    /// Show which data this node keeps about BitNames, or change it: 1 for only
    /// what is needed to check blocks, 2 to add plaintext names and payloads,
    /// 3 to add second payloads
    NodeLevel {
        #[arg(value_parser = clap::value_parser!(u8).range(1..=3))]
        level: Option<u8>,
    },
    /// Get total sidechain wealth
    SidechainWealth,
    /// Sign an arbitrary message with the specified public key
    SignArbitraryMsg {
        #[arg(long)]
        pubkey: PublicKey,
        #[arg(long)]
        msg: String,
    },
    /// Sign an arbitrary message with the secret key for the specified address
    SignArbitraryMsgAsAddr {
        #[arg(long)]
        address: Address,
        #[arg(long)]
        msg: String,
    },
    /// Sign a transaction, and optionally broadcast it.
    SignTransaction {
        #[arg(value_parser = JsonParser::<plain_bitnames_types::Transaction>::parse)]
        transaction: plain_bitnames_types::Transaction,
        #[arg(default_value_t = false)]
        broadcast: bool,
    },
    /// Verify and broadcast a transaction
    SubmitTransaction {
        #[arg(
            value_parser =
                JsonParser::<plain_bitnames_types::AuthorizedTransaction>::parse
        )]
        transaction: plain_bitnames_types::AuthorizedTransaction,
    },
    /// Stop the node
    Stop,
    /// Verify a signature on a message against the specified public key.
    /// Returns `true` if the signature is valid
    VerifySignature {
        #[arg(long)]
        signature: Signature,
        #[arg(long)]
        pubkey: PublicKey,
        #[arg(long)]
        dst: Dst,
        #[arg(long)]
        msg: String,
    },
}

const DEFAULT_RPC_ADDR: SocketAddr = SocketAddr::new(
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
    6000 + THIS_SIDECHAIN as u16,
);

static DEFAULT_RPC_URL: LazyLock<Url> = LazyLock::new(|| {
    Url::parse(&format!("http://{DEFAULT_RPC_ADDR}")).unwrap()
});

const DEFAULT_TIMEOUT_SECS: u64 = 60;

#[derive(Clone, Debug, Parser)]
#[command(author, version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
    /// Base URL used for requests to the RPC server.
    #[arg(default_value_t = DEFAULT_RPC_URL.clone(), long)]
    pub rpc_url: Url,
    /// Timeout for RPC requests in seconds.
    #[arg(default_value_t = DEFAULT_TIMEOUT_SECS, long = "timeout")]
    timeout_secs: u64,
    #[arg(short, long, help = "Enable verbose HTTP output")]
    pub verbose: bool,
}

impl Cli {
    pub fn new(
        command: Command,
        rpc_url: Url,
        timeout_secs: Option<u64>,
        verbose: Option<bool>,
    ) -> Self {
        Self {
            command,
            rpc_url,
            timeout_secs: timeout_secs.unwrap_or(DEFAULT_TIMEOUT_SECS),
            verbose: verbose.unwrap_or(false),
        }
    }
}
/// Handle a command, returning CLI output
async fn handle_command<RpcClient>(
    rpc_client: &RpcClient,
    command: Command,
) -> anyhow::Result<String>
where
    RpcClient: ClientT + Sync,
{
    Ok(match command {
        Command::Balance => {
            let balance = rpc_client.balance().await?;
            serde_json::to_string_pretty(&balance)?
        }
        Command::Names(command) => names::handle(rpc_client, command).await?,
        Command::ConnectBlock {
            block,
            main_block_hash,
        } => {
            let block = serde_json::from_str(&block)?;
            let accepted =
                rpc_client.connect_block(block, main_block_hash).await?;
            format!("{accepted}")
        }
        Command::GetBlockHash { height } => {
            let block_hash = rpc_client.get_block_hash(height).await?;
            serde_json::to_string_pretty(&block_hash)?
        }
        Command::ConnectPeer { addr } => {
            let () = rpc_client.connect_peer(addr).await?;
            String::default()
        }
        Command::CreateDeposit {
            address,
            value_sats,
            fee_sats,
        } => {
            let txid = rpc_client
                .create_deposit(address, value_sats, fee_sats)
                .await?;
            format!("{txid}")
        }
        Command::CreateTransfer {
            dest,
            value_sats,
            fee_sats,
        } => {
            let txid = rpc_client
                .create_transfer(dest, value_sats, fee_sats, None)
                .await?;
            format!("{txid}")
        }
        Command::CreateTransferMany { dests, fee_sats } => {
            let txid = rpc_client
                .create_transfer_many(dests, fee_sats, None)
                .await?;
            format!("{txid}")
        }
        Command::CreateWithdrawal {
            mainchain_address,
            amount_sats,
            fee_sats,
            mainchain_fee_sats,
        } => {
            let txid = rpc_client
                .create_withdrawal(
                    mainchain_address,
                    amount_sats,
                    fee_sats,
                    mainchain_fee_sats,
                )
                .await?;
            format!("{txid}")
        }
        Command::DecryptMsg { pubkey, msg, utf8 } => {
            let msg_hex = rpc_client.decrypt_msg(pubkey, msg).await?;
            if utf8 {
                let msg_bytes: Vec<u8> = const_hex::decode(msg_hex)?;
                String::from_utf8(msg_bytes)?
            } else {
                msg_hex
            }
        }
        Command::EncryptMsg { pubkey, msg } => {
            rpc_client.encrypt_msg(pubkey, msg).await?
        }
        Command::ForgetPeer { addr } => {
            rpc_client.forget_peer(addr).await?;
            String::default()
        }
        Command::FormatDepositAddress { address } => {
            rpc_client.format_deposit_address(address).await?
        }
        Command::GenerateMnemonic => rpc_client.generate_mnemonic().await?,
        Command::GetBestMainchainBlockHash => {
            let block_hash = rpc_client.get_best_mainchain_block_hash().await?;
            serde_json::to_string_pretty(&block_hash)?
        }
        Command::GetBestSidechainBlockHash => {
            let block_hash = rpc_client.get_best_sidechain_block_hash().await?;
            serde_json::to_string_pretty(&block_hash)?
        }
        Command::GetBlock {
            block_hash,
            verbose,
        } => match verbose {
            Some(true) => {
                let block =
                    rpc_client.get_block(block_hash, Bool::<true>).await?;
                serde_json::to_string_pretty(&block)?
            }
            Some(false) | None => {
                let block =
                    rpc_client.get_block(block_hash, Bool::<false>).await?;
                serde_json::to_string_pretty(&block)?
            }
        },
        Command::GetBlockcount => {
            let blockcount = rpc_client.getblockcount().await?;
            format!("{blockcount}")
        }
        Command::GetBlockTemplate => {
            let template = rpc_client.get_block_template().await?;
            serde_json::to_string_pretty(&template)?
        }
        Command::GetBmmInclusions { block_hash } => {
            let bmm_inclusions =
                rpc_client.get_bmm_inclusions(block_hash).await?;
            serde_json::to_string_pretty(&bmm_inclusions)?
        }
        Command::GetNewAddress => {
            let address = rpc_client.get_new_address().await?;
            format!("{address}")
        }
        Command::GetNewPublicKey => {
            let key = rpc_client.get_new_public_key().await?;
            format!("{key}")
        }
        Command::GetNewXpubkey => {
            let xpk = rpc_client.get_new_xpubkey().await?;
            format!("{xpk}")
        }
        Command::GetPaymail => {
            let paymail = rpc_client.get_paymail().await?;
            serde_json::to_string_pretty(&paymail)?
        }
        Command::GetStxos { addresses } => {
            let addresses = addresses.into_iter().collect();
            let stxos = rpc_client.get_stxos(addresses).await?;
            serde_json::to_string_pretty(&stxos)?
        }
        Command::GetUtxos { addresses } => {
            let addresses = addresses.into_iter().collect();
            let utxos = rpc_client.get_utxos(addresses).await?;
            serde_json::to_string_pretty(&utxos)?
        }
        Command::GetWalletAddresses => {
            let addresses = rpc_client.get_wallet_addresses().await?;
            serde_json::to_string_pretty(&addresses)?
        }
        Command::GetWalletMasterXpk => {
            let master_xpk = rpc_client.get_wallet_master_xpk().await?;
            format!("{master_xpk}")
        }
        Command::GetWalletUtxos => {
            let utxos = rpc_client.get_wallet_utxos().await?;
            serde_json::to_string_pretty(&utxos)?
        }
        Command::GetWithdrawalBundle { m6id } => {
            let withdrawal_bundle =
                rpc_client.get_withdrawal_bundle(m6id).await?;
            serde_json::to_string_pretty(&withdrawal_bundle)?
        }
        Command::InvalidateBlock { block_hash } => {
            let () = rpc_client.invalidate_block(block_hash).await?;
            String::default()
        }
        Command::LatestFailedWithdrawalBundleHeight => {
            let height =
                rpc_client.latest_failed_withdrawal_bundle_height().await?;
            serde_json::to_string_pretty(&height)?
        }
        Command::ListPeers => {
            let peers = rpc_client.list_peers().await?;
            serde_json::to_string_pretty(&peers)?
        }
        Command::ListStxos => {
            let stxos = rpc_client.list_stxos().await?;
            serde_json::to_string_pretty(&stxos)?
        }
        Command::ListUtxos => {
            let utxos = rpc_client.list_utxos().await?;
            serde_json::to_string_pretty(&utxos)?
        }
        Command::Mine { fee_sats } => {
            let () = rpc_client.mine(fee_sats).await?;
            String::default()
        }
        Command::MyUtxos => {
            let utxos = rpc_client.my_utxos().await?;
            serde_json::to_string_pretty(&utxos)?
        }
        Command::OpenApiSchema => {
            use utoipa::OpenApi as _;
            let mut schema = rpc_api::open_api::RpcDoc::openapi();
            schema.merge(rpc_api::node::PrivateRpcDoc::openapi());
            schema.merge(rpc_api::node::RpcDoc::openapi());
            schema.merge(rpc_api::wallet::RpcDoc::openapi());
            schema.to_pretty_json()?
        }
        Command::PendingWithdrawalBundle => {
            let withdrawal_bundle =
                rpc_client.pending_withdrawal_bundle().await?;
            serde_json::to_string_pretty(&withdrawal_bundle)?
        }
        Command::RemoveFromMempool { txid } => {
            let () = rpc_client.remove_from_mempool(txid).await?;
            String::default()
        }
        Command::NodeLevel { level } => {
            if let Some(level) = level {
                rpc_client.set_node_level(level).await?;
            }
            format!("{}", rpc_client.node_level().await?)
        }
        Command::SetSeedFromMnemonic { mnemonic } => {
            let () = rpc_client.set_seed_from_mnemonic(mnemonic).await?;
            String::default()
        }
        Command::SidechainWealth => {
            let sidechain_wealth = rpc_client.sidechain_wealth_sats().await?;
            format!("{sidechain_wealth}")
        }
        Command::SignArbitraryMsg { pubkey, msg } => {
            let sig = rpc_client.sign_arbitrary_msg(pubkey, msg).await?;
            format!("{sig}")
        }
        Command::SignArbitraryMsgAsAddr { address, msg } => {
            let authorization =
                rpc_client.sign_arbitrary_msg_as_addr(address, msg).await?;
            serde_json::to_string_pretty(&authorization)?
        }
        Command::SignTransaction {
            transaction,
            broadcast,
        } => {
            let authorized = rpc_client
                .sign_transaction(transaction, Some(broadcast))
                .await?;
            serde_json::to_string_pretty(&authorized)?
        }
        Command::SubmitTransaction { transaction } => {
            let txid = rpc_client.submit_transaction(transaction).await?;
            format!("{txid}")
        }
        Command::Stop => {
            let () = rpc_client.stop().await?;
            String::default()
        }
        Command::VerifySignature {
            signature,
            pubkey,
            dst,
            msg,
        } => {
            let res = rpc_client
                .verify_signature(signature, pubkey, dst, msg)
                .await?;
            format!("{res}")
        }
    })
}

fn set_tracing_subscriber() -> anyhow::Result<()> {
    let stdout_layer = tracing_subscriber::fmt::layer()
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .with_file(true)
        .with_line_number(true);

    let subscriber = tracing_subscriber::registry().with(stdout_layer);
    tracing::subscriber::set_global_default(subscriber)?;
    Ok(())
}

impl Cli {
    pub async fn run(self) -> anyhow::Result<String> {
        if self.verbose {
            set_tracing_subscriber()?;
        }
        let request_id = uuid::Uuid::new_v4().as_simple().to_string();
        tracing::info!(%request_id);
        let builder = HttpClientBuilder::default()
            .request_timeout(Duration::from_secs(self.timeout_secs))
            .set_rpc_middleware(
                jsonrpsee::core::middleware::RpcServiceBuilder::new()
                    .rpc_logger(1024),
            )
            .set_headers(HeaderMap::from_iter([(
                http::header::HeaderName::from_static("x-request-id"),
                http::header::HeaderValue::from_str(&request_id)?,
            )]));
        let client = builder.build(self.rpc_url)?;
        let result = handle_command(&client, self.command).await?;
        Ok(result)
    }
}
