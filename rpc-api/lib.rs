//! RPC API

/// Exported for convenience
pub use typewit;

pub mod names;
mod schema;

pub mod open_api {
    use jsonrpsee::{core::RpcResult, proc_macros::rpc};
    use l2l_openapi::open_api;

    use crate::schema;

    #[open_api]
    #[rpc(client, server)]
    pub trait Rpc {
        /// Get OpenAPI schema
        #[open_api_method(output_schema(PartialSchema = "schema::OpenApi"))]
        #[method(name = "openapi_schema")]
        async fn openapi_schema(&self) -> RpcResult<utoipa::openapi::OpenApi>;
    }
}

pub mod node {
    use std::collections::HashSet;

    use jsonrpsee::{core::RpcResult, proc_macros::rpc};
    use l2l_openapi::open_api;
    use plain_bitnames_types::{
        Address, Authorization, Authorized, BitName, BitNameSeqId,
        BitcoinOutputContent, Block, BlockHash, Body, CoinOwner, CoinVersion,
        FilledOutput, FilledOutputContent, Header, InPoint, M6id, MerkleRoot,
        OutPoint, Output, OutputContent, PointedOutput, PublicKey, SpentOutput,
        Transaction, TransactionData, TxIn, Txid, WithdrawalBundle,
        WithdrawalBundleStatus, WithdrawalOutputContent,
        authorization::Signature,
        block::Witness,
        name::{
            Change, Contest, Contribution, Destination, Friend, FriendChange,
            FriendMessage, GroupKind, Mark, NameInfo, NameOp, NameRef,
            NameRowInfo, NameSetup, NameSide, NameState, Owner, PayloadFields,
            PendingChange, PendingKind, RecentChange, RecentChangeKind,
            Recovery, RecoveryWithdrawal, RevealedName, Status, StoredState,
            UnitChange, UnitsNeeded, WaitingWithdrawal,
        },
        net::{Peer, PeerAddress, PeerConnectionStatus},
        state::{BitNameReservationPosition, WithdrawalBundleInfo},
        transaction::Outputs,
    };
    use serde::{Deserialize, Serialize};
    use typewit::const_marker::Bool;
    use utoipa::ToSchema;

    use crate::{
        names::{
            BitNameDetails, ListBitNames, NameLabel, ResolvedDestination,
            WaitingCoin,
        },
        open_api, schema,
    };

    #[open_api]
    #[rpc(client, server, server_bounds(Self: open_api::RpcServer))]
    pub trait PrivateRpc {
        /// Connect to a peer
        #[method(name = "connect_peer")]
        async fn connect_peer(&self, addr: PeerAddress) -> RpcResult<()>;

        /// Delete peer from known_peers DB.
        /// Connections to the peer are not terminated.
        #[method(name = "forget_peer")]
        async fn forget_peer(&self, addr: PeerAddress) -> RpcResult<()>;

        /// Invalidate a block, potentially re-orging to a valid ancestor of
        /// the current tip.
        #[method(name = "invalidate_block")]
        async fn invalidate_block(
            &self,
            block_hash: BlockHash,
        ) -> RpcResult<()>;

        /// Remove a tx from the mempool
        #[method(name = "remove_from_mempool")]
        async fn remove_from_mempool(&self, txid: Txid) -> RpcResult<()>;

        /// Choose which tables to keep: 1 for only what is needed to check
        /// blocks, 2 to add plaintext names and payloads, 3 to add second
        /// payloads
        #[method(name = "set_node_level")]
        async fn set_node_level(&self, level: u8) -> RpcResult<()>;

        /// Stop the node
        #[method(name = "stop")]
        async fn stop(&self);
    }

    #[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
    pub struct TransactionVerbose {
        #[serde(flatten)]
        pub tx: Transaction,
        #[serde(with = "const_hex")]
        pub canonical_bytes: Vec<u8>,
    }

    pub mod get_block {
        use jsonrpsee::{core::RpcResult, proc_macros::rpc};
        use plain_bitnames_types::{Coinbase, Header, block::Witness};
        use serde::{Deserialize, Serialize, de::DeserializeOwned};
        use utoipa::ToSchema;

        use crate::node::TransactionVerbose;

        #[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
        pub struct BodyVerbose {
            pub coinbase: Coinbase,
            pub transactions: Vec<TransactionVerbose>,
            /// Signatures of each transaction
            pub witnesses: Vec<Witness>,
        }

        #[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
        pub struct BlockVerbose {
            pub header: Header,
            pub body: BodyVerbose,
        }

        pub mod verbosity {
            use plain_bitnames_types::Block;
            use serde::{Serialize, de::DeserializeOwned};
            use typewit::const_marker::Bool;

            use crate::node::get_block::BlockVerbose;

            mod private {
                pub trait Sealed {}
            }

            pub trait Verbosity: Serialize + private::Sealed {
                type Response: DeserializeOwned + Serialize;
            }

            impl<const B: bool> private::Sealed for Bool<B> {}

            impl Verbosity for Bool<true> {
                type Response = BlockVerbose;
            }

            impl Verbosity for Bool<false> {
                type Response = Block;
            }

            impl private::Sealed for Option<Bool<false>> {}

            impl Verbosity for Option<Bool<false>> {
                type Response = <Bool<false> as Verbosity>::Response;
            }
        }
        pub use verbosity::Verbosity;

        #[rpc(client, server, server_bounds(
            V: DeserializeOwned + Verbosity,
            <V as Verbosity>::Response: Clone + 'static,
        ))]
        pub trait Rpc<V>
        where
            V: Verbosity,
        {
            /// Get the block with specified block hash, if it exists
            #[method(name = "get_block")]
            async fn get_block(
                &self,
                block_hash: plain_bitnames_types::BlockHash,
                verbose: V,
            ) -> RpcResult<Option<V::Response>>;
        }

        pub mod untyped {
            use jsonrpsee::{
                core::{RpcResult, async_trait},
                proc_macros::rpc,
            };
            use l2l_openapi::open_api;
            use plain_bitnames_types::{
                Address, Authorization, BitName, BitNameSeqId,
                BitcoinOutputContent, Block, BlockHash, Body, CoinOwner,
                CoinVersion, Coinbase, CoinbaseTxid, Header, M6id, MerkleRoot,
                OutPoint, Output, OutputContent, PublicKey, Transaction,
                TransactionData, Txid, WithdrawalOutputContent,
                authorization::Signature,
                block::Witness,
                name::{
                    Friend, FriendChange, GroupKind, NameOp, NameSetup, Owner,
                    PendingKind, RevealedName, UnitsNeeded,
                },
                transaction::Outputs,
            };
            use serde::Serialize;
            use typewit::const_marker::Bool;
            use utoipa::ToSchema;

            use crate::{
                node::{
                    TransactionVerbose,
                    get_block::{
                        BlockVerbose, BodyVerbose, RpcServer as GetBlock,
                    },
                },
                schema,
            };

            mod private {
                pub trait Sealed {}
            }

            impl<S> private::Sealed for S where
                S: GetBlock<Bool<false>> + GetBlock<Bool<true>>
            {
            }

            #[derive(Clone, Serialize, ToSchema)]
            #[serde(untagged)]
            pub enum Response {
                NonVerbose(Block),
                Verbose(BlockVerbose),
            }

            /// This trait exists only as a bound, and should not be implemented
            /// manually
            #[open_api(ref_schemas[
                Address, Authorization, BitName, BitNameSeqId,
                BitcoinOutputContent, Block, BlockHash, BlockVerbose, Body,
                BodyVerbose, CoinOwner, CoinVersion, Coinbase, CoinbaseTxid,
                Friend, FriendChange, GroupKind, Header, M6id, MerkleRoot,
                NameOp, NameSetup, OutPoint, Output, OutputContent, Outputs,
                Owner, PendingKind, PublicKey, RevealedName, Signature,
                Transaction, TransactionData, TransactionVerbose, Txid,
                UnitsNeeded, WithdrawalOutputContent, Witness,
                schema::BitcoinAddr, schema::BitcoinBlockHash,
                schema::BitcoinOutPoint,
            ])]
            #[rpc(server, server_bounds(Self: private::Sealed))]
            pub trait Rpc {
                /// Get the block with specified block hash, if it exists
                #[method(name = "get_block")]
                async fn get_block(
                    &self,
                    block_hash: plain_bitnames_types::BlockHash,
                    verbose: Option<bool>,
                ) -> RpcResult<Option<Response>>;
            }

            #[async_trait]
            impl<S> RpcServer for S
            where
                S: GetBlock<Bool<false>> + GetBlock<Bool<true>>,
            {
                async fn get_block(
                    &self,
                    block_hash: plain_bitnames_types::BlockHash,
                    verbose: Option<bool>,
                ) -> RpcResult<Option<Response>> {
                    match verbose {
                        Some(true) => {
                            <Self as GetBlock<Bool<true>>>::get_block(
                                self,
                                block_hash,
                                Bool::<true>,
                            )
                            .await
                            .map(|res| res.map(Response::Verbose))
                        }
                        Some(false) | None => {
                            <Self as GetBlock<Bool<false>>>::get_block(
                                self,
                                block_hash,
                                Bool::<false>,
                            )
                            .await
                            .map(|res| res.map(Response::NonVerbose))
                        }
                    }
                }
            }
        }
        pub use untyped::RpcDoc;
    }

    #[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
    pub struct GetTransactionResponse {
        pub tx: Transaction,
        /// Block hash, if in the active chain
        pub block_hash: Option<BlockHash>,
    }

    #[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
    pub struct TxInfo {
        pub confirmations: Option<u32>,
        pub fee_sats: u64,
        pub txin: Option<TxIn>,
    }

    #[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
    pub struct GetWithdrawalBundleResponse {
        pub info: WithdrawalBundleInfo,
        pub status: WithdrawalBundleStatus,
    }

    #[open_api(
        merge_apis[get_block::RpcDoc],
        ref_schemas[
            Address, Authorization, BitName, BitNameReservationPosition,
            BitNameSeqId, BitcoinOutputContent, BlockHash, Body, Change,
            CoinOwner, CoinVersion, Contest, Contribution, FilledOutput,
            FilledOutputContent, Friend, FriendChange, FriendMessage,
            GroupKind, Header, InPoint, M6id, Mark, MerkleRoot,
            NameInfo, NameOp, NameRef, NameRowInfo, NameSetup, NameSide,
            NameState, OutPoint, Output, OutputContent, Outputs, Owner,
            PayloadFields, PeerConnectionStatus, PendingChange,
            PendingKind, PublicKey, RecentChange, RecentChangeKind,
            Recovery, RecoveryWithdrawal, RevealedName, Signature,
            SpentOutput, Status, StoredState, Transaction,
            TransactionData, TxIn, Txid, UnitChange, UnitsNeeded,
            WaitingCoin, WaitingWithdrawal, WithdrawalBundle,
            WithdrawalBundleInfo, WithdrawalBundleStatus,
            WithdrawalOutputContent, Witness, schema::BitcoinAddr,
            schema::BitcoinBlockHash, schema::BitcoinOutPoint,
            schema::BitcoinTransaction, schema::SocketAddr,
        ]
    )]
    #[rpc(
        client,
        client_bounds(
            Self:
                get_block::RpcClient<Bool<false>>
                + get_block::RpcClient<Bool<true>>
        ),
        server,
        server_bounds(
            Self: open_api::RpcServer + get_block::untyped::RpcServer,
        ),
    )]
    pub trait Rpc {
        /// Look up a BitName by its ID or plaintext name
        #[method(name = "bitname")]
        async fn bitname(&self, name: NameRef) -> RpcResult<BitNameDetails>;

        /// Look up the ID of a BitName. `null` if nobody has the name.
        #[open_api_method(output_schema(
            PartialSchema = "schema::Optional<BitNameSeqId>"
        ))]
        #[method(name = "bitname_id")]
        async fn bitname_id(
            &self,
            name: NameRef,
        ) -> RpcResult<Option<BitNameSeqId>>;

        /// List BitNames in the order of their IDs. Returns 100 names unless
        /// `limit` is set, and at most 1000.
        #[open_api_method(output_schema(ToSchema = "Vec<BitNameDetails>"))]
        #[method(name = "bitnames")]
        async fn bitnames(
            &self,
            page: Option<ListBitNames>,
        ) -> RpcResult<Vec<BitNameDetails>>;

        /// List BitNames that have a BitName as their vault, a friend or a
        /// member
        #[method(name = "bitnames_listing")]
        async fn bitnames_listing(
            &self,
            name: NameRef,
        ) -> RpcResult<Vec<NameLabel>>;

        /// Connect a block template for which a BMM request was included in the
        /// specified mainchain block. Returns `true` if it was accepted as the new
        /// tip.
        #[open_api_method(output_schema(ToSchema))]
        #[method(name = "connect_block")]
        async fn connect_block(
            &self,
            block: Block,
            #[open_api_method_arg(schema(
                PartialSchema = "schema::BitcoinBlockHash"
            ))]
            main_block_hash: bitcoin::BlockHash,
        ) -> RpcResult<bool>;

        /// Get the block hash at the specified height in the active chain,
        /// if it exists
        #[open_api_method(output_schema(
            PartialSchema = "schema::Optional<BlockHash>"
        ))]
        #[method(name = "get_block_hash")]
        async fn get_block_hash(
            &self,
            height: u32,
        ) -> RpcResult<Option<BlockHash>>;

        /// Get mainchain blocks that commit to a specified block hash
        #[open_api_method(output_schema(
            PartialSchema = "schema::BitcoinBlockHash"
        ))]
        #[method(name = "get_bmm_inclusions")]
        async fn get_bmm_inclusions(
            &self,
            block_hash: BlockHash,
        ) -> RpcResult<Vec<bitcoin::BlockHash>>;

        /// Get the best known mainchain block hash
        #[open_api_method(output_schema(
            PartialSchema = "schema::Optional<schema::BitcoinBlockHash>"
        ))]
        #[method(name = "get_best_mainchain_block_hash")]
        async fn get_best_mainchain_block_hash(
            &self,
        ) -> RpcResult<Option<bitcoin::BlockHash>>;

        /// Get the best sidechain block hash known by Bitnames
        #[open_api_method(output_schema(
            PartialSchema = "schema::Optional<BlockHash>"
        ))]
        #[method(name = "get_best_sidechain_block_hash")]
        async fn get_best_sidechain_block_hash(
            &self,
        ) -> RpcResult<Option<BlockHash>>;

        /// Get coins held by a BitName
        #[method(name = "get_bitname_utxos")]
        async fn get_bitname_utxos(
            &self,
            name: NameRef,
        ) -> RpcResult<Vec<PointedOutput<FilledOutput>>>;

        /// Get stxos for addresses
        #[method(name = "get_stxos")]
        async fn get_stxos(
            &self,
            addresses: HashSet<Address>,
        ) -> RpcResult<Vec<PointedOutput<SpentOutput>>>;

        /// Get transaction by txid
        #[method(name = "get_transaction")]
        async fn get_transaction(
            &self,
            txid: Txid,
        ) -> RpcResult<Option<GetTransactionResponse>>;

        /// Get information about a transaction in the current chain
        #[method(name = "get_transaction_info")]
        async fn get_transaction_info(
            &self,
            txid: Txid,
        ) -> RpcResult<Option<TxInfo>>;

        /// Get utxos for addresses
        #[method(name = "get_utxos")]
        async fn get_utxos(
            &self,
            addresses: HashSet<Address>,
        ) -> RpcResult<Vec<PointedOutput<FilledOutput>>>;

        /// Get withdrawal bundle by M6id
        #[method(name = "get_withdrawal_bundle")]
        async fn get_withdrawal_bundle(
            &self,
            m6id: M6id,
        ) -> RpcResult<Option<GetWithdrawalBundleResponse>>;

        /// Get the current block count
        #[method(name = "getblockcount")]
        async fn getblockcount(&self) -> RpcResult<u32>;

        /// Get the height of the latest failed withdrawal bundle
        #[method(name = "latest_failed_withdrawal_bundle_height")]
        async fn latest_failed_withdrawal_bundle_height(
            &self,
        ) -> RpcResult<Option<u32>>;

        /// List peers
        #[method(name = "list_peers")]
        async fn list_peers(&self) -> RpcResult<Vec<Peer>>;

        /// List all STXOs
        #[open_api_method(output_schema(
            ToSchema = "Vec<PointedOutput<SpentOutput>>"
        ))]
        #[method(name = "list_stxos")]
        async fn list_stxos(
            &self,
        ) -> RpcResult<Vec<PointedOutput<SpentOutput>>>;

        /// List all UTXOs
        #[open_api_method(output_schema(
            ToSchema = "Vec<PointedOutput<FilledOutputContent>>"
        ))]
        #[method(name = "list_utxos")]
        async fn list_utxos(
            &self,
        ) -> RpcResult<Vec<PointedOutput<FilledOutput>>>;

        /// Which tables this node keeps. See `set_node_level`.
        #[method(name = "node_level")]
        async fn node_level(&self) -> RpcResult<u8>;

        /// Look up who a payment would go to
        #[open_api_method(output_schema(ToSchema))]
        #[method(name = "resolve_destination")]
        async fn resolve_destination(
            &self,
            dest: Destination,
        ) -> RpcResult<ResolvedDestination>;

        /// Get pending withdrawal bundle
        #[open_api_method(output_schema(ToSchema))]
        #[method(name = "pending_withdrawal_bundle")]
        async fn pending_withdrawal_bundle(
            &self,
        ) -> RpcResult<Option<WithdrawalBundle>>;

        /// Get total sidechain wealth in sats
        #[method(name = "sidechain_wealth")]
        async fn sidechain_wealth_sats(&self) -> RpcResult<u64>;

        /// Verify and broadcast a transaction
        #[method(name = "submit_transaction")]
        async fn submit_transaction(
            &self,
            transaction: Authorized<Transaction>,
        ) -> RpcResult<Txid>;
    }
}

pub mod wallet {
    use jsonrpsee::{core::RpcResult, proc_macros::rpc};
    use l2l_openapi::open_api;
    use plain_bitnames_types::{
        Address, Authorization, BitName, BitNameSeqId, BitcoinOutputContent,
        Block, BlockHash, Body, CoinOwner, CoinVersion, Coinbase, CoinbaseTxid,
        FilledOutput, FilledOutputContent, Header, M6id, MerkleRoot, OutPoint,
        Output, OutputContent, PointedOutput, PublicKey, Transaction,
        TransactionData, Txid, WithdrawalOutputContent, XPublicKey,
        authorization::{Dst, Signature},
        block::Witness,
        name::{
            Change, Contest, Contribution, Destination, Friend, FriendChange,
            FriendMessage, GroupKind, Mark, NameInfo, NameOp, NameRef,
            NameRowInfo, NameSetup, NameSide, NameState, Owner, PayloadFields,
            PendingChange, PendingKind, RecentChange, RecentChangeKind,
            Recovery, RecoveryWithdrawal, RevealedName, Status, StoredState,
            UnitChange, UnitsNeeded, WaitingWithdrawal,
        },
        state::BitNameReservationPosition,
        transaction::{NameSignature, Outputs, PartialTransaction},
        wallet::{Balance, NameRole, TransferDests},
    };
    use serde::{Deserialize, Serialize};
    use utoipa::ToSchema;

    use crate::{
        names::{
            BitNameDetails, Control, MyBitName, NameAlert, NameLabel,
            PaymailMessage, Payment, SendResult, TransactionReview,
            WaitingCoin,
        },
        open_api, schema,
    };

    #[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
    pub struct GetBlockTemplateResponse {
        /// Block hash to commit to in a BMM request
        pub critical_hash: BlockHash,
        /// Block to pass to `connect_block` once its BMM request is included in a
        /// mainchain block
        pub block: Block,
        /// Fees collected by the transactions in the block, in sats
        pub fees_sats: u64,
    }

    #[open_api(ref_schemas[
            Address, Authorization, BitName, BitNameDetails,
            BitNameReservationPosition, BitNameSeqId,
            BitcoinOutputContent, Block, BlockHash, Body, Change,
            CoinOwner, CoinVersion, Coinbase, CoinbaseTxid, Contest,
            Contribution, Destination, FilledOutput,
            FilledOutputContent, Friend, FriendChange, FriendMessage,
            GroupKind, Header, M6id, Mark, MerkleRoot, NameInfo,
            NameLabel, NameOp, NameRole, NameRowInfo, NameSetup,
            NameSide, NameSignature, NameState, OutPoint, Output,
            OutputContent, Outputs, Owner, PartialTransaction,
            PayloadFields, PendingChange, PendingKind, PublicKey,
            RecentChange, RecentChangeKind, Recovery,
            RecoveryWithdrawal, RevealedName, Signature, Status,
            StoredState, Transaction, TransactionData, Txid, UnitChange,
            UnitsNeeded, WaitingCoin, WaitingWithdrawal,
            WithdrawalOutputContent, Witness, schema::BitcoinAddr,
            schema::BitcoinBlockHash, schema::BitcoinOutPoint,
        ])]
    #[rpc(client, server, server_bounds(Self: open_api::RpcServer))]
    pub trait Rpc {
        /// Get balance in sats
        #[open_api_method(output_schema(ToSchema))]
        #[method(name = "balance")]
        async fn balance(&self) -> RpcResult<Balance>;

        /// Do something to a BitName. This works out who has to sign, and
        /// sends the transaction if this wallet has every key. Registrations, purchases and
        /// withdrawals from savings have their own methods.
        #[method(name = "bitname_op")]
        async fn bitname_op(
            &self,
            op: NameOp,
            fee_sats: u64,
        ) -> RpcResult<SendResult>;

        /// Things about this wallet's BitNames, and those of its friends, that
        /// need attention
        #[open_api_method(output_schema(ToSchema = "Vec<NameAlert>"))]
        #[method(name = "bitname_alerts")]
        async fn bitname_alerts(&self) -> RpcResult<Vec<NameAlert>>;

        /// Offer to buy an Unlocked BitName. The seller completes the sale with
        /// `sign_partial_transaction`. Coins held by the BitName change hands
        /// with it.
        #[method(name = "buy_bitname")]
        async fn buy_bitname(
            &self,
            name: NameRef,
            price_sats: u64,
            pay_to: Destination,
            control: Option<Control>,
            fee_sats: u64,
        ) -> RpcResult<SendResult>;

        /// Return coins that wait to be withdrawn to a BitName's savings
        #[method(name = "cancel_savings_withdrawal")]
        async fn cancel_savings_withdrawal(
            &self,
            name: NameRef,
            fee_sats: u64,
        ) -> RpcResult<SendResult>;

        /// Announce a new name for a BitName, which takes effect after a wait.
        /// The new name must be reserved first.
        #[method(name = "change_bitname_name")]
        async fn change_bitname_name(
            &self,
            name: NameRef,
            new_plain_name: String,
            fee_sats: u64,
        ) -> RpcResult<SendResult>;

        /// Complete a withdrawal from savings after its wait. Anyone can do
        /// this.
        #[method(name = "complete_savings_withdrawal")]
        async fn complete_savings_withdrawal(
            &self,
            outpoint: OutPoint,
            fee_sats: u64,
        ) -> RpcResult<SendResult>;

        /// Deposit to an address or BitName
        #[open_api_method(output_schema(
            PartialSchema = "schema::BitcoinTxid"
        ))]
        #[method(name = "create_deposit")]
        async fn create_deposit(
            &self,
            address: Destination,
            value_sats: u64,
            fee_sats: u64,
        ) -> RpcResult<bitcoin::Txid>;

        /// Create a tx that transfers funds to an address, a BitName, or the
        /// savings of a BitName
        #[method(name = "create_transfer")]
        async fn create_transfer(
            &self,
            dest: Destination,
            value_sats: u64,
            fee_sats: u64,
            memo: Option<String>,
        ) -> RpcResult<Txid>;

        /// Create a tx that transfers funds to each address in `dests`,
        /// which maps an address to a value in sats.
        #[method(name = "create_transfer_many")]
        async fn create_transfer_many(
            &self,
            dests: TransferDests,
            fee_sats: u64,
            memo: Option<String>,
        ) -> RpcResult<Txid>;

        /// Creates a tx that initiates a withdrawal to the specified mainchain
        /// address
        #[method(name = "create_withdrawal")]
        async fn create_withdrawal(
            &self,
            #[open_api_method_arg(schema(
                PartialSchema = "schema::BitcoinAddr"
            ))]
            mainchain_address: bitcoin::Address<
                bitcoin::address::NetworkUnchecked,
            >,
            amount_sats: u64,
            fee_sats: u64,
            mainchain_fee_sats: u64,
        ) -> RpcResult<Txid>;

        /// Decrypt a message with the secret key corresponding to
        /// the specified public key.
        /// Returns a decrypted hex string.
        #[method(name = "decrypt_msg")]
        async fn decrypt_msg(
            &self,
            pubkey: PublicKey,
            ciphertext: String,
        ) -> RpcResult<String>;

        /// Encrypt a message to the specified public key.
        /// Returns the ciphertext as a hex string.
        #[method(name = "encrypt_msg")]
        async fn encrypt_msg(
            &self,
            pubkey: PublicKey,
            msg: String,
        ) -> RpcResult<String>;

        /// Format a deposit address
        #[method(name = "format_deposit_address")]
        async fn format_deposit_address(
            &self,
            address: Destination,
        ) -> RpcResult<String>;

        /// Generate a mnemonic seed phrase
        #[method(name = "generate_mnemonic")]
        async fn generate_mnemonic(&self) -> RpcResult<String>;

        /// Assemble a block to blind merge mine, without requesting BMM for it.
        /// The caller requests BMM for `critical_hash` itself, then passes the
        /// block back to `connect_block`.
        #[open_api_method(output_schema(ToSchema))]
        #[method(name = "get_block_template")]
        async fn get_block_template(
            &self,
        ) -> RpcResult<GetBlockTemplateResponse>;

        /// Get a new address
        #[method(name = "get_new_address")]
        async fn get_new_address(&self) -> RpcResult<Address>;

        /// Get a new public key, which can own a BitName
        #[method(name = "get_new_public_key")]
        async fn get_new_public_key(&self) -> RpcResult<PublicKey>;

        /// Get new extended public key
        #[method(name = "get_new_xpubkey")]
        async fn get_new_xpubkey(&self) -> RpcResult<XPublicKey>;

        /// Get messages to this wallet's BitNames that paid enough
        #[open_api_method(output_schema(ToSchema = "Vec<PaymailMessage>"))]
        #[method(name = "get_paymail")]
        async fn get_paymail(&self) -> RpcResult<Vec<PaymailMessage>>;

        /// Get wallet addresses, sorted by base58 encoding
        #[method(name = "get_wallet_addresses")]
        async fn get_wallet_addresses(&self) -> RpcResult<Vec<Address>>;

        /// Get wallet master XPublicKey
        #[method(name = "get_wallet_master_xpk")]
        async fn get_wallet_master_xpk(&self) -> RpcResult<XPublicKey>;

        /// Get wallet UTXOs
        #[method(name = "get_wallet_utxos")]
        async fn get_wallet_utxos(
            &self,
        ) -> RpcResult<Vec<PointedOutput<FilledOutput>>>;

        /// Attempt to mine a sidechain block
        #[open_api_method(output_schema(ToSchema))]
        #[method(name = "mine")]
        async fn mine(&self, fee: Option<u64>) -> RpcResult<()>;

        /// List BitNames that this wallet owns, or that its BitNames guard
        #[open_api_method(output_schema(ToSchema = "Vec<MyBitName>"))]
        #[method(name = "my_bitnames")]
        async fn my_bitnames(&self) -> RpcResult<Vec<MyBitName>>;

        /// List owned UTXOs
        #[method(name = "my_utxos")]
        async fn my_utxos(&self)
        -> RpcResult<Vec<PointedOutput<FilledOutput>>>;

        /// Register a BitName that was reserved in an earlier block
        #[method(name = "register_bitname")]
        async fn register_bitname(
            &self,
            plain_name: String,
            payload: Option<PayloadFields>,
            control: Option<Control>,
            fee_sats: Option<u64>,
        ) -> RpcResult<SendResult>;

        /// Reserve a BitName, without revealing it
        #[method(name = "reserve_bitname")]
        async fn reserve_bitname(
            &self,
            plain_name: String,
            fee_sats: Option<u64>,
        ) -> RpcResult<Txid>;

        /// See what a transaction would do before signing it
        #[method(name = "review_transaction")]
        async fn review_transaction(
            &self,
            transaction: PartialTransaction,
        ) -> RpcResult<TransactionReview>;

        /// Send an encrypted message to a BitName, together with coins. The
        /// default is the least that the BitName asks for.
        #[method(name = "send_paymail")]
        async fn send_paymail(
            &self,
            to: NameRef,
            message: String,
            value_sats: Option<u64>,
            fee_sats: u64,
        ) -> RpcResult<Txid>;

        /// Set what a BitName tells others. Fields that aren't given are
        /// removed. `second_payload` is in hex, and has at most 479 bytes.
        #[method(name = "set_bitname_payload")]
        async fn set_bitname_payload(
            &self,
            name: NameRef,
            payload: PayloadFields,
            second_payload: Option<String>,
            fee_sats: u64,
        ) -> RpcResult<SendResult>;

        /// Set the wallet seed from a mnemonic seed phrase
        #[open_api_method(output_schema(ToSchema))]
        #[method(name = "set_seed_from_mnemonic")]
        async fn set_seed_from_mnemonic(
            &self,
            mnemonic: String,
        ) -> RpcResult<()>;

        /// Sign an arbitrary message with the specified public key
        #[method(name = "sign_arbitrary_msg")]
        async fn sign_arbitrary_msg(
            &self,
            public_key: PublicKey,
            msg: String,
        ) -> RpcResult<Signature>;

        /// Sign an arbitrary message with the secret key for the specified address
        #[method(name = "sign_arbitrary_msg_as_addr")]
        async fn sign_arbitrary_msg_as_addr(
            &self,
            address: Address,
            msg: String,
        ) -> RpcResult<Authorization>;

        /// Add every signature that this wallet can make. The transaction is
        /// sent once it is complete, unless `broadcast` is `false`. Review it
        /// first with `review_transaction`.
        #[method(name = "sign_partial_transaction")]
        async fn sign_partial_transaction(
            &self,
            transaction: PartialTransaction,
            broadcast: Option<bool>,
        ) -> RpcResult<SendResult>;

        /// Sign a transaction, and optionally broadcast it. If it lists no
        /// approvals, they are filled in.
        #[method(name = "sign_transaction")]
        async fn sign_transaction(
            &self,
            transaction: Transaction,
            broadcast: Option<bool>,
        ) -> RpcResult<SendResult>;

        /// Spend coins that a BitName holds. Coins in savings are announced
        /// first and can be withdrawn after a wait, unless the name is
        /// Unlocked or `skip_wait` is set, which needs the deepest vault.
        #[method(name = "spend_bitname_coins")]
        async fn spend_bitname_coins(
            &self,
            name: NameRef,
            from_savings: bool,
            payments: Vec<Payment>,
            fee_sats: u64,
            skip_wait: Option<bool>,
        ) -> RpcResult<SendResult>;

        /// Verify a signature on a message against the specified public key.
        /// Returns `true` if the signature is valid
        #[method(name = "verify_signature")]
        async fn verify_signature(
            &self,
            signature: Signature,
            public_key: PublicKey,
            dst: Dst,
            msg: String,
        ) -> RpcResult<bool>;
    }
}

#[cfg(test)]
mod test;
