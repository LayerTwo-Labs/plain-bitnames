//! Requests and responses about BitNames

use plain_bitnames_types::{
    Address, BitNameSeqId, CoinOwner, FilledOutput, OutPoint, PublicKey, Txid,
    name::{
        Friend, NameInfo, NameRef, Owner, PayloadFields, UnitsNeeded,
        WaitingWithdrawal,
    },
    transaction::PartialTransaction,
    wallet::NameRole,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// Coins that wait to leave a BitName's savings
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub struct WaitingCoin {
    pub outpoint: OutPoint,
    pub value_sats: u64,
    #[serde(flatten)]
    pub waiting: WaitingWithdrawal,
}

/// Everything that this node knows about a BitName
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub struct BitNameDetails {
    #[serde(flatten)]
    pub info: NameInfo,
    /// Address of an onion service that uses the owner key, or the one that
    /// the payload gives for a multisig name
    pub onion: Option<String>,
    /// Key to encrypt messages to
    pub encryption_key: Option<PublicKey>,
    /// `null` if there is no payload, or this node doesn't have it
    pub payload: Option<PayloadFields>,
    /// Second payload in hex, on nodes that keep table 3
    pub second_payload: Option<String>,
    pub spending_sats: u64,
    /// Including coins that wait to be withdrawn
    pub savings_sats: u64,
    pub waiting_withdrawals: Vec<WaitingCoin>,
}

/// A BitName that this wallet has something to do with
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub struct MyBitName {
    pub role: NameRole,
    #[serde(flatten)]
    pub details: BitNameDetails,
}

/// Who controls a BitName after a registration or purchase
#[derive(
    Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, ToSchema,
)]
#[serde(default)]
pub struct Control {
    /// `null` for a new key of this wallet
    pub owner: Option<Owner>,
    pub vault: Option<BitNameSeqId>,
    pub friends: Vec<Friend>,
    pub units_needed: UnitsNeeded,
}

/// What happened to a transaction that this wallet signed
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SendResult {
    /// It has every signature, and was sent
    Sent { txid: Txid },
    /// It has every signature, and wasn't sent because the caller asked for
    /// that
    Signed { transaction: PartialTransaction },
    /// Pass `transaction` to the wallets that still have to sign it
    NeedsSignatures {
        /// BitNames that still have to sign
        missing: Vec<NameLabel>,
        /// Addresses whose owners still have to sign
        missing_addresses: Vec<Address>,
        transaction: PartialTransaction,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct NameLabel {
    pub id: BitNameSeqId,
    /// Plaintext name, if it is known
    pub name: Option<String>,
}

impl std::fmt::Display for NameLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.name {
            Some(name) => write!(f, "{name} ({})", self.id),
            None => self.id.fmt(f),
        }
    }
}

/// What a transaction would do, to check before signing it
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub struct TransactionReview {
    pub spends: Vec<FilledOutput>,
    pub fee_sats: u64,
    /// Change of this wallet's balance
    pub wallet_change_sats: i64,
    /// BitNames of this wallet that would approve, and haven't signed yet
    pub would_sign: Vec<NameLabel>,
    pub missing: Vec<NameLabel>,
    pub missing_addresses: Vec<Address>,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub struct Payment {
    /// Address, BitName, or `<BitName> (savings)`
    pub dest: plain_bitnames_types::name::Destination,
    pub value_sats: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub struct PaymailMessage {
    pub outpoint: OutPoint,
    pub to: NameLabel,
    pub value_sats: u64,
    /// Block height, if it is in a block
    pub height: Option<u32>,
    /// Decrypted text. `null` if this wallet can't decrypt it.
    pub message: Option<String>,
    /// Memo in hex
    pub memo: String,
}

/// Something about a BitName that its owner, vault or friends should know
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct NameAlert {
    pub name: NameLabel,
    pub role: NameRole,
    /// Someone may be taking the name or its coins
    pub urgent: bool,
    pub message: String,
}

/// A coin owner, and a way to write it for people
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub struct ResolvedDestination {
    pub owner: CoinOwner,
    /// What to paste as the address of a deposit from the mainchain
    pub deposit_address: Option<String>,
}

/// Selects a page of BitNames
#[derive(Clone, Debug, Default, Deserialize, Serialize, ToSchema)]
#[serde(default)]
pub struct ListBitNames {
    /// First ID
    pub start: Option<NameRef>,
    /// Most names to return
    pub limit: Option<u32>,
}
