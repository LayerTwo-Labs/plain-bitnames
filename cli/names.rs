//! Commands about BitNames

use std::net::{SocketAddrV4, SocketAddrV6};

use clap::{Args, Subcommand};
use jsonrpsee::core::client::ClientT;
use plain_bitnames_app_rpc_api::{
    names::{Control, ListBitNames, Payment},
    node::RpcClient as _,
    wallet::RpcClient as _,
};
use plain_bitnames_types::{
    BitNameSeqId, OutPoint, PublicKey,
    name::{
        Destination, Friend, FriendChange, FriendRef, NameOp, NameRef, Owner,
        OwnerRef, PayloadFields, PendingKind, UnitsNeeded,
    },
    transaction::PartialTransaction,
};

use crate::JsonParser;

/// Who controls a BitName
#[derive(Clone, Debug, Args)]
pub struct ControlArgs {
    /// Owner key, or a group such as `2-of-3:alice,bob,carol`.
    /// By default, this is a new key of this wallet.
    #[arg(long)]
    owner: Option<OwnerRef>,
    /// BitName that can undo what the owner key does
    #[arg(long)]
    vault: Option<NameRef>,
    /// Friend that can help to recover the BitName, with units, such as
    /// `alice=100`. Can be used more than once.
    #[arg(long = "friend")]
    friends: Vec<FriendRef>,
    /// Units that friends need for a recovery
    #[arg(long, default_value_t)]
    units_needed: UnitsNeeded,
}

/// Fields of a payload. The ones that are left out are empty.
#[derive(Clone, Debug, Args)]
pub struct PayloadArgs {
    /// IPv4 address and port
    #[arg(long)]
    ipv4: Option<SocketAddrV4>,
    /// IPv6 address and port
    #[arg(long)]
    ipv6: Option<SocketAddrV6>,
    /// Minimum value of a PayMail message
    #[arg(long)]
    paymail_fee_sats: Option<u64>,
    /// Key to encrypt messages to, if it isn't the owner key
    #[arg(long)]
    encryption_key: Option<PublicKey>,
    #[arg(long)]
    greeting: Option<String>,
    #[arg(long)]
    z_address: Option<String>,
    #[arg(long)]
    contacts: Option<String>,
    /// .onion address, for a BitName that a group owns
    #[arg(long)]
    onion: Option<String>,
}

impl From<PayloadArgs> for PayloadFields {
    fn from(args: PayloadArgs) -> Self {
        let PayloadArgs {
            ipv4,
            ipv6,
            paymail_fee_sats,
            encryption_key,
            greeting,
            z_address,
            contacts,
            onion,
        } = args;
        Self {
            ipv4,
            ipv6,
            paymail_fee_sats,
            encryption_key,
            greeting,
            z_address,
            contacts,
            onion,
            ..Self::default()
        }
    }
}

/// BitNames can be given as an ID such as `1739-0129`, or as a plaintext name.
/// Commands that need signatures of other wallets print a partial transaction,
/// for the others to use with `sign-partial-transaction`.
#[derive(Clone, Debug, Subcommand)]
pub enum NameCommand {
    /// Show everything that this node knows about a BitName
    Bitname { name: NameRef },
    /// Show warnings about the wallet's BitNames, and the ones that it guards
    BitnameAlerts,
    /// List BitNames, in the order of their IDs
    Bitnames {
        /// First BitName to list
        #[arg(long)]
        start: Option<NameRef>,
        #[arg(long)]
        limit: Option<u32>,
    },
    /// List the BitNames that have this one as a vault, friend or group member
    BitnamesListing { name: NameRef },
    /// Create a transaction that buys an Unlocked BitName. The seller has to
    /// sign it too.
    BuyBitname {
        name: NameRef,
        #[arg(long)]
        price_sats: u64,
        /// Where the seller wants the payment
        #[arg(long)]
        pay_to: Destination,
        #[command(flatten)]
        control: Box<ControlArgs>,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Cancel an announced change. The owner or the vault can do this.
    CancelBitnameChange {
        name: NameRef,
        change: PendingKind,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Return coins that wait to be withdrawn to a BitName's savings
    CancelSavingsWithdrawal {
        name: NameRef,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Change the friends of a BitName
    ChangeBitnameFriends {
        name: NameRef,
        /// Add a friend or change its units, such as `alice=100`
        #[arg(long = "friend", required_unless_present = "remove")]
        friends: Vec<FriendRef>,
        #[arg(long)]
        remove: Vec<NameRef>,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Change the plaintext name to one that this wallet reserved
    ChangeBitnameName {
        name: NameRef,
        new_name: String,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Change the owner key or group
    ChangeBitnameOwner {
        name: NameRef,
        /// Key, or a group such as `2-of-3:alice,bob,carol`.
        /// By default, this is a new key of this wallet.
        #[arg(long)]
        owner: Option<OwnerRef>,
        /// Skip the wait: the vault signs too
        #[arg(long)]
        with_vault: bool,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Add, change or remove the vault
    ChangeBitnameVault {
        name: NameRef,
        /// The new vault. By default, the vault is removed.
        #[arg(long)]
        vault: Option<NameRef>,
        /// Skip the wait: the deepest vault signs too
        #[arg(long)]
        with_deepest_vault: bool,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Change how many units friends need for a recovery
    ChangeBitnameUnitsNeeded {
        name: NameRef,
        units_needed: UnitsNeeded,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Remove all Compromised marks. The vault does this.
    ClearBitnameMarks {
        name: NameRef,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Complete an announced withdrawal from savings
    CompleteSavingsWithdrawal {
        /// The waiting coin in JSON, as `bitname` shows it
        #[arg(value_parser = JsonParser::<OutPoint>::parse)]
        outpoint: OutPoint,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Lock a BitName, so that it can't be sold
    LockBitname {
        name: NameRef,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Mark a BitName as Compromised. A friend or the vault does this.
    MarkBitname {
        name: NameRef,
        /// The friend or vault that marks it
        #[arg(long)]
        by: NameRef,
        #[arg(long)]
        fee_sats: u64,
    },
    /// List the BitNames that this wallet owns or guards
    MyBitnames,
    /// Send a transaction with any BitName operation, given as JSON
    BitnameOp {
        #[arg(value_parser = JsonParser::<NameOp>::parse)]
        op: NameOp,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Help to recover a BitName, by naming its new owner
    RecoverBitname {
        name: NameRef,
        /// The friend that helps
        #[arg(long)]
        by: NameRef,
        /// The new owner key, or a group such as `2-of-3:alice,bob,carol`
        #[arg(long)]
        owner: OwnerRef,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Register a BitName that this wallet reserved
    RegisterBitname {
        plain_name: String,
        #[command(flatten)]
        payload: Box<PayloadArgs>,
        #[command(flatten)]
        control: Box<ControlArgs>,
        #[arg(long)]
        fee_sats: Option<u64>,
    },
    /// Reserve a BitName. Endings such as .p2p, .bit and .ecash all mean the same
    /// name, so they can be left out.
    ReserveBitname {
        plain_name: String,
        #[arg(long)]
        fee_sats: Option<u64>,
    },
    /// Replace the owner at once. The vault does this.
    ResetBitname {
        name: NameRef,
        /// By default, this is a new key of this wallet
        #[arg(long)]
        owner: Option<OwnerRef>,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Show what a partial transaction does, before signing it
    ReviewTransaction {
        #[arg(value_parser = JsonParser::<PartialTransaction>::parse)]
        transaction: PartialTransaction,
    },
    /// Send an encrypted message to a BitName
    SendPaymail {
        to: NameRef,
        message: String,
        /// By default, this is the least that the BitName accepts
        #[arg(long)]
        value_sats: Option<u64>,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Replace the payload of a BitName
    SetBitnamePayload {
        name: NameRef,
        #[command(flatten)]
        payload: Box<PayloadArgs>,
        /// Second payload, in hex
        #[arg(long)]
        second_payload: Option<String>,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Set the first friends of an Unlocked BitName, which locks it
    SetFirstFriends {
        name: NameRef,
        /// Friend with units, such as `alice=100`
        #[arg(long = "friend", required = true)]
        friends: Vec<FriendRef>,
        #[arg(long)]
        vault: Option<NameRef>,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Add this wallet's signatures to a partial transaction, and send it if it
    /// is complete
    SignPartialTransaction {
        #[arg(value_parser = JsonParser::<PartialTransaction>::parse)]
        transaction: PartialTransaction,
        /// Don't send the transaction
        #[arg(long)]
        no_broadcast: bool,
    },
    /// Spend coins that a BitName holds. The wallet pays the fee.
    SpendBitnameCoins {
        name: NameRef,
        dest: Destination,
        #[arg(long)]
        value_sats: u64,
        /// Spend from savings. This only announces the withdrawal, unless the
        /// BitName is Unlocked.
        #[arg(long)]
        savings: bool,
        /// Skip the wait: the deepest vault signs too
        #[arg(long, requires = "savings")]
        skip_wait: bool,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Stop a recovery. The vault does this.
    StopBitnameRecovery {
        name: NameRef,
        /// The new owner in that recovery. By default, all are stopped.
        #[arg(long)]
        owner: Option<OwnerRef>,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Unlock a BitName, so that it can be sold
    UnlockBitname {
        name: NameRef,
        /// Skip the wait: the deepest vault signs too
        #[arg(long)]
        with_deepest_vault: bool,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Withdraw a Compromised mark
    WithdrawBitnameMark {
        name: NameRef,
        #[arg(long)]
        by: NameRef,
        #[arg(long)]
        fee_sats: u64,
    },
    /// Take back a friend's help with a recovery
    WithdrawBitnameRecovery {
        name: NameRef,
        #[arg(long)]
        by: NameRef,
        #[arg(long)]
        fee_sats: u64,
    },
}

async fn resolve<C: ClientT + Sync>(
    client: &C,
    name: NameRef,
) -> anyhow::Result<BitNameSeqId> {
    if let NameRef::Id(id) = name {
        return Ok(id);
    }
    client
        .bitname_id(name.clone())
        .await?
        .ok_or_else(|| anyhow::anyhow!("BitName `{name}` doesn't exist"))
}

async fn resolve_opt<C: ClientT + Sync>(
    client: &C,
    name: Option<NameRef>,
) -> anyhow::Result<Option<BitNameSeqId>> {
    match name {
        Some(name) => Ok(Some(resolve(client, name).await?)),
        None => Ok(None),
    }
}

async fn resolve_owner<C: ClientT + Sync>(
    client: &C,
    owner: OwnerRef,
) -> anyhow::Result<Owner> {
    match owner {
        OwnerRef::Key(key) => Ok(Owner::Key(key)),
        OwnerRef::Group { kind, members } => {
            let mut ids = Vec::with_capacity(members.len());
            for member in members {
                ids.push(resolve(client, member).await?);
            }
            Ok(Owner::Group { kind, members: ids })
        }
    }
}

/// The given owner, or a new key
async fn owner_or_new<C: ClientT + Sync>(
    client: &C,
    owner: Option<OwnerRef>,
) -> anyhow::Result<Owner> {
    match owner {
        Some(owner) => resolve_owner(client, owner).await,
        None => Ok(Owner::Key(client.get_new_xpubkey().await?.pubkey)),
    }
}

async fn resolve_friends<C: ClientT + Sync>(
    client: &C,
    friends: Vec<FriendRef>,
) -> anyhow::Result<Vec<Friend>> {
    let mut res = Vec::with_capacity(friends.len());
    for FriendRef { name, units } in friends {
        let id = resolve(client, name).await?;
        res.push(Friend { id, units });
    }
    Ok(res)
}

async fn resolve_control<C: ClientT + Sync>(
    client: &C,
    control: ControlArgs,
) -> anyhow::Result<Control> {
    let ControlArgs {
        owner,
        vault,
        friends,
        units_needed,
    } = control;
    Ok(Control {
        owner: match owner {
            Some(owner) => Some(resolve_owner(client, owner).await?),
            None => None,
        },
        vault: resolve_opt(client, vault).await?,
        friends: resolve_friends(client, friends).await?,
        units_needed,
    })
}

async fn send_op<C: ClientT + Sync>(
    client: &C,
    op: NameOp,
    fee_sats: u64,
) -> anyhow::Result<String> {
    let res = client.bitname_op(op, fee_sats).await?;
    Ok(serde_json::to_string_pretty(&res)?)
}

pub async fn handle<C: ClientT + Sync>(
    client: &C,
    command: NameCommand,
) -> anyhow::Result<String> {
    use NameCommand as Cmd;
    let res = match command {
        Cmd::Bitname { name } => {
            serde_json::to_string_pretty(&client.bitname(name).await?)?
        }
        Cmd::BitnameAlerts => {
            serde_json::to_string_pretty(&client.bitname_alerts().await?)?
        }
        Cmd::Bitnames { start, limit } => {
            let page = ListBitNames { start, limit };
            serde_json::to_string_pretty(&client.bitnames(Some(page)).await?)?
        }
        Cmd::BitnamesListing { name } => {
            serde_json::to_string_pretty(&client.bitnames_listing(name).await?)?
        }
        Cmd::MyBitnames => {
            serde_json::to_string_pretty(&client.my_bitnames().await?)?
        }
        Cmd::BuyBitname {
            name,
            price_sats,
            pay_to,
            control,
            fee_sats,
        } => {
            let control = resolve_control(client, *control).await?;
            let res = client
                .buy_bitname(name, price_sats, pay_to, Some(control), fee_sats)
                .await?;
            serde_json::to_string_pretty(&res)?
        }
        Cmd::CancelBitnameChange {
            name,
            change,
            fee_sats,
        } => {
            let id = resolve(client, name).await?;
            send_op(client, NameOp::CancelChange { id, change }, fee_sats)
                .await?
        }
        Cmd::CancelSavingsWithdrawal { name, fee_sats } => {
            let res = client.cancel_savings_withdrawal(name, fee_sats).await?;
            serde_json::to_string_pretty(&res)?
        }
        Cmd::ChangeBitnameFriends {
            name,
            friends,
            remove,
            fee_sats,
        } => {
            let id = resolve(client, name).await?;
            let mut changes: Vec<_> = resolve_friends(client, friends)
                .await?
                .into_iter()
                .map(|Friend { id, units }| FriendChange {
                    id,
                    units: Some(units),
                })
                .collect();
            for name in remove {
                let id = resolve(client, name).await?;
                changes.push(FriendChange { id, units: None });
            }
            send_op(client, NameOp::ChangeFriends { id, changes }, fee_sats)
                .await?
        }
        Cmd::ChangeBitnameName {
            name,
            new_name,
            fee_sats,
        } => {
            let res =
                client.change_bitname_name(name, new_name, fee_sats).await?;
            serde_json::to_string_pretty(&res)?
        }
        Cmd::ChangeBitnameOwner {
            name,
            owner,
            with_vault,
            fee_sats,
        } => {
            let op = NameOp::ChangeOwner {
                id: resolve(client, name).await?,
                owner: owner_or_new(client, owner).await?,
                with_vault,
            };
            send_op(client, op, fee_sats).await?
        }
        Cmd::ChangeBitnameVault {
            name,
            vault,
            with_deepest_vault,
            fee_sats,
        } => {
            let op = NameOp::ChangeVault {
                id: resolve(client, name).await?,
                vault: resolve_opt(client, vault).await?,
                with_deepest_vault,
            };
            send_op(client, op, fee_sats).await?
        }
        Cmd::ChangeBitnameUnitsNeeded {
            name,
            units_needed,
            fee_sats,
        } => {
            let id = resolve(client, name).await?;
            let op = NameOp::ChangeUnitsNeeded { id, units_needed };
            send_op(client, op, fee_sats).await?
        }
        Cmd::ClearBitnameMarks { name, fee_sats } => {
            let id = resolve(client, name).await?;
            send_op(client, NameOp::ClearMarks { id }, fee_sats).await?
        }
        Cmd::CompleteSavingsWithdrawal { outpoint, fee_sats } => {
            let res = client
                .complete_savings_withdrawal(outpoint, fee_sats)
                .await?;
            serde_json::to_string_pretty(&res)?
        }
        Cmd::LockBitname { name, fee_sats } => {
            let id = resolve(client, name).await?;
            send_op(client, NameOp::Lock { id }, fee_sats).await?
        }
        Cmd::MarkBitname { name, by, fee_sats } => {
            let op = NameOp::Mark {
                id: resolve(client, name).await?,
                by: resolve(client, by).await?,
            };
            send_op(client, op, fee_sats).await?
        }
        Cmd::BitnameOp { op, fee_sats } => {
            send_op(client, op, fee_sats).await?
        }
        Cmd::RecoverBitname {
            name,
            by,
            owner,
            fee_sats,
        } => {
            let op = NameOp::SignRecovery {
                id: resolve(client, name).await?,
                by: resolve(client, by).await?,
                owner: resolve_owner(client, owner).await?,
            };
            send_op(client, op, fee_sats).await?
        }
        Cmd::RegisterBitname {
            plain_name,
            payload,
            control,
            fee_sats,
        } => {
            let control = resolve_control(client, *control).await?;
            let res = client
                .register_bitname(
                    plain_name,
                    Some((*payload).into()),
                    Some(control),
                    fee_sats,
                )
                .await?;
            serde_json::to_string_pretty(&res)?
        }
        Cmd::ReserveBitname {
            plain_name,
            fee_sats,
        } => {
            let txid = client.reserve_bitname(plain_name, fee_sats).await?;
            format!("{txid}")
        }
        Cmd::ResetBitname {
            name,
            owner,
            fee_sats,
        } => {
            let op = NameOp::VaultReset {
                id: resolve(client, name).await?,
                owner: owner_or_new(client, owner).await?,
            };
            send_op(client, op, fee_sats).await?
        }
        Cmd::ReviewTransaction { transaction } => {
            let review = client.review_transaction(transaction).await?;
            serde_json::to_string_pretty(&review)?
        }
        Cmd::SendPaymail {
            to,
            message,
            value_sats,
            fee_sats,
        } => {
            let txid = client
                .send_paymail(to, message, value_sats, fee_sats)
                .await?;
            format!("{txid}")
        }
        Cmd::SetBitnamePayload {
            name,
            payload,
            second_payload,
            fee_sats,
        } => {
            let res = client
                .set_bitname_payload(
                    name,
                    (*payload).into(),
                    second_payload,
                    fee_sats,
                )
                .await?;
            serde_json::to_string_pretty(&res)?
        }
        Cmd::SetFirstFriends {
            name,
            friends,
            vault,
            fee_sats,
        } => {
            let op = NameOp::SetFirstFriends {
                id: resolve(client, name).await?,
                friends: resolve_friends(client, friends).await?,
                vault: resolve_opt(client, vault).await?,
            };
            send_op(client, op, fee_sats).await?
        }
        Cmd::SignPartialTransaction {
            transaction,
            no_broadcast,
        } => {
            let res = client
                .sign_partial_transaction(transaction, Some(!no_broadcast))
                .await?;
            serde_json::to_string_pretty(&res)?
        }
        Cmd::SpendBitnameCoins {
            name,
            dest,
            value_sats,
            savings,
            skip_wait,
            fee_sats,
        } => {
            let payments = vec![Payment { dest, value_sats }];
            let res = client
                .spend_bitname_coins(
                    name,
                    savings,
                    payments,
                    fee_sats,
                    Some(skip_wait),
                )
                .await?;
            serde_json::to_string_pretty(&res)?
        }
        Cmd::StopBitnameRecovery {
            name,
            owner,
            fee_sats,
        } => {
            let op = NameOp::StopRecovery {
                id: resolve(client, name).await?,
                owner: match owner {
                    Some(owner) => Some(resolve_owner(client, owner).await?),
                    None => None,
                },
            };
            send_op(client, op, fee_sats).await?
        }
        Cmd::UnlockBitname {
            name,
            with_deepest_vault,
            fee_sats,
        } => {
            let op = NameOp::Unlock {
                id: resolve(client, name).await?,
                with_deepest_vault,
            };
            send_op(client, op, fee_sats).await?
        }
        Cmd::WithdrawBitnameMark { name, by, fee_sats } => {
            let op = NameOp::WithdrawMark {
                id: resolve(client, name).await?,
                by: resolve(client, by).await?,
            };
            send_op(client, op, fee_sats).await?
        }
        Cmd::WithdrawBitnameRecovery { name, by, fee_sats } => {
            let op = NameOp::WithdrawRecovery {
                id: resolve(client, name).await?,
                by: resolve(client, by).await?,
            };
            send_op(client, op, fee_sats).await?
        }
    };
    Ok(res)
}
