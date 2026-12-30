//! Operations on BitNames

use borsh::BorshSerialize;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    BitName, BitNameSeqId, Hash, Output,
    name::{Friend, NameSetup, Owner, UnitsNeeded},
    util::serde::hexstr_human_readable,
};

/// A change that waits before it takes effect. Only one of each kind can wait
/// at a time.
#[derive(
    BorshSerialize,
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
    ToSchema,
)]
#[cfg_attr(feature = "clap", derive(clap::ValueEnum))]
pub enum PendingKind {
    Unlock,
    Owner,
    Vault,
    UnitsNeeded,
    Name,
}

/// New units for a friend. `None` removes the friend.
#[derive(
    BorshSerialize,
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    PartialEq,
    Serialize,
    ToSchema,
)]
pub struct FriendChange {
    pub id: BitNameSeqId,
    pub units: Option<u8>,
}

/// Reveals a name that was reserved earlier
#[derive(
    BorshSerialize,
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    PartialEq,
    Serialize,
    ToSchema,
)]
pub struct RevealedName {
    pub name_hash: BitName,
    /// Nonce used for the reservation commitment
    #[schema(value_type = String)]
    #[serde(with = "hexstr_human_readable")]
    pub nonce: Hash,
}

impl RevealedName {
    /// Commitment of the reservation that this name must burn
    pub fn commitment(&self) -> Hash {
        blake3::keyed_hash(&self.nonce, &self.name_hash.0).into()
    }
}

/// An operation on one BitName. Who must sign each one is checked against
/// table 1, using the names listed in `Transaction::approvals`.
#[derive(
    BorshSerialize,
    Clone,
    Debug,
    Deserialize,
    Eq,
    PartialEq,
    Serialize,
    ToSchema,
)]
pub enum NameOp {
    Register {
        name: RevealedName,
        #[schema(value_type = String)]
        #[serde(with = "hexstr_human_readable")]
        payload_hash: Hash,
        setup: NameSetup,
    },
    SetPayload {
        id: BitNameSeqId,
        #[schema(value_type = String)]
        #[serde(with = "hexstr_human_readable")]
        payload_hash: Hash,
    },
    /// Set the first friends list of an Unlocked name, which locks it
    SetFirstFriends {
        id: BitNameSeqId,
        friends: Vec<Friend>,
        vault: Option<BitNameSeqId>,
    },
    ChangeFriends {
        id: BitNameSeqId,
        changes: Vec<FriendChange>,
    },
    ChangeUnitsNeeded {
        id: BitNameSeqId,
        units_needed: UnitsNeeded,
    },
    /// Add, change or remove the vault
    ChangeVault {
        id: BitNameSeqId,
        vault: Option<BitNameSeqId>,
        /// Skip the wait: the deepest vault signs too
        with_deepest_vault: bool,
    },
    /// Change the live key, or a group's members
    ChangeOwner {
        id: BitNameSeqId,
        owner: Owner,
        /// Skip the wait: the vault or the deepest vault signs too
        with_vault: bool,
    },
    ChangeName {
        id: BitNameSeqId,
        name: RevealedName,
    },
    /// Cancel a pending change. Signed by the owner or the vault.
    CancelChange {
        id: BitNameSeqId,
        change: PendingKind,
    },
    /// Mark a name Compromised. Signed by `by`, a friend or the vault.
    Mark {
        id: BitNameSeqId,
        by: BitNameSeqId,
    },
    WithdrawMark {
        id: BitNameSeqId,
        by: BitNameSeqId,
    },
    /// Signed by the vault
    ClearMarks {
        id: BitNameSeqId,
    },
    /// Replace the live key at once. Signed by the vault alone.
    VaultReset {
        id: BitNameSeqId,
        owner: Owner,
    },
    /// A friend's message in favour of a new live key
    SignRecovery {
        id: BitNameSeqId,
        by: BitNameSeqId,
        owner: Owner,
    },
    /// Take back all the units that `by` gave
    WithdrawRecovery {
        id: BitNameSeqId,
        by: BitNameSeqId,
    },
    /// Stop one recovery, or all of them. Signed by the vault.
    StopRecovery {
        id: BitNameSeqId,
        owner: Option<Owner>,
    },
    Unlock {
        id: BitNameSeqId,
        /// Skip the wait: the deepest vault signs too
        with_deepest_vault: bool,
    },
    Lock {
        id: BitNameSeqId,
    },
    /// Sell an Unlocked name. The buyer pays in the same transaction.
    Sell {
        id: BitNameSeqId,
        setup: NameSetup,
    },
    /// Assign or reassign an ICANN name. Signed by the ICANN Superkey.
    AssignIcann {
        plain_name: String,
        setup: NameSetup,
    },
    /// Give a Pre-Registered name to its rightful owner
    Release {
        id: BitNameSeqId,
        owner: Owner,
    },
    /// Announce a withdrawal from savings to destinations that can't change
    AnnounceWithdrawal {
        id: BitNameSeqId,
        destinations: Vec<Output>,
    },
    /// Complete an announced withdrawal. Anyone can do this. The first
    /// `n_destinations` outputs must be the announced ones.
    CompleteWithdrawal {
        id: BitNameSeqId,
        n_destinations: u32,
    },
    /// Return a waiting withdrawal to savings. Signed by the owner or the
    /// vault.
    CancelWithdrawal {
        id: BitNameSeqId,
    },
}

/// Who signs an operation, in relation to the name that it acts on
#[derive(
    Clone,
    Copy,
    Debug,
    Deserialize,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
)]
pub enum OpSigner {
    Owner,
    /// A name that says it is the vault or a friend
    Other(BitNameSeqId),
    /// The vault, or the owner of a Pre-Registered name
    Vault,
}

impl NameOp {
    /// Who signs this operation. `None` if anyone can send it, or if it doesn't
    /// act on a known ID.
    ///
    /// `approvals` are the names that approve the transaction. Some operations
    /// can be signed by either the owner or the vault.
    pub fn signer(
        &self,
        approvals: &[BitNameSeqId],
    ) -> Option<(BitNameSeqId, OpSigner)> {
        let id = self.id()?;
        let signer = match self {
            Self::Register { .. }
            | Self::AssignIcann { .. }
            | Self::CompleteWithdrawal { .. } => return None,
            Self::SetPayload { .. }
            | Self::SetFirstFriends { .. }
            | Self::ChangeFriends { .. }
            | Self::ChangeUnitsNeeded { .. }
            | Self::ChangeVault { .. }
            | Self::ChangeOwner { .. }
            | Self::ChangeName { .. }
            | Self::Unlock { .. }
            | Self::Lock { .. }
            | Self::Sell { .. }
            | Self::AnnounceWithdrawal { .. } => OpSigner::Owner,
            Self::CancelChange { .. } | Self::CancelWithdrawal { .. } => {
                if approvals.contains(&id) {
                    OpSigner::Owner
                } else {
                    OpSigner::Vault
                }
            }
            Self::Mark { by, .. }
            | Self::WithdrawMark { by, .. }
            | Self::SignRecovery { by, .. }
            | Self::WithdrawRecovery { by, .. } => OpSigner::Other(*by),
            Self::ClearMarks { .. }
            | Self::VaultReset { .. }
            | Self::StopRecovery { .. }
            | Self::Release { .. } => OpSigner::Vault,
        };
        Some((id, signer))
    }

    /// The BitName that this operation acts on, if it is known beforehand
    pub fn id(&self) -> Option<BitNameSeqId> {
        match self {
            Self::Register { .. } | Self::AssignIcann { .. } => None,
            Self::SetPayload { id, .. }
            | Self::SetFirstFriends { id, .. }
            | Self::ChangeFriends { id, .. }
            | Self::ChangeUnitsNeeded { id, .. }
            | Self::ChangeVault { id, .. }
            | Self::ChangeOwner { id, .. }
            | Self::ChangeName { id, .. }
            | Self::CancelChange { id, .. }
            | Self::Mark { id, .. }
            | Self::WithdrawMark { id, .. }
            | Self::ClearMarks { id }
            | Self::VaultReset { id, .. }
            | Self::SignRecovery { id, .. }
            | Self::WithdrawRecovery { id, .. }
            | Self::StopRecovery { id, .. }
            | Self::Unlock { id, .. }
            | Self::Lock { id }
            | Self::Sell { id, .. }
            | Self::Release { id, .. }
            | Self::AnnounceWithdrawal { id, .. }
            | Self::CompleteWithdrawal { id, .. }
            | Self::CancelWithdrawal { id } => Some(*id),
        }
    }

    /// The reservation that this operation burns
    pub fn revealed_name(&self) -> Option<&RevealedName> {
        match self {
            Self::Register { name, .. } | Self::ChangeName { name, .. } => {
                Some(name)
            }
            _ => None,
        }
    }

    /// Payload hash set by this operation
    pub fn payload_hash(&self) -> Option<&Hash> {
        match self {
            Self::Register { payload_hash, .. }
            | Self::SetPayload { payload_hash, .. } => Some(payload_hash),
            _ => None,
        }
    }
}

/// Hash stored in a coin that waits to be withdrawn from savings
pub fn destinations_hash(destinations: &[Output]) -> Hash {
    crate::hashes::hash_with_scratch_buffer(destinations)
}
