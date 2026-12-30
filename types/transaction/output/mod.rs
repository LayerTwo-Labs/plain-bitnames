use borsh::BorshSerialize;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    GetValue,
    address::Address,
    hashes::{Hash, Txid},
    transaction::outpoint::OutPoint,
    util,
};

mod content;
pub use content::{
    BitcoinContent, Content, Filled as FilledContent, WithdrawalContent,
};
mod owner;
pub use owner::{CoinOwner, CoinVersion};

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
pub struct Output {
    pub owner: CoinOwner,
    pub content: Content,
    #[serde(with = "util::serde::hexstr_human_readable")]
    pub memo: Vec<u8>,
}

impl Output {
    pub fn new(owner: impl Into<CoinOwner>, content: Content) -> Self {
        Self {
            owner: owner.into(),
            content,
            memo: Vec::new(),
        }
    }

    /// Address of the owner, unless a BitName owns this output
    pub fn address(&self) -> Option<Address> {
        self.owner.address()
    }

    /// Canonical size in bytes. The canonical encoding is used for hashing,
    /// but other encodings may be used at eg. networking, rpc levels.
    #[inline(always)]
    pub(crate) fn canonical_size(&self) -> borsh::io::Result<u64> {
        borsh::object_length(self).map(|size| size as u64)
    }

    /// true if the output content corresponds to a reservation
    pub fn is_reservation(&self) -> bool {
        self.content.is_reservation()
    }

    /// `true` if the output content corresponds to a value output
    pub fn is_value(&self) -> bool {
        match self.content {
            Content::Bitcoin(_) | Content::Withdrawal { .. } => true,
            Content::BitNameReservation => false,
        }
    }
}

impl GetValue for Output {
    #[inline(always)]
    fn get_value(&self) -> bitcoin::Amount {
        self.content.get_value()
    }
}

/// Representation of output that includes asset type
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema)]
pub struct FilledOutput {
    pub owner: CoinOwner,
    pub content: FilledContent,
    #[serde(with = "util::serde::hexstr_human_readable")]
    pub memo: Vec<u8>,
}

impl FilledOutput {
    /// construct a new filled output
    #[inline(always)]
    pub fn new(owner: impl Into<CoinOwner>, content: FilledContent) -> Self {
        Self {
            owner: owner.into(),
            content,
            memo: Vec::new(),
        }
    }

    /// Construct a new Bitcoin value output
    #[inline(always)]
    pub fn new_bitcoin_value(
        owner: impl Into<CoinOwner>,
        amount: bitcoin::Amount,
    ) -> Self {
        Self::new(owner, FilledContent::new_bitcoin_value(amount))
    }

    /// Address of the owner, unless a BitName owns this output
    pub fn address(&self) -> Option<Address> {
        self.owner.address()
    }

    /// accessor for content
    pub fn content(&self) -> &FilledContent {
        &self.content
    }

    /// true if the output content corresponds to a reservation
    pub fn is_reservation(&self) -> bool {
        self.content.is_reservation()
    }

    /// returns the reservation txid and commitment if the filled output
    /// content corresponds to a BitName reservation output.
    pub fn reservation_data(&self) -> Option<(&Txid, &Hash)> {
        self.content.reservation_data()
    }

    /// returns the reservation commitment if the filled output content
    /// corresponds to a BitName reservation output.
    pub fn reservation_commitment(&self) -> Option<&Hash> {
        self.content.reservation_commitment()
    }
}

impl From<FilledOutput> for Output {
    fn from(filled: FilledOutput) -> Self {
        Self {
            owner: filled.owner,
            content: filled.content.into(),
            memo: filled.memo,
        }
    }
}

impl GetValue for FilledOutput {
    fn get_value(&self) -> bitcoin::Amount {
        self.content.get_value()
    }
}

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
pub struct PointedOutput<OutputKind = Output> {
    pub outpoint: OutPoint,
    pub output: OutputKind,
}
