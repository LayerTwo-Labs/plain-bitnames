use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{FilledOutput, OutPoint, WithdrawalBundle};

#[derive(
    Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema,
)]
pub struct BitNameReservationPosition {
    pub mainchain: u32,
    pub sidechain: u32,
    /// Index of the reservation transaction within its sidechain block.
    pub tx_index: u32,
}

impl BitNameReservationPosition {
    /// An older reservation wins a contest for the same name
    pub fn is_older_than(&self, other: &Self) -> bool {
        (self.sidechain, self.tx_index) < (other.sidechain, other.tx_index)
    }
}

/// Information we have regarding a withdrawal bundle
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub enum WithdrawalBundleInfo {
    /// Withdrawal bundle is known
    Known(WithdrawalBundle),
    /// Withdrawal bundle is unknown but unconfirmed / failed
    Unknown,
    /// If an unknown withdrawal bundle is confirmed, ALL UTXOs are
    /// considered spent.
    UnknownConfirmed {
        spend_utxos: BTreeMap<OutPoint, FilledOutput>,
    },
}
