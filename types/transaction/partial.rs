//! Transactions that need signatures from more than one wallet

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::{
    GetAddress as _, PublicKey, Transaction,
    authorization::{Authorization, Signature},
    transaction::{AuthorizedTransaction, FilledOutput},
};

/// Signature for a BitName with a single key
#[derive(
    Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize, ToSchema,
)]
pub struct NameSignature {
    pub key: PublicKey,
    pub signature: Signature,
}

/// A transaction with some of its signatures. Wallets pass it around until it
/// is complete.
#[derive(Clone, Debug, Deserialize, Serialize, ToSchema)]
pub struct PartialTransaction {
    pub transaction: Transaction,
    pub authorizations: Vec<Authorization>,
    pub name_signatures: Vec<NameSignature>,
}

impl PartialTransaction {
    pub fn new(transaction: Transaction) -> Self {
        Self {
            transaction,
            authorizations: Vec::new(),
            name_signatures: Vec::new(),
        }
    }

    /// Put the signatures in order. `spent_utxos` are the outputs that the
    /// inputs spend, and `name_keys` are the keys of the BitNames that approve
    /// the transaction. Returns `None` if signatures are missing.
    pub fn complete(
        &self,
        spent_utxos: &[FilledOutput],
        name_keys: &[PublicKey],
    ) -> Option<AuthorizedTransaction> {
        let authorizations = spent_utxos
            .iter()
            .filter_map(|output| output.owner.address())
            .map(|address| {
                self.authorizations
                    .iter()
                    .find(|authorization| {
                        authorization.get_address() == address
                    })
                    .cloned()
            })
            .collect::<Option<_>>()?;
        let name_signatures = name_keys
            .iter()
            .map(|key| {
                self.name_signatures
                    .iter()
                    .find(|signature| signature.key == *key)
                    .map(|signature| signature.signature)
            })
            .collect::<Option<_>>()?;
        Some(AuthorizedTransaction {
            transaction: self.transaction.clone(),
            authorizations,
            name_signatures,
        })
    }
}
