//! Nonces and commitments of BitName reservations

use crate::{authorization::SigningKey, hashes::Hash};

/// Nonce of a reservation of `name_hash` by the owner of `signing_key`.
/// The owner can derive it again, so it needs no storage.
pub fn nonce(signing_key: SigningKey, name_hash: &Hash) -> Hash {
    let hmac_key: Hash =
        blake3::hash(signing_key.to_scalar().as_bytes()).into();
    blake3::keyed_hash(&hmac_key, name_hash).into()
}

/// Commitment that a reservation of `name_hash` with `nonce` carries.
/// Compare it as a `blake3::Hash`, which compares in constant time.
pub fn commitment(nonce: &Hash, name_hash: &Hash) -> blake3::Hash {
    blake3::keyed_hash(nonce, name_hash)
}
