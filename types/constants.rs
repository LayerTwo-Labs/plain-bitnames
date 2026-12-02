use crate::{Network, authorization::VerifyingKey};

/// Number of sidechain blocks that must elapse before a BitName reservation
/// can be used in a registration transaction.
pub const MIN_RESERVATION_AGE: u32 = 1;

/// Maximum age of a BitName reservation, in mainchain blocks. Reservations
/// become unspendable after they reach this age.
pub const MAX_RESERVATION_AGE: u32 = 432;

/// Number of mainchain blocks after the mainchain block that BMMs the
/// sidechain genesis block before batch ICANN registrations permanently expire
/// (~1 year at 144 blocks/day).
pub const BATCH_ICANN_SUNSET_BLOCKS: u32 = 52_560;

mod forknet {
    use std::sync::LazyLock;

    use crate::authorization::VerifyingKey;

    const BATCH_ICANN_VERIFYING_KEY_BYTES: [u8; 32] =
        // FIXME: choose a real key
        hex_literal::hex!(
            "0000000000000000000000000000000000000000000000000000000000000000"
        );

    pub static BATCH_ICANN_VERIFYING_KEY: LazyLock<VerifyingKey> =
        LazyLock::new(|| {
            let compressed = curve25519_dalek::ristretto::CompressedRistretto(
                BATCH_ICANN_VERIFYING_KEY_BYTES,
            );
            let decompressed =
                compressed.decompress().expect("invalid batch ICANN pubkey");
            VerifyingKey::new(decompressed)
        });
}

mod mainnet {
    use std::sync::LazyLock;

    use crate::authorization::VerifyingKey;

    const BATCH_ICANN_VERIFYING_KEY_BYTES: [u8; 32] =
        // FIXME: choose a real key
        hex_literal::hex!(
            "0000000000000000000000000000000000000000000000000000000000000000"
        );

    pub static BATCH_ICANN_VERIFYING_KEY: LazyLock<VerifyingKey> =
        LazyLock::new(|| {
            let compressed = curve25519_dalek::ristretto::CompressedRistretto(
                BATCH_ICANN_VERIFYING_KEY_BYTES,
            );
            let decompressed =
                compressed.decompress().expect("invalid batch ICANN pubkey");
            VerifyingKey::new(decompressed)
        });
}

pub mod regtest {
    use std::sync::LazyLock;

    use crate::authorization::{SigningKey, VerifyingKey};

    pub static BATCH_ICANN_SIGNING_KEY: LazyLock<SigningKey> =
        LazyLock::new(|| {
            let mut hasher = blake3::Hasher::new_derive_key(
                "BitNames regtest batch ICANN key",
            );
            hasher.update(b"regtest");
            let mut key_material = [0u8; 64];
            hasher.finalize_xof().fill(&mut key_material);
            let scalar = curve25519_dalek::Scalar::from_bytes_mod_order_wide(
                &key_material,
            );
            SigningKey::from_scalar(scalar)
                .expect("regtest batch ICANN scalar should be non-zero")
        });

    /// Verifying key for batch ICANN registrations on regtest.
    pub static BATCH_ICANN_VERIFYING_KEY: LazyLock<VerifyingKey> =
        LazyLock::new(|| VerifyingKey::from(&*BATCH_ICANN_SIGNING_KEY));
}

mod signet {
    use std::sync::LazyLock;

    use crate::authorization::VerifyingKey;

    const BATCH_ICANN_VERIFYING_KEY_BYTES: [u8; 32] =
        // FIXME: choose a real key
        hex_literal::hex!(
            "0000000000000000000000000000000000000000000000000000000000000000"
        );

    pub static BATCH_ICANN_VERIFYING_KEY: LazyLock<VerifyingKey> =
        LazyLock::new(|| {
            let compressed = curve25519_dalek::ristretto::CompressedRistretto(
                BATCH_ICANN_VERIFYING_KEY_BYTES,
            );
            let decompressed =
                compressed.decompress().expect("invalid batch ICANN pubkey");
            VerifyingKey::new(decompressed)
        });
}

/// Verifying key authorized to sign batch ICANN registrations on `network`.
pub fn batch_icann_verifying_key(network: Network) -> &'static VerifyingKey {
    match network {
        Network::Forknet => &forknet::BATCH_ICANN_VERIFYING_KEY,
        Network::Mainnet => &mainnet::BATCH_ICANN_VERIFYING_KEY,
        Network::Regtest => &regtest::BATCH_ICANN_VERIFYING_KEY,
        Network::Signet => &signet::BATCH_ICANN_VERIFYING_KEY,
    }
}
