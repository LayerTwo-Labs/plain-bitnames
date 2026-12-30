//! Tor v3 onion service addresses from owner keys

use curve25519_dalek::{Scalar, edwards::CompressedEdwardsY};
use sha3::{Digest as _, Sha3_256};

use crate::PublicKey;

/// Integers modulo 2^255 - 19, as little-endian limbs. This only handles
/// public data, so it isn't constant-time.
mod field {
    /// Always fully reduced
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct Element([u64; 4]);

    const P: [u64; 4] = [
        0xffff_ffff_ffff_ffed,
        0xffff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
        0x7fff_ffff_ffff_ffff,
    ];

    /// `a - b`, and whether it wrapped around
    fn sub_limbs(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], bool) {
        let mut res = [0; 4];
        let mut borrow = false;
        for i in 0..4 {
            let (diff, borrow_a) = a[i].overflowing_sub(b[i]);
            let (diff, borrow_b) = diff.overflowing_sub(borrow as u64);
            res[i] = diff;
            borrow = borrow_a || borrow_b;
        }
        (res, borrow)
    }

    impl Element {
        pub const ONE: Self = Self([1, 0, 0, 0]);

        /// Reduce `limbs + carry * 2^256`
        fn reduce(mut limbs: [u64; 4], mut carry: u64) -> Self {
            // 2^256 = 38 mod p
            while carry != 0 {
                let mut acc = u128::from(carry) * 38;
                for limb in &mut limbs {
                    acc += u128::from(*limb);
                    *limb = acc as u64;
                    acc >>= 64;
                }
                carry = acc as u64;
            }
            loop {
                let (reduced, borrow) = sub_limbs(limbs, P);
                if borrow {
                    return Self(limbs);
                }
                limbs = reduced;
            }
        }

        pub fn from_bytes(bytes: [u8; 32]) -> Self {
            let mut limbs = [0; 4];
            for (limb, chunk) in limbs.iter_mut().zip(bytes.chunks_exact(8)) {
                *limb = u64::from_le_bytes(chunk.try_into().unwrap());
            }
            Self::reduce(limbs, 0)
        }

        pub fn to_bytes(self) -> [u8; 32] {
            let mut res = [0; 32];
            for (limb, chunk) in self.0.iter().zip(res.chunks_exact_mut(8)) {
                chunk.copy_from_slice(&limb.to_le_bytes());
            }
            res
        }

        pub fn add(self, other: Self) -> Self {
            let mut acc = 0u128;
            let mut limbs = [0; 4];
            for (i, limb) in limbs.iter_mut().enumerate() {
                acc += u128::from(self.0[i]) + u128::from(other.0[i]);
                *limb = acc as u64;
                acc >>= 64;
            }
            Self::reduce(limbs, acc as u64)
        }

        pub fn sub(self, other: Self) -> Self {
            self.add(Self(sub_limbs(P, other.0).0))
        }

        pub fn mul(self, other: Self) -> Self {
            let mut wide = [0u64; 8];
            for i in 0..4 {
                let mut acc = 0u128;
                for j in 0..4 {
                    acc += u128::from(wide[i + j])
                        + u128::from(self.0[i]) * u128::from(other.0[j]);
                    wide[i + j] = acc as u64;
                    acc >>= 64;
                }
                wide[i + 4] = acc as u64;
            }
            let mut acc = 0u128;
            let mut limbs = [0; 4];
            for (i, limb) in limbs.iter_mut().enumerate() {
                acc += u128::from(wide[i]) + u128::from(wide[i + 4]) * 38;
                *limb = acc as u64;
                acc >>= 64;
            }
            Self::reduce(limbs, acc as u64)
        }

        /// Inverse, or 0 for 0
        pub fn invert(self) -> Self {
            // p - 2
            let mut exponent = P;
            exponent[0] -= 2;
            let mut res = Self::ONE;
            for bit in (0..255).rev() {
                res = res.mul(res);
                if exponent[bit / 64] >> (bit % 64) & 1 == 1 {
                    res = res.mul(self);
                }
            }
            res
        }
    }
}

/// Ed25519 public key with the same private key as a ristretto255 key.
///
/// ristretto255 points are groups of Edwards points that differ by a point of
/// small order. Multiplying by 4 removes that difference, and multiplying by
/// the inverse of 4 modulo the group order then gives the one representative
/// without a small-order part.
fn ed25519_public_key(key: &PublicKey) -> [u8; 32] {
    use field::Element;
    // A ristretto255 encoding `s` decodes to an Edwards point with
    // y = (1 - s^2) / (1 + s^2) and an even x (RFC 9496, section 4.3.1)
    let s = Element::from_bytes(key.compress().0.to_bytes());
    let s_squared = s.mul(s);
    let y = Element::ONE
        .sub(s_squared)
        .mul(Element::ONE.add(s_squared).invert());
    let point = CompressedEdwardsY(y.to_bytes())
        .decompress()
        .expect("a ristretto255 point should be on the curve");
    let four = Scalar::from(4u64);
    (four.invert() * (four * point)).compress().to_bytes()
}

/// RFC 4648 base32 in lowercase. The input length must be a multiple of 5.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    assert!(bytes.len().is_multiple_of(5));
    bytes
        .chunks_exact(5)
        .flat_map(|chunk| {
            let bits = chunk
                .iter()
                .fold(0u64, |bits, byte| bits << 8 | u64::from(*byte));
            (0..8).rev().map(move |i| {
                char::from(ALPHABET[(bits >> (5 * i) & 0b11111) as usize])
            })
        })
        .collect()
}

/// v3 onion service address for an owner key. The owner's secret key is the
/// Ed25519 secret scalar of the service.
pub fn onion_address(key: &PublicKey) -> String {
    const VERSION: u8 = 3;
    let public_key = ed25519_public_key(key);
    let checksum = Sha3_256::new()
        .chain_update(b".onion checksum")
        .chain_update(public_key)
        .chain_update([VERSION])
        .finalize();
    let mut address = Vec::with_capacity(35);
    address.extend(public_key);
    address.extend(&checksum[..2]);
    address.push(VERSION);
    format!("{}.onion", base32(&address))
}

#[cfg(test)]
mod test {
    use curve25519_dalek::{EdwardsPoint, Scalar};

    use super::*;

    #[test]
    fn owner_secret_key_controls_the_onion_key() {
        for i in 0..50u64 {
            let mut wide = [0; 64];
            blake3::Hasher::new()
                .update(&i.to_le_bytes())
                .finalize_xof()
                .fill(&mut wide);
            let secret = Scalar::from_bytes_mod_order_wide(&wide);
            let public = PublicKey::from_secret_key(&secret);
            assert_eq!(
                ed25519_public_key(&public),
                EdwardsPoint::mul_base(&secret).compress().to_bytes(),
            );
        }
    }

    // Example address from the Tor rendezvous specification, version 3
    #[test]
    fn address_encoding() {
        let address =
            "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd";
        const ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz234567";
        let mut bytes = Vec::new();
        for chunk in address.as_bytes().chunks(8) {
            let bits = chunk.iter().fold(0u64, |bits, char| {
                bits << 5 | ALPHABET.find(char::from(*char)).unwrap() as u64
            });
            bytes.extend(&bits.to_be_bytes()[3..]);
        }
        assert_eq!(base32(&bytes), address);
        let checksum = Sha3_256::new()
            .chain_update(b".onion checksum")
            .chain_update(&bytes[..32])
            .chain_update([3])
            .finalize();
        assert_eq!(bytes[32..34], checksum[..2]);
        assert_eq!(bytes[34], 3);
    }
}
