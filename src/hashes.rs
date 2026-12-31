// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The hashes that keys and scripts need.

use bitcoin2050_primitives::Sha256;
pub(crate) use bitcoin2050_primitives::ripemd160;
use hmac::{KeyInit, Mac};
use sha2::Sha512;

/// Bytes of a SHA-256 digest.
pub(crate) const SHA256_BYTES: usize = 32;
/// Bytes of a HASH160 digest (RIPEMD-160 of SHA-256).
pub(crate) const HASH160_BYTES: usize = 20;
/// Bytes of a SHA-512 digest.
pub(crate) const SHA512_BYTES: usize = 64;

/// SHA-256 of `data`.
#[must_use]
pub(crate) fn sha256(data: &[u8]) -> [u8; SHA256_BYTES] {
    Sha256::digest(data)
}

/// SHA-256 of SHA-256 of `data`.
#[cfg(feature = "psbt")]
#[must_use]
pub(crate) fn double_sha256(data: &[u8]) -> [u8; SHA256_BYTES] {
    let first_pass = sha256(data);
    sha256(&first_pass)
}

/// RIPEMD-160 of SHA-256 of `data`: key IDs and script hashes.
#[must_use]
pub(crate) fn hash160(data: &[u8]) -> [u8; HASH160_BYTES] {
    let first_pass = sha256(data);
    ripemd160(&first_pass)
}

/// HMAC-SHA512 of `data` under `key` (BIP32's `I = HMAC-SHA512(Key, Data)`).
#[must_use]
pub(crate) fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; SHA512_BYTES] {
    // HMAC accepts a key of any length (RFC 2104): the constructor cannot refuse one.
    let Ok(mut mac) = hmac::Hmac::<Sha512>::new_from_slice(key) else {
        return [0; SHA512_BYTES];
    };
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// What a hash of taproot is for. Each has its tag, whose hash starts the message twice (BIP340): no hash made for one use is good for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tag {
    /// `TapLeaf`: a script of the tree.
    Leaf,
    /// `TapBranch`: two parts of the tree.
    Branch,
    /// `TapTweak`: what the tree adds to the key.
    Tweak,
    /// `TapSighash`: what a signature signs.
    #[cfg(feature = "psbt")]
    Sighash,
}

impl Tag {
    /// The hash of the tag, twice, fills one block.
    const BLOCKS: u64 = 1;

    /// What that block leaves. It never changes: kept here, it saves two blocks for each hash.
    const fn state(self) -> [u32; 8] {
        match self {
            Tag::Leaf => [
                0x9ce0_e4e6,
                0x7c11_6c39,
                0x38b3_caf2,
                0xc30f_5089,
                0xd3f3_936c,
                0x4763_6e60,
                0x7db3_3eea,
                0xddc6_f0c9,
            ],
            Tag::Branch => [
                0x23a8_65a9,
                0xb8a4_0da7,
                0x977c_1e04,
                0xc49e_246f,
                0xb5be_1376,
                0x9d24_c9b7,
                0xb583_b5d4,
                0xa8d2_26d2,
            ],
            Tag::Tweak => [
                0xd129_a2f3,
                0x701c_655d,
                0x6583_b6c3,
                0xb941_9727,
                0x95f4_e232,
                0x94fd_54f4,
                0xa2ae_8d85,
                0x47ca_590b,
            ],
            #[cfg(feature = "psbt")]
            Tag::Sighash => [
                0xf504_a425,
                0xd7f8_783b,
                0x1363_868a,
                0xe3e5_5658,
                0x6eee_945d,
                0xbc78_88dd,
                0x02a6_e2c3,
                0x1873_fe9f,
            ],
        }
    }

    /// A hasher for the message that follows the tag.
    pub(crate) fn hasher(self) -> Sha256 {
        Sha256::resume(self.state(), Tag::BLOCKS)
    }
}

/// BIP340's tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || parts...)`.
#[must_use]
pub(crate) fn tagged_hash(tag: Tag, parts: &[&[u8]]) -> [u8; SHA256_BYTES] {
    let mut hasher = tag.hasher();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        crate::descriptor::display::hex_of(bytes)
    }

    #[test]
    fn passing_hash160_of_the_empty_string_is_the_known_value() {
        // RIPEMD-160(SHA-256("")), a value every Bitcoin library publishes.
        assert_eq!(
            hex(&hash160(b"")),
            "b472a266d0bd89c13706a4132ccfb16f7c3b9fcb"
        );
    }

    #[test]
    fn breaking_hmac_sha512_differs_when_the_key_differs() {
        let with_seed_key = hmac_sha512(b"Bitcoin seed", b"data");
        let with_other_key = hmac_sha512(b"Bitcoin seee", b"data");
        assert_ne!(with_seed_key, with_other_key);
    }

    #[test]
    fn inverse_hmac_sha512_matches_rfc_4231_case_2() {
        // RFC 4231, test case 2: key "Jefe", data "what do ya want for nothing?".
        let mac = hmac_sha512(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex(&mac),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
    }

    /// The states that are kept are those that the tags leave.
    #[test]
    fn derived_each_tagged_hash_is_the_one_that_its_definition_gives() {
        let tags = [
            (Tag::Leaf, "TapLeaf"),
            (Tag::Branch, "TapBranch"),
            (Tag::Tweak, "TapTweak"),
            #[cfg(feature = "psbt")]
            (Tag::Sighash, "TapSighash"),
        ];
        for (tag, name) in tags {
            let tag_hash = sha256(name.as_bytes());
            let joined = [&tag_hash[..], &tag_hash, b"key"].concat();
            assert_eq!(tagged_hash(tag, &[b"key"]), sha256(&joined), "{name}");
        }
    }
}
