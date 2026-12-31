// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The wallet's keys: private and public keys, their encodings, BIP32 extended keys ([`extended`])
//! and derivation paths ([`path`]).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

pub mod extended;
pub mod path;

use zeroize::Zeroizing;

use crate::Network;
use crate::hashes::{HASH160_BYTES, hash160};
use bitcoin2050_primitives::address::{decode_base58_check, encode_base58_check_bytes};

/// Bytes of a private key.
pub const SECRET_KEY_BYTES: usize = 32;
/// Bytes of a public key that has its first coordinate, and the sign of the second.
pub const COMPRESSED_PUBLIC_KEY_BYTES: usize = 33;
/// Bytes of a public key that has both its coordinates.
pub const UNCOMPRESSED_PUBLIC_KEY_BYTES: usize = 65;
/// Bytes of an x-only public key (BIP340).
pub const X_ONLY_PUBLIC_KEY_BYTES: usize = 32;
/// The byte after a WIF secret that marks a compressed public key.
const WIF_COMPRESSED_MARKER: u8 = 0x01;

/// A key ID: HASH160 of a serialized public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct KeyId(pub [u8; HASH160_BYTES]);

impl KeyId {
    /// The first four bytes: a BIP32 fingerprint.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 4] {
        let [first, second, third, fourth, ..] = self.0;
        [first, second, third, fourth]
    }
}

#[cfg(test)]
thread_local! {
    /// What the tests count in place of the time: the public keys this thread computed from private ones.
    pub(crate) static PUBLIC_KEYS_COMPUTED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// A public key, compressed or not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicKey {
    key: secp256k1::PublicKey,
    is_compressed: bool,
}

impl PublicKey {
    /// A compressed public key.
    #[must_use]
    pub const fn compressed(key: secp256k1::PublicKey) -> PublicKey {
        PublicKey {
            key,
            is_compressed: true,
        }
    }

    /// The key of `bytes`, 33 or 65 of them, fully validated; hybrid keys (`0x06`, `0x07`) are
    /// refused, as descriptors refuse them.
    #[must_use]
    pub fn from_slice(bytes: &[u8]) -> Option<PublicKey> {
        let is_compressed = match (bytes.first(), bytes.len()) {
            (Some(0x02 | 0x03), COMPRESSED_PUBLIC_KEY_BYTES) => true,
            (Some(0x04), UNCOMPRESSED_PUBLIC_KEY_BYTES) => false,
            _ => return None,
        };
        let key = secp256k1::PublicKey::from_slice(bytes).ok()?;
        Some(PublicKey { key, is_compressed })
    }

    /// The key.
    #[must_use]
    pub const fn inner(&self) -> &secp256k1::PublicKey {
        &self.key
    }

    /// Whether it serializes in 33 bytes.
    #[must_use]
    pub const fn is_compressed(&self) -> bool {
        self.is_compressed
    }

    /// Its serialization, 33 or 65 bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        if self.is_compressed {
            self.key.serialize().to_vec()
        } else {
            self.key.serialize_uncompressed().to_vec()
        }
    }

    /// Its x-only form (BIP340): the X coordinate.
    #[must_use]
    pub fn x_only(&self) -> [u8; X_ONLY_PUBLIC_KEY_BYTES] {
        self.key.x_only_public_key().0.to_byte_array()
    }

    /// The hash that addresses and scripts have of it.
    #[must_use]
    pub fn key_id(&self) -> KeyId {
        KeyId(hash160(&self.to_bytes()))
    }
}

/// A private key and whether its public key is compressed. Wiped when dropped, never printed. Its bytes stay at one place: a table that makes room,
/// or a value that moves, would leave them where they were.
#[derive(Clone)]
pub struct PrivateKey {
    secret: Box<secp256k1::SecretKey>,
    is_compressed: bool,
}

/// `secret` at the place where it stays, and nowhere else.
fn boxed(mut secret: secp256k1::SecretKey) -> Box<secp256k1::SecretKey> {
    let kept = Box::new(secret);
    secret.non_secure_erase();
    kept
}

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str("PrivateKey(hidden)")
    }
}

impl PartialEq for PrivateKey {
    fn eq(&self, other: &PrivateKey) -> bool {
        // The library's own comparison of secret keys runs in constant time.
        self.secret == other.secret && self.is_compressed == other.is_compressed
    }
}

impl Eq for PrivateKey {}

impl Drop for PrivateKey {
    fn drop(&mut self) {
        self.secret.non_secure_erase();
    }
}

impl PrivateKey {
    /// A compressed key from its secret.
    #[must_use]
    pub fn compressed(secret: secp256k1::SecretKey) -> PrivateKey {
        PrivateKey {
            secret: boxed(secret),
            is_compressed: true,
        }
    }

    /// The key of 32 bytes, if they are a valid scalar.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; SECRET_KEY_BYTES], is_compressed: bool) -> Option<PrivateKey> {
        let secret = secp256k1::SecretKey::from_secret_bytes(*bytes).ok()?;
        Some(PrivateKey {
            secret: boxed(secret),
            is_compressed,
        })
    }

    /// A new key, from the randomness of the system.
    ///
    /// # Errors
    ///
    /// The system gives none.
    #[cfg(feature = "rand")]
    pub fn random() -> Result<PrivateKey, getrandom::Error> {
        loop {
            let mut bytes = Zeroizing::new([0; SECRET_KEY_BYTES]);
            getrandom::fill(bytes.as_mut())?;
            // Once in 2^128, the bytes are no key.
            if let Some(key) = PrivateKey::from_bytes(&bytes, true) {
                return Ok(key);
            }
        }
    }

    /// The secret number, for who signs with it.
    #[must_use]
    pub fn secret(&self) -> &secp256k1::SecretKey {
        &self.secret
    }

    /// Whether its public key is compressed.
    #[must_use]
    pub const fn is_compressed(&self) -> bool {
        self.is_compressed
    }

    /// The 32 secret bytes, in a buffer wiped when dropped.
    #[must_use]
    pub fn secret_bytes(&self) -> Zeroizing<[u8; SECRET_KEY_BYTES]> {
        Zeroizing::new(self.secret.to_secret_bytes())
    }

    /// The public key that it makes.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        #[cfg(test)]
        PUBLIC_KEYS_COMPUTED.with(|computed| computed.set(computed.get() + 1));
        let key = self.secret.public_key();
        PublicKey {
            key,
            is_compressed: self.is_compressed,
        }
    }

    /// Its WIF encoding on `network`.
    #[must_use]
    pub fn to_wif(&self, network: Network) -> String {
        let mut payload = Zeroizing::new(Vec::with_capacity(SECRET_KEY_BYTES + 2));
        payload.push(network.keys().secret_key_prefix());
        payload.extend_from_slice(self.secret_bytes().as_ref());
        if self.is_compressed {
            payload.push(WIF_COMPRESSED_MARKER);
        }
        encode_base58_check_bytes(&payload)
    }

    /// The key of a WIF text on `network`: `None` for anything that is not one, including a key of
    /// another chain.
    #[must_use]
    pub fn from_wif(text: &str, network: Network) -> Option<PrivateKey> {
        let payload = Zeroizing::new(decode_base58_check(text, SECRET_KEY_BYTES + 2)?);
        let (prefix, rest) = payload.split_first()?;
        if *prefix != network.keys().secret_key_prefix() {
            return None;
        }
        let (secret_bytes, is_compressed) = match rest.len() {
            SECRET_KEY_BYTES => (rest, false),
            33 if rest.last() == Some(&WIF_COMPRESSED_MARKER) => {
                (rest.get(..SECRET_KEY_BYTES)?, true)
            }
            _ => return None,
        };
        let bytes: Zeroizing<[u8; SECRET_KEY_BYTES]> =
            Zeroizing::new(secret_bytes.try_into().ok()?);
        PrivateKey::from_bytes(&bytes, is_compressed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The private key 1, and the WIF every library gives it on the mainnet.
    const KEY_ONE_WIF_COMPRESSED: &str = "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn";

    fn key_one() -> PrivateKey {
        let mut bytes = [0_u8; SECRET_KEY_BYTES];
        bytes[31] = 1;
        PrivateKey::from_bytes(&bytes, true).unwrap()
    }

    #[test]
    fn passing_the_key_one_encodes_to_its_known_wif() {
        assert_eq!(key_one().to_wif(Network::MAINNET), KEY_ONE_WIF_COMPRESSED);
        let public = key_one().public_key();
        assert_eq!(
            hex(&public.to_bytes()),
            "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        );
    }

    #[test]
    fn breaking_a_wif_of_another_chain_or_out_of_range_is_refused() {
        assert_eq!(
            PrivateKey::from_wif(KEY_ONE_WIF_COMPRESSED, Network::REGTEST),
            None
        );
        assert_eq!(PrivateKey::from_bytes(&[0; SECRET_KEY_BYTES], true), None);
        assert_eq!(
            PrivateKey::from_bytes(&[0xff; SECRET_KEY_BYTES], true),
            None
        );
        assert_eq!(PublicKey::from_slice(&[0x06; 65]), None);
    }

    #[test]
    fn neutral_a_private_key_never_prints_its_secret() {
        let printed = format!("{:?}", key_one());
        assert_eq!(printed, "PrivateKey(hidden)");
    }

    /// A table that makes room moves what it holds: the bytes of a private key do not go with it, or they would stay behind, unwiped.
    #[test]
    fn neutral_a_private_key_stays_where_it_is_when_its_table_grows() {
        let mut keys = vec![key_one()];
        let place = std::ptr::from_ref(keys[0].secret());
        for _ in 0..100 {
            keys.push(key_one());
        }
        assert_eq!(std::ptr::from_ref(keys[0].secret()), place);
    }

    #[test]
    fn inverse_a_wif_decodes_to_the_key_it_encodes_on_every_chain() {
        for chain in [Network::MAINNET, Network::TESTNET, Network::REGTEST] {
            let wif = key_one().to_wif(chain);
            assert_eq!(PrivateKey::from_wif(&wif, chain), Some(key_one()));
        }
        let uncompressed = PrivateKey::from_bytes(&key_one().secret_bytes(), false).unwrap();
        let wif = uncompressed.to_wif(Network::MAINNET);
        assert_eq!(
            PrivateKey::from_wif(&wif, Network::MAINNET),
            Some(uncompressed)
        );
    }

    #[test]
    fn derived_the_key_id_is_hash160_of_the_serialized_key() {
        let public = key_one().public_key();
        assert_eq!(public.key_id().0, hash160(&public.to_bytes()));
        assert_eq!(
            hex(&public.key_id().0),
            "751e76e8199196d454941c45d1b3a323f1433bd6"
        );
        let round_trip = PublicKey::from_slice(&public.to_bytes()).unwrap();
        assert_eq!(round_trip, public);
    }

    fn hex(bytes: &[u8]) -> String {
        crate::descriptor::display::hex_of(bytes)
    }
}
