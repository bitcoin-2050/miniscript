// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A private key at hand for a Schnorr signature, with its public one, wiped once it has signed.

use core::ops::Deref;

use alloc::vec::Vec;
use secp256k1::{Keypair, Scalar, SecretKey, XOnlyPublicKey, schnorr};

/// A private key and its public one. The pair of the library stays in the memory once it is let go of; this one is wiped. What is left of it on the
/// stack is written over by the calls that follow.
#[derive(Clone)]
pub(super) struct SigningPair(Keypair);

impl SigningPair {
    pub(super) fn new(secret: &SecretKey) -> SigningPair {
        SigningPair(Keypair::from_secret_key(secret))
    }

    /// The pair whose x-only public key is this one's plus `tweak` times the generator (BIP341); `None` when there is none.
    pub(super) fn tweaked(&self, tweak: [u8; 32]) -> Option<SigningPair> {
        let tweak = Scalar::from_be_bytes(tweak).ok()?;
        self.0.add_xonly_tweak(&tweak).ok().map(SigningPair)
    }

    /// The signature of `hash`, checked with `named_key`, the key that the output or its leaf names: one made while a bit of the memory was wrong may
    /// tell something of the private key, and nobody gets it. Without randomness of its own, the same message gives the same signature (BIP340).
    pub(super) fn sign_for(&self, named_key: &[u8; 32], hash: &[u8; 32]) -> Option<Vec<u8>> {
        let signature = schnorr::sign_no_aux_rand(hash, &self.0);
        let named_key = XOnlyPublicKey::from_byte_array(*named_key).ok()?;
        schnorr::verify(&signature, hash, &named_key).ok()?;
        Some(signature.to_byte_array().to_vec())
    }
}

impl Deref for SigningPair {
    type Target = Keypair;

    fn deref(&self) -> &Keypair {
        &self.0
    }
}

impl Drop for SigningPair {
    fn drop(&mut self) {
        self.0.non_secure_erase();
    }
}
