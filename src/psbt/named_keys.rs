// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The keys that a PSBT names, for the scripts that ask for one by its hash.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::OnceCell;

use super::Psbt;
use crate::hashes::hash160;
use crate::spent::ScriptKey;

#[cfg(test)]
thread_local! {
    /// How many keys this thread hashed to know them by their hashes.
    pub(super) static KEYS_HASHED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// The keys that a PSBT names, by their hashes: worked out once a script asks for one, because a stranger may name thousands of them and give a
/// script that asks for thousands.
pub(super) struct NamedKeys<'psbt> {
    psbt: &'psbt Psbt,
    by_hash: OnceCell<BTreeMap<[u8; 20], ScriptKey>>,
}

impl<'psbt> NamedKeys<'psbt> {
    pub(super) const fn new(psbt: &'psbt Psbt) -> NamedKeys<'psbt> {
        NamedKeys {
            psbt,
            by_hash: OnceCell::new(),
        }
    }

    /// The key that has this hash.
    pub(super) fn of_hash(&self, hash: &[u8; 20]) -> Option<ScriptKey> {
        let by_hash = self.by_hash.get_or_init(|| self.hashed());
        by_hash.get(hash).copied()
    }

    fn hashed(&self) -> BTreeMap<[u8; 20], ScriptKey> {
        let mut by_hash = BTreeMap::new();
        for input in &self.psbt.inputs {
            let signers = input.partial_signatures.iter().map(|(key, _signature)| key);
            let named = input.key_paths.keys().map(Vec::as_slice);
            let in_leaves = input.taproot_key_paths.keys().map(<[u8; 32]>::as_slice);
            for key in signers.chain(named).chain(in_leaves) {
                #[cfg(test)]
                KEYS_HASHED.with(|hashed| hashed.set(hashed.get() + 1));
                if let Some(script_key) = ScriptKey::new(key) {
                    by_hash.insert(hash160(key), script_key);
                }
            }
        }
        by_hash
    }
}
