// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The combiner and the joiner: what several signers did to one transaction brought together, or
//! several transactions made one.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::fmt;

use bitcoin2050_primitives::{OutPoint, Witness};

use super::decode::sort_global_keys;
use super::{GlobalKey, ModifiableFlags, Psbt, PsbtInput, PsbtOutput, PsbtVersion, UnknownFields};

/// Two PSBTs are not of one transaction, or not of one version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DifferentTransactions;

/// A coin that two of the transactions to join spend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SpentTwice(pub OutPoint);

impl fmt::Display for DifferentTransactions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("the two are not of one transaction, or not of one version")
    }
}

impl core::error::Error for DifferentTransactions {}

impl fmt::Display for SpentTwice {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let OutPoint { txid, output_index } = self.0;
        write!(formatter, "output {output_index} of {txid} is spent twice")
    }
}

impl core::error::Error for SpentTwice {}

/// Puts `list` in an order that `pick` chooses.
fn shuffle<Element>(list: &mut [Element], pick: &mut impl FnMut(usize) -> usize) {
    for left in (1..list.len()).rev() {
        // Whatever it is given back, nothing is taken outside of the list.
        list.swap(left, pick(left + 1).min(left));
    }
}

/// Adds to `known` the entries of `added` whose key it lacks: what was there first is kept.
fn extend<Key: Ord + Clone, Value: Clone>(
    known: &mut BTreeMap<Key, Value>,
    added: &BTreeMap<Key, Value>,
) {
    for (key, value) in added {
        known.entry(key.clone()).or_insert_with(|| value.clone());
    }
}

/// Takes `added` when nothing is known.
fn fill<Value: Clone>(known: &mut Option<Value>, added: Option<&Value>) {
    if known.is_none() {
        *known = added.cloned();
    }
}

/// Takes `added` when `known` is empty.
fn fill_bytes<Element: Clone>(known: &mut Vec<Element>, added: &[Element]) {
    if known.is_empty() {
        known.extend_from_slice(added);
    }
}

impl Psbt {
    /// Adds to this PSBT what `other`, of the same transaction, knows more.
    ///
    /// # Errors
    ///
    /// [`DifferentTransactions`]: this one is then unchanged.
    pub fn combine(&mut self, other: &Psbt) -> Result<(), DifferentTransactions> {
        let is_same_transaction = match (self.unique_id(), other.unique_id()) {
            (Ok(own), Ok(others)) => own == others,
            (Err(_), _) | (_, Err(_)) => false,
        };
        if !is_same_transaction || self.version != other.version {
            return Err(DifferentTransactions);
        }
        for (input, added) in self.inputs.iter_mut().zip(&other.inputs) {
            input.combine(added);
        }
        for (output, added) in self.outputs.iter_mut().zip(&other.outputs) {
            output.combine(added);
        }
        self.add_global_keys(&other.global_keys);
        fill(
            &mut self.fallback_lock_time,
            other.fallback_lock_time.as_ref(),
        );
        self.modifiable = combined_flags(self.modifiable, other.modifiable);
        extend(&mut self.proprietary, &other.proprietary);
        extend(&mut self.unknown, &other.unknown);
        Ok(())
    }

    /// Adds the extended keys not there yet; the first origin told of one is kept.
    fn add_global_keys(&mut self, added: &[GlobalKey]) {
        let known: BTreeSet<Vec<u8>> = self
            .global_keys
            .iter()
            .map(|key| key.serialized.to_vec())
            .collect();
        for key in added {
            if !known.contains(key.serialized.as_slice()) {
                self.global_keys.push(key.clone());
            }
        }
        sort_global_keys(&mut self.global_keys);
    }

    /// The inputs and outputs of `psbts`, of version 0, in one transaction, in a random order that hides which goes with which: `pick` gives a
    /// number below the one that it is given, any of them as often as another. Its version is the highest of theirs and its lock time the
    /// earliest; the partial signatures, which cover other transactions, are left out.
    ///
    /// # Errors
    ///
    /// [`SpentTwice`].
    pub fn join(psbts: &[Psbt], mut pick: impl FnMut(usize) -> usize) -> Result<Psbt, SpentTwice> {
        const LOWEST_VERSION: i32 = 1;
        let mut joined = Psbt {
            version: PsbtVersion::Zero,
            transaction_version: LOWEST_VERSION,
            fallback_lock_time: None,
            modifiable: None,
            global_keys: Vec::new(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            proprietary: super::ProprietaryFields::new(),
            unknown: UnknownFields::new(),
        };
        let mut spent = BTreeSet::new();
        for psbt in psbts {
            joined.transaction_version = joined.transaction_version.max(psbt.transaction_version);
            let lock_time = psbt.fallback_lock_time.unwrap_or(0);
            let earliest = joined.fallback_lock_time.unwrap_or(u32::MAX).min(lock_time);
            joined.fallback_lock_time = Some(earliest);
            for input in &psbt.inputs {
                if !spent.insert(input.previous_output) {
                    return Err(SpentTwice(input.previous_output));
                }
                let mut unsigned = input.clone();
                unsigned.partial_signatures.clear();
                unsigned.final_script_sig.clear();
                unsigned.final_witness = Witness::default();
                joined.inputs.push(unsigned);
            }
            joined.outputs.extend(psbt.outputs.iter().cloned());
            joined.add_global_keys(&psbt.global_keys);
            extend(&mut joined.proprietary, &psbt.proprietary);
            extend(&mut joined.unknown, &psbt.unknown);
        }
        shuffle(&mut joined.inputs, &mut pick);
        shuffle(&mut joined.outputs, &mut pick);
        Ok(joined)
    }
}

/// A part may change when both say it may; one output alone is signed as soon as one says so
/// (BIP370).
fn combined_flags(
    own: Option<ModifiableFlags>,
    others: Option<ModifiableFlags>,
) -> Option<ModifiableFlags> {
    if own.is_none() && others.is_none() {
        return None;
    }
    let own = own.map_or(0, |flags| flags.0);
    let others = others.map_or(0, |flags| flags.0);
    let signs_one_output = (own | others) & ModifiableFlags::HAS_SIGHASH_SINGLE;
    Some(ModifiableFlags((own & others) | signs_one_output))
}

impl PsbtInput {
    fn combine(&mut self, other: &PsbtInput) {
        fill(
            &mut self.previous_transaction,
            other.previous_transaction.as_ref(),
        );
        fill(&mut self.witness_utxo, other.witness_utxo.as_ref());
        self.partial_signatures.extend(&other.partial_signatures);
        extend(&mut self.preimages.ripemd160, &other.preimages.ripemd160);
        extend(&mut self.preimages.sha256, &other.preimages.sha256);
        extend(&mut self.preimages.hash160, &other.preimages.hash160);
        extend(&mut self.preimages.hash256, &other.preimages.hash256);
        extend(&mut self.key_paths, &other.key_paths);
        extend(&mut self.proprietary, &other.proprietary);
        extend(&mut self.unknown, &other.unknown);
        fill_bytes(&mut self.redeem_script, &other.redeem_script);
        fill_bytes(&mut self.witness_script, &other.witness_script);
        fill_bytes(&mut self.final_script_sig, &other.final_script_sig);
        if self.final_witness.is_empty() {
            self.final_witness.clone_from(&other.final_witness);
        }
        fill(&mut self.sighash_type, other.sighash_type.as_ref());
        fill(&mut self.sequence, other.sequence.as_ref());
        fill(&mut self.required_time, other.required_time.as_ref());
        fill(&mut self.required_height, other.required_height.as_ref());
        self.combine_taproot(other);
        self.combine_musig(other);
    }

    fn combine_taproot(&mut self, other: &PsbtInput) {
        fill_bytes(
            &mut self.taproot_key_signature,
            &other.taproot_key_signature,
        );
        fill(
            &mut self.taproot_internal_key,
            other.taproot_internal_key.as_ref(),
        );
        fill(
            &mut self.taproot_merkle_root,
            other.taproot_merkle_root.as_ref(),
        );
        extend(
            &mut self.taproot_script_signatures,
            &other.taproot_script_signatures,
        );
        extend(&mut self.taproot_key_paths, &other.taproot_key_paths);
        // A control block is the key of its record (BIP371): it comes once, with the leaf that had
        // it first.
        let mut known: BTreeSet<_> = self
            .taproot_leaf_scripts
            .values()
            .flatten()
            .cloned()
            .collect();
        for (leaf, control_blocks) in &other.taproot_leaf_scripts {
            for control_block in control_blocks {
                if known.insert(control_block.clone()) {
                    self.taproot_leaf_scripts
                        .entry(leaf.clone())
                        .or_default()
                        .insert(control_block.clone());
                }
            }
        }
    }

    fn combine_musig(&mut self, other: &PsbtInput) {
        extend(&mut self.musig_participants, &other.musig_participants);
        for (session, nonces) in &other.musig_public_nonces {
            let known = self.musig_public_nonces.entry(*session).or_default();
            extend(known, nonces);
        }
        for (session, signatures) in &other.musig_partial_signatures {
            let known = self.musig_partial_signatures.entry(*session).or_default();
            extend(known, signatures);
        }
    }
}

impl PsbtOutput {
    fn combine(&mut self, other: &PsbtOutput) {
        extend(&mut self.key_paths, &other.key_paths);
        extend(&mut self.taproot_key_paths, &other.taproot_key_paths);
        extend(&mut self.musig_participants, &other.musig_participants);
        extend(&mut self.proprietary, &other.proprietary);
        extend(&mut self.unknown, &other.unknown);
        fill_bytes(&mut self.redeem_script, &other.redeem_script);
        fill_bytes(&mut self.witness_script, &other.witness_script);
        fill_bytes(&mut self.taproot_tree, &other.taproot_tree);
        fill(
            &mut self.taproot_internal_key,
            other.taproot_internal_key.as_ref(),
        );
    }
}
