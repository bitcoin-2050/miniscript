// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The updater of BIP174: what a descriptor says of an output, told to those who will sign for it and to those who look at it.

use alloc::vec::Vec;
use core::fmt;

use super::{
    ControlBlock, KeyPaths, MusigParticipants, Psbt, PsbtInput, PsbtOutput, SmallSet,
    TaprootKeyPaths, TaprootLeafScripts, TreeLeaf,
};
use crate::descriptor::taproot::TAPSCRIPT_LEAF_VERSION;
use crate::descriptor::{DerivedDescriptor, DerivedKey, DerivedTaproot, KeyOrigin};
use crate::keys::PublicKey;
use crate::plan::OutputPlan;

/// Why a descriptor does not describe an input or an output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescribeError {
    /// The PSBT has no such input, or no such output.
    NotThere,
    /// The PSBT does not tell which output the input spends.
    UnknownOutput,
    /// The output is from before segwit, and only its amount and its script are given: nothing proves the amount. The whole transaction that it comes
    /// from does.
    UnprovedOutput,
    /// The whole transaction is not the one that the input names, or its output is not the one that is given alone.
    OtherTransaction,
    /// The descriptor makes another output.
    OtherScript,
}

impl fmt::Display for DescribeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            DescribeError::NotThere => "the PSBT has no such input or output",
            DescribeError::UnknownOutput => "the PSBT does not tell which output the input spends",
            DescribeError::UnprovedOutput => {
                "the whole transaction that the input spends from is not there"
            }
            DescribeError::OtherTransaction => {
                "the transaction that is given is not the one that the input spends from"
            }
            DescribeError::OtherScript => "the descriptor makes another output",
        })
    }
}

impl core::error::Error for DescribeError {}

impl Psbt {
    /// Tells the signers of an input how the output that it spends is made: its scripts, its keys and where they come from. The descriptor must be the
    /// one of this output, which the PSBT must tell.
    ///
    /// ```no_run
    /// # use bitcoin2050_miniscript::{descriptor, Network, psbt::Psbt};
    /// # fn describe(psbt: &mut Psbt, text: &str) -> Result<(), Box<dyn std::error::Error>> {
    /// let wallet = descriptor::parse(text, Network::MAINNET, descriptor::ChecksumRequirement::Required)?;
    /// let fifth_address = wallet.descriptors[0].at(5)?;
    ///
    /// psbt.describe_input(0, &fifth_address)?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    ///
    /// [`DescribeError`]: the input is then unchanged.
    pub fn describe_input(
        &mut self,
        input: usize,
        descriptor: &DerivedDescriptor,
    ) -> Result<(), DescribeError> {
        let input = self.inputs.get_mut(input).ok_or(DescribeError::NotThere)?;
        input.check_spent_output(descriptor)?;
        input.describe(descriptor);
        Ok(())
    }

    /// Tells those who look at an output how it is made: a signing device recognizes its own change.
    ///
    /// # Errors
    ///
    /// [`DescribeError::NotThere`] or [`DescribeError::OtherScript`]: the output is then unchanged.
    pub fn describe_output(
        &mut self,
        output: usize,
        descriptor: &DerivedDescriptor,
    ) -> Result<(), DescribeError> {
        let output = self
            .outputs
            .get_mut(output)
            .ok_or(DescribeError::NotThere)?;
        if descriptor.script_pubkey() != output.script_pubkey {
            return Err(DescribeError::OtherScript);
        }
        output.describe(descriptor);
        Ok(())
    }
}

impl PsbtInput {
    /// Whether the output that is spent is known, proved when it has to be, and the one of `descriptor`.
    fn check_spent_output(&self, descriptor: &DerivedDescriptor) -> Result<(), DescribeError> {
        if let Some(transaction) = &self.previous_transaction {
            let is_named = transaction.txid() == self.previous_output.txid;
            let is_the_same =
                self.witness_utxo.is_none() || self.witness_utxo.as_ref() == self.spent_output();
            if !is_named || !is_the_same {
                return Err(DescribeError::OtherTransaction);
            }
        } else if self.witness_utxo.is_some() && !is_spent_by_a_witness(descriptor) {
            return Err(DescribeError::UnprovedOutput);
        }
        let spent = self.spent_output().ok_or(DescribeError::UnknownOutput)?;
        if descriptor.script_pubkey() != spent.script_pubkey.as_slice() {
            return Err(DescribeError::OtherScript);
        }
        Ok(())
    }

    /// What `descriptor` says of the output that is spent, without a look at which one it is: [`Psbt::describe_input`] looks.
    pub fn describe(&mut self, descriptor: &DerivedDescriptor) {
        if let DerivedDescriptor::Taproot(taproot) = descriptor {
            self.taproot_internal_key = Some(taproot.output.internal_key);
            self.taproot_merkle_root = taproot.output.merkle_root;
            add_leaf_scripts(&mut self.taproot_leaf_scripts, taproot);
            self.told_keys().add_all(taproot);
            return;
        }
        if let Some(redeem_script) = descriptor.redeem_script() {
            self.redeem_script = redeem_script;
        }
        if let Some(witness_script) = descriptor.witness_script() {
            self.witness_script = witness_script;
        }
        add_key_paths(&mut self.key_paths, descriptor);
    }
}

impl PsbtInput {
    /// Tells the signers of `plan`, and no other, how the output that is spent is made: of a tree, the leaf that is shown alone; of the keys, those
    /// that sign.
    pub fn describe_plan(&mut self, descriptor: &DerivedDescriptor, plan: &OutputPlan) {
        if let DerivedDescriptor::Taproot(taproot) = descriptor {
            self.taproot_merkle_root = taproot.output.merkle_root;
            self.describe_taproot_plan(taproot, plan);
            return;
        }
        if let Some(redeem_script) = descriptor.redeem_script() {
            self.redeem_script = redeem_script;
        }
        if let Some(witness_script) = descriptor.witness_script() {
            self.witness_script = witness_script;
        }
        for key in plan.elements().signers() {
            let path = key.origin().clone();
            self.key_paths.insert(key.bytes().to_vec(), path);
        }
    }

    fn describe_taproot_plan(&mut self, taproot: &DerivedTaproot, plan: &OutputPlan) {
        let mut leaf_hash = None;
        if let Some(leaf) = plan.leaf() {
            let place = (leaf.script.clone(), TAPSCRIPT_LEAF_VERSION);
            let known = self.taproot_leaf_scripts.entry(place).or_default();
            known.insert(ControlBlock(leaf.control_block.clone()));
            leaf_hash = Some(leaf.leaf_hash);
        } else {
            self.taproot_internal_key = Some(taproot.output.internal_key);
        }
        for key in plan.elements().signers() {
            self.told_keys().add(key, leaf_hash);
        }
    }

    const fn told_keys(&mut self) -> ToldKeys<'_> {
        ToldKeys {
            paths: &mut self.taproot_key_paths,
            participants: &mut self.musig_participants,
        }
    }
}

impl PsbtOutput {
    /// What `descriptor` says of the output, without a look at whether it is its own: [`Psbt::describe_output`] looks.
    pub fn describe(&mut self, descriptor: &DerivedDescriptor) {
        if let DerivedDescriptor::Taproot(taproot) = descriptor {
            self.taproot_internal_key = Some(taproot.output.internal_key);
            let leaves = taproot.leaves.iter().map(|leaf| TreeLeaf {
                depth: leaf.depth,
                leaf_version: TAPSCRIPT_LEAF_VERSION,
                script: leaf.script.script().to_vec(),
            });
            self.taproot_tree = leaves.collect();
            self.told_keys().add_all(taproot);
            return;
        }
        if let Some(redeem_script) = descriptor.redeem_script() {
            self.redeem_script = redeem_script;
        }
        if let Some(witness_script) = descriptor.witness_script() {
            self.witness_script = witness_script;
        }
        add_key_paths(&mut self.key_paths, descriptor);
    }

    const fn told_keys(&mut self) -> ToldKeys<'_> {
        ToldKeys {
            paths: &mut self.taproot_key_paths,
            participants: &mut self.musig_participants,
        }
    }
}

fn is_spent_by_a_witness(descriptor: &DerivedDescriptor) -> bool {
    match descriptor {
        DerivedDescriptor::Bare(_)
        | DerivedDescriptor::PublicKeyHash(_)
        | DerivedDescriptor::ScriptHash(_) => false,
        DerivedDescriptor::ScriptHashWitnessKeyHash(_)
        | DerivedDescriptor::ScriptHashWitnessScriptHash(_)
        | DerivedDescriptor::WitnessKeyHash(_)
        | DerivedDescriptor::WitnessScriptHash(_)
        | DerivedDescriptor::Taproot(_) => true,
    }
}

fn add_key_paths(paths: &mut KeyPaths, descriptor: &DerivedDescriptor) {
    for key in descriptor.keys() {
        paths.insert(key.bytes().to_vec(), key.origin().clone());
    }
}

/// What is told of the keys of a taproot output, those who make one together among them (BIP371, BIP373).
struct ToldKeys<'told> {
    paths: &'told mut TaprootKeyPaths,
    participants: &'told mut MusigParticipants,
}

impl ToldKeys<'_> {
    /// The internal key signs in no leaf, unless one asks for it too.
    fn add_all(&mut self, taproot: &DerivedTaproot) {
        self.add(&taproot.internal_key, None);
        let leaves = taproot.leaves.iter().zip(&taproot.output.leaves);
        for (leaf, placed) in leaves {
            for key in leaf.script.expression().keys() {
                self.add(key, Some(placed.leaf_hash));
            }
        }
    }

    /// `key`, which signs in the leaf that has this hash.
    fn add(&mut self, key: &DerivedKey, leaf_hash: Option<[u8; 32]>) {
        self.add_path(key.public_key(), key.origin(), leaf_hash);
        let Some(signers) = key.musig() else {
            return;
        };
        let mut compressed = Vec::with_capacity(signers.participants.len());
        for (participant, origin) in &signers.participants {
            self.add_path(participant, origin, leaf_hash);
            compressed.push(participant.inner().serialize());
        }
        let aggregate = signers.aggregate.inner().serialize();
        self.participants.insert(aggregate, compressed);
    }

    fn add_path(&mut self, key: &PublicKey, origin: &KeyOrigin, leaf_hash: Option<[u8; 32]>) {
        let known = self.paths.entry(key.x_only());
        let (leaf_hashes, _origin) = known.or_insert_with(|| (SmallSet::new(), origin.clone()));
        leaf_hashes.extend(leaf_hash);
    }
}

fn add_leaf_scripts(leaf_scripts: &mut TaprootLeafScripts, taproot: &DerivedTaproot) {
    for (place, leaf) in taproot.leaves.iter().enumerate() {
        let Some(control_block) = taproot.control_block(place) else {
            continue;
        };
        let key = (leaf.script.script().to_vec(), TAPSCRIPT_LEAF_VERSION);
        let known = leaf_scripts.entry(key).or_default();
        known.insert(ControlBlock(control_block));
    }
}
