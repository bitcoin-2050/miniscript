// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What spending an output takes at most, before anybody signs: what fees are counted with.

use alloc::vec::Vec;

use super::taproot::control_block_bytes;
use super::{DerivedDescriptor, DerivedKey, OutputDescriptor};
use crate::sizes::{count_bytes, pushed_bytes, with_its_length};
use crate::{Miniscript, ScriptContext};

/// A byte outside the witness weighs four times one inside (BIP141).
pub(crate) const WEIGHT_OF_A_BYTE: usize = 4;
/// `OP_0` and the 20 bytes of a hash: the script behind `sh(wpkh())`, which one push puts in the input.
const KEY_HASH_PROGRAM_BYTES: usize = 22;
/// The same with the 32 bytes of the hash of a script.
const SCRIPT_HASH_PROGRAM_BYTES: usize = 34;

/// What an input takes to spend its output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InputCosts {
    /// The bytes of the script of the input, without its length.
    pub script_sig_bytes: usize,
    /// The bytes of its witness, with the count of its elements; none before segwit.
    pub witness_bytes: usize,
}

impl InputCosts {
    /// An input whose script has `bytes`.
    const fn in_the_script(bytes: usize) -> InputCosts {
        InputCosts {
            script_sig_bytes: bytes,
            witness_bytes: 0,
        }
    }

    /// An input whose witness has `count` elements, of `bytes` with their lengths.
    const fn in_the_witness(count: usize, bytes: usize) -> InputCosts {
        InputCosts {
            script_sig_bytes: 0,
            witness_bytes: count_bytes(count) + bytes,
        }
    }

    /// The same behind P2SH: the input pushes the program, of `program_bytes`.
    const fn behind(self, program_bytes: usize) -> InputCosts {
        InputCosts {
            script_sig_bytes: pushed_bytes(program_bytes),
            ..self
        }
    }

    /// What they weigh, with the length of the script. The rest of an input, 40 bytes, weighs 160.
    #[must_use]
    pub const fn weight_units(&self) -> usize {
        with_its_length(self.script_sig_bytes) * WEIGHT_OF_A_BYTE + self.witness_bytes
    }

    /// What they add to an input that is not signed yet, whose script and witness are empty and have a byte each that says so.
    #[must_use]
    pub const fn added_weight(&self) -> usize {
        let unsigned_witness_bytes = if self.witness_bytes == 0 { 0 } else { 1 };
        self.weight_units() - WEIGHT_OF_A_BYTE - unsigned_witness_bytes
    }
}

/// An output as far as its weight goes, whatever its keys are.
enum Weighed<'descriptor, Key> {
    /// A signature, and the key, of so many bytes.
    KeyHash(usize),
    Bare(&'descriptor Miniscript<Key>),
    ScriptHash(&'descriptor Miniscript<Key>),
    WitnessKeyHash(usize),
    WitnessScriptHash(&'descriptor Miniscript<Key>),
    /// The leaves, and how deep they are.
    Taproot(Vec<(u8, &'descriptor Miniscript<Key>)>),
}

/// A signature and a key.
fn signed_key_bytes(context: ScriptContext, key_bytes: usize) -> usize {
    with_its_length(context.signature_bytes()) + with_its_length(key_bytes)
}

/// The bytes that satisfy `expression` at most, and how many elements they are.
fn satisfied<Key>(expression: &Miniscript<Key>) -> Option<(usize, usize)> {
    let costs = expression.costs()?;
    Some((
        costs.witness_bytes as usize,
        costs.witness_elements as usize,
    ))
}

impl<Key> Weighed<'_, Key> {
    fn costs(&self) -> Option<InputCosts> {
        Some(match self {
            Weighed::KeyHash(key_bytes) => {
                InputCosts::in_the_script(signed_key_bytes(ScriptContext::Legacy, *key_bytes))
            }
            Weighed::Bare(expression) => InputCosts::in_the_script(satisfied(expression)?.0),
            Weighed::ScriptHash(expression) => {
                let script_bytes = pushed_bytes(expression.script_bytes());
                InputCosts::in_the_script(satisfied(expression)?.0 + script_bytes)
            }
            Weighed::WitnessKeyHash(key_bytes) => {
                let bytes = signed_key_bytes(ScriptContext::WitnessV0, *key_bytes);
                InputCosts::in_the_witness(2, bytes)
            }
            Weighed::WitnessScriptHash(expression) => {
                let (bytes, count) = satisfied(expression)?;
                let script_bytes = with_its_length(expression.script_bytes());
                InputCosts::in_the_witness(count + 1, bytes + script_bytes)
            }
            Weighed::Taproot(leaves) => heaviest_of_taproot(leaves),
        })
    }
}

/// By the heaviest leaf, or by the key when there is no leaf. A leaf that nothing satisfies is never the way that is taken.
fn heaviest_of_taproot<Key>(leaves: &[(u8, &Miniscript<Key>)]) -> InputCosts {
    let signature = with_its_length(ScriptContext::Tapscript.signature_bytes());
    let mut heaviest = InputCosts::in_the_witness(1, signature);
    for (depth, expression) in leaves {
        let Some((bytes, count)) = satisfied(expression) else {
            continue;
        };
        let control_block = control_block_bytes(usize::from(*depth));
        let shown = with_its_length(expression.script_bytes()) + with_its_length(control_block);
        let by_the_leaf = InputCosts::in_the_witness(count + 2, bytes + shown);
        if by_the_leaf.witness_bytes > heaviest.witness_bytes {
            heaviest = by_the_leaf;
        }
    }
    heaviest
}

impl<Key> OutputDescriptor<Key> {
    /// What it takes at most to spend the output, by the heaviest of the ways that nobody but its signers can change; `None` when there is none. A key
    /// counts for 33 bytes, or 32 in a leaf, unless [`Miniscript::with_key_lengths`](crate::Miniscript::with_key_lengths) told otherwise.
    #[must_use]
    pub fn costs(&self) -> Option<InputCosts> {
        let key_bytes = self.context().key_bytes();
        let weighed = match self {
            OutputDescriptor::Bare(script) => Weighed::Bare(script.expression()),
            OutputDescriptor::PublicKeyHash(_) => Weighed::KeyHash(key_bytes),
            OutputDescriptor::ScriptHash(script) => Weighed::ScriptHash(script.expression()),
            OutputDescriptor::WitnessKeyHash(_) | OutputDescriptor::ScriptHashWitnessKeyHash(_) => {
                Weighed::WitnessKeyHash(key_bytes)
            }
            OutputDescriptor::WitnessScriptHash(script)
            | OutputDescriptor::ScriptHashWitnessScriptHash(script) => {
                Weighed::WitnessScriptHash(script.expression())
            }
            OutputDescriptor::Taproot(taproot) => {
                let leaves = taproot.leaves().iter();
                Weighed::Taproot(
                    leaves
                        .map(|leaf| (leaf.depth, leaf.script.expression()))
                        .collect(),
                )
            }
        };
        let costs = weighed.costs()?;
        Some(match self {
            OutputDescriptor::ScriptHashWitnessKeyHash(_) => costs.behind(KEY_HASH_PROGRAM_BYTES),
            OutputDescriptor::ScriptHashWitnessScriptHash(_) => {
                costs.behind(SCRIPT_HASH_PROGRAM_BYTES)
            }
            OutputDescriptor::Bare(_)
            | OutputDescriptor::PublicKeyHash(_)
            | OutputDescriptor::ScriptHash(_)
            | OutputDescriptor::WitnessKeyHash(_)
            | OutputDescriptor::WitnessScriptHash(_)
            | OutputDescriptor::Taproot(_) => costs,
        })
    }

    /// What signing an input that spends the output adds to its weight at most: the script of the input and its witness, the bytes that count
    /// them included. The two bytes that a transaction has for its first witness are not in it, nor is the empty witness of an input that needs
    /// none.
    ///
    /// `None` when nothing satisfies its script, or only what somebody else could change: see [`OutputDescriptor::costs`].
    ///
    /// ```
    /// use bitcoin2050_miniscript::descriptor::OutputDescriptor;
    ///
    /// // One signature and one key.
    /// assert_eq!(OutputDescriptor::wpkh("alice").max_spending_weight(), Some(107));
    /// // The same, where a byte weighs four times more.
    /// assert_eq!(OutputDescriptor::pkh("alice").max_spending_weight(), Some(428));
    /// ```
    #[must_use]
    pub fn max_spending_weight(&self) -> Option<usize> {
        self.costs().map(|costs| costs.added_weight())
    }
}

impl DerivedDescriptor {
    /// What it takes at most to spend the output, by the heaviest of the ways that nobody but its signers can change; `None` when there is none. A
    /// wallet that knows who will sign asks for a plan instead.
    #[must_use]
    pub fn costs(&self) -> Option<InputCosts> {
        let key_bytes = |key: &DerivedKey| key.bytes().len();
        let weighed = match self {
            DerivedDescriptor::Bare(script) => Weighed::Bare(script.expression()),
            DerivedDescriptor::PublicKeyHash(key) => Weighed::KeyHash(key_bytes(key)),
            DerivedDescriptor::ScriptHash(script) => Weighed::ScriptHash(script.expression()),
            DerivedDescriptor::WitnessKeyHash(key)
            | DerivedDescriptor::ScriptHashWitnessKeyHash(key) => {
                Weighed::WitnessKeyHash(key_bytes(key))
            }
            DerivedDescriptor::WitnessScriptHash(script)
            | DerivedDescriptor::ScriptHashWitnessScriptHash(script) => {
                Weighed::WitnessScriptHash(script.expression())
            }
            DerivedDescriptor::Taproot(taproot) => {
                let leaves = taproot.leaves.iter();
                Weighed::Taproot(
                    leaves
                        .map(|leaf| (leaf.depth, leaf.script.expression()))
                        .collect(),
                )
            }
        };
        let costs = weighed.costs()?;
        Some(match self {
            DerivedDescriptor::ScriptHashWitnessKeyHash(_) => costs.behind(KEY_HASH_PROGRAM_BYTES),
            DerivedDescriptor::ScriptHashWitnessScriptHash(_) => {
                costs.behind(SCRIPT_HASH_PROGRAM_BYTES)
            }
            DerivedDescriptor::Bare(_)
            | DerivedDescriptor::PublicKeyHash(_)
            | DerivedDescriptor::ScriptHash(_)
            | DerivedDescriptor::WitnessKeyHash(_)
            | DerivedDescriptor::WitnessScriptHash(_)
            | DerivedDescriptor::Taproot(_) => costs,
        })
    }
}
