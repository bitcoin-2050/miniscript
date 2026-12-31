// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A descriptor at one position: its keys are those of the script, each with where it comes from. It is what is paid to, signed for and spent.

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use super::expand::ExpandError;
use super::output::{InnerScript, OutputDescriptor, TaprootDescriptor};
use super::taproot::{TaprootOutput, build_output};
use super::{KeyOrigin, OutputType};
use crate::address::encode_destination;
use crate::hashes::hash160;
use crate::keys::PublicKey;
use crate::known_outputs::extract_destination;
use crate::output_scripts;
use crate::{KeyLengthError, Miniscript, Network, ScriptContext};

/// A key of a script, and where it comes from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DerivedKey {
    public_key: PublicKey,
    bytes: Vec<u8>,
    origin: KeyOrigin,
    musig: Option<Box<MusigSigners>>,
}

/// Those who make a key together (BIP327).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MusigSigners {
    /// The key that they make, before any step or tree is added to it: a PSBT names them by it (BIP373).
    pub aggregate: PublicKey,
    /// Their keys, in the order in which they are put together, and where each comes from.
    pub participants: Vec<(PublicKey, KeyOrigin)>,
}

impl DerivedKey {
    /// `public_key` as a script of `context` writes it.
    #[must_use]
    pub fn new(public_key: PublicKey, origin: KeyOrigin, context: ScriptContext) -> DerivedKey {
        let bytes = match context {
            ScriptContext::Tapscript => public_key.x_only().to_vec(),
            ScriptContext::Bare | ScriptContext::Legacy | ScriptContext::WitnessV0 => {
                public_key.to_bytes()
            }
        };
        DerivedKey {
            public_key,
            bytes,
            origin,
            musig: None,
        }
    }

    /// The same key, that `signers` make together.
    #[must_use]
    pub fn made_by(self, signers: MusigSigners) -> DerivedKey {
        DerivedKey {
            musig: Some(Box::new(signers)),
            ..self
        }
    }

    /// Those who make it together, for a key of `musig()`.
    #[must_use]
    pub fn musig(&self) -> Option<&MusigSigners> {
        self.musig.as_deref()
    }

    /// The key itself: for one of 32 bytes, the parity of the key that was derived.
    #[must_use]
    pub const fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Its bytes in the script: 33 or 65 of them, 32 in a taproot output.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The master key and the path that lead to it; for a key alone, its own fingerprint and no step.
    #[must_use]
    pub const fn origin(&self) -> &KeyOrigin {
        &self.origin
    }
}

impl AsRef<[u8]> for DerivedKey {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// An expression whose keys are those of a script, and the script that it makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedScript {
    expression: Miniscript<DerivedKey>,
    script: Vec<u8>,
}

impl DerivedScript {
    /// The script that `written` makes, its keys put in their order.
    ///
    /// # Errors
    ///
    /// [`KeyLengthError`]: a key was made for another kind of script.
    pub fn new(
        written: impl Into<InnerScript<DerivedKey>>,
    ) -> Result<DerivedScript, KeyLengthError> {
        let by_bytes = |one: &DerivedKey, other: &DerivedKey| one.bytes().cmp(other.bytes());
        let expression = written.into().in_order(by_bytes);
        let expression = expression.with_key_lengths(|key| key.bytes().len())?;
        let script = expression.to_script(hash160)?;
        Ok(DerivedScript { expression, script })
    }

    /// What it asks for.
    #[must_use]
    pub const fn expression(&self) -> &Miniscript<DerivedKey> {
        &self.expression
    }

    /// The bytes of the script.
    #[must_use]
    pub fn script(&self) -> &[u8] {
        &self.script
    }
}

/// A descriptor at one position, by the kind of output that it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DerivedDescriptor {
    /// `pk(KEY)`, `multi(…)`: the output script is the expression.
    Bare(DerivedScript),
    /// `pkh(KEY)`.
    PublicKeyHash(DerivedKey),
    /// `sh(…)`.
    ScriptHash(DerivedScript),
    /// `sh(wpkh(KEY))`.
    ScriptHashWitnessKeyHash(DerivedKey),
    /// `sh(wsh(…))`.
    ScriptHashWitnessScriptHash(DerivedScript),
    /// `wpkh(KEY)`.
    WitnessKeyHash(DerivedKey),
    /// `wsh(…)`.
    WitnessScriptHash(DerivedScript),
    /// `tr(KEY)`, `tr(KEY,TREE)`.
    Taproot(DerivedTaproot),
}

/// `tr(KEY,TREE)` at one position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedTaproot {
    /// The key before the tree is put in it.
    pub internal_key: DerivedKey,
    /// The leaves, in the order of the text.
    pub leaves: Vec<DerivedLeaf>,
    /// The key of the output, the root of the tree, and the path of each leaf, in the same order.
    pub output: TaprootOutput,
}

/// A leaf of a tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedLeaf {
    /// How many branches are above it.
    pub depth: u8,
    /// What it asks for.
    pub script: DerivedScript,
}

impl DerivedTaproot {
    fn new(taproot: TaprootDescriptor<DerivedKey>) -> Result<DerivedTaproot, ExpandError> {
        let (internal_key, leaves) = taproot.into_parts();
        let mut derived_leaves = Vec::with_capacity(leaves.len());
        for leaf in leaves {
            derived_leaves.push(DerivedLeaf {
                depth: leaf.depth,
                script: DerivedScript::new(leaf.script)?,
            });
        }
        let scripts: Vec<(u8, Vec<u8>)> = derived_leaves
            .iter()
            .map(|leaf| (leaf.depth, leaf.script.script().to_vec()))
            .collect();
        let output = build_output(&internal_key.public_key().x_only(), &scripts);
        Ok(DerivedTaproot {
            internal_key,
            leaves: derived_leaves,
            output: output.map_err(ExpandError::Taproot)?,
        })
    }

    /// What is shown with the leaf at `place` to spend by it: the version and the parity of the output key, the internal key and the hashes beside the
    /// leaf up to the root (BIP341). `None` when there is no such leaf.
    #[must_use]
    pub fn control_block(&self, place: usize) -> Option<Vec<u8>> {
        self.output.control_block(place)
    }
}

impl DerivedDescriptor {
    /// Makes the scripts and the output key of `output`.
    ///
    /// # Errors
    ///
    /// A key was made for another kind of script, or, once in 2^128, the output key is none.
    pub fn new(output: OutputDescriptor<DerivedKey>) -> Result<DerivedDescriptor, ExpandError> {
        Ok(match output {
            OutputDescriptor::Bare(script) => DerivedDescriptor::Bare(DerivedScript::new(script)?),
            OutputDescriptor::PublicKeyHash(key) => DerivedDescriptor::PublicKeyHash(key),
            OutputDescriptor::ScriptHash(script) => {
                DerivedDescriptor::ScriptHash(DerivedScript::new(script)?)
            }
            OutputDescriptor::ScriptHashWitnessKeyHash(key) => {
                DerivedDescriptor::ScriptHashWitnessKeyHash(key)
            }
            OutputDescriptor::ScriptHashWitnessScriptHash(script) => {
                DerivedDescriptor::ScriptHashWitnessScriptHash(DerivedScript::new(script)?)
            }
            OutputDescriptor::WitnessKeyHash(key) => DerivedDescriptor::WitnessKeyHash(key),
            OutputDescriptor::WitnessScriptHash(script) => {
                DerivedDescriptor::WitnessScriptHash(DerivedScript::new(script)?)
            }
            OutputDescriptor::Taproot(taproot) => {
                DerivedDescriptor::Taproot(DerivedTaproot::new(taproot)?)
            }
        })
    }

    /// The output script.
    #[must_use]
    pub fn script_pubkey(&self) -> Vec<u8> {
        match self {
            DerivedDescriptor::Bare(bare) => bare.script().to_vec(),
            DerivedDescriptor::PublicKeyHash(key) => {
                output_scripts::pay_to_public_key_hash(&hash160(key.bytes()))
            }
            DerivedDescriptor::ScriptHash(redeem) => {
                output_scripts::pay_to_script_hash(redeem.script())
            }
            DerivedDescriptor::ScriptHashWitnessKeyHash(key) => {
                output_scripts::pay_to_script_hash(&witness_key_hash(key))
            }
            DerivedDescriptor::ScriptHashWitnessScriptHash(witness) => {
                output_scripts::pay_to_script_hash(&witness_script_hash(witness))
            }
            DerivedDescriptor::WitnessKeyHash(key) => witness_key_hash(key),
            DerivedDescriptor::WitnessScriptHash(witness) => witness_script_hash(witness),
            DerivedDescriptor::Taproot(taproot) => {
                output_scripts::pay_to_taproot(&taproot.output.output_key)
            }
        }
    }

    /// The script behind the hash of a P2SH output.
    #[must_use]
    pub fn redeem_script(&self) -> Option<Vec<u8>> {
        match self {
            DerivedDescriptor::ScriptHash(redeem) => Some(redeem.script().to_vec()),
            DerivedDescriptor::ScriptHashWitnessKeyHash(key) => Some(witness_key_hash(key)),
            DerivedDescriptor::ScriptHashWitnessScriptHash(witness) => {
                Some(witness_script_hash(witness))
            }
            DerivedDescriptor::Bare(_)
            | DerivedDescriptor::PublicKeyHash(_)
            | DerivedDescriptor::WitnessKeyHash(_)
            | DerivedDescriptor::WitnessScriptHash(_)
            | DerivedDescriptor::Taproot(_) => None,
        }
    }

    /// The script behind the hash of a P2WSH output.
    #[must_use]
    pub fn witness_script(&self) -> Option<Vec<u8>> {
        match self {
            DerivedDescriptor::ScriptHashWitnessScriptHash(witness)
            | DerivedDescriptor::WitnessScriptHash(witness) => Some(witness.script().to_vec()),
            DerivedDescriptor::Bare(_)
            | DerivedDescriptor::PublicKeyHash(_)
            | DerivedDescriptor::ScriptHash(_)
            | DerivedDescriptor::ScriptHashWitnessKeyHash(_)
            | DerivedDescriptor::WitnessKeyHash(_)
            | DerivedDescriptor::Taproot(_) => None,
        }
    }

    /// Its keys, in the order of the text: a key that is there twice is given twice.
    pub fn keys(&self) -> impl Iterator<Item = &DerivedKey> {
        let (own, leaves) = match self {
            DerivedDescriptor::Bare(script)
            | DerivedDescriptor::ScriptHash(script)
            | DerivedDescriptor::ScriptHashWitnessScriptHash(script)
            | DerivedDescriptor::WitnessScriptHash(script) => (script.expression().keys(), &[][..]),
            DerivedDescriptor::PublicKeyHash(key)
            | DerivedDescriptor::ScriptHashWitnessKeyHash(key)
            | DerivedDescriptor::WitnessKeyHash(key) => (core::slice::from_ref(key), &[][..]),
            DerivedDescriptor::Taproot(taproot) => (
                core::slice::from_ref(&taproot.internal_key),
                taproot.leaves.as_slice(),
            ),
        };
        let in_leaves = leaves
            .iter()
            .flat_map(|leaf| leaf.script.expression().keys());
        own.iter().chain(in_leaves)
    }

    /// Its address on `network`; `None` for `pk()` and `multi()`, which have none.
    #[must_use]
    pub fn address(&self, network: Network) -> Option<String> {
        let destination = extract_destination(&self.script_pubkey())?;
        Some(encode_destination(&destination, network))
    }

    /// The kind of its address, `None` when it has none.
    #[must_use]
    pub const fn output_type(&self) -> Option<OutputType> {
        match self {
            DerivedDescriptor::Bare(_) => None,
            DerivedDescriptor::PublicKeyHash(_) | DerivedDescriptor::ScriptHash(_) => {
                Some(OutputType::Legacy)
            }
            DerivedDescriptor::ScriptHashWitnessKeyHash(_)
            | DerivedDescriptor::ScriptHashWitnessScriptHash(_) => Some(OutputType::P2shSegwit),
            DerivedDescriptor::WitnessKeyHash(_) | DerivedDescriptor::WitnessScriptHash(_) => {
                Some(OutputType::Bech32)
            }
            DerivedDescriptor::Taproot(_) => Some(OutputType::Bech32m),
        }
    }
}

fn witness_key_hash(key: &DerivedKey) -> Vec<u8> {
    output_scripts::pay_to_witness_public_key_hash(&hash160(key.bytes()))
}

fn witness_script_hash(witness: &DerivedScript) -> Vec<u8> {
    output_scripts::pay_to_witness_script_hash(witness.script())
}
