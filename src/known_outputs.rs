// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The usual output scripts, and what each of them holds.

use alloc::vec::Vec;

use bitcoin2050_primitives::address::Destination;

use crate::script_forms::{
    OutputForm, WitnessProgram, classify_output, is_valid_public_key_size, operations_of,
    read_operation, witness_program,
};

/// Where a P2PKH script and a P2SH script hold their hash.
const PUBLIC_KEY_HASH_RANGE: core::ops::Range<usize> = 3..23;
const SCRIPT_HASH_RANGE: core::ops::Range<usize> = 2..22;

/// What an output script asks for, with what it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OutputScript {
    /// `nonstandard`.
    NonStandard,
    Anchor,
    /// `pubkey`, with the key.
    PublicKey(Vec<u8>),
    /// `pubkeyhash`, with the hash.
    PublicKeyHash([u8; 20]),
    /// `scripthash`, with the hash.
    ScriptHash([u8; 20]),
    /// `multisig`: the signatures required and the keys.
    Multisig {
        /// Signatures required.
        required: u8,
        keys: Vec<Vec<u8>>,
    },
    /// `nulldata`.
    NullData,
    /// `witness_v0_keyhash`.
    WitnessV0KeyHash([u8; 20]),
    /// `witness_v0_scripthash`.
    WitnessV0ScriptHash([u8; 32]),
    /// `witness_v1_taproot`, with the output key.
    WitnessV1Taproot([u8; 32]),
    /// `witness_unknown`: version and program.
    WitnessUnknown {
        /// The witness version.
        version: u8,
        program: Vec<u8>,
    },
}

/// The type of `script`, with what it holds ([`classify_output`]).
#[must_use]
pub(crate) fn solve(script: &[u8]) -> OutputScript {
    solved(classify_output(script), script).unwrap_or(OutputScript::NonStandard)
}

/// What `script`, of the form `form`, holds: `None` for a script that is not of this form.
fn solved(form: OutputForm, script: &[u8]) -> Option<OutputScript> {
    let solved = match form {
        OutputForm::NonStandard => OutputScript::NonStandard,
        OutputForm::NullData => OutputScript::NullData,
        OutputForm::PayToAnchor => OutputScript::Anchor,
        OutputForm::PayToPublicKey => {
            OutputScript::PublicKey(read_operation(script, 0)?.0.pushed.to_vec())
        }
        OutputForm::PayToPublicKeyHash => {
            OutputScript::PublicKeyHash(script.get(PUBLIC_KEY_HASH_RANGE)?.try_into().ok()?)
        }
        OutputForm::PayToScriptHash => {
            OutputScript::ScriptHash(script.get(SCRIPT_HASH_RANGE)?.try_into().ok()?)
        }
        OutputForm::Multisig { required, .. } => OutputScript::Multisig {
            required,
            keys: multisig_keys(script)?,
        },
        OutputForm::WitnessKeyHash => {
            OutputScript::WitnessV0KeyHash(witness_program(script)?.program.try_into().ok()?)
        }
        OutputForm::WitnessScriptHash => {
            OutputScript::WitnessV0ScriptHash(witness_program(script)?.program.try_into().ok()?)
        }
        OutputForm::Taproot => {
            OutputScript::WitnessV1Taproot(witness_program(script)?.program.try_into().ok()?)
        }
        OutputForm::WitnessUnknown => {
            let WitnessProgram { version, program } = witness_program(script)?;
            OutputScript::WitnessUnknown {
                version,
                program: program.to_vec(),
            }
        }
    };
    Some(solved)
}

/// The keys of a multisig script, between the two numbers.
fn multisig_keys(script: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut keys = Vec::new();
    for operation in operations_of(script)? {
        if is_valid_public_key_size(operation.pushed) {
            keys.push(operation.pushed.to_vec());
        }
    }
    Some(keys)
}

/// The destination of `script`, when it has an address.
#[must_use]
pub(crate) fn extract_destination(script: &[u8]) -> Option<Destination> {
    match solve(script) {
        OutputScript::PublicKeyHash(hash) => Some(Destination::PublicKeyHash(hash)),
        OutputScript::ScriptHash(hash) => Some(Destination::ScriptHash(hash)),
        OutputScript::WitnessV0KeyHash(hash) => Some(Destination::WitnessV0KeyHash(hash)),
        OutputScript::WitnessV0ScriptHash(hash) => Some(Destination::WitnessV0ScriptHash(hash)),
        OutputScript::WitnessV1Taproot(key) => Some(Destination::WitnessV1Taproot(key)),
        OutputScript::Anchor => Some(Destination::Anchor),
        // Refused only for a version or a program that has a variant of its own, or none.
        OutputScript::WitnessUnknown { version, program } => {
            Destination::of_witness(version, program).ok()
        }
        OutputScript::PublicKey(_)
        | OutputScript::Multisig { .. }
        | OutputScript::NullData
        | OutputScript::NonStandard => None,
    }
}
