// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What an output script asks for, as far as spending it goes.

use crate::known_outputs::{OutputScript, solve};

/// What spends an output script, or the script behind a P2SH output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Program {
    /// It runs by itself.
    Script,
    /// It runs by itself, and is the one of P2PKH.
    PublicKeyHash,
    /// The script that has this hash runs.
    ScriptHash([u8; 20]),
    /// The key that has this hash signs, in the witness.
    WitnessKeyHash([u8; 20]),
    /// The witness script that has this hash runs.
    WitnessScriptHash([u8; 32]),
    /// This key signs, or a leaf of its tree runs.
    Taproot([u8; 32]),
    /// Nothing: anybody spends it.
    Anchor,
    /// Nobody can, or nobody knows how.
    Unknown,
}

impl Program {
    pub(crate) fn of_output(script: &[u8]) -> Program {
        match solve(script) {
            OutputScript::PublicKey(_)
            | OutputScript::Multisig { .. }
            | OutputScript::NonStandard => Program::Script,
            OutputScript::PublicKeyHash(_) => Program::PublicKeyHash,
            OutputScript::ScriptHash(hash) => Program::ScriptHash(hash),
            OutputScript::WitnessV0KeyHash(hash) => Program::WitnessKeyHash(hash),
            OutputScript::WitnessV0ScriptHash(hash) => Program::WitnessScriptHash(hash),
            OutputScript::WitnessV1Taproot(output_key) => Program::Taproot(output_key),
            OutputScript::Anchor => Program::Anchor,
            OutputScript::NullData | OutputScript::WitnessUnknown { .. } => Program::Unknown,
        }
    }

    /// The same for the script behind a P2SH output: there, only a witness of version 0 is anything else than a script that runs.
    pub(crate) fn behind_script_hash(redeem_script: &[u8]) -> Program {
        match Program::of_output(redeem_script) {
            witness @ (Program::WitnessKeyHash(_) | Program::WitnessScriptHash(_)) => witness,
            Program::Script
            | Program::PublicKeyHash
            | Program::ScriptHash(_)
            | Program::Taproot(_)
            | Program::Anchor
            | Program::Unknown => Program::Script,
        }
    }
}
