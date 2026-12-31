// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Where a script is, and what it may hold there.

use crate::Fragment;
use crate::limits::{
    MAX_ELEMENT_BYTES, MAX_MULTI_A_KEYS, MAX_MULTI_KEYS, MAX_SCRIPT_BYTES, MAX_STACK_ELEMENTS,
    MAX_TRANSACTION_WEIGHT_UNITS, MAX_WITNESS_SCRIPT_BYTES,
};

/// Where the script of an expression is. It changes the size of the keys, how several of them are checked, and the limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptContext {
    /// An output script itself, with nothing around it: keys of 33 or 65 bytes, and `multi`.
    Bare,
    /// The script behind a P2SH output (BIP16): keys of 33 or 65 bytes, and `multi`.
    Legacy,
    /// The witness script of a P2WSH output (BIP141): keys of 33 bytes, and `multi`.
    WitnessV0,
    /// A leaf of a taproot output (BIP342): keys of 32 bytes, and `multi_a`.
    Tapscript,
}

/// What a transaction of one input and one output weighs, the witness aside: 94 bytes counted four times, and two of marker and flag.
const SMALLEST_TRANSACTION_WEIGHT_UNITS: usize = 94 * 4 + 2;
/// The length of the witness, or of the leaf, or of a control block, when it does not fit in one byte.
const LENGTH_BYTES: usize = 3;
const LONG_LENGTH_BYTES: usize = 5;
/// A signature with its type (BIP341), and its length.
const LEAF_SIGNATURE_BYTES: usize = 1 + 65;
/// The control block of a leaf as deep as can be: 128 hashes after 33 bytes (BIP341).
const DEEPEST_CONTROL_BLOCK_BYTES: usize = 33 + 32 * 128;
/// What the fullest witness of a leaf weighs, the leaf aside.
const FULLEST_WITNESS_BYTES: usize = LENGTH_BYTES
    + LEAF_SIGNATURE_BYTES * MAX_STACK_ELEMENTS
    + LENGTH_BYTES
    + DEEPEST_CONTROL_BLOCK_BYTES;
/// The largest leaf that a transaction can always spend.
const MAX_LEAF_BYTES: usize = MAX_TRANSACTION_WEIGHT_UNITS
    - SMALLEST_TRANSACTION_WEIGHT_UNITS
    - FULLEST_WITNESS_BYTES
    - LONG_LENGTH_BYTES;

/// A public key written whole has both its coordinates; the others have the first one, and one byte for the sign of the second.
const UNCOMPRESSED_KEY_BYTES: usize = 65;
/// What the second coordinate of a key adds to it.
pub(crate) const SECOND_COORDINATE_BYTES: usize = 32;

/// The largest ECDSA signature that is relayed (BIP66, BIP146), with its type.
const ECDSA_SIGNATURE_BYTES: usize = 72;
/// A signature of BIP340 with its type.
const SCHNORR_SIGNATURE_BYTES: usize = 65;

impl ScriptContext {
    /// The largest script.
    #[must_use]
    pub const fn max_script_bytes(self) -> usize {
        match self {
            ScriptContext::Bare => MAX_SCRIPT_BYTES,
            ScriptContext::Legacy => MAX_ELEMENT_BYTES,
            ScriptContext::WitnessV0 => MAX_WITNESS_SCRIPT_BYTES,
            ScriptContext::Tapscript => MAX_LEAF_BYTES,
        }
    }

    /// The bytes of a key, of a compressed one where both kinds are allowed.
    #[must_use]
    pub const fn key_bytes(self) -> usize {
        match self {
            ScriptContext::Bare | ScriptContext::Legacy | ScriptContext::WitnessV0 => 33,
            ScriptContext::Tapscript => 32,
        }
    }

    /// Whether a key of `length` bytes is allowed: before segwit, it may be written whole, in 65 bytes.
    #[must_use]
    pub const fn allows_key_bytes(self, length: usize) -> bool {
        let is_whole = length == UNCOMPRESSED_KEY_BYTES;
        length == self.key_bytes()
            || is_whole && matches!(self, ScriptContext::Bare | ScriptContext::Legacy)
    }

    /// The bytes of the largest signature, with its type and without its length.
    #[must_use]
    pub const fn signature_bytes(self) -> usize {
        match self {
            ScriptContext::Bare | ScriptContext::Legacy | ScriptContext::WitnessV0 => {
                ECDSA_SIGNATURE_BYTES
            }
            ScriptContext::Tapscript => SCHNORR_SIGNATURE_BYTES,
        }
    }

    /// Whether what satisfies the script is in the witness of an input, where a byte weighs four times less than in its script.
    #[must_use]
    pub const fn is_spent_by_a_witness(self) -> bool {
        matches!(self, ScriptContext::WitnessV0 | ScriptContext::Tapscript)
    }

    /// The bytes that choose the first branch of an `OP_IF`: `OP_1` in the script of an input, a length and a 1 in a witness.
    #[must_use]
    pub const fn first_branch_bytes(self) -> usize {
        if self.is_spent_by_a_witness() { 2 } else { 1 }
    }

    /// Whether a key of some kind of script is as long.
    pub(crate) const fn is_length_of_a_key(length: usize) -> bool {
        ScriptContext::Legacy.allows_key_bytes(length)
            || ScriptContext::Tapscript.allows_key_bytes(length)
    }

    /// The fragment of several keys, and the most keys that it has.
    pub(crate) const fn multisig(self) -> (Fragment, usize) {
        match self {
            ScriptContext::Bare | ScriptContext::Legacy | ScriptContext::WitnessV0 => {
                (Fragment::Multi, MAX_MULTI_KEYS)
            }
            ScriptContext::Tapscript => (Fragment::MultiA, MAX_MULTI_A_KEYS),
        }
    }
}
