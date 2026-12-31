// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Where the elements that satisfy an output go: in the script of the input before segwit, in its witness since.

use alloc::vec::Vec;

use crate::descriptor::weight::InputCosts;
use crate::output_scripts::{push_data, push_number};
use crate::sizes::{count_bytes, with_its_length};
use crate::spent::{SignatureKind, SpentKind};

/// The byte that `OP_1NEGATE` pushes.
const NEGATIVE_ONE: u8 = 0x81;

/// What an input of a transaction holds to spend its output.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FinalScripts {
    /// The script of the input; empty for an output of segwit that is not behind P2SH.
    pub script_sig: Vec<u8>,
    /// The elements of its witness; none before segwit.
    pub witness: Vec<Vec<u8>>,
}

/// The scripts behind the hashes of an output; empty when it has none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ScriptsBehind {
    pub(crate) redeem_script: Vec<u8>,
    pub(crate) witness_script: Vec<u8>,
}

impl FinalScripts {
    /// `elements`, then the scripts that the output has the hashes of. The leaf of a taproot output and its control block are elements already.
    pub(crate) fn new(
        kind: SpentKind,
        behind: &ScriptsBehind,
        mut elements: Vec<Vec<u8>>,
    ) -> FinalScripts {
        let mut script_sig = Vec::new();
        let is_in_the_witness = kind.signature_kind() != SignatureKind::Legacy;
        if !is_in_the_witness {
            push_all(&mut script_sig, &elements);
            elements.clear();
        }
        if !behind.redeem_script.is_empty() {
            push_data(&mut script_sig, &behind.redeem_script);
        }
        if !behind.witness_script.is_empty() {
            elements.push(behind.witness_script.clone());
        }
        FinalScripts {
            script_sig,
            witness: elements,
        }
    }

    /// The bytes of the two.
    #[must_use]
    pub fn costs(&self) -> InputCosts {
        let elements = self.witness.iter();
        let elements_bytes: usize = elements.map(|element| with_its_length(element.len())).sum();
        let is_there = !self.witness.is_empty();
        InputCosts {
            script_sig_bytes: self.script_sig.len(),
            witness_bytes: if is_there {
                count_bytes(self.witness.len()) + elements_bytes
            } else {
                0
            },
        }
    }
}

/// Every element pushed by the shortest operation: nodes relay no other.
fn push_all(script: &mut Vec<u8>, elements: &[Vec<u8>]) {
    for element in elements {
        match element.as_slice() {
            [] => push_number(script, 0),
            [small @ 1..=16] => push_number(script, i64::from(*small)),
            [NEGATIVE_ONE] => push_number(script, -1),
            data => push_data(script, data),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What pushes each element, read again, is this element; and the numbers that have an operation of their own take one byte.
    #[test]
    fn inverse_each_element_is_pushed_as_it_is_and_in_the_fewest_bytes() {
        const OP_1NEGATE: u8 = 0x4f;
        const OP_16: u8 = 0x60;
        let cases: [(&[u8], &[u8]); 7] = [
            (&[], &[0]),
            (&[1], &[0x51]),
            (&[16], &[OP_16]),
            (&[17], &[1, 17]),
            (&[0x81], &[OP_1NEGATE]),
            (&[0], &[1, 0]),
            (&[7, 8], &[2, 7, 8]),
        ];
        for (element, expected) in cases {
            let mut script = Vec::new();
            push_all(&mut script, &[element.to_vec()]);
            assert_eq!(script, expected, "{element:?}");
        }
    }
}
