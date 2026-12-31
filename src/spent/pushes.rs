// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What the script of an input pushes: before segwit, the elements that spend an output are there.

use alloc::vec::Vec;

use crate::script_forms::read_operation;

const OP_1NEGATE: u8 = 0x4f;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const LAST_PUSH_OF_BYTES: u8 = 0x4e;
/// The byte that `OP_1NEGATE` pushes.
const NEGATIVE_ONE: &[u8] = &[0x81];
/// The bytes that `OP_1` to `OP_16` push.
const SMALL_NUMBERS: [[u8; 1]; 16] = [
    [1],
    [2],
    [3],
    [4],
    [5],
    [6],
    [7],
    [8],
    [9],
    [10],
    [11],
    [12],
    [13],
    [14],
    [15],
    [16],
];
/// The longest script that runs, the longest element that it pushes, and the most elements that it holds.
const MAX_SCRIPT_BYTES: usize = 10_000;
const MAX_ELEMENT_BYTES: usize = 520;
const MAX_ELEMENTS: usize = 1_000;

/// The elements that `script` pushes, the last one at the top; `None` when it does anything else, or more than a script may.
pub(crate) fn pushed_elements(script: &[u8]) -> Option<Vec<&[u8]>> {
    if script.len() > MAX_SCRIPT_BYTES {
        return None;
    }
    let mut elements = Vec::new();
    let mut position = 0;
    while position < script.len() {
        let (operation, next) = read_operation(script, position)?;
        let element = match operation.opcode {
            ..=LAST_PUSH_OF_BYTES => operation.pushed,
            OP_1NEGATE => NEGATIVE_ONE,
            number @ OP_1..=OP_16 => SMALL_NUMBERS.get(usize::from(number - OP_1))?,
            _ => return None,
        };
        if element.len() > MAX_ELEMENT_BYTES || elements.len() == MAX_ELEMENTS {
            return None;
        }
        elements.push(element);
        position = next;
    }
    Some(elements)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passing_every_kind_of_push_is_read() {
        let long = [&[0x4c, 80][..], &[7; 80]].concat();
        let script = [&[0x00, 0x4f, 0x51, 0x60, 0x02, 8, 9][..], &long].concat();
        let elements: [&[u8]; 6] = [&[], &[0x81], &[1], &[16], &[8, 9], &[7; 80]];
        assert_eq!(pushed_elements(&script), Some(elements.to_vec()));
    }

    #[test]
    fn derived_the_operation_of_each_small_number_pushes_this_number() {
        for number in 1..=16 {
            let script = [OP_1 + number - 1];
            assert_eq!(pushed_elements(&script), Some(vec![&[number][..]]));
        }
    }

    #[test]
    fn breaking_what_is_no_push_or_is_too_long_is_refused() {
        // `OP_RESERVED`, `OP_DUP`, a push cut short, and one byte more than an element may have.
        for script in [&[0x50][..], &[0x51, 0x76], &[0x02, 1], &[0x4c]] {
            assert_eq!(pushed_elements(script), None, "{script:?}");
        }
        let push = |length: u16| {
            let bytes = vec![0; usize::from(length)];
            [&[0x4d][..], &length.to_le_bytes(), &bytes].concat()
        };
        assert!(pushed_elements(&push(520)).is_some());
        assert_eq!(pushed_elements(&push(521)), None);
        assert!(pushed_elements(&[0x51; 1_000]).is_some());
        assert_eq!(pushed_elements(&[0x51; 1_001]), None);
        let longest = push(520).repeat(19);
        assert!(pushed_elements(&longest).is_some());
        assert_eq!(pushed_elements(&push(520).repeat(20)), None);
    }

    #[test]
    fn neutral_a_script_without_anything_pushes_nothing() {
        assert_eq!(pushed_elements(&[]), Some(Vec::new()));
    }
}
