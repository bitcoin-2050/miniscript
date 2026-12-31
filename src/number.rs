// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The numbers of a script: little-endian, as short as can be, the highest bit of the last byte for the sign.

use alloc::vec::Vec;

use crate::opcode::{OP_0, OP_1};

/// The largest number that one operation pushes by itself.
const LARGEST_SMALL_NUMBER: u32 = 16;
/// The bit of the last byte that says that a number is negative.
const SIGN_BIT: u8 = 0x80;
/// The most bytes of a number that a script counts with.
const MAX_NUMBER_BYTES: usize = 4;

/// How many there are, as a script counts them. No script holds as many as this type cannot count.
pub(crate) fn as_number(count: usize) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// The bytes of a number itself: one more than it takes when its highest bit would be read as a sign.
const fn number_bytes(number: u32) -> usize {
    let bits = u32::BITS - number.leading_zeros();
    (bits / u8::BITS + 1) as usize
}

/// The bytes that push `number` in a script, the operation included.
#[must_use]
pub const fn number_push_bytes(number: u32) -> usize {
    if number <= LARGEST_SMALL_NUMBER {
        1
    } else {
        1 + number_bytes(number)
    }
}

/// Adds what pushes `number` to `script`.
pub(crate) fn push_number(script: &mut Vec<u8>, number: u32) {
    let small = u8::try_from(number).ok();
    match small.filter(|_| number <= LARGEST_SMALL_NUMBER) {
        Some(0) => script.push(OP_0),
        Some(small) => script.push(OP_1 + small - 1),
        None => {
            let length = number_bytes(number);
            script.push(u8::try_from(length).unwrap_or(u8::MAX));
            script.extend(u64::from(number).to_le_bytes().into_iter().take(length));
        }
    }
}

/// The number that `bytes` are; `None` when they are too many, or more than it takes. A negative one is read as 0: no expression has any.
pub(crate) fn read_number(bytes: &[u8]) -> Option<u32> {
    if bytes.len() > MAX_NUMBER_BYTES {
        return None;
    }
    let Some((last, others)) = bytes.split_last() else {
        return Some(0);
    };
    let is_only_a_sign = last & !SIGN_BIT == 0;
    let takes_the_sign_bit = others.last().is_some_and(|before| before & SIGN_BIT != 0);
    if is_only_a_sign && !takes_the_sign_bit {
        return None;
    }
    if last & SIGN_BIT != 0 {
        return Some(0);
    }
    let shifted = |number: u32, byte: &u8| number << u8::BITS | u32::from(*byte);
    Some(bytes.iter().rev().fold(0, shifted))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers where one more byte is needed, and those around them.
    const EDGES: [(u32, &[u8]); 12] = [
        (0, &[0x00]),
        (1, &[0x51]),
        (16, &[0x60]),
        (17, &[1, 17]),
        (0x7f, &[1, 0x7f]),
        (0x80, &[2, 0x80, 0x00]),
        (0x7fff, &[2, 0xff, 0x7f]),
        (0x8000, &[3, 0x00, 0x80, 0x00]),
        (0x7f_ffff, &[3, 0xff, 0xff, 0x7f]),
        (0x80_0000, &[4, 0x00, 0x00, 0x80, 0x00]),
        (0x7fff_ffff, &[4, 0xff, 0xff, 0xff, 0x7f]),
        (0x8000_0000, &[5, 0x00, 0x00, 0x00, 0x80, 0x00]),
    ];

    #[test]
    fn passing_a_number_is_pushed_in_as_few_bytes_as_can_be() {
        for (number, bytes) in EDGES {
            let mut script = Vec::new();
            push_number(&mut script, number);
            assert_eq!(script, bytes, "{number}");
            assert_eq!(number_push_bytes(number), bytes.len(), "{number}");
        }
    }

    #[test]
    fn breaking_a_number_that_is_too_long_is_no_number() {
        for bytes in [&[1, 0][..], &[0], &[0x80], &[1, 0x80], &[1, 1, 1, 1, 1]] {
            assert_eq!(read_number(bytes), None, "{bytes:?}");
        }
    }

    #[test]
    fn inverse_a_number_that_was_pushed_is_read() {
        for (number, bytes) in EDGES {
            if (17..0x8000_0000).contains(&number) {
                assert_eq!(read_number(&bytes[1..]), Some(number));
            }
        }
        assert_eq!(read_number(&[]), Some(0));
        assert_eq!(read_number(&[0xff, 0x00]), Some(0xff));
    }

    /// An expression has no negative number: one reads as 0, which is refused everywhere.
    #[test]
    fn neutral_a_negative_number_reads_as_none_of_those_there_are() {
        assert_eq!(read_number(&[0x81]), Some(0));
        assert_eq!(read_number(&[0xff, 0xff]), Some(0));
    }
}
