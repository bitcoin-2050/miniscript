// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Hashes and keys as hexadecimal digits.

use core::fmt;

const DIGITS: &[u8; 16] = b"0123456789abcdef";
/// The bytes that are written at once: those of a hash.
const BYTES_AT_ONCE: usize = 32;

/// The digit of a number below sixteen.
fn digit_of(value: u8) -> u8 {
    DIGITS.get(usize::from(value)).copied().unwrap_or(b'0')
}

/// Writes `bytes` in lower case, a hash at a time: a formatter that is asked for each byte takes longer than all the rest of a text.
pub(crate) fn write_hex(output: &mut impl fmt::Write, bytes: &[u8]) -> fmt::Result {
    for chunk in bytes.chunks(BYTES_AT_ONCE) {
        let mut digits = [0_u8; 2 * BYTES_AT_ONCE];
        for (pair, byte) in digits.as_chunks_mut().0.iter_mut().zip(chunk) {
            *pair = [byte >> 4, byte & 0x0f].map(digit_of);
        }
        let written = digits.get(..2 * chunk.len()).unwrap_or_default();
        output.write_str(core::str::from_utf8(written).map_err(|_| fmt::Error)?)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use core::fmt::Write as _;
    use std::string::String;
    use std::vec::Vec;

    use super::*;

    #[test]
    fn derived_the_digits_are_those_of_the_standard_library_whatever_the_length() {
        for length in [0, 1, 20, 31, 32, 33, 64, 65, 256] {
            let bytes: Vec<u8> = (0..length)
                .map(|place: u16| place.to_le_bytes()[0].wrapping_mul(37))
                .collect();
            let mut expected = String::new();
            for byte in &bytes {
                write!(expected, "{byte:02x}").unwrap();
            }

            let mut written = String::new();
            write_hex(&mut written, &bytes).unwrap();

            assert_eq!(written, expected);
        }
    }
}
