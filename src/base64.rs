// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Base64 (RFC 4648), the text of a PSBT.

use alloc::string::String;
use alloc::vec::Vec;

/// Four digits write three bytes.
const BASE64_GROUP_DIGITS: usize = 4;
const BASE64_GROUP_BYTES: usize = 3;
const BASE64_DIGIT_BITS: u32 = 6;
/// The bits of a group.
const BASE64_GROUP_MASK: u32 = 0x00ff_ffff;

/// The value of a base64 digit (RFC 4648, table 1).
fn base64_digit_value(digit: u8) -> Option<u32> {
    let value = match digit {
        b'A'..=b'Z' => digit - b'A',
        b'a'..=b'z' => digit - b'a' + 26,
        b'0'..=b'9' => digit - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    };
    Some(u32::from(value))
}

/// Base64: a length that is a multiple of four, at most two `=` at the end, no bit left over.
#[must_use]
pub(crate) fn decode_base64(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(BASE64_GROUP_DIGITS) {
        return None;
    }
    let without_one = text.strip_suffix('=').unwrap_or(text);
    let digits = without_one.strip_suffix('=').unwrap_or(without_one);
    let decoded_capacity = digits.len().saturating_mul(BASE64_GROUP_BYTES) / BASE64_GROUP_DIGITS;
    let mut decoded = Vec::with_capacity(decoded_capacity);
    let mut accumulator: u32 = 0;
    let mut pending_bits: u32 = 0;
    for digit in digits.bytes() {
        let value = base64_digit_value(digit)?;
        accumulator = (accumulator << BASE64_DIGIT_BITS | value) & BASE64_GROUP_MASK;
        pending_bits = pending_bits.saturating_add(BASE64_DIGIT_BITS);
        if pending_bits >= u8::BITS {
            pending_bits = pending_bits.saturating_sub(u8::BITS);
            let byte = u8::try_from(accumulator >> pending_bits & u32::from(u8::MAX)).ok()?;
            decoded.push(byte);
        }
    }
    let leftover_mask = (1_u32 << pending_bits).saturating_sub(1);
    if pending_bits >= BASE64_DIGIT_BITS || accumulator & leftover_mask != 0 {
        return None;
    }
    Some(decoded)
}

/// Base64 with its padding.
#[must_use]
pub(crate) fn encode_base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let digit = |value: u32| -> char {
        let position = usize::try_from(value & 0x3f).unwrap_or(0);
        ALPHABET.get(position).copied().map_or('=', char::from)
    };
    let mut encoded =
        String::with_capacity(bytes.len().div_ceil(BASE64_GROUP_BYTES) * BASE64_GROUP_DIGITS);
    for group in bytes.chunks(BASE64_GROUP_BYTES) {
        let byte = |place: usize| u32::from(group.get(place).copied().unwrap_or(0));
        let joined = byte(0) << 16 | byte(1) << 8 | byte(2);
        encoded.push(digit(joined >> 18));
        encoded.push(digit(joined >> 12));
        encoded.push(if group.len() > 1 {
            digit(joined >> 6)
        } else {
            '='
        });
        encoded.push(if group.len() > 2 { digit(joined) } else { '=' });
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The examples of RFC 4648.
    const EXAMPLES: [(&str, &str); 7] = [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ];

    #[test]
    fn passing_the_examples_of_the_standard_are_written_and_read() {
        for (text, encoded) in EXAMPLES {
            assert_eq!(encode_base64(text.as_bytes()), encoded);
            assert_eq!(decode_base64(encoded).as_deref(), Some(text.as_bytes()));
        }
    }

    #[test]
    fn breaking_a_text_cut_short_or_with_bits_left_over_is_refused() {
        for text in [
            "Zg", "Zg=", "Zh==", "Zm9=", "Z===", "====", "Zm9v\n", "Zm-v", "Zg==Zg==",
        ] {
            assert_eq!(decode_base64(text), None, "{text}");
        }
    }

    #[test]
    fn inverse_every_byte_at_every_place_comes_back() {
        let bytes: Vec<u8> = (0..=255).collect();
        for skipped in 0..3 {
            let bytes = &bytes[skipped..];
            assert_eq!(decode_base64(&encode_base64(bytes)).as_deref(), Some(bytes));
        }
    }
}
