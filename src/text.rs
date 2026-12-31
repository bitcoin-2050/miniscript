// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A text that is read from its start to its end, and what is found in it: numbers, hashes, and what is between two parentheses.

use crate::fragment::LONG_HASH_BYTES;
use crate::{Fragment, ParseError, ParseErrorReason};

/// The longest lock: the highest bit of a sequence, or of a number of a script, has another meaning.
pub(crate) const MAX_LOCK: u32 = 0x7fff_ffff;

/// A text, and how far it is read.
pub(crate) struct Text<'text> {
    whole: &'text str,
    pub(crate) position: usize,
}

/// The bytes of a hash, as long as the longest one.
pub(crate) struct Hash {
    bytes: [u8; LONG_HASH_BYTES],
    length: usize,
}

impl Hash {
    pub(crate) fn as_bytes(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or_default()
    }
}

impl<'text> Text<'text> {
    pub(crate) fn new(whole: &'text str) -> Text<'text> {
        Text { whole, position: 0 }
    }

    pub(crate) fn error(&self, reason: ParseErrorReason) -> ParseError {
        ParseError {
            position: self.position,
            reason,
        }
    }

    pub(crate) fn left(&self) -> &'text str {
        self.whole.get(self.position..).unwrap_or_default()
    }

    pub(crate) fn next_byte(&self) -> Option<u8> {
        self.whole.as_bytes().get(self.position).copied()
    }

    /// Whether everything is read.
    pub(crate) fn finish(&self) -> Result<(), ParseError> {
        if self.position != self.whole.len() {
            return Err(self.error(ParseErrorReason::TextLeft));
        }
        Ok(())
    }

    pub(crate) fn character(&mut self, wanted: u8) -> Result<(), ParseError> {
        if self.next_byte() != Some(wanted) {
            return Err(self.error(ParseErrorReason::Expected(char::from(wanted))));
        }
        self.position += 1;
        Ok(())
    }

    /// The name that comes next, which is not read yet.
    pub(crate) fn next_name(&self) -> &'text str {
        let is_of_a_name = |letter: char| letter.is_ascii_alphanumeric() || letter == '_';
        let left = self.left();
        let after_name = left.find(|letter| !is_of_a_name(letter));
        left.get(..after_name.unwrap_or(left.len()))
            .unwrap_or_default()
    }

    /// What is between the parentheses, the first of which is read, up to the end of the expression: whatever is between others inside is
    /// passed over.
    pub(crate) fn inside_parentheses(&mut self) -> Result<&'text str, ParseError> {
        let left = self.left();
        let mut depth = 1_usize;
        let mut end = left.len();
        for (position, byte) in left.bytes().enumerate() {
            match byte {
                b'(' | b'{' => depth += 1,
                b')' | b'}' if depth > 0 => depth -= 1,
                b')' | b'}' | b',' if depth == 0 => {
                    end = position;
                    break;
                }
                _ => {}
            }
        }
        let missing = self.error(ParseErrorReason::Expected(')'));
        let expression = left.get(..end).ok_or(missing)?;
        let inside = expression.strip_suffix(')').ok_or(missing)?;
        self.position += end;
        Ok(inside)
    }

    /// The text up to the next comma, which is read too, inside the same parentheses.
    pub(crate) fn before_comma(&mut self) -> Result<&'text str, ParseError> {
        let left = self.left();
        let text = left.split([',', ')']).next().unwrap_or_default();
        if left.as_bytes().get(text.len()) != Some(&b',') {
            return Err(self.error(ParseErrorReason::Expected(',')));
        }
        self.position += text.len() + 1;
        Ok(text)
    }

    /// The number of 1 or more that `take_text` takes.
    pub(crate) fn number(
        &mut self,
        take_text: impl FnOnce(&mut Self) -> Result<&'text str, ParseError>,
    ) -> Result<u32, ParseError> {
        let bad = self.error(ParseErrorReason::BadNumber);
        let digits = take_text(self)?;
        let is_only_digits = digits.bytes().all(|digit| digit.is_ascii_digit());
        let number = digits.parse().ok().filter(|_| is_only_digits).ok_or(bad)?;
        if number == 0 {
            return Err(bad);
        }
        Ok(number)
    }

    /// The blocks, or the time, of a lock, up to the parenthesis that closes it.
    pub(crate) fn lock(&mut self) -> Result<u32, ParseError> {
        let too_long = self.error(ParseErrorReason::BadNumber);
        let blocks_or_time = self.number(Text::inside_parentheses)?;
        if blocks_or_time > MAX_LOCK {
            return Err(too_long);
        }
        Ok(blocks_or_time)
    }

    /// The hash that `fragment` checks, up to the parenthesis that closes it.
    pub(crate) fn hash(&mut self, fragment: Fragment) -> Result<Hash, ParseError> {
        let bad = self.error(ParseErrorReason::BadHash);
        let digits = self.inside_parentheses()?.as_bytes();
        let length = fragment.hash_bytes().ok_or(bad)?;
        let mut bytes = [0; LONG_HASH_BYTES];
        if digits.len() != length * 2 {
            return Err(bad);
        }
        for (byte, pair) in bytes.iter_mut().zip(digits.chunks(2)) {
            *byte = byte_of_digits(pair).ok_or(bad)?;
        }
        Ok(Hash { bytes, length })
    }
}

/// The byte of two hexadecimal digits.
fn byte_of_digits(pair: &[u8]) -> Option<u8> {
    let mut byte = 0_u32;
    for digit in pair {
        byte = byte << 4 | char::from(*digit).to_digit(16)?;
    }
    u8::try_from(byte).ok()
}
