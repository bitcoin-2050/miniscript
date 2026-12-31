// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The eight characters after the `#` of a descriptor, which tell that a letter was mistyped (BIP380).

use alloc::string::String;
use core::fmt::{self, Write as _};

use super::parse::{ChecksumRequirement, DescriptorError, check_checksum, error_of};

/// The characters that a descriptor may have, in the order in which its checksum counts them (BIP380).
pub const DESCRIPTOR_INPUT_CHARSET: &str = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
/// The checksum's own characters, those of bech32.
const DESCRIPTOR_CHECKSUM_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
/// The generator of the descriptor checksum's code.
const POLYMOD_GENERATORS: [u64; 5] = [
    0xf5_dee5_1989,
    0xa9_fdca_3312,
    0x1b_ab10_e32d,
    0x37_06b1_677a,
    0x64_4d62_6ffd,
];

#[cfg(test)]
std::thread_local! {
    /// How many steps of the sum this thread made.
    static STEPS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

fn polymod(checksum: u64, value: u64) -> u64 {
    #[cfg(test)]
    STEPS.set(STEPS.get() + 1);
    let top = checksum >> 35;
    let mut next = ((checksum & 0x7_ffff_ffff) << 5) ^ value;
    for (bit, generator) in POLYMOD_GENERATORS.iter().enumerate() {
        if top >> bit & 1 == 1 {
            next ^= generator;
        }
    }
    next
}

/// How many characters a checksum has.
pub const CHECKSUM_CHARACTERS: usize = 8;

/// This character is in no descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidCharacter(pub char);

impl fmt::Display for InvalidCharacter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?} is in no descriptor", self.0)
    }
}

impl core::error::Error for InvalidCharacter {}

/// The checksum of a text that is given piece by piece.
///
/// ```
/// use bitcoin2050_miniscript::descriptor::checksum::Checksum;
///
/// let mut checksum = Checksum::new();
/// checksum.add("raw(")?;
/// checksum.add("deadbeef)")?;
/// assert_eq!(checksum.to_string(), "89f8spxm");
/// # Ok::<(), bitcoin2050_miniscript::descriptor::checksum::InvalidCharacter>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checksum {
    remainder: u64,
    /// The groups of the last characters, three by three.
    groups: u64,
    group_count: u32,
}

impl Default for Checksum {
    fn default() -> Checksum {
        Checksum::new()
    }
}

impl Checksum {
    /// That of an empty text.
    #[must_use]
    pub const fn new() -> Checksum {
        Checksum {
            remainder: 1,
            groups: 0,
            group_count: 0,
        }
    }

    /// Goes on with `text`.
    ///
    /// # Errors
    ///
    /// The first character that no descriptor has. What was before it is counted.
    pub fn add(&mut self, text: &str) -> Result<(), InvalidCharacter> {
        for character in text.chars() {
            let place = u8::try_from(character).ok().and_then(place_of);
            let place = place.ok_or(InvalidCharacter(character))?;
            self.remainder = polymod(self.remainder, place & 31);
            self.groups = self.groups * 3 + (place >> 5);
            self.group_count += 1;
            if self.group_count == 3 {
                self.remainder = polymod(self.remainder, self.groups);
                (self.groups, self.group_count) = (0, 0);
            }
        }
        Ok(())
    }

    /// The eight characters.
    #[must_use]
    pub fn characters(&self) -> [char; CHECKSUM_CHARACTERS] {
        let mut remainder = self.remainder;
        if self.group_count > 0 {
            remainder = polymod(remainder, self.groups);
        }
        for _ in 0..CHECKSUM_CHARACTERS {
            remainder = polymod(remainder, 0);
        }
        remainder ^= 1;
        let mut places = (0..CHECKSUM_CHARACTERS).rev();
        [(); CHECKSUM_CHARACTERS].map(|()| {
            let symbol = remainder >> (5 * places.next().unwrap_or(0)) & 31;
            let known = usize::try_from(symbol).ok();
            let known = known.and_then(|place| DESCRIPTOR_CHECKSUM_CHARSET.get(place));
            char::from(known.copied().unwrap_or(b'q'))
        })
    }
}

impl fmt::Display for Checksum {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.characters()
            .into_iter()
            .try_for_each(|character| formatter.write_char(character))
    }
}

/// The place of each character among those of a descriptor, and [`NO_PLACE`] for the others.
#[expect(
    clippy::indexing_slicing,
    reason = "worked out when this is compiled, where a wrong place is an error"
)]
const PLACES: [u8; 128] = {
    let mut places = [NO_PLACE; 128];
    let mut left = DESCRIPTOR_INPUT_CHARSET.as_bytes();
    let mut place = 0;
    while let [character, others @ ..] = left {
        places[*character as usize] = place;
        place += 1;
        left = others;
    }
    places
};
const NO_PLACE: u8 = u8::MAX;

fn place_of(character: u8) -> Option<u64> {
    let place = PLACES.get(usize::from(character)).copied();
    place.filter(|place| *place != NO_PLACE).map(u64::from)
}

/// Whether every character of `text` is one that a descriptor may have: all that is asked of a text without any checksum.
pub(super) fn has_only_descriptor_characters(text: &str) -> bool {
    text.bytes().all(|character| place_of(character).is_some())
}

/// The text without its checksum, once it is checked. A text without any is itself.
///
/// # Errors
///
/// The checksum is that of another text, or the text has a character that no descriptor has.
pub fn verify_checksum(text: &str) -> Result<&str, DescriptorError> {
    check_checksum(text, ChecksumRequirement::Optional).map_err(error_of)
}

/// The eight-character checksum of a descriptor; empty when the descriptor holds a character
/// outside its set.
#[must_use]
pub(crate) fn descriptor_checksum(descriptor: &str) -> String {
    let mut checksum = Checksum::new();
    if checksum.add(descriptor).is_err() {
        return String::new();
    }
    checksum.characters().into_iter().collect()
}

#[cfg(test)]
mod tests {
    use std::format;
    use std::string::ToString;

    use super::*;

    const BODY: &str = "wsh(or_d(pk(alice),and_v(v:pkh(bob),older(4320))))";

    fn message_of(text: &str) -> String {
        verify_checksum(text).unwrap_err().message
    }

    #[test]
    fn passing_a_text_with_its_checksum_gives_what_is_before_it() {
        let whole = format!("{BODY}#{}", descriptor_checksum(BODY));

        assert_eq!(verify_checksum(&whole).unwrap(), BODY);
    }

    #[test]
    fn breaking_a_character_that_no_descriptor_has_is_refused_with_or_without_a_checksum() {
        let wrong = BODY.replace("alice", "alicé");
        let invalid = "Invalid characters in payload";

        assert_eq!(message_of(&wrong), invalid);
        assert_eq!(message_of(&format!("{wrong}#qqqqqqqq")), invalid);
        assert_eq!(message_of(&format!("{BODY}#a#b")), "Multiple '#' symbols");
        let short = "Expected 8 character checksum, not 3 characters";
        assert_eq!(message_of(&format!("{BODY}#qqq")), short);
        assert!(
            message_of(&format!("{BODY}#qqqqqqqq")).starts_with("Provided checksum 'qqqqqqqq'")
        );
        let required = check_checksum(BODY, ChecksumRequirement::Required);
        assert_eq!(required, Err("Missing checksum".to_string()));
    }

    #[test]
    fn neutral_a_text_without_any_checksum_is_itself() {
        assert_eq!(verify_checksum(BODY).unwrap(), BODY);
        assert_eq!(verify_checksum("").unwrap(), "");
    }

    #[test]
    fn inverse_every_character_of_a_descriptor_is_one_that_is_looked_for() {
        assert!(has_only_descriptor_characters(DESCRIPTOR_INPUT_CHARSET));
        for character in DESCRIPTOR_INPUT_CHARSET.chars() {
            let mut checksum = Checksum::new();
            assert_eq!(checksum.add(character.encode_utf8(&mut [0; 4])), Ok(()));
        }
        for other in ["\n", "\t", "\u{7f}", "\0", "é"] {
            assert!(!has_only_descriptor_characters(other), "{other:?}");
            assert!(Checksum::new().add(other).is_err(), "{other:?}");
        }
    }

    /// Without a checksum there is nothing to compare a sum with, and none is made.
    #[test]
    fn derived_a_text_without_any_checksum_is_read_without_a_step_of_the_sum() {
        let before = STEPS.get();
        assert!(verify_checksum(BODY).is_ok());
        assert_eq!(STEPS.get(), before);

        let whole = format!("{BODY}#{}", descriptor_checksum(BODY));
        let before_the_sum = STEPS.get();
        assert!(verify_checksum(&whole).is_ok());
        assert!(STEPS.get() > before_the_sum);
    }
}
