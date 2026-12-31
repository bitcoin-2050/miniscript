// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A key as a script writes it.

use core::fmt;

use crate::hex_digits::write_hex;

/// The longest key: both coordinates, after a byte that says so.
const LONGEST_KEY_BYTES: usize = 65;

/// The bytes of a key in a script: 33 or 65 of them, or 32 in a taproot output. Nothing says that they are a point of the curve: a script may hold
/// any.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScriptKey {
    bytes: [u8; LONGEST_KEY_BYTES],
    length: u8,
}

impl ScriptKey {
    /// The key of these bytes; `None` when no key has as many.
    #[must_use]
    pub fn new(key: &[u8]) -> Option<ScriptKey> {
        let is_length_of_a_key = matches!(key.len(), 32 | 33 | LONGEST_KEY_BYTES);
        let length = u8::try_from(key.len()).ok();
        let length = length.filter(|_| is_length_of_a_key)?;
        let mut bytes = [0; LONGEST_KEY_BYTES];
        bytes.get_mut(..key.len())?.copy_from_slice(key);
        Some(ScriptKey { bytes, length })
    }
}

impl AsRef<[u8]> for ScriptKey {
    fn as_ref(&self) -> &[u8] {
        let length = usize::from(self.length);
        self.bytes.get(..length).unwrap_or(&self.bytes)
    }
}

/// Its bytes in hexadecimal, as descriptors write a key.
impl fmt::Display for ScriptKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_hex(formatter, self.as_ref())
    }
}

impl fmt::Debug for ScriptKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "ScriptKey({self})")
    }
}
