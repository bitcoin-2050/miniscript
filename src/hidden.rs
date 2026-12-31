// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Keys that a script hides behind their hashes, for whoever has the script and not the keys yet.

use alloc::vec::Vec;
use core::fmt;

use crate::fragment::SHORT_HASH_BYTES;
use crate::hex_digits::write_hex;
use crate::{KeyLengthError, Miniscript, ScriptContext, ScriptError};

/// A key, or its hash when nothing more is known of it. A script that asks for `pkh` has only the hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HiddenKey<Key> {
    /// The key itself.
    Known(Key),
    /// The RIPEMD-160 of the SHA-256 of the key.
    Hash([u8; SHORT_HASH_BYTES]),
}

impl<Key> HiddenKey<Key> {
    /// The key, when it is known.
    #[must_use]
    pub const fn known(&self) -> Option<&Key> {
        match self {
            HiddenKey::Known(key) => Some(key),
            HiddenKey::Hash(_) => None,
        }
    }
}

/// The key, or its hash in hexadecimal digits.
impl<Key: fmt::Display> fmt::Display for HiddenKey<Key> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HiddenKey::Known(key) => key.fmt(formatter),
            HiddenKey::Hash(hash) => write_hex(formatter, hash),
        }
    }
}

/// No key is known for this hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnknownKeyHash(pub [u8; SHORT_HASH_BYTES]);

impl fmt::Display for UnknownKeyHash {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("no known key has the hash ")?;
        write_hex(formatter, &self.0)
    }
}

impl core::error::Error for UnknownKeyHash {}

impl<Key> Miniscript<HiddenKey<Key>> {
    /// Reads the expression that `script` is, as [`Miniscript::from_script`] does, when nobody knows yet which keys `pkh` hides.
    ///
    /// Nothing is signed for such an expression, nor is it safe to send money to, before [`Miniscript::reveal`] has its keys: the same key may be
    /// there twice.
    ///
    /// # Errors
    ///
    /// The script is not one of an expression, or has a key that `read_key` does not know.
    pub fn from_script_with_hidden_keys(
        script: &[u8],
        context: ScriptContext,
        mut read_key: impl FnMut(&[u8]) -> Option<Key>,
    ) -> Result<Miniscript<HiddenKey<Key>>, ScriptError> {
        Miniscript::from_script(
            script,
            context,
            |bytes| read_key(bytes).map(HiddenKey::Known),
            |hash| Some(HiddenKey::Hash(*hash)),
        )
    }

    /// The hashes of the keys that are not known yet.
    pub fn hidden_keys(&self) -> impl Iterator<Item = &[u8; SHORT_HASH_BYTES]> {
        self.keys().iter().filter_map(|key| match key {
            HiddenKey::Known(_) => None,
            HiddenKey::Hash(hash) => Some(hash),
        })
    }

    /// The same expression with all its keys.
    ///
    /// # Errors
    ///
    /// The first hash for which `key_of_hash` has no key.
    pub fn reveal(
        &self,
        mut key_of_hash: impl FnMut(&[u8; SHORT_HASH_BYTES]) -> Option<Key>,
    ) -> Result<Miniscript<Key>, UnknownKeyHash>
    where
        Key: Clone,
    {
        self.try_map_keys(|key| match key {
            HiddenKey::Known(key) => Ok(key.clone()),
            HiddenKey::Hash(hash) => key_of_hash(hash).ok_or(UnknownKeyHash(*hash)),
        })
    }
}

impl<Key: AsRef<[u8]>> Miniscript<HiddenKey<Key>> {
    /// The script of the expression, as [`Miniscript::to_script`] gives it: a hash is enough where `pkh` hides a key.
    ///
    /// # Errors
    ///
    /// A key has not the length of those of this kind of script, or a hash is where the script has the key itself.
    pub fn to_script_with_hidden_keys(
        &self,
        hash160: impl Fn(&[u8]) -> [u8; SHORT_HASH_BYTES],
    ) -> Result<Vec<u8>, KeyLengthError> {
        self.write_script(
            |key| match key {
                HiddenKey::Known(key) => key.as_ref(),
                HiddenKey::Hash(hash) => hash,
            },
            hash160,
        )
    }
}
