// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Expressions made one part at a time, without any text. Each function has the name of what it makes in the language (BIP379).

use alloc::vec::Vec;
use core::fmt;

use crate::fragment::{LONG_HASH_BYTES, SHORT_HASH_BYTES};
use crate::text::MAX_LOCK;
use crate::tree::Builder;
use crate::{Fragment, Miniscript, ScriptContext};

/// Why parts do not make an expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildError {
    /// The fragment is not made of as many parts, or of none at all.
    PartCount {
        /// The fragment.
        fragment: Fragment,
        /// How many parts were given.
        count: usize,
    },
    /// The parts are not all for the same kind of script.
    OtherContext,
    /// The parts do not fit together: one leaves on the stack something else than what the next one needs.
    Misfit,
    /// More are needed than there are, or none.
    BadThreshold,
    /// A lock is a number from 1 to 2,147,483,647.
    BadLock,
    /// More keys than one script may check together.
    TooManyKeys,
    /// The script would be larger than its context allows.
    TooLong,
}

impl fmt::Display for BuildError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            BuildError::PartCount { fragment, count } => {
                return write!(formatter, "{fragment:?} is not made of {count} parts");
            }
            BuildError::OtherContext => "the parts are for different kinds of scripts",
            BuildError::Misfit => "the parts do not fit together",
            BuildError::BadThreshold => "more are needed than there are, or none",
            BuildError::BadLock => "a lock is a number from 1 to 2147483647",
            BuildError::TooManyKeys => "too many keys",
            BuildError::TooLong => "the script would be too long",
        })
    }
}

impl core::error::Error for BuildError {}

impl<Key> Miniscript<Key> {
    /// `0`: never satisfied.
    #[must_use]
    pub fn zero(context: ScriptContext) -> Miniscript<Key> {
        alone(context, |builder| builder.add_bare(Fragment::False, 0))
    }

    /// `1`: always satisfied.
    #[must_use]
    pub fn one(context: ScriptContext) -> Miniscript<Key> {
        alone(context, |builder| builder.add_bare(Fragment::True, 0))
    }

    /// `pk_k(key)`: the key, for a signature that [`Fragment::Check`] checks.
    #[must_use]
    pub fn pk_k(context: ScriptContext, key: Key) -> Miniscript<Key> {
        alone(context, |builder| add_one_key(builder, Fragment::Key, key))
    }

    /// `pk_h(key)`: the same, and the script has only the hash of the key.
    #[must_use]
    pub fn pk_h(context: ScriptContext, key: Key) -> Miniscript<Key> {
        alone(context, |builder| {
            add_one_key(builder, Fragment::KeyHash, key);
        })
    }

    /// `pk(key)`: the key signs.
    #[must_use]
    pub fn pk(context: ScriptContext, key: Key) -> Miniscript<Key> {
        alone(context, |builder| {
            add_one_key(builder, Fragment::Key, key);
            builder.combine(Fragment::Check, 0, 1);
        })
    }

    /// `pkh(key)`: the key signs, and the script has only its hash.
    #[must_use]
    pub fn pkh(context: ScriptContext, key: Key) -> Miniscript<Key> {
        alone(context, |builder| {
            add_one_key(builder, Fragment::KeyHash, key);
            builder.combine(Fragment::Check, 0, 1);
        })
    }

    /// `older(lock)`: as many blocks, or units of 512 seconds, since the output was confirmed.
    ///
    /// # Errors
    ///
    /// [`BuildError::BadLock`].
    pub fn older(context: ScriptContext, lock: u32) -> Result<Miniscript<Key>, BuildError> {
        locked(context, Fragment::Older, lock)
    }

    /// `after(lock)`: the block, or the time, has come.
    ///
    /// # Errors
    ///
    /// [`BuildError::BadLock`].
    pub fn after(context: ScriptContext, lock: u32) -> Result<Miniscript<Key>, BuildError> {
        locked(context, Fragment::After, lock)
    }

    /// `sha256(hash)`: the 32 bytes that have this hash are shown.
    #[must_use]
    pub fn sha256(context: ScriptContext, hash: &[u8; LONG_HASH_BYTES]) -> Miniscript<Key> {
        alone(context, |builder| builder.add_hash(Fragment::Sha256, hash))
    }

    /// `hash256(hash)`: the 32 bytes that have this double SHA-256 are shown.
    #[must_use]
    pub fn hash256(context: ScriptContext, hash: &[u8; LONG_HASH_BYTES]) -> Miniscript<Key> {
        alone(context, |builder| builder.add_hash(Fragment::Hash256, hash))
    }

    /// `ripemd160(hash)`: the 32 bytes that have this hash are shown.
    #[must_use]
    pub fn ripemd160(context: ScriptContext, hash: &[u8; SHORT_HASH_BYTES]) -> Miniscript<Key> {
        alone(context, |builder| {
            builder.add_hash(Fragment::Ripemd160, hash);
        })
    }

    /// `hash160(hash)`: the 32 bytes that have this RIPEMD-160 of a SHA-256 are shown.
    #[must_use]
    pub fn hash160(context: ScriptContext, hash: &[u8; SHORT_HASH_BYTES]) -> Miniscript<Key> {
        alone(context, |builder| builder.add_hash(Fragment::Hash160, hash))
    }

    /// `multi(threshold,keys)`, or `multi_a` in a leaf: that many of the keys sign.
    ///
    /// # Errors
    ///
    /// [`BuildError::BadThreshold`], [`BuildError::TooManyKeys`] or [`BuildError::TooLong`].
    pub fn multi(
        context: ScriptContext,
        threshold: u32,
        keys: Vec<Key>,
    ) -> Result<Miniscript<Key>, BuildError> {
        let (fragment, max_keys) = context.multisig();
        let key_count = keys.len();
        if key_count > max_keys {
            return Err(BuildError::TooManyKeys);
        }
        if threshold == 0 || threshold as usize > key_count {
            return Err(BuildError::BadThreshold);
        }
        let made = alone(context, |builder| {
            for key in keys {
                builder.add_key(key);
            }
            builder.add_keys(fragment, threshold, key_count);
        });
        short_enough(made)
    }

    /// `thresh(threshold,parts)`: that many of the parts are satisfied.
    ///
    /// # Errors
    ///
    /// [`BuildError`]: the first part must leave a 0 or a 1, and the others do so beside the top of the stack.
    pub fn thresh(
        threshold: u32,
        parts: Vec<Miniscript<Key>>,
    ) -> Result<Miniscript<Key>, BuildError> {
        if threshold == 0 || threshold as usize > parts.len() {
            return Err(BuildError::BadThreshold);
        }
        joined(Fragment::Thresh, threshold, parts)
    }

    /// The fragment made of these parts, in the order in which they are written: a wrapper has one, `andor` three, and `and` and `or` two.
    ///
    /// ```
    /// use bitcoin2050_miniscript::{Fragment, Miniscript, ScriptContext};
    ///
    /// let context = ScriptContext::WitnessV0;
    /// let signed = Miniscript::combine(Fragment::Verify, vec![Miniscript::pk(context, "alice")])?;
    /// let made = Miniscript::combine(Fragment::AndV, vec![signed, Miniscript::older(context, 144)?])?;
    ///
    /// assert_eq!(made.to_string(), "and_v(v:pk(alice),older(144))");
    /// # Ok::<(), bitcoin2050_miniscript::BuildError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`BuildError`]. `thresh` has its number as well: [`Miniscript::thresh`] makes it.
    pub fn combine(
        fragment: Fragment,
        parts: Vec<Miniscript<Key>>,
    ) -> Result<Miniscript<Key>, BuildError> {
        let count = parts.len();
        if fragment.part_count() != Some(count) {
            return Err(BuildError::PartCount { fragment, count });
        }
        joined(fragment, 0, parts)
    }
}

/// What `add` adds to nothing.
fn alone<Key>(context: ScriptContext, add: impl FnOnce(&mut Builder<Key>)) -> Miniscript<Key> {
    let mut builder = Builder::new(context);
    add(&mut builder);
    builder.into_tree()
}

fn add_one_key<Key>(builder: &mut Builder<Key>, fragment: Fragment, key: Key) {
    builder.add_key(key);
    builder.add_keys(fragment, 0, 1);
}

fn locked<Key>(
    context: ScriptContext,
    fragment: Fragment,
    lock: u32,
) -> Result<Miniscript<Key>, BuildError> {
    if !(1..=MAX_LOCK).contains(&lock) {
        return Err(BuildError::BadLock);
    }
    Ok(alone(context, |builder| builder.add_bare(fragment, lock)))
}

fn joined<Key>(
    fragment: Fragment,
    number: u32,
    parts: Vec<Miniscript<Key>>,
) -> Result<Miniscript<Key>, BuildError> {
    let count = parts.len();
    let mut parts = parts.into_iter();
    let first = parts.next();
    let first = first.ok_or(BuildError::PartCount { fragment, count })?;
    let context = first.context();
    let mut builder = Builder::after(first);
    for part in parts {
        if part.context() != context {
            return Err(BuildError::OtherContext);
        }
        builder.append(part);
    }
    builder.combine(fragment, number, count);
    let made = short_enough(builder.into_tree())?;
    if made.kind().is_valid() {
        Ok(made)
    } else {
        Err(BuildError::Misfit)
    }
}

fn short_enough<Key>(made: Miniscript<Key>) -> Result<Miniscript<Key>, BuildError> {
    if made.script_bytes() > made.context().max_script_bytes() {
        return Err(BuildError::TooLong);
    }
    Ok(made)
}
