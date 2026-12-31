// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The witness that satisfies an expression: the smallest one that nobody but its signers can change.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use crate::find::{Lock, Piece, Source, find_witness};
use crate::stack::{Chosen, Preference};
use crate::to_script::PREIMAGE_BYTES;
use crate::{HiddenKey, InputLocks, LockTime, Miniscript, Sequence};

/// The hash whose secret is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum HashKind {
    /// SHA-256.
    Sha256,
    /// SHA-256 twice.
    Hash256,
    /// RIPEMD-160.
    Ripemd160,
    /// RIPEMD-160 of the SHA-256.
    Hash160,
}

impl HashKind {
    /// Its name in an expression.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            HashKind::Sha256 => "sha256",
            HashKind::Hash256 => "hash256",
            HashKind::Ripemd160 => "ripemd160",
            HashKind::Hash160 => "hash160",
        }
    }
}

/// What is at hand to spend an output: signatures, secrets, and the locks that are open.
///
/// Only the signatures have to be told. What is not known is a way that cannot be taken, never an error.
pub trait Satisfier<Key> {
    /// A signature by `key`, its type included; `None` when there is none.
    fn sign(&self, key: &Key) -> Option<Vec<u8>>;

    /// Whether the transaction waits for the block, or the time, `lock` (BIP65).
    fn is_after_open(&self, _lock: u32) -> bool {
        false
    }

    /// Whether the input waits as long as `lock` asks since its output was confirmed (BIP112).
    fn is_older_open(&self, _lock: u32) -> bool {
        false
    }

    /// The 32 bytes whose hash is `hash`.
    fn preimage(&self, _kind: HashKind, _hash: &[u8]) -> Option<Vec<u8>> {
        None
    }

    /// Whether `count` more witnesses may be compared. A `thresh` of a stranger asks for up to half a million comparisons, and one script may
    /// hold several hundred of them: whoever reads scripts of strangers keeps the count, and refuses when it has worked enough.
    fn allows_comparisons(&self, _count: usize) -> bool {
        true
    }
}

/// It has nothing.
impl<Key> Satisfier<Key> for () {
    fn sign(&self, _key: &Key) -> Option<Vec<u8>> {
        None
    }
}

/// Signatures, by their keys.
impl<Key: Ord> Satisfier<Key> for BTreeMap<Key, Vec<u8>> {
    fn sign(&self, key: &Key) -> Option<Vec<u8>> {
        self.get(key).cloned()
    }
}

/// The lock time of the transaction, for an input whose sequence lets it count.
impl<Key> Satisfier<Key> for LockTime {
    fn sign(&self, _key: &Key) -> Option<Vec<u8>> {
        None
    }

    fn is_after_open(&self, lock: u32) -> bool {
        self.opens(lock)
    }
}

/// The sequence of the input, in a transaction of version 2.
impl<Key> Satisfier<Key> for Sequence {
    fn sign(&self, _key: &Key) -> Option<Vec<u8>> {
        None
    }

    fn is_older_open(&self, lock: u32) -> bool {
        self.opens(lock)
    }
}

/// All that a transaction says of the locks.
impl<Key> Satisfier<Key> for InputLocks {
    fn sign(&self, _key: &Key) -> Option<Vec<u8>> {
        None
    }

    fn is_after_open(&self, lock: u32) -> bool {
        InputLocks::is_after_open(self, lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        InputLocks::is_older_open(self, lock)
    }
}

impl<Key, Signer: Satisfier<Key> + ?Sized> Satisfier<Key> for &Signer {
    fn sign(&self, key: &Key) -> Option<Vec<u8>> {
        (**self).sign(key)
    }

    fn is_after_open(&self, lock: u32) -> bool {
        (**self).is_after_open(lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        (**self).is_older_open(lock)
    }

    fn preimage(&self, kind: HashKind, hash: &[u8]) -> Option<Vec<u8>> {
        (**self).preimage(kind, hash)
    }

    fn allows_comparisons(&self, count: usize) -> bool {
        (**self).allows_comparisons(count)
    }
}

/// What the first one has, then what the second one has. Both must allow the work.
///
/// ```
/// use std::collections::BTreeMap;
///
/// use bitcoin2050_miniscript::{Miniscript, ScriptContext, Sequence};
///
/// let text = "and_v(v:pk(bob),older(144))";
/// let expression = Miniscript::parse(text, ScriptContext::WitnessV0, |name| Some(name.to_owned()))?;
/// let signatures = BTreeMap::from([("bob".to_owned(), b"his signature".to_vec())]);
///
/// assert!(expression.satisfy(&signatures).is_err());
/// assert!(expression.satisfy(&(signatures, Sequence::blocks(144))).is_ok());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
impl<Key, First: Satisfier<Key>, Second: Satisfier<Key>> Satisfier<Key> for (First, Second) {
    fn sign(&self, key: &Key) -> Option<Vec<u8>> {
        self.0.sign(key).or_else(|| self.1.sign(key))
    }

    fn is_after_open(&self, lock: u32) -> bool {
        self.0.is_after_open(lock) || self.1.is_after_open(lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        self.0.is_older_open(lock) || self.1.is_older_open(lock)
    }

    fn preimage(&self, kind: HashKind, hash: &[u8]) -> Option<Vec<u8>> {
        let known = self.0.preimage(kind, hash);
        known.or_else(|| self.1.preimage(kind, hash))
    }

    fn allows_comparisons(&self, count: usize) -> bool {
        self.0.allows_comparisons(count) && self.1.allows_comparisons(count)
    }
}

/// Why no witness is given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsatisfied {
    /// Something is missing for every way: a signature, a secret, or time.
    Missing,
    /// Somebody else could change the witness that there is.
    Malleable,
    /// The witness that there is has no signature: whoever sees it takes the money.
    NoSignature,
    /// Its parts do not fit together, or it is only a part: no script takes what would satisfy it.
    NotWhole,
}

impl fmt::Display for Unsatisfied {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Unsatisfied::Missing => "every way to spend it misses something",
            Unsatisfied::Malleable => "others than the signers could change the witness",
            Unsatisfied::NoSignature => "the witness has no signature",
            Unsatisfied::NotWhole => "it is not a whole expression, whose parts fit together",
        })
    }
}

impl core::error::Error for Unsatisfied {}

impl<Key: AsRef<[u8]>> Miniscript<Key> {
    /// The elements that satisfy the expression, the first one at the bottom of the stack: the script comes after them in a witness.
    ///
    /// Of all the ways that are open, the smallest is taken, and never one that somebody else could change. That is so of an expression that
    /// [`Miniscript::check`] finds right: a signature of a key that is there twice is good for both of its places.
    ///
    /// # Errors
    ///
    /// Why there is none.
    pub fn satisfy(&self, satisfier: &impl Satisfier<Key>) -> Result<Vec<Vec<u8>>, Unsatisfied> {
        self.witness(satisfier, Preference::Unchangeable)
    }

    /// The smallest elements that satisfy the expression, even when somebody else than the signers can put others in their place on the way to a
    /// block. The payment is then the same, under another `wtxid`; and with an expression that asks for no signature, whoever sees the witness
    /// takes the money.
    ///
    /// This is for coins that are already there, and that [`Miniscript::satisfy`] cannot spend.
    ///
    /// # Errors
    ///
    /// [`Unsatisfied::Missing`], or [`Unsatisfied::NotWhole`].
    pub fn satisfy_even_if_malleable(
        &self,
        satisfier: &impl Satisfier<Key>,
    ) -> Result<Vec<Vec<u8>>, Unsatisfied> {
        self.witness(satisfier, Preference::Smallest)
    }

    fn witness(
        &self,
        satisfier: &impl Satisfier<Key>,
        preference: Preference,
    ) -> Result<Vec<Vec<u8>>, Unsatisfied> {
        let source = AtHand(satisfier);
        let witness = find_elements(self, &source, preference)?;
        Ok(witness.into_iter().map(Cow::into_owned).collect())
    }
}

impl<Key: AsRef<[u8]>> Miniscript<HiddenKey<Key>> {
    /// The witness of an expression some of whose keys are still hidden: no way that shows one of these is taken.
    ///
    /// # Errors
    ///
    /// Why there is none, as [`Miniscript::satisfy`] tells it.
    pub fn satisfy_with_hidden_keys(
        &self,
        satisfier: &impl Satisfier<Key>,
    ) -> Result<Vec<Vec<u8>>, Unsatisfied> {
        let witness = self.hidden_witness(satisfier, Preference::Unchangeable)?;
        Ok(witness.into_iter().map(Cow::into_owned).collect())
    }

    pub(crate) fn hidden_witness(
        &self,
        satisfier: &impl Satisfier<Key>,
        preference: Preference,
    ) -> Result<Vec<Cow<'_, [u8]>>, Unsatisfied> {
        find_elements(self, &KnownAtHand(AtHand(satisfier)), preference)
    }
}

fn find_elements<'find, Key, Provider>(
    expression: &'find Miniscript<Key>,
    source: &Provider,
    preference: Preference,
) -> Result<Vec<Cow<'find, [u8]>>, Unsatisfied>
where
    Provider: Source<'find, Key, Element = Cow<'find, [u8]>>,
{
    let mut witness = Vec::new();
    find_witness(expression, source, preference, |chosen| {
        witness.push(match chosen {
            Chosen::Zero => Cow::Borrowed(ZERO),
            Chosen::One => Cow::Borrowed(ONE),
            Chosen::Given(element) => element.clone(),
        });
    })?;
    Ok(witness)
}

/// The elements that name the second and the first of two branches.
const ZERO: &[u8] = &[];
const ONE: &[u8] = &[1];

/// The same, for keys of which some are only known by their hashes.
struct KnownAtHand<'signer, Signer>(AtHand<'signer, Signer>);

impl<'find, Key: AsRef<[u8]>, Signer: Satisfier<Key>> Source<'find, HiddenKey<Key>>
    for KnownAtHand<'_, Signer>
{
    type Element = Cow<'find, [u8]>;

    fn signature(&self, key: &'find HiddenKey<Key>) -> Option<Piece<Self::Element>> {
        self.0.signature(key.known()?)
    }

    fn key(&self, key: &'find HiddenKey<Key>, length: usize) -> Option<Piece<Self::Element>> {
        self.0.key(key.known()?, length)
    }

    fn preimage(&self, kind: HashKind, hash: &'find [u8]) -> Option<Piece<Self::Element>> {
        Source::<Key>::preimage(&self.0, kind, hash)
    }

    fn any_preimage(&self) -> Piece<Self::Element> {
        Source::<Key>::any_preimage(&self.0)
    }

    fn after(&self, lock: u32) -> Lock<Self::Element> {
        Source::<Key>::after(&self.0, lock)
    }

    fn older(&self, lock: u32) -> Lock<Self::Element> {
        Source::<Key>::older(&self.0, lock)
    }

    fn allows_comparisons(&self, count: usize) -> bool {
        Source::<Key>::allows_comparisons(&self.0, count)
    }
}

/// The elements themselves, which a satisfier gives at once.
struct AtHand<'find, Signer>(&'find Signer);

fn piece(element: Cow<'_, [u8]>) -> Piece<Cow<'_, [u8]>> {
    Piece {
        length: element.len(),
        element,
    }
}

fn open_if<Element>(is_open: bool) -> Lock<Element> {
    if is_open { Lock::Open } else { Lock::Closed }
}

impl<'find, Key: AsRef<[u8]>, Signer: Satisfier<Key>> Source<'find, Key> for AtHand<'_, Signer> {
    type Element = Cow<'find, [u8]>;

    fn signature(&self, key: &'find Key) -> Option<Piece<Self::Element>> {
        let signature = self.0.sign(key)?;
        Some(piece(Cow::Owned(signature)))
    }

    fn key(&self, key: &'find Key, _length: usize) -> Option<Piece<Self::Element>> {
        Some(piece(Cow::Borrowed(key.as_ref())))
    }

    fn preimage(&self, kind: HashKind, hash: &'find [u8]) -> Option<Piece<Self::Element>> {
        // The script takes 32 bytes and nothing else: anything longer or shorter is no way to spend.
        let preimage = self.0.preimage(kind, hash);
        let preimage = preimage.filter(|preimage| preimage.len() == PREIMAGE_BYTES)?;
        Some(piece(Cow::Owned(preimage)))
    }

    fn any_preimage(&self) -> Piece<Self::Element> {
        piece(Cow::Borrowed(&[0; PREIMAGE_BYTES]))
    }

    fn after(&self, lock: u32) -> Lock<Self::Element> {
        open_if(self.0.is_after_open(lock))
    }

    fn older(&self, lock: u32) -> Lock<Self::Element> {
        open_if(self.0.is_older_open(lock))
    }

    fn allows_comparisons(&self, count: usize) -> bool {
        self.0.allows_comparisons(count)
    }
}
