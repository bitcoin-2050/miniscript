// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! How an expression will be spent, known before anybody signs: who signs, which secrets and which locks it takes, and what it weighs.
//!
//! A wallet chooses its coins and its fee from what they weigh to spend. Signing first to weigh afterwards asks the signers twice, when it can
//! be done at all: a plan is the witness with the places of what is not made yet.

#[cfg(feature = "psbt")]
mod assets;
#[cfg(feature = "psbt")]
mod output;
#[cfg(feature = "psbt")]
mod traced;

#[cfg(feature = "psbt")]
pub use assets::{Assets, Signing, TaprootSigning};
#[cfg(feature = "psbt")]
pub use output::{OutputAssets, OutputPlan, OutputSatisfier, PlannedLeaf, SigningPlace};
#[cfg(feature = "psbt")]
pub use traced::Traced;

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::find::{Lock, Piece, Source, find_witness};
use crate::hex_digits::write_hex;
use crate::stack::{Chosen, Preference};
use crate::to_script::PREIMAGE_BYTES;
use crate::{HashKind, Miniscript, Satisfier, ScriptContext, Unsatisfied};

/// The byte of the length of an element: none of those that a plan has is longer than 252 bytes.
const LENGTH_BYTES: usize = 1;

/// What there will be to spend an output, before anything is signed.
///
/// Only the keys have to be told. Every [`Satisfier`] is one: what it has already is what there will be.
pub trait AssetProvider<Key> {
    /// The bytes of the signature that `key` will give, its type included; `None` when it will give none. At most 72 in a witness script, and
    /// 64 or 65 in a leaf.
    fn signature_bytes(&self, key: &Key) -> Option<usize>;

    /// Whether the 32 bytes whose hash is `hash` will be known.
    fn has_preimage(&self, _kind: HashKind, _hash: &[u8]) -> bool {
        false
    }

    /// Whether the transaction may wait for the block, or the time, `lock`. [`LockTime::opens`](crate::LockTime::opens) answers from the latest
    /// one that suits.
    fn allows_after(&self, _lock: u32) -> bool {
        false
    }

    /// Whether the output will be as old as `lock` asks. [`Sequence::opens`](crate::Sequence::opens) answers from its age.
    fn allows_older(&self, _lock: u32) -> bool {
        false
    }

    /// Whether `count` more ways may be compared, as [`Satisfier::allows_comparisons`] says it.
    fn allows_work(&self, _count: usize) -> bool {
        true
    }
}

impl<Key, Signer: Satisfier<Key>> AssetProvider<Key> for Signer {
    fn signature_bytes(&self, key: &Key) -> Option<usize> {
        self.sign(key).map(|signature| signature.len())
    }

    fn has_preimage(&self, kind: HashKind, hash: &[u8]) -> bool {
        let preimage = self.preimage(kind, hash);
        preimage.is_some_and(|preimage| preimage.len() == PREIMAGE_BYTES)
    }

    fn allows_after(&self, lock: u32) -> bool {
        self.is_after_open(lock)
    }

    fn allows_older(&self, lock: u32) -> bool {
        self.is_older_open(lock)
    }

    fn allows_work(&self, count: usize) -> bool {
        self.allows_comparisons(count)
    }
}

/// One element of a witness that is not made yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Placeholder<Key> {
    /// The empty element: a signature that is not given, or the second of two branches.
    Zero,
    /// A byte of 1: the first of two branches.
    One,
    /// The signature of `key`.
    Signature {
        /// Who signs.
        key: Key,
        /// Its bytes at most, its type included.
        length: usize,
    },
    /// The key itself, that the script has the hash of.
    Key {
        /// The key.
        key: Key,
        /// Its bytes.
        length: usize,
    },
    /// The 32 bytes whose hash is `hash`.
    Preimage {
        /// How the hash is made.
        kind: HashKind,
        /// The hash.
        hash: Vec<u8>,
    },
    /// 32 bytes that are not the secret. Whoever sees them may put others: only [`Miniscript::plan_even_if_malleable`] takes such a way.
    AnyPreimage,
}

/// What goes there, in a few words.
impl<Key: fmt::Display> fmt::Display for Placeholder<Key> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Placeholder::Zero => formatter.write_str("0"),
            Placeholder::One => formatter.write_str("1"),
            Placeholder::Signature { key, .. } => write!(formatter, "a signature of {key}"),
            Placeholder::Key { key, .. } => write!(formatter, "the key {key}"),
            Placeholder::Preimage { kind, hash } => {
                write!(formatter, "the secret of {}(", kind.name())?;
                write_hex(formatter, hash)?;
                formatter.write_str(")")
            }
            Placeholder::AnyPreimage => formatter.write_str("any 32 bytes"),
        }
    }
}

impl<Key> Placeholder<Key> {
    /// The bytes of the element, without that of its length.
    #[must_use]
    pub fn length(&self) -> usize {
        match self {
            Placeholder::Zero => 0,
            Placeholder::One => 1,
            Placeholder::Signature { length, .. } | Placeholder::Key { length, .. } => *length,
            Placeholder::Preimage { .. } | Placeholder::AnyPreimage => PREIMAGE_BYTES,
        }
    }

    fn map_key<Other>(&self, convert: &mut impl FnMut(&Key) -> Other) -> Placeholder<Other> {
        match self {
            Placeholder::Zero => Placeholder::Zero,
            Placeholder::One => Placeholder::One,
            Placeholder::Signature { key, length } => Placeholder::Signature {
                key: convert(key),
                length: *length,
            },
            Placeholder::Key { key, length } => Placeholder::Key {
                key: convert(key),
                length: *length,
            },
            Placeholder::Preimage { kind, hash } => Placeholder::Preimage {
                kind: *kind,
                hash: hash.clone(),
            },
            Placeholder::AnyPreimage => Placeholder::AnyPreimage,
        }
    }
}

impl<Key: AsRef<[u8]>> Placeholder<Key> {
    fn fill(&self, satisfier: &impl Satisfier<Key>) -> Option<Vec<u8>> {
        match self {
            Placeholder::Zero => Some(Vec::new()),
            Placeholder::One => Some(vec![1]),
            Placeholder::Signature { key, .. } => satisfier.sign(key),
            Placeholder::Key { key, .. } => Some(key.as_ref().to_vec()),
            Placeholder::Preimage { kind, hash } => satisfier.preimage(*kind, hash),
            Placeholder::AnyPreimage => Some(vec![0; PREIMAGE_BYTES]),
        }
    }
}

/// The way in which an expression will be spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan<Key> {
    context: ScriptContext,
    elements: Vec<Placeholder<Key>>,
    after: Option<u32>,
    older: Option<u32>,
}

/// An element of a plan that nobody gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MissingElement {
    /// Where it is among [`Plan::elements`].
    pub place: usize,
}

impl fmt::Display for MissingElement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "nobody gives element {} of the plan", self.place)
    }
}

impl core::error::Error for MissingElement {}

impl<Key> Plan<Key> {
    /// A plan that waits for nothing.
    #[cfg(feature = "psbt")]
    fn without_locks(context: ScriptContext, elements: Vec<Placeholder<Key>>) -> Plan<Key> {
        Plan {
            context,
            elements,
            after: None,
            older: None,
        }
    }

    /// The elements of the witness, the first one at the bottom of the stack: the script comes after them.
    #[must_use]
    pub fn elements(&self) -> &[Placeholder<Key>] {
        &self.elements
    }

    /// The keys that sign.
    pub fn signers(&self) -> impl Iterator<Item = &Key> {
        self.elements.iter().filter_map(|element| match element {
            Placeholder::Signature { key, .. } => Some(key),
            Placeholder::Zero
            | Placeholder::One
            | Placeholder::Key { .. }
            | Placeholder::Preimage { .. }
            | Placeholder::AnyPreimage => None,
        })
    }

    /// The hashes whose secrets are shown.
    pub fn secrets(&self) -> impl Iterator<Item = (HashKind, &[u8])> {
        self.elements.iter().filter_map(|element| match element {
            Placeholder::Preimage { kind, hash } => Some((*kind, hash.as_slice())),
            Placeholder::Zero
            | Placeholder::One
            | Placeholder::Signature { .. }
            | Placeholder::Key { .. }
            | Placeholder::AnyPreimage => None,
        })
    }

    /// The lock time that the transaction must have, or a later one, with any sequence but the last. `None` when any will do.
    #[must_use]
    pub fn after(&self) -> Option<u32> {
        self.after
    }

    /// The sequence that the input must have, or one that waits longer, in a transaction of version 2. `None` when any will do.
    #[must_use]
    pub fn older(&self) -> Option<u32> {
        self.older
    }

    /// The bytes of the elements and of their lengths, at most: neither their count nor the script is in them. Before segwit, they are in the
    /// script of the input, and weigh four times as much.
    #[must_use]
    pub fn witness_bytes(&self) -> usize {
        let elements = self.elements.iter();
        let sizes = elements.map(|element| match element {
            Placeholder::One => self.context.first_branch_bytes(),
            Placeholder::Zero
            | Placeholder::Signature { .. }
            | Placeholder::Key { .. }
            | Placeholder::Preimage { .. }
            | Placeholder::AnyPreimage => LENGTH_BYTES + element.length(),
        });
        sizes.sum()
    }

    /// Where the script of the expression is.
    #[must_use]
    pub fn context(&self) -> ScriptContext {
        self.context
    }

    /// The same plan with other keys: those of the script in the place of those of a wallet, for instance.
    pub fn map_keys<Other>(&self, mut convert: impl FnMut(&Key) -> Other) -> Plan<Other> {
        let elements = self.elements.iter();
        Plan {
            context: self.context,
            elements: elements
                .map(|element| element.map_key(&mut convert))
                .collect(),
            after: self.after,
            older: self.older,
        }
    }
}

impl<Key: AsRef<[u8]>> Plan<Key> {
    /// The witness, once what the plan asks for is there. Nothing else is asked, and the locks are not looked at again.
    ///
    /// # Errors
    ///
    /// The first element that `satisfier` does not give.
    pub fn fill(&self, satisfier: &impl Satisfier<Key>) -> Result<Vec<Vec<u8>>, MissingElement> {
        let elements = self.elements.iter().enumerate();
        elements
            .map(|(place, element)| element.fill(satisfier).ok_or(MissingElement { place }))
            .collect()
    }
}

impl<Key: Clone> Miniscript<Key> {
    /// The best way to spend the expression with what there will be: the smallest witness that nobody else can change.
    ///
    /// ```
    /// use bitcoin2050_miniscript::{AssetProvider, Miniscript, ScriptContext, Sequence};
    ///
    /// /// Bob signs alone, with a coin that is two months old.
    /// struct Bob;
    /// impl AssetProvider<String> for Bob {
    ///     fn signature_bytes(&self, key: &String) -> Option<usize> {
    ///         (key == "bob").then_some(72)
    ///     }
    ///     fn allows_older(&self, lock: u32) -> bool {
    ///         Sequence(8_640).opens(lock)
    ///     }
    /// }
    ///
    /// let text = "or_d(pk(alice),and_v(v:pk(bob),older(4320)))";
    /// let expression = Miniscript::parse(text, ScriptContext::WitnessV0, |name| Some(name.to_owned()))?;
    ///
    /// let plan = expression.plan(&Bob)?;
    ///
    /// assert_eq!(plan.signers().collect::<Vec<_>>(), ["bob"]);
    /// assert_eq!(plan.older(), Some(4_320));
    /// assert_eq!(plan.witness_bytes(), 74);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Why there is none.
    pub fn plan(&self, assets: &impl AssetProvider<Key>) -> Result<Plan<Key>, Unsatisfied> {
        self.plan_as(assets, Preference::Unchangeable)
    }

    /// The smallest witness, even when somebody else than the signers can put another in its place: what
    /// [`Miniscript::satisfy_even_if_malleable`] will give.
    ///
    /// # Errors
    ///
    /// [`Unsatisfied::Missing`], or [`Unsatisfied::NotWhole`].
    pub fn plan_even_if_malleable(
        &self,
        assets: &impl AssetProvider<Key>,
    ) -> Result<Plan<Key>, Unsatisfied> {
        self.plan_as(assets, Preference::Smallest)
    }

    fn plan_as(
        &self,
        assets: &impl AssetProvider<Key>,
        preference: Preference,
    ) -> Result<Plan<Key>, Unsatisfied> {
        let mut plan = Plan {
            context: self.context,
            elements: Vec::new(),
            after: None,
            older: None,
        };
        let source = Promised(assets);
        find_witness(self, &source, preference, |chosen| match chosen {
            Chosen::Zero => plan.elements.push(Placeholder::Zero),
            Chosen::One => plan.elements.push(Placeholder::One),
            Chosen::Given(asked) => plan.add(asked),
        })?;
        Ok(plan)
    }
}

/// What a way asks for.
enum Asked<'find, Key> {
    Signature { key: &'find Key, length: usize },
    Key { key: &'find Key, length: usize },
    Preimage { kind: HashKind, hash: &'find [u8] },
    AnyPreimage,
    After(u32),
    Older(u32),
}

impl<Key: Clone> Plan<Key> {
    fn add(&mut self, asked: &Asked<'_, Key>) {
        let element = match *asked {
            Asked::After(lock) => {
                self.after = self.after.max(Some(lock));
                return;
            }
            Asked::Older(lock) => {
                self.older = self.older.max(Some(lock));
                return;
            }
            Asked::Signature { key, length } => Placeholder::Signature {
                key: key.clone(),
                length,
            },
            Asked::Key { key, length } => Placeholder::Key {
                key: key.clone(),
                length,
            },
            Asked::Preimage { kind, hash } => Placeholder::Preimage {
                kind,
                hash: hash.to_vec(),
            },
            Asked::AnyPreimage => Placeholder::AnyPreimage,
        };
        self.elements.push(element);
    }
}

/// The places of what the assets promise.
struct Promised<'find, Assets>(&'find Assets);

impl<'find, Key: 'find, Assets: AssetProvider<Key>> Source<'find, Key> for Promised<'_, Assets> {
    type Element = Asked<'find, Key>;

    fn signature(&self, key: &'find Key) -> Option<Piece<Self::Element>> {
        let length = self.0.signature_bytes(key)?;
        Some(Piece {
            element: Asked::Signature { key, length },
            length,
        })
    }

    fn key(&self, key: &'find Key, length: usize) -> Option<Piece<Self::Element>> {
        Some(Piece {
            element: Asked::Key { key, length },
            length,
        })
    }

    fn preimage(&self, kind: HashKind, hash: &'find [u8]) -> Option<Piece<Self::Element>> {
        self.0.has_preimage(kind, hash).then_some(Piece {
            element: Asked::Preimage { kind, hash },
            length: PREIMAGE_BYTES,
        })
    }

    fn any_preimage(&self) -> Piece<Self::Element> {
        Piece {
            element: Asked::AnyPreimage,
            length: PREIMAGE_BYTES,
        }
    }

    fn after(&self, lock: u32) -> Lock<Self::Element> {
        note_if(self.0.allows_after(lock), Asked::After(lock))
    }

    fn older(&self, lock: u32) -> Lock<Self::Element> {
        note_if(self.0.allows_older(lock), Asked::Older(lock))
    }

    fn allows_comparisons(&self, count: usize) -> bool {
        self.0.allows_work(count)
    }
}

fn note_if<Element>(is_open: bool, noted: Element) -> Lock<Element> {
    if is_open {
        Lock::Noted(noted)
    } else {
        Lock::Closed
    }
}
