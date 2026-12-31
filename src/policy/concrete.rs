// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A policy as somebody writes it: who can spend, when, and how often each way is taken.

use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;
use core::ops::BitOr;

use super::conditions::{Condition, Conditions, Node, PolicyPart, USUAL_WEIGHT};
use super::text::{self, Language};
use crate::check::earlier_places;
use crate::number::as_number;
use crate::{Allowed, Error, Flaw, HashKind, Insane, Kind, ParseError, ParseErrorReason};

/// What must be shown to spend an output, and how often each way to do it is taken: `or(99@pk(A),1@and(pk(B),older(4320)))`.
///
/// It says nothing of the script, which [`Policy::compile`] finds.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Policy<Key> {
    pub(crate) conditions: Conditions<Key>,
}

impl<Key> Policy<Key> {
    /// Reads a policy and says nothing of what it is worth: [`Policy::parse`] is the one to use for a policy that money will be sent to.
    ///
    /// # Errors
    ///
    /// What is wrong in the text, and where.
    pub fn parse_unchecked(
        text: &str,
        read_key: impl FnMut(&str) -> Option<Key>,
    ) -> Result<Policy<Key>, ParseError> {
        let conditions = text::read(text, Language::Concrete, read_key)?;
        Ok(Policy { conditions })
    }

    /// The policy that nothing satisfies.
    #[must_use]
    pub fn unsatisfiable() -> Policy<Key> {
        Conditions::of_constant(Condition::Unsatisfiable).into()
    }

    /// The policy that asks for nothing.
    #[must_use]
    pub fn trivial() -> Policy<Key> {
        Conditions::of_constant(Condition::Trivial).into()
    }

    /// A signature by `key`.
    #[must_use]
    pub fn key(key: Key) -> Policy<Key> {
        Conditions::of_key(key).into()
    }

    /// The block, or the time, `lock` has come.
    ///
    /// # Errors
    ///
    /// [`ParseErrorReason::BadNumber`] for 0, and for what a script does not count.
    pub fn after(lock: u32) -> Result<Policy<Key>, ParseErrorReason> {
        Conditions::of_lock(Condition::After, lock).map(Policy::from)
    }

    /// `lock` blocks, or units of 512 seconds, have passed since the output was confirmed.
    ///
    /// # Errors
    ///
    /// [`ParseErrorReason::BadNumber`] for 0, and for what a script does not count.
    pub fn older(lock: u32) -> Result<Policy<Key>, ParseErrorReason> {
        Conditions::of_lock(Condition::Older, lock).map(Policy::from)
    }

    /// The 32 bytes whose hash is `hash`.
    ///
    /// # Errors
    ///
    /// [`ParseErrorReason::BadHash`] when it is not as long as the hashes of this kind.
    pub fn secret(kind: HashKind, hash: &[u8]) -> Result<Policy<Key>, ParseErrorReason> {
        Conditions::of_hash(kind, hash).map(Policy::from)
    }

    /// All of `parts`.
    ///
    /// # Errors
    ///
    /// [`ParseErrorReason::BadThreshold`] when there is none.
    pub fn all_of(
        parts: impl IntoIterator<Item = Policy<Key>>,
    ) -> Result<Policy<Key>, ParseErrorReason> {
        let parts: Vec<Policy<Key>> = parts.into_iter().collect();
        let count = parts.len();
        Policy::joined(Condition::AllOf, count, usual(parts))
    }

    /// One of `parts`, each one with its weight: how often it is taken beside the others.
    ///
    /// # Errors
    ///
    /// [`ParseErrorReason::BadThreshold`] when there is none, [`ParseErrorReason::BadNumber`] when a weight is 0.
    pub fn any_of(
        parts: impl IntoIterator<Item = (u32, Policy<Key>)>,
    ) -> Result<Policy<Key>, ParseErrorReason> {
        Policy::joined(Condition::AnyOf, 1, parts)
    }

    /// `needed` of `parts`.
    ///
    /// # Errors
    ///
    /// [`ParseErrorReason::BadThreshold`] when more are needed than there are, or none.
    pub fn threshold(
        needed: usize,
        parts: impl IntoIterator<Item = Policy<Key>>,
    ) -> Result<Policy<Key>, ParseErrorReason> {
        Policy::joined(Condition::Threshold, needed, usual(parts))
    }

    fn joined(
        condition: Condition,
        needed: usize,
        parts: impl IntoIterator<Item = (u32, Policy<Key>)>,
    ) -> Result<Policy<Key>, ParseErrorReason> {
        let parts = parts.into_iter();
        let parts = parts.map(|(weight, part)| (weight, part.conditions));
        Conditions::of_parts(condition, needed, parts).map(Policy::from)
    }

    /// The keys, in the order in which they are written.
    #[must_use]
    pub fn keys(&self) -> &[Key] {
        &self.conditions.keys
    }

    /// The whole policy, to look at its parts.
    #[must_use]
    pub fn root(&self) -> PolicyPart<'_, Key> {
        self.part_at(self.conditions.root_place())
    }

    /// The part at `place`, as [`Policy::parts`] counts them.
    #[must_use]
    pub fn part(&self, place: usize) -> Option<PolicyPart<'_, Key>> {
        (place < self.conditions.nodes.len()).then(|| self.part_at(place))
    }

    /// Every part of the policy, each one after those that it is made of, and the whole policy last.
    pub fn parts(&self) -> impl Iterator<Item = PolicyPart<'_, Key>> {
        (0..self.conditions.nodes.len()).map(|place| self.part_at(place))
    }

    fn part_at(&self, place: usize) -> PolicyPart<'_, Key> {
        PolicyPart {
            conditions: &self.conditions,
            place,
            language: Language::Concrete,
        }
    }

    /// The same policy with other keys: those of a wallet in the place of their names, for instance.
    pub fn map_keys<Other>(&self, mut convert: impl FnMut(&Key) -> Other) -> Policy<Other> {
        let converted = self.try_map_keys(|key| Ok::<Other, Infallible>(convert(key)));
        match converted {
            Ok(converted) => converted,
        }
    }

    /// The same policy with other keys, or the first error of `convert`.
    ///
    /// # Errors
    ///
    /// The first one that `convert` gives.
    pub fn try_map_keys<Other, Error>(
        &self,
        convert: impl FnMut(&Key) -> Result<Other, Error>,
    ) -> Result<Policy<Other>, Error> {
        self.conditions.try_map_keys(convert).map(Policy::from)
    }
}

impl<Key: Clone + PartialEq> Policy<Key> {
    /// The same policy for somebody who cannot sign with `key`: what asks for it is `UNSATISFIABLE`.
    #[must_use]
    pub fn without_key(&self, key: &Key) -> Policy<Key> {
        let mut left = Conditions::new();
        for node in &self.conditions.nodes {
            let own_key = self.conditions.key_of(node);
            let mut kept = *node;
            if own_key == Some(key) {
                kept.condition = Condition::Unsatisfiable;
                kept.first_value = 0;
            } else if let Some(own_key) = own_key {
                kept.first_value = as_number(left.keys.len());
                left.keys.push(own_key.clone());
            }
            left.nodes.push(kept);
        }
        left.hashes.clone_from(&self.conditions.hashes);
        left.into()
    }
}

/// `parts`, none of them taken more often than the others.
fn usual<Key>(
    parts: impl IntoIterator<Item = Policy<Key>>,
) -> impl Iterator<Item = (u32, Policy<Key>)> {
    parts.into_iter().map(|part| (USUAL_WEIGHT, part))
}

impl<Key> From<Conditions<Key>> for Policy<Key> {
    fn from(conditions: Conditions<Key>) -> Policy<Key> {
        Policy { conditions }
    }
}

/// What is known of a part once it is found to be right.
#[derive(Clone, Copy)]
struct Judged {
    /// Whether something satisfies it.
    can_be_satisfied: bool,
    /// Whether every way to satisfy it has a signature.
    is_signed: bool,
    /// The kinds of locks that it has.
    locks: Kind,
    /// Where its keys start among those of the whole policy.
    first_key: usize,
    /// The last place, among those of the keys that one of its keys repeats.
    last_repeated: Option<usize>,
}

impl<Key: Ord> Policy<Key> {
    /// Reads a policy that money can be sent to: one that its signers alone can spend, by the ways that it shows and by no other.
    ///
    /// `read_key` tells what a key is from its text. A key that is read twice must be equal both times: that is how a repeated one is seen.
    ///
    /// # Errors
    ///
    /// What is wrong in the text, and where; or what is wrong with the policy, and in which part.
    pub fn parse(
        text: &str,
        read_key: impl FnMut(&str) -> Option<Key>,
    ) -> Result<Policy<Key>, Error> {
        let read = Policy::parse_unchecked(text, read_key)?;
        read.check()?;
        Ok(read)
    }

    /// Whether money can be sent to the policy: its signers alone can spend it, by the ways that it shows and by no other.
    ///
    /// # Errors
    ///
    /// The first part, in the order of [`Policy::parts`], that is wrong by itself, and what is wrong with it.
    pub fn check(&self) -> Result<(), Insane> {
        self.check_allowing(Allowed::NOTHING)
    }

    /// The same, where some flaws are accepted.
    ///
    /// # Errors
    ///
    /// The first part that has another flaw by itself, and which one.
    pub fn check_allowing(&self, allowed: Allowed) -> Result<(), Insane> {
        let earlier = earlier_places(&self.conditions.keys);
        let looked_for: Vec<Flaw> = IN_ORDER
            .into_iter()
            .filter(|flaw| !allowed.has(*flaw))
            .collect();
        let insane = self.conditions.find_flaw(&looked_for, &earlier);
        insane.map_or(Ok(()), Err)
    }

    /// Whether every key is there once.
    ///
    /// # Errors
    ///
    /// The smallest part that has the same key twice, and [`Flaw::RepeatedKey`].
    pub fn check_keys(&self) -> Result<(), Insane> {
        let earlier = earlier_places(&self.conditions.keys);
        let insane = self.conditions.find_flaw(&[Flaw::RepeatedKey], &earlier);
        insane.map_or(Ok(()), Err)
    }
}

impl<Key> Policy<Key> {
    /// Whether no way to spend it waits for a number of blocks and for a time at once.
    ///
    /// # Errors
    ///
    /// The smallest part that has such a way, and [`Flaw::MixedLocks`].
    pub fn check_locks(&self) -> Result<(), Insane> {
        let insane = self.conditions.find_flaw(&[Flaw::MixedLocks], &[]);
        insane.map_or(Ok(()), Err)
    }

    /// Whether each way to spend it has a signature.
    #[must_use]
    pub fn is_signed(&self) -> bool {
        let insane = self.conditions.find_flaw(&[Flaw::NoSignature], &[]);
        insane.is_none()
    }

    /// Whether somebody else than its signers can change how it is spent, whatever its script is.
    #[must_use]
    pub fn is_malleable(&self) -> bool {
        let insane = self.conditions.find_flaw(&[Flaw::Malleable], &[]);
        insane.is_some()
    }
}

/// The flaws that a policy may have, the one that is told first when there are several.
const IN_ORDER: [Flaw; 5] = [
    Flaw::Malleable,
    Flaw::NoSignature,
    Flaw::MixedLocks,
    Flaw::RepeatedKey,
    Flaw::Unspendable,
];

impl<Key> Conditions<Key> {
    /// The first part that has one of the flaws of `looked_for`. `earlier` says for each key where the same one was last, and is empty when
    /// repeated keys are not looked for.
    fn find_flaw(&self, looked_for: &[Flaw], earlier: &[Option<usize>]) -> Option<Insane> {
        let root_place = self.root_place();
        let mut key_count = 0;
        let mut insane = None;
        let judge = |place: usize, node: &Node, parts: &[Judged]| {
            let first_key = parts.first().map_or(key_count, |part| part.first_key);
            let mut last_repeated = parts.iter().filter_map(|part| part.last_repeated).max();
            if node.condition == Condition::Key {
                last_repeated = earlier.get(key_count).copied().flatten();
                key_count += 1;
            }
            let judged = Judged {
                can_be_satisfied: can_be_satisfied(node, parts),
                is_signed: is_signed(node, parts),
                locks: locks_of(node, parts),
                first_key,
                last_repeated,
            };
            let is_whole = place == root_place;
            let has_flaw = |flaw: &&Flaw| has_flaw(**flaw, node, parts, judged, is_whole);
            let flaw = looked_for.iter().find(has_flaw).copied();
            insane = flaw.map(|flaw| Insane { place, flaw });
            flaw.is_none().then_some(judged)
        };
        self.evaluate(judge);
        insane
    }
}

/// Whether a part whose own parts are right has this flaw.
fn has_flaw(flaw: Flaw, node: &Node, parts: &[Judged], judged: Judged, is_whole: bool) -> bool {
    match flaw {
        Flaw::Malleable => is_malleable(node, parts),
        Flaw::NoSignature => is_whole && !judged.is_signed,
        Flaw::MixedLocks => has_mixed_locks(node, parts),
        Flaw::RepeatedKey => judged.last_repeated >= Some(judged.first_key),
        Flaw::Unspendable => is_whole && !judged.can_be_satisfied,
        // What only a script has.
        Flaw::Invalid | Flaw::TooCostly | Flaw::OnlyAPart | Flaw::NotRelayed => false,
    }
}

fn can_be_satisfied(node: &Node, parts: &[Judged]) -> bool {
    let possible = parts.iter().filter(|part| part.can_be_satisfied).count();
    node.condition != Condition::Unsatisfiable && possible >= needed_parts(node)
}

/// How many of the parts below it must be satisfied; none for a condition that is made of no other.
pub(crate) fn needed_parts(node: &Node) -> usize {
    if node.condition.fragment().is_some() {
        0
    } else {
        node.number as usize
    }
}

/// Every choice of enough parts has a signed one: there are fewer unsigned parts than are needed.
fn is_signed(node: &Node, parts: &[Judged]) -> bool {
    if parts.is_empty() {
        return matches!(node.condition, Condition::Key | Condition::Unsatisfiable);
    }
    unsigned_count(parts) < needed_parts(node)
}

/// Where more parts than are needed have no signature, whoever sees one of them satisfied may satisfy another in its place.
fn is_malleable(node: &Node, parts: &[Judged]) -> bool {
    !parts.is_empty() && unsigned_count(parts) > needed_parts(node)
}

fn unsigned_count(parts: &[Judged]) -> usize {
    parts.iter().filter(|part| !part.is_signed).count()
}

fn locks_of(node: &Node, parts: &[Judged]) -> Kind {
    let parts = parts.iter().map(|part| part.locks);
    parts.fold(node.condition.locks(node.number), Kind::bitor)
}

/// Whether two parts that may be satisfied together wait for what never comes together.
fn has_mixed_locks(node: &Node, parts: &[Judged]) -> bool {
    if needed_parts(node) < 2 {
        return false;
    }
    let mut before = Kind::NONE;
    for part in parts {
        if before.has_other_locks_than(part.locks) {
            return true;
        }
        before = before | part.locks;
    }
    false
}

/// The text that is read back as the same policy.
impl<Key: fmt::Display> fmt::Display for Policy<Key> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.root(), formatter)
    }
}
