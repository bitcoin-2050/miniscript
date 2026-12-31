// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a script, or a policy, asks for, and nothing of how it does it: to read it, or to compare two of them.

use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;

use super::concrete::needed_parts;
use super::conditions::{Condition, Conditions, Node, PolicyPart, USUAL_WEIGHT};
use super::text::{self, Language};
use crate::{HashKind, LockTime, ParseError, ParseErrorReason, Sequence};

/// What must be shown to spend an output, without the script nor the weights: `or(pk(A),and(pk(B),older(4320)))`.
///
/// It comes from an expression by [`Miniscript::lift`](crate::Miniscript::lift), from a policy by [`Policy::lift`](super::Policy::lift), or
/// from a text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AbstractPolicy<Key> {
    pub(crate) conditions: Conditions<Key>,
}

impl<Key> AbstractPolicy<Key> {
    /// Reads a policy without weights.
    ///
    /// # Errors
    ///
    /// What is wrong in the text, and where.
    pub fn parse(
        text: &str,
        read_key: impl FnMut(&str) -> Option<Key>,
    ) -> Result<AbstractPolicy<Key>, ParseError> {
        let conditions = text::read(text, Language::Abstract, read_key)?;
        Ok(AbstractPolicy { conditions })
    }

    /// The policy that nothing satisfies.
    #[must_use]
    pub fn unsatisfiable() -> AbstractPolicy<Key> {
        Conditions::of_constant(Condition::Unsatisfiable).into()
    }

    /// The policy that asks for nothing.
    #[must_use]
    pub fn trivial() -> AbstractPolicy<Key> {
        Conditions::of_constant(Condition::Trivial).into()
    }

    /// A signature by `key`.
    #[must_use]
    pub fn key(key: Key) -> AbstractPolicy<Key> {
        Conditions::of_key(key).into()
    }

    /// The block, or the time, `lock` has come.
    ///
    /// # Errors
    ///
    /// [`ParseErrorReason::BadNumber`] for 0, and for what a script does not count.
    pub fn after(lock: u32) -> Result<AbstractPolicy<Key>, ParseErrorReason> {
        Conditions::of_lock(Condition::After, lock).map(AbstractPolicy::from)
    }

    /// `lock` blocks, or units of 512 seconds, have passed since the output was confirmed.
    ///
    /// # Errors
    ///
    /// [`ParseErrorReason::BadNumber`] for 0, and for what a script does not count.
    pub fn older(lock: u32) -> Result<AbstractPolicy<Key>, ParseErrorReason> {
        Conditions::of_lock(Condition::Older, lock).map(AbstractPolicy::from)
    }

    /// The 32 bytes whose hash is `hash`.
    ///
    /// # Errors
    ///
    /// [`ParseErrorReason::BadHash`] when it is not as long as the hashes of this kind.
    pub fn secret(kind: HashKind, hash: &[u8]) -> Result<AbstractPolicy<Key>, ParseErrorReason> {
        Conditions::of_hash(kind, hash).map(AbstractPolicy::from)
    }

    /// All of `parts`.
    ///
    /// # Errors
    ///
    /// [`ParseErrorReason::BadThreshold`] when there is none.
    pub fn all_of(
        parts: impl IntoIterator<Item = AbstractPolicy<Key>>,
    ) -> Result<AbstractPolicy<Key>, ParseErrorReason> {
        let parts: Vec<AbstractPolicy<Key>> = parts.into_iter().collect();
        AbstractPolicy::threshold(parts.len(), parts)
    }

    /// One of `parts`.
    ///
    /// # Errors
    ///
    /// [`ParseErrorReason::BadThreshold`] when there is none.
    pub fn any_of(
        parts: impl IntoIterator<Item = AbstractPolicy<Key>>,
    ) -> Result<AbstractPolicy<Key>, ParseErrorReason> {
        AbstractPolicy::threshold(1, parts)
    }

    /// `needed` of `parts`.
    ///
    /// # Errors
    ///
    /// [`ParseErrorReason::BadThreshold`] when more are needed than there are, or none.
    pub fn threshold(
        needed: usize,
        parts: impl IntoIterator<Item = AbstractPolicy<Key>>,
    ) -> Result<AbstractPolicy<Key>, ParseErrorReason> {
        let parts = parts.into_iter();
        let parts: Vec<_> = parts.map(|part| (USUAL_WEIGHT, part.conditions)).collect();
        let condition = Condition::of_threshold(needed, parts.len());
        Conditions::of_parts(condition, needed, parts).map(AbstractPolicy::from)
    }

    /// The keys, in the order in which they are written; one that is there twice is given twice.
    #[must_use]
    pub fn keys(&self) -> &[Key] {
        &self.conditions.keys
    }

    /// The whole policy, to look at its parts.
    #[must_use]
    pub fn root(&self) -> PolicyPart<'_, Key> {
        self.part_at(self.conditions.root_place())
    }

    /// Every part of the policy, each one after those that it is made of, and the whole policy last.
    pub fn parts(&self) -> impl Iterator<Item = PolicyPart<'_, Key>> {
        (0..self.conditions.nodes.len()).map(|place| self.part_at(place))
    }

    fn part_at(&self, place: usize) -> PolicyPart<'_, Key> {
        PolicyPart {
            conditions: &self.conditions,
            place,
            language: Language::Abstract,
        }
    }

    /// The same policy with other keys: those of a wallet in the place of their names, for instance.
    pub fn map_keys<Other>(&self, mut convert: impl FnMut(&Key) -> Other) -> AbstractPolicy<Other> {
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
    ) -> Result<AbstractPolicy<Other>, Error> {
        self.conditions
            .try_map_keys(convert)
            .map(AbstractPolicy::from)
    }

    /// Whether it is written `TRIVIAL`: [`AbstractPolicy::normalized`] writes so whatever asks for nothing.
    #[must_use]
    pub fn is_trivial(&self) -> bool {
        self.root().condition() == Condition::Trivial
    }

    /// Whether it is written `UNSATISFIABLE`: [`AbstractPolicy::normalized`] writes so whatever nothing satisfies.
    #[must_use]
    pub fn is_unsatisfiable(&self) -> bool {
        self.root().condition() == Condition::Unsatisfiable
    }

    /// The relative locks, each one once, from the shortest to the longest as a sequence counts them.
    #[must_use]
    pub fn older_locks(&self) -> Vec<u32> {
        self.locks(Condition::Older)
    }

    /// The absolute locks, each one once, from the lowest to the highest: the blocks, then the times.
    #[must_use]
    pub fn after_locks(&self) -> Vec<u32> {
        self.locks(Condition::After)
    }

    fn locks(&self, condition: Condition) -> Vec<u32> {
        let locks = self
            .conditions
            .nodes
            .iter()
            .filter(|node| node.condition == condition);
        let mut locks: Vec<u32> = locks.map(|node| node.number).collect();
        locks.sort_unstable();
        locks.dedup();
        locks
    }

    /// What is left of the policy for an input whose sequence is `age`: the locks that it does not open cannot be satisfied.
    #[must_use]
    pub fn at_age(self, age: Sequence) -> AbstractPolicy<Key> {
        self.without_locks(Condition::Older, |lock| age.opens(lock))
    }

    /// What is left of the policy for a transaction with this lock time: the locks that it does not open cannot be satisfied.
    #[must_use]
    pub fn at_lock_time(self, lock_time: LockTime) -> AbstractPolicy<Key> {
        self.without_locks(Condition::After, |lock| lock_time.opens(lock))
    }

    fn without_locks(
        mut self,
        condition: Condition,
        is_open: impl Fn(u32) -> bool,
    ) -> AbstractPolicy<Key> {
        for node in &mut self.conditions.nodes {
            if node.condition == condition && !is_open(node.number) {
                // The lock itself goes when the policy is written again.
                node.condition = Condition::Unsatisfiable;
            }
        }
        self.normalized()
    }

    /// The fewest keys that sign when the policy is satisfied; `None` when nothing satisfies it.
    #[must_use]
    pub fn fewest_keys(&self) -> Option<usize> {
        let fewest = |_, node: &Node, parts: &[Option<usize>]| {
            let mut possible: Vec<usize> = parts.iter().copied().flatten().collect();
            possible.sort_unstable();
            let own_keys = usize::from(node.condition == Condition::Key);
            let is_possible = node.condition != Condition::Unsatisfiable;
            let chosen = possible.get(..needed_parts(node)).filter(|_| is_possible);
            Some(chosen.map(|fewest| own_keys + fewest.iter().sum::<usize>()))
        };
        self.conditions.evaluate(fewest).flatten()
    }
}

impl<Key> From<Conditions<Key>> for AbstractPolicy<Key> {
    fn from(conditions: Conditions<Key>) -> AbstractPolicy<Key> {
        AbstractPolicy { conditions }
    }
}

/// The text that is read back as the same policy.
impl<Key: fmt::Display> fmt::Display for AbstractPolicy<Key> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.root(), formatter)
    }
}
