// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Conditions in memory: what both kinds of policy are made of, each part after those below it.

use alloc::vec::Vec;

use super::text::Language;
use crate::number::as_number;
use crate::postorder::{self, Part};
use crate::text::MAX_LOCK;
use crate::{Fragment, HashKind, Kind, ParseErrorReason};

/// What a part of a policy asks for.
///
/// The order is the one in which [`AbstractPolicy::sorted`](super::AbstractPolicy::sorted) puts the parts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Condition {
    /// `UNSATISFIABLE`: nothing does it.
    Unsatisfiable,
    /// `TRIVIAL`: nothing is asked.
    Trivial,
    /// `pk(KEY)`: a signature by the key.
    Key,
    /// `after(n)`: the block, or the time, `n` has come.
    After,
    /// `older(n)`: `n` blocks, or units of 512 seconds, since the output was confirmed.
    Older,
    /// `sha256(h)`: the 32 bytes whose hash is `h`.
    Sha256,
    /// `hash256(h)`: the 32 bytes whose double SHA-256 is `h`.
    Hash256,
    /// `ripemd160(h)`: the 32 bytes whose hash is `h`.
    Ripemd160,
    /// `hash160(h)`: the 32 bytes of which `h` is the RIPEMD-160 of the SHA-256.
    Hash160,
    /// `and(X,Y,...)`: all of them.
    AllOf,
    /// `or(X,Y,...)`: one of them.
    AnyOf,
    /// `thresh(k,X,...)`: `k` of them.
    Threshold,
}

/// The conditions that are written with parentheses.
const NAMED: [Condition; 10] = [
    Condition::Key,
    Condition::AllOf,
    Condition::AnyOf,
    Condition::Older,
    Condition::After,
    Condition::Threshold,
    Condition::Sha256,
    Condition::Hash160,
    Condition::Hash256,
    Condition::Ripemd160,
];

impl Condition {
    pub(crate) fn of_name(name: &str) -> Option<Condition> {
        let mut named = NAMED.into_iter();
        named.find(|condition| condition.name() == Some(name))
    }

    /// Its name as it is written before a parenthesis; `None` for the two that have no parentheses.
    pub(crate) const fn name(self) -> Option<&'static str> {
        Some(match self {
            Condition::Key => "pk",
            Condition::AllOf => "and",
            Condition::AnyOf => "or",
            Condition::Older => "older",
            Condition::After => "after",
            Condition::Threshold => "thresh",
            Condition::Sha256 => "sha256",
            Condition::Hash160 => "hash160",
            Condition::Hash256 => "hash256",
            Condition::Ripemd160 => "ripemd160",
            Condition::Unsatisfiable | Condition::Trivial => return None,
        })
    }

    /// The fragment that asks for the same thing alone; `None` for what joins several conditions.
    pub(crate) const fn fragment(self) -> Option<Fragment> {
        match self {
            Condition::Unsatisfiable => Some(Fragment::False),
            Condition::Trivial => Some(Fragment::True),
            Condition::Key => Some(Fragment::Key),
            Condition::After => Some(Fragment::After),
            Condition::Older => Some(Fragment::Older),
            Condition::Sha256 => Some(Fragment::Sha256),
            Condition::Hash256 => Some(Fragment::Hash256),
            Condition::Ripemd160 => Some(Fragment::Ripemd160),
            Condition::Hash160 => Some(Fragment::Hash160),
            Condition::AllOf | Condition::AnyOf | Condition::Threshold => None,
        }
    }

    /// The bytes of the hash that it checks; 0 for what checks no hash of a secret.
    pub(crate) fn hash_bytes(self) -> usize {
        self.fragment().and_then(Fragment::hash_bytes).unwrap_or(0)
    }

    /// The kinds of locks that `number` is, for this condition.
    pub(crate) fn locks(self, number: u32) -> Kind {
        let is_a_lock = matches!(self, Condition::After | Condition::Older);
        let fragment = self.fragment().filter(|_| is_a_lock);
        fragment.map_or(Kind::NONE, |fragment| Kind::of_lock(fragment, number))
    }

    /// The one that asks for `needed` of `count` conditions.
    pub(crate) const fn of_threshold(needed: usize, count: usize) -> Condition {
        if needed == count {
            Condition::AllOf
        } else if needed == 1 {
            Condition::AnyOf
        } else {
            Condition::Threshold
        }
    }
}

impl From<HashKind> for Condition {
    fn from(kind: HashKind) -> Condition {
        match kind {
            HashKind::Sha256 => Condition::Sha256,
            HashKind::Hash256 => Condition::Hash256,
            HashKind::Ripemd160 => Condition::Ripemd160,
            HashKind::Hash160 => Condition::Hash160,
        }
    }
}

/// How often a condition is taken, where nothing is said.
pub(crate) const USUAL_WEIGHT: u32 = 1;

/// One part of a policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Node {
    pub(crate) condition: Condition,
    /// The value of a lock, or how many of the parts directly below it must be satisfied.
    pub(crate) number: u32,
    /// How often it is taken, beside the other parts of the same `or`.
    pub(crate) weight: u32,
    /// Where its key is among the keys, or its hash among the hashes.
    pub(crate) first_value: u32,
    child_count: u32,
    part_count: u32,
}

impl Part for Node {
    fn child_count(&self) -> usize {
        self.child_count as usize
    }

    fn part_count(&self) -> usize {
        self.part_count as usize
    }
}

/// The conditions of a policy.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Conditions<Key> {
    /// Each part after those that it is made of, in the order in which they are written. The last one is the whole policy.
    pub(crate) nodes: Vec<Node>,
    pub(crate) keys: Vec<Key>,
    pub(crate) hashes: Vec<u8>,
}

impl<Key> Conditions<Key> {
    pub(crate) fn new() -> Conditions<Key> {
        Conditions {
            nodes: Vec::new(),
            keys: Vec::new(),
            hashes: Vec::new(),
        }
    }

    /// No condition yet, and room for as many as there are in `others`.
    pub(crate) fn with_room_of<Other>(others: &Conditions<Other>) -> Conditions<Key> {
        Conditions {
            nodes: Vec::with_capacity(others.nodes.len()),
            keys: Vec::with_capacity(others.keys.len()),
            hashes: Vec::with_capacity(others.hashes.len()),
        }
    }

    /// Gives back the room that was kept for more conditions.
    pub(crate) fn completed(mut self) -> Conditions<Key> {
        self.nodes.shrink_to_fit();
        self.keys.shrink_to_fit();
        self.hashes.shrink_to_fit();
        self
    }

    /// Adds a condition that is made of no other.
    pub(crate) fn add_alone(&mut self, condition: Condition, number: u32, first_value: usize) {
        self.nodes.push(Node {
            condition,
            number,
            weight: USUAL_WEIGHT,
            first_value: as_number(first_value),
            child_count: 0,
            part_count: 1,
        });
    }

    pub(crate) fn add_key(&mut self, key: Key) {
        self.add_alone(Condition::Key, 0, self.keys.len());
        self.keys.push(key);
    }

    pub(crate) fn add_hash(&mut self, condition: Condition, hash: &[u8]) {
        self.add_alone(condition, 0, self.hashes.len());
        self.hashes.extend_from_slice(hash);
    }

    /// The last `count` conditions become the parts of another, of which `needed` must be satisfied.
    pub(crate) fn combine(&mut self, condition: Condition, needed: usize, count: usize) {
        let mut below = 0_usize;
        for _ in 0..count {
            let last = self.nodes.len().checked_sub(below + 1);
            below += last
                .and_then(|place| self.nodes.get(place))
                .map_or(0, Part::part_count);
        }
        self.nodes.push(Node {
            condition,
            number: as_number(needed),
            weight: USUAL_WEIGHT,
            first_value: 0,
            child_count: as_number(count),
            part_count: as_number(below + 1),
        });
    }

    /// How often the last condition is taken.
    pub(crate) fn weigh_last(&mut self, weight: u32) {
        if let Some(last) = self.nodes.last_mut() {
            last.weight = weight;
        }
    }

    /// Adds all of `other`, as one condition more.
    pub(crate) fn append(&mut self, other: Conditions<Key>) {
        let first_key = as_number(self.keys.len());
        let first_hash = as_number(self.hashes.len());
        let moved = other.nodes.into_iter().map(|node| {
            let first = if node.condition == Condition::Key {
                first_key
            } else if node.condition.hash_bytes() > 0 {
                first_hash
            } else {
                0
            };
            Node {
                first_value: node.first_value + first,
                ..node
            }
        });
        self.nodes.extend(moved);
        self.keys.extend(other.keys);
        self.hashes.extend(other.hashes);
    }

    pub(crate) fn node(&self, place: usize) -> Option<&Node> {
        self.nodes.get(place)
    }

    pub(crate) fn root_place(&self) -> usize {
        self.nodes.len().saturating_sub(1)
    }

    pub(crate) fn key_of(&self, node: &Node) -> Option<&Key> {
        let is_a_key = node.condition == Condition::Key;
        let key = self.keys.get(node.first_value as usize);
        key.filter(|_| is_a_key)
    }

    pub(crate) fn hash_of(&self, node: &Node) -> &[u8] {
        let first = node.first_value as usize;
        let last = first + node.condition.hash_bytes();
        self.hashes.get(first..last).unwrap_or_default()
    }

    /// Where the parts directly below the one at `place` are, the last one first.
    pub(crate) fn children_backwards(&self, place: usize) -> impl Iterator<Item = usize> {
        postorder::children_backwards(&self.nodes, place)
    }

    /// The same, in their order.
    pub(crate) fn children(&self, place: usize) -> Vec<usize> {
        let mut children: Vec<usize> = self.children_backwards(place).collect();
        children.reverse();
        children
    }

    /// Works out a value for each part from the values of those directly below it, and gives that of the whole policy; `None` when `value_of`
    /// stops before.
    pub(crate) fn evaluate<Value>(
        &self,
        value_of: impl FnMut(usize, &Node, &[Value]) -> Option<Value>,
    ) -> Option<Value> {
        postorder::evaluate(&self.nodes, value_of)
    }

    pub(crate) fn try_map_keys<Other, Error>(
        &self,
        convert: impl FnMut(&Key) -> Result<Other, Error>,
    ) -> Result<Conditions<Other>, Error> {
        let keys = self.keys.iter().map(convert).collect::<Result<_, _>>()?;
        Ok(Conditions {
            nodes: self.nodes.clone(),
            keys,
            hashes: self.hashes.clone(),
        })
    }
}

/// Conditions made by a program, one after the other, and not read from a text.
impl<Key> Conditions<Key> {
    pub(crate) fn of_constant(condition: Condition) -> Conditions<Key> {
        let mut made = Conditions::new();
        made.add_alone(condition, 0, 0);
        made
    }

    pub(crate) fn of_key(key: Key) -> Conditions<Key> {
        let mut made = Conditions::new();
        made.add_key(key);
        made
    }

    pub(crate) fn of_lock(
        condition: Condition,
        lock: u32,
    ) -> Result<Conditions<Key>, ParseErrorReason> {
        if !(1..=MAX_LOCK).contains(&lock) {
            return Err(ParseErrorReason::BadNumber);
        }
        let mut made = Conditions::new();
        made.add_alone(condition, lock, 0);
        Ok(made)
    }

    pub(crate) fn of_hash(
        kind: HashKind,
        hash: &[u8],
    ) -> Result<Conditions<Key>, ParseErrorReason> {
        let condition = Condition::from(kind);
        if hash.len() != condition.hash_bytes() {
            return Err(ParseErrorReason::BadHash);
        }
        let mut made = Conditions::new();
        made.add_hash(condition, hash);
        Ok(made)
    }

    /// `needed` of `parts`, each one with how often it is taken.
    pub(crate) fn of_parts(
        condition: Condition,
        needed: usize,
        parts: impl IntoIterator<Item = (u32, Conditions<Key>)>,
    ) -> Result<Conditions<Key>, ParseErrorReason> {
        let mut made = Conditions::new();
        let mut count = 0;
        for (weight, part) in parts {
            if weight == 0 {
                return Err(ParseErrorReason::BadNumber);
            }
            made.append(part);
            made.weigh_last(weight);
            count += 1;
        }
        if !(1..=count).contains(&needed) {
            return Err(ParseErrorReason::BadThreshold);
        }
        if count == 1 && condition != Condition::Threshold {
            // `and(X)` and `or(X)` are not written: they are `X`.
            made.weigh_last(USUAL_WEIGHT);
            return Ok(made);
        }
        made.combine(condition, needed, count);
        Ok(made)
    }
}

/// A policy, or a part of one.
#[derive(Debug)]
pub struct PolicyPart<'policy, Key> {
    pub(crate) conditions: &'policy Conditions<Key>,
    pub(crate) place: usize,
    /// How it is written.
    pub(crate) language: Language,
}

impl<Key> Clone for PolicyPart<'_, Key> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Key> Copy for PolicyPart<'_, Key> {}

impl<'policy, Key> PolicyPart<'policy, Key> {
    fn node(self) -> Option<&'policy Node> {
        self.conditions.node(self.place)
    }

    /// What it asks for.
    #[must_use]
    pub fn condition(self) -> Condition {
        self.node()
            .map_or(Condition::Unsatisfiable, |node| node.condition)
    }

    /// The value of a lock, or how many of its parts must be satisfied; 0 for a condition without any number.
    #[must_use]
    pub fn number(self) -> u32 {
        self.node().map_or(0, |node| node.number)
    }

    /// How often it is taken, beside the other parts of the same `or`.
    #[must_use]
    pub fn weight(self) -> u32 {
        self.node().map_or(USUAL_WEIGHT, |node| node.weight)
    }

    /// The key that signs; `None` for another condition.
    #[must_use]
    pub fn key(self) -> Option<&'policy Key> {
        self.conditions.key_of(self.node()?)
    }

    /// The hash whose secret is asked for; empty for another condition.
    #[must_use]
    pub fn hash(self) -> &'policy [u8] {
        self.node()
            .map_or(&[], |node| self.conditions.hash_of(node))
    }

    /// The parts directly below it, in their order.
    #[must_use]
    pub fn children(self) -> Vec<PolicyPart<'policy, Key>> {
        let children = self.conditions.children(self.place).into_iter();
        children.map(|place| PolicyPart { place, ..self }).collect()
    }
}
