// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! An expression in memory: its parts one after the other, each one after those that it is made of.
//!
//! The order alone says what belongs to what, so nothing points to anything, and no function calls itself on a part: an expression as deep as
//! a stranger likes takes no more stack than a flat one.

use alloc::vec::Vec;
use core::convert::Infallible;

use crate::check::is_affordable;
use crate::context::SECOND_COORDINATE_BYTES;
use crate::costs::PartCosts;
use crate::fragment::Shape;
use crate::kind::Parts;
use crate::number::as_number;
use crate::postorder::{self, Part};
use crate::{Fragment, KeyLengthError, Kind, ScriptContext};

/// One part of an expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Node {
    pub(crate) fragment: Fragment,
    pub(crate) kind: Kind,
    /// The threshold, or the value of a lock.
    pub(crate) number: u32,
    /// Where its keys start among the keys, or its hash among the hashes.
    first_value: u32,
    /// How many keys it has, or how many parts directly below it.
    count: u32,
    /// How many parts it is made of, itself included.
    part_count: u32,
    script_bytes: u32,
}

/// A script of a stranger may hold hundreds of thousands of parts: one more field is a choice, not an accident.
const _: () = assert!(size_of::<Node>() == 28);

impl Node {
    pub(crate) fn script_bytes(&self) -> usize {
        self.script_bytes as usize
    }

    pub(crate) fn key_count(&self) -> usize {
        if self.fragment.has_keys() {
            self.count as usize
        } else {
            0
        }
    }

    /// Whether its parts fit together and its script is not too long.
    pub(crate) fn is_valid(&self, context: ScriptContext) -> bool {
        self.kind.is_valid() && self.script_bytes() <= context.max_script_bytes()
    }
}

impl Part for Node {
    fn child_count(&self) -> usize {
        if self.fragment.has_keys() {
            0
        } else {
            self.count as usize
        }
    }

    fn part_count(&self) -> usize {
        self.part_count as usize
    }
}

/// An expression of miniscript: what must be shown to spend an output.
///
/// `Key` is whatever stands for a key: its bytes, its name, or how it is derived. [`Miniscript::map_keys`] goes from one to the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Miniscript<Key> {
    pub(crate) context: ScriptContext,
    /// Each part after those that it is made of, in the order in which they are written. The last one is the whole expression.
    pub(crate) nodes: Vec<Node>,
    pub(crate) keys: Vec<Key>,
    pub(crate) hashes: Vec<u8>,
    /// For each key, whether it is written whole, in 65 bytes; empty when none is.
    long_keys: Vec<bool>,
    /// What is known of the whole expression; `None` while it has no part.
    pub(crate) known: Option<Known>,
}

impl<Key> Miniscript<Key> {
    /// Where its script is.
    #[must_use]
    pub fn context(&self) -> ScriptContext {
        self.context
    }

    /// The keys, in the order in which they are written.
    #[must_use]
    pub fn keys(&self) -> &[Key] {
        &self.keys
    }

    /// The bytes of its script.
    #[must_use]
    pub fn script_bytes(&self) -> usize {
        self.nodes.last().map_or(0, Node::script_bytes)
    }

    /// The type of the whole expression.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.nodes.last().map_or(Kind::NONE, |root| root.kind)
    }

    /// The part of the expression at `place`, as [`Miniscript::expressions`] counts them.
    #[must_use]
    pub fn expression(&self, place: usize) -> Option<Expression<'_, Key>> {
        (place < self.nodes.len()).then_some(Expression { tree: self, place })
    }

    /// The whole expression, to look at its parts.
    #[must_use]
    pub fn root(&self) -> Expression<'_, Key> {
        Expression {
            tree: self,
            place: self.nodes.len().saturating_sub(1),
        }
    }

    /// Every part of the expression, each one after those that it is made of, and the whole expression last. The other way round, with
    /// [`Iterator::rev`], each part comes before those that it is made of, the last of them first.
    pub fn expressions(
        &self,
    ) -> impl DoubleEndedIterator<Item = Expression<'_, Key>> + ExactSizeIterator {
        (0..self.nodes.len()).map(|place| Expression { tree: self, place })
    }

    /// Every part of the expression, each one before those that it is made of: the order of the text.
    pub fn expressions_from_the_root(&self) -> impl Iterator<Item = Expression<'_, Key>> {
        let mut waiting: Vec<usize> = self.nodes.len().checked_sub(1).into_iter().collect();
        core::iter::from_fn(move || {
            let place = waiting.pop()?;
            waiting.extend(self.children_backwards(place));
            Some(Expression { tree: self, place })
        })
    }

    /// The same expression, whose keys are borrowed from this one.
    #[must_use]
    pub fn borrow_keys(&self) -> Miniscript<&Key> {
        Miniscript {
            context: self.context,
            nodes: self.nodes.clone(),
            keys: self.keys.iter().collect(),
            hashes: self.hashes.clone(),
            long_keys: self.long_keys.clone(),
            known: self.known,
        }
    }

    /// The same expression with other keys: those of a wallet in the place of their names, for instance.
    pub fn map_keys<Other>(&self, mut convert: impl FnMut(&Key) -> Other) -> Miniscript<Other> {
        let converted = self.try_map_keys(|key| Ok::<Other, Infallible>(convert(key)));
        match converted {
            Ok(converted) => converted,
        }
    }

    /// The same expression with other keys, or the first error of `convert`.
    ///
    /// # Errors
    ///
    /// The first one that `convert` gives.
    pub fn try_map_keys<Other, Error>(
        &self,
        convert: impl FnMut(&Key) -> Result<Other, Error>,
    ) -> Result<Miniscript<Other>, Error> {
        let keys = self.keys.iter().map(convert).collect::<Result<_, _>>()?;
        Ok(Miniscript {
            context: self.context,
            nodes: self.nodes.clone(),
            keys,
            hashes: self.hashes.clone(),
            long_keys: self.long_keys.clone(),
            known: self.known,
        })
    }

    /// The same expression, whose keys have the bytes that `length_of` tells: before segwit, a key may be written whole, in 65 bytes. Without
    /// this, each one counts for 33.
    ///
    /// ```
    /// use bitcoin2050_miniscript::{Miniscript, ScriptContext};
    ///
    /// let read = Miniscript::parse("pk(old)", ScriptContext::Legacy, |name| Some(name.to_owned()))?;
    /// assert_eq!(read.script_bytes(), 35);
    ///
    /// let written_whole = read.with_key_lengths(|_name| 65)?;
    /// assert_eq!(written_whole.script_bytes(), 67);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// A key has a length that this kind of script does not allow.
    pub fn with_key_lengths(
        mut self,
        length_of: impl Fn(&Key) -> usize,
    ) -> Result<Miniscript<Key>, KeyLengthError> {
        let mut long_keys = Vec::new();
        for (position, length) in self.keys.iter().map(length_of).enumerate() {
            if !self.context.allows_key_bytes(length) {
                return Err(KeyLengthError { position, length });
            }
            long_keys.push(length != self.context.key_bytes());
        }
        if !long_keys.contains(&true) {
            long_keys.clear();
        }
        self.long_keys = long_keys;
        self.measure();
        Ok(self)
    }

    /// Whether `other` is the same expression but for its keys.
    #[cfg(feature = "descriptors")]
    pub(crate) fn has_the_shape_of<Other>(&self, other: &Miniscript<Other>) -> bool {
        self.context == other.context
            && self.nodes == other.nodes
            && self.hashes == other.hashes
            && self.long_keys == other.long_keys
    }

    /// Puts the keys of a `multi` in the order of `compare`.
    #[cfg(feature = "descriptors")]
    pub(crate) fn sort_keys_by(
        &mut self,
        mut compare: impl FnMut(&Key, &Key) -> core::cmp::Ordering,
    ) {
        // Which one is written whole goes with its key.
        let long_keys = core::mem::take(&mut self.long_keys);
        if long_keys.is_empty() {
            self.keys.sort_by(compare);
            return;
        }
        let keys = core::mem::take(&mut self.keys);
        let mut both: Vec<(Key, bool)> = keys.into_iter().zip(long_keys).collect();
        both.sort_by(|one, other| compare(&one.0, &other.0));
        (self.keys, self.long_keys) = both.into_iter().unzip();
    }

    /// Counts again the bytes of the script of each part.
    fn measure(&mut self) {
        let mut open: Vec<usize> = Vec::new();
        let mut before = Kind::NONE;
        for place in 0..self.nodes.len() {
            let Some(node) = self.nodes.get(place).copied() else {
                break;
            };
            // The part that `v:` verifies is the one just before.
            let is_verified_apart = node.fragment == Fragment::Verify && before.has(kind!("x"));
            let own_bytes = self.shape_of(&node).own_bytes() + usize::from(is_verified_apart);
            let below = open.split_off(open.len().saturating_sub(node.child_count()));
            let script_bytes = own_bytes + below.iter().sum::<usize>();
            open.push(script_bytes);
            before = node.kind;
            if let Some(measured) = self.nodes.get_mut(place) {
                measured.script_bytes = as_number(script_bytes);
            }
        }
        // A key that is written whole is longer in the witness too.
        self.known = self.known_of_every_part();
    }

    /// The bytes that the key at `position` has in the script.
    pub(crate) fn key_bytes_at(&self, position: usize) -> usize {
        let is_long = self.long_keys.get(position) == Some(&true);
        self.context.key_bytes() + if is_long { SECOND_COORDINATE_BYTES } else { 0 }
    }

    /// The bytes of the first key of `node`.
    pub(crate) fn first_key_bytes(&self, node: &Node) -> usize {
        self.key_bytes_at(node.first_value as usize)
    }

    /// What another expression needs to know of this one to have it as a part.
    fn built(&self) -> Option<Built> {
        let root = self.nodes.last()?;
        Some(Built {
            kind: root.kind,
            script_bytes: root.script_bytes(),
            node_count: root.part_count,
            known: self.known?,
        })
    }

    /// How many of the `count` keys from `first` are written whole.
    fn long_key_count(&self, first: usize, count: usize) -> usize {
        let keys = self.long_keys.get(first..first + count);
        keys.map_or(0, |keys| keys.iter().filter(|is_long| **is_long).count())
    }

    /// What the bytes and the costs of `node` depend on.
    pub(crate) fn shape_of(&self, node: &Node) -> Shape {
        Shape {
            fragment: node.fragment,
            number: node.number,
            count: node.count as usize,
            long_key_count: self.long_key_count(node.first_value as usize, node.key_count()),
            context: self.context,
        }
    }

    pub(crate) fn node(&self, place: usize) -> Option<&Node> {
        self.nodes.get(place)
    }

    pub(crate) fn keys_of(&self, node: &Node) -> &[Key] {
        let first = node.first_value as usize;
        let last = first.saturating_add(node.key_count());
        self.keys.get(first..last).unwrap_or_default()
    }

    pub(crate) fn hash_of(&self, node: &Node) -> &[u8] {
        let first = node.first_value as usize;
        let last = first.saturating_add(node.fragment.hash_bytes().unwrap_or(0));
        self.hashes.get(first..last).unwrap_or_default()
    }

    /// Where the parts directly below the one at `place` are, the last one first.
    pub(crate) fn children_backwards(&self, place: usize) -> impl Iterator<Item = usize> {
        postorder::children_backwards(&self.nodes, place)
    }

    /// Where the parts directly below the one at `place` are, in their order, for a fragment that has three at most. What is missing is 0.
    pub(crate) fn children(&self, place: usize) -> [usize; 3] {
        let mut children = [0; 3];
        let child_count = self.node(place).map_or(0, Node::child_count);
        let in_place = children.get_mut(..child_count).unwrap_or_default();
        for (child, found) in in_place
            .iter_mut()
            .rev()
            .zip(self.children_backwards(place))
        {
            *child = found;
        }
        children
    }

    /// Works out a value for each part from the values of those directly below it, and gives that of the whole expression; `None` when
    /// `value_of` stops before.
    pub(crate) fn evaluate<Value>(
        &self,
        value_of: impl FnMut(usize, &Node, &[Value]) -> Option<Value>,
    ) -> Option<Value> {
        postorder::evaluate(&self.nodes, value_of)
    }
}

/// An expression, or a part of one.
#[derive(Debug)]
pub struct Expression<'tree, Key> {
    pub(crate) tree: &'tree Miniscript<Key>,
    pub(crate) place: usize,
}

impl<Key> Clone for Expression<'_, Key> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Key> Copy for Expression<'_, Key> {}

impl<'tree, Key> Expression<'tree, Key> {
    fn node(self) -> Option<&'tree Node> {
        self.tree.node(self.place)
    }

    /// Where it is among [`Miniscript::expressions`].
    #[must_use]
    pub const fn place(self) -> usize {
        self.place
    }

    /// What it does.
    #[must_use]
    pub fn fragment(self) -> Fragment {
        self.node().map_or(Fragment::False, |node| node.fragment)
    }

    /// Its type.
    #[must_use]
    pub fn kind(self) -> Kind {
        self.node().map_or(Kind::NONE, |node| node.kind)
    }

    /// How many must be satisfied, or how long to wait; 0 for a fragment without any number.
    #[must_use]
    pub fn number(self) -> u32 {
        self.node().map_or(0, |node| node.number)
    }

    /// Its own keys, without those of its parts.
    #[must_use]
    pub fn keys(self) -> &'tree [Key] {
        self.node().map_or(&[], |node| self.tree.keys_of(node))
    }

    /// The hash that it checks; empty for a fragment without any.
    #[must_use]
    pub fn hash(self) -> &'tree [u8] {
        self.node().map_or(&[], |node| self.tree.hash_of(node))
    }

    /// The parts directly below it, in their order.
    #[must_use]
    pub fn children(self) -> Vec<Expression<'tree, Key>> {
        let tree = self.tree;
        let backwards = tree.children_backwards(self.place);
        let mut children: Vec<_> = backwards.map(|place| Expression { tree, place }).collect();
        children.reverse();
        children
    }
}

/// What is known of an expression that is not part of another yet.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Built {
    kind: Kind,
    script_bytes: usize,
    node_count: u32,
    known: Known,
}

impl AsRef<Kind> for Built {
    fn as_ref(&self) -> &Kind {
        &self.kind
    }
}

impl AsRef<PartCosts> for Built {
    fn as_ref(&self) -> &PartCosts {
        &self.known.costs
    }
}

impl AsRef<Known> for Built {
    fn as_ref(&self) -> &Known {
        &self.known
    }
}

/// What is known of an expression and of all its parts as soon as it is made: whoever asks later looks at no part again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Known {
    /// What it costs.
    pub(crate) costs: PartCosts,
    /// The properties that it has and that every one of its parts has too.
    pub(crate) common_kind: Kind,
    /// Whether itself and every one of its parts fit together, are short enough for their context, and can be afforded.
    pub(crate) is_fit_everywhere: bool,
}

impl AsRef<Known> for Known {
    fn as_ref(&self) -> &Known {
        self
    }
}

impl AsRef<PartCosts> for Known {
    fn as_ref(&self) -> &PartCosts {
        &self.costs
    }
}

impl Known {
    /// What is known of a part of this `kind` whose script has `script_bytes`, from what is known of those directly below it.
    pub(crate) fn of_parts<Part: AsRef<Known> + AsRef<PartCosts>>(
        kind: Kind,
        shape: &Shape,
        script_bytes: usize,
        parts: &[Part],
    ) -> Known {
        let costs = PartCosts::of_parts(kind, shape, parts);
        let is_short = script_bytes <= shape.context.max_script_bytes();
        let is_fit = kind.is_valid()
            && is_short
            && is_affordable(costs.to_satisfy(), shape.context, script_bytes);
        let mut known = Known {
            costs,
            common_kind: kind,
            is_fit_everywhere: is_fit,
        };
        for part in parts {
            let below: &Known = part.as_ref();
            known.common_kind = known.common_kind & below.common_kind;
            known.is_fit_everywhere &= below.is_fit_everywhere;
        }
        known
    }
}

/// The parts of an expression, added one after the other.
pub(crate) struct Builder<Key> {
    tree: Miniscript<Key>,
    /// The expressions that no other holds yet.
    open: Vec<Built>,
}

impl<Key> Builder<Key> {
    pub(crate) fn new(context: ScriptContext) -> Builder<Key> {
        Builder {
            tree: Miniscript {
                context,
                nodes: Vec::new(),
                keys: Vec::new(),
                hashes: Vec::new(),
                long_keys: Vec::new(),
                known: None,
            },
            open: Vec::new(),
        }
    }

    pub(crate) fn context(&self) -> ScriptContext {
        self.tree.context
    }

    /// `0`, `1`, `older` or `after`.
    pub(crate) fn add_bare(&mut self, fragment: Fragment, number: u32) {
        self.add(fragment, number, 0, 0);
    }

    /// The hash of a secret.
    pub(crate) fn add_hash(&mut self, fragment: Fragment, hash: &[u8]) {
        let first_value = self.tree.hashes.len();
        self.tree.hashes.extend_from_slice(hash);
        self.add(fragment, 0, first_value, 0);
    }

    /// The last `count` keys that were given to [`Builder::add_key`].
    pub(crate) fn add_keys(&mut self, fragment: Fragment, number: u32, count: usize) {
        let first_value = self.tree.keys.len().saturating_sub(count);
        self.add(fragment, number, first_value, count);
    }

    /// A key, for the next [`Builder::add_keys`].
    pub(crate) fn add_key(&mut self, key: Key) {
        self.tree.keys.push(key);
        if !self.tree.long_keys.is_empty() {
            self.tree.long_keys.push(false);
        }
    }

    /// The same, for a key of `length` bytes.
    pub(crate) fn add_key_of(&mut self, key: Key, length: usize) {
        if length == self.tree.context.key_bytes() {
            self.add_key(key);
            return;
        }
        self.tree.long_keys.resize(self.tree.keys.len(), false);
        self.tree.long_keys.push(true);
        self.tree.keys.push(key);
    }

    /// Puts the last `count` keys the other way round.
    pub(crate) fn reverse_keys(&mut self, count: usize) {
        let first = self.tree.keys.len().saturating_sub(count);
        if let Some(keys) = self.tree.keys.get_mut(first..) {
            keys.reverse();
        }
        if let Some(long_keys) = self.tree.long_keys.get_mut(first..) {
            long_keys.reverse();
        }
    }

    /// The last `count` expressions become the parts of another.
    pub(crate) fn combine(&mut self, fragment: Fragment, number: u32, count: usize) {
        self.add(fragment, number, 0, count);
    }

    /// The last `count` expressions become the parts of another, for whoever reads a script from its end and finds the last one first.
    pub(crate) fn combine_backwards(&mut self, fragment: Fragment, number: u32, count: usize) {
        let first = self.open.len().saturating_sub(count);
        if let Some(parts) = self.open.get_mut(first..) {
            parts.reverse();
            swap_if_and_or(fragment, parts);
        }
        self.combine(fragment, number, count);
    }

    /// Goes on from an expression that is made already.
    pub(crate) fn after(tree: Miniscript<Key>) -> Builder<Key> {
        let open = tree.built().into_iter().collect();
        Builder { tree, open }
    }

    /// Adds an expression that is made already.
    pub(crate) fn append(&mut self, other: Miniscript<Key>) {
        self.open.extend(other.built());
        let (key_count, hash_bytes) = (self.tree.keys.len(), self.tree.hashes.len());
        if !self.tree.long_keys.is_empty() || !other.long_keys.is_empty() {
            let long_keys = &mut self.tree.long_keys;
            long_keys.resize(key_count, false);
            long_keys.extend(other.long_keys);
            long_keys.resize(key_count + other.keys.len(), false);
        }
        self.tree.keys.extend(other.keys);
        self.tree.hashes.extend(other.hashes);
        self.tree.nodes.extend(other.nodes.into_iter().map(|node| {
            let values_before = if node.fragment.has_keys() {
                key_count
            } else if node.fragment.hash_bytes().is_some() {
                hash_bytes
            } else {
                0
            };
            Node {
                first_value: node.first_value + as_number(values_before),
                ..node
            }
        }));
    }

    /// What was added.
    pub(crate) fn into_tree(mut self) -> Miniscript<Key> {
        self.tree.known = self.open.last().map(|last| last.known);
        self.tree
    }

    /// Whether the last expression is one that may be part of another.
    pub(crate) fn is_last_valid(&self) -> bool {
        let last = self.tree.nodes.last();
        last.is_none_or(|node| node.is_valid(self.tree.context))
    }

    /// The expression, if there is one and nothing beside it.
    pub(crate) fn finish(self) -> Option<Miniscript<Key>> {
        let is_one_expression = self.open.len() == 1;
        is_one_expression.then(|| self.into_tree())
    }

    fn add(&mut self, fragment: Fragment, number: u32, first_value: usize, count: usize) {
        let child_count = if fragment.has_keys() { 0 } else { count };
        let first_child = self.open.len().saturating_sub(child_count);
        let children = self.open.get(first_child..).unwrap_or_default();
        let kind = Kind::compute(&Parts {
            fragment,
            number,
            children,
            context: self.tree.context,
        });
        let key_count = if fragment.has_keys() { count } else { 0 };
        let shape = Shape {
            fragment,
            number,
            count,
            long_key_count: self.tree.long_key_count(first_value, key_count),
            context: self.tree.context,
        };
        let is_verified_apart =
            fragment == Fragment::Verify && children.iter().any(|child| child.kind.has(kind!("x")));
        let own_bytes = shape.own_bytes() + usize::from(is_verified_apart);
        let children_bytes: usize = children.iter().map(|child| child.script_bytes).sum();
        let children_nodes: u32 = children.iter().map(|child| child.node_count).sum();
        let script_bytes = children_bytes + own_bytes;
        let node_count = children_nodes + 1;
        let known = Known::of_parts(kind, &shape, script_bytes, children);
        self.open.truncate(first_child);
        self.open.push(Built {
            kind,
            script_bytes,
            node_count,
            known,
        });
        self.tree.nodes.push(Node {
            fragment,
            kind,
            number,
            first_value: as_number(first_value),
            count: as_number(count),
            part_count: node_count,
            script_bytes: as_number(script_bytes),
        });
    }
}

impl<Key> Miniscript<Key> {
    /// Puts in their order the parts of an expression that was read from its end, where a part was built after those written on its right.
    pub(crate) fn from_backwards(read: Miniscript<Key>) -> Miniscript<Key> {
        let mut keys: Vec<Option<Key>> = read.keys.into_iter().map(Some).collect();
        let mut ordered = Miniscript {
            context: read.context,
            nodes: Vec::with_capacity(read.nodes.len()),
            keys: Vec::with_capacity(keys.len()),
            hashes: Vec::with_capacity(read.hashes.len()),
            long_keys: Vec::with_capacity(read.long_keys.len()),
            // The order in which the parts were found changes nothing to what they cost.
            known: read.known,
        };
        let mut waiting: Vec<usize> = read.nodes.len().checked_sub(1).into_iter().collect();
        while let Some(place) = waiting.pop() {
            let Some(node) = read.nodes.get(place) else {
                break;
            };
            ordered.nodes.push(*node);
            let first = node.first_value as usize;
            let own_range = first..first + node.key_count();
            let own_lengths = read.long_keys.get(own_range.clone());
            let own_lengths = own_lengths.unwrap_or_default().iter().rev();
            ordered.long_keys.extend(own_lengths);
            let own_keys = keys.get_mut(own_range);
            let own_keys = own_keys.unwrap_or_default().iter_mut().rev();
            ordered.keys.extend(own_keys.filter_map(Option::take));
            let hash_bytes = node.fragment.hash_bytes().unwrap_or(0);
            let hash = read.hashes.get(first..first + hash_bytes);
            ordered.hashes.extend(hash.unwrap_or_default().iter().rev());
            push_children(&read.nodes, place, &mut waiting);
        }
        ordered.nodes.reverse();
        ordered.keys.reverse();
        ordered.long_keys.reverse();
        ordered.hashes.reverse();
        ordered.count_values();
        ordered
    }

    /// Tells each part where its keys or its hash are.
    fn count_values(&mut self) {
        let (mut key_count, mut hash_bytes) = (0, 0);
        for node in &mut self.nodes {
            if node.fragment.has_keys() {
                node.first_value = key_count;
                key_count += node.count;
            } else if let Some(bytes) = node.fragment.hash_bytes() {
                node.first_value = hash_bytes;
                hash_bytes += as_number(bytes);
            }
        }
    }
}

/// Adds to `waiting` where the parts below the one at `place` are, in their order, in an expression that was read from its end.
fn push_children(nodes: &[Node], place: usize, waiting: &mut Vec<usize>) {
    let Some(node) = nodes.get(place) else {
        return;
    };
    let first = waiting.len();
    waiting.extend(postorder::children_backwards(nodes, place));
    swap_if_and_or(node.fragment, waiting.get_mut(first..).unwrap_or_default());
}

/// `andor(X,Y,Z)` is the one whose script has `Z` before `Y`.
fn swap_if_and_or<Part>(fragment: Fragment, parts: &mut [Part]) {
    if let (Fragment::AndOr, [_, second, third]) = (fragment, parts) {
        core::mem::swap(second, third);
    }
}
