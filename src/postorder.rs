// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A tree kept as a list: each part comes after those that it is made of, and the whole tree is the last one.
//!
//! The order alone says what belongs to what, so no function has to call itself on a part.

use alloc::vec::Vec;

/// A part of a tree.
pub(crate) trait Part {
    /// How many parts are directly below it.
    fn child_count(&self) -> usize;

    /// How many parts it is made of, itself included.
    fn part_count(&self) -> usize;
}

/// Where the parts directly below the one at `place` are, the last one first.
pub(crate) fn children_backwards<Node: Part>(
    nodes: &[Node],
    place: usize,
) -> impl Iterator<Item = usize> {
    let child_count = nodes.get(place).map_or(0, Part::child_count);
    let mut after = place;
    (0..child_count).map_while(move |_| {
        let child = after.checked_sub(1)?;
        after = after.checked_sub(nodes.get(child)?.part_count())?;
        Some(child)
    })
}

/// Works out a value for each part from the values of those directly below it, and gives that of the whole tree; `None` when `value_of` stops
/// before.
pub(crate) fn evaluate<Node: Part, Value>(
    nodes: &[Node],
    mut value_of: impl FnMut(usize, &Node, &[Value]) -> Option<Value>,
) -> Option<Value> {
    let mut waiting: Vec<Value> = Vec::new();
    for (place, node) in nodes.iter().enumerate() {
        let first_child = waiting.len().checked_sub(node.child_count())?;
        let value = value_of(place, node, waiting.get(first_child..)?)?;
        waiting.truncate(first_child);
        waiting.push(value);
    }
    waiting.pop()
}
