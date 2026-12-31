// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Maps that are small nearly always: the keys of a descriptor, the scripts behind its hashes.

use alloc::collections::{BTreeMap, btree_map};
use alloc::vec::Vec;
use core::{fmt, mem, slice};

/// As many entries as stay side by side: adding one moves no more than these.
const MOST_SIDE_BY_SIDE: usize = 16;

/// Values by their keys, in the order of the keys.
///
/// A descriptor has one key or a few, nearly always. Up to sixteen entries are side by side in one block of memory that is exactly as long as they
/// are, where a tree has room for eleven from the first one. Beyond sixteen they are in a tree: a stranger who gives thousands of them costs no more
/// than their number.
#[derive(Clone, PartialEq, Eq)]
pub struct SmallMap<Key, Value>(Kept<Key, Value>);

/// Which of the two it is depends on how many entries there are, and on nothing else: two maps of the same entries are kept alike.
#[derive(Clone, PartialEq, Eq)]
enum Kept<Key, Value> {
    SideBySide(Vec<(Key, Value)>),
    Tree(BTreeMap<Key, Value>),
}

impl<Key, Value> SmallMap<Key, Value> {
    /// A map of nothing, which takes no memory.
    #[must_use]
    pub const fn new() -> SmallMap<Key, Value> {
        SmallMap(Kept::SideBySide(Vec::new()))
    }

    /// How many entries there are.
    #[must_use]
    pub fn len(&self) -> usize {
        match &self.0 {
            Kept::SideBySide(entries) => entries.len(),
            Kept::Tree(entries) => entries.len(),
        }
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The entries, the smallest key first.
    #[must_use]
    pub fn iter(&self) -> Iter<'_, Key, Value> {
        Iter(match &self.0 {
            Kept::SideBySide(entries) => Entries::SideBySide(entries.iter()),
            Kept::Tree(entries) => Entries::Tree(entries.iter()),
        })
    }

    /// The entry of the smallest key.
    #[must_use]
    pub fn first_key_value(&self) -> Option<(&Key, &Value)> {
        self.iter().next()
    }

    /// The keys, the smallest first.
    pub fn keys(&self) -> impl Iterator<Item = &Key> {
        self.iter().map(|(key, _value)| key)
    }

    /// The values, that of the smallest key first.
    pub fn values(&self) -> impl Iterator<Item = &Value> {
        self.iter().map(|(_key, value)| value)
    }
}

impl<Key: Ord, Value> SmallMap<Key, Value> {
    /// Puts `value` at `key`, and gives what was there.
    pub fn insert(&mut self, key: Key, value: Value) -> Option<Value> {
        let side_by_side = match &mut self.0 {
            Kept::Tree(entries) => return entries.insert(key, value),
            Kept::SideBySide(entries) => entries,
        };
        let place = match side_by_side.binary_search_by(|(known, _)| known.cmp(&key)) {
            Ok(place) => {
                let known = side_by_side.get_mut(place)?;
                return Some(mem::replace(&mut known.1, value));
            }
            Err(place) => place,
        };
        if side_by_side.len() < MOST_SIDE_BY_SIDE {
            // Room for this one and no other: a list that doubles would keep four places for one entry.
            side_by_side.reserve_exact(1);
            side_by_side.insert(place, (key, value));
            return None;
        }
        let mut tree: BTreeMap<Key, Value> = mem::take(side_by_side).into_iter().collect();
        tree.insert(key, value);
        self.0 = Kept::Tree(tree);
        None
    }

    /// The value at `key`.
    #[must_use]
    pub fn get(&self, key: &Key) -> Option<&Value> {
        match &self.0 {
            Kept::SideBySide(entries) => {
                let place = entries.binary_search_by(|(known, _)| known.cmp(key)).ok()?;
                entries.get(place).map(|(_key, value)| value)
            }
            Kept::Tree(entries) => entries.get(key),
        }
    }

    /// Whether there is a value at `key`.
    #[must_use]
    pub fn contains_key(&self, key: &Key) -> bool {
        self.get(key).is_some()
    }
}

impl<Key, Value> Default for SmallMap<Key, Value> {
    fn default() -> SmallMap<Key, Value> {
        SmallMap::new()
    }
}

/// As a map is written: `{1: 2}`.
impl<Key: fmt::Debug, Value: fmt::Debug> fmt::Debug for SmallMap<Key, Value> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_map().entries(self.iter()).finish()
    }
}

impl<Key: Ord, Value> Extend<(Key, Value)> for SmallMap<Key, Value> {
    fn extend<Entries: IntoIterator<Item = (Key, Value)>>(&mut self, entries: Entries) {
        for (key, value) in entries {
            self.insert(key, value);
        }
    }
}

impl<Key: Ord, Value> FromIterator<(Key, Value)> for SmallMap<Key, Value> {
    fn from_iter<Entries: IntoIterator<Item = (Key, Value)>>(entries: Entries) -> Self {
        let mut map = SmallMap::new();
        map.extend(entries);
        map
    }
}

impl<'map, Key, Value> IntoIterator for &'map SmallMap<Key, Value> {
    type Item = (&'map Key, &'map Value);
    type IntoIter = Iter<'map, Key, Value>;

    fn into_iter(self) -> Iter<'map, Key, Value> {
        self.iter()
    }
}

/// The entries of a [`SmallMap`], the smallest key first.
#[derive(Debug)]
pub struct Iter<'map, Key, Value>(Entries<'map, Key, Value>);

#[derive(Debug)]
enum Entries<'map, Key, Value> {
    SideBySide(slice::Iter<'map, (Key, Value)>),
    Tree(btree_map::Iter<'map, Key, Value>),
}

impl<'map, Key, Value> Iterator for Iter<'map, Key, Value> {
    type Item = (&'map Key, &'map Value);

    fn next(&mut self) -> Option<Self::Item> {
        match &mut self.0 {
            Entries::SideBySide(entries) => entries.next().map(|(key, value)| (key, value)),
            Entries::Tree(entries) => entries.next(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::format;

    use super::*;

    /// Numbers up to `count`, each once, in an order that is not theirs.
    fn mixed(count: usize) -> impl Iterator<Item = usize> {
        // Prime with every count that is used below.
        const STEP: usize = 7;
        (0..count).map(move |number| number * STEP % count)
    }

    #[test]
    fn passing_each_value_is_found_at_its_key_whatever_their_number() {
        for count in [0, 1, 2, 15, 16, 17, 18, 100] {
            let map: SmallMap<usize, usize> = mixed(count).map(|key| (key, key * 3)).collect();

            assert_eq!(map.len(), count);
            assert_eq!(map.is_empty(), count == 0);
            for key in 0..count {
                assert_eq!(map.get(&key), Some(&(key * 3)));
                assert!(map.contains_key(&key));
            }
        }
    }

    #[test]
    fn breaking_a_key_that_was_never_put_has_no_value() {
        for count in [0, 1, 16, 17] {
            let map: SmallMap<usize, ()> = mixed(count).map(|key| (key * 2 + 1, ())).collect();
            for absent in (0..=2 * count).step_by(2) {
                assert_eq!(map.get(&absent), None);
                assert!(!map.contains_key(&absent));
            }
        }
    }

    #[test]
    fn neutral_a_key_that_is_there_changes_its_value_and_not_their_number() {
        for count in [1, 16, 17] {
            let mut map: SmallMap<usize, usize> = mixed(count).map(|key| (key, 0)).collect();
            for key in mixed(count) {
                assert_eq!(map.insert(key, key + 1), Some(0));
            }
            assert_eq!(map.len(), count);
            assert!(map.iter().all(|(key, value)| *value == key + 1));
        }
    }

    #[test]
    fn inverse_it_gives_back_what_a_tree_gives() {
        for count in [0, 1, 16, 17, 60] {
            let entries = || mixed(count).map(|key| (key, key ^ 5));
            let map: SmallMap<usize, usize> = entries().collect();
            let tree: BTreeMap<usize, usize> = entries().collect();

            assert!(map.iter().eq(tree.iter()));
            assert!(map.keys().eq(tree.keys()));
            assert!(map.values().eq(tree.values()));
            assert_eq!(map.first_key_value(), tree.first_key_value());
            assert_eq!(format!("{map:?}"), format!("{tree:?}"));
        }
    }

    #[test]
    fn derived_the_order_in_which_they_came_changes_nothing_and_no_place_is_left_empty() {
        for count in [1, 5, 16, 17] {
            let map: SmallMap<usize, ()> = mixed(count).map(|key| (key, ())).collect();
            let in_order: SmallMap<usize, ()> = (0..count).map(|key| (key, ())).collect();

            assert_eq!(map, in_order);
            let is_a_tree = matches!(map.0, Kept::Tree(_));
            assert_eq!(is_a_tree, count > MOST_SIDE_BY_SIDE, "{count}");
            if let Kept::SideBySide(entries) = &map.0 {
                assert_eq!(entries.capacity(), count);
            }
        }
        assert_eq!(SmallMap::<u8, u8>::default(), SmallMap::new());
    }
}
