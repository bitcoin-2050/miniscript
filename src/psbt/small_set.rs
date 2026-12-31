// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The sets of a PSBT, which are small nearly always.

use alloc::collections::{BTreeSet, btree_set};
use alloc::vec::Vec;
use core::{fmt, mem, slice};

/// As many values as stay side by side: adding one moves no more than these.
const MOST_SIDE_BY_SIDE: usize = 16;

/// Values in their order, each once.
///
/// The sets of a PSBT have one value or two, nearly always: the leaves that a key signs in, the places of a leaf in its tree. Up to sixteen values
/// are side by side in one block of memory that is exactly as long as they are; a tree takes ten times as much for one value. Beyond sixteen they
/// are in a tree: a stranger who gives thousands of them costs no more than their number.
#[derive(Clone, PartialEq, Eq)]
pub struct SmallSet<Value>(Kept<Value>);

/// Which of the two it is depends on how many values there are, and on nothing else: two sets of the same values are kept alike.
#[derive(Clone, PartialEq, Eq)]
enum Kept<Value> {
    SideBySide(Vec<Value>),
    Tree(BTreeSet<Value>),
}

impl<Value> SmallSet<Value> {
    /// A set of nothing, which takes no memory.
    #[must_use]
    pub const fn new() -> SmallSet<Value> {
        SmallSet(Kept::SideBySide(Vec::new()))
    }

    /// How many values there are.
    #[must_use]
    pub fn len(&self) -> usize {
        match &self.0 {
            Kept::SideBySide(values) => values.len(),
            Kept::Tree(values) => values.len(),
        }
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The smallest value.
    #[must_use]
    pub fn first(&self) -> Option<&Value> {
        self.iter().next()
    }

    /// The values, the smallest first.
    #[must_use]
    pub fn iter(&self) -> Iter<'_, Value> {
        Iter(match &self.0 {
            Kept::SideBySide(values) => Values::SideBySide(values.iter()),
            Kept::Tree(values) => Values::Tree(values.iter()),
        })
    }
}

impl<Value: Ord> SmallSet<Value> {
    /// Adds `value`; `false` when it was there already.
    pub fn insert(&mut self, value: Value) -> bool {
        let side_by_side = match &mut self.0 {
            Kept::Tree(values) => return values.insert(value),
            Kept::SideBySide(values) => values,
        };
        let Err(place) = side_by_side.binary_search(&value) else {
            return false;
        };
        if side_by_side.len() < MOST_SIDE_BY_SIDE {
            // Room for this one and no other: a list that doubles would keep four places for one value.
            side_by_side.reserve_exact(1);
            side_by_side.insert(place, value);
            return true;
        }
        let mut tree: BTreeSet<Value> = mem::take(side_by_side).into_iter().collect();
        tree.insert(value);
        self.0 = Kept::Tree(tree);
        true
    }

    /// Whether `value` is there.
    #[must_use]
    pub fn contains(&self, value: &Value) -> bool {
        match &self.0 {
            Kept::SideBySide(values) => values.binary_search(value).is_ok(),
            Kept::Tree(values) => values.contains(value),
        }
    }
}

impl<Value> Default for SmallSet<Value> {
    fn default() -> SmallSet<Value> {
        SmallSet::new()
    }
}

/// As a set is written: `{1, 2}`.
impl<Value: fmt::Debug> fmt::Debug for SmallSet<Value> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_set().entries(self.iter()).finish()
    }
}

impl<Value: Ord> Extend<Value> for SmallSet<Value> {
    fn extend<Values: IntoIterator<Item = Value>>(&mut self, values: Values) {
        for value in values {
            self.insert(value);
        }
    }
}

impl<'value, Value: Ord + Copy + 'value> Extend<&'value Value> for SmallSet<Value> {
    fn extend<Values: IntoIterator<Item = &'value Value>>(&mut self, values: Values) {
        self.extend(values.into_iter().copied());
    }
}

impl<Value: Ord> FromIterator<Value> for SmallSet<Value> {
    fn from_iter<Values: IntoIterator<Item = Value>>(values: Values) -> SmallSet<Value> {
        let mut set = SmallSet::new();
        set.extend(values);
        set
    }
}

impl<Value: Ord, const COUNT: usize> From<[Value; COUNT]> for SmallSet<Value> {
    fn from(values: [Value; COUNT]) -> SmallSet<Value> {
        values.into_iter().collect()
    }
}

impl<'set, Value> IntoIterator for &'set SmallSet<Value> {
    type Item = &'set Value;
    type IntoIter = Iter<'set, Value>;

    fn into_iter(self) -> Iter<'set, Value> {
        self.iter()
    }
}

/// The values of a [`SmallSet`], the smallest first.
#[derive(Debug, Clone)]
pub struct Iter<'set, Value>(Values<'set, Value>);

#[derive(Debug, Clone)]
enum Values<'set, Value> {
    SideBySide(slice::Iter<'set, Value>),
    Tree(btree_set::Iter<'set, Value>),
}

impl<'set, Value> Iterator for Iter<'set, Value> {
    type Item = &'set Value;

    fn next(&mut self) -> Option<&'set Value> {
        match &mut self.0 {
            Values::SideBySide(values) => values.next(),
            Values::Tree(values) => values.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match &self.0 {
            Values::SideBySide(values) => values.size_hint(),
            Values::Tree(values) => values.size_hint(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{Kept, MOST_SIDE_BY_SIDE, SmallSet};

    /// Numbers in an order that is neither theirs nor the other way round, some of them twice.
    fn shuffled(count: u32) -> impl Iterator<Item = u32> {
        const STEP: u32 = 7_919;
        let once = (0..count).map(move |number| number.wrapping_mul(STEP) % count);
        once.clone().chain(once.take(3))
    }

    #[test]
    fn passing_values_come_out_in_their_order_each_once() {
        let set: SmallSet<u32> = [5, 1, 3, 1, 5].into();

        assert_eq!(set.len(), 3);
        assert_eq!(set.iter().copied().collect::<Vec<_>>(), [1, 3, 5]);
        assert_eq!(set.first(), Some(&1));
        assert!(set.contains(&3));
    }

    #[test]
    fn breaking_a_value_that_is_there_is_not_added_again() {
        for count in [1, 16, 17, 40] {
            let mut set: SmallSet<u32> = (0..count).collect();

            let is_new = set.insert(count - 1);

            assert!(!is_new, "{count}");
            assert_eq!(set.len(), count as usize);
        }
        assert!(!SmallSet::<u32>::new().contains(&0));
        assert_eq!(SmallSet::<u32>::new().first(), None);
    }

    /// Below sixteen values, at sixteen and beyond, whatever the order in which they come.
    #[test]
    fn neutral_it_holds_what_a_tree_holds_at_every_size() {
        for count in [0, 1, 2, 15, 16, 17, 18, 100, 1_000] {
            let set: SmallSet<u32> = shuffled(count).collect();
            let tree: BTreeSet<u32> = shuffled(count).collect();

            assert!(set.iter().eq(tree.iter()), "{count}");
            assert_eq!(set.len(), tree.len());
            assert_eq!(set.iter().size_hint(), tree.iter().size_hint());
            let in_order: SmallSet<u32> = (0..count).collect();
            assert_eq!(set, in_order, "{count}");
        }
    }

    #[test]
    fn inverse_what_was_added_is_found_and_nothing_else() {
        let mut set = SmallSet::new();
        for number in shuffled(40).filter(|number| number % 2 == 0) {
            set.insert(number);
            assert!(set.contains(&number));
        }

        for number in 0..40 {
            assert_eq!(set.contains(&number), number % 2 == 0, "{number}");
        }
        let mut copied = SmallSet::new();
        copied.extend(&set);
        assert_eq!(copied, set);
    }

    /// One leaf hash takes 32 bytes, not the 128 of a list that doubles, nor the 364 of a tree.
    #[test]
    fn derived_side_by_side_values_keep_no_more_room_than_they_take() {
        for count in 0..=16_u8 {
            let set: SmallSet<[u8; 32]> = (0..count).map(|number| [number; 32]).collect();

            let Kept::SideBySide(values) = &set.0 else {
                panic!("{count} values are in a tree");
            };
            let taken = usize::from(count);
            assert_eq!((values.len(), values.capacity()), (taken, taken));
        }
        assert_eq!(MOST_SIDE_BY_SIDE, 16);
    }

    /// Past sixteen, adding a value moves none of the others: thousands of them given backwards cost their number.
    #[test]
    fn derived_more_than_sixteen_values_are_in_a_tree() {
        let backwards = (0..=MOST_SIDE_BY_SIDE).rev();

        let set: SmallSet<usize> = backwards.collect();

        assert!(matches!(set.0, Kept::Tree(_)));
        assert_eq!(set.len(), MOST_SIDE_BY_SIDE + 1);
        assert_eq!(set.first(), Some(&0));
    }

    #[test]
    fn passing_the_value_that_makes_a_tree_of_the_list_is_said_new() {
        let mut set = SmallSet::new();

        for value in 0..=MOST_SIDE_BY_SIDE {
            assert!(set.insert(value), "{value}");
        }

        assert!(matches!(set.0, Kept::Tree(_)));
        assert!(!set.insert(MOST_SIDE_BY_SIDE));
    }

    #[test]
    fn derived_a_set_is_empty_until_it_has_a_value() {
        let mut set = SmallSet::new();
        assert!(set.is_empty());

        set.insert(1_u32);
        assert!(!set.is_empty());

        set.insert(2);
        assert!(!set.is_empty());
    }

    #[test]
    fn derived_it_is_written_as_a_set() {
        let small: SmallSet<u32> = [2, 1].into();
        let large: SmallSet<u32> = (0..20).collect();
        let tree: BTreeSet<u32> = (0..20).collect();

        assert_eq!(format!("{small:?}"), "{1, 2}");
        assert_eq!(format!("{large:?}"), format!("{tree:?}"));
        assert_eq!(SmallSet::<u32>::default(), SmallSet::new());
    }
}
