// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! One way to write a policy among all those that say the same: nothing useless in it, then its parts in a fixed order.

use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::ops::Range;

use super::AbstractPolicy;
use super::conditions::{Condition, Conditions, Node};
use crate::number::as_number;
use crate::postorder::{self, Part};

/// What a part comes down to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    /// It asks for nothing.
    Trivial,
    /// Nothing satisfies it.
    Unsatisfiable,
    /// Something that is made of no other condition.
    Alone,
    /// One of the parts directly below it, and nothing else, which joins others or not.
    Only(Option<Condition>),
    /// This many of those that are left.
    Joined { condition: Condition, needed: u32 },
}

impl Outcome {
    /// How its parts are joined; `None` for what joins none.
    pub(super) fn joining(self) -> Option<Condition> {
        match self {
            Outcome::Only(inside) => inside,
            Outcome::Joined { condition, .. } => Some(condition),
            Outcome::Trivial | Outcome::Unsatisfiable | Outcome::Alone => None,
        }
    }

    fn is_left(self) -> bool {
        !matches!(self, Outcome::Trivial | Outcome::Unsatisfiable)
    }

    fn new(node: &Node, parts: &[Outcome]) -> Outcome {
        if node.condition == Condition::Trivial {
            return Outcome::Trivial;
        }
        if node.condition == Condition::Unsatisfiable {
            return Outcome::Unsatisfiable;
        }
        if parts.is_empty() {
            return Outcome::Alone;
        }
        let trivial_count = parts
            .iter()
            .filter(|part| **part == Outcome::Trivial)
            .count();
        let left: Vec<&Outcome> = parts.iter().filter(|part| part.is_left()).collect();
        let needed = (node.number as usize).saturating_sub(trivial_count);
        if needed == 0 {
            return Outcome::Trivial;
        }
        if needed > left.len() {
            return Outcome::Unsatisfiable;
        }
        if let [only] = left.as_slice() {
            return Outcome::Only(only.joining());
        }
        let condition = Condition::of_threshold(needed, left.len());
        Outcome::Joined {
            condition,
            needed: as_number(needed),
        }
    }
}

/// What becomes of a part once the policy is written again.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Fate {
    /// It is written, over what is left below it.
    Kept,
    /// Its own parts take its place in the one above.
    Dissolved,
    /// Nothing of it is left.
    Dropped,
}

/// What becomes of each part of a policy once nothing useless is left in it.
pub(super) struct Reduction {
    pub(super) outcomes: Vec<Outcome>,
    pub(super) fates: Vec<Fate>,
}

impl<Key> Conditions<Key> {
    pub(super) fn reduce(&self) -> Reduction {
        let mut outcomes: Vec<Outcome> = Vec::with_capacity(self.nodes.len());
        self.evaluate(|_, node, parts| {
            let outcome = Outcome::new(node, parts);
            outcomes.push(outcome);
            Some(outcome)
        });
        let fates = fates(self, &outcomes);
        Reduction { outcomes, fates }
    }
}

/// Decides for each part, from the whole policy down to the smallest ones.
fn fates<Key>(conditions: &Conditions<Key>, outcomes: &[Outcome]) -> Vec<Fate> {
    let mut fates = vec![Fate::Kept; outcomes.len()];
    // How the parts of the nearest kept part above are joined.
    let mut joined_above: Vec<Option<Condition>> = vec![None; outcomes.len()];
    for place in (0..outcomes.len()).rev() {
        let (Some(outcome), Some(above)) = (outcomes.get(place), joined_above.get(place).copied())
        else {
            continue;
        };
        let is_dropped = fates.get(place) == Some(&Fate::Dropped) || !outcome.is_left();
        let own = outcome.joining();
        let is_same_list = own.is_some() && own == above && own != Some(Condition::Threshold);
        let is_passed_through = matches!(outcome, Outcome::Only(_));
        let fate = if is_dropped {
            Fate::Dropped
        } else if is_same_list || is_passed_through {
            Fate::Dissolved
        } else {
            Fate::Kept
        };
        let below = if is_passed_through { above } else { own };
        for child in postorder::children_backwards(&conditions.nodes, place) {
            if let Some(joined) = joined_above.get_mut(child) {
                *joined = below;
            }
            if let Some(child_fate) = fates.get_mut(child).filter(|_| is_dropped) {
                *child_fate = Fate::Dropped;
            }
        }
        if let Some(own_fate) = fates.get_mut(place) {
            *own_fate = fate;
        }
    }
    fates
}

impl<Key> AbstractPolicy<Key> {
    /// The same policy, with nothing useless: no `TRIVIAL`, no `UNSATISFIABLE`, no `and` directly in an `and`, no `or` directly in an `or`.
    /// What is left stays in its order.
    #[must_use]
    pub fn normalized(self) -> AbstractPolicy<Key> {
        let Conditions {
            nodes,
            keys,
            hashes,
        } = self.conditions;
        let conditions = Conditions {
            nodes,
            keys: keys.into_iter().map(Some).collect(),
            hashes,
        };
        let reduction = conditions.reduce();
        match reduction.outcomes.last() {
            Some(Outcome::Trivial) => AbstractPolicy::trivial(),
            Some(Outcome::Unsatisfiable) | None => AbstractPolicy::unsatisfiable(),
            Some(_) => written_again(conditions, &reduction).into(),
        }
    }
}

/// The parts that are kept, in their order.
fn written_again<Key>(
    mut conditions: Conditions<Option<Key>>,
    reduction: &Reduction,
) -> Conditions<Key> {
    let mut written = Conditions::with_room_of(&conditions);
    let mut keys = core::mem::take(&mut conditions.keys);
    // How many parts each one leaves to the one above.
    conditions.evaluate(|place, node, left_counts: &[usize]| {
        let left_count: usize = left_counts.iter().sum();
        match reduction.fates.get(place)? {
            Fate::Dropped => return Some(0),
            Fate::Dissolved => return Some(left_count),
            Fate::Kept => {}
        }
        if let Some(Outcome::Joined { condition, needed }) = reduction.outcomes.get(place) {
            let is_all = *condition == Condition::AllOf;
            let needed = if is_all { left_count } else { *needed as usize };
            written.combine(*condition, needed, left_count);
        } else {
            let is_a_key = node.condition == Condition::Key;
            let key = keys.get_mut(node.first_value as usize);
            let key = key.filter(|_| is_a_key).and_then(Option::take);
            write_alone(&mut written, node, key, conditions.hash_of(node));
        }
        Some(1)
    });
    written.completed()
}

/// Adds the condition of `node`, which is made of no other, with its key or its hash if it has any.
fn write_alone<Key>(written: &mut Conditions<Key>, node: &Node, key: Option<Key>, hash: &[u8]) {
    if let Some(key) = key {
        written.add_key(key);
    } else if !hash.is_empty() {
        written.add_hash(node.condition, hash);
    } else {
        written.add_alone(node.condition, node.number, 0);
    }
}

impl<Key: Ord> AbstractPolicy<Key> {
    /// The same policy with the parts of each `and`, `or` and `thresh` in a fixed order: two policies that differ by the order alone are then
    /// equal. Two that say the same in other words are not: [`AbstractPolicy::entails`] compares what they say.
    #[must_use]
    pub fn sorted(self) -> AbstractPolicy<Key> {
        let conditions = self.conditions;
        let order = Order::new(&conditions);
        in_order(conditions, &order).into()
    }
}

/// For each part, those directly below it in the fixed order.
struct Order {
    /// One list after the other, that of each part where it starts.
    children: Vec<usize>,
    starts: Vec<usize>,
}

impl Order {
    fn new<Key: Ord>(conditions: &Conditions<Key>) -> Order {
        let count = conditions.nodes.len();
        let mut order = Order {
            children: Vec::with_capacity(count),
            starts: Vec::with_capacity(count),
        };
        let mut waiting = Vec::new();
        for place in 0..count {
            let start = order.children.len();
            order.children.extend(conditions.children_backwards(place));
            // The lists of the parts below it are before, and in order already.
            let (before, own) = order.children.split_at_mut(start);
            if own.len() > 1 {
                own.reverse();
                let lists = Lists {
                    children: before,
                    starts: &order.starts,
                };
                own.sort_by(|first, second| {
                    compare(conditions, lists, &mut waiting, *first, *second)
                });
            }
            order.starts.push(start);
        }
        order
    }

    fn below(&self, place: usize) -> &[usize] {
        let lists = Lists {
            children: &self.children,
            starts: &self.starts,
        };
        self.children
            .get(lists.range_below(place))
            .unwrap_or_default()
    }
}

/// The lists that are in order so far.
#[derive(Clone, Copy)]
struct Lists<'order> {
    children: &'order [usize],
    starts: &'order [usize],
}

impl Lists<'_> {
    /// Where the list of the part at `place` is among the children.
    fn range_below(self, place: usize) -> Range<usize> {
        let Some(start) = self.starts.get(place).copied() else {
            return 0..0;
        };
        let next = self.starts.get(place + 1).copied();
        start..next.unwrap_or(self.children.len())
    }
}

/// What is left to compare of two lists.
struct Rest {
    first: Range<usize>,
    second: Range<usize>,
}

/// What comes first in a policy: the condition, then its number, its key, its hash.
fn compare_alone<Key: Ord>(conditions: &Conditions<Key>, first: &Node, second: &Node) -> Ordering {
    let rank = |node: &Node| {
        let is_alone = node.condition.fragment().is_some();
        if is_alone {
            node.condition
        } else {
            Condition::Threshold
        }
    };
    let by_kind = rank(first).cmp(&rank(second));
    let by_number = || first.number.cmp(&second.number);
    let by_key = || conditions.key_of(first).cmp(&conditions.key_of(second));
    let by_hash = || conditions.hash_of(first).cmp(conditions.hash_of(second));
    by_kind
        .then_with(by_number)
        .then_with(by_key)
        .then_with(by_hash)
}

/// Compares two parts whose own parts are in order already: the first thing that differs decides, and a list that ends before another comes
/// first. `waiting` is empty before and after: it is given so that its room serves for all the comparisons.
fn compare<Key: Ord>(
    conditions: &Conditions<Key>,
    lists: Lists<'_>,
    waiting: &mut Vec<Rest>,
    first_place: usize,
    second_place: usize,
) -> Ordering {
    // The pairs of lists that are left are those directly below the last pair of parts last.
    let mut pair = Some((first_place, second_place));
    let mut found = Ordering::Equal;
    while let Some((first, second)) = pair {
        let nodes = conditions.node(first).zip(conditions.node(second));
        found = nodes.map_or(Ordering::Equal, |(node, other)| {
            compare_alone(conditions, node, other)
        });
        if found != Ordering::Equal {
            break;
        }
        waiting.push(Rest {
            first: lists.range_below(first),
            second: lists.range_below(second),
        });
        (pair, found) = next_pair(lists.children, waiting);
    }
    waiting.clear();
    found
}

/// The next two parts to compare, or what the end of a list decides.
fn next_pair(children: &[usize], waiting: &mut Vec<Rest>) -> (Option<(usize, usize)>, Ordering) {
    while let Some(rest) = waiting.last_mut() {
        let place = rest.first.next().and_then(|next| children.get(next));
        let other = rest.second.next().and_then(|next| children.get(next));
        match (place, other) {
            (Some(place), Some(other)) => return (Some((*place, *other)), Ordering::Equal),
            (None, Some(_)) => return (None, Ordering::Less),
            (Some(_), None) => return (None, Ordering::Greater),
            (None, None) => {
                waiting.pop();
            }
        }
    }
    (None, Ordering::Equal)
}

/// The conditions with the parts below each one in the order of `order`.
fn in_order<Key>(conditions: Conditions<Key>, order: &Order) -> Conditions<Key> {
    let root_place = conditions.root_place();
    let mut written = Conditions::with_room_of(&conditions);
    // Each part before those below it, the last of them first: the other way round, that is the order in which they are kept.
    let mut backwards: Vec<usize> = Vec::with_capacity(conditions.nodes.len());
    let mut waiting = Vec::with_capacity(conditions.nodes.len());
    waiting.push(root_place);
    while let Some(place) = waiting.pop() {
        backwards.push(place);
        waiting.extend(order.below(place));
    }
    let mut keys: Vec<Option<Key>> = conditions.keys.into_iter().map(Some).collect();
    let with_hashes: Conditions<Key> = Conditions {
        nodes: conditions.nodes,
        keys: Vec::new(),
        hashes: conditions.hashes,
    };
    for place in backwards.into_iter().rev() {
        let Some(node) = with_hashes.node(place) else {
            continue;
        };
        if node.condition.fragment().is_none() {
            written.combine(node.condition, node.number as usize, node.child_count());
            continue;
        }
        let is_a_key = node.condition == Condition::Key;
        let key = keys.get_mut(node.first_value as usize).filter(|_| is_a_key);
        write_alone(
            &mut written,
            node,
            key.and_then(Option::take),
            with_hashes.hash_of(node),
        );
    }
    written.completed()
}

#[cfg(test)]
mod tests {
    use std::string::String;

    use super::*;

    fn read(text: &str) -> AbstractPolicy<String> {
        AbstractPolicy::parse(text, |name| Some(String::from(name))).unwrap()
    }

    /// Of two lists that start alike, the shorter one is before.
    #[test]
    fn passing_a_list_that_ends_before_another_comes_first() {
        let longer_first = read("and(or(pk(A),pk(B),pk(C)),or(pk(A),pk(B)))");
        let in_order = read("and(or(pk(A),pk(B)),or(pk(A),pk(B),pk(C)))");

        assert_eq!(longer_first.sorted(), in_order);
        assert_eq!(in_order.clone().sorted(), in_order);
    }

    /// The list of what is left to compare serves for every comparison of a policy: one that is over early leaves nothing to the next.
    #[test]
    fn neutral_a_comparison_leaves_nothing_to_the_next_one() {
        let conditions = read("and(or(pk(A),pk(B),pk(C)),or(pk(A),pk(D),pk(E)))").conditions;
        let order = Order::new(&conditions);
        let lists = Lists {
            children: &order.children,
            starts: &order.starts,
        };
        let [first, second] = order.below(conditions.root_place()) else {
            panic!("the policy has two parts");
        };
        let mut waiting = Vec::new();
        let mut compared = |one, other| compare(&conditions, lists, &mut waiting, one, other);

        assert_eq!(compared(*first, *second), Ordering::Less);
        assert_eq!(compared(*first, *first), Ordering::Equal);
        assert_eq!(compared(*second, *first), Ordering::Greater);
        assert_eq!(compared(*second, *second), Ordering::Equal);
    }
}
