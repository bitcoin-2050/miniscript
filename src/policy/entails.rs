// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Whether all that satisfies one policy satisfies another.
//!
//! What a policy asks for never stops being satisfied when more is shown. So a way that satisfies the first policy and not the second is looked
//! for by deciding one thing at a time, a key, a secret or a lock, and most choices are over early: as soon as all that is left is not
//! enough for the first policy, or what is shown is enough for the second, there is nothing to find on that side.

use alloc::vec;
use alloc::vec::Vec;
use core::ops::Range;

use super::AbstractPolicy;
use super::conditions::{Condition, Conditions, Node};
use crate::postorder::Part;
use crate::{Kind, Sequence};

/// The most that [`AbstractPolicy::entails`] works: parts of policies looked at.
const USUAL_WORK: usize = 20_000_000;

/// One thing that a policy asks for, whether it is there once or more, in one policy or in both. In their order, the locks that count in the
/// same unit are next to each other, the shorter ones first.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Thing<'policies, Key> {
    condition: Condition,
    wait: Option<Wait>,
    key: Option<&'policies Key>,
    hash: &'policies [u8],
}

/// How long a lock waits. The longer of two that count in the same unit opens the other too.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Wait {
    is_in_time: bool,
    value: u32,
}

impl Wait {
    /// `None` for what is no lock.
    fn new(condition: Condition, number: u32) -> Option<Wait> {
        let locks = condition.locks(number);
        let is_a_lock = locks != Kind::NONE;
        let is_older = condition == Condition::Older;
        is_a_lock.then(|| Wait {
            is_in_time: locks.has_letter('g') || locks.has_letter('i'),
            value: if is_older {
                Sequence(number).counted()
            } else {
                number
            },
        })
    }
}

impl<'policies, Key: Ord> Thing<'policies, Key> {
    fn new(conditions: &'policies Conditions<Key>, node: &'policies Node) -> Self {
        Thing {
            condition: node.condition,
            wait: Wait::new(node.condition, node.number),
            key: conditions.key_of(node),
            hash: conditions.hash_of(node),
        }
    }

    /// Whether one of the two waits as long as the other, at least.
    fn is_related_to(&self, other: &Self) -> bool {
        let unit = |thing: &Self| thing.wait.map(|wait| wait.is_in_time);
        let has_same_unit = self.wait.is_some() && unit(self) == unit(other);
        self.condition == other.condition && has_same_unit
    }
}

/// What is decided of a thing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Shown,
    Missing,
    Open,
}

/// A policy whose conditions are numbered as the things are.
struct Numbered<'policies> {
    nodes: &'policies [Node],
    /// For each part that is made of no other, what it asks for.
    things: Vec<Option<usize>>,
}

/// What a policy comes to, when what is open counts as shown, or as missing.
struct Verdict {
    with_open: bool,
    without_open: bool,
}

struct Search<'policies> {
    first: Numbered<'policies>,
    second: Numbered<'policies>,
    states: Vec<State>,
    /// For each thing, the locks in the same unit, of which it is one: when it is shown so are those before it, and when it is missing so are
    /// those after it.
    related: Vec<Range<usize>>,
    /// How many parts may still be looked at.
    work_left: usize,
}

/// What a look at both policies says.
enum Look {
    /// Whatever is decided next, the second policy is satisfied when the first one is.
    Settled,
    /// The first one is satisfied, and the second is not.
    Refuted,
    /// It depends on this thing.
    DependsOn(usize),
    TooMuchWork,
}

/// A thing that was tried one way, and what it changed.
struct Tried {
    thing: usize,
    state: State,
    changed: Vec<usize>,
}

impl<Key: Ord> AbstractPolicy<Key> {
    /// Whether whoever can satisfy this policy can satisfy `other` too. A longer lock stands for a shorter one in the same unit.
    ///
    /// `None` when it takes too long to say, which no usual policy does: [`AbstractPolicy::entails_within`] lets you say how long.
    #[must_use]
    pub fn entails(&self, other: &AbstractPolicy<Key>) -> Option<bool> {
        self.entails_within(other, USUAL_WORK)
    }

    /// The same, for as long as you allow: `work` is how many parts of the two policies may be looked at. The question is one of those whose
    /// answer may take a time that doubles with each condition, and a stranger may write such a policy.
    #[must_use]
    pub fn entails_within(&self, other: &AbstractPolicy<Key>, work: usize) -> Option<bool> {
        if self == other {
            return Some(true);
        }
        let mut search = Search::new(&self.conditions, &other.conditions, work);
        let mut tried: Vec<Tried> = Vec::new();
        loop {
            match search.look() {
                Look::TooMuchWork => return None,
                Look::Refuted => return Some(false),
                Look::DependsOn(thing) => tried.push(search.decide(thing, State::Shown)),
                Look::Settled => {
                    let Some(next) = search.other_side(&mut tried) else {
                        return Some(true);
                    };
                    tried.push(next);
                }
            }
        }
    }
}

impl<'policies> Search<'policies> {
    fn new<Key: Ord>(
        first: &'policies Conditions<Key>,
        second: &'policies Conditions<Key>,
        work_left: usize,
    ) -> Search<'policies> {
        let things_of = |conditions: &'policies Conditions<Key>| {
            let nodes = conditions.nodes.iter();
            nodes
                .filter(|node| is_a_thing(node))
                .map(|node| Thing::new(conditions, node))
        };
        let mut things: Vec<Thing<'policies, Key>> =
            things_of(first).chain(things_of(second)).collect();
        things.sort_unstable();
        things.dedup();
        let numbered = |conditions: &'policies Conditions<Key>| {
            let place_of = |node: &'policies Node| {
                let found = things.binary_search(&Thing::new(conditions, node));
                found.ok().filter(|_| is_a_thing(node))
            };
            Numbered {
                nodes: &conditions.nodes,
                things: conditions.nodes.iter().map(place_of).collect(),
            }
        };
        Search {
            first: numbered(first),
            second: numbered(second),
            states: vec![State::Open; things.len()],
            related: related(&things),
            work_left,
        }
    }

    fn look(&mut self) -> Look {
        let work = self.first.nodes.len() + self.second.nodes.len();
        let Some(work_left) = self.work_left.checked_sub(work) else {
            return Look::TooMuchWork;
        };
        self.work_left = work_left;
        let first = self.first.verdict(&self.states);
        let second = self.second.verdict(&self.states);
        if !first.with_open || second.without_open {
            return Look::Settled;
        }
        if first.without_open || !second.with_open {
            return Look::Refuted;
        }
        let is_open = |thing: &usize| self.states.get(*thing) == Some(&State::Open);
        let mut open = self.first.things.iter().flatten().copied();
        // The first policy is satisfied with what is open and not without: it has something open.
        open.find(is_open).map_or(Look::Settled, Look::DependsOn)
    }

    fn decide(&mut self, thing: usize, state: State) -> Tried {
        let related = self.related.get(thing).cloned().unwrap_or_default();
        let mut changed: Vec<usize> = match state {
            State::Shown => (related.start..=thing).collect(),
            State::Missing | State::Open => (thing..related.end).collect(),
        };
        changed.retain(|place| self.states.get(*place) == Some(&State::Open));
        for place in &changed {
            if let Some(decided) = self.states.get_mut(*place) {
                *decided = state;
            }
        }
        Tried {
            thing,
            state,
            changed,
        }
    }

    /// Takes back the last things tried, up to one whose other side is left to try, and tries it; `None` when there is none.
    fn other_side(&mut self, tried: &mut Vec<Tried>) -> Option<Tried> {
        loop {
            let last = tried.pop()?;
            for place in &last.changed {
                if let Some(state) = self.states.get_mut(*place) {
                    *state = State::Open;
                }
            }
            if last.state == State::Shown {
                return Some(self.decide(last.thing, State::Missing));
            }
        }
    }
}

/// For each thing, itself and the others that wait in the same unit.
fn related<Key: Ord>(things: &[Thing<'_, Key>]) -> Vec<Range<usize>> {
    let mut related = Vec::with_capacity(things.len());
    let lists = things.chunk_by(Thing::is_related_to);
    for list in lists {
        let first = related.len();
        let range = first..first + list.len();
        related.extend(core::iter::repeat_n(range, list.len()));
    }
    related
}

/// Whether it is something to show, and no constant nor what joins others.
fn is_a_thing(node: &Node) -> bool {
    let is_constant = matches!(
        node.condition,
        Condition::Trivial | Condition::Unsatisfiable
    );
    node.condition.fragment().is_some() && !is_constant
}

impl Numbered<'_> {
    fn verdict(&self, states: &[State]) -> Verdict {
        let mut waiting: Vec<(bool, bool)> = Vec::new();
        for (node, thing) in self.nodes.iter().zip(&self.things) {
            let first_child = waiting.len().saturating_sub(node.child_count());
            let parts = waiting.get(first_child..).unwrap_or_default();
            let with_open_count = parts.iter().filter(|part| part.0).count();
            let without_open_count = parts.iter().filter(|part| part.1).count();
            let needed = node.number as usize;
            let state = thing.and_then(|thing| states.get(thing));
            let verdict = match (node.condition, state) {
                (Condition::Trivial, _) => (true, true),
                (Condition::Unsatisfiable, _) => (false, false),
                (_, Some(state)) => (*state != State::Missing, *state == State::Shown),
                (_, None) => (with_open_count >= needed, without_open_count >= needed),
            };
            waiting.truncate(first_child);
            waiting.push(verdict);
        }
        let (with_open, without_open) = waiting.pop().unwrap_or((false, false));
        Verdict {
            with_open,
            without_open,
        }
    }
}
