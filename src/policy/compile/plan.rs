// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A policy made ready to be compiled: nothing useless, no `or` directly in an `or`, and how often each part is satisfied.

use alloc::vec;
use alloc::vec::Vec;

use crate::Fragment;
use crate::number::as_number;
use crate::policy::conditions::{Condition, Conditions};
use crate::policy::normal::{Fate, Outcome, Reduction};
use crate::postorder::{self, Part};

/// What is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Request {
    /// Something that is made of no other condition: that of the policy at `place`.
    Alone {
        fragment: Fragment,
        /// The value of a lock.
        number: u32,
        place: u32,
    },
    AllOf,
    AnyOf,
    /// This many of the parts below, more than one and not all.
    Several(u32),
}

/// One part of the policy.
#[derive(Debug, Clone, Copy)]
pub(super) struct Task {
    pub(super) request: Request,
    /// How often it is satisfied when the part above it is.
    share: f64,
    /// How often it is satisfied when the output is spent: 1 for always.
    pub(super) chance: f64,
    /// For a part of an `or` that was written as several, one in the other: how deep the one is that stands between this part and the one
    /// before.
    pub(super) separation: u32,
    child_count: u32,
    part_count: u32,
}

impl Part for Task {
    fn child_count(&self) -> usize {
        self.child_count as usize
    }

    fn part_count(&self) -> usize {
        self.part_count as usize
    }
}

/// What a part receives from those above it.
#[derive(Clone, Copy)]
struct Inherited {
    share: f64,
    separation: u32,
    /// How many `or` it is directly in, one in the other.
    or_depth: u32,
}

/// The tasks of a policy, each one after those below it; none when the policy is always satisfied, or never.
pub(super) fn plan<Key>(conditions: &Conditions<Key>) -> Vec<Task> {
    let reduction = conditions.reduce();
    let inherited = inherit(conditions, &reduction);
    let mut tasks: Vec<Task> = Vec::new();
    // How many tasks each part leaves to the one above.
    postorder::evaluate(&conditions.nodes, |place, node, left_counts: &[u32]| {
        let child_count: u32 = left_counts.iter().sum();
        match reduction.fates.get(place)? {
            Fate::Dropped => return Some(0),
            Fate::Dissolved => return Some(child_count),
            Fate::Kept => {}
        }
        let request = match reduction.outcomes.get(place)?.joining() {
            Some(Condition::AllOf) => Request::AllOf,
            Some(Condition::AnyOf) => Request::AnyOf,
            Some(_) => Request::Several(needed_of(&reduction, place)),
            None => Request::Alone {
                fragment: node.condition.fragment()?,
                number: node.number,
                place: as_number(place),
            },
        };
        let from_above = inherited.get(place)?;
        tasks.push(Task {
            request,
            share: from_above.share,
            chance: 1.0,
            separation: from_above.separation,
            child_count,
            part_count: parts_below(&tasks, child_count) + 1,
        });
        Some(1)
    });
    share_out(&mut tasks);
    tasks
}

/// Tells each task how often it is satisfied, from the last one, which always is.
fn share_out(tasks: &mut [Task]) {
    if let Some(whole) = tasks.last_mut() {
        whole.chance = 1.0;
    }
    for place in (0..tasks.len()).rev() {
        let chance = tasks.get(place).map_or(0.0, |task| task.chance);
        let children: Vec<usize> = postorder::children_backwards(tasks, place).collect();
        for child in children {
            if let Some(task) = tasks.get_mut(child) {
                task.chance = chance * task.share;
            }
        }
    }
}

/// The most keys of an output script of its own that is relayed.
const MAX_BARE_KEYS: usize = 3;

/// Whether the policy asks for one key, or for some of three at most, and for nothing else.
pub(super) fn is_a_few_keys(tasks: &[Task]) -> bool {
    let is_a_key = |task: &Task| {
        let request = task.request;
        matches!(
            request,
            Request::Alone {
                fragment: Fragment::Key,
                ..
            }
        )
    };
    match tasks {
        [only] => is_a_key(only),
        [keys @ .., _] => keys.len() <= MAX_BARE_KEYS && keys.iter().all(is_a_key),
        [] => false,
    }
}

/// How many tasks the last `count` ones are made of.
fn parts_below(tasks: &[Task], count: u32) -> u32 {
    let mut below = 0;
    for _ in 0..count {
        let last = tasks.len().checked_sub(below as usize + 1);
        let last = last.and_then(|place| tasks.get(place));
        below += last.map_or(0, |task| task.part_count);
    }
    below
}

fn needed_of(reduction: &Reduction, place: usize) -> u32 {
    match reduction.outcomes.get(place) {
        Some(Outcome::Joined { needed, .. }) => *needed,
        _ => 0,
    }
}

/// How often each part is satisfied beside those around it, and where it stands among them, from the whole policy down to the smallest parts.
fn inherit<Key>(conditions: &Conditions<Key>, reduction: &Reduction) -> Vec<Inherited> {
    let mut inherited = vec![Inherited::elsewhere(1.0); conditions.nodes.len()];
    let is_left = |place: &usize| {
        let fate = reduction.fates.get(*place);
        fate.is_some_and(|fate| *fate != Fate::Dropped)
    };
    for place in (0..conditions.nodes.len()).rev().filter(is_left) {
        // A part that is kept stands between those below it and those above. One that is not hands on what it has.
        let is_kept = reduction.fates.get(place) == Some(&Fate::Kept);
        let handed_on = inherited.get(place).copied().filter(|_| !is_kept);
        let own = handed_on.unwrap_or(Inherited::elsewhere(1.0));
        let children = conditions.children(place).into_iter();
        let children: Vec<usize> = children.filter(is_left).collect();
        let weights: Vec<u32> = children
            .iter()
            .filter_map(|child| conditions.node(*child))
            .map(|node| node.weight)
            .collect();
        let shares = own.hand_down(reduction.outcomes.get(place), &weights);
        for (child, received) in children.into_iter().zip(shares) {
            if let Some(slot) = inherited.get_mut(child) {
                *slot = received;
            }
        }
    }
    inherited
}

impl Inherited {
    /// What each of the parts below receives, from its weight.
    fn hand_down(self, outcome: Option<&Outcome>, weights: &[u32]) -> Vec<Inherited> {
        let Some(Outcome::Joined { condition, needed }) = outcome else {
            return vec![self; weights.len()];
        };
        if *condition == Condition::AnyOf {
            let total: f64 = weights.iter().copied().map(f64::from).sum();
            let ranked = weights.iter().enumerate();
            return ranked
                .map(|(rank, weight)| self.in_an_or(f64::from(*weight) / total, rank))
                .collect();
        }
        // All of them in an `and`, as many as are needed in a `thresh`.
        let share = f64::from(*needed) / f64::from(as_number(weights.len()));
        vec![Inherited::elsewhere(share); weights.len()]
    }

    /// For the part of this `rank` in an `or`.
    fn in_an_or(self, share: f64, rank: usize) -> Inherited {
        let is_first = rank == 0;
        Inherited {
            share: self.share * share,
            separation: if is_first {
                self.separation
            } else {
                self.or_depth
            },
            or_depth: self.or_depth + 1,
        }
    }

    fn elsewhere(share: f64) -> Inherited {
        Inherited {
            share,
            separation: 0,
            or_depth: 0,
        }
    }
}

/// A policy that is one of several, any of which is enough: how often it is taken, and its own tasks.
#[derive(Debug, Clone)]
pub(super) struct Alternative {
    pub(super) chance: f64,
    pub(super) tasks: Vec<Task>,
}

impl Alternative {
    pub(super) fn whole(tasks: Vec<Task>) -> Alternative {
        Alternative { chance: 1.0, tasks }
    }

    /// Where the key of the policy is, when it asks for nothing else.
    pub(super) fn key_place(&self) -> Option<u32> {
        match self.tasks.as_slice() {
            [
                Task {
                    request:
                        Request::Alone {
                            fragment: Fragment::Key,
                            place,
                            ..
                        },
                    ..
                },
            ] => Some(*place),
            _ => None,
        }
    }

    /// Whether any of its parts is enough.
    pub(super) fn is_an_or(&self) -> bool {
        self.request_at(self.root_place()) == Some(Request::AnyOf)
    }

    fn root_place(&self) -> usize {
        self.tasks.len().saturating_sub(1)
    }

    fn request_at(&self, place: usize) -> Option<Request> {
        self.tasks.get(place).map(|task| task.request)
    }

    fn children(&self, place: usize) -> Vec<usize> {
        let mut children: Vec<usize> = postorder::children_backwards(&self.tasks, place).collect();
        children.reverse();
        children
    }

    /// Where a choice is left: the policy itself, or one of the conditions that it asks for together.
    pub(super) fn choices(&self) -> Vec<usize> {
        let root_place = self.root_place();
        let candidates = match self.request_at(root_place) {
            Some(Request::AllOf) => self.children(root_place),
            _ => vec![root_place],
        };
        let is_a_choice = |place: &usize| {
            matches!(
                self.request_at(*place),
                Some(Request::AnyOf | Request::Several(_))
            )
        };
        candidates.into_iter().filter(is_a_choice).collect()
    }

    /// The policies that are left once the choice at `place` is made, each in its way; `None` when there are more than `most`.
    pub(super) fn split(&self, place: usize, most: usize) -> Option<Vec<Alternative>> {
        let children = self.children(place);
        let chosen_ones: Vec<Vec<usize>> = match self.request_at(place)? {
            Request::AnyOf if children.len() <= most => {
                children.iter().map(|child| vec![*child]).collect()
            }
            Request::Several(needed) => combinations(&children, needed as usize, most)?,
            Request::AnyOf | Request::AllOf | Request::Alone { .. } => return None,
        };
        let is_a_part = place != self.root_place();
        let others = if is_a_part {
            self.children(self.root_place())
        } else {
            Vec::new()
        };
        let share_of_each = 1.0 / f64::from(as_number(chosen_ones.len()));
        let split = chosen_ones.into_iter().map(|chosen| {
            let share = match (self.request_at(place), chosen.first()) {
                (Some(Request::AnyOf), Some(branch)) => {
                    self.tasks.get(*branch).map_or(0.0, |task| task.share)
                }
                _ => share_of_each,
            };
            // In the place of the choice, what was chosen.
            let before = others.iter().copied().filter(|other| *other < place);
            let after = others.iter().copied().filter(|other| *other > place);
            let together: Vec<usize> = before.chain(chosen).chain(after).collect();
            Alternative {
                chance: self.chance * share,
                tasks: self.all_together(&together),
            }
        });
        Some(split.collect())
    }

    /// The policy that asks for these parts together.
    fn all_together(&self, parts: &[usize]) -> Vec<Task> {
        let mut tasks: Vec<Task> = Vec::new();
        let mut child_count = 0;
        for part in parts {
            let is_all = self.request_at(*part) == Some(Request::AllOf);
            let kept = if is_all {
                self.children(*part)
            } else {
                vec![*part]
            };
            for child in kept {
                let task = self.tasks.get(child);
                let length = task.map_or(0, Part::part_count);
                let first = (child + 1).saturating_sub(length);
                tasks.extend_from_slice(self.tasks.get(first..=child).unwrap_or_default());
                if let Some(last) = tasks.last_mut() {
                    last.share = 1.0;
                    last.separation = 0;
                }
                child_count += 1;
            }
        }
        if child_count > 1 {
            tasks.push(Task {
                request: Request::AllOf,
                share: 1.0,
                chance: 1.0,
                separation: 0,
                child_count,
                part_count: as_number(tasks.len() + 1),
            });
        }
        share_out(&mut tasks);
        tasks
    }
}

/// Every way to choose `needed` of `places`; `None` when there are more than `most`.
fn combinations(places: &[usize], needed: usize, most: usize) -> Option<Vec<Vec<usize>>> {
    let mut chosen: Vec<Vec<usize>> = vec![Vec::new()];
    for (rank, place) in places.iter().enumerate() {
        let left = places.len() - rank;
        let mut longer = Vec::new();
        for before in chosen {
            let missing = needed.saturating_sub(before.len());
            if missing > 0 {
                let mut with = before.clone();
                with.push(*place);
                longer.push(with);
            }
            if missing < left {
                longer.push(before);
            }
        }
        // Each of them has at least one way to be completed.
        if longer.len() > most {
            return None;
        }
        chosen = longer;
    }
    Some(chosen)
}
