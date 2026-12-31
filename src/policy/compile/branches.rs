// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The scripts of an `or`, from those of its branches.
//!
//! A script has two branches at a time, so more than two are put together two by two, and the order changes the cost. A few branches are tried in
//! every way there is. Many are tried in the ways that are the best for most policies: the order in which the policy was written, the least
//! usual ones first, and the keys all together.

use alloc::collections::BinaryHeap;
use alloc::vec::Vec;
use core::cmp::Ordering;

use super::candidate::{Candidate, Frontier};
use super::joints::{Half, Made, keys_together};
use super::selection::{Options, selections};
use super::workshop::{BranchOrder, TooMuchWork, Workshop};
use crate::{Fragment, Kind};

/// The most branches that are put together in every way: 3,025 pairs for eight.
const MAX_BRANCHES_IN_EVERY_WAY: usize = 6;
/// The most branches of which every row is tried, once they are in the order of their chances: 1,330 pairs for twenty.
const MAX_BRANCHES_IN_A_ROW: usize = 20;

/// Some of the branches of an `or`, put together.
struct Group<'made> {
    frontier: GroupFrontier<'made>,
    chance: f64,
    /// The keys, when it has nothing else.
    key_places: Option<Vec<u32>>,
    /// The ways to cut in two a branch that asks for several conditions together, when it is alone.
    halves: &'made [Half],
    /// Its scripts by what they are for, once they are all known.
    uses: Uses,
}

/// The scripts of a group by what a script around them asks of them. Each list has only those that differ by something that matters there, so that
/// few pairs are left to try.
#[derive(Default)]
struct Uses {
    /// To be on the stack, and be left unsatisfied when the other branch is taken.
    asked_first: Vec<Candidate>,
    /// The same, and to leave an exact 1 when satisfied.
    asked_first_exactly: Vec<Candidate>,
    /// To be beside one that is on the stack, and be left unsatisfied when it is not.
    beside: Vec<Candidate>,
    /// To be the only branch that runs: for each of [`BRANCH_TYPES`].
    run_alone: [RunAlone; BRANCH_TYPES.len()],
}

/// The scripts of one type for a branch that the witness chooses.
#[derive(Default)]
struct RunAlone {
    /// The best ones when the branch is satisfied.
    satisfied: Vec<Candidate>,
    /// The best ones when it is also what leaves the whole unsatisfied.
    unsatisfied: Vec<Candidate>,
}

/// What the branches of an `or_i` have in common, and the last two parts of an `andor`. An exact 1 costs more, and only some places ask for it.
pub(super) const BRANCH_TYPES: [Kind; 4] = [kind!("B"), kind!("Bu"), kind!("V"), kind!("K")];

impl Uses {
    fn found_in(workshop: &Workshop<'_>, frontier: &Frontier) -> Uses {
        let on_the_stack = workshop.unsatisfiable(kind!("Bd"));
        let leaves_an_exact_one = workshop.unsatisfiable(kind!("Bdu"));
        let beside_it = workshop.unsatisfiable(kind!("Wd"));
        Uses {
            asked_first: frontier.best_for(on_the_stack, kind!("Bdzosemk")),
            asked_first_exactly: frontier.best_for(leaves_an_exact_one, ASKED_FIRST_EXACTLY),
            beside: frontier.best_for(beside_it, kind!("Wdzosemk")),
            run_alone: BRANCH_TYPES.map(|branch_type| {
                let unsatisfiable = workshop.unsatisfiable(branch_type | kind!("d"));
                let useful = branch_type | kind!("zosmk");
                RunAlone {
                    satisfied: frontier.best_for(branch_type, useful | kind!("f")),
                    unsatisfied: frontier.best_for(unsatisfiable, useful | kind!("de")),
                }
            }),
        }
    }
}

/// The letters that matter for a script that `or_c`, `or_d` and `andor` ask first.
pub(super) const ASKED_FIRST_EXACTLY: Kind = kind!("Bduzosemk");

enum GroupFrontier<'made> {
    OfABranch(&'made Frontier),
    Together(Frontier),
}

impl Group<'_> {
    fn frontier(&self) -> &Frontier {
        match &self.frontier {
            GroupFrontier::OfABranch(frontier) => frontier,
            GroupFrontier::Together(frontier) => frontier,
        }
    }
}

impl<'made> Group<'made> {
    fn of_branch(workshop: &Workshop<'_>, branch: &'made Made) -> Group<'made> {
        Group {
            frontier: GroupFrontier::OfABranch(&branch.frontier),
            chance: branch.chance,
            key_places: branch.key_place.map(|place| alloc::vec![place]),
            halves: &branch.halves,
            uses: Uses::found_in(workshop, &branch.frontier),
        }
    }

    /// Nothing yet, for the branches of both.
    fn of_both(workshop: &Workshop<'_>, first: &Group<'_>, second: &Group<'_>) -> Group<'made> {
        let chance = first.chance + second.chance;
        let key_places = first.key_places.as_ref().zip(second.key_places.as_ref());
        Group {
            frontier: GroupFrontier::Together(Frontier::new(chance, workshop.manner.thrift)),
            chance,
            key_places: key_places.map(|(keys, others)| [keys.as_slice(), others].concat()),
            halves: &[],
            uses: Uses::default(),
        }
    }
}

/// Finds the scripts of the `or` of `branches`.
pub(super) fn any_of(
    workshop: &mut Workshop<'_>,
    target: &mut Frontier,
    branches: &[Made],
) -> Result<(), TooMuchWork> {
    if branches.len() <= MAX_BRANCHES_IN_EVERY_WAY {
        let groups: Vec<Group<'_>> = branches
            .iter()
            .map(|branch| Group::of_branch(workshop, branch))
            .collect();
        return in_every_way(workshop, target, groups);
    }
    if workshop.manner.branches == BranchOrder::Balanced {
        let groups = keys_in_one_group(workshop, branches)?;
        return smallest_first(workshop, target, groups, |_group| 1.0);
    }
    as_written(workshop, target, branches)?;
    all_beside(workshop, target, branches)?;
    let mut groups = keys_in_one_group(workshop, branches)?;
    // The likely ones first; among those that are as likely, the order of the policy.
    groups.sort_by(|first, second| second.chance.total_cmp(&first.chance));
    if groups.len() <= MAX_BRANCHES_IN_EVERY_WAY {
        in_every_way(workshop, target, groups)
    } else if groups.len() <= MAX_BRANCHES_IN_A_ROW {
        in_every_row(workshop, target, groups)
    } else {
        smallest_first(workshop, target, groups, |group| group.chance)
    }
}

/// Every way to join two groups, the first one before the second or after it.
fn join(
    workshop: &mut Workshop<'_>,
    target: &mut Frontier,
    first: &Group<'_>,
    second: &Group<'_>,
) -> Result<(), TooMuchWork> {
    for (one, other) in [(first, second), (second, first)] {
        join_in_order(workshop, target, one, other)?;
        join_halves(workshop, target, one, other)?;
    }
    Ok(())
}

fn join_in_order(
    workshop: &mut Workshop<'_>,
    target: &mut Frontier,
    first: &Group<'_>,
    second: &Group<'_>,
) -> Result<(), TooMuchWork> {
    for asked_first in &first.uses.asked_first {
        for beside in &second.uses.beside {
            let (asked_first, beside) = ((asked_first, first.chance), (beside, second.chance));
            workshop.join_beside(target, asked_first, beside)?;
        }
    }
    let [any_one, exact_one, verified, _] = &second.uses.run_alone;
    let or_else = [
        (Fragment::OrD, any_one),
        (Fragment::OrD, exact_one),
        (Fragment::OrC, verified),
    ];
    for (fragment, others) in or_else {
        for asked_first in &first.uses.asked_first_exactly {
            for otherwise in others.satisfied.iter().chain(&others.unsatisfied) {
                let otherwise = (otherwise, second.chance);
                workshop.join_or_else(target, fragment, asked_first, otherwise)?;
            }
        }
    }
    for (ones, zeros) in first.uses.run_alone.iter().zip(&second.uses.run_alone) {
        // One of the two is enough to leave the `or_i` unsatisfied, and the other one is then never left so.
        let pairs = [
            (&ones.satisfied, &zeros.satisfied),
            (&ones.unsatisfied, &zeros.satisfied),
            (&ones.satisfied, &zeros.unsatisfied),
        ];
        for (named_ones, named_zeros) in pairs {
            let named_ones = (named_ones.as_slice(), first.chance);
            let named_zeros = (named_zeros.as_slice(), second.chance);
            join_named(workshop, target, named_ones, named_zeros)?;
        }
    }
    Ok(())
}

/// Every `or_i` of one of `ones` and one of `zeros`.
fn join_named(
    workshop: &mut Workshop<'_>,
    target: &mut Frontier,
    (ones, one_chance): (&[Candidate], f64),
    (zeros, zero_chance): (&[Candidate], f64),
) -> Result<(), TooMuchWork> {
    for named_one in ones {
        for named_zero in zeros {
            let (one, zero) = ((named_one, one_chance), (named_zero, zero_chance));
            workshop.join_named(target, one, zero)?;
        }
    }
    Ok(())
}

/// `andor`, for a first group that asks for several conditions together.
fn join_halves(
    workshop: &mut Workshop<'_>,
    target: &mut Frontier,
    first: &Group<'_>,
    second: &Group<'_>,
) -> Result<(), TooMuchWork> {
    for half in first.halves {
        for (rests, others) in half.rest.iter().zip(&second.uses.run_alone) {
            for otherwise in others.satisfied.iter().chain(&others.unsatisfied) {
                for rest in rests {
                    for asked_first in &half.first {
                        let otherwise = (otherwise, second.chance);
                        workshop.join_and_or(target, asked_first, rest, otherwise)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// What a group can be beside the pairs that it is made of: one of several keys. Then every wrapper.
fn finish(workshop: &mut Workshop<'_>, group: &mut Group<'_>) -> Result<(), TooMuchWork> {
    let chance = group.chance;
    if let GroupFrontier::Together(frontier) = &mut group.frontier {
        if let Some(key_places) = &group.key_places {
            keys_together(workshop, frontier, chance, 1, key_places)?;
        }
        workshop.wrap(frontier, chance)?;
        group.uses = Uses::found_in(workshop, frontier);
    }
    Ok(())
}

/// Both groups in one.
fn put_together<'made>(
    workshop: &mut Workshop<'_>,
    first: &Group<'_>,
    second: &Group<'_>,
) -> Result<Group<'made>, TooMuchWork> {
    let mut both = Group::of_both(workshop, first, second);
    if let GroupFrontier::Together(frontier) = &mut both.frontier {
        join(workshop, frontier, first, second)?;
    }
    finish(workshop, &mut both)?;
    Ok(both)
}

/// Keeps in `target` what a group of all the branches has.
fn keep_whole(target: &mut Frontier, whole: &Group<'_>) {
    for candidate in whole.frontier().candidates() {
        if target.wants(candidate) {
            target.keep(*candidate);
        }
    }
}

/// Every group that some of the branches make, the smaller ones before those that they are a part of: a group is a number whose bits say which
/// branches it has.
fn in_every_way<'made>(
    workshop: &mut Workshop<'_>,
    target: &mut Frontier,
    branches: Vec<Group<'made>>,
) -> Result<(), TooMuchWork> {
    let mut branches = branches.into_iter();
    let mut groups: Vec<Option<Group<'made>>> = alloc::vec![None];
    let group_count = 1_usize << branches.len();
    for members in 1..group_count {
        if members.is_power_of_two() {
            groups.push(branches.next());
            continue;
        }
        let mut together: Option<Group<'made>> = None;
        // Each pair once: the first of the two has the lowest branch.
        let lowest = members & members.wrapping_neg();
        let mut part = (members - 1) & members;
        while part != 0 {
            let pair = groups.get(part).zip(groups.get(members ^ part));
            if let Some((Some(first), Some(second))) = pair
                && part & lowest != 0
            {
                let group = together.get_or_insert_with(|| Group::of_both(workshop, first, second));
                if let GroupFrontier::Together(frontier) = &mut group.frontier {
                    join(workshop, frontier, first, second)?;
                }
            }
            part = (part - 1) & members;
        }
        if let Some(group) = &mut together {
            finish(workshop, group)?;
        }
        groups.push(together);
    }
    if let Some(Some(whole)) = groups.last() {
        keep_whole(target, whole);
    }
    Ok(())
}

/// Every group that branches next to each other make.
fn in_every_row(
    workshop: &mut Workshop<'_>,
    target: &mut Frontier,
    branches: Vec<Group<'_>>,
) -> Result<(), TooMuchWork> {
    // The rows of one branch, then those of two, and so on, each one at the place of its first branch.
    let mut rows: Vec<Vec<Group<'_>>> = alloc::vec![branches];
    let branch_count = rows.first().map_or(0, Vec::len);
    for length in 2..=branch_count {
        let mut longer = Vec::new();
        for start in 0..=branch_count - length {
            let mut together: Option<Group<'_>> = None;
            for cut in 1..length {
                let first = rows.get(cut - 1).and_then(|row| row.get(start));
                let second = rows.get(length - cut - 1);
                let second = second.and_then(|row| row.get(start + cut));
                let (Some(first), Some(second)) = (first, second) else {
                    continue;
                };
                let group = together.get_or_insert_with(|| Group::of_both(workshop, first, second));
                if let GroupFrontier::Together(frontier) = &mut group.frontier {
                    join(workshop, frontier, first, second)?;
                }
            }
            if let Some(mut group) = together {
                finish(workshop, &mut group)?;
                longer.push(group);
            }
        }
        rows.push(longer);
    }
    if let Some(whole) = rows.last().and_then(|row| row.first()) {
        keep_whole(target, whole);
    }
    Ok(())
}

/// The pairs in which the policy was written.
fn as_written(
    workshop: &mut Workshop<'_>,
    target: &mut Frontier,
    branches: &[Made],
) -> Result<(), TooMuchWork> {
    // Each group with what stands between it and the one before.
    let mut open: Vec<(Group<'_>, u32)> = Vec::new();
    for branch in branches {
        while let Some((second, separation)) = open.pop() {
            if separation < branch.separation || open.is_empty() {
                open.push((second, separation));
                break;
            }
            close_last(workshop, &mut open, &second)?;
        }
        open.push((Group::of_branch(workshop, branch), branch.separation));
    }
    while let Some((second, separation)) = open.pop() {
        if open.is_empty() {
            open.push((second, separation));
            break;
        }
        close_last(workshop, &mut open, &second)?;
    }
    if let Some((whole, _)) = open.first() {
        keep_whole(target, whole);
    }
    Ok(())
}

/// Puts `second` together with the last group of `open`.
fn close_last(
    workshop: &mut Workshop<'_>,
    open: &mut Vec<(Group<'_>, u32)>,
    second: &Group<'_>,
) -> Result<(), TooMuchWork> {
    if let Some((first, separation)) = open.pop() {
        open.push((put_together(workshop, &first, second)?, separation));
    }
    Ok(())
}

/// `or_b` over all the branches: one is asked first, and the others beside it.
fn all_beside(
    workshop: &mut Workshop<'_>,
    target: &mut Frontier,
    branches: &[Made],
) -> Result<(), TooMuchWork> {
    let chance: f64 = branches.iter().map(|branch| branch.chance).sum();
    let on_the_stack = workshop.unsatisfiable(kind!("Bd"));
    let beside_it = workshop.unsatisfiable(kind!("Wd"));
    let options: Vec<Options<'_>> = branches
        .iter()
        .map(|branch| Options {
            first: branch.frontier.having(on_the_stack).collect(),
            beside: branch.frontier.having(beside_it).collect(),
            unsatisfied_chance: chance - branch.chance,
        })
        .collect();
    let mut whole_ones = Vec::new();
    for selection in selections(workshop, &options, (1.0 - chance).max(0.0))? {
        whole_ones.extend(join_all_beside(workshop, &selection.parts, selection.cost)?);
    }
    for whole in &whole_ones {
        if target.wants(whole) {
            target.keep(*whole);
        }
    }
    Ok(())
}

/// The `or_b` of `parts`, one after the other, whose costs are summed already.
fn join_all_beside(
    workshop: &mut Workshop<'_>,
    parts: &[&Candidate],
    cost: f64,
) -> Result<Option<Candidate>, TooMuchWork> {
    let Some((first, others)) = parts.split_first() else {
        return Ok(None);
    };
    let mut joined = **first;
    for beside in others {
        let mut both = Frontier::never_alone_unsatisfied(0.0, workshop.manner.thrift);
        // The chances are in `cost` already.
        workshop.join_beside(&mut both, (&joined, 0.0), (beside, 0.0))?;
        let Some(longer) = both.candidates().next().copied() else {
            return Ok(None);
        };
        joined = longer;
    }
    let own_bytes: f64 = joined.cost - parts.iter().map(|part| part.cost).sum::<f64>();
    joined.cost = cost + own_bytes;
    Ok(Some(joined))
}

/// The branches, those that are nothing but a key in one group if one fragment can have them all.
fn keys_in_one_group<'made>(
    workshop: &mut Workshop<'_>,
    branches: &'made [Made],
) -> Result<Vec<Group<'made>>, TooMuchWork> {
    let keys = branches.iter().filter(|branch| branch.key_place.is_some());
    let key_count = keys.clone().count();
    let is_one_fragment = (2..=workshop.context.multisig().1).contains(&key_count);
    if !is_one_fragment {
        return Ok(branches
            .iter()
            .map(|branch| Group::of_branch(workshop, branch))
            .collect());
    }
    let chance: f64 = keys.clone().map(|branch| branch.chance).sum();
    let mut together = Group {
        frontier: GroupFrontier::Together(Frontier::new(chance, workshop.manner.thrift)),
        chance,
        key_places: Some(keys.filter_map(|branch| branch.key_place).collect()),
        halves: &[],
        uses: Uses::default(),
    };
    finish(workshop, &mut together)?;
    let others = branches.iter().filter(|branch| branch.key_place.is_none());
    let mut groups = alloc::vec![together];
    groups.extend(others.map(|branch| Group::of_branch(workshop, branch)));
    Ok(groups)
}

/// A group in the order of its weight, then of its age.
struct Ranked<'made> {
    group: Group<'made>,
    weight: f64,
    age: usize,
}

impl Ord for Ranked<'_> {
    /// The greatest one is the lightest, and the oldest.
    fn cmp(&self, other: &Self) -> Ordering {
        let by_weight = other.weight.total_cmp(&self.weight);
        by_weight.then(other.age.cmp(&self.age))
    }
}

impl PartialOrd for Ranked<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Ranked<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Ranked<'_> {}

/// The two lightest groups together, again and again (Huffman): what weighs the most is behind few others.
fn smallest_first<'made>(
    workshop: &mut Workshop<'_>,
    target: &mut Frontier,
    branches: Vec<Group<'made>>,
    weigh: impl Fn(&Group<'made>) -> f64,
) -> Result<(), TooMuchWork> {
    let mut age = branches.len();
    let mut waiting: BinaryHeap<Ranked<'made>> = BinaryHeap::with_capacity(branches.len());
    for (rank, group) in branches.into_iter().enumerate() {
        let weight = weigh(&group);
        waiting.push(Ranked {
            group,
            weight,
            age: rank,
        });
    }
    while let Some(second) = waiting.pop() {
        let Some(first) = waiting.pop() else {
            keep_whole(target, &second.group);
            break;
        };
        let group = put_together(workshop, &first.group, &second.group)?;
        let weight = first.weight + second.weight;
        waiting.push(Ranked { group, weight, age });
        age += 1;
    }
    Ok(())
}
