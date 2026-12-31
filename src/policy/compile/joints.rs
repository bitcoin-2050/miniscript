// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The scripts of a part of a policy from those of the parts below it: alone, all of them, or some of them. `branches` is for one of them.

use alloc::vec::Vec;

use super::branches::{ASKED_FIRST_EXACTLY, BRANCH_TYPES, any_of};
use super::candidate::{Candidate, Frontier, Thrift};
use super::plan::{Request, Task};
use super::selection::{Options, selections};
use super::workshop::{Recipe, TooMuchWork, Workshop};
use crate::number::as_number;
use crate::{Fragment, Kind, ScriptContext};

/// Two sides of conditions that are satisfied together: one that may be left unsatisfied by itself, and all the others.
pub(super) struct Half {
    pub(super) first: Vec<Candidate>,
    /// The scripts of the others, for each of [`BRANCH_TYPES`].
    pub(super) rest: [Vec<Candidate>; BRANCH_TYPES.len()],
}

/// What is known of a part of the policy once its scripts are found.
pub(super) struct Made {
    pub(super) frontier: Frontier,
    pub(super) chance: f64,
    /// See [`Task::separation`].
    pub(super) separation: u32,
    /// Where its key is, for a part that is a key and nothing else.
    pub(super) key_place: Option<u32>,
    /// The ways to cut it in two, for a part that asks for several conditions together.
    pub(super) halves: Vec<Half>,
}

/// The scripts of `task`, from those of the parts directly below it.
pub(super) fn make(
    workshop: &mut Workshop<'_>,
    task: &Task,
    parts: &[Made],
) -> Result<Made, TooMuchWork> {
    let mut made = Made {
        frontier: Frontier::new(task.chance, workshop.manner.thrift),
        chance: task.chance,
        separation: task.separation,
        key_place: None,
        halves: Vec::new(),
    };
    match task.request {
        Request::Alone {
            fragment,
            number,
            place,
        } => {
            made.key_place = (fragment == Fragment::Key).then_some(place);
            alone(workshop, &mut made, fragment, number, place)?;
        }
        Request::AllOf => all_of(workshop, &mut made, parts)?,
        Request::AnyOf => any_of(workshop, &mut made.frontier, parts)?,
        Request::Several(needed) => several(workshop, &mut made, parts, needed)?,
    }
    workshop.wrap(&mut made.frontier, task.chance)?;
    Ok(made)
}

fn alone(
    workshop: &mut Workshop<'_>,
    made: &mut Made,
    condition: Fragment,
    number: u32,
    place: u32,
) -> Result<(), TooMuchWork> {
    let hidden_key = (condition == Fragment::Key).then_some(Fragment::KeyHash);
    for fragment in [Some(condition), hidden_key].into_iter().flatten() {
        let shape = workshop.shape_alone(fragment, number, &[place]);
        let recipe = Recipe::Alone { fragment, place };
        workshop.add_alone(&mut made.frontier, shape, made.chance, recipe)?;
    }
    Ok(())
}

/// `needed` of these keys, for a list that is not longer than one fragment allows.
pub(super) fn keys_together(
    workshop: &mut Workshop<'_>,
    target: &mut Frontier,
    chance: f64,
    needed: u32,
    key_places: &[u32],
) -> Result<(), TooMuchWork> {
    let (fragment, max_keys) = workshop.context.multisig();
    if key_places.len() > max_keys {
        return Ok(());
    }
    workshop.count_work(key_places.len())?;
    let (first, count) = workshop.add_list(key_places.iter().copied());
    let shape = workshop.shape_alone(fragment, needed, key_places);
    let recipe = Recipe::Several {
        fragment,
        needed,
        first,
        count,
    };
    workshop.add_alone(target, shape, chance, recipe)
}

/// The keys of `parts` when each of them is one.
fn only_keys(parts: &[Made]) -> Option<Vec<u32>> {
    parts.iter().map(|part| part.key_place).collect()
}

fn several(
    workshop: &mut Workshop<'_>,
    made: &mut Made,
    parts: &[Made],
    needed: u32,
) -> Result<(), TooMuchWork> {
    if let Some(key_places) = only_keys(parts) {
        keys_together(
            workshop,
            &mut made.frontier,
            made.chance,
            needed,
            &key_places,
        )?;
    }
    let on_the_stack = workshop.unsatisfiable(kind!("Bdu"));
    let beside_it = workshop.unsatisfiable(kind!("Wdu"));
    let options: Vec<Options<'_>> = parts
        .iter()
        .map(|part| Options {
            first: part.frontier.having(on_the_stack).collect(),
            beside: part.frontier.having(beside_it).collect(),
            unsatisfied_chance: made.chance - part.chance,
        })
        .collect();
    for selection in selections(workshop, &options, 1.0 - made.chance)? {
        workshop.join_several(&mut made.frontier, needed, &selection)?;
    }
    Ok(())
}

/// Conditions that are satisfied one after the other, by `and_v`.
#[derive(Clone)]
struct Chain {
    /// Every one of them verified.
    verified: Frontier,
    /// The last one left as it is.
    ended: Frontier,
}

impl Chain {
    /// Nothing yet, for a part of the policy that is satisfied with this `chance`.
    fn new(chance: f64, thrift: Thrift) -> Chain {
        Chain {
            verified: Frontier::never_alone_unsatisfied(chance, thrift),
            ended: Frontier::never_alone_unsatisfied(chance, thrift),
        }
    }

    /// Nothing yet, for the same part of the policy.
    fn emptied(&self) -> Chain {
        Chain {
            verified: self.verified.emptied(),
            ended: self.ended.emptied(),
        }
    }

    /// The scripts of one part, for a place where it is always satisfied.
    fn of_part(part: &Made, thrift: Thrift) -> Chain {
        let mut chain = Chain::new(part.chance, thrift);
        for candidate in part.frontier.candidates() {
            if candidate.kind.has(kind!("W")) {
                continue;
            }
            let satisfied = Candidate {
                kind: candidate.kind.without(kind!("de")),
                unsatisfied_bytes: 0.0,
                ..*candidate
            };
            let targets = [
                Some(&mut chain.ended),
                satisfied
                    .kind
                    .has(kind!("V"))
                    .then_some(&mut chain.verified),
            ];
            for target in targets.into_iter().flatten() {
                if target.wants(&satisfied) {
                    target.keep(satisfied);
                }
            }
        }
        chain
    }

    /// Those of `self`, then those of `after`, in this order or in the other.
    fn with(&self, workshop: &mut Workshop<'_>, after: &Chain) -> Result<Chain, TooMuchWork> {
        let mut both = self.emptied();
        join_in_turn(
            workshop,
            &mut both.verified,
            &self.verified,
            &after.verified,
        )?;
        join_in_turn(
            workshop,
            &mut both.verified,
            &after.verified,
            &self.verified,
        )?;
        join_in_turn(workshop, &mut both.ended, &self.verified, &after.ended)?;
        join_in_turn(workshop, &mut both.ended, &after.verified, &self.ended)?;
        Ok(both)
    }
}

/// Every `and_v` of one of `first` and one of `second`.
fn join_in_turn(
    workshop: &mut Workshop<'_>,
    target: &mut Frontier,
    first: &Frontier,
    second: &Frontier,
) -> Result<(), TooMuchWork> {
    for verified in first.candidates() {
        for ended in second.candidates() {
            workshop.join_both(target, Fragment::AndV, verified, ended)?;
        }
    }
    Ok(())
}

fn all_of(workshop: &mut Workshop<'_>, made: &mut Made, parts: &[Made]) -> Result<(), TooMuchWork> {
    let links: Vec<Chain> = parts
        .iter()
        .map(|part| Chain::of_part(part, workshop.manner.thrift))
        .collect();
    let (before_each, whole) = chains_before(workshop, &links)?;
    for candidate in whole.iter().flat_map(|whole| whole.ended.candidates()) {
        if made.frontier.wants(candidate) {
            made.frontier.keep(*candidate);
        }
    }
    let key_places = only_keys(parts);
    let is_never_unsatisfied = made.chance >= 1.0;
    // What is always satisfied never needs a script that may not be. An output script of its own needs a `multi` all the same: nothing else
    // that asks for several keys is relayed.
    if is_never_unsatisfied && workshop.context != ScriptContext::Bare {
        return Ok(());
    }
    if let Some(key_places) = key_places {
        let needed = as_number(key_places.len());
        keys_together(
            workshop,
            &mut made.frontier,
            made.chance,
            needed,
            &key_places,
        )?;
    }
    all_beside(workshop, made, parts)?;
    let asked_first = workshop.unsatisfiable(kind!("Bdu"));
    let after_each = chains_after(workshop, &links)?;
    for ((part, before), after) in parts.iter().zip(before_each).zip(after_each) {
        let rest = match (before, after) {
            (Some(before), Some(after)) => before.with(workshop, &after)?.ended,
            (Some(only), None) | (None, Some(only)) => only.ended,
            (None, None) => continue,
        };
        let first = part.frontier.best_for(asked_first, ASKED_FIRST_EXACTLY);
        for one in &first {
            for others in rest.having(kind!("B")) {
                workshop.join_and_n(&mut made.frontier, one, others)?;
            }
        }
        let rest = BRANCH_TYPES
            .map(|branch_type| rest.best_for(branch_type, branch_type | kind!("zofsmk")));
        made.halves.push(Half { first, rest });
    }
    Ok(())
}

/// For each link, the chain of all those before it, `None` for the first one; then the chain of them all.
fn chains_before(
    workshop: &mut Workshop<'_>,
    links: &[Chain],
) -> Result<(Vec<Option<Chain>>, Option<Chain>), TooMuchWork> {
    let mut before_each = Vec::with_capacity(links.len());
    let mut chain: Option<Chain> = None;
    for link in links {
        let longer = match &chain {
            Some(chain) => chain.with(workshop, link)?,
            None => link.clone(),
        };
        before_each.push(chain.replace(longer));
    }
    Ok((before_each, chain))
}

/// For each link, the chain of all those after it, `None` for the last one.
fn chains_after(
    workshop: &mut Workshop<'_>,
    links: &[Chain],
) -> Result<Vec<Option<Chain>>, TooMuchWork> {
    let mut after_each = Vec::with_capacity(links.len());
    let mut chain: Option<Chain> = None;
    for link in links.iter().rev() {
        let longer = match &chain {
            Some(chain) => link.with(workshop, chain)?,
            None => link.clone(),
        };
        after_each.push(chain.replace(longer));
    }
    after_each.reverse();
    Ok(after_each)
}

/// `and_b` over all the parts, which all may be left unsatisfied.
fn all_beside(
    workshop: &mut Workshop<'_>,
    made: &mut Made,
    parts: &[Made],
) -> Result<(), TooMuchWork> {
    let on_the_stack = workshop.unsatisfiable(kind!("Bd"));
    let beside_it = workshop.unsatisfiable(kind!("Wd"));
    let options: Vec<Options<'_>> = parts
        .iter()
        .map(|part| Options {
            first: part.frontier.having(on_the_stack).collect(),
            beside: part.frontier.having(beside_it).collect(),
            unsatisfied_chance: 0.0,
        })
        .collect();
    for selection in selections(workshop, &options, 1.0 - made.chance)? {
        let mut in_order = selection.parts.into_iter();
        let mut joined = in_order.next().copied();
        for beside in in_order {
            let mut both = Frontier::new(made.chance, workshop.manner.thrift);
            if let Some(before) = joined {
                workshop.join_both(&mut both, Fragment::AndB, &before, beside)?;
            }
            joined = both.candidates().next().copied();
        }
        if let Some(whole) = joined.filter(|whole| made.frontier.wants(whole)) {
            made.frontier.keep(whole);
        }
    }
    Ok(())
}
