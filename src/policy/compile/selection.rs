// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The best way to put many parts side by side, one of them on the stack and the others beside it, as `thresh`, `or_b` and `and_b` do.
//!
//! What such a list costs is the sum of what its parts cost, so each part is chosen by itself. What is best depends on how often the whole
//! list is left unsatisfied, which is not known yet. There are few best choices though, each one for a range of that number: they are found
//! by looking between two that are known for one that beats both.

use alloc::vec;
use alloc::vec::Vec;

use super::candidate::Candidate;
use super::workshop::{TooMuchWork, Workshop};

/// What a part of the list may be.
pub(super) struct Options<'made> {
    /// Its scripts that may be the first of the list.
    pub(super) first: Vec<&'made Candidate>,
    /// Its scripts that may be beside the first.
    pub(super) beside: Vec<&'made Candidate>,
    /// How often it is left unsatisfied while the whole list is satisfied.
    pub(super) unsatisfied_chance: f64,
}

/// One choice for each part.
#[derive(Clone)]
pub(super) struct Selection<'made> {
    /// The one that is first, then the others in their order.
    pub(super) parts: Vec<&'made Candidate>,
    pub(super) cost: f64,
    pub(super) unsatisfied_bytes: f64,
}

/// More choices than any policy was seen to have.
const MAX_SELECTIONS: usize = 16;
/// Two costs closer than this are the same: what is left of the rounding of sums.
const ROUNDING: f64 = 1e-9;
/// The lightest of `candidates` for a part that is left unsatisfied with this `chance`, the first one when several are, and its weight.
fn lightest<'made>(
    candidates: &[&'made Candidate],
    chance: f64,
) -> Option<(&'made Candidate, f64)> {
    let mut lightest: Option<(&Candidate, f64)> = None;
    for candidate in candidates {
        let weight = candidate.cost_at(chance);
        if lightest.is_none_or(|(_, least)| weight < least) {
            lightest = Some((candidate, weight));
        }
    }
    lightest
}

impl<'made> Selection<'made> {
    pub(super) fn weight(&self, unsatisfied_chance: f64) -> f64 {
        self.cost + unsatisfied_chance * self.unsatisfied_bytes
    }

    /// The lightest choice for a list that is left unsatisfied with this `chance`; `None` when no part can be first with all the others beside it.
    fn lightest(options: &[Options<'made>], chance: f64) -> Option<Selection<'made>> {
        let mut parts: Vec<Option<&Candidate>> = Vec::with_capacity(options.len());
        let mut best_first: Option<(usize, &Candidate, f64)> = None;
        let mut stays_first = None;
        for (place, option) in options.iter().enumerate() {
            let own_chance = chance + option.unsatisfied_chance;
            let first = lightest(&option.first, own_chance);
            let beside = lightest(&option.beside, own_chance);
            parts.push(beside.map(|(candidate, _)| candidate));
            let Some((_, beside_weight)) = beside else {
                if stays_first.is_some() {
                    return None;
                }
                stays_first = Some((place, first?.0));
                continue;
            };
            let Some((candidate, weight)) = first else {
                continue;
            };
            let more = weight - beside_weight;
            if best_first.is_none_or(|(_, _, least)| more < least) {
                best_first = Some((place, candidate, more));
            }
        }
        let best_first = best_first.map(|(place, candidate, _)| (place, candidate));
        let (first_place, first) = stays_first.or(best_first)?;
        *parts.get_mut(first_place)? = Some(first);
        let parts: Vec<&Candidate> = parts.into_iter().collect::<Option<_>>()?;
        Selection::of_parts(options, parts, first_place)
    }

    fn of_parts(
        options: &[Options<'made>],
        mut parts: Vec<&'made Candidate>,
        first_place: usize,
    ) -> Option<Selection<'made>> {
        let (mut cost, mut unsatisfied_bytes) = (0.0, 0.0);
        for (part, option) in parts.iter().zip(options) {
            cost += part.cost + option.unsatisfied_chance * part.unsatisfied_bytes;
            unsatisfied_bytes += part.unsatisfied_bytes;
        }
        // The first one goes in front, and those before it one place further.
        parts.get_mut(..=first_place)?.rotate_right(1);
        Some(Selection {
            parts,
            cost,
            unsatisfied_bytes,
        })
    }
}

/// The choices of which one is the best, for a list that is left unsatisfied up to `most_unsatisfied` of the times.
pub(super) fn selections<'made>(
    workshop: &mut Workshop<'_>,
    options: &[Options<'made>],
    most_unsatisfied: f64,
) -> Result<Vec<Selection<'made>>, TooMuchWork> {
    let work: usize = options
        .iter()
        .map(|option| option.first.len() + option.beside.len())
        .sum();
    let mut find = |chance: f64| {
        workshop.count_work(work)?;
        Ok(Selection::lightest(options, chance))
    };
    let ends = (find(0.0)?, find(most_unsatisfied)?);
    let (Some(never), Some(most_often)) = ends else {
        return Ok(Vec::new());
    };
    let mut found = vec![never.clone()];
    let mut ranges = vec![(never, most_often)];
    while let Some((rarely, often)) = ranges.pop() {
        let fewer_bytes = rarely.unsatisfied_bytes - often.unsatisfied_bytes;
        if fewer_bytes <= ROUNDING {
            continue;
        }
        if found.len() + ranges.len() >= MAX_SELECTIONS {
            found.push(often);
            continue;
        }
        let as_good = (often.cost - rarely.cost) / fewer_bytes;
        let least = rarely.weight(as_good) - ROUNDING;
        let between = find(as_good.clamp(0.0, most_unsatisfied))?;
        match between.filter(|between| between.weight(as_good) < least) {
            Some(between) => {
                ranges.push((between.clone(), often));
                ranges.push((rarely, between));
            }
            None => found.push(often),
        }
    }
    Ok(found)
}
