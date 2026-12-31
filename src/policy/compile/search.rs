// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The cheapest script that is small enough, for a policy whose cheapest script is not.
//!
//! What may be too large in a script is given a price, that its cost then has on top: the higher the price, the smaller the script that costs the
//! least. The lowest price at which it is small enough is found in a few steps. Of two scripts, one too large and the other small enough, the
//! price at which both cost the same is the next one to try: either a third script costs less there, and takes the place of one of the two, or
//! no price between theirs gives another script.
//!
//! Scripts that are written in different ways become small enough at different prices, and the way that does so first is not always the cheapest.
//! So the price is looked for apart for each [`Outline`], as long as one of its scripts may still cost less than the best known.

use alloc::vec::Vec;

use super::candidate::Candidate;
use super::plan::Task;
use super::workshop::{Manner, Outline, Scale, Surcharge, Workshop};
use super::{Compilation, CompileError, Compiled, Pass, keep_the_cheaper};
use crate::ScriptContext;
use crate::limits::MAX_OPERATIONS;
use crate::number::as_number;

/// What may be too large in a script: its operations, its bytes, or both.
const SCALES: [Scale; 3] = [
    Scale {
        per_operation: 1.0,
        per_script_byte: 0.0,
    },
    Scale {
        per_operation: 0.0,
        per_script_byte: 1.0,
    },
    Scale {
        per_operation: 1.0,
        per_script_byte: 1.0,
    },
];
/// The highest price: an operation then costs as much as a signature.
const HIGHEST_PRICE: f64 = 72.0;
/// A script that costs less by no more than this is not worth another price.
const LEAST_GAIN: f64 = 0.1;
/// Two prices closer than this give the same scripts.
const SAME_PRICE: f64 = 1e-6;
/// A script that costs less than the two around it by no more than this, at the price at which both cost the same, takes the place of neither.
const SAME_COST_AT_A_PRICE: f64 = 0.01;

impl<Key: Ord + Clone> Compilation<'_, Key> {
    /// Looks for the lowest prices at which scripts are small enough, and keeps in `best` the cheapest of all those that are.
    pub(super) fn search(
        &mut self,
        tasks: &[Task],
        manner: Manner,
        best: &mut Option<Compiled<Key>>,
    ) -> Result<(), CompileError> {
        for scale in SCALES {
            let mut sightings = Sightings::new(manner, scale);
            self.look_at(tasks, 0.0, &mut sightings, best)?;
            self.look_at(tasks, HIGHEST_PRICE, &mut sightings, best)?;
            if !sightings.is_highest_price_enough() {
                continue;
            }
            let ends = sightings.clone();
            self.search_between(tasks, &mut sightings, best)?;
            if scale.per_script_byte > 0.0 {
                self.search_among_large_ones(tasks, ends, best)?;
            }
            return Ok(());
        }
        Ok(())
    }

    /// The same between the same `ends`, with the scripts for the whole policy that have too many bytes.
    ///
    /// Left aside, they hide none that is just small enough. But then a script that is dear and small passes for the lightest at a price that is
    /// too low, and the prices around are never tried: seen, they tell that it is too low.
    fn search_among_large_ones(
        &mut self,
        tasks: &[Task],
        ends: Sightings,
        best: &mut Option<Compiled<Key>>,
    ) -> Result<(), CompileError> {
        let mut sightings = Sightings {
            are_large_wholes_seen: true,
            ..ends
        };
        self.search_between(tasks, &mut sightings, best)
    }

    fn search_between(
        &mut self,
        tasks: &[Task],
        sightings: &mut Sightings,
        best: &mut Option<Compiled<Key>>,
    ) -> Result<(), CompileError> {
        for _ in 0..sightings.manner.max_prices {
            let Some(step) = sightings.next_step(cost_of(best.as_ref())) else {
                break;
            };
            self.look_at(tasks, step.price, sightings, best)?;
            sightings.settle(&step);
        }
        Ok(())
    }

    /// Adds to `sightings` the lightest scripts at this price.
    fn look_at(
        &mut self,
        tasks: &[Task],
        price: f64,
        sightings: &mut Sightings,
        best: &mut Option<Compiled<Key>>,
    ) -> Result<(), CompileError> {
        let is_free = price <= 0.0;
        let pass = Pass {
            manner: sightings.manner,
            surcharge: Surcharge {
                scale: sightings.scale,
                price,
            },
            are_large_wholes_seen: sightings.are_large_wholes_seen,
            // How large the scripts are when their size costs nothing is where the search starts from.
            max_script_bytes: if is_free {
                usize::MAX
            } else {
                self.context.max_script_bytes()
            },
        };
        let found = self.compile_at(tasks, &pass, cost_of(best.as_ref()))?;
        sightings.add(price, found.lightest);
        keep_the_cheaper(best, found.cheapest);
        Ok(())
    }
}

fn cost_of<Key>(best: Option<&Compiled<Key>>) -> f64 {
    best.map_or(f64::INFINITY, |(_, cost)| *cost)
}

/// The script that costs the least at one price, of those that have the same outline.
#[derive(Debug, Clone, Copy)]
pub(super) struct Lightest {
    /// `None` for the one that costs the least of all.
    pub(super) outline: Option<Outline>,
    /// Without what its weight costs.
    pub(super) cost: f64,
    pub(super) weight: f64,
    /// How much is over the limit, by the same scale; less than nothing for a script that has room left.
    pub(super) excess: f64,
    pub(super) is_small_enough: bool,
}

impl Lightest {
    /// The lightest of `candidates`, which are in the order of their costs at `surcharge`: that of all, then that of each outline.
    pub(super) fn of_each_outline(
        workshop: &Workshop<'_>,
        candidates: &[&Candidate],
        surcharge: Surcharge,
    ) -> Vec<Lightest> {
        let mut lightest: Vec<Lightest> = Vec::new();
        for candidate in candidates {
            let measured = Lightest::measured(workshop.context, candidate, surcharge);
            if lightest.is_empty() {
                lightest.push(measured);
            }
            let outline = Some(workshop.outline_of(candidate.recipe));
            if lightest.iter().all(|known| known.outline != outline) {
                lightest.push(Lightest {
                    outline,
                    ..measured
                });
            }
        }
        lightest
    }

    pub(super) fn measured(
        context: ScriptContext,
        candidate: &Candidate,
        surcharge: Surcharge,
    ) -> Lightest {
        let more_bytes =
            f64::from(candidate.script_bytes) - f64::from(as_number(context.max_script_bytes()));
        let more_operations = match context {
            ScriptContext::Bare | ScriptContext::Legacy | ScriptContext::WitnessV0 => {
                f64::from(candidate.operations) - f64::from(MAX_OPERATIONS)
            }
            // A leaf may have as many as it likes.
            ScriptContext::Tapscript => 0.0,
        };
        let scale = surcharge.scale;
        Lightest {
            outline: None,
            cost: candidate.cost_alone(surcharge.price),
            weight: candidate.weight,
            excess: scale.per_script_byte * more_bytes + scale.per_operation * more_operations,
            is_small_enough: more_bytes <= 0.0 && more_operations <= 0.0,
        }
    }

    fn cost_at(&self, price: f64) -> f64 {
        self.cost + price * self.weight
    }

    /// What a script that is small enough costs at least, whatever it is, when none costs less than this one at `price`.
    fn least_cost_within(&self, price: f64) -> f64 {
        self.cost + price * self.excess
    }
}

/// The lightest scripts at each price that was tried, the lowest price first.
#[derive(Clone)]
pub(super) struct Sightings {
    manner: Manner,
    scale: Scale,
    /// Whether the scripts for the whole policy that have too many bytes are looked at too.
    are_large_wholes_seen: bool,
    by_price: Vec<(f64, Vec<Lightest>)>,
    /// The outlines for which no other price gives a better script.
    settled: Vec<Option<Outline>>,
    /// The highest price at which every script was too large to be kept.
    too_low: f64,
}

/// The next price to try, and why.
pub(super) struct Step {
    pub(super) price: f64,
    pub(super) outline: Option<Outline>,
    /// What the two scripts around the price cost there.
    pub(super) cost_of_both: f64,
    /// How much less than the best known a script of this outline may cost, at most.
    pub(super) gain: f64,
}

/// A lightest script, and the price at which it was seen.
type Seen<'sightings> = (f64, &'sightings Lightest);

impl Sightings {
    pub(super) fn new(manner: Manner, scale: Scale) -> Sightings {
        Sightings {
            manner,
            scale,
            are_large_wholes_seen: false,
            by_price: Vec::new(),
            settled: Vec::new(),
            too_low: 0.0,
        }
    }

    pub(super) fn add(&mut self, price: f64, lightest: Vec<Lightest>) {
        if lightest.is_empty() {
            self.too_low = self.too_low.max(price);
            return;
        }
        let place = self.by_price.partition_point(|(known, _)| *known < price);
        self.by_price.insert(place, (price, lightest));
    }

    /// Gives up an outline when the price of this step gave no script of it that costs less than the two around.
    pub(super) fn settle(&mut self, step: &Step) {
        if step.price <= self.too_low {
            return;
        }
        let seen = self.with_outline(step.outline);
        let at_this_price = seen
            .iter()
            .find(|(price, _)| (price - step.price).abs() < SAME_PRICE);
        let is_lower = at_this_price.is_some_and(|(price, script)| {
            script.cost_at(*price) < step.cost_of_both - SAME_COST_AT_A_PRICE
        });
        if !is_lower {
            self.settled.push(step.outline);
        }
    }

    /// The script of this outline at each price that has one.
    fn with_outline(&self, outline: Option<Outline>) -> Vec<Seen<'_>> {
        let mut seen = Vec::with_capacity(self.by_price.len());
        for (price, lightest) in &self.by_price {
            let same = lightest.iter().find(|script| script.outline == outline);
            seen.extend(same.map(|script| (*price, script)));
        }
        seen
    }

    fn outlines(&self) -> Vec<Option<Outline>> {
        let mut outlines = Vec::new();
        for script in self.by_price.iter().flat_map(|(_, lightest)| lightest) {
            if !outlines.contains(&script.outline) {
                outlines.push(script.outline);
            }
        }
        outlines
    }

    /// The price that may gain the most over a script of this cost; `None` when no other price is worth trying.
    pub(super) fn next_step(&self, best_cost: f64) -> Option<Step> {
        let mut most_promising: Option<Step> = None;
        for outline in self.outlines() {
            if self.settled.contains(&outline) {
                continue;
            }
            let Some(step) = self.step_for(outline, best_cost) else {
                continue;
            };
            let known_gain = most_promising.as_ref().map_or(0.0, |known| known.gain);
            if step.gain > known_gain {
                most_promising = Some(step);
            }
        }
        most_promising
    }

    pub(super) fn step_for(&self, outline: Option<Outline>, best_cost: f64) -> Option<Step> {
        let seen = self.with_outline(outline);
        let least_costs = seen
            .iter()
            .map(|(price, script)| script.least_cost_within(*price));
        let gain = best_cost - least_costs.fold(f64::NEG_INFINITY, f64::max);
        if gain <= LEAST_GAIN {
            return None;
        }
        let ((low_price, too_large), (high_price, small_enough)) = self.around(&seen)?;
        let price = (small_enough.cost - too_large.cost) / (too_large.weight - small_enough.weight);
        let is_between = price > low_price + SAME_PRICE && price < high_price - SAME_PRICE;
        // Nothing is known between a price that gave no script at all and the next one: half of the way is as good as any other.
        let price = if price > self.too_low {
            price
        } else {
            f64::midpoint(self.too_low, high_price)
        };
        is_between.then(|| Step {
            price,
            outline,
            cost_of_both: too_large.cost_at(price),
            gain,
        })
    }

    /// The last of `seen` that is too large, and the first one after it that is small enough. When all are on one side, the lightest script of
    /// all stands on the other.
    fn around<'sightings>(
        &'sightings self,
        seen: &[Seen<'sightings>],
    ) -> Option<(Seen<'sightings>, Seen<'sightings>)> {
        let of_all = self.with_outline(None);
        let too_large = last_too_large(seen, f64::INFINITY);
        let lowest_price = too_large.map_or(f64::NEG_INFINITY, |(price, _)| price);
        let small_enough = first_small_enough(seen, lowest_price);
        let highest_price = small_enough.map_or(f64::INFINITY, |(price, _)| price);
        let too_large = too_large.or_else(|| last_too_large(&of_all, highest_price))?;
        let small_enough = small_enough.or_else(|| first_small_enough(&of_all, too_large.0))?;
        Some((too_large, small_enough))
    }

    /// Whether some script is small enough at the highest price that was tried.
    pub(super) fn is_highest_price_enough(&self) -> bool {
        let highest = self.by_price.last();
        highest.is_some_and(|(_, lightest)| lightest.iter().any(|script| script.is_small_enough))
    }
}

/// The last one that is too large, below this price.
fn last_too_large<'sightings>(
    seen: &[Seen<'sightings>],
    highest_price: f64,
) -> Option<Seen<'sightings>> {
    let is_one = |(price, script): &&Seen<'_>| !script.is_small_enough && *price < highest_price;
    seen.iter().rev().find(is_one).copied()
}

/// The first one that is small enough, above this price.
fn first_small_enough<'sightings>(
    seen: &[Seen<'sightings>],
    lowest_price: f64,
) -> Option<Seen<'sightings>> {
    let is_one = |(price, script): &&Seen<'_>| script.is_small_enough && *price > lowest_price;
    seen.iter().find(is_one).copied()
}
