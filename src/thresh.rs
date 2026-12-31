// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What `thresh` costs at most, whichever of its parts are satisfied.
//!
//! There are more ways to choose `k` parts among `n` than can be counted, and a stranger may write a script of a hundred thousand parts. Most
//! of them never need to be compared: the dearest choice takes the parts where the difference between satisfied and not is the largest. The
//! differences are kept in two heaps, those that are chosen and the others, so the work grows with the number of parts and hardly more.

use alloc::collections::BinaryHeap;
use alloc::vec::Vec;
use core::cmp::Reverse;

use crate::costs::{Effect, Most, Runs};

#[cfg(test)]
std::thread_local! {
    /// How many parts this thread moved from one heap to the other.
    static MOVED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// How many parts may be satisfied.
#[derive(Clone, Copy)]
struct Range {
    least: usize,
    most: usize,
}

impl Range {
    const NONE: Range = Range { least: 0, most: 0 };

    /// With one more part, which has these ways.
    fn with(self, can_be_satisfied: bool, can_be_dissatisfied: bool) -> Range {
        Range {
            least: self.least + usize::from(!can_be_dissatisfied),
            most: self.most + usize::from(can_be_satisfied),
        }
    }
}

/// `difference` as many times as `count`.
fn times(difference: i64, count: usize) -> i64 {
    difference.saturating_mul(i64::try_from(count).unwrap_or(i64::MAX))
}

/// As many moves more from a heap to the other.
#[cfg(test)]
fn count_moves(count: usize) {
    MOVED.set(MOVED.get() + count);
}

/// Only the tests count the moves.
#[cfg(not(test))]
const fn count_moves(_count: usize) {}

/// How much more each part costs satisfied than not, for those that may be both, and which of them are chosen.
enum Differences {
    /// All the same so far, as in a `thresh` of keys: which ones are chosen changes nothing, and only how many are is kept.
    Alike {
        difference: i64,
        count: usize,
        chosen_count: usize,
    },
    /// The chosen ones, all larger than the others.
    Apart {
        chosen: BinaryHeap<Reverse<i64>>,
        others: BinaryHeap<i64>,
    },
}

impl Differences {
    const NONE: Differences = Differences::Alike {
        difference: 0,
        count: 0,
        chosen_count: 0,
    };

    /// Each difference in its heap, when one comes that is not like the others.
    fn set_apart(&mut self) {
        let Differences::Alike {
            difference,
            count,
            chosen_count,
        } = *self
        else {
            return;
        };
        count_moves(count);
        let chosen = core::iter::repeat_n(Reverse(difference), chosen_count);
        let others = core::iter::repeat_n(difference, count - chosen_count);
        *self = Differences::Apart {
            chosen: chosen.collect(),
            others: others.collect(),
        };
    }

    /// One more part, and as many chosen as before. Gives how much more the chosen ones cost together.
    fn add(&mut self, added: i64) -> i64 {
        if let Differences::Alike {
            difference, count, ..
        } = self
            && (*count == 0 || *difference == added)
        {
            *difference = added;
            *count += 1;
            return 0;
        }
        self.set_apart();
        let Differences::Apart { chosen, others } = self else {
            return 0;
        };
        count_moves(1);
        chosen.push(Reverse(added));
        let least = chosen.pop().map_or(added, |Reverse(least)| least);
        others.push(least);
        added - least
    }

    /// As many chosen as `wanted`, the largest ones. Gives how much more the chosen ones cost together.
    fn choose(&mut self, wanted: usize) -> i64 {
        match self {
            Differences::Alike {
                difference,
                count,
                chosen_count,
            } => {
                let before = core::mem::replace(chosen_count, wanted.min(*count));
                times(*difference, *chosen_count) - times(*difference, before)
            }
            Differences::Apart { chosen, others } => {
                let mut change = 0;
                while chosen.len() > wanted
                    && let Some(Reverse(left)) = chosen.pop()
                {
                    count_moves(1);
                    change -= left;
                    others.push(left);
                }
                while chosen.len() < wanted
                    && let Some(taken) = others.pop()
                {
                    count_moves(1);
                    change += taken;
                    chosen.push(Reverse(taken));
                }
                change
            }
        }
    }
}

/// The dearest choice of parts, for any number of satisfied ones, while parts are added.
struct Choice {
    /// How many may be satisfied.
    range: Range,
    /// Whether a part has no way at all.
    is_impossible: bool,
    /// What the parts cost with the chosen ones satisfied.
    sum: i64,
    differences: Differences,
    /// How many of the differences are above 0.
    dearer_count: usize,
}

impl Choice {
    const fn new() -> Choice {
        Choice {
            range: Range::NONE,
            is_impossible: false,
            sum: 0,
            differences: Differences::NONE,
            dearer_count: 0,
        }
    }

    /// A part, from what it costs satisfied and not.
    fn add(&mut self, part: (Most, Most)) {
        let (Most(satisfied), Most(dissatisfied)) = part;
        self.range = self.range.with(satisfied.is_some(), dissatisfied.is_some());
        match (satisfied, dissatisfied) {
            (None, None) => self.is_impossible = true,
            (Some(only), None) | (None, Some(only)) => self.sum += only,
            (Some(satisfied), Some(dissatisfied)) => {
                let difference = satisfied - dissatisfied;
                self.dearer_count += usize::from(difference > 0);
                self.sum += dissatisfied + self.differences.add(difference);
            }
        }
    }

    /// The most that the parts cost with `satisfied` of them satisfied.
    fn dearest(&mut self, satisfied: usize) -> Most {
        let is_possible = (self.range.least..=self.range.most).contains(&satisfied);
        if self.is_impossible || !is_possible {
            return Most(None);
        }
        self.sum += self.differences.choose(satisfied - self.range.least);
        Most(Some(self.sum))
    }

    /// The same, with as many satisfied as costs the most from `least` to `most`.
    fn dearest_between(&mut self, least: usize, most: usize) -> Most {
        let (least, most) = (least.max(self.range.least), most.min(self.range.most));
        if least > most {
            return Most(None);
        }
        let dearest = self.range.least + self.dearer_count;
        self.dearest(dearest.clamp(least, most))
    }
}

/// The most that parts cost with `satisfied_count` of them satisfied, from what each one costs satisfied and not.
pub(crate) fn dearest_choice(
    parts: impl Iterator<Item = (Most, Most)>,
    satisfied_count: usize,
) -> Most {
    let mut choice = Choice::new();
    for part in parts {
        choice.add(part);
    }
    choice.dearest(satisfied_count)
}

/// The same for the stack, where what a part costs depends on those after it: they run one after the other, and each result is added to the
/// sum of those before.
pub(crate) fn dearest_run(parts: &[(Runs, Runs)], satisfied_count: usize) -> Runs {
    let mut range = Range::NONE;
    let mut ranges_before = Vec::with_capacity(parts.len());
    for (satisfied, dissatisfied) in parts {
        ranges_before.push(range);
        range = range.with(satisfied.0.is_some(), dissatisfied.0.is_some());
    }
    // From the last one: what a part puts on the stack adds to what those after it take.
    let mut after = Choice::new();
    let mut highest = Most(None);
    for (place, (part, before)) in parts.iter().zip(ranges_before).enumerate().rev() {
        // `OP_ADD` takes one element after each part but the first.
        let joined = i64::from(place > 0);
        for (own_count, runs) in [(0, part.1), (1, part.0)] {
            let most = satisfied_count.checked_sub(own_count + before.least);
            let (Some(run), Some(most)) = (runs.0, most) else {
                continue;
            };
            let least = satisfied_count.saturating_sub(own_count + before.most);
            let above = Most(Some(run.highest + joined));
            highest = highest | (above + after.dearest_between(least, most));
        }
        let taken_by = |runs: Runs| Most(runs.0.map(|run| run.taken + joined));
        after.add((taken_by(part.0), taken_by(part.1)));
    }
    let effect = after.dearest(satisfied_count).0.zip(highest.0);
    Runs(effect.map(|both| Effect {
        taken: both.0,
        highest: both.1,
    }))
}

#[cfg(test)]
mod tests {
    use std::vec;

    use super::*;

    const PART_COUNT: usize = 9;
    const TRIAL_COUNT: usize = 3_000;
    const IMPOSSIBLE: Runs = Runs(None);

    /// Always the same numbers, from 0 to `bound`.
    fn numbers() -> impl FnMut(i64) -> i64 {
        let mut state = 88_172_645_463_325_252_u64;
        move |bound| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            i64::try_from(state >> 33).unwrap() % (bound + 1)
        }
    }

    /// Parts of which one in eight cannot be satisfied, and one in eight cannot be dissatisfied.
    fn parts(count: usize, mut number: impl FnMut(i64) -> i64) -> Vec<(Runs, Runs)> {
        let mut run = || {
            let taken = number(6) - 2;
            let highest = number(5).max(taken).max(0);
            let effect = Effect { taken, highest };
            Runs((number(7) > 0).then_some(effect))
        };
        (0..count).map(|_| (run(), run())).collect()
    }

    /// Every count of satisfied parts, one part after the other: what is true by definition, and takes as many steps as there are pairs.
    fn by_every_count(parts: &[(Runs, Runs)]) -> Vec<Runs> {
        let join = |place: usize| {
            let taken = i64::from(place > 0);
            let highest = taken;
            Runs(Some(Effect { taken, highest }))
        };
        let mut best = vec![join(0)];
        for (place, (satisfied, dissatisfied)) in parts.iter().enumerate() {
            let mut next = vec![IMPOSSIBLE; best.len() + 1];
            for (count, before) in best.iter().enumerate() {
                next[count] = next[count] | (*before + *dissatisfied + join(place));
                next[count + 1] = next[count + 1] | (*before + *satisfied + join(place));
            }
            best = next;
        }
        best
    }

    #[test]
    fn passing_the_dearest_run_is_the_one_that_every_count_gives() {
        let mut number = numbers();
        let mut possible_count = 0;
        for _ in 0..TRIAL_COUNT {
            let count = usize::try_from(number(8)).unwrap() + 1;
            let parts = parts(count, &mut number);
            for (satisfied_count, wanted) in by_every_count(&parts).into_iter().enumerate() {
                assert_eq!(dearest_run(&parts, satisfied_count), wanted, "{parts:?}");
                possible_count += usize::from(wanted.0.is_some());
            }
        }
        assert!(possible_count > TRIAL_COUNT, "{possible_count}");
    }

    /// More satisfied parts than there are, or than can be; and a part that has no way at all.
    #[test]
    fn breaking_a_count_that_no_choice_has_costs_nothing_and_is_told() {
        let free = Runs(Some(Effect {
            taken: 0,
            highest: 0,
        }));
        let never_satisfied = (IMPOSSIBLE, free);
        let always_satisfied = (free, IMPOSSIBLE);

        assert_eq!(dearest_run(&[never_satisfied; 3], 1), IMPOSSIBLE);
        assert_eq!(dearest_run(&[always_satisfied; 3], 2), IMPOSSIBLE);
        assert_eq!(dearest_run(&[(free, free); 3], 4), IMPOSSIBLE);
        let no_way = [(IMPOSSIBLE, IMPOSSIBLE), (free, free)];
        assert_eq!(dearest_run(&no_way, 1), IMPOSSIBLE);
        assert_eq!(
            dearest_choice([(Most(Some(1)), Most(None))].into_iter(), 0),
            Most(None)
        );
    }

    /// The order of the parts changes how high the stack goes, never what the witness costs.
    #[test]
    fn neutral_the_order_of_the_parts_does_not_change_the_sum() {
        let mut number = numbers();
        for _ in 0..TRIAL_COUNT {
            let mut reversed = parts(PART_COUNT, &mut number);
            let taken = |runs: Runs| Most(runs.0.map(|run| run.taken));
            let sum = |parts: &[(Runs, Runs)]| {
                let ways = parts.iter().map(|part| (taken(part.0), taken(part.1)));
                dearest_choice(ways, PART_COUNT / 2)
            };
            let before = sum(&reversed);
            reversed.reverse();
            assert_eq!(sum(&reversed), before);
        }
    }

    /// Satisfied taken for dissatisfied: as many less chosen gives the same.
    #[test]
    fn inverse_choosing_the_others_is_choosing_the_rest() {
        let mut number = numbers();
        for _ in 0..TRIAL_COUNT {
            let parts = parts(PART_COUNT, &mut number);
            let swapped: Vec<(Runs, Runs)> = parts.iter().map(|part| (part.1, part.0)).collect();
            for count in 0..=PART_COUNT {
                let rest = PART_COUNT - count;
                assert_eq!(dearest_run(&parts, count), dearest_run(&swapped, rest));
            }
        }
    }

    /// A `thresh` of keys: every part costs as much more satisfied than not, so no heap is filled, whatever the count.
    #[test]
    fn derived_parts_that_are_alike_are_counted_and_never_moved() {
        const MANY: usize = 1_000;
        let run = |taken: i64| {
            let highest = taken.max(0);
            Runs(Some(Effect { taken, highest }))
        };
        let alike = vec![(run(1), run(0)); MANY];
        let mut one_apart = alike.clone();
        one_apart[MANY / 2] = (run(3), run(0));
        let before = MOVED.get();

        for satisfied_count in 0..=MANY {
            let wanted = i64::try_from(MANY - 1 + satisfied_count).unwrap();
            let found = dearest_run(&alike, satisfied_count).0.unwrap();
            assert_eq!(found.taken, wanted);
        }
        assert_eq!(MOVED.get(), before);
        dearest_run(&one_apart, MANY / 2);
        assert!(MOVED.get() > before);
    }

    /// A hundred thousand parts: a few moves for each, where every count of satisfied parts would take five billion steps.
    #[test]
    fn derived_the_work_grows_with_the_parts_and_no_faster() {
        const MANY: usize = 100_000;
        let parts = parts(MANY, numbers());
        for satisfied_count in [MANY / 4, MANY / 2, MANY * 3 / 4] {
            let before = MOVED.get();
            dearest_run(&parts, satisfied_count);
            let moved = MOVED.get() - before;
            assert!(moved < 8 * MANY, "{moved}");
        }
    }
}
