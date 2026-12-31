// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The scripts that are compared for one part of a policy, without writing any of them, and the best ones that are kept.

use alloc::vec::Vec;

use crate::Kind;

/// One script for a part of a policy: what it does and what it costs, and how to write it again.
#[derive(Debug, Clone, Copy)]
pub(super) struct Candidate {
    pub(super) kind: Kind,
    /// The bytes of the script, and those of the witness that satisfies it as often as that happens; and the surcharge.
    pub(super) cost: f64,
    /// What a surcharge is paid for.
    pub(super) weight: f64,
    /// The bytes of the witness that does not satisfy it: they are paid for as often as another part is taken in its place.
    pub(super) unsatisfied_bytes: f64,
    pub(super) script_bytes: u32,
    /// The operations, with one for each key of the `multi` that run, in the branch that has the most.
    pub(super) operations: u32,
    /// How many of them are keys.
    pub(super) checked_keys: u32,
    /// Where the first of its conditions is in the policy.
    pub(super) place: u32,
    /// Where it is among the recipes.
    pub(super) recipe: u32,
}

/// The letters of a type that a script never needs to have: which kinds of locks it has depends on the policy alone.
const TOLD_BY_THE_POLICY: Kind = Kind::from_letters("ghij");

/// Which scripts are kept for a part that is satisfied in every spending: the whole policy, and what an `and` of the whole policy asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Thrift {
    /// The cheapest.
    Cost,
    /// The cheapest of each type, as for any other part: scripts that cost the same and differ by their size are then all seen.
    CostOfEachType,
    /// The dearer ones too when they have fewer bytes or fewer operations, once the cheapest is known to be larger than allowed.
    CostAndSize,
}

/// Costs closer than this are the same. A branch that is taken once in a billion spendings makes no difference that anybody sees, and without this
/// a policy of a thousand branches would keep a thousand scripts that differ by less.
const SAME_COST: f64 = 1e-9;

/// The scripts of one part of a policy that nothing beats: whatever the script around it is, one of them is the best.
#[derive(Debug, Clone)]
pub(super) struct Frontier {
    kept: Vec<Kept>,
    /// Where the candidate is that beat the last one that was not wanted.
    last_over: usize,
    /// Whether the part is satisfied in every spending.
    is_always_satisfied: bool,
    terms: Terms,
}

/// How two scripts of a part are compared.
#[derive(Debug, Clone, Copy)]
struct Terms {
    /// How often the part may be left unsatisfied, at most: what the unsatisfied bytes may weigh.
    most_unsatisfied: f64,
    thrift: Thrift,
}

#[derive(Debug, Clone, Copy)]
struct Kept {
    candidate: Candidate,
    is_wrapped: bool,
}

impl Frontier {
    /// For a part that is satisfied with this `chance`: at most one of its two witnesses is in a spending.
    pub(super) fn new(chance: f64, thrift: Thrift) -> Frontier {
        // The chances of the branches of an `or` may add up to a little less than one.
        let is_always_satisfied = chance >= 1.0 - SAME_COST;
        Frontier {
            kept: Vec::new(),
            last_over: 0,
            is_always_satisfied,
            terms: Terms {
                most_unsatisfied: (1.0 - chance).max(0.0),
                thrift: if is_always_satisfied {
                    thrift
                } else {
                    Thrift::Cost
                },
            },
        }
    }

    /// For what the part above, satisfied with this `chance`, never leaves unsatisfied by itself.
    pub(super) fn never_alone_unsatisfied(chance: f64, thrift: Thrift) -> Frontier {
        let mut frontier = Frontier::new(chance, thrift);
        frontier.terms.most_unsatisfied = 0.0;
        frontier
    }

    /// The same, with no candidate.
    pub(super) fn emptied(&self) -> Frontier {
        Frontier {
            kept: Vec::new(),
            ..*self
        }
    }

    pub(super) fn is_always_satisfied(&self) -> bool {
        self.is_always_satisfied
    }

    pub(super) fn candidates(&self) -> impl Iterator<Item = &Candidate> {
        self.kept.iter().map(|kept| &kept.candidate)
    }

    /// Those that have every property of `wanted`.
    pub(super) fn having(&self, wanted: Kind) -> impl Iterator<Item = &Candidate> {
        self.candidates()
            .filter(move |candidate| candidate.kind.has(wanted))
    }

    /// Those that have every property of `wanted`, for a place where no letter matters but the `useful` ones: when two differ by another letter
    /// alone, the one that costs less is enough.
    pub(super) fn best_for(&self, wanted: Kind, useful: Kind) -> Vec<Candidate> {
        let mut best: Vec<Useful> = Vec::new();
        for candidate in self.having(wanted) {
            let in_use = Candidate {
                kind: candidate.kind & useful,
                ..*candidate
            };
            let bar = self.terms.bar_of(&in_use);
            let is_beaten = |known: &Useful| self.terms.is_over(&known.in_use, &bar);
            if best.iter().any(is_beaten) {
                continue;
            }
            best.retain(|known| !self.terms.is_over(&in_use, &known.bar));
            best.push(Useful {
                candidate: *candidate,
                in_use,
                bar,
            });
        }
        best.into_iter().map(|known| known.candidate).collect()
    }

    /// Whether a candidate of this type and of these costs would be kept.
    pub(super) fn wants(&mut self, candidate: &Candidate) -> bool {
        let terms = self.terms;
        let bar = terms.bar_of(candidate);
        // The one that beat the last candidate often beats the next one, which is much like it.
        let last = self.kept.get(self.last_over);
        if last.is_some_and(|kept| terms.is_over(&kept.candidate, &bar)) {
            return false;
        }
        let over = self
            .kept
            .iter()
            .position(|kept| terms.is_over(&kept.candidate, &bar));
        if let Some(place) = over {
            self.last_over = place;
        }
        over.is_none()
    }

    /// Keeps `candidate`, which is wanted, in the place of those that it beats.
    pub(super) fn keep(&mut self, candidate: Candidate) {
        let terms = self.terms;
        self.kept
            .retain(|kept| !terms.is_over(&candidate, &terms.bar_of(&kept.candidate)));
        self.kept.push(Kept {
            candidate,
            is_wrapped: false,
        });
    }

    /// The next candidate whose wrapped forms are not tried yet.
    pub(super) fn next_to_wrap(&mut self) -> Option<Candidate> {
        let next = self.kept.iter_mut().find(|kept| !kept.is_wrapped)?;
        next.is_wrapped = true;
        Some(next.candidate)
    }

    /// Leaves aside those that are never the best, whatever the chance that the part is left unsatisfied: for each chance another one is better,
    /// though not always the same.
    pub(super) fn leave_aside_the_never_best(&mut self) {
        if self.terms.thrift == Thrift::CostAndSize {
            return;
        }
        let mut place = 0;
        while let Some(kept) = self.kept.get(place) {
            if self.is_ever_best(&kept.candidate, place) {
                place += 1;
            } else {
                self.kept.remove(place);
            }
        }
    }

    /// Whether there is a chance for which the candidate at `place` costs less than every other that could stand there. Each of the others says
    /// from which chance on, or up to which one, the candidate is better than it.
    fn is_ever_best(&self, candidate: &Candidate, place: usize) -> bool {
        let (mut from, mut up_to) = (0.0_f64, self.terms.most_unsatisfied);
        for (other_place, other) in self.kept.iter().enumerate() {
            let other = &other.candidate;
            if other_place == place || !does_as_much(other.kind, candidate.kind) {
                continue;
            }
            let more_cost = other.cost - candidate.cost - SAME_COST;
            let more_bytes = other.unsatisfied_bytes - candidate.unsatisfied_bytes;
            let as_good = -more_cost / more_bytes;
            if more_bytes > 0.0 {
                from = from.max(as_good);
            } else if more_bytes < 0.0 {
                up_to = up_to.min(as_good);
            } else if more_cost <= 0.0 && !is_only_easier_to_verify(other, candidate) {
                return false;
            }
        }
        from <= up_to
    }
}

impl Terms {
    /// What another candidate must do to stand wherever `candidate` can, at no greater cost.
    fn bar_of(self, candidate: &Candidate) -> Bar {
        let can_be_unsatisfied = candidate.kind.has(kind!("d"));
        let most_often = if can_be_unsatisfied {
            self.most_unsatisfied
        } else {
            0.0
        };
        Bar {
            kind: candidate.kind.without(TOLD_BY_THE_POLICY | kind!("x")),
            is_expensive_to_verify: candidate.kind.has(kind!("x")),
            most_often,
            cost: candidate.cost,
            most_cost: candidate.cost_at(most_often) + SAME_COST,
            script_bytes: candidate.script_bytes,
            operations: candidate.operations,
        }
    }

    /// Whether `candidate` can stand wherever the one of this `bar` can, and never costs more.
    fn is_over(self, candidate: &Candidate, bar: &Bar) -> bool {
        // The cost for any chance between never and the most often is between those that it has there.
        if !candidate.kind.has(bar.kind)
            || candidate.cost > bar.cost + SAME_COST
            || candidate.cost_at(bar.most_often) > bar.most_cost
        {
            return false;
        }
        let is_no_larger =
            candidate.script_bytes <= bar.script_bytes && candidate.operations <= bar.operations;
        if self.thrift == Thrift::CostAndSize && !is_no_larger {
            return false;
        }
        // `x` is the one letter that takes something away: one byte more where the script is verified. A candidate without it that costs as
        // much as one that has it is kept beside it, since the one that is written in a simpler way is the second, most often.
        if candidate.kind.has(kind!("x")) {
            bar.is_expensive_to_verify
        } else {
            !bar.is_expensive_to_verify || candidate.cost < bar.cost - SAME_COST
        }
    }
}

/// A candidate for a place where some of its letters do not matter.
struct Useful {
    candidate: Candidate,
    /// The same, without these letters.
    in_use: Candidate,
    bar: Bar,
}

/// What a candidate has that another must have too, or do better, to take its place.
struct Bar {
    kind: Kind,
    is_expensive_to_verify: bool,
    /// How often the part may be left unsatisfied, if this candidate can be.
    most_often: f64,
    cost: f64,
    /// Its cost when the part is left unsatisfied the most often.
    most_cost: f64,
    script_bytes: u32,
    operations: u32,
}

/// Whether `first` is `second` in all but one thing: it takes one byte less where it is verified. Both are kept, since the one that is written in
/// a simpler way is the second, most often.
fn is_only_easier_to_verify(first: &Candidate, second: &Candidate) -> bool {
    let expensive = kind!("x");
    let is_as_cheap = first.cost >= second.cost - SAME_COST;
    is_as_cheap && second.kind.has(expensive) && !first.kind.has(expensive)
}

impl Candidate {
    /// What it costs without the surcharge, which had this `price`.
    pub(super) fn cost_alone(&self, price: f64) -> f64 {
        self.cost - price * self.weight
    }

    /// What it costs when the part is left unsatisfied with this `chance`.
    pub(super) fn cost_at(&self, chance: f64) -> f64 {
        self.cost + chance * self.unsatisfied_bytes
    }
}

/// Whether a script of type `first` can stand in the place of one of type `second`.
fn does_as_much(first: Kind, second: Kind) -> bool {
    // `x` is the one letter that takes something away: one byte more where the script is verified.
    let expensive = kind!("x");
    let is_as_cheap_to_verify = second.has(expensive) || !first.has(expensive);
    let is_needed = second.without(TOLD_BY_THE_POLICY | expensive);
    is_as_cheap_to_verify && first.has(is_needed)
}
