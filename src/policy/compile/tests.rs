// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The work that a compilation takes, and the prices that the search for a smaller script tries.

use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use super::search::{Lightest, Sightings};
use super::selection::{Options, selections};
use super::workshop::{Outline, Scale};
use super::*;

const WITNESS_SCRIPT: ScriptContext = ScriptContext::WitnessV0;

fn read(text: &str) -> Policy<String> {
    Policy::parse(text, |name| Some(name.to_owned())).unwrap()
}

/// Any of this many keys, each one behind those before it.
fn any_key_of(count: usize) -> Policy<String> {
    let mut text = "pk(LAST)".to_owned();
    for number in 1..count {
        text = format!("or(pk(K{number}),{text})");
    }
    read(&text)
}

/// The scripts that are compared to compile a policy, and those that are to look at them once.
fn work_of(policy: &Policy<String>) -> (usize, usize) {
    let options = CompileOptions::default();
    let tasks = plan(&policy.conditions);
    let mut whole = Compilation::new(policy, WITNESS_SCRIPT, &options).unwrap();
    whole.compile(&tasks).unwrap();
    let mut once = Compilation::new(policy, WITNESS_SCRIPT, &options).unwrap();
    let pass = Pass::without_surcharge(CHEAPEST, WITNESS_SCRIPT.max_script_bytes());
    once.compile_at(&tasks, &pass, f64::INFINITY).unwrap();
    (
        options.work - whole.work_left,
        options.work - once.work_left,
    )
}

/// Thirty-six keys by their hashes take more operations than a script may have, and thirty do not.
#[test]
fn neutral_a_script_that_is_small_enough_at_once_is_looked_for_once() {
    let small = [
        read("or(99@pk(A),1@and(pk(B),older(4320)))"),
        read("thresh(2,pk(A),pk(B),and(pk(C),older(9)))"),
        any_key_of(12),
        any_key_of(30),
    ];
    for policy in small {
        let (whole, once) = work_of(&policy);
        assert_eq!(whole, once, "{policy}");
    }
    let (whole, once) = work_of(&any_key_of(36));
    assert!(whole > 5 * once, "{whole} {once}");
}

/// The work of a stranger's policy stays below what was allowed, however many of its parts are compiled apart.
#[test]
fn breaking_nothing_is_tried_once_the_work_is_over() {
    let policy = read("thresh(2,and(pk(A),older(5)),and(pk(B),older(6)),and(pk(C),older(7)))");
    let tasks = plan(&policy.conditions);
    for work in 0..300 {
        let options = CompileOptions {
            work,
            ..CompileOptions::default()
        };
        let mut compilation = Compilation::new(&policy, WITNESS_SCRIPT, &options).unwrap();
        let stopped = compilation.compile(&tasks).map(|(made, _)| made);
        assert_eq!(stopped, Err(CompileError::TooMuchWork), "{work}");
        assert_eq!(compilation.work_left, 0, "{work}");
    }
}

#[test]
fn derived_what_is_over_the_limit_is_counted_by_the_scale() {
    let candidate = Candidate {
        kind: kind!("B"),
        cost: 1_000.0,
        weight: 221.0 * 1.1,
        unsatisfied_bytes: 0.0,
        script_bytes: 900,
        operations: 221,
        checked_keys: 0,
        place: 0,
        recipe: 0,
    };
    let surcharge = Surcharge {
        scale: OPERATIONS,
        price: 2.0,
    };
    let measured = Lightest::measured(WITNESS_SCRIPT, &candidate, surcharge);
    assert!(is_near(measured.excess, 20.0), "{}", measured.excess);
    assert!(is_near(measured.cost, 1_000.0 - 2.0 * 221.0 * 1.1));
    assert!(!measured.is_small_enough);
    // A leaf may have any number of operations.
    let in_a_leaf = Lightest::measured(ScriptContext::Tapscript, &candidate, surcharge);
    assert!(in_a_leaf.is_small_enough);
}

/// The scripts of a policy are compared before any is written, by what they are said to take.
#[test]
fn derived_a_candidate_takes_what_its_script_does() {
    let policies = [
        "or(pk(A),and(pk(B),older(5)))",
        "thresh(2,pk(A),sha256(1111111111111111111111111111111111111111111111111111111111111111),pk(B))",
        "or(9@thresh(2,pk(A),pk(B),pk(C)),and(thresh(2,pk(D),pk(E),pk(F)),older(9)))",
        "or(and(thresh(2,pk(A),pk(B),pk(C)),older(8)),and(thresh(3,pk(D),pk(E),pk(F),pk(G)),older(9)))",
        "or(and(pk(A),thresh(2,pk(B),pk(C),pk(D))),and(thresh(2,pk(E),pk(F),pk(G)),older(9)))",
        "or(and(pk(H),thresh(2,pk(A),pk(B),pk(C))),or(and(pk(I),older(7)),thresh(2,pk(D),pk(E))))",
        "thresh(3,or(pk(A),pk(B)),and(pk(C),older(6)),thresh(2,pk(D),pk(E),pk(F)),pk(G))",
    ];
    let options = CompileOptions::default();
    let mut compared = 0;
    for policy in policies.map(read) {
        let tasks = plan(&policy.conditions);
        let compilation = Compilation::new(&policy, WITNESS_SCRIPT, &options).unwrap();
        for manner in [CHEAPEST].into_iter().chain(SMALLER) {
            let order = Order {
                manner,
                ..order_without_surcharge()
            };
            let mut workshop = Workshop::new(order, USUAL_WORK);
            let made = make_all(&mut workshop, &tasks).unwrap().unwrap();
            for candidate in made.frontier.having(kind!("B")) {
                let written = compilation
                    .write_whole(&mut workshop, &tasks, candidate)
                    .unwrap();
                let Ok(written) = written else {
                    continue;
                };
                assert_eq!(
                    candidate.script_bytes as usize,
                    written.script_bytes(),
                    "{written}"
                );
                let operations = written.costs().unwrap().operations;
                assert_eq!(candidate.operations, operations, "{written}");
                compared += 1;
            }
        }
    }
    assert!(compared > 40, "{compared}");
}

fn order_without_surcharge() -> Order<'static> {
    Order {
        context: WITNESS_SCRIPT,
        manner: CHEAPEST,
        surcharge: Surcharge::NONE,
        max_script_bytes: usize::MAX,
        are_large_wholes_seen: false,
        place_count: 4,
        long_key_places: &[],
        may_be_malleable: false,
    }
}

/// A script for a part of a list, with these costs.
fn part(cost: u32, unsatisfied_bytes: u32) -> Candidate {
    Candidate {
        kind: kind!("B"),
        cost: f64::from(cost),
        weight: 0.0,
        unsatisfied_bytes: f64::from(unsatisfied_bytes),
        script_bytes: cost,
        operations: 0,
        checked_keys: 0,
        place: 0,
        recipe: 0,
    }
}

/// The least that a list costs when it is left unsatisfied with this `chance`: one of its parts is the first, and each choice is tried.
fn least_weight(options: &[Options<'_>], chance: f64) -> f64 {
    let lightest = |candidates: &[&Candidate], unsatisfied_chance: f64| {
        let weights = candidates
            .iter()
            .map(|candidate| candidate.cost_at(chance + unsatisfied_chance));
        weights.fold(f64::INFINITY, f64::min)
    };
    let with_first = |first_place: usize| -> f64 {
        let weight_of = |(place, option): (usize, &Options<'_>)| {
            let is_first = place == first_place;
            let candidates = if is_first {
                &option.first
            } else {
                &option.beside
            };
            lightest(candidates, option.unsatisfied_chance)
        };
        options.iter().enumerate().map(weight_of).sum()
    };
    (0..options.len())
        .map(with_first)
        .fold(f64::INFINITY, f64::min)
}

/// Numbers that look like chance, the same each time.
struct Numbers(u32);

impl Numbers {
    fn below(&mut self, limit: u32) -> u32 {
        self.0 = self.0.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (self.0 >> 16) % limit
    }
}

/// How often a list is left unsatisfied is not known when its parts are chosen. For each chance, the choices that are kept have the best one.
#[test]
fn derived_a_list_has_the_best_choice_for_each_chance() {
    const STEPS: u32 = 64;
    let mut numbers = Numbers(83);
    let (mut most_kept, mut impossible) = (0, 0);
    for _ in 0..400 {
        let parts: Vec<[Vec<Candidate>; 2]> = (0..4)
            .map(|_| {
                [1, 0].map(|fewest| {
                    // From a dear one that is cheap to leave aside to the other way round.
                    let count = fewest + numbers.below(4);
                    let made = (0..count)
                        .map(|rank| part(20 + 9 * rank + numbers.below(9), 40 / (1 + rank)));
                    made.collect()
                })
            })
            .collect();
        let options: Vec<Options<'_>> = parts
            .iter()
            .map(|[first, beside]| Options {
                first: first.iter().collect(),
                beside: beside.iter().collect(),
                unsatisfied_chance: 0.25,
            })
            .collect();
        let mut workshop = Workshop::new(order_without_surcharge(), USUAL_WORK);
        let kept = selections(&mut workshop, &options, 0.5).unwrap();
        // Each part is looked at for the first chance and for the last one, at least.
        let candidate_count: usize = parts.iter().flatten().map(Vec::len).sum();
        assert!(USUAL_WORK - workshop.work_left() >= 2 * candidate_count);
        most_kept = most_kept.max(kept.len());
        impossible += usize::from(kept.is_empty());
        for step in 0..=STEPS {
            let chance = 0.5 * f64::from(step) / f64::from(STEPS);
            let weights = kept.iter().map(|choice| choice.weight(chance));
            let found = weights.fold(f64::INFINITY, f64::min);
            let least = least_weight(&options, chance);
            let is_least = if kept.is_empty() {
                least.is_infinite()
            } else {
                (found - least).abs() < 1e-6
            };
            assert!(is_least, "{found} {least} at {chance}");
        }
    }
    assert!(most_kept >= 4 && impossible > 0, "{most_kept} {impossible}");
}

const OPERATIONS: Scale = Scale {
    per_operation: 1.0,
    per_script_byte: 0.0,
};
/// The most that the scripts of these tests may weigh.
const LIMIT: f64 = 201.0;
const NAMED: Option<Outline> = Some(Outline {
    whole: crate::Fragment::OrI,
    first: Some(crate::Fragment::Check),
});

fn script(outline: Option<Outline>, cost: f64, weight: f64) -> Lightest {
    Lightest {
        outline,
        cost,
        weight,
        excess: weight - LIMIT,
        is_small_enough: weight <= LIMIT,
    }
}

fn sightings(seen: &[(f64, &[Lightest])]) -> Sightings {
    let mut sightings = Sightings::new(CHEAPEST, OPERATIONS);
    for (price, lightest) in seen {
        sightings.add(*price, lightest.to_vec());
    }
    sightings
}

fn is_near(found: f64, expected: f64) -> bool {
    (found - expected).abs() < 1e-9
}

#[test]
fn passing_the_next_price_is_where_both_scripts_cost_the_same() {
    let (too_large, small) = (script(None, 1_000.0, 251.0), script(None, 1_100.0, 151.0));
    let mut search = sightings(&[(72.0, &[small]), (0.0, &[too_large])]);
    let first = search.next_step(1_100.0).unwrap();
    assert!(is_near(first.price, 1.0), "{}", first.price);
    assert!(is_near(first.cost_of_both, 1_251.0));
    // No script within the limit costs less than the cheapest of all.
    assert!(is_near(first.gain, 100.0));
    // A third script costs less than both at this price: the next price is between it and the one that is still too large.
    search.add(first.price, [script(None, 1_050.0, 191.0)].to_vec());
    search.settle(&first);
    let second = search.next_step(1_050.0).unwrap();
    assert!(is_near(second.price, 50.0 / 60.0), "{}", second.price);
    // Nothing costs less than these two at that price: no price between theirs gives another script.
    search.add(second.price, [too_large].to_vec());
    search.settle(&second);
    assert!(search.next_step(1_050.0).is_none());
}

#[test]
fn breaking_no_price_is_tried_when_too_little_can_be_gained() {
    let (too_large, small) = (script(None, 1_000.0, 251.0), script(None, 1_100.0, 151.0));
    let search = sightings(&[(0.0, &[too_large]), (72.0, &[small])]);
    assert!(search.next_step(1_000.2).is_some());
    assert!(search.next_step(1_000.05).is_none());
    // Nor when no script is small enough, or when all are.
    assert!(
        sightings(&[(0.0, &[too_large]), (72.0, &[too_large])])
            .next_step(1_100.0)
            .is_none()
    );
    assert!(
        sightings(&[(0.0, &[small]), (72.0, &[small])])
            .next_step(1_200.0)
            .is_none()
    );
    assert!(!sightings(&[(0.0, &[small]), (72.0, &[too_large])]).is_highest_price_enough());
    assert!(sightings(&[(0.0, &[too_large]), (72.0, &[small])]).is_highest_price_enough());
}

/// Scripts written in another way are looked for apart, those that may gain the most first.
#[test]
fn derived_each_outline_has_a_price_of_its_own() {
    let of_all = [script(None, 1_000.0, 251.0), script(None, 1_100.0, 151.0)];
    let named = [script(NAMED, 900.0, 301.0), script(NAMED, 1_300.0, 101.0)];
    let mut search = sightings(&[
        (0.0, &[of_all[0], named[0]]),
        (72.0, &[of_all[1], named[1]]),
    ]);
    let first = search.next_step(1_100.0).unwrap();
    assert_eq!(first.outline, NAMED);
    assert!(is_near(first.price, 2.0), "{}", first.price);
    // Nothing cheaper of this outline there: it is left aside, and the other one is not.
    search.settle(&first);
    let second = search.next_step(1_100.0).unwrap();
    assert_eq!(second.outline, None);
    assert!(is_near(second.price, 1.0), "{}", second.price);
}

/// An outline that is never small enough, or never too large, is compared to the lightest script of all on the side where it is missing.
#[test]
fn inverse_an_outline_seen_on_one_side_alone_has_a_price_all_the_same() {
    let (too_large, small) = (script(None, 1_000.0, 251.0), script(None, 1_100.0, 151.0));
    let only_too_large = script(NAMED, 900.0, 301.0);
    let never_small = sightings(&[(0.0, &[too_large, only_too_large]), (72.0, &[small])]);
    let step_down = never_small.step_for(NAMED, 1_100.0).unwrap();
    assert!(
        is_near(step_down.price, 200.0 / 150.0),
        "{}",
        step_down.price
    );
    let only_small = script(NAMED, 1_150.0, 101.0);
    let never_large = sightings(&[(0.0, &[too_large]), (72.0, &[small, only_small])]);
    let step_up = never_large.step_for(NAMED, 1_100.0).unwrap();
    assert!(is_near(step_up.price, 1.0), "{}", step_up.price);
}

/// Every script may be larger than allowed at a price, and none is kept there. The next price is higher than that one, half of the way to one that
/// is enough.
#[test]
fn breaking_a_price_without_any_script_is_too_low() {
    let (too_large, small) = (script(None, 1_000.0, 251.0), script(None, 1_100.0, 151.0));
    let mut search = sightings(&[(0.0, &[too_large]), (72.0, &[small])]);
    let first = search.next_step(1_100.0).unwrap();
    assert!(is_near(first.price, 1.0), "{}", first.price);
    search.add(first.price, Vec::new());
    search.settle(&first);
    let second = search.next_step(1_100.0).unwrap();
    assert!(is_near(second.price, 36.5), "{}", second.price);
    search.add(second.price, Vec::new());
    search.settle(&second);
    let third = search.next_step(1_100.0).unwrap();
    assert!(is_near(third.price, 54.25), "{}", third.price);
}
