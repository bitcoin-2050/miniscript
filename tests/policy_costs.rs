// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What known policies cost to spend, large ones among them: a change of the compiler may lower these numbers, and never raises one.
//!
//! `tests/data/policy_costs.tsv` has a line for each: where the script is, its cost in bytes, and the policy. When the compiler finds better scripts,
//! `cargo test --release --test policy_costs -- --ignored --nocapture` writes the new table.

#![cfg(feature = "policy")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

mod support;
#[path = "support/policies.rs"]
mod written;

use bitcoin2050_miniscript::ScriptContext;
use bitcoin2050_miniscript::policy::Policy;
use support::random::Random;
use written::{Writer, mean_cost, mean_tree_cost, read_policy, ways, with_bytes};

/// Where the scripts of the table are.
#[derive(Clone, Copy, PartialEq)]
enum Place {
    Script(ScriptContext),
    Tree,
}

const PLACES: [(&str, Place); 4] = [
    ("sh", Place::Script(ScriptContext::Legacy)),
    ("wsh", Place::Script(ScriptContext::WitnessV0)),
    ("leaf", Place::Script(ScriptContext::Tapscript)),
    ("tr", Place::Tree),
];

/// Wide policies that a change of the compiler once made dearer to spend: the table has at most what they cost before it.
const ONCE_DEARER: &str = include_str!("data/policies_that_once_cost_more.txt");

/// The bytes that spending the policy takes on average; `None` when it has no script there.
fn cost_of(policy: &Policy<String>, place: Place) -> Option<f64> {
    match place {
        Place::Script(context) => {
            let expression = with_bytes(&policy.compile(context).ok()?);
            Some(mean_cost(&expression, &ways(policy.root(), context)))
        }
        Place::Tree => {
            let tree = policy.compile_taproot(Some("nobody".to_owned())).ok()?;
            let ways = ways(policy.root(), ScriptContext::Tapscript);
            Some(mean_tree_cost(&tree, &ways))
        }
    }
}

#[test]
fn derived_no_known_policy_costs_more_than_it_did() {
    /// Half of the last digit of the table.
    const ROUNDING: f64 = 0.000_6;
    let table = include_str!("data/policy_costs.tsv");
    let mut compared = 0;
    for line in table.lines().filter(|line| !line.starts_with('#')) {
        let columns: Vec<&str> = line.split('\t').collect();
        let place = PLACES.iter().find(|place| place.0 == columns[0]).unwrap().1;
        let known: f64 = columns[1].parse().unwrap();
        let cost = cost_of(&read_policy(columns[2]), place);
        let cost = cost.unwrap_or_else(|| panic!("no script any more: {line}"));
        assert!(cost < known + ROUNDING, "{cost}: {line}");
        compared += 1;
    }
    assert!(compared > 500, "{compared}");
}

/// The policies of the table: some of each size, then the shapes that are put together in another way because they are wide, or that are near
/// the limits of a script.
fn policies() -> Vec<String> {
    let mut random = Random::new(111);
    let mut texts = Vec::new();
    while texts.len() < 130 {
        let text = Writer::new(&mut random).policy(3 + texts.len() / 13);
        if read_policy(&text).check().is_ok() {
            texts.push(text);
        }
    }
    let keys = |count: usize| -> Vec<String> {
        (0..count).map(|number| format!("pk(K{number})")).collect()
    };
    let delayed = |count: usize| -> Vec<String> {
        let delayed = |number| format!("and(pk(K{number}),older({}))", 100 + number);
        (0..count).map(delayed).collect()
    };
    let nested = |name: &str, weight: &str, parts: &[String]| {
        let (last, others) = parts.split_last().unwrap();
        others.iter().rev().fold(last.clone(), |inside, part| {
            format!("{name}({weight}{part},{inside})")
        })
    };
    let some = |needed: usize, parts: &[String]| format!("thresh({needed},{})", parts.join(","));
    for count in [7, 12, 20, 21, 27, 36, 39] {
        texts.push(nested("or", "", &keys(count)));
        texts.push(nested("or", "9@", &keys(count)));
        texts.push(nested("or", "2@", &delayed(count)));
        texts.push(some(1, &delayed(count)));
        texts.push(some(1, &[keys(count / 2), delayed(count / 2)].concat()));
        texts.push(nested("and", "", &keys(count)));
        texts.push(some(count - 1, &keys(count)));
    }
    for count in [7, 9, 11] {
        texts.push(some(2, &delayed(count)));
        texts.push(some(count / 2, &[keys(count - 3), delayed(3)].concat()));
        texts.push(format!(
            "or(9@{},{})",
            some(3, &keys(count)),
            nested("and", "", &["pk(A)".to_owned(), "older(9)".to_owned()])
        ));
    }
    texts.push(some(2, &keys(12)));
    texts.extend(wide_policies());
    texts.extend(mixed_policies());
    texts.extend(ONCE_DEARER.lines().map(str::to_owned));
    texts
}

/// Policies of sixteen branches and more, most of which have no script that is both the cheapest and small enough.
fn wide_policies() -> Vec<String> {
    let key = |number: usize| format!("pk(K{number})");
    let two_keys = |number: usize| format!("and(pk(K{number}),pk(L{number}))");
    let a_key_or_a_delay = |number: usize| match number % 2 {
        0 => key(number),
        _ => format!("and(pk(K{number}),older({}))", 100 + number),
    };
    let a_key_or_a_secret = |number: usize| match number % 3 {
        0 => format!("and(pk(K{number}),sha256({:064x}))", number + 1),
        _ => key(number),
    };
    let branches: [&dyn Fn(usize) -> String; 4] =
        [&key, &two_keys, &a_key_or_a_delay, &a_key_or_a_secret];
    let mut texts = Vec::new();
    for count in [16, 30, 42] {
        for branch in branches {
            let parts: Vec<String> = (0..count).map(branch).collect();
            texts.push(in_halves(&parts));
            texts.push(format!("thresh(1,{})", parts.join(",")));
            let (first, others) = parts.split_first().unwrap();
            let likelier = |inside, part| format!("or(9@{inside},{part})");
            texts.push(others.iter().fold(first.clone(), likelier));
        }
    }
    texts
}

/// Branches of every sort, put together in any way and taken more or less often: the likeliest are anywhere.
fn mixed_policies() -> Vec<String> {
    let mut random = Random::new(112);
    let mixed = (0..24).map(|round| mixed_policy(7 + round, &mut random));
    mixed.collect()
}

fn mixed_policy(branch_count: usize, random: &mut Random) -> String {
    let branches: Vec<String> = (0..branch_count)
        .map(|number| match random.below(6) {
            0..3 => format!("pk(K{number})"),
            3 => format!("and(pk(K{number}),older({}))", 100 + number),
            4 => format!("and(pk(K{number}),sha256({number:064x}))"),
            _ => format!("thresh(2,pk(K{number}),pk(L{number}),pk(M{number}))"),
        })
        .collect();
    in_any_way(&branches, random)
}

fn in_any_way(parts: &[String], random: &mut Random) -> String {
    if let [only] = parts {
        return only.clone();
    }
    let (first, second) = parts.split_at(1 + random.below(parts.len() - 1));
    let weights = [1 + random.below(20), 1 + random.below(20)];
    let branches = [in_any_way(first, random), in_any_way(second, random)];
    format!(
        "or({}@{},{}@{})",
        weights[0], branches[0], weights[1], branches[1]
    )
}

/// Half of the branches on each side of an `or`, again and again, each one as likely as the others.
fn in_halves(parts: &[String]) -> String {
    if let [only] = parts {
        return only.clone();
    }
    let (first, second) = parts.split_at(parts.len() / 2);
    let weights = (first.len(), second.len());
    format!(
        "or({}@{},{}@{})",
        weights.0,
        in_halves(first),
        weights.1,
        in_halves(second)
    )
}

/// What policies drawn at random cost with an earlier compiler, one line for each in the order in which they are drawn, one column for each of
/// `PLACES`, and `-` where there is no script. Those of the table are known to whoever changes the compiler; these say what it does to the others.
const EARLIER_RANDOM_COSTS: &str = include_str!("data/random_policy_costs.tsv");
const RANDOM_POLICY_COUNT: usize = 900;

fn random_policies() -> Vec<String> {
    let mut random = Random::new(113);
    let mut texts = Vec::new();
    for rank in 0..RANDOM_POLICY_COUNT {
        let branch_count = 7 + random.below(24);
        let policy = mixed_policy(branch_count, &mut random);
        // One in four stands beside other conditions.
        let is_a_part = rank % 4 == 0;
        texts.push(if is_a_part {
            format!("thresh(2,{policy},pk(X),pk(Y))")
        } else {
            policy
        });
    }
    texts
}

/// Compares the first `count` of the policies drawn at random.
fn compare_random_costs(count: usize) {
    const ROUNDING: f64 = 0.000_6;
    let lines: Vec<&str> = EARLIER_RANDOM_COSTS.lines().collect();
    assert_eq!(lines.len(), RANDOM_POLICY_COUNT);
    let mut dearer = Vec::new();
    for (text, line) in random_policies().iter().zip(lines).take(count) {
        let policy = read_policy(text);
        for ((name, place), earlier) in PLACES.iter().zip(line.split('\t')) {
            let Ok(earlier) = earlier.parse::<f64>() else {
                continue;
            };
            let cost = cost_of(&policy, *place);
            if cost.is_none_or(|cost| cost > earlier + ROUNDING) {
                dearer.push(format!("{name} {earlier} {cost:?} {text}"));
            }
        }
    }
    assert!(dearer.is_empty(), "{}: {}", dearer.len(), dearer.join("\n"));
}

#[test]
fn derived_no_policy_drawn_at_random_costs_more_than_it_did() {
    compare_random_costs(100);
}

#[test]
#[ignore = "takes a minute in an optimized build"]
fn derived_none_of_all_the_policies_drawn_at_random_costs_more_than_it_did() {
    compare_random_costs(RANDOM_POLICY_COUNT);
}

#[test]
#[ignore = "writes the table, and tests nothing"]
fn derived_the_table_of_costs_is_written_again() {
    println!("# Where the script is, the bytes that spending it takes on average, and the policy.");
    for text in policies() {
        let policy = read_policy(&text);
        for (name, place) in PLACES {
            if let Some(cost) = cost_of(&policy, place) {
                println!("{name}\t{cost:.3}\t{text}");
            }
        }
    }
}
