// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Policies that a stranger writes to stop a program, or to keep it busy.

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

use std::thread;

use bitcoin2050_miniscript::ScriptContext;
use bitcoin2050_miniscript::policy::{
    AbstractPolicy, CompileError, CompileOptions, Policy, TaprootAim,
};
use written::named;

/// The stack of the thread that reads them: a function that called itself on each part would need a hundred times as much.
const STACK_BYTES: usize = 64 * 1_024;
const DEEP: usize = 30_000;

fn on_a_small_stack(work: impl FnOnce() + Send + 'static) {
    let small = thread::Builder::new().stack_size(STACK_BYTES);
    small.spawn(work).unwrap().join().unwrap();
}

/// Each one in the next: `or(9@pk(K0),or(9@pk(K1),...))`.
fn nested(name: &str, weight: &str, parts: &[String]) -> String {
    let (last, others) = parts.split_last().unwrap();
    let opened: Vec<String> = others
        .iter()
        .map(|part| format!("{name}({weight}{part},"))
        .collect();
    opened.concat() + last + &")".repeat(others.len())
}

/// Half of them in each of two, again and again.
fn halved(name: &str, parts: &[String]) -> String {
    if let [only] = parts {
        return only.clone();
    }
    let (first, second) = parts.split_at(parts.len() / 2);
    format!("{name}({},{})", halved(name, first), halved(name, second))
}

fn keys(count: usize) -> Vec<String> {
    (0..count).map(|number| format!("pk(K{number})")).collect()
}

/// `and(pk(K0),older(1))` and so on.
fn delayed(count: usize) -> Vec<String> {
    let delayed = |number| format!("and(pk(K{number}),older({}))", number + 1);
    (0..count).map(delayed).collect()
}

/// `or(pk(A0),pk(B0))` and so on.
fn choices(count: usize) -> Vec<String> {
    let choice = |number| format!("or(pk(A{number}),pk(B{number}))");
    (0..count).map(choice).collect()
}

/// One condition and what is inside it, that many times.
fn folded(count: usize, fold: impl Fn(usize, String) -> String) -> String {
    (0..count).fold("pk(Last)".to_owned(), |inside, number| fold(number, inside))
}

/// The shapes that a compiler may be slow on, for a number of conditions.
fn shapes(count: usize) -> Vec<(&'static str, String)> {
    let some = |needed: usize, parts: Vec<String>| format!("thresh({needed},{})", parts.join(","));
    vec![
        ("nested or", nested("or", "", &keys(count))),
        (
            "nested or, the first likely",
            nested("or", "4294967295@", &keys(count)),
        ),
        ("nested or of delays", nested("or", "", &delayed(count))),
        ("nested and", nested("and", "", &keys(count))),
        ("halved or", halved("or", &keys(count))),
        ("halved or of delays", halved("or", &delayed(count))),
        ("halved and of choices", halved("and", &choices(count))),
        ("half of the keys", some(count / 2, keys(count))),
        ("half of the delays", some(count / 2, delayed(count))),
        ("one of the delays", some(1, delayed(count))),
        ("all of the delays", some(count, delayed(count))),
        (
            "nested thresholds",
            folded(count, |number, inside| {
                format!("thresh(2,pk(A{number}),pk(B{number}),{inside})")
            }),
        ),
        (
            "or and and in turn",
            folded(count, |number, inside| {
                format!("or(3@pk(A{number}),and(pk(B{number}),{inside}))")
            }),
        ),
    ]
}

/// Reads, checks, writes and looks at policies as deep as they like.
#[test]
fn passing_a_policy_as_deep_as_can_be_takes_no_more_stack() {
    on_a_small_stack(|| {
        for name in ["or", "and"] {
            let text = nested(name, "", &keys(DEEP));
            let policy = Policy::parse(&text, named).unwrap();
            assert_eq!(policy.keys().len(), DEEP);
            assert!(policy.to_string().len() >= text.len());
            let lifted = policy.lift().unwrap();
            assert_eq!(lifted.root().children().len(), DEEP);
            assert_eq!(lifted.clone().sorted().keys().len(), DEEP);

            let deep = AbstractPolicy::parse(&text, named).unwrap();
            assert_eq!(deep.clone().sorted().normalized().keys().len(), DEEP);
            // Thirty thousand things to decide, one after the other: more than is done for anybody.
            assert_eq!(deep.entails(&lifted), None);
        }
    });
}

/// The script of each of them is too large, or takes too much work, and the program says so.
#[test]
fn breaking_a_policy_too_large_for_any_script_is_refused() {
    on_a_small_stack(|| {
        for (name, text) in shapes(15_000) {
            let policy = Policy::parse(&text, named).unwrap();
            let refused = policy.compile(ScriptContext::WitnessV0);
            assert_eq!(refused, Err(CompileError::TooLarge), "{name}");
            let options = CompileOptions {
                work: 100_000,
                ..CompileOptions::default()
            };
            let stopped = policy.compile_with(ScriptContext::Tapscript, &options);
            assert!(
                matches!(
                    stopped,
                    Err(CompileError::TooMuchWork | CompileError::TooLarge)
                ),
                "{name}"
            );
        }
    });
}

/// The last branch is taken once in two to the power of a thousand, or of thirty thousand: by its chance alone it would be a thousand levels
/// below the first.
#[test]
fn breaking_a_tree_is_never_deeper_than_the_network_allows() {
    for (weight, least_depth) in [("", 80), ("4294967295@", 10)] {
        let text = nested("or", weight, &delayed(1_000));
        let policy = Policy::parse(&text, named).unwrap();
        let tree = policy.compile_taproot(Some("nobody".to_owned())).unwrap();
        assert_eq!(tree.leaves.len(), 1_000);
        let depths = tree.leaves.iter().map(|(depth, _)| *depth);
        let deepest = depths.clone().max().unwrap();
        assert!((least_depth..=128).contains(&deepest), "{deepest}");
        // The leaves of a whole tree fill it: half of it is below each side of the top.
        let filled: f64 = depths.map(|depth| 0.5_f64.powi(i32::from(depth))).sum();
        assert!((filled - 1.0).abs() < 1e-12, "{filled}");
    }
}

/// What the caller allows is what is done: a script that is found is the same whatever was allowed.
#[test]
fn neutral_more_work_than_needed_changes_nothing() {
    let policy = Policy::parse(&halved("or", &delayed(12)), named).unwrap();
    let usual = policy.compile(ScriptContext::WitnessV0).unwrap();
    let mut work = 1;
    let found = loop {
        let options = CompileOptions {
            work,
            ..CompileOptions::default()
        };
        match policy.compile_with(ScriptContext::WitnessV0, &options) {
            Err(CompileError::TooMuchWork) => work *= 2,
            found => break found,
        }
        assert!(work < 1 << 30);
    };
    assert_eq!(found.unwrap(), usual);
    assert!(work > 1_000, "{work}");
}

/// The time grows with the length and no faster: as much work for each condition, whether there are twenty, eighty or three hundred and twenty.
#[test]
fn derived_the_work_grows_with_the_length_of_the_policy() {
    const WORK_FOR_EACH_CONDITION: usize = 20_000;
    for count in [20, 80, 320] {
        for (name, text) in shapes(count) {
            let policy = Policy::parse(&text, named).unwrap();
            let options = CompileOptions {
                work: WORK_FOR_EACH_CONDITION * policy.parts().count(),
                ..CompileOptions::default()
            };
            for context in [ScriptContext::WitnessV0, ScriptContext::Tapscript] {
                let made = policy.compile_with(context, &options);
                assert_ne!(
                    made,
                    Err(CompileError::TooMuchWork),
                    "{name} {count} {context:?}"
                );
            }
            let nobody = Some("nobody".to_owned());
            let made = policy.compile_taproot_with(nobody, TaprootAim::LeastCost, &options);
            assert_ne!(made, Err(CompileError::TooMuchWork), "{name} {count}");
        }
    }
}

/// Written the other way round, the same policy is no harder.
#[test]
fn inverse_the_order_of_the_branches_does_not_change_the_cost_of_many() {
    let mut branches = delayed(100);
    let cost = |parts: &[String]| {
        let policy = Policy::parse(&halved("or", parts), named).unwrap();
        let made = policy.compile(ScriptContext::Tapscript).unwrap();
        (made.script_bytes(), made.costs().unwrap().witness_bytes)
    };
    let before = cost(&branches);
    branches.reverse();
    let after = cost(&branches);
    assert!(before.0.abs_diff(after.0) <= 8, "{before:?} {after:?}");
}
