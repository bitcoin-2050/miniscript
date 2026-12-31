// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Thousands of policies made at random, compiled by both crates.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

#[path = "../../tests/support/policies.rs"]
mod policies;
#[path = "../../tests/support/mod.rs"]
mod support;
#[path = "shared/their_tree.rs"]
mod their_tree;

use std::str::FromStr;
use std::time::{Duration, Instant};

use bitcoin2050_miniscript::policy::{AbstractPolicy, CompileOptions, Policy, TaprootTree};
use bitcoin2050_miniscript::{Allowed, Flaw, ScriptContext};
use miniscript::policy::Concrete;
use miniscript::policy::concrete::DescriptorCtx;
use miniscript::{BareCtx, Legacy, Segwitv0, Tap};
use policies::{
    Way, Writer, mean_cost, mean_cost_if_malleable, mean_tree_cost, read_policy, ways, with_bytes,
};
use support::random::Random;
use support::{CONTEXTS, Expression, read};
use their_tree::{TheirAim, UNSPENDABLE, their_tree};

fn written<Made: ToString, Error>(made: Result<Made, Error>) -> Option<String> {
    made.ok().map(|made| made.to_string())
}

/// The text of what the other crate makes of `text`; `None` when it makes nothing.
fn theirs(text: &str, context: ScriptContext) -> Option<String> {
    let policy = Concrete::<String>::from_str(text).ok()?;
    match context {
        // What it makes by itself may be a script that no node relays; an output of it cannot.
        ScriptContext::Bare => {
            let output = policy
                .compile_to_descriptor::<BareCtx>(DescriptorCtx::Bare)
                .ok()?;
            let with_checksum = output.to_string();
            with_checksum.split('#').next().map(str::to_owned)
        }
        ScriptContext::Legacy => written(policy.compile::<Legacy>()),
        ScriptContext::WitnessV0 => written(policy.compile::<Segwitv0>()),
        ScriptContext::Tapscript => written(policy.compile::<Tap>()),
    }
}

/// How many policies, and how large: `POLICIES` and `LEAVES` change them.
fn setting(name: &str, usual: usize) -> usize {
    std::env::var(name).map_or(usual, |value| value.parse().unwrap())
}

#[derive(Default, Debug)]
struct Count {
    policies: usize,
    none: usize,
    only_ours: usize,
    /// Those for which the other crate has a script and ours has none, because somebody else than its signers could change the witness.
    only_unsafe: usize,
    /// Those on which the other crate stops the program.
    stopped: usize,
    cheaper: usize,
    same: usize,
    saved_bytes: f64,
    their_bytes: f64,
    our_time: Duration,
    their_time: Duration,
}

fn lifted(expression: &Expression) -> AbstractPolicy<Vec<u8>> {
    expression.lift().unwrap().sorted()
}

/// A policy that has no script whose witness the signers alone can change: ours has one too, when it is asked for, and no dearer.
fn compare_unsafe(text: &str, policy: &Policy<String>, theirs: &str, context: ScriptContext) {
    let options = CompileOptions {
        allowed: Allowed::NOTHING.and(Flaw::Malleable),
        ..CompileOptions::default()
    };
    let ours = policy.compile_with(context, &options);
    let ours = with_bytes(&ours.unwrap_or_else(|error| panic!("{text}: {error}")));
    let ways: Vec<Way> = ways(policy.root(), context);
    let our_cost = mean_cost_if_malleable(&ours, &ways);
    let their_cost = mean_cost_if_malleable(&read(theirs, context), &ways);
    assert!(
        our_cost < their_cost + 1e-6,
        "{text}: {our_cost} for {}, {their_cost} for {theirs}",
        support::text_of(&ours)
    );
}

fn compare(text: &str, policy: &Policy<String>, context: ScriptContext, count: &mut Count) {
    count.policies += 1;
    let start = Instant::now();
    let ours = policy.compile(context);
    count.our_time += start.elapsed();
    let their_start = Instant::now();
    let theirs = theirs(text, context);
    count.their_time += their_start.elapsed();
    let is_safe = |expression: &&String| read(expression, context).check().is_ok();
    let ours = match (ours, &theirs) {
        (Ok(ours), _) => with_bytes(&ours),
        (Err(_), Some(theirs)) if !is_safe(&theirs) => {
            count.only_unsafe += 1;
            compare_unsafe(text, policy, theirs, context);
            return;
        }
        (Err(_), None) => {
            count.none += 1;
            return;
        }
        (Err(error), Some(theirs)) => panic!("{text}: {error}, where theirs is {theirs}"),
    };
    let ways: Vec<Way> = ways(policy.root(), context);
    let our_cost = mean_cost(&ours, &ways);
    let asked = policy
        .lift()
        .unwrap()
        .map_keys(|name| support::key_named(name, context).unwrap());
    assert_eq!(lifted(&ours), asked.sorted(), "{text}");
    let Some(theirs) = theirs.as_ref().filter(is_safe) else {
        count.only_ours += 1;
        return;
    };
    let their_cost = mean_cost(&read(theirs, context), &ways);
    assert!(
        our_cost < their_cost + 1e-6,
        "{text}: {our_cost} for {}, {their_cost} for {theirs}",
        support::text_of(&ours)
    );
    count.their_bytes += their_cost;
    if our_cost < their_cost - 1e-6 {
        count.cheaper += 1;
        count.saved_bytes += their_cost - our_cost;
    } else {
        count.same += 1;
    }
}

fn tree_text(tree: &TaprootTree<String>) -> String {
    let leaves = tree
        .leaves
        .iter()
        .map(|(depth, script)| format!("{depth}:{script}"));
    format!(
        "{} {}",
        tree.internal_key,
        leaves.collect::<Vec<_>>().join(" ")
    )
}

fn compare_trees(text: &str, policy: &Policy<String>, cheapest: &mut Count, private: &mut Count) {
    let unspendable = Some(UNSPENDABLE.to_owned());
    let start = Instant::now();
    let ours = policy.compile_taproot(unspendable);
    cheapest.our_time += start.elapsed();
    let ours = ours.unwrap_or_else(|error| panic!("{text}: {error}"));
    let ways: Vec<Way> = ways(policy.root(), ScriptContext::Tapscript);
    let our_cost = mean_tree_cost(&ours, &ways);
    for (aim, count) in [
        (TheirAim::Cheapest, cheapest),
        (TheirAim::LeastShown, private),
    ] {
        count.policies += 1;
        let their_start = Instant::now();
        let theirs = std::panic::catch_unwind(|| their_tree(text, aim));
        let theirs = theirs.unwrap_or_else(|_| {
            count.stopped += 1;
            None
        });
        count.their_time += their_start.elapsed();
        let Some(theirs) = theirs else {
            count.only_ours += 1;
            continue;
        };
        let their_cost = mean_tree_cost(&theirs, &ways);
        // Ours adds a leaf only when it saves a byte. The tree that shows the least, at the other crate, has as many leaves as can be.
        let leaf_count = |tree: &TaprootTree<String>| u32::try_from(tree.leaves.len()).unwrap();
        let more_leaves = leaf_count(&theirs).saturating_sub(leaf_count(&ours));
        let as_good = if aim == TheirAim::LeastShown {
            their_cost + f64::from(more_leaves)
        } else {
            their_cost
        };
        assert!(
            our_cost < as_good + 1e-6,
            "{text}: {our_cost} for {}, {their_cost} for {}",
            tree_text(&ours),
            tree_text(&theirs)
        );
        count.their_bytes += their_cost;
        if our_cost < their_cost - 1e-6 {
            count.cheaper += 1;
            count.saved_bytes += their_cost - our_cost;
        } else {
            count.same += 1;
        }
    }
}

#[test]
fn passing_no_tree_of_the_other_crate_costs_less_than_ours() {
    // The other crate stops on some policies: they are counted, and what it says then is of no use.
    std::panic::set_hook(Box::new(|stopped| {
        if stopped
            .location()
            .is_some_and(|place| place.file().contains("tests/"))
        {
            println!("panicked: {stopped}");
        }
    }));
    let mut random = Random::new(42);
    for leaves in setting("FROM", 1)..=setting("LEAVES", 7) {
        let (mut count, mut private) = (Count::default(), Count::default());
        while count.policies < setting("POLICIES", 200) {
            let text = Writer::new(&mut random).policy(leaves);
            let policy = read_policy(&text);
            if policy.check().is_ok() {
                compare_trees(&text, &policy, &mut count, &mut private);
            }
        }
        println!("Tapscript {leaves}: {count:?}");
        println!("Tapscript private {leaves}: {private:?}");
    }
}

#[test]
fn passing_no_script_of_the_other_crate_costs_less_than_ours() {
    let contexts = [ScriptContext::Bare, ScriptContext::Legacy]
        .into_iter()
        .chain(CONTEXTS);
    for context in contexts {
        let mut random = Random::new(41);
        for leaves in setting("FROM", 1)..=setting("LEAVES", 7) {
            let mut count = Count::default();
            while count.policies < setting("POLICIES", 200) {
                let text = Writer::new(&mut random).policy(leaves);
                let policy = read_policy(&text);
                if policy.check().is_ok() {
                    compare(&text, &policy, context, &mut count);
                }
            }
            println!("{context:?} {leaves}: {count:?}");
        }
    }
}
