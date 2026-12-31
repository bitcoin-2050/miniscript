// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The time to read a policy, to compile it and to compare what it asks for, here and in the crate that most programs use, on one thread:
//! `cargo run --release --manifest-path comparison/Cargo.toml --bin policy_times`, four minutes.

#![expect(
    clippy::unwrap_used,
    reason = "a benchmark whose fixed input does not read must stop, not measure nothing"
)]

use bitcoin2050_miniscript::policy::{AbstractPolicy, CompileOptions, TaprootAim};
use bitcoin2050_miniscript::{LockTime, ScriptContext, Sequence};
use bitcoin2050_miniscript_comparison::alternated::{compare, print_table_header};
use bitcoin2050_miniscript_comparison::policies::{
    TheirAbstractPolicy, TheirPolicy, our_abstract_policy, our_policy, usual_policies,
};
use miniscript::bitcoin::{absolute, relative};
use miniscript::policy::Liftable;
use miniscript::{Segwitv0, Tap};

const OTHER: &str = "miniscript 13.2.0";
const AGE: u32 = 1_008;
const BLOCK: u32 = 900_000;

fn main() {
    print_table_header();
    for (name, text) in usual_policies() {
        times_of_policy(name, &text);
        times_of_compiler(name, &text);
        times_of_abstract_policy(name, &text);
    }
}

fn times_of_policy(name: &str, text: &str) {
    let theirs = || text.parse::<TheirPolicy>().unwrap();
    compare(
        &format!("{name}: read the policy and check it"),
        || our_policy(text).unwrap(),
        OTHER,
        || {
            let read = theirs();
            read.is_valid().unwrap();
            (read.is_safe_nonmalleable(), read)
        },
    );
    let (ours, theirs) = (our_policy(text).unwrap(), theirs());
    compare(
        &format!("{name}: write the policy"),
        || ours.to_string(),
        OTHER,
        || theirs.to_string(),
    );
    compare(
        &format!("{name}: what the policy asks for"),
        || ours.lift().unwrap(),
        OTHER,
        || theirs.lift().unwrap(),
    );
    compare(
        &format!("{name}: other keys"),
        || ours.without_key(&"K1".to_owned()),
        OTHER,
        || theirs.clone().translate_unsatisfiable_pk(&"K1".to_owned()),
    );
}

fn times_of_compiler(name: &str, text: &str) {
    let ours = our_policy(text).unwrap();
    let theirs = text.parse::<TheirPolicy>().unwrap();
    let nobody = || Some("nobody".to_owned());
    compare(
        &format!("{name}: the cheapest witness script"),
        || ours.compile(ScriptContext::WitnessV0).unwrap(),
        OTHER,
        || theirs.compile::<Segwitv0>().unwrap(),
    );
    compare(
        &format!("{name}: the cheapest leaf"),
        || ours.compile(ScriptContext::Tapscript).unwrap(),
        OTHER,
        || theirs.compile::<Tap>().unwrap(),
    );
    compare(
        &format!("{name}: the cheapest taproot output"),
        || ours.compile_taproot(nobody()).unwrap(),
        OTHER,
        || theirs.compile_tr(nobody()).unwrap(),
    );
    let options = CompileOptions::default();
    let least_shown = TaprootAim::LeastShown;
    // The other crate stops the program on some policies: they are left out.
    let quietly = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let is_made = std::panic::catch_unwind(|| theirs.compile_tr_private_experimental(nobody()));
    std::panic::set_hook(quietly);
    if is_made.is_ok() {
        compare(
            &format!("{name}: the taproot output that shows the least"),
            || {
                ours.compile_taproot_with(nobody(), least_shown, &options)
                    .unwrap()
            },
            OTHER,
            || theirs.compile_tr_private_experimental(nobody()).unwrap(),
        );
    }
}

fn times_of_abstract_policy(name: &str, concrete: &str) {
    let ours = our_policy(concrete).unwrap().lift().unwrap();
    let text = ours.to_string();
    let theirs = text.parse::<TheirAbstractPolicy>().unwrap();
    compare(
        &format!("{name}: read what it asks for"),
        || our_abstract_policy(&text).unwrap(),
        OTHER,
        || text.parse::<TheirAbstractPolicy>().unwrap(),
    );
    compare(
        &format!("{name}: write what it asks for"),
        || ours.to_string(),
        OTHER,
        || theirs.to_string(),
    );
    compare(
        &format!("{name}: in a fixed order"),
        || ours.clone().sorted(),
        OTHER,
        || theirs.clone().sorted(),
    );
    compare(
        &format!("{name}: with nothing useless"),
        || ours.clone().normalized(),
        OTHER,
        || theirs.clone().normalized(),
    );
    let (sorted, their_sorted) = (ours.clone().sorted(), theirs.clone().sorted());
    // The other crate does not answer beyond twenty conditions: a refusal is not timed beside an answer.
    if theirs.clone().entails(their_sorted.clone()).is_some() {
        compare(
            &format!("{name}: whether it asks for as much in another order"),
            || ours.entails(&sorted),
            OTHER,
            || theirs.clone().entails(their_sorted.clone()),
        );
    }
    times_of_what_is_left(name, &ours, &theirs);
}

/// What a policy still asks for later on, and what it says of itself.
fn times_of_what_is_left(name: &str, ours: &AbstractPolicy<String>, theirs: &TheirAbstractPolicy) {
    compare(
        &format!("{name}: at an age"),
        || ours.clone().at_age(Sequence(AGE)),
        OTHER,
        || {
            let age = relative::LockTime::from_consensus(AGE).unwrap();
            theirs.clone().at_age(age)
        },
    );
    compare(
        &format!("{name}: at a block"),
        || ours.clone().at_lock_time(LockTime(BLOCK)),
        OTHER,
        || {
            let block = absolute::LockTime::from_consensus(BLOCK);
            theirs.clone().at_lock_time(block)
        },
    );
    compare(
        &format!("{name}: its locks and its fewest keys"),
        || (ours.older_locks(), ours.after_locks(), ours.fewest_keys()),
        OTHER,
        || {
            let locks = (theirs.relative_timelocks(), theirs.absolute_timelocks());
            (locks, theirs.minimum_n_keys(), theirs.n_keys())
        },
    );
}
