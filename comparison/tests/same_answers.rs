// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Thousands of expressions made at random, judged, written, measured and spent by both crates.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

#[path = "../../tests/support/mod.rs"]
mod support;

use bitcoin2050_miniscript::{Fragment, Miniscript, ScriptContext};
use bitcoin2050_miniscript_comparison::samples::{
    Holder, Keys, TheirNames, hash160_of, our_verdict, ours, their_verdict, theirs,
};

use miniscript::Segwitv0;
use support::random::{self, Random};
use support::{CONTEXTS, name_of};

const EXPRESSION_COUNT: usize = 20_000;
const KEY_COUNT: u16 = 12;

/// The texts of expressions in a witness script that both crates read.
fn texts(seed: u64) -> Vec<String> {
    let expressions = random::valid_expressions(seed, EXPRESSION_COUNT, ScriptContext::WitnessV0);
    let texts = expressions.iter().map(support::text_of);
    texts.collect()
}

/// What `wallet` has, for both crates.
fn holder(random: &mut Random, keys: &Keys) -> Holder {
    let wallet = random::wallet(random, ScriptContext::WitnessV0);
    let mut holder = Holder::default();
    holder.open_after = wallet.open_after;
    holder.open_older = wallet.open_older;
    for key in &wallet.keys {
        holder.sign_with(keys.named(&name_of(key)).unwrap());
    }
    for (_, hash, secret) in wallet.preimages {
        holder.secrets.insert(hash, secret.try_into().unwrap());
    }
    holder
}

/// Whether a part of `expression` is `0`, which the shorter forms `l:`, `u:` and `and_n` hide.
fn has_a_zero(text: &str) -> bool {
    text.split(['(', ',', ')', ':']).any(|word| word == "0")
}

/// Whether `d:` wraps a part of the expression.
fn has_a_dup_if(expression: &support::Expression) -> bool {
    let mut parts = expression.expressions();
    parts.any(|part| part.fragment() == Fragment::DupIf)
}

/// The two crates agree but for two things, on which nodes say what ours says: a part that nothing satisfies, and `d:` in a leaf, where the
/// network makes sure that it leaves an exact 1.
#[test]
fn passing_both_crates_read_the_same_expressions_and_find_the_same_ones_sane() {
    let (mut sane, mut told_otherwise) = (0, 0);
    for context in CONTEXTS {
        let mut random = Random::new(21);
        for _ in 0..EXPRESSION_COUNT {
            let text = random::text(&mut random, context);
            let verdicts = (our_verdict(&text, context), their_verdict(&text, context));
            sane += usize::from(verdicts == (Some(true), Some(true)));
            if verdicts.0 != verdicts.1 {
                let is_in_a_leaf = context == ScriptContext::Tapscript;
                let is_dup_if = is_in_a_leaf && has_a_dup_if(&support::read(&text, context));
                assert!(is_dup_if || has_a_zero(&text), "{text}: {verdicts:?}");
                told_otherwise += 1;
            }
        }
    }
    assert!(sane > EXPRESSION_COUNT / 2, "{sane}");
    assert!(told_otherwise < sane / 10, "{told_otherwise}");
}

#[test]
fn inverse_both_crates_write_the_same_scripts_and_the_same_texts() {
    let keys = Keys::new(KEY_COUNT);
    for text in texts(22) {
        let (ours, theirs) = (ours(&text, &keys).unwrap(), theirs(&text, &keys).unwrap());
        let script = ours.to_script(hash160_of).unwrap();
        assert_eq!(script, theirs.encode().to_bytes(), "{text}");
        let read = Miniscript::parse_unchecked(&text, ScriptContext::WitnessV0, |name| {
            Some(name.to_owned())
        });
        let their_text = TheirNames::<Segwitv0>::from_str_insane(&text).unwrap();
        if !has_a_zero(&text) {
            // `or_i(0,0)` has two short forms.
            assert_eq!(read.unwrap().to_string(), their_text.to_string());
        }
    }
}

/// Of the same signatures and secrets, both make a witness for a sane expression, of the same size, or none. Two ways may have the same size.
#[test]
fn passing_both_crates_give_a_witness_of_the_same_size() {
    let keys = Keys::new(KEY_COUNT);
    let mut random = Random::new(23);
    let (mut spent, mut same) = (0, 0);
    for text in texts(24) {
        let (ours, theirs) = (ours(&text, &keys).unwrap(), theirs(&text, &keys).unwrap());
        if ours.check().is_err() {
            continue;
        }
        let holder = holder(&mut random, &keys);
        let witnesses = [ours.satisfy(&holder).ok(), theirs.satisfy(&holder).ok()];
        let sizes = witnesses.each_ref().map(|witness| {
            let elements = witness.as_ref().map(|elements| elements.iter());
            elements.map(|elements| elements.map(|element| element.len() + 1).sum::<usize>())
        });
        assert_eq!(sizes[0], sizes[1], "{text}: {witnesses:02x?}");
        spent += usize::from(witnesses[0].is_some());
        same += usize::from(witnesses[0].is_some() && witnesses[0] == witnesses[1]);
    }
    assert!(same > spent * 9 / 10 && spent > 1_000, "{same} of {spent}");
}

/// What a spending costs at most. The other crate counts the ways that a stranger can change as well, which showing a secret or `0` makes, and
/// counts `d:` otherwise.
#[test]
fn neutral_both_crates_measure_the_same_costs() {
    let keys = Keys::new(KEY_COUNT);
    let mut compared = 0;
    for text in texts(25) {
        let read = support::read(&text, ScriptContext::WitnessV0);
        let shows_a_secret = read.expressions().any(|part| !part.hash().is_empty());
        if shows_a_secret || has_a_zero(&text) || has_a_dup_if(&read) {
            continue;
        }
        let (ours, theirs) = (ours(&text, &keys).unwrap(), theirs(&text, &keys).unwrap());
        let Some(costs) = ours.costs() else {
            assert!(theirs.max_satisfaction_size().is_err(), "{text}");
            continue;
        };
        let elements = theirs.max_satisfaction_witness_elements().unwrap();
        let bytes = theirs.max_satisfaction_size().unwrap();
        // The other crate counts the script as an element, and adds some bytes to a `thresh` of one part.
        assert_eq!(costs.witness_elements as usize + 1, elements, "{text}");
        let our_bytes = costs.witness_bytes as usize;
        let has_a_thresh = text.contains("thresh(");
        assert!(
            our_bytes == bytes || has_a_thresh && our_bytes < bytes,
            "{text}"
        );
        compared += 1;
    }
    assert!(compared > EXPRESSION_COUNT / 4, "{compared}");
}
