// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Expressions made at random, sane or not, spent by both crates in ways that others could change; and the plans of both, before anything is signed.
//! `CASES=100000` asks for more of them than the usual two thousand.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

#[path = "../../tests/support/mod.rs"]
mod support;

use bitcoin2050_miniscript::ScriptContext;
use bitcoin2050_miniscript_comparison::samples::{Holder, Keys, ours, theirs};
use miniscript::miniscript::satisfy::Witness;
use support::name_of;
use support::random::{self, Random};

const KEY_COUNT: u16 = 12;

fn case_count() -> usize {
    let asked = std::env::var("CASES").ok();
    asked.map_or(2_000, |count| count.parse().unwrap())
}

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

fn bytes_of(witness: &[Vec<u8>]) -> usize {
    witness.iter().map(|element| element.len() + 1).sum()
}

/// Whoever accepts that others change the witness gets one from both crates or from none, and never a heavier one from ours.
#[test]
fn passing_both_find_a_witness_that_others_could_change() {
    let keys = Keys::new(KEY_COUNT);
    let mut random = Random::new(71);
    let (mut same, mut as_heavy, mut lighter, mut by_none) = (0, 0, 0, 0);
    for expression in random::valid_expressions(71, case_count(), ScriptContext::WitnessV0) {
        let text = support::text_of(&expression);
        let (Some(our_expression), Some(their_expression)) =
            (ours(&text, &keys), theirs(&text, &keys))
        else {
            continue;
        };
        let holder = holder(&mut random, &keys);
        let own = our_expression.satisfy_even_if_malleable(&holder).ok();
        let their = their_expression.satisfy_malleable(&holder).ok();
        match (own, their) {
            (None, None) => by_none += 1,
            (Some(own), Some(their)) if own == their => same += 1,
            (Some(own), Some(their)) => {
                let (own, their) = (bytes_of(&own), bytes_of(&their));
                assert!(own <= their, "{text}: {own} {their}");
                if own == their {
                    as_heavy += 1;
                } else {
                    lighter += 1;
                }
            }
            (own, their) => panic!("{text}: {own:?} {their:?}"),
        }
    }
    println!(
        "measure changeable: {same} same, {as_heavy} as heavy, {lighter} lighter, {by_none} by none"
    );
    assert!(same > case_count() / 10, "{same}");
}

/// The size of what a plan leaves room for: the signatures of these tests are all as long as they are said to be.
#[test]
fn derived_both_plan_as_much_as_they_do() {
    let keys = Keys::new(KEY_COUNT);
    let mut random = Random::new(72);
    let (mut planned, mut lighter) = (0, 0);
    for expression in random::valid_expressions(72, case_count(), ScriptContext::WitnessV0) {
        let text = support::text_of(&expression);
        let (Some(our_expression), Some(their_expression)) =
            (ours(&text, &keys), theirs(&text, &keys))
        else {
            continue;
        };
        let holder = holder(&mut random, &keys);
        let own = our_expression.plan_even_if_malleable(&holder).ok();
        let their = their_expression.build_template_mall(&holder);
        let Witness::Stack(their_elements) = their.stack else {
            assert_eq!(own, None, "{text}");
            continue;
        };
        let own = own.unwrap();
        let filled = own.fill(&holder).unwrap();
        assert_eq!(own.witness_bytes(), bytes_of(&filled), "{text}");
        let their_filled = their_elements
            .iter()
            .map(|element| element.satisfy_self(&holder).unwrap());
        let their_bytes = bytes_of(&their_filled.collect::<Vec<_>>());
        assert!(own.witness_bytes() <= their_bytes, "{text}");
        lighter += usize::from(own.witness_bytes() < their_bytes);
        planned += 1;
    }
    println!("measure planned: {planned}, {lighter} lighter");
    assert!(planned > case_count() / 10, "{planned}");
}
