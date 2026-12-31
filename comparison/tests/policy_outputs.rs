// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The outputs that policies become, and what descriptors ask for, by both crates.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

#[path = "../../tests/support/mod.rs"]
mod support;
#[path = "../../tests/support/policies.rs"]
mod written;

use std::str::FromStr;

use bitcoin2050_miniscript::descriptor::OutputDescriptor;
use bitcoin2050_miniscript::policy::{CompileError, OutputTarget};
use bitcoin2050_miniscript::{Allowed, Insane};
use miniscript::policy::concrete::DescriptorCtx;
use miniscript::policy::{Concrete, Liftable};
use miniscript::{BareCtx, Descriptor, Legacy, Segwitv0, Tap};
use support::random::Random;
use written::{Writer, named, read_policy};

/// How many policies each test makes: `POLICIES` changes it.
fn policy_count() -> usize {
    std::env::var("POLICIES").map_or(1_500, |count| count.parse().unwrap())
}

type Target = OutputTarget<String>;

/// The five kinds of outputs.
fn targets() -> [Target; 5] {
    [
        OutputTarget::Bare,
        OutputTarget::ScriptHash,
        OutputTarget::WitnessScriptHash,
        OutputTarget::ScriptHashWitnessScriptHash,
        OutputTarget::Taproot {
            unspendable_key: Some("nobody".to_owned()),
        },
    ]
}

fn theirs(text: &str, target: &Target) -> Option<Descriptor<String>> {
    let policy = Concrete::<String>::from_str(text).ok()?;
    let made = match target {
        OutputTarget::Bare => policy.compile_to_descriptor::<BareCtx>(DescriptorCtx::Bare),
        OutputTarget::ScriptHash => policy.compile_to_descriptor::<Legacy>(DescriptorCtx::Sh),
        OutputTarget::WitnessScriptHash => {
            policy.compile_to_descriptor::<Segwitv0>(DescriptorCtx::Wsh)
        }
        OutputTarget::ScriptHashWitnessScriptHash => {
            policy.compile_to_descriptor::<Segwitv0>(DescriptorCtx::ShWsh)
        }
        OutputTarget::Taproot { unspendable_key } => {
            policy.compile_to_descriptor::<Tap>(DescriptorCtx::Tr(unspendable_key.clone()))
        }
    };
    made.ok()
}

/// A descriptor of either crate, as ours reads it whatever it is worth.
fn read(text: &str) -> OutputDescriptor<String> {
    let read = OutputDescriptor::parse_allowing(text, Allowed::EVERYTHING, named);
    read.unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn lifted(text: &str) -> Result<String, (usize, Insane)> {
    read(text).lift().map(|asked| asked.to_string())
}

/// Both crates have an output of the same kind for the same policies, and it asks for the same. Ours has some more: the scripts of their own that
/// nodes relay, and those behind a P2SH output that the signers alone can change.
#[test]
fn passing_both_crates_make_an_output_of_the_same_policies() {
    let mut random = Random::new(101);
    let mut both_made = 0;
    for round in 0..policy_count() {
        let text = Writer::new(&mut random).policy(1 + round % 6);
        let policy = read_policy(&text);
        for target in targets() {
            let ours = policy.compile_to_descriptor(target.clone());
            let theirs = theirs(&text, &target);
            let theirs = theirs.map(|made| made.to_string());
            let is_safe = |made: &&String| read(made).check().is_ok();
            let Some(theirs) = theirs.as_ref().filter(is_safe) else {
                continue;
            };
            let ours = ours.unwrap_or_else(|error| panic!("{text}: {error}, not {theirs}"));
            let (done, wanted) = (ours.lift().unwrap(), read(theirs).lift().unwrap());
            assert_eq!(done.entails(&wanted), Some(true), "{ours} {theirs}");
            assert_eq!(wanted.entails(&done), Some(true), "{ours} {theirs}");
            both_made += 1;
        }
    }
    assert!(both_made > policy_count(), "{both_made}");
}

#[test]
fn breaking_both_crates_refuse_the_same_policies() {
    let unsafe_ones = [
        "older(5)",
        "or(pk(A),older(5))",
        "and(pk(A),pk(A))",
        "and(pk(A),or(older(5),older(6)))",
        "or(pk(A),and(pk(B),and(older(5),older(4194305))))",
    ];
    for text in unsafe_ones {
        for target in targets() {
            assert!(theirs(text, &target).is_none(), "{text}");
            let refused = read_policy(text).compile_to_descriptor(target);
            assert!(matches!(refused, Err(CompileError::Insane(_))), "{text}");
        }
    }
    let nobody = OutputTarget::Taproot {
        unspendable_key: None,
    };
    let together = "and(pk(A),pk(B))";
    assert!(theirs(together, &nobody).is_none());
    let refused = read_policy(together).compile_to_descriptor(nobody);
    assert_eq!(refused, Err(CompileError::NoInternalKey));
}

/// Every kind of descriptor, and those that the other crate made of policies.
#[test]
fn passing_both_crates_say_the_same_of_what_a_descriptor_asks_for() {
    let mut texts: Vec<String> = [
        "pk(A)",
        "multi(2,A,B,C)",
        "pkh(A)",
        "wpkh(A)",
        "sh(wpkh(A))",
        "sh(multi(1,A,B))",
        "sh(sortedmulti(2,A,B,C))",
        "wsh(sortedmulti(2,A,B))",
        "sh(wsh(and_v(v:pk(A),older(5))))",
        "tr(A)",
        "tr(A,pk(B))",
        "tr(A,{and_v(v:pk(B),after(5)),{multi_a(2,C,D,E),pk(F)}})",
    ]
    .map(str::to_owned)
    .to_vec();
    let mut random = Random::new(102);
    for round in 0..policy_count() {
        let text = Writer::new(&mut random).policy(1 + round % 7);
        let made = targets().map(|target| theirs(&text, &target));
        texts.extend(made.into_iter().flatten().map(|made| made.to_string()));
    }
    for text in &texts {
        let theirs = Descriptor::<String>::from_str(text).map(|read| read.lift().unwrap());
        // The other crate reads no malleable script, not even one that it made.
        let Ok(theirs) = theirs else {
            continue;
        };
        assert_eq!(
            lifted(text).unwrap(),
            theirs.normalized().to_string(),
            "{text}"
        );
    }
}
