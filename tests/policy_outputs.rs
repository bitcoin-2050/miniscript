// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The descriptors that policies become, and what descriptors ask for.

#![cfg(all(feature = "policy", feature = "descriptors"))]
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

use bitcoin2050_miniscript::Flaw;
use bitcoin2050_miniscript::descriptor::OutputDescriptor;
use bitcoin2050_miniscript::policy::{CompileError, CompileOptions, OutputTarget};
use support::random::Random;
use written::{Writer, named, read_policy};

type Target = OutputTarget<String>;

const TAPROOT: Target = OutputTarget::Taproot {
    unspendable_key: None,
};

fn output(text: &str, target: Target) -> Result<String, CompileError> {
    let output = read_policy(text).compile_to_descriptor(target)?;
    Ok(format!("{output:#}"))
}

fn lifted(text: &str) -> String {
    let descriptor =
        OutputDescriptor::parse_allowing(text, bitcoin2050_miniscript::Allowed::EVERYTHING, named);
    descriptor.unwrap().lift().unwrap().to_string()
}

#[test]
fn passing_each_kind_of_output_has_the_policy_in_its_own_script() {
    let policy = "or(9@pk(A),1@and(pk(B),older(4320)))";
    let cases = [
        (
            OutputTarget::ScriptHash,
            "sh(or_d(pk(A),and_v(v:pkh(B),older(4320))))",
        ),
        (
            OutputTarget::WitnessScriptHash,
            "wsh(or_d(pk(A),and_v(v:pkh(B),older(4320))))",
        ),
        (
            OutputTarget::ScriptHashWitnessScriptHash,
            "sh(wsh(or_d(pk(A),and_v(v:pkh(B),older(4320)))))",
        ),
        (TAPROOT, "tr(A,and_v(v:pk(B),older(4320)))"),
    ];
    for (target, wanted) in cases {
        assert_eq!(output(policy, target).unwrap(), wanted);
    }
    let two_of_three = output("thresh(2,pk(A),pk(B),pk(C))", OutputTarget::Bare);
    assert_eq!(two_of_three.unwrap(), "multi(2,A,B,C)");
}

#[test]
fn passing_a_descriptor_says_what_it_asks_for() {
    let cases = [
        ("pkh(A)", "pk(A)"),
        ("wpkh(A)", "pk(A)"),
        ("sh(wpkh(A))", "pk(A)"),
        ("tr(A)", "pk(A)"),
        ("sh(sortedmulti(2,A,B,C))", "thresh(2,pk(A),pk(B),pk(C))"),
        (
            "wsh(or_d(pk(A),and_v(v:pkh(B),older(5))))",
            "or(pk(A),and(pk(B),older(5)))",
        ),
        (
            "tr(A,{pk(B),{multi_a(1,C,D),and_v(v:pk(E),after(6))}})",
            "or(pk(A),pk(B),pk(C),pk(D),and(pk(E),after(6)))",
        ),
    ];
    for (text, wanted) in cases {
        assert_eq!(lifted(text), wanted, "{text}");
    }
}

#[test]
fn breaking_a_policy_that_the_output_cannot_have_is_refused() {
    let policy = "and(pk(A),older(5))";
    assert_eq!(
        output(policy, OutputTarget::Bare),
        Err(CompileError::NotRelayed)
    );
    assert_eq!(output(policy, TAPROOT), Err(CompileError::NoInternalKey));
    let options = CompileOptions {
        work: 1,
        ..CompileOptions::default()
    };
    let stopped =
        read_policy(policy).compile_to_descriptor_with(OutputTarget::WitnessScriptHash, &options);
    assert_eq!(stopped, Err(CompileError::TooMuchWork));
}

/// The leaf that is wrong is told by its place.
#[test]
fn breaking_a_leaf_that_no_transaction_spends_is_not_lifted() {
    let text = "tr(A,{pk(B),and_v(v:pk(C),and_v(v:older(5),older(4194309)))})";
    let everything = bitcoin2050_miniscript::Allowed::EVERYTHING;
    let descriptor = OutputDescriptor::parse_allowing(text, everything, named).unwrap();
    let (leaf, insane) = descriptor.lift().unwrap_err();
    assert_eq!((leaf, insane.flaw), (1, Flaw::MixedLocks));
}

/// The key that nobody has is one more way to spend, for who would have it.
#[test]
fn neutral_an_unspendable_key_is_there_only_when_the_policy_has_none_alone() {
    let nobody = OutputTarget::Taproot {
        unspendable_key: Some("nobody".to_owned()),
    };
    let own = output("or(pk(A),and(pk(B),older(5)))", nobody.clone()).unwrap();
    assert_eq!(own, "tr(A,and_v(v:pk(B),older(5)))");
    let without = output("and(pk(B),older(5))", nobody).unwrap();
    assert_eq!(without, "tr(nobody,and_v(v:pk(B),older(5)))");
}

#[test]
fn inverse_a_descriptor_that_was_compiled_asks_for_what_the_policy_does() {
    let mut random = Random::new(91);
    let mut compiled = 0;
    while compiled < 400 {
        let text = Writer::new(&mut random).policy(1 + compiled % 8);
        let policy = read_policy(&text);
        if policy.check().is_err() {
            continue;
        }
        let asked = policy.lift().unwrap().sorted();
        for target in [OutputTarget::WitnessScriptHash, TAPROOT] {
            let output = match policy.compile_to_descriptor(target.clone()) {
                Err(CompileError::NoInternalKey) => continue,
                output => output.unwrap(),
            };
            let read = OutputDescriptor::parse(&output.to_string(), named).unwrap();
            assert_eq!(read, output, "{text}");
            if target != TAPROOT {
                assert_eq!(read.lift().unwrap().sorted(), asked, "{text}");
                continue;
            }
            // A tree may be cut in smaller leaves: the words differ, and say the same.
            let done = read.lift().unwrap();
            assert_eq!(done.entails(&asked), Some(true), "{text}");
            assert_eq!(asked.entails(&done), Some(true), "{text}");
        }
        compiled += 1;
    }
}

/// `sh(wsh(…))` is `wsh(…)` behind a hash: one script for both.
#[test]
fn derived_the_two_outputs_of_a_witness_script_have_the_same_one() {
    let policy = "or(9@thresh(2,pk(A),pk(B)),1@and(pk(C),older(5)))";
    let inner = output(policy, OutputTarget::WitnessScriptHash).unwrap();
    let outer = output(policy, OutputTarget::ScriptHashWitnessScriptHash).unwrap();
    assert_eq!(outer, format!("sh({inner})"));
}
