// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Expressions made one part at a time are those that a text gives.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

mod support;

use bitcoin2050_miniscript::{
    BuildError, Expression as Part, Fragment, Kind, Miniscript, ScriptContext,
};
use support::{Expression, read};

const CONTEXTS: [ScriptContext; 3] = [
    ScriptContext::Legacy,
    ScriptContext::WitnessV0,
    ScriptContext::Tapscript,
];

/// `written` made again from its parts, the smallest ones first.
fn made_again(written: &Expression) -> Expression {
    let context = written.context();
    let mut open: Vec<Expression> = Vec::new();
    for part in written.expressions() {
        let own_keys = part.keys().to_vec();
        let one_key = || own_keys[0].clone();
        let long_hash = || part.hash().try_into().unwrap();
        let short_hash = || part.hash().try_into().unwrap();
        let made = match part.fragment() {
            Fragment::False => Miniscript::zero(context),
            Fragment::True => Miniscript::one(context),
            Fragment::Key => Miniscript::pk_k(context, one_key()),
            Fragment::KeyHash => Miniscript::pk_h(context, one_key()),
            Fragment::Older => Miniscript::older(context, part.number()).unwrap(),
            Fragment::After => Miniscript::after(context, part.number()).unwrap(),
            Fragment::Sha256 => Miniscript::sha256(context, long_hash()),
            Fragment::Hash256 => Miniscript::hash256(context, long_hash()),
            Fragment::Ripemd160 => Miniscript::ripemd160(context, short_hash()),
            Fragment::Hash160 => Miniscript::hash160(context, short_hash()),
            Fragment::Multi | Fragment::MultiA => {
                Miniscript::multi(context, part.number(), own_keys).unwrap()
            }
            Fragment::Thresh => {
                let parts = open.split_off(open.len() - part.children().len());
                Miniscript::thresh(part.number(), parts).unwrap()
            }
            fragment @ (Fragment::Alt
            | Fragment::Swap
            | Fragment::Check
            | Fragment::DupIf
            | Fragment::Verify
            | Fragment::NonZero
            | Fragment::ZeroNotEqual
            | Fragment::AndV
            | Fragment::AndB
            | Fragment::OrB
            | Fragment::OrC
            | Fragment::OrD
            | Fragment::OrI
            | Fragment::AndOr) => {
                let parts = open.split_off(open.len() - part.children().len());
                Miniscript::combine(fragment, parts).unwrap()
            }
        };
        open.push(made);
    }
    assert_eq!(open.len(), 1);
    open.pop().unwrap()
}

fn named(name: &str) -> Miniscript<String> {
    Miniscript::pk(ScriptContext::WitnessV0, name.to_owned())
}

#[test]
fn passing_what_is_made_part_by_part_is_what_is_read() {
    for context in CONTEXTS {
        for written in support::random::valid_expressions(41, 3_000, context) {
            assert_eq!(made_again(&written), written);
        }
    }
}

#[test]
fn passing_the_short_names_make_what_they_stand_for() {
    let context = ScriptContext::Tapscript;
    let key = || support::key_named("A", context).unwrap();
    assert_eq!(Miniscript::pk(context, key()), read("pk(A)", context));
    assert_eq!(Miniscript::pkh(context, key()), read("pkh(A)", context));
}

#[test]
fn breaking_parts_that_do_not_fit_together_make_nothing() {
    let context = ScriptContext::WitnessV0;
    let made = |fragment, parts| Miniscript::combine(fragment, parts).unwrap_err();
    let (fragment, count) = (Fragment::AndV, 1);

    // `and_v` needs a first part that leaves nothing.
    assert_eq!(
        made(Fragment::AndV, vec![named("A"), named("B")]),
        BuildError::Misfit
    );
    assert_eq!(
        made(fragment, vec![named("A")]),
        BuildError::PartCount { fragment, count }
    );
    assert_eq!(
        made(Fragment::Thresh, vec![named("A")]),
        BuildError::PartCount {
            fragment: Fragment::Thresh,
            count
        }
    );
    let in_a_leaf = Miniscript::pk(ScriptContext::Tapscript, "B".to_owned());
    assert_eq!(
        made(Fragment::OrD, vec![named("A"), in_a_leaf]),
        BuildError::OtherContext
    );
    assert_eq!(
        Miniscript::<String>::older(context, 0),
        Err(BuildError::BadLock)
    );
    assert_eq!(
        Miniscript::<String>::after(context, 1 << 31),
        Err(BuildError::BadLock)
    );
    assert_eq!(
        Miniscript::thresh(2, vec![named("A")]),
        Err(BuildError::BadThreshold)
    );
    assert_eq!(
        Miniscript::<String>::thresh(0, Vec::new()),
        Err(BuildError::BadThreshold)
    );
}

#[test]
fn breaking_too_many_keys_or_too_long_a_script_make_nothing() {
    let keys = |count: usize| (0..count).map(|key| key.to_string()).collect::<Vec<_>>();
    let made =
        |context, count| Miniscript::multi(context, 1, keys(count)).map(|made| made.script_bytes());

    assert_eq!(
        made(ScriptContext::WitnessV0, 21),
        Err(BuildError::TooManyKeys)
    );
    assert_eq!(made(ScriptContext::Legacy, 16), Err(BuildError::TooLong));
    assert_eq!(made(ScriptContext::Legacy, 15), Ok(513));
    assert_eq!(made(ScriptContext::Tapscript, 999), Ok(999 * 34 + 2));
    assert_eq!(
        made(ScriptContext::Tapscript, 1_000),
        Err(BuildError::TooManyKeys)
    );
}

#[test]
fn neutral_a_part_is_the_same_wherever_it_is_put() {
    let either = Miniscript::combine(Fragment::OrI, vec![named("A"), named("B")]).unwrap();
    let parts: Vec<String> = either
        .root()
        .children()
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(parts, ["pk(A)", "pk(B)"]);
}

#[test]
fn inverse_a_key_written_whole_stays_so_in_what_it_is_part_of() {
    let context = ScriptContext::Legacy;
    let of_length = |length: usize| {
        let key = Miniscript::pk(context, vec![4; length]);
        key.with_key_lengths(Vec::len).unwrap()
    };
    let beside = |key| Miniscript::combine(Fragment::Swap, vec![key]).unwrap();
    for (first, second) in [(33, 65), (65, 33), (65, 65), (33, 33)] {
        let parts = vec![of_length(first), beside(of_length(second))];
        let made = Miniscript::combine(Fragment::AndB, parts).unwrap();
        let script = made.to_script(support::fake_hash160).unwrap();
        assert_eq!(script.len(), first + second + 6);
        assert_eq!(script.len(), made.script_bytes());
    }
}

/// A chain of parts costs no more than what is added to it: a thousand wrappers are not copied a thousand times.
#[test]
fn derived_an_expression_as_deep_as_wanted_is_made() {
    let mut made = named("A");
    for _ in 0..1_000 {
        made = Miniscript::combine(Fragment::ZeroNotEqual, vec![made]).unwrap();
    }
    assert_eq!(made.expressions().count(), 1_002);
    assert_eq!(made.to_string(), format!("{}:pk(A)", "n".repeat(1_000)));
}

/// The type of each part is that of its own parts put together, whoever puts them.
#[test]
fn derived_the_type_of_a_part_is_worked_out_from_those_of_its_own_parts() {
    for context in CONTEXTS {
        for written in support::random::valid_expressions(42, 1_000, context) {
            for part in written.expressions() {
                let kinds: Vec<Kind> = part.children().iter().map(|part| part.kind()).collect();
                let made = Kind::of_fragment(part.fragment(), part.number(), &kinds, context);
                assert_eq!(made, Some(part.kind()));
            }
        }
    }
    let signed = named("A").kind();
    let context = ScriptContext::WitnessV0;
    assert_eq!(
        Kind::of_fragment(Fragment::AndB, 0, &[signed], context),
        None
    );
    assert_eq!(
        Kind::of_fragment(Fragment::Key, 0, &[signed], context),
        None
    );
    assert_eq!(Kind::of_fragment(Fragment::Thresh, 1, &[], context), None);
    assert!(signed.is_at_least(signed) && !Kind::default().is_at_least(signed));
}

/// The parts from the root are those of the text, from its start.
#[test]
fn inverse_the_parts_are_seen_in_either_order() {
    let expression = read(
        "or_d(pk(A),and_v(v:pk(B),older(9)))",
        ScriptContext::WitnessV0,
    );
    let from_the_root: Vec<usize> = expression
        .expressions_from_the_root()
        .map(Part::place)
        .collect();
    let mut sorted = from_the_root.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted,
        (0..expression.expressions().len()).collect::<Vec<_>>()
    );
    assert_eq!(from_the_root[0], expression.root().place());
    let locks = expression
        .expressions_from_the_root()
        .map(Part::fragment)
        .filter(|fragment| matches!(fragment, Fragment::Older | Fragment::Verify));
    assert_eq!(
        locks.collect::<Vec<_>>(),
        [Fragment::Verify, Fragment::Older]
    );
}
