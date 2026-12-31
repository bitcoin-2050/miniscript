// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The cases that nodes check themselves against one by one, and those that are too long to be in a table: the values alone come from their
//! tests.

mod support;

use bitcoin2050_miniscript::{
    Flaw, Miniscript, ParseError, ParseErrorReason, ScriptContext, ScriptError,
};

use ScriptContext::{Tapscript, WitnessV0};
use support::keys::{KnownKeys, bytes_of};
use support::{CONTEXTS, Expression};

const KEY_A: &str = "03d30199d74fb5a22d47b6e054e2f378cedacffcb89904a61d75d0dbd407143e65";
const KEY_B: &str = "03fff97bd5755eeea420453a14355235d382f6472f8568a18b2f057a1460297556";
const KEY_C: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const KEY_D: &str = "03cdabb7f2dce7bfbd8a0b9570c6fd1e712e5d64045e9d6b517b3d5072251dc204";

fn read(text: &str, context: ScriptContext) -> Expression {
    let keys = KnownKeys::new(context);
    let read = Miniscript::parse_unchecked(text, context, |key| keys.read(key));
    read.unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn flaw_of(expression: &Expression) -> Option<Flaw> {
    expression.check().err().map(|insane| insane.flaw)
}

/// The key of a secret key from 1 to 26, by its letter.
fn letter(number: u8) -> char {
    char::from(b'A' + number)
}

/// More than twenty keys fit in a `multi_a`.
#[test]
fn passing_a_multi_a_of_21_keys_is_written_as_nodes_write_it() {
    let keys: Vec<String> = (0..21)
        .map(|number| format!(",{}", letter(number)))
        .collect();
    let expression = read(&format!("multi_a(1{})", keys.concat()), Tapscript);

    let script = expression.to_script(|_| [0; 20]).unwrap();

    let known = include_str!("data/known_multi_a_of_21_keys.txt").trim_end();
    assert_eq!(script, bytes_of(known));
    let costs = expression.costs().unwrap();
    assert_eq!(
        (
            costs.operations,
            costs.witness_elements,
            costs.stack_elements
        ),
        (22, 21, 22)
    );
}

/// `and_b(pk(K0),a:and_b(pk(K1),a:...))`: more operations than a witness script may have, or more elements, or more bytes. A leaf may.
#[test]
fn passing_a_leaf_holds_what_no_witness_script_does() {
    for key_count in [99_u32, 110, 200] {
        let mut text = "pk(K0)".to_owned();
        for number in 1..key_count {
            text = format!("and_b(pk(K{number}),a:{text})");
        }

        let in_a_leaf = support::read(&text, Tapscript);
        let in_a_script =
            Miniscript::parse(&text, WitnessV0, |name| support::key_named(name, WitnessV0));

        assert_eq!(flaw_of(&in_a_leaf), None);
        assert_ne!(in_a_script.err(), None, "{key_count}");
        let costs = in_a_leaf.costs().unwrap();
        assert_eq!(costs.operations, key_count + (key_count - 1) * 3);
        assert_eq!(
            (costs.witness_elements, costs.stack_elements),
            (key_count, key_count + 1)
        );
    }
}

/// A script that holds a thousand elements while it runs, and one that holds one more.
#[test]
fn breaking_a_script_that_holds_a_thousand_and_one_elements_is_not_sane() {
    let nested = |count: usize| {
        let before = "and_b(older(1),a:".repeat(count);
        read(&format!("{before}pk(A){}", ")".repeat(count)), Tapscript)
    };
    let (fullest, too_full) = (nested(998), nested(999));

    assert_eq!(flaw_of(&fullest), None);
    assert_eq!(fullest.costs().unwrap().stack_elements, 1_000);
    assert_eq!(flaw_of(&too_full), Some(Flaw::TooCostly));
    let costs = too_full.costs().unwrap();
    assert_eq!(
        (
            costs.operations,
            costs.witness_elements,
            costs.stack_elements
        ),
        (3_997, 1, 1_001)
    );
}

/// The witness alone fills the stack before the first operation: a signature, and one element for each choice.
#[test]
fn breaking_a_witness_of_a_thousand_and_one_elements_is_not_sane() {
    let nested = |count: usize| {
        let text = format!("{}pk(A){}", "or_i(".repeat(count), ",0)".repeat(count));
        read(&text, Tapscript)
    };
    let (fullest, too_full) = (nested(999), nested(1_000));

    assert_eq!(flaw_of(&fullest), None);
    assert_eq!(fullest.costs().unwrap().stack_elements, 1_000);
    assert_eq!(flaw_of(&too_full), Some(Flaw::TooCostly));
    assert_eq!(too_full.costs().unwrap().stack_elements, 1_001);
}

#[test]
fn breaking_the_scripts_that_nodes_do_not_read_are_not_read() {
    // Each with where it stops making sense, read from its end: in a witness script, then in a leaf.
    let scripts = [
        // `multi_a` without any key, or without the first one, or with an operation before it.
        ("ac519c", [2, 0]),
        (
            "ba20c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ba519c",
            [36, 0],
        ),
        (
            "ac2079be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ac20c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ba519c",
            [70, 0],
        ),
        // A push longer than it needs to be.
        (
            "0000210232780000feff00ffffffffffff21ff005f00ae21ae00000000060602060406564c2102320000060900fe00005f00ae21ae00100000060606060606000000000000000000000000000000000000000000000000000000000000000000",
            [36, 36],
        ),
        // Two operations where one does the same.
        (
            "2103a0434d9e47f3c86235477c7b1ae6ae5d3442d49b1943c2b752a68e2a47e247c7ac6951",
            [34, 34],
        ),
    ];
    for (script, positions) in scripts {
        for (context, position) in CONTEXTS.into_iter().zip(positions) {
            let read_key = |key: &[u8]| Some(key.to_vec());
            let read = Miniscript::from_script(&bytes_of(script), context, read_key, |_| None);
            let refused = Err(ScriptError::NotMiniscript { position });
            assert_eq!(read, refused, "{script} in {context:?}");
        }
    }
}

/// The operations count the keys, the witness counts the signatures.
#[test]
fn derived_a_multi_counts_its_keys_as_operations_and_its_signatures_as_elements() {
    let costs = read(&format!("multi(1,{KEY_A},{KEY_B},{KEY_C})"), WitnessV0)
        .costs()
        .unwrap();

    assert_eq!((costs.operations, costs.witness_elements), (4, 2));
}

/// The same key in two parts, whatever they are and wherever they are.
#[test]
fn breaking_a_key_that_is_there_twice_is_found_wherever_it_is() {
    let repeated = [
        format!("and_v(v:pk({KEY_A}),pk({KEY_A}))"),
        format!("or_b(c:pk_k({KEY_A}),ac:pk_h({KEY_A}))"),
        format!("or_i(and_b(pk({KEY_A}),s:pk({KEY_B})),and_b(older(1),s:pk({KEY_A})))"),
    ];
    for text in repeated {
        assert_eq!(
            flaw_of(&read(&text, WitnessV0)),
            Some(Flaw::RepeatedKey),
            "{text}"
        );
    }
    assert_eq!(flaw_of(&read(&format!("pk({KEY_A})"), WitnessV0)), None);
    // On two levels, with a witness that a stranger can change, which is told first.
    let on_two_levels =
        format!("thresh(2,pkh({KEY_A}),s:pk({KEY_B}),a:and_b(dv:older(1),s:pk({KEY_A})))");
    let expression = read(&on_two_levels, WitnessV0);
    assert_eq!(flaw_of(&expression), Some(Flaw::Malleable));
    // `d:` leaves no exact 1 in a witness script.
    let minimal_if =
        format!("thresh(3,c:pk_k({KEY_A}),sc:pk_k({KEY_B}),sc:pk_k({KEY_C}),sdv:older(32))");
    assert_eq!(flaw_of(&read(&minimal_if, WitnessV0)), Some(Flaw::Invalid));
}

/// Two flaws, of which the deeper is told: it can be spent without a signature, and a part of it waits for two kinds of time.
#[test]
fn neutral_of_two_flaws_the_deepest_is_told() {
    let text = format!("or_i(and_b(after(1),a:after(1000000000)),pk({KEY_D}))");
    let expression = read(&text, WitnessV0);

    let insane = expression.check().unwrap_err();

    assert_eq!(insane.flaw, Flaw::MixedLocks);
    let part = expression
        .map_keys(|_| "KEY")
        .expression(insane.place)
        .unwrap()
        .to_string();
    assert_eq!(part, "and_b(after(1),a:after(1000000000))");
}

#[test]
fn breaking_a_number_has_no_sign() {
    let keys = KnownKeys::new(WitnessV0);
    let texts = [
        ("after(-1)".to_owned(), 6),
        ("after(+1)".to_owned(), 6),
        (format!("thresh(-1,pk({KEY_D}))"), 7),
        (format!("multi(+1,{KEY_D})"), 6),
    ];
    for (text, position) in texts {
        let read = Miniscript::parse_unchecked(&text, WitnessV0, |key| keys.read(key));
        let reason = ParseErrorReason::BadNumber;
        assert_eq!(read, Err(ParseError { position, reason }), "{text}");
    }
}
