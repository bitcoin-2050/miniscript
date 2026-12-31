// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The known expressions again, read this time from their scripts: what a script is known to be, in each of the two contexts, is what is
//! found in it.

mod support;

use bitcoin2050_miniscript::{Miniscript, ScriptContext, ScriptError};
use serde_json::Value;

use support::Expression;
use support::keys::{KnownKeys, bytes_of};

const ROW_COUNT: usize = 97;
const WITNESS_V0_SCRIPT_COUNT: usize = 35;
const TAPSCRIPT_COUNT: usize = 28;
/// Nine that are no tapscript, two that are nothing else.
const ONE_CONTEXT_COUNT: usize = 11;
const ROWS_WITHOUT_SCRIPT_COUNT: usize = 58;

fn rows() -> Vec<Value> {
    let rows: Vec<Value> =
        serde_json::from_str(include_str!("data/known_expressions.json")).unwrap();
    assert_eq!(rows.len(), ROW_COUNT);
    rows
}

fn says(row: &Value, name: &str) -> bool {
    let modes = row["mode"].as_array().unwrap();
    modes.iter().any(|mode| mode == name)
}

/// The scripts of one context, and how a row says that its expression is invalid there.
struct Column {
    context: ScriptContext,
    name: &'static str,
    invalid_here: &'static str,
}

const WITNESS_V0: Column = Column {
    context: ScriptContext::WitnessV0,
    name: "script",
    invalid_here: "P2WSH_INVALID",
};
const TAPSCRIPT: Column = Column {
    context: ScriptContext::Tapscript,
    name: "tapscript",
    invalid_here: "TAPSCRIPT_INVALID",
};

/// The scripts of `column`, with the row of each. The script of an expression invalid everywhere is left out: nothing ever makes it, and it
/// may be that of another expression.
fn scripts_of(column: &Column) -> Vec<(Value, Vec<u8>)> {
    let mut scripts = Vec::new();
    for row in rows() {
        let is_made = !says(&row, "INVALID") && !says(&row, column.invalid_here);
        if let (true, Some(script)) = (is_made, row[column.name].as_str()) {
            let script = bytes_of(script);
            scripts.push((row, script));
        }
    }
    scripts
}

fn read(script: &[u8], context: ScriptContext) -> Result<Expression, ScriptError> {
    let keys = KnownKeys::new(context);
    let read_key = |key: &[u8]| Some(key.to_vec());
    Miniscript::from_script(script, context, read_key, |hash| keys.of_hash(hash))
}

#[test]
fn passing_every_known_script_is_the_miniscript_that_it_is_said_to_be() {
    let mut counts = Vec::new();
    for column in [WITNESS_V0, TAPSCRIPT] {
        let scripts = scripts_of(&column);
        for (row, script) in &scripts {
            let read = read(script, column.context);
            let read = read.unwrap_or_else(|error| panic!("{error}: {row}"));
            let kind = read.kind();
            assert_eq!(read.script_bytes(), script.len(), "{row}");
            assert_eq!(
                kind.has_letter('m'),
                says(row, "NONMAL"),
                "malleability: {row}"
            );
            assert_eq!(
                kind.has_letter('s'),
                says(row, "NEEDSIG"),
                "signature: {row}"
            );
            assert_eq!(
                kind.has_letter('k'),
                !says(row, "TIMELOCKMIX"),
                "locks: {row}"
            );
        }
        counts.push(scripts.len());
    }
    assert_eq!(counts, [WITNESS_V0_SCRIPT_COUNT, TAPSCRIPT_COUNT]);
}

/// The keys of the other context are given as long as this one asks for: what refuses the script is then the rest of it.
#[test]
fn breaking_an_expression_of_one_context_alone_is_not_read_in_the_other() {
    let mut refused = 0;
    for (made_in, read_in) in [(WITNESS_V0, TAPSCRIPT), (TAPSCRIPT, WITNESS_V0)] {
        for (row, script) in scripts_of(&made_in) {
            if says(&row, read_in.invalid_here) {
                let text = row["miniscript"].as_str().unwrap();
                let keys = KnownKeys::new(read_in.context);
                let in_text =
                    Miniscript::parse_unchecked(text, read_in.context, |key| keys.read(key));
                let is_an_expression = in_text.is_ok_and(|read| read.kind().has_letter('B'));
                assert!(!is_an_expression, "read as {}: {row}", read_in.name);
                let refusal = read(&script, read_in.context).unwrap_err();
                let is_for_what_it_is = matches!(
                    refusal,
                    ScriptError::NotMiniscript { .. } | ScriptError::UnknownKey { .. }
                );
                assert!(is_for_what_it_is, "{refusal}: {row}");
                refused += 1;
            }
        }
    }
    assert_eq!(refused, ONE_CONTEXT_COUNT);
}

/// Those that come without a script are told apart by their texts alone: right or wrong as they are said to be.
#[test]
fn derived_the_expressions_without_a_script_are_judged_by_their_texts() {
    let rows = rows();
    let without_script = rows
        .iter()
        .filter(|row| row["script"].is_null() && row["tapscript"].is_null());
    let mut count = 0;
    for row in without_script {
        let text = row["miniscript"].as_str().unwrap();
        let keys = KnownKeys::new(ScriptContext::WitnessV0);
        let read =
            Miniscript::parse_unchecked(text, ScriptContext::WitnessV0, |key| keys.read(key));
        let is_an_expression = read.is_ok_and(|read| read.kind().has_letter('B'));
        assert_eq!(is_an_expression, says(row, "VALID"), "{row}");
        count += 1;
    }
    assert_eq!(count, ROWS_WITHOUT_SCRIPT_COUNT);
}

/// `and_v(v:pk(A),pk(B))` is exactly `Bnfmsuk`: `v:` makes the left side `V`, which takes away `d` and `e`.
#[test]
fn derived_the_type_of_a_script_is_found_to_the_letter() {
    let both = bytes_of(
        "210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798ad2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac",
    );
    let mut letters: Vec<char> = "Bnfmsuk".chars().collect();
    letters.sort_unstable();

    let kind = read(&both, ScriptContext::WitnessV0).unwrap().kind();

    let mut found: Vec<char> = kind.to_string().chars().collect();
    found.sort_unstable();
    assert_eq!(found, letters);
}

/// `and_v(v:pkh(A),pk(B))`, by somebody who does not know which key has the hash.
#[test]
fn breaking_a_hash_that_no_known_key_has_makes_the_script_unreadable() {
    let hidden = bytes_of(
        "76a914751e76e8199196d454941c45d1b3a323f1433bd688ad2102c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5ac",
    );
    let read_key = |key: &[u8]| Some(key.to_vec());

    let refused = Miniscript::from_script(&hidden, ScriptContext::WitnessV0, read_key, |_| None);

    let hash = bytes_of("751e76e8199196d454941c45d1b3a323f1433bd6");
    let hash = hash.try_into().unwrap();
    assert_eq!(refused, Err(ScriptError::UnknownKeyHash { hash }));
}
