// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Scripts from before segwit: the one behind a P2SH output, and an output script itself. Their keys may be written whole, in 65 bytes.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

mod support;

use bitcoin2050_miniscript::{
    Error, Flaw, KeyLengthError, Miniscript, ParseErrorReason, ScriptContext, ScriptError,
};
use support::{Expression, fake_hash160, listed, random, read};

const OLDER_CONTEXTS: [ScriptContext; 2] = [ScriptContext::Bare, ScriptContext::Legacy];
const EXPRESSION_COUNT: usize = 4_000;

/// `expression` with one key out of three written whole.
fn with_long_keys(expression: &Expression) -> Expression {
    let mut key_count = 0;
    let mixed = expression.map_keys(|key| {
        key_count += 1;
        let mut key = key.clone();
        if key_count % 3 == 1 {
            key[0] = 4;
            key.resize(65, 7);
        }
        key
    });
    mixed.with_key_lengths(Vec::len).unwrap()
}

fn read_back(
    script: &[u8],
    context: ScriptContext,
    written: &Expression,
) -> Result<Expression, ScriptError> {
    let key_of_hash = |hash: &[u8; 20]| {
        let mut keys = written.keys().iter();
        keys.find(|key| fake_hash160(key) == *hash).cloned()
    };
    let read = Miniscript::from_script(script, context, |key| Some(key.to_vec()), key_of_hash)?;
    // Behind a hash, nothing tells how long a key is.
    Ok(read.with_key_lengths(Vec::len).unwrap())
}

fn flaw_of(text: &str, context: ScriptContext) -> Option<Flaw> {
    match Miniscript::parse(text, context, |name| Some(name.to_owned())) {
        Ok(_) => None,
        Err(Error::Insane(insane)) => Some(insane.flaw),
        Err(Error::Unreadable(error)) => panic!("{text}: {error}"),
    }
}

#[test]
fn passing_a_key_written_whole_is_pushed_whole() {
    let key = |_: &str| Some(vec![4; 65]);
    let read = Miniscript::parse("pk(old)", ScriptContext::Legacy, key).unwrap();
    let whole = read.with_key_lengths(Vec::len).unwrap();

    let script = whole.to_script(fake_hash160).unwrap();

    let expected = [&[65][..], &[4; 65], &[0xac]].concat();
    assert_eq!(script, expected);
    assert_eq!(whole.script_bytes(), expected.len());
}

#[test]
fn inverse_scripts_from_before_segwit_are_read_back_with_keys_of_both_lengths() {
    for context in OLDER_CONTEXTS {
        let mut long_key_count = 0;
        for expression in random::valid_expressions(31, EXPRESSION_COUNT, context) {
            let written = with_long_keys(&expression);
            if written.script_bytes() > context.max_script_bytes() {
                continue;
            }
            let script = written.to_script(fake_hash160).unwrap();
            assert_eq!(script.len(), written.script_bytes(), "{expression:?}");
            // `and_v(A,and_v(B,C))` and `and_v(and_v(A,B),C)` have the same script.
            let read = read_back(&script, context, &written).unwrap();
            assert_eq!(read.keys(), written.keys());
            assert_eq!(read.script_bytes(), script.len());
            assert_eq!(read.to_script(fake_hash160).unwrap(), script);
            long_key_count += written.keys().iter().filter(|key| key.len() == 65).count();
        }
        assert!(long_key_count > 1_000, "{long_key_count}");
    }
}

#[test]
fn breaking_a_key_has_the_length_that_was_counted_and_that_its_script_allows() {
    let refused = |context, length: usize, told: Option<usize>| {
        let read = Miniscript::parse_unchecked("multi(1,A,B)", context, |name| {
            Some(vec![2; if name == "B" { length } else { 33 }])
        });
        let expression = read.unwrap();
        let counted = match told {
            Some(told) => {
                expression.with_key_lengths(|key| if key.len() == length { told } else { 33 })
            }
            None => Ok(expression),
        };
        counted
            .and_then(|counted| counted.to_script(fake_hash160))
            .unwrap_err()
    };
    let position = 1;

    assert_eq!(
        refused(ScriptContext::Legacy, 65, None),
        KeyLengthError {
            position,
            length: 65
        }
    );
    assert_eq!(
        refused(ScriptContext::Legacy, 33, Some(65)),
        KeyLengthError {
            position: 0,
            length: 33
        }
    );
    assert_eq!(
        refused(ScriptContext::Legacy, 32, Some(32)),
        KeyLengthError {
            position,
            length: 32
        }
    );
    assert_eq!(
        refused(ScriptContext::WitnessV0, 65, Some(65)),
        KeyLengthError {
            position,
            length: 65
        }
    );
}

/// The script behind a P2SH output is one element of the script that spends it: 520 bytes at most. Fifteen keys fit, and sixteen do not.
#[test]
fn breaking_a_script_that_no_element_holds_is_refused() {
    let keys = |count: usize| listed(count, |key| format!("K{key}"));
    let read_key = |name: &str| Some(name.to_owned());
    let context = ScriptContext::Legacy;

    let fifteen = Miniscript::parse(&format!("multi(15{})", keys(15)), context, read_key).unwrap();
    assert_eq!(fifteen.script_bytes(), 513);

    let sixteen = format!("multi(15{})", keys(16));
    let refused = Miniscript::parse(&sixteen, context, read_key).unwrap_err();
    let Error::Unreadable(error) = refused else {
        panic!("{refused}")
    };
    assert_eq!(error.reason, ParseErrorReason::TooLong);
    assert!(Miniscript::parse(&sixteen, ScriptContext::WitnessV0, read_key).is_ok());
}

/// What spends a P2SH output is relayed up to 1,650 bytes, the script behind it included.
#[test]
fn breaking_a_spending_that_is_not_relayed_is_too_costly() {
    let hidden_keys = |count: usize| {
        let others = listed(count - 1, |key| format!("a:pkh(K{key})"));
        format!("thresh({count},pkh(first){others})")
    };
    let context = ScriptContext::Legacy;

    assert_eq!(flaw_of(&hidden_keys(12), context), None);
    assert_eq!(flaw_of(&hidden_keys(13), context), Some(Flaw::TooCostly));
    assert_eq!(flaw_of(&hidden_keys(13), ScriptContext::WitnessV0), None);
}

#[test]
fn breaking_an_output_script_of_an_unusual_form_is_not_relayed() {
    let context = ScriptContext::Bare;
    for usual in ["pk(A)", "pkh(A)", "multi(1,A,B,C)"] {
        assert_eq!(flaw_of(usual, context), None, "{usual}");
    }
    for unusual in [
        "multi(1,A,B,C,D)",
        "and_v(v:pk(A),pk(B))",
        "c:andor(pk(A),pk_k(B),pk_k(C))",
    ] {
        assert_eq!(
            flaw_of(unusual, context),
            Some(Flaw::NotRelayed),
            "{unusual}"
        );
        assert_eq!(flaw_of(unusual, ScriptContext::Legacy), None, "{unusual}");
    }
}

/// Before segwit, any true element names the first branch: whoever sees the spending may write another one.
#[test]
fn derived_a_branch_named_by_the_spending_can_be_changed_by_others_before_segwit() {
    for text in ["or_i(pk(A),pk(B))", "andor(pk(C),dv:after(9),pk(A))"] {
        for context in OLDER_CONTEXTS {
            assert_eq!(flaw_of(text, context), Some(Flaw::Malleable), "{text}");
        }
        assert_eq!(flaw_of(text, ScriptContext::WitnessV0), None, "{text}");
    }
}

#[test]
fn neutral_keys_of_the_usual_length_change_nothing() {
    for context in OLDER_CONTEXTS {
        for expression in random::valid_expressions(32, EXPRESSION_COUNT / 4, context) {
            assert_eq!(
                expression.clone().with_key_lengths(|_| 33).unwrap(),
                expression
            );
        }
    }
}

/// A key behind its hash is shown by whoever spends: its length weighs there, and not in the script.
#[test]
fn derived_a_long_key_weighs_where_it_is_written() {
    let measured = |text: &str| {
        let short = read(text, ScriptContext::Legacy);
        let long = short
            .map_keys(|_| vec![4; 65])
            .with_key_lengths(Vec::len)
            .unwrap();
        let witness_bytes = |expression: &Expression| expression.costs().unwrap().witness_bytes;
        (
            long.script_bytes() - short.script_bytes(),
            witness_bytes(&long) - witness_bytes(&short),
        )
    };
    assert_eq!(measured("pk(A)"), (32, 0));
    assert_eq!(measured("pkh(A)"), (0, 32));
    assert_eq!(measured("multi(2,A,B,C)"), (96, 0));
}
