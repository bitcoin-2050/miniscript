// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A script read before anybody knows which keys it hides.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test code: a failing unwrap or panic is the test failure, with its location"
)]

mod support;

use bitcoin2050_miniscript::{
    HiddenKey, KeyLengthError, Miniscript, ScriptContext, UnknownKeyHash,
};
use support::{CONTEXTS, Expression, digits_of, fake_hash160, random, read, script_of};

fn read_hidden(script: &[u8], context: ScriptContext) -> Miniscript<HiddenKey<Vec<u8>>> {
    Miniscript::from_script_with_hidden_keys(script, context, |key| Some(key.to_vec())).unwrap()
}

#[test]
fn passing_an_expression_is_read_without_its_hidden_keys_then_with_them() {
    for context in CONTEXTS {
        for written in random::valid_expressions(51, 3_000, context) {
            let script = script_of(&written);
            let key_of_hash = |hash: &[u8; 20]| {
                let mut keys = written.keys().iter();
                keys.find(|key| fake_hash160(key) == *hash).cloned()
            };
            let known = read_hidden(&script, context).reveal(key_of_hash).unwrap();
            let read_key = |key: &[u8]| Some(key.to_vec());
            let read = Miniscript::from_script(&script, context, read_key, key_of_hash);
            assert_eq!(known, read.unwrap());
            assert_eq!(known.keys(), written.keys());
        }
    }
}

#[test]
fn breaking_a_hash_that_nobody_knows_reveals_nothing() {
    let written = read("and_v(v:pk(A),pkh(B))", ScriptContext::WitnessV0);
    let hidden = read_hidden(&script_of(&written), ScriptContext::WitnessV0);
    let hash = fake_hash160(&written.keys()[1]);

    assert_eq!(hidden.hidden_keys().collect::<Vec<_>>(), [&hash]);
    assert_eq!(hidden.reveal(|_hash| None), Err(UnknownKeyHash(hash)));
    let digits = digits_of(&hash);
    assert_eq!(
        UnknownKeyHash(hash).to_string(),
        format!("no known key has the hash {digits}")
    );
}

/// A hash says nothing of the key where the script has the key itself.
#[test]
fn breaking_a_hash_takes_no_place_of_a_key() {
    let context = ScriptContext::WitnessV0;
    let hidden: Miniscript<HiddenKey<Vec<u8>>> = Miniscript::pk(context, HiddenKey::Hash([7; 20]));
    let refused = hidden.to_script_with_hidden_keys(fake_hash160);
    assert_eq!(
        refused,
        Err(KeyLengthError {
            position: 0,
            length: 20
        })
    );
}

#[test]
fn neutral_an_expression_that_hides_nothing_has_no_hidden_key() {
    let written: Expression = read("multi(2,A,B,C)", ScriptContext::WitnessV0);
    let hidden = read_hidden(&script_of(&written), ScriptContext::WitnessV0);
    assert_eq!(hidden.hidden_keys().count(), 0);
    assert_eq!(
        hidden.reveal(|_hash| panic!("nothing is asked")).unwrap(),
        written
    );
}

#[test]
fn inverse_the_script_is_written_again_without_the_hidden_keys() {
    for context in CONTEXTS {
        for written in random::valid_expressions(52, 1_000, context) {
            let script = script_of(&written);
            let hidden = read_hidden(&script, context);
            assert_eq!(
                hidden.to_script_with_hidden_keys(fake_hash160).unwrap(),
                script
            );
        }
    }
}

#[test]
fn derived_a_hidden_key_is_shown_by_its_hash() {
    let written = read("pkh(A)", ScriptContext::Tapscript);
    let hidden = read_hidden(&script_of(&written), ScriptContext::Tapscript);
    let named = hidden.map_keys(|key| match key {
        HiddenKey::Known(_) => HiddenKey::Known("a name"),
        HiddenKey::Hash(hash) => HiddenKey::Hash(*hash),
    });
    let digits = digits_of(&fake_hash160(&written.keys()[0]));
    assert_eq!(named.to_string(), format!("pkh({digits})"));
}
