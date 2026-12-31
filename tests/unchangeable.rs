// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A stranger who sees a spending finds no other witness for it, and the way that is taken is chosen for that.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test code: a failing unwrap or index is the test failure, with its location"
)]

mod support;

use std::collections::BTreeSet;

use bitcoin2050_miniscript::{Flaw, HashKind, ScriptContext, Unsatisfied};

use ScriptContext::{Tapscript, WitnessV0};
use support::random::{Random, is_enough, valid_expressions, wallet};
use support::{
    CONTEXTS, Expression, Wallet, key_named, machine, read, script_of, signature_of, spend, text_of,
};

const SECRETS: [u8; 3] = [0x11, 0x12, 0x13];

/// It has every key, and the secrets whose hashes are those of [`SECRETS`].
fn knows_everything(names: &[&str]) -> Wallet {
    let mut wallet = Wallet::with_keys(names, WitnessV0);
    let secret = |byte: u8| (HashKind::Sha256, vec![byte; 32], vec![byte + 0x40; 32]);
    wallet.preimages.extend(SECRETS.map(secret));
    wallet
}

fn hash_of(byte: u8) -> String {
    format!("sha256({})", format!("{byte:02x}").repeat(32))
}

/// The keys that `expression` shows, and what is in `elements`: all that a stranger may put in a witness, with 32 bytes that are no secret.
fn known_by_a_stranger(expression: &Expression, elements: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut known: BTreeSet<Vec<u8>> = elements.iter().cloned().collect();
    known.extend(expression.keys().iter().cloned());
    known.extend([Vec::new(), vec![1], vec![0x77; 32]]);
    known.into_iter().collect()
}

/// Another witness that the same script takes, made of what a stranger knows.
fn another_witness(
    expression: &Expression,
    elements: &[Vec<u8>],
    wallet: &Wallet,
) -> Option<Vec<Vec<u8>>> {
    let script = script_of(expression);
    let known = known_by_a_stranger(expression, elements);
    for length in 0..=(elements.len() + 1).min(4) {
        for number in 0..known.len().pow(u32::try_from(length).unwrap()) {
            let mut left = number;
            let made: Vec<Vec<u8>> = (0..length)
                .map(|_| {
                    let element = known[left % known.len()].clone();
                    left /= known.len();
                    element
                })
                .collect();
            let is_taken = || machine::run(&script, &made, wallet, expression.context()).is_ok();
            if made != elements && is_taken() {
                return Some(made);
            }
        }
    }
    None
}

/// A stranger who sees a witness tries every other one that can be made of it: the script of a sane expression takes none.
#[test]
fn derived_a_stranger_who_tries_every_witness_finds_no_other_one() {
    let mut tried = 0;
    for context in CONTEXTS {
        let mut random = Random::new(31);
        for expression in valid_expressions(37, 12_000, context) {
            let wallet = wallet(&mut random, context);
            if expression.check().is_err() {
                continue;
            }
            let Ok(elements) = expression.satisfy(&wallet) else {
                continue;
            };
            if elements.len() > 4 || expression.keys().len() > 5 {
                continue;
            }
            let other = another_witness(&expression, &elements, &wallet);
            let text = text_of(&expression);
            assert_eq!(other, None, "{text}: {elements:02x?} in {context:?}");
            tried += 1;
        }
    }
    assert!(tried > 500, "{tried}");
}

/// The same search finds what is said to be malleable: it is not blind.
#[test]
fn inverse_the_stranger_finds_the_other_witness_of_a_malleable_one() {
    let hash = "11".repeat(32);
    let text = format!("and_v(v:pk(A),or_b(sha256({hash}),a:pk(B)))");
    let expression = read(&text, Tapscript);
    let mut wallet = Wallet::with_keys(&["A"], Tapscript);
    let secret = (HashKind::Sha256, vec![0x11; 32], vec![0x22; 32]);
    wallet.preimages.push(secret);
    assert!(expression.satisfy(&wallet).is_ok());
    let malleable = format!("and_v(v:pk(A),or_d(sha256({hash}),older(9)))");
    let changed = read(&malleable, Tapscript);
    wallet.open_older.push(9);
    assert_eq!(changed.satisfy(&wallet), Err(Unsatisfied::Malleable));
    let by_the_secret = [vec![0x22; 32], signature_of(&wallet.keys[0])];
    assert!(another_witness(&changed, &by_the_secret, &wallet).is_some());
}

/// The promise of a sane expression: whoever has enough to spend it has a way that nobody else can change, and it is found.
#[test]
fn passing_a_sane_expression_is_spent_by_whoever_has_enough() {
    let mut spent = 0;
    for context in CONTEXTS {
        let mut random = Random::new(41);
        for expression in valid_expressions(43, 12_000, context) {
            let wallet = wallet(&mut random, context);
            if expression.check().is_err() || !is_enough(expression.root(), &wallet) {
                continue;
            }
            let elements = expression.satisfy(&wallet);
            assert!(elements.is_ok(), "{}: {elements:?}", text_of(&expression));
            spent += 1;
        }
    }
    assert!(spent > 1_000, "{spent}");
}

/// The first part reads the top of the stack, the last element. An empty element says that a secret is not shown, and 32 bytes of anything say it as well: a stranger puts them in its place.
#[test]
fn breaking_an_empty_element_that_a_stranger_can_replace_is_refused() {
    let [secret, ..] = SECRETS.map(hash_of);
    let expression = read(&format!("or_b(pk(A),aj:{secret})"), WitnessV0);
    let wallet = Wallet::with_keys(&["A"], WitnessV0);

    assert_eq!(expression.satisfy(&wallet), Err(Unsatisfied::Malleable));

    let given = expression.satisfy_even_if_malleable(&wallet).unwrap();
    assert_eq!(given, [Vec::new(), signature_of(&wallet.keys[0])]);
    let another = another_witness(&expression, &given, &wallet).unwrap();
    assert_eq!(another[0].len(), 32);
}

/// Nothing dissatisfies the inside, whatever a stranger puts in the place of the empty element.
#[test]
fn neutral_an_empty_element_that_no_stranger_can_replace_is_given() {
    let inside_that_needs_both = "and_v(v:pk(B),pk(C))";
    let expression = read(
        &format!("or_b(pk(A),aj:{inside_that_needs_both})"),
        WitnessV0,
    );
    let wallet = Wallet::with_keys(&["A"], WitnessV0);

    let elements = spend(&expression, &wallet).unwrap();

    assert_eq!(elements, [Vec::new(), signature_of(&wallet.keys[0])]);
    assert_eq!(another_witness(&expression, &elements, &wallet), None);
}

/// Of a threshold that is not met, the way without any signature is the one that nobody else can change.
#[test]
fn neutral_a_threshold_that_is_not_met_is_left_out_without_a_signature() {
    let expression = read("or_d(thresh(2,pk(A),s:pk(B),s:pk(C)),pk(D))", WitnessV0);
    for names in [&["D"][..], &["A", "D"]] {
        let wallet = Wallet::with_keys(names, WitnessV0);

        let elements = spend(&expression, &wallet).unwrap();

        let d_signs = signature_of(&key_named("D", WitnessV0).unwrap());
        assert_eq!(elements, [d_signs, Vec::new(), Vec::new(), Vec::new()]);
    }
}

/// Three secrets are longer than a signature. They are shown all the same: whoever learnt them could put them in the place of the signature.
#[test]
fn passing_a_way_without_signature_is_taken_before_a_smaller_one_with_one() {
    let [first, second, third] = SECRETS.map(hash_of);
    let secrets = format!("and_b({first},a:and_b({second},a:{third}))");
    let a_signs = signature_of(&key_named("A", WitnessV0).unwrap());
    for ways in [format!("pk(A),{secrets}"), format!("{secrets},pk(A)")] {
        let expression = read(&format!("and_v(v:pk(B),or_i({ways}))"), WitnessV0);
        assert_eq!(expression.check(), Ok(()));

        let elements = spend(&expression, &knows_everything(&["A", "B"])).unwrap();

        assert_eq!(elements.len(), 5, "{ways}");
        assert!(!elements.contains(&a_signs), "{ways}");
    }
}

/// One way is smaller and can be changed by a stranger, the other one cannot: the larger one is taken.
#[test]
fn breaking_a_smaller_way_that_a_stranger_can_change_is_not_taken() {
    let [first, second, _] = SECRETS.map(hash_of);
    let changed = format!("and_v(v:pk(A),or_b({first},a:{second}))");
    let wallet = knows_everything(&["A", "B", "C", "D"]);
    for ways in [
        format!("{changed},multi(3,B,C,D)"),
        format!("multi(3,B,C,D),{changed}"),
    ] {
        let expression = read(&format!("or_i({ways})"), WitnessV0);

        let elements = spend(&expression, &wallet).unwrap();

        // The element that nothing reads, three signatures, and the name of the branch.
        assert_eq!(elements.len(), 5, "{ways}");
    }
}

/// The same key twice: the signature that is shown for one is good for the other, and a stranger can use it so. This is what `check` finds.
#[test]
fn neutral_a_key_that_is_there_twice_lets_its_witness_change_and_is_told_by_the_check() {
    let expression = read("and_v(v:pk(A),or_d(pk(B),pk(A)))", WitnessV0);
    let wallet = Wallet::with_keys(&["A", "B"], WitnessV0);

    let elements = spend(&expression, &wallet).unwrap();

    assert!(another_witness(&expression, &elements, &wallet).is_some());
    assert_eq!(expression.check().unwrap_err().flaw, Flaw::RepeatedKey);
}
