// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Thousands of expressions made at random: written and read again, and spent by the scripts that they are.

mod support;

use bitcoin2050_miniscript::{Miniscript, Unsatisfied};

use support::random::{Random, is_enough, valid_expressions, wallet};
use support::{CONTEXTS, Expression, fake_hash160, machine, read, script_of, text_of};

const EXPRESSION_COUNT: usize = 4_000;
const WALLET_COUNT: usize = 6;

/// The expression that `script` is, whose keys are those of `expression`.
fn read_back(expression: &Expression) -> Expression {
    let key_of_hash = |hash: &[u8; 20]| {
        let mut keys = expression.keys().iter();
        keys.find(|key| fake_hash160(key) == *hash).cloned()
    };
    let read_key = |key: &[u8]| Some(key.to_vec());
    let script = script_of(expression);
    Miniscript::from_script(&script, expression.context(), read_key, key_of_hash).unwrap()
}

/// Who has enough spends a sane expression, and the script takes the witness. Who has not is told so.
#[test]
fn passing_what_is_enough_spends_a_sane_expression_and_nothing_else_does() {
    let (mut spent, mut refused) = (0, 0);
    for context in CONTEXTS {
        let mut random = Random::new(7);
        for expression in valid_expressions(11, EXPRESSION_COUNT, context) {
            if expression.check().is_err() {
                continue;
            }
            for _ in 0..WALLET_COUNT {
                let wallet = wallet(&mut random, context);
                let text = text_of(&expression);
                if is_enough(expression.root(), &wallet) {
                    let elements = expression.satisfy(&wallet);
                    let elements = elements.unwrap_or_else(|error| panic!("{text}: {error}"));
                    let run = machine::run(&script_of(&expression), &elements, &wallet, context);
                    run.unwrap_or_else(|error| panic!("{text}: {error}"));
                    spent += 1;
                } else {
                    let elements = expression.satisfy(&wallet);
                    assert_eq!(elements, Err(Unsatisfied::Missing), "{text}");
                    refused += 1;
                }
            }
        }
    }
    assert!(spent > 1_000 && refused > 1_000, "{spent} and {refused}");
}

/// An expression that is not sane is never spent in a way that a stranger could change or do alone; when it is spent, the script takes it.
#[test]
fn breaking_an_expression_that_is_not_sane_is_spent_safely_or_not_at_all() {
    let mut reasons = [0; 3];
    let mut spent = 0;
    for context in CONTEXTS {
        let mut random = Random::new(8);
        for expression in valid_expressions(12, EXPRESSION_COUNT, context) {
            if expression.check().is_ok() {
                continue;
            }
            let wallet = wallet(&mut random, context);
            match expression.satisfy(&wallet) {
                Ok(elements) => {
                    let run = machine::run(&script_of(&expression), &elements, &wallet, context);
                    assert!(run.is_ok(), "{}: {run:?}", text_of(&expression));
                    spent += 1;
                }
                Err(Unsatisfied::Missing) => reasons[0] += 1,
                Err(Unsatisfied::Malleable) => reasons[1] += 1,
                Err(Unsatisfied::NoSignature) => reasons[2] += 1,
                Err(Unsatisfied::NotWhole) => panic!("{}", text_of(&expression)),
            }
        }
    }
    assert!(
        spent > 100 && reasons.iter().all(|count| *count > 100),
        "{spent} {reasons:?}"
    );
}

/// The keys are only names: two expressions that differ by them alone have the same type, the same size and the same costs.
#[test]
fn neutral_other_keys_change_nothing_but_the_keys() {
    for context in CONTEXTS {
        for expression in valid_expressions(13, EXPRESSION_COUNT, context) {
            let renamed = expression.map_keys(|key| {
                let mut other = key.clone();
                other[20] = 9;
                other
            });
            assert_eq!(renamed.kind(), expression.kind());
            assert_eq!(renamed.costs(), expression.costs());
            assert_eq!(renamed.check(), expression.check());
            assert_eq!(script_of(&renamed).len(), expression.script_bytes());
        }
    }
}

#[test]
fn inverse_an_expression_is_read_again_from_its_text() {
    for context in CONTEXTS {
        for expression in valid_expressions(14, EXPRESSION_COUNT, context) {
            let text = text_of(&expression);
            assert_eq!(read(&text, context), expression, "{text}");
        }
    }
}

/// Some expressions have the same script: what is read is then the one that `and_v` gathers the most, and it has the same script and costs.
#[test]
fn inverse_an_expression_is_read_again_from_its_script() {
    let mut same = 0;
    for context in CONTEXTS {
        for expression in valid_expressions(15, EXPRESSION_COUNT, context) {
            let back = read_back(&expression);
            assert_eq!(
                script_of(&back),
                script_of(&expression),
                "{}",
                text_of(&back)
            );
            assert_eq!(back.costs(), expression.costs(), "{}", text_of(&back));
            assert_eq!(read_back(&back), back);
            same += usize::from(back == expression);
        }
    }
    assert!(same > EXPRESSION_COUNT, "{same}");
}

/// A script with one operation changed, taken away or added is another expression, or none: what is read never leaves out a difference.
#[test]
fn breaking_a_script_that_was_changed_is_not_read_as_what_it_was() {
    const CHANGED_SCRIPTS: usize = 60_000;
    let mut random = Random::new(23);
    let mut still_read = 0;
    for context in CONTEXTS {
        let expressions = valid_expressions(23, 400, context);
        let scripts: Vec<Vec<u8>> = expressions.iter().map(script_of).collect();
        for _ in 0..CHANGED_SCRIPTS / CONTEXTS.len() {
            let script = changed(&scripts[random.below(scripts.len())], &mut random);
            // The hash of a key stands for the key itself.
            let key_of_hash = |hash: &[u8; 20]| {
                let mut key = hash.to_vec();
                key.resize(context.key_bytes(), 0);
                Some(key)
            };
            let read_key = |key: &[u8]| Some(key.to_vec());
            let Ok(read) = Miniscript::from_script(&script, context, read_key, key_of_hash) else {
                continue;
            };
            let written = read.to_script(|key| *key.first_chunk().unwrap());
            assert_eq!(written.unwrap(), script, "{:?}", read.root());
            still_read += 1;
        }
    }
    assert!(still_read > CHANGED_SCRIPTS / 100, "{still_read}");
}

/// `script` with one byte replaced, taken away or added: another operation that expressions have, or a small number.
fn changed(script: &[u8], random: &mut Random) -> Vec<u8> {
    const OPERATIONS: [u8; 38] = [
        0x00, 0x01, 0x02, 0x20, 0x4c, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x60, 0x61, 0x63, 0x64, 0x67,
        0x68, 0x69, 0x6b, 0x6c, 0x73, 0x76, 0x7c, 0x82, 0x87, 0x88, 0x92, 0x93, 0x9a, 0x9b, 0x9c,
        0xa6, 0xa8, 0xa9, 0xaa, 0xac, 0xb1, 0xb2, 0xba,
    ];
    let mut changed = script.to_vec();
    let place = random.below(script.len());
    let operation = OPERATIONS[random.below(OPERATIONS.len())];
    match random.below(4) {
        0 => {
            changed.remove(place);
        }
        1 => changed.insert(place, operation),
        _ => changed[place] = operation,
    }
    changed
}

/// The parts are counted from 0, the whole expression last, and there is none after it.
#[test]
fn neutral_there_is_no_part_after_the_last_one() {
    let expression = read("and_v(v:pk(A),older(9))", CONTEXTS[0]);
    let part_count = expression.expressions().count();

    assert_eq!(part_count, 5);
    let last = expression.expression(part_count - 1).unwrap();
    assert_eq!(last.fragment(), expression.root().fragment());
    assert!(expression.expression(part_count).is_none());
}

/// No witness costs more than what was said of it, in any of the four ways that it is measured.
#[test]
fn derived_no_witness_costs_more_than_was_said() {
    let mut reached = [0; 4];
    for context in CONTEXTS {
        let mut random = Random::new(9);
        for expression in valid_expressions(16, EXPRESSION_COUNT, context) {
            let wallet = wallet(&mut random, context);
            let Ok(elements) = expression.satisfy(&wallet) else {
                continue;
            };
            let run = machine::run(&script_of(&expression), &elements, &wallet, context).unwrap();
            let witness_bytes: usize = elements.iter().map(|element| element.len() + 1).sum();
            let costs = expression.costs().unwrap();
            let measured = [
                (run.operations, costs.operations),
                (elements.len(), costs.witness_elements),
                (witness_bytes, costs.witness_bytes),
                (run.highest, costs.stack_elements),
            ];
            for (count, (real, said)) in reached.iter_mut().zip(measured) {
                let said = usize::try_from(said).unwrap();
                assert!(real <= said, "{}: {measured:?}", text_of(&expression));
                *count += usize::from(real == said);
            }
        }
    }
    assert!(reached.iter().all(|count| *count > 500), "{reached:?}");
}
