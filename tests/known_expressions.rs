// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Expressions that others published with what they are: their scripts, their types and what it costs to spend them.

mod support;

use std::collections::BTreeSet;

use bitcoin2050_miniscript::{Error, Flaw, Miniscript, ParseErrorReason, ScriptContext};
use serde_json::Value;

use support::Expression;
use support::keys::{KnownKeys, bytes_of};

const KNOWN: &str = include_str!("data/known_expressions.json");
const KNOWN_COUNT: usize = 97;
const SCRIPTS: &str = include_str!("data/bip379_scripts.tsv");
const TYPES_OF_PARTS: &str = include_str!("data/types_of_parts.tsv");
const PARTS_OF_KNOWN_TYPE: usize = 554;
const TYPES: &str = include_str!("data/bip379_types.tsv");
const LIMITS: &str = include_str!("data/bip379_limits.tsv");
/// The letters of a type that BIP379 writes.
const LETTERS: &str = "BVKWzondumsfe";

fn rows() -> Vec<Value> {
    let rows: Vec<Value> = serde_json::from_str(KNOWN).unwrap();
    assert_eq!(rows.len(), KNOWN_COUNT);
    rows
}

fn says(row: &Value, word: &str) -> bool {
    let words = row["mode"].as_array().unwrap();
    words.iter().any(|known| known == word)
}

/// How the known expressions name what they tell of each context.
struct Columns {
    context: ScriptContext,
    script: &'static str,
    invalid: &'static str,
    witness_bytes: &'static str,
}

const COLUMNS: [Columns; 2] = [
    Columns {
        context: ScriptContext::WitnessV0,
        script: "script",
        invalid: "P2WSH_INVALID",
        witness_bytes: "witness_size",
    },
    Columns {
        context: ScriptContext::Tapscript,
        script: "tapscript",
        invalid: "TAPSCRIPT_INVALID",
        witness_bytes: "tapscript_witness_size",
    },
];

fn read(keys: &KnownKeys, text: &str, context: ScriptContext) -> Option<Expression> {
    Miniscript::parse_unchecked(text, context, |key| keys.read(key)).ok()
}

fn whole(keys: &KnownKeys, text: &str, context: ScriptContext) -> Option<Expression> {
    read(keys, text, context).filter(|read| read.kind().has_letter('B'))
}

/// The lines of a table, without those that say what it is.
fn lines(table: &str) -> impl Iterator<Item = Vec<&str>> {
    let lines = table.lines().filter(|line| !line.starts_with('#'));
    lines.map(|line| line.split('\t').collect())
}

fn context_of(word: &str) -> ScriptContext {
    if word == "tapscript" {
        ScriptContext::Tapscript
    } else {
        ScriptContext::WitnessV0
    }
}

#[test]
fn passing_every_known_expression_is_what_it_is_said_to_be() {
    let mut script_count = 0;
    for columns in &COLUMNS {
        let keys = KnownKeys::new(columns.context);
        let is_right_here = |row: &Value| says(row, "VALID") && !says(row, columns.invalid);
        for row in rows().iter().filter(|row| is_right_here(row)) {
            let text = row["miniscript"].as_str().unwrap();
            let read = whole(&keys, text, columns.context);
            let read = read.unwrap_or_else(|| panic!("not read: {row}"));
            let kind = read.kind();
            assert_eq!(kind.has_letter('m'), says(row, "NONMAL"), "{row}");
            assert_eq!(kind.has_letter('s'), says(row, "NEEDSIG"), "{row}");
            assert_eq!(kind.has_letter('k'), !says(row, "TIMELOCKMIX"), "{row}");
            let Some(script) = row[columns.script].as_str() else {
                continue;
            };
            let made = read.to_script(|key| keys.hash160(key)).unwrap();
            assert_eq!(made, bytes_of(script), "{row}");
            script_count += 1;
        }
    }
    assert_eq!(script_count, 63);
}

/// The most that a spending costs: only two rows, whose keys are only for a leaf, do not say it for a witness script.
#[test]
fn passing_every_known_expression_costs_what_it_is_said_to_cost() {
    let mut told_count = 0;
    for columns in &COLUMNS {
        let keys = KnownKeys::new(columns.context);
        for row in rows() {
            let is_told = row["operations"].is_u64() && !says(&row, columns.invalid);
            if !is_told {
                continue;
            }
            let read = whole(&keys, row["miniscript"].as_str().unwrap(), columns.context);
            let costs = read.unwrap().costs().unwrap();
            assert_eq!(row["stack"], costs.witness_elements, "{row}");
            assert_eq!(row["executed_stack"], costs.stack_elements, "{row}");
            assert_eq!(row["operations"], costs.operations, "{row}");
            if row[columns.witness_bytes].is_u64() {
                let bytes = &row[columns.witness_bytes];
                assert_eq!(*bytes, costs.witness_bytes, "{row}");
                told_count += 1;
            }
        }
    }
    assert_eq!(told_count, 53);
}

#[test]
fn breaking_every_expression_known_as_invalid_is_refused() {
    let mut refused_count = 0;
    for columns in &COLUMNS {
        let keys = KnownKeys::new(columns.context);
        for row in rows() {
            let is_wrong_here = says(&row, "INVALID") || says(&row, columns.invalid);
            if is_wrong_here {
                let read = whole(&keys, row["miniscript"].as_str().unwrap(), columns.context);
                assert_eq!(read, None, "{row}");
                refused_count += 1;
            }
        }
    }
    assert_eq!(refused_count, 75);
}

/// The scripts of BIP379, both ways, with what they cost.
#[test]
fn inverse_the_scripts_of_the_specification_are_made_and_read() {
    let mut line_count = 0;
    for line in lines(SCRIPTS) {
        let [context, text, script, operations, elements, bytes] = line[..] else {
            panic!("{line:?}");
        };
        let context = context_of(context);
        let keys = KnownKeys::new(context);
        let read = whole(&keys, text, context).unwrap();
        let script = bytes_of(script);
        assert_eq!(read.to_script(|key| keys.hash160(key)).unwrap(), script);
        let read_key = |key: &[u8]| Some(key.to_vec());
        let key_of_hash = |hash: &[u8; 20]| keys.of_hash(hash);
        let back = Miniscript::from_script(&script, context, read_key, key_of_hash).unwrap();
        assert_eq!(back.to_script(|key| keys.hash160(key)).unwrap(), script);
        for costs in [read.costs(), back.costs()] {
            let costs = costs.unwrap();
            // There, the script is an element of the witness too, and there is no limit of operations in a leaf.
            assert_eq!((costs.witness_elements + 1).to_string(), elements, "{text}");
            assert_eq!(costs.witness_bytes.to_string(), bytes, "{text}");
            if context == ScriptContext::WitnessV0 {
                assert_eq!(costs.operations.to_string(), operations, "{text}");
            }
        }
        line_count += 1;
    }
    assert_eq!(line_count, 122);
}

/// The type of each expression of BIP379, to the letter. Where a stranger can change the witness, that document leaves out the letters that
/// say what protects it.
#[test]
fn passing_the_types_of_the_specification_are_found() {
    let context = ScriptContext::WitnessV0;
    let keys = KnownKeys::new(context);
    for line in lines(TYPES).filter(|line| line[0] != "invalid" && line[0] != "edge") {
        let kind = whole(&keys, line[1], context).unwrap().kind();
        for letter in LETTERS.chars() {
            let is_left_out = !kind.has_letter('m') && "efs".contains(letter);
            let is_told = line[2].contains(letter);
            assert!(
                is_told == kind.has_letter(letter) || is_left_out,
                "{letter} of {line:?}"
            );
        }
        assert_eq!(kind.has_letter('m'), line[0] != "malleable", "{line:?}");
    }
}

/// The type of each part of small expressions, every letter of it: those that the types of BIP379 leave out too.
#[test]
fn derived_the_type_of_every_part_is_the_one_of_its_rules() {
    let mut part_count = 0;
    for line in lines(TYPES_OF_PARTS) {
        let context = match line[0] {
            "leaf" => ScriptContext::Tapscript,
            _ => ScriptContext::WitnessV0,
        };
        let expression = whole(&KnownKeys::new(context), line[1], context);
        let has_no_type = line[2].starts_with('-');
        assert_eq!(expression.is_none(), has_no_type, "{}", line[1]);
        let Some(expression) = expression else {
            continue;
        };
        let mut told = line[2].split(' ');
        // A part is told before those that are below it.
        let mut waiting = vec![expression.root()];
        while let Some(part) = waiting.pop() {
            let wanted: BTreeSet<char> = told.next().unwrap().chars().collect();
            let has_letter = |letter: &char| part.kind().has_letter(*letter);
            let found: BTreeSet<char> = ('A'..='z').filter(has_letter).collect();
            assert_eq!(found, wanted, "{:?} of {}", part.fragment(), line[1]);
            waiting.extend(part.children().into_iter().rev());
            part_count += 1;
        }
        assert_eq!(told.next(), None, "{}", line[1]);
    }
    assert_eq!(part_count, PARTS_OF_KNOWN_TYPE);
}

/// What is beside the top of the stack does not begin a `thresh`, what cannot be left out does not go on with it, and a key alone is not swapped.
#[test]
fn neutral_each_part_leaves_what_the_next_one_expects() {
    let context = ScriptContext::WitnessV0;
    let keys = KnownKeys::new(context);
    for wrong in [
        "thresh(1,a:pk(A))",
        "thresh(1,pk(A),a:1)",
        "and_b(pk(A),s:pk_k(B))",
    ] {
        assert!(whole(&keys, wrong, context).is_none(), "{wrong}");
    }
    for right in ["thresh(1,pk(A))", "and_b(pk(A),s:pk(B))"] {
        assert!(whole(&keys, right, context).is_some(), "{right}");
    }
    let nothing = whole(&keys, "thresh(1,0)", context).unwrap().kind();
    assert!(nothing.has_letter('z') && !nothing.has_letter('o'));
}

/// The kind of lock that is before a key is still known once its signature is checked: two kinds are never open together.
#[test]
fn derived_the_kind_of_a_lock_goes_up_to_the_whole() {
    let context = ScriptContext::WitnessV0;
    let keys = KnownKeys::new(context);
    let locks = [
        ("older(4194305)", 'g'),
        ("older(9)", 'h'),
        ("after(500000001)", 'i'),
        ("after(9)", 'j'),
    ];
    for (lock, letter) in locks {
        let text = format!("c:and_v(v:{lock},pk_k(A))");
        let kind = whole(&keys, &text, context).unwrap().kind();
        let found: Vec<char> = "ghij"
            .chars()
            .filter(|kept| kind.has_letter(*kept))
            .collect();
        assert_eq!(found, [letter], "{text}");
    }
}

#[test]
fn breaking_what_the_specification_refuses_is_refused() {
    let context = ScriptContext::WitnessV0;
    let keys = KnownKeys::new(context);
    let mut refused_count = 0;
    for line in lines(TYPES) {
        let is_wrong = line[0] == "invalid";
        assert_eq!(
            whole(&keys, line[1], context).is_none(),
            is_wrong,
            "{line:?}"
        );
        refused_count += usize::from(is_wrong);
    }
    assert_eq!(refused_count, 41);
}

/// Each limit at its edge, and one above.
#[test]
fn breaking_one_above_a_limit_is_refused_and_the_limit_is_not() {
    let mut line_count = 0;
    for line in lines(LIMITS) {
        let context = context_of(line[0]);
        // More keys than there are letters: `K` and a number.
        let read = Miniscript::parse(line[1], context, |name| support::key_named(name, context));
        let flaw = match read {
            Ok(_) => "within".to_owned(),
            Err(Error::Insane(insane)) if insane.flaw == Flaw::TooCostly => "over".to_owned(),
            Err(Error::Unreadable(error)) if error.reason == ParseErrorReason::TooLong => {
                assert_eq!(line[2], "script_size");
                "over".to_owned()
            }
            Err(other) => other.to_string(),
        };
        assert_eq!(flaw, line[3], "{} in {}", line[2], line[0]);
        line_count += 1;
    }
    assert_eq!(line_count, 10);
}

/// What nodes answer where implementations differ: `0` may be one of the parts of a `thresh` that others satisfy, an expression that nothing
/// satisfies is not one to send money to, and `d:` leaves an exact 1 in a leaf alone, where the network makes sure of it.
#[test]
fn derived_the_answers_are_those_of_nodes_where_implementations_differ() {
    use ScriptContext::{Tapscript, WitnessV0};
    let cases = [
        ("thresh(1,0,s:pk(A))", WitnessV0, "sane"),
        ("thresh(1,0,s:pk(A))", Tapscript, "sane"),
        ("and_v(v:pk(A),thresh(1,pkh(B),a:0))", WitnessV0, "sane"),
        ("and_v(v:pk(A),0)", WitnessV0, "Unspendable"),
        ("0", Tapscript, "Unspendable"),
        ("thresh(2,dv:1,s:pk(A))", Tapscript, "sane"),
        ("thresh(2,dv:1,s:pk(A))", WitnessV0, "Invalid"),
        (
            "and_n(dv:older(144),or_b(pk(A),a:pkh(B)))",
            Tapscript,
            "sane",
        ),
        (
            "and_n(dv:older(144),or_b(pk(A),a:pkh(B)))",
            WitnessV0,
            "Invalid",
        ),
    ];
    for (text, context, answer) in cases {
        let keys = KnownKeys::new(context);
        let read = read(&keys, text, context).unwrap();
        let ours = read.check().map_or_else(
            |insane| format!("{:?}", insane.flaw),
            |()| "sane".to_owned(),
        );
        assert_eq!(ours, answer, "{text} in {context:?}");
    }
}

/// The words that the README gives are those of expressions that money can be sent to, in one kind of script or the other.
#[test]
fn derived_the_expressions_of_the_readme_are_sane() {
    let readme = include_str!("../README.md");
    let table = readme.split("| You want | Write |").nth(1).unwrap();
    let rows = table
        .lines()
        .skip(2)
        .take_while(|line| line.starts_with('|'));
    let mut read_count = 0;
    for expression in rows.flat_map(|row| row.split('`').skip(1).step_by(2)) {
        if expression.contains("...") {
            continue;
        }
        let context = if expression.contains("multi_a") {
            ScriptContext::Tapscript
        } else {
            ScriptContext::WitnessV0
        };
        let keys = KnownKeys::new(context);
        let read = read(&keys, expression, context).unwrap();
        // A lock is only the part of an expression that has a key.
        let is_a_lock = expression.starts_with("older") || expression.starts_with("after");
        let flaw = read.check().err().map(|insane| insane.flaw);
        assert_eq!(flaw, is_a_lock.then_some(Flaw::NoSignature), "{expression}");
        read_count += 1;
    }
    assert_eq!(read_count, 9);
}
