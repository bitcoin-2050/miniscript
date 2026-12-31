// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The small pieces that both crates let their users build with: types, trees of text, operations, numbers and limits.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

#[path = "../../tests/support/mod.rs"]
mod support;

use bitcoin2050_miniscript::{
    Allowed, Expression, Flaw, Fragment, HiddenKey, Miniscript, ScriptContext, TextTree, Threshold,
    limits, number_push_bytes, operations_of,
};
use miniscript::bitcoin::Script;
use miniscript::miniscript::lex::Token;
use miniscript::miniscript::limits as their_limits;
use miniscript::miniscript::types::{Base, Dissat, Input, Type};
use miniscript::{ExtParams, Miniscript as TheirMiniscript, Segwitv0, Tap};
use support::random::{self, Random};
use support::{CONTEXTS, read_unless_too_long, script_of};

fn case_count() -> usize {
    let asked = std::env::var("CASES").ok();
    asked.map_or(5_000, |count| count.parse().unwrap())
}

/// The letters of a type of the other crate.
fn letters_of(kind: Type) -> String {
    let base = match kind.corr.base {
        Base::B => "B",
        Base::K => "K",
        Base::V => "V",
        Base::W => "W",
    };
    let input = match kind.corr.input {
        Input::Zero => "z",
        Input::One => "o",
        Input::OneNonZero => "on",
        Input::AnyNonZero => "n",
        Input::Any => "",
    };
    let dissatisfied = match kind.mall.dissat {
        Dissat::Unique => "e",
        Dissat::None => "f",
        Dissat::Unknown => "",
    };
    let when = |condition: bool, letter: &'static str| if condition { letter } else { "" };
    [
        base,
        input,
        dissatisfied,
        when(kind.corr.dissatisfiable, "d"),
        when(kind.corr.unit, "u"),
        when(kind.mall.safe, "s"),
        when(kind.mall.non_malleable, "m"),
    ]
    .concat()
}

/// The types that the other crate gives to each part of `text`, from the root.
fn their_types(text: &str, context: ScriptContext) -> Option<Vec<String>> {
    if context == ScriptContext::Tapscript {
        let read = TheirMiniscript::<String, Tap>::from_str_insane(text).ok()?;
        return Some(read.iter().map(|part| letters_of(part.ty)).collect());
    }
    let read = TheirMiniscript::<String, Segwitv0>::from_str_insane(text).ok()?;
    Some(read.iter().map(|part| letters_of(part.ty)).collect())
}

#[test]
fn passing_both_crates_give_the_same_type_to_each_part() {
    let mut compared = 0;
    for context in CONTEXTS {
        let mut random = Random::new(81);
        for _ in 0..case_count() {
            let text = random::text(&mut random, context);
            let read = read_unless_too_long(&text, context);
            let named = read.map(|expression| expression.map_keys(|key| support::name_of(key)));
            let Some(ours) = named.filter(|expression| expression.kind().is_valid()) else {
                continue;
            };
            // The other crate types `d:` otherwise in a leaf, and `or_i(0,0)` has two forms.
            let is_told_otherwise =
                |fragment: Fragment| matches!(fragment, Fragment::DupIf | Fragment::False);
            if ours
                .expressions()
                .any(|part| is_told_otherwise(part.fragment()))
            {
                continue;
            }
            let Some(theirs) = their_types(&text, context) else {
                panic!("{text}: the other crate refuses it")
            };
            assert_eq!(
                ours.expressions_from_the_root().count(),
                theirs.len(),
                "{text}"
            );
            for (part, letters) in ours.expressions_from_the_root().zip(&theirs) {
                // The other crate says that a part has one dissatisfaction even when others can change it.
                let is_changeable = !letters.contains('m');
                for letter in "BKVWzondusfme"
                    .chars()
                    .filter(|letter| !(is_changeable && *letter == 'e'))
                {
                    let is_theirs = letters.contains(letter);
                    assert_eq!(
                        part.kind().has_letter(letter),
                        is_theirs,
                        "{text}: {letter} of {part}"
                    );
                }
                compared += 1;
            }
        }
    }
    assert!(compared > case_count(), "{compared}");
}

#[test]
fn passing_both_crates_read_the_same_trees_of_text() {
    let mut random = Random::new(82);
    for _ in 0..case_count() {
        let mut text = random::text(&mut random, ScriptContext::WitnessV0);
        if random.below(4) == 0 {
            // A stranger's text: a character is taken away.
            text.remove(random.below(text.len()));
        }
        let theirs = miniscript::expression::Tree::from_str(&text);
        let ours = TextTree::parse(&text);
        assert_eq!(ours.is_ok(), theirs.is_ok(), "{text}");
        let (Ok(ours), Ok(theirs)) = (ours, theirs) else {
            continue;
        };
        let their_parts: Vec<(String, usize)> = theirs
            .root()
            .pre_order_iter()
            .map(|part| (part.name().to_owned(), part.n_children()))
            .collect();
        let our_parts: Vec<(String, usize)> = ours
            .parts()
            .map(|part| (part.name().to_owned(), part.argument_count()))
            .collect();
        assert_eq!(our_parts, their_parts, "{text}");
    }
}

/// What a token of the other crate pushes, for one that is no number.
fn pushed_by(token: &Token) -> &[u8] {
    if let Token::Hash20(bytes) = token {
        bytes
    } else if let Token::Bytes32(bytes) = token {
        bytes
    } else if let Token::Bytes33(bytes) = token {
        bytes
    } else if let Token::Bytes65(bytes) = token {
        bytes
    } else {
        &[]
    }
}

/// The other crate has a name for each operation, ours has its byte: what is pushed is the same, and there are as many.
#[test]
fn inverse_both_crates_find_the_same_operations_in_a_script() {
    for expression in random::valid_expressions(83, case_count(), ScriptContext::WitnessV0) {
        let script = script_of(&expression);
        let theirs = miniscript::miniscript::lex::lex(Script::from_bytes(&script)).unwrap();
        let ours = operations_of(&script).unwrap();
        assert_eq!(ours.len(), theirs.len());
        for (operation, token) in ours.iter().zip(&theirs) {
            if let Token::Num(number) = token {
                assert_eq!(operation.number(), Some(*number), "{token}");
                continue;
            }
            let pushed = pushed_by(token);
            assert_eq!(operation.pushed, pushed, "{token}");
            assert!(!pushed.is_empty() || operation.number().is_none());
        }
    }
}

/// A script that hides its keys is the same expression in both, before and after they are known.
#[test]
fn inverse_both_crates_read_a_script_whose_keys_are_hidden() {
    let context = ScriptContext::WitnessV0;
    let mut hidden_count = 0;
    for expression in random::valid_expressions(84, case_count(), context) {
        let script = script_of(&expression);
        // A key that is a point of the curve is asked for by the other crate: none is there when they are all hidden.
        let is_shown = |part: Expression<'_, Vec<u8>>| {
            matches!(part.fragment(), Fragment::Key | Fragment::Multi)
        };
        // `or_i(0,0)` has two short forms.
        let is_zero = |part: Expression<'_, Vec<u8>>| part.fragment() == Fragment::False;
        if expression.expressions().any(is_shown) || expression.expressions().any(is_zero) {
            continue;
        }
        let ours = Miniscript::<HiddenKey<Vec<u8>>>::from_script_with_hidden_keys(
            &script,
            context,
            |_| None,
        );
        let ours = ours.unwrap().map_keys(|key| match key {
            HiddenKey::Known(_) => String::new(),
            HiddenKey::Hash(hash) => support::digits_of(hash),
        });
        let params = ExtParams::allow_all();
        let theirs = TheirMiniscript::<miniscript::bitcoin::PublicKey, Segwitv0>::decode_with_ext(
            Script::from_bytes(&script),
            &params,
        );
        let theirs = theirs
            .unwrap()
            .to_string()
            .replace("expr_raw_pkh(", "pkh(")
            .replace("expr_raw_pk_h(", "pk_h(");
        assert_eq!(ours.to_string(), theirs);
        hidden_count += ours.keys().len();
    }
    assert!(hidden_count > 100, "{hidden_count}");
}

/// Each flaw that one accepts, the other accepts by the name that it gives it.
#[test]
fn neutral_both_crates_accept_the_same_flaws_on_demand() {
    let hash = "11".repeat(32);
    let context = ScriptContext::WitnessV0;
    let cases = [
        (
            "1".to_owned(),
            Flaw::NoSignature,
            ExtParams::sane().top_unsafe(),
        ),
        (
            "and_v(v:pk(A),pk(A))".to_owned(),
            Flaw::RepeatedKey,
            ExtParams::sane().repeated_pk(),
        ),
        (
            "and_v(v:pk(A),and_v(v:after(100),after(500000001)))".to_owned(),
            Flaw::MixedLocks,
            ExtParams::sane().timelock_mixing(),
        ),
        (
            format!("and_v(v:pk(B),or_d(sha256({hash}),pk(A)))"),
            Flaw::Malleable,
            ExtParams::sane().malleability(),
        ),
    ];
    for (text, flaw, params) in cases {
        let read = |allowed: Allowed| {
            Miniscript::parse_allowing(&text, context, allowed, |name| Some(name.to_owned()))
                .is_ok()
        };
        let theirs = |allowed: &ExtParams| {
            TheirMiniscript::<String, Segwitv0>::from_str_ext(&text, allowed).is_ok()
        };
        assert_eq!(
            (read(Allowed::NOTHING), theirs(&ExtParams::sane())),
            (false, false),
            "{text}"
        );
        let is_accepted = read(Allowed::NOTHING.and(flaw));
        assert_eq!((is_accepted, theirs(&params)), (true, true), "{text}");
    }
}

#[test]
fn derived_both_crates_have_the_same_limits_and_numbers() {
    assert_eq!(
        limits::MAX_BLOCK_WEIGHT_UNITS,
        their_limits::MAX_BLOCK_WEIGHT
    );
    assert_eq!(
        limits::MAX_OPERATIONS as usize,
        their_limits::MAX_OPS_PER_SCRIPT
    );
    assert_eq!(
        limits::MAX_MULTI_A_KEYS,
        their_limits::MAX_PUBKEYS_IN_CHECKSIGADD
    );
    assert_eq!(
        limits::MAX_MULTI_KEYS,
        their_limits::MAX_PUBKEYS_PER_MULTISIG
    );
    assert_eq!(
        limits::MAX_INPUT_SCRIPT_BYTES,
        their_limits::MAX_SCRIPTSIG_SIZE
    );
    assert_eq!(
        limits::MAX_ELEMENT_BYTES,
        their_limits::MAX_SCRIPT_ELEMENT_SIZE
    );
    assert_eq!(limits::MAX_SCRIPT_BYTES, their_limits::MAX_SCRIPT_SIZE);
    assert_eq!(limits::MAX_STACK_ELEMENTS, their_limits::MAX_STACK_SIZE);
    assert_eq!(
        limits::MAX_WITNESS_SCRIPT_BYTES,
        their_limits::MAX_STANDARD_P2WSH_SCRIPT_SIZE
    );
    assert_eq!(
        limits::MAX_WITNESS_ELEMENTS as usize,
        their_limits::MAX_STANDARD_P2WSH_STACK_ITEMS
    );
    for number in [
        0,
        1,
        16,
        17,
        127,
        128,
        32_767,
        32_768,
        8_388_607,
        8_388_608,
        2_147_483_647,
    ] {
        let theirs = miniscript::script_num_size(usize::try_from(number).unwrap());
        assert_eq!(number_push_bytes(number), theirs, "{number}");
    }
}

#[test]
fn derived_both_crates_accept_the_same_thresholds() {
    for needed in 0..5 {
        for count in 0..5 {
            let items: Vec<usize> = (0..count).collect();
            let ours = Threshold::<_, 3>::new(needed, items.clone());
            let theirs = miniscript::Threshold::<_, 3>::new(needed, items);
            assert_eq!(ours.is_ok(), theirs.is_ok(), "{needed} of {count}");
            let (Ok(ours), Ok(theirs)) = (ours, theirs) else {
                continue;
            };
            assert_eq!((ours.needed(), ours.items()), (theirs.k(), theirs.data()));
            assert_eq!(
                (ours.needs_all(), ours.needs_one()),
                (theirs.is_and(), theirs.is_or())
            );
        }
    }
}
