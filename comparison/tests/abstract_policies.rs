// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What policies and expressions ask for, read, written and compared by both crates.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

#[path = "../../tests/support/mod.rs"]
mod support;
#[path = "../../tests/support/policies.rs"]
mod written;

use std::str::FromStr;

use bitcoin2050_miniscript::policy::{AbstractPolicy, Policy};
use bitcoin2050_miniscript::{LockTime, Miniscript, ScriptContext, Sequence};
use miniscript::bitcoin::{absolute, relative};
use miniscript::policy::{Concrete, Liftable, Semantic};
use miniscript::{ForEachKey, Segwitv0, Translator};
use support::random::{self, Random};
use written::{Writer, read_policy};

/// How many policies each test makes: `POLICIES` changes it.
fn policy_count() -> usize {
    std::env::var("POLICIES").map_or(20_000, |count| count.parse().unwrap())
}

/// The name of a key. In the other crate a parenthesis, or what comes before a checksum, is none.
fn named(name: &str) -> Option<String> {
    let is_a_name = !name.is_empty() && !name.contains(['(', ')', '{', '}', '#']);
    is_a_name.then(|| name.to_owned())
}

fn ours(text: &str) -> AbstractPolicy<String> {
    AbstractPolicy::parse(text, named).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn theirs(text: &str) -> Semantic<String> {
    Semantic::from_str(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

/// Conditions that come back from one policy to another, constants and the same lock in both units among them.
const THINGS: [&str; 14] = [
    "pk(A)",
    "pk(B)",
    "pk(C)",
    "pk(D)",
    "pk(E)",
    "older(5)",
    "older(9)",
    "older(4194309)",
    "after(7)",
    "after(500000009)",
    "sha256(0101010101010101010101010101010101010101010101010101010101010101)",
    "hash160(0202020202020202020202020202020202020202)",
    "TRIVIAL",
    "UNSATISFIABLE",
];

/// An abstract policy, as both languages write it.
fn abstract_text(random: &mut Random, leaves: usize) -> String {
    if leaves == 1 {
        return THINGS[random.below(THINGS.len())].to_owned();
    }
    let count = 2 + random.below(leaves.min(4) - 1);
    let mut sizes = vec![1; count];
    for _ in count..leaves {
        let grown = random.below(count);
        sizes[grown] += 1;
    }
    let parts: Vec<String> = sizes
        .iter()
        .map(|size| abstract_text(random, *size))
        .collect();
    let parts = parts.join(",");
    match random.below(3) {
        0 => format!("and({parts})"),
        1 => format!("or({parts})"),
        _ if count > 2 => format!("thresh({},{parts})", 2 + random.below(count - 2)),
        _ => format!("or({parts})"),
    }
}

/// A policy with a character changed, added or taken away.
fn mangled(random: &mut Random, text: &str) -> String {
    const LETTERS: &[u8] = b"(),@0123456789pkandorthesolderafter{}:_ #x";
    let mut letters = text.as_bytes().to_vec();
    let place = random.below(letters.len());
    let other = LETTERS[random.below(LETTERS.len())];
    match random.below(3) {
        0 => letters[place] = other,
        1 => letters.insert(place, other),
        _ => {
            letters.remove(place);
        }
    }
    String::from_utf8(letters).unwrap()
}

#[test]
fn passing_both_crates_read_the_same_policies_and_write_them_the_same_way() {
    let mut random = Random::new(81);
    let (mut read, mut refused) = (0, 0);
    for round in 0..policy_count() {
        let text = Writer::new(&mut random).policy(1 + round % 9);
        // Where keys are names, the other crate takes any name for a hash.
        let has_a_hash = text.contains("sha") || text.contains("hash") || text.contains("ripemd");
        let text = if round % 2 == 0 || has_a_hash {
            text
        } else {
            mangled(&mut random, &text)
        };
        let ours = Policy::parse_unchecked(&text, named).ok();
        let ours = ours.filter(|policy| policy.check_locks().is_ok());
        let theirs = Concrete::<String>::from_str(&text).ok();
        assert_eq!(
            ours.as_ref().map(ToString::to_string),
            theirs.as_ref().map(ToString::to_string),
            "{text}"
        );
        *(if ours.is_some() {
            &mut read
        } else {
            &mut refused
        }) += 1;
    }
    assert!(
        read > policy_count() / 3 && refused > policy_count() / 5,
        "{read} {refused}"
    );
}

#[test]
fn passing_both_crates_find_the_same_flaws_in_a_policy() {
    let mut random = Random::new(82);
    let mut safe = 0;
    for round in 0..policy_count() {
        let mut text = Writer::new(&mut random).policy(1 + round % 9);
        if round % 4 == 0 {
            text = text.replace("K2", "K1");
        }
        let ours = read_policy(&text);
        let Ok(theirs) = Concrete::<String>::from_str(&text) else {
            assert!(ours.check_locks().is_err(), "{text}");
            continue;
        };
        assert_eq!(
            ours.check_keys().is_ok(),
            theirs.check_duplicate_keys().is_ok()
        );
        assert_eq!(ours.check_locks().is_ok(), theirs.check_timelocks().is_ok());
        assert_eq!(ours.keys().iter().collect::<Vec<_>>(), theirs.keys());
        let (is_signed, is_not_malleable) = theirs.is_safe_nonmalleable();
        assert_eq!(ours.is_malleable(), !is_not_malleable, "{text}");
        if is_not_malleable {
            assert_eq!(ours.is_signed(), is_signed, "{text}");
        }
        let is_sane = theirs.is_valid().is_ok() && is_signed && is_not_malleable;
        assert_eq!(ours.check().is_ok(), is_sane, "{text}");
        safe += usize::from(is_sane);
    }
    assert!(safe > policy_count() / 5, "{safe}");
}

/// What a policy asks for, in the same words.
#[test]
fn passing_both_crates_lift_policies_and_expressions_to_the_same_words() {
    let mut random = Random::new(83);
    for round in 0..policy_count() {
        let text = Writer::new(&mut random).policy(1 + round % 9);
        let Ok(theirs) = Concrete::<String>::from_str(&text) else {
            continue;
        };
        let lifted = read_policy(&text).lift().unwrap();
        assert_eq!(
            lifted.to_string(),
            theirs.lift().unwrap().to_string(),
            "{text}"
        );
    }
    let mut lifted_count = 0;
    let context = ScriptContext::WitnessV0;
    for expression in random::valid_expressions(84, policy_count(), context) {
        let text = support::text_of(&expression);
        let ours = Miniscript::parse_unchecked(&text, context, named)
            .unwrap()
            .lift();
        let theirs = miniscript::Miniscript::<String, Segwitv0>::from_str_insane(&text).unwrap();
        let Ok(theirs) = theirs.lift() else {
            continue;
        };
        assert_eq!(ours.unwrap().to_string(), theirs.to_string(), "{text}");
        lifted_count += 1;
    }
    assert!(lifted_count > policy_count() / 2, "{lifted_count}");
}

/// Everything that is asked of an abstract policy, but for `entails`.
#[test]
fn passing_both_crates_say_the_same_of_an_abstract_policy() {
    let mut random = Random::new(85);
    for round in 0..policy_count() {
        let text = abstract_text(&mut random, 1 + round % 9);
        let (ours, theirs) = (|| ours(&text), || theirs(&text));
        assert_eq!(ours().to_string(), theirs().to_string());
        assert_eq!(
            ours().normalized().to_string(),
            theirs().normalized().to_string()
        );
        assert_eq!(ours().sorted().to_string(), theirs().sorted().to_string());
        assert_eq!(ours().older_locks(), theirs().relative_timelocks());
        assert_eq!(ours().after_locks(), theirs().absolute_timelocks());
        assert_eq!(ours().keys().len(), theirs().n_keys());
        assert_eq!(ours().fewest_keys(), theirs().minimum_n_keys(), "{text}");
        assert_eq!(ours().is_trivial(), theirs().is_trivial());
        assert_eq!(ours().is_unsatisfiable(), theirs().is_unsatisfiable());
        for age in [5, 8, 9, 4_194_309] {
            let their_age = relative::LockTime::from_consensus(age).unwrap();
            let left = theirs().at_age(their_age).to_string();
            assert_eq!(ours().at_age(Sequence(age)).to_string(), left, "{text}");
        }
        for time in [6, 7, 500_000_008, 500_000_009] {
            let their_time = absolute::LockTime::from_consensus(time);
            let left = theirs().at_lock_time(their_time).to_string();
            assert_eq!(
                ours().at_lock_time(LockTime(time)).to_string(),
                left,
                "{text}"
            );
        }
    }
}

/// Both say the same of policies with nothing useless, but where a longer lock stands for a shorter one: ours knows it.
#[test]
fn passing_both_crates_agree_on_which_policy_entails_which() {
    let mut random = Random::new(86);
    let (mut entailed, mut by_a_longer_lock) = (0, 0);
    for round in 0..policy_count() {
        let first = abstract_text(&mut random, 1 + round % 5);
        let second = abstract_text(&mut random, 1 + round % 4);
        let first = ours(&first).normalized().to_string();
        let second = ours(&second).normalized().to_string();
        let ours = ours(&first).entails(&ours(&second)).unwrap();
        let theirs = theirs(&first).entails(theirs(&second)).unwrap();
        entailed += usize::from(ours);
        if ours != theirs {
            let has_both = |text: &str| text.contains("older(5)") || text.contains("older(9)");
            assert!(
                ours && has_both(&first) && has_both(&second),
                "{first} {second}"
            );
            by_a_longer_lock += 1;
        }
    }
    assert!(entailed > policy_count() / 50, "{entailed}");
    assert!(by_a_longer_lock < policy_count() / 50, "{by_a_longer_lock}");
}

struct Longer;

impl Translator<String> for Longer {
    type TargetPk = String;
    type Error = String;

    fn pk(&mut self, name: &String) -> Result<String, String> {
        if name == "K3" {
            Err(name.clone())
        } else {
            Ok(format!("{name}{name}"))
        }
    }

    fn sha256(&mut self, hash: &String) -> Result<String, String> {
        Ok(hash.clone())
    }

    fn hash256(&mut self, hash: &String) -> Result<String, String> {
        Ok(hash.clone())
    }

    fn ripemd160(&mut self, hash: &String) -> Result<String, String> {
        Ok(hash.clone())
    }

    fn hash160(&mut self, hash: &String) -> Result<String, String> {
        Ok(hash.clone())
    }
}

#[test]
fn derived_both_crates_change_the_keys_of_a_policy_and_take_one_away() {
    let mut random = Random::new(87);
    for round in 0..policy_count() {
        let text = Writer::new(&mut random).policy(1 + round % 5);
        let Ok(theirs) = Concrete::<String>::from_str(&text) else {
            continue;
        };
        let ours = read_policy(&text);
        let longer = ours.try_map_keys(|name| Longer.pk(name));
        let their_longer = theirs.translate_pk(&mut Longer);
        assert_eq!(
            longer.map(|policy| policy.to_string()),
            their_longer.map(|policy| policy.to_string())
        );
        let lifted = ours.lift().unwrap().try_map_keys(|name| Longer.pk(name));
        let their_lifted = theirs.lift().unwrap().translate_pk(&mut Longer);
        assert_eq!(
            lifted.map(|policy| policy.to_string()),
            their_lifted.map(|policy| policy.to_string())
        );
        let has_many = |least: usize| ours.keys().iter().all(|name| name.len() >= least);
        assert_eq!(has_many(2), theirs.for_each_key(|name| name.len() >= 2));
        let gone = "K1".to_owned();
        let left = ours.without_key(&gone).to_string();
        assert_eq!(left, theirs.translate_unsatisfiable_pk(&gone).to_string());
    }
}
