// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What policies and expressions ask for, once their weights and their scripts are left aside.

#![cfg(feature = "policy")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

mod support;
#[path = "support/policies.rs"]
mod written;

use std::collections::BTreeSet;

use bitcoin2050_miniscript::policy::{AbstractPolicy, Condition, PolicyPart};
use bitcoin2050_miniscript::{
    Flaw, HashKind, LockTime, Miniscript, ParseErrorReason, ScriptContext, Sequence,
};
use support::random::Random;
use written::{Writer, named, read_policy};

fn read(text: &str) -> AbstractPolicy<String> {
    AbstractPolicy::parse(text, named).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn lifted(text: &str) -> String {
    let context = ScriptContext::WitnessV0;
    let expression = Miniscript::parse_unchecked(text, context, named).unwrap();
    expression.lift().unwrap().to_string()
}

/// Whether `part` is satisfied by who has the things of `shown`, each one as it is written: what the words say, and nothing else.
fn is_satisfied(part: PolicyPart<'_, String>, shown: &BTreeSet<String>) -> bool {
    let children = part.children().into_iter();
    let met = children.filter(|child| is_satisfied(*child, shown)).count();
    match part.condition() {
        Condition::Trivial => true,
        Condition::Unsatisfiable => false,
        Condition::AllOf | Condition::AnyOf | Condition::Threshold => {
            met >= usize::try_from(part.number()).unwrap()
        }
        Condition::Older | Condition::After => shown.iter().any(|other| {
            let (own, other) = (part.to_string(), other.as_str());
            opens(other, &own)
        }),
        Condition::Key
        | Condition::Sha256
        | Condition::Hash256
        | Condition::Ripemd160
        | Condition::Hash160 => shown.contains(&part.to_string()),
    }
}

/// Whether what waits for the first lock has waited for the second one.
fn opens(longer: &str, lock: &str) -> bool {
    let number = |text: &str| text[6..text.len() - 1].parse::<u32>().unwrap();
    let is_same_name = longer.len() > 6 && longer[..6] == lock[..6];
    is_same_name
        && if lock.starts_with("older") {
            Sequence(number(longer)).opens(number(lock))
        } else {
            LockTime(number(longer)).opens(number(lock))
        }
}

/// Every set of things that the two policies ask for.
fn every_choice(policies: [&AbstractPolicy<String>; 2]) -> Vec<BTreeSet<String>> {
    let things: BTreeSet<String> = policies
        .iter()
        .flat_map(|policy| policy.parts())
        .filter(|part| part.children().is_empty())
        .map(|part| part.to_string())
        .collect();
    let things: Vec<String> = things.into_iter().collect();
    (0..1_u32 << things.len())
        .map(|chosen| {
            let is_chosen = |(place, _): &(usize, &String)| chosen >> place & 1 == 1;
            let chosen_ones = things.iter().enumerate().filter(is_chosen);
            chosen_ones.map(|(_, thing)| thing.clone()).collect()
        })
        .collect()
}

/// A policy made at random over few things, so that two of them have some in common.
fn random_policy(random: &mut Random, leaves: usize) -> String {
    const THINGS: [&str; 10] = [
        "pk(A)",
        "pk(B)",
        "pk(C)",
        "pk(D)",
        "older(5)",
        "older(9)",
        "older(4194309)",
        "after(7)",
        "after(8)",
        "TRIVIAL",
    ];
    if leaves == 1 {
        return THINGS[random.below(THINGS.len())].to_owned();
    }
    let first = 1 + random.below(leaves - 1);
    let parts = [
        random_policy(random, first),
        random_policy(random, leaves - first),
    ];
    match random.below(5) {
        0 | 1 => format!("and({},{})", parts[0], parts[1]),
        2 | 3 => format!("or({},{})", parts[0], parts[1]),
        _ => format!("thresh(2,{},{},pk(E))", parts[0], parts[1]),
    }
}

#[test]
fn passing_an_expression_says_what_it_asks_for() {
    let hash = "34".repeat(32);
    let cases = [
        ("pk(A)", "pk(A)"),
        (
            "or_d(pk(A),and_v(v:pkh(B),older(4320)))",
            "or(pk(A),and(pk(B),older(4320)))",
        ),
        (
            "andor(pk(A),older(5),pk(B))",
            "or(and(pk(A),older(5)),pk(B))",
        ),
        (
            "andor(pk(A),or_i(pk(B),pk(C)),and_v(v:pk(D),pk(E)))",
            "or(and(pk(A),or(pk(B),pk(C))),and(pk(D),pk(E)))",
        ),
        ("multi(2,A,B,C)", "thresh(2,pk(A),pk(B),pk(C))"),
        ("multi(2,A,B)", "and(pk(A),pk(B))"),
        ("multi(1,A,B)", "or(pk(A),pk(B))"),
        (
            "thresh(2,pk(A),s:pk(B),sln:after(5))",
            "thresh(2,pk(A),pk(B),after(5))",
        ),
        (
            &format!("and_b(pk(A),a:sha256({hash}))"),
            &format!("and(pk(A),sha256({hash}))"),
        ),
        ("t:or_c(pk(A),v:pk(B))", "or(pk(A),pk(B))"),
        ("and_n(pk(A),pk(B))", "and(pk(A),pk(B))"),
        ("or_i(0,pk(A))", "pk(A)"),
        ("0", "UNSATISFIABLE"),
        ("1", "TRIVIAL"),
    ];
    for (expression, wanted) in cases {
        assert_eq!(lifted(expression), wanted, "{expression}");
    }
}

#[test]
fn passing_what_is_left_at_an_age_and_at_a_block() {
    let policy =
        || read("or(pk(A),and(pk(B),older(10)),and(pk(C),older(4194314)),and(pk(D),after(100)))");
    let at_age = |age: u32| policy().at_age(Sequence(age)).to_string();
    assert_eq!(at_age(9), "or(pk(A),and(pk(D),after(100)))");
    assert_eq!(
        at_age(10),
        "or(pk(A),and(pk(B),older(10)),and(pk(D),after(100)))"
    );
    assert_eq!(
        at_age(4_194_314),
        "or(pk(A),and(pk(C),older(4194314)),and(pk(D),after(100)))"
    );
    let at_block = policy().at_lock_time(LockTime(99)).at_age(Sequence(9));
    assert_eq!(at_block.to_string(), "pk(A)");
    let alone = read("and(pk(A),after(100))").at_lock_time(LockTime(500_000_000));
    assert!(alone.is_unsatisfiable());
}

/// A lock that is opened asks for nothing more, and one that is not can never be satisfied: what is left says which of the two it is.
#[test]
fn passing_a_policy_says_when_it_asks_for_nothing_and_when_nothing_satisfies_it() {
    let nothing_asked = read("TRIVIAL");
    assert!(nothing_asked.is_trivial());
    assert!(!nothing_asked.is_unsatisfiable());
    let a_key = read("pk(A)");
    assert!(!a_key.is_trivial());
    assert!(!a_key.is_unsatisfiable());
    let too_young = read("older(10)").at_age(Sequence(9));
    assert!(too_young.is_unsatisfiable());
    assert!(!too_young.is_trivial());
    // A lock that is closed leaves nothing of itself: the policy is the one that is written so.
    assert_eq!(too_young, read("UNSATISFIABLE"));
}

#[test]
fn passing_locks_and_keys_are_counted() {
    let policy =
        read("thresh(2,and(pk(A),older(9)),or(pk(B),and(older(5),older(9))),pk(A),after(7))");
    assert_eq!(policy.older_locks(), [5, 9]);
    assert_eq!(policy.after_locks(), [7]);
    assert_eq!(policy.keys(), ["A", "B", "A"]);
    // The locks alone: the second part and the last one.
    assert_eq!(policy.fewest_keys(), Some(0));
    assert_eq!(
        read("thresh(2,pk(A),pk(B),and(pk(C),pk(D)))").fewest_keys(),
        Some(2)
    );
    assert_eq!(
        read("or(and(pk(A),pk(B)),UNSATISFIABLE)").fewest_keys(),
        Some(2)
    );
    assert_eq!(read("and(pk(A),UNSATISFIABLE)").fewest_keys(), None);
}

/// Against every choice of what is shown.
#[test]
fn passing_one_policy_entails_another_when_all_that_satisfies_it_satisfies_the_other() {
    let mut random = Random::new(61);
    let (mut true_count, mut false_count) = (0, 0);
    for round in 0..3_000 {
        let first = read(&random_policy(&mut random, 1 + round % 5));
        let second = read(&random_policy(&mut random, 1 + round % 4));
        let wanted = every_choice([&first, &second])
            .iter()
            .all(|shown| !is_satisfied(first.root(), shown) || is_satisfied(second.root(), shown));
        assert_eq!(first.entails(&second), Some(wanted), "{first} and {second}");
        *(if wanted {
            &mut true_count
        } else {
            &mut false_count
        }) += 1;
    }
    assert!(
        true_count > 300 && false_count > 300,
        "{true_count} {false_count}"
    );
}

/// A relative lock counts on sixteen bits, and an absolute one on all of them.
#[test]
fn breaking_an_absolute_lock_is_not_opened_by_a_shorter_one_with_the_same_low_bits() {
    let entails = |first: &str, second: &str| read(first).entails(&read(second)).unwrap();
    assert!(entails("after(70000)", "after(4464)"));
    assert!(!entails("after(4464)", "after(70000)"));
    // 65,541 is 65,536 and 5, and the network reads the 5 alone.
    assert!(entails("older(5)", "older(65541)"));
    assert!(entails("older(65541)", "older(5)"));
    assert!(!entails("older(5)", "older(6)"));
}

/// What an expression asks for says nothing more than the policy that is written the same way.
#[test]
fn neutral_an_expression_and_its_policy_have_the_same_numbers() {
    let context = ScriptContext::WitnessV0;
    let text = "or_d(multi(2,A,B,C),and_v(v:pk(D),and_v(v:older(9),after(7))))";
    let lifted = Miniscript::parse(text, context, named)
        .unwrap()
        .lift()
        .unwrap();
    let written = read("or(thresh(2,pk(A),pk(B),pk(C)),and(pk(D),older(9),after(7)))");
    assert_eq!(lifted, written);
    let numbers = |policy: &AbstractPolicy<String>| -> Vec<u32> {
        policy.parts().map(PolicyPart::number).collect()
    };
    assert_eq!(numbers(&lifted), [0, 0, 0, 2, 0, 9, 7, 3, 1]);
}

/// How often each branch is taken is for the compiler: what the policy asks for is the same without it.
#[test]
fn neutral_the_weights_of_a_policy_are_not_in_what_it_asks_for() {
    let weighed = read_policy("or(9@pk(A),1@and(pk(B),or(3@pk(C),5@pk(D))))")
        .lift()
        .unwrap();
    let even = read_policy("or(pk(A),and(pk(B),or(pk(C),pk(D))))")
        .lift()
        .unwrap();
    assert_eq!(weighed, even);
    assert!(weighed.parts().all(|part| part.weight() == 1));
}

#[test]
fn breaking_a_policy_with_weights_or_a_useless_threshold_is_no_abstract_one() {
    let refused = |text: &str| {
        let error = AbstractPolicy::parse(text, named).unwrap_err();
        (error.position, error.reason)
    };
    let cases = [
        ("or(9@pk(A),pk(B))", (3, ParseErrorReason::UnknownCondition)),
        (
            "thresh(1,pk(A),pk(B))",
            (21, ParseErrorReason::UselessThreshold),
        ),
        (
            "thresh(2,pk(A),pk(B))",
            (21, ParseErrorReason::UselessThreshold),
        ),
        ("thresh(1,pk(A))", (15, ParseErrorReason::UselessThreshold)),
        (
            "thresh(4,pk(A),pk(B),pk(C))",
            (27, ParseErrorReason::BadThreshold),
        ),
        ("or(pk(A))", (8, ParseErrorReason::Expected(','))),
    ];
    for (text, wanted) in cases {
        assert_eq!(refused(text), wanted, "{text}");
    }
    let all_of_them = AbstractPolicy::parse("thresh(2,pk(A),pk(B))", named).unwrap_err();
    let words =
        "at byte 21: a threshold of all its parts is written 'and', and of one of them 'or'";
    assert_eq!(all_of_them.to_string(), words);
}

/// A way that is none must not be shown as one.
#[test]
fn breaking_what_no_transaction_does_is_not_lifted() {
    let mixed = "and_v(v:older(5),and_v(v:pk(A),older(4194309)))";
    let context = ScriptContext::WitnessV0;
    let read_it = |text: &str| Miniscript::parse_unchecked(text, context, named).unwrap();
    let refused = read_it(mixed).lift().unwrap_err();
    assert_eq!((refused.place, refused.flaw), (7, Flaw::MixedLocks));
    let invalid = read_it("and_v(pk(A),pk(B))").lift().unwrap_err();
    assert_eq!((invalid.place, invalid.flaw), (4, Flaw::Invalid));
    // Two hundred and one operations and more.
    let many: Vec<String> = (0..70).map(|number| format!(",s:pk(K{number})")).collect();
    let many = many.concat();
    let costly = read_it(&format!("thresh(2,pk(A){many})"))
        .lift()
        .unwrap_err();
    assert_eq!(costly.flaw, Flaw::TooCostly);
    // The whole script is what costs too much: three parts for each key but the first, which has two, and the `thresh`.
    assert_eq!(costly.place, 70 * 3 + 2);

    let policy = read_policy("and(older(5),older(4194309))");
    assert_eq!(policy.lift().unwrap_err().flaw, Flaw::MixedLocks);
}

/// A stranger may ask a question whose answer takes forever.
#[test]
fn breaking_a_question_that_takes_too_long_has_no_answer() {
    // Two of three in each group on one side, two of three across the groups on the other.
    let group = |first: usize, step: usize| {
        let key = |place: usize| format!("pk(K{})", first + place * step);
        format!("thresh(2,{},{},{})", key(0), key(1), key(2))
    };
    let first: Vec<String> = (0..12).map(|number| group(number * 3, 1)).collect();
    let second: Vec<String> = (0..12).map(|number| group(number, 12)).collect();
    let first = read(&format!("and({})", first.join(",")));
    let second = read(&format!("or({})", second.join(",")));
    assert_eq!(first.entails_within(&second, 1_000), None);
    assert_eq!(first.entails_within(&second, 0), None);
}

/// Whatever its size: the largest policies that a stranger writes too.
#[test]
fn passing_a_policy_entails_itself_without_a_look_at_its_parts() {
    let keys: Vec<String> = (0..500).map(|number| format!("pk(K{number})")).collect();
    let half = format!("thresh(250,{})", keys.join(","));
    let policy = read(&half);

    assert_eq!(policy.entails_within(&read(&half), 0), Some(true));
}

#[test]
fn neutral_what_says_the_same_in_other_words_entails_and_is_entailed() {
    let pairs = [
        (
            "or(pk(A),and(pk(B),older(5)))",
            "or(and(older(5),pk(B)),pk(A))",
        ),
        ("thresh(2,pk(A),pk(B),TRIVIAL)", "or(pk(A),pk(B))"),
        ("and(older(5),older(9))", "older(9)"),
        ("or(pk(A),and(pk(A),pk(B)))", "pk(A)"),
        ("or(UNSATISFIABLE,pk(A))", "pk(A)"),
    ];
    for (first, second) in pairs {
        let (first, second) = (read(first), read(second));
        assert_eq!(first.entails(&second), Some(true), "{first}");
        assert_eq!(second.entails(&first), Some(true), "{second}");
    }
}

/// Nothing useless is left, and who can spend does not change.
#[test]
fn neutral_a_normalized_policy_is_satisfied_by_the_same_things() {
    let mut random = Random::new(62);
    for round in 0..3_000 {
        let policy = read(&random_policy(&mut random, 1 + round % 7));
        let normalized = policy.clone().normalized();
        for shown in every_choice([&policy, &normalized]) {
            let before = is_satisfied(policy.root(), &shown);
            assert_eq!(is_satisfied(normalized.root(), &shown), before, "{policy}");
        }
        for part in normalized.parts() {
            let is_joined =
                part.condition().eq(&Condition::AllOf) || part.condition() == Condition::AnyOf;
            let is_nested =
                |child: &PolicyPart<'_, String>| is_joined && child.condition() == part.condition();
            assert!(!part.children().iter().any(is_nested), "{normalized}");
            let is_constant = matches!(
                part.condition(),
                Condition::Trivial | Condition::Unsatisfiable
            );
            assert!(
                !is_constant || normalized.parts().count() == 1,
                "{normalized}"
            );
        }
        assert_eq!(normalized.clone().normalized(), normalized);
    }
}

#[test]
fn inverse_an_abstract_policy_that_is_written_or_built_reads_back_the_same() {
    let mut random = Random::new(63);
    for round in 0..2_000 {
        let policy = read(&random_policy(&mut random, 1 + round % 9)).normalized();
        assert_eq!(read(&policy.to_string()), policy);
    }
    let key = |name: &str| AbstractPolicy::key(name.to_owned());
    let secret = AbstractPolicy::secret(HashKind::Hash160, &[0x12; 20]).unwrap();
    let locks = [
        AbstractPolicy::older(5).unwrap(),
        AbstractPolicy::after(6).unwrap(),
        secret,
    ];
    let built = AbstractPolicy::any_of([
        key("A"),
        AbstractPolicy::all_of([key("B"), AbstractPolicy::trivial()]).unwrap(),
        AbstractPolicy::threshold(2, locks).unwrap(),
        AbstractPolicy::unsatisfiable(),
    ]);
    let text = format!(
        "or(pk(A),and(pk(B),TRIVIAL),thresh(2,older(5),after(6),hash160({})),UNSATISFIABLE)",
        "12".repeat(20)
    );
    assert_eq!(built.unwrap(), read(&text));
}

/// Whatever the order in which it was written.
#[test]
fn derived_two_policies_that_differ_by_their_order_are_equal_once_sorted() {
    fn shuffled(random: &mut Random, part: PolicyPart<'_, String>) -> String {
        let mut parts: Vec<String> = part
            .children()
            .into_iter()
            .map(|child| shuffled(random, child))
            .collect();
        for place in (1..parts.len()).rev() {
            parts.swap(place, random.below(place + 1));
        }
        match part.condition() {
            Condition::AllOf => format!("and({})", parts.join(",")),
            Condition::AnyOf => format!("or({})", parts.join(",")),
            Condition::Threshold => format!("thresh({},{})", part.number(), parts.join(",")),
            Condition::Unsatisfiable
            | Condition::Trivial
            | Condition::Key
            | Condition::After
            | Condition::Older
            | Condition::Sha256
            | Condition::Hash256
            | Condition::Ripemd160
            | Condition::Hash160 => part.to_string(),
        }
    }
    let mut random = Random::new(64);
    for round in 0..2_000 {
        let policy = read(&random_policy(&mut random, 1 + round % 9)).normalized();
        let other = read(&shuffled(&mut random, policy.root()));
        let (policy, other) = (policy.sorted(), other.sorted());
        assert_eq!(policy, other, "{policy} and {other}");
    }
    assert_eq!(
        read("or(older(5),and(pk(B),pk(A)),pk(C),pk(B))")
            .sorted()
            .to_string(),
        "or(pk(B),pk(C),older(5),and(pk(A),pk(B)))"
    );
}

/// The compiler, then the way back.
#[test]
fn derived_the_script_of_a_policy_asks_for_what_the_policy_does() {
    let mut random = Random::new(65);
    let mut compiled = 0;
    while compiled < 1_000 {
        let text = Writer::new(&mut random).policy(1 + compiled % 9);
        let policy = read_policy(&text);
        if policy.check().is_err() {
            continue;
        }
        let expression = policy.compile(ScriptContext::Tapscript).unwrap();
        let asked = policy.lift().unwrap();
        let done = expression.lift().unwrap();
        assert_eq!(done.clone().sorted(), asked.clone().sorted(), "{text}");
        compiled += 1;
    }
}
