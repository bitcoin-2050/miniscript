// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The language of policies: what is read, what is refused and where, what is wrong with a policy that no money should be sent to.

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

use bitcoin2050_miniscript::policy::{Condition, Policy, PolicyPart};
use bitcoin2050_miniscript::{Allowed, Error, Flaw, HashKind, Insane, ParseErrorReason};
use support::random::Random;
use written::{Writer, read_policy};

const HASH_OF_20: &str = "1212121212121212121212121212121212121212";
const HASH_OF_32: &str = "3434343434343434343434343434343434343434343434343434343434343434";

fn named(name: &str) -> Option<String> {
    (!name.is_empty()).then(|| name.to_owned())
}

/// Where `text` stops making sense, and why.
fn refused(text: &str) -> (usize, ParseErrorReason) {
    let error = Policy::parse_unchecked(text, named).unwrap_err();
    (error.position, error.reason)
}

/// What is wrong with a policy, and the text of the part that is.
fn flaw_of(text: &str) -> Option<(Flaw, String)> {
    let policy = read_policy(text);
    let Insane { place, flaw } = policy.check().err()?;
    Some((flaw, policy.part(place).unwrap().to_string()))
}

#[test]
fn passing_every_condition_is_read_with_what_it_has() {
    let text = format!(
        "thresh(2,or(99@pk(alice),1@and(pk(bob),older(4320))),after(900000),sha256({HASH_OF_32}),hash256({HASH_OF_32}),ripemd160({HASH_OF_20}),hash160({HASH_OF_20}),TRIVIAL,UNSATISFIABLE)"
    );
    let policy = read_policy(&text);
    assert_eq!(policy.keys(), ["alice", "bob"]);

    let root = policy.root();
    assert_eq!((root.condition(), root.number()), (Condition::Threshold, 2));
    let conditions: Vec<Condition> = root
        .children()
        .iter()
        .map(|part| part.condition())
        .collect();
    let wanted = [
        Condition::AnyOf,
        Condition::After,
        Condition::Sha256,
        Condition::Hash256,
        Condition::Ripemd160,
        Condition::Hash160,
        Condition::Trivial,
        Condition::Unsatisfiable,
    ];
    assert_eq!(conditions, wanted);

    let branches = root.children()[0].children();
    assert_eq!(branches[0].key().map(String::as_str), Some("alice"));
    assert_eq!((branches[0].weight(), branches[1].weight()), (99, 1));
    assert_eq!(branches[1].children()[1].number(), 4_320);
    assert_eq!(root.children()[1].number(), 900_000);
    assert_eq!(root.children()[2].hash(), [0x34; 32]);
    assert_eq!(root.children()[4].hash(), [0x12; 20]);
    assert_eq!(policy.parts().count(), 13);
    // The last place is that of the whole policy, and there is none after it.
    assert_eq!(policy.part(12).unwrap().condition(), Condition::Threshold);
    assert!(policy.part(13).is_none());
}

/// A number is for a lock, or for how many parts are needed: a key, a hash and what is always true have none.
#[test]
fn neutral_a_condition_without_a_number_says_zero() {
    let text = format!("thresh(2,pk(A),sha256({HASH_OF_32}),TRIVIAL,UNSATISFIABLE)");
    let policy = read_policy(&text);
    let numbers: Vec<u32> = policy.parts().map(PolicyPart::number).collect();
    assert_eq!(numbers, [0, 0, 0, 0, 2]);
}

#[test]
fn breaking_a_text_that_is_no_policy_is_refused_where_it_stops_making_sense() {
    use ParseErrorReason::{
        BadHash, BadNumber, BadThreshold, Expected, TextLeft, UnknownCondition, UnknownKey,
    };
    let cases = [
        ("", (0, UnknownCondition)),
        ("pkh(A)", (0, UnknownCondition)),
        ("multi(1,A,B)", (0, UnknownCondition)),
        ("UNSATISFIABLE()", (13, TextLeft)),
        ("pk", (2, Expected('('))),
        ("pk()", (3, UnknownKey)),
        ("pk(A,B)", (4, Expected(')'))),
        ("thresh(2,pk(,A),pk(B))", (12, Expected(')'))),
        ("pk(A", (3, Expected(')'))),
        ("pk(A)x", (3, Expected(')'))),
        ("and(pk(A),pk(B))x", (16, TextLeft)),
        ("and(pk(A))", (9, Expected(','))),
        ("or(pk(A))", (8, Expected(','))),
        ("and(pk(A),pk(B)", (15, Expected(')'))),
        ("and(9@pk(A),pk(B))", (4, UnknownCondition)),
        ("thresh(1,9@pk(A))", (9, UnknownCondition)),
        ("or(0@pk(A),pk(B))", (3, BadNumber)),
        ("or(@pk(A),pk(B))", (3, BadNumber)),
        ("or(4294967296@pk(A),pk(B))", (3, BadNumber)),
        ("or(-1@pk(A),pk(B))", (3, UnknownCondition)),
        ("thresh(0,pk(A))", (7, BadNumber)),
        ("thresh(3,pk(A),pk(B))", (21, BadThreshold)),
        ("thresh(1)", (7, Expected(','))),
        ("thresh(1,)", (9, UnknownCondition)),
        ("older(0)", (6, BadNumber)),
        ("older(2147483648)", (6, BadNumber)),
        ("after(+5)", (6, BadNumber)),
        ("after(05)", (6, BadNumber)),
        ("thresh(01,pk(A),pk(B))", (7, BadNumber)),
        ("or(01@pk(A),pk(B))", (3, BadNumber)),
        ("sha256(12)", (7, BadHash)),
        (&format!("hash160({HASH_OF_32})"), (8, BadHash)),
        ("and(pk(A),pk(B),)", (16, UnknownCondition)),
        (" pk(A)", (0, UnknownCondition)),
    ];
    for (text, wanted) in cases {
        assert_eq!(refused(text), wanted, "{text}");
    }
    let unknown = Policy::<String>::parse_unchecked("and(pk(A),pk(B))", |name| {
        (name == "A").then(|| name.to_owned())
    });
    let unknown = unknown.unwrap_err();
    assert_eq!((unknown.position, unknown.reason), (13, UnknownKey));
}

/// A key that several signers make together is written with commas between its own parentheses: it is one key all the same.
#[test]
fn neutral_a_key_keeps_the_commas_between_its_own_parentheses() {
    let policy = read_policy("or(pk(musig(A,B)/0/*),pk(C))");
    assert_eq!(policy.keys(), ["musig(A,B)/0/*", "C"]);
    assert_eq!(policy.to_string(), "or(1@pk(musig(A,B)/0/*),1@pk(C))");
}

#[test]
fn breaking_a_policy_that_no_money_should_go_to_is_told_with_the_part_that_is_wrong() {
    let cases = [
        ("older(5)", Flaw::NoSignature, "older(5)"),
        (
            "or(pk(A),older(5))",
            Flaw::NoSignature,
            "or(1@pk(A),1@older(5))",
        ),
        (
            "or(pk(A),TRIVIAL)",
            Flaw::NoSignature,
            "or(1@pk(A),1@TRIVIAL)",
        ),
        (
            "and(pk(A),or(older(5),after(6)))",
            Flaw::Malleable,
            "or(1@older(5),1@after(6))",
        ),
        (
            "and(pk(A),thresh(1,pk(B),older(5),after(6)))",
            Flaw::Malleable,
            "thresh(1,pk(B),older(5),after(6))",
        ),
        (
            "or(pk(A),and(pk(B),and(older(5),older(4194305))))",
            Flaw::MixedLocks,
            "and(older(5),older(4194305))",
        ),
        (
            "and(after(5),and(pk(A),after(500000000)))",
            Flaw::MixedLocks,
            "and(after(5),and(pk(A),after(500000000)))",
        ),
        (
            "or(pk(A),and(pk(B),pk(B)))",
            Flaw::RepeatedKey,
            "and(pk(B),pk(B))",
        ),
        // Both keys of the last part are there twice, and only the second one inside the `and`.
        (
            "or(pk(A),and(pk(B),thresh(2,pk(A),pk(B),pk(C))))",
            Flaw::RepeatedKey,
            "and(pk(B),thresh(2,pk(A),pk(B),pk(C)))",
        ),
        (
            "and(pk(A),UNSATISFIABLE)",
            Flaw::Unspendable,
            "and(pk(A),UNSATISFIABLE)",
        ),
        ("UNSATISFIABLE", Flaw::Unspendable, "UNSATISFIABLE"),
    ];
    for (text, flaw, part) in cases {
        assert_eq!(flaw_of(text), Some((flaw, part.to_owned())), "{text}");
        let refused = Policy::parse(text, named).unwrap_err();
        assert!(matches!(refused, Error::Insane(insane) if insane.flaw == flaw));
    }
}

/// Each check by itself says nothing of what the others are for.
#[test]
fn breaking_each_check_alone_finds_its_flaw_and_no_other() {
    let repeated = read_policy("or(older(5),and(pk(A),pk(A)))");
    assert_eq!(repeated.check_keys().unwrap_err().flaw, Flaw::RepeatedKey);
    assert_eq!(repeated.check_locks(), Ok(()));
    assert!(!repeated.is_signed() && !repeated.is_malleable());

    let mixed = read_policy("thresh(2,pk(A),older(5),older(4194305))");
    assert_eq!(mixed.check_locks().unwrap_err().flaw, Flaw::MixedLocks);
    assert_eq!(mixed.check_keys(), Ok(()));

    let malleable = read_policy("and(pk(A),or(older(5),older(6)))");
    assert!(malleable.is_malleable() && malleable.is_signed());
}

/// One of the two is waited for, never both: they do not mix.
#[test]
fn neutral_locks_that_are_never_waited_for_together_are_no_flaw() {
    for text in [
        "or(and(pk(A),older(5)),and(pk(B),older(4194305)))",
        "and(pk(A),or(after(5),and(pk(B),after(500000000))))",
        "and(pk(A),and(older(5),after(500000000)))",
        "thresh(1,and(pk(A),older(5)),and(pk(B),older(4194305)))",
    ] {
        assert_eq!(read_policy(text).check(), Ok(()), "{text}");
    }
}

/// A flaw that is accepted hides no other.
#[test]
fn neutral_what_is_accepted_changes_nothing_for_the_rest() {
    let policy = read_policy("or(older(5),and(pk(A),pk(A)))");
    let repeated = Allowed::NOTHING.and(Flaw::RepeatedKey);
    let left = policy.check_allowing(repeated).unwrap_err();
    assert_eq!(left.flaw, Flaw::NoSignature);
    assert_eq!(
        policy.check_allowing(repeated.and(Flaw::NoSignature)),
        Ok(())
    );
}

#[test]
fn inverse_a_policy_that_is_written_reads_back_the_same() {
    let mut random = Random::new(51);
    for round in 0..3_000 {
        let text = Writer::new(&mut random).policy(1 + round % 12);
        let policy = read_policy(&text);
        assert_eq!(read_policy(&policy.to_string()), policy, "{text}");
    }
    // The weights are always written.
    let short = read_policy("or(pk(A),7@or(2@TRIVIAL,UNSATISFIABLE))");
    assert_eq!(
        short.to_string(),
        "or(1@pk(A),7@or(2@TRIVIAL,1@UNSATISFIABLE))"
    );
}

/// A program that builds a policy and one that reads it have the same.
#[test]
fn inverse_a_policy_that_is_built_is_the_one_that_is_read() {
    let key = |name: &str| Policy::key(name.to_owned());
    let later = Policy::all_of([key("bob"), Policy::older(4_320).unwrap()]).unwrap();
    let secret = Policy::secret(HashKind::Sha256, &[0x34; 32]).unwrap();
    let two = [secret, Policy::after(900_000).unwrap(), Policy::trivial()];
    let built = Policy::any_of([
        (99, key("alice")),
        (1, later),
        (3, Policy::threshold(2, two).unwrap()),
        (1, Policy::unsatisfiable()),
    ]);
    let text = format!(
        "or(99@pk(alice),1@and(pk(bob),older(4320)),3@thresh(2,sha256({HASH_OF_32}),after(900000),TRIVIAL),1@UNSATISFIABLE)"
    );
    assert_eq!(built.unwrap(), read_policy(&text));

    // One part alone needs no `and` and no `or`.
    assert_eq!(Policy::all_of([key("alice")]).unwrap(), key("alice"));
    assert_eq!(Policy::any_of([(9, key("alice"))]).unwrap(), key("alice"));
}

#[test]
fn breaking_what_no_policy_has_is_not_built() {
    let key = || Policy::key("A".to_owned());
    let no_part: [Policy<String>; 0] = [];
    let of_secret = |bytes: &[u8]| Policy::<String>::secret(HashKind::Hash160, bytes);
    assert_eq!(Policy::<String>::older(0), Err(ParseErrorReason::BadNumber));
    assert_eq!(
        Policy::<String>::after(1 << 31),
        Err(ParseErrorReason::BadNumber)
    );
    assert_eq!(of_secret(&[1; 32]), Err(ParseErrorReason::BadHash));
    assert_eq!(Policy::all_of(no_part), Err(ParseErrorReason::BadThreshold));
    assert_eq!(
        Policy::any_of([(0, key()), (1, key())]),
        Err(ParseErrorReason::BadNumber)
    );
    for needed in [0, 3] {
        let built = Policy::threshold(needed, [key(), key()]);
        assert_eq!(built, Err(ParseErrorReason::BadThreshold));
    }
}

#[test]
fn derived_other_keys_leave_the_rest_as_it_is() {
    let policy = read_policy("or(9@pk(A),and(pk(B),older(5)))");
    let longer = policy.map_keys(|name| format!("{name}{name}"));
    assert_eq!(longer.to_string(), "or(9@pk(AA),1@and(pk(BB),older(5)))");
    let refused = policy.try_map_keys(|name| if name == "B" { Err("who is B?") } else { Ok(1) });
    assert_eq!(refused, Err("who is B?"));
}

/// Somebody lost a key: what is left of the policy, and what the other keys still do.
#[test]
fn derived_a_policy_without_a_key_cannot_be_satisfied_by_it() {
    let policy = read_policy("or(9@pk(A),thresh(2,pk(B),pk(A),pk(C)))");
    let left = policy.without_key(&"A".to_owned());
    assert_eq!(
        left.to_string(),
        "or(9@UNSATISFIABLE,1@thresh(2,pk(B),UNSATISFIABLE,pk(C)))"
    );
    assert_eq!(left.keys(), ["B", "C"]);
    assert_eq!(left.lift().unwrap().to_string(), "and(pk(B),pk(C))");
    assert_eq!(policy.without_key(&"Z".to_owned()), policy);
}

/// The hashes of a policy stay what they are when one of its keys is lost.
#[test]
fn neutral_a_policy_without_a_key_keeps_its_secrets() {
    let policy = read_policy(&format!(
        "or(pk(A),and(pk(B),or(sha256({HASH_OF_32}),hash160({HASH_OF_20}))))"
    ));
    let left = policy.without_key(&"A".to_owned());
    let written = format!(
        "or(1@UNSATISFIABLE,1@and(pk(B),or(1@sha256({HASH_OF_32}),1@hash160({HASH_OF_20}))))"
    );
    assert_eq!(left.to_string(), written);
    assert_eq!(left, read_policy(&written));
}
