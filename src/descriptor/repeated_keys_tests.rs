// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The keys that an expression has twice: what is written tells them apart without deriving any key when every key is as many public steps away
//! from where it starts, and each key is derived when it is not so. The verdict is the same on both ways.

use std::format;
use std::string::String;
use std::vec::Vec;

use crate::Network;
use crate::descriptor::parse::{ChecksumRequirement, parse};
use crate::keys::extended::{
    ExtendedKeyPlace, ExtendedPrivateKey, ExtendedPublicKey, PUBLIC_STEPS_DERIVED,
};
use crate::keys::path::ChildNumber;

const NETWORK: Network = Network::MAINNET;
const REPEATED: &str = "is not sane: contains duplicate public keys";
/// The deepest place that an extended key can say it sits at: it has no child.
const DEEPEST: u8 = u8::MAX;

/// The extended public key of a wallet whose seed is `number`.
fn start(number: u8) -> ExtendedPublicKey {
    let master = ExtendedPrivateKey::from_seed(&[number; 32]).unwrap();
    master.to_public()
}

fn written(key: &ExtendedPublicKey) -> String {
    key.encode(NETWORK)
}

/// `key` as another wallet could write it: the same key and the same chain code, said to sit elsewhere.
fn said_elsewhere(key: &ExtendedPublicKey, depth: u8, parent_fingerprint: [u8; 4]) -> String {
    let place = ExtendedKeyPlace {
        depth,
        parent_fingerprint,
        child_number: ChildNumber::normal(7),
    };
    written(&ExtendedPublicKey {
        place,
        ..key.clone()
    })
}

fn pair(one: &str, other: &str) -> String {
    format!("and_v(v:pk({one}),pk({other}))")
}

/// What is said of a witness script that asks for both keys.
fn verdict_of_pair(one: &str, other: &str) -> Result<(), String> {
    verdict_of(&format!("wsh({})", pair(one, other)))
}

fn verdict_of(text: &str) -> Result<(), String> {
    let parsed = parse(text, NETWORK, ChecksumRequirement::Optional);
    parsed.map(|_| ()).map_err(|error| error.message)
}

fn refusal_of_pair(one: &str, other: &str) -> Result<(), String> {
    Err(format!("{} {REPEATED}", pair(one, other)))
}

/// How many public steps `work` takes.
fn steps_of(work: impl FnOnce()) -> usize {
    let before = PUBLIC_STEPS_DERIVED.get();
    work();
    PUBLIC_STEPS_DERIVED.get() - before
}

/// Whether both keys are the same key at the first position, each one derived alone.
fn is_same_at_the_first_position(one: &str, other: &str) -> bool {
    let script_of = |key: &str| {
        let parsed = parse(
            &format!("wpkh({key})"),
            NETWORK,
            ChecksumRequirement::Optional,
        );
        let descriptor = parsed.unwrap().descriptors.swap_remove(0);
        descriptor.at(0).unwrap().script_pubkey()
    };
    script_of(one) == script_of(other)
}

#[test]
fn passing_the_keys_of_a_wallet_are_told_apart_without_deriving_any() {
    let key = |number: u8| {
        let public = written(&start(number));
        format!("[deadbe{number:02x}/48'/0'/0']{public}/<0;1>/*")
    };
    let leaf = |number: u8| format!("and_v(v:pk({}),older(144))", key(number));
    let way_back = format!(
        "wsh(or_d(pk({}),and_v(v:pkh({}),older(4320))))",
        key(1),
        key(2)
    );
    let tree = format!(
        "tr({},{{{},{{{},multi_a(2,{},{})}}}})",
        key(1),
        leaf(2),
        leaf(3),
        key(4),
        key(5)
    );

    for text in [way_back, tree] {
        let steps = steps_of(|| assert_eq!(verdict_of(&text), Ok(()), "{text}"));

        assert_eq!(steps, 0, "{text}");
    }
}

#[test]
fn breaking_the_same_key_written_in_two_ways_is_refused_without_deriving_any() {
    let (ranged, at_zero) = (
        format!("{}/0/*", written(&start(1))),
        format!("{}/0/0", written(&start(1))),
    );

    let steps = steps_of(|| {
        assert_eq!(
            verdict_of_pair(&ranged, &at_zero),
            refusal_of_pair(&ranged, &at_zero)
        );
    });

    assert_eq!(steps, 0);
}

/// Where a key says that it sits changes nothing to the keys that come from it.
#[test]
fn breaking_the_same_start_said_to_sit_elsewhere_is_still_the_same_key() {
    let one = format!("{}/0/*", written(&start(1)));
    let other = format!("{}/0/*", said_elsewhere(&start(1), 3, [1, 2, 3, 4]));
    assert_ne!(one, other);

    assert_eq!(verdict_of_pair(&one, &other), refusal_of_pair(&one, &other));
}

/// A child written as where a key starts, beside its parent: they are not as many steps away, and only deriving them shows that they meet.
#[test]
fn breaking_a_child_beside_its_parent_is_found_by_deriving_both() {
    let parent = start(1);
    let child = parent.derive_child(ChildNumber::normal(1)).unwrap();
    let (from_parent, from_child) = (
        format!("{}/1/*", written(&parent)),
        format!("{}/*", written(&child)),
    );

    let steps = steps_of(|| {
        assert_eq!(
            verdict_of_pair(&from_parent, &from_child),
            refusal_of_pair(&from_parent, &from_child)
        );
    });

    assert!(steps > 0);
}

/// Without any step, a key is itself under any chain code.
#[test]
fn breaking_one_key_under_two_chain_codes_is_the_same_when_no_step_is_taken() {
    let one = start(1);
    let other_chain = ExtendedPublicKey {
        chain_code: start(2).chain_code,
        ..one.clone()
    };
    let (one, other) = (written(&one), written(&other_chain));

    assert_eq!(verdict_of_pair(&one, &other), refusal_of_pair(&one, &other));
}

#[test]
fn neutral_keys_that_differ_are_still_read() {
    let one = start(1);
    let other_chain = ExtendedPublicKey {
        chain_code: start(2).chain_code,
        ..one.clone()
    };
    let cases = [
        // Two wallets.
        (
            format!("{}/0/*", written(&one)),
            format!("{}/0/*", written(&start(2))),
        ),
        // One wallet, two paths.
        (
            format!("{}/0/*", written(&one)),
            format!("{}/1/*", written(&one)),
        ),
        // One key under two chain codes: their children are not the same.
        (
            format!("{}/0/*", written(&one)),
            format!("{}/0/*", written(&other_chain)),
        ),
    ];

    for (first_key, second_key) in cases {
        let verdict = verdict_of_pair(&first_key, &second_key);

        assert_eq!(verdict, Ok(()), "{first_key} {second_key}");
        assert!(!is_same_at_the_first_position(&first_key, &second_key));
    }
}

/// Keys that are too deep to have a child are derived nowhere: their texts tell them apart, as before.
#[test]
fn neutral_keys_without_any_child_are_told_apart_by_their_texts() {
    let one = format!("{}/0/*", said_elsewhere(&start(1), DEEPEST, [1, 2, 3, 4]));
    let other = format!("{}/0/*", said_elsewhere(&start(1), DEEPEST, [5, 6, 7, 8]));

    assert_eq!(verdict_of_pair(&one, &other), Ok(()));
    assert_eq!(verdict_of_pair(&one, &one), refusal_of_pair(&one, &one));
}

#[test]
fn inverse_a_leaf_of_a_tree_and_the_other_order_give_the_same_refusal() {
    let (ranged, at_zero) = (
        format!("{}/0/*", written(&start(1))),
        format!("{}/0/0", written(&start(1))),
    );
    let internal = written(&start(2));

    let in_a_leaf = verdict_of(&format!("tr({internal},{})", pair(&at_zero, &ranged)));

    assert_eq!(in_a_leaf, refusal_of_pair(&at_zero, &ranged));
    assert_eq!(
        verdict_of_pair(&at_zero, &ranged),
        refusal_of_pair(&at_zero, &ranged)
    );
}

#[test]
fn derived_a_pair_is_refused_exactly_when_both_keys_are_the_same_at_the_first_position() {
    let parent = start(1);
    let child = parent.derive_child(ChildNumber::normal(1)).unwrap();
    let grandchild = child.derive_child(ChildNumber::normal(0)).unwrap();
    let keys: Vec<String> = [
        format!("{}/1/*", written(&parent)),
        format!("{}/1/0", written(&parent)),
        format!("{}/1/1", written(&parent)),
        format!("{}/0/*", written(&parent)),
        format!("{}/*", written(&child)),
        format!("{}/0", written(&child)),
        written(&grandchild),
        format!("{}/1/*", said_elsewhere(&parent, 9, [0; 4])),
        format!("{}/1/*", written(&start(2))),
    ]
    .into();

    for one in &keys {
        for other in &keys {
            let is_refused = verdict_of_pair(one, other) == refusal_of_pair(one, other);

            assert_eq!(
                is_refused,
                is_same_at_the_first_position(one, other),
                "{one} {other}"
            );
        }
    }
}
