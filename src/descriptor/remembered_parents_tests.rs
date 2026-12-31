// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A descriptor asked for several positions: what is the same at all of them is derived at the first one only, and every position still gives
//! what a descriptor that was just read gives.

use std::boxed::Box;
use std::format;
use std::string::String;
use std::vec::Vec;

use super::ExpandError;
use crate::Network;
use crate::descriptor::parse::{ChecksumRequirement, ParsedDescriptors, parse};
use crate::descriptor::{Descriptor, ScriptExpression};
use crate::keys::extended::{ExtendedPrivateKey, PUBLIC_STEPS_DERIVED};

const NETWORK: Network = Network::MAINNET;
/// The steps of a key that is written `xpub/0/*`, at its first position: one to its parent, one to the position.
const STEPS_FROM_THE_ROOT: usize = 2;

fn master(number: u8) -> ExtendedPrivateKey {
    ExtendedPrivateKey::from_seed(&[number; 32]).unwrap()
}

fn public(number: u8) -> String {
    master(number).to_public().encode(NETWORK)
}

fn read(text: &str) -> ParsedDescriptors {
    let parsed = parse(text, NETWORK, ChecksumRequirement::Optional);
    parsed.unwrap_or_else(|error| panic!("{text}: {}", error.message))
}

fn first(text: &str) -> Descriptor {
    read(text).descriptors.swap_remove(0)
}

/// The script at `position` of a descriptor that was just read, and remembers nothing.
fn script_of_a_new_one(text: &str, position: u32) -> Vec<u8> {
    first(text).at(position).unwrap().script_pubkey()
}

/// How many public steps `work` takes.
fn steps_of(work: impl FnOnce()) -> usize {
    let before = PUBLIC_STEPS_DERIVED.get();
    work();
    PUBLIC_STEPS_DERIVED.get() - before
}

#[test]
fn passing_the_second_position_takes_one_step_for_each_key() {
    let text = format!(
        "wsh(multi(2,{}/0/*,{}/0/*,{}/0/*))",
        public(1),
        public(2),
        public(3)
    );
    let descriptor = first(&text);
    let key_count = 3;

    let at_first = steps_of(|| drop(descriptor.at(5).unwrap()));
    let then = steps_of(|| drop(descriptor.at(6).unwrap()));

    assert_eq!(at_first, key_count * STEPS_FROM_THE_ROOT);
    assert_eq!(then, key_count);
    for position in [5, 6, 0, 1_000_000] {
        let script = descriptor.at(position).unwrap().script_pubkey();
        assert_eq!(script, script_of_a_new_one(&text, position), "{position}");
    }
}

/// A hardened range has no parent that public keys derive from: nothing is kept, and the private key is asked for each time.
#[test]
fn breaking_a_hardened_range_remembers_nothing_and_asks_for_its_key_again() {
    let parsed = read(&format!("wpkh({}/0/*h)", master(1).encode(NETWORK)));
    let descriptor = &parsed.descriptors[0];

    let with_keys = descriptor.at_with(3, Some(&parsed.keys)).unwrap();

    assert_eq!(descriptor.at(3).unwrap_err(), ExpandError::PrivateKeyNeeded);
    assert_eq!(descriptor.at(4).unwrap_err(), ExpandError::PrivateKeyNeeded);
    assert_eq!(
        descriptor.at_with(3, Some(&parsed.keys)).unwrap(),
        with_keys
    );
    let other_position = descriptor.at_with(4, Some(&parsed.keys)).unwrap();
    assert_ne!(other_position.script_pubkey(), with_keys.script_pubkey());
}

/// Two key expressions under one number, as whoever makes a descriptor by hand may leave them: one parent is not taken for the other.
#[test]
fn breaking_keys_under_the_same_number_are_derived_from_their_roots_each_time() {
    let text = format!("wsh(multi(1,{}/0/*,{}/0/*))", public(1), public(2));
    let read = first(&text);
    let mut keys: Vec<_> = read.key_expressions().into_iter().cloned().collect();
    for key in &mut keys {
        key.expression_index = 0;
    }
    let multi = ScriptExpression::Multi {
        threshold: 1,
        keys,
        is_sorted: false,
    };
    let by_hand = Descriptor::new(ScriptExpression::Wsh(Box::new(multi)));

    for position in [0, 1, 2] {
        let steps = steps_of(|| {
            let script = by_hand.at(position).unwrap().script_pubkey();
            assert_eq!(script, script_of_a_new_one(&text, position), "{position}");
        });
        assert!(steps >= 2 * STEPS_FROM_THE_ROOT, "{steps}");
    }
}

#[test]
fn neutral_what_a_descriptor_remembers_is_no_part_of_it() {
    let text = format!("wpkh({}/0/*)", public(1));
    let (asked, never_asked) = (first(&text), first(&text));

    let address = asked.at(7).unwrap().address(NETWORK);

    assert_eq!(asked, never_asked);
    assert_eq!(asked.clone().at(7).unwrap().address(NETWORK), address);
    assert_eq!(never_asked.at(7).unwrap().address(NETWORK), address);
}

/// The private key serves once, for the steps that are hardened; the positions after that are those of a public key.
#[test]
fn inverse_the_positions_in_any_order_give_the_same_scripts() {
    let parsed = read(&format!("wpkh({}/84h/0/*)", master(1).encode(NETWORK)));
    let (forwards, backwards) = (&parsed.descriptors[0], parsed.descriptors[0].clone());
    let positions = [0_u32, 1, 2, 9];
    let script_at = |descriptor: &Descriptor, position: u32| {
        let derived = descriptor.at_with(position, Some(&parsed.keys));
        derived.unwrap().script_pubkey()
    };

    let one_way: Vec<_> = positions
        .iter()
        .map(|position| script_at(forwards, *position))
        .collect();
    let mut other_way: Vec<_> = positions
        .iter()
        .rev()
        .map(|position| script_at(&backwards, *position))
        .collect();
    other_way.reverse();

    assert_eq!(one_way, other_way);
    assert_eq!(forwards.at(9).unwrap().script_pubkey(), one_way[3]);
}

/// A tree of four leaves and five keys, at a hundred positions: five steps for each after the first, where ten were taken.
#[test]
fn derived_a_hundred_positions_take_a_step_for_each_key_and_no_more() {
    const POSITIONS: u32 = 100;
    let leaf = |number: u8| format!("pk({}/0/*)", public(number));
    let text = format!(
        "tr({}/0/*,{{{{{},{}}},{{{},{}}}}})",
        public(1),
        leaf(2),
        leaf(3),
        leaf(4),
        leaf(5)
    );
    let descriptor = first(&text);
    let key_count = 5;

    let steps = steps_of(|| {
        for position in 0..POSITIONS {
            assert!(descriptor.at(position).is_ok());
        }
    });

    let after_the_first = usize::try_from(POSITIONS - 1).unwrap() * key_count;
    assert_eq!(steps, key_count * STEPS_FROM_THE_ROOT + after_the_first);
}

/// What a descriptor remembers is not shown: no key that it kept, and nothing that tells one that was asked from one that was not.
#[test]
fn derived_two_equal_descriptors_are_shown_the_same_after_one_was_asked_for_a_position() {
    let text = format!("wsh(multi(1,{}/0/*,{}/0/*))", public(1), public(2));
    let (asked, never_asked) = (first(&text), first(&text));
    let shown_before = format!("{asked:?}");

    drop(asked.at(5).unwrap());

    assert_eq!(asked, never_asked);
    assert_eq!(format!("{asked:?}"), format!("{never_asked:?}"));
    assert_eq!(format!("{asked:?}"), shown_before);
}
