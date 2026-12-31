// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Scripts of a stranger, with thousands of ways to be satisfied: what they cost is counted, not timed.

use std::cell::Cell;

use bitcoin2050_miniscript::{Miniscript, Satisfier, ScriptContext};

/// The most elements of a stack.
const MAX_STACK_ELEMENTS: usize = 1_000;
const OP_0: u8 = 0x00;
const OP_1: u8 = 0x51;
const OP_IF: u8 = 0x63;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_TOALTSTACK: u8 = 0x6b;
const OP_FROMALTSTACK: u8 = 0x6c;
const OP_SWAP: u8 = 0x7c;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_ADD: u8 = 0x93;
const OP_CHECKSIG: u8 = 0xac;
const SIGNATURE: [u8; 64] = [7; 64];
/// The most stacks that one `thresh` compares: two for its first part, one more for each of the next, and none once a part makes them all too
/// long.
const MOST_STACKS_OF_A_THRESH: usize = (MAX_STACK_ELEMENTS + 2) * (MAX_STACK_ELEMENTS + 3) / 2;

/// It signs with every key of a leaf, knows nothing else, and counts the stacks that are compared.
#[derive(Default)]
struct EveryKey {
    compared: Cell<usize>,
}

impl Satisfier<Vec<u8>> for EveryKey {
    fn sign(&self, _key: &Vec<u8>) -> Option<Vec<u8>> {
        Some(SIGNATURE.to_vec())
    }

    fn allows_comparisons(&self, count: usize) -> bool {
        self.compared.set(self.compared.get() + count);
        true
    }
}

fn push_number(script: &mut Vec<u8>, number: usize) {
    if number <= 16 {
        script.push(OP_1 - 1 + u8::try_from(number).unwrap());
        return;
    }
    let mut bytes = number.to_le_bytes().to_vec();
    while bytes.last() == Some(&0) {
        bytes.pop();
    }
    if bytes.last().is_some_and(|last| last & 0x80 != 0) {
        bytes.push(0);
    }
    script.push(u8::try_from(bytes.len()).unwrap());
    script.extend(bytes);
}

/// `pk(KEY)`, the key of `number`.
fn key_check(number: usize) -> Vec<u8> {
    let mut key = [1; 32];
    key[..8].copy_from_slice(&u64::try_from(number).unwrap().to_le_bytes());
    [&[32][..], &key, &[OP_CHECKSIG]].concat()
}

/// `s:pk(KEY)`.
fn swapped_key_check(number: usize) -> Vec<u8> {
    [vec![OP_SWAP], key_check(number)].concat()
}

/// `thresh(threshold, ...)` of `count` parts, each made for its place.
fn thresh(threshold: usize, count: usize, part: impl Fn(usize) -> Vec<u8>) -> Vec<u8> {
    let mut script = Vec::new();
    for place in 0..count {
        script.extend(part(place));
        if place > 0 {
            script.push(OP_ADD);
        }
    }
    push_number(&mut script, threshold);
    script.push(OP_EQUAL);
    script
}

fn thresh_of_keys(threshold: usize, count: usize) -> Vec<u8> {
    thresh(threshold, count, |place| {
        if place == 0 {
            key_check(place)
        } else {
            swapped_key_check(place)
        }
    })
}

/// `thresh(threshold,l:1,s:l:1,...)`: seven bytes for each part, which takes a 0 or a 1.
fn thresh_of_choices(threshold: usize, count: usize) -> Vec<u8> {
    let choice = [OP_IF, OP_0, OP_ELSE, OP_1, OP_ENDIF];
    thresh(threshold, count, |place| {
        if place == 0 {
            choice.to_vec()
        } else {
            [&[OP_SWAP][..], &choice].concat()
        }
    })
}

/// What satisfies `leaf`, and how many stacks were compared to find it.
fn satisfied(leaf: &[u8]) -> (Option<Vec<Vec<u8>>>, usize) {
    let context = ScriptContext::Tapscript;
    assert!(leaf.len() <= context.max_script_bytes());
    let signer = EveryKey::default();
    let read_key = |key: &[u8]| Some(key.to_vec());
    let read = Miniscript::from_script(leaf, context, read_key, |_| None).unwrap();
    let elements = read.satisfy(&signer).ok();
    (elements, signer.compared.get())
}

fn signature_count(elements: &[Vec<u8>]) -> usize {
    let signatures = elements.iter();
    signatures
        .filter(|element| element.as_slice() == SIGNATURE)
        .count()
}

#[test]
fn passing_as_many_keys_as_a_stack_holds_are_satisfied() {
    let (elements, compared) = satisfied(&thresh_of_keys(400, MAX_STACK_ELEMENTS));

    let elements = elements.unwrap();
    assert_eq!(elements.len(), MAX_STACK_ELEMENTS);
    assert_eq!(signature_count(&elements), 400);
    assert!(compared <= MOST_STACKS_OF_A_THRESH, "{compared}");
}

/// A script checks each of its keys, signed or not: with one more key, no witness spends it.
#[test]
fn breaking_one_key_more_than_a_stack_holds_has_no_witness() {
    let (elements, _compared) = satisfied(&thresh_of_keys(1, MAX_STACK_ELEMENTS + 1));

    assert_eq!(elements, None);
}

/// `or_i(thresh(...),pk(KEY))`: a way without any signature is taken before one that asks for some, unless no stack holds it.
#[test]
fn neutral_a_way_that_no_stack_holds_leaves_the_other_one() {
    let too_wide = thresh_of_choices(1, MAX_STACK_ELEMENTS + 1);
    let leaf = [
        &[OP_IF][..],
        &too_wide,
        &[OP_ELSE],
        &key_check(9_999),
        &[OP_ENDIF],
    ]
    .concat();

    let (elements, _compared) = satisfied(&leaf);

    assert_eq!(elements, Some(vec![SIGNATURE.to_vec(), Vec::new()]));
}

/// `thresh(1,pk(KEY),a:0,a:0,...)`: a part that takes nothing and cannot be satisfied costs nothing, however many there are.
#[test]
fn inverse_parts_that_take_nothing_cost_nothing() {
    let leaf = thresh(1, 80_000, |place| {
        if place == 0 {
            key_check(place)
        } else {
            vec![OP_TOALTSTACK, OP_0, OP_FROMALTSTACK]
        }
    });

    let (elements, compared) = satisfied(&leaf);

    assert_eq!(elements, Some(vec![SIGNATURE.to_vec()]));
    assert_eq!(compared, 2);
}

/// The largest leaves there are, whatever fills them: keys, choices, or as many `thresh` as they hold one after the other.
#[test]
fn derived_the_largest_leaf_costs_no_more_than_the_thresh_that_it_holds() {
    let widest = thresh_of_choices(500, MAX_STACK_ELEMENTS);
    let mut one_after_the_other = Vec::new();
    let widest_count = ScriptContext::Tapscript.max_script_bytes() / widest.len() - 1;
    for _ in 0..widest_count {
        one_after_the_other.extend_from_slice(&widest);
        assert_eq!(one_after_the_other.pop(), Some(OP_EQUAL));
        one_after_the_other.push(OP_EQUALVERIFY);
    }
    one_after_the_other.extend(key_check(0));

    for (leaf, thresh_count) in [
        (thresh_of_keys(4_500, 9_000), 1),
        (thresh_of_choices(20_000, 40_000), 1),
        (one_after_the_other, widest_count),
    ] {
        let (elements, compared) = satisfied(&leaf);

        assert_eq!(elements, None);
        let most = thresh_count * MOST_STACKS_OF_A_THRESH;
        assert!(compared <= most, "{compared} of {most}");
    }
}
