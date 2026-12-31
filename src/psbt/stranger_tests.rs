// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! PSBTs of a stranger that somebody tries to finish: nothing has verified their scripts, their keys nor their signatures yet. What they cost is
//! counted, not timed.

use std::cell::Cell;
use std::thread::LocalKey;

use super::finish::LEAVES_LOOKED_INTO;
use super::musig::AGGREGATE_KEYS_MADE;
use super::named_keys::KEYS_HASHED;
use super::stranger_payments::{
    OP_ADD, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_EQUAL, OP_SWAP, OUTPUT_KEY, aggregate_of,
    invented_key, payment_with_leaves, public_key, push, push_number,
};
use super::work::WAYS_COMPARED;
use super::{FinishError, InputError, MusigParticipants, Psbt, SmallSet};
use crate::Unsatisfied;
use crate::descriptor::KeyOrigin;
use crate::descriptor::taproot::{TAPSCRIPT_LEAF_VERSION, leaf_hash};
use crate::hashes::hash160;
use crate::keys::PublicKey;
use crate::keys::extended::{CHILDREN_DERIVED, ExtendedPublicKey};
use crate::keys::path::{ChildNumber, KeyPath};

const OP_DUP: u8 = 0x76;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_HASH160: u8 = 0xa9;

/// Finishes `psbt`, which cannot be and stays as it was, and gives how much `counter` grew.
fn work_to_leave_as_it_was(psbt: &Psbt, counter: &'static LocalKey<Cell<usize>>) -> usize {
    let mut finished = psbt.clone();
    let counted_before = counter.get();
    let refused = finished.finish();
    assert_ne!(refused, Err(too_much_work()));
    assert!(refused.is_err());
    assert_eq!(&finished, psbt);
    counter.get() - counted_before
}

fn too_much_work() -> FinishError {
    FinishError::Inputs(vec![(0, InputError::TooMuchWork)])
}

/// A leaf of thousands of keys, each one signed, is more than any witness holds.
#[test]
fn breaking_a_leaf_of_more_keys_than_a_witness_holds_costs_little() {
    const KEY_COUNT: u16 = 9_000;
    let mut leaf = Vec::new();
    for number in 0..KEY_COUNT {
        let is_first = number == 0;
        leaf.extend_from_slice(if is_first { &[] } else { &[OP_SWAP] });
        push(&mut leaf, &invented_key(number));
        leaf.push(OP_CHECKSIG);
        leaf.extend_from_slice(if is_first { &[] } else { &[OP_ADD] });
    }
    push_number(&mut leaf, KEY_COUNT / 2);
    leaf.push(OP_EQUAL);
    let hash = leaf_hash(TAPSCRIPT_LEAF_VERSION, &leaf);
    let mut psbt = payment_with_leaves(&[leaf]);
    for number in 0..KEY_COUNT {
        let place = (invented_key(number), hash);
        let signatures = &mut psbt.inputs[0].taproot_script_signatures;
        signatures.insert(place, vec![7; 64]);
    }

    let compared = work_to_leave_as_it_was(&psbt, &WAYS_COMPARED);

    assert!((1..=600_000).contains(&compared), "{compared}");
}

/// A leaf may ask for thousands of keys by their hashes, and the PSBT name as many: each one is hashed once, not once for each question.
#[test]
fn breaking_a_leaf_of_thousands_of_key_hashes_costs_one_hash_for_each_key_named() {
    const KEY_COUNT: u16 = 8_000;
    let mut leaf = Vec::new();
    for number in 1..KEY_COUNT {
        leaf.extend_from_slice(&[OP_DUP, OP_HASH160]);
        push(&mut leaf, &hash160(&invented_key(number)));
        leaf.extend_from_slice(&[OP_EQUALVERIFY, OP_CHECKSIGVERIFY]);
    }
    push(&mut leaf, &invented_key(0));
    leaf.push(OP_CHECKSIG);
    let mut psbt = payment_with_leaves(&[leaf]);
    let origin = KeyOrigin {
        fingerprint: [0; 4],
        path: KeyPath::empty(),
    };
    for number in 0..KEY_COUNT {
        let named = &mut psbt.inputs[0].taproot_key_paths;
        named.insert(invented_key(number), (SmallSet::new(), origin.clone()));
    }

    let hashed = work_to_leave_as_it_was(&psbt, &KEYS_HASHED);

    assert_eq!(hashed, usize::from(KEY_COUNT));
}

/// A PSBT may name thousands of common keys, and its leaf ask for thousands of keys: a common key that nobody signed for is not made at all, let
/// alone for each key of the leaf.
#[test]
fn breaking_thousands_of_common_keys_that_nobody_signed_for_cost_nothing() {
    const KEY_COUNT: u16 = 2_000;
    let mut leaf = Vec::new();
    let mut participants = MusigParticipants::new();
    for number in 1..KEY_COUNT {
        let key = invented_key(number);
        push(&mut leaf, &key);
        leaf.push(OP_CHECKSIGVERIFY);
        let compressed = |prefix: u8| -> [u8; 33] {
            let form = [&[prefix][..], &key].concat();
            form.try_into().unwrap()
        };
        participants.insert(compressed(2), vec![compressed(3); 3]);
    }
    push(&mut leaf, &invented_key(0));
    leaf.push(OP_CHECKSIG);
    let mut psbt = payment_with_leaves(&[leaf]);
    psbt.inputs[0].musig_participants = participants;

    let made = work_to_leave_as_it_was(&psbt, &AGGREGATE_KEYS_MADE);

    assert_eq!(made, 0);
}

/// A key that `signer_count` signers make together, the two of them by turns, then the one derived from it by `steps`.
struct CommonKey {
    participants: Vec<[u8; 33]>,
    key: [u8; 33],
    origin: KeyOrigin,
    derived: PublicKey,
}

impl CommonKey {
    fn made_by(signer_count: usize, steps: &[ChildNumber]) -> CommonKey {
        let keys = [1, 2].map(public_key);
        let signers: Vec<secp256k1::PublicKey> =
            keys.into_iter().cycle().take(signer_count).collect();
        let common = aggregate_of(&signers);
        let extended = ExtendedPublicKey::of_aggregate(PublicKey::compressed(common));
        let key = common.serialize();
        CommonKey {
            participants: signers
                .iter()
                .map(secp256k1::PublicKey::serialize)
                .collect(),
            key,
            origin: KeyOrigin {
                fingerprint: hash160(&key)[..4].try_into().unwrap(),
                path: KeyPath::from_steps(steps.to_vec()),
            },
            derived: extended.derive_path(steps).unwrap().public_key,
        }
    }

    /// A payment whose leaf asks `times` for the derived key: each signer gave a nonce and a share, neither of them any good.
    fn payment(&self, times: usize) -> Psbt {
        let mut leaf = Vec::new();
        for _ in 0..times {
            push(&mut leaf, &self.derived.x_only());
            leaf.push(OP_CHECKSIGVERIFY);
        }
        push(&mut leaf, &invented_key(0));
        leaf.push(OP_CHECKSIG);
        let mut psbt = payment_with_leaves(std::slice::from_ref(&leaf));
        let input = &mut psbt.inputs[0];
        let participants = self.participants.clone();
        input.musig_participants.insert(self.key, participants);
        let named = (SmallSet::new(), self.origin.clone());
        let key_paths = &mut input.taproot_key_paths;
        key_paths.insert(self.derived.x_only(), named);
        let session = (
            self.derived.to_bytes().try_into().unwrap(),
            leaf_hash(TAPSCRIPT_LEAF_VERSION, &leaf),
        );
        let nonces = input.musig_public_nonces.entry(session).or_default();
        let shares = input.musig_partial_signatures.entry(session).or_default();
        for participant in &self.participants {
            nonces.insert(*participant, vec![0; 66]);
            shares.insert(*participant, [0xff; 32]);
        }
        psbt
    }
}

/// One signer named ten thousand times and another who gives nothing: a thousand leaves that ask for their key go through the list a few times, then
/// the payment is refused.
#[test]
fn breaking_leaves_whose_long_list_of_signers_lacks_one_are_refused_as_too_much_work() {
    let [first, last] = [1, 2].map(|number| {
        let mut key = [0x02; 33];
        key[1..].copy_from_slice(&invented_key(number));
        key
    });
    let mut asked = [0x02; 33];
    asked[1..].copy_from_slice(&OUTPUT_KEY);
    let leaves = (0..1_000).map(|number| {
        let mut leaf = Vec::new();
        push(&mut leaf, &invented_key(number));
        leaf.push(OP_CHECKSIGVERIFY);
        push(&mut leaf, &OUTPUT_KEY);
        leaf.push(OP_CHECKSIG);
        leaf
    });
    let leaves: Vec<Vec<u8>> = leaves.collect();
    let mut psbt = payment_with_leaves(&leaves);
    let input = &mut psbt.inputs[0];
    let mut signers = vec![first; 10_000];
    signers.push(last);
    input.musig_participants.insert(asked, signers);
    for leaf in &leaves {
        let session = (asked, leaf_hash(TAPSCRIPT_LEAF_VERSION, leaf));
        input
            .musig_public_nonces
            .insert(session, [(first, vec![0; 66])].into());
        input
            .musig_partial_signatures
            .insert(session, [(first, [1; 32])].into());
    }

    let refused = psbt.finish();

    assert_eq!(refused, Err(too_much_work()));
}

/// A leaf may ask for the same key again and again: a key without a signature is asked once in each leaf.
#[test]
fn breaking_a_key_that_a_leaf_asks_for_a_thousand_times_is_looked_for_once() {
    let steps = [ChildNumber::normal(4), ChildNumber::normal(5)];
    let psbt = CommonKey::made_by(2, &steps).payment(1_000);

    let steps_derived = work_to_leave_as_it_was(&psbt, &CHILDREN_DERIVED);

    assert_eq!(steps_derived, steps.len());
}

/// The same signers may be named over and over: a key of thirty thousand is refused before it is made.
#[test]
fn breaking_a_common_key_of_too_many_signers_is_refused_before_it_is_made() {
    let psbt = CommonKey::made_by(30_000, &[ChildNumber::normal(4)]).payment(1);
    let made_before = AGGREGATE_KEYS_MADE.get();

    let refused = psbt.clone().finish();

    assert_eq!(refused, Err(too_much_work()));
    assert_eq!(AGGREGATE_KEYS_MADE.get(), made_before);
}

/// `thresh(threshold, l:1, s:l:1, …)`: a thousand children that take a 0 or a 1 each.
fn widest_leaf(threshold: u16) -> Vec<u8> {
    const CHOICE: [u8; 5] = [0x63, 0x00, 0x67, 0x51, 0x68];
    let mut leaf = CHOICE.to_vec();
    for _ in 1..1_000 {
        leaf.push(OP_SWAP);
        leaf.extend_from_slice(&CHOICE);
        leaf.push(OP_ADD);
    }
    push_number(&mut leaf, threshold);
    leaf.push(OP_EQUAL);
    leaf
}

/// Fifty of the widest leaves are looked into, a quarter of what is allowed; of four hundred, no more is looked into once the work allowed is done,
/// and whoever asked is told why.
#[test]
fn breaking_hundreds_of_the_widest_leaves_are_refused_as_too_much_work() {
    let leaves: Vec<Vec<u8>> = (200..600).map(widest_leaf).collect();
    let fifty = payment_with_leaves(&leaves[..50]);
    work_to_leave_as_it_was(&fifty, &WAYS_COMPARED);

    let all = payment_with_leaves(&leaves);
    let compared_before = WAYS_COMPARED.get();
    let looked_into_before = LEAVES_LOOKED_INTO.get();
    let refused = all.clone().finish();

    let compared = WAYS_COMPARED.get() - compared_before;
    assert_eq!(refused, Err(too_much_work()));
    assert!((99_000_000..=100_000_000).contains(&compared), "{compared}");
    let looked_into = LEAVES_LOOKED_INTO.get() - looked_into_before;
    assert!((199..=201).contains(&looked_into), "{looked_into}");
}

/// The inputs of one payment share the work: many small ones cost no more than a large one.
#[test]
fn derived_the_inputs_of_a_payment_share_the_work_allowed() {
    let mut payment = payment_with_leaves(&(200..250).map(widest_leaf).collect::<Vec<_>>());
    let input = payment.inputs[0].clone();
    for place in 1..5 {
        let mut another = input.clone();
        another.previous_output.output_index = place;
        payment.inputs.push(another);
    }

    let refused = payment.finish();

    let missing = InputError::Unsatisfied(Unsatisfied::Missing);
    let errors = [
        missing,
        missing,
        missing,
        InputError::TooMuchWork,
        InputError::TooMuchWork,
    ];
    let errors = (0..).zip(errors).collect();
    assert_eq!(refused, Err(FinishError::Inputs(errors)));
}
