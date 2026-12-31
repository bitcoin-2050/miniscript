// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The smaller functions around a spending, asked of both crates: locks, one input alone, what kind of spending it is, what a plan tells the signers.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

mod random_payments;

use bitcoin2050_miniscript::descriptor::{ChecksumRequirement, KeyExpression, parse};
use bitcoin2050_miniscript::plan::Assets;
use bitcoin2050_miniscript::spent::{SignatureKind, SpentKind, read_input};
use bitcoin2050_miniscript::{
    InputLocks, LockTime, Miniscript, Network, Satisfier as OwnSatisfier, ScriptContext, Sequence,
};
use bitcoin2050_primitives::TransactionEncoding;
use miniscript::bitcoin::secp256k1::Secp256k1;
use miniscript::bitcoin::{self, absolute, relative};
use miniscript::interpreter::Interpreter;
use miniscript::psbt::{PsbtExt, interpreter_check};
use miniscript::{AbsLockTime, RelLockTime, Satisfier, SigType, plan};
use random_payments::support::random::Random;
use random_payments::{
    KEY_COUNT, LOCK_TIMES, SEQUENCES, case_count, for_each_payment, key_text, private_key, to_ours,
    to_theirs,
};

/// The numbers around which a lock changes its meaning, and one of them at random.
fn lock(random: &mut Random) -> u32 {
    const EDGES: [u32; 9] = [
        0,
        1,
        0xffff,
        0x1_0000,
        0x40_0000,
        0x40_ffff,
        499_999_999,
        500_000_000,
        0x8000_0000,
    ];
    let edge = EDGES[random.below(EDGES.len())];
    let step = u32::try_from(random.below(5)).unwrap();
    edge.wrapping_add(step).wrapping_sub(2)
}

type Own = Miniscript<String>;
type Key = bitcoin::PublicKey;

/// Which numbers are locks of a block or a date, which of the two each is, and when it opens.
#[test]
fn passing_the_lock_times_of_both_crates_open_at_the_same_numbers() {
    let mut random = Random::new(81);
    let mut opened = 0;
    for _ in 0..case_count() * 10 {
        let (asked, there) = (lock(&mut random), lock(&mut random));
        let theirs = AbsLockTime::from_consensus(asked);
        let is_a_lock = Own::after(ScriptContext::WitnessV0, asked).is_ok();
        assert_eq!(is_a_lock, theirs.is_ok(), "{asked}");
        let Ok(their_lock) = theirs else {
            continue;
        };
        let ours = LockTime(asked);
        assert_eq!(ours.is_a_time(), their_lock.is_block_time(), "{asked}");
        assert_eq!(ours.is_a_time(), !their_lock.is_block_height(), "{asked}");
        assert_eq!(ours.to_string(), their_lock.to_string());
        let reached = absolute::LockTime::from_consensus(there);
        let is_open = Satisfier::<bitcoin::PublicKey>::check_after(&reached, their_lock.into());
        assert_eq!(LockTime(there).opens(asked), is_open, "{there} {asked}");
        opened += usize::from(is_open);
    }
    assert!(opened > case_count() / 2, "{opened}");
}

/// The same for the locks that wait since the output was confirmed.
#[test]
fn passing_the_sequences_of_both_crates_open_at_the_same_numbers() {
    let mut random = Random::new(86);
    let mut opened = 0;
    for _ in 0..case_count() * 10 {
        let (asked, there) = (lock(&mut random), lock(&mut random));
        let theirs = RelLockTime::from_consensus(asked);
        let is_a_lock = Own::older(ScriptContext::WitnessV0, asked).is_ok();
        assert_eq!(is_a_lock, theirs.is_ok(), "{asked}");
        let Ok(their_lock) = theirs else {
            continue;
        };
        let ours = Sequence(asked);
        assert_eq!(ours.is_in_time(), their_lock.is_time_locked(), "{asked}");
        assert_eq!(ours.is_in_time(), !their_lock.is_height_locked(), "{asked}");
        assert_eq!(ours.to_string(), their_lock.to_string());
        let waited = bitcoin::Sequence::from_consensus(there);
        let needed: relative::LockTime = their_lock.into();
        let is_open = Satisfier::<bitcoin::PublicKey>::check_older(&waited, needed);
        assert_eq!(Sequence(there).opens(asked), is_open, "{there} {asked}");
        opened += usize::from(is_open);
    }
    assert!(opened > case_count() / 2, "{opened}");
    for count in [0, 1, 144, u16::MAX] {
        let blocks = RelLockTime::from_height(count);
        let times = RelLockTime::from_512_second_intervals(count);
        let own_times = Sequence::units_of_512_seconds(count);
        assert_eq!(Sequence::blocks(count).0, blocks.to_consensus_u32());
        assert_eq!(own_times.0, times.to_consensus_u32());
    }
    assert_eq!(Sequence::ZERO.0, RelLockTime::ZERO.to_consensus_u32());
}

/// Nothing at all, a lock alone, and two of them together, as those who satisfy an expression.
#[test]
fn neutral_who_has_locks_alone_opens_the_same_in_both_crates() {
    let mut random = Random::new(82);
    for _ in 0..case_count() {
        let (lock_time, sequence) = (
            LOCK_TIMES[random.below(LOCK_TIMES.len())],
            SEQUENCES[random.below(SEQUENCES.len())],
        );
        let (after, older) = (
            1 + lock(&mut random) % 0x7fff_ffff,
            1 + lock(&mut random) % 0xffff,
        );
        let ours = InputLocks {
            transaction_version: 2,
            lock_time: LockTime(lock_time),
            sequence: Sequence(sequence),
        };
        let reached = absolute::LockTime::from_consensus(lock_time);
        let waited = bitcoin::Sequence::from_consensus(sequence);
        let their_after: absolute::LockTime = AbsLockTime::from_consensus(after).unwrap().into();
        let their_older: relative::LockTime = RelLockTime::from_consensus(older).unwrap().into();
        // The other crate leaves to the caller that the last sequence closes every lock time.
        let is_final = sequence == u32::MAX;
        let their_answer = !is_final && Satisfier::<Key>::check_after(&reached, their_after);
        let own_after = OwnSatisfier::<String>::is_after_open(&ours, after);
        let own_older = OwnSatisfier::<String>::is_older_open(&ours, older);
        assert_eq!(own_after, their_answer, "{lock_time} {after}");
        let has_waited = Satisfier::<Key>::check_older(&waited, their_older);
        assert_eq!(own_older, has_waited, "{sequence} {older}");
        assert!(!Satisfier::<Key>::check_after(&(), their_after));
        assert!(!OwnSatisfier::<String>::is_after_open(&(), after));
    }
}

/// One input alone, whoever may change it or not; then the whole is checked by both.
#[test]
fn inverse_both_finish_one_input_alone_and_accept_what_the_other_finished() {
    let curve = Secp256k1::new();
    let mut accepted = 0;
    for_each_payment(83, |payment, random| {
        let mut ours = payment.signed();
        let mut theirs = to_theirs(&ours);
        let (is_ours_done, is_theirs_done) = if random.below(2) == 0 {
            (
                ours.finish_input(0).is_ok(),
                theirs.finalize_inp_mut(&curve, 0).is_ok(),
            )
        } else {
            let is_theirs_done = theirs.finalize_inp_mall_mut(&curve, 0).is_ok();
            let done = ours.finish_input_even_if_malleable(0).is_ok();
            // The function of the other crate for a witness that others could change refuses it all the same.
            assert!(done || !is_theirs_done, "{}", payment.text);
            (done && is_theirs_done, is_theirs_done)
        };
        assert!(is_ours_done || !is_theirs_done, "{}", payment.text);
        if is_theirs_done {
            assert_eq!(
                to_ours(&theirs).check_finished(),
                Ok(()),
                "{}",
                payment.text
            );
        }
        if is_ours_done {
            let finished = to_theirs(&ours);
            interpreter_check(&finished, &curve).unwrap();
            accepted += 1;
        }
        assert!(ours.finish_input(1).is_err());
        assert!(theirs.finalize_inp_mut(&curve, 1).is_err());
    });
    assert!(accepted > case_count() / 4, "{accepted}");
}

/// Which kind of output was spent, how it is signed for, and the descriptor that the spending shows.
#[test]
fn passing_both_say_the_same_of_how_an_output_was_spent() {
    let mut read = 0;
    for_each_payment(84, |payment, _random| {
        let mut psbt = payment.signed();
        if psbt.finish().is_err() {
            return;
        }
        let transaction = psbt.extract().unwrap();
        let script = payment.ours.script_pubkey();
        let ours = read_input(&transaction, 0, &script).unwrap();
        let bytes = transaction.encode(TransactionEncoding::WithWitness);
        let received: bitcoin::Transaction = bitcoin::consensus::deserialize(&bytes).unwrap();
        let own = &received.input[0];
        let spent = payment.spent_output();
        let theirs = Interpreter::from_txdata(
            &spent.script_pubkey,
            &own.script_sig,
            &own.witness,
            own.sequence,
            received.lock_time,
        )
        .unwrap();

        let kind = ours.kind();
        let signed_by = kind.signature_kind();
        assert_eq!(signed_by == SignatureKind::Legacy, theirs.is_legacy());
        assert_eq!(signed_by == SignatureKind::WitnessV0, theirs.is_segwit_v0());
        let is_by_the_key = kind == SpentKind::TaprootKey;
        assert_eq!(is_by_the_key, theirs.is_taproot_v1_key_spend());
        let is_in_a_leaf = kind == SpentKind::TaprootLeaf;
        assert_eq!(is_in_a_leaf, theirs.is_taproot_v1_script_spend());
        let is_schnorr = signed_by == SignatureKind::Taproot;
        assert_eq!(is_schnorr, theirs.sig_type() == SigType::Schnorr);
        if signed_by != SignatureKind::Taproot {
            let text = ours.descriptor_text();
            let with_checksum = theirs.inferred_descriptor();
            let their_text = with_checksum.map(|descriptor| format!("{descriptor:#}"));
            // The other crate does not read back what it wrote for a bare script that is no usual one.
            if let Ok(their_text) = their_text {
                let own_text = text.expect("an expression whose keys are all shown has a text");
                assert_eq!(
                    with_one_name_for_two_zeros(&own_text),
                    with_one_name_for_two_zeros(&their_text),
                    "{}",
                    payment.text
                );
            }
        }
        read += 1;
    });
    assert!(read > case_count() / 4, "{read}");
}

/// `or_i(0,0)` has two short names, `l:0` and `u:0`: this crate writes the first, as the network's software does, the other crate the second.
fn with_one_name_for_two_zeros(descriptor: &str) -> String {
    descriptor.replace("u:0", "l:0")
}

/// The script that the other crate makes of a descriptor.
fn their_output_script(descriptor: &str) -> Vec<u8> {
    let read: miniscript::Descriptor<bitcoin::PublicKey> = descriptor.parse().unwrap();
    read.script_pubkey().into_bytes()
}

/// The script that this crate makes of a descriptor.
fn own_output_script(descriptor: &str) -> Vec<u8> {
    let parsed = parse(descriptor, Network::MAINNET, ChecksumRequirement::Optional).unwrap();
    parsed.descriptors[0].at(0).unwrap().script_pubkey()
}

/// A choice between two zeros is one script, whichever of its three names it is written by; each crate reads them all and writes its own.
#[test]
fn derived_a_choice_between_two_zeros_is_one_script_under_each_of_its_names() {
    let shown_key = bitcoin2050_primitives::hex::encode(&private_key(1).public_key().to_bytes());
    let written = |choice: &str| format!("wsh(or_i({choice},tv:pk({shown_key})))");
    let long_name = written("or_i(0,0)");
    let script = own_output_script(&long_name);
    assert_eq!(script, their_output_script(&long_name));
    for short_name in ["l:0", "u:0"] {
        let text = written(short_name);
        assert_eq!(own_output_script(&text), script, "{text}");
        assert_eq!(their_output_script(&text), script, "{text}");
    }

    let read_key = |key: &str| Some(key.to_owned());
    for name in ["or_i(0,0)", "l:0", "u:0"] {
        let expression = format!("or_i({name},tv:pk({shown_key}))");
        let own = Own::parse(&expression, ScriptContext::WitnessV0, read_key).unwrap();
        assert_eq!(own.to_string(), format!("or_i(l:0,tv:pk({shown_key}))"));
        let theirs: miniscript::Miniscript<bitcoin::PublicKey, miniscript::Segwitv0> =
            expression.parse().unwrap();
        assert_eq!(theirs.to_string(), format!("or_i(u:0,tv:pk({shown_key}))"));
    }
}

/// The signers of a plan are told what they sign, and nothing of the other ways.
#[test]
fn derived_a_plan_tells_the_signers_the_same_in_both_crates() {
    let mut planned = 0;
    for_each_payment(85, |payment, _random| {
        let mut ours = Assets::new()
            .after(LockTime(1_700_000_000))
            .older(Sequence(144));
        let mut theirs = plan::Assets::new()
            .after(absolute::LockTime::from_consensus(1_700_000_000))
            .older(relative::LockTime::from_consensus(144).unwrap());
        for number in 0..KEY_COUNT {
            if payment.signers.contains(&number) {
                ours = ours.with_key(&key_expression(number));
                let shown: miniscript::DescriptorPublicKey = key_text(number).parse().unwrap();
                theirs = theirs.add(shown);
            }
        }
        let own_plan = payment.ours.plan(&ours);
        let their_plan = payment.theirs.clone().plan(&theirs);
        let (Ok(own_plan), Ok(their_plan)) = (own_plan, their_plan) else {
            return;
        };
        let own_signers = own_plan.elements().signers().count();
        let mut told = payment.psbt.clone();
        let mut told_by_theirs = to_theirs(&told);
        told.inputs[0].describe_plan(&payment.ours, &own_plan);
        their_plan.update_psbt_input(&mut told_by_theirs.inputs[0]);
        let mut read_back = to_ours(&told_by_theirs);
        // The other crate forgets in which leaf a key signs that it tells for the first time.
        for (key, (leaves, _origin)) in &mut read_back.inputs[0].taproot_key_paths {
            assert!(leaves.is_empty());
            let known = told.inputs[0].taproot_key_paths.get(key);
            leaves.extend(known.iter().flat_map(|known| &known.0));
        }
        let own = &told.inputs[0];
        if own == &read_back.inputs[0] {
            planned += 1;
        } else {
            // Of two ways that weigh the same, each takes its own: as many keys are told.
            let count = own.key_paths.len() + own.taproot_key_paths.len();
            assert_eq!(count, own_signers, "{}", payment.text);
        }
    });
    assert!(planned > case_count() / 4, "{planned}");
}

fn key_expression(number: usize) -> KeyExpression {
    let text = format!("pk({})", key_text(number));
    let parsed = parse(&text, Network::MAINNET, ChecksumRequirement::Optional).unwrap();
    let keys = parsed.descriptors[0].key_expressions();
    keys[0].clone()
}
