// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Payments from descriptors made at random: described, signed, finished, extracted and read again by both crates. `CASES=100000` asks for more of
//! them than the usual two thousand.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

mod random_payments;

use std::collections::BTreeMap;

use bitcoin2050_miniscript::descriptor::{DerivedDescriptor, DerivedKey};
use bitcoin2050_miniscript::plan::{Assets, Plan};
use bitcoin2050_miniscript::psbt::{Psbt, PsbtInput, PsbtVersion};
use bitcoin2050_miniscript::sighash::{SighashType, SignatureHashes, TaprootPlace};
use bitcoin2050_miniscript::spent::read_input;
use bitcoin2050_miniscript::{Condition, HashKind, LockTime, Sequence};
use bitcoin2050_primitives::{Transaction, TransactionEncoding, Witness};
use miniscript::bitcoin::hashes::{Hash, hash160, ripemd160, sha256};
use miniscript::bitcoin::secp256k1::{All, Secp256k1};
use miniscript::bitcoin::sighash::{Prevouts, SighashCache};
use miniscript::bitcoin::{self, absolute, relative};
use miniscript::interpreter::{HashLockType, Interpreter, KeySigPair, SatisfiedConstraint};
use miniscript::miniscript::satisfy::Placeholder;
use miniscript::psbt::PsbtExt;
use miniscript::{hash256, plan};
use random_payments::support::random::Random;
use random_payments::{
    KEY_COUNT, KINDS, LOCK_TIMES, Payment, SEQUENCES, TheirPsbt, case_count, for_each_payment,
    key_text, private_key, real_hash, to_ours, to_theirs,
};

/// What the two tell the signers of an input and those who look at an output.
#[test]
fn passing_both_describe_the_same_inputs_and_outputs() {
    let mut compared = Described::default();
    for_each_payment(61, |payment, _random| {
        let mut ours = payment.psbt.clone();
        let mut theirs = to_theirs(&ours);
        ours.describe_input(0, &payment.ours).unwrap();
        theirs
            .update_input_with_descriptor(0, &payment.theirs)
            .unwrap();
        compared.compare(&ours, &theirs, &payment.text);

        let mut funding = Psbt::from_transaction(&payment.funding, PsbtVersion::Zero);
        let mut their_funding = to_theirs(&funding);
        funding.describe_output(1, &payment.ours).unwrap();
        their_funding
            .update_output_with_descriptor(1, &payment.theirs)
            .unwrap();
        compared.compare(&funding, &their_funding, &payment.text);
    });
    println!("measure described: {compared:?}");
    assert!(compared.same_bytes > case_count(), "{compared:?}");
}

#[derive(Debug, Default)]
struct Described {
    same_bytes: usize,
    in_another_order: usize,
}

impl Described {
    /// The same records, whatever their order: ours writes the leaves of a tree in the order of the descriptor, and those of an input in the order of
    /// their scripts, as nodes do; the other crate, in that of their control blocks.
    fn compare(&mut self, ours: &Psbt, theirs: &TheirPsbt, text: &str) {
        let (mut own, mut read_back) = (ours.clone(), to_ours(theirs));
        for output in own.outputs.iter_mut().chain(&mut read_back.outputs) {
            output
                .taproot_tree
                .sort_by_key(|leaf| (leaf.script.clone(), leaf.depth));
        }
        assert!(own == read_back, "{text}");
        let is_same = ours.encode().unwrap() == theirs.serialize();
        self.same_bytes += usize::from(is_same);
        self.in_another_order += usize::from(!is_same);
        assert!(is_same || text.starts_with("tr("), "{text}");
    }
}

/// What the keys sign, by every hash type, for the key of a taproot output and in each of its leaves.
#[test]
fn passing_both_give_the_signers_the_same_message() {
    let types = [
        None,
        Some(1),
        Some(2),
        Some(3),
        Some(0x81),
        Some(0x82),
        Some(0x83),
    ];
    for_each_payment(62, |payment, random| {
        let mut ours = payment.psbt.clone();
        ours.describe_input(0, &payment.ours).unwrap();
        ours.inputs[0].sighash_type = types[random.below(types.len())].map(SighashType);
        let theirs = to_theirs(&ours);
        let unsigned = ours.to_sign().unwrap();
        let hashes = unsigned.hashes();
        let mut cache = SighashCache::new(&theirs.unsigned_tx);
        let mut places = vec![(TaprootPlace::Key, None)];
        for (script, version) in theirs.inputs[0].tap_scripts.values() {
            let leaf = bitcoin::TapLeafHash::from_script(script, *version);
            places.push((TaprootPlace::Leaf(leaf.to_byte_array()), Some(leaf)));
        }
        for (place, leaf) in places {
            let message = ours.message(&hashes, 0, place).unwrap();
            let their_message = theirs.sighash_msg(0, &mut cache, leaf).unwrap();
            let their_hash = their_message.to_secp_msg();
            assert_eq!(message.hash, *their_hash.as_ref(), "{}", payment.text);
        }
    });
}

/// How the two compare once an input is finished by both, or by one of them.
#[derive(Debug, Default)]
struct Finished {
    same: usize,
    as_heavy: usize,
    lighter: usize,
    by_ours_alone: usize,
    by_none: usize,
}

impl Finished {
    /// Compares, and refuses what ours should have done as well.
    fn compare(&mut self, ours: Option<&PsbtInput>, theirs: Option<&PsbtInput>, text: &str) {
        let weight = |input: &PsbtInput| {
            let elements = input.final_witness.items().map(<[u8]>::len);
            let element_count = input.final_witness.item_count();
            input.final_script_sig.len() * 4 + elements.sum::<usize>() + element_count
        };
        let count = match (ours, theirs) {
            (None, None) => &mut self.by_none,
            (Some(_), None) => &mut self.by_ours_alone,
            (None, Some(_)) => panic!("{text}: only theirs is finished"),
            (Some(ours), Some(theirs)) if ours == theirs => &mut self.same,
            (Some(ours), Some(theirs)) => {
                assert!(
                    weight(ours) <= weight(theirs),
                    "{text}: {ours:?} {theirs:?}"
                );
                if weight(ours) == weight(theirs) {
                    &mut self.as_heavy
                } else {
                    &mut self.lighter
                }
            }
        };
        *count += 1;
    }
}

#[test]
fn passing_both_finish_and_extract_the_same_payments() {
    let curve = Secp256k1::new();
    let mut finished = Finished::default();
    for_each_payment(63, |payment, _random| {
        let signed = payment.signed();
        let mut theirs = to_theirs(&signed);
        assert!(to_ours(&theirs) == signed, "{}", payment.text);
        let mut ours = signed;
        let is_ours_done = ours.finish().is_ok();
        let is_theirs_done = theirs.finalize_mut(&curve).is_ok();
        let read_back = to_ours(&theirs);
        finished.compare(
            is_ours_done.then(|| &ours.inputs[0]),
            is_theirs_done.then(|| &read_back.inputs[0]),
            &payment.text,
        );
        if is_ours_done && is_theirs_done && ours == read_back {
            assert_eq!(ours.encode().unwrap(), theirs.serialize());
            let our_transaction = ours.extract().unwrap();
            let their_transaction = theirs.extract(&curve).unwrap();
            assert_eq!(
                our_transaction.encode(TransactionEncoding::WithWitness),
                bitcoin::consensus::serialize(&their_transaction)
            );
        }
    });
    println!("measure finished {finished:?}");
    assert!(finished.same > case_count() / 4, "{finished:?}");
}

/// The same when others may change the witness.
#[test]
fn passing_both_finish_the_same_payments_when_others_may_change_them() {
    let curve = Secp256k1::new();
    let mut finished = Finished::default();
    for_each_payment(64, |payment, _random| {
        let mut ours = payment.signed();
        let mut theirs = to_theirs(&ours);
        let is_ours_done = ours.finish_even_if_malleable().is_ok();
        let is_theirs_done = theirs.finalize_mall_mut(&curve).is_ok();
        let read_back = to_ours(&theirs);
        finished.compare(
            is_ours_done.then(|| &ours.inputs[0]),
            is_theirs_done.then(|| &read_back.inputs[0]),
            &payment.text,
        );
    });
    println!("measure finished_mall {finished:?}");
    assert!(finished.same > case_count() / 4, "{finished:?}");
}

/// Something that a spending says, in words that both crates have.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Said {
    Signed(Vec<u8>, Vec<u8>),
    Shown(HashKind, Vec<u8>, Vec<u8>),
    After(u32),
    Older(u32),
}

fn said_by_ours(
    payment: &Payment,
    transaction: &Transaction,
    is_verified: bool,
) -> Result<Vec<Said>, String> {
    let script = payment.ours.script_pubkey();
    let spending = read_input(transaction, 0, &script).map_err(|error| error.to_string())?;
    let spent = &payment.funding.outputs[1];
    let hashes = SignatureHashes::new(transaction, vec![Some(spent)]);
    let met = if is_verified {
        spending.verified_conditions(&hashes, 0)
    } else {
        spending.conditions()
    };
    let mut said = Vec::new();
    for one in met.map_err(|error| error.to_string())? {
        match one.condition {
            Condition::Signature { key, signature, .. } => {
                let key = key.known().unwrap().as_ref().to_vec();
                said.push(Said::Signed(key, signature.to_vec()));
            }
            // Whose they are is not known: the other crate names the last keys, whoever signed.
            Condition::SomeSignatures { signatures, .. } => {
                let signatures = signatures.into_iter();
                said.extend(
                    signatures.map(|signature| Said::Signed(Vec::new(), signature.to_vec())),
                );
            }
            Condition::Preimage {
                kind,
                hash,
                preimage,
            } => said.push(Said::Shown(kind, hash.to_vec(), preimage.to_vec())),
            Condition::After(lock) => said.push(Said::After(lock)),
            Condition::Older(lock) => said.push(Said::Older(lock)),
        }
    }
    said.sort_unstable();
    Ok(said)
}

fn said_by_theirs(
    payment: &Payment,
    transaction: &Transaction,
    curve: &Secp256k1<All>,
    is_verified: bool,
) -> Result<Vec<Said>, String> {
    let bytes = transaction.encode(TransactionEncoding::WithWitness);
    let received: bitcoin::Transaction = bitcoin::consensus::deserialize(&bytes).unwrap();
    let own = &received.input[0];
    let spent = payment.spent_output();
    let read = Interpreter::from_txdata(
        &spent.script_pubkey,
        &own.script_sig,
        &own.witness,
        own.sequence,
        received.lock_time,
    );
    let read = read.map_err(|error| error.to_string())?;
    let spent = [spent];
    let prevouts = Prevouts::All(&spent);
    let constraints = if is_verified {
        read.iter(curve, &received, 0, &prevouts)
    } else {
        read.iter_assume_sigs()
    };
    let signed = |pair: KeySigPair| match pair {
        KeySigPair::Ecdsa(key, signature) => Said::Signed(key.to_bytes(), signature.to_vec()),
        KeySigPair::Schnorr(key, signature) => {
            Said::Signed(key.serialize().to_vec(), signature.to_vec())
        }
    };
    let mut said = Vec::new();
    for constraint in constraints {
        said.push(match constraint.map_err(|error| error.to_string())? {
            SatisfiedConstraint::PublicKey { key_sig }
            | SatisfiedConstraint::PublicKeyHash { key_sig, .. } => signed(key_sig),
            SatisfiedConstraint::HashLock { hash, preimage } => {
                let (kind, hash) = match hash {
                    HashLockType::Sha256(hash) => (HashKind::Sha256, hash.to_byte_array().to_vec()),
                    HashLockType::Hash256(hash) => {
                        (HashKind::Hash256, hash.to_byte_array().to_vec())
                    }
                    HashLockType::Hash160(hash) => {
                        (HashKind::Hash160, hash.to_byte_array().to_vec())
                    }
                    HashLockType::Ripemd160(hash) => {
                        (HashKind::Ripemd160, hash.to_byte_array().to_vec())
                    }
                };
                Said::Shown(kind, hash, preimage.to_vec())
            }
            SatisfiedConstraint::RelativeTimelock { n: lock } => {
                Said::Older(lock.to_consensus_u32())
            }
            SatisfiedConstraint::AbsoluteTimelock { n: lock } => {
                Said::After(lock.to_consensus_u32())
            }
        });
    }
    said.sort_unstable();
    Ok(said)
}

/// The payment, finished by ours in one of the two ways, when it can be.
fn spent(payment: &Payment, random: &mut Random) -> Option<Transaction> {
    let mut psbt = payment.signed();
    let finished = if random.below(2) == 0 {
        psbt.finish()
    } else {
        psbt.finish_even_if_malleable()
    };
    finished.ok()?;
    Some(psbt.extract().unwrap())
}

#[test]
fn passing_both_read_the_same_conditions_in_a_spending() {
    let curve = Secp256k1::new();
    let mut read = 0;
    for_each_payment(65, |payment, random| {
        let Some(transaction) = spent(payment, random) else {
            return;
        };
        let ours = said_by_ours(payment, &transaction, true);
        let theirs = said_by_theirs(payment, &transaction, &curve, true);
        assert_eq!(ours, theirs, "{}", payment.text);
        let signatures = |said: Result<Vec<Said>, String>| {
            let mut said = said.unwrap();
            for one in &mut said {
                if let Said::Signed(key, _) = one {
                    key.clear();
                }
            }
            said.sort_unstable();
            said
        };
        let trusted = said_by_ours(payment, &transaction, false);
        let their_trusted = said_by_theirs(payment, &transaction, &curve, false);
        assert_eq!(
            signatures(trusted),
            signatures(their_trusted),
            "{}",
            payment.text
        );
        read += 1;
    });
    println!("measure read {read}");
    assert!(read > case_count() / 4, "{read}");
}

/// A spending with one element changed is refused by both, or read alike by both.
#[test]
fn breaking_both_refuse_the_same_spendings_that_were_changed() {
    let curve = Secp256k1::new();
    let (mut both_read, mut both_refused) = (0, 0);
    let mut otherwise: BTreeMap<String, usize> = BTreeMap::new();
    for_each_payment(66, |payment, random| {
        let Some(mut transaction) = spent(payment, random) else {
            return;
        };
        change(&mut transaction, random);
        let ours = said_by_ours(payment, &transaction, true);
        let theirs = said_by_theirs(payment, &transaction, &curve, true);
        match (ours, theirs) {
            (Ok(ours), Ok(theirs)) => {
                assert_eq!(ours, theirs, "{}", payment.text);
                both_read += 1;
            }
            (Err(_), Err(_)) => both_refused += 1,
            (Ok(_), Err(error)) => {
                *otherwise.entry(format!("ours reads: {error}")).or_default() += 1;
            }
            (Err(error), Ok(_)) => {
                *otherwise
                    .entry(format!("theirs reads: {error}"))
                    .or_default() += 1;
            }
        }
    });
    println!("measure changed: {both_read} read, {both_refused} refused, otherwise {otherwise:?}");
    assert!(both_refused > case_count() / 4, "{both_refused}");
}

/// One element of the witness, or one byte of the script of the input, changed, added or taken away; or the locks of the transaction.
fn change(transaction: &mut Transaction, random: &mut Random) {
    let input = &mut transaction.inputs[0];
    if random.below(8) == 0 {
        input.sequence = SEQUENCES[random.below(SEQUENCES.len())];
        return;
    }
    if !input.script_sig.is_empty() && (input.witness.is_empty() || random.below(3) == 0) {
        let place = random.below(input.script_sig.len());
        input.script_sig[place] ^= 1 << random.below(8);
        return;
    }
    let mut elements = input.witness.to_items();
    let place = random.below(elements.len());
    match random.below(5) {
        0 => {
            elements.remove(place);
        }
        1 => elements.insert(place, Vec::new()),
        2 => elements.insert(place, vec![1]),
        3 => elements[place] = vec![0; 32],
        _ if elements[place].is_empty() => elements[place] = vec![1],
        _ => {
            let byte = random.below(elements[place].len());
            elements[place][byte] ^= 1 << random.below(8);
        }
    }
    input.witness = Witness::from_items(elements);
}

/// The fingerprints of those who sign, in the order of the witness: each key of these tests has its own.
fn our_signers(plan: &Plan<DerivedKey>) -> Vec<[u8; 4]> {
    plan.signers().map(|key| key.origin().fingerprint).collect()
}

fn signers_of(plan: &plan::Plan) -> Vec<[u8; 4]> {
    let elements = plan.witness_template().iter();
    let signers = elements.filter_map(|element| {
        if let Placeholder::EcdsaSigPk(key) | Placeholder::SchnorrSigPk(key, ..) = element {
            Some(key)
        } else {
            None
        }
    });
    signers
        .map(|key| key.master_fingerprint().to_bytes())
        .collect()
}

fn their_lock_time(plan: &plan::Plan) -> Option<u32> {
    plan.absolute_timelock
        .map(absolute::LockTime::to_consensus_u32)
}

fn their_sequence(plan: &plan::Plan) -> Option<u32> {
    plan.relative_timelock.map(|lock| lock.to_consensus_u32())
}

/// What the weight of a plan of the other crate leaves out: the script behind the hash of the output, and the operation that pushes the one of a
/// witness behind P2SH. `tests/output_plans.rs` holds the weight of ours against what is really sent.
fn left_out(descriptor: &DerivedDescriptor) -> usize {
    let length_bytes = |bytes: usize| match bytes {
        0..=252 => 1,
        _ => 3,
    };
    let witness_script = descriptor.witness_script();
    let in_the_witness =
        witness_script.map_or(0, |script| length_bytes(script.len()) + script.len());
    let in_the_script = match descriptor {
        // Here the count of the elements stands for the length of the script, which may take two bytes more.
        DerivedDescriptor::ScriptHash(redeem) => {
            let length = redeem.script().len();
            let push = match length {
                0..=75 => 1,
                76..=255 => 2,
                _ => 3,
            };
            push + length + 2
        }
        DerivedDescriptor::ScriptHashWitnessKeyHash(_)
        | DerivedDescriptor::ScriptHashWitnessScriptHash(_) => 1,
        DerivedDescriptor::Bare(_) => 2,
        DerivedDescriptor::PublicKeyHash(_)
        | DerivedDescriptor::WitnessKeyHash(_)
        | DerivedDescriptor::WitnessScriptHash(_)
        | DerivedDescriptor::Taproot(_) => 0,
    };
    in_the_witness + in_the_script * 4
}

/// What the signers of a payment have, for each crate, and locks at random.
fn assets_of(payment: &Payment, random: &mut Random) -> (Assets, plan::Assets) {
    let after = LOCK_TIMES[random.below(LOCK_TIMES.len())];
    let older = SEQUENCES[random.below(5)];
    let mut ours = Assets::new().after(LockTime(after)).older(Sequence(older));
    let mut theirs = plan::Assets::new()
        .after(absolute::LockTime::from_consensus(after))
        .older(relative::LockTime::from_consensus(older).unwrap());
    for key in payment.ours.keys() {
        let is_a_signer = payment
            .signers
            .iter()
            .any(|number| private_key(*number).public_key() == *key.public_key());
        if is_a_signer {
            ours = ours.with_signer(key.origin().clone());
            let text = key_text_of(payment, &key.public_key().to_bytes());
            theirs = theirs.add(text.parse::<miniscript::DescriptorPublicKey>().unwrap());
        }
    }
    for (_, kind) in KINDS {
        for number in 1..=3 {
            let (_, hash) = real_hash(kind, number);
            if payment.preimages.get(kind, &hash).is_some() {
                ours = ours.with_secret(kind, &hash);
                theirs = with_their_secret(theirs, kind, &hash);
            }
        }
    }
    (ours, theirs)
}

/// Who signs, how long to wait and what it weighs, told by both before anything is signed.
#[test]
fn derived_both_plan_the_same_spendings() {
    let mut finished = [0; 3];
    let (mut same_weight, mut same_way) = (0, 0);
    for_each_payment(67, |payment, random| {
        let (ours, theirs) = assets_of(payment, random);
        let is_changeable = random.below(2) == 0;
        let (our_plan, their_plan) = if is_changeable {
            let plan = payment.theirs.clone().plan_mall(&theirs);
            (payment.ours.plan_even_if_malleable(&ours), plan)
        } else {
            (
                payment.ours.plan(&ours),
                payment.theirs.clone().plan(&theirs),
            )
        };
        match (our_plan, their_plan) {
            (Err(_), Err(_)) => finished[0] += 1,
            (Ok(_), Err(_)) => finished[1] += 1,
            (Err(error), Ok(_)) => panic!("{}: {error}", payment.text),
            (Ok(our_plan), Ok(their_plan)) => {
                let own = our_plan.elements();
                let locks = (own.after(), own.older());
                let their_locks = (their_lock_time(&their_plan), their_sequence(&their_plan));
                let their_weight = their_plan.satisfaction_weight() + left_out(&payment.ours);
                let weight = our_plan.costs().weight_units();
                assert!(
                    weight <= their_weight,
                    "{}: {weight} {their_weight}",
                    payment.text
                );
                same_weight += usize::from(weight == their_weight);
                // Of two ways that weigh the same, each takes its own.
                let is_the_same_way = signers_of(&their_plan) == our_signers(own);
                assert!(!is_the_same_way || locks == their_locks, "{}", payment.text);
                same_way += usize::from(is_the_same_way);
                finished[2] += 1;
            }
        }
    });
    println!(
        "measure plans: {finished:?} by none, by ours alone, by both; {same_weight} as heavy, {same_way} by the same signers"
    );
    assert!(finished[2] > case_count() / 4, "{finished:?}");
}

fn key_text_of(payment: &Payment, public_key: &[u8]) -> String {
    let found = (0..KEY_COUNT).find(|number| {
        let known = private_key(*number).public_key().to_bytes();
        known == public_key || known[1..] == public_key[1..]
    });
    let number = found.unwrap_or_else(|| panic!("{}", payment.text));
    key_text(number)
}

fn with_their_secret(assets: plan::Assets, kind: HashKind, hash: &[u8]) -> plan::Assets {
    match kind {
        HashKind::Sha256 => assets.add(sha256::Hash::from_slice(hash).unwrap()),
        HashKind::Hash256 => assets.add(hash256::Hash::from_slice(hash).unwrap()),
        HashKind::Ripemd160 => assets.add(ripemd160::Hash::from_slice(hash).unwrap()),
        HashKind::Hash160 => assets.add(hash160::Hash::from_slice(hash).unwrap()),
    }
}
