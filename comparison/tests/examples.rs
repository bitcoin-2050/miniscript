// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The examples of this crate, beside what the other crate gives from the same data.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]
#![allow(
    dead_code,
    reason = "an example is a program: its `main` is not called here"
)]

#[path = "../../examples/parse.rs"]
mod parse;
#[path = "../../examples/psbt_sign_finalize.rs"]
mod psbt_sign_finalize;
#[path = "../../examples/sign_multisig.rs"]
mod sign_multisig;
#[path = "../../examples/verify_tx.rs"]
mod verify_tx;
#[path = "../../examples/xpub_descriptors.rs"]
mod xpub_descriptors;

use std::collections::HashMap;
use std::str::FromStr;

use bitcoin2050_primitives::TransactionEncoding;
use miniscript::bitcoin::consensus::deserialize;
use miniscript::bitcoin::consensus::encode::deserialize_hex;
use miniscript::bitcoin::secp256k1::Secp256k1;
use miniscript::bitcoin::sighash::Prevouts;
use miniscript::bitcoin::{self, Network, PublicKey, ecdsa};
use miniscript::descriptor::DescriptorType;
use miniscript::interpreter::{Interpreter, SatisfiedConstraint};

type Descriptor = miniscript::Descriptor<PublicKey>;

/// What the example `parse` of the other crate asserts, and what it gives for the script that signatures sign.
#[test]
fn passing_a_descriptor_that_is_read_has_the_same_scripts() {
    for text in [parse::DESCRIPTOR, parse::BEHIND_AN_OLD_ADDRESS] {
        let ours = parse::output_of(text).unwrap();
        let theirs = Descriptor::from_str(text).unwrap();
        assert_eq!(ours.script_pubkey(), theirs.script_pubkey().to_bytes());
        let behind = ours.witness_script().unwrap();
        assert_eq!(behind, theirs.explicit_script().unwrap().to_bytes());
        assert_eq!(ours.script_code(), Some(behind));
        assert_eq!(
            ours.script_code().unwrap(),
            theirs.script_code().unwrap().to_bytes()
        );
        let is_nested = theirs.desc_type() == DescriptorType::ShWsh;
        assert_eq!(ours.redeem_script().is_some(), is_nested);
    }
    let output = parse::output_of(parse::DESCRIPTOR).unwrap();
    assert_eq!(
        parse::hex(&output.script_pubkey()),
        "0020daef16dd7c946a3e735a6e43310cb2ce33dfd14a04f76bf8241a16654cb2f0f9"
    );
}

/// What the example `xpub_descriptors` of the other crate asserts.
#[test]
fn passing_extended_keys_have_the_same_addresses() {
    assert_eq!(
        xpub_descriptors::address_of_two().unwrap(),
        "bc1qpq2cfgz5lktxzr5zqv7nrzz46hsvq3492ump9pz8rzcl8wqtwqcspx5y6a"
    );
    assert_eq!(
        xpub_descriptors::address_of_two_at(5).unwrap(),
        "325zcVBN5o2eqqqtGwPjmtDd8dJRyYP82s"
    );
}

/// The same address and the same weight; and the payment, whose signature is not made by the same function, is one that the other crate accepts.
#[test]
fn passing_the_payment_of_the_example_is_one_of_the_other_crate_too() {
    let (address, weight, payment) = psbt_sign_finalize::address_weight_and_payment().unwrap();

    let descriptor = Descriptor::from_str(psbt_sign_finalize::DESCRIPTOR).unwrap();
    let theirs = descriptor.address(Network::Regtest).unwrap();
    assert_eq!(address, theirs.to_string());
    let their_weight = descriptor.max_weight_to_satisfy().unwrap().to_wu();
    assert!(
        u64::try_from(weight).unwrap() <= their_weight,
        "{weight} {their_weight}"
    );

    let bytes = payment.encode(TransactionEncoding::WithWitness);
    let received: bitcoin::Transaction = deserialize(&bytes).unwrap();
    let deposit: bitcoin::Transaction = deserialize_hex(psbt_sign_finalize::DEPOSIT).unwrap();
    let input = &received.input[0];
    let spent = &deposit.output[input.previous_output.vout as usize];
    let read = Interpreter::from_txdata(
        &spent.script_pubkey,
        &input.script_sig,
        &input.witness,
        input.sequence,
        received.lock_time,
    )
    .unwrap();
    let curve = Secp256k1::new();
    let spent = [spent];
    let prevouts = Prevouts::All(&spent);
    let met: Result<Vec<SatisfiedConstraint>, _> =
        read.iter(&curve, &received, 0, &prevouts).collect();
    assert_eq!(met.unwrap().len(), 1);
}

#[test]
fn passing_the_witnesses_of_the_multisig_are_the_same() {
    let (weight, witnesses) = sign_multisig::weight_and_witnesses().unwrap();

    let keys = sign_multisig::KEYS.map(|key| PublicKey::from_str(key).unwrap());
    let text = format!("wsh(multi(2,{}))", sign_multisig::KEYS.join(","));
    let descriptor = Descriptor::from_str(&text).unwrap();
    let their_weight = descriptor.max_weight_to_satisfy().unwrap().to_wu();
    assert_eq!(u64::try_from(weight).unwrap(), their_weight);

    let mut signatures: HashMap<PublicKey, ecdsa::Signature> = HashMap::new();
    let compact = [&[0x21; 32][..], &[0x22; 32]].concat();
    let signature = bitcoin::secp256k1::ecdsa::Signature::from_compact(&compact).unwrap();
    for (signer, ours) in [1, 2, 0].into_iter().zip(witnesses) {
        signatures.insert(keys[signer], ecdsa::Signature::sighash_all(signature));
        let theirs = descriptor.get_satisfaction(&signatures).ok();
        assert_eq!(ours.is_some(), theirs.is_some());
        let (Some(ours), Some((witness, script_sig))) = (ours, theirs) else {
            continue;
        };
        assert_eq!(ours.script_sig, script_sig.into_bytes());
        assert_eq!(ours.witness.len(), witness.len());
        assert_eq!(ours.witness[0], witness[0]);
        assert_eq!(ours.witness[3], witness[3]);
    }
}

#[test]
fn passing_the_signers_of_the_transaction_are_the_same() {
    let (descriptor, signers) = verify_tx::descriptor_and_signers().unwrap();

    let bytes = bitcoin2050_primitives::hex::decode(verify_tx::TRANSACTION).unwrap();
    let transaction: bitcoin::Transaction = deserialize(&bytes).unwrap();
    let script = bitcoin::ScriptBuf::from_hex(verify_tx::OUTPUT_SCRIPT).unwrap();
    let input = &transaction.input[0];
    let read = Interpreter::from_txdata(
        &script,
        &input.script_sig,
        &input.witness,
        input.sequence,
        transaction.lock_time,
    )
    .unwrap();
    assert_eq!(descriptor, read.inferred_descriptor_string());
    let curve = Secp256k1::new();
    let prevouts = Prevouts::All::<bitcoin::TxOut>(&[]);
    let mut their_signers = Vec::new();
    for constraint in read.iter(&curve, &transaction, 0, &prevouts) {
        if let SatisfiedConstraint::PublicKey { key_sig } = constraint.unwrap() {
            their_signers.push(key_sig.as_ecdsa().unwrap().0.to_string());
        }
    }
    // The other crate tells the last one first.
    their_signers.reverse();
    assert_eq!(signers, their_signers);
}
