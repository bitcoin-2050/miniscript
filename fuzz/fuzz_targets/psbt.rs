// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Arbitrary bytes, read as a PSBT that another signer sent: nothing that is done with it panics, it is written and read again as it is, and what
//! finishes spends its outputs.

#![no_main]
#![expect(
    clippy::expect_used,
    reason = "a broken promise must stop the fuzzer, which keeps the input"
)]

use bitcoin2050_miniscript::descriptor::SigningKeys;
use bitcoin2050_miniscript::keys::PrivateKey;
use bitcoin2050_miniscript::psbt::{FinishError, Psbt, PsbtInput};
use bitcoin2050_miniscript::sighash::{SighashType, SignatureHashes, TaprootPlace};
use bitcoin2050_miniscript::spent::read_input;
use libfuzzer_sys::fuzz_target;

/// The private keys of the payments that the fuzzer starts from: the bytes of each are its number.
const KEY_NUMBERS: core::ops::RangeInclusive<u8> = 1..=6;
const SCRIPT_CODE: [u8; 1] = [0x51];
const HASH_TYPES: [SighashType; 3] = [
    SighashType::ALL,
    SighashType::SINGLE,
    SighashType::NONE.anyone_can_pay(),
];

fn signing_keys() -> SigningKeys {
    let mut keys = SigningKeys::new();
    for number in KEY_NUMBERS {
        let key = PrivateKey::from_bytes(&[number; 32], true);
        keys.insert(key.expect("a small number is a key"));
    }
    keys
}

fn has_final_input(psbt: &Psbt) -> bool {
    psbt.inputs.iter().any(PsbtInput::is_final)
}

/// What led to final scripts is not written with them: only then does the PSBT that is read say less.
fn check_read_again(psbt: &Psbt) {
    let written = psbt.encode().expect("its lock times agree");
    let read_again = Psbt::decode(&written).expect("what is written is read");
    assert_eq!(read_again.encode().as_ref(), Ok(&written));
    if !has_final_input(psbt) {
        assert_eq!(read_again, *psbt, "what is written says all of it");
    }
    let text = psbt.to_base64().expect("its lock times agree");
    assert_eq!(Psbt::from_base64(&text), Ok(read_again));
    let mut combined = psbt.clone();
    combined.combine(psbt).expect("it is the same transaction");
    assert_eq!(combined, *psbt, "it adds nothing to itself");
}

/// The hashes read in the PSBT are those of its transaction.
fn check_hashes(psbt: &Psbt) {
    let transaction = psbt.unsigned_transaction().expect("its lock times agree");
    let spent = psbt.inputs.iter().map(PsbtInput::spent_output);
    let of_the_transaction = SignatureHashes::new(&transaction, spent.collect());
    let in_place = psbt.hashes().expect("its lock times agree");
    for input in [0, psbt.inputs.len().saturating_sub(1)] {
        for hash_type in HASH_TYPES {
            assert_eq!(
                in_place.legacy(input, &SCRIPT_CODE, hash_type),
                of_the_transaction.legacy(input, &SCRIPT_CODE, hash_type)
            );
            assert_eq!(
                in_place.witness_v0(input, &SCRIPT_CODE, hash_type),
                of_the_transaction.witness_v0(input, &SCRIPT_CODE, hash_type)
            );
            assert_eq!(
                in_place.taproot(input, TaprootPlace::Key, None, hash_type),
                of_the_transaction.taproot(input, TaprootPlace::Key, None, hash_type)
            );
        }
    }
}

/// An input that is not finished is as it was, and a transaction whose inputs were all finished here spends every output.
fn check_finished(psbt: &Psbt, finish: impl Fn(&mut Psbt) -> Result<(), FinishError>) {
    let mut finished = psbt.clone();
    let outcome = finish(&mut finished);
    check_read_again(&finished);
    match outcome {
        Err(FinishError::Inputs(errors)) => {
            for (place, _reason) in errors {
                assert_eq!(finished.inputs.get(place), psbt.inputs.get(place));
            }
        }
        Err(FinishError::ConflictingLockTimes) => {
            unreachable!("they agreed before")
        }
        Ok(()) if has_final_input(psbt) => {
            // What was final came from outside: it may be anything.
            let _checked = finished.check_finished().is_ok();
        }
        Ok(()) => check_spent(&finished),
    }
}

fn check_spent(finished: &Psbt) {
    let transaction = finished.extract().expect("each input was just finished");
    let inputs = finished.inputs.iter();
    let spent: Vec<_> = inputs.map(PsbtInput::spent_output).collect();
    let hashes = SignatureHashes::new(&transaction, spent.clone());
    for (place, output) in spent.into_iter().enumerate() {
        let output = output.expect("no input is finished without its output");
        let spending = read_input(&transaction, place, &output.script_pubkey);
        let spending = spending.expect("it was made here");
        spending
            .verified_conditions(&hashes, place)
            .expect("its signatures were verified");
    }
}

fuzz_target!(|bytes: &[u8]| {
    let Ok(psbt) = Psbt::decode(bytes) else {
        return;
    };
    // Inputs that ask for a height and for a time make no transaction: nothing can be written.
    if psbt.lock_time().is_err() {
        assert!(psbt.encode().is_err() && psbt.hashes().is_err());
        return;
    }
    check_read_again(&psbt);
    check_hashes(&psbt);
    check_finished(&psbt, Psbt::finish);
    check_finished(&psbt, Psbt::finish_even_if_malleable);
    let mut signed = psbt;
    let _signature_count = signed.sign(&signing_keys());
    check_read_again(&signed);
    check_finished(&signed, Psbt::finish);
});
