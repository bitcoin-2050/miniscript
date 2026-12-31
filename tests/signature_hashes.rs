// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What signatures sign: the examples of BIP143, and what each hash type covers.

#![cfg(feature = "psbt")]

mod support;

use bitcoin2050_miniscript::psbt::{ConflictingLockTimes, Psbt, PsbtVersion};
use bitcoin2050_miniscript::sighash::{SighashError, SighashType, SignatureHashes, TaprootPlace};
use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};

use support::keys::bytes_of;

const SCRIPT: [u8; 1] = [0x51];
const TYPES: [SighashType; 6] = [
    SighashType::ALL,
    SighashType::NONE,
    SighashType::SINGLE,
    SighashType::ALL.anyone_can_pay(),
    SighashType::NONE.anyone_can_pay(),
    SighashType::SINGLE.anyone_can_pay(),
];

fn output(amount_sats: i64) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(amount_sats),
        script_pubkey: SCRIPT.to_vec().into(),
    }
}

/// Three inputs and two outputs, all different.
fn transaction() -> Transaction {
    let input = |name: u8| TransactionInput {
        previous_output: OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([name; 32])),
            output_index: u32::from(name),
        },
        script_sig: Vec::new(),
        sequence: u32::from(name),
        witness: Witness::default(),
    };
    Transaction {
        version: 2,
        inputs: vec![input(1), input(2), input(3)],
        outputs: vec![output(10), output(20)],
        lock_time: 7,
    }
}

/// The three hashes of `input`: before segwit, by version 0, and by taproot.
fn hashes_of(
    transaction: &Transaction,
    spent: &[TransactionOutput],
    input: usize,
    sighash_type: SighashType,
) -> [Result<[u8; 32], SighashError>; 3] {
    let hashes = SignatureHashes::new(transaction, spent.iter().map(Some).collect());
    [
        hashes.legacy(input, &SCRIPT, sighash_type),
        hashes.witness_v0(input, &SCRIPT, sighash_type),
        hashes.taproot(input, TaprootPlace::Key, None, sighash_type),
    ]
}

#[test]
fn passing_the_examples_of_bip143_sign_their_hashes() {
    const EXAMPLES: usize = 13;
    let table = include_str!("data/bip143_signature_hashes.tsv");
    let rows = table.lines().filter(|line| !line.starts_with('#'));
    let mut count = 0;
    for row in rows {
        let columns: Vec<&str> = row.split('\t').collect();
        let transaction = Transaction::decode_exact(&bytes_of(columns[0])).unwrap();
        let input: usize = columns[1].parse().unwrap();
        let spent = output(columns[3].parse().unwrap());
        let mut spent_outputs = vec![None; transaction.inputs.len()];
        spent_outputs[input] = Some(&spent);
        let hashes = SignatureHashes::new(&transaction, spent_outputs);

        let sighash_type = SighashType(columns[4].parse().unwrap());
        let hash = hashes.witness_v0(input, &bytes_of(columns[2]), sighash_type);

        assert_eq!(hash, Ok(bytes_of(columns[5]).try_into().unwrap()), "{row}");
        count += 1;
    }
    assert_eq!(count, EXAMPLES);
}

#[test]
fn breaking_what_cannot_be_signed_says_why() {
    let transaction = transaction();
    let first = output(1);
    let hashes = SignatureHashes::new(&transaction, vec![Some(&first)]);
    let key = |input, sighash_type| hashes.taproot(input, TaprootPlace::Key, None, sighash_type);

    assert_eq!(
        hashes.legacy(3, &SCRIPT, SighashType::ALL),
        Err(SighashError::NoInput)
    );
    assert_eq!(key(3, SighashType::DEFAULT), Err(SighashError::NoInput));
    let unknown = SighashError::UnknownOutput { input: 1 };
    assert_eq!(
        hashes.witness_v0(1, &SCRIPT, SighashType::ALL),
        Err(unknown)
    );
    assert_eq!(key(0, SighashType::DEFAULT), Err(unknown));
    // It signs what its own input spends, and asks for no other.
    assert!(key(0, SighashType::ALL.anyone_can_pay()).is_ok());
    assert_eq!(
        key(2, SighashType::SINGLE.anyone_can_pay()),
        Err(SighashError::NoOutput)
    );
    for number in [4, 0x80, 0x84, 0x101] {
        let odd_type = SighashType(number);
        assert_eq!(key(0, odd_type), Err(SighashError::UnknownType(odd_type)));
    }
    assert_eq!(
        unknown.to_string(),
        "the output that input 1 spends is not known"
    );
}

/// Before segwit, a signature of one output that does not exist signs the number 1, whatever the transaction: whoever has it takes other coins of the
/// same key. Version 0 of the witness signs the transaction all the same.
#[test]
fn breaking_one_output_that_is_not_there_is_signed_as_the_number_one_before_segwit() {
    let spent = [output(1), output(2), output(3)];
    let mut one = [0; 32];
    one[0] = 1;

    let [legacy, witness_v0, taproot] = hashes_of(&transaction(), &spent, 2, SighashType::SINGLE);

    assert_eq!(legacy, Ok(one));
    assert_ne!(witness_v0, Ok(one));
    assert_eq!(taproot, Err(SighashError::NoOutput));
}

/// What a hash type leaves out may change, and the signature stays right.
#[test]
fn neutral_what_is_not_signed_changes_nothing() {
    let spent = [output(1), output(2), output(3)];
    let signed = transaction();
    let mut other_output = signed.clone();
    other_output.outputs[1].value = SerializedAmount(99);
    let mut more_outputs = signed.clone();
    more_outputs.outputs.push(output(30));
    let mut other_input = signed.clone();
    other_input.inputs[2].previous_output.output_index = 99;
    let mut other_sequence = signed.clone();
    other_sequence.inputs[2].sequence = 99;

    for sighash_type in TYPES {
        let is_alone = sighash_type.0 & 0x80 != 0;
        let covers_all_outputs = sighash_type.0 & 3 == 1;
        let before = hashes_of(&signed, &spent, 0, sighash_type);
        let is_same = |changed| hashes_of(changed, &spent, 0, sighash_type) == before;
        assert_eq!(is_same(&other_output), !covers_all_outputs);
        assert_eq!(is_same(&more_outputs), !covers_all_outputs);
        assert_eq!(is_same(&other_input), is_alone, "{sighash_type:?}");
        let [legacy, witness_v0, taproot] = hashes_of(&other_sequence, &spent, 0, sighash_type);
        let is_sequence_left_out = is_alone || !covers_all_outputs;
        assert_eq!(legacy == before[0], is_sequence_left_out);
        assert_eq!(witness_v0 == before[1], is_sequence_left_out);
        // Taproot signs every sequence with every input.
        assert_eq!(taproot == before[2], is_alone);
    }
}

/// The amount that is spent: nobody signs it before segwit, version 0 signs its own, and taproot all of them.
#[test]
fn inverse_a_false_amount_is_seen_by_those_who_sign_it() {
    let transaction = transaction();
    let spent = [output(1), output(2), output(3)];
    let own_is_false = [output(9), output(2), output(3)];
    let another_is_false = [output(1), output(2), output(9)];
    let right = hashes_of(&transaction, &spent, 0, SighashType::ALL);

    let own = hashes_of(&transaction, &own_is_false, 0, SighashType::ALL);
    let another = hashes_of(&transaction, &another_is_false, 0, SighashType::ALL);

    let is_same = |hashes: &[_; 3]| [0, 1, 2].map(|place| hashes[place] == right[place]);
    assert_eq!(is_same(&own), [true, false, false]);
    assert_eq!(is_same(&another), [true, true, false]);
}

/// A signature is good for one place alone: another input, another leaf, another type or an annex make another hash.
#[test]
fn derived_no_two_places_sign_the_same_hash() {
    let transaction = transaction();
    let spent = [output(1), output(2), output(3)];
    let hashes = SignatureHashes::new(&transaction, spent.iter().map(Some).collect());
    let places = [
        TaprootPlace::Key,
        TaprootPlace::Leaf([1; 32]),
        TaprootPlace::Leaf([2; 32]),
    ];
    let mut seen = std::collections::BTreeSet::new();
    let mut count = 0;
    for input in 0..2 {
        for sighash_type in TYPES.into_iter().chain([SighashType::DEFAULT]) {
            for place in places {
                for annex in [None, Some(&[0x50][..]), Some(&[0x50, 1][..])] {
                    seen.insert(hashes.taproot(input, place, annex, sighash_type).unwrap());
                    count += 1;
                }
            }
            if sighash_type != SighashType::DEFAULT {
                seen.insert(hashes.witness_v0(input, &SCRIPT, sighash_type).unwrap());
                seen.insert(hashes.legacy(input, &SCRIPT, sighash_type).unwrap());
                count += 2;
            }
        }
    }
    assert_eq!(seen.len(), count);
}

/// The three hashes of `input`, from hashes that are made already.
fn three_hashes(
    hashes: &SignatureHashes<'_>,
    input: usize,
    sighash_type: SighashType,
) -> [Result<[u8; 32], SighashError>; 3] {
    [
        hashes.legacy(input, &SCRIPT, sighash_type),
        hashes.witness_v0(input, &SCRIPT, sighash_type),
        hashes.taproot(input, TaprootPlace::Leaf([4; 32]), None, sighash_type),
    ]
}

/// A PSBT of the three inputs, each told what it spends, in both versions of the format. In version 2, the first input says no sequence and the
/// second one asks for a height: the transaction is no longer the one that the PSBT was made from.
fn payments(spent: &[TransactionOutput]) -> [Psbt; 2] {
    let mut payments = [PsbtVersion::Zero, PsbtVersion::Two]
        .map(|version| Psbt::from_transaction(&transaction(), version));
    for psbt in &mut payments {
        for (input, output) in psbt.inputs.iter_mut().zip(spent) {
            input.witness_utxo = Some(output.clone());
        }
    }
    payments[1].inputs[0].sequence = None;
    payments[1].inputs[1].required_height = Some(800_000);
    payments
}

/// A PSBT has every part of its transaction: its hashes are made without the transaction, and are the same.
#[test]
fn neutral_the_hashes_read_in_a_psbt_are_those_of_its_transaction() {
    let spent = [output(1), output(2), output(3)];
    for psbt in payments(&spent) {
        let transaction = psbt.unsigned_transaction().unwrap();
        let of_the_transaction =
            SignatureHashes::new(&transaction, spent.iter().map(Some).collect());
        let read_in_place = psbt.hashes().unwrap();
        let to_sign = psbt.to_sign().unwrap();

        // The last one is no input.
        for input in 0..=3 {
            for sighash_type in TYPES.into_iter().chain([SighashType::DEFAULT]) {
                assert_eq!(
                    three_hashes(&read_in_place, input, sighash_type),
                    three_hashes(&of_the_transaction, input, sighash_type),
                    "input {input}, type {sighash_type:?}"
                );
            }
            assert_eq!(read_in_place.locks(input), of_the_transaction.locks(input));
            assert_eq!(to_sign.locks(input), of_the_transaction.locks(input));
            assert_eq!(
                read_in_place.spent_output(input),
                of_the_transaction.spent_output(input)
            );
        }
    }
}

/// What a PSBT does not tell is missing for its hashes as it is for those of a transaction.
#[test]
fn breaking_a_psbt_that_tells_too_little_has_no_hash_for_it() {
    let spent = [output(1), output(2), output(3)];
    let [mut silent, mut torn] = payments(&spent);
    silent.inputs[1].witness_utxo = None;
    let hashes = silent.hashes().unwrap();
    let unknown = SighashError::UnknownOutput { input: 1 };
    assert_eq!(
        hashes.witness_v0(1, &SCRIPT, SighashType::ALL),
        Err(unknown)
    );
    let by_the_key = hashes.taproot(0, TaprootPlace::Key, None, SighashType::DEFAULT);
    assert_eq!(by_the_key, Err(unknown));
    assert!(hashes.legacy(1, &SCRIPT, SighashType::ALL).is_ok());
    assert_eq!(hashes.locks(3), None);

    torn.inputs[2].required_time = Some(1_700_000_000);
    assert_eq!(torn.hashes().err(), Some(ConflictingLockTimes));
}
