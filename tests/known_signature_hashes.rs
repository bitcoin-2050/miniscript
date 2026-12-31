// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What signatures sign, against answers that others made: 500 transactions from before segwit, the keys of BIP341, and signatures of leaves.
//! The examples of BIP143 are in `signature_hashes.rs`.

#![cfg(feature = "psbt")]

mod support;

use std::collections::BTreeSet;

use bitcoin2050_miniscript::sighash::{SighashType, SignatureHashes, TaprootPlace};
use bitcoin2050_miniscript::spent::{SpentKind, read_input};
use bitcoin2050_primitives::{SerializedAmount, Transaction, TransactionOutput};
use secp256k1::{XOnlyPublicKey, schnorr};
use serde_json::Value;

use support::keys::bytes_of;

const HASHES_BEFORE_SEGWIT: &str = include_str!("data/sighash.json");
const VECTORS_OF_BIP341: &str = include_str!("data/bip341_wallet_vectors.json");
const SIGNATURES_OF_LEAVES: &str = include_str!("data/tapscript_signature_hashes.tsv");

/// The cases of `sighash.json`, without its first line, which names the columns.
const CASES_BEFORE_SEGWIT: usize = 500;
/// The inputs of the transaction of BIP341 that a taproot key signs: seven of its nine.
const KEYS_OF_BIP341: usize = 7;
const SIGNED_LEAVES: usize = 13;
/// `OP_CODESEPARATOR`, which no signature from before segwit signs. No expression has one, so the caller takes it out.
const CODE_SEPARATOR: u8 = 0xab;
/// The bits of a hash type that tell which outputs are signed.
const OUTPUTS_MASK: u32 = 0x1f;
const ONLY_THIS_INPUT: u32 = 0x80;
/// The amount and the length of the script, in an output written in bytes. The scripts of these files are shorter than 253 bytes.
const AMOUNT_BYTES: usize = 8;
const SCRIPT_START: usize = AMOUNT_BYTES + 1;

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn number(value: &Value) -> usize {
    usize::try_from(value.as_u64().unwrap()).unwrap()
}

fn hash_written(digits: &str) -> [u8; 32] {
    bytes_of(digits).try_into().unwrap()
}

/// One signature from before segwit, and what it signs.
struct OldCase {
    transaction: Transaction,
    script_code: Vec<u8>,
    input: usize,
    sighash_type: SighashType,
    hash: [u8; 32],
}

fn cases_before_segwit() -> Vec<OldCase> {
    let rows: Vec<Vec<Value>> = serde_json::from_str(HASHES_BEFORE_SEGWIT).unwrap();
    let cases = rows.iter().filter(|row| row.len() > 1);
    cases.map(|row| old_case(row)).collect()
}

/// The hash is written as those of blocks are: from its last byte to its first.
fn old_case(row: &[Value]) -> OldCase {
    let mut hash = hash_written(text(&row[4]));
    hash.reverse();
    let mut script_code = bytes_of(text(&row[1]));
    script_code.retain(|byte| *byte != CODE_SEPARATOR);
    let written_type = i32::try_from(row[3].as_i64().unwrap()).unwrap();
    OldCase {
        transaction: Transaction::decode_exact(&bytes_of(text(&row[0]))).unwrap(),
        script_code,
        input: number(&row[2]),
        sighash_type: SighashType(written_type.cast_unsigned()),
        hash,
    }
}

/// The transaction of BIP341, which spends seven taproot outputs, one P2PKH and one P2WPKH.
struct Bip341 {
    unsigned: Transaction,
    signed: Transaction,
    spent: Vec<TransactionOutput>,
    keys: Vec<Value>,
}

fn bip341() -> Bip341 {
    let vectors: Value = serde_json::from_str(VECTORS_OF_BIP341).unwrap();
    let case = &vectors["keyPathSpending"][0];
    let read = |digits| Transaction::decode_exact(&bytes_of(text(digits))).unwrap();
    let spent = case["given"]["utxosSpent"].as_array().unwrap();
    let spent = spent.iter().map(|output| TransactionOutput {
        value: SerializedAmount(output["amountSats"].as_i64().unwrap()),
        script_pubkey: bytes_of(text(&output["scriptPubKey"])).into(),
    });
    Bip341 {
        unsigned: read(&case["given"]["rawUnsignedTx"]),
        signed: read(&case["auxiliary"]["fullySignedTx"]),
        spent: spent.collect(),
        keys: case["inputSpending"].as_array().unwrap().clone(),
    }
}

/// The input that a key of BIP341 signs, its hash type, and the hash that it signs.
fn signed_by(key: &Value) -> (usize, SighashType, [u8; 32]) {
    let sighash_type = u32::try_from(number(&key["given"]["hashType"])).unwrap();
    (
        number(&key["given"]["txinIndex"]),
        SighashType(sighash_type),
        hash_written(text(&key["intermediary"]["sigHash"])),
    )
}

/// One signature of a leaf that is one key, and what it signs.
struct SignedLeaf {
    transaction: Transaction,
    input: usize,
    spent: Vec<TransactionOutput>,
    leaf_hash: [u8; 32],
    annex: Option<Vec<u8>>,
    sighash_type: SighashType,
    key: XOnlyPublicKey,
    signature: schnorr::Signature,
    hash: [u8; 32],
}

fn signed_leaves() -> Vec<SignedLeaf> {
    let rows = SIGNATURES_OF_LEAVES.lines();
    let rows = rows.filter(|line| !line.starts_with('#'));
    rows.map(signed_leaf).collect()
}

fn signed_leaf(row: &str) -> SignedLeaf {
    let columns: Vec<&str> = row.split('\t').collect();
    let annex = Some(columns[4]).filter(|annex| *annex != "-");
    SignedLeaf {
        transaction: Transaction::decode_exact(&bytes_of(columns[0])).unwrap(),
        input: columns[1].parse().unwrap(),
        spent: columns[2].split(',').map(output_written).collect(),
        leaf_hash: hash_written(columns[3]),
        annex: annex.map(bytes_of),
        sighash_type: SighashType(columns[5].parse().unwrap()),
        key: XOnlyPublicKey::from_byte_array(hash_written(columns[6])).unwrap(),
        signature: schnorr::Signature::from_byte_array(bytes_of(columns[7]).try_into().unwrap()),
        hash: hash_written(columns[8]),
    }
}

fn output_written(digits: &str) -> TransactionOutput {
    let bytes = bytes_of(digits);
    let amount_sats = i64::from_le_bytes(bytes[..AMOUNT_BYTES].try_into().unwrap());
    assert_eq!(usize::from(bytes[AMOUNT_BYTES]), bytes.len() - SCRIPT_START);
    TransactionOutput {
        value: SerializedAmount(amount_sats),
        script_pubkey: bytes[SCRIPT_START..].to_vec().into(),
    }
}

impl SignedLeaf {
    fn hash_at(&self, place: TaprootPlace, annex: Option<&[u8]>) -> [u8; 32] {
        let hashes = SignatureHashes::new(&self.transaction, self.spent.iter().map(Some).collect());
        let hash = hashes.taproot(self.input, place, annex, self.sighash_type);
        hash.unwrap()
    }

    fn is_signed(&self, hash: &[u8; 32]) -> bool {
        schnorr::verify(&self.signature, hash, &self.key).is_ok()
    }
}

#[test]
fn passing_what_is_signed_before_segwit_is_the_known_hash() {
    let cases = cases_before_segwit();
    for (place, case) in cases.iter().enumerate() {
        let hashes = SignatureHashes::new(&case.transaction, Vec::new());
        let hash = hashes.legacy(case.input, &case.script_code, case.sighash_type);
        assert_eq!(hash, Ok(case.hash), "case {place}");
    }
    assert_eq!(cases.len(), CASES_BEFORE_SEGWIT);
}

#[test]
fn passing_what_the_keys_of_bip341_sign_is_the_known_hash() {
    let payment = bip341();
    let hashes = SignatureHashes::new(&payment.unsigned, payment.spent.iter().map(Some).collect());
    for key in &payment.keys {
        let (input, sighash_type, expected) = signed_by(key);
        let hash = hashes.taproot(input, TaprootPlace::Key, None, sighash_type);
        assert_eq!(hash, Ok(expected), "input {input}");
    }
    assert_eq!(payment.keys.len(), KEYS_OF_BIP341);
}

#[test]
fn passing_what_the_key_of_a_leaf_signs_is_the_known_hash() {
    let leaves = signed_leaves();
    for (place, leaf) in leaves.iter().enumerate() {
        let hash = leaf.hash_at(TaprootPlace::Leaf(leaf.leaf_hash), leaf.annex.as_deref());
        assert_eq!(hash, leaf.hash, "leaf {place}");
        assert!(leaf.is_signed(&hash), "leaf {place}");
    }
    assert_eq!(leaves.len(), SIGNED_LEAVES);
}

/// The signature of a leaf is good neither for the key of the output, nor for another leaf, nor with an annex put in or taken away.
#[test]
fn breaking_the_signature_of_a_leaf_is_wrong_anywhere_else() {
    for leaf in signed_leaves() {
        let own_place = TaprootPlace::Leaf(leaf.leaf_hash);
        let another_annex = match &leaf.annex {
            None => Some(&[0x50][..]),
            Some(_) => None,
        };
        let elsewhere = [
            leaf.hash_at(TaprootPlace::Key, leaf.annex.as_deref()),
            leaf.hash_at(TaprootPlace::Leaf([1; 32]), leaf.annex.as_deref()),
            leaf.hash_at(own_place, another_annex),
        ];
        assert_eq!(elsewhere.map(|hash| leaf.is_signed(&hash)), [false; 3]);
    }
}

/// The scripts of the inputs and the witnesses are not signed: once they are there, the keys of BIP341 sign what they signed.
#[test]
fn neutral_the_signed_transaction_of_bip341_has_the_hashes_of_the_unsigned_one() {
    let payment = bip341();
    assert_ne!(payment.signed, payment.unsigned);
    let hashes = SignatureHashes::new(&payment.signed, payment.spent.iter().map(Some).collect());
    for key in &payment.keys {
        let (input, sighash_type, expected) = signed_by(key);
        let hash = hashes.taproot(input, TaprootPlace::Key, None, sighash_type);
        assert_eq!(hash, Ok(expected), "input {input}");
    }
}

/// The other way: the nine signatures of BIP341's transaction, read where they are, are right. One is from before segwit and one of version 0.
#[test]
fn inverse_the_signatures_of_the_transaction_of_bip341_are_read_and_right() {
    let Bip341 { signed, spent, .. } = bip341();
    let hashes = SignatureHashes::new(&signed, spent.iter().map(Some).collect());
    let mut kinds = Vec::new();
    for (input, output) in spent.iter().enumerate() {
        let spending = read_input(&signed, input, &output.script_pubkey).unwrap();
        let verified = spending.verified_conditions(&hashes, input);
        assert_eq!(verified.map(|met| met.len()), Ok(1), "input {input}");
        kinds.push(spending.kind());
    }
    let count_of = |kind| kinds.iter().filter(|known| **known == kind).count();
    assert_eq!(count_of(SpentKind::TaprootKey), KEYS_OF_BIP341);
    assert_eq!(count_of(SpentKind::PublicKeyHash), 1);
    assert_eq!(count_of(SpentKind::WitnessKeyHash), 1);
    assert_eq!(kinds.len(), signed.inputs.len());
}

/// The known answers reach every part of what is signed: each choice of outputs, with all the inputs and with one, and an input after the first.
#[test]
fn derived_the_known_hashes_cover_every_hash_type() {
    let before_segwit = cases_before_segwit();
    let of_later_inputs = before_segwit.iter().filter(|case| case.input > 0);
    let of_later_inputs: BTreeSet<_> = of_later_inputs
        .map(|case| choice_of(case.sighash_type))
        .collect();
    let mut every_choice = BTreeSet::new();
    for outputs in 1..=3 {
        every_choice.extend([(outputs, false), (outputs, true)]);
    }
    assert!(of_later_inputs.is_superset(&every_choice));

    // Taproot has one type more: everything, without a byte that says so.
    every_choice.insert((0, false));
    let payment = bip341();
    let of_keys = payment.keys.iter().map(|key| choice_of(signed_by(key).1));
    assert_eq!(of_keys.collect::<BTreeSet<_>>(), every_choice);

    let leaves = signed_leaves();
    let of_leaves = leaves.iter().map(|leaf| choice_of(leaf.sighash_type));
    assert_eq!(of_leaves.collect::<BTreeSet<_>>(), every_choice);
    assert!(leaves.iter().any(|leaf| leaf.annex.is_some()));
}

/// Which outputs are signed, and whether one input is signed alone.
fn choice_of(sighash_type: SighashType) -> (u32, bool) {
    let SighashType(bits) = sighash_type;
    (bits & OUTPUTS_MASK, bits & ONLY_THIS_INPUT != 0)
}
