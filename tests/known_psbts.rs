// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The PSBTs that nodes check themselves against: those of the standards, and those that are refused.

#![cfg(feature = "psbt")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

use std::fmt::Write as _;

use std::sync::Arc;

use bitcoin2050_miniscript::psbt::Psbt;
use bitcoin2050_primitives::{Transaction, TransactionEncoding, Witness};
use serde_json::Value;

fn known() -> Value {
    serde_json::from_str(include_str!("data/known_psbts.json")).unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn texts(value: &Value) -> Vec<&str> {
    value.as_array().unwrap().iter().map(text).collect()
}

fn hex(bytes: &[u8]) -> String {
    let mut digits = String::new();
    for byte in bytes {
        write!(digits, "{byte:02x}").unwrap();
    }
    digits
}

#[test]
fn passing_the_psbts_of_the_standards_are_read_and_written_back_the_same() {
    let known = known();
    let valid = texts(&known["valid"]);
    assert_eq!(valid.len(), 48);
    let mut same = 0;
    for text in valid {
        let mut psbt = Psbt::from_base64(text).unwrap_or_else(|error| panic!("{error}: {text}"));
        let written = psbt.to_base64().unwrap();
        let again: Psbt = written.parse().unwrap();
        same += usize::from(written == text);
        for input in &mut psbt.inputs {
            input.previous_transaction = input.previous_transaction.take().map(without_witness);
        }
        assert!(again == psbt, "{text}");
    }
    assert!(same > 30, "{same}");
}

/// The whole transaction that an input spends from is written without its witness: its txid says nothing of it.
fn without_witness(transaction: Arc<Transaction>) -> Arc<Transaction> {
    let mut transaction = Arc::unwrap_or_clone(transaction);
    for input in &mut transaction.inputs {
        input.witness = Witness::default();
    }
    Arc::new(transaction)
}

#[test]
fn passing_the_example_of_the_standard_is_combined_finished_and_extracted() {
    let known = known();
    let combined = &known["combiner"][0];
    let mut parts = texts(&combined["combine"]).into_iter();
    let mut psbt = Psbt::from_base64(parts.next().unwrap()).unwrap();
    for part in parts {
        psbt.combine(&Psbt::from_base64(part).unwrap()).unwrap();
    }
    assert_eq!(psbt.to_base64().unwrap(), text(&combined["result"]));

    let finished = &known["finalizer"][0];
    let mut signed = Psbt::from_base64(text(&finished["finalize"])).unwrap();
    signed.finish().unwrap();
    assert_eq!(signed.to_base64().unwrap(), text(&finished["result"]));

    let extracted = &known["extractor"][0];
    let complete = Psbt::from_base64(text(&extracted["extract"])).unwrap();
    let transaction = complete.extract().unwrap();
    let written = transaction.encode(TransactionEncoding::WithWitness);
    assert_eq!(hex(&written), text(&extracted["result"]));
}

#[test]
fn breaking_the_psbts_that_nodes_refuse_are_refused() {
    let known = known();
    let reasons = include_str!("data/reasons_of_refused_psbts.txt").lines();
    let reasons: Vec<&str> = reasons.filter(|line| !line.starts_with('#')).collect();
    let invalid = texts(&known["invalid"]);
    assert_eq!([invalid.len(), reasons.len()], [63; 2]);
    for (text, reason) in invalid.into_iter().zip(reasons) {
        let error = Psbt::from_base64(text).unwrap_err().to_string();
        assert_eq!(error, reason, "{text}");
    }
    let with_reason = known["invalid_with_msg"].as_array().unwrap();
    assert_eq!(with_reason.len(), 23);
    for row in with_reason {
        let error = Psbt::from_base64(text(&row[0])).unwrap_err().to_string();
        assert!(error.contains(text(&row[1])), "{error}: {row}");
    }
}
