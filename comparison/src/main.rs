// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The time to read, to check, to write and to spend the usual expressions, here and in the crate that most programs use, on one thread:
//! `cargo run --release --manifest-path comparison/Cargo.toml`, a minute and a half.
//!
//! Both sides do the same work: the names, the keys and the signatures are of the same types, and the points of the curve are checked by the
//! same library when a script is read.

#![expect(
    clippy::unwrap_used,
    reason = "a benchmark whose fixed input does not read must stop, not measure nothing"
)]

use bitcoin2050_miniscript::{Miniscript, ScriptContext};
use bitcoin2050_miniscript_comparison::alternated::{compare, print_table_header};
use bitcoin2050_miniscript_comparison::samples::{
    Holder, KeyBytes, Keys, TheirNames, Theirs, hash160_of, ours, theirs, usual_expressions,
};
use miniscript::Segwitv0;
use miniscript::bitcoin::{PublicKey, ScriptBuf};

const OTHER: &str = "miniscript 13.2.0";
const KEY_COUNT: u16 = 1_000;
const CONTEXT: ScriptContext = ScriptContext::WitnessV0;

fn main() {
    let keys = Keys::new(KEY_COUNT);
    print_table_header();
    for (name, text) in usual_expressions() {
        time_of_one(name, &text, &keys);
    }
}

fn time_of_one(name: &str, text: &str, keys: &Keys) {
    compare(
        &format!("{name}: read the text and check it"),
        || Miniscript::parse(text, CONTEXT, |key| Some(key.to_owned())).unwrap(),
        OTHER,
        || text.parse::<TheirNames<Segwitv0>>().unwrap(),
    );
    let (ours, theirs) = (ours(text, keys).unwrap(), theirs(text, keys).unwrap());
    compare(
        &format!("{name}: write the script"),
        || ours.to_script(hash160_of).unwrap(),
        OTHER,
        || theirs.encode(),
    );
    let script = ScriptBuf::from_bytes(ours.to_script(hash160_of).unwrap());
    let read_key = |bytes: &[u8]| PublicKey::from_slice(bytes).ok();
    compare(
        &format!("{name}: read the script"),
        || Miniscript::from_script(script.as_bytes(), CONTEXT, read_key, |_| None).unwrap(),
        OTHER,
        || Theirs::decode_consensus(&script).unwrap(),
    );
    let mut holder = Holder::default();
    for key in ours.keys() {
        let KeyBytes(bytes) = key;
        holder.sign_with(PublicKey::from_slice(bytes).unwrap());
    }
    compare(
        &format!("{name}: find the witness"),
        || ours.satisfy(&holder).unwrap(),
        OTHER,
        || theirs.satisfy(&holder).unwrap(),
    );
}
