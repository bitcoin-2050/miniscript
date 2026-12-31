// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a stranger may give to whoever finishes a PSBT or reads a spending, in three sizes, asked of one crate at a time:
//! `cargo run --release --manifest-path comparison/Cargo.toml --bin hostile_spendings -- <case> <size> <ours|theirs>`.
//!
//! One run is one process: a crate that falls, or that takes all the memory, takes nothing else with it. The line that is printed says how it
//! ended and how long it took; whoever runs it bounds its memory and its time.

use std::error::Error;
use std::hint::black_box;
use std::time::Instant;

use bitcoin2050_miniscript::psbt::Psbt;
use bitcoin2050_miniscript::sighash::SignatureHashes;
use bitcoin2050_miniscript::spent::read_input;
use bitcoin2050_miniscript_comparison::spendings::{
    for_theirs, many_inputs, signed_payment, usual_spendings,
};
use bitcoin2050_primitives::{Transaction, TransactionEncoding, TransactionOutput};
use miniscript::bitcoin::secp256k1::Secp256k1;
use miniscript::bitcoin::sighash::Prevouts;
use miniscript::bitcoin::{self, consensus::deserialize};
use miniscript::interpreter::Interpreter;
use miniscript::psbt::PsbtExt;

type Outcome = Result<(), Box<dyn Error>>;

/// The crate that is asked.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Side {
    Ours,
    Theirs,
}

fn main() -> Outcome {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [case, how_many, crate_name] = arguments.as_slice() else {
        return Err("usage: hostile_spendings <case> <size> <ours|theirs>".into());
    };
    let count: u32 = how_many.parse()?;
    let side = match crate_name.as_str() {
        "ours" => Side::Ours,
        "theirs" => Side::Theirs,
        other => return Err(format!("no crate is called {other}").into()),
    };
    match case.as_str() {
        "many-inputs" => finish_many_inputs(count, side),
        "many-keys" => finish_a_leaf_of_many_keys(count, side),
        "unknown-records" => decode_many_unknown_records(count, side),
        "nested-leaf" => read_a_nested_leaf(count, side),
        other => Err(format!("no case is called {other}").into()),
    }
}

/// Runs `work`, and prints how it ended and the milliseconds that it took.
fn timed<Done, Refused: std::fmt::Debug>(work: impl FnOnce() -> Result<Done, Refused>) {
    let started = Instant::now();
    let done = black_box(work());
    let milliseconds = started.elapsed().as_secs_f64() * 1e3;
    match done {
        Ok(_) => println!("done {milliseconds:.3}"),
        Err(refused) => {
            let reason: String = format!("{refused:?}").chars().take(60).collect();
            println!("refused {milliseconds:.3} {reason}");
        }
    }
}

/// Finishes `signed` and takes its transaction out.
fn finish_and_extract(signed: &Psbt, side: Side) -> Outcome {
    if side == Side::Ours {
        let mut psbt = signed.clone();
        timed(|| psbt.finish().and_then(|()| psbt.extract()));
        return Ok(());
    }
    let curve = Secp256k1::verification_only();
    let mut psbt = for_theirs(signed)?;
    timed(|| {
        let finished = psbt.finalize_mut(&curve);
        finished.map_err(|errors| format!("{errors:?}"))?;
        let extracted = psbt.extract(&curve);
        extracted.map_err(|error| format!("{error:?}"))
    });
    Ok(())
}

/// A payment of many inputs: what all of them sign is hashed once, or once for each.
fn finish_many_inputs(input_count: u32, side: Side) -> Outcome {
    let payment = many_inputs(input_count)?;
    finish_and_extract(&payment.signed, side)
}

/// A leaf that asks for half of many keys, and has their signatures.
fn finish_a_leaf_of_many_keys(key_count: u32, side: Side) -> Outcome {
    let key_count = u16::try_from(key_count)?;
    let in_the_leaf: Vec<u16> = (2..key_count + 2).collect();
    let names: Vec<String> = in_the_leaf
        .iter()
        .map(|number| format!("K{number}"))
        .collect();
    let needed = key_count / 2;
    let text = format!("tr(K1,multi_a({needed},{}))", names.join(","));
    let signers: Vec<u16> = in_the_leaf.into_iter().step_by(2).collect();
    let signed = signed_payment(&text, key_count + 1, &signers, 1)?;
    finish_and_extract(&signed, side)
}

/// An input that holds many records of a kind that nobody knows: they are kept and passed on.
fn decode_many_unknown_records(record_count: u32, side: Side) -> Outcome {
    const UNKNOWN_KIND: u8 = 0xf0;
    let one_key = usual_spendings()?.into_iter().next().ok_or("no spending")?;
    let mut psbt = one_key.signed;
    let input = psbt.inputs.first_mut().ok_or("no input")?;
    for number in 0..record_count {
        let mut key = vec![UNKNOWN_KIND];
        key.extend_from_slice(&number.to_be_bytes());
        input.unknown.insert(key, Vec::new());
    }
    let bytes = psbt.encode()?;
    match side {
        Side::Ours => timed(|| Psbt::decode(&bytes)),
        Side::Theirs => timed(|| bitcoin::Psbt::deserialize(&bytes)),
    }
    Ok(())
}

/// A leaf whose key is under `depth` wrappers, each one operation of the script: spent, then read with its signature verified.
fn read_a_nested_leaf(depth: u32, side: Side) -> Outcome {
    let wrappers = "n".repeat(usize::try_from(depth)?);
    let text = format!("tr(K1,{wrappers}:pk(K2))");
    let mut psbt = signed_payment(&text, 2, &[2], 1)?;
    psbt.finish()?;
    let transaction = psbt.extract()?;
    let spent = psbt.inputs.first().and_then(|input| input.spent_output());
    let spent = spent.ok_or("the output is not known")?;
    match side {
        Side::Ours => timed(|| {
            let read = read_input(&transaction, 0, &spent.script_pubkey);
            let read = read.map_err(|error| error.to_string())?;
            let hashes = SignatureHashes::new(&transaction, vec![Some(spent)]);
            let met = read.verified_conditions(&hashes, 0);
            met.map(|met| met.len())
                .map_err(|refused| refused.to_string())
        }),
        Side::Theirs => read_by_theirs(&transaction, spent)?,
    }
    Ok(())
}

fn read_by_theirs(transaction: &Transaction, spent: &TransactionOutput) -> Outcome {
    let bytes = transaction.encode(TransactionEncoding::WithWitness);
    let their_transaction: bitcoin::Transaction = deserialize(&bytes)?;
    let their_spent = bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(u64::try_from(spent.value.0)?),
        script_pubkey: spent.script_pubkey.to_vec().into(),
    };
    let own = their_transaction.input.first().ok_or("no input")?;
    let curve = Secp256k1::verification_only();
    let their_outputs = [&their_spent];
    timed(|| {
        let read = Interpreter::from_txdata(
            &their_spent.script_pubkey,
            &own.script_sig,
            &own.witness,
            own.sequence,
            their_transaction.lock_time,
        );
        let read = read.map_err(|error| error.to_string())?;
        let prevouts = Prevouts::All(&their_outputs);
        let met = read.iter(&curve, &their_transaction, 0, &prevouts);
        let count = met
            .map(|one| one.map(|_| 1_usize))
            .sum::<Result<usize, _>>();
        count.map_err(|error| error.to_string())
    });
    Ok(())
}
