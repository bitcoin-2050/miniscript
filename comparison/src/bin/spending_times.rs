// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The time to plan a spending, to describe it, to finish it and to read it, here and in the crate that most programs use, on one thread:
//! `cargo run --release --manifest-path comparison/Cargo.toml --bin spending_times`, eight minutes.
//!
//! Both verify the signatures, with the same library, whenever they finish an input, take the transaction out or read it.

use std::error::Error;

use bitcoin2050_miniscript::psbt::Psbt;
use bitcoin2050_miniscript::sighash::{SignatureHashes, TaprootPlace};
use bitcoin2050_miniscript::spent::read_input;
use bitcoin2050_miniscript_comparison::alternated::{compare, print_table_header};
use bitcoin2050_miniscript_comparison::spendings::{
    UsualSpending, for_theirs, many_inputs, usual_spendings,
};
use bitcoin2050_primitives::TransactionEncoding;
use miniscript::bitcoin::secp256k1::Secp256k1;
use miniscript::bitcoin::sighash::{Prevouts, SighashCache};
use miniscript::bitcoin::{self, consensus::deserialize};
use miniscript::interpreter::Interpreter;
use miniscript::psbt::PsbtExt;

const OTHER: &str = "miniscript 13.2.0";
const MANY_INPUTS: u32 = 100;

fn main() -> Result<(), Box<dyn Error>> {
    print_table_header();
    for spending in usual_spendings()? {
        times_before_signing(&spending)?;
        times_to_finish(spending.name, &spending)?;
        times_to_read(&spending)?;
    }
    let many = many_inputs(MANY_INPUTS)?;
    times_to_finish(&format!("{MANY_INPUTS} inputs of 2 keys of 3"), &many)
}

fn times_before_signing(spending: &UsualSpending) -> Result<(), Box<dyn Error>> {
    let (name, ours, theirs) = (spending.name, &spending.ours, &spending.theirs);
    compare(
        &format!("{name}: what it weighs at most"),
        || ours.costs(),
        OTHER,
        || theirs.max_weight_to_satisfy(),
    );
    compare(
        &format!("{name}: who signs, and what it will weigh"),
        || ours.plan(&spending.our_assets).map(|plan| plan.costs()),
        OTHER,
        || {
            let plan = theirs.clone().plan(&spending.their_assets).ok();
            plan.map(|plan| plan.satisfaction_weight())
        },
    );
    let (unsigned, their_unsigned) = (&spending.unsigned, for_theirs(&spending.unsigned)?);
    compare(
        &format!("{name}: describe the input"),
        || {
            let mut psbt = unsigned.clone();
            psbt.describe_input(0, ours).map(|()| psbt)
        },
        OTHER,
        || {
            let mut psbt = their_unsigned.clone();
            psbt.update_input_with_descriptor(0, theirs).map(|()| psbt)
        },
    );
    let (signed, their_signed) = (&spending.signed, for_theirs(&spending.signed)?);
    let bytes = signed.encode()?;
    compare(
        &format!("{name}: read the PSBT, signed, from its bytes"),
        || Psbt::decode(&bytes),
        "bitcoin 0.32",
        || bitcoin::Psbt::deserialize(&bytes),
    );
    compare(
        &format!("{name}: write the PSBT, signed"),
        || signed.encode(),
        "bitcoin 0.32",
        || their_signed.serialize(),
    );
    compare(
        &format!("{name}: what the key signs"),
        || {
            let hashes = signed.hashes().ok()?;
            signed.message(&hashes, 0, TaprootPlace::Key).ok()
        },
        OTHER,
        || {
            let mut cache = SighashCache::new(&their_signed.unsigned_tx);
            their_signed.sighash_msg(0, &mut cache, None).ok()
        },
    );
    Ok(())
}

fn times_to_finish(name: &str, spending: &UsualSpending) -> Result<(), Box<dyn Error>> {
    let curve = Secp256k1::verification_only();
    let (mut finished, mut their_finished) =
        (spending.signed.clone(), for_theirs(&spending.signed)?);
    let (signed, their_signed) = (spending.signed.clone(), their_finished.clone());
    compare(
        &format!("{name}: finish, signatures verified"),
        || {
            let mut psbt = signed.clone();
            psbt.finish().map(|()| psbt)
        },
        OTHER,
        || {
            let mut psbt = their_signed.clone();
            psbt.finalize_mut(&curve).map(|()| psbt)
        },
    );
    finished.finish()?;
    their_finished
        .finalize_mut(&curve)
        .map_err(|errors| format!("{errors:?}"))?;
    compare(
        &format!("{name}: take the transaction out, signatures verified"),
        || finished.extract(),
        OTHER,
        || their_finished.extract(&curve),
    );
    Ok(())
}

fn times_to_read(spending: &UsualSpending) -> Result<(), Box<dyn Error>> {
    let name = spending.name;
    let mut psbt = spending.signed.clone();
    psbt.finish()?;
    let transaction = psbt.extract()?;
    let bytes = transaction.encode(TransactionEncoding::WithWitness);
    let their_transaction: bitcoin::Transaction = deserialize(&bytes)?;
    let spent = psbt.inputs.first().and_then(|input| input.spent_output());
    let spent = spent.ok_or("the output is not known")?;
    let their_spent = bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(u64::try_from(spent.value.0)?),
        script_pubkey: spent.script_pubkey.to_vec().into(),
    };
    let own = their_transaction.input.first().ok_or("no input")?;
    // Made once, outside the time that is measured: this crate has none to make.
    let curve = Secp256k1::verification_only();
    let read_theirs = || {
        Interpreter::from_txdata(
            &their_spent.script_pubkey,
            &own.script_sig,
            &own.witness,
            own.sequence,
            their_transaction.lock_time,
        )
    };
    compare(
        &format!("{name}: read the spending, signatures verified"),
        || {
            let read = read_input(&transaction, 0, &spent.script_pubkey).ok()?;
            let hashes = SignatureHashes::new(&transaction, vec![Some(spent)]);
            read.verified_conditions(&hashes, 0)
                .map(|met| met.len())
                .ok()
        },
        OTHER,
        || {
            let read = read_theirs().ok()?;
            let outputs = [&their_spent];
            let prevouts = Prevouts::All(&outputs);
            let met = read.iter(&curve, &their_transaction, 0, &prevouts);
            met.map(|one| one.map(|_| 1_usize))
                .sum::<Result<usize, _>>()
                .ok()
        },
    );
    compare(
        &format!("{name}: read the spending, signatures trusted"),
        || {
            let read = read_input(&transaction, 0, &spent.script_pubkey).ok()?;
            read.conditions().map(|met| met.len()).ok()
        },
        OTHER,
        || {
            let read = read_theirs().ok()?;
            let met = read.iter_assume_sigs();
            met.map(|one| one.map(|_| 1_usize))
                .sum::<Result<usize, _>>()
                .ok()
        },
    );
    Ok(())
}
