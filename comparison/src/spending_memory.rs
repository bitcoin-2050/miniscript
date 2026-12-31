// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The memory that a plan, a PSBT and what is read of a spending take, here and in the crate that most programs use: for the program that prints
//! it, and for the test that refuses a line where this crate takes as much.
//!
//! Whoever calls [`memory_lines`] has [`dhat::Alloc`] for its allocator, and asks for nothing on another thread meanwhile.

use std::error::Error;
use std::hint::black_box;

use bitcoin2050_miniscript::psbt::Psbt;
use bitcoin2050_miniscript::sighash::{SignatureHashes, TaprootPlace};
use bitcoin2050_miniscript::spent::read_input;
use bitcoin2050_primitives::TransactionEncoding;
use dhat::{HeapStats, Profiler};
use miniscript::bitcoin::secp256k1::Secp256k1;
use miniscript::bitcoin::sighash::{Prevouts, SighashCache};
use miniscript::bitcoin::{self, consensus::deserialize};
use miniscript::interpreter::Interpreter;
use miniscript::psbt::PsbtExt;

use crate::spendings::{UsualSpending, for_theirs, many_inputs, usual_spendings};

const MANY_INPUTS: u32 = 100;

/// What an operation asks of the allocator.
#[derive(Debug, Clone, Copy)]
pub struct Memory {
    /// What its result keeps.
    pub kept_bytes: usize,
    /// The most that it holds at once, its result included.
    pub most_bytes: usize,
}

/// One operation, in both crates.
#[derive(Debug, Clone)]
pub struct MemoryLine {
    /// What is done, and to which output.
    pub operation: String,
    /// In this crate.
    pub ours: Memory,
    /// In the other one.
    pub theirs: Memory,
}

/// Every operation on every usual output, then a payment of a hundred inputs.
///
/// # Errors
///
/// The fixed data does not read, or one of the crates does not finish it.
pub fn memory_lines() -> Result<Vec<MemoryLine>, Box<dyn Error>> {
    let mut lines = Vec::new();
    for spending in usual_spendings()? {
        memory_before_signing(&spending, &mut lines)?;
        memory_to_finish(spending.name, &spending, &mut lines)?;
        memory_to_read(&spending, &mut lines)?;
    }
    let many = many_inputs(MANY_INPUTS)?;
    let name = format!("{MANY_INPUTS} inputs of 2 keys of 3");
    memory_to_finish(&name, &many, &mut lines)?;
    Ok(lines)
}

/// The bytes of a PSBT read and written, what a key signs in it, and the reading of a payment whose signatures are trusted.
///
/// # Errors
///
/// The fixed data does not read, or one of the crates does not finish it.
pub fn memory_of_bytes_and_messages() -> Result<Vec<MemoryLine>, Box<dyn Error>> {
    let mut lines = Vec::new();
    for spending in usual_spendings()? {
        memory_of_psbt(&spending, &mut lines)?;
        memory_to_trust(&spending, &mut lines)?;
    }
    Ok(lines)
}

fn memory_of_psbt(
    spending: &UsualSpending,
    lines: &mut Vec<MemoryLine>,
) -> Result<(), Box<dyn Error>> {
    let name = spending.name;
    let (signed, their_signed) = (&spending.signed, for_theirs(&spending.signed)?);
    let bytes = signed.encode()?;
    lines.push(line(
        format!("{name}: read the PSBT, signed, from its bytes"),
        memory_of(|| Psbt::decode(&bytes)),
        memory_of(|| bitcoin::Psbt::deserialize(&bytes)),
    ));
    lines.push(line(
        format!("{name}: write the PSBT, signed"),
        memory_of(|| signed.encode()),
        memory_of(|| their_signed.serialize()),
    ));
    lines.push(line(
        format!("{name}: what the key signs"),
        memory_of(|| {
            let hashes = signed.hashes().ok()?;
            signed.message(&hashes, 0, TaprootPlace::Key).ok()
        }),
        memory_of(|| {
            let mut cache = SighashCache::new(&their_signed.unsigned_tx);
            their_signed.sighash_msg(0, &mut cache, None).ok()
        }),
    ));
    Ok(())
}

fn memory_to_trust(
    spending: &UsualSpending,
    lines: &mut Vec<MemoryLine>,
) -> Result<(), Box<dyn Error>> {
    let mut psbt = spending.signed.clone();
    psbt.finish()?;
    let transaction = psbt.extract()?;
    let bytes = transaction.encode(TransactionEncoding::WithWitness);
    let their_transaction: bitcoin::Transaction = deserialize(&bytes)?;
    let spent = psbt.inputs.first().and_then(|input| input.spent_output());
    let script = &spent.ok_or("the output is not known")?.script_pubkey;
    let their_script = bitcoin::ScriptBuf::from_bytes(script.to_vec());
    let own = their_transaction.input.first().ok_or("no input")?;
    lines.push(line(
        format!("{}: read the spending, signatures trusted", spending.name),
        memory_of(|| {
            let read = read_input(&transaction, 0, script).ok()?;
            let met_count = read.conditions().ok()?.len();
            Some((read, met_count))
        }),
        memory_of(|| {
            let read = Interpreter::from_txdata(
                &their_script,
                &own.script_sig,
                &own.witness,
                own.sequence,
                their_transaction.lock_time,
            );
            let read = read.ok()?;
            let met_count = read.iter_assume_sigs().flatten().count();
            Some((read, met_count))
        }),
    ));
    Ok(())
}

fn memory_before_signing(
    spending: &UsualSpending,
    lines: &mut Vec<MemoryLine>,
) -> Result<(), Box<dyn Error>> {
    let (name, ours, theirs) = (spending.name, &spending.ours, &spending.theirs);
    lines.push(line(
        format!("{name}: who signs, and what it will weigh"),
        memory_of(|| ours.plan(&spending.our_assets)),
        memory_of(|| theirs.clone().plan(&spending.their_assets).ok()),
    ));
    let (mut psbt, mut their_psbt) = (spending.unsigned.clone(), for_theirs(&spending.unsigned)?);
    lines.push(line(
        format!("{name}: describe the input"),
        memory_of(|| psbt.describe_input(0, ours)),
        memory_of(|| their_psbt.update_input_with_descriptor(0, theirs)),
    ));
    Ok(())
}

fn memory_to_finish(
    name: &str,
    spending: &UsualSpending,
    lines: &mut Vec<MemoryLine>,
) -> Result<(), Box<dyn Error>> {
    let curve = Secp256k1::verification_only();
    let (mut psbt, mut their_psbt) = (spending.signed.clone(), for_theirs(&spending.signed)?);
    lines.push(line(
        format!("{name}: finish, signatures verified"),
        memory_of(|| psbt.finish()),
        memory_of(|| their_psbt.finalize_mut(&curve)),
    ));
    lines.push(line(
        format!("{name}: take the transaction out, signatures verified"),
        memory_of(|| psbt.extract()),
        memory_of(|| their_psbt.extract(&curve)),
    ));
    Ok(())
}

fn memory_to_read(
    spending: &UsualSpending,
    lines: &mut Vec<MemoryLine>,
) -> Result<(), Box<dyn Error>> {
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
    let curve = Secp256k1::verification_only();
    let their_outputs = [&their_spent];
    lines.push(line(
        format!("{}: read the spending, signatures verified", spending.name),
        memory_of(|| {
            let read = read_input(&transaction, 0, &spent.script_pubkey).ok()?;
            let hashes = SignatureHashes::new(&transaction, vec![Some(spent)]);
            let is_right = read.verified_conditions(&hashes, 0).is_ok();
            Some((read, is_right))
        }),
        memory_of(|| {
            let read = Interpreter::from_txdata(
                &their_spent.script_pubkey,
                &own.script_sig,
                &own.witness,
                own.sequence,
                their_transaction.lock_time,
            );
            let read = read.ok()?;
            let prevouts = Prevouts::All(&their_outputs);
            let is_right = read
                .iter(&curve, &their_transaction, 0, &prevouts)
                .all(|one| one.is_ok());
            Some((read, is_right))
        }),
    ));
    Ok(())
}

fn line(operation: String, ours: Memory, theirs: Memory) -> MemoryLine {
    MemoryLine {
        operation,
        ours,
        theirs,
    }
}

fn memory_of<Made>(make: impl FnOnce() -> Made) -> Memory {
    let profiler = Profiler::builder().testing().build();
    let kept = black_box(make());
    let stats = HeapStats::get();
    drop(kept);
    drop(profiler);
    Memory {
        kept_bytes: stats.curr_bytes,
        most_bytes: stats.max_bytes,
    }
}
