// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! An arbitrary output script and an arbitrary transaction that spends it: reading how never panics, and a descriptor that is written of it makes
//! this output and no other.
//!
//! The first byte is the input, the next two the length of the output script; the script follows, then the transaction.

#![no_main]
#![expect(
    clippy::expect_used,
    reason = "a broken promise must stop the fuzzer, which keeps the input"
)]

use bitcoin2050_miniscript::Network;
use bitcoin2050_miniscript::descriptor::{ChecksumRequirement, parse};
use bitcoin2050_miniscript::sighash::SignatureHashes;
use bitcoin2050_miniscript::spent::{Spending, read_input};
use bitcoin2050_primitives::{SerializedAmount, Transaction, TransactionOutput};
use libfuzzer_sys::fuzz_target;

const AMOUNT_SATS: i64 = 100_000;

struct Spent<'bytes> {
    input: usize,
    output_script: &'bytes [u8],
    transaction: Transaction,
}

fn read_bytes(bytes: &[u8]) -> Option<Spent<'_>> {
    let (input, rest) = bytes.split_first()?;
    let (script_length, rest) = rest.split_first_chunk()?;
    let script_length = usize::from(u16::from_le_bytes(*script_length));
    let (output_script, transaction) = rest.split_at_checked(script_length)?;
    Some(Spent {
        input: usize::from(*input),
        output_script,
        transaction: Transaction::decode_exact(transaction).ok()?,
    })
}

/// A text that is refused is one of an expression that no wallet should make: the network takes more scripts than that.
fn check_descriptor(spending: &Spending<'_>, output_script: &[u8]) {
    let Some(text) = spending.descriptor_text() else {
        return;
    };
    let Ok(parsed) = parse(&text, Network::MAINNET, ChecksumRequirement::Optional) else {
        return;
    };
    let descriptor = parsed.descriptors.first().expect("it was read");
    let (expanded, _cache) = descriptor
        .expand(0, None, None)
        .expect("all of its keys are there");
    let mut scripts = expanded.script_pubkeys.iter();
    assert!(scripts.any(|script| script == output_script), "{text}");
}

fuzz_target!(|bytes: &[u8]| {
    let Some(spent) = read_bytes(bytes) else {
        return;
    };
    let Ok(spending) = read_input(&spent.transaction, spent.input, spent.output_script) else {
        return;
    };
    let output = TransactionOutput {
        value: SerializedAmount(AMOUNT_SATS),
        script_pubkey: spent.output_script.to_vec().into(),
    };
    let every_input = vec![Some(&output); spent.transaction.inputs.len()];
    let hashes = SignatureHashes::new(&spent.transaction, every_input);
    let verified = spending.verified_conditions(&hashes, spent.input);
    // What is met with its signatures verified is met without looking at them.
    assert!(verified.is_err() || spending.conditions().is_ok());
    check_descriptor(&spending, spent.output_script);
});
