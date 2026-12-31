// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Usual outputs, spent: the same descriptors, keys, signatures and PSBTs for both crates.

use std::error::Error;
use std::sync::Arc;

use bitcoin2050_miniscript::descriptor::{
    ChecksumRequirement, DerivedDescriptor, SigningKeys, parse,
};
use bitcoin2050_miniscript::keys::PrivateKey;
use bitcoin2050_miniscript::plan::Assets;
use bitcoin2050_miniscript::psbt::{Psbt, PsbtVersion};
use bitcoin2050_miniscript::{LockTime, Network, Sequence};
use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};
use miniscript::bitcoin::{self, absolute, relative};
use miniscript::{DefiniteDescriptorKey, Descriptor, DescriptorPublicKey, plan};

/// What goes wrong when the fixed data does not read.
pub type Unread = Box<dyn Error>;

/// The age of what is spent: a year of blocks.
const AGE_BLOCKS: u16 = 52_560;
const HEIGHT: u32 = 900_000;
const PAID_SATS: i64 = 100_000;

/// An output that both crates spend, by the same keys.
#[derive(Debug)]
pub struct UsualSpending {
    /// What it is.
    pub name: &'static str,
    /// The descriptor, as this crate reads it.
    pub ours: DerivedDescriptor,
    /// The same for the other crate.
    pub theirs: Descriptor<DefiniteDescriptorKey>,
    /// Who signs, for this crate.
    pub our_assets: Assets,
    /// The same for the other crate.
    pub their_assets: plan::Assets,
    /// The payment that spends it, nothing told yet.
    pub unsigned: Psbt,
    /// The same, told of its descriptor and signed.
    pub signed: Psbt,
}

/// A descriptor whose keys are `K1`, `K2`, and those of them that sign.
struct Written {
    name: &'static str,
    text: String,
    key_count: u16,
    signers: &'static [u16],
}

/// From the most usual outputs to the largest.
fn usual_outputs() -> [Written; 6] {
    let twenty: Vec<String> = (1..=20).map(|number| format!("K{number}")).collect();
    let twenty = twenty.join(",");
    let written = |name, text: &str, key_count, signers| Written {
        name,
        text: text.to_owned(),
        key_count,
        signers,
    };
    [
        written("one key", "wpkh(K1)", 1, &[1]),
        written("2 keys of 3", "wsh(multi(2,K1,K2,K3))", 3, &[1, 3]),
        written(
            "a key, or another after a year",
            "wsh(or_d(pk(K1),and_v(v:pkh(K2),older(52560))))",
            2,
            &[2],
        ),
        written(
            "11 keys of 20",
            &format!("wsh(multi(11,{twenty}))"),
            20,
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11],
        ),
        written("one taproot key", "tr(K1)", 1, &[1]),
        written(
            "a leaf of three",
            "tr(K1,{pk(K2),{and_v(v:pk(K3),older(52560)),multi_a(2,K4,K5,K6)}})",
            6,
            &[4, 6],
        ),
    ]
}

/// The usual outputs, each spent by an input of its own payment.
///
/// # Errors
///
/// The fixed data does not read.
pub fn usual_spendings() -> Result<Vec<UsualSpending>, Unread> {
    usual_outputs()
        .iter()
        .map(|output| spend(output, 1))
        .collect()
}

/// A payment that spends `input_count` outputs of two keys out of three.
///
/// # Errors
///
/// The fixed data does not read.
pub fn many_inputs(input_count: u32) -> Result<UsualSpending, Unread> {
    let [_, two_of_three, ..] = usual_outputs();
    spend(&two_of_three, input_count)
}

/// The PSBT for the other crate.
///
/// # Errors
///
/// One of the two does not write it, or does not read it.
pub fn for_theirs(psbt: &Psbt) -> Result<bitcoin::Psbt, Unread> {
    Ok(bitcoin::Psbt::deserialize(&psbt.encode()?)?)
}

/// The key numbered `number`, from one: its low byte everywhere, and its high byte in one place.
fn private_key(number: u16) -> Result<PrivateKey, Unread> {
    /// Without its highest bit, the first byte keeps every number under the order of the curve.
    const UNDER_THE_ORDER: u8 = 0x7f;
    let [high, low] = number.to_be_bytes();
    let mut secret = [low; 32];
    secret[0] &= UNDER_THE_ORDER;
    secret[1] ^= high;
    Ok(PrivateKey::from_bytes(&secret, true).ok_or("no private key")?)
}

fn key_text(number: u16) -> Result<String, Unread> {
    let public_key = private_key(number)?.public_key().to_bytes();
    let digits = bitcoin2050_primitives::hex::encode(&public_key);
    Ok(format!("[{number:08x}/48h/{number}]{digits}"))
}

/// `text`, where `K1`, `K2` and the others up to `key_count` are written whole.
fn with_whole_keys(text: &str, key_count: u16) -> Result<String, Unread> {
    let mut whole = text.to_owned();
    // From the last to the first: `K1` is in `K11`.
    for number in (1..=key_count).rev() {
        whole = whole.replace(&format!("K{number}"), &key_text(number)?);
    }
    Ok(whole)
}

fn derived(text: &str) -> Result<DerivedDescriptor, Unread> {
    let parsed = parse(text, Network::MAINNET, ChecksumRequirement::Optional);
    let parsed = parsed.map_err(|error| error.message)?;
    Ok(parsed.descriptors.first().ok_or("no descriptor")?.at(0)?)
}

/// A payment that spends `input_count` outputs of `descriptor`, described and signed by `keys`.
fn signed_by(
    descriptor: &DerivedDescriptor,
    keys: &SigningKeys,
    input_count: u32,
) -> Result<Psbt, Unread> {
    let mut signed = payment(descriptor, input_count);
    for place in 0..signed.inputs.len() {
        signed.describe_input(place, descriptor)?;
    }
    signed.sign(keys)?;
    Ok(signed)
}

/// A payment of `input_count` inputs that spend the output of `text`, a descriptor whose keys are written `K1`, `K2` and so on up to
/// `key_count`, signed by the keys that have the numbers of `signers`: for an output that only this crate is asked to describe.
///
/// # Errors
///
/// This crate does not read the descriptor, or does not sign for it.
pub fn signed_payment(
    text: &str,
    key_count: u16,
    signers: &[u16],
    input_count: u32,
) -> Result<Psbt, Unread> {
    let descriptor = derived(&with_whole_keys(text, key_count)?)?;
    let mut keys = SigningKeys::new();
    for number in signers {
        keys.insert(private_key(*number)?);
    }
    signed_by(&descriptor, &keys, input_count)
}

fn spend(output: &Written, input_count: u32) -> Result<UsualSpending, Unread> {
    let text = with_whole_keys(&output.text, output.key_count)?;
    let ours = derived(&text)?;
    let theirs: Descriptor<DefiniteDescriptorKey> = text.parse()?;

    let (mut keys, mut our_assets) = (SigningKeys::new(), Assets::new());
    let mut their_assets = plan::Assets::new();
    for number in output.signers {
        let key = private_key(*number)?;
        let public_key = key.public_key();
        let known = ours.keys().find(|known| *known.public_key() == public_key);
        our_assets = our_assets.with_signer(known.ok_or("no such key")?.origin().clone());
        their_assets = their_assets.add(key_text(*number)?.parse::<DescriptorPublicKey>()?);
        keys.insert(key);
    }
    our_assets = our_assets
        .after(LockTime(HEIGHT))
        .older(Sequence::blocks(AGE_BLOCKS));
    their_assets = their_assets
        .after(absolute::LockTime::from_consensus(HEIGHT))
        .older(relative::LockTime::from_height(AGE_BLOCKS));

    let unsigned = payment(&ours, input_count);
    let signed = signed_by(&ours, &keys, input_count)?;
    Ok(UsualSpending {
        name: output.name,
        ours,
        theirs,
        our_assets,
        their_assets,
        unsigned,
        signed,
    })
}

fn output(script: Vec<u8>, amount_sats: i64) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(amount_sats),
        script_pubkey: script.into(),
    }
}

fn input(previous_output: OutPoint) -> TransactionInput {
    TransactionInput {
        previous_output,
        script_sig: Vec::new(),
        sequence: u32::from(AGE_BLOCKS),
        witness: Witness::default(),
    }
}

/// A PSBT that spends `input_count` outputs of `spent`, all of the same transaction.
fn payment(spent: &DerivedDescriptor, input_count: u32) -> Psbt {
    let first = OutPoint {
        txid: Txid::from_hash(Hash256::from_bytes([9; 32])),
        output_index: 0,
    };
    let outputs = (0..input_count).map(|_| output(spent.script_pubkey(), PAID_SATS));
    let funding = Arc::new(Transaction {
        version: 2,
        inputs: vec![input(first)],
        outputs: outputs.collect(),
        lock_time: 0,
    });
    let txid = funding.txid();
    let inputs = (0..input_count).map(|output_index| input(OutPoint { txid, output_index }));
    let spending = Transaction {
        version: 2,
        inputs: inputs.collect(),
        outputs: vec![output(spent.script_pubkey(), PAID_SATS / 2)],
        lock_time: HEIGHT,
    };
    let mut psbt = Psbt::from_transaction(&spending, PsbtVersion::Zero);
    for own in &mut psbt.inputs {
        own.previous_transaction = Some(Arc::clone(&funding));
    }
    psbt
}
