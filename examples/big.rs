// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! One text that the caller gives, asked for all that the crate does: read as a descriptor, as a policy and as a PSBT.
//!
//! It is the program to weigh, with the tools that measure a program and cannot measure a library: nothing is known before it runs, so
//! nothing of the crate is left out of it. A text is seldom all three at once: what it is not is told, and the program goes on.
//!
//! `cargo run --example big -- 'or(pk(<key>),and(pk(<key>),older(144)))'`

use std::collections::BTreeMap;
use std::error::Error;

use bitcoin2050_miniscript::Network;
use bitcoin2050_miniscript::descriptor::{
    ChecksumRequirement, DerivedDescriptor, OutputDescriptor, parse,
};
use bitcoin2050_miniscript::policy::{OutputTarget, Policy};
use bitcoin2050_miniscript::psbt::Psbt;
use bitcoin2050_primitives::{TransactionEncoding, hex};

/// The answer to one question, or why the text has none.
type Answer = Result<String, Box<dyn Error>>;

/// What a question is called, and what answers it.
type Question = (&'static str, fn(&str) -> Answer);

/// What is asked of the text, one after the other.
pub(crate) const QUESTIONS: [Question; 7] = [
    ("a descriptor, whatever its keys", descriptor_with_names),
    ("its first output", first_output),
    ("its private keys", private_key_count),
    ("its witness when nobody signs", unsigned_witness),
    ("a policy, in a script", policy_in_a_script),
    ("a policy, in a taproot output", policy_in_a_tree),
    ("a PSBT, and its payment", payment_of_the_psbt),
];

/// The x coordinate of a point whose private key nobody knows (BIP341): the internal key of a policy in which no key spends alone.
pub(crate) const NOBODY: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";

/// The descriptor as it is written again, what kind of output it is, and what is wrong with it.
fn descriptor_with_names(text: &str) -> Answer {
    let descriptor = OutputDescriptor::parse(text, |name| Some(name.to_owned()))?;
    let kind = descriptor.output_type();
    let flaw = descriptor.check().err();
    Ok(format!("{descriptor} {kind:?} {flaw:?} {descriptor:?}"))
}

/// The first output of a descriptor whose keys are real ones.
fn first_derived(text: &str) -> Result<DerivedDescriptor, Box<dyn Error>> {
    let parsed = parse(text, Network::MAINNET, ChecksumRequirement::Optional)?;
    let descriptor = parsed.descriptors.first().ok_or("no descriptor")?;
    Ok(descriptor.at(0)?)
}

/// The script of an output, then its address.
fn script_and_address(output: &DerivedDescriptor) -> Answer {
    let address = output.address(Network::MAINNET).ok_or("no address")?;
    Ok(format!(
        "{} {address}",
        hex::encode(&output.script_pubkey())
    ))
}

fn first_output(text: &str) -> Answer {
    script_and_address(&first_derived(text)?)
}

/// How many private keys the descriptor is written with: they are never shown.
fn private_key_count(text: &str) -> Answer {
    let parsed = parse(text, Network::MAINNET, ChecksumRequirement::Optional)?;
    Ok(format!("{} {:?}", parsed.keys.len(), parsed.keys))
}

/// The witness of the first output without any signature: there is one when a lock or a secret is enough.
fn unsigned_witness(text: &str) -> Answer {
    let nobody_signed: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let scripts = first_derived(text)?.satisfy(&nobody_signed)?;
    Ok(format!("{scripts:?}"))
}

/// The descriptor of the policy in a P2WSH output, what it asks for, its script and its address.
fn policy_in_a_script(text: &str) -> Answer {
    let policy = Policy::parse(text, |name| Some(name.to_owned()))?;
    let descriptor = policy.compile_to_descriptor(OutputTarget::WitnessScriptHash)?;
    let asked = descriptor.lift().map_err(|(_leaf, insane)| insane)?;
    let output = script_and_address(&first_derived(&descriptor.to_string())?)?;
    Ok(format!("{descriptor} {asked} {output}"))
}

/// The descriptor of the policy in a taproot output, its script and its address.
fn policy_in_a_tree(text: &str) -> Answer {
    let policy = Policy::parse(text, |name| Some(name.to_owned()))?;
    let tree = policy.compile_taproot(Some(NOBODY.to_owned()))?;
    let descriptor = tree.into_descriptor();
    let output = script_and_address(&first_derived(&descriptor.to_string())?)?;
    Ok(format!("{descriptor} {output}"))
}

/// The transaction of a PSBT that has all its signatures.
fn payment_of_the_psbt(text: &str) -> Answer {
    let mut psbt: Psbt = text.parse()?;
    psbt.finish()?;
    let payment = psbt.extract()?;
    Ok(hex::encode(
        &payment.encode(TransactionEncoding::WithWitness),
    ))
}

fn main() -> Result<(), Box<dyn Error>> {
    let text = std::env::args().nth(1).ok_or("give a text to read")?;
    for (question, answer_of) in QUESTIONS {
        match answer_of(&text) {
            Ok(answer) => println!("{question}: {answer}"),
            Err(refusal) => println!("{question}: no, {refusal}"),
        }
    }
    Ok(())
}
