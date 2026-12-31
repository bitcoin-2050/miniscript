// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The memory of everything that is neither a policy nor a payment, here and in the crate that most programs use:
//! `cargo run --release --manifest-path comparison/Cargo.toml --bin pieces_memory`, a second.
//!
//! What is kept is what the result holds once the work is done, the result itself included; the peak is the most that was held meanwhile, with what the
//! work reads: nobody writes the text of an expression without the expression.

#![expect(
    clippy::unwrap_used,
    reason = "a measure whose fixed input does not read must stop, not measure nothing"
)]

use std::hint::black_box;

use bitcoin2050_miniscript::descriptor::{
    KeyExpression, OutputDescriptor, WalletDescriptor, WalletPolicy, WalletPolicyTemplate,
};
use bitcoin2050_miniscript::{
    HiddenKey, Miniscript, Network, ScriptContext, TextTree, operations_of,
};
use bitcoin2050_miniscript_comparison::samples::{
    Keys, TheirNames, hash160_of, ours, theirs, usual_descriptors, usual_expressions,
};
use dhat::{Alloc, HeapStats, Profiler};
use miniscript::bitcoin::secp256k1::Secp256k1;
use miniscript::bitcoin::{PublicKey, ScriptBuf};
use miniscript::descriptor::WalletPolicy as TheirWalletPolicy;
use miniscript::{Descriptor, DescriptorPublicKey, Segwitv0};

#[global_allocator]
static ALLOCATOR: Alloc = Alloc;

const NETWORK: Network = Network::MAINNET;
const KEY_COUNT: u16 = 1_000;

fn main() {
    println!("| Operation | Kept, this crate | Other | Peak, this crate | Other |");
    println!("| --- | ---: | ---: | ---: | ---: |");
    let keys = Keys::new(KEY_COUNT);
    for (name, text) in usual_expressions() {
        memory_of_expression(name, &text, &keys);
    }
    for (name, text) in usual_descriptors() {
        memory_of_descriptor(name, &text);
    }
}

/// The bytes that each crate holds.
#[derive(Clone, Copy)]
struct Held {
    ours: usize,
    theirs: usize,
}

/// The work reads a text or a script, that belongs to the caller on both sides.
const NOTHING: Held = Held { ours: 0, theirs: 0 };

/// The bytes that what `make` gives keeps, itself included, and the most that were held while it was made.
fn bytes_of<Made>(make: impl FnOnce() -> Made) -> (usize, usize) {
    let profiler = Profiler::builder().testing().build();
    let kept = black_box(make());
    let stats = HeapStats::get();
    drop(kept);
    drop(profiler);
    let own_bytes = size_of::<Made>();
    (stats.curr_bytes + own_bytes, stats.max_bytes + own_bytes)
}

/// Prints a line, and gives what is kept. `read` is what the work reads.
fn line<Ours, Theirs>(
    what: &str,
    read: Held,
    ours: impl FnOnce() -> Ours,
    theirs: impl FnOnce() -> Theirs,
) -> Held {
    let (our_kept, our_peak) = bytes_of(ours);
    let (their_kept, their_peak) = bytes_of(theirs);
    let our_peak = our_peak + read.ours;
    let their_peak = their_peak + read.theirs;
    println!("| {what} | {our_kept} | {their_kept} | {our_peak} | {their_peak} |");
    Held {
        ours: our_kept,
        theirs: their_kept,
    }
}

fn memory_of_expression(name: &str, text: &str, keys: &Keys) {
    let context = ScriptContext::WitnessV0;
    let read = || Miniscript::parse(text, context, |key| Some(key.to_owned())).unwrap();
    let their_read = || text.parse::<TheirNames<Segwitv0>>().unwrap();
    let names = line(&format!("{name}: read the text"), NOTHING, read, their_read);
    let (our_names, their_names) = (read(), their_read());
    line(
        &format!("{name}: check it"),
        names,
        || our_names.check().is_ok(),
        || their_names.sanity_check().is_ok(),
    );
    line(
        &format!("{name}: write the text"),
        names,
        || our_names.to_string(),
        || their_names.to_string(),
    );
    line(
        &format!("{name}: what it costs"),
        names,
        || our_names.costs(),
        || their_names.max_satisfaction_size(),
    );
    line(
        &format!("{name}: read the text as a tree"),
        NOTHING,
        || TextTree::parse(text).unwrap(),
        || miniscript::expression::Tree::from_str(text).unwrap(),
    );
    memory_of_script(name, text, keys);
}

/// The same expression with keys of the curve, and its script.
fn memory_of_script(name: &str, text: &str, keys: &Keys) {
    let context = ScriptContext::WitnessV0;
    let with_keys = Held {
        ours: bytes_of(|| ours(text, keys).unwrap()).0,
        theirs: bytes_of(|| theirs(text, keys).unwrap()).0,
    };
    let (ours, theirs) = (ours(text, keys).unwrap(), theirs(text, keys).unwrap());
    line(
        &format!("{name}: write the script"),
        with_keys,
        || ours.to_script(hash160_of),
        || theirs.encode(),
    );
    let script = ScriptBuf::from_bytes(ours.to_script(hash160_of).unwrap());
    line(
        &format!("{name}: split the script in operations"),
        NOTHING,
        || operations_of(script.as_bytes()).unwrap(),
        || miniscript::miniscript::lex::lex(&script).unwrap(),
    );
    let read_bytes = |bytes: &[u8]| PublicKey::from_slice(bytes).ok();
    line(
        &format!("{name}: read the script"),
        NOTHING,
        || {
            Miniscript::<HiddenKey<PublicKey>>::from_script_with_hidden_keys(
                script.as_bytes(),
                context,
                read_bytes,
            )
            .unwrap()
        },
        || {
            miniscript::Miniscript::<PublicKey, Segwitv0>::decode_with_ext(
                &script,
                &miniscript::ExtParams::allow_all(),
            )
            .unwrap()
        },
    );
}

fn memory_of_descriptor(name: &str, text: &str) {
    line(
        &format!("{name}: read the descriptor, its keys as they are written"),
        NOTHING,
        || OutputDescriptor::parse(text, |key| Some(key.to_owned())).unwrap(),
        || text.parse::<Descriptor<String>>().unwrap(),
    );
    let read = || WalletDescriptor::parse(text, NETWORK).unwrap();
    let their_read = || text.parse::<Descriptor<DescriptorPublicKey>>().unwrap();
    let wallet = line(
        &format!("{name}: read the descriptor of a wallet"),
        NOTHING,
        read,
        || their_read().into_single_descriptors().unwrap(),
    );
    let (ours, theirs) = (read(), their_read());
    line(
        &format!("{name}: write the descriptor of a wallet"),
        wallet,
        || ours.to_string(),
        || theirs.to_string(),
    );
    memory_of_branches(name, wallet, &ours, &theirs);
    memory_of_key(text);
}

/// What a wallet gives at a position, and its policy.
fn memory_of_branches(
    name: &str,
    wallet: Held,
    ours: &WalletDescriptor,
    theirs: &Descriptor<DescriptorPublicKey>,
) {
    let [receive, change] = ours.branches() else {
        return;
    };
    let their_receive = theirs
        .clone()
        .into_single_descriptors()
        .unwrap()
        .swap_remove(0);
    let one_branch = Held {
        ours: bytes_of(|| receive.clone()).0,
        theirs: bytes_of(|| {
            let text = theirs.to_string();
            let read: Descriptor<DescriptorPublicKey> = text.parse().unwrap();
            read.into_single_descriptors().unwrap().swap_remove(0)
        })
        .0,
    };
    let secp = Secp256k1::verification_only();
    line(
        &format!("{name}: the script of a position"),
        one_branch,
        || receive.at(7).unwrap().script_pubkey(),
        || {
            their_receive
                .at_derivation_index(7)
                .unwrap()
                .derived_descriptor(&secp)
                .script_pubkey()
        },
    );
    line(
        &format!("{name}: the wallet policy of a descriptor"),
        wallet,
        || WalletPolicy::from_descriptors(receive, change).unwrap(),
        || TheirWalletPolicy::from_descriptor(theirs).unwrap(),
    );
    let template = WalletPolicy::from_descriptors(receive, change)
        .unwrap()
        .template()
        .to_string();
    line(
        &format!("{name}: read the text of a wallet policy"),
        NOTHING,
        || WalletPolicyTemplate::parse(&template).unwrap(),
        || template.parse::<TheirWalletPolicy>().unwrap(),
    );
}

/// The key of a descriptor that has one only.
fn memory_of_key(text: &str) {
    let key = text
        .trim_start_matches("wpkh(")
        .trim_end_matches(')')
        .replace("<0;1>", "0");
    let read = || KeyExpression::parse(&key, NETWORK, ScriptContext::WitnessV0);
    if read().is_ok() {
        line(
            "read an extended key with its origin and its path",
            NOTHING,
            || read().unwrap(),
            || key.parse::<DescriptorPublicKey>().unwrap(),
        );
    }
}
