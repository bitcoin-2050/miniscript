// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The time of everything that is neither a policy nor a payment, here and in the crate that most programs use, on one thread:
//! `cargo run --release --manifest-path comparison/Cargo.toml --bin pieces_times`, three minutes.
//!
//! The descriptors are those of `samples::usual_descriptors`: one key, two keys out of three, a way back in time, and a tree of eight leaves.

#![expect(
    clippy::unwrap_used,
    reason = "a benchmark whose fixed input does not read must stop, not measure nothing"
)]

use std::collections::BTreeMap;
use std::hint::black_box;

use bitcoin2050_miniscript::descriptor::checksum::Checksum;
use bitcoin2050_miniscript::descriptor::taproot::leaf_hash;
use bitcoin2050_miniscript::descriptor::{
    KeyExpression, OutputDescriptor, WalletDescriptor, WalletPolicy, WalletPolicyTemplate,
};
use bitcoin2050_miniscript::keys::extended::ExtendedPrivateKey;
use bitcoin2050_miniscript::{
    Fragment, HiddenKey, Kind, Miniscript, Network, ScriptContext, TextTree, operations_of,
};
use bitcoin2050_miniscript_comparison::alternated::{compare, print_table_header};
use bitcoin2050_miniscript_comparison::samples::{
    Keys, SameNames, TheirNames, Theirs, hash160_of, ours, theirs, usual_descriptors,
    usual_expressions,
};
use bitcoin2050_primitives::hex;
use miniscript::bitcoin::hashes::{Hash as _, hash160};
use miniscript::bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use miniscript::bitcoin::{Network as TheirNetwork, PublicKey, ScriptBuf};
use miniscript::descriptor::WalletPolicy as TheirWalletPolicy;
use miniscript::descriptor::checksum::Engine;
use miniscript::miniscript::types::Type;
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey, Segwitv0, Tap};

const OTHER: &str = "miniscript 13.2.0";
const NETWORK: Network = Network::MAINNET;
const KEY_COUNT: u16 = 1_000;
/// The version of the leaves that hold a script (BIP342).
const TAPSCRIPT_LEAF_VERSION: u8 = 0xc0;

fn main() {
    print_table_header();
    let keys = Keys::new(KEY_COUNT);
    for (name, text) in usual_expressions() {
        times_of_expression(name, &text, &keys);
    }
    for (name, text) in usual_descriptors() {
        times_of_descriptor(name, &text);
        times_of_policy(name, &text);
    }
    times_of_key();
    times_of_type();
    times_of_leaf();
    times_of_private_descriptor();
}

fn times_of_expression(name: &str, text: &str, keys: &Keys) {
    let line = |what: &str| format!("{name}: {what}");
    let read_key = |key: &str| Some(key.to_owned());
    let context = ScriptContext::WitnessV0;
    let our_names = Miniscript::parse(text, context, read_key).unwrap();
    let their_names = text.parse::<TheirNames<Segwitv0>>().unwrap();
    compare(
        &line("check it"),
        || our_names.check().is_ok(),
        OTHER,
        || their_names.sanity_check().is_ok(),
    );
    compare(
        &line("write the text"),
        || our_names.to_string(),
        OTHER,
        || their_names.to_string(),
    );
    compare(
        &line("what spending it costs"),
        || our_names.costs().unwrap(),
        OTHER,
        || {
            (
                their_names.max_satisfaction_size().unwrap(),
                their_names.max_satisfaction_witness_elements().unwrap(),
            )
        },
    );
    compare(
        &line("read the text as a tree"),
        || TextTree::parse(text).unwrap(),
        OTHER,
        || miniscript::expression::Tree::from_str(text).unwrap(),
    );
    compare(
        &line("give it other keys"),
        || our_names.map_keys(String::clone),
        OTHER,
        || their_names.translate_pk(&mut SameNames).unwrap(),
    );
    times_of_script(name, text, keys);
}

/// The same expression with keys of the curve, and its script.
fn times_of_script(name: &str, text: &str, keys: &Keys) {
    let line = |what: &str| format!("{name}: {what}");
    let context = ScriptContext::WitnessV0;
    let (ours, theirs) = (ours(text, keys).unwrap(), theirs(text, keys).unwrap());
    compare(
        &line("look at each key"),
        || ours.keys().len(),
        OTHER,
        || {
            let mut count = 0;
            theirs.for_each_key(|_| {
                count += 1;
                true
            });
            count
        },
    );
    let script = ScriptBuf::from_bytes(ours.to_script(hash160_of).unwrap());
    compare(
        &line("split the script in operations"),
        || operations_of(script.as_bytes()).unwrap(),
        OTHER,
        || miniscript::miniscript::lex::lex(&script).unwrap(),
    );
    let read_bytes = |bytes: &[u8]| PublicKey::from_slice(bytes).ok();
    compare(
        &line("read the script with its keys hidden"),
        || {
            Miniscript::<HiddenKey<PublicKey>>::from_script_with_hidden_keys(
                script.as_bytes(),
                context,
                read_bytes,
            )
            .unwrap()
        },
        OTHER,
        || {
            miniscript::Miniscript::<PublicKey, Segwitv0>::decode_with_ext(
                &script,
                &miniscript::ExtParams::allow_all(),
            )
            .unwrap()
        },
    );
    times_to_reveal(name, &script, &theirs);
}

/// The keys of a script put back in the place of their hashes.
fn times_to_reveal(name: &str, script: &ScriptBuf, theirs: &Theirs) {
    let context = ScriptContext::WitnessV0;
    let read_bytes = |bytes: &[u8]| PublicKey::from_slice(bytes).ok();
    let hidden = Miniscript::<HiddenKey<PublicKey>>::from_script_with_hidden_keys(
        script.as_bytes(),
        context,
        read_bytes,
    )
    .unwrap();
    let their_hidden = miniscript::Miniscript::<PublicKey, Segwitv0>::decode_with_ext(
        script,
        &miniscript::ExtParams::allow_all(),
    )
    .unwrap();
    let key_of_hash: BTreeMap<hash160::Hash, PublicKey> = theirs
        .iter_pk()
        .map(|key| (hash160::Hash::hash(&key.to_bytes()), key))
        .collect();
    compare(
        &format!("{name}: put the keys that are hidden back in"),
        || {
            let key_of = |hash: &[u8; 20]| key_of_hash.get(&hash160::Hash::from_byte_array(*hash));
            hidden.reveal(|hash| key_of(hash).copied()).unwrap()
        },
        OTHER,
        || their_hidden.substitute_raw_pkh(&key_of_hash),
    );
}

/// The type of one part from those of the parts below it.
fn times_of_type() {
    let context = ScriptContext::WitnessV0;
    let kind_of =
        |fragment, parts: &[Kind]| Kind::of_fragment(fragment, 0, parts, context).unwrap();
    let key = kind_of(Fragment::Check, &[kind_of(Fragment::Key, &[])]);
    let verified = kind_of(Fragment::Verify, &[key]);
    let their_key = Type::cast_check(Type::pk_k()).unwrap();
    let their_verified = Type::cast_verify(their_key).unwrap();
    compare(
        "the type of a part",
        || kind_of(Fragment::AndV, black_box(&[verified, key])),
        OTHER,
        || Type::and_v(black_box(their_verified), black_box(their_key)).unwrap(),
    );
}

/// The hash of a leaf, its script written.
fn times_of_leaf() {
    let text = format!("and_v(v:pk({0}),older(144))", "2".repeat(64));
    let context = ScriptContext::Tapscript;
    let ours = Miniscript::parse(&text, context, |key| hex::decode(key).ok()).unwrap();
    let theirs: miniscript::Miniscript<XOnlyPublicKey, Tap> = text.parse().unwrap();
    let hash_of_ours = || {
        let script = ours.to_script(hash160_of).unwrap();
        leaf_hash(TAPSCRIPT_LEAF_VERSION, &script)
    };
    assert_eq!(hash_of_ours(), theirs.leaf_hash().to_byte_array());
    compare("the hash of a leaf", hash_of_ours, OTHER, || {
        theirs.leaf_hash()
    });
}

/// A descriptor with a private key.
fn times_of_private_descriptor() {
    let master = ExtendedPrivateKey::from_seed(&[7; 32]).unwrap();
    let text = format!("wpkh({}/84/0/*)", master.encode(NETWORK));
    let secp = Secp256k1::new();
    compare(
        "read the descriptor of a wallet with its private key",
        || WalletDescriptor::parse(&text, NETWORK).unwrap(),
        OTHER,
        || Descriptor::parse_descriptor(&secp, &text).unwrap(),
    );
    let ours = WalletDescriptor::parse(&text, NETWORK).unwrap();
    let (theirs, their_keys) = Descriptor::parse_descriptor(&secp, &text).unwrap();
    assert_eq!(
        ours.to_private_text(),
        theirs.to_string_with_secret(&their_keys)
    );
    compare(
        "write the descriptor of a wallet with its private key",
        || ours.to_private_text(),
        OTHER,
        || theirs.to_string_with_secret(&their_keys),
    );
}

fn times_of_descriptor(name: &str, text: &str) {
    let line = |what: &str| format!("{name}: {what}");
    let read_key = |key: &str| Some(key.to_owned());
    compare(
        &line("read the descriptor, its keys as they are written"),
        || OutputDescriptor::parse(text, read_key).unwrap(),
        OTHER,
        || text.parse::<Descriptor<String>>().unwrap(),
    );
    compare(
        &line("read the descriptor of a wallet"),
        || WalletDescriptor::parse(text, NETWORK).unwrap(),
        OTHER,
        || {
            text.parse::<Descriptor<DescriptorPublicKey>>()
                .unwrap()
                .into_single_descriptors()
                .unwrap()
        },
    );
    let ours = WalletDescriptor::parse(text, NETWORK).unwrap();
    let theirs = text.parse::<Descriptor<DescriptorPublicKey>>().unwrap();
    compare(
        &line("write the descriptor of a wallet"),
        || ours.to_string(),
        OTHER,
        || theirs.to_string(),
    );
    times_of_positions(name, &ours, &theirs);
    times_of_names(name, text);
}

/// What a wallet gives at a position.
fn times_of_positions(
    name: &str,
    ours: &WalletDescriptor,
    theirs: &Descriptor<DescriptorPublicKey>,
) {
    let line = |what: &str| format!("{name}: {what}");
    let receive = ours.branches().first().unwrap();
    let their_receive = theirs
        .clone()
        .into_single_descriptors()
        .unwrap()
        .swap_remove(0);
    let secp = Secp256k1::verification_only();
    compare(
        &line("the address of a position"),
        || receive.at(7).unwrap().address(NETWORK).unwrap(),
        OTHER,
        || {
            let definite = their_receive.at_derivation_index(7).unwrap();
            let derived = definite.derived_descriptor(&secp);
            derived.address(TheirNetwork::Bitcoin).unwrap().to_string()
        },
    );
    let target = receive.at(9).unwrap().script_pubkey();
    let their_target = ScriptBuf::from_bytes(target.clone());
    compare(
        &line("find a script among ten positions"),
        || ours.find(&target, 0..10).unwrap().unwrap(),
        OTHER,
        || {
            their_receive
                .find_derivation_index_for_spk(&secp, &their_target, 0..10)
                .unwrap()
                .unwrap()
        },
    );
}

/// A descriptor whose keys are texts.
fn times_of_names(name: &str, text: &str) {
    let line = |what: &str| format!("{name}: {what}");
    let named = OutputDescriptor::parse(text, |key| Some(key.to_owned())).unwrap();
    let their_named = text.parse::<Descriptor<String>>().unwrap();
    compare(
        &line("what a spending weighs at most"),
        || named.max_spending_weight().unwrap(),
        OTHER,
        || their_named.max_weight_to_satisfy().unwrap(),
    );
    compare(
        &line("check the descriptor"),
        || named.check().is_ok(),
        OTHER,
        || their_named.sanity_check().is_ok(),
    );
    compare(
        &line("give the descriptor other keys"),
        || named.map_keys(String::clone),
        OTHER,
        || their_named.translate_pk(&mut SameNames).unwrap(),
    );
    compare(
        &line("the checksum of the text"),
        || {
            let mut checksum = Checksum::new();
            checksum.add(text).unwrap();
            checksum.characters()
        },
        OTHER,
        || {
            let mut engine = Engine::new();
            engine.input(text).unwrap();
            engine.checksum_chars()
        },
    );
}

fn times_of_policy(name: &str, text: &str) {
    let parsed = WalletDescriptor::parse(text, NETWORK).unwrap();
    let [receive, change] = parsed.branches() else {
        return;
    };
    let theirs = text.parse::<Descriptor<DescriptorPublicKey>>().unwrap();
    compare(
        &format!("{name}: the wallet policy of a descriptor"),
        || WalletPolicy::from_descriptors(receive, change).unwrap(),
        OTHER,
        || TheirWalletPolicy::from_descriptor(&theirs).unwrap(),
    );
    let policy = WalletPolicy::from_descriptors(receive, change).unwrap();
    let their_policy = TheirWalletPolicy::from_descriptor(&theirs).unwrap();
    compare(
        &format!("{name}: the two descriptors of a wallet policy"),
        || (policy.receive().unwrap(), policy.change().unwrap()),
        OTHER,
        || {
            let descriptor = their_policy.clone().into_descriptor().unwrap();
            descriptor.into_single_descriptors().unwrap()
        },
    );
    let template = policy.template().to_string();
    compare(
        &format!("{name}: read the text of a wallet policy"),
        || WalletPolicyTemplate::parse(&template).unwrap(),
        OTHER,
        || template.parse::<TheirWalletPolicy>().unwrap(),
    );
}

fn times_of_key() {
    let (_, descriptor) = usual_descriptors().swap_remove(0);
    let text = descriptor
        .trim_start_matches("wpkh(")
        .trim_end_matches(')')
        .replace("<0;1>", "0");
    let context = ScriptContext::WitnessV0;
    compare(
        "read an extended key with its origin and its path",
        || KeyExpression::parse(&text, NETWORK, context).unwrap(),
        OTHER,
        || text.parse::<DescriptorPublicKey>().unwrap(),
    );
    let ours = KeyExpression::parse(&text, NETWORK, context)
        .unwrap()
        .keys
        .swap_remove(0);
    let theirs = text.parse::<DescriptorPublicKey>().unwrap();
    compare(
        "write an extended key",
        || ours.to_text(NETWORK),
        OTHER,
        || theirs.to_string(),
    );
    let secp = Secp256k1::verification_only();
    compare(
        "derive an extended key at a position",
        || ours.derive(7, context).unwrap(),
        OTHER,
        || {
            theirs
                .clone()
                .at_derivation_index(7)
                .unwrap()
                .derive_public_key(&secp)
        },
    );
}
