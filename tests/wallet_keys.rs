// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The key of a wallet by its own text, and as the key of a policy, of an expression and of a descriptor.

#![cfg(all(feature = "descriptors", feature = "policy"))]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

use std::collections::{BTreeSet, HashSet};

use bitcoin2050_miniscript::descriptor::{
    Descriptor, OutputDescriptor, WalletDescriptor, WalletKey,
};
use bitcoin2050_miniscript::keys::extended::ExtendedPrivateKey;
use bitcoin2050_miniscript::policy::Policy;
use bitcoin2050_miniscript::primitives::hex;
use bitcoin2050_miniscript::{KeyNetwork, Network, ScriptContext};

const CONTEXT: ScriptContext = ScriptContext::WitnessV0;

fn master(seed: u8) -> ExtendedPrivateKey {
    ExtendedPrivateKey::from_seed(&[seed; 32]).unwrap()
}

fn extended(seed: u8, network: Network) -> String {
    master(seed).to_public().encode(network)
}

/// The private key of a wallet, alone.
fn wif(seed: u8) -> String {
    master(seed).private_key.to_wif(Network::MAINNET)
}

fn read(text: &str) -> WalletKey {
    text.parse()
        .unwrap_or_else(|error| panic!("{text}: {error}"))
}

/// A key in each of the ways that it is written.
fn every_way() -> Vec<String> {
    let public = master(1).to_public().public_key;
    let own = extended(1, Network::MAINNET);
    let mut uncompressed = vec![4];
    uncompressed.extend(&public.inner().serialize_uncompressed()[1..]);
    vec![
        hex::encode(&public.to_bytes()),
        hex::encode(&public.to_bytes()[1..]),
        hex::encode(&uncompressed),
        format!("[01020304/7]{}", hex::encode(&public.to_bytes())),
        own.clone(),
        format!("[deadbeef/48h/0h]{own}/3/*"),
        format!("[deadbeef/48'/0']{own}/<0;1;9>/*"),
        format!("{}/0/*", extended(1, Network::TESTNET)),
        format!("musig({own},{})/<0;1>/*", extended(2, Network::MAINNET)),
    ]
}

#[test]
fn passing_a_policy_of_wallet_keys_becomes_the_descriptor_of_the_wallet() {
    let key = |seed: u8| format!("{}/<0;1>/*", extended(seed, Network::MAINNET));
    let policy = format!("or(9@pk({}),1@and(pk({}),older(144)))", key(1), key(2));
    let policy = Policy::parse(&policy, |text| text.parse::<WalletKey>().ok()).unwrap();

    let output = OutputDescriptor::wsh(policy.compile(CONTEXT).unwrap()).unwrap();

    let wallet: WalletDescriptor = output.to_string().parse().unwrap();
    assert_eq!(wallet.branches().len(), 2);
    for (place, branch) in wallet.branches().iter().enumerate() {
        let alone = output.map_keys(|own| own.branches()[place].clone());
        let alone = Descriptor::from(alone).at(5).unwrap();
        assert_eq!(branch.at(5).unwrap().script_pubkey(), alone.script_pubkey());
    }
}

#[test]
fn breaking_what_is_no_public_key_is_refused_with_the_reason() {
    let own = extended(1, Network::MAINNET);
    let refusal_of = |text: &str| text.parse::<WalletKey>().unwrap_err().message;

    let private = format!("{}/0/*", master(1).encode(Network::MAINNET));
    for text in [private, wif(1)] {
        let told = refusal_of(&text);
        assert_eq!(told, "a private key is given in the place of a public one");
        assert!(!told.contains(&text));
    }
    assert_eq!(refusal_of(""), "No key provided");
    let changed = format!("{own}x");
    assert_eq!(
        refusal_of(&format!("{changed}/0")),
        format!("key '{changed}' is not valid")
    );
    let not_on_the_curve = "05".repeat(33);
    assert_eq!(
        refusal_of(&not_on_the_curve),
        format!("Pubkey '{not_on_the_curve}' is invalid")
    );
}

/// `h` or `'` is a way to write it, and changes no key.
#[test]
fn neutral_the_marker_of_a_hardened_step_makes_no_other_key() {
    let own = extended(1, Network::MAINNET);
    let one = read(&format!("[deadbeef/48h/0h]{own}/0/*"));
    let other = read(&format!("[deadbeef/48'/0']{own}/0/*"));

    assert_eq!(one, other);
    assert_eq!(HashSet::from([one.clone(), other.clone()]).len(), 1);
    assert_ne!(one.to_string(), other.to_string());
    let twice = format!("and(pk({one}),pk({other}))");
    let twice = Policy::parse_unchecked(&twice, |text| text.parse::<WalletKey>().ok()).unwrap();
    assert!(twice.check_keys().is_err());
}

#[test]
fn inverse_each_way_to_write_a_key_is_read_and_written_back() {
    for text in every_way() {
        let key = read(&text);
        assert_eq!(key.to_string(), text);
        assert_eq!(read(&key.to_string()), key);
        let is_for_tests = text.contains("tpub");
        assert_eq!(key.network() == KeyNetwork::Test, is_for_tests, "{text}");
        let first = WalletKey::from((key.branches()[0].clone(), key.network()));
        assert_eq!(first == key, key.branches().len() == 1, "{text}");
    }
}

/// Keys that differ in one thing only are never taken for each other, and have the same order whatever comes first.
#[test]
#[allow(
    clippy::mutable_key_type,
    reason = "what a key made by several remembers has no part in its order"
)]
fn derived_every_part_of_a_key_tells_it_from_the_others() {
    let (own, other) = (extended(1, Network::MAINNET), extended(2, Network::MAINNET));
    let mut texts = every_way();
    texts.extend([
        format!("[deadbee0/48h/0h]{own}/3/*"),
        format!("[deadbeef/48h/1h]{own}/3/*"),
        format!("[deadbeef/48h/0h]{other}/3/*"),
        format!("[deadbeef/48h/0h]{own}/4/*"),
        format!("[deadbeef/48h/0h]{own}/3"),
        format!("[deadbeef/48h/0h]{own}/3/*h"),
        format!("{own}/0/*"),
    ]);
    let keys: Vec<WalletKey> = texts.iter().map(|text| read(text)).collect();

    let ordered: BTreeSet<&WalletKey> = keys.iter().collect();
    assert_eq!(ordered.len(), keys.len());
    let from_the_last: BTreeSet<&WalletKey> = keys.iter().rev().collect();
    assert_eq!(ordered, from_the_last);
    for (place, key) in keys.iter().enumerate() {
        for (next_place, next) in keys.iter().enumerate() {
            assert_eq!(key == next, place == next_place);
            assert_eq!(key.cmp(next), next.cmp(key).reverse());
        }
    }
}
