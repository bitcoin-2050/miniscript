// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What is stored as text, and read back; and keys made from the randomness of the system.

#![cfg(all(
    feature = "serde",
    feature = "policy",
    feature = "descriptors",
    feature = "rand"
))]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test code: a failing unwrap or panic is the test failure, with its location"
)]

use std::fmt::Debug;

use bitcoin2050_miniscript::descriptor::{
    OutputDescriptor, WalletDescriptor, WalletKey, WalletPolicyTemplate,
};
use bitcoin2050_miniscript::keys::PrivateKey;
use bitcoin2050_miniscript::keys::extended::ExtendedPrivateKey;
use bitcoin2050_miniscript::policy::{AbstractPolicy, Policy};
use bitcoin2050_miniscript::{Miniscript, Network, serde_texts};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

fn read<Stored: DeserializeOwned>(text: &str) -> Result<Stored, String> {
    serde_json::from_value(text.into()).map_err(|error| error.to_string())
}

fn assert_is_stored_as<Stored>(text: &str)
where
    Stored: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let stored: Stored = read(text).unwrap();
    let written = serde_json::to_value(&stored).unwrap();
    assert_eq!(written, text);
    assert_eq!(serde_json::from_value::<Stored>(written).unwrap(), stored);
}

#[test]
fn passing_each_type_is_its_text_and_comes_back() {
    assert_is_stored_as::<Policy<String>>("or(99@pk(A),1@and(pk(B),older(144)))");
    assert_is_stored_as::<AbstractPolicy<String>>("or(pk(A),and(pk(B),older(144)))");
    assert_is_stored_as::<OutputDescriptor<String>>("wsh(pk(A))#5wp9m2z3");
    assert_is_stored_as::<WalletPolicyTemplate>("tr(@0/**,pk(@1/**))");
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Scripts {
    #[serde(with = "serde_texts::legacy")]
    old: Miniscript<String>,
    #[serde(with = "serde_texts::tapscript")]
    leaf: Miniscript<String>,
}

/// The same text is not an expression everywhere: `multi` has no place in a leaf.
#[test]
fn breaking_what_is_wrong_is_refused_when_it_is_read_back() {
    let text = r#"{"old":"multi(1,A,B)","leaf":"multi_a(1,A,B)"}"#;
    let scripts: Scripts = serde_json::from_str(text).unwrap();
    assert_eq!(serde_json::to_string(&scripts).unwrap(), text);

    let exchanged = r#"{"old":"multi_a(1,A,B)","leaf":"multi(1,A,B)"}"#;
    let refused = serde_json::from_str::<Scripts>(exchanged).unwrap_err();
    assert!(
        refused.to_string().contains("for the other kind of script"),
        "{refused}"
    );
    let anybody = read::<Policy<String>>("older(144)").unwrap_err();
    assert!(anybody.contains("without any signature"), "{anybody}");
    let changed = read::<OutputDescriptor<String>>("wsh(pk(B))#5wp9m2z3").unwrap_err();
    assert!(changed.contains("does not match"), "{changed}");
}

#[test]
fn passing_the_key_of_a_wallet_is_its_text() {
    let master = ExtendedPrivateKey::from_seed(&[7; 32]).unwrap();
    let public = master.to_public().encode(Network::TESTNET);
    let text = format!("[deadbeef/84h]{public}/<0;1>/*");
    assert_is_stored_as::<WalletKey>(&text);
    assert_is_stored_as::<Policy<WalletKey>>(&format!("pk({text})"));

    let private = master.encode(Network::TESTNET);
    let refused = read::<WalletKey>(&private).unwrap_err();
    assert_eq!(
        refused,
        "a private key is given in the place of a public one"
    );
}

/// A wallet that has its private keys is stored without them.
#[test]
fn neutral_a_private_key_is_never_stored() {
    let master = ExtendedPrivateKey::from_seed(&[7; 32]).unwrap();
    let private = format!("wpkh({}/<0;1>/*)", master.encode(Network::MAINNET));
    let wallet: WalletDescriptor = private.parse().unwrap();
    assert!(!wallet.signing_keys().is_empty());

    let stored = serde_json::to_string(&wallet).unwrap();

    assert!(!stored.contains("xprv"), "{stored}");
    let read_back: WalletDescriptor = serde_json::from_str(&stored).unwrap();
    assert_eq!(read_back, wallet.without_private_keys());
}

#[test]
fn derived_two_new_keys_are_never_the_same() {
    let (one, other) = (PrivateKey::random().unwrap(), PrivateKey::random().unwrap());
    assert_ne!(one.secret_bytes(), other.secret_bytes());
    assert!(one.is_compressed());
    let (one_master, other_master) = (
        ExtendedPrivateKey::random().unwrap(),
        ExtendedPrivateKey::random().unwrap(),
    );
    assert_ne!(one_master.to_public(), other_master.to_public());
}

#[test]
fn inverse_a_new_key_is_read_back_from_its_text() {
    let key = PrivateKey::random().unwrap();
    let text = key.to_wif(Network::TESTNET);
    let read_back = PrivateKey::from_wif(&text, Network::TESTNET).unwrap();
    assert_eq!(read_back.public_key(), key.public_key());
}
