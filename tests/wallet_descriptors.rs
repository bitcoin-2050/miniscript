// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The descriptor of a wallet as one text, its keys by themselves, and its checksum.

#![cfg(feature = "descriptors")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

use bitcoin2050_miniscript::descriptor::checksum::{Checksum, InvalidCharacter, verify_checksum};
use bitcoin2050_miniscript::descriptor::expand::ExpandError;
use bitcoin2050_miniscript::descriptor::{KeyExpression, KeyOrigin, WalletDescriptor};
use bitcoin2050_miniscript::keys::extended::ExtendedPrivateKey;
use bitcoin2050_miniscript::keys::path::KeyPath;
use bitcoin2050_miniscript::{Network, ScriptContext};

const NETWORK: Network = Network::MAINNET;
const CONTEXT: ScriptContext = ScriptContext::WitnessV0;

fn master(seed: u8) -> ExtendedPrivateKey {
    ExtendedPrivateKey::from_seed(&[seed; 32]).unwrap()
}

fn public_text(seed: u8, network: Network) -> String {
    master(seed).to_public().encode(network)
}

fn read(text: &str) -> WalletDescriptor {
    text.parse()
        .unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn key(text: &str) -> KeyExpression {
    let read = KeyExpression::parse(text, NETWORK, CONTEXT).unwrap();
    assert_eq!(read.keys.len(), 1);
    read.keys.into_iter().next().unwrap()
}

#[test]
fn passing_a_text_of_several_paths_is_as_many_descriptors() {
    let (alice, bob) = (public_text(1, NETWORK), public_text(2, NETWORK));
    let wallet = read(&format!("wsh(sortedmulti(2,{alice}/<0;1;7>/*,{bob}/3/*))"));
    let alone: Vec<WalletDescriptor> = [0, 1, 7]
        .map(|step| read(&format!("wsh(sortedmulti(2,{alice}/{step}/*,{bob}/3/*))")))
        .to_vec();

    assert_eq!(wallet.branches().len(), 3);
    for (branch, other) in wallet.branches().iter().zip(&alone) {
        assert_eq!(branch.at(4).unwrap(), other.branches()[0].at(4).unwrap());
    }
}

#[test]
fn passing_the_output_of_a_wallet_is_found_with_its_position() {
    let wallet = read(&format!("wpkh({}/<0;1>/*)", public_text(1, NETWORK)));
    let change = wallet.branches()[1].at(17).unwrap().script_pubkey();

    assert_eq!(wallet.find(&change, 0..50).unwrap(), Some((1, 17)));
    assert_eq!(wallet.find(&change, 0..17).unwrap(), None);
    let of_another = read(&format!("wpkh({}/<0;1>/*)", public_text(2, NETWORK)));
    assert_eq!(of_another.find(&change, 0..50).unwrap(), None);
}

/// Without any range, one position is enough, however many are asked for.
#[test]
fn neutral_a_wallet_of_one_address_is_looked_at_once() {
    let wallet = read(&format!("wpkh({}/5)", public_text(1, NETWORK)));
    let output = wallet.branches()[0].at(0).unwrap().script_pubkey();
    assert_eq!(wallet.find(&output, 9..10).unwrap(), Some((0, 0)));
    assert_eq!(wallet.find(&[], 0..u32::MAX).unwrap(), None);
}

#[test]
fn breaking_hardened_steps_need_their_private_key() {
    let private = master(1).encode(NETWORK);
    let with_private = read(&format!("wpkh({private}/84h/<0;1>/*h)"));
    let output = &with_private.branches()[0];
    let output = output
        .at_with(3, Some(with_private.signing_keys()))
        .unwrap();
    assert_eq!(
        with_private.find(&output.script_pubkey(), 0..5).unwrap(),
        Some((0, 3))
    );

    let to_give_away = with_private.without_private_keys();
    let refused = to_give_away.find(&output.script_pubkey(), 0..5);
    assert!(
        matches!(refused, Err(ExpandError::PrivateKeyNeeded)),
        "{refused:?}"
    );
}

/// The chain is told by the keys; a wallet of one chain is not read for another.
#[test]
fn breaking_keys_of_another_chain_are_no_keys() {
    let for_tests = format!("wpkh({}/*)", public_text(1, Network::TESTNET));
    assert_eq!(read(&for_tests).network(), Network::TESTNET);
    assert_eq!(
        read(&format!("wpkh({}/*)", public_text(1, NETWORK))).network(),
        NETWORK
    );
    let refused = WalletDescriptor::parse(&for_tests, NETWORK).unwrap_err();
    assert!(refused.to_string().contains("is not valid"), "{refused}");
    let of_the_main_chain = public_text(1, NETWORK);
    let mixed = format!(
        "wsh(multi(1,{of_the_main_chain},{}))",
        public_text(1, Network::TESTNET)
    );
    assert_eq!(
        mixed.parse::<WalletDescriptor>().unwrap_err().message,
        format!("Multi: key '{of_the_main_chain}' is not valid")
    );
}

#[test]
fn inverse_a_wallet_is_written_as_it_was_read() {
    let (alice, bob) = (public_text(1, NETWORK), public_text(2, NETWORK));
    let private = master(3).encode(NETWORK);
    for body in [
        format!("wpkh([deadbeef/84'/0']{alice}/<0;1>/*)"),
        format!("wpkh([deadbeef/84h/0h]{alice}/<0;1;2>/9/*)"),
        format!("wsh(or_d(pk({alice}/<0;1>/*),and_v(v:pk({bob}/<2;3>/*),older(65535))))"),
        format!(
            "tr({alice}/<0;1>/*,{{pk({bob}/<0;1>/*),sortedmulti_a(1,{bob}/<4;5>/*,{alice}/7/*)}})"
        ),
        format!("tr(musig({alice},{bob})/<0;1>/*)"),
        format!("rawtr({alice}/<0;1>/*)"),
        format!("combo({alice}/<0;1>/*)"),
        "addr(1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2)".to_owned(),
    ] {
        let wallet = read(&body);
        assert_eq!(format!("{wallet:#}"), body);
        assert_eq!(read(&wallet.to_string()), wallet);
    }
    let body = format!("wpkh({private}/84h/<0;1>/*h)");
    let wallet = read(&body);
    let (without_checksum, _) = wallet
        .to_private_text()
        .rsplit_once('#')
        .map(|(start, end)| (start.to_owned(), end.to_owned()))
        .unwrap();
    assert_eq!(without_checksum, body);
    assert!(!wallet.to_string().contains("xprv"));
}

#[test]
fn passing_a_key_is_read_derived_and_written_by_itself() {
    let text = format!("[deadbeef/84'/0']{}/1/*", public_text(1, NETWORK));
    let ranged = key(&text);

    assert_eq!(ranged.to_text(NETWORK), text);
    assert_eq!(ranged.master_fingerprint(), Some([0xde, 0xad, 0xbe, 0xef]));
    assert_eq!(ranged.full_path().to_string(), "84'/0'/1");
    let at_six = ranged.derive(6, CONTEXT).unwrap();
    assert_eq!(at_six.origin().path.to_string(), "84'/0'/1/6");
    assert_eq!(ranged.at(6).derive(0, CONTEXT).unwrap(), at_six);
    assert_eq!(ranged.at(6).to_text(NETWORK), text.replace('*', "6"));
}

/// Where a key comes from tells which position of which key it is, and nothing when it comes from elsewhere.
#[test]
fn inverse_the_position_of_a_key_is_found_from_its_origin() {
    let text = format!("[deadbeef/84'/0']{}", public_text(1, NETWORK));
    let ranged = key(&format!("{text}/1/*"));
    let origin = |fingerprint: [u8; 4], path: &str| KeyOrigin {
        fingerprint,
        path: path.parse::<KeyPath>().unwrap(),
    };
    let known = [0xde, 0xad, 0xbe, 0xef];

    let derived = ranged.derive(12, CONTEXT).unwrap();
    assert_eq!(ranged.position_of(derived.origin()), Some(12));
    assert_eq!(ranged.position_of(&origin([0; 4], "84'/0'/1/12")), None);
    for elsewhere in [
        "84'/0'/1",
        "84'/0'/2/12",
        "84'/0'/1/12'",
        "84'/0'/1/12/0",
        "84/0'/1/12",
    ] {
        assert_eq!(
            ranged.position_of(&origin(known, elsewhere)),
            None,
            "{elsewhere}"
        );
    }
    let fixed = key(&format!("{text}/1"));
    assert_eq!(fixed.position_of(&origin(known, "84'/0'/1")), Some(0));
    assert_eq!(fixed.position_of(&origin(known, "84'/0'/1/0")), None);
}

#[test]
fn neutral_a_public_key_has_no_private_text() {
    let private = master(1);
    let read = KeyExpression::parse(
        &format!("{}/0/*", private.encode(NETWORK)),
        NETWORK,
        CONTEXT,
    )
    .unwrap();
    let private_text = format!("{}/0/*", private.encode(NETWORK));
    assert_eq!(
        read.keys[0].to_private_text(&read.signing_keys, NETWORK),
        Some(private_text)
    );
    let of_another = key(&public_text(2, NETWORK));
    assert_eq!(
        of_another.to_private_text(&read.signing_keys, NETWORK),
        None
    );
}

/// The vectors of BIP380.
#[test]
fn derived_the_checksum_finds_a_changed_character() {
    let text = "raw(deadbeef)#89f8spxm";
    assert_eq!(verify_checksum(text), Ok("raw(deadbeef)"));
    assert_eq!(verify_checksum("raw(deadbeef)"), Ok("raw(deadbeef)"));
    for wrong in [
        "raw(deadbeef)#",
        "raw(deadbeef)#89f8spxmx",
        "raw(deadbeef)#89f8spx",
        "raw(dedbeef)#89f8spxm",
        "raw(deadbeef)##9f8spxm",
        "raw(Ü)#00000000",
    ] {
        assert!(verify_checksum(wrong).is_err(), "{wrong}");
    }
    let mut checksum = Checksum::new();
    assert_eq!(checksum.add("raw(é)"), Err(InvalidCharacter('é')));
}
