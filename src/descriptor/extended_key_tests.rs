// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The texts of extended keys in a descriptor: each one is undone from Base58 once, whether it is of a public key, of a private key or of neither.

use std::format;
use std::string::{String, ToString};
use std::vec::Vec;

use bitcoin2050_primitives::address::encode_base58_check_bytes;

use crate::descriptor::KeyExpression;
use crate::descriptor::parse::{ChecksumRequirement, ParsedDescriptors, parse};
use crate::keys::PUBLIC_KEYS_COMPUTED;
use crate::keys::extended::{ExtendedPrivateKey, KEY_TEXTS_UNDONE};
use crate::{Network, ScriptContext};

const NETWORK: Network = Network::MAINNET;
/// What starts an extended public key and an extended private key of the main chain (BIP32).
const PUBLIC_VERSION: [u8; 4] = [0x04, 0x88, 0xb2, 0x1e];
const PRIVATE_VERSION: [u8; 4] = [0x04, 0x88, 0xad, 0xe4];
/// What starts an extended public key of a single-signature witness wallet, as some wallets write it: no descriptor has it.
const WALLET_VERSION: [u8; 4] = [0x04, 0xb2, 0x47, 0x46];

/// The key of a wallet whose seed is `number`.
fn wallet_key(number: u8) -> ExtendedPrivateKey {
    ExtendedPrivateKey::from_seed(&[number; 32]).unwrap()
}

fn public_text(number: u8) -> String {
    wallet_key(number).to_public().encode(NETWORK)
}

fn private_text(number: u8) -> String {
    wallet_key(number).encode(NETWORK)
}

/// The serialization of the public key of a wallet, after `version`.
fn public_bytes_after(version: [u8; 4], number: u8) -> Vec<u8> {
    let mut bytes = version.to_vec();
    bytes.extend(wallet_key(number).to_public().to_unversioned_bytes());
    bytes
}

fn read(text: &str) -> Result<ParsedDescriptors, String> {
    parse(text, NETWORK, ChecksumRequirement::Optional).map_err(|error| error.message)
}

fn without_checksum(text: &str) -> &str {
    text.split('#').next().unwrap()
}

/// What `work` gives, and how many texts of extended keys it undoes.
fn counted<Answer>(work: impl FnOnce() -> Answer) -> (Answer, usize) {
    let before = KEY_TEXTS_UNDONE.get();
    let answer = work();
    (answer, KEY_TEXTS_UNDONE.get() - before)
}

#[test]
fn passing_an_extended_public_key_is_undone_once() {
    let public = public_text(1);
    for key in [
        public.clone(),
        format!("{public}/0/*"),
        format!("[deadbeef/84'/0'/0']{public}/<0;1>/*"),
    ] {
        let (parsed, undone) =
            counted(|| KeyExpression::parse(&key, NETWORK, ScriptContext::WitnessV0));

        assert!(parsed.unwrap().signing_keys.is_empty(), "{key}");
        assert_eq!(undone, 1, "{key}");
    }
}

#[test]
fn breaking_a_text_that_is_of_no_key_of_this_chain_is_refused_by_name_after_one_reading() {
    let mut private_without_its_marker = wallet_key(1).to_public().to_unversioned_bytes();
    private_without_its_marker.splice(..0, PRIVATE_VERSION);
    let mut short = public_bytes_after(PUBLIC_VERSION, 1);
    short.pop();
    let mut last_changed = public_text(1);
    let last = last_changed.pop().unwrap();
    last_changed.push(if last == '2' { '3' } else { '2' });
    let refused = [
        encode_base58_check_bytes(&public_bytes_after(WALLET_VERSION, 1)),
        wallet_key(1).to_public().encode(Network::TESTNET),
        wallet_key(1).encode(Network::TESTNET),
        encode_base58_check_bytes(&private_without_its_marker),
        encode_base58_check_bytes(&short),
        last_changed,
        "xpub0".to_string(),
    ];

    for key in refused {
        let (verdict, undone) = counted(|| read(&format!("wpkh({key}/0/*)")).map(|_| ()));

        assert_eq!(verdict, Err(format!("wpkh(): key '{key}' is not valid")));
        assert_eq!(undone, 1, "{key}");
    }
}

#[test]
fn neutral_a_private_key_gives_the_descriptor_of_its_public_key_and_is_kept() {
    let (private, public) = (private_text(2), public_text(2));

    let (with_private, undone) = counted(|| read(&format!("wpkh({private}/0/*)")).unwrap());

    assert_eq!(undone, 1);
    assert_eq!(
        with_private.descriptors,
        read(&format!("wpkh({public}/0/*)")).unwrap().descriptors
    );
    assert!(!with_private.keys.is_empty());
}

/// The public key of a private one takes longer to work out than all the rest of the text.
#[test]
fn derived_the_public_key_of_a_private_one_is_worked_out_once() {
    let wif = wallet_key(5).private_key.to_wif(NETWORK);
    for text in [
        format!("wpkh({}/0/*)", private_text(5)),
        format!("wpkh({wif})"),
    ] {
        let before = PUBLIC_KEYS_COMPUTED.get();

        let parsed = read(&text).unwrap();

        assert_eq!(PUBLIC_KEYS_COMPUTED.get() - before, 1, "{text}");
        let public = wallet_key(5).private_key.public_key();
        assert!(parsed.keys.get(&public.key_id()).is_some());
    }
}

#[test]
fn inverse_both_kinds_of_keys_are_written_as_they_were_read() {
    let text = format!(
        "wsh(multi(2,{}/0/*,{}/1/*))",
        private_text(3),
        private_text(4)
    );
    let public = format!(
        "wsh(multi(2,{}/0/*,{}/1/*))",
        public_text(3),
        public_text(4)
    );

    let parsed = read(&text).unwrap();
    let descriptor = &parsed.descriptors[0];

    let (private_again, is_whole) = descriptor.to_private_string(&parsed.keys, NETWORK);
    assert!(is_whole);
    assert_eq!(without_checksum(&private_again), text);
    assert_eq!(
        without_checksum(&descriptor.to_string_public(NETWORK)),
        public
    );
}

#[test]
fn derived_the_texts_that_are_undone_are_as_many_as_the_keys() {
    for count in 1..=20_u8 {
        let keys: Vec<String> = (1..=count)
            .map(|number| {
                let is_private = number % 3 == 0;
                let key = if is_private {
                    private_text(number)
                } else {
                    public_text(number)
                };
                format!("{key}/0/*")
            })
            .collect();
        let text = format!("wsh(multi(1,{}))", keys.join(","));

        let (parsed, undone) = counted(|| read(&text));

        assert_eq!(parsed.map(|_| ()), Ok(()));
        assert_eq!(undone, usize::from(count));
    }
}
