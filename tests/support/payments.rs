// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Payments from descriptors of every kind, for the tests of PSBTs, of plans and of spendings.

use std::sync::Arc;

use bitcoin2050_miniscript::Network;
use bitcoin2050_miniscript::descriptor::display::hex_of;
use bitcoin2050_miniscript::descriptor::{
    ChecksumRequirement, DerivedDescriptor, SigningKeys, parse,
};
use bitcoin2050_miniscript::keys::PrivateKey;
use bitcoin2050_miniscript::keys::extended::{ExtendedPrivateKey, ExtendedPublicKey};
use bitcoin2050_miniscript::psbt::{Psbt, PsbtVersion};
use bitcoin2050_miniscript::spent::SpentKind;
use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};

pub(crate) const PAID_SATS: i64 = 100_000;
pub(crate) const HEIGHT: u32 = 800_000;
pub(crate) const AGE_BLOCKS: u32 = 144;
/// SHA-256 of 32 bytes of 7.
pub(crate) const SECRET: [u8; 32] = [7; 32];
pub(crate) const SECRET_HASH: &str =
    "4bb06f8e4e3a7715d201d573d0aa423762e55dabd61a2c02278fa56cc6d294e0";

pub(crate) fn key(name: u8) -> PrivateKey {
    PrivateKey::from_bytes(&[name; 32], true).unwrap()
}

pub(crate) fn key_text(name: u8) -> String {
    hex_of(&key(name).public_key().to_bytes())
}

/// The extended key whose private key is `key(name)`.
fn extended_key_text(name: u8) -> String {
    let extended = ExtendedPublicKey {
        public_key: key(name).public_key(),
        ..ExtendedPrivateKey::from_seed(&[name; 32])
            .unwrap()
            .to_public()
    };
    extended.encode(Network::MAINNET)
}

/// `text`, where `A` to `F` between angle brackets are public keys, and `a` to `f` extended ones.
pub(crate) fn descriptor(text: &str) -> DerivedDescriptor {
    let mut written = text.replace("<hash>", SECRET_HASH);
    for (name, letter) in (1..).zip("ABCDEF".chars()) {
        written = written.replace(&format!("<{letter}>"), &key_text(name));
        let extended = format!("<{}>", letter.to_ascii_lowercase());
        written = written.replace(&extended, &extended_key_text(name));
    }
    let parsed = parse(&written, Network::MAINNET, ChecksumRequirement::Optional);
    let parsed = parsed.unwrap_or_else(|error| panic!("{written}: {}", error.message));
    parsed.descriptors[0].at(0).unwrap()
}

/// The private keys of these letters.
pub(crate) fn keys(letters: &str) -> SigningKeys {
    let mut keys = SigningKeys::new();
    for letter in letters.bytes() {
        keys.insert(key(letter - b'A' + 1));
    }
    keys
}

pub(crate) fn output(script: Vec<u8>) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(PAID_SATS),
        script_pubkey: script.into(),
    }
}

/// The transaction that pays `descriptors`, one output each.
pub(crate) fn funding(descriptors: &[DerivedDescriptor]) -> Transaction {
    let outputs = descriptors.iter().map(|paid| output(paid.script_pubkey()));
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([9; 32])),
                output_index: 0,
            },
            script_sig: Vec::new(),
            sequence: 0,
            witness: Witness::default(),
        }],
        outputs: outputs.collect(),
        lock_time: 0,
    }
}

/// A PSBT that spends every output of `descriptors`, described.
pub(crate) fn payment(descriptors: &[DerivedDescriptor], version: PsbtVersion) -> Psbt {
    let funding = Arc::new(funding(descriptors));
    let inputs = (0..)
        .zip(descriptors)
        .map(|(output_index, _)| TransactionInput {
            previous_output: OutPoint {
                txid: funding.txid(),
                output_index,
            },
            script_sig: Vec::new(),
            sequence: AGE_BLOCKS,
            witness: Witness::default(),
        });
    let spending = Transaction {
        version: 2,
        inputs: inputs.collect(),
        outputs: vec![output(vec![0x51]), output(vec![0x52])],
        lock_time: HEIGHT,
    };
    let mut psbt = Psbt::from_transaction(&spending, version);
    for (place, descriptor) in descriptors.iter().enumerate() {
        psbt.inputs[place].previous_transaction = Some(Arc::clone(&funding));
        psbt.describe_input(place, descriptor).unwrap();
        let secrets = &mut psbt.inputs[place].preimages.sha256;
        let hash = (0..32).map(|byte| &SECRET_HASH[byte * 2..byte * 2 + 2]);
        let hash = hash.map(|digits| u8::from_str_radix(digits, 16).unwrap());
        secrets.insert(hash.collect(), SECRET.to_vec());
    }
    psbt
}

/// A descriptor, who signs, what it is once spent, and whose signatures are then shown.
pub(crate) const PAYMENTS: [(&str, &str, SpentKind, &str); 19] = [
    ("pk(<A>)", "A", SpentKind::Bare, "A"),
    ("multi(2,<A>,<B>,<C>)", "AC", SpentKind::Bare, "AC"),
    ("pkh(<A>)", "A", SpentKind::PublicKeyHash, "A"),
    ("wpkh(<A>)", "A", SpentKind::WitnessKeyHash, "A"),
    (
        "sh(wpkh(<A>))",
        "A",
        SpentKind::ScriptHashWitnessKeyHash,
        "A",
    ),
    (
        "sh(multi(2,<A>,<B>,<C>))",
        "ABC",
        SpentKind::ScriptHash,
        "AB",
    ),
    (
        "sh(wsh(multi(1,<A>,<B>)))",
        "B",
        SpentKind::ScriptHashWitnessScriptHash,
        "B",
    ),
    (
        "wsh(multi(2,<A>,<B>,<C>))",
        "BC",
        SpentKind::WitnessScriptHash,
        "BC",
    ),
    ("wsh(pkh(<A>))", "A", SpentKind::WitnessScriptHash, "A"),
    (
        "wsh(or_d(pk(<A>),and_v(v:pkh(<B>),older(144))))",
        "A",
        SpentKind::WitnessScriptHash,
        "A",
    ),
    (
        "wsh(or_d(pk(<A>),and_v(v:pkh(<B>),older(144))))",
        "B",
        SpentKind::WitnessScriptHash,
        "B",
    ),
    (
        "wsh(and_v(v:pk(<A>),after(800000)))",
        "A",
        SpentKind::WitnessScriptHash,
        "A",
    ),
    (
        "wsh(and_v(v:pk(<A>),sha256(<hash>)))",
        "A",
        SpentKind::WitnessScriptHash,
        "A",
    ),
    (
        "wsh(thresh(2,pk(<A>),s:pk(<B>),s:pk(<C>)))",
        "AC",
        SpentKind::WitnessScriptHash,
        "AC",
    ),
    ("tr(<A>)", "A", SpentKind::TaprootKey, ""),
    ("tr(<A>,pk(<B>))", "AB", SpentKind::TaprootKey, ""),
    ("tr(<A>,pk(<B>))", "B", SpentKind::TaprootLeaf, "B"),
    (
        "tr(<A>,{pk(<B>),{multi_a(2,<C>,<D>,<E>),and_v(v:pkh(<F>),older(144))}})",
        "CE",
        SpentKind::TaprootLeaf,
        "CE",
    ),
    (
        "tr(<A>,{pk(<B>),{multi_a(2,<C>,<D>,<E>),and_v(v:pkh(<F>),older(144))}})",
        "F",
        SpentKind::TaprootLeaf,
        "F",
    ),
];
