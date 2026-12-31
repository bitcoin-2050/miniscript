// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The types of the `bitcoin` crate, that a program has already: they become those of this crate, and come back.

#![cfg(all(feature = "bitcoin", feature = "psbt"))]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

#[path = "support/payments.rs"]
#[allow(
    dead_code,
    reason = "shared by several files of tests, none of which uses it all"
)]
mod payments;

use std::fmt::Debug;
use std::str::FromStr;

use bitcoin2050_miniscript::bitcoin::absolute::LockTime as TheirLockTime;
use bitcoin2050_miniscript::bitcoin::bip32::{
    ChildNumber as TheirChildNumber, DerivationPath, Fingerprint, Xpriv, Xpub,
};
use bitcoin2050_miniscript::bitcoin::secp256k1::Secp256k1;
use bitcoin2050_miniscript::bitcoin::{
    self, Amount, Network as TheirNetwork, NetworkKind, ScriptBuf, TxOut, Witness,
};
use bitcoin2050_miniscript::bitcoin_types::{
    ConversionError, read_output, read_transaction, write_output, write_transaction,
};
use bitcoin2050_miniscript::descriptor::{KeyOrigin, SigningKeys, WalletDescriptor};
use bitcoin2050_miniscript::keys::extended::{ExtendedPrivateKey, ExtendedPublicKey};
use bitcoin2050_miniscript::keys::path::{ChildNumber, KeyPath};
use bitcoin2050_miniscript::keys::{PrivateKey, PublicKey};
use bitcoin2050_miniscript::primitives::TransactionEncoding;
use bitcoin2050_miniscript::psbt::{Psbt, PsbtVersion};
use bitcoin2050_miniscript::sighash::SignatureHashes;
use bitcoin2050_miniscript::spent::read_input;
use bitcoin2050_miniscript::{FinalScripts, KeyNetwork, LockTime, Network, Sequence};

const BOTH: [NetworkKind; 2] = [NetworkKind::Main, NetworkKind::Test];
const ACCOUNT: &str = "48'/1'/0'/2'";
const DEEP: &str = "0/2147483647/7'/1";

fn their_master(seed: u8, kind: NetworkKind) -> Xpriv {
    Xpriv::new_master(kind, &[seed; 32]).unwrap()
}

/// The same value by both ways: there and back.
fn assert_comes_back<Theirs, Ours>(theirs: Theirs)
where
    Theirs: Copy + PartialEq + Debug + From<Ours>,
    Ours: From<Theirs>,
{
    assert_eq!(Theirs::from(Ours::from(theirs)), theirs);
}

/// A program that keeps its keys, its payment and its transaction in the types of the other crate has it signed here.
#[test]
fn passing_a_payment_of_the_other_crate_is_signed_and_goes_back() {
    let secp = Secp256k1::new();
    let master = their_master(3, NetworkKind::Test);
    let account = DerivationPath::from_str(ACCOUNT).unwrap();
    let signer = master.derive_priv(&secp, &account).unwrap();
    let public = Xpub::from_priv(&secp, &signer);
    let origin = format!("[{}/48h/1h/0h/2h]", master.fingerprint(&secp));
    for text in [
        format!("wpkh({origin}{public}/0/*)"),
        format!("sh(wsh(pk({origin}{public}/0/*)))"),
        format!("tr({origin}{public}/0/*)"),
    ] {
        let wallet: WalletDescriptor = text.parse().unwrap();
        let output = wallet.branches()[0].at(5).unwrap();
        let described = payments::payment(&[output], PsbtVersion::Zero);
        let theirs = bitcoin::Psbt::try_from(&described).unwrap();

        let mut ours = Psbt::try_from(&theirs).unwrap();
        assert_eq!(ours, described);
        let mut keys = SigningKeys::new();
        keys.insert(ExtendedPrivateKey::try_from(&master).unwrap().private_key);
        let steps = KeyPath::from(&account).joined(&KeyPath::from_steps(vec![
            ChildNumber::normal(0),
            ChildNumber::normal(5),
        ]));
        let own = ExtendedPrivateKey::try_from(&master).unwrap();
        keys.insert(own.derive_path(steps.steps()).unwrap().private_key);
        assert_eq!(ours.sign(&keys), Ok(1), "{text}");
        ours.finish().unwrap();

        let paid = write_transaction(&ours.extract().unwrap()).unwrap();
        let finished = bitcoin::Psbt::try_from(&ours).unwrap();
        assert_eq!(finished.extract_tx_unchecked_fee_rate(), paid, "{text}");

        let paid = read_transaction(&paid).unwrap();
        let spent = write_output(described.inputs[0].spent_output().unwrap()).unwrap();
        let spent = read_output(&spent).unwrap();
        let spending = read_input(&paid, 0, &spent.script_pubkey).unwrap();
        let hashes = SignatureHashes::new(&paid, vec![Some(&spent)]);
        assert!(spending.verified_conditions(&hashes, 0).is_ok(), "{text}");
    }
}

#[test]
fn breaking_what_the_other_crate_does_not_have_is_refused_and_named() {
    let second_version = payments::payment(&[payments::descriptor("wpkh(<A>)")], PsbtVersion::Two);
    let refused = bitcoin::Psbt::try_from(&second_version).unwrap_err();
    assert_eq!(refused.converted, "a PSBT");
    assert!(refused.to_string().starts_with("a PSBT is refused: "));

    // A key that says it is a master key and has a parent: BIP32 has none.
    let mut public = Xpub::from_priv(&Secp256k1::new(), &their_master(1, NetworkKind::Main));
    public.parent_fingerprint = Fingerprint::from([1; 4]);
    let expected = ConversionError {
        converted: "an extended key",
        reason: "its bytes are those of no key".to_owned(),
    };
    assert_eq!(ExtendedPublicKey::try_from(&public), Err(expected.clone()));
    let mut private = their_master(1, NetworkKind::Main);
    private.child_number = TheirChildNumber::from(1);
    assert_eq!(ExtendedPrivateKey::try_from(&private), Err(expected));

    let below_zero = payments::output(vec![]);
    let below_zero = bitcoin2050_miniscript::primitives::TransactionOutput {
        value: bitcoin2050_miniscript::primitives::SerializedAmount(-1),
        ..below_zero
    };
    assert_eq!(
        write_output(&below_zero).unwrap_err().converted,
        "an output"
    );
    let too_much = TxOut {
        value: Amount::from_sat(u64::MAX),
        script_pubkey: ScriptBuf::new(),
    };
    assert_eq!(read_output(&too_much).unwrap_err().converted, "an output");
}

/// What a key signs does not depend on the chain that its text names, and the chains whose texts are the same are one.
#[test]
fn neutral_the_chain_of_a_key_changes_no_key() {
    let [main, test] = BOTH.map(|kind| their_master(9, kind));
    let [own, own_of_test] = [&main, &test].map(|key| ExtendedPrivateKey::try_from(key).unwrap());
    assert_eq!(own, own_of_test);
    assert_eq!(own.to_bitcoin(KeyNetwork::Main).unwrap(), main);
    assert_eq!(own.to_bitcoin(KeyNetwork::Test).unwrap(), test);

    assert_eq!(Network::from(TheirNetwork::Bitcoin), Network::MAINNET);
    assert_eq!(Network::from(TheirNetwork::Regtest), Network::REGTEST);
    for same in [
        TheirNetwork::Testnet,
        TheirNetwork::Testnet4,
        TheirNetwork::Signet,
    ] {
        assert_eq!(Network::from(same), Network::TESTNET);
    }
}

#[test]
fn inverse_every_value_comes_back_as_it_was() {
    let secp = Secp256k1::new();
    let deep = DerivationPath::from_str(DEEP).unwrap();
    for (seed, kind) in (1..=20_u8).zip(BOTH.into_iter().cycle()) {
        let network = KeyNetwork::from(kind);
        assert_eq!(NetworkKind::from(network), kind);
        let private = their_master(seed, kind).derive_priv(&secp, &deep).unwrap();
        let own_private = ExtendedPrivateKey::try_from(&private).unwrap();
        assert_eq!(own_private.to_bitcoin(network).unwrap(), private);
        let public = Xpub::from_priv(&secp, &private);
        let own_public = ExtendedPublicKey::try_from(&public).unwrap();
        assert_eq!(own_public.to_bitcoin(network).unwrap(), public);

        for compressed in [true, false] {
            let alone = bitcoin::PrivateKey {
                compressed,
                ..private.to_priv()
            };
            let own_alone = PrivateKey::try_from(&alone).unwrap();
            assert_eq!(own_alone.to_bitcoin(network).unwrap(), alone);
            let shown = alone.public_key(&secp);
            let own_shown = PublicKey::try_from(&shown).unwrap();
            assert_eq!(own_shown.is_compressed(), compressed);
            assert_eq!(bitcoin::PublicKey::try_from(&own_shown).unwrap(), shown);
        }
    }

    let origin = (Fingerprint::from([1, 2, 3, 4]), deep.clone());
    let own = KeyOrigin::from(&origin);
    assert_eq!(own.path.to_string(), DEEP);
    assert_eq!(<(Fingerprint, DerivationPath)>::from(&own), origin);
    assert_eq!(DerivationPath::from(&KeyPath::from(&deep)), deep);
    for value in [0, 1, 144, 499_999_999, 500_000_000, 0x0040_0001, u32::MAX] {
        assert_comes_back::<TheirChildNumber, ChildNumber>(value.into());
        assert_comes_back::<TheirLockTime, LockTime>(TheirLockTime::from_consensus(value));
        assert_comes_back::<bitcoin::Sequence, Sequence>(bitcoin::Sequence(value));
        assert_eq!(Sequence::from(bitcoin::Sequence(value)), Sequence(value));
    }
}

/// The same bytes, the same identifier and the same keys further down.
#[test]
fn derived_what_follows_from_a_value_is_the_same_on_both_sides() {
    let secp = Secp256k1::new();
    let account = DerivationPath::from_str(ACCOUNT).unwrap();
    let master = their_master(4, NetworkKind::Main);
    let own = ExtendedPrivateKey::try_from(&master).unwrap();
    let child = own.derive_path(KeyPath::from(&account).steps()).unwrap();
    let their_child = master.derive_priv(&secp, &account).unwrap();
    assert_eq!(child.to_bitcoin(KeyNetwork::Main).unwrap(), their_child);

    let transaction = payments::funding(&[
        payments::descriptor("wpkh(<A>)"),
        payments::descriptor("tr(<B>)"),
    ]);
    let theirs = write_transaction(&transaction).unwrap();
    assert_eq!(
        theirs.compute_txid().to_string(),
        transaction.txid().to_string()
    );
    assert_eq!(read_transaction(&theirs).unwrap(), transaction);
    assert_eq!(
        bitcoin::consensus::serialize(&theirs),
        transaction.encode(TransactionEncoding::WithWitness)
    );
    for (output, their_output) in transaction.outputs.iter().zip(&theirs.output) {
        assert_eq!(&write_output(output).unwrap(), their_output);
        assert_eq!(&read_output(their_output).unwrap(), output);
    }

    let scripts = FinalScripts {
        script_sig: vec![1, 2],
        witness: vec![vec![], vec![3; 80]],
    };
    let (script_sig, witness): (ScriptBuf, Witness) = (&scripts).into();
    assert_eq!(script_sig.into_bytes(), scripts.script_sig);
    assert_eq!(witness.to_vec(), scripts.witness);
}
