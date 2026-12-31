// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Descriptors whose keys are of any type, put together or read.

#![cfg(feature = "descriptors")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test code: a failing unwrap or panic is the test failure, with its location"
)]

mod support;

use bitcoin2050_miniscript::descriptor::{
    ChecksumRequirement, DerivedDescriptor, DerivedKey, InnerScript, KeyOrigin, OutputDescriptor,
    OutputError, OutputType, parse,
};
use bitcoin2050_miniscript::keys::path::KeyPath;
use bitcoin2050_miniscript::keys::{PrivateKey, PublicKey};
use bitcoin2050_miniscript::{
    Allowed, Error, Flaw, KeyLengthError, Miniscript, Network, ScriptContext,
};
use support::random::Random;

fn named(text: &str) -> Result<OutputDescriptor<String>, OutputError> {
    OutputDescriptor::parse(text, |name| Some(name.to_owned()))
}

fn pk(context: ScriptContext, name: &str) -> Miniscript<String> {
    Miniscript::pk(context, name.to_owned())
}

/// The public key of the number `secret`.
fn key_of(secret: u8, is_compressed: bool) -> PublicKey {
    let private = PrivateKey::from_bytes(&[secret; 32], is_compressed).unwrap();
    private.public_key()
}

fn derived_key(public_key: PublicKey, context: ScriptContext) -> DerivedKey {
    let fingerprint = public_key.key_id().fingerprint();
    let path = KeyPath::empty();
    DerivedKey::new(public_key, KeyOrigin { fingerprint, path }, context)
}

#[test]
fn passing_what_is_put_together_is_what_is_read() {
    let name = || "A".to_owned();
    let made = [
        (OutputDescriptor::pk(name()), "pk(A)"),
        (OutputDescriptor::pkh(name()), "pkh(A)"),
        (OutputDescriptor::wpkh(name()), "wpkh(A)"),
        (OutputDescriptor::sh_wpkh(name()), "sh(wpkh(A))"),
        (
            OutputDescriptor::sh(pk(ScriptContext::Legacy, "A")).unwrap(),
            "sh(pk(A))",
        ),
        (
            OutputDescriptor::wsh(pk(ScriptContext::WitnessV0, "A")).unwrap(),
            "wsh(pk(A))",
        ),
        (
            OutputDescriptor::sh_wsh(pk(ScriptContext::WitnessV0, "A")).unwrap(),
            "sh(wsh(pk(A)))",
        ),
        (
            OutputDescriptor::tr(name(), Vec::<(u8, Miniscript<String>)>::new()).unwrap(),
            "tr(A)",
        ),
        (
            OutputDescriptor::tr(name(), vec![(0, pk(ScriptContext::Tapscript, "B"))]).unwrap(),
            "tr(A,pk(B))",
        ),
    ];
    for (descriptor, text) in made {
        assert_eq!(format!("{descriptor:#}"), text);
        assert_eq!(named(text).unwrap(), descriptor);
        assert_eq!(named(&descriptor.to_string()).unwrap(), descriptor);
    }
}

#[test]
fn breaking_each_wrong_text_is_refused_for_what_it_is() {
    assert_eq!(named("wsh(pk(A"), Err(OutputError::Brackets));
    assert_eq!(named("tr(A,{pk(B)})"), Err(OutputError::Brackets));
    assert_eq!(named("tr(A,{pk(B),pk(C)}}"), Err(OutputError::Brackets));
    assert_eq!(named("wpkh()"), Err(OutputError::UnknownKey(String::new())));
    assert_eq!(named("wsh(sortedpk(A))"), Err(OutputError::SortedAlone));
    let Err(OutputError::Script { script, error }) = named("wsh(or_i(pk(A),1))") else {
        panic!("anybody can spend it")
    };
    assert_eq!(script, "or_i(pk(A),1)");
    assert!(matches!(error, Error::Insane(insane) if insane.flaw == Flaw::NoSignature));
    let Err(OutputError::Checksum(told)) = named("wsh(pk(A))#aaaaaaaa") else {
        panic!("this checksum is that of another text")
    };
    assert!(
        told.to_string()
            .starts_with("Provided checksum 'aaaaaaaa' does not match")
    );
}

#[test]
fn breaking_a_script_made_for_another_output_is_refused() {
    let in_a_leaf = || pk(ScriptContext::Tapscript, "A");
    let refused = Err(OutputError::OtherContext);
    assert_eq!(OutputDescriptor::wsh(in_a_leaf()), refused);
    assert_eq!(OutputDescriptor::sh(in_a_leaf()), refused);
    assert_eq!(OutputDescriptor::bare(in_a_leaf()), refused);
    let leaves = vec![(0, pk(ScriptContext::WitnessV0, "A"))];
    assert_eq!(OutputDescriptor::tr("B".to_owned(), leaves), refused);
}

/// A key made for a leaf has 32 bytes: no other script takes it.
#[test]
fn breaking_a_key_made_for_another_script_makes_no_output() {
    let of_a_leaf = derived_key(key_of(1, true), ScriptContext::Tapscript);
    let script = Miniscript::pk(ScriptContext::WitnessV0, of_a_leaf);
    let output = OutputDescriptor::wsh(script).unwrap();
    let refused = DerivedDescriptor::new(output).unwrap_err();
    let error = KeyLengthError {
        position: 0,
        length: 32,
    };
    assert_eq!(refused.to_string(), error.to_string());
}

#[test]
fn breaking_depths_that_make_no_tree_are_refused() {
    let made = |depths: &[u8]| {
        let leaves = depths
            .iter()
            .map(|depth| (*depth, pk(ScriptContext::Tapscript, "A")));
        OutputDescriptor::tr("B".to_owned(), leaves.collect()).map(|_| ())
    };
    for tree in [
        &[0][..],
        &[1, 1],
        &[1, 2, 2],
        &[2, 2, 1],
        &[2, 2, 2, 2],
        &[1, 2, 3, 3],
    ] {
        assert_eq!(made(tree), Ok(()), "{tree:?}");
    }
    for no_tree in [
        &[1][..],
        &[0, 0],
        &[1, 1, 1],
        &[2, 1, 1],
        &[2, 1, 2],
        &[1, 2],
        &[1, 2, 2, 2],
    ] {
        assert_eq!(made(no_tree), Err(OutputError::Tree), "{no_tree:?}");
    }
    let deepest: Vec<u8> = (1..=128).chain([128]).collect();
    assert_eq!(made(&deepest), Ok(()));
    let too_deep: Vec<u8> = (1..=129).chain([129]).collect();
    assert_eq!(made(&too_deep), Err(OutputError::Tree));
}

/// A stranger's tree is as deep as it likes: no function calls itself on it.
#[test]
fn breaking_an_endless_tree_is_refused() {
    let braces = "{".repeat(1_000_000);
    assert_eq!(
        named(&format!("tr(A,{braces}pk(B))")),
        Err(OutputError::Tree)
    );
}

#[test]
fn neutral_flaws_are_accepted_on_demand_only() {
    let text = "wsh(and_v(v:pk(A),pk(A)))";
    assert!(named(text).is_err());
    let allowed = Allowed::NOTHING.and(Flaw::RepeatedKey);
    let read =
        OutputDescriptor::parse_allowing(text, allowed, |name| Some(name.to_owned())).unwrap();
    assert_eq!(read.check().unwrap_err().1.flaw, Flaw::RepeatedKey);
    assert_eq!(read.check_allowing(allowed), Ok(()));
}

/// Trees of every shape are written and read back as they were.
#[test]
fn inverse_a_tree_is_read_back_as_it_was() {
    let mut random = Random::new(71);
    for _ in 0..500 {
        let mut depths = vec![0_u8];
        for _ in 0..random.below(20) {
            let place = random.below(depths.len());
            depths[place] += 1;
            depths.insert(place, depths[place]);
        }
        let leaves = depths
            .iter()
            .zip(0..)
            .map(|(depth, number)| (*depth, pk(ScriptContext::Tapscript, &format!("K{number}"))));
        let made = OutputDescriptor::tr("A".to_owned(), leaves.collect()).unwrap();
        assert_eq!(named(&made.to_string()).unwrap(), made);
    }
}

/// `sortedmulti` puts its keys in the order of their bytes, the long ones with the others: whoever writes them otherwise has the same address.
#[test]
fn inverse_sorted_keys_make_one_output_in_whatever_order_they_are() {
    let context = ScriptContext::Legacy;
    let keys = [(1, true), (2, false), (3, true)];
    let output_of = |order: [usize; 3]| {
        let keys = order.map(|place| keys[place]);
        let keys =
            keys.map(|(secret, is_compressed)| derived_key(key_of(secret, is_compressed), context));
        let script = InnerScript::sorted_multi(context, 2, keys.to_vec()).unwrap();
        DerivedDescriptor::new(OutputDescriptor::sh(script).unwrap()).unwrap()
    };
    let first = output_of([0, 1, 2]);
    for order in [[0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]] {
        assert_eq!(output_of(order).script_pubkey(), first.script_pubkey());
    }
    // 2, three keys of which one is whole, 3, and the operation.
    assert_eq!(first.redeem_script().unwrap().len(), 3 + 34 + 66 + 34);
}

/// What a wallet's descriptor becomes at a position is what the same descriptor gives with the keys of that position.
#[test]
fn derived_an_output_is_the_same_by_both_ways() {
    let public_key = key_of(9, true);
    let digits = support::digits_of(&public_key.to_bytes());
    let text = format!("wsh(and_v(v:pk({digits}),older(9)))");
    let read = parse(&text, Network::MAINNET, ChecksumRequirement::Optional).unwrap();
    let from_a_wallet = read.descriptors[0].at(0).unwrap();

    let named = named(&text).unwrap();
    let context = named.context();
    let with_keys = named.map_keys(|_digits| derived_key(public_key, context));

    assert_eq!(DerivedDescriptor::new(with_keys).unwrap(), from_a_wallet);
    assert_eq!(named.output_type(), Some(OutputType::Bech32));
    assert_eq!(from_a_wallet.output_type(), Some(OutputType::Bech32));
}
