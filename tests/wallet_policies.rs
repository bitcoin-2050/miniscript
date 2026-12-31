// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Wallet policies: the vectors of BIP388, then what they do not say.

#![cfg(feature = "descriptors")]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

use bitcoin2050_miniscript::Network;
use bitcoin2050_miniscript::descriptor::display::StringForm;
use bitcoin2050_miniscript::descriptor::{
    ChecksumRequirement, KeyInformation, OutputError, ParsedDescriptors, WalletPolicy,
    WalletPolicyError, WalletPolicyTemplate, parse,
};
use serde_json::Value;

const VECTORS: &str = include_str!("data/bip388.json");
const NETWORK: Network = Network::MAINNET;

fn vectors(kind: &str) -> Vec<Value> {
    let read: Value = serde_json::from_str(VECTORS).unwrap();
    read[kind].as_array().unwrap().clone()
}

fn text<'row>(row: &'row Value, column: &str) -> &'row str {
    row[column].as_str().unwrap()
}

fn keys_of(row: &Value) -> Vec<KeyInformation> {
    let keys = row["keys"].as_array().unwrap().iter();
    keys.map(|key| KeyInformation::parse(key.as_str().unwrap(), NETWORK).unwrap())
        .collect()
}

fn read(descriptor: &str) -> ParsedDescriptors {
    parse(descriptor, NETWORK, ChecksumRequirement::Optional).unwrap()
}

fn error_of(template: &str) -> WalletPolicyError {
    match WalletPolicyTemplate::parse(template) {
        Ok(_) => panic!("{template} is read"),
        Err(error) => error,
    }
}

#[test]
fn passing_each_policy_of_the_specification_gives_its_descriptors() {
    let rows = vectors("valid");
    assert_eq!(rows.len(), 9);
    for row in rows {
        let template = WalletPolicyTemplate::parse(text(&row, "template")).unwrap();
        let policy = template.with_keys(keys_of(&row)).unwrap();

        let expected = read(text(&row, "descriptor"));
        let [receive, change] = expected.descriptors.as_slice() else {
            panic!("one to receive, one for the change")
        };
        let (our_receive, our_change) = (policy.receive().unwrap(), policy.change().unwrap());
        for (ours, theirs) in [(&our_receive, receive), (&our_change, change)] {
            let form = StringForm::Canonical;
            assert_eq!(
                ours.to_string_form(form, NETWORK),
                theirs.to_string_form(form, NETWORK)
            );
            for position in [0, 5] {
                assert_eq!(ours.at(position).unwrap(), theirs.at(position).unwrap());
            }
        }
    }
}

#[test]
fn inverse_the_policy_is_found_from_its_descriptors() {
    for row in vectors("valid") {
        let policy = WalletPolicy::from_parsed(&read(text(&row, "descriptor"))).unwrap();
        assert_eq!(policy.template().to_string(), text(&row, "template"));
        let keys: Vec<String> = policy
            .keys()
            .iter()
            .map(|key| key.to_text(NETWORK))
            .collect();
        let expected: Vec<&str> = row["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key.as_str().unwrap())
            .collect();
        assert_eq!(keys, expected);
    }
}

#[test]
fn breaking_each_template_that_the_specification_refuses_is_refused() {
    let reasons = [
        r#""@0" is no key placeholder"#,
        r#""@0/0/**" is no key placeholder"#,
        "the keys are not numbered in their order",
        "the keys are not numbered in their order",
        "the same key is there twice",
        "two placeholders of one key have a step in common",
        "at byte 14: this is no key",
        r#""@0/<0;1;2>/*" is no key placeholder"#,
        r#""musig(@0/**,@1/**)" is no key placeholder"#,
    ];
    let rows = vectors("refused");
    assert_eq!(rows.len(), reasons.len());
    for (row, reason) in rows.iter().zip(reasons) {
        let refused = WalletPolicyTemplate::parse(text(row, "template")).unwrap_err();
        assert!(refused.to_string().ends_with(reason), "{row}: {refused}");
    }
}

#[test]
fn breaking_each_refusal_says_what_is_wrong() {
    use WalletPolicyError::{
        BareScript, MusigPlace, NoKey, NumbersOutOfOrder, Placeholder, SharedStep,
    };

    for unreadable in [
        "@00/**",
        "@0a/**",
        "@/**",
        "0/**",
        "@0/<00;1>/*",
        "@0/<+0;1>/*",
        "@0/<0;0>/*",
        "@0/<0;2147483648>/*",
        "@0/1**",
        "@4294967296/**",
    ] {
        assert_eq!(
            error_of(&format!("wpkh({unreadable})")),
            Placeholder(unreadable.to_owned())
        );
    }
    assert_eq!(error_of("pk(@0/**)"), BareScript);
    assert_eq!(error_of("multi(1,@0/**,@1/**)"), BareScript);
    assert_eq!(error_of("wsh(multi(1,@1/**,@0/**))"), NumbersOutOfOrder);
    assert_eq!(error_of("wsh(multi(1,@0/<4;5>/*,@0/<6;4>/*))"), SharedStep);
    assert_eq!(
        error_of("tr(musig(@0,@1)/**,pk(musig(@1,@0)/<1;2>/*))"),
        SharedStep
    );
    assert_eq!(error_of("tr(musig(@0,@0)/**)"), MusigPlace);
    assert_eq!(error_of("wsh(pk(musig(@0,@1)/**))"), MusigPlace);
    let WalletPolicyError::Shape(OutputError::Script { .. }) = error_of("wsh(older(1))") else {
        panic!("anybody can spend it")
    };
    assert_eq!(NoKey.to_string(), "a policy has one key at least");
}

#[test]
fn breaking_keys_that_are_not_those_of_the_shape_are_refused() {
    let row = &vectors("valid")[4];
    let keys = keys_of(row);
    let template = || WalletPolicyTemplate::parse(text(row, "template")).unwrap();

    let error = template().with_keys(keys[..1].to_vec()).unwrap_err();
    assert_eq!(
        error,
        WalletPolicyError::KeyCount {
            wanted: 2,
            given: 1
        }
    );

    // The same key is the same wherever it is said to come from.
    let mut twice = keys.clone();
    twice[1].key = twice[0].key.clone();
    let refused = template().with_keys(twice).unwrap_err();
    assert_eq!(refused, WalletPolicyError::SameKeyTwice { position: 1 });

    let known = keys[0].to_text(NETWORK);
    for wrong in [
        format!("{known}/0"),
        format!("{known}/*"),
        known.replace('[', ""),
        "02".repeat(33),
        String::new(),
    ] {
        let unreadable = KeyInformation::parse(&wrong, NETWORK).unwrap_err();
        assert_eq!(unreadable, WalletPolicyError::KeyInformation(wrong));
    }
}

/// Descriptors whose keys end otherwise have no policy: leaving a step out would be another wallet.
#[test]
fn breaking_descriptors_that_no_policy_gives_have_none() {
    let row = &vectors("valid")[2];
    let key = keys_of(row)[0].to_text(NETWORK);
    let refused = Err(WalletPolicyError::OtherDescriptors);
    for ending in ["/<0;1>/2/*", "/0/<0;1>/*", "/<0;1>", "/*", "/0/*"] {
        let parsed = read(&format!("wpkh({key}{ending})"));
        assert_eq!(WalletPolicy::from_parsed(&parsed), refused, "{ending}");
    }
    let receive = &read(&format!("wpkh({key}/0/*)")).descriptors[0];
    let other_kind = &read(&format!("pkh({key}/1/*)")).descriptors[0];
    assert_eq!(WalletPolicy::from_descriptors(receive, other_kind), refused);
    let change = &read(&format!("wpkh({key}/1/*)")).descriptors[0];
    assert!(WalletPolicy::from_descriptors(receive, change).is_ok());
}

/// The two steps may be in any order, and a key may come back with others.
#[test]
fn neutral_unusual_steps_are_written_as_they_are() {
    for template in [
        "wpkh(@0/<1;0>/*)",
        "sh(multi(1,@0/**,@0/<2;3>/*))",
        "wsh(multi(2,@0/**,@1/**,@0/<2;3>/*))",
    ] {
        assert_eq!(
            WalletPolicyTemplate::parse(template).unwrap().to_string(),
            template
        );
    }
}

#[test]
fn derived_the_long_and_the_short_forms_of_the_usual_steps_are_one() {
    let long = WalletPolicyTemplate::parse("tr(@0/<0;1>/*)").unwrap();
    assert_eq!(long, WalletPolicyTemplate::parse("tr(@0/**)").unwrap());
    assert_eq!(long.to_string(), "tr(@0/**)");
}
