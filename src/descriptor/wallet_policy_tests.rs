// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The policy of a wallet that is known by its two descriptors: what is compared, and that nothing is written to compare it. The vectors of
//! BIP388 are played from outside the crate.

use std::format;
use std::string::String;
use std::vec::Vec;

use super::{FEW_KEYS, WalletPolicy, WalletPolicyError};
use crate::Network;
use crate::descriptor::Descriptor;
use crate::descriptor::display::StringForm;
use crate::descriptor::parse::{ChecksumRequirement, parse};
use crate::keys::extended::{ExtendedPrivateKey, PUBLIC_KEYS_WRITTEN};

const NETWORK: Network = Network::MAINNET;
const REFUSED: Result<WalletPolicy, WalletPolicyError> = Err(WalletPolicyError::OtherDescriptors);

/// The extended public key of a wallet, by its number.
fn key(number: u8) -> String {
    let master = ExtendedPrivateKey::from_seed(&[number; 32]).unwrap();
    master.to_public().encode(NETWORK)
}

fn read(text: &str) -> Vec<Descriptor> {
    let parsed = parse(text, NETWORK, ChecksumRequirement::Optional);
    parsed
        .unwrap_or_else(|error| panic!("{text}: {}", error.message))
        .descriptors
}

/// The policy of two descriptors that are written apart.
fn policy_of(receive: &str, change: &str) -> Result<WalletPolicy, WalletPolicyError> {
    WalletPolicy::from_descriptors(&read(receive)[0], &read(change)[0])
}

/// A wallet of `count` keys, each one behind its lock.
fn many_keys(count: u8) -> String {
    let leaf = |number: u8| {
        format!(
            "and_v(v:pk({}/<0;1>/*),older({}))",
            key(number),
            144 + u32::from(number)
        )
    };
    let leaves: Vec<String> = (1..count).map(leaf).collect();
    format!("tr({}/<0;1>/*,{})", key(0), nested(&leaves))
}

/// Leaves as a tree: the first one beside all the others.
fn nested(leaves: &[String]) -> String {
    match leaves {
        [] => String::new(),
        [only] => only.clone(),
        [first, others @ ..] => format!("{{{first},{}}}", nested(others)),
    }
}

#[test]
fn passing_two_descriptors_that_differ_by_one_step_have_their_policy() {
    let (first, second) = (key(1), key(2));
    let receive =
        format!("wsh(or_d(pk([00000001/48h]{first}/0/*),and_v(v:pkh({second}/0/*),older(4320))))");
    let change = receive.replace("/0/*", "/1/*");

    let policy = policy_of(&receive, &change).unwrap();

    assert_eq!(
        policy.template().to_string(),
        "wsh(or_d(pk(@0/**),and_v(v:pkh(@1/**),older(4320))))"
    );
    assert_eq!(policy.keys().len(), 2);
}

/// Each differs from what a policy gives by something else than the step of its keys.
#[test]
fn breaking_descriptors_that_differ_by_more_than_a_step_have_no_policy() {
    let (first, second) = (key(1), key(2));
    let receive = format!("wsh(and_v(v:pk([00000001/48h]{first}/0/*),older(144)))");
    let change = receive.replace("/0/*", "/1/*");
    assert!(policy_of(&receive, &change).is_ok());

    let others = [
        change.replace(&first, &second),
        change.replace("00000001", "00000002"),
        change.replace("48h", "49h"),
        change.replace("older(144)", "older(145)"),
        change.replace("v:pk(", "v:pkh("),
        change.replace("/1/*", "/1/*h"),
        format!("sh({change})"),
    ];
    for other in others {
        assert_eq!(policy_of(&receive, &other), REFUSED, "{other}");
    }
    let sorted = format!("wsh(sortedmulti(1,{first}/0/*,{second}/0/*))");
    let unsorted = sorted
        .replace("sortedmulti", "multi")
        .replace("/0/*", "/1/*");
    assert_eq!(policy_of(&sorted, &unsorted), REFUSED);
}

/// Those who sign together are compared as well, one by one.
#[test]
fn breaking_other_signers_in_the_change_have_no_policy() {
    let (first, second, third) = (key(1), key(2), key(3));
    let receive = format!("tr(musig({first},{second})/0/*)");
    let change = format!("tr(musig({first},{second})/1/*)");
    assert!(policy_of(&receive, &change).is_ok());

    let other_signer = format!("tr(musig({first},{third})/1/*)");
    let one_more = format!("tr(musig({first},{second},{third})/1/*)");
    assert_eq!(policy_of(&receive, &other_signer), REFUSED);
    assert_eq!(policy_of(&receive, &one_more), REFUSED);
}

/// How a hardened step is marked is no part of a wallet.
#[test]
fn neutral_the_mark_of_a_hardened_step_changes_no_policy() {
    let first = key(1);
    let receive = format!("wpkh([00000001/84h/0h]{first}/0/*)");
    let with_letter = policy_of(&receive, &receive.replace("/0/*", "/1/*")).unwrap();

    let other_mark = format!("wpkh([00000001/84'/0']{first}/1/*)");
    assert_eq!(policy_of(&receive, &other_mark), Ok(with_letter));
}

#[test]
fn inverse_the_descriptors_of_a_policy_give_the_policy_back() {
    let few = u8::try_from(FEW_KEYS).unwrap();
    for count in [2, 4, few + 2] {
        let wallet = read(&many_keys(count));
        let [receive, change] = wallet.as_slice() else {
            panic!("two paths")
        };
        let policy = WalletPolicy::from_descriptors(receive, change).unwrap();

        let (made_receive, made_change) = (policy.receive().unwrap(), policy.change().unwrap());

        let text_of =
            |descriptor: &Descriptor| descriptor.to_string_form(StringForm::Canonical, NETWORK);
        assert_eq!(text_of(&made_receive), text_of(receive));
        assert_eq!(text_of(&made_change), text_of(change));
        assert_eq!(
            WalletPolicy::from_descriptors(&made_receive, &made_change),
            Ok(policy)
        );
    }
}

/// A few keys are compared as they are; the policy keeps its shape and its keys, and no descriptor.
#[test]
fn derived_finding_a_policy_writes_no_key() {
    let wallet = read(&many_keys(u8::try_from(FEW_KEYS).unwrap()));
    let [receive, change] = wallet.as_slice() else {
        panic!("two paths")
    };
    let before = PUBLIC_KEYS_WRITTEN.get();

    let policy = WalletPolicy::from_descriptors(receive, change).unwrap();

    assert_eq!(PUBLIC_KEYS_WRITTEN.get(), before);
    assert_eq!(policy.keys().len(), FEW_KEYS);
}
