// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The examples that start from a policy give what those of the other crate do.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]
#![allow(dead_code, reason = "the main function of each example is not called")]

#[path = "../../examples/big.rs"]
mod big;
#[path = "../../examples/htlc.rs"]
mod htlc;
#[path = "../../tests/support/policies.rs"]
mod policies;
#[path = "../../tests/support/mod.rs"]
mod support;
#[path = "../../examples/taproot.rs"]
mod taproot;
#[path = "../../examples/taptree_of_horror.rs"]
mod taptree_of_horror;
#[path = "shared/their_tree.rs"]
mod their_tree;

use std::collections::HashMap;
use std::str::FromStr;

use bitcoin2050_miniscript::ScriptContext;
use bitcoin2050_miniscript::psbt::Psbt as OurPsbt;
use bitcoin2050_primitives::TransactionEncoding;
use miniscript::bitcoin::consensus::deserialize;
use miniscript::bitcoin::consensus::encode::serialize_hex;
use miniscript::bitcoin::secp256k1::Secp256k1;
use miniscript::bitcoin::sighash::Prevouts;
use miniscript::bitcoin::{self, Address, Amount, Network, Psbt, TxOut, XOnlyPublicKey};
use miniscript::descriptor::Wsh;
use miniscript::interpreter::{Interpreter, SatisfiedConstraint};
use miniscript::policy::{Concrete, Liftable};
use miniscript::psbt::PsbtExt;
use miniscript::{Descriptor, DescriptorPublicKey};
use policies::{mean_tree_cost, read_policy, ways};
use their_tree::{TheirAim, their_tree};

/// What the example `htlc` of the other crate asserts.
#[test]
fn passing_the_swap_has_the_same_descriptor_and_the_same_address() {
    const HASH: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const REDEEMER: &str = "022222222222222222222222222222222222222222222222222222222222222222";
    const PAYER: &str = "020202020202020202020202020202020202020202020202020202020202020202";
    let [descriptor, asked, address] = htlc::output_of_the_swap().unwrap();
    assert_eq!(
        descriptor,
        format!(
            "wsh(andor(pk({REDEEMER}),sha256({HASH}),and_v(v:pkh({PAYER}),older(4444))))#lfytrjen"
        )
    );
    assert_eq!(
        asked,
        format!("or(and(pk({REDEEMER}),sha256({HASH})),and(pk({PAYER}),older(4444)))")
    );
    assert_eq!(
        address,
        "bc1qmpfcw7he9z5d9ftfe8qw699azmm2sr8fen903fs4plv007yx0t3qxfmqv5"
    );
}

/// What the example `taproot` of the other crate asserts, with longer names.
#[test]
fn passing_the_taproot_wallet_has_the_same_tree_and_the_same_address() {
    let (descriptor, address) = taproot::output_of_the_wallet().unwrap();
    assert_eq!(
        descriptor,
        "tr(castle,{and_v(v:pk(heir),older(9)),and_v(v:pk(hot),pk(server))})"
    );
    assert_eq!(
        address,
        "bc1p4l2xzq7js40965s5w0fknd287kdlmt2dljte37zsc5a34u0h9c4q85snyd"
    );
}

/// What the program `big` answers to one of its questions about `text`.
fn answer(question: &str, text: &str) -> Result<String, String> {
    let asked = big::QUESTIONS.iter().find(|asked| asked.0 == question);
    let (_, answer_of) = asked.unwrap_or_else(|| panic!("nobody asks: {question}"));
    answer_of(text).map_err(|refusal| refusal.to_string())
}

/// Two keys as they are in a script.
const HOT: &str = "020202020202020202020202020202020202020202020202020202020202020202";
const HEIR: &str = "020102030405060708010203040506070801020304050607080000000000000000";
/// Two extended keys of BIP32, a private one and the public one of another wallet.
const PRIVATE_KEY: &str = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi";
const PUBLIC_KEY: &str = "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB";

/// The example `big` of the other crate reads one text as a descriptor, then as a policy, then as a PSBT, and stops at the first that the
/// text is not. Its calls are made here on a descriptor, beside the answers of ours.
#[test]
fn passing_the_program_that_asks_everything_answers_as_the_other_crate_on_a_descriptor() {
    let wallet = format!("wsh(multi(2,{PRIVATE_KEY}/0/*,{PUBLIC_KEY}/1/*))");
    let curve = Secp256k1::new();
    let (theirs, their_private_keys) = Descriptor::parse_descriptor(&curve, &wallet).unwrap();
    let first = theirs.at_derivation_index(0).unwrap();
    let address = first.address(Network::Bitcoin).unwrap();
    let their_output = format!("{:x} {address}", first.script_pubkey());
    assert_eq!(answer("its first output", &wallet), Ok(their_output));

    let key_count = answer("its private keys", &wallet).unwrap();
    assert!(
        key_count.starts_with(&format!("{} ", their_private_keys.len())),
        "{key_count}"
    );
    // The private key is nowhere in what is shown of them.
    assert!(!key_count.contains("xprv"), "{key_count}");

    let public: Descriptor<DescriptorPublicKey> = theirs;
    let named = Descriptor::<String>::from_str(&public.to_string()).unwrap();
    let ours = answer("a descriptor, whatever its keys", &public.to_string()).unwrap();
    assert!(ours.starts_with(&named.to_string()), "{ours}");

    // Nobody signed: neither crate has a witness.
    let together = format!("wsh(multi(2,{HOT},{HEIR}))");
    let of_two = Descriptor::<bitcoin::PublicKey>::from_str(&together).unwrap();
    let nobody_signed: HashMap<bitcoin::PublicKey, bitcoin::ecdsa::Signature> = HashMap::new();
    let mut input = bitcoin::TxIn::default();
    assert!(of_two.satisfy(&mut input, &nobody_signed).is_err());
    assert_eq!(
        answer("its witness when nobody signs", &together),
        Err("every way to spend it misses something".to_owned())
    );
}

/// The calls that the example `big` of the other crate makes on a policy, and on a PSBT.
#[test]
fn passing_the_program_that_asks_everything_answers_as_the_other_crate_on_a_policy_and_a_psbt() {
    let policy = format!("or(pk({HOT}),and(pk({HEIR}),older(144)))");
    let theirs = Concrete::<bitcoin::PublicKey>::from_str(&policy).unwrap();
    let output = Wsh::new(theirs.compile().unwrap()).unwrap();
    let their_answer = format!(
        "{output} {} {:x} {}",
        output.lift().unwrap(),
        output.script_pubkey(),
        output.address(Network::Bitcoin)
    );
    assert_eq!(answer("a policy, in a script", &policy), Ok(their_answer));

    // In a taproot output, keys have one coordinate.
    let of_a_tree = format!("or(pk({}),and(pk({}),older(144)))", &HOT[2..], &HEIR[2..]);
    let their_tree = Concrete::<XOnlyPublicKey>::from_str(&of_a_tree).unwrap();
    let nobody = XOnlyPublicKey::from_str(big::NOBODY).unwrap();
    let paid = their_tree.compile_tr(Some(nobody)).unwrap();
    let expected = format!(
        "{paid} {:x} {}",
        paid.script_pubkey(),
        paid.address(Network::Bitcoin).unwrap()
    );
    assert_eq!(
        answer("a policy, in a taproot output", &of_a_tree),
        Ok(expected)
    );

    let known: serde_json::Value =
        serde_json::from_str(include_str!("../../tests/data/known_psbts.json")).unwrap();
    let signed = known["finalizer"][0]["finalize"].as_str().unwrap();
    // The other crate is given the bytes: it reads base64 with an option that this comparison does not ask for.
    let bytes = OurPsbt::from_base64(signed).unwrap().encode().unwrap();
    let their_psbt = Psbt::deserialize(&bytes).unwrap();
    let finished = their_psbt.finalize(&Secp256k1::new()).unwrap();
    let their_payment = serialize_hex(&finished.extract_tx().unwrap());
    assert_eq!(answer("a PSBT, and its payment", signed), Ok(their_payment));
}

/// The policy of the example `taptree_of_horror`, compiled by both crates: our tree costs no more to spend, and the other crate reads the
/// payment that ten of the twelve people sign, with what it shows: ten signatures, two secrets and a date.
#[test]
fn passing_the_tree_of_twelve_people_costs_no_more_and_the_other_crate_reads_its_payment() {
    let policy = read_policy(taptree_of_horror::POLICY);
    let ours = policy.compile_taproot(None).unwrap();
    let theirs = their_tree(taptree_of_horror::POLICY, TheirAim::Cheapest).unwrap();
    assert_eq!(ours.internal_key, theirs.internal_key);
    let ways = ways(policy.root(), ScriptContext::Tapscript);
    let (our_cost, their_cost) = (mean_tree_cost(&ours, &ways), mean_tree_cost(&theirs, &ways));
    assert!(our_cost < their_cost + 1e-6, "{our_cost} {their_cost}");

    let (address, payment) = taptree_of_horror::address_and_payment().unwrap();
    let address = Address::from_str(&address).unwrap().assume_checked();
    let spent = TxOut {
        value: Amount::from_sat(u64::try_from(taptree_of_horror::DEPOSIT_SATS).unwrap()),
        script_pubkey: address.script_pubkey(),
    };
    let bytes = payment.encode(TransactionEncoding::WithWitness);
    let received: bitcoin::Transaction = deserialize(&bytes).unwrap();
    let input = &received.input[0];
    let read = Interpreter::from_txdata(
        &spent.script_pubkey,
        &input.script_sig,
        &input.witness,
        input.sequence,
        received.lock_time,
    )
    .unwrap();
    let curve = Secp256k1::new();
    let spent = [spent];
    let prevouts = Prevouts::All(&spent);
    let (mut signatures, mut secrets, mut dates) = (0, 0, 0);
    let mut met_count = 0;
    for met in read.iter(&curve, &received, 0, &prevouts) {
        let met = met.unwrap();
        met_count += 1;
        signatures += usize::from(matches!(met, SatisfiedConstraint::PublicKey { .. }));
        secrets += usize::from(matches!(met, SatisfiedConstraint::HashLock { .. }));
        dates += usize::from(matches!(met, SatisfiedConstraint::AbsoluteTimelock { .. }));
    }
    assert_eq!((signatures, secrets, dates), (10, 2, 1));
    assert_eq!(met_count, signatures + secrets + dates);
}
