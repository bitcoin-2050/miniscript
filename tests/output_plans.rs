// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! How the outputs of descriptors will be spent, told before anything is signed, then compared with what was done.

#![cfg(feature = "psbt")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

mod support;

use std::collections::BTreeMap;

use bitcoin2050_miniscript::descriptor::{
    ChecksumRequirement, DerivedDescriptor, DerivedKey, KeyOrigin, OutputDescriptor, parse,
};
use bitcoin2050_miniscript::keys::path::KeyPath;
use bitcoin2050_miniscript::plan::{
    Assets, OutputAssets, OutputSatisfier, Signing, SigningPlace, TaprootSigning,
};
use bitcoin2050_miniscript::psbt::{Psbt, PsbtInput, PsbtVersion};
use bitcoin2050_miniscript::sighash::TaprootPlace;
use bitcoin2050_miniscript::spent::SignatureKind;
use bitcoin2050_miniscript::{
    HashKind, InputLocks, LockTime, Miniscript, MissingElement, Network, ScriptContext, Sequence,
    Unsatisfied,
};

use support::keys::bytes_of;
use support::payments::{
    AGE_BLOCKS, HEIGHT, PAYMENTS, SECRET, SECRET_HASH, descriptor, key, keys, payment,
};
use support::read_any;

/// The longest signature of ECDSA, its type included.
const LONGEST_ECDSA_SIGNATURE: usize = 72;

/// What a signed input of a PSBT has.
struct Signed<'psbt>(&'psbt PsbtInput);

impl OutputSatisfier for Signed<'_> {
    fn sign(&self, key: &DerivedKey, place: SigningPlace) -> Option<Vec<u8>> {
        let x_only = key.public_key().x_only();
        match place {
            SigningPlace::Ecdsa => self
                .0
                .partial_signatures
                .get(key.bytes())
                .map(<[u8]>::to_vec),
            SigningPlace::Taproot(TaprootPlace::Key) => {
                let signature = &self.0.taproot_key_signature;
                (!signature.is_empty()).then(|| signature.clone())
            }
            SigningPlace::Taproot(TaprootPlace::Leaf(leaf)) => {
                let signatures = &self.0.taproot_script_signatures;
                signatures.get(&(x_only, leaf)).cloned()
            }
        }
    }

    fn preimage(&self, _kind: HashKind, _hash: &[u8]) -> Option<Vec<u8>> {
        Some(SECRET.to_vec())
    }

    fn is_after_open(&self, lock: u32) -> bool {
        LockTime(HEIGHT).opens(lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        Sequence(AGE_BLOCKS).opens(lock)
    }
}

/// The keys of these letters, the secret of the tests, and as long to wait as the payments of the tests do.
fn assets(letters: &str) -> Assets {
    let mut assets = Assets::new()
        .after(LockTime(HEIGHT))
        .older(Sequence(AGE_BLOCKS))
        .with_secret(HashKind::Sha256, &bytes_of(SECRET_HASH));
    for letter in letters.chars() {
        assets = assets.with_keys_of(&descriptor(&format!("pkh(<{letter}>)")));
    }
    assets
}

fn signed(paid: &DerivedDescriptor, letters: &str) -> Psbt {
    let mut psbt = payment(std::slice::from_ref(paid), PsbtVersion::Two);
    psbt.sign(&keys(letters)).unwrap();
    psbt
}

/// What was planned, once filled, is what the PSBT is finished with; and it weighs no more than was said.
#[test]
fn passing_what_was_planned_for_every_kind_of_output_is_what_is_done() {
    for (text, letters, kind, _) in PAYMENTS {
        let paid = descriptor(text);
        let plan = paid.plan(&assets(letters)).unwrap();
        let mut psbt = signed(&paid, letters);
        let filled = plan.fill(&Signed(&psbt.inputs[0])).unwrap();
        assert_eq!(paid.satisfy(&Signed(&psbt.inputs[0])).unwrap(), filled);

        psbt.finish().unwrap();

        assert_eq!(plan.kind(), kind, "{text}");
        let input = &psbt.inputs[0];
        assert_eq!(filled.script_sig, input.final_script_sig, "{text}");
        assert_eq!(filled.witness, input.final_witness.to_items(), "{text}");
        let signer_count = plan.elements().signers().count();
        // A signature of ECDSA is as long as was said, or a few bytes shorter.
        let said = plan.costs().weight_units();
        let done = filled.costs().weight_units();
        assert!(
            done <= said && said <= done + 4 * 4 * signer_count,
            "{text}: {done} {said}"
        );
        assert!(said <= paid.costs().unwrap().weight_units(), "{text}");
    }
}

#[test]
fn breaking_who_has_not_enough_has_no_plan() {
    for (text, ..) in PAYMENTS {
        assert_eq!(
            descriptor(text).plan(&Assets::new()),
            Err(Unsatisfied::Missing)
        );
    }
    let too_early = Assets::new()
        .with_keys_of(&descriptor("pkh(<B>)"))
        .older(Sequence(AGE_BLOCKS - 1));
    let after_a_day = descriptor("wsh(or_d(pk(<A>),and_v(v:pkh(<B>),older(144))))");
    assert_eq!(after_a_day.plan(&too_early), Err(Unsatisfied::Missing));

    let plan = after_a_day.plan(&assets("B")).unwrap();
    let unsigned = payment(&[after_a_day], PsbtVersion::Two);
    // The signature is at the bottom, the key above it.
    let missing = plan.fill(&Signed(&unsigned.inputs[0]));
    assert_eq!(missing, Err(MissingElement { place: 0 }));
}

/// A leaf that opens without any signature is refused, and the reason is told when it is the only one; of several, each may have its own.
#[test]
fn breaking_the_only_leaf_says_why_it_has_no_plan() {
    let context = ScriptContext::Tapscript;
    let own_key = |name| {
        let public_key = key(name).public_key();
        let fingerprint = public_key.key_id().fingerprint();
        let path = KeyPath::empty();
        DerivedKey::new(public_key, KeyOrigin { fingerprint, path }, context)
    };
    let waits = || read_any("older(144)", context).map_keys(|_key| own_key(1));
    let leaf_of_a_key = || Miniscript::pk(context, own_key(2));
    let output_of = |leaves| {
        let output = OutputDescriptor::tr(own_key(1), leaves).unwrap();
        DerivedDescriptor::new(output).unwrap()
    };
    let has_waited = Assets::new().older(Sequence(AGE_BLOCKS));

    let alone = output_of(vec![(0, waits())]);
    assert_eq!(alone.plan(&has_waited), Err(Unsatisfied::NoSignature));
    assert!(alone.plan_even_if_malleable(&has_waited).is_ok());

    let of_two = output_of(vec![(1, waits()), (1, leaf_of_a_key())]);
    assert_eq!(of_two.plan(&has_waited), Err(Unsatisfied::Missing));
}

/// Who only tells its keys, and gives their signatures: neither a secret, nor to wait.
struct OnlyKeys;

impl OutputAssets for OnlyKeys {
    fn signature_bytes(&self, _key: &DerivedKey, _place: SigningPlace) -> Option<usize> {
        Some(LONGEST_ECDSA_SIGNATURE)
    }
}

/// What is not told is not there, for a plan as for a witness.
#[test]
fn neutral_who_tells_only_of_keys_has_no_secret_and_does_not_wait() {
    let signatures = BTreeMap::from([(key(1).public_key().to_bytes(), vec![7; 71])]);
    for asked in ["sha256(<hash>)", "after(1)", "older(1)"] {
        let paid = descriptor(&format!("wsh(and_v(v:pk(<A>),{asked}))"));
        assert_eq!(paid.plan(&OnlyKeys), Err(Unsatisfied::Missing), "{asked}");
        let made = paid.satisfy(&signatures);
        assert_eq!(made, Err(Unsatisfied::Missing), "{asked}");
    }
    let one_key = descriptor("wsh(pk(<A>))");
    assert!(one_key.plan(&OnlyKeys).is_ok() && one_key.satisfy(&signatures).is_ok());
}

/// The locks may come from the transaction, beside whoever has the signatures.
#[test]
fn inverse_signatures_and_the_locks_of_the_transaction_are_enough_together() {
    let paid = descriptor("wsh(and_v(v:pk(<A>),and_v(v:after(800000),older(144))))");
    let signatures = BTreeMap::from([(key(1).public_key().to_bytes(), vec![7; 71])]);
    let locks = InputLocks {
        transaction_version: 2,
        lock_time: LockTime(HEIGHT),
        sequence: Sequence(AGE_BLOCKS),
    };
    assert!(paid.satisfy(&(&signatures, locks)).is_ok());
    let without_an_age = InputLocks {
        sequence: Sequence::ZERO,
        ..locks
    };
    let too_early = paid.satisfy(&(&signatures, without_an_age));
    assert_eq!(too_early, Err(Unsatisfied::Missing));
}

/// What two have is put together, whoever has what; of two locks, the one of the others counts.
#[test]
fn inverse_what_two_have_apart_is_enough_together() {
    let paid = descriptor(
        "wsh(and_v(v:pk(<A>),and_v(v:sha256(<hash>),and_v(v:after(800000),older(144)))))",
    );
    let signer = Assets::new().with_keys_of(&descriptor("pkh(<A>)"));
    let knows_the_secret = Assets::new().with_secret(HashKind::Sha256, &bytes_of(SECRET_HASH));
    let waits = Assets::new()
        .after(LockTime(HEIGHT))
        .older(Sequence(AGE_BLOCKS));
    let in_one_hand = paid.plan(&assets("A")).unwrap();

    let parts = [signer, knows_the_secret, waits];
    let nothing_yet = Assets::new();
    let together = parts.iter().cloned().fold(nothing_yet.clone(), Assets::and);
    assert_eq!(paid.plan(&together).as_ref(), Ok(&in_one_hand));
    let the_other_way = parts.iter().rev().cloned().fold(nothing_yet, Assets::and);
    assert_eq!(paid.plan(&the_other_way), Ok(in_one_hand));

    let too_early = Assets::new()
        .after(LockTime(HEIGHT - 1))
        .older(Sequence(AGE_BLOCKS - 1));
    let wrong_locks_last = together.clone().and(too_early.clone());
    assert_eq!(paid.plan(&wrong_locks_last), Err(Unsatisfied::Missing));
    assert!(paid.plan(&too_early.and(together)).is_ok());
}

/// A signer that does not sign everywhere is only asked where it does.
#[test]
fn neutral_a_signer_is_asked_for_what_it_signs_and_for_nothing_else() {
    let origin = |text: &str| descriptor(text).keys().next().unwrap().origin().clone();
    let only_ecdsa = Signing {
        taproot: None,
        ..Signing::default()
    };
    let assets = Assets::new().with_signer_that(origin("pkh(<A>)"), only_ecdsa);
    assert!(descriptor("wpkh(<A>)").plan(&assets).is_ok());
    assert_eq!(
        descriptor("tr(<A>)").plan(&assets),
        Err(Unsatisfied::Missing)
    );

    let tree = descriptor("tr(<A>,{pk(<A>),and_v(v:pk(<A>),older(144))})");
    let by_the_key = tree
        .plan(&Assets::new().with_signer(origin("pkh(<A>)")))
        .unwrap();
    assert!(by_the_key.leaf().is_none());
    assert_eq!(by_the_key.costs().weight_units(), 4 + 1 + 1 + 64);
    let in_leaves = |leaves| Signing {
        signs_ecdsa: false,
        taproot: Some(TaprootSigning {
            signs_by_the_key: false,
            leaves,
            is_default_sighash_type: false,
        }),
    };
    let anywhere = Assets::new().with_signer_that(origin("pkh(<A>)"), in_leaves(None));
    let smallest = tree.plan(&anywhere).unwrap().leaf().unwrap().clone();
    let DerivedDescriptor::Taproot(taproot) = &tree else {
        panic!("{tree:?}");
    };
    assert_eq!(smallest.leaf_hash, taproot.output.leaves[0].leaf_hash);
    let second = taproot.output.leaves[1].leaf_hash;
    let there = in_leaves(Some([second].into()));
    let there = Assets::new()
        .with_signer_that(origin("pkh(<A>)"), there)
        .older(Sequence(AGE_BLOCKS));
    let plan = tree.plan(&there).unwrap();
    assert_eq!(plan.leaf().unwrap().leaf_hash, second);
    assert_eq!(plan.elements().witness_bytes(), 66);
    assert_eq!(plan.elements().older(), Some(144));
}

/// An input that is told of a plan alone is signed by the signers of the plan, and by no other, and is finished in the same way.
#[test]
fn inverse_an_input_told_of_its_plan_alone_is_finished_as_planned() {
    for (text, letters, ..) in PAYMENTS {
        let paid = descriptor(text);
        let plan = paid.plan(&assets(letters)).unwrap();
        let mut psbt = payment(std::slice::from_ref(&paid), PsbtVersion::Two);
        let input = &mut psbt.inputs[0];
        let mut told = PsbtInput::new(input.previous_output, input.sequence);
        told.previous_transaction = input.previous_transaction.take();
        told.preimages = input.preimages.clone();
        told.describe_plan(&paid, &plan);
        *input = told;

        let count = psbt.sign(&keys("ABCDEF")).unwrap();

        let mut signers: Vec<&DerivedKey> = plan.elements().signers().collect();
        signers.dedup();
        assert_eq!(count, signers.len(), "{text}");
        psbt.finish()
            .unwrap_or_else(|error| panic!("{text}: {error}"));
        let mut as_before = signed(&paid, letters);
        as_before.finish().unwrap();
        assert_eq!(
            psbt.extract().unwrap(),
            as_before.extract().unwrap(),
            "{text}"
        );
    }
}

/// The keys of a signer are its own and those that are derived from it.
#[test]
fn derived_a_signer_has_every_key_below_its_own() {
    let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    let paid = descriptor(&format!("wpkh([00112233/84h/0h]{xpub}/1/7)"));
    let key = paid.keys().next().unwrap();
    let place = SigningPlace::Ecdsa;
    let steps = key.origin().path.steps();
    assert_eq!(steps.len(), 4);
    for depth in 0..=steps.len() {
        let mut origin = key.origin().clone();
        origin.path = KeyPath::from_steps(steps[..depth].to_vec());
        let assets = Assets::new().with_signer(origin.clone());
        assert_eq!(assets.signature_bytes(key, place), Some(72));
        origin.fingerprint = [0; 4];
        let another = Assets::new().with_signer(origin);
        assert_eq!(another.signature_bytes(key, place), None);
    }
    let beside = descriptor(&format!("wpkh([00112233/84h/0h]{xpub}/1/8)"));
    let assets = Assets::new().with_keys_of(&beside);
    assert_eq!(assets.signature_bytes(key, place), None);
    let both = assets.and(Assets::new().with_keys_of(&paid));
    assert_eq!(both.signature_bytes(key, place), Some(72));
}

/// A key of a wallet stands for all its positions, and for no other key of the same master.
#[test]
fn derived_a_key_of_a_descriptor_signs_at_every_position() {
    let xpub = "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8";
    let place = SigningPlace::Ecdsa;
    let texts = [
        format!("wpkh([00112233/84h/0h]{xpub}/1/*)"),
        format!("wpkh({xpub}/1/*)"),
        format!("wpkh({xpub}/1/2)"),
        "wpkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)".to_owned(),
    ];
    for text in &texts {
        let wallet = parse(text, Network::MAINNET, ChecksumRequirement::Optional).unwrap();
        let wallet = &wallet.descriptors[0];
        let assets = Assets::new().with_key(wallet.key_expressions()[0]);
        for position in [0, 7] {
            let paid = wallet.at(position).unwrap();
            let key = paid.keys().next().unwrap();
            assert_eq!(assets.signature_bytes(key, place), Some(72), "{text}");
        }
        for other in texts.iter().filter(|other| *other != text) {
            let other = parse(other, Network::MAINNET, ChecksumRequirement::Optional).unwrap();
            let other = other.descriptors[0].at(3).unwrap();
            let key = other.keys().next().unwrap();
            let is_below = text.ends_with("/1/*)") && key.origin().path.steps().len() == 2;
            let is_one_of_mine = is_below && !text.contains("00112233");
            let signature = assets.signature_bytes(key, place);
            assert_eq!(signature.is_some(), is_one_of_mine, "{text}");
        }
    }
}

/// What the signatures sign, and what stands in the script of an input before them, said by the descriptor as by the PSBT.
#[test]
fn derived_a_descriptor_and_its_psbt_say_the_same_of_what_is_signed() {
    for (text, letters, ..) in PAYMENTS {
        let paid = descriptor(text);
        let mut psbt = payment(std::slice::from_ref(&paid), PsbtVersion::Two);
        let unsigned = psbt.to_sign().unwrap();
        let hashes = unsigned.hashes();
        let message = psbt.message(&hashes, 0, TaprootPlace::Key).unwrap();
        let hash = match (message.kind, paid.script_code()) {
            (SignatureKind::Taproot, None) => {
                hashes.taproot(0, TaprootPlace::Key, None, message.sighash_type)
            }
            (SignatureKind::Legacy, Some(code)) => hashes.legacy(0, &code, message.sighash_type),
            (SignatureKind::WitnessV0, Some(code)) => {
                hashes.witness_v0(0, &code, message.sighash_type)
            }
            (kind, code) => panic!("{text}: {kind:?} {code:?}"),
        };
        assert_eq!(hash, Ok(message.hash), "{text}");

        psbt.sign(&keys(letters)).unwrap();
        psbt.finish().unwrap();
        let is_in_the_witness = message.kind != SignatureKind::Legacy;
        let expected = if is_in_the_witness {
            psbt.inputs[0].final_script_sig.clone()
        } else {
            Vec::new()
        };
        assert_eq!(paid.unsigned_script_sig(), expected, "{text}");
    }
}
