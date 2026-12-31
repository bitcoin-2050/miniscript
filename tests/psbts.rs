// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Payments made from descriptors: described, signed, finished, extracted, then read again to know who signed.

#![cfg(feature = "psbt")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

mod support;

use std::sync::Arc;

use bitcoin2050_miniscript::descriptor::DerivedDescriptor;
use bitcoin2050_miniscript::psbt::{
    DescribeError, FinishError, InputError, KeyPaths, Psbt, PsbtVersion, TaprootKeyPaths,
};
use bitcoin2050_miniscript::sighash::{SighashType, SignatureHashes};
use bitcoin2050_miniscript::spent::{ScriptKey, read_input};
use bitcoin2050_miniscript::{
    Condition, HashKind, HiddenKey, Refusal, Unsatisfied, Verdict, Verifier,
};
use bitcoin2050_primitives::Witness;

use support::payments::{PAYMENTS, descriptor, funding, key, keys, payment};

fn one_error(finished: Result<(), FinishError>) -> InputError {
    match finished {
        Err(FinishError::Inputs(errors)) if errors.len() == 1 => errors[0].1,
        other => panic!("{other:?}"),
    }
}

/// Every kind of output, spent in one transaction: each input is signed by its own signers, and says so once it is sent.
#[test]
fn passing_every_kind_of_output_is_described_signed_finished_and_read_again() {
    let descriptors: Vec<DerivedDescriptor> = PAYMENTS
        .iter()
        .map(|payment| descriptor(payment.0))
        .collect();
    for version in [PsbtVersion::Zero, PsbtVersion::Two] {
        let mut whole = payment(&descriptors, version);
        for (place, payment) in PAYMENTS.iter().enumerate() {
            let mut own = whole.clone();
            assert!(own.sign(&keys(payment.1)).unwrap() > 0);
            whole.inputs[place] = own.inputs[place].clone();
        }
        let read_again: Psbt = whole.to_base64().unwrap().parse().unwrap();
        assert_eq!(read_again, whole);

        whole.finish().unwrap_or_else(|error| panic!("{error}"));
        let transaction = whole.extract().unwrap();

        let funding = funding(&descriptors);
        let spent = funding.outputs.iter().map(Some).collect();
        let hashes = SignatureHashes::new(&transaction, spent);
        for (place, (text, _, kind, signers)) in PAYMENTS.iter().enumerate() {
            let script = &funding.outputs[place].script_pubkey;
            let spending = read_input(&transaction, place, script).unwrap();
            assert_eq!(spending.kind(), *kind, "{text}");
            let verified = spending.verified_conditions(&hashes, place).unwrap();
            let mut shown = String::new();
            for met in &verified {
                if let Condition::Signature { key, verdict, .. } = &met.condition {
                    assert_eq!(*verdict, Verdict::Right);
                    shown.extend(letter_of(key.known().unwrap()));
                }
            }
            assert_eq!(shown, *signers, "{text}");
            assert!(spending.conditions().unwrap().len() <= verified.len());
        }
    }
}

/// The letter of one of the keys, compressed or by its first coordinate alone.
fn letter_of(shown: &ScriptKey) -> Option<char> {
    let shown = shown.as_ref();
    (1..).zip("ABCDEF".chars()).find_map(|(name, letter)| {
        let whole = key(name).public_key().to_bytes();
        whole.ends_with(shown).then_some(letter)
    })
}

/// Who knows which signature is the right one, as a node that has verified it does.
struct Knowing<'signed> {
    right_signature: &'signed [u8],
}

impl Verifier<HiddenKey<ScriptKey>> for Knowing<'_> {
    fn verify(&self, _key: &HiddenKey<ScriptKey>, signature: &[u8]) -> Verdict {
        if signature == self.right_signature {
            Verdict::Right
        } else {
            Verdict::Wrong
        }
    }

    fn is_key(&self, key: &HiddenKey<ScriptKey>, shown: &[u8]) -> bool {
        key.known().is_some_and(|key| key.as_ref() == shown)
    }

    fn is_preimage(&self, _kind: HashKind, _hash: &[u8], _preimage: &[u8]) -> bool {
        false
    }

    fn is_after_open(&self, _lock: u32) -> bool {
        false
    }

    fn is_older_open(&self, _lock: u32) -> bool {
        false
    }
}

/// A witness, and whether who verifies no signature takes it for a right one.
struct ShownWitness {
    elements: Vec<Vec<u8>>,
    has_the_form_of_a_right_one: bool,
}

/// The witness of a spending by one key, as it is, then each way in which it may be wrong.
fn witnesses_of_one_key(right: &[Vec<u8>]) -> [ShownWitness; 4] {
    let mut without_signature = right.to_vec();
    without_signature[0].clear();
    let mut with_another_signature = right.to_vec();
    with_another_signature[0][10] ^= 1;
    let mut with_one_more_element = right.to_vec();
    with_one_more_element.insert(0, vec![1]);
    let shown = |elements, has_the_form_of_a_right_one| ShownWitness {
        elements,
        has_the_form_of_a_right_one,
    };
    [
        shown(right.to_vec(), true),
        shown(without_signature, false),
        shown(with_another_signature, true),
        shown(with_one_more_element, false),
    ]
}

/// An output that asks for the signature of one key keeps no expression of it: its spending is read as its expression reads it, right or refused,
/// by the same part and for the same reason.
#[test]
fn neutral_a_spending_by_one_key_is_read_as_its_expression_reads_it() {
    let mut read_count = 0;
    let outputs = [
        ("wpkh(<A>)", "pkh"),
        ("sh(wpkh(<A>))", "pkh"),
        ("tr(<A>)", "pk"),
    ];
    for (text, expression_name) in outputs {
        let descriptors = [descriptor(text)];
        let mut psbt = payment(&descriptors, PsbtVersion::Zero);
        psbt.sign(&keys("A")).unwrap();
        psbt.finish().unwrap();
        let mut transaction = psbt.extract().unwrap();
        let funding = funding(&descriptors);
        let spent = &funding.outputs[0];
        let right = transaction.inputs[0].witness.to_items();
        for shown in witnesses_of_one_key(&right) {
            let witness = &shown.elements;
            transaction.inputs[0].witness = Witness::from_items(witness);
            let Ok(spending) = read_input(&transaction, 0, &spent.script_pubkey) else {
                // Two elements for a taproot output are a leaf and its place in a tree.
                assert_eq!((text, witness.len()), ("tr(<A>)", 2));
                continue;
            };
            let expression = spending.expression();
            let shown_key = expression.keys()[0];
            let expected_text = format!("{expression_name}({shown_key})");
            assert_eq!(expression.to_string(), expected_text);
            let knowing = Knowing {
                right_signature: &right[0],
            };
            let by_the_expression = expression.read_witness(witness, &knowing);

            let hashes = SignatureHashes::new(&transaction, vec![Some(spent)]);
            let verified = spending.verified_conditions(&hashes, 0);
            assert_eq!(verified, by_the_expression, "{text}");
            assert_eq!(verified.is_ok(), *witness == right, "{text}");
            let trusted = spending.conditions();
            assert_eq!(trusted.is_ok(), shown.has_the_form_of_a_right_one, "{text}");
            read_count += 1;
        }
    }
    assert_eq!(read_count, 11);
}

#[test]
fn breaking_an_input_that_cannot_be_finished_says_why_and_stays_as_it_was() {
    let refusals = [
        ("wpkh(<A>)", "", InputError::MissingSignature),
        (
            "wsh(multi(2,<A>,<B>,<C>))",
            "A",
            InputError::Unsatisfied(Unsatisfied::Missing),
        ),
        (
            "wsh(and_v(v:pk(<A>),older(145)))",
            "A",
            InputError::Unsatisfied(Unsatisfied::Missing),
        ),
        (
            "wsh(and_v(v:pk(<A>),after(800001)))",
            "A",
            InputError::Unsatisfied(Unsatisfied::Missing),
        ),
        (
            "tr(<A>,{pk(<B>),pk(<C>)})",
            "",
            InputError::Unsatisfied(Unsatisfied::Missing),
        ),
    ];
    for (text, signers, expected) in refusals {
        let mut psbt = payment(&[descriptor(text)], PsbtVersion::Two);
        psbt.sign(&keys(signers)).unwrap();
        let before = psbt.clone();
        assert_eq!(one_error(psbt.finish()), expected, "{text}");
        assert!(psbt == before, "{text}");
        assert_eq!(one_error(psbt.extract().map(drop)), InputError::NotFinished);
    }
}

/// A signature of one byte changed, of another transaction, or of another key: nothing is finished with it.
#[test]
fn breaking_a_wrong_signature_finishes_nothing() {
    for text in ["pkh(<A>)", "wsh(pk(<A>))", "tr(<A>)", "tr(<B>,pk(<A>))"] {
        let mut psbt = payment(&[descriptor(text)], PsbtVersion::Zero);
        psbt.sign(&keys("A")).unwrap();
        psbt.outputs[0].amount_sats += 1;
        let InputError::Refused(refused) = one_error(psbt.finish()) else {
            panic!("{text}");
        };
        assert_eq!(refused.refusal, Refusal::WrongSignature, "{text}");
    }
}

/// A key behind its hash is shown even by who does not sign with it: while nobody tells it, there is no way around that part.
#[test]
fn breaking_a_part_whose_key_nobody_tells_is_not_left_out() {
    let text = "wsh(thresh(1,pk(<A>),a:pkh(<B>)))";
    let mut psbt = payment(&[descriptor(text)], PsbtVersion::Zero);
    psbt.sign(&keys("A")).unwrap();
    let mut untold = psbt.clone();
    let hidden_key = key(2).public_key().to_bytes();
    let key_paths = &mut untold.inputs[0].key_paths;
    let told_count = key_paths.len();
    key_paths.retain(|told, _path| *told != hidden_key);
    assert_eq!(key_paths.len(), told_count - 1);

    let missing = InputError::Unsatisfied(Unsatisfied::Missing);
    assert_eq!(one_error(untold.finish()), missing);
    assert_eq!(psbt.finish(), Ok(()));
}

#[test]
fn breaking_a_descriptor_of_another_output_describes_nothing() {
    let mut psbt = payment(
        &[descriptor("wpkh(<A>)"), descriptor("pkh(<B>)")],
        PsbtVersion::Two,
    );
    let before = psbt.clone();
    let other = descriptor("wpkh(<C>)");
    assert_eq!(
        psbt.describe_input(0, &other),
        Err(DescribeError::OtherScript)
    );
    assert_eq!(psbt.describe_input(2, &other), Err(DescribeError::NotThere));
    assert_eq!(
        psbt.describe_output(0, &other),
        Err(DescribeError::OtherScript)
    );
    assert_eq!(
        psbt.describe_output(2, &other),
        Err(DescribeError::NotThere)
    );
    assert_eq!(psbt, before);

    // The amount alone, that nothing proves: a witness signs it, and what is older does not.
    for input in &mut psbt.inputs {
        input.witness_utxo = input.spent_output().cloned();
        input.previous_transaction = None;
    }
    assert_eq!(psbt.describe_input(0, &descriptor("wpkh(<A>)")), Ok(()));
    let unproved = psbt.describe_input(1, &descriptor("pkh(<B>)"));
    assert_eq!(unproved, Err(DescribeError::UnprovedOutput));
    let errors = match psbt.sign(&keys("AB")) {
        Err(FinishError::Inputs(errors)) => errors,
        signed => panic!("{signed:?}"),
    };
    assert_eq!(errors, [(1, InputError::UnprovedOutput)]);
    assert_eq!(psbt.inputs[0].partial_signatures.len(), 1);

    psbt.inputs[0].witness_utxo = None;
    assert_eq!(
        psbt.describe_input(0, &descriptor("wpkh(<A>)")),
        Err(DescribeError::UnknownOutput)
    );
    let mut other_transaction = funding(&[descriptor("wpkh(<A>)")]);
    other_transaction.lock_time = 1;
    psbt.inputs[0].previous_transaction = Some(Arc::new(other_transaction));
    assert_eq!(
        psbt.describe_input(0, &descriptor("wpkh(<A>)")),
        Err(DescribeError::OtherTransaction)
    );
}

/// An input may tell the output that it spends twice: alone, and in the transaction that it comes from. Both say the same, or nothing is described: a
/// signer who looks at one would sign for the other.
#[test]
fn breaking_an_amount_that_the_transaction_belies_describes_nothing() {
    let paid = descriptor("wpkh(<A>)");
    let transaction = Arc::new(funding(std::slice::from_ref(&paid)));
    let mut psbt = payment(std::slice::from_ref(&paid), PsbtVersion::Two);
    psbt.inputs[0].previous_transaction = Some(Arc::clone(&transaction));
    psbt.inputs[0].witness_utxo = Some(transaction.outputs[0].clone());
    assert_eq!(psbt.describe_input(0, &paid), Ok(()));

    let told_alone = psbt.inputs[0].witness_utxo.as_mut().unwrap();
    told_alone.value.0 += 1;
    let before = psbt.clone();
    let refused = psbt.describe_input(0, &paid);
    assert_eq!(refused, Err(DescribeError::OtherTransaction));
    assert_eq!(psbt, before);
}

/// What tells where the key `A` comes from, as an output from before taproot has it and as a taproot output does.
fn named_for_both_kinds() -> (KeyPaths, TaprootKeyPaths) {
    let described = |text| {
        let mut psbt = payment(&[descriptor(text)], PsbtVersion::Two);
        psbt.inputs.remove(0)
    };
    (
        described("wpkh(<A>)").key_paths,
        described("tr(<A>)").taproot_key_paths,
    )
}

/// A PSBT may name a key for both kinds of outputs: the one that is spent says how it signs, once, and the others read what comes out.
#[test]
fn neutral_a_key_named_for_both_kinds_of_outputs_signs_as_the_output_asks() {
    let (key_paths, taproot_key_paths) = named_for_both_kinds();
    for (text, is_taproot) in [("pkh(<A>)", false), ("wpkh(<A>)", false), ("tr(<A>)", true)] {
        let mut psbt = payment(&[descriptor(text)], PsbtVersion::Two);
        psbt.inputs[0].key_paths.clone_from(&key_paths);
        psbt.inputs[0]
            .taproot_key_paths
            .clone_from(&taproot_key_paths);

        assert_eq!(psbt.sign(&keys("A")), Ok(1), "{text}");

        let input = &psbt.inputs[0];
        assert_eq!(input.partial_signatures.is_empty(), is_taproot, "{text}");
        assert_eq!(
            !input.taproot_key_signature.is_empty(),
            is_taproot,
            "{text}"
        );
        let sent = psbt.encode().unwrap();
        assert_eq!(Psbt::decode(&sent).as_ref(), Ok(&psbt), "{text}");
        psbt.finish().unwrap();
        assert!(psbt.extract().is_ok(), "{text}");
    }
}

/// A key that is only named for the other kind of outputs is not asked for: nothing is signed, and nothing changes.
#[test]
fn breaking_a_key_named_for_the_other_kind_of_outputs_alone_signs_nothing() {
    let (key_paths, taproot_key_paths) = named_for_both_kinds();
    let mut of_taproot = payment(&[descriptor("tr(<A>)")], PsbtVersion::Two);
    of_taproot.inputs[0].taproot_key_paths.clear();
    of_taproot.inputs[0].key_paths = key_paths;
    let mut before_taproot = payment(&[descriptor("wpkh(<A>)")], PsbtVersion::Two);
    before_taproot.inputs[0].key_paths.clear();
    before_taproot.inputs[0].taproot_key_paths = taproot_key_paths;

    for mut psbt in [of_taproot, before_taproot] {
        let before = psbt.clone();
        assert_eq!(psbt.sign(&keys("A")), Ok(0));
        assert_eq!(psbt, before);
    }
}

/// Until the output is told, nobody knows which kind of signature it asks for: whoever is named, in either way, hears it.
#[test]
fn breaking_a_key_of_an_output_that_is_not_told_signs_nothing_and_hears_why() {
    for text in ["wpkh(<A>)", "tr(<A>)", "tr(<B>,pk(<A>))"] {
        let mut psbt = payment(&[descriptor(text)], PsbtVersion::Two);
        psbt.inputs[0].previous_transaction = None;
        psbt.inputs[0].witness_utxo = None;
        let refused = one_error(psbt.sign(&keys("A")).map(drop));
        assert_eq!(refused, InputError::UnknownOutput, "{text}");
    }
}

/// Whoever is asked to sign less than everything is told so, and signs it only when they say it themselves.
#[test]
fn breaking_a_signature_that_covers_less_is_never_made_unasked() {
    for text in ["pkh(<A>)", "wpkh(<A>)", "tr(<A>)"] {
        let mut psbt = payment(&[descriptor(text)], PsbtVersion::Two);
        let less = SighashType::NONE.anyone_can_pay();
        psbt.inputs[0].sighash_type = Some(less);
        assert_eq!(
            one_error(psbt.sign(&keys("A")).map(drop)),
            InputError::OtherSighashType
        );
        assert_eq!(psbt.sign_covering(&keys("A"), less), Ok(1));
        // It covers no output: they may change.
        psbt.outputs[0].amount_sats += 1;
        psbt.finish()
            .unwrap_or_else(|error| panic!("{text}: {error}"));
        psbt.extract().unwrap();
    }
}

/// Who signs one input only for themselves says nothing for the others: their signers are asked for what they were asked for.
#[test]
fn neutral_an_input_that_is_not_signed_still_asks_for_the_same() {
    let descriptors = [descriptor("wpkh(<A>)"), descriptor("wpkh(<B>)")];
    let mut psbt = payment(&descriptors, PsbtVersion::Two);
    let less = SighashType::NONE.anyone_can_pay();
    let not_signed = psbt.inputs[1].clone();

    assert_eq!(psbt.sign_covering(&keys("A"), less), Ok(1));

    assert_eq!(psbt.inputs[0].sighash_type, Some(less));
    assert_eq!(psbt.inputs[1], not_signed);
    assert_eq!(psbt.sign(&keys("B")), Ok(1));
}

/// What is final stays so, and what no program here knows is kept.
#[test]
fn neutral_what_is_finished_or_unknown_is_left_as_it_is() {
    let mut psbt = payment(
        &[descriptor("wpkh(<A>)"), descriptor("wpkh(<B>)")],
        PsbtVersion::Two,
    );
    for input in &mut psbt.inputs {
        input.unknown.insert(vec![0xf0, 1], vec![2]);
    }
    psbt.sign(&keys("AB")).unwrap();
    psbt.finish_input(1).unwrap();
    assert!(!psbt.inputs[0].is_final() && psbt.inputs[1].is_final());
    let second = psbt.inputs[1].clone();

    assert_eq!(psbt.sign(&keys("AB")), Ok(0));
    psbt.finish().unwrap();

    assert_eq!(psbt.inputs[1], second);
    let input = &psbt.inputs[0];
    assert_eq!(input.unknown.len(), 1);
    assert!(input.partial_signatures.is_empty() && input.key_paths.is_empty());
    assert_eq!(one_error(psbt.finish_input(2)), InputError::NoInput);
}

/// The signers sign one after the other, or each a copy that is then combined: the transaction is the same.
#[test]
fn inverse_signing_in_turn_or_apart_gives_the_same_transaction() {
    let descriptors = [
        descriptor("wsh(multi(2,<A>,<B>,<C>))"),
        descriptor("tr(<D>,multi_a(2,<A>,<B>,<C>))"),
    ];
    let unsigned = payment(&descriptors, PsbtVersion::Zero);
    let mut in_turn = unsigned.clone();
    assert_eq!(in_turn.sign(&keys("A")), Ok(2));
    assert_eq!(in_turn.sign(&keys("AC")), Ok(2));

    let [mut apart, mut other] = [unsigned.clone(), unsigned];
    apart.sign(&keys("C")).unwrap();
    other.sign(&keys("A")).unwrap();
    apart.combine(&other).unwrap();

    in_turn.finish().unwrap();
    apart.finish().unwrap();
    assert_eq!(in_turn.extract().unwrap(), apart.extract().unwrap());
}

/// What an output says of itself is what its input will say when it is spent.
#[test]
fn derived_an_output_is_described_as_the_input_that_spends_it() {
    for (text, ..) in PAYMENTS {
        let paid = descriptor(text);
        let mut spending = payment(std::slice::from_ref(&paid), PsbtVersion::Two);
        let mut paying =
            Psbt::from_transaction(&funding(std::slice::from_ref(&paid)), PsbtVersion::Two);
        paying.describe_output(0, &paid).unwrap();
        let (input, output) = (&mut spending.inputs[0], &paying.outputs[0]);
        assert_eq!(input.redeem_script, output.redeem_script);
        assert_eq!(input.witness_script, output.witness_script);
        assert_eq!(input.key_paths, output.key_paths);
        assert_eq!(input.taproot_key_paths, output.taproot_key_paths);
        assert_eq!(input.taproot_internal_key, output.taproot_internal_key);
        let mut leaves: Vec<&Vec<u8>> = output
            .taproot_tree
            .iter()
            .map(|leaf| &leaf.script)
            .collect();
        leaves.sort_unstable();
        let known = input
            .taproot_leaf_scripts
            .keys()
            .map(|(script, _version)| script);
        assert_eq!(leaves, known.collect::<Vec<_>>());
        let written = paying.encode().unwrap();
        assert!(Psbt::decode(&written).unwrap() == paying, "{text}");
    }
}

/// An output whose key is one of the signer as it is, without any tree nor tweak: `rawtr()`, which says nothing of how it is spent.
#[test]
fn passing_an_output_whose_key_is_the_one_of_the_signer_is_signed_for() {
    let mut psbt = payment(&[descriptor("tr(<A>)")], PsbtVersion::Two);
    let input = &mut psbt.inputs[0];
    let own_key = input.taproot_internal_key.take().unwrap();
    let mut spent = input.spent_output().unwrap().clone();
    input.previous_transaction = None;
    spent.script_pubkey = [&[0x51, 0x20][..], &own_key].concat().into();
    input.witness_utxo = Some(spent);

    assert_eq!(psbt.sign(&keys("B")), Ok(0));
    assert_eq!(psbt.sign(&keys("A")), Ok(1));

    psbt.finish().unwrap();
    psbt.extract().unwrap();
}

/// The PSBT is wrong about the tree of the output: the key that it leads to is not the one of the output, and what it would sign is of no use to it.
#[test]
fn breaking_a_signature_that_the_key_of_the_output_did_not_make_is_not_given() {
    let mut psbt = payment(&[descriptor("tr(<A>)")], PsbtVersion::Two);
    psbt.inputs[0].taproot_merkle_root = Some([7; 32]);
    let before = psbt.clone();

    let refused = one_error(psbt.sign(&keys("A")).map(drop));

    assert_eq!(refused, InputError::WrongSignature);
    assert_eq!(psbt, before);
}
