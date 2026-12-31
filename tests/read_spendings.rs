// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What the reading of a spending refuses before any signature is looked at, what it sets aside, and what a PSBT lets out.

#![cfg(feature = "psbt")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

mod support;

use bitcoin2050_miniscript::descriptor::taproot::{branch_hash, leaf_hash, tap_tweak};
use bitcoin2050_miniscript::descriptor::{ChecksumRequirement, DerivedDescriptor, parse};
use bitcoin2050_miniscript::psbt::{FinishError, InputError, Psbt, PsbtVersion};
use bitcoin2050_miniscript::sighash::{SighashType, SignatureHashes};
use bitcoin2050_miniscript::spent::{ScriptKey, SpendingError, SpentKind, read_input};
use bitcoin2050_miniscript::{
    Condition, HashKind, HiddenKey, Miniscript, Network, Refusal, ScriptContext, Unsatisfied,
};
use bitcoin2050_primitives::{Transaction, TransactionOutput, Witness};
use secp256k1::{Parity, Scalar, XOnlyPublicKey};

use support::keys::bytes_of;
use support::payments::{PAYMENTS, SECRET, descriptor, funding, key, keys, payment};

/// `OP_1`: a script of one byte, and an element of one byte.
const PUSH_ONE: u8 = 0x51;
/// The first byte of an annex (BIP341).
const ANNEX_PREFIX: u8 = 0x50;
const ANNEX: [u8; 3] = [ANNEX_PREFIX, 1, 2];
/// In the witness of `wsh(pkh(KEY))`: the signature, the key, the script.
const SHOWN_KEY_PLACE: usize = 1;
/// In the witness of `wsh(multi(2,…))`: the element that `multi` does not read, the two signatures, the script.
const SECOND_SIGNATURE_PLACE: usize = 2;
/// In the witness of a leaf: what the leaf reads, its script, its control block.
const LEAF_SCRIPT_PLACE: usize = 1;
/// `OP_NOP`: one byte more at the end of a script makes another script.
const NO_OPERATION: u8 = 0x61;
/// Both leaves of this tree ask for one signature, and weigh the same.
const TWO_LEAVES_OF_ONE_WEIGHT: &str = "tr(<A>,{pk(<B>),pk(<C>)})";
/// The deepest leaf of a tree (BIP341).
const MOST_BRANCHES: usize = 128;
/// The version of the leaves that have a meaning (BIP342).
const TAPSCRIPT_LEAF: u8 = 0xc0;
/// Any hash, for what is beside the way from a leaf to the root.
const HASH_BESIDE: [u8; 32] = [3; 32];
/// `OP_1`, then the push of the 32 bytes of the key: the start of the script of a taproot output.
const TAPROOT_OUTPUT: [u8; 2] = [PUSH_ONE, PUSH_32_BYTES];
const PUSH_32_BYTES: u8 = 32;
/// `OP_CHECKSIG`.
const CHECK_SIGNATURE: u8 = 0xac;
const SCHNORR_SIGNATURE_BYTES: usize = 64;
/// A byte in the middle of a signature, of ECDSA or of Schnorr, in a witness or behind the push of a script.
const BYTE_OF_A_SIGNATURE: usize = 10;
/// The key `B` of the payments, which signs none of the outputs of one key here.
const ANOTHER_KEY_NAME: u8 = 2;
/// The payments whose input does not show all of their output: a key behind its hash that did not sign, and two leaves of a tree of three.
const PLACES_NOT_SHOWN_WHOLE: [usize; 3] = [9, 17, 18];
/// The hashes of `SECRET`, 32 bytes of 7: SHA-256 twice, RIPEMD-160, and RIPEMD-160 of SHA-256.
const HASHES_OF_THE_SECRET: [(HashKind, &str, &str); 3] = [
    (
        HashKind::Hash256,
        "hash256",
        "eb60bdee05596734335a93786236c2df6642b9f2730ff30e5242e6d4c1f3fec1",
    ),
    (
        HashKind::Ripemd160,
        "ripemd160",
        "8a82f7562a7b7c9beca3ae2a43ce1080b2457039",
    ),
    (
        HashKind::Hash160,
        "hash160",
        "b566a3eecce809896361988823cd2f423fe800e7",
    ),
];

/// The expression of the signature of one key.
type OneKeyExpression = Miniscript<HiddenKey<ScriptKey>>;
/// What makes this expression of a key, as anybody may.
type MadeOfOneKey = fn(HiddenKey<ScriptKey>) -> OneKeyExpression;

/// Which script of an input is changed.
#[derive(Debug, Clone, Copy)]
enum ChangedScript {
    /// The one behind a P2SH output.
    Redeem,
    /// The one behind a P2WSH output.
    Witness,
}

/// An output, and the transaction that spends it.
struct Spent {
    output: TransactionOutput,
    transaction: Transaction,
}

impl Spent {
    fn witness(&self) -> Vec<Vec<u8>> {
        self.transaction.inputs[0].witness.to_items()
    }

    fn set_witness(&mut self, elements: &[Vec<u8>]) {
        self.transaction.inputs[0].witness = Witness::from_items(elements);
    }

    fn read_error(&self) -> Option<SpendingError> {
        read_input(&self.transaction, 0, &self.output.script_pubkey).err()
    }

    /// The elements that the spending keeps.
    fn elements(&self) -> Vec<Vec<u8>> {
        let spending = read_input(&self.transaction, 0, &self.output.script_pubkey).unwrap();
        spending.elements().map(<[u8]>::to_vec).collect()
    }
}

/// A PSBT that spends the output of `text`, signed by `signers` and finished.
fn finished(text: &str, signers: &str) -> Psbt {
    let mut psbt = payment(&[descriptor(text)], PsbtVersion::Zero);
    psbt.sign(&keys(signers)).unwrap();
    psbt.finish()
        .unwrap_or_else(|error| panic!("{text}: {error}"));
    psbt
}

/// The output of `text`, spent by `signers`.
fn spent(text: &str, signers: &str) -> Spent {
    let transaction = finished(text, signers).extract().unwrap();
    let output = funding(&[descriptor(text)]).outputs[0].clone();
    Spent {
        output,
        transaction,
    }
}

/// The output script of the descriptor that `text` writes, whether it says how the output is spent or not.
fn output_script_of(text: &str) -> Vec<u8> {
    let parsed = parse(text, Network::MAINNET, ChecksumRequirement::Optional);
    let parsed = parsed.unwrap_or_else(|error| panic!("{text}: {}", error.message));
    let (expanded, _cache) = parsed.descriptors[0].expand(0, None, None).unwrap();
    assert_eq!(expanded.script_pubkeys.len(), 1, "{text}");
    expanded.script_pubkeys[0].clone()
}

fn one_error(finished: Result<(), FinishError>) -> InputError {
    match finished {
        Err(FinishError::Inputs(errors)) if errors.len() == 1 => errors[0].1,
        other => panic!("{other:?}"),
    }
}

/// The last of two elements or more that starts with the byte of an annex is one (BIP341): the spending is read without it.
#[test]
fn passing_the_annex_of_a_taproot_input_is_set_aside() {
    let outputs = [
        ("tr(<A>)", "A", SpentKind::TaprootKey),
        ("tr(<A>,pk(<B>))", "B", SpentKind::TaprootLeaf),
    ];
    for (text, signers, kind) in outputs {
        let mut spent = spent(text, signers);
        let elements_without_annex = spent.elements();
        let mut witness = spent.witness();
        witness.push(ANNEX.to_vec());
        spent.set_witness(&witness);

        let spending = read_input(&spent.transaction, 0, &spent.output.script_pubkey).unwrap();
        assert_eq!(spending.kind(), kind, "{text}");
        assert!(spending.conditions().is_ok(), "{text}");
        assert_eq!(spent.elements(), elements_without_annex, "{text}");
    }
}

/// Each kind of hash is the one of its secret, as SHA-256 is in the other tests.
#[test]
fn passing_a_secret_is_read_under_each_kind_of_hash() {
    for (kind, name, hash) in HASHES_OF_THE_SECRET {
        let text = format!("wsh(and_v(v:pk(<A>),{name}({hash})))");
        let descriptors = [descriptor(&text)];
        let mut psbt = payment(&descriptors, PsbtVersion::Zero);
        let preimages = &mut psbt.inputs[0].preimages;
        let known = match kind {
            HashKind::Sha256 => &mut preimages.sha256,
            HashKind::Hash256 => &mut preimages.hash256,
            HashKind::Ripemd160 => &mut preimages.ripemd160,
            HashKind::Hash160 => &mut preimages.hash160,
        };
        known.insert(bytes_of(hash), SECRET.to_vec());
        psbt.sign(&keys("A")).unwrap();
        psbt.finish()
            .unwrap_or_else(|error| panic!("{text}: {error}"));
        let transaction = psbt.extract().unwrap();

        let funding = funding(&descriptors);
        let spent_output = &funding.outputs[0];
        let hashes = SignatureHashes::new(&transaction, vec![Some(spent_output)]);
        let spending = read_input(&transaction, 0, &spent_output.script_pubkey).unwrap();
        let verified = spending.verified_conditions(&hashes, 0).unwrap();
        let shows_the_secret = verified.iter().any(|met| {
            matches!(met.condition, Condition::Preimage { preimage, .. } if preimage == SECRET)
        });
        assert!(shows_the_secret, "{text}");
    }
}

/// Each signature of an input is verified over the hash of its own type: the hash made for the first one is not the one of the second.
#[test]
fn passing_signatures_of_two_types_in_one_input_are_each_verified_over_their_own_hash() {
    let text = "wsh(multi(2,<A>,<B>,<C>))";
    let mut spent = spent(text, "AB");
    let covering_one_output = SighashType::SINGLE;
    let mut signed_otherwise = payment(&[descriptor(text)], PsbtVersion::Zero);
    signed_otherwise.inputs[0].sighash_type = Some(covering_one_output);
    let signed_count = signed_otherwise.sign_covering(&keys("B"), covering_one_output);
    assert_eq!(signed_count, Ok(1));
    let signatures = &signed_otherwise.inputs[0].partial_signatures;
    let (_key, signature_of_one_output) = signatures.iter().next().unwrap();

    let mut witness = spent.witness();
    assert_ne!(witness[SECOND_SIGNATURE_PLACE], signature_of_one_output);
    witness[SECOND_SIGNATURE_PLACE] = signature_of_one_output.to_vec();
    spent.set_witness(&witness);

    let hashes = SignatureHashes::new(&spent.transaction, vec![Some(&spent.output)]);
    let spending = read_input(&spent.transaction, 0, &spent.output.script_pubkey).unwrap();
    let verified = spending.verified_conditions(&hashes, 0);
    assert!(verified.is_ok(), "{verified:?}");
}

/// Nodes refuse a script in the input of an output that reads its witness alone (BIP141, BIP341).
#[test]
fn breaking_a_script_in_the_input_of_a_witness_output_is_refused() {
    let outputs = [
        ("wpkh(<A>)", "A"),
        ("wsh(multi(2,<A>,<B>,<C>))", "BC"),
        ("tr(<A>)", "A"),
        ("tr(<A>,pk(<B>))", "B"),
    ];
    for (text, signers) in outputs {
        let mut spent = spent(text, signers);
        spent.transaction.inputs[0].script_sig = vec![PUSH_ONE];
        assert_eq!(
            spent.read_error(),
            Some(SpendingError::UnusedScriptSig),
            "{text}"
        );
    }
}

/// Nodes refuse a witness in the input of an output from before segwit (BIP141).
#[test]
fn breaking_a_witness_in_the_input_of_an_output_from_before_segwit_is_refused() {
    let outputs = [
        ("pk(<A>)", "A"),
        ("pkh(<A>)", "A"),
        ("sh(multi(2,<A>,<B>,<C>))", "AB"),
    ];
    for (text, signers) in outputs {
        let mut spent = spent(text, signers);
        spent.set_witness(&[vec![PUSH_ONE]]);
        assert_eq!(
            spent.read_error(),
            Some(SpendingError::UnusedWitness),
            "{text}"
        );
    }
}

/// A control block is 33 bytes, then 32 for each branch (BIP341): with one byte more nodes refuse it, though what comes before leads to the output.
#[test]
fn breaking_a_control_block_with_a_byte_left_over_is_refused() {
    let mut spent = spent("tr(<A>,pk(<B>))", "B");
    let mut witness = spent.witness();
    witness.last_mut().unwrap().push(0);
    spent.set_witness(&witness);
    assert_eq!(spent.read_error(), Some(SpendingError::BadControlBlock));
}

/// A key that is not the one of the hash is refused as such, even by who trusts the signatures.
#[test]
fn breaking_another_key_than_the_one_of_the_hash_is_refused() {
    let mut spent = spent("wsh(pkh(<A>))", "A");
    let mut witness = spent.witness();
    let another_key = key(ANOTHER_KEY_NAME).public_key().to_bytes();
    assert_ne!(witness[SHOWN_KEY_PLACE], another_key);
    witness[SHOWN_KEY_PLACE] = another_key;
    spent.set_witness(&witness);

    let spending = read_input(&spent.transaction, 0, &spent.output.script_pubkey).unwrap();
    let refused = spending.conditions().unwrap_err();
    assert_eq!(refused.refusal, Refusal::WrongKey);
}

/// The witness of an output of one key is its signature, then its key: an element between the two is refused, though the signature is right.
#[test]
fn breaking_an_element_between_the_signature_and_the_key_is_refused() {
    for text in ["wpkh(<A>)", "sh(wpkh(<A>))"] {
        let mut spent = spent(text, "A");
        let mut witness = spent.witness();
        witness.insert(SHOWN_KEY_PLACE, vec![PUSH_ONE]);
        spent.set_witness(&witness);

        let hashes = SignatureHashes::new(&spent.transaction, vec![Some(&spent.output)]);
        let spending = read_input(&spent.transaction, 0, &spent.output.script_pubkey).unwrap();
        let verified = spending.verified_conditions(&hashes, 0).unwrap_err();
        assert_eq!(verified.refusal, Refusal::WrongSignature, "{text}");
        let trusted = spending.conditions().unwrap_err();
        assert_eq!(trusted.refusal, Refusal::WrongSignature, "{text}");
    }
}

/// The script that a PSBT gives for an output is the one of its hash, or nothing is finished.
#[test]
fn breaking_a_script_that_is_not_the_one_of_the_output_finishes_nothing() {
    let outputs = [
        ("sh(multi(2,<A>,<B>,<C>))", "AB", ChangedScript::Redeem),
        ("sh(wsh(multi(1,<A>,<B>)))", "B", ChangedScript::Redeem),
        ("sh(wsh(multi(1,<A>,<B>)))", "B", ChangedScript::Witness),
        ("wsh(multi(2,<A>,<B>,<C>))", "BC", ChangedScript::Witness),
    ];
    for (text, signers, changed) in outputs {
        let mut psbt = payment(&[descriptor(text)], PsbtVersion::Zero);
        assert!(psbt.sign(&keys(signers)).unwrap() > 0, "{text}");
        let input = &mut psbt.inputs[0];
        let script = match changed {
            ChangedScript::Redeem => &mut input.redeem_script,
            ChangedScript::Witness => &mut input.witness_script,
        };
        script.push(NO_OPERATION);
        assert_eq!(
            one_error(psbt.finish()),
            InputError::Spending(SpendingError::WrongScript),
            "{text} {changed:?}"
        );
    }
}

/// What is taken out of a PSBT is verified: final scripts whose signature was changed stay in.
#[test]
fn breaking_final_scripts_whose_signature_is_wrong_are_not_taken_out() {
    for text in ["pkh(<A>)", "wpkh(<A>)", "tr(<A>)"] {
        let mut psbt = finished(text, "A");
        let input = &mut psbt.inputs[0];
        if input.final_script_sig.is_empty() {
            let mut witness = input.final_witness.to_items();
            witness[0][BYTE_OF_A_SIGNATURE] ^= 1;
            input.final_witness = Witness::from_items(&witness);
        } else {
            input.final_script_sig[BYTE_OF_A_SIGNATURE] ^= 1;
        }
        let InputError::Refused(refused) = one_error(psbt.extract().map(drop)) else {
            panic!("{text}: another error than a refusal");
        };
        assert_eq!(refused.refusal, Refusal::WrongSignature, "{text}");
    }
}

/// An input that asks for a type of signature is not finished with signatures of another type, of ECDSA or of Schnorr.
#[test]
fn breaking_signatures_of_another_type_than_the_input_asks_for_finish_nothing() {
    let outputs = [
        ("pkh(<A>)", "A"),
        ("wpkh(<A>)", "A"),
        ("wsh(multi(2,<A>,<B>,<C>))", "AB"),
        ("tr(<A>)", "A"),
        ("tr(<A>,pk(<B>))", "B"),
    ];
    for (text, signers) in outputs {
        let mut psbt = payment(&[descriptor(text)], PsbtVersion::Two);
        assert!(psbt.sign(&keys(signers)).unwrap() > 0, "{text}");
        psbt.inputs[0].sighash_type = Some(SighashType::SINGLE);
        assert_eq!(
            one_error(psbt.finish()),
            InputError::OtherSighashType,
            "{text}"
        );
    }
}

/// A lone element is the signature, whatever its first byte: an annex is never alone (BIP341).
#[test]
fn neutral_a_lone_element_that_starts_as_an_annex_is_read_as_the_signature() {
    let mut spent = spent("tr(<A>)", "A");
    let mut witness = spent.witness();
    witness[0][0] = ANNEX_PREFIX;
    spent.set_witness(&witness);

    let spending = read_input(&spent.transaction, 0, &spent.output.script_pubkey).unwrap();
    assert_eq!(spending.kind(), SpentKind::TaprootKey);
    assert_eq!(spent.elements(), witness);
}

/// The descriptor that a spending writes makes its output again; it writes none when the input does not show all of the output.
#[test]
fn inverse_the_descriptor_written_of_a_spending_makes_its_output_again() {
    let descriptors: Vec<DerivedDescriptor> = PAYMENTS
        .iter()
        .map(|payment| descriptor(payment.0))
        .collect();
    let mut whole = payment(&descriptors, PsbtVersion::Zero);
    for (place, payment) in PAYMENTS.iter().enumerate() {
        let mut own = whole.clone();
        assert!(own.sign(&keys(payment.1)).unwrap() > 0);
        whole.inputs[place] = own.inputs[place].clone();
    }
    whole.finish().unwrap_or_else(|error| panic!("{error}"));
    let transaction = whole.extract().unwrap();
    let funding = funding(&descriptors);

    for (place, (text, ..)) in PAYMENTS.iter().enumerate() {
        let script = &funding.outputs[place].script_pubkey;
        let spending = read_input(&transaction, place, script).unwrap();
        let written = spending.descriptor_text();
        let is_shown_whole = !PLACES_NOT_SHOWN_WHOLE.contains(&place);
        assert_eq!(written.is_some(), is_shown_whole, "{text}: {written:?}");
        if let Some(written) = written {
            let made_again = output_script_of(&written);
            assert_eq!(made_again.as_slice(), script.as_ref(), "{text}: {written}");
        }
    }
}

/// The expression that is made for an output of one key is the one that anybody makes of that key: equal to it, not only written alike.
#[test]
fn derived_the_expression_made_for_one_key_is_equal_to_the_one_made_of_that_key() {
    let outputs: [(&str, MadeOfOneKey); 3] = [
        ("wpkh(<A>)", |key| {
            Miniscript::pkh(ScriptContext::WitnessV0, key)
        }),
        ("sh(wpkh(<A>))", |key| {
            Miniscript::pkh(ScriptContext::WitnessV0, key)
        }),
        ("tr(<A>)", |key| {
            Miniscript::pk(ScriptContext::Tapscript, key)
        }),
    ];
    for (text, made_of) in outputs {
        let spent = spent(text, "A");
        let spending = read_input(&spent.transaction, 0, &spent.output.script_pubkey).unwrap();
        let expression = spending.expression();
        let key = expression.keys()[0];
        assert_eq!(*expression, made_of(key), "{text}");
    }
}

/// Of leaves that weigh the same, the one that is kept is the first in the order of their scripts: the same witness each time.
#[test]
fn derived_of_two_leaves_that_weigh_the_same_the_first_is_kept() {
    let mut psbt = payment(&[descriptor(TWO_LEAVES_OF_ONE_WEIGHT)], PsbtVersion::Zero);
    assert_eq!(psbt.sign(&keys("BC")), Ok(2));
    let known_leaves = &psbt.inputs[0].taproot_leaf_scripts;
    assert_eq!(known_leaves.len(), 2);
    let (first_script, _version) = known_leaves.keys().next().unwrap().clone();

    psbt.finish().unwrap();

    let witness = psbt.inputs[0].final_witness.to_items();
    assert_eq!(witness[LEAF_SCRIPT_PLACE], first_script);
}

/// A leaf `pk(<B>)` with `branches` hashes beside its way to the root, in an output of the key `A`, and what opens it.
fn leaf_under(branches: usize) -> Spent {
    let internal_key = key(1).public_key().x_only();
    let leaf_key = key(2).public_key().x_only();
    let leaf_script = [&[PUSH_32_BYTES][..], &leaf_key, &[CHECK_SIGNATURE]].concat();
    let path = vec![HASH_BESIDE; branches];
    let leaf = leaf_hash(TAPSCRIPT_LEAF, &leaf_script);
    let root = path
        .iter()
        .fold(leaf, |below, beside| branch_hash(&below, beside));

    let tweak = Scalar::from_be_bytes(tap_tweak(&internal_key, Some(&root))).unwrap();
    let untweaked = XOnlyPublicKey::from_byte_array(internal_key).unwrap();
    let (output_key, parity) = untweaked.add_tweak(&tweak).unwrap();
    let first_byte = TAPSCRIPT_LEAF | u8::from(parity == Parity::Odd);
    let control_block = [&[first_byte][..], &internal_key, path.as_flattened()].concat();

    let mut spent = spent("tr(<A>)", "A");
    spent.output.script_pubkey = [&TAPROOT_OUTPUT[..], &output_key.to_byte_array()]
        .concat()
        .into();
    spent.set_witness(&[vec![1; SCHNORR_SIGNATURE_BYTES], leaf_script, control_block]);
    spent
}

/// The tree of a taproot output has 128 levels at most (BIP341): a leaf at the last one is read, and one below is refused, though it is in the tree.
#[test]
fn breaking_a_leaf_under_more_than_128_branches_is_refused() {
    for branches in [0, 1, MOST_BRANCHES] {
        assert_eq!(leaf_under(branches).read_error(), None, "{branches}");
    }
    let too_deep = leaf_under(MOST_BRANCHES + 1);
    assert_eq!(too_deep.read_error(), Some(SpendingError::BadControlBlock));
}

/// A leaf that does not open has its own reason. It is told when the leaf is alone; of several, each may have another one.
#[test]
fn breaking_the_only_leaf_says_why_it_does_not_open() {
    let mut one_leaf = payment(&[descriptor("tr(<A>,pk(<B>))")], PsbtVersion::Zero);
    let known_leaves = &mut one_leaf.inputs[0].taproot_leaf_scripts;
    let (_leaf, control_blocks) = known_leaves.pop_first().unwrap();
    known_leaves.insert((vec![NO_OPERATION], TAPSCRIPT_LEAF), control_blocks.clone());
    let mut two_leaves = one_leaf.clone();
    let another_leaf = (vec![NO_OPERATION; 2], TAPSCRIPT_LEAF);
    two_leaves.inputs[0]
        .taproot_leaf_scripts
        .insert(another_leaf, control_blocks);

    let alone = one_error(one_leaf.finish());
    let of_two = one_error(two_leaves.finish());

    assert!(
        matches!(alone, InputError::Spending(SpendingError::Script(_))),
        "{alone:?}"
    );
    assert_eq!(of_two, InputError::Unsatisfied(Unsatisfied::Missing));
}

/// The inputs that are not finished are written one after the other, each with its place and its reason.
#[test]
fn derived_the_inputs_that_are_not_finished_are_written_one_after_the_other() {
    let (first, second) = (InputError::NotFinished, InputError::UnknownOutput);
    let both = FinishError::Inputs(vec![(0, first), (2, second)]);
    assert_eq!(
        both.to_string(),
        format!("input 0: {first}; input 2: {second}")
    );
    let alone = FinishError::Inputs(vec![(1, first)]);
    assert_eq!(alone.to_string(), format!("input 1: {first}"));
}
