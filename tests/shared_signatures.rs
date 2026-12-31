// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Keys that several have together (BIP327): each of them signs its own copy of a PSBT, twice, and the payment is finished as if one key had signed.

#![cfg(all(feature = "psbt", feature = "std"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

mod support;

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;

use bitcoin2050_miniscript::Unsatisfied;
use bitcoin2050_miniscript::descriptor::{DerivedDescriptor, KeyOrigin, SigningKeys};
use bitcoin2050_miniscript::keys::PublicKey;
use bitcoin2050_miniscript::keys::extended::{ExtendedPrivateKey, ExtendedPublicKey};
use bitcoin2050_miniscript::keys::path::KeyPath;
use bitcoin2050_miniscript::psbt::musig::{Cosigner, NoRandomness, NonceTrouble, SecretNonces};
use bitcoin2050_miniscript::psbt::{
    EXTENDED_KEY_BYTES, FinishError, GlobalKey, InputError, NO_LEAF, Psbt, PsbtVersion,
};
use bitcoin2050_miniscript::sighash::SighashType;

use support::payments::{descriptor, key, keys, payment};

/// What is paid, and who signs. A letter in lower case is the extended key of the same private key.
const SHARED: [(&str, &str); 9] = [
    ("tr(musig(<A>,<B>,<C>))", "ABC"),
    ("tr(musig(<a>,<b>)/0/*)", "AB"),
    ("tr(musig(<A>,<B>),pk(<D>))", "AB"),
    ("tr(<D>,pk(musig(<A>,<B>)))", "AB"),
    ("tr(<D>,pk(musig(<a>,<b>,<c>)/7/*))", "ABC"),
    ("tr(<D>,and_v(v:pkh(musig(<A>,<B>)),older(144)))", "AB"),
    ("tr(<D>,{pk(<E>),pk(musig(<a>,<b>)/1/2/*)})", "AB"),
    (
        "tr(<D>,and_v(v:pk(musig(<A>,<B>)),pk(musig(<B>,<C>))))",
        "ABC",
    ),
    (
        "tr(<D>,multi_a(2,musig(<A>,<B>),<E>,musig(<B>,<C>)))",
        "ABC",
    ),
];

/// Randomness of this process alone, never twice the same.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the randomness of a system may fail"
)]
fn randomness(bytes: &mut [u8; 32]) -> Result<(), NoRandomness> {
    for part in bytes.chunks_mut(size_of::<u64>()) {
        let drawn = RandomState::new().build_hasher().finish();
        part.copy_from_slice(&drawn.to_le_bytes());
    }
    Ok(())
}

const fn no_randomness(_bytes: &mut [u8; 32]) -> Result<(), NoRandomness> {
    Err(NoRandomness)
}

/// Somebody who has some of the keys.
struct Signer {
    keys: SigningKeys,
    secret_nonces: Arc<SecretNonces>,
}

impl Signer {
    fn new(letters: &str) -> Signer {
        Signer {
            keys: keys(letters),
            secret_nonces: Arc::new(SecretNonces::new(randomness)),
        }
    }

    /// One for each letter.
    fn each(letters: &str) -> Vec<Signer> {
        let letters = letters.char_indices();
        let one = |(place, letter): (usize, char)| place..place + letter.len_utf8();
        let names = letters.map(one).map(|place| &"ABCDEF"[place]);
        names.map(Signer::new).collect()
    }

    fn cosigner(&self) -> Cosigner<'_> {
        Cosigner::new(&self.keys, &self.secret_nonces)
    }

    /// How many nonces and partial signatures it gives.
    fn sign(&self, psbt: &mut Psbt) -> (usize, usize) {
        let given = psbt.sign_with_others(&self.cosigner()).unwrap();
        assert_eq!(given.troubles, []);
        (given.nonces, given.signatures)
    }
}

/// Each signer gets the PSBT as it is sent, and gives it back; what they all gave is brought together.
fn round(psbt: &Psbt, signers: &[Signer]) -> Psbt {
    let sent = psbt.to_base64().unwrap();
    let mut together = psbt.clone();
    for signer in signers {
        let mut own: Psbt = sent.parse().unwrap();
        signer.sign(&mut own);
        together.combine(&own).unwrap();
    }
    together
}

fn one_error(finished: Result<(), FinishError>) -> InputError {
    match finished {
        Err(FinishError::Inputs(errors)) if errors.len() == 1 => errors[0].1,
        other => panic!("{other:?}"),
    }
}

fn payment_of(text: &str) -> Psbt {
    payment(&[descriptor(text)], PsbtVersion::Two)
}

#[test]
fn passing_every_signer_gives_its_nonces_then_its_signatures_and_the_payment_is_finished() {
    let descriptors: Vec<DerivedDescriptor> =
        SHARED.iter().map(|(text, _)| descriptor(text)).collect();
    for version in [PsbtVersion::Zero, PsbtVersion::Two] {
        let signers = Signer::each("ABC");
        let psbt = payment(&descriptors, version);

        let mut signed = round(&round(&psbt, &signers), &signers);
        signed.finish().unwrap_or_else(|error| panic!("{error}"));

        let transaction = signed.extract().unwrap();
        for (input, (text, _)) in transaction.inputs.iter().zip(SHARED) {
            let is_by_the_key = text.starts_with("tr(musig");
            assert_eq!(input.witness.item_count() == 1, is_by_the_key, "{text}");
        }
    }
}

/// Nobody but the participants themselves counts them: the witness is the one of a single key.
#[test]
fn derived_the_signature_of_several_keys_is_as_long_as_the_one_of_a_single_key() {
    let signers = Signer::each("ABC");
    let mut signed = round(
        &round(&payment_of("tr(musig(<A>,<B>,<C>))"), &signers),
        &signers,
    );
    signed.finish().unwrap();
    let only_element = signed.inputs[0].final_witness.only_item();
    assert_eq!(only_element.map(<[u8]>::len), Some(64));
}

/// The last to sign is not there: the others gave what they could, and nothing is finished.
#[test]
fn breaking_without_one_of_the_signers_nothing_is_finished() {
    for (text, letters) in SHARED {
        let signers = Signer::each(letters);
        let (last, others) = signers.split_last().unwrap();
        let every_nonce = round(&payment_of(text), &signers);
        let mut without_the_last = round(&every_nonce, others);
        let before = without_the_last.clone();
        assert_eq!(
            one_error(without_the_last.finish()),
            InputError::Unsatisfied(Unsatisfied::Missing),
            "{text}"
        );
        assert_eq!(without_the_last, before);

        last.sign(&mut without_the_last);
        without_the_last.finish().unwrap();
    }
}

/// Nobody signs before the nonces of all are there: what is signed with some of them would be good for nothing.
#[test]
fn breaking_nobody_signs_before_every_nonce_is_there() {
    let signers = Signer::each("ABC");
    let mut psbt = round(&payment_of("tr(musig(<A>,<B>,<C>))"), &signers[..2]);
    assert_eq!(signers[0].sign(&mut psbt), (0, 0));
    assert_eq!(signers[2].sign(&mut psbt), (1, 0));
    assert_eq!(signers[0].sign(&mut psbt), (0, 1));
}

/// Once the key of the output has signed, or the input is final, nothing more is asked of those who share a leaf: no nonce is shown for nothing.
#[test]
fn neutral_an_input_that_is_signed_asks_for_no_nonce() {
    let participant = Signer::new("A");
    let not_signed = payment_of("tr(<D>,pk(musig(<A>,<B>)))");
    let mut signed_by_the_key = not_signed.clone();
    assert_eq!(signed_by_the_key.sign(&keys("D")), Ok(1));
    let mut finished = signed_by_the_key.clone();
    finished.finish().unwrap();

    for mut psbt in [signed_by_the_key, finished] {
        let before = psbt.clone();
        assert_eq!(participant.sign(&mut psbt), (0, 0));
        assert_eq!(psbt, before);
    }
    assert_eq!(participant.sign(&mut not_signed.clone()), (1, 0));
}

/// The participants of a key are told, and not the output that they spend: they hear why they give nothing. When it is an output of another kind,
/// nothing is asked of them.
#[test]
fn breaking_the_participants_of_an_output_that_is_not_told_hear_why() {
    let participant = Signer::new("A");
    let shared = payment_of("tr(musig(<A>,<B>))");
    let mut not_told = shared.clone();
    not_told.inputs[0].previous_transaction = None;
    not_told.inputs[0].witness_utxo = None;
    let refused = not_told.sign_with_others(&participant.cosigner());
    assert_eq!(one_error(refused.map(drop)), InputError::UnknownOutput);

    let mut of_another_kind = payment_of("wpkh(<D>)");
    let participants = &shared.inputs[0].musig_participants;
    of_another_kind.inputs[0]
        .musig_participants
        .clone_from(participants);
    assert_eq!(participant.sign(&mut of_another_kind), (0, 0));
}

/// A share that somebody else wrote in the name of a signer is not good; the signer puts its own in its place.
#[test]
fn breaking_a_wrong_share_finishes_nothing_until_its_signer_gives_the_right_one() {
    let signers = Signer::each("AB");
    let mut psbt = round(&payment_of("tr(<D>,pk(musig(<A>,<B>)))"), &signers);
    signers[0].sign(&mut psbt);
    let [(session, given)] = psbt.inputs[0]
        .musig_partial_signatures
        .iter()
        .collect::<Vec<_>>()[..]
    else {
        panic!("one session");
    };
    let (session, right) = (*session, *given.values().next().unwrap());
    let participants = psbt.inputs[0].musig_participants.values().next().unwrap();
    let signed = &psbt.inputs[0].musig_partial_signatures[&session];
    let not_yet = participants.iter().find(|key| !signed.contains_key(*key));
    let last = *not_yet.unwrap();
    let shares = psbt.inputs[0].musig_partial_signatures.get_mut(&session);
    shares.unwrap().insert(last, right);
    assert_eq!(
        one_error(psbt.clone().finish()),
        InputError::Unsatisfied(Unsatisfied::Missing)
    );

    assert_eq!(signers[1].sign(&mut psbt), (0, 1));
    psbt.finish().unwrap();
}

/// A program that was started again has other nonces: it does not sign, and says why. Nor does a copy from before the signature sign again.
#[test]
fn breaking_a_nonce_that_cannot_sign_is_told_with_its_reason() {
    let signers = Signer::each("AB");
    let started_again = Signer::new("A");
    let every_nonce = round(&payment_of("tr(musig(<A>,<B>))"), &signers);
    let trouble_of = |signer: &Signer| {
        let mut own = every_nonce.clone();
        let given = own.sign_with_others(&signer.cosigner()).unwrap();
        assert_eq!((given.nonces, given.signatures), (0, 0));
        assert_eq!(own, every_nonce);
        given.troubles
    };

    assert_eq!(trouble_of(&started_again), [(0, NonceTrouble::Unknown)]);
    assert_eq!(signers[0].sign(&mut every_nonce.clone()), (0, 1));
    assert_eq!(trouble_of(&signers[0]), [(0, NonceTrouble::Signed)]);
}

#[test]
fn breaking_without_randomness_there_is_no_nonce() {
    let own_keys = keys("A");
    let secret_nonces = Arc::new(SecretNonces::new(no_randomness));
    let mut psbt = payment_of("tr(musig(<A>,<B>))");
    let before = psbt.clone();
    let given = psbt.sign_with_others(&Cosigner::new(&own_keys, &secret_nonces));
    assert_eq!(given.unwrap().troubles, [(0, NonceTrouble::NoRandomness)]);
    assert_eq!(psbt, before);
}

/// An input that asks for less than everything is signed so only when the signer says it too.
#[test]
fn breaking_a_signer_does_not_cover_less_than_it_thinks() {
    let signers = Signer::each("AB");
    let mut psbt = payment_of("tr(musig(<A>,<B>))");
    psbt.inputs[0].sighash_type = Some(SighashType::NONE);
    let refused = psbt.sign_with_others(&signers[0].cosigner());
    assert_eq!(one_error(refused.map(drop)), InputError::OtherSighashType);
}

#[test]
fn inverse_the_signers_may_agree_to_cover_one_output_alone() {
    let signers = Signer::each("AB");
    let mut psbt = payment_of("tr(<D>,pk(musig(<A>,<B>)))");
    for _round in 0..2 {
        for signer in &signers {
            let cosigner = signer.cosigner();
            let given = psbt.sign_with_others_covering(&cosigner, SighashType::SINGLE);
            assert_eq!(given.unwrap().troubles, []);
        }
    }
    psbt.finish().unwrap();
    let signature = psbt.inputs[0].final_witness.items().next().unwrap();
    assert_eq!((signature.len(), signature[64]), (65, 3));
}

/// Whoever is asked again, or has none of the keys, changes nothing.
#[test]
fn neutral_a_signer_gives_nothing_twice_and_a_stranger_nothing_at_all() {
    let signers = Signer::each("AB");
    let mut psbt = payment_of("tr(musig(<A>,<B>),pk(musig(<B>,<A>)))");
    assert_eq!(signers[0].sign(&mut psbt), (2, 0));
    let once = psbt.clone();
    assert_eq!(signers[0].sign(&mut psbt), (0, 0));
    assert_eq!(Signer::new("CDEF").sign(&mut psbt), (0, 0));
    assert_eq!(psbt, once);

    assert_eq!(signers[1].sign(&mut psbt), (2, 0));
    assert_eq!(signers[1].sign(&mut psbt), (0, 2));
    let signed = psbt.clone();
    assert_eq!(signers[1].sign(&mut psbt), (0, 0));
    assert_eq!(psbt, signed);
}

/// One wallet may have several of the keys.
#[test]
fn neutral_a_wallet_that_has_two_of_the_keys_signs_for_both() {
    let both = Signer::new("AB");
    let mut psbt = payment_of("tr(musig(<a>,<b>)/0/*)");
    assert_eq!(both.sign(&mut psbt), (2, 0));
    assert_eq!(both.sign(&mut psbt), (0, 2));
    psbt.finish().unwrap();
}

/// What the PSBT says of a key of the wallet is not looked at when the wallet knows better.
#[test]
fn breaking_a_psbt_that_lies_about_a_key_of_the_wallet_is_not_believed() {
    let paid = descriptor("tr(<D>,pk(musig(<a>,<b>)/7/*))");
    let signers = Signer::each("AB");
    let mut lying = payment(std::slice::from_ref(&paid), PsbtVersion::Two);
    let input = &mut lying.inputs[0];
    for participants in input.musig_participants.values_mut() {
        participants.pop();
    }
    for (_leaves, origin) in input.taproot_key_paths.values_mut() {
        origin.fingerprint = [0; 4];
    }

    assert_eq!(signers[0].sign(&mut lying.clone()), (0, 0));

    for _round in 0..2 {
        for signer in &signers {
            let knowing = signer.cosigner().knowing(&paid);
            let given = lying.sign_with_others(&knowing).unwrap();
            assert_eq!(given.nonces + given.signatures, 1);
        }
    }
    let shares = lying.inputs[0].musig_partial_signatures.values().next();
    assert_eq!(shares.unwrap().len(), 2);
}

/// Who makes the key, where each of them comes from, and in which leaf it signs (BIP373).
#[test]
fn derived_the_participants_and_their_ways_are_told_to_the_signers() {
    let paid = descriptor("tr(musig(<a>,<b>)/0/*,pk(musig(<C>,<A>)))");
    let mut psbt = payment(std::slice::from_ref(&paid), PsbtVersion::Two);
    let mut change = psbt.outputs[0].clone();
    change.script_pubkey = paid.script_pubkey();
    psbt.outputs[0] = change;
    psbt.describe_output(0, &paid).unwrap();

    let input = &psbt.inputs[0];
    assert_eq!(input.musig_participants.len(), 2);
    assert_eq!(input.musig_participants, psbt.outputs[0].musig_participants);
    assert_eq!(input.taproot_key_paths, psbt.outputs[0].taproot_key_paths);
    let leaves_of = |name: &str| {
        let own = keys(name);
        let (_key_id, private_key) = own.iter().next().unwrap();
        let x_only = private_key.public_key().x_only();
        input.taproot_key_paths[&x_only].0.len()
    };
    assert_eq!([leaves_of("A"), leaves_of("B"), leaves_of("C")], [1, 0, 1]);
}

/// The nonces of a PSBT that is not sent after all are taken back.
#[test]
fn derived_nonces_that_are_taken_back_sign_nothing() {
    let signers = Signer::each("AB");
    let mut psbt = payment_of("tr(musig(<A>,<B>))");
    let given = psbt.sign_with_others(&signers[0].cosigner()).unwrap();
    given.take_back();
    signers[1].sign(&mut psbt);

    let again = psbt.sign_with_others(&signers[0].cosigner()).unwrap();

    assert_eq!(again.signatures, 0);
    assert_eq!(again.troubles, [(0, NonceTrouble::Unknown)]);
}

/// An output whose key is the common key itself, without any tree nor tweak.
#[test]
fn passing_an_output_whose_key_is_the_common_key_itself_is_signed_for() {
    let signers = Signer::each("AB");
    let mut psbt = payment_of("tr(musig(<A>,<B>))");
    let input = &mut psbt.inputs[0];
    let common_key = input.taproot_internal_key.take().unwrap();
    let mut spent = input.spent_output().unwrap().clone();
    input.previous_transaction = None;
    spent.script_pubkey = [&[0x51, 0x20][..], &common_key].concat().into();
    input.witness_utxo = Some(spent);

    let mut signed = round(&round(&psbt, &signers), &signers);

    let sessions = signed.inputs[0].musig_partial_signatures.keys();
    assert!(sessions.map(|(_key, leaf)| leaf).eq([&NO_LEAF]));
    signed.finish().unwrap();
    signed.extract().unwrap();
}

/// Two inputs, one of which asks for another type of signature: the call is refused, and no nonce was used for the other.
#[test]
fn neutral_a_refused_call_uses_no_nonce() {
    let signers = Signer::each("AB");
    let paid = descriptor("tr(musig(<A>,<B>))");
    let psbt = payment(&[paid.clone(), paid], PsbtVersion::Two);
    let mut every_nonce = round(&psbt, &signers);
    let mut asks_for_less = every_nonce.clone();
    asks_for_less.inputs[1].sighash_type = Some(SighashType::SINGLE);
    let before = asks_for_less.clone();

    let refused = asks_for_less.sign_with_others(&signers[0].cosigner());

    let expected = FinishError::Inputs(vec![(1, InputError::OtherSighashType)]);
    assert_eq!(refused.map(drop), Err(expected));
    assert_eq!(asks_for_less, before);
    assert_eq!(signers[0].sign(&mut every_nonce), (0, 2));
}

/// Two outputs of one descriptor are signed with two nonces, and so is one that is named twice when each input covers itself alone: what is signed
/// is then the same to the last byte.
#[test]
fn breaking_two_inputs_never_share_a_nonce() {
    let paid = descriptor("tr(musig(<A>,<B>))");
    let two = payment(&[paid.clone(), paid], PsbtVersion::Two);
    let mut one_twice = two.clone();
    one_twice.inputs[1] = one_twice.inputs[0].clone();
    let itself_alone = SighashType(SighashType::ALL.0 | 0x80);
    for (mut psbt, sighash_type) in [(two, SighashType::DEFAULT), (one_twice, itself_alone)] {
        let signer = Signer::new("A");
        let given = psbt.sign_with_others_covering(&signer.cosigner(), sighash_type);
        assert_eq!(given.unwrap().nonces, 2);
        let nonces = psbt.inputs.iter().map(|input| {
            let session = input.musig_public_nonces.values().next().unwrap();
            session.values().next().unwrap().clone()
        });
        let nonces: Vec<Vec<u8>> = nonces.collect();
        assert_ne!(nonces[0], nonces[1]);
    }
}

/// The attack that a nonce must resist: the same payment comes back with another nonce of the other signer.
#[test]
fn breaking_a_payment_sent_back_with_another_nonce_gets_no_second_signature() {
    let own = Signer::new("A");
    let mut with_own_nonce = payment_of("tr(musig(<A>,<B>))");
    own.sign(&mut with_own_nonce);
    let sent_back = [Signer::new("B"), Signer::new("B")].map(|other| {
        let mut sent_back = with_own_nonce.clone();
        other.sign(&mut sent_back);
        sent_back
    });
    assert_ne!(sent_back[0], sent_back[1]);

    let answers = sent_back.map(|mut psbt| {
        let given = psbt.sign_with_others(&own.cosigner()).unwrap();
        (given.signatures, given.troubles)
    });

    assert_eq!(answers[0], (1, vec![]));
    assert_eq!(answers[1], (0, vec![(0, NonceTrouble::Signed)]));
}

/// 32 bytes that anybody may write in the name of another signer do not keep a nonce back.
#[test]
fn neutral_a_share_that_comes_too_early_keeps_no_nonce_back() {
    let signers = Signer::each("AB");
    let mut by_the_other = payment_of("tr(musig(<A>,<B>))");
    signers[1].sign(&mut by_the_other);
    let input = &mut by_the_other.inputs[0];
    let (session, given) = input.musig_public_nonces.pop_first().unwrap();
    let of_the_other = given.keys().map(|participant| (*participant, [1; 32]));
    let shares = of_the_other.collect();
    input.musig_partial_signatures.insert(session, shares);

    assert_eq!(signers[0].sign(&mut by_the_other), (1, 0));
}

/// A stranger wrote a nonce in the name of the wallet, which never gave one: it is not said to have forgotten it.
#[test]
fn breaking_a_nonce_that_a_stranger_wrote_is_told_as_one_that_was_never_here() {
    let signers = Signer::each("AB");
    let mut psbt = payment_of("tr(musig(<A>,<B>))");
    signers[1].sign(&mut psbt);
    let input = &mut psbt.inputs[0];
    let participants = input.musig_participants.values().next().unwrap().clone();
    let nonces = input.musig_public_nonces.values_mut().next().unwrap();
    let nonce = nonces.values().next().unwrap().clone();
    nonces.extend(participants.iter().map(|key| (*key, nonce.clone())));

    let given = psbt.sign_with_others(&signers[0].cosigner()).unwrap();

    assert_eq!(given.signatures, 0);
    assert_eq!(given.troubles, [(0, NonceTrouble::Unknown)]);
}

/// Both sign at the same time, each its own copy. Whoever asks the first one again with the copy of the second is told that it signed: the two copies
/// together pay.
#[test]
fn inverse_two_copies_signed_apart_pay_once_they_are_together() {
    let signers = Signer::each("AB");
    let every_nonce = round(&payment_of("tr(musig(<A>,<B>))"), &signers);
    let copies = [0, 1].map(|signer| {
        let mut own: Psbt = every_nonce.clone();
        signers[signer].sign(&mut own);
        own
    });

    let asked_again = copies[1].clone().sign_with_others(&signers[0].cosigner());

    let signed = NonceTrouble::Signed;
    assert_eq!(asked_again.unwrap().troubles, [(0, signed)]);
    let [mut together, second] = copies;
    together.combine(&second).unwrap();
    together.finish().unwrap();
}

/// A payment has room for one nonce of each key: one that is there twice can never sign.
#[test]
fn breaking_the_same_signer_twice_in_a_key_signs_nothing() {
    let own = Signer::new("A");
    let mut psbt = payment_of("tr(musig(<A>,<A>))");
    for _round in 0..3 {
        let given = psbt.sign_with_others(&own.cosigner()).unwrap();
        assert_eq!(given.signatures, 0);
    }
}

/// Participants who do not make the key that is named with them: no nonce is given for it.
#[test]
fn breaking_a_key_that_its_participants_do_not_make_gets_no_nonce() {
    let own = Signer::new("A");
    let mut psbt = payment_of("tr(<D>,pk(musig(<A>,<B>)))");
    let participants = &mut psbt.inputs[0].musig_participants;
    for told in participants.values_mut() {
        told.reverse();
    }
    assert_eq!(own.sign(&mut psbt), (0, 0));

    let paid = descriptor("tr(<D>,pk(musig(<A>,<B>)))");
    let knowing = own.cosigner().knowing(&paid);
    assert_eq!(psbt.sign_with_others(&knowing).unwrap().nonces, 1);
}

/// A stranger gives another extended key for the common one, whose chain code leads elsewhere: the usual one comes first.
#[test]
fn neutral_a_wrong_extended_key_does_not_hide_the_usual_way() {
    let own = Signer::new("A");
    let mut psbt = payment_of("tr(musig(<a>,<b>)/0/*)");
    let aggregate = psbt.inputs[0].musig_participants.keys().next().unwrap();
    let wrong = ExtendedPublicKey {
        public_key: PublicKey::from_slice(aggregate).unwrap(),
        ..ExtendedPrivateKey::from_seed(&[9; 32]).unwrap().to_public()
    };
    let mut serialized = [0; EXTENDED_KEY_BYTES];
    serialized[4..].copy_from_slice(&wrong.to_unversioned_bytes());
    let origin = KeyOrigin {
        fingerprint: [0; 4],
        path: KeyPath::empty(),
    };
    psbt.global_keys.push(GlobalKey { serialized, origin });

    assert_eq!(own.sign(&mut psbt), (1, 0));
}

/// Two leaves, each for a common key of its own: a leaf is told to those who sign it, and to nobody else.
#[test]
fn neutral_the_signers_of_another_leaf_are_not_told_of_this_one() {
    let psbt = payment_of("tr(<E>,{pk(musig(<A>,<B>)),pk(musig(<C>,<D>))})");
    let told_to = |name: u8| {
        let x_only = key(name).public_key().x_only();
        psbt.inputs[0].taproot_key_paths[&x_only].0.clone()
    };
    assert_eq!(
        [1, 2, 3, 4, 5].map(|name| told_to(name).len()),
        [1, 1, 1, 1, 0]
    );
    assert_eq!(told_to(1), told_to(2));
    assert_eq!(told_to(3), told_to(4));
    assert_ne!(told_to(1), told_to(3));
}
