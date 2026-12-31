// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Payments of a stranger that ask a wallet to sign with others. What they cost is counted, not timed.

use std::sync::Arc;

use super::cosigner::PARTICIPANTS_LOOKED_FOR;
use super::nonces::SESSIONS_MADE;
use super::test_support::system_randomness;
use super::*;
use crate::descriptor::SigningKeys;
use crate::keys::extended::CHILDREN_DERIVED;
use crate::keys::path::KeyPath;
use crate::psbt::stranger_payments::{
    add_leaf, aggregate_of, ask_together, payment_with_leaves, private_key, public_key, tell_way,
    x_only,
};
use crate::psbt::work::POINTS_TO_SIGN;
use crate::psbt::{FinishError, InputError};

/// The key of the wallet; the others are those of nobody.
const OWN: u32 = 1_000_000;

/// A wallet that has the keys of these numbers.
struct Wallet {
    keys: SigningKeys,
    secret_nonces: Arc<SecretNonces>,
}

impl Wallet {
    fn with_keys(numbers: &[u32]) -> Wallet {
        let mut keys = SigningKeys::new();
        for number in numbers {
            keys.insert(private_key(*number));
        }
        Wallet {
            keys,
            secret_nonces: Arc::new(SecretNonces::new(system_randomness)),
        }
    }

    fn sign(&self, psbt: &mut Psbt) -> Result<GivenShares, FinishError> {
        psbt.sign_with_others(&Cosigner::new(&self.keys, &self.secret_nonces))
    }
}

/// A payment that the wallet and `others` more would make together, whose key `leaf_count` leaves ask for.
fn payment_together(others: u32, leaf_count: u16) -> Psbt {
    let mut participants: Vec<secp256k1::PublicKey> = (1..=others).map(public_key).collect();
    participants.push(public_key(OWN));
    let mut psbt = payment_with_leaves(&[]);
    ask_together(&mut psbt, &participants, leaf_count);
    psbt
}

const TOO_MUCH_WORK: (usize, InputError) = (0, InputError::TooMuchWork);

/// One nonce for each leaf, and each participant looked for once.
#[test]
fn passing_a_payment_of_twenty_signers_gets_a_nonce_for_each_leaf() {
    let mut psbt = payment_together(19, 30);
    let looked_for_before = PARTICIPANTS_LOOKED_FOR.get();

    let given = Wallet::with_keys(&[OWN]).sign(&mut psbt).unwrap();

    assert_eq!((given.nonces, given.signatures), (30, 0));
    assert_eq!(psbt.inputs[0].musig_public_nonces.len(), 30);
    assert_eq!(PARTICIPANTS_LOOKED_FOR.get() - looked_for_before, 20);
}

/// Two thousand leaves of a key of two thousand signers: the key is made once, and nobody is looked for at each leaf.
#[test]
fn derived_the_leaves_of_a_key_of_many_signers_do_not_cost_as_many_times_its_signers() {
    let mut psbt = payment_together(1_999, 2_000);
    let looked_for_before = PARTICIPANTS_LOOKED_FOR.get();
    let points_before = POINTS_TO_SIGN.get();

    let given = Wallet::with_keys(&[OWN]).sign(&mut psbt).unwrap();

    assert_eq!(given.nonces, 2_000);
    assert_eq!(PARTICIPANTS_LOOKED_FOR.get() - looked_for_before, 2_000);
    assert_eq!(POINTS_TO_SIGN.get() - points_before, 2_000);
}

/// Once every nonce is there, each leaf costs as many points as the key has signers: past those that a payment may ask for it is refused, and stays
/// as it was.
#[test]
fn breaking_many_leaves_of_a_key_of_many_signers_are_refused_as_too_much_work() {
    const SIGNERS: u32 = 20;
    let numbers: Vec<u32> = (1..SIGNERS).chain([OWN]).collect();
    let everybody = Wallet::with_keys(&numbers);
    let cosigner = Cosigner::new(&everybody.keys, &everybody.secret_nonces);
    let mut psbt = payment_together(SIGNERS - 1, 5);
    let _given = psbt.sign_with_others(&cosigner).unwrap();
    let before = psbt.clone();

    // The key once, then four of the five leaves.
    let work = WorkLeft::with_points_to_sign(u64::from(SIGNERS) * 5);
    let refused = psbt.sign_with_others_within(&cosigner, None, work);

    let expected = FinishError::Inputs(vec![TOO_MUCH_WORK]);
    assert_eq!(refused.map(drop), Err(expected));
    assert_eq!(psbt, before);
}

/// Past the nonces that a payment may ask for, it is refused in the first round, and those that it got are taken back.
#[test]
fn breaking_a_payment_that_asks_for_too_many_nonces_keeps_none() {
    let wallet = Wallet::with_keys(&[OWN]);
    let mut psbt = payment_together(1, 3);
    let cosigner = Cosigner::new(&wallet.keys, &wallet.secret_nonces);

    let refused = psbt.sign_with_others_within(&cosigner, None, WorkLeft::with_nonces(2));
    let refused = refused.map(drop);

    assert_eq!(refused, Err(FinishError::Inputs(vec![TOO_MUCH_WORK])));
    assert!(psbt.inputs[0].musig_public_nonces.is_empty());
    assert_eq!(wallet.secret_nonces.count(), 0);
}

/// Whatever nonces a payment got in the first round are there in the second one.
#[test]
fn inverse_every_nonce_given_in_the_first_round_signs_in_the_second() {
    const LEAF_COUNT: u16 = 200;
    let both = [Wallet::with_keys(&[OWN]), Wallet::with_keys(&[1])];
    let mut psbt = payment_together(1, LEAF_COUNT);
    let mut given = (0, 0);
    for wallet in both.iter().chain(&both) {
        let shares = wallet.sign(&mut psbt).unwrap();
        assert_eq!(shares.troubles, []);
        given = (given.0 + shares.nonces, given.1 + shares.signatures);
    }
    assert_eq!(given, (400, 400));
}

/// `leaf_count` leaves of a stranger who says that their key is `step_count` steps from the common one, which the wallet has a part of.
fn payment_of_long_ways(leaf_count: u16, step_count: usize) -> Psbt {
    let participants = [public_key(1), public_key(OWN)];
    let mut psbt = payment_with_leaves(&[]);
    ask_together(&mut psbt, &participants, 0);
    let common_key = aggregate_of(&participants).serialize();
    let [first, second, third, fourth, ..] = hash160(&common_key);
    for number in 0..leaf_count {
        let key = x_only(&public_key(10 + u32::from(number)));
        let path = KeyPath::from_steps(vec![ChildNumber::normal(1); step_count]);
        tell_way(&mut psbt, key, [first, second, third, fourth], path);
        let leaf = [&[0x20][..], &key, &[0xac]].concat();
        add_leaf(&mut psbt, &leaf);
    }
    psbt
}

/// The steps that a stranger tells of are only looked at, though a key of the wallet is behind them: no more of them than what is allowed to look,
/// 25,000 points.
#[test]
fn breaking_the_steps_of_a_stranger_are_not_counted_as_a_signature_of_the_wallet() {
    const POINTS_TO_LOOK: usize = 25_000;
    let mut psbt = payment_of_long_ways(120, 255);
    let before = CHILDREN_DERIVED.get();

    let refused = Wallet::with_keys(&[OWN]).sign(&mut psbt).map(drop);

    assert_eq!(refused, Err(FinishError::Inputs(vec![TOO_MUCH_WORK])));
    let derived = CHILDREN_DERIVED.get() - before;
    assert!(derived <= POINTS_TO_LOOK, "{derived} steps taken");
}

/// Two keys of the wallet in one common key: the nonces of all are put together once for both of them.
#[test]
fn derived_the_nonces_of_all_are_put_together_once() {
    let wallet = Wallet::with_keys(&[1, OWN]);
    let mut psbt = payment_together(1, 1);
    assert_eq!(wallet.sign(&mut psbt).unwrap().nonces, 2);
    let made_before = SESSIONS_MADE.get();

    assert_eq!(wallet.sign(&mut psbt).unwrap().signatures, 2);

    assert_eq!(SESSIONS_MADE.get() - made_before, 1);
}

/// Five signers out of nine, a leaf for each choice of them. Every input costs the same, and the heaviest payment that nodes relay has 763 of them:
/// what one costs, in each of the two rounds, leaves room for all.
#[test]
fn passing_five_signers_out_of_nine_spend_as_many_outputs_as_a_payment_holds() {
    /// The first signer is in seventy of the hundred and twenty-six choices.
    const LEAVES_OF_A_SIGNER: usize = 70;
    const INPUTS_OF_THE_HEAVIEST_PAYMENT: u64 = 763;
    const POINTS_ALLOWED: u64 = 1_200_000;
    let mut psbt = payment_with_leaves(&[]);
    for choice in (0_u32..1 << 9).filter(|choice| choice.count_ones() == 5) {
        let signers = (1..=9).filter(|signer| choice >> (signer - 1) & 1 == 1);
        let signers: Vec<secp256k1::PublicKey> = signers.map(public_key).collect();
        ask_together(&mut psbt, &signers, 0);
        let leaf = [&[0x20][..], &x_only(&aggregate_of(&signers)), &[0xac]].concat();
        add_leaf(&mut psbt, &leaf);
    }
    let wallets = [1, 2, 3, 4, 5].map(|signer| Wallet::with_keys(&[signer]));
    let mut points_of = |wallet: &Wallet| {
        let counted_before = POINTS_TO_SIGN.get();
        let given = wallet.sign(&mut psbt).unwrap();
        let points = POINTS_TO_SIGN.get() - counted_before;
        (points, given.nonces, given.signatures)
    };

    let (first_round, nonces, _) = points_of(&wallets[0]);
    assert_eq!(nonces, LEAVES_OF_A_SIGNER);
    for wallet in &wallets[1..] {
        points_of(wallet);
    }
    let (second_round, _, signatures) = points_of(&wallets[0]);

    assert_eq!(signatures, 1);
    for points in [first_round, second_round] {
        let of_all = points * INPUTS_OF_THE_HEAVIEST_PAYMENT;
        assert!(of_all <= POINTS_ALLOWED, "{points}");
    }
}
