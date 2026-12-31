// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The shares of three signers joined, and what is refused of a PSBT that a stranger writes.

use std::cell::Cell;

use bitcoin2050_primitives::{Hash256, OutPoint, Txid};
use secp256k1::musig::{AggregatedNonce, KeyAggCache, Session};
use secp256k1::{Keypair, Scalar, SecretKey, schnorr};

use super::*;
use crate::keys::path::KeyPath;
use crate::psbt::{NO_LEAF, SmallSet};

const DIGEST: [u8; 32] = [0x5a; 32];
const LEAF: [u8; 32] = [0x77; 32];

/// Three keys that sign together, and all they tell each other.
struct Signers {
    keys: Vec<Keypair>,
    input: PsbtInput,
    extended_keys: Rc<ExtendedKeys>,
    work: WorkLeft,
    aggregate_key: [u8; 33],
}

/// How the common key is changed before it signs.
#[derive(Clone, Copy)]
struct Tweaks<'tweaks> {
    steps: &'tweaks [ChildNumber],
    taproot: Option<[u8; 32]>,
    leaf_hash: [u8; 32],
}

const NO_TWEAK: Tweaks<'static> = Tweaks {
    steps: &[],
    taproot: None,
    leaf_hash: NO_LEAF,
};

impl Tweaks<'_> {
    fn place<'key>(&self, key: &'key [u8; 32]) -> JoinedPlace<'key> {
        JoinedPlace {
            key,
            taproot_tweak: self.taproot,
            leaf_hash: self.leaf_hash,
        }
    }
}

impl Signers {
    fn new() -> Signers {
        let keys: Vec<Keypair> = (1..=3)
            .map(|byte| {
                Keypair::from_secret_key(&SecretKey::from_secret_bytes([byte; 32]).unwrap())
            })
            .collect();
        let public: Vec<_> = keys.iter().map(Keypair::public_key).collect();
        let references: Vec<_> = public.iter().collect();
        let aggregate_key = KeyAggCache::new(&references).agg_pk_full().serialize();
        let previous_output = OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([1; 32])),
            output_index: 0,
        };
        let mut input = PsbtInput::new(previous_output, None);
        let participants = public.iter().map(secp256k1::PublicKey::serialize).collect();
        input.musig_participants.insert(aggregate_key, participants);
        Signers {
            keys,
            input,
            extended_keys: Rc::default(),
            work: WorkLeft::default(),
            aggregate_key,
        }
    }

    /// The key that signs after `tweaks`, with every nonce and share put in the input.
    fn sign(&mut self, tweaks: Tweaks<'_>) -> [u8; 32] {
        let public: Vec<_> = self.keys.iter().map(Keypair::public_key).collect();
        let references: Vec<_> = public.iter().collect();
        let mut cache = KeyAggCache::new(&references);
        let mut extended =
            ExtendedPublicKey::of_aggregate(PublicKey::compressed(cache.agg_pk_full()));
        for step in tweaks.steps {
            let (child, tweak) = extended.derive_child_with_tweak(*step).unwrap();
            cache.pubkey_ec_tweak_add(&tweak).unwrap();
            extended = child;
        }
        let named_key = cache.agg_pk().to_byte_array();
        if let Some(tweak) = tweaks.taproot {
            let tweak = Scalar::from_be_bytes(tweak).unwrap();
            cache.pubkey_xonly_tweak_add(&tweak).unwrap();
        }
        let mut secrets = Vec::new();
        let mut nonces = Vec::new();
        for (counter, key) in (0..).zip(&self.keys) {
            let (secret, nonce) = cache.nonce_gen(counter, key, &DIGEST, None);
            secrets.push(secret);
            nonces.push(nonce);
        }
        let nonce_references: Vec<_> = nonces.iter().collect();
        let session = Session::new(&cache, AggregatedNonce::new(&nonce_references), &DIGEST);
        let place = (cache.agg_pk_full().serialize(), tweaks.leaf_hash);
        for ((secret, nonce), key) in secrets.into_iter().zip(&nonces).zip(&self.keys) {
            let name = key.public_key().serialize();
            let share = session.partial_sign(secret, key, &cache);
            let given = self.input.musig_public_nonces.entry(place).or_default();
            given.insert(name, nonce.serialize().to_vec());
            let shares = self
                .input
                .musig_partial_signatures
                .entry(place)
                .or_default();
            shares.insert(name, share.serialize());
        }
        named_key
    }

    /// The PSBT as somebody reads it who knows nothing more.
    fn read(&self) -> SharedKeys<'_> {
        SharedKeys::new(&self.input, &NOTHING_KNOWN, &self.extended_keys, &self.work)
    }

    fn joined(&self, key: &[u8; 32], tweaks: Tweaks<'_>) -> Option<[u8; 64]> {
        self.read().joined_signature(tweaks.place(key), &DIGEST)
    }

    /// Whether the way that the PSBT tells goes from the common key to `key`.
    fn leads_to(&self, key: &[u8; 32]) -> bool {
        let shared = self.read();
        let aggregate = shared.aggregate(&self.aggregate_key, PointsFor::Signing);
        let place = JoinedPlace::of_output_key(key);
        let tweaked = shared.tweaked_key(&aggregate.unwrap(), place, PointsFor::Signing);
        tweaked.is_some()
    }

    /// Tells that `key` comes from the common key by `steps`.
    fn tell_way(&mut self, key: [u8; 32], steps: &[ChildNumber]) {
        let origin = KeyOrigin {
            fingerprint: hash160(&self.aggregate_key)[..4].try_into().unwrap(),
            path: KeyPath::from_steps(steps.to_vec()),
        };
        let key_paths = &mut self.input.taproot_key_paths;
        key_paths.insert(key, (SmallSet::new(), origin));
    }
}

/// Whether `signature` is that of the digest by `key` once the output tweaked it.
fn is_valid(signature: [u8; 64], key: &[u8; 32], tweak: Option<[u8; 32]>) -> bool {
    let mut key = secp256k1::XOnlyPublicKey::from_byte_array(*key).unwrap();
    if let Some(tweak) = tweak {
        key = key
            .add_tweak(&Scalar::from_be_bytes(tweak).unwrap())
            .unwrap()
            .0;
    }
    schnorr::verify(
        &schnorr::Signature::from_byte_array(signature),
        &DIGEST,
        &key,
    )
    .is_ok()
}

#[test]
fn passing_every_share_together_makes_the_signature_of_the_common_key() {
    let taproot = Some([3; 32]);
    for tweaks in [
        NO_TWEAK,
        Tweaks {
            taproot,
            ..NO_TWEAK
        },
        Tweaks {
            leaf_hash: LEAF,
            ..NO_TWEAK
        },
    ] {
        let mut signers = Signers::new();
        let key = signers.sign(tweaks);

        let signature = signers.joined(&key, tweaks).unwrap();

        assert!(is_valid(signature, &key, tweaks.taproot));
    }
}

#[test]
fn breaking_a_share_missing_or_wrong_makes_no_signature() {
    let mut signers = Signers::new();
    let key = signers.sign(NO_TWEAK);
    let session = (signers.aggregate_key, NO_LEAF);
    let whole = signers.input.clone();
    let last = signers.keys[2].public_key().serialize();

    for damage in 0..5 {
        signers.input = whole.clone();
        let input = &mut signers.input;
        let shares = input.musig_partial_signatures.get_mut(&session).unwrap();
        let nonces = input.musig_public_nonces.get_mut(&session).unwrap();
        match damage {
            0 => drop(shares.remove(&last)),
            1 => shares.get_mut(&last).unwrap()[31] ^= 1,
            2 => drop(shares.insert(last, [0xff; 32])),
            3 => drop(nonces.remove(&last)),
            _ => drop(nonces.insert(last, vec![2; 5])),
        }
        assert_eq!(signers.joined(&key, NO_TWEAK), None, "damage {damage}");
    }
}

#[test]
fn neutral_other_participants_or_none_change_nothing() {
    let mut signers = Signers::new();
    let key = signers.sign(NO_TWEAK);
    let expected = signers.joined(&key, NO_TWEAK);
    let participants = &mut signers.input.musig_participants;
    participants.insert([2; 33], Vec::new());
    participants.insert([0; 33], vec![[0; 33]]);

    assert!(expected.is_some());
    assert_eq!(signers.joined(&key, NO_TWEAK), expected);
}

/// A PSBT may name any key it likes: only the one its participants really make is signed for.
#[test]
fn breaking_participants_that_do_not_make_the_key_named_sign_nothing() {
    let mut signers = Signers::new();
    let key = signers.sign(NO_TWEAK);
    let of_the_common_key = (signers.aggregate_key, NO_TWEAK.leaf_hash);
    let named = signers.keys[0].public_key().serialize();
    let of_the_key_named = (named, NO_TWEAK.leaf_hash);
    let input = &mut signers.input;
    let participants = &mut input.musig_participants;
    let true_ones = participants.remove(&signers.aggregate_key).unwrap();
    participants.insert(named, true_ones);
    let nonces = input.musig_public_nonces[&of_the_common_key].clone();
    input.musig_public_nonces.insert(of_the_key_named, nonces);
    let shares = input.musig_partial_signatures[&of_the_common_key].clone();
    input
        .musig_partial_signatures
        .insert(of_the_key_named, shares);
    let [_parity, named_x_only @ ..] = named;

    assert_eq!(signers.joined(&named_x_only, NO_TWEAK), None);
    assert_eq!(signers.joined(&key, NO_TWEAK), None);
    let made = signers.read().aggregate(&named, PointsFor::Signing);
    assert!(made.is_none(), "another key than the one that they make");
}

/// The way told from the common key leads elsewhere than to the key of the output.
#[test]
fn breaking_a_way_that_does_not_lead_to_the_key_named_signs_nothing() {
    let steps = [ChildNumber::normal(3)];
    let tweaks = Tweaks {
        steps: &steps,
        ..NO_TWEAK
    };
    let mut signers = Signers::new();
    let key = signers.sign(tweaks);

    signers.tell_way(key, &[ChildNumber::normal(4)]);
    assert!(!signers.leads_to(&key));

    signers.tell_way(key, &steps);
    assert!(signers.leads_to(&key));
}

/// A PSBT may give the extended key of the common one: its chain code takes the place of the usual one (BIP373).
#[test]
fn inverse_the_extended_key_that_the_payment_gives_says_how_to_derive() {
    let step = ChildNumber::normal(7);
    let mut signers = Signers::new();
    let common = secp256k1::PublicKey::from_slice(&signers.aggregate_key).unwrap();
    let usual = ExtendedPublicKey::of_aggregate(PublicKey::compressed(common));
    let given = ExtendedPublicKey {
        chain_code: ExtendedPublicKey::of_aggregate(usual.derive_child(step).unwrap().public_key)
            .derive_child(step)
            .unwrap()
            .chain_code,
        ..usual.clone()
    };
    let derived = given.derive_child(step).unwrap().public_key;
    let key = derived.x_only();
    assert_ne!(key, usual.derive_child(step).unwrap().public_key.x_only());
    signers.tell_way(key, &[step]);
    assert!(!signers.leads_to(&key));

    signers.extended_keys = Rc::new(BTreeMap::from([(signers.aggregate_key, given)]));

    assert!(signers.leads_to(&key));
}

/// The steps from the common key to another are points too: a stranger may tell of millions of them.
#[test]
fn breaking_a_way_of_many_steps_is_counted_as_work() {
    const STEP_COUNT: usize = 100;
    let mut signers = Signers::new();
    let key = [9; 32];
    signers.tell_way(key, &[ChildNumber::normal(1); STEP_COUNT]);
    let left = 25_000 - STEP_COUNT + 1;
    assert!(signers.work.allows_points(left, PointsFor::Looking));

    assert!(!signers.leads_to(&key));

    assert!(signers.work.is_over());
}

/// The output may name a key derived from the common one: the way to it is in the PSBT.
#[test]
fn inverse_a_key_derived_from_the_common_one_is_signed_for() {
    let steps = [ChildNumber::normal(0), ChildNumber::normal(7)];
    let tweaks = Tweaks {
        steps: &steps,
        taproot: Some([4; 32]),
        ..NO_TWEAK
    };
    let mut signers = Signers::new();
    let key = signers.sign(tweaks);
    assert_eq!(
        signers.joined(&key, tweaks),
        None,
        "nothing says how the key is derived"
    );

    signers.tell_way(key, &steps);

    let signature = signers.joined(&key, tweaks).unwrap();
    assert!(is_valid(signature, &key, tweaks.taproot));
}

#[test]
fn derived_a_share_for_the_key_path_does_not_serve_a_leaf() {
    let mut signers = Signers::new();
    let key = signers.sign(NO_TWEAK);
    let in_a_leaf = Tweaks {
        leaf_hash: LEAF,
        ..NO_TWEAK
    };

    assert_eq!(signers.joined(&key, in_a_leaf), None);
}

/// To make a common key costs as much as its participants are many: it is made once, whoever asks and however often.
#[test]
fn derived_a_common_key_is_made_once_for_all_that_it_signs() {
    let steps = [ChildNumber::normal(1), ChildNumber::normal(2)];
    let derived_here = Tweaks {
        steps: &steps,
        leaf_hash: LEAF,
        ..NO_TWEAK
    };
    let itself = Tweaks {
        leaf_hash: LEAF,
        ..NO_TWEAK
    };
    let mut signers = Signers::new();
    let derived_key = signers.sign(derived_here);
    let common_key = signers.sign(itself);
    signers.tell_way(derived_key, &steps);
    let made_before = AGGREGATE_KEYS_MADE.with(Cell::get);

    let shared = signers.read();
    for _ in 0..3 {
        for (key, here) in [(&derived_key, derived_here), (&common_key, itself)] {
            assert!(shared.joined_signature(here.place(key), &DIGEST).is_some());
        }
    }

    let made = AGGREGATE_KEYS_MADE.with(Cell::get) - made_before;
    assert_eq!(made, 1);
}

/// Nothing is made for a key that nobody, or not everybody, signed for.
#[test]
fn breaking_a_common_key_without_every_share_is_not_made() {
    let mut signers = Signers::new();
    let here = Tweaks {
        leaf_hash: LEAF,
        ..NO_TWEAK
    };
    let key = signers.sign(here);
    let session = (signers.aggregate_key, LEAF);
    let last = signers.keys[2].public_key().serialize();
    let shares = &mut signers.input.musig_partial_signatures;
    shares.get_mut(&session).unwrap().remove(&last);
    let made_before = AGGREGATE_KEYS_MADE.with(Cell::get);

    assert_eq!(signers.joined(&key, here), None);
    assert_eq!(signers.joined(&key, NO_TWEAK), None);
    assert_eq!(signers.joined(&[9; 32], here), None);

    assert_eq!(AGGREGATE_KEYS_MADE.with(Cell::get), made_before);
}
