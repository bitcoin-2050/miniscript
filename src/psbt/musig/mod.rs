// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The signature that several keys make together (BIP327), whose shares a PSBT carries (BIP373): first the nonces of all, then their partial
//! signatures, joined into one that nobody can tell from the signature of one key.
//!
//! [`Psbt::finish`] joins them. A wallet that takes its part, `Cosigner`, keeps the secret side of its nonces, for which it needs the standard library.

#[cfg(feature = "std")]
mod asked;
#[cfg(feature = "std")]
mod cosigner;
mod joined;
#[cfg(test)]
#[cfg(all(feature = "std", target_os = "linux"))]
mod memory_search_test_support;
#[cfg(feature = "std")]
mod nonces;
#[cfg(feature = "std")]
mod shares;
#[cfg(test)]
#[cfg(feature = "std")]
mod stranger_tests;
#[cfg(test)]
#[cfg(feature = "std")]
mod test_support;
#[cfg(test)]
mod tests;

#[cfg(feature = "std")]
pub use cosigner::{Cosigner, GivenShares};
#[cfg(feature = "std")]
pub use nonces::{FillRandom, NoRandomness, NonceTrouble, SecretNonces};

pub(super) use joined::SharedSignatures;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::{OnceCell, RefCell};

use secp256k1::Scalar;
use secp256k1::musig::{AggregatedNonce, KeyAggCache, PartialSignature, PublicNonce, Session};

use super::work::{PointsFor, WorkLeft};
use super::{MusigParticipants, MusigSession, Psbt, PsbtInput};
use crate::descriptor::KeyOrigin;
use crate::hashes::hash160;
use crate::keys::PublicKey;
use crate::keys::extended::ExtendedPublicKey;
use crate::keys::path::ChildNumber;

/// The first byte of a compressed public key whose Y is even, and of one whose Y is odd.
const EVEN_KEY_PREFIX: u8 = 0x02;
const ODD_KEY_PREFIX: u8 = 0x03;
/// The version bytes at the head of a serialized extended key.
const EXTENDED_KEY_VERSION_BYTES: usize = 4;
/// The most steps from a common key that are a part of its signature, whoever asks for it: a descriptor has two of them, `/0/*`. A step takes four
/// bytes of a PSBT and as long as a signature: a stranger may tell of longer ways, which are only looked at.
const STEPS_OF_A_USUAL_WAY: usize = 4;

/// An aggregate key as its participants made it, then tweaked into the one that the output names.
struct TweakedKey {
    cache: KeyAggCache,
    /// The key that signs, compressed.
    signing_key: [u8; 33],
}

/// What the signature is for.
#[derive(Debug, Clone, Copy)]
struct JoinedPlace<'place> {
    /// The key that the script or the output names.
    key: &'place [u8; 32],
    /// How the output tweaks the key, on the key path.
    taproot_tweak: Option<[u8; 32]>,
    /// The leaf that asks for the signature, zeros for the key path.
    leaf_hash: [u8; 32],
}

/// Extended keys, by their public key, compressed.
pub(super) type ExtendedKeys = BTreeMap<[u8; 33], ExtendedPublicKey>;

/// Keys derived from an aggregate one, compressed, each by its x-only form.
type DerivedKeys = BTreeMap<([u8; 33], [u8; 32]), KeyAggCache>;

/// The extended keys that `psbt` gives: one of an aggregate key says how others are derived from it (BIP373).
pub(super) fn extended_keys_of(psbt: &Psbt) -> ExtendedKeys {
    let mut extended_keys = ExtendedKeys::new();
    for key in &psbt.global_keys {
        let without_version = key.serialized.get(EXTENDED_KEY_VERSION_BYTES..);
        let extended = without_version.and_then(ExtendedPublicKey::from_unversioned_bytes);
        if let Some(extended) = extended {
            extended_keys.insert(extended.public_key.inner().serialize(), extended);
        }
    }
    extended_keys
}

/// What a wallet knows by itself of the keys that it signs with: it comes before what the PSBT says, which anybody may have written.
#[derive(Debug, Clone)]
struct KnownKeys {
    /// Where keys come from, by their x-only form.
    origins: BTreeMap<[u8; 32], KeyOrigin>,
    /// The participants of aggregate keys.
    participants: MusigParticipants,
}

/// What somebody knows who has the PSBT alone.
static NOTHING_KNOWN: KnownKeys = KnownKeys::new();

impl KnownKeys {
    const fn new() -> KnownKeys {
        KnownKeys {
            origins: BTreeMap::new(),
            participants: MusigParticipants::new(),
        }
    }
}

/// What a PSBT tells of the keys that sign together for one input, and what was worked out from it.
struct SharedKeys<'psbt> {
    input: &'psbt PsbtInput,
    known: &'psbt KnownKeys,
    extended_keys: Rc<ExtendedKeys>,
    work: WorkLeft,
    /// The aggregate keys already made, once each.
    aggregates: RefCell<BTreeMap<[u8; 33], Option<Rc<Aggregate>>>>,
    /// The keys derived from an aggregate one, by both: every leaf may ask for the same.
    derived: RefCell<DerivedKeys>,
    /// The aggregate keys told, by the fingerprint that a key derived from them tells.
    by_fingerprint: OnceCell<BTreeMap<[u8; 4], Vec<[u8; 33]>>>,
}

impl<'psbt> SharedKeys<'psbt> {
    fn new(
        input: &'psbt PsbtInput,
        known: &'psbt KnownKeys,
        extended_keys: &Rc<ExtendedKeys>,
        work: &WorkLeft,
    ) -> SharedKeys<'psbt> {
        SharedKeys {
            input,
            known,
            extended_keys: Rc::clone(extended_keys),
            work: work.clone(),
            aggregates: RefCell::default(),
            derived: RefCell::default(),
            by_fingerprint: OnceCell::new(),
        }
    }

    /// Whether nobody signs together here: nothing has to be looked for then.
    fn is_empty(&self) -> bool {
        self.input.musig_participants.is_empty() && self.known.participants.is_empty()
    }

    /// Those who make `aggregate_key`, as the wallet knows them, else as the input says.
    fn participants_of(&self, aggregate_key: &[u8; 33]) -> Option<&'psbt [[u8; 33]]> {
        let known = self.known.participants.get(aggregate_key);
        let told = known.or_else(|| self.input.musig_participants.get(aggregate_key));
        told.map(Vec::as_slice)
    }

    fn aggregate_keys(&self) -> impl Iterator<Item = &'psbt [u8; 33]> {
        let told = self.input.musig_participants.keys();
        self.known.participants.keys().chain(told)
    }

    /// Where the key `x_only` comes from: as the wallet knows it first, then as the input says, when that is something else.
    fn origins_of(&self, x_only: &[u8; 32]) -> impl Iterator<Item = &'psbt KeyOrigin> {
        let known = self.known.origins.get(x_only);
        let told = self.input.taproot_key_paths.get(x_only);
        let told = told.map(|(_leaf_hashes, origin)| origin);
        let told = told.filter(|told| Some(*told) != known);
        known.into_iter().chain(told)
    }

    /// The signature of `digest` that the shares of the input make together, the first whose participants
    /// have all signed; `None` when a share is missing or wrong.
    fn joined_signature(&self, place: JoinedPlace<'_>, digest: &[u8; 32]) -> Option<[u8; 64]> {
        for aggregate_key in &self.aggregate_keys_leading_to(place.key) {
            // To make a key costs far more than to see that nobody signed for it: a stranger may name thousands of them.
            if !self.has_every_share(aggregate_key, place) {
                continue;
            }
            // The key that signs for an output is known only once it is made: nobody may have signed for it.
            let purpose = if place.taproot_tweak.is_some() {
                PointsFor::Looking
            } else {
                PointsFor::Signing
            };
            let Some(aggregate) = self.aggregate(aggregate_key, purpose) else {
                continue;
            };
            let Some(tweaked) = self.tweaked_key(&aggregate, place, purpose) else {
                continue;
            };
            let session = (tweaked.signing_key, place.leaf_hash);
            let participants = &aggregate.participants;
            let is_signed_for = self.input.musig_partial_signatures.contains_key(&session);
            if !is_signed_for {
                continue;
            }
            let is_allowed = self
                .work
                .allows_points(participants.len(), PointsFor::Signing);
            if !is_allowed {
                return None;
            }
            let signature = self.join(&session, &tweaked.cache, participants, digest);
            if signature.is_some() {
                return signature;
            }
        }
        None
    }

    /// The aggregate keys told that are `key`, or that it says that it was derived from, in their order.
    fn aggregate_keys_leading_to(&self, key: &[u8; 32]) -> Vec<[u8; 33]> {
        let mut leading: Vec<[u8; 33]> = compressed_forms(key)
            .into_iter()
            .filter(|form| self.participants_of(form).is_some())
            .collect();
        for origin in self.origins_of(key) {
            if origin.path.steps().is_empty() {
                continue;
            }
            if let Some(named) = self.keys_of_fingerprint(origin.fingerprint) {
                leading.extend(named);
            }
        }
        leading.sort_unstable();
        leading.dedup();
        leading
    }

    /// Whether each participant of `aggregate_key` gave a nonce and a share for `place`. The key that signs for an output is known only once it is
    /// made: nothing is said of it here.
    fn has_every_share(&self, aggregate_key: &[u8; 33], place: JoinedPlace<'_>) -> bool {
        if place.taproot_tweak.is_some() {
            return true;
        }
        let Some(participants) = self.participants_of(aggregate_key) else {
            return false;
        };
        compressed_forms(place.key).into_iter().any(|signing_key| {
            let session = (signing_key, place.leaf_hash);
            let nonces = self.input.musig_public_nonces.get(&session);
            let shares = self.input.musig_partial_signatures.get(&session);
            nonces.zip(shares).is_some_and(|(nonces, shares)| {
                // The list may name the same signer over and over, and every leaf goes through it.
                self.work.allows_searches(participants.len())
                    && participants
                        .iter()
                        .all(|key| nonces.contains_key(key) && shares.contains_key(key))
            })
        })
    }

    fn aggregate(&self, key: &[u8; 33], purpose: PointsFor) -> Option<Rc<Aggregate>> {
        let participants = self.participants_of(key)?;
        let mut aggregates = self.aggregates.borrow_mut();
        let made = aggregates.entry(*key).or_insert_with(|| {
            // Nobody signs with the same key twice: such a list only costs what it takes to look at it.
            let distinct: BTreeSet<&[u8; 33]> = participants.iter().collect();
            let purpose = if distinct.len() < participants.len() {
                PointsFor::Looking
            } else {
                purpose
            };
            let is_allowed = self.work.allows_points(participants.len(), purpose);
            let made = is_allowed.then(|| Aggregate::made_of(key, participants))?;
            made.map(Rc::new)
        });
        made.clone()
    }

    fn keys_of_fingerprint(&self, fingerprint: [u8; 4]) -> Option<&Vec<[u8; 33]>> {
        let by_fingerprint = self.by_fingerprint.get_or_init(|| {
            let mut keys: BTreeMap<[u8; 4], Vec<[u8; 33]>> = BTreeMap::new();
            for key in self.aggregate_keys() {
                let [first, second, third, fourth, ..] = hash160(key);
                let same_fingerprint = keys.entry([first, second, third, fourth]).or_default();
                same_fingerprint.push(*key);
            }
            keys
        });
        by_fingerprint.get(&fingerprint)
    }

    /// `aggregate` brought to the key that `place` names, then tweaked by the output. `None` when it does not lead there.
    fn tweaked_key(
        &self,
        aggregate: &Aggregate,
        place: JoinedPlace<'_>,
        purpose: PointsFor,
    ) -> Option<TweakedKey> {
        let mut cache = self.key_led_to(aggregate, place.key, purpose)?;
        let mut key = cache.agg_pk_full();
        if let Some(tweak) = place.taproot_tweak {
            let tweak = Scalar::from_be_bytes(tweak).ok()?;
            key = cache.pubkey_xonly_tweak_add(&tweak).ok()?;
        }
        Some(TweakedKey {
            cache,
            signing_key: key.serialize(),
        })
    }

    /// `aggregate` itself when it is `key`, or the key derived from it that is. What the wallet knows of the way there comes before what the input says,
    /// and the usual extended key (BIP328) before one that the PSBT gives: anybody may have written those.
    fn key_led_to(
        &self,
        aggregate: &Aggregate,
        key: &[u8; 32],
        purpose: PointsFor,
    ) -> Option<KeyAggCache> {
        let common_key = aggregate.cache.agg_pk_full();
        if is_x_only_of(key, &common_key) {
            return Some(aggregate.cache);
        }
        let name = (common_key.serialize(), *key);
        if let Some(known) = self.derived.borrow().get(&name) {
            return Some(*known);
        }
        let usual = ExtendedPublicKey::of_aggregate(PublicKey::compressed(common_key));
        let given = self.extended_keys.get(&common_key.serialize());
        let given = given.filter(|given| given.chain_code != usual.chain_code);
        for origin in self.origins_of(key) {
            let steps = origin.path.steps();
            for extended in core::iter::once(&usual).chain(given) {
                let purpose = purpose_of(steps, purpose);
                if !self.work.allows_points(steps.len(), purpose) {
                    return None;
                }
                let Some(derived) = derived_by(steps, aggregate.cache, extended) else {
                    continue;
                };
                if is_x_only_of(key, &derived.agg_pk_full()) {
                    self.derived.borrow_mut().insert(name, derived);
                    return Some(derived);
                }
            }
        }
        None
    }

    /// The nonces and the shares of every participant put together, each share checked.
    fn join(
        &self,
        session: &MusigSession,
        cache: &KeyAggCache,
        participants: &[secp256k1::PublicKey],
        digest: &[u8; 32],
    ) -> Option<[u8; 64]> {
        let nonces_given = self.input.musig_public_nonces.get(session)?;
        let shares_given = self.input.musig_partial_signatures.get(session)?;
        let mut nonces = Vec::with_capacity(participants.len());
        let mut shares = Vec::with_capacity(participants.len());
        for participant in participants {
            let serialized = participant.serialize();
            let nonce = nonces_given.get(&serialized)?.as_slice().try_into().ok()?;
            nonces.push(PublicNonce::from_byte_array(nonce).ok()?);
            shares.push(PartialSignature::from_byte_array(shares_given.get(&serialized)?).ok()?);
        }
        let nonce_references: Vec<&PublicNonce> = nonces.iter().collect();
        let signing = Session::new(cache, AggregatedNonce::new(&nonce_references), digest);
        for ((participant, nonce), share) in participants.iter().zip(&nonces).zip(&shares) {
            if !signing.partial_verify(cache, share, nonce, *participant) {
                return None;
            }
        }
        let share_references: Vec<&PartialSignature> = shares.iter().collect();
        let joined = signing.partial_sig_agg(&share_references);
        Some(joined.assume_valid().to_byte_array())
    }
}

/// The two compressed keys that an x-only one stands for.
fn compressed_forms(key: &[u8; 32]) -> [[u8; 33]; 2] {
    [EVEN_KEY_PREFIX, ODD_KEY_PREFIX].map(|prefix| {
        let mut form = [prefix; 33];
        form[1..].copy_from_slice(key);
        form
    })
}

#[cfg(test)]
thread_local! {
    /// How many aggregate keys this thread made from their participants.
    pub(crate) static AGGREGATE_KEYS_MADE: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// A key made from those of its participants.
#[derive(Debug)]
struct Aggregate {
    cache: KeyAggCache,
    participants: Vec<secp256k1::PublicKey>,
}

impl Aggregate {
    /// `None` when there is no participant, when one is no key, or when they do not make `key`.
    fn made_of(key: &[u8; 33], participants: &[[u8; 33]]) -> Option<Aggregate> {
        #[cfg(test)]
        AGGREGATE_KEYS_MADE.with(|made| made.set(made.get() + 1));
        if participants.is_empty() {
            return None;
        }
        let participants = participants
            .iter()
            .map(|participant| secp256k1::PublicKey::from_slice(participant).ok())
            .collect::<Option<Vec<_>>>()?;
        let references: Vec<&secp256k1::PublicKey> = participants.iter().collect();
        let cache = KeyAggCache::new(&references);
        (cache.agg_pk_full().serialize() == *key).then_some(Aggregate {
            cache,
            participants,
        })
    }
}

/// What the points of these steps are for, in a signature that is for `purpose`.
fn purpose_of(steps: &[ChildNumber], purpose: PointsFor) -> PointsFor {
    if steps.len() > STEPS_OF_A_USUAL_WAY {
        return PointsFor::Looking;
    }
    purpose
}

/// `cache` after `steps`, each derived from the one before, `extended` first.
fn derived_by(
    steps: &[ChildNumber],
    mut cache: KeyAggCache,
    extended: &ExtendedPublicKey,
) -> Option<KeyAggCache> {
    let mut extended = extended.clone();
    for step in steps {
        let (child, tweak) = extended.derive_child_with_tweak(*step).ok()?;
        cache.pubkey_ec_tweak_add(&tweak).ok()?;
        extended = child;
    }
    Some(cache)
}

fn is_x_only_of(x_only: &[u8; 32], key: &secp256k1::PublicKey) -> bool {
    key.x_only_public_key().0.to_byte_array() == *x_only
}
