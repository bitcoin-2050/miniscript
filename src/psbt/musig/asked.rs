// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The signatures that a payment asks of a wallet and that it makes with others. They are all known before the first one is made: a payment that is
//! refused uses no nonce.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::vec::Vec;

use secp256k1::musig::KeyAggCache;

use super::{Aggregate, Cosigner, ExtendedKeys, JoinedPlace, MusigSession, SharedKeys};
use crate::descriptor::taproot::{TAPSCRIPT_LEAF_VERSION, leaf_hash, tap_tweak};
use crate::psbt::named_keys::NamedKeys;
use crate::psbt::sign::InputSigner;
use crate::psbt::work::{PointsFor, WorkLeft};
use crate::psbt::{FinishError, InputError, Psbt, PsbtInput};
use crate::sighash::{SighashType, SignatureHashes, TaprootPlace};
use crate::spent::{SignatureKind, read_script};
use crate::{HiddenKey, ScriptContext};

/// Of those who sign together, the ones that a wallet signs for, compressed.
type OwnParticipants = BTreeSet<[u8; 33]>;

/// One signature that a wallet makes with others.
pub(super) struct AskedSignature {
    /// The input that it is for.
    pub(super) input: usize,
    pub(super) aggregate: Rc<Aggregate>,
    /// The aggregate key brought to the one that signs.
    pub(super) tweaked: KeyAggCache,
    pub(super) session: MusigSession,
    pub(super) digest: [u8; 32],
    pub(super) own_participants: Rc<OwnParticipants>,
}

/// A payment, and the wallet that takes its part in it.
pub(super) struct SharedPayment<'payment> {
    pub(super) psbt: &'payment Psbt,
    pub(super) hashes: &'payment SignatureHashes<'payment>,
    pub(super) cosigner: &'payment Cosigner<'payment>,
    pub(super) sighash_type: Option<SighashType>,
    pub(super) extended_keys: Rc<ExtendedKeys>,
    pub(super) named_keys: NamedKeys<'payment>,
    pub(super) work: WorkLeft,
}

impl SharedPayment<'_> {
    /// Every signature that is asked of the wallet.
    ///
    /// # Errors
    ///
    /// The inputs where the wallet refuses to sign, each with its reason, or the one that asks for more work than what is left for the payment.
    pub(super) fn asked(&self) -> Result<Vec<AskedSignature>, FinishError> {
        let mut asked = Vec::new();
        let mut errors = Vec::new();
        for (place, input) in self.psbt.inputs.iter().enumerate() {
            if let Err(error) = self.asked_by(place, input, &mut asked) {
                errors.push((place, error));
            }
            if self.work.is_over() {
                errors = alloc::vec![(place, InputError::TooMuchWork)];
                break;
            }
        }
        if errors.is_empty() {
            Ok(asked)
        } else {
            Err(FinishError::Inputs(errors))
        }
    }

    fn asked_by(
        &self,
        place: usize,
        input: &PsbtInput,
        asked: &mut Vec<AskedSignature>,
    ) -> Result<(), InputError> {
        let known = &self.cosigner.known;
        let shared = SharedKeys::new(input, known, &self.extended_keys, &self.work);
        let is_signed = input.is_final() || !input.taproot_key_signature.is_empty();
        if is_signed || shared.is_empty() {
            return Ok(());
        }
        let signer = InputSigner {
            psbt: self.psbt,
            place,
            input,
            asked: self.sighash_type,
            hashes: self.hashes,
        };
        let Some(output_key) = signer.output_key() else {
            let is_known = input.spent_output().is_some() || input.musig_participants.is_empty();
            return is_known.then_some(()).ok_or(InputError::UnknownOutput);
        };
        let mut search = InputSearch {
            cosigner: self.cosigner,
            shared: &shared,
            signer: &signer,
            own_participants: BTreeMap::new(),
            asked,
        };
        search.by_the_output(&output_key)?;
        for (script, version) in input.taproot_leaf_scripts.keys() {
            if *version == TAPSCRIPT_LEAF_VERSION {
                search.in_leaf(script, &self.keys_of_leaf(script))?;
            }
        }
        Ok(())
    }

    /// The keys that a leaf asks for, once each; none when it is no expression, which nobody could finish.
    fn keys_of_leaf(&self, script: &[u8]) -> BTreeSet<[u8; 32]> {
        let key_of = |hash: &[u8; 20]| self.named_keys.of_hash(hash);
        let context = ScriptContext::Tapscript;
        let Ok(expression) = read_script(script, context, key_of) else {
            return BTreeSet::new();
        };
        let known = expression.keys().iter().filter_map(HiddenKey::known);
        let x_only = known.map(|key| key.as_ref().try_into());
        x_only.filter_map(Result::ok).collect()
    }
}

/// What one input asks, as it is found.
struct InputSearch<'search> {
    cosigner: &'search Cosigner<'search>,
    shared: &'search SharedKeys<'search>,
    signer: &'search InputSigner<'search>,
    /// Of the participants of an aggregate key, those whose private key is here, once each: looked for once, whatever asks for the key.
    own_participants: BTreeMap<[u8; 33], Rc<OwnParticipants>>,
    asked: &'search mut Vec<AskedSignature>,
}

impl InputSearch<'_> {
    /// By the internal key with the tree in it, and by the output key as it is.
    fn by_the_output(&mut self, output_key: &[u8; 32]) -> Result<(), InputError> {
        let input = self.signer.input;
        if let Some(internal_key) = &input.taproot_internal_key {
            let tweak = tap_tweak(internal_key, input.taproot_merkle_root.as_ref());
            let place = JoinedPlace::of_internal_key(internal_key, tweak);
            self.at(place, TaprootPlace::Key)?;
        }
        self.at(JoinedPlace::of_output_key(output_key), TaprootPlace::Key)
    }

    fn in_leaf(&mut self, script: &[u8], keys: &BTreeSet<[u8; 32]>) -> Result<(), InputError> {
        let leaf = leaf_hash(TAPSCRIPT_LEAF_VERSION, script);
        for key in keys {
            let signed = &self.signer.input.taproot_script_signatures;
            if !signed.contains_key(&(*key, leaf)) {
                self.at(JoinedPlace::in_leaf(key, leaf), TaprootPlace::Leaf(leaf))?;
            }
        }
        Ok(())
    }

    /// The signatures at `place` by each aggregate key that leads to its key and that the wallet has a participant of.
    fn at(&mut self, place: JoinedPlace<'_>, signed_place: TaprootPlace) -> Result<(), InputError> {
        for aggregate_key in self.shared.aggregate_keys_leading_to(place.key) {
            let own_participants = self.own_participants(&aggregate_key);
            if own_participants.is_empty() {
                continue;
            }
            let purpose = PointsFor::Signing;
            let Some(aggregate) = self.shared.aggregate(&aggregate_key, purpose) else {
                continue;
            };
            let Some(tweaked) = self.shared.tweaked_key(&aggregate, place, purpose) else {
                continue;
            };
            let kind = SignatureKind::Taproot;
            let (digest, _sighash_type) = self.signer.message(kind, signed_place)?;
            self.asked.push(AskedSignature {
                input: self.signer.place,
                aggregate,
                tweaked: tweaked.cache,
                session: (tweaked.signing_key, place.leaf_hash),
                digest,
                own_participants,
            });
        }
        Ok(())
    }

    /// The participants of `key` that the wallet signs for; it is the same one each time.
    fn own_participants(&mut self, key: &[u8; 33]) -> Rc<OwnParticipants> {
        let (cosigner, shared) = (self.cosigner, self.shared);
        let own = self.own_participants.entry(*key).or_insert_with(|| {
            let told = shared.participants_of(key).unwrap_or_default();
            let is_allowed = shared.work.allows_searches(told.len());
            let participants = told.iter().filter(|_| is_allowed);
            let own = participants.filter(|participant| cosigner.has_key_of(participant));
            Rc::new(own.copied().collect())
        });
        Rc::clone(own)
    }
}
