// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The signatures of an input that several keys made together, joined from the shares that its PSBT carries.

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use super::{ExtendedKeys, JoinedPlace, NOTHING_KNOWN, SharedKeys};
use crate::descriptor::taproot::tap_tweak;
use crate::psbt::sign::with_sighash_type;
use crate::psbt::work::WorkLeft;
use crate::psbt::{NO_LEAF, Psbt, PsbtInput};
use crate::sighash::{SignatureHashes, TaprootPlace};

/// A key of 32 bytes, and the hash of the leaf that asks for it.
type LeafPlace = ([u8; 32], [u8; 32]);

/// The signatures of one input that several keys made together.
pub(in crate::psbt) struct SharedSignatures<'psbt> {
    psbt: &'psbt Psbt,
    hashes: &'psbt SignatureHashes<'psbt>,
    place: usize,
    keys: SharedKeys<'psbt>,
    /// `None` for one that is not whole: a leaf may ask for the same key a thousand times.
    in_leaves: RefCell<BTreeMap<LeafPlace, Option<Vec<u8>>>>,
}

impl<'psbt> SharedSignatures<'psbt> {
    /// Those of the input at `place`; `None` when nobody signs together there.
    pub(in crate::psbt) fn of_input(
        psbt: &'psbt Psbt,
        place: usize,
        hashes: &'psbt SignatureHashes<'psbt>,
        extended_keys: &Rc<ExtendedKeys>,
        work: &WorkLeft,
    ) -> Option<SharedSignatures<'psbt>> {
        let input: &PsbtInput = psbt.inputs.get(place)?;
        let keys = SharedKeys::new(input, &NOTHING_KNOWN, extended_keys, work);
        (!keys.is_empty()).then(|| SharedSignatures {
            psbt,
            hashes,
            place,
            keys,
            in_leaves: RefCell::default(),
        })
    }

    /// The signature of `output_key`, from the shares for the internal key or for the output key itself.
    pub(in crate::psbt) fn of_the_output(&self, output_key: &[u8; 32]) -> Option<Vec<u8>> {
        let input = self.psbt.inputs.get(self.place)?;
        let internal_key = input.taproot_internal_key.as_ref();
        let by_the_internal_key = internal_key.and_then(|key| {
            let tweak = tap_tweak(key, input.taproot_merkle_root.as_ref());
            self.joined(JoinedPlace::of_internal_key(key, tweak), TaprootPlace::Key)
        });
        by_the_internal_key.or_else(|| {
            let place = JoinedPlace::of_output_key(output_key);
            self.joined(place, TaprootPlace::Key)
        })
    }

    /// The signature of `key` in the leaf `leaf_hash`.
    pub(in crate::psbt) fn in_leaf(&self, key: &[u8; 32], leaf_hash: [u8; 32]) -> Option<Vec<u8>> {
        let mut known = self.in_leaves.borrow_mut();
        let signature = known.entry((*key, leaf_hash)).or_insert_with(|| {
            let place = JoinedPlace::in_leaf(key, leaf_hash);
            self.joined(place, TaprootPlace::Leaf(leaf_hash))
        });
        signature.clone()
    }

    fn joined(&self, place: JoinedPlace<'_>, signed_place: TaprootPlace) -> Option<Vec<u8>> {
        // Without every output that is spent there is no hash to sign: a share could not be checked.
        let message = self.psbt.message(self.hashes, self.place, signed_place);
        let message = message.ok()?;
        let signature = self.keys.joined_signature(place, &message.hash)?;
        Some(with_sighash_type(signature.to_vec(), message.sighash_type))
    }
}

impl<'place> JoinedPlace<'place> {
    /// The key path of an output that `tweak` makes from `key`.
    pub(super) const fn of_internal_key(
        key: &'place [u8; 32],
        tweak: [u8; 32],
    ) -> JoinedPlace<'place> {
        JoinedPlace {
            key,
            taproot_tweak: Some(tweak),
            leaf_hash: NO_LEAF,
        }
    }

    /// The key path of an output whose key is `key` itself.
    pub(super) const fn of_output_key(key: &'place [u8; 32]) -> JoinedPlace<'place> {
        JoinedPlace {
            key,
            taproot_tweak: None,
            leaf_hash: NO_LEAF,
        }
    }

    pub(super) const fn in_leaf(key: &'place [u8; 32], leaf_hash: [u8; 32]) -> JoinedPlace<'place> {
        JoinedPlace {
            key,
            taproot_tweak: None,
            leaf_hash,
        }
    }
}
