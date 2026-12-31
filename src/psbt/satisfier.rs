// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What an input of a PSBT has to spend its output: signatures, secrets, and the locks that the transaction opens.

use alloc::rc::Rc;
use alloc::vec::Vec;

use super::musig::{SharedSignatures, extended_keys_of};
use super::work::WorkLeft;
use super::{Psbt, PsbtInput};
use crate::sighash::SignatureHashes;
use crate::{HashKind, InputLocks, Satisfier};

/// What the input of a PSBT gives to satisfy an expression.
#[derive(Clone)]
pub struct InputSatisfier<'psbt> {
    pub(super) input: &'psbt PsbtInput,
    pub(super) locks: InputLocks,
    /// The leaf that the signatures are for; `None` before taproot.
    pub(super) leaf: Option<[u8; 32]>,
    /// The signatures that several keys made together, when there are some.
    pub(super) shared: Option<Rc<SharedSignatures<'psbt>>>,
    pub(super) work: WorkLeft,
}

impl core::fmt::Debug for InputSatisfier<'_> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("InputSatisfier")
            .field("input", self.input)
            .field("locks", &self.locks)
            .field("leaf", &self.leaf)
            .finish_non_exhaustive()
    }
}

impl Psbt {
    /// What the input at `input` has, for whoever satisfies its script alone: in the leaf that has the hash `leaf`, or, without one, in a script from
    /// before taproot. `hashes` are those of [`Psbt::to_sign`]. `None` when there is no such input.
    ///
    /// [`Psbt::finish`] does it for a whole PSBT.
    #[must_use]
    pub fn satisfier<'psbt>(
        &'psbt self,
        hashes: &'psbt SignatureHashes<'psbt>,
        input: usize,
        leaf: Option<[u8; 32]>,
    ) -> Option<InputSatisfier<'psbt>> {
        let locks = hashes.locks(input)?;
        let work = WorkLeft::default();
        let extended_keys = Rc::new(extended_keys_of(self));
        let shared = SharedSignatures::of_input(self, input, hashes, &extended_keys, &work);
        Some(InputSatisfier {
            input: self.inputs.get(input)?,
            locks,
            leaf,
            shared: shared.map(Rc::new),
            work,
        })
    }
}

impl<Key: AsRef<[u8]>> Satisfier<Key> for InputSatisfier<'_> {
    fn sign(&self, key: &Key) -> Option<Vec<u8>> {
        let key = key.as_ref();
        let Some(leaf) = self.leaf else {
            let signature = self.input.partial_signatures.get(key)?;
            return Some(signature.to_vec());
        };
        let x_only = key.try_into().ok()?;
        let by_one = self.input.taproot_script_signatures.get(&(x_only, leaf));
        let together = || self.shared.as_ref()?.in_leaf(&x_only, leaf);
        by_one.cloned().or_else(together)
    }

    fn is_after_open(&self, lock: u32) -> bool {
        self.locks.is_after_open(lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        self.locks.is_older_open(lock)
    }

    fn preimage(&self, kind: HashKind, hash: &[u8]) -> Option<Vec<u8>> {
        let known = self.input.preimages.get(kind, hash);
        known.map(<[u8]>::to_vec)
    }

    fn allows_comparisons(&self, count: usize) -> bool {
        self.work.allows_comparisons(count)
    }
}
