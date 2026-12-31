// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a wallet gives for one signature that it makes with others: its nonces first, its partial signatures then.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use secp256k1::Keypair;
use secp256k1::musig::PublicNonce;

use super::MusigSession;
use super::asked::AskedSignature;
use super::nonces::{NonceTrouble, PaymentNonces, Share, SharedSession};
use crate::psbt::PsbtInput;
use crate::psbt::signing_pair::SigningPair;
use crate::psbt::work::{PointsFor, WorkLeft};

/// To check a partial signature takes two points.
const POINTS_TO_CHECK_A_SHARE: usize = 2;

/// What a wallet gives for the signatures of one input that it makes with others.
#[derive(Debug, Default)]
pub(super) struct NewShares {
    pub(super) nonces: Vec<(MusigSession, [u8; 33], Vec<u8>)>,
    pub(super) signatures: Vec<(MusigSession, [u8; 33], [u8; 32])>,
    /// Why the wallet does not take its part, the gravest reason.
    pub(super) trouble: Option<NonceTrouble>,
}

impl NewShares {
    fn note(&mut self, trouble: Option<NonceTrouble>) {
        self.trouble = self.trouble.max(trouble);
    }
}

/// What a wallet has at hand to take its part in one signature.
pub(super) struct OwnPart<'part> {
    pub(super) asked: &'part AskedSignature,
    pub(super) own_nonces: &'part PaymentNonces,
    pub(super) input: &'part PsbtInput,
    pub(super) work: &'part WorkLeft,
}

impl OwnPart<'_> {
    /// The partial signatures of `own_keys` when every nonce is there, else their nonces.
    pub(super) fn sign_or_give_nonces(&self, own_keys: &[SigningPair], given: &mut NewShares) {
        let nothing = BTreeMap::new();
        let told = self.input.musig_public_nonces.get(&self.asked.session);
        let nonces_told = told.unwrap_or(&nothing);
        // What others signed is not looked at as long as a nonce is missing: anybody may write it, and it would keep ours back.
        match nonces_of_all(&self.asked.aggregate.participants, nonces_told) {
            Some(nonces) => self.sign(own_keys, &nonces, given),
            None => self.give_nonces(own_keys, nonces_told, given),
        }
    }

    /// The nonces of those of `own_keys` that gave none. Of one that is given already, whether it can still sign is told now: the others would else
    /// answer for nothing.
    fn give_nonces(
        &self,
        own_keys: &[SigningPair],
        nonces_told: &BTreeMap<[u8; 33], Vec<u8>>,
        given: &mut NewShares,
    ) {
        for keypair in own_keys {
            let participant = keypair.public_key().serialize();
            let share = self.share(keypair);
            if let Some(told) = nonces_told.get(&participant) {
                given.note(self.trouble_with(share, told));
                continue;
            }
            if !self.work.allows_a_nonce() {
                return;
            }
            match self
                .own_nonces
                .new_nonce(share, &self.asked.aggregate.cache)
            {
                Ok(nonce) => given
                    .nonces
                    .push((self.asked.session, participant, nonce.to_vec())),
                Err(trouble) => given.note(Some(trouble)),
            }
        }
    }

    /// Why `told`, a nonce in the name of the wallet, cannot sign for `share`; `None` when it can.
    fn trouble_with(&self, share: Share<'_>, told: &[u8]) -> Option<NonceTrouble> {
        let Some(nonce) = read_nonce(told) else {
            return Some(NonceTrouble::Unknown);
        };
        self.own_nonces.state_of(share, &nonce).err()
    }

    /// The partial signatures of those of `own_keys` that did not sign, with the nonces of all the participants, in their order. One that is wrong is
    /// not theirs, whoever wrote it in their name: the right one takes its place.
    fn sign(&self, own_keys: &[SigningPair], nonces: &[PublicNonce], given: &mut NewShares) {
        let work = self.work;
        if !work.allows_points(nonces.len(), PointsFor::Signing) {
            return;
        }
        // The nonces are put together once for all of them.
        let together = SharedSession::new(&self.asked.tweaked, nonces, &self.asked.digest);
        let signed = &self.input.musig_partial_signatures;
        let signed = signed.get(&self.asked.session);
        for keypair in own_keys {
            let own_key = keypair.public_key();
            let participant = own_key.serialize();
            let mut participants = self.asked.aggregate.participants.iter().zip(nonces);
            let Some((_, own_nonce)) = participants.find(|(key, _)| **key == own_key) else {
                continue;
            };
            if let Some(told) = signed.and_then(|signed| signed.get(&participant)) {
                let is_checked = work.allows_points(POINTS_TO_CHECK_A_SHARE, PointsFor::Signing);
                if !is_checked || together.is_signed_by(&own_key, own_nonce, told) {
                    continue;
                }
            }
            let share = self.share(keypair);
            let made = self
                .own_nonces
                .partial_signature(share, &together, own_nonce);
            match made {
                Ok(signature) => {
                    let signature = (self.asked.session, participant, signature);
                    given.signatures.push(signature);
                }
                Err(trouble) => given.note(Some(trouble)),
            }
        }
    }

    fn share<'share>(&'share self, keypair: &'share Keypair) -> Share<'share> {
        Share {
            session: &self.asked.session,
            keypair,
            digest: &self.asked.digest,
        }
    }
}

fn read_nonce(nonce: &[u8]) -> Option<PublicNonce> {
    PublicNonce::from_byte_array(nonce.try_into().ok()?).ok()
}

/// The nonces of all the participants and of nobody else, in their order; `None` when one is missing or wrong.
fn nonces_of_all(
    participants: &[secp256k1::PublicKey],
    given: &BTreeMap<[u8; 33], Vec<u8>>,
) -> Option<Vec<PublicNonce>> {
    if given.len() != participants.len() {
        return None;
    }
    let nonce_of = |participant: &secp256k1::PublicKey| {
        let nonce = given.get(&participant.serialize())?;
        read_nonce(nonce)
    };
    participants.iter().map(nonce_of).collect()
}
