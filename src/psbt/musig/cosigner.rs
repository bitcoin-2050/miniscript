// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A wallet that takes its part in the signatures that several keys make: it gives its nonces, then, once everybody gave theirs, its partial
//! signatures.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use super::asked::{AskedSignature, SharedPayment};
use super::nonces::{NonceTrouble, PaymentNonces, SecretNonces};
use super::shares::{NewShares, OwnPart};
use super::{KnownKeys, extended_keys_of};
use crate::descriptor::{DerivedDescriptor, SigningKeys};
use crate::keys::{PrivateKey, PublicKey};
use crate::psbt::named_keys::NamedKeys;
use crate::psbt::signing_pair::SigningPair;
use crate::psbt::work::WorkLeft;
use crate::psbt::{FinishError, InputError, Psbt, PsbtInput};
use crate::sighash::SighashType;

#[cfg(test)]
thread_local! {
    /// How many participants this thread looked for the private keys of.
    pub(crate) static PARTICIPANTS_LOOKED_FOR: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// A wallet that signs with others: its private keys, its nonces, and what it knows by itself of the keys that several make.
///
/// ```
/// # use std::sync::Arc;
/// # use bitcoin2050_miniscript::descriptor::SigningKeys;
/// # use bitcoin2050_miniscript::psbt::musig::{Cosigner, NoRandomness, SecretNonces};
/// # use bitcoin2050_miniscript::psbt::{FinishError, Psbt};
/// /// 32 bytes of the system, `getrandom::fill` for instance.
/// fn fill_random(bytes: &mut [u8; 32]) -> Result<(), NoRandomness> {
///     # let _ = bytes;
///     // getrandom::fill(bytes).map_err(|_| NoRandomness)
///     # Err(NoRandomness)
/// }
///
/// fn sign(psbt: &mut Psbt, keys: &SigningKeys) -> Result<(), FinishError> {
///     // One for each wallet, for as long as the program runs: a nonce that it gave is known to it alone.
///     let secret_nonces = Arc::new(SecretNonces::new(fill_random));
///     let signer = Cosigner::new(keys, &secret_nonces);
///
///     // The first round: the PSBT then goes to the others, who give their nonces too.
///     let given = psbt.sign_with_others(&signer)?;
///     println!("{} nonces given", given.nonces);
///
///     // The second one, once `Psbt::combine` has brought them all together.
///     let given = psbt.sign_with_others(&signer)?;
///     println!("{} partial signatures", given.signatures);
///     Ok(())
/// }
/// ```
pub struct Cosigner<'wallet> {
    /// By their compressed public keys, computed once.
    keys: BTreeMap<[u8; 33], &'wallet PrivateKey>,
    secret_nonces: Arc<SecretNonces>,
    pub(super) known: KnownKeys,
}

/// The private keys are not shown, nor how many there are.
impl fmt::Debug for Cosigner<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Cosigner").finish_non_exhaustive()
    }
}

impl<'wallet> Cosigner<'wallet> {
    /// The wallet of `keys`. `secret_nonces` are those of this wallet, the same ones for as long as the program runs: it signs only with a nonce that
    /// they gave.
    #[must_use]
    pub fn new(keys: &'wallet SigningKeys, secret_nonces: &Arc<SecretNonces>) -> Cosigner<'wallet> {
        let mut by_public_key = BTreeMap::new();
        for (_key_id, private_key) in keys.iter() {
            by_public_key.insert(private_key.public_key().inner().serialize(), private_key);
        }
        Cosigner {
            keys: by_public_key,
            secret_nonces: Arc::clone(secret_nonces),
            known: KnownKeys::new(),
        }
    }

    /// The same wallet, which knows by itself how `output` is made, one of its own: who makes its keys together, and how they are derived. What a PSBT
    /// says of these keys is then not looked at: anybody may have written it.
    #[must_use]
    pub fn knowing(mut self, output: &DerivedDescriptor) -> Cosigner<'wallet> {
        let compressed = |key: &PublicKey| key.inner().serialize();
        for shared_key in output.keys() {
            let Some(signers) = shared_key.musig() else {
                continue;
            };
            let participants = signers.participants.iter();
            let participants = participants.map(|(participant, _origin)| compressed(participant));
            let aggregate = compressed(&signers.aggregate);
            self.known
                .participants
                .insert(aggregate, participants.collect());
            let x_only = shared_key.public_key().x_only();
            let origin = shared_key.origin().clone();
            self.known.origins.insert(x_only, origin);
        }
        self
    }

    /// Whether the private key of `participant`, a compressed key, is here.
    pub(super) fn has_key_of(&self, participant: &[u8; 33]) -> bool {
        #[cfg(test)]
        PARTICIPANTS_LOOKED_FOR.with(|looked_for| looked_for.set(looked_for.get() + 1));
        self.keys.contains_key(participant)
    }

    /// The pairs of `participants`, compressed, whose private key is here.
    fn signing_pairs_of(&self, participants: &BTreeSet<[u8; 33]>) -> Vec<SigningPair> {
        // Room for all at once: a list that grows leaves a copy of the keys where it was.
        let mut pairs = Vec::with_capacity(participants.len());
        for participant in participants {
            if let Some(private_key) = self.keys.get(participant) {
                pairs.push(SigningPair::new(private_key.secret()));
            }
        }
        pairs
    }
}

/// What a wallet gave to sign with others.
#[derive(Debug)]
#[must_use = "the others wait for what was given, and a trouble is told here alone"]
pub struct GivenShares {
    /// How many nonces: nobody signs before those of all the participants are there.
    pub nonces: usize,
    /// How many partial signatures.
    pub signatures: usize,
    /// The inputs that the wallet cannot sign, each with the gravest reason: a nonce that is there in its name is not one that it can use.
    pub troubles: Vec<(usize, NonceTrouble)>,
    given: PaymentNonces,
}

impl GivenShares {
    /// Lets go of the nonces that were given: for a caller that will not send the PSBT after all. Those that signed are gone already.
    pub fn take_back(self) {
        self.given.forget();
    }
}

impl Psbt {
    /// Takes the part of a wallet in the signatures that several keys make together (BIP327), for every input that has one, by its key or in its leaves.
    /// The PSBT goes twice to each participant: at the first call it gives its nonces, and once those of all are there, brought together by
    /// [`Psbt::combine`], it signs. [`Psbt::finish`] then joins what they all signed.
    ///
    /// The participants are those that the PSBT tells ([`Psbt::describe_input`] writes them) and those that the wallet knows by itself
    /// ([`Cosigner::knowing`]). A participant that gave its nonce or signed already gives nothing more.
    ///
    /// # Errors
    ///
    /// The inputs where the wallet refuses to take its part, each with its reason. The PSBT is then as it was, and none of the nonces that wait was used,
    /// unless the reason is [`InputError::TooMuchWork`]: the signers of such a payment start again.
    pub fn sign_with_others(
        &mut self,
        cosigner: &Cosigner<'_>,
    ) -> Result<GivenShares, FinishError> {
        self.sign_with_others_within(cosigner, None, WorkLeft::default())
    }

    /// The same, with signatures that cover what `sighash_type` tells, on which all the participants agree.
    ///
    /// # Errors
    ///
    /// Those of [`Psbt::sign_with_others`].
    pub fn sign_with_others_covering(
        &mut self,
        cosigner: &Cosigner<'_>,
        sighash_type: SighashType,
    ) -> Result<GivenShares, FinishError> {
        self.sign_with_others_within(cosigner, Some(sighash_type), WorkLeft::default())
    }

    /// The same, with no more work than `work`.
    pub(super) fn sign_with_others_within(
        &mut self,
        cosigner: &Cosigner<'_>,
        sighash_type: Option<SighashType>,
        work: WorkLeft,
    ) -> Result<GivenShares, FinishError> {
        let unsigned = self.to_sign()?;
        let payment = SharedPayment {
            psbt: self,
            hashes: &unsigned.hashes(),
            cosigner,
            sighash_type,
            extended_keys: Rc::new(extended_keys_of(self)),
            named_keys: NamedKeys::new(self),
            work,
        };
        let own_nonces = cosigner.secret_nonces.of_a_payment();
        let shares = payment.shares(&payment.asked()?, &own_nonces);
        let shares = shares.inspect_err(|_| own_nonces.forget())?;
        Ok(self.keep_shares(shares, sighash_type, own_nonces))
    }

    fn keep_shares(
        &mut self,
        shares: BTreeMap<usize, NewShares>,
        sighash_type: Option<SighashType>,
        given: PaymentNonces,
    ) -> GivenShares {
        let mut count = GivenShares {
            nonces: 0,
            signatures: 0,
            troubles: Vec::new(),
            given,
        };
        for (place, made) in shares {
            let trouble = made.trouble.map(|trouble| (place, trouble));
            count.troubles.extend(trouble);
            count.nonces += made.nonces.len();
            count.signatures += made.signatures.len();
            if let Some(input) = self.inputs.get_mut(place) {
                input.keep_shares(made, sighash_type);
            }
        }
        count
    }
}

impl PsbtInput {
    fn keep_shares(&mut self, made: NewShares, sighash_type: Option<SighashType>) {
        let is_empty = made.nonces.is_empty() && made.signatures.is_empty();
        if !is_empty {
            self.sighash_type = sighash_type.or(self.sighash_type);
        }
        for (session, participant, nonce) in made.nonces {
            let nonces = self.musig_public_nonces.entry(session).or_default();
            nonces.insert(participant, nonce);
        }
        for (session, participant, signature) in made.signatures {
            let signatures = self.musig_partial_signatures.entry(session).or_default();
            signatures.insert(participant, signature);
        }
    }
}

impl SharedPayment<'_> {
    /// What the wallet gives for each signature of `asked`, by input.
    ///
    /// # Errors
    ///
    /// The input that asked for more work than what is left for the payment.
    fn shares(
        &self,
        asked: &[AskedSignature],
        own_nonces: &PaymentNonces,
    ) -> Result<BTreeMap<usize, NewShares>, FinishError> {
        let mut by_input: BTreeMap<usize, NewShares> = BTreeMap::new();
        for signature in asked {
            let place = signature.input;
            let Some(input) = self.psbt.inputs.get(place) else {
                continue;
            };
            let own_part = OwnPart {
                asked: signature,
                own_nonces,
                input,
                work: &self.work,
            };
            let own_keys = self.cosigner.signing_pairs_of(&signature.own_participants);
            own_part.sign_or_give_nonces(&own_keys, by_input.entry(place).or_default());
            if self.work.is_over() {
                let refused = alloc::vec![(place, InputError::TooMuchWork)];
                return Err(FinishError::Inputs(refused));
            }
        }
        Ok(by_input)
    }
}
