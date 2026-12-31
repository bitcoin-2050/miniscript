// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The signer of BIP174, for private keys that are at hand.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cell::OnceCell;

use secp256k1::{Message, SecretKey, ecdsa};

use super::signing_pair::SigningPair;
use super::{FinishError, InputError, MessageError, Psbt, PsbtInput, UnsignedTransaction};
use crate::descriptor::SigningKeys;
use crate::descriptor::taproot::tap_tweak;
use crate::keys::{PrivateKey, PublicKey};
use crate::sighash::{SighashType, SignatureHashes, TaprootPlace};
use crate::spent::{Program, SignatureKind};

/// A key of 32 bytes, and the hash of the leaf that it signs in.
type LeafPlace = ([u8; 32], [u8; 32]);

/// The signatures made for an input.
#[derive(Default)]
struct NewSignatures {
    /// Before taproot: the key and the signature.
    of_keys: Vec<(Vec<u8>, Vec<u8>)>,
    by_the_key: Option<Vec<u8>>,
    in_leaves: Vec<(LeafPlace, Vec<u8>)>,
}

impl NewSignatures {
    fn count(&self) -> usize {
        self.of_keys.len() + self.in_leaves.len() + usize::from(self.by_the_key.is_some())
    }
}

/// The private keys of the signer.
struct OwnKeys<'keys> {
    keys: &'keys SigningKeys,
    /// By the first coordinate of their public keys: computed once, when an input asks for one of them.
    by_x_only: OnceCell<BTreeMap<[u8; 32], &'keys PrivateKey>>,
}

impl<'keys> OwnKeys<'keys> {
    const fn new(keys: &'keys SigningKeys) -> OwnKeys<'keys> {
        OwnKeys {
            keys,
            by_x_only: OnceCell::new(),
        }
    }

    fn of_x_only(&self, x_only: &[u8; 32]) -> Option<&'keys PrivateKey> {
        let by_x_only = self.by_x_only.get_or_init(|| {
            let keys = self.keys.iter();
            let with_public = keys.map(|(_key_id, key)| (key.public_key().x_only(), key));
            with_public.collect()
        });
        by_x_only.get(x_only).copied()
    }
}

/// `signature`, its hash type behind it unless it is the default one.
pub(super) fn with_sighash_type(mut signature: Vec<u8>, sighash_type: SighashType) -> Vec<u8> {
    let written = u8::try_from(sighash_type.0).ok();
    signature.extend(written.filter(|written| *written != 0));
    signature
}

/// The signature of `hash` by `secret`, checked with `named_key`, the key that asks for it: see [`SigningPair::sign_for`].
pub(super) fn checked_signature(
    hash: &[u8; 32],
    secret: &SecretKey,
    named_key: &PublicKey,
) -> Result<ecdsa::Signature, InputError> {
    let message = Message::from_digest(*hash);
    let signature = ecdsa::sign_low_r(message, secret);
    let verdict = ecdsa::verify(&signature, message, named_key.inner());
    verdict.map_err(|_| InputError::WrongSignature)?;
    Ok(signature)
}

impl Psbt {
    /// Signs every input that asks for a key of `keys`, as its key paths tell it ([`Psbt::describe_input`] writes them), and gives how many
    /// signatures were made. Each one covers every input and every output. A key that signed already does not sign again.
    ///
    /// The amount that an output from before segwit has is not signed: such an input needs the whole transaction that it spends from. A signature of
    /// version 0 of the witness covers the amount of its own input alone: who signs for several of them, and does not know where the PSBT comes from,
    /// should ask for these transactions too.
    ///
    /// # Errors
    ///
    /// The inputs that ask for a key of `keys` and that were not signed, each with its reason. The others are signed.
    pub fn sign(&mut self, keys: &SigningKeys) -> Result<usize, FinishError> {
        self.sign_as(keys, None)
    }

    /// The same, with signatures that cover what `sighash_type` tells. An input that asks for less than everything is only signed so: nobody signs
    /// less than they think.
    ///
    /// # Errors
    ///
    /// Those of [`Psbt::sign`].
    pub fn sign_covering(
        &mut self,
        keys: &SigningKeys,
        sighash_type: SighashType,
    ) -> Result<usize, FinishError> {
        self.sign_as(keys, Some(sighash_type))
    }

    fn sign_as(
        &mut self,
        keys: &SigningKeys,
        asked: Option<SighashType>,
    ) -> Result<usize, FinishError> {
        let unsigned: UnsignedTransaction = self.to_sign()?;
        let hashes = unsigned.hashes();
        let own_keys = OwnKeys::new(keys);
        let mut count = 0;
        let mut errors = Vec::new();
        for place in 0..self.inputs.len() {
            let made = self.signatures_of(place, &own_keys, asked, &hashes);
            match (made, self.inputs.get_mut(place)) {
                (Ok(made), Some(input)) if made.count() > 0 => {
                    count += made.count();
                    input.sighash_type = asked.or(input.sighash_type);
                    input.keep_signatures(made);
                }
                (Ok(_), _) => {}
                (Err(error), _) => errors.push((place, error)),
            }
        }
        if errors.is_empty() {
            Ok(count)
        } else {
            Err(FinishError::Inputs(errors))
        }
    }

    fn signatures_of(
        &self,
        place: usize,
        keys: &OwnKeys<'_>,
        asked: Option<SighashType>,
        hashes: &SignatureHashes<'_>,
    ) -> Result<NewSignatures, InputError> {
        let input = self.inputs.get(place).ok_or(InputError::NoInput)?;
        let mut made = NewSignatures::default();
        if input.is_final() {
            return Ok(made);
        }
        let signer = InputSigner {
            psbt: self,
            place,
            input,
            asked,
            hashes,
        };
        signer.sign(keys, &mut made)?;
        Ok(made)
    }
}

/// Signs one input.
pub(super) struct InputSigner<'psbt> {
    pub(super) psbt: &'psbt Psbt,
    pub(super) place: usize,
    pub(super) input: &'psbt PsbtInput,
    pub(super) asked: Option<SighashType>,
    pub(super) hashes: &'psbt SignatureHashes<'psbt>,
}

impl InputSigner<'_> {
    /// A PSBT may name the same key for both kinds of outputs. Only what the output asks for is signed: nobody could read a signature of the other
    /// kind. While the output is not known, whoever is asked says so.
    fn sign(&self, keys: &OwnKeys<'_>, made: &mut NewSignatures) -> Result<(), InputError> {
        let is_known = self.input.spent_output().is_some();
        let is_taproot = self.output_key().is_some();
        if !is_taproot {
            self.sign_before_taproot(keys, made)?;
        }
        if is_taproot || !is_known {
            self.sign_taproot(keys, made)?;
        }
        Ok(())
    }

    fn sign_before_taproot(
        &self,
        keys: &OwnKeys<'_>,
        made: &mut NewSignatures,
    ) -> Result<(), InputError> {
        for public_key in self.input.key_paths.keys() {
            if self.input.partial_signatures.get(public_key).is_some() {
                continue;
            }
            let Some(named_key) = PublicKey::from_slice(public_key) else {
                continue;
            };
            if let Some(own) = keys.keys.get(&named_key.key_id()) {
                let signature = self.ecdsa(own.secret(), &named_key)?;
                made.of_keys.push((public_key.clone(), signature));
            }
        }
        Ok(())
    }

    fn sign_taproot(&self, keys: &OwnKeys<'_>, made: &mut NewSignatures) -> Result<(), InputError> {
        let output_key = self.output_key();
        for (x_only, (leaves, _origin)) in &self.input.taproot_key_paths {
            let Some(own) = keys.of_x_only(x_only) else {
                continue;
            };
            let pair = SigningPair::new(own.secret());
            let by_the_key = self.pair_of_the_output(&pair, x_only, output_key.as_ref())?;
            if let Some(output_pair) = by_the_key {
                let output_key = output_key.ok_or(InputError::UnknownOutput)?;
                let signature = self.schnorr(&output_pair, &output_key, TaprootPlace::Key)?;
                made.by_the_key = Some(signature);
            }
            for leaf in leaves {
                let signed_place = (*x_only, *leaf);
                let signed = &self.input.taproot_script_signatures;
                if !signed.contains_key(&signed_place) {
                    let signature = self.schnorr(&pair, x_only, TaprootPlace::Leaf(*leaf))?;
                    made.in_leaves.push((signed_place, signature));
                }
            }
        }
        Ok(())
    }

    /// The key of the taproot output that is spent.
    pub(super) fn output_key(&self) -> Option<[u8; 32]> {
        let spent = self.input.spent_output()?;
        match Program::of_output(&spent.script_pubkey) {
            Program::Taproot(output_key) => Some(output_key),
            Program::Script
            | Program::PublicKeyHash
            | Program::ScriptHash(_)
            | Program::WitnessKeyHash(_)
            | Program::WitnessScriptHash(_)
            | Program::Anchor
            | Program::Unknown => None,
        }
    }

    /// The pair that signs for the output by its key, when `pair`, whose public key is `x_only`, is the one of its internal key or of the output
    /// itself, and when nobody signed so.
    fn pair_of_the_output(
        &self,
        pair: &SigningPair,
        x_only: &[u8; 32],
        output_key: Option<&[u8; 32]>,
    ) -> Result<Option<SigningPair>, InputError> {
        if !self.input.taproot_key_signature.is_empty() {
            return Ok(None);
        }
        if self.input.taproot_internal_key.as_ref() == Some(x_only) {
            let merkle_root = self.input.taproot_merkle_root.as_ref();
            let tweaked = pair.tweaked(tap_tweak(x_only, merkle_root));
            return tweaked.map(Some).ok_or(InputError::MissingSignature);
        }
        let is_of_the_output = output_key == Some(x_only);
        Ok(is_of_the_output.then(|| pair.clone()))
    }

    /// The hash to sign, and its type, once it is known that the signer agrees with what is covered.
    pub(super) fn message(
        &self,
        kind: SignatureKind,
        place: TaprootPlace,
    ) -> Result<([u8; 32], SighashType), InputError> {
        let everything = match kind {
            SignatureKind::Legacy | SignatureKind::WitnessV0 => SighashType::ALL,
            SignatureKind::Taproot => SighashType::DEFAULT,
        };
        let sighash_type = self.asked.unwrap_or(everything);
        let wanted = self.input.sighash_type;
        let covers_everything = matches!(wanted, Some(SighashType::ALL | SighashType::DEFAULT));
        let is_agreed = wanted == Some(sighash_type) || (self.asked.is_none() && covers_everything);
        if wanted.is_some() && !is_agreed {
            return Err(InputError::OtherSighashType);
        }
        let is_ecdsa = kind != SignatureKind::Taproot;
        let sighash_type = match wanted.unwrap_or(sighash_type) {
            // The default type has no byte before taproot, where everything has one.
            SighashType::DEFAULT if is_ecdsa => SighashType::ALL,
            sighash_type => sighash_type,
        };
        let message =
            self.psbt
                .message_covering(self.hashes, self.place, place, Some(sighash_type));
        let message = message.map_err(input_error)?;
        if message.kind != kind {
            // The paths are those of another kind of output.
            return Err(InputError::MissingScript);
        }
        Ok((message.hash, message.sighash_type))
    }

    fn ecdsa(&self, secret: &SecretKey, named_key: &PublicKey) -> Result<Vec<u8>, InputError> {
        let kind = self.psbt.signature_kind(self.place).map_err(input_error)?;
        if kind == SignatureKind::Legacy && self.input.previous_transaction.is_none() {
            return Err(InputError::UnprovedOutput);
        }
        let (hash, sighash_type) = self.message(kind, TaprootPlace::Key)?;
        let signature = checked_signature(&hash, secret, named_key)?;
        Ok(with_sighash_type(
            signature.serialize_der().to_vec(),
            sighash_type,
        ))
    }

    fn schnorr(
        &self,
        pair: &SigningPair,
        named_key: &[u8; 32],
        place: TaprootPlace,
    ) -> Result<Vec<u8>, InputError> {
        let (hash, sighash_type) = self.message(SignatureKind::Taproot, place)?;
        let signature = pair.sign_for(named_key, &hash);
        let signature = signature.ok_or(InputError::WrongSignature)?;
        Ok(with_sighash_type(signature, sighash_type))
    }
}

fn input_error(error: MessageError) -> InputError {
    match error {
        MessageError::NoInput => InputError::NoInput,
        // One of the outputs is not known: a taproot signature covers them all.
        MessageError::UnknownOutput | MessageError::Hash(_) => InputError::UnknownOutput,
        MessageError::MissingScript => InputError::MissingScript,
        MessageError::UnknownType(_) => InputError::OtherSighashType,
    }
}

impl PsbtInput {
    fn keep_signatures(&mut self, made: NewSignatures) {
        for (public_key, signature) in made.of_keys {
            self.partial_signatures.insert(public_key, signature);
        }
        if let Some(signature) = made.by_the_key {
            self.taproot_key_signature = signature;
        }
        self.taproot_script_signatures.extend(made.in_leaves);
    }
}
