// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The transaction that the signers sign, and the message of each of them.

use alloc::vec::Vec;
use core::fmt;

use bitcoin2050_primitives::{Transaction, TransactionOutput};

use super::{ConflictingLockTimes, Psbt, PsbtInput};
use crate::InputLocks;
use crate::output_scripts::pay_to_public_key_hash;
use crate::sighash::{SighashError, SighashType, SignatureHashes, TaprootPlace};
use crate::spent::{Program, SignatureKind, locks_from};

/// The transaction of a PSBT without its signatures, and what each of its inputs spends, when the PSBT tells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsignedTransaction {
    transaction: Transaction,
    spent_outputs: Vec<Option<TransactionOutput>>,
}

impl UnsignedTransaction {
    /// The transaction.
    #[must_use]
    pub const fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    /// What its signatures sign. What all the inputs share is hashed once.
    #[must_use]
    pub fn hashes(&self) -> SignatureHashes<'_> {
        let spent_outputs = self.spent_outputs.iter().map(Option::as_ref);
        SignatureHashes::new(&self.transaction, spent_outputs.collect())
    }

    /// The locks that `input` opens; `None` when there is no such input.
    #[must_use]
    pub fn locks(&self, input: usize) -> Option<InputLocks> {
        let own = self.transaction.inputs.get(input)?;
        let (version, lock_time) = (self.transaction.version, self.transaction.lock_time);
        Some(locks_from(version, lock_time, own.sequence))
    }
}

/// What a key signs for an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageToSign {
    /// The 32 bytes that go in the signing function.
    pub hash: [u8; 32],
    /// What it covers: the byte to put after the signature, but for [`SighashType::DEFAULT`], which is never written.
    pub sighash_type: SighashType,
    /// Which signature it is for: ECDSA, or Schnorr.
    pub kind: SignatureKind,
}

/// Why there is no message to sign for an input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageError {
    /// The PSBT has no such input.
    NoInput,
    /// It does not tell which output is spent.
    UnknownOutput,
    /// The script behind the hash of the output is not there.
    MissingScript,
    /// The input asks for a hash type that signatures of its kind do not have.
    UnknownType(SighashType),
    /// The hash cannot be made.
    Hash(SighashError),
}

impl fmt::Display for MessageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MessageError::NoInput => formatter.write_str("the PSBT has no such input"),
            MessageError::UnknownOutput => {
                formatter.write_str("the PSBT does not tell which output the input spends")
            }
            MessageError::MissingScript => {
                formatter.write_str("the script behind the hash of the output is not there")
            }
            MessageError::UnknownType(sighash_type) => {
                write!(
                    formatter,
                    "no such signature has the hash type {:#x}",
                    sighash_type.0
                )
            }
            MessageError::Hash(error) => error.fmt(formatter),
        }
    }
}

impl core::error::Error for MessageError {}

impl From<SighashError> for MessageError {
    fn from(error: SighashError) -> MessageError {
        MessageError::Hash(error)
    }
}

impl PsbtInput {
    /// The hash type that its signatures have: the one it asks for, or everything.
    #[must_use]
    pub fn sighash_type_for(&self, kind: SignatureKind) -> SighashType {
        let ordinary = match kind {
            SignatureKind::Legacy | SignatureKind::WitnessV0 => SighashType::ALL,
            SignatureKind::Taproot => SighashType::DEFAULT,
        };
        self.sighash_type.unwrap_or(ordinary)
    }
}

impl Psbt {
    /// What the signatures of its transaction sign, read in the PSBT itself: nothing is copied. What all the inputs share is hashed once.
    ///
    /// # Errors
    ///
    /// [`ConflictingLockTimes`].
    pub fn hashes(&self) -> Result<SignatureHashes<'_>, ConflictingLockTimes> {
        Ok(SignatureHashes::of_payment(self, self.lock_time()?))
    }

    /// The transaction to sign, with the outputs that it spends: a copy, for whoever changes the PSBT while its signatures are made.
    ///
    /// # Errors
    ///
    /// [`ConflictingLockTimes`].
    pub fn to_sign(&self) -> Result<UnsignedTransaction, ConflictingLockTimes> {
        let spent_outputs = self.inputs.iter().map(PsbtInput::spent_output);
        Ok(UnsignedTransaction {
            transaction: self.unsigned_transaction()?,
            spent_outputs: spent_outputs.map(Option::<&_>::cloned).collect(),
        })
    }

    /// What a key signs for the input at `input`. Of a taproot output, `place` tells whether it is its key that signs or a leaf; of any other, it is
    /// not looked at. `hashes` are those of [`Psbt::to_sign`].
    ///
    /// The amount of an input that spends an output from before segwit is not in the message: whoever signs one should ask for the whole transaction
    /// that it comes from.
    ///
    /// # Errors
    ///
    /// [`MessageError`].
    pub fn message(
        &self,
        hashes: &SignatureHashes<'_>,
        input: usize,
        place: TaprootPlace,
    ) -> Result<MessageToSign, MessageError> {
        self.message_covering(hashes, input, place, None)
    }

    /// How the output that the input spends is signed for.
    pub(super) fn signature_kind(&self, input: usize) -> Result<SignatureKind, MessageError> {
        let own = self.inputs.get(input).ok_or(MessageError::NoInput)?;
        let spent = own.spent_output().ok_or(MessageError::UnknownOutput)?;
        let (kind, _script_code) = script_code_of(own, &spent.script_pubkey)?;
        Ok(kind)
    }

    /// The same for the hash type `asked`, whatever the input asks for.
    pub(super) fn message_covering(
        &self,
        hashes: &SignatureHashes<'_>,
        input: usize,
        place: TaprootPlace,
        asked: Option<SighashType>,
    ) -> Result<MessageToSign, MessageError> {
        let own = self.inputs.get(input).ok_or(MessageError::NoInput)?;
        let spent = own.spent_output().ok_or(MessageError::UnknownOutput)?;
        let (kind, script_code) = script_code_of(own, &spent.script_pubkey)?;
        let sighash_type = asked.unwrap_or_else(|| own.sighash_type_for(kind));
        let is_known = match kind {
            SignatureKind::Legacy | SignatureKind::WitnessV0 => sighash_type.is_ecdsa(),
            SignatureKind::Taproot => sighash_type.is_taproot(),
        };
        if !is_known {
            return Err(MessageError::UnknownType(sighash_type));
        }
        let hash = match kind {
            SignatureKind::Legacy => hashes.legacy(input, &script_code, sighash_type),
            SignatureKind::WitnessV0 => hashes.witness_v0(input, &script_code, sighash_type),
            SignatureKind::Taproot => hashes.taproot(input, place, None, sighash_type),
        }?;
        Ok(MessageToSign {
            hash,
            sighash_type,
            kind,
        })
    }
}

/// How an output is signed for, and the script that its signatures sign.
fn script_code_of(
    input: &PsbtInput,
    output_script: &[u8],
) -> Result<(SignatureKind, Vec<u8>), MessageError> {
    let behind = |script: &Vec<u8>| {
        let is_there = !script.is_empty();
        is_there
            .then(|| script.clone())
            .ok_or(MessageError::MissingScript)
    };
    let mut program = Program::of_output(output_script);
    let mut script = output_script.to_vec();
    if matches!(program, Program::ScriptHash(_)) {
        script = behind(&input.redeem_script)?;
        program = Program::behind_script_hash(&script);
    }
    Ok(match program {
        Program::Taproot(_) => (SignatureKind::Taproot, Vec::new()),
        Program::WitnessKeyHash(hash) => (SignatureKind::WitnessV0, pay_to_public_key_hash(&hash)),
        Program::WitnessScriptHash(_) => (SignatureKind::WitnessV0, behind(&input.witness_script)?),
        Program::Script
        | Program::PublicKeyHash
        | Program::ScriptHash(_)
        | Program::Anchor
        | Program::Unknown => (SignatureKind::Legacy, script),
    })
}
