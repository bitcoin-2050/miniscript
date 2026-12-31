// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a signature signs: a hash of the transaction, made in one way before segwit, in another one by version 0 of the witness (BIP143), and in a
//! third one by taproot (BIP341, BIP342).
//!
//! What all the inputs share is hashed once: a transaction of a thousand inputs takes a thousand times the work of one input, not a million.

use alloc::vec::Vec;
use core::cell::OnceCell;
use core::fmt;

use bitcoin2050_primitives::{
    ByteSink, OutPoint, Sha256, Transaction, TransactionOutput, write_compact_size,
};

use crate::InputLocks;
use crate::hashes::{Tag, sha256};
use crate::psbt::Psbt;
use crate::spent::locks_from;

/// The bits of a hash type that tell which outputs are signed. Taproot reads the others as they are, and refuses what it does not know.
const OUTPUTS_MASK: u32 = 0x1f;
const ONLY_THIS_INPUT: u32 = 0x80;
/// The amount of an output that is not signed, before segwit.
const UNSIGNED_AMOUNT: i64 = -1;
/// The first byte of what taproot signs.
const EPOCH: u8 = 0;
/// The kind of the keys of a leaf (BIP342).
const LEAF_KEY_VERSION: u8 = 0;
/// No `OP_CODESEPARATOR` ran: no expression has one.
const NO_CODE_SEPARATOR: u32 = u32::MAX;
/// What is signed before segwit by a signature of one output when there is no such output: the number 1.
const HASH_OF_NO_OUTPUT: [u8; 32] = {
    let mut one = [0; 32];
    one[0] = 1;
    one
};

/// What a signature covers of the transaction. It is the last byte of the signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SighashType(pub u32);

/// Which outputs are signed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SignedOutputs {
    All,
    None,
    /// The one at the place of the input.
    One,
}

impl SighashType {
    /// Everything, without a byte that says so: for taproot alone.
    pub const DEFAULT: SighashType = SighashType(0);
    /// Every input and every output.
    pub const ALL: SighashType = SighashType(1);
    /// Every input and no output: whoever has the signature sends the money where they like.
    pub const NONE: SighashType = SighashType(2);
    /// Every input, and the output at the place of the input.
    pub const SINGLE: SighashType = SighashType(3);

    /// The same outputs, and of the inputs this one alone: others may be added.
    #[must_use]
    pub const fn anyone_can_pay(self) -> SighashType {
        SighashType(self.0 | ONLY_THIS_INPUT)
    }

    /// Whether a signature before taproot may end with it: nodes relay no other (BIP62).
    #[must_use]
    pub const fn is_ecdsa(self) -> bool {
        matches!(self.0 & !ONLY_THIS_INPUT, 1..=3)
    }

    /// Whether taproot knows it: any other makes the signature wrong (BIP341).
    #[must_use]
    pub const fn is_taproot(self) -> bool {
        self.0 == SighashType::DEFAULT.0 || self.is_ecdsa()
    }

    const fn covers_one_input(self) -> bool {
        self.0 & ONLY_THIS_INPUT != 0
    }

    const fn signed_outputs(self) -> SignedOutputs {
        match self.0 & OUTPUTS_MASK {
            2 => SignedOutputs::None,
            3 => SignedOutputs::One,
            _ => SignedOutputs::All,
        }
    }
}

/// Why there is nothing to sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SighashError {
    /// The transaction has no such input.
    NoInput,
    /// Taproot does not know this hash type.
    UnknownType(SighashType),
    /// A taproot signature of one output, by an input that has none at its place.
    NoOutput,
    /// The output that the input spends is not known: its amount is signed.
    UnknownOutput {
        /// The input that spends it.
        input: usize,
    },
}

impl fmt::Display for SighashError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SighashError::NoInput => formatter.write_str("the transaction has no such input"),
            SighashError::UnknownType(sighash_type) => {
                write!(formatter, "taproot has no hash type {:#x}", sighash_type.0)
            }
            SighashError::NoOutput => {
                formatter.write_str("no output is at the place of the input that signs it alone")
            }
            SighashError::UnknownOutput { input } => {
                write!(
                    formatter,
                    "the output that input {input} spends is not known"
                )
            }
        }
    }
}

impl core::error::Error for SighashError {}

/// What a taproot signature is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaprootPlace {
    /// The key of the output.
    Key,
    /// The leaf that has this hash.
    Leaf([u8; 32]),
}

/// The hashes that the signatures of a transaction sign.
#[derive(Debug)]
pub struct SignatureHashes<'transaction> {
    signed: Signed<'transaction>,
    inputs_and_outputs: OnceCell<InputsAndOutputs>,
    amounts_and_scripts: OnceCell<Result<AmountsAndScripts, SighashError>>,
}

/// Where what is signed is read.
#[derive(Debug)]
enum Signed<'transaction> {
    /// In a transaction, and in what each of its inputs spends, when it is known.
    Transaction {
        transaction: &'transaction Transaction,
        spent_outputs: Vec<Option<&'transaction TransactionOutput>>,
    },
    /// In a PSBT, which has the same parts beside what its signers know: no transaction is made of them.
    Payment {
        psbt: &'transaction Psbt,
        lock_time: u32,
    },
}

/// What is signed of an input.
#[derive(Clone, Copy)]
struct SignedInput<'transaction> {
    previous_output: &'transaction OutPoint,
    sequence: u32,
}

/// What is signed of an output.
#[derive(Clone, Copy)]
struct SignedOutput<'transaction> {
    amount_sats: i64,
    script: &'transaction [u8],
}

impl<'transaction> Signed<'transaction> {
    fn version(&self) -> i32 {
        match self {
            Signed::Transaction { transaction, .. } => transaction.version,
            Signed::Payment { psbt, .. } => psbt.transaction_version,
        }
    }

    fn lock_time(&self) -> u32 {
        match self {
            Signed::Transaction { transaction, .. } => transaction.lock_time,
            Signed::Payment { lock_time, .. } => *lock_time,
        }
    }

    fn input_count(&self) -> usize {
        match self {
            Signed::Transaction { transaction, .. } => transaction.inputs.len(),
            Signed::Payment { psbt, .. } => psbt.inputs.len(),
        }
    }

    fn input(&self, place: usize) -> Option<SignedInput<'transaction>> {
        match self {
            Signed::Transaction { transaction, .. } => {
                let input = transaction.inputs.get(place)?;
                Some(SignedInput {
                    previous_output: &input.previous_output,
                    sequence: input.sequence,
                })
            }
            Signed::Payment { psbt, .. } => {
                let input = psbt.inputs.get(place)?;
                Some(SignedInput {
                    previous_output: &input.previous_output,
                    sequence: input.sequence_number(),
                })
            }
        }
    }

    fn inputs(&self) -> impl Iterator<Item = SignedInput<'transaction>> + '_ {
        (0..self.input_count()).filter_map(|place| self.input(place))
    }

    fn output_count(&self) -> usize {
        match self {
            Signed::Transaction { transaction, .. } => transaction.outputs.len(),
            Signed::Payment { psbt, .. } => psbt.outputs.len(),
        }
    }

    fn output(&self, place: usize) -> Option<SignedOutput<'transaction>> {
        match self {
            Signed::Transaction { transaction, .. } => {
                let output = transaction.outputs.get(place)?;
                Some(SignedOutput {
                    amount_sats: output.value.0,
                    script: &output.script_pubkey,
                })
            }
            Signed::Payment { psbt, .. } => {
                let output = psbt.outputs.get(place)?;
                Some(SignedOutput {
                    amount_sats: output.amount_sats,
                    script: &output.script_pubkey,
                })
            }
        }
    }

    fn outputs(&self) -> impl Iterator<Item = SignedOutput<'transaction>> + '_ {
        (0..self.output_count()).filter_map(|place| self.output(place))
    }

    fn spent_output(&self, input: usize) -> Option<&'transaction TransactionOutput> {
        match self {
            Signed::Transaction { spent_outputs, .. } => {
                spent_outputs.get(input).copied().flatten()
            }
            Signed::Payment { psbt, .. } => psbt.inputs.get(input)?.spent_output(),
        }
    }
}

/// SHA-256 of what every input, and every output, gives.
#[derive(Debug)]
struct InputsAndOutputs {
    previous_outputs: [u8; 32],
    sequences: [u8; 32],
    outputs: [u8; 32],
}

#[derive(Debug)]
struct AmountsAndScripts {
    amounts: [u8; 32],
    scripts: [u8; 32],
}

fn hash_of(write: impl FnOnce(&mut Sha256)) -> [u8; 32] {
    let mut hasher = Sha256::new();
    write(&mut hasher);
    hasher.finalize()
}

fn double_hash_of(write: impl FnOnce(&mut Sha256)) -> [u8; 32] {
    sha256(&hash_of(write))
}

fn write_count(sink: &mut impl ByteSink, count: usize) {
    write_compact_size(sink, u64::try_from(count).unwrap_or(u64::MAX));
}

fn write_script(sink: &mut impl ByteSink, script: &[u8]) {
    write_count(sink, script.len());
    sink.write_bytes(script);
}

fn write_previous_output(sink: &mut impl ByteSink, previous_output: &OutPoint) {
    sink.write_bytes(previous_output.txid.as_hash().as_bytes());
    sink.write_bytes(&previous_output.output_index.to_le_bytes());
}

fn signed_part_of(output: &TransactionOutput) -> SignedOutput<'_> {
    SignedOutput {
        amount_sats: output.value.0,
        script: &output.script_pubkey,
    }
}

fn write_output(sink: &mut impl ByteSink, output: SignedOutput<'_>) {
    sink.write_bytes(&output.amount_sats.to_le_bytes());
    write_script(sink, output.script);
}

impl<'transaction> SignatureHashes<'transaction> {
    /// Those of `transaction`, whose inputs spend `spent_outputs`, in the same order. Before segwit nobody signs what is spent; version 0 of the
    /// witness signs the amount of its own input, and taproot what every input spends: what is `None`, or not there, is told when it is asked for.
    #[must_use]
    pub fn new(
        transaction: &'transaction Transaction,
        spent_outputs: Vec<Option<&'transaction TransactionOutput>>,
    ) -> SignatureHashes<'transaction> {
        SignatureHashes {
            signed: Signed::Transaction {
                transaction,
                spent_outputs,
            },
            inputs_and_outputs: OnceCell::new(),
            amounts_and_scripts: OnceCell::new(),
        }
    }

    /// Those of the transaction that `psbt` holds in pieces, which waits for `lock_time`: they are read where they are, and no transaction is
    /// made of them.
    pub(crate) const fn of_payment(
        psbt: &'transaction Psbt,
        lock_time: u32,
    ) -> SignatureHashes<'transaction> {
        SignatureHashes {
            signed: Signed::Payment { psbt, lock_time },
            inputs_and_outputs: OnceCell::new(),
            amounts_and_scripts: OnceCell::new(),
        }
    }

    /// The locks that `input` opens; `None` when there is no such input.
    #[must_use]
    pub fn locks(&self, input: usize) -> Option<InputLocks> {
        let own = self.signed.input(input)?;
        let (version, lock_time) = (self.signed.version(), self.signed.lock_time());
        Some(locks_from(version, lock_time, own.sequence))
    }

    /// What `input` spends, when it is known.
    #[must_use]
    pub fn spent_output(&self, input: usize) -> Option<&'transaction TransactionOutput> {
        self.signed.spent_output(input)
    }

    fn input(&self, input: usize) -> Result<SignedInput<'transaction>, SighashError> {
        self.signed.input(input).ok_or(SighashError::NoInput)
    }

    fn known_output(&self, input: usize) -> Result<&'transaction TransactionOutput, SighashError> {
        let known = self.spent_output(input);
        known.ok_or(SighashError::UnknownOutput { input })
    }

    fn inputs_and_outputs(&self) -> &InputsAndOutputs {
        self.inputs_and_outputs.get_or_init(|| {
            let signed = &self.signed;
            InputsAndOutputs {
                previous_outputs: hash_of(|hasher| {
                    let previous = signed.inputs().map(|input| input.previous_output);
                    previous.for_each(|previous| write_previous_output(hasher, previous));
                }),
                sequences: hash_of(|hasher| {
                    let sequences = signed.inputs().map(|input| input.sequence.to_le_bytes());
                    sequences.for_each(|sequence| hasher.update(&sequence));
                }),
                outputs: hash_of(|hasher| {
                    signed
                        .outputs()
                        .for_each(|output| write_output(hasher, output));
                }),
            }
        })
    }

    fn amounts_and_scripts(&self) -> Result<&AmountsAndScripts, SighashError> {
        let hashed = self
            .amounts_and_scripts
            .get_or_init(|| self.hash_what_is_spent());
        hashed.as_ref().map_err(|error| *error)
    }

    fn hash_what_is_spent(&self) -> Result<AmountsAndScripts, SighashError> {
        let (mut amounts, mut scripts) = (Sha256::new(), Sha256::new());
        for input in 0..self.signed.input_count() {
            let spent = self.known_output(input)?;
            amounts.update(&spent.value.0.to_le_bytes());
            write_script(&mut scripts, &spent.script_pubkey);
        }
        Ok(AmountsAndScripts {
            amounts: amounts.finalize(),
            scripts: scripts.finalize(),
        })
    }

    /// What is signed for an output from before segwit: `script_code` is the output script, or the script behind its hash.
    ///
    /// No signature from before segwit signs an `OP_CODESEPARATOR`. No expression has one; for any other script, take them out of `script_code`.
    ///
    /// # Errors
    ///
    /// [`SighashError::NoInput`].
    pub fn legacy(
        &self,
        input: usize,
        script_code: &[u8],
        sighash_type: SighashType,
    ) -> Result<[u8; 32], SighashError> {
        self.input(input)?;
        let signed_outputs = sighash_type.signed_outputs();
        let has_output = input < self.signed.output_count();
        if signed_outputs == SignedOutputs::One && !has_output {
            return Ok(HASH_OF_NO_OUTPUT);
        }
        Ok(double_hash_of(|hasher| {
            hasher.update(&self.signed.version().to_le_bytes());
            self.write_legacy_inputs(hasher, input, script_code, sighash_type);
            self.write_legacy_outputs(hasher, input, signed_outputs);
            hasher.update(&self.signed.lock_time().to_le_bytes());
            hasher.update(&sighash_type.0.to_le_bytes());
        }))
    }

    /// The other inputs are there without their scripts, or not at all.
    fn write_legacy_inputs(
        &self,
        hasher: &mut Sha256,
        signed: usize,
        script_code: &[u8],
        sighash_type: SighashType,
    ) {
        let input_count = self.signed.input_count();
        let covers_one_input = sighash_type.covers_one_input();
        write_count(hasher, if covers_one_input { 1 } else { input_count });
        let covers_sequences = sighash_type.signed_outputs() == SignedOutputs::All;
        for (place, input) in self.signed.inputs().enumerate() {
            let is_signed = place == signed;
            if covers_one_input && !is_signed {
                continue;
            }
            write_previous_output(hasher, input.previous_output);
            write_script(hasher, if is_signed { script_code } else { &[] });
            let sequence = if is_signed || covers_sequences {
                input.sequence
            } else {
                0
            };
            hasher.update(&sequence.to_le_bytes());
        }
    }

    /// Those before the only one that is signed are there, with nothing in them.
    fn write_legacy_outputs(&self, hasher: &mut Sha256, input: usize, signed: SignedOutputs) {
        let outputs = &self.signed;
        match signed {
            SignedOutputs::None => write_count(hasher, 0),
            SignedOutputs::All => {
                write_count(hasher, outputs.output_count());
                outputs
                    .outputs()
                    .for_each(|output| write_output(hasher, output));
            }
            SignedOutputs::One => {
                write_count(hasher, input.saturating_add(1));
                for _ in 0..input {
                    hasher.update(&UNSIGNED_AMOUNT.to_le_bytes());
                    write_script(hasher, &[]);
                }
                if let Some(output) = outputs.output(input) {
                    write_output(hasher, output);
                }
            }
        }
    }

    /// What is signed for a witness of version 0 (BIP143): `script_code` is the witness script, or the P2PKH script of the key of a P2WPKH output.
    ///
    /// # Errors
    ///
    /// [`SighashError::NoInput`], or [`SighashError::UnknownOutput`].
    pub fn witness_v0(
        &self,
        input: usize,
        script_code: &[u8],
        sighash_type: SighashType,
    ) -> Result<[u8; 32], SighashError> {
        let own = self.input(input)?;
        let spent = self.known_output(input)?;
        let all = self.inputs_and_outputs();
        let covers_one_input = sighash_type.covers_one_input();
        let signed_outputs = sighash_type.signed_outputs();
        let nothing = [0; 32];
        let previous_outputs = if covers_one_input {
            nothing
        } else {
            sha256(&all.previous_outputs)
        };
        let sequences = if covers_one_input || signed_outputs != SignedOutputs::All {
            nothing
        } else {
            sha256(&all.sequences)
        };
        let outputs = match (signed_outputs, self.signed.output(input)) {
            (SignedOutputs::All, _) => sha256(&all.outputs),
            (SignedOutputs::One, Some(output)) => {
                double_hash_of(|hasher| write_output(hasher, output))
            }
            (SignedOutputs::One, None) | (SignedOutputs::None, _) => nothing,
        };
        Ok(double_hash_of(|hasher| {
            hasher.update(&self.signed.version().to_le_bytes());
            hasher.update(&previous_outputs);
            hasher.update(&sequences);
            write_previous_output(hasher, own.previous_output);
            write_script(hasher, script_code);
            hasher.update(&spent.value.0.to_le_bytes());
            hasher.update(&own.sequence.to_le_bytes());
            hasher.update(&outputs);
            hasher.update(&self.signed.lock_time().to_le_bytes());
            hasher.update(&sighash_type.0.to_le_bytes());
        }))
    }

    /// What is signed for a taproot output (BIP341), by its key or in a leaf (BIP342). `annex` is the last element of a witness of two or more
    /// that starts with 0x50, itself included; nodes relay none.
    ///
    /// # Errors
    ///
    /// [`SighashError`].
    pub fn taproot(
        &self,
        input: usize,
        place: TaprootPlace,
        annex: Option<&[u8]>,
        sighash_type: SighashType,
    ) -> Result<[u8; 32], SighashError> {
        let own = self.input(input)?;
        let known_type = u8::try_from(sighash_type.0).ok();
        let known_type = known_type.filter(|_| sighash_type.is_taproot());
        let type_byte = known_type.ok_or(SighashError::UnknownType(sighash_type))?;
        let signed_outputs = sighash_type.signed_outputs();
        let one_output = match (signed_outputs, self.signed.output(input)) {
            (SignedOutputs::One, None) => return Err(SighashError::NoOutput),
            (SignedOutputs::One, Some(output)) => Some(output),
            (SignedOutputs::All | SignedOutputs::None, _) => None,
        };
        let mut hasher = Tag::Sighash.hasher();
        hasher.update(&[EPOCH, type_byte]);
        hasher.update(&self.signed.version().to_le_bytes());
        hasher.update(&self.signed.lock_time().to_le_bytes());
        if !sighash_type.covers_one_input() {
            let spent = self.amounts_and_scripts()?;
            let all = self.inputs_and_outputs();
            hasher.update(&all.previous_outputs);
            hasher.update(&spent.amounts);
            hasher.update(&spent.scripts);
            hasher.update(&all.sequences);
        }
        if signed_outputs == SignedOutputs::All {
            hasher.update(&self.inputs_and_outputs().outputs);
        }
        let is_leaf = matches!(place, TaprootPlace::Leaf(_));
        hasher.update(&[u8::from(is_leaf) << 1 | u8::from(annex.is_some())]);
        if sighash_type.covers_one_input() {
            write_previous_output(&mut hasher, own.previous_output);
            write_output(&mut hasher, signed_part_of(self.known_output(input)?));
            hasher.update(&own.sequence.to_le_bytes());
        } else {
            // No transaction has as many inputs as this number counts.
            let input = u32::try_from(input).map_err(|_| SighashError::NoInput)?;
            hasher.update(&input.to_le_bytes());
        }
        if let Some(annex) = annex {
            hasher.update(&hash_of(|sink| write_script(sink, annex)));
        }
        if let Some(output) = one_output {
            hasher.update(&hash_of(|sink| write_output(sink, output)));
        }
        if let TaprootPlace::Leaf(leaf_hash) = place {
            hasher.update(&leaf_hash);
            hasher.update(&[LEAF_KEY_VERSION]);
            hasher.update(&NO_CODE_SEPARATOR.to_le_bytes());
        }
        Ok(hasher.finalize())
    }
}
