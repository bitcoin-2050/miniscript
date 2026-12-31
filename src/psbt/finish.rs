// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The finalizer and the extractor of BIP174: once the signatures are there, the final scripts take the place of what led to them, and the
//! transaction is ready to be sent.
//!
//! Every final script is run before it is kept, its signatures verified: a PSBT comes from several people, and one of them may be wrong.

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::fmt;
use core::mem;

use bitcoin2050_primitives::{Transaction, TransactionOutput, Witness};

use super::musig::{ExtendedKeys, SharedSignatures, extended_keys_of};
use super::named_keys::NamedKeys;
use super::satisfier::InputSatisfier;
use super::work::WorkLeft;
use super::{ConflictingLockTimes, ControlBlock, Psbt, PsbtInput};
use crate::InputLocks;
use crate::Unsatisfied;
use crate::descriptor::taproot::{TAPSCRIPT_LEAF_VERSION, leaf_hash};
use crate::final_scripts::{FinalScripts, ScriptsBehind};
use crate::output_scripts::{pay_to_script_hash, pay_to_witness_script_hash};
use crate::sighash::{SighashType, SignatureHashes};
use crate::spent::{
    InputScripts, Program, Refused, ScriptKey, SignatureKind, Spending, SpendingError, SpentKind,
};
use crate::stack::Preference;

/// A Schnorr signature without its hash type, which is then the default one.
const DEFAULT_SCHNORR_BYTES: usize = 64;

/// Why an input is not finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputError {
    /// The PSBT has no such input.
    NoInput,
    /// The PSBT does not tell which output the input spends.
    UnknownOutput,
    /// The output is from before segwit, and only its amount and its script are given: nothing proves the amount. The whole transaction that it comes
    /// from does.
    UnprovedOutput,
    /// The script behind the hash of the output is not there.
    MissingScript,
    /// No signature is there for the key of the output.
    MissingSignature,
    /// The signature made is not one of the key that the output names, because a private key is damaged in the memory or because the PSBT is wrong about
    /// the output: nobody gets it.
    WrongSignature,
    /// A signature covers something else than what the input asks for, or than everything when it asks for nothing.
    OtherSighashType,
    /// The script is not the one of the output, or is no expression.
    Spending(SpendingError),
    /// Something is missing for every way to spend it, or others could change the witness.
    Unsatisfied(Unsatisfied),
    /// What was made does not spend the output: a signature is wrong, for instance.
    Refused(Refused),
    /// The scripts of the PSBT ask for more work than any payment does.
    TooMuchWork,
    /// The input has no final script yet.
    NotFinished,
}

impl fmt::Display for InputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            InputError::NoInput => "the PSBT has no such input",
            InputError::UnknownOutput => "the PSBT does not tell which output it spends",
            InputError::UnprovedOutput => "the whole transaction that it spends from is not there",
            InputError::MissingScript => "the script behind the hash of its output is not there",
            InputError::MissingSignature => "no signature is there for the key of its output",
            InputError::WrongSignature => "the signature made is not one of the key that it names",
            InputError::OtherSighashType => {
                "a signature covers something else than what it asks for"
            }
            InputError::TooMuchWork => "its scripts ask for more work than any payment does",
            InputError::NotFinished => "it has no final script yet",
            InputError::Spending(error) => return error.fmt(formatter),
            InputError::Unsatisfied(error) => return error.fmt(formatter),
            InputError::Refused(error) => return error.fmt(formatter),
        };
        formatter.write_str(reason)
    }
}

impl core::error::Error for InputError {}

impl From<SpendingError> for InputError {
    fn from(error: SpendingError) -> InputError {
        InputError::Spending(error)
    }
}

impl From<Refused> for InputError {
    fn from(error: Refused) -> InputError {
        InputError::Refused(error)
    }
}

/// Why a PSBT is not finished, or gives no transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FinishError {
    /// Its inputs ask for lock times that exclude each other.
    ConflictingLockTimes,
    /// These inputs are not finished, each with its reason. The others are.
    Inputs(Vec<(usize, InputError)>),
}

impl fmt::Display for FinishError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FinishError::ConflictingLockTimes => ConflictingLockTimes.fmt(formatter),
            FinishError::Inputs(inputs) => {
                for (position, (input, error)) in inputs.iter().enumerate() {
                    let separator = if position == 0 { "" } else { "; " };
                    write!(formatter, "{separator}input {input}: {error}")?;
                }
                Ok(())
            }
        }
    }
}

impl core::error::Error for FinishError {}

impl From<ConflictingLockTimes> for FinishError {
    fn from(_error: ConflictingLockTimes) -> FinishError {
        FinishError::ConflictingLockTimes
    }
}

impl Psbt {
    /// Makes the final scripts of every input: the smallest that nobody else can change. An input that is final already stays as it is.
    ///
    /// # Errors
    ///
    /// Which inputs are not finished, and why. The others are finished all the same.
    pub fn finish(&mut self) -> Result<(), FinishError> {
        self.finish_inputs(0..self.inputs.len(), Preference::Unchangeable)
    }

    /// The same, even when others could change the witness of an input on its way to a block: see
    /// [`Miniscript::satisfy_even_if_malleable`](crate::Miniscript::satisfy_even_if_malleable).
    ///
    /// # Errors
    ///
    /// Those of [`Psbt::finish`].
    pub fn finish_even_if_malleable(&mut self) -> Result<(), FinishError> {
        self.finish_inputs(0..self.inputs.len(), Preference::Smallest)
    }

    /// Makes the final scripts of one input, and leaves the others as they are.
    ///
    /// # Errors
    ///
    /// Why it is not finished: it is then unchanged.
    pub fn finish_input(&mut self, input: usize) -> Result<(), FinishError> {
        self.finish_inputs([input], Preference::Unchangeable)
    }

    /// The same, even when others could change its witness.
    ///
    /// # Errors
    ///
    /// Those of [`Psbt::finish_input`].
    pub fn finish_input_even_if_malleable(&mut self, input: usize) -> Result<(), FinishError> {
        self.finish_inputs([input], Preference::Smallest)
    }

    fn finish_inputs(
        &mut self,
        inputs: impl IntoIterator<Item = usize>,
        preference: Preference,
    ) -> Result<(), FinishError> {
        let finisher = Finisher {
            psbt: self,
            hashes: self.hashes()?,
            named_keys: NamedKeys::new(self),
            extended_keys: Rc::new(extended_keys_of(self)),
            work: WorkLeft::default(),
            preference,
        };
        // Each is kept as the PSBT will keep it: a payment of a thousand inputs has a thousand of them before the first one is put in its place.
        let made: Vec<(usize, Result<Option<KeptScripts>, InputError>)> = inputs
            .into_iter()
            .map(|input| (input, finisher.finish(input)))
            .collect();
        let mut errors = Vec::new();
        for (place, outcome) in made {
            match (outcome, self.inputs.get_mut(place)) {
                (Ok(Some(scripts)), Some(input)) => input.keep_final_scripts(scripts),
                (Ok(_), _) => {}
                (Err(error), _) => errors.push((place, error)),
            }
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(FinishError::Inputs(errors))
        }
    }

    /// Whether every input is final, and spends its output: its final scripts are run, and its signatures verified.
    ///
    /// # Errors
    ///
    /// Those of [`Psbt::extract`].
    pub fn check_finished(&self) -> Result<(), FinishError> {
        self.extract().map(drop)
    }

    /// The transaction, signed, ready to be sent. The final scripts of each input are run, and its signatures verified.
    ///
    /// # Errors
    ///
    /// Which inputs have no final script, or have one that does not spend their output.
    pub fn extract(&self) -> Result<Transaction, FinishError> {
        let hashes = self.hashes()?;
        let mut errors = Vec::new();
        for (place, input) in self.inputs.iter().enumerate() {
            let locks = hashes.locks(place).ok_or(InputError::NoInput);
            let checked = locks.and_then(|locks| check_final(input, place, locks, &hashes));
            if let Err(error) = checked {
                errors.push((place, error));
            }
        }
        if !errors.is_empty() {
            return Err(FinishError::Inputs(errors));
        }
        let mut transaction = self.unsigned_transaction()?;
        for (input, signed) in self.inputs.iter().zip(&mut transaction.inputs) {
            signed.script_sig.clone_from(&input.final_script_sig);
            signed.witness.clone_from(&input.final_witness);
        }
        Ok(transaction)
    }
}

/// Whether the final scripts of `input` spend its output.
fn check_final(
    input: &PsbtInput,
    place: usize,
    locks: InputLocks,
    hashes: &SignatureHashes<'_>,
) -> Result<(), InputError> {
    let spent = input.spent_output().ok_or(InputError::UnknownOutput)?;
    if !input.is_final() {
        let needs_nothing = Program::of_output(&spent.script_pubkey) == Program::Anchor;
        return needs_nothing.then_some(()).ok_or(InputError::NotFinished);
    }
    let (script_sig, witness) = (&input.final_script_sig, &input.final_witness);
    let spending = Spending::read_with_witness(&spent.script_pubkey, script_sig, witness, locks)?;
    spending.verified_conditions(hashes, place)?;
    Ok(())
}

impl PsbtInput {
    /// The final scripts take the place of all but the output that is spent and what no program here knows (BIP174).
    fn keep_final_scripts(&mut self, scripts: KeptScripts) {
        let empty = PsbtInput::new(self.previous_output, self.sequence);
        let before = mem::replace(self, empty);
        self.required_time = before.required_time;
        self.required_height = before.required_height;
        self.previous_transaction = before.previous_transaction;
        self.witness_utxo = before.witness_utxo;
        self.proprietary = before.proprietary;
        self.unknown = before.unknown;
        self.final_script_sig = scripts.script_sig;
        self.final_witness = scripts.witness;
    }

    /// Whether the signatures of the input cover what it asks for: everything, when it asks for nothing.
    fn has_the_right_sighash_types(&self, kind: SignatureKind) -> bool {
        let wanted = self.sighash_type_for(kind);
        let ends_as_asked = |signature: &[u8]| {
            let last = signature.last().copied().map(u32::from);
            last == Some(wanted.0)
        };
        if kind != SignatureKind::Taproot {
            let mut signatures = self.partial_signatures.iter();
            // For ECDSA, the default type means everything: it has no byte of its own.
            return wanted == SighashType::DEFAULT
                || signatures.all(|(_key, signature)| ends_as_asked(signature));
        }
        let key_signature = Some(&self.taproot_key_signature).filter(|known| !known.is_empty());
        let mut signatures = self.taproot_script_signatures.values().chain(key_signature);
        signatures.all(|signature| {
            let is_default = signature.len() == DEFAULT_SCHNORR_BYTES;
            is_default == (wanted == SighashType::DEFAULT)
                && (is_default || ends_as_asked(signature))
        })
    }
}

#[cfg(test)]
thread_local! {
    /// How many leaves this thread looked for a witness in.
    pub(super) static LEAVES_LOOKED_INTO: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Finishes the inputs of a PSBT, one after the other, with what they share.
struct Finisher<'psbt> {
    psbt: &'psbt Psbt,
    hashes: SignatureHashes<'psbt>,
    named_keys: NamedKeys<'psbt>,
    extended_keys: Rc<ExtendedKeys>,
    work: WorkLeft,
    preference: Preference,
}

impl Finisher<'_> {
    /// The final scripts of an input, `None` for one that is final already.
    fn finish(&self, place: usize) -> Result<Option<KeptScripts>, InputError> {
        let input = self.psbt.inputs.get(place).ok_or(InputError::NoInput)?;
        if input.is_final() {
            return Ok(None);
        }
        let spent = input.spent_output().ok_or(InputError::UnknownOutput)?;
        let made = match Program::of_output(&spent.script_pubkey) {
            Program::Anchor => FinalScripts::default(),
            Program::Unknown => return Err(SpendingError::UnknownOutput.into()),
            Program::Taproot(output_key) => self.taproot(place, input, &output_key)?,
            Program::ScriptHash(_) => self.behind_script_hash(place, input, spent)?,
            program @ (Program::Script
            | Program::PublicKeyHash
            | Program::WitnessKeyHash(_)
            | Program::WitnessScriptHash(_)) => {
                let way = Way {
                    kind: kind_of(program, Nesting::None),
                    program,
                    script: &spent.script_pubkey,
                };
                self.before_taproot(place, input, &way)?
            }
        };
        Ok(Some(KeptScripts {
            script_sig: made.script_sig,
            witness: Witness::from_items(made.witness),
        }))
    }

    fn behind_script_hash(
        &self,
        place: usize,
        input: &PsbtInput,
        spent: &TransactionOutput,
    ) -> Result<FinalScripts, InputError> {
        let redeem_script = &input.redeem_script;
        check_script(redeem_script, &spent.script_pubkey, pay_to_script_hash)?;
        let program = Program::behind_script_hash(redeem_script);
        let way = Way {
            kind: kind_of(program, Nesting::BehindScriptHash),
            program,
            script: redeem_script,
        };
        self.before_taproot(place, input, &way)
    }

    fn before_taproot(
        &self,
        place: usize,
        input: &PsbtInput,
        way: &Way<'_>,
    ) -> Result<FinalScripts, InputError> {
        let signature_kind = way.kind.signature_kind();
        let is_legacy = signature_kind == SignatureKind::Legacy;
        if is_legacy && input.previous_transaction.is_none() {
            return Err(InputError::UnprovedOutput);
        }
        if !input.has_the_right_sighash_types(signature_kind) {
            return Err(InputError::OtherSighashType);
        }
        let unsatisfied = self.spending_of(place, input, way)?;
        let locks = self.hashes.locks(place).ok_or(InputError::NoInput)?;
        let satisfier = InputSatisfier {
            input,
            locks,
            leaf: None,
            shared: None,
            work: self.work.clone(),
        };
        let elements = self.satisfied(&unsatisfied, &satisfier)?;
        let spending = unsatisfied.with_elements(elements);
        spending.verified_conditions(&self.hashes, place)?;
        let behind = scripts_behind(way.kind, input);
        Ok(FinalScripts::new(
            way.kind,
            &behind,
            spending.into_elements(),
        ))
    }

    fn satisfied(
        &self,
        spending: &Spending<'_>,
        satisfier: &InputSatisfier<'_>,
    ) -> Result<Vec<Vec<u8>>, InputError> {
        let found = spending.satisfied_by(satisfier, self.preference);
        if self.work.is_over() {
            return Err(InputError::TooMuchWork);
        }
        found.map_err(InputError::Unsatisfied)
    }

    /// What spends the output, before anything is known of how.
    fn spending_of(
        &self,
        place: usize,
        input: &PsbtInput,
        way: &Way<'_>,
    ) -> Result<Spending<'static>, InputError> {
        let locks = self.hashes.locks(place).ok_or(InputError::NoInput)?;
        let key_of = |hash: &[u8; 20]| self.named_keys.of_hash(hash);
        let spending = match way.program {
            Program::WitnessKeyHash(hash) => {
                let signer = input.partial_signatures.of_hash(&hash);
                let key = signer.and_then(|(key, _signature)| ScriptKey::new(key));
                let key = key.ok_or(InputError::MissingSignature)?;
                Ok(Spending::of_one_key(way.kind, key, locks))
            }
            Program::WitnessScriptHash(_) => {
                let witness_script = &input.witness_script;
                check_script(witness_script, way.script, pay_to_witness_script_hash)?;
                Spending::of_script(way.kind, witness_script.clone(), key_of, locks)
            }
            Program::Script
            | Program::PublicKeyHash
            | Program::ScriptHash(_)
            | Program::Taproot(_)
            | Program::Anchor
            | Program::Unknown => Spending::of_script(way.kind, way.script.to_vec(), key_of, locks),
        };
        Ok(spending?)
    }

    /// By the key when it signed, or all those who make it; else by the leaf that makes the smallest witness.
    fn taproot(
        &self,
        place: usize,
        input: &PsbtInput,
        output_key: &[u8; 32],
    ) -> Result<FinalScripts, InputError> {
        if !input.has_the_right_sighash_types(SignatureKind::Taproot) {
            return Err(InputError::OtherSighashType);
        }
        let (hashes, extended_keys) = (&self.hashes, &self.extended_keys);
        let shared =
            SharedSignatures::of_input(self.psbt, place, hashes, extended_keys, &self.work);
        let shared = shared.map(Rc::new);
        let by_the_key = Some(&input.taproot_key_signature).filter(|known| !known.is_empty());
        let together = || shared.as_ref()?.of_the_output(output_key);
        let witness = match by_the_key.cloned().or_else(together) {
            Some(signature) => alloc::vec![signature],
            None => self.smallest_leaf_witness(place, input, shared.as_ref())?,
        };
        let spent = input.spent_output().ok_or(InputError::UnknownOutput)?;
        let scripts = InputScripts {
            output_script: &spent.script_pubkey,
            script_sig: &[],
            witness: &witness,
        };
        let locks = self.hashes.locks(place).ok_or(InputError::NoInput)?;
        let spending = Spending::read(&scripts, locks)?;
        spending.verified_conditions(&self.hashes, place)?;
        Ok(FinalScripts {
            script_sig: Vec::new(),
            witness,
        })
    }

    /// When no leaf opens, the reason is the one of the only leaf, or that something is missing for all of them.
    fn smallest_leaf_witness(
        &self,
        place: usize,
        input: &PsbtInput,
        shared: Option<&Rc<SharedSignatures<'_>>>,
    ) -> Result<Vec<Vec<u8>>, InputError> {
        let mut smallest: Option<FinalScripts> = None;
        let mut last_error = None;
        let known_leaves = input.taproot_leaf_scripts.iter();
        for ((script, version), control_blocks) in known_leaves {
            if *version != TAPSCRIPT_LEAF_VERSION {
                continue;
            }
            // Of several places in the tree, the least deep: the control blocks are in this order.
            let Some(control_block) = control_blocks.first() else {
                continue;
            };
            let leaf = ShownLeaf {
                script,
                control_block,
            };
            match self.leaf_witness(place, input, &leaf, shared) {
                Err(InputError::TooMuchWork) => return Err(InputError::TooMuchWork),
                Err(error) => last_error = Some(error),
                Ok(witness) => {
                    let made = FinalScripts {
                        script_sig: Vec::new(),
                        witness,
                    };
                    let kept_bytes = smallest.as_ref().map(|kept| kept.costs().witness_bytes);
                    if kept_bytes.is_none_or(|kept_bytes| made.costs().witness_bytes < kept_bytes) {
                        smallest = Some(made);
                    }
                }
            }
        }
        if let Some(smallest) = smallest {
            return Ok(smallest.witness);
        }
        let is_only_leaf = input.taproot_leaf_scripts.len() == 1;
        let missing = InputError::Unsatisfied(Unsatisfied::Missing);
        Err(last_error.filter(|_| is_only_leaf).unwrap_or(missing))
    }

    fn leaf_witness(
        &self,
        place: usize,
        input: &PsbtInput,
        shown: &ShownLeaf<'_>,
        shared: Option<&Rc<SharedSignatures<'_>>>,
    ) -> Result<Vec<Vec<u8>>, InputError> {
        #[cfg(test)]
        LEAVES_LOOKED_INTO.with(|leaves| leaves.set(leaves.get() + 1));
        let locks = self.hashes.locks(place).ok_or(InputError::NoInput)?;
        let key_of = |hash: &[u8; 20]| self.named_keys.of_hash(hash);
        let kind = SpentKind::TaprootLeaf;
        let spending = Spending::of_script(kind, shown.script.to_vec(), key_of, locks)?;
        let leaf = leaf_hash(TAPSCRIPT_LEAF_VERSION, shown.script);
        let satisfier = InputSatisfier {
            input,
            locks,
            leaf: Some(leaf),
            shared: shared.cloned(),
            work: self.work.clone(),
        };
        let mut witness = self.satisfied(&spending, &satisfier)?;
        witness.push(shown.script.to_vec());
        witness.push(shown.control_block.0.clone());
        Ok(witness)
    }
}

/// The final scripts of an input as a PSBT keeps them: the witness in one block of memory.
struct KeptScripts {
    script_sig: Vec<u8>,
    witness: Witness,
}

/// A leaf as a witness shows it.
struct ShownLeaf<'psbt> {
    script: &'psbt [u8],
    control_block: &'psbt ControlBlock,
}

/// The script that an output from before taproot is spent by.
struct Way<'psbt> {
    kind: SpentKind,
    program: Program,
    /// The output script, or the one behind P2SH.
    script: &'psbt [u8],
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Nesting {
    None,
    BehindScriptHash,
}

const fn kind_of(program: Program, nesting: Nesting) -> SpentKind {
    match (program, nesting) {
        (Program::WitnessKeyHash(_), Nesting::None) => SpentKind::WitnessKeyHash,
        (Program::WitnessKeyHash(_), Nesting::BehindScriptHash) => {
            SpentKind::ScriptHashWitnessKeyHash
        }
        (Program::WitnessScriptHash(_), Nesting::None) => SpentKind::WitnessScriptHash,
        (Program::WitnessScriptHash(_), Nesting::BehindScriptHash) => {
            SpentKind::ScriptHashWitnessScriptHash
        }
        (_, Nesting::BehindScriptHash) => SpentKind::ScriptHash,
        (Program::PublicKeyHash, Nesting::None) => SpentKind::PublicKeyHash,
        (_, Nesting::None) => SpentKind::Bare,
    }
}

/// The scripts of the input that its output has the hashes of. A PSBT may have others, which nothing reads.
fn scripts_behind(kind: SpentKind, input: &PsbtInput) -> ScriptsBehind {
    let has_redeem_script = matches!(
        kind,
        SpentKind::ScriptHash
            | SpentKind::ScriptHashWitnessKeyHash
            | SpentKind::ScriptHashWitnessScriptHash
    );
    let has_witness_script = matches!(
        kind,
        SpentKind::WitnessScriptHash | SpentKind::ScriptHashWitnessScriptHash
    );
    let mut behind = ScriptsBehind::default();
    if has_redeem_script {
        behind.redeem_script.clone_from(&input.redeem_script);
    }
    if has_witness_script {
        behind.witness_script.clone_from(&input.witness_script);
    }
    behind
}

/// Whether `script` is there, and is the one behind the hash of `output_script`.
fn check_script(
    script: &[u8],
    output_script: &[u8],
    pay_to: impl Fn(&[u8]) -> Vec<u8>,
) -> Result<(), InputError> {
    if script.is_empty() {
        return Err(InputError::MissingScript);
    }
    if pay_to(script) != output_script {
        return Err(InputError::Spending(SpendingError::WrongScript));
    }
    Ok(())
}
