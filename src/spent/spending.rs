// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The input of a transaction, and the output that it spends: which script ran, and over what.

use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::Cell;
use core::fmt;

use bitcoin2050_primitives::{Transaction, Witness};
use secp256k1::{Parity, Scalar, XOnlyPublicKey};

use super::pushes::pushed_elements;
use super::{Condition, Met, Program, Refused, ScriptKey, Verdict, Verifier};
use crate::descriptor::taproot::{TAPSCRIPT_LEAF_VERSION, branch_hash, leaf_hash, tap_tweak};
use crate::hashes::{double_sha256, hash160, ripemd160, sha256};
use crate::output_scripts::public_key_hash_script;
use crate::sighash::{SighashType, SignatureHashes, TaprootPlace};
use crate::signatures::{is_ecdsa_signature, is_schnorr_signature, verify_ecdsa, verify_schnorr};
use crate::stack::Preference;
use crate::tree::Builder;
use crate::{
    Fragment, HashKind, HiddenKey, InputLocks, LockTime, Miniscript, Satisfier, ScriptContext,
    ScriptError, Sequence, Unsatisfied,
};

/// A witness of two elements or more whose last one starts with this byte has an annex (BIP341).
const ANNEX_PREFIX: u8 = 0x50;
/// The version and the parity of a control block, then the internal key (BIP341).
const CONTROL_BLOCK_HEAD_BYTES: usize = 33;
/// The deepest leaf of a tree (BIP341).
const MOST_BRANCHES: usize = 128;
/// The bit of the first byte of a control block that is the parity of the output key.
const PARITY_BIT: u8 = 1;

/// The kind of output that was spent, and by which of its ways.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpentKind {
    /// The output script is the expression.
    Bare,
    /// P2PKH.
    PublicKeyHash,
    /// P2SH, whose script is the expression.
    ScriptHash,
    /// P2WPKH behind P2SH.
    ScriptHashWitnessKeyHash,
    /// P2WSH behind P2SH.
    ScriptHashWitnessScriptHash,
    /// P2WPKH.
    WitnessKeyHash,
    /// P2WSH.
    WitnessScriptHash,
    /// P2TR, by its key.
    TaprootKey,
    /// P2TR, by one of its leaves.
    TaprootLeaf,
}

/// How the signatures of an output are made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureKind {
    /// ECDSA, over the hash from before segwit.
    Legacy,
    /// ECDSA, over the hash of version 0 of the witness (BIP143).
    WitnessV0,
    /// Schnorr (BIP340), over the hash of taproot (BIP341).
    Taproot,
}

impl SpentKind {
    /// How its signatures are made.
    #[must_use]
    pub const fn signature_kind(self) -> SignatureKind {
        match self {
            SpentKind::Bare | SpentKind::PublicKeyHash | SpentKind::ScriptHash => {
                SignatureKind::Legacy
            }
            SpentKind::ScriptHashWitnessKeyHash
            | SpentKind::ScriptHashWitnessScriptHash
            | SpentKind::WitnessKeyHash
            | SpentKind::WitnessScriptHash => SignatureKind::WitnessV0,
            SpentKind::TaprootKey | SpentKind::TaprootLeaf => SignatureKind::Taproot,
        }
    }
}

/// Why an input does not say how its output is spent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpendingError {
    /// The transaction has no such input.
    NoInput,
    /// Nobody knows how to spend such an output: another version of the witness, or no script of an expression.
    UnknownOutput,
    /// The input has a witness, and its output has no use for one.
    UnusedWitness,
    /// The input has more in its script than its output reads.
    UnusedScriptSig,
    /// The script of the input does something else than push elements.
    NotPushes,
    /// The script, the key or the signature that the output asks for is not there.
    Missing,
    /// The key is not the one whose hash the output has.
    WrongKey,
    /// The script is not the one whose hash the output has.
    WrongScript,
    /// The control block has a length that none has (BIP341).
    BadControlBlock,
    /// The leaf is not in the tree of the output.
    NotInTheTree,
    /// The leaf has a version that has no meaning yet: any witness opens it.
    UnknownLeafVersion(u8),
    /// The script is no expression.
    Script(ScriptError),
}

impl fmt::Display for SpendingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            SpendingError::NoInput => "the transaction has no such input",
            SpendingError::UnknownOutput => "nothing is known of how such an output is spent",
            SpendingError::UnusedWitness => "the input has a witness that its output does not read",
            SpendingError::UnusedScriptSig => {
                "the input has a script that its output does not read"
            }
            SpendingError::NotPushes => "the script of the input does more than push elements",
            SpendingError::Missing => "the input does not have what its output asks for",
            SpendingError::WrongKey => "the key is not the one that the output has the hash of",
            SpendingError::WrongScript => {
                "the script is not the one that the output has the hash of"
            }
            SpendingError::BadControlBlock => "no control block has this length",
            SpendingError::NotInTheTree => "the leaf is not in the tree of the output",
            SpendingError::UnknownLeafVersion(version) => {
                return write!(
                    formatter,
                    "the version {version:#04x} of the leaf has no meaning yet"
                );
            }
            SpendingError::Script(error) => return error.fmt(formatter),
        };
        formatter.write_str(reason)
    }
}

impl core::error::Error for SpendingError {}

impl From<ScriptError> for SpendingError {
    fn from(error: ScriptError) -> SpendingError {
        SpendingError::Script(error)
    }
}

type Elements<'input> = Vec<Cow<'input, [u8]>>;

/// How an output is spent by an input: what it asked for, and the elements that answered.
#[derive(Debug, Clone)]
pub struct Spending<'input> {
    kind: SpentKind,
    asked: Asked,
    elements: Elements<'input>,
    /// The internal key of a taproot output, and whether the leaf is the only one.
    tree: Option<Tree>,
    annex: Option<&'input [u8]>,
    locks: InputLocks,
}

/// What an output asks for.
#[derive(Debug, Clone)]
enum Asked {
    /// The signature of one key and nothing else: a P2WPKH output, whose input shows the key beside it, or a taproot output spent by its key.
    /// No expression is kept for it: [`Spending::expression`] makes one when it is asked for.
    OneKey(HiddenKey<ScriptKey>),
    /// What a script says.
    Script {
        expression: Miniscript<HiddenKey<ScriptKey>>,
        /// What the signatures sign of it: the script itself.
        script: Vec<u8>,
    },
}

/// The part of `pk(KEY)` and of `pkh(KEY)` that leaves the key: the first one, under the `c:` that checks the signature.
const KEY_PLACE: usize = 0;

#[derive(Debug, Clone, Copy)]
struct Tree {
    internal_key: ScriptKey,
    has_one_leaf: bool,
}

/// What an input has to say, whole.
#[derive(Debug, Clone, Copy)]
pub struct InputScripts<'input, Element> {
    /// The script of the output that is spent.
    pub output_script: &'input [u8],
    /// The script of the input, before segwit.
    pub script_sig: &'input [u8],
    /// The elements of its witness.
    pub witness: &'input [Element],
}

impl<'input> Spending<'input> {
    /// How `scripts` spend an output, in a transaction that opens `locks`. Whatever the output asks for that is a hash is checked here: the key,
    /// the script, the place of a leaf in its tree. The signatures, the secrets and the locks are looked at by [`Spending::conditions`].
    ///
    /// # Errors
    ///
    /// [`SpendingError`].
    pub fn read<Element: AsRef<[u8]>>(
        scripts: &InputScripts<'input, Element>,
        locks: InputLocks,
    ) -> Result<Spending<'input>, SpendingError> {
        let witness: Vec<&'input [u8]> = scripts.witness.iter().map(AsRef::as_ref).collect();
        let reader = SpendingReader {
            output_script: scripts.output_script,
            script_sig: scripts.script_sig,
            witness,
            locks,
        };
        reader.read()
    }

    /// The same for an input whose witness is whole in one block, as a transaction keeps it.
    pub(crate) fn read_with_witness(
        output_script: &'input [u8],
        script_sig: &'input [u8],
        witness: &'input Witness,
        locks: InputLocks,
    ) -> Result<Spending<'input>, SpendingError> {
        let reader = SpendingReader {
            output_script,
            script_sig,
            witness: witness.items().collect(),
            locks,
        };
        reader.read()
    }

    /// A spending by `script` that has no element yet.
    pub(crate) fn of_script(
        kind: SpentKind,
        script: Vec<u8>,
        key_of: impl Fn(&[u8; 20]) -> Option<ScriptKey>,
        locks: InputLocks,
    ) -> Result<Spending<'input>, SpendingError> {
        let expression = read_script(&script, context_of(kind), key_of)?;
        Ok(Spending {
            kind,
            asked: Asked::Script { expression, script },
            elements: Vec::new(),
            tree: None,
            annex: None,
            locks,
        })
    }

    /// A spending by the only key of an output, which has no element yet: `kind` is a P2WPKH output, behind P2SH or not, or a taproot output
    /// spent by its key.
    pub(crate) const fn of_one_key(
        kind: SpentKind,
        key: ScriptKey,
        locks: InputLocks,
    ) -> Spending<'input> {
        Spending {
            kind,
            asked: Asked::OneKey(HiddenKey::Known(key)),
            elements: Vec::new(),
            tree: None,
            annex: None,
            locks,
        }
    }

    /// The same spending over other elements.
    pub(crate) fn with_elements<'elements>(self, elements: Vec<Vec<u8>>) -> Spending<'elements>
    where
        'input: 'elements,
    {
        Spending {
            elements: elements.into_iter().map(Cow::Owned).collect(),
            ..self
        }
    }

    /// Which output it is, and by which of its ways it is spent.
    #[must_use]
    pub const fn kind(&self) -> SpentKind {
        self.kind
    }

    /// What was asked for. A key that the script hides behind its hash is known when the input shows it. Of a P2PKH or a P2WPKH output, it is
    /// `pkh` of its key; of a taproot output spent by its key, `pk` of that key: these two have no script of an expression, and theirs is made
    /// here, each time it is asked for.
    #[must_use]
    pub fn expression(&self) -> Cow<'_, Miniscript<HiddenKey<ScriptKey>>> {
        match &self.asked {
            Asked::Script { expression, .. } => Cow::Borrowed(expression),
            Asked::OneKey(key) => Cow::Owned(self.expression_of_one_key(*key)),
        }
    }

    /// `pk(KEY)` for the key of a taproot output, `pkh(KEY)` for the one of a P2WPKH output.
    fn expression_of_one_key(&self, key: HiddenKey<ScriptKey>) -> Miniscript<HiddenKey<ScriptKey>> {
        let (context, fragment) = if self.kind == SpentKind::TaprootKey {
            (ScriptContext::Tapscript, Fragment::Key)
        } else {
            (ScriptContext::WitnessV0, Fragment::KeyHash)
        };
        let mut builder = Builder::new(context);
        builder.add_key(key);
        builder.add_keys(fragment, 0, 1);
        builder.combine(Fragment::Check, 0, 1);
        builder.into_tree()
    }

    /// The smallest elements that satisfy what the output asks for, with what `satisfier` has.
    pub(crate) fn satisfied_by(
        &self,
        satisfier: &impl Satisfier<ScriptKey>,
        preference: Preference,
    ) -> Result<Vec<Vec<u8>>, Unsatisfied> {
        if let Some(elements) = self.signature_of_one_key(satisfier) {
            return Ok(elements);
        }
        let expression = self.expression();
        let found = expression.hidden_witness(satisfier, preference)?;
        Ok(found.into_iter().map(Cow::into_owned).collect())
    }

    /// For an output that asks for one signature, the signature when it is there, then the key when the output has only its hash.
    fn signature_of_one_key(&self, satisfier: &impl Satisfier<ScriptKey>) -> Option<Vec<Vec<u8>>> {
        let Asked::OneKey(HiddenKey::Known(key)) = &self.asked else {
            return None;
        };
        let signature = satisfier.sign(key)?;
        if self.kind == SpentKind::TaprootKey {
            return Some(vec![signature]);
        }
        Some(vec![signature, key.as_ref().to_vec()])
    }

    /// The elements of the witness, or those that the script of the input pushes: without the script, the leaf or the control block.
    pub fn elements(&self) -> impl Iterator<Item = &[u8]> {
        self.elements.iter().map(AsRef::as_ref)
    }

    pub(crate) fn into_elements(self) -> Vec<Vec<u8>> {
        self.elements.into_iter().map(Cow::into_owned).collect()
    }

    /// The internal key of a taproot output spent in a leaf.
    #[must_use]
    pub fn internal_key(&self) -> Option<&ScriptKey> {
        self.tree.as_ref().map(|tree| &tree.internal_key)
    }

    /// Everything that the output asked for and that the input had, its signatures not verified: for a spending that is in a block already, whose
    /// nodes have verified it. Their form is looked at.
    ///
    /// # Errors
    ///
    /// The first part that makes nodes refuse the input, and why.
    pub fn conditions(&self) -> Result<Vec<Met<'_, HiddenKey<ScriptKey>>>, Refused> {
        let verifier = Trusting {
            locks: self.locks,
            kind: self.kind.signature_kind(),
        };
        self.read_elements(&verifier)
    }

    /// The same, with each signature verified: the input is the one at `input` in the transaction of `hashes`.
    ///
    /// # Errors
    ///
    /// The first part that makes nodes refuse the input, and why. A signature whose hash cannot be made, for want of an output that is spent, is a
    /// wrong one.
    pub fn verified_conditions(
        &self,
        hashes: &SignatureHashes<'_>,
        input: usize,
    ) -> Result<Vec<Met<'_, HiddenKey<ScriptKey>>>, Refused> {
        let verifier = Verifying {
            spending: self,
            hashes,
            input,
            last_hash: Cell::new(None),
        };
        self.read_elements(&verifier)
    }

    fn read_elements(
        &self,
        verifier: &impl Verifier<HiddenKey<ScriptKey>>,
    ) -> Result<Vec<Met<'_, HiddenKey<ScriptKey>>>, Refused> {
        let key = match &self.asked {
            Asked::Script { expression, .. } => {
                return expression.read_witness(&self.elements, verifier);
            }
            Asked::OneKey(key) => key,
        };
        if let Some(signed) = self.signed_by_one_key(key, verifier) {
            return Ok(vec![signed]);
        }
        // Why nodes refuse it is told as for any script: by the expression, which is made for that.
        let expression = self.expression_of_one_key(*key);
        let met = expression.read_witness(&self.elements, verifier)?;
        let verdicts = met.iter().filter_map(|met| match met.condition {
            Condition::Signature { verdict, .. } => Some((met.place, verdict)),
            Condition::SomeSignatures { .. }
            | Condition::Preimage { .. }
            | Condition::After(_)
            | Condition::Older(_) => None,
        });
        let signature = self.elements.first().map(AsRef::as_ref).unwrap_or_default();
        let signed = verdicts.map(|(place, verdict)| Met {
            place,
            condition: Condition::Signature {
                key,
                signature,
                verdict,
            },
        });
        Ok(signed.collect())
    }

    /// The signature of the only key, when the elements are the ones that its output reads and nothing in them is refused.
    fn signed_by_one_key<'spent>(
        &'spent self,
        key: &'spent HiddenKey<ScriptKey>,
        verifier: &impl Verifier<HiddenKey<ScriptKey>>,
    ) -> Option<Met<'spent, HiddenKey<ScriptKey>>> {
        let (signature, shown_keys) = self.elements.split_first()?;
        let shows_what_is_asked = match (self.kind, shown_keys) {
            (SpentKind::TaprootKey, []) => true,
            (SpentKind::TaprootKey, _) => false,
            (_, [shown]) => verifier.is_key(key, shown),
            (_, _) => false,
        };
        if !shows_what_is_asked || signature.is_empty() {
            return None;
        }
        let verdict = verifier.verify(key, signature);
        let condition = Condition::Signature {
            key,
            signature,
            verdict,
        };
        (verdict != Verdict::Wrong).then_some(Met {
            place: KEY_PLACE,
            condition,
        })
    }

    /// The text of a descriptor that makes this output, its keys in hexadecimal; `None` when the input does not show all of it: another leaf of a
    /// tree, or a key of which the script has the hash and that did not sign.
    #[must_use]
    pub fn descriptor_text(&self) -> Option<String> {
        let expression = self.expression();
        if expression.hidden_keys().next().is_some() {
            return None;
        }
        let only_key = expression.keys().first();
        let text = match self.kind {
            SpentKind::Bare | SpentKind::PublicKeyHash => format!("{expression}"),
            SpentKind::ScriptHash => format!("sh({expression})"),
            SpentKind::WitnessScriptHash => format!("wsh({expression})"),
            SpentKind::ScriptHashWitnessScriptHash => format!("sh(wsh({expression}))"),
            SpentKind::WitnessKeyHash => format!("wpkh({})", only_key?),
            SpentKind::ScriptHashWitnessKeyHash => format!("sh(wpkh({}))", only_key?),
            SpentKind::TaprootKey => format!("rawtr({})", only_key?),
            SpentKind::TaprootLeaf => {
                let tree = self.tree.filter(|tree| tree.has_one_leaf)?;
                format!("tr({},{expression})", tree.internal_key)
            }
        };
        Some(text)
    }

    fn signature_hash(
        &self,
        hashes: &SignatureHashes<'_>,
        input: usize,
        sighash_type: SighashType,
    ) -> Option<[u8; 32]> {
        let hash = match (&self.asked, self.kind.signature_kind()) {
            (Asked::OneKey(_), SignatureKind::Taproot) => {
                hashes.taproot(input, TaprootPlace::Key, self.annex, sighash_type)
            }
            (Asked::Script { script, .. }, SignatureKind::Taproot) => {
                let leaf = leaf_hash(TAPSCRIPT_LEAF_VERSION, script);
                hashes.taproot(input, TaprootPlace::Leaf(leaf), self.annex, sighash_type)
            }
            (Asked::Script { script, .. }, SignatureKind::Legacy) => {
                hashes.legacy(input, script, sighash_type)
            }
            (Asked::Script { script, .. }, SignatureKind::WitnessV0) => {
                hashes.witness_v0(input, script, sighash_type)
            }
            // The key of a P2WPKH output signs the P2PKH script of its hash (BIP143).
            (
                Asked::OneKey(HiddenKey::Known(key)),
                SignatureKind::Legacy | SignatureKind::WitnessV0,
            ) => {
                let script_code = public_key_hash_script(&hash160(key.as_ref()));
                hashes.witness_v0(input, &script_code, sighash_type)
            }
            (
                Asked::OneKey(HiddenKey::Hash(_)),
                SignatureKind::Legacy | SignatureKind::WitnessV0,
            ) => {
                return None;
            }
        };
        // Why there is none is told by whoever makes the hashes: here, no signature is right.
        hash.ok()
    }
}

/// How the input `input` of `transaction` spends `output_script`, the script of its output.
///
/// # Errors
///
/// [`SpendingError`].
pub fn read_input<'input>(
    transaction: &'input Transaction,
    input: usize,
    output_script: &'input [u8],
) -> Result<Spending<'input>, SpendingError> {
    let own = transaction
        .inputs
        .get(input)
        .ok_or(SpendingError::NoInput)?;
    let locks = locks_of(transaction, own.sequence);
    Spending::read_with_witness(output_script, &own.script_sig, &own.witness, locks)
}

/// What an input of `transaction` that has `sequence` opens.
fn locks_of(transaction: &Transaction, sequence: u32) -> InputLocks {
    locks_from(transaction.version, transaction.lock_time, sequence)
}

/// What an input that has `sequence` opens, in a transaction of this version that waits for `lock_time`.
pub(crate) const fn locks_from(
    transaction_version: i32,
    lock_time: u32,
    sequence: u32,
) -> InputLocks {
    InputLocks {
        // Nodes compare the version as a number without a sign (BIP68).
        transaction_version: transaction_version.cast_unsigned(),
        lock_time: LockTime(lock_time),
        sequence: Sequence(sequence),
    }
}

struct SpendingReader<'input> {
    output_script: &'input [u8],
    script_sig: &'input [u8],
    witness: Vec<&'input [u8]>,
    locks: InputLocks,
}

/// A script, and what it runs over.
struct Run<'input> {
    kind: SpentKind,
    script: Cow<'input, [u8]>,
    elements: Elements<'input>,
}

impl<'input> SpendingReader<'input> {
    fn read(mut self) -> Result<Spending<'input>, SpendingError> {
        match Program::of_output(self.output_script) {
            Program::Taproot(output_key) => {
                self.refuse_script_sig()?;
                self.taproot(output_key)
            }
            Program::WitnessKeyHash(hash) => {
                self.refuse_script_sig()?;
                self.witness_key_hash(SpentKind::WitnessKeyHash, hash)
            }
            Program::WitnessScriptHash(hash) => {
                self.refuse_script_sig()?;
                self.witness_script_hash(SpentKind::WitnessScriptHash, hash)
            }
            Program::ScriptHash(hash) => self.script_hash(hash),
            Program::PublicKeyHash => self.output_script_alone(SpentKind::PublicKeyHash),
            Program::Script => self.output_script_alone(SpentKind::Bare),
            Program::Anchor | Program::Unknown => Err(SpendingError::UnknownOutput),
        }
    }

    /// The output script runs over what the script of the input pushes.
    fn output_script_alone(self, kind: SpentKind) -> Result<Spending<'input>, SpendingError> {
        let elements = self.pushed_elements()?;
        self.refuse_witness()?;
        let script = Cow::Borrowed(self.output_script);
        let run = Run {
            kind,
            script,
            elements,
        };
        finish(run, self.locks)
    }

    fn refuse_witness(&self) -> Result<(), SpendingError> {
        let is_empty = self.witness.is_empty();
        is_empty.then_some(()).ok_or(SpendingError::UnusedWitness)
    }

    fn refuse_script_sig(&self) -> Result<(), SpendingError> {
        let is_empty = self.script_sig.is_empty();
        is_empty.then_some(()).ok_or(SpendingError::UnusedScriptSig)
    }

    fn pushed_elements(&self) -> Result<Elements<'input>, SpendingError> {
        let pushed = pushed_elements(self.script_sig).ok_or(SpendingError::NotPushes)?;
        Ok(pushed.into_iter().map(Cow::Borrowed).collect())
    }

    /// The script behind the hash is the last element of the input; it may be a witness program itself.
    fn script_hash(self, hash: [u8; 20]) -> Result<Spending<'input>, SpendingError> {
        let mut elements = self.pushed_elements()?;
        let redeem_script = elements.pop().ok_or(SpendingError::Missing)?;
        if hash160(&redeem_script) != hash {
            return Err(SpendingError::WrongScript);
        }
        let program = Program::behind_script_hash(&redeem_script);
        if program != Program::Script && !elements.is_empty() {
            return Err(SpendingError::UnusedScriptSig);
        }
        match program {
            Program::WitnessKeyHash(key_hash) => {
                self.witness_key_hash(SpentKind::ScriptHashWitnessKeyHash, key_hash)
            }
            Program::WitnessScriptHash(script_hash) => {
                self.witness_script_hash(SpentKind::ScriptHashWitnessScriptHash, script_hash)
            }
            Program::Script
            | Program::PublicKeyHash
            | Program::ScriptHash(_)
            | Program::Taproot(_)
            | Program::Anchor
            | Program::Unknown => {
                self.refuse_witness()?;
                let run = Run {
                    kind: SpentKind::ScriptHash,
                    script: redeem_script,
                    elements,
                };
                finish(run, self.locks)
            }
        }
    }

    fn witness_elements(self) -> Elements<'input> {
        self.witness.into_iter().map(Cow::Borrowed).collect()
    }

    fn witness_key_hash(
        self,
        kind: SpentKind,
        hash: [u8; 20],
    ) -> Result<Spending<'input>, SpendingError> {
        let shown = self.witness.last().ok_or(SpendingError::Missing)?;
        let key = ScriptKey::new(shown).filter(|_| hash160(shown) == hash);
        let key = key.ok_or(SpendingError::WrongKey)?;
        if !ScriptContext::WitnessV0.allows_key_bytes(shown.len()) {
            return Err(SpendingError::WrongKey);
        }
        let spending = Spending::of_one_key(kind, key, self.locks);
        Ok(Spending {
            elements: self.witness_elements(),
            ..spending
        })
    }

    fn witness_script_hash(
        mut self,
        kind: SpentKind,
        hash: [u8; 32],
    ) -> Result<Spending<'input>, SpendingError> {
        let script = self.witness.pop().ok_or(SpendingError::Missing)?;
        if sha256(script) != hash {
            return Err(SpendingError::WrongScript);
        }
        let locks = self.locks;
        let run = Run {
            kind,
            script: Cow::Borrowed(script),
            elements: self.witness_elements(),
        };
        finish(run, locks)
    }

    fn taproot(&mut self, output_key: [u8; 32]) -> Result<Spending<'input>, SpendingError> {
        let has_annex = self.witness.len() > 1
            && self
                .witness
                .last()
                .is_some_and(|last| last.first() == Some(&ANNEX_PREFIX));
        let annex = if has_annex { self.witness.pop() } else { None };
        let witness = core::mem::take(&mut self.witness);
        let spending = match witness.as_slice() {
            [] => return Err(SpendingError::Missing),
            [signature] => self.taproot_key(output_key, signature)?,
            [elements @ .., leaf, control_block] => {
                let tree = tree_with(output_key, leaf, control_block)?;
                let run = Run {
                    kind: SpentKind::TaprootLeaf,
                    script: Cow::Borrowed(*leaf),
                    elements: elements.iter().copied().map(Cow::Borrowed).collect(),
                };
                Spending {
                    tree: Some(tree),
                    ..finish(run, self.locks)?
                }
            }
        };
        Ok(Spending { annex, ..spending })
    }

    fn taproot_key(
        &self,
        output_key: [u8; 32],
        signature: &'input [u8],
    ) -> Result<Spending<'input>, SpendingError> {
        let key = ScriptKey::new(&output_key).ok_or(SpendingError::WrongKey)?;
        let spending = Spending::of_one_key(SpentKind::TaprootKey, key, self.locks);
        Ok(Spending {
            elements: vec![Cow::Borrowed(signature)],
            ..spending
        })
    }
}

/// The expression of the script, whose keys that are hidden behind a hash are looked for among the elements.
fn finish(run: Run<'_>, locks: InputLocks) -> Result<Spending<'_>, SpendingError> {
    let shown = ShownKeys::among(&run.elements, context_of(run.kind));
    let key_of = |hash: &[u8; 20]| shown.key_of(hash);
    let spending = Spending::of_script(run.kind, run.script.into_owned(), key_of, locks)?;
    Ok(Spending {
        elements: run.elements,
        ..spending
    })
}

const fn context_of(kind: SpentKind) -> ScriptContext {
    match kind {
        SpentKind::Bare | SpentKind::PublicKeyHash => ScriptContext::Bare,
        SpentKind::ScriptHash => ScriptContext::Legacy,
        SpentKind::TaprootLeaf | SpentKind::TaprootKey => ScriptContext::Tapscript,
        SpentKind::ScriptHashWitnessKeyHash
        | SpentKind::ScriptHashWitnessScriptHash
        | SpentKind::WitnessKeyHash
        | SpentKind::WitnessScriptHash => ScriptContext::WitnessV0,
    }
}

/// The expression that `script` is, where a key that nobody knows is told by its hash.
pub(crate) fn read_script(
    script: &[u8],
    context: ScriptContext,
    key_of: impl Fn(&[u8; 20]) -> Option<ScriptKey>,
) -> Result<Miniscript<HiddenKey<ScriptKey>>, ScriptError> {
    Miniscript::from_script(
        script,
        context,
        |bytes| ScriptKey::new(bytes).map(HiddenKey::Known),
        |hash| Some(key_of(hash).map_or(HiddenKey::Hash(*hash), HiddenKey::Known)),
    )
}

/// The elements that are as long as a key, by their hashes. Each one is hashed once, however many hashes the script has.
struct ShownKeys(BTreeMap<[u8; 20], ScriptKey>);

impl ShownKeys {
    fn among(elements: &[Cow<'_, [u8]>], context: ScriptContext) -> ShownKeys {
        let long_enough = elements
            .iter()
            .filter(|element| context.allows_key_bytes(element.len()));
        let keys = long_enough.filter_map(|element| ScriptKey::new(element));
        ShownKeys(keys.map(|key| (hash160(key.as_ref()), key)).collect())
    }

    fn key_of(&self, hash: &[u8; 20]) -> Option<ScriptKey> {
        self.0.get(hash).copied()
    }
}

/// Whether `control_block` leads from `leaf` to `output_key` (BIP341), and what it says of the tree.
fn tree_with(
    output_key: [u8; 32],
    leaf: &[u8],
    control_block: &[u8],
) -> Result<Tree, SpendingError> {
    let bad = SpendingError::BadControlBlock;
    let (head, path) = control_block
        .split_at_checked(CONTROL_BLOCK_HEAD_BYTES)
        .ok_or(bad)?;
    let (branches, left_over) = path.as_chunks::<32>();
    if !left_over.is_empty() || branches.len() > MOST_BRANCHES {
        return Err(bad);
    }
    let (first, internal_key) = head.split_first().ok_or(bad)?;
    let internal_bytes: [u8; 32] = internal_key.try_into().map_err(|_| bad)?;
    let version = first & !PARITY_BIT;
    let mut root = leaf_hash(version, leaf);
    for beside in branches {
        root = branch_hash(&root, beside);
    }
    if !is_tweaked(output_key, *first & PARITY_BIT, internal_bytes, root) {
        return Err(SpendingError::NotInTheTree);
    }
    if version != TAPSCRIPT_LEAF_VERSION {
        return Err(SpendingError::UnknownLeafVersion(version));
    }
    Ok(Tree {
        internal_key: ScriptKey::new(&internal_bytes).ok_or(bad)?,
        has_one_leaf: branches.is_empty(),
    })
}

/// Whether the output key is the internal one with the root of the tree in it.
fn is_tweaked(output_key: [u8; 32], parity: u8, internal_key: [u8; 32], root: [u8; 32]) -> bool {
    let tweak = Scalar::from_be_bytes(tap_tweak(&internal_key, Some(&root)));
    let output = XOnlyPublicKey::from_byte_array(output_key);
    let internal = XOnlyPublicKey::from_byte_array(internal_key);
    let parity = Parity::from_u8(parity);
    let (Ok(tweak), Ok(output), Ok(internal), Ok(parity)) = (tweak, output, internal, parity)
    else {
        return false;
    };
    internal.tweak_add_check(&output, parity, tweak)
}

/// Whether `hash` is the hash of `preimage`.
pub(crate) fn is_hash_of(kind: HashKind, hash: &[u8], preimage: &[u8]) -> bool {
    match kind {
        HashKind::Sha256 => sha256(preimage) == hash,
        HashKind::Hash256 => double_sha256(preimage) == hash,
        HashKind::Ripemd160 => ripemd160(preimage) == hash,
        HashKind::Hash160 => hash160(preimage) == hash,
    }
}

fn is_key(key: &HiddenKey<ScriptKey>, shown: &[u8]) -> bool {
    match key {
        HiddenKey::Known(key) => key.as_ref() == shown,
        HiddenKey::Hash(hash) => hash160(shown) == *hash,
    }
}

/// It looks at everything but the signatures, of which it looks at the form.
struct Trusting {
    locks: InputLocks,
    kind: SignatureKind,
}

fn has_the_form_of_a_signature(kind: SignatureKind, signature: &[u8]) -> bool {
    match kind {
        SignatureKind::Legacy | SignatureKind::WitnessV0 => is_ecdsa_signature(signature),
        SignatureKind::Taproot => is_schnorr_signature(signature),
    }
}

impl Verifier<HiddenKey<ScriptKey>> for Trusting {
    fn verify(&self, _key: &HiddenKey<ScriptKey>, signature: &[u8]) -> Verdict {
        if has_the_form_of_a_signature(self.kind, signature) {
            Verdict::NotVerified
        } else {
            Verdict::Wrong
        }
    }

    fn is_key(&self, key: &HiddenKey<ScriptKey>, shown: &[u8]) -> bool {
        is_key(key, shown)
    }

    fn is_preimage(&self, kind: HashKind, hash: &[u8], preimage: &[u8]) -> bool {
        is_hash_of(kind, hash, preimage)
    }

    fn is_after_open(&self, lock: u32) -> bool {
        self.locks.is_after_open(lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        self.locks.is_older_open(lock)
    }
}

/// It verifies the signatures too.
struct Verifying<'run, 'input> {
    spending: &'run Spending<'input>,
    hashes: &'run SignatureHashes<'run>,
    input: usize,
    /// The last hash that was made, and its type: the signatures of an input sign the same one, but for whoever chooses otherwise.
    last_hash: Cell<Option<(SighashType, [u8; 32])>>,
}

impl Verifying<'_, '_> {
    fn hash(&self, sighash_type: SighashType) -> Option<[u8; 32]> {
        if let Some((known_type, hash)) = self.last_hash.get()
            && known_type == sighash_type
        {
            return Some(hash);
        }
        let hash = self
            .spending
            .signature_hash(self.hashes, self.input, sighash_type)?;
        self.last_hash.set(Some((sighash_type, hash)));
        Some(hash)
    }
}

impl Verifier<HiddenKey<ScriptKey>> for Verifying<'_, '_> {
    fn verify(&self, key: &HiddenKey<ScriptKey>, signature: &[u8]) -> Verdict {
        let HiddenKey::Known(key) = key else {
            return Verdict::Wrong;
        };
        let hash = |sighash_type| self.hash(sighash_type);
        let is_right = match self.spending.kind.signature_kind() {
            SignatureKind::Legacy | SignatureKind::WitnessV0 => {
                verify_ecdsa(key.as_ref(), signature, hash)
            }
            SignatureKind::Taproot => verify_schnorr(key.as_ref(), signature, hash),
        };
        if is_right {
            Verdict::Right
        } else {
            Verdict::Wrong
        }
    }

    fn is_key(&self, key: &HiddenKey<ScriptKey>, shown: &[u8]) -> bool {
        is_key(key, shown)
    }

    fn is_preimage(&self, kind: HashKind, hash: &[u8], preimage: &[u8]) -> bool {
        is_hash_of(kind, hash, preimage)
    }

    fn is_after_open(&self, lock: u32) -> bool {
        self.spending.locks.is_after_open(lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        self.spending.locks.is_older_open(lock)
    }
}
