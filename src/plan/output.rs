// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! How an output will be spent, known before anybody signs: the plan of its expression, or of the best of its leaves, with the scripts that go beside
//! it.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use super::{AssetProvider, MissingElement, Placeholder, Plan};
use crate::descriptor::weight::InputCosts;
use crate::descriptor::{DerivedDescriptor, DerivedKey, DerivedScript, DerivedTaproot};
use crate::final_scripts::{FinalScripts, ScriptsBehind};
use crate::hashes::hash160;
use crate::output_scripts::{pay_to_public_key_hash, push_data};
use crate::sighash::TaprootPlace;
use crate::sizes::{count_bytes, pushed_bytes, with_its_length};
use crate::spent::{SignatureKind, SpentKind};
use crate::{HashKind, InputLocks, Satisfier, ScriptContext, Unsatisfied};

/// What a key signs for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningPlace {
    /// An output from before taproot, with ECDSA.
    Ecdsa,
    /// A taproot output, with Schnorr: by its key, or in a leaf.
    Taproot(TaprootPlace),
}

/// What there will be to spend an output, before anything is signed. [`Assets`](super::Assets) is one that is told by its keys and its locks.
///
/// Every [`OutputSatisfier`] is one: what it has already is what there will be.
pub trait OutputAssets {
    /// The bytes of the signature that `key` will give there, its type included; `None` when it will give none: at most 72 for ECDSA, 64 or 65 for
    /// taproot.
    fn signature_bytes(&self, key: &DerivedKey, place: SigningPlace) -> Option<usize>;

    /// Whether the 32 bytes whose hash is `hash` will be known.
    fn has_preimage(&self, _kind: HashKind, _hash: &[u8]) -> bool {
        false
    }

    /// Whether the transaction may wait for the block, or the time, `lock`.
    fn allows_after(&self, _lock: u32) -> bool {
        false
    }

    /// Whether the output will be as old as `lock` asks.
    fn allows_older(&self, _lock: u32) -> bool {
        false
    }

    /// Whether `count` more ways may be compared, as [`Satisfier::allows_comparisons`] says it.
    fn allows_work(&self, _count: usize) -> bool {
        true
    }
}

/// What is at hand to spend an output: signatures, secrets, and the locks that are open.
pub trait OutputSatisfier {
    /// A signature by `key` there, its type included; `None` when there is none.
    fn sign(&self, key: &DerivedKey, place: SigningPlace) -> Option<Vec<u8>>;

    /// The 32 bytes whose hash is `hash`.
    fn preimage(&self, _kind: HashKind, _hash: &[u8]) -> Option<Vec<u8>> {
        None
    }

    /// Whether the transaction waits for the block, or the time, `lock` (BIP65).
    fn is_after_open(&self, _lock: u32) -> bool {
        false
    }

    /// Whether the input waits as long as `lock` asks since its output was confirmed (BIP112).
    fn is_older_open(&self, _lock: u32) -> bool {
        false
    }
}

/// Signatures, by the bytes of their keys: each key signs for one place.
impl OutputSatisfier for BTreeMap<Vec<u8>, Vec<u8>> {
    fn sign(&self, key: &DerivedKey, _place: SigningPlace) -> Option<Vec<u8>> {
        self.get(key.bytes()).cloned()
    }
}

impl<Signer: OutputSatisfier + ?Sized> OutputSatisfier for &Signer {
    fn sign(&self, key: &DerivedKey, place: SigningPlace) -> Option<Vec<u8>> {
        (**self).sign(key, place)
    }

    fn preimage(&self, kind: HashKind, hash: &[u8]) -> Option<Vec<u8>> {
        (**self).preimage(kind, hash)
    }

    fn is_after_open(&self, lock: u32) -> bool {
        (**self).is_after_open(lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        (**self).is_older_open(lock)
    }
}

/// The same with the locks that the transaction opens.
impl<Signer: OutputSatisfier> OutputSatisfier for (Signer, InputLocks) {
    fn sign(&self, key: &DerivedKey, place: SigningPlace) -> Option<Vec<u8>> {
        self.0.sign(key, place)
    }

    fn preimage(&self, kind: HashKind, hash: &[u8]) -> Option<Vec<u8>> {
        self.0.preimage(kind, hash)
    }

    fn is_after_open(&self, lock: u32) -> bool {
        self.0.is_after_open(lock) || self.1.is_after_open(lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        self.0.is_older_open(lock) || self.1.is_older_open(lock)
    }
}

impl<Signer: OutputSatisfier> OutputAssets for Signer {
    fn signature_bytes(&self, key: &DerivedKey, place: SigningPlace) -> Option<usize> {
        self.sign(key, place).map(|signature| signature.len())
    }

    fn has_preimage(&self, kind: HashKind, hash: &[u8]) -> bool {
        self.preimage(kind, hash)
            .is_some_and(|preimage| preimage.len() == 32)
    }

    fn allows_after(&self, lock: u32) -> bool {
        self.is_after_open(lock)
    }

    fn allows_older(&self, lock: u32) -> bool {
        self.is_older_open(lock)
    }
}

/// The assets of an output, asked for one of its places.
struct AssetsAt<'assets, Assets>(&'assets Assets, SigningPlace);

impl<Assets: OutputAssets> AssetProvider<DerivedKey> for AssetsAt<'_, Assets> {
    fn signature_bytes(&self, key: &DerivedKey) -> Option<usize> {
        self.0.signature_bytes(key, self.1)
    }

    fn has_preimage(&self, kind: HashKind, hash: &[u8]) -> bool {
        self.0.has_preimage(kind, hash)
    }

    fn allows_after(&self, lock: u32) -> bool {
        self.0.allows_after(lock)
    }

    fn allows_older(&self, lock: u32) -> bool {
        self.0.allows_older(lock)
    }

    fn allows_work(&self, count: usize) -> bool {
        self.0.allows_work(count)
    }
}

/// The same for what is at hand.
struct SignerAt<'signer, Signer>(&'signer Signer, SigningPlace);

impl<Signer: OutputSatisfier> Satisfier<DerivedKey> for SignerAt<'_, Signer> {
    fn sign(&self, key: &DerivedKey) -> Option<Vec<u8>> {
        self.0.sign(key, self.1)
    }

    fn preimage(&self, kind: HashKind, hash: &[u8]) -> Option<Vec<u8>> {
        self.0.preimage(kind, hash)
    }
}

/// The leaf that is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedLeaf {
    /// Its script.
    pub script: Vec<u8>,
    /// Its hash in the tree (BIP341): what the signatures are for.
    pub leaf_hash: [u8; 32],
    /// What leads from it to the output key.
    pub control_block: Vec<u8>,
}

/// The way in which an output will be spent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputPlan {
    kind: SpentKind,
    elements: Plan<DerivedKey>,
    behind: ScriptsBehind,
    leaf: Option<PlannedLeaf>,
}

impl OutputPlan {
    /// Which output it is, and by which of its ways it will be spent.
    #[must_use]
    pub const fn kind(&self) -> SpentKind {
        self.kind
    }

    /// The elements that satisfy the expression, who signs, which secrets are shown, and which locks the transaction must open.
    #[must_use]
    pub const fn elements(&self) -> &Plan<DerivedKey> {
        &self.elements
    }

    /// The leaf that is shown, for a taproot output that is not spent by its key.
    #[must_use]
    pub const fn leaf(&self) -> Option<&PlannedLeaf> {
        self.leaf.as_ref()
    }

    /// What the signatures are for.
    #[must_use]
    pub fn signing_place(&self) -> SigningPlace {
        match (&self.leaf, self.kind.signature_kind()) {
            (Some(leaf), _) => SigningPlace::Taproot(TaprootPlace::Leaf(leaf.leaf_hash)),
            (None, SignatureKind::Taproot) => SigningPlace::Taproot(TaprootPlace::Key),
            (None, SignatureKind::Legacy | SignatureKind::WitnessV0) => SigningPlace::Ecdsa,
        }
    }

    /// The bytes that the plan takes, at most: those of the script of the input and of its witness, and what they weigh.
    #[must_use]
    pub fn costs(&self) -> InputCosts {
        let elements_bytes = self.elements.witness_bytes();
        let redeem_script = &self.behind.redeem_script;
        let redeem_script_bytes = if redeem_script.is_empty() {
            0
        } else {
            pushed_bytes(redeem_script.len())
        };
        if self.kind.signature_kind() == SignatureKind::Legacy {
            return InputCosts {
                script_sig_bytes: elements_bytes + redeem_script_bytes,
                witness_bytes: 0,
            };
        }
        let scripts = self.scripts_in_the_witness();
        let scripts_bytes: usize = scripts
            .iter()
            .map(|script| with_its_length(script.len()))
            .sum();
        let count = self.elements.elements().len() + scripts.len();
        InputCosts {
            script_sig_bytes: redeem_script_bytes,
            witness_bytes: count_bytes(count) + elements_bytes + scripts_bytes,
        }
    }

    /// The elements of the witness that are scripts, or a control block.
    fn scripts_in_the_witness(&self) -> Vec<&[u8]> {
        let mut scripts = Vec::new();
        if !self.behind.witness_script.is_empty() {
            scripts.push(self.behind.witness_script.as_slice());
        }
        if let Some(leaf) = &self.leaf {
            scripts.extend([leaf.script.as_slice(), &leaf.control_block]);
        }
        scripts
    }

    /// The final scripts, once what the plan asks for is there.
    ///
    /// # Errors
    ///
    /// The first element that `satisfier` does not give.
    pub fn fill(&self, satisfier: &impl OutputSatisfier) -> Result<FinalScripts, MissingElement> {
        let signer = SignerAt(satisfier, self.signing_place());
        let mut elements = self.elements.fill(&signer)?;
        if let Some(leaf) = &self.leaf {
            elements.extend([leaf.script.clone(), leaf.control_block.clone()]);
        }
        Ok(FinalScripts::new(self.kind, &self.behind, elements))
    }
}

/// Whether others may change the witness on its way to a block.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Accepted {
    OnlyUnchangeable,
    Any,
}

impl DerivedDescriptor {
    /// The best way to spend the output with what there will be: the smallest that nobody else can change. A taproot output is spent by its key when
    /// it signs, else by the leaf that weighs the least.
    ///
    /// # Errors
    ///
    /// Why there is none. Of a tree, it is the reason of its only leaf, or that something is missing for all of them.
    pub fn plan(&self, assets: &impl OutputAssets) -> Result<OutputPlan, Unsatisfied> {
        self.plan_as(assets, Accepted::OnlyUnchangeable)
    }

    /// The smallest way, even when somebody else than the signers can change it: see
    /// [`Miniscript::satisfy_even_if_malleable`](crate::Miniscript::satisfy_even_if_malleable).
    ///
    /// # Errors
    ///
    /// Why there is none.
    pub fn plan_even_if_malleable(
        &self,
        assets: &impl OutputAssets,
    ) -> Result<OutputPlan, Unsatisfied> {
        self.plan_as(assets, Accepted::Any)
    }

    /// The final scripts of an input that spends the output, from what is at hand.
    ///
    /// # Errors
    ///
    /// Why there is none.
    pub fn satisfy(&self, satisfier: &impl OutputSatisfier) -> Result<FinalScripts, Unsatisfied> {
        let plan = self.plan(satisfier)?;
        plan.fill(satisfier).map_err(|_| Unsatisfied::Missing)
    }

    /// The same, even when somebody else than the signers can change them.
    ///
    /// # Errors
    ///
    /// Why there is none.
    pub fn satisfy_even_if_malleable(
        &self,
        satisfier: &impl OutputSatisfier,
    ) -> Result<FinalScripts, Unsatisfied> {
        let plan = self.plan_even_if_malleable(satisfier)?;
        plan.fill(satisfier).map_err(|_| Unsatisfied::Missing)
    }

    fn plan_as(
        &self,
        assets: &impl OutputAssets,
        accepted: Accepted,
    ) -> Result<OutputPlan, Unsatisfied> {
        let (kind, script) = match self {
            DerivedDescriptor::Taproot(taproot) => {
                return plan_of_taproot(taproot, assets, accepted);
            }
            DerivedDescriptor::Bare(script) => (SpentKind::Bare, script),
            DerivedDescriptor::ScriptHash(script) => (SpentKind::ScriptHash, script),
            DerivedDescriptor::ScriptHashWitnessScriptHash(script) => {
                (SpentKind::ScriptHashWitnessScriptHash, script)
            }
            DerivedDescriptor::WitnessScriptHash(script) => (SpentKind::WitnessScriptHash, script),
            DerivedDescriptor::PublicKeyHash(key) => {
                return self.plan_of_key(SpentKind::PublicKeyHash, key, assets);
            }
            DerivedDescriptor::WitnessKeyHash(key) => {
                return self.plan_of_key(SpentKind::WitnessKeyHash, key, assets);
            }
            DerivedDescriptor::ScriptHashWitnessKeyHash(key) => {
                return self.plan_of_key(SpentKind::ScriptHashWitnessKeyHash, key, assets);
            }
        };
        let elements = plan_of_script(script, &AssetsAt(assets, SigningPlace::Ecdsa), accepted)?;
        Ok(OutputPlan {
            kind,
            elements,
            behind: self.scripts_behind(),
            leaf: None,
        })
    }

    /// What the script of an input holds before anybody signs: the program behind P2SH for an output of segwit, and nothing for any other.
    #[must_use]
    pub fn unsigned_script_sig(&self) -> Vec<u8> {
        let mut script_sig = Vec::new();
        match self {
            DerivedDescriptor::ScriptHashWitnessKeyHash(_)
            | DerivedDescriptor::ScriptHashWitnessScriptHash(_) => {
                push_data(&mut script_sig, &self.redeem_script().unwrap_or_default());
            }
            DerivedDescriptor::Bare(_)
            | DerivedDescriptor::PublicKeyHash(_)
            | DerivedDescriptor::ScriptHash(_)
            | DerivedDescriptor::WitnessKeyHash(_)
            | DerivedDescriptor::WitnessScriptHash(_)
            | DerivedDescriptor::Taproot(_) => {}
        }
        script_sig
    }

    /// The script that ECDSA signatures sign, for [`SignatureHashes`](crate::sighash::SignatureHashes); `None` for a taproot output, whose signatures sign
    /// none.
    #[must_use]
    pub fn script_code(&self) -> Option<Vec<u8>> {
        match self {
            DerivedDescriptor::Bare(script)
            | DerivedDescriptor::ScriptHash(script)
            | DerivedDescriptor::ScriptHashWitnessScriptHash(script)
            | DerivedDescriptor::WitnessScriptHash(script) => Some(script.script().to_vec()),
            DerivedDescriptor::PublicKeyHash(key)
            | DerivedDescriptor::ScriptHashWitnessKeyHash(key)
            | DerivedDescriptor::WitnessKeyHash(key) => {
                Some(pay_to_public_key_hash(&hash160(key.bytes())))
            }
            DerivedDescriptor::Taproot(_) => None,
        }
    }

    fn scripts_behind(&self) -> ScriptsBehind {
        ScriptsBehind {
            redeem_script: self.redeem_script().unwrap_or_default(),
            witness_script: self.witness_script().unwrap_or_default(),
        }
    }

    /// The signature, then the key.
    fn plan_of_key(
        &self,
        kind: SpentKind,
        key: &DerivedKey,
        assets: &impl OutputAssets,
    ) -> Result<OutputPlan, Unsatisfied> {
        let context = if kind == SpentKind::PublicKeyHash {
            ScriptContext::Bare
        } else {
            ScriptContext::WitnessV0
        };
        let length = assets.signature_bytes(key, SigningPlace::Ecdsa);
        let length = length.ok_or(Unsatisfied::Missing)?;
        let elements = vec![
            Placeholder::Signature {
                key: key.clone(),
                length,
            },
            Placeholder::Key {
                key: key.clone(),
                length: key.bytes().len(),
            },
        ];
        Ok(OutputPlan {
            kind,
            elements: Plan::without_locks(context, elements),
            behind: self.scripts_behind(),
            leaf: None,
        })
    }
}

fn plan_of_script(
    script: &DerivedScript,
    assets: &impl AssetProvider<DerivedKey>,
    accepted: Accepted,
) -> Result<Plan<DerivedKey>, Unsatisfied> {
    match accepted {
        Accepted::OnlyUnchangeable => script.expression().plan(assets),
        Accepted::Any => script.expression().plan_even_if_malleable(assets),
    }
}

fn plan_of_taproot(
    taproot: &DerivedTaproot,
    assets: &impl OutputAssets,
    accepted: Accepted,
) -> Result<OutputPlan, Unsatisfied> {
    let key = &taproot.internal_key;
    let by_the_key = SigningPlace::Taproot(TaprootPlace::Key);
    if let Some(length) = assets.signature_bytes(key, by_the_key) {
        let signature = Placeholder::Signature {
            key: key.clone(),
            length,
        };
        return Ok(OutputPlan {
            kind: SpentKind::TaprootKey,
            elements: Plan::without_locks(ScriptContext::Tapscript, vec![signature]),
            behind: ScriptsBehind::default(),
            leaf: None,
        });
    }
    let mut best: Option<OutputPlan> = None;
    let mut reason = Unsatisfied::Missing;
    for place in 0..taproot.leaves.len() {
        match plan_of_leaf(taproot, place, assets, accepted) {
            Ok(plan) => {
                let kept = best.as_ref().map(|kept| kept.costs().witness_bytes);
                if kept.is_none_or(|kept_bytes| plan.costs().witness_bytes < kept_bytes) {
                    best = Some(plan);
                }
            }
            Err(error) if taproot.leaves.len() == 1 => reason = error,
            Err(_) => {}
        }
    }
    best.ok_or(reason)
}

fn plan_of_leaf(
    taproot: &DerivedTaproot,
    place: usize,
    assets: &impl OutputAssets,
    accepted: Accepted,
) -> Result<OutputPlan, Unsatisfied> {
    let leaf = taproot.leaves.get(place).ok_or(Unsatisfied::Missing)?;
    let in_the_tree = taproot.output.leaves.get(place);
    let leaf_hash = in_the_tree.ok_or(Unsatisfied::Missing)?.leaf_hash;
    let control_block = taproot.control_block(place).ok_or(Unsatisfied::Missing)?;
    let signing_place = SigningPlace::Taproot(TaprootPlace::Leaf(leaf_hash));
    let elements = plan_of_script(&leaf.script, &AssetsAt(assets, signing_place), accepted)?;
    Ok(OutputPlan {
        kind: SpentKind::TaprootLeaf,
        elements,
        behind: ScriptsBehind::default(),
        leaf: Some(PlannedLeaf {
            script: leaf.script.script().to_vec(),
            leaf_hash,
            control_block,
        }),
    })
}
