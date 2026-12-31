// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A descriptor whose keys are of any type: names while it is being written, those of a wallet, or those of one script.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::fmt;

use super::checksum::descriptor_checksum;
use super::display::tree_text;
use super::parse::{ChecksumRequirement, DescriptorError, check_checksum, error_of};
use super::{
    Descriptor, KeyExpression, KeySource, OutputType, ScriptExpression, TapLeafExpression,
};
use crate::{Allowed, BuildError, Error, Fragment, Insane, Miniscript, ScriptContext};

/// The deepest leaf of a taproot output (BIP341).
const MAX_LEAF_DEPTH: usize = 128;

/// How the keys of a script are put in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyOrder {
    /// As they are written.
    AsWritten,
    /// In the order of their bytes: `sortedmulti` and `sortedmulti_a` (BIP67, BIP387). Who holds them need not agree on an order.
    Sorted,
}

/// The script of an output, or of a leaf of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InnerScript<Key> {
    expression: Miniscript<Key>,
    order: KeyOrder,
}

impl<Key> From<Miniscript<Key>> for InnerScript<Key> {
    fn from(expression: Miniscript<Key>) -> InnerScript<Key> {
        InnerScript {
            expression,
            order: KeyOrder::AsWritten,
        }
    }
}

impl<Key> InnerScript<Key> {
    /// `sortedmulti(threshold,keys)`, or `sortedmulti_a` in a leaf.
    ///
    /// # Errors
    ///
    /// Those of [`Miniscript::multi`].
    pub fn sorted_multi(
        context: ScriptContext,
        threshold: u32,
        keys: Vec<Key>,
    ) -> Result<InnerScript<Key>, BuildError> {
        Ok(InnerScript {
            expression: Miniscript::multi(context, threshold, keys)?,
            order: KeyOrder::Sorted,
        })
    }

    /// What it asks for, the keys as they are written.
    #[must_use]
    pub const fn expression(&self) -> &Miniscript<Key> {
        &self.expression
    }

    /// How its keys are put in the script.
    #[must_use]
    pub const fn order(&self) -> KeyOrder {
        self.order
    }

    /// The expression whose keys are in the order of the script, where `compare` orders those that are sorted.
    pub(super) fn in_order(
        mut self,
        compare: impl FnMut(&Key, &Key) -> core::cmp::Ordering,
    ) -> Miniscript<Key> {
        if self.order == KeyOrder::Sorted {
            self.expression.sort_keys_by(compare);
        }
        self.expression
    }

    /// Whether `other` is the same script but for its keys.
    fn has_the_shape_of<Other>(&self, other: &InnerScript<Other>) -> bool {
        self.order == other.order && self.expression.has_the_shape_of(&other.expression)
    }

    fn try_map_keys<Other, Failure>(
        &self,
        convert: impl FnMut(&Key) -> Result<Other, Failure>,
    ) -> Result<InnerScript<Other>, Failure> {
        Ok(InnerScript {
            expression: self.expression.try_map_keys(convert)?,
            order: self.order,
        })
    }
}

impl<Key: fmt::Display> fmt::Display for InnerScript<Key> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.order == KeyOrder::Sorted {
            formatter.write_str("sorted")?;
        }
        self.expression.fmt(formatter)
    }
}

/// A leaf of a taproot output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputLeaf<Key> {
    /// How many branches are above it, 128 at most.
    pub depth: u8,
    /// Its script.
    pub script: InnerScript<Key>,
}

/// `tr(KEY,TREE)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaprootDescriptor<Key> {
    internal_key: Key,
    leaves: Vec<OutputLeaf<Key>>,
}

impl<Key> TaprootDescriptor<Key> {
    /// A key and leaves that are known to make a tree.
    #[cfg(feature = "policy")]
    pub(crate) const fn of_tree(internal_key: Key, leaves: Vec<OutputLeaf<Key>>) -> Self {
        TaprootDescriptor {
            internal_key,
            leaves,
        }
    }

    /// Whether `other` has the same leaves at the same depths, but for their keys.
    fn has_the_shape_of<Other>(&self, other: &TaprootDescriptor<Other>) -> bool {
        let is_same = |(one, two): (&OutputLeaf<Key>, &OutputLeaf<Other>)| {
            one.depth == two.depth && one.script.has_the_shape_of(&two.script)
        };
        self.leaves.len() == other.leaves.len()
            && self.leaves.iter().zip(&other.leaves).all(is_same)
    }

    /// The key that spends the output alone.
    #[must_use]
    pub const fn internal_key(&self) -> &Key {
        &self.internal_key
    }

    pub(super) fn into_parts(self) -> (Key, Vec<OutputLeaf<Key>>) {
        (self.internal_key, self.leaves)
    }

    /// The leaves, in the order in which they are written; none for `tr(KEY)`.
    #[must_use]
    pub fn leaves(&self) -> &[OutputLeaf<Key>] {
        &self.leaves
    }
}

/// An output, by the kind of address that it has, whose keys are of any type.
///
/// ```
/// use bitcoin2050_miniscript::descriptor::OutputDescriptor;
///
/// let text = "wsh(or_d(pk(alice),and_v(v:pk(bob),older(4320))))";
/// let named = OutputDescriptor::parse(text, |name| Some(name.to_owned()))?;
///
/// assert_eq!(named.keys(), ["alice", "bob"]);
/// assert_eq!(format!("{named:#}"), text);
/// // Without `#`, it ends with the eight characters that find a mistake in a copy.
/// assert_eq!(named.to_string(), format!("{text}#v5z7hjtl"));
/// # Ok::<(), bitcoin2050_miniscript::descriptor::OutputError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputDescriptor<Key> {
    /// `pk(KEY)`, `multi(…)`: the output script is the expression.
    Bare(InnerScript<Key>),
    /// `pkh(KEY)`.
    PublicKeyHash(Key),
    /// `sh(…)`.
    ScriptHash(InnerScript<Key>),
    /// `sh(wpkh(KEY))`.
    ScriptHashWitnessKeyHash(Key),
    /// `sh(wsh(…))`.
    ScriptHashWitnessScriptHash(InnerScript<Key>),
    /// `wpkh(KEY)`.
    WitnessKeyHash(Key),
    /// `wsh(…)`.
    WitnessScriptHash(InnerScript<Key>),
    /// `tr(KEY)`, `tr(KEY,TREE)`.
    Taproot(TaprootDescriptor<Key>),
}

/// Why a text, or what is put together, is no descriptor of an output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputError {
    /// The checksum is wrong, or the text has characters that no descriptor has.
    Checksum(DescriptorError),
    /// A parenthesis, a brace or a comma is missing, or is there once too often.
    Brackets,
    /// This is no key.
    UnknownKey(String),
    /// A script of it is no expression, or no money should be sent to it.
    Script {
        /// The text of the script.
        script: String,
        /// What is wrong with it.
        error: Error,
    },
    /// `sorted` is written before something else than `multi` or `multi_a`.
    SortedAlone,
    /// The script was made for another kind of output.
    OtherContext,
    /// The depths of the leaves are not those of a tree, or one is deeper than 128.
    Tree,
}

impl fmt::Display for OutputError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OutputError::Checksum(error) => error.fmt(formatter),
            OutputError::Brackets => formatter.write_str("a bracket or a comma is out of place"),
            OutputError::UnknownKey(text) => write!(formatter, "{text:?} is no key"),
            OutputError::Script { script, error } => write!(formatter, "{script}: {error}"),
            OutputError::SortedAlone => {
                formatter.write_str("only the keys of multi and multi_a are sorted")
            }
            OutputError::OtherContext => {
                formatter.write_str("the script was made for another kind of output")
            }
            OutputError::Tree => {
                formatter.write_str("the leaves make no tree of 128 branches deep at most")
            }
        }
    }
}

impl core::error::Error for OutputError {}

/// A script made for the kind of output where it is put.
fn made_for<Key>(
    context: ScriptContext,
    script: impl Into<InnerScript<Key>>,
) -> Result<InnerScript<Key>, OutputError> {
    let script = script.into();
    if script.expression.context() == context {
        Ok(script)
    } else {
        Err(OutputError::OtherContext)
    }
}

impl<Key> OutputDescriptor<Key> {
    /// An output script of its own: one of [`ScriptContext::Bare`].
    ///
    /// # Errors
    ///
    /// [`OutputError::OtherContext`].
    pub fn bare(script: impl Into<InnerScript<Key>>) -> Result<Self, OutputError> {
        made_for(ScriptContext::Bare, script).map(OutputDescriptor::Bare)
    }

    /// `pk(key)`.
    #[must_use]
    pub fn pk(key: Key) -> Self {
        OutputDescriptor::Bare(Miniscript::pk(ScriptContext::Bare, key).into())
    }

    /// `pkh(key)`.
    #[must_use]
    pub const fn pkh(key: Key) -> Self {
        OutputDescriptor::PublicKeyHash(key)
    }

    /// `wpkh(key)`.
    #[must_use]
    pub const fn wpkh(key: Key) -> Self {
        OutputDescriptor::WitnessKeyHash(key)
    }

    /// `sh(wpkh(key))`.
    #[must_use]
    pub const fn sh_wpkh(key: Key) -> Self {
        OutputDescriptor::ScriptHashWitnessKeyHash(key)
    }

    /// `sh(script)`, with one of [`ScriptContext::Legacy`].
    ///
    /// # Errors
    ///
    /// [`OutputError::OtherContext`].
    pub fn sh(script: impl Into<InnerScript<Key>>) -> Result<Self, OutputError> {
        made_for(ScriptContext::Legacy, script).map(OutputDescriptor::ScriptHash)
    }

    /// `wsh(script)`, with one of [`ScriptContext::WitnessV0`].
    ///
    /// # Errors
    ///
    /// [`OutputError::OtherContext`].
    pub fn wsh(script: impl Into<InnerScript<Key>>) -> Result<Self, OutputError> {
        made_for(ScriptContext::WitnessV0, script).map(OutputDescriptor::WitnessScriptHash)
    }

    /// `sh(wsh(script))`, with one of [`ScriptContext::WitnessV0`].
    ///
    /// # Errors
    ///
    /// [`OutputError::OtherContext`].
    pub fn sh_wsh(script: impl Into<InnerScript<Key>>) -> Result<Self, OutputError> {
        let script = made_for(ScriptContext::WitnessV0, script)?;
        Ok(OutputDescriptor::ScriptHashWitnessScriptHash(script))
    }

    /// `tr(internal_key,tree)`: each leaf with how many branches are above it, from the left to the right. Without any leaf, `tr(internal_key)`.
    ///
    /// ```
    /// use bitcoin2050_miniscript::descriptor::OutputDescriptor;
    /// use bitcoin2050_miniscript::{Miniscript, ScriptContext};
    ///
    /// let leaf = |key| Miniscript::pk(ScriptContext::Tapscript, key);
    /// let made = OutputDescriptor::tr("all", vec![(1, leaf("alice")), (2, leaf("bob")), (2, leaf("carol"))])?;
    ///
    /// assert_eq!(format!("{made:#}"), "tr(all,{pk(alice),{pk(bob),pk(carol)}})");
    /// # Ok::<(), bitcoin2050_miniscript::descriptor::OutputError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`OutputError::Tree`] or [`OutputError::OtherContext`].
    pub fn tr<Script: Into<InnerScript<Key>>>(
        internal_key: Key,
        leaves: Vec<(u8, Script)>,
    ) -> Result<Self, OutputError> {
        let depths = leaves.iter().map(|(depth, _)| usize::from(*depth));
        if !leaves.is_empty() && !is_a_tree(depths) {
            return Err(OutputError::Tree);
        }
        let made = leaves.into_iter().map(|(depth, script)| {
            let script = made_for(ScriptContext::Tapscript, script)?;
            Ok(OutputLeaf { depth, script })
        });
        Ok(OutputDescriptor::Taproot(TaprootDescriptor {
            internal_key,
            leaves: made.collect::<Result<_, OutputError>>()?,
        }))
    }

    /// Its scripts: that of the output, or those of its leaves. None for one whose address is that of a key.
    #[must_use]
    pub fn scripts(&self) -> Vec<&InnerScript<Key>> {
        match self {
            OutputDescriptor::Bare(script)
            | OutputDescriptor::ScriptHash(script)
            | OutputDescriptor::ScriptHashWitnessScriptHash(script)
            | OutputDescriptor::WitnessScriptHash(script) => vec![script],
            OutputDescriptor::PublicKeyHash(_)
            | OutputDescriptor::ScriptHashWitnessKeyHash(_)
            | OutputDescriptor::WitnessKeyHash(_) => Vec::new(),
            OutputDescriptor::Taproot(taproot) => {
                let leaves = taproot.leaves.iter();
                leaves.map(|leaf| &leaf.script).collect()
            }
        }
    }

    /// Its keys, in the order in which they are written.
    #[must_use]
    pub fn keys(&self) -> Vec<&Key> {
        let alone = match self {
            OutputDescriptor::PublicKeyHash(key)
            | OutputDescriptor::ScriptHashWitnessKeyHash(key)
            | OutputDescriptor::WitnessKeyHash(key)
            | OutputDescriptor::Taproot(TaprootDescriptor {
                internal_key: key, ..
            }) => Some(key),
            OutputDescriptor::Bare(_)
            | OutputDescriptor::ScriptHash(_)
            | OutputDescriptor::ScriptHashWitnessScriptHash(_)
            | OutputDescriptor::WitnessScriptHash(_) => None,
        };
        let scripts = self.scripts().into_iter();
        let in_scripts = scripts.flat_map(|script| script.expression.keys());
        alone.into_iter().chain(in_scripts).collect()
    }

    /// Whether `other` is the same descriptor but for its keys: nothing is written nor copied to tell.
    pub(super) fn has_the_shape_of<Other>(&self, other: &OutputDescriptor<Other>) -> bool {
        match (self, other) {
            (OutputDescriptor::Bare(one), OutputDescriptor::Bare(two))
            | (OutputDescriptor::ScriptHash(one), OutputDescriptor::ScriptHash(two))
            | (
                OutputDescriptor::ScriptHashWitnessScriptHash(one),
                OutputDescriptor::ScriptHashWitnessScriptHash(two),
            )
            | (
                OutputDescriptor::WitnessScriptHash(one),
                OutputDescriptor::WitnessScriptHash(two),
            ) => one.has_the_shape_of(two),
            (OutputDescriptor::PublicKeyHash(_), OutputDescriptor::PublicKeyHash(_))
            | (
                OutputDescriptor::ScriptHashWitnessKeyHash(_),
                OutputDescriptor::ScriptHashWitnessKeyHash(_),
            )
            | (OutputDescriptor::WitnessKeyHash(_), OutputDescriptor::WitnessKeyHash(_)) => true,
            (OutputDescriptor::Taproot(one), OutputDescriptor::Taproot(two)) => {
                one.has_the_shape_of(two)
            }
            (
                OutputDescriptor::Bare(_)
                | OutputDescriptor::PublicKeyHash(_)
                | OutputDescriptor::ScriptHash(_)
                | OutputDescriptor::ScriptHashWitnessKeyHash(_)
                | OutputDescriptor::ScriptHashWitnessScriptHash(_)
                | OutputDescriptor::WitnessKeyHash(_)
                | OutputDescriptor::WitnessScriptHash(_)
                | OutputDescriptor::Taproot(_),
                _,
            ) => false,
        }
    }

    /// The same descriptor with other keys.
    pub fn map_keys<Other>(
        &self,
        mut convert: impl FnMut(&Key) -> Other,
    ) -> OutputDescriptor<Other> {
        match self.try_map_keys(|key| Ok::<Other, Infallible>(convert(key))) {
            Ok(converted) => converted,
        }
    }

    /// The same descriptor with other keys, or the first error of `convert`.
    ///
    /// # Errors
    ///
    /// The first one that `convert` gives.
    pub fn try_map_keys<Other, Failure>(
        &self,
        mut convert: impl FnMut(&Key) -> Result<Other, Failure>,
    ) -> Result<OutputDescriptor<Other>, Failure> {
        Ok(match self {
            OutputDescriptor::Bare(script) => OutputDescriptor::Bare(script.try_map_keys(convert)?),
            OutputDescriptor::PublicKeyHash(key) => OutputDescriptor::PublicKeyHash(convert(key)?),
            OutputDescriptor::ScriptHash(script) => {
                OutputDescriptor::ScriptHash(script.try_map_keys(convert)?)
            }
            OutputDescriptor::ScriptHashWitnessKeyHash(key) => {
                OutputDescriptor::ScriptHashWitnessKeyHash(convert(key)?)
            }
            OutputDescriptor::ScriptHashWitnessScriptHash(script) => {
                OutputDescriptor::ScriptHashWitnessScriptHash(script.try_map_keys(convert)?)
            }
            OutputDescriptor::WitnessKeyHash(key) => {
                OutputDescriptor::WitnessKeyHash(convert(key)?)
            }
            OutputDescriptor::WitnessScriptHash(script) => {
                OutputDescriptor::WitnessScriptHash(script.try_map_keys(convert)?)
            }
            OutputDescriptor::Taproot(taproot) => {
                let internal_key = convert(&taproot.internal_key)?;
                let leaves = taproot.leaves.iter().map(|leaf| {
                    Ok(OutputLeaf {
                        depth: leaf.depth,
                        script: leaf.script.try_map_keys(&mut convert)?,
                    })
                });
                OutputDescriptor::Taproot(TaprootDescriptor {
                    internal_key,
                    leaves: leaves.collect::<Result<_, Failure>>()?,
                })
            }
        })
    }

    /// Where its keys are written: in which kind of script, or as one, for an address that is that of a key.
    #[must_use]
    pub const fn context(&self) -> ScriptContext {
        match self {
            OutputDescriptor::Bare(_) => ScriptContext::Bare,
            OutputDescriptor::PublicKeyHash(_) | OutputDescriptor::ScriptHash(_) => {
                ScriptContext::Legacy
            }
            OutputDescriptor::ScriptHashWitnessKeyHash(_)
            | OutputDescriptor::ScriptHashWitnessScriptHash(_)
            | OutputDescriptor::WitnessKeyHash(_)
            | OutputDescriptor::WitnessScriptHash(_) => ScriptContext::WitnessV0,
            OutputDescriptor::Taproot(_) => ScriptContext::Tapscript,
        }
    }

    /// The kind of its address, `None` when it has none.
    #[must_use]
    pub const fn output_type(&self) -> Option<OutputType> {
        match self {
            OutputDescriptor::Bare(_) => None,
            OutputDescriptor::PublicKeyHash(_) | OutputDescriptor::ScriptHash(_) => {
                Some(OutputType::Legacy)
            }
            OutputDescriptor::ScriptHashWitnessKeyHash(_)
            | OutputDescriptor::ScriptHashWitnessScriptHash(_) => Some(OutputType::P2shSegwit),
            OutputDescriptor::WitnessKeyHash(_) | OutputDescriptor::WitnessScriptHash(_) => {
                Some(OutputType::Bech32)
            }
            OutputDescriptor::Taproot(_) => Some(OutputType::Bech32m),
        }
    }
}

impl<Key: Ord> OutputDescriptor<Key> {
    /// Whether money can be sent to it: each of its scripts is one that [`Miniscript::check`] finds right.
    ///
    /// # Errors
    ///
    /// What is wrong with the first script that is not, and where it is among [`OutputDescriptor::scripts`].
    pub fn check(&self) -> Result<(), (usize, Insane)> {
        self.check_allowing(Allowed::NOTHING)
    }

    /// The same for one whose scripts may have the flaws that are `allowed`.
    ///
    /// # Errors
    ///
    /// The first flaw that is not allowed.
    pub fn check_allowing(&self, allowed: Allowed) -> Result<(), (usize, Insane)> {
        for (place, script) in self.scripts().into_iter().enumerate() {
            let checked = script.expression.check_allowing(allowed);
            checked.map_err(|insane| (place, insane))?;
        }
        Ok(())
    }

    /// Reads a descriptor that money can be sent to. `read_key` tells what a key is from its text.
    ///
    /// [`parse`](super::parse()) reads those of a wallet, as nodes do. This one takes keys of any type, and any expression inside `sh()`.
    ///
    /// # Errors
    ///
    /// [`OutputError`].
    pub fn parse(
        text: &str,
        read_key: impl FnMut(&str) -> Option<Key>,
    ) -> Result<Self, OutputError> {
        OutputDescriptor::parse_allowing(text, Allowed::NOTHING, read_key)
    }

    /// The same for one whose scripts may have the flaws that are `allowed`.
    ///
    /// # Errors
    ///
    /// [`OutputError`].
    pub fn parse_allowing(
        text: &str,
        allowed: Allowed,
        read_key: impl FnMut(&str) -> Option<Key>,
    ) -> Result<Self, OutputError> {
        let body = check_checksum(text, ChecksumRequirement::Optional)
            .map_err(|message| OutputError::Checksum(error_of(message)))?;
        let mut reader = Reader { allowed, read_key };
        reader.output(body)
    }
}

impl Descriptor {
    /// The output that it is, with its keys as they are written; `None` for `combo()`, which is several outputs at once, and for `addr()`,
    /// `raw()`, `rawtr()` and `unused()`, which say nothing of how an output is spent.
    #[must_use]
    pub fn output(&self) -> Option<OutputDescriptor<&KeyExpression>> {
        Some(match self.root() {
            ScriptExpression::Pkh(key) => OutputDescriptor::PublicKeyHash(key),
            ScriptExpression::Wpkh(key) => OutputDescriptor::WitnessKeyHash(key),
            ScriptExpression::Wsh(script) => {
                OutputDescriptor::WitnessScriptHash(script_of(script, ScriptContext::WitnessV0)?)
            }
            ScriptExpression::ScriptHash(inner) => behind_a_hash(inner)?,
            ScriptExpression::Taproot {
                internal_key,
                leaves,
            } => {
                let leaves = leaves.iter().map(|leaf| {
                    let script = script_of(&leaf.script, ScriptContext::Tapscript)?;
                    let depth = leaf.depth;
                    Some(OutputLeaf { depth, script })
                });
                OutputDescriptor::Taproot(TaprootDescriptor {
                    internal_key,
                    leaves: leaves.collect::<Option<_>>()?,
                })
            }
            ScriptExpression::PublicKey(_)
            | ScriptExpression::Combo(_)
            | ScriptExpression::Multi { .. }
            | ScriptExpression::MultiA { .. }
            | ScriptExpression::Miniscript(_)
            | ScriptExpression::RawTr(_)
            | ScriptExpression::Unused(_)
            | ScriptExpression::Addr(_)
            | ScriptExpression::Raw(_) => {
                OutputDescriptor::Bare(script_of(self.root(), ScriptContext::Bare)?)
            }
        })
    }
}

/// The descriptor of an output whose keys are those of a wallet, as [`parse`](super::parse()) would read it from its text.
impl From<OutputDescriptor<KeyExpression>> for Descriptor {
    fn from(output: OutputDescriptor<KeyExpression>) -> Descriptor {
        let mut next_index = 0;
        let numbered = output.map_keys(|key| numbered(key, &mut next_index));
        let boxed = |script| Box::new(simplest(script));
        Descriptor::new(match numbered {
            OutputDescriptor::Bare(script) => simplest(script),
            OutputDescriptor::PublicKeyHash(key) => ScriptExpression::Pkh(key),
            OutputDescriptor::ScriptHash(script) => ScriptExpression::ScriptHash(boxed(script)),
            OutputDescriptor::ScriptHashWitnessKeyHash(key) => {
                ScriptExpression::ScriptHash(Box::new(ScriptExpression::Wpkh(key)))
            }
            OutputDescriptor::ScriptHashWitnessScriptHash(script) => {
                ScriptExpression::ScriptHash(Box::new(ScriptExpression::Wsh(boxed(script))))
            }
            OutputDescriptor::WitnessKeyHash(key) => ScriptExpression::Wpkh(key),
            OutputDescriptor::WitnessScriptHash(script) => ScriptExpression::Wsh(boxed(script)),
            OutputDescriptor::Taproot(taproot) => {
                let leaves = taproot.leaves.into_iter().map(|leaf| TapLeafExpression {
                    depth: leaf.depth,
                    script: simplest(leaf.script),
                });
                ScriptExpression::Taproot {
                    internal_key: taproot.internal_key,
                    leaves: leaves.collect(),
                }
            }
        })
    }
}

/// `key` with a number that no other has: what is derived is remembered by it.
fn numbered(key: &KeyExpression, next_index: &mut u32) -> KeyExpression {
    let mut numbered = key.clone();
    if let KeySource::Musig(musig) = &mut numbered.source {
        for participant in &mut musig.participants {
            participant.expression_index = *next_index;
            *next_index += 1;
        }
    }
    numbered.expression_index = *next_index;
    *next_index += 1;
    numbered
}

/// The function of a descriptor that `script` is: one key, several, or any expression.
fn simplest(script: InnerScript<KeyExpression>) -> ScriptExpression {
    let InnerScript { expression, order } = script;
    let is_sorted = order == KeyOrder::Sorted;
    let root = expression.root();
    let (fragment, threshold, keys) = (root.fragment(), root.number(), root.keys().to_vec());
    if fragment == Fragment::Multi {
        return ScriptExpression::Multi {
            threshold,
            keys,
            is_sorted,
        };
    }
    if fragment == Fragment::MultiA {
        return ScriptExpression::MultiA {
            threshold,
            keys,
            is_sorted,
        };
    }
    let checked = root.children().first().map(|part| part.fragment());
    let key = expression.keys().first().cloned();
    match (fragment, checked, key) {
        (Fragment::Check, Some(Fragment::Key), Some(key)) => ScriptExpression::PublicKey(key),
        (Fragment::Check, Some(Fragment::KeyHash), Some(key))
            if expression.context() != ScriptContext::Tapscript =>
        {
            ScriptExpression::Pkh(key)
        }
        _ => ScriptExpression::Miniscript(Box::new(expression)),
    }
}

/// `sh(inner)`.
fn behind_a_hash(inner: &ScriptExpression) -> Option<OutputDescriptor<&KeyExpression>> {
    if let ScriptExpression::Wpkh(key) = inner {
        return Some(OutputDescriptor::ScriptHashWitnessKeyHash(key));
    }
    if let ScriptExpression::Wsh(script) = inner {
        let script = script_of(script, ScriptContext::WitnessV0)?;
        return Some(OutputDescriptor::ScriptHashWitnessScriptHash(script));
    }
    script_of(inner, ScriptContext::Legacy).map(OutputDescriptor::ScriptHash)
}

/// The script that `expression` is in `context`, with its keys as they are written.
fn script_of(
    expression: &ScriptExpression,
    context: ScriptContext,
) -> Option<InnerScript<&KeyExpression>> {
    Some(match expression {
        ScriptExpression::PublicKey(key) => Miniscript::pk(context, key).into(),
        ScriptExpression::Pkh(key) => Miniscript::pkh(context, key).into(),
        ScriptExpression::Multi {
            threshold,
            keys,
            is_sorted,
        }
        | ScriptExpression::MultiA {
            threshold,
            keys,
            is_sorted,
        } => InnerScript {
            expression: Miniscript::multi(context, *threshold, keys.iter().collect()).ok()?,
            order: if *is_sorted {
                KeyOrder::Sorted
            } else {
                KeyOrder::AsWritten
            },
        },
        ScriptExpression::Miniscript(expression) => expression.borrow_keys().into(),
        ScriptExpression::Wpkh(_)
        | ScriptExpression::Combo(_)
        | ScriptExpression::ScriptHash(_)
        | ScriptExpression::Wsh(_)
        | ScriptExpression::Taproot { .. }
        | ScriptExpression::RawTr(_)
        | ScriptExpression::Unused(_)
        | ScriptExpression::Addr(_)
        | ScriptExpression::Raw(_) => return None,
    })
}

/// Whether leaves of these depths, from the left to the right, are those of one tree.
fn is_a_tree(depths: impl Iterator<Item = usize>) -> bool {
    // The depth of each subtree that waits for the one on its right.
    let mut waiting: Vec<usize> = Vec::new();
    let mut is_whole = false;
    for mut depth in depths {
        if is_whole || depth > MAX_LEAF_DEPTH {
            return false;
        }
        while waiting.last() == Some(&depth) {
            waiting.pop();
            depth = depth.saturating_sub(1);
        }
        if waiting.last().is_some_and(|left| *left > depth) {
            return false;
        }
        is_whole = depth == 0;
        if !is_whole {
            waiting.push(depth);
        }
    }
    is_whole
}

/// The name before the first parenthesis, and what is between it and the last one.
fn split_function(text: &str) -> Option<(&str, &str)> {
    let (name, after) = text.split_once('(')?;
    Some((name, after.strip_suffix(')')?))
}

struct Reader<ReadKey> {
    allowed: Allowed,
    read_key: ReadKey,
}

impl<ReadKey> Reader<ReadKey> {
    fn output<Key: Ord>(&mut self, text: &str) -> Result<OutputDescriptor<Key>, OutputError>
    where
        ReadKey: FnMut(&str) -> Option<Key>,
    {
        let (name, inside) = split_function(text).ok_or(OutputError::Brackets)?;
        Ok(match name {
            "pkh" => OutputDescriptor::PublicKeyHash(self.key(inside)?),
            "wpkh" => OutputDescriptor::WitnessKeyHash(self.key(inside)?),
            "wsh" => {
                OutputDescriptor::WitnessScriptHash(self.script(inside, ScriptContext::WitnessV0)?)
            }
            "sh" => self.behind_a_hash(inside)?,
            "tr" => OutputDescriptor::Taproot(self.taproot(inside)?),
            _ => OutputDescriptor::Bare(self.script(text, ScriptContext::Bare)?),
        })
    }

    fn behind_a_hash<Key: Ord>(&mut self, text: &str) -> Result<OutputDescriptor<Key>, OutputError>
    where
        ReadKey: FnMut(&str) -> Option<Key>,
    {
        let (name, inside) = split_function(text).ok_or(OutputError::Brackets)?;
        Ok(match name {
            "wpkh" => OutputDescriptor::ScriptHashWitnessKeyHash(self.key(inside)?),
            "wsh" => OutputDescriptor::ScriptHashWitnessScriptHash(
                self.script(inside, ScriptContext::WitnessV0)?,
            ),
            _ => OutputDescriptor::ScriptHash(self.script(text, ScriptContext::Legacy)?),
        })
    }

    fn key<Key>(&mut self, text: &str) -> Result<Key, OutputError>
    where
        ReadKey: FnMut(&str) -> Option<Key>,
    {
        let named = Some(text).filter(|text| !text.is_empty());
        let key = named.and_then(&mut self.read_key);
        key.ok_or_else(|| OutputError::UnknownKey(text.to_string()))
    }

    fn script<Key: Ord>(
        &mut self,
        text: &str,
        context: ScriptContext,
    ) -> Result<InnerScript<Key>, OutputError>
    where
        ReadKey: FnMut(&str) -> Option<Key>,
    {
        let (order, written) = match text.strip_prefix("sorted") {
            Some(written) => (KeyOrder::Sorted, written),
            None => (KeyOrder::AsWritten, text),
        };
        let read = Miniscript::parse_allowing(written, context, self.allowed, &mut self.read_key);
        let expression = read.map_err(|error| OutputError::Script {
            script: text.to_string(),
            error,
        })?;
        let is_multi = matches!(
            expression.root().fragment(),
            Fragment::Multi | Fragment::MultiA
        );
        if order == KeyOrder::Sorted && !is_multi {
            return Err(OutputError::SortedAlone);
        }
        Ok(InnerScript { expression, order })
    }

    fn taproot<Key: Ord>(&mut self, text: &str) -> Result<TaprootDescriptor<Key>, OutputError>
    where
        ReadKey: FnMut(&str) -> Option<Key>,
    {
        let key_text = text.get(..end_of_one(text)).unwrap_or(text);
        let internal_key = self.key(key_text)?;
        let after = text.get(key_text.len()..).unwrap_or_default();
        let mut leaves = Vec::new();
        if !after.is_empty() {
            let tree = after.strip_prefix(',').ok_or(OutputError::Brackets)?;
            for (depth, leaf) in leaves_of(tree)? {
                let script = self.script(leaf, ScriptContext::Tapscript)?;
                leaves.push(OutputLeaf { depth, script });
            }
        }
        Ok(TaprootDescriptor {
            internal_key,
            leaves,
        })
    }
}

/// Where the first expression of `text` ends: at a comma or a brace that is between no parentheses.
fn end_of_one(text: &str) -> usize {
    let mut depth = 0_usize;
    for (position, byte) in text.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b',' | b'{' | b'}' if depth == 0 => return position,
            _ => {}
        }
    }
    text.len()
}

/// The text of each leaf of a tree, and how many braces are around it.
fn leaves_of(tree: &str) -> Result<Vec<(u8, &str)>, OutputError> {
    let mut leaves = Vec::new();
    // For each brace that is open, whether what comes is on its right.
    let mut open: Vec<bool> = Vec::new();
    let mut left = tree;
    loop {
        while let Some(inside) = left.strip_prefix('{') {
            open.push(false);
            left = inside;
        }
        if open.len() > MAX_LEAF_DEPTH {
            return Err(OutputError::Tree);
        }
        let (leaf, after) = left.split_at(end_of_one(left));
        leaves.push((
            u8::try_from(open.len()).map_err(|_| OutputError::Tree)?,
            leaf,
        ));
        left = after;
        while let (Some(true), Some(closed)) = (open.last(), left.strip_prefix('}')) {
            open.pop();
            left = closed;
        }
        match (open.last_mut(), left.strip_prefix(',')) {
            (Some(is_right @ false), Some(right)) => {
                *is_right = true;
                left = right;
            }
            (None, None) if left.is_empty() => return Ok(leaves),
            _ => return Err(OutputError::Brackets),
        }
    }
}

/// The text of the descriptor and its checksum, which `{:#}` leaves out.
impl<Key: fmt::Display> fmt::Display for OutputDescriptor<Key> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            OutputDescriptor::Bare(script) => script.to_string(),
            OutputDescriptor::PublicKeyHash(key) => alloc::format!("pkh({key})"),
            OutputDescriptor::ScriptHash(script) => alloc::format!("sh({script})"),
            OutputDescriptor::ScriptHashWitnessKeyHash(key) => alloc::format!("sh(wpkh({key}))"),
            OutputDescriptor::ScriptHashWitnessScriptHash(script) => {
                alloc::format!("sh(wsh({script}))")
            }
            OutputDescriptor::WitnessKeyHash(key) => alloc::format!("wpkh({key})"),
            OutputDescriptor::WitnessScriptHash(script) => alloc::format!("wsh({script})"),
            OutputDescriptor::Taproot(taproot) => taproot.to_string(),
        };
        formatter.write_str(&text)?;
        if formatter.alternate() {
            return Ok(());
        }
        write!(formatter, "#{}", descriptor_checksum(&text))
    }
}

impl<Key: fmt::Display> fmt::Display for TaprootDescriptor<Key> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "tr({}", self.internal_key)?;
        let leaves = self.leaves.iter();
        let written: Vec<(usize, String)> = leaves
            .map(|leaf| (usize::from(leaf.depth), leaf.script.to_string()))
            .collect();
        if !written.is_empty() {
            write!(formatter, ",{}", tree_text(&written))?;
        }
        formatter.write_str(")")
    }
}
