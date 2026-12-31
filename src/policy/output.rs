// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! From a policy to the descriptor of an output, and what a descriptor asks for.

use alloc::vec::Vec;

use super::compile::{CompileError, CompileOptions, TaprootAim, TaprootTree};
use super::{AbstractPolicy, Policy};
use crate::descriptor::{OutputDescriptor, OutputLeaf, TaprootDescriptor};
use crate::{Insane, ScriptContext};

/// The kind of output that a policy becomes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutputTarget<Key> {
    /// The script itself: a key, or one to three keys that sign together.
    Bare,
    /// `sh(…)`.
    ScriptHash,
    /// `wsh(…)`.
    WitnessScriptHash,
    /// `sh(wsh(…))`.
    ScriptHashWitnessScriptHash,
    /// `tr(…)`.
    Taproot {
        /// The internal key of a policy that has no key that spends alone.
        unspendable_key: Option<Key>,
    },
}

impl<Key: Ord + Clone> Policy<Key> {
    /// The descriptor of the output that costs the least to spend, on average.
    ///
    /// ```
    /// use bitcoin2050_miniscript::policy::{OutputTarget, Policy};
    ///
    /// let text = "or(99@pk(alice),1@and(pk(bob),older(4320)))";
    /// let policy = Policy::parse(text, |name| Some(name.to_owned()))?;
    ///
    /// let output = policy.compile_to_descriptor(OutputTarget::WitnessScriptHash)?;
    /// assert_eq!(format!("{output:#}"), "wsh(or_d(pk(alice),and_v(v:pkh(bob),older(4320))))");
    ///
    /// let output = policy.compile_to_descriptor(OutputTarget::Taproot { unspendable_key: None })?;
    /// assert_eq!(format!("{output:#}"), "tr(alice,and_v(v:pk(bob),older(4320)))");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Why there is none.
    pub fn compile_to_descriptor(
        &self,
        target: OutputTarget<Key>,
    ) -> Result<OutputDescriptor<Key>, CompileError> {
        self.compile_to_descriptor_with(target, &CompileOptions::default())
    }

    /// The same, for as long as you allow and with the flaws that you accept.
    ///
    /// # Errors
    ///
    /// Why there is none; [`CompileError::TooMuchWork`] when it was not found in time.
    pub fn compile_to_descriptor_with(
        &self,
        target: OutputTarget<Key>,
        options: &CompileOptions<'_, Key>,
    ) -> Result<OutputDescriptor<Key>, CompileError> {
        let script = |context: ScriptContext| self.compile_with(context, options);
        Ok(match target {
            OutputTarget::Bare => OutputDescriptor::Bare(script(ScriptContext::Bare)?.into()),
            OutputTarget::ScriptHash => {
                OutputDescriptor::ScriptHash(script(ScriptContext::Legacy)?.into())
            }
            OutputTarget::WitnessScriptHash => {
                OutputDescriptor::WitnessScriptHash(script(ScriptContext::WitnessV0)?.into())
            }
            OutputTarget::ScriptHashWitnessScriptHash => {
                let script = script(ScriptContext::WitnessV0)?;
                OutputDescriptor::ScriptHashWitnessScriptHash(script.into())
            }
            OutputTarget::Taproot { unspendable_key } => {
                let aim = TaprootAim::LeastCost;
                let tree = self.compile_taproot_with(unspendable_key, aim, options)?;
                tree.into_descriptor()
            }
        })
    }
}

impl<Key> TaprootTree<Key> {
    /// The descriptor `tr(KEY,TREE)`.
    #[must_use]
    pub fn into_descriptor(self) -> OutputDescriptor<Key> {
        let leaves = self.leaves.into_iter().map(|(depth, script)| OutputLeaf {
            depth,
            script: script.into(),
        });
        let taproot = TaprootDescriptor::of_tree(self.internal_key, leaves.collect());
        OutputDescriptor::Taproot(taproot)
    }
}

impl<Key: Clone> OutputDescriptor<Key> {
    /// What the output asks for, whatever its scripts do to ask for it.
    ///
    /// # Errors
    ///
    /// Why it would be shown otherwise than it is, and in which script, as [`OutputDescriptor::scripts`] counts them. See
    /// [`Miniscript::lift`](crate::Miniscript::lift).
    pub fn lift(&self) -> Result<AbstractPolicy<Key>, (usize, Insane)> {
        let own_key = match self {
            OutputDescriptor::PublicKeyHash(key)
            | OutputDescriptor::ScriptHashWitnessKeyHash(key)
            | OutputDescriptor::WitnessKeyHash(key) => Some(key),
            OutputDescriptor::Taproot(taproot) => Some(taproot.internal_key()),
            OutputDescriptor::Bare(_)
            | OutputDescriptor::ScriptHash(_)
            | OutputDescriptor::ScriptHashWitnessScriptHash(_)
            | OutputDescriptor::WitnessScriptHash(_) => None,
        };
        let mut ways: Vec<AbstractPolicy<Key>> = Vec::new();
        ways.extend(own_key.cloned().map(AbstractPolicy::key));
        for (place, script) in self.scripts().into_iter().enumerate() {
            let lifted = script.expression().lift();
            ways.push(lifted.map_err(|insane| (place, insane))?);
        }
        // An output has a key or a script.
        let any = AbstractPolicy::any_of(ways);
        Ok(any.map_or_else(
            |_| AbstractPolicy::unsatisfiable(),
            AbstractPolicy::normalized,
        ))
    }
}
