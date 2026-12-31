// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A key of a descriptor by itself: its text, where it comes from, and what it is at a position.

use alloc::string::String;
use alloc::vec::Vec;

use super::display::{private_key_text, public_key_text};
use super::expand::ExpandError;
use super::parse::{DescriptorError, parse_keys};
use super::{Derivation, DerivedKey, KeyExpression, KeyOrigin, KeySource, SigningKeys};
use crate::keys::path::{ChildNumber, KeyPath};
use crate::{Network, ScriptContext};

/// Keys read from one text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedKeys {
    /// The keys, one for each path when the text has several.
    pub keys: Vec<KeyExpression>,
    /// The private keys that the text had.
    pub signing_keys: SigningKeys,
}

impl KeyExpression {
    /// Reads a key as a descriptor writes it in a script of `context`: a public or a private key, or an extended one with its path and where it
    /// comes from.
    ///
    /// ```
    /// use bitcoin2050_miniscript::descriptor::KeyExpression;
    /// use bitcoin2050_miniscript::{Network, ScriptContext};
    ///
    /// let text = "[6738736c/84'/0'/2']xpub6CRQzb8u9dmMcq5XAwwRn9gcoYCjndJkhKgD11WKzbVGd932UmrExWFxCAvRnDN3ez6ZujLmMvmLBaSWdfWVn75L83Qxu1qSX4fJNrJg2Gt/0/*";
    /// let context = ScriptContext::WitnessV0;
    /// let read = KeyExpression::parse(text, Network::MAINNET, context)?;
    ///
    /// let key = read.keys[0].derive(5, context)?;
    /// assert_eq!(key.origin().fingerprint, [0x67, 0x38, 0x73, 0x6c]);
    /// assert_eq!(key.origin().path.to_string(), "84'/0'/2'/0/5");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`DescriptorError`].
    pub fn parse(
        text: &str,
        network: Network,
        context: ScriptContext,
    ) -> Result<ParsedKeys, DescriptorError> {
        let (keys, signing_keys) = parse_keys(text, network, context)?;
        Ok(ParsedKeys { keys, signing_keys })
    }

    /// Its text, with public keys only.
    #[must_use]
    pub fn to_text(&self, network: Network) -> String {
        public_key_text(self, network)
    }

    /// Its text with its private key; `None` when `keys` has not that of any of its signers.
    #[must_use]
    pub fn to_private_text(&self, keys: &SigningKeys, network: Network) -> Option<String> {
        private_key_text(self, keys, network)
    }

    /// The same key at `position` alone: without any range, whatever the chain or the script.
    #[must_use]
    pub fn at(&self, position: u32) -> KeyExpression {
        let mut fixed = self.clone();
        match &mut fixed.source {
            KeySource::Single { .. } => {}
            KeySource::Extended {
                path, derivation, ..
            } => fix(path, derivation, position),
            KeySource::Musig(musig) => {
                fix(&mut musig.path, &mut musig.derivation, position);
                for participant in &mut musig.participants {
                    *participant = participant.at(position);
                }
            }
        }
        fixed
    }

    /// The key that a script of `context` has at `position`.
    ///
    /// # Errors
    ///
    /// [`ExpandError`]: a hardened step asks for a private key, which [`KeyExpression::derive_with`] takes.
    pub fn derive(&self, position: u32, context: ScriptContext) -> Result<DerivedKey, ExpandError> {
        self.derived_at(position, None, context)
    }

    /// The same, for steps that are hardened: `keys` holds the private keys that they need.
    ///
    /// # Errors
    ///
    /// [`ExpandError`].
    pub fn derive_with(
        &self,
        position: u32,
        keys: &SigningKeys,
        context: ScriptContext,
    ) -> Result<DerivedKey, ExpandError> {
        self.derived_at(position, Some(keys), context)
    }

    /// The master key that it comes from: what its origin says, or its own fingerprint. `None` for one that several make together.
    #[must_use]
    pub fn master_fingerprint(&self) -> Option<[u8; 4]> {
        let told = self.origin.as_ref().map(|origin| origin.fingerprint);
        told.or_else(|| Some(self.root_key_id()?.fingerprint()))
    }

    /// The steps that lead from its master key to it, without the last one when it has a range. None for one that several make together.
    #[must_use]
    pub fn full_path(&self) -> KeyPath {
        let before = self.origin.as_ref().map(|origin| origin.path.clone());
        let before = before.unwrap_or_default();
        match &self.source {
            KeySource::Extended { path, .. } => before.joined(path),
            KeySource::Single { .. } | KeySource::Musig(_) => before,
        }
    }

    /// The position at which it is the key that `origin` leads to; 0 for one without any range. `None` when it never is.
    #[must_use]
    pub fn position_of(&self, origin: &KeyOrigin) -> Option<u32> {
        if self.master_fingerprint()? != origin.fingerprint {
            return None;
        }
        let KeySource::Extended { derivation, .. } = &self.source else {
            return (self.full_path() == origin.path).then_some(0);
        };
        let after = origin.path.steps().strip_prefix(self.full_path().steps())?;
        match (derivation, after) {
            (Derivation::NonRanged, []) => Some(0),
            (Derivation::Unhardened, [step]) if !step.is_hardened() => Some(step.index()),
            (Derivation::Hardened, [step]) if step.is_hardened() => Some(step.index()),
            _ => None,
        }
    }
}

/// Puts `position` in the place of the range, if there is one.
fn fix(path: &mut KeyPath, derivation: &mut Derivation, position: u32) {
    match derivation {
        Derivation::NonRanged => {}
        Derivation::Unhardened => path.push(ChildNumber::normal(position)),
        Derivation::Hardened => path.push(ChildNumber::hardened(position)),
    }
    *derivation = Derivation::NonRanged;
}
