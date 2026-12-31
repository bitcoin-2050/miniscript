// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The public key of a wallet as one text: it may have several paths, and it says which chain it is for.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt;
use core::hash::{Hash, Hasher};
use core::str::FromStr;

use super::display::public_key_text_of_branches;
use super::parse::{DescriptorError, error_of};
use super::{KeyExpression, KeyOrigin, KeySource};
use crate::{KeyNetwork, ScriptContext};

/// The scripts that together take every public key: only a leaf takes 32 bytes, and only a script from before segwit takes 65.
const CONTEXTS: [ScriptContext; 3] = [
    ScriptContext::WitnessV0,
    ScriptContext::Tapscript,
    ScriptContext::Legacy,
];

/// A public key as a wallet gives it: alone, or an extended one with its paths, and where it comes from.
///
/// It is a key for [`Policy`](crate::policy::Policy), [`Miniscript`](crate::Miniscript) and [`OutputDescriptor`](super::OutputDescriptor), that read it
/// from its text and write it back. Two of them are equal when they give the same keys, whether their hardened steps are written `h` or `'`.
///
/// ```
/// use bitcoin2050_miniscript::ScriptContext;
/// use bitcoin2050_miniscript::descriptor::WalletKey;
///
/// let text = "[6738736c/84'/0'/2']xpub6CRQzb8u9dmMcq5XAwwRn9gcoYCjndJkhKgD11WKzbVGd932UmrExWFxCAvRnDN3ez6ZujLmMvmLBaSWdfWVn75L83Qxu1qSX4fJNrJg2Gt/<0;1>/*";
/// let key: WalletKey = text.parse()?;
///
/// let [receive, change] = key.branches() else {
///     panic!("it has two paths");
/// };
/// let context = ScriptContext::WitnessV0;
/// assert_ne!(receive.derive(5, context)?.bytes(), change.derive(5, context)?.bytes());
/// assert_eq!(key.to_string(), text);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone)]
pub struct WalletKey {
    branches: Vec<KeyExpression>,
    network: KeyNetwork,
}

impl WalletKey {
    /// One key for each of its paths: the receiving addresses first, then the change, as wallets write them.
    #[must_use]
    pub fn branches(&self) -> &[KeyExpression] {
        &self.branches
    }

    /// The chain that its text is for. The text of a key that is not extended does not tell: it is for the main chain.
    #[must_use]
    pub const fn network(&self) -> KeyNetwork {
        self.network
    }

    /// What makes it another key: everything but the way its hardened steps are written.
    fn compared(&self) -> impl Iterator<Item = (Option<&KeyOrigin>, &KeySource)> {
        let branches = self.branches.iter();
        branches.map(|branch| (branch.origin.as_ref(), &branch.source))
    }
}

/// One key, or a branch of one.
impl From<(KeyExpression, KeyNetwork)> for WalletKey {
    fn from((key, network): (KeyExpression, KeyNetwork)) -> WalletKey {
        WalletKey {
            branches: Vec::from([key]),
            network,
        }
    }
}

impl FromStr for WalletKey {
    type Err = DescriptorError;

    /// A private key is refused: [`KeyExpression::parse`] reads one.
    fn from_str(text: &str) -> Result<WalletKey, DescriptorError> {
        let network = KeyNetwork::told_by(text);
        let read_in = |context| KeyExpression::parse(text, network.usual_chain(), context);
        let [usual, others @ ..] = CONTEXTS;
        let read = read_in(usual).or_else(|error| {
            let mut others = others.into_iter();
            others
                .find_map(|context| read_in(context).ok())
                .ok_or(error)
        })?;
        if !read.signing_keys.is_empty() {
            let refusal = "a private key is given in the place of a public one";
            return Err(error_of(refusal.to_owned()));
        }
        Ok(WalletKey {
            branches: read.keys,
            network,
        })
    }
}

impl fmt::Display for WalletKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text: String = public_key_text_of_branches(&self.branches, self.network.usual_chain());
        formatter.write_str(&text)
    }
}

impl PartialEq for WalletKey {
    fn eq(&self, other: &WalletKey) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for WalletKey {}

impl PartialOrd for WalletKey {
    fn partial_cmp(&self, other: &WalletKey) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for WalletKey {
    fn cmp(&self, other: &WalletKey) -> Ordering {
        let by_network = self.network.cmp(&other.network);
        by_network.then_with(|| self.compared().cmp(other.compared()))
    }
}

impl Hash for WalletKey {
    fn hash<State: Hasher>(&self, state: &mut State) {
        self.network.hash(state);
        for branch in self.compared() {
            branch.hash(state);
        }
    }
}
