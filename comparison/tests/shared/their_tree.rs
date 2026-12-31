// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The taproot tree that the other crate makes of a policy, written as ours are, for the tests that compare the two.

use std::str::FromStr;

use bitcoin2050_miniscript::policy::TaprootTree;
use bitcoin2050_miniscript::{Miniscript, ScriptContext};
use miniscript::Descriptor;
use miniscript::policy::Concrete;

/// Which tree the other crate is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TheirAim {
    /// The one that costs the least to spend.
    Cheapest,
    /// The one whose spendings show the least of the policy.
    LeastShown,
}

/// The key that both crates are given for the output of a policy in which no key spends alone.
pub(crate) const UNSPENDABLE: &str = "UNSPENDABLE";

/// A tree of the other crate as ours writes them; `None` when it has none.
pub(crate) fn their_tree(text: &str, aim: TheirAim) -> Option<TaprootTree<String>> {
    let policy = Concrete::<String>::from_str(text).ok()?;
    let unspendable = Some(UNSPENDABLE.to_owned());
    let made = match aim {
        TheirAim::Cheapest => policy.compile_tr(unspendable).ok(),
        TheirAim::LeastShown => policy.compile_tr_private_experimental(unspendable).ok(),
    };
    let Some(Descriptor::Tr(made)) = made else {
        return None;
    };
    let named = |leaf: String| {
        let read = Miniscript::parse_unchecked(&leaf, ScriptContext::Tapscript, |name| {
            Some(name.to_owned())
        });
        read.unwrap()
    };
    Some(TaprootTree {
        internal_key: made.internal_key().clone(),
        leaves: made
            .leaves()
            .map(|leaf| (leaf.depth(), named(leaf.miniscript().to_string())))
            .collect(),
    })
}
