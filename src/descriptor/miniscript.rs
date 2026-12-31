// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The Miniscript of a descriptor (BIP379): what `wsh()` and the leaves of `tr()` hold when it is none of the simple scripts.

use alloc::format;
use alloc::string::String;
use alloc::string::ToString;
use alloc::vec::Vec;

use crate::{Flaw, Miniscript, ScriptContext};

use super::expand::ExpandedOutput;
use super::{Derivation, KeyExpression, KeySource};
use crate::keys::KeyId;
use crate::keys::path::ChildNumber;

/// An expression whose keys are those of a descriptor.
pub type DescribedMiniscript = Miniscript<KeyExpression>;

/// The bit of a relative lock that counts time, by 512 seconds, and not blocks (BIP68).
const LOCK_IN_TIME: u32 = 1 << 22;

/// The position of a range where the keys of an expression are compared: the first one.
pub(super) const COMPARED_POSITION: u32 = 0;

/// A key of an expression, to tell those that are there twice: the one of the first position, or its text when it cannot be derived.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum KeyIdentity {
    Underived(String),
    Derived(Vec<u8>),
    /// Where the key starts and the steps it takes, in place of the key they lead to: only when [`are_told_apart_as_written`].
    Written(Vec<u8>),
}

/// How many steps lead from where `key` starts to its key at the compared position, when it is an extended key that public steps alone lead
/// from, down to a depth that exists. `None` for any other key: one written as it is, one behind a hardened step, one that several make
/// together, one too deep to have a child.
fn public_step_count(key: &KeyExpression) -> Option<usize> {
    let KeySource::Extended {
        root,
        path,
        derivation,
    } = &key.source
    else {
        return None;
    };
    if key.needs_private_derivation() {
        return None;
    }
    let mut step_count = path.steps().len();
    if *derivation != Derivation::NonRanged {
        step_count += 1;
    }
    let depth_reached = usize::from(root.place.depth) + step_count;
    if depth_reached > usize::from(u8::MAX) {
        return None;
    }
    Some(step_count)
}

/// Whether what is written of the keys of an expression tells them apart, with no key derived. `first_branches` has the first branch of each.
///
/// It does when each key is an extended key, as many public steps away from where it starts as every other one, one step at least. Two such
/// keys lead to the same key if and only if they start from the same key and the same chain code and take the same steps: any other pair
/// would be a collision of the HMAC-SHA512 of BIP32, as far out of reach as a step that has no child. Where a key says that it sits (depth,
/// parent, number) changes nothing to its children. Keys that are not as many steps away may be a parent and its child, and a key without any
/// step is itself under any chain code: those are derived.
pub(super) fn are_told_apart_as_written<'keys>(
    first_branches: impl Iterator<Item = Option<&'keys KeyExpression>>,
) -> bool {
    let mut shared_step_count = None;
    for first_branch in first_branches {
        let Some(step_count) = first_branch.and_then(public_step_count) else {
            return false;
        };
        if step_count == 0 {
            return false;
        }
        if *shared_step_count.get_or_insert(step_count) != step_count {
            return false;
        }
    }
    true
}

/// What stands for the key of `key` at the compared position when [`are_told_apart_as_written`]: the key and the chain code that it starts
/// from, then its steps. `None` for a key that is not an extended one.
pub(super) fn identity_as_written(key: &KeyExpression) -> Option<KeyIdentity> {
    const STEP_BYTES: usize = size_of::<u32>();
    let KeySource::Extended {
        root,
        path,
        derivation,
    } = &key.source
    else {
        return None;
    };
    let public_key = root.public_key.to_bytes();
    let chain_code = root.chain_code.as_bytes();
    let steps = path.steps();
    let most_bytes = public_key.len() + chain_code.len() + (steps.len() + 1) * STEP_BYTES;
    let mut written = Vec::with_capacity(most_bytes);
    written.extend_from_slice(&public_key);
    written.extend_from_slice(chain_code);
    for step in steps {
        written.extend_from_slice(&step.encoded().to_be_bytes());
    }
    if *derivation != Derivation::NonRanged {
        let step_of_the_position = ChildNumber::normal(COMPARED_POSITION);
        written.extend_from_slice(&step_of_the_position.encoded().to_be_bytes());
    }
    Some(KeyIdentity::Written(written))
}

/// Why no wallet should pay to `expression`, as nodes say it; its keys are told apart by `identity_of` and written by `text_of`.
pub(super) fn check_with<Key>(
    expression: &Miniscript<Key>,
    identity_of: impl FnMut(&Key) -> KeyIdentity,
    text_of: impl FnMut(&Key) -> String,
) -> Result<(), String> {
    let Err(insane) = expression.map_keys(identity_of).check() else {
        return Ok(());
    };
    let reason = match insane.flaw {
        Flaw::Invalid => "is invalid",
        Flaw::Malleable => "is not sane: malleable witnesses exist",
        Flaw::NoSignature => "is not sane: witnesses without signature exist",
        Flaw::MixedLocks => {
            "is not sane: contains mixes of timelocks expressed in blocks and seconds"
        }
        Flaw::RepeatedKey => "is not sane: contains duplicate public keys",
        Flaw::TooCostly => "is not sane: needs witnesses that may exceed resource limits",
        Flaw::OnlyAPart | Flaw::NotRelayed => "is not sane",
        Flaw::Unspendable => "is not satisfiable",
    };
    let written = expression.map_keys(text_of);
    let part = written
        .expression(insane.place)
        .map(|part| part.to_string());
    Err(format!("{} {reason}", part.unwrap_or_default()))
}

/// What is said to who imports `expression` of its relative locks: the network reads only the low bits of one, and one that is longer opens
/// before it seems to.
pub(super) fn warnings_of(expression: &DescribedMiniscript) -> Vec<String> {
    // The node of reference says nothing of the one that waits for no unit at all, and a node that speaks for this crate says the same.
    let too_long = expression
        .misleading_locks()
        .filter(|lock| *lock != LOCK_IN_TIME);
    too_long
        .map(|lock| {
            if lock & LOCK_IN_TIME != 0 {
                format!(
                    "time-based relative locktime: older({lock}) > (65535 * 512) seconds is unsafe"
                )
            } else {
                format!("height-based relative locktime: older({lock}) > 65535 blocks is unsafe")
            }
        })
        .collect()
}

/// The expression that `script` is, its keys as the script has them; one that is hidden behind its hash is whole, as `expanded` has it.
pub(crate) fn read_known_script(
    script: &[u8],
    context: ScriptContext,
    expanded: &ExpandedOutput,
) -> Option<Miniscript<Vec<u8>>> {
    let key_of_hash = |hash: &[u8; 20]| {
        let (key, _) = expanded.keys.get(&KeyId(*hash))?;
        Some(key.to_bytes())
    };
    // Any script may be asked for here, and most are no Miniscript.
    Miniscript::from_script(script, context, |key| Some(key.to_vec()), key_of_hash).ok()
}

#[cfg(test)]
#[path = "miniscript_tests.rs"]
mod miniscript_tests;

#[cfg(test)]
#[path = "repeated_keys_tests.rs"]
mod repeated_keys_tests;
