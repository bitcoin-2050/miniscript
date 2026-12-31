// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The expression of the candidate that was chosen.

use alloc::vec;
use alloc::vec::Vec;

use super::workshop::{Recipe, Workshop};
use crate::policy::conditions::Conditions;
use crate::tree::Builder;
use crate::{Fragment, Miniscript};

/// What is left to write, the next piece last.
#[derive(Clone, Copy)]
enum Step {
    Recipe(u32),
    /// The last `count` expressions become the parts of this one.
    Combine {
        fragment: Fragment,
        number: u32,
        count: usize,
    },
}

/// Writes what the recipe `chosen` says, with the keys, the hashes and the locks of the policy.
pub(super) fn write<Key: Clone>(
    workshop: &Workshop,
    conditions: &Conditions<Key>,
    chosen: u32,
) -> Option<Miniscript<Key>> {
    let mut builder = Builder::new(workshop.context);
    let mut steps = vec![Step::Recipe(chosen)];
    while let Some(step) = steps.pop() {
        match step {
            Step::Combine {
                fragment,
                number,
                count,
            } => builder.combine(fragment, number, count),
            Step::Recipe(place) => {
                let recipe = workshop.recipes.get(place as usize)?;
                write_one(workshop, conditions, *recipe, &mut builder, &mut steps)?;
            }
        }
    }
    builder.finish()
}

fn write_one<Key: Clone>(
    workshop: &Workshop,
    conditions: &Conditions<Key>,
    recipe: Recipe,
    builder: &mut Builder<Key>,
    steps: &mut Vec<Step>,
) -> Option<()> {
    match recipe {
        Recipe::Alone { fragment, place } => {
            let node = conditions.node(place as usize)?;
            if let Some(key) = conditions.key_of(node) {
                builder.add_key(key.clone());
                builder.add_keys(fragment, 0, 1);
            } else if fragment.hash_bytes().is_some() {
                builder.add_hash(fragment, conditions.hash_of(node));
            } else {
                builder.add_bare(fragment, node.number);
            }
        }
        Recipe::Joined { fragment, parts } => {
            let count = part_count(fragment);
            if count == 0 {
                builder.add_bare(fragment, 0);
                return Some(());
            }
            steps.push(Step::Combine {
                fragment,
                number: 0,
                count,
            });
            let parts = parts.get(..count)?.iter().rev();
            steps.extend(parts.map(|part| Step::Recipe(*part)));
        }
        Recipe::Several {
            fragment,
            needed,
            first,
            count,
        } => {
            let first = first as usize;
            let count = count as usize;
            let list = workshop.lists.get(first..first + count)?;
            if fragment.has_keys() {
                for place in list {
                    let node = conditions.node(*place as usize)?;
                    builder.add_key(conditions.key_of(node)?.clone());
                }
                builder.add_keys(fragment, needed, count);
                return Some(());
            }
            steps.push(Step::Combine {
                fragment,
                number: needed,
                count,
            });
            steps.extend(list.iter().rev().map(|part| Step::Recipe(*part)));
        }
    }
    Some(())
}

/// How many parts a fragment is written over, among those that recipes join.
fn part_count(fragment: Fragment) -> usize {
    match fragment {
        Fragment::Alt
        | Fragment::Swap
        | Fragment::Check
        | Fragment::DupIf
        | Fragment::Verify
        | Fragment::NonZero
        | Fragment::ZeroNotEqual => 1,
        Fragment::AndV
        | Fragment::AndB
        | Fragment::OrB
        | Fragment::OrC
        | Fragment::OrD
        | Fragment::OrI => 2,
        Fragment::AndOr => 3,
        Fragment::False
        | Fragment::True
        | Fragment::Key
        | Fragment::KeyHash
        | Fragment::Older
        | Fragment::After
        | Fragment::Sha256
        | Fragment::Hash256
        | Fragment::Ripemd160
        | Fragment::Hash160
        | Fragment::Multi
        | Fragment::MultiA
        | Fragment::Thresh => 0,
    }
}
