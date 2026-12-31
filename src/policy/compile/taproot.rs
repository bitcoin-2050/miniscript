// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The taproot output of a policy: a key that spends alone, and a tree of scripts of which a spending shows one.
//!
//! What is not shown costs nothing, so each way to spend that needs no other goes in a leaf of its own, the likely ones near the top.

use alloc::collections::BinaryHeap;
use alloc::vec;
use alloc::vec::Vec;
use core::cmp::Reverse;

use super::plan::{Alternative, plan};
use super::{Compilation, CompileError, CompileOptions};
use crate::number::as_number;
use crate::policy::Policy;
use crate::{Miniscript, ScriptContext};

/// A key and a tree of scripts: what `tr(KEY,TREE)` is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaprootTree<Key> {
    /// The key that spends by one signature, without any script.
    pub internal_key: Key,
    /// The scripts in the order in which a descriptor writes them, each one with its depth; none when the key alone spends.
    pub leaves: Vec<(u8, Miniscript<Key>)>,
}

/// What a tree is made for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash)]
pub enum TaprootAim {
    /// To cost the least to spend, on average.
    #[default]
    LeastCost,
    /// To show the least of the policy when it is spent: each leaf has the keys that sign and no other, as long as the tree has 1,024 leaves at
    /// most.
    LeastShown,
}

/// The most leaves that come from cutting a policy in smaller ones than an `or` does.
const MAX_CUT_LEAVES: usize = 1_024;
/// The most leaves that are tried to that end, those that are not worth it included.
const MAX_CUT_TRIALS: usize = 4 * MAX_CUT_LEAVES;
/// The most work for that: what is left of the policy stays whole then, which is right too.
const MAX_CUT_WORK: usize = 5_000_000;
/// The bytes that a spending must save on average for each leaf that is added: a tree is kept and shown to the signers, and is worth keeping small.
const BYTES_SAVED_BY_A_LEAF: f64 = 1.0;
/// What a leaf at the top of the tree adds to a witness (BIP341), and what each level below adds.
const CONTROL_BLOCK_BYTES: f64 = 33.0;
const LEVEL_BYTES: f64 = 32.0;
/// The least likely a leaf counts as, beside all the others: the tree is then never deeper than 128, the most there may be (BIP341).
const LEAST_CHANCE: f64 = 1e-24;

/// A leaf, and what it is made from.
struct Leaf<Key> {
    alternative: Alternative,
    script: Miniscript<Key>,
    /// The bytes of the script, and those of its witness on average.
    cost: f64,
}

impl<Key: Ord + Clone> Policy<Key> {
    /// The taproot output that costs the least to spend, on average.
    ///
    /// The internal key is the likeliest of those that spend alone. A policy that has none needs another one, `unspendable_key`: a key that
    /// nobody has the secret of, or one that all the signers make together.
    ///
    /// ```
    /// use bitcoin2050_miniscript::policy::Policy;
    ///
    /// let text = "or(99@pk(alice),1@and(pk(bob),older(4320)))";
    /// let policy = Policy::parse(text, |name| Some(name.to_owned()))?;
    ///
    /// // Alice signs and shows nothing else; the way of Bob is a leaf, at the top of the tree.
    /// let output = policy.compile_taproot(None)?;
    /// assert_eq!(output.internal_key, "alice");
    /// let (depth, script) = &output.leaves[0];
    /// assert_eq!((*depth, script.to_string().as_str()), (0, "and_v(v:pk(bob),older(4320))"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Why there is none; [`CompileError::NoInternalKey`] when the policy has no key that spends alone, and none is given.
    pub fn compile_taproot(
        &self,
        unspendable_key: Option<Key>,
    ) -> Result<TaprootTree<Key>, CompileError> {
        let options = CompileOptions::default();
        self.compile_taproot_with(unspendable_key, TaprootAim::LeastCost, &options)
    }

    /// The same for another aim, for as long as you allow and with the flaws that you accept.
    ///
    /// # Errors
    ///
    /// Why there is none; [`CompileError::TooMuchWork`] when it was not found in time.
    pub fn compile_taproot_with(
        &self,
        unspendable_key: Option<Key>,
        aim: TaprootAim,
        options: &CompileOptions<'_, Key>,
    ) -> Result<TaprootTree<Key>, CompileError> {
        let mut compilation = Compilation::new(self, ScriptContext::Tapscript, options)?;
        let mut alternatives = open(Alternative::whole(plan(&self.conditions)));
        let likeliest = likeliest_key(&alternatives);
        let own_key = likeliest.map(|rank| alternatives.remove(rank));
        let own_key = own_key.and_then(|alone| {
            let node = self.conditions.node(alone.key_place()? as usize)?;
            self.conditions.key_of(node).cloned()
        });
        let internal_key = own_key
            .or(unspendable_key)
            .ok_or(CompileError::NoInternalKey)?;
        let mut leaves = Vec::with_capacity(alternatives.len());
        for alternative in alternatives {
            leaves.push(compilation.leaf(alternative)?);
        }
        compilation.work_left = compilation.work_left.min(MAX_CUT_WORK);
        let leaves = compilation.cut(leaves, aim)?;
        let chances: Vec<f64> = leaves.iter().map(Leaf::chance).collect();
        let mut scripts: Vec<Option<Miniscript<Key>>> =
            leaves.into_iter().map(|leaf| Some(leaf.script)).collect();
        let in_order = tree_of(&chances).into_iter().filter_map(|(depth, rank)| {
            let script = scripts.get_mut(rank)?.take()?;
            Some((depth, script))
        });
        Ok(TaprootTree {
            internal_key,
            leaves: in_order.collect(),
        })
    }
}

impl<Key> Leaf<Key> {
    fn chance(&self) -> f64 {
        self.alternative.chance
    }
}

impl<Key: Ord + Clone> Compilation<'_, Key> {
    fn leaf(&mut self, alternative: Alternative) -> Result<Leaf<Key>, CompileError> {
        let (script, cost) = self.compile(&alternative.tasks)?;
        Ok(Leaf {
            alternative,
            script,
            cost,
        })
    }

    /// Cuts the leaves in smaller ones as long as `aim` asks for it.
    fn cut(
        &mut self,
        leaves: Vec<Leaf<Key>>,
        aim: TaprootAim,
    ) -> Result<Vec<Leaf<Key>>, CompileError> {
        let mut done: Vec<Leaf<Key>> = Vec::with_capacity(leaves.len());
        let mut waiting = leaves;
        waiting.reverse();
        let mut trials_left = MAX_CUT_TRIALS;
        while let Some(leaf) = waiting.pop() {
            if leaf.alternative.choices().is_empty() || trials_left == 0 {
                done.push(leaf);
                continue;
            }
            let others: Vec<&Leaf<Key>> = done.iter().chain(&waiting).collect();
            match self.smaller_leaves(&leaf, &others, aim, &mut trials_left) {
                Ok(Some(smaller)) => waiting.extend(smaller.into_iter().rev()),
                Ok(None) => done.push(leaf),
                Err(CompileError::TooMuchWork) => {
                    trials_left = 0;
                    done.push(leaf);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(done)
    }

    /// The leaves that take the place of `leaf` beside `others`; `None` when it stays whole.
    fn smaller_leaves(
        &mut self,
        leaf: &Leaf<Key>,
        others: &[&Leaf<Key>],
        aim: TaprootAim,
        trials_left: &mut usize,
    ) -> Result<Option<Vec<Leaf<Key>>>, CompileError> {
        self.count_work(others.len())?;
        let most_leaves = MAX_CUT_LEAVES.saturating_sub(others.len());
        let mut least_cost = mean_cost(others.iter().copied().chain([leaf]));
        let mut best = None;
        for choice in leaf.alternative.choices() {
            let most = most_leaves.min(*trials_left);
            let Some(split) = leaf.alternative.split(choice, most) else {
                continue;
            };
            *trials_left -= split.len();
            let mut smaller = Vec::with_capacity(split.len());
            for alternative in split {
                smaller.push(self.leaf(alternative)?);
            }
            if aim == TaprootAim::LeastShown {
                return Ok(Some(smaller));
            }
            self.count_work(others.len() + smaller.len())?;
            let added_leaves = f64::from(as_number(smaller.len().saturating_sub(1)));
            let cost = mean_cost(others.iter().copied().chain(&smaller))
                + added_leaves * BYTES_SAVED_BY_A_LEAF;
            if cost < least_cost {
                least_cost = cost;
                best = Some(smaller);
            }
        }
        Ok(best)
    }
}

/// Every policy that is enough by itself, as the `or` of the whole policy says.
fn open(whole: Alternative) -> Vec<Alternative> {
    if !whole.is_an_or() {
        return vec![whole];
    }
    let root_place = whole.tasks.len().saturating_sub(1);
    let split = whole.split(root_place, usize::MAX);
    split.unwrap_or_else(|| vec![whole])
}

/// Which one is a key and nothing else, the likeliest and then the first one.
fn likeliest_key(alternatives: &[Alternative]) -> Option<usize> {
    let mut likeliest: Option<(usize, f64)> = None;
    for (rank, alternative) in alternatives.iter().enumerate() {
        let is_likelier = likeliest.is_none_or(|(_, chance)| alternative.chance > chance);
        if alternative.key_place().is_some() && is_likelier {
            likeliest = Some((rank, alternative.chance));
        }
    }
    likeliest.map(|(rank, _)| rank)
}

/// What a spending by one of the leaves weighs, on average.
fn mean_cost<'leaves, Key: 'leaves>(leaves: impl Iterator<Item = &'leaves Leaf<Key>>) -> f64 {
    let leaves: Vec<&Leaf<Key>> = leaves.collect();
    let chances: Vec<f64> = leaves.iter().map(|leaf| leaf.chance()).collect();
    let mut sum = 0.0;
    for (depth, rank) in tree_of(&chances) {
        if let Some(leaf) = leaves.get(rank) {
            let control_block = CONTROL_BLOCK_BYTES + LEVEL_BYTES * f64::from(depth);
            sum += leaf.chance() * (leaf.cost + control_block);
        }
    }
    sum
}

/// A tree of leaves, in the order of its chance, then of its age.
#[derive(PartialEq)]
struct Ranked {
    chance: f64,
    age: usize,
}

impl Eq for Ranked {}

impl Ord for Ranked {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        let by_chance = self.chance.total_cmp(&other.chance);
        by_chance.then(self.age.cmp(&other.age))
    }
}

impl PartialOrd for Ranked {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The tree whose leaves are the least deep on average (Huffman): for each leaf, in the order of the tree, its depth and its rank among
/// `chances`.
fn tree_of(chances: &[f64]) -> Vec<(u8, usize)> {
    let total: f64 = chances.iter().sum();
    let mut waiting: BinaryHeap<Reverse<Ranked>> = BinaryHeap::with_capacity(chances.len());
    for (age, chance) in chances.iter().enumerate() {
        let chance = chance.max(total * LEAST_CHANCE);
        waiting.push(Reverse(Ranked { chance, age }));
    }
    // The two trees below each one that is not a leaf: they are counted after the leaves.
    let mut joined: Vec<(usize, usize)> = Vec::with_capacity(chances.len());
    while let Some(Reverse(first)) = waiting.pop() {
        let Some(Reverse(second)) = waiting.pop() else {
            break;
        };
        joined.push((first.age, second.age));
        waiting.push(Reverse(Ranked {
            chance: first.chance + second.chance,
            age: chances.len() + joined.len() - 1,
        }));
    }
    let root = (chances.len() + joined.len()).checked_sub(1);
    let mut below: Vec<(u8, usize)> = root.map(|root| (0, root)).into_iter().collect();
    let mut leaves = Vec::with_capacity(chances.len());
    while let Some((depth, tree)) = below.pop() {
        let parts = tree
            .checked_sub(chances.len())
            .and_then(|place| joined.get(place));
        match parts {
            Some((first, second)) => {
                below.push((depth + 1, *second));
                below.push((depth + 1, *first));
            }
            None => leaves.push((depth, tree)),
        }
    }
    leaves
}
