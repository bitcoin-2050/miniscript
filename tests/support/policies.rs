// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Policies made at random, and what their scripts cost once each way to spend them was tried on the machine. A test that uses it has `support`
//! too.

#![allow(dead_code, reason = "each file of tests uses a part of it")]

use bitcoin2050_miniscript::policy::{Condition, Policy, PolicyPart, TaprootTree};
use bitcoin2050_miniscript::{HashKind, Miniscript, ScriptContext, Unsatisfied};

use crate::support::random::Random;
use crate::support::{Expression, Wallet, key_named, machine, script_of, text_of};

/// The first locks that a policy has of each kind, the numbers after them being those of the next ones: blocks, then times.
const OLDER: [u32; 5] = [1, 120, 4_320, 4_194_305, 4_194_449];
const AFTER: [u32; 5] = [10, 100, 800_000, 500_000_001, 1_700_000_000];
const HASHES: [(&str, usize); 4] = [
    ("sha256", 32),
    ("hash256", 32),
    ("ripemd160", 20),
    ("hash160", 20),
];
const WEIGHTS: [&str; 6] = ["", "", "1@", "9@", "99@", "1000@"];

/// Writes policies whose keys, secrets and locks are all there once: what is shown for one of them is of no use for another, so that what each way
/// costs depends on the weights alone.
pub(crate) struct Writer<'random> {
    pub(crate) random: &'random mut Random,
    key_count: usize,
    secret_count: u8,
    lock_count: u32,
}

impl<'random> Writer<'random> {
    pub(crate) fn new(random: &'random mut Random) -> Writer<'random> {
        Writer {
            random,
            key_count: 0,
            secret_count: 0,
            lock_count: 0,
        }
    }

    fn lock(&mut self, locks: &[u32]) -> u32 {
        self.lock_count += 1;
        locks[self.random.below(locks.len())] + self.lock_count
    }

    fn alone(&mut self) -> String {
        match self.random.below(20) {
            0 | 1 => format!("older({})", self.lock(&OLDER)),
            2 => format!("after({})", self.lock(&AFTER)),
            3 | 4 => {
                let (name, length) = HASHES[self.random.below(HASHES.len())];
                self.secret_count += 1;
                format!(
                    "{name}({})",
                    format!("{:02x}", self.secret_count).repeat(length)
                )
            }
            _ => {
                self.key_count += 1;
                format!("pk(K{})", self.key_count)
            }
        }
    }

    /// A policy of `leaves` conditions, as the two languages of policies have them: an `and` and an `or` join two.
    pub(crate) fn policy(&mut self, leaves: usize) -> String {
        if leaves == 1 {
            return self.alone();
        }
        let is_list = leaves > 2 && self.random.below(3) == 0;
        if is_list {
            return self.list(leaves);
        }
        let first = 1 + self.random.below(leaves - 1);
        let is_or = self.random.below(2) == 0;
        let mut weight = || {
            let weight = WEIGHTS[self.random.below(WEIGHTS.len())];
            if is_or { weight } else { "" }
        };
        let (first_weight, second_weight) = (weight(), weight());
        let name = if is_or { "or" } else { "and" };
        let (first, second) = (self.policy(first), self.policy(leaves - first));
        format!("{name}({first_weight}{first},{second_weight}{second})")
    }

    fn list(&mut self, leaves: usize) -> String {
        let count = 3 + self.random.below(leaves - 2);
        let mut sizes = vec![1; count];
        for _ in count..leaves {
            let grown = self.random.below(count);
            sizes[grown] += 1;
        }
        let needed = 1 + self.random.below(count);
        let parts: Vec<String> = sizes.into_iter().map(|size| self.policy(size)).collect();
        format!("thresh({needed},{})", parts.join(","))
    }
}

/// One way to spend: how often it is taken, and what is shown.
#[derive(Clone)]
pub(crate) struct Way {
    pub(crate) chance: f64,
    pub(crate) shown: Wallet,
}

/// Every way to satisfy `part` with nothing useless, each one as often as the weights say; the parts of a `thresh` are all as likely.
pub(crate) fn ways(part: PolicyPart<'_, String>, context: ScriptContext) -> Vec<Way> {
    let children: Vec<Vec<Way>> = part
        .children()
        .into_iter()
        .map(|child| ways(child, context))
        .collect();
    let mut shown = Wallet::default();
    let hash = part.hash().to_vec();
    let mut knows = |kind| shown.preimages.push((kind, hash.clone(), secret_of(&hash)));
    match part.condition() {
        Condition::Unsatisfiable => return Vec::new(),
        Condition::Trivial => {}
        Condition::Key => shown.keys.extend(key_named(part.key().unwrap(), context)),
        Condition::After => shown.open_after.push(part.number()),
        Condition::Older => shown.open_older.push(part.number()),
        Condition::Sha256 => knows(HashKind::Sha256),
        Condition::Hash256 => knows(HashKind::Hash256),
        Condition::Ripemd160 => knows(HashKind::Ripemd160),
        Condition::Hash160 => knows(HashKind::Hash160),
        Condition::AnyOf => return one_of(&part, children),
        Condition::AllOf | Condition::Threshold => {
            return several_of(&children, usize::try_from(part.number()).unwrap());
        }
    }
    vec![Way { chance: 1.0, shown }]
}

/// A secret of 32 bytes for a hash that is made up.
fn secret_of(hash: &[u8]) -> Vec<u8> {
    vec![hash[0] ^ 0x5a; 32]
}

fn one_of(part: &PolicyPart<'_, String>, children: Vec<Vec<Way>>) -> Vec<Way> {
    let weights: Vec<f64> = part
        .children()
        .iter()
        .map(|child| f64::from(child.weight()))
        .collect();
    let total: f64 = weights.iter().sum();
    let mut all = Vec::new();
    for (ways, weight) in children.into_iter().zip(weights) {
        all.extend(ways.into_iter().map(|way| Way {
            chance: way.chance * weight / total,
            ..way
        }));
    }
    all
}

/// Every way to choose `needed` of the first `count` places.
fn choices(count: usize, needed: usize) -> Vec<Vec<usize>> {
    if needed == 0 {
        return vec![Vec::new()];
    }
    if needed > count {
        return Vec::new();
    }
    let mut all = choices(count - 1, needed);
    let with_the_last = choices(count - 1, needed - 1).into_iter();
    all.extend(with_the_last.map(|mut chosen| {
        chosen.push(count - 1);
        chosen
    }));
    all
}

fn several_of(children: &[Vec<Way>], needed: usize) -> Vec<Way> {
    let choices = choices(children.len(), needed);
    let share = 1.0 / f64::from(u32::try_from(choices.len()).unwrap());
    let mut all = Vec::new();
    for chosen in choices {
        let nothing = Way {
            chance: share,
            shown: Wallet::default(),
        };
        let together = chosen.into_iter().fold(vec![nothing], |before, place| {
            with_each(&before, &children[place])
        });
        all.extend(together);
    }
    all
}

fn with_each(before: &[Way], ways: &[Way]) -> Vec<Way> {
    let mut all = Vec::with_capacity(before.len() * ways.len());
    for first in before {
        for second in ways {
            let mut both = first.clone();
            both.chance *= second.chance;
            both.shown.keys.extend(second.shown.keys.clone());
            both.shown.preimages.extend(second.shown.preimages.clone());
            both.shown.open_after.extend(&second.shown.open_after);
            both.shown.open_older.extend(&second.shown.open_older);
            all.push(both);
        }
    }
    all
}

/// The bytes of the script of `expression`, and those of the witness that each of `ways` gives, as often as it is taken. Each witness is run.
pub(crate) fn mean_cost(expression: &Expression, ways: &[Way]) -> f64 {
    mean_cost_by(expression, ways, Expression::satisfy)
}

/// The same with witnesses that others than the signers may change.
pub(crate) fn mean_cost_if_malleable(expression: &Expression, ways: &[Way]) -> f64 {
    mean_cost_by(expression, ways, Expression::satisfy_even_if_malleable)
}

fn mean_cost_by(
    expression: &Expression,
    ways: &[Way],
    satisfy: impl Fn(&Expression, &Wallet) -> Result<Vec<Vec<u8>>, Unsatisfied>,
) -> f64 {
    let script = script_of(expression);
    let is_a_witness = expression.context().is_spent_by_a_witness();
    let mut cost = f64::from(u32::try_from(script.len()).unwrap());
    for way in ways {
        let witness = satisfy(expression, &way.shown);
        let witness = witness.unwrap_or_else(|error| {
            panic!("{}: {error}, with {:?}", text_of(expression), way.shown)
        });
        let run = machine::run(&script, &witness, &way.shown, expression.context());
        assert!(run.is_ok(), "{}: {run:?}", text_of(expression));
        // A 1 is an operation by itself in the script of an input, and an element of a byte in a witness.
        let is_one_byte = |element: &[u8]| !is_a_witness && element == [1];
        let bytes = witness.iter().map(|element| {
            if is_one_byte(element) {
                1
            } else {
                element.len() + 1
            }
        });
        let bytes: usize = bytes.sum();
        cost += way.chance * f64::from(u32::try_from(bytes).unwrap());
    }
    cost
}

/// What a taproot output weighs to spend on average, each way by the lightest leaf that it opens.
pub(crate) fn mean_tree_cost(tree: &TaprootTree<String>, ways: &[Way]) -> f64 {
    const KEY_SPENDING_BYTES: f64 = 66.0;
    const CONTROL_BLOCK_BYTES: f64 = 33.0;
    const LEVEL_BYTES: f64 = 32.0;
    let internal_key = key_named(&tree.internal_key, ScriptContext::Tapscript).unwrap();
    let leaves = tree.leaves.iter();
    let leaves: Vec<(u8, Expression)> = leaves
        .map(|(depth, script)| (*depth, with_bytes(script)))
        .collect();
    let mut cost = 0.0;
    for way in ways {
        let signs_alone = way.shown.keys.contains(&internal_key);
        let by_key = signs_alone.then_some(KEY_SPENDING_BYTES);
        let by_leaf = leaves.iter().filter_map(|(depth, script)| {
            script.satisfy(&way.shown).ok()?;
            let alone = Way {
                chance: 1.0,
                shown: way.shown.clone(),
            };
            let control_block = CONTROL_BLOCK_BYTES + LEVEL_BYTES * f64::from(*depth);
            Some(mean_cost(script, &[alone]) + control_block)
        });
        let least = by_key.into_iter().chain(by_leaf).reduce(f64::min);
        cost += way.chance * least.unwrap_or_else(|| panic!("no leaf for {:?}", way.shown));
    }
    cost
}

/// A key that is its own name.
#[expect(
    clippy::unnecessary_wraps,
    reason = "whoever reads a policy says which names are keys"
)]
pub(crate) fn named(name: &str) -> Option<String> {
    Some(name.to_owned())
}

/// A policy whose keys are their names, whatever it is worth.
pub(crate) fn read_policy(text: &str) -> Policy<String> {
    let read = Policy::parse_unchecked(text, named);
    read.unwrap_or_else(|error| panic!("{text}: {error}"))
}

/// `expression` with bytes in the place of the names of its keys.
pub(crate) fn with_bytes(expression: &Miniscript<String>) -> Expression {
    let context = expression.context();
    expression.map_keys(|name| key_named(name, context).unwrap())
}
