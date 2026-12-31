// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The script of a policy that costs the least to spend, on average.
//!
//! Each part of the policy is compiled once, from the smallest ones to the whole. For each one, every script that could be the best is kept,
//! whatever stands around it: they differ by their types, and by what they cost when the part is satisfied and when it is not. `candidate`
//! says which ones are kept, `workshop` puts them together, `joints` and `branches` choose what to put together. When the cheapest script is larger
//! than its context allows, `search` does all this again at several prices.

mod branches;
mod candidate;
mod joints;
mod plan;
mod search;
mod selection;
mod taproot;
mod workshop;
mod written;

#[cfg(test)]
mod tests;

use alloc::vec::Vec;
use core::fmt;

use self::candidate::{Candidate, Thrift};
use self::joints::Made;
use self::plan::{Task, plan};
use self::search::Lightest;
pub use self::taproot::{TaprootAim, TaprootTree};
use self::workshop::{BranchOrder, Manner, Order, Shares, Surcharge, TooMuchWork, Workshop};
use super::Policy;
use super::conditions::{Condition, Conditions, Node};
use crate::fragment::SHORT_HASH_BYTES;
use crate::number::as_number;
use crate::postorder::evaluate;
use crate::{Allowed, Flaw, Insane, KeyLengthError, Kind, Miniscript, ScriptContext};

/// The most that [`Policy::compile`] works: scripts compared.
const USUAL_WORK: usize = 50_000_000;

/// How far [`Policy::compile_with`] goes, and what it accepts.
///
/// ```
/// use bitcoin2050_miniscript::ScriptContext;
/// use bitcoin2050_miniscript::policy::{CompileError, CompileOptions, Policy};
///
/// let policy = Policy::parse("or(pk(alice),and(pk(bob),older(4320)))", |name| Some(name.to_owned()))?;
///
/// // A policy of a stranger must not keep the program busy.
/// let options = CompileOptions { work: 10, ..CompileOptions::default() };
/// let stopped = policy.compile_with(ScriptContext::WitnessV0, &options);
/// assert_eq!(stopped, Err(CompileError::TooMuchWork));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct CompileOptions<'keys, Key> {
    /// How many scripts may be compared: fifty million unless you say otherwise, which takes seconds. A policy of ten conditions needs a few
    /// thousand.
    pub work: usize,
    /// The flaws that are accepted, in the policy and in its script; none unless you say otherwise.
    pub allowed: Allowed,
    /// How many bytes each key is written in, for scripts from before segwit, where some keys take 65: as many as the usual ones unless you say
    /// otherwise.
    pub key_bytes: Option<&'keys dyn Fn(&Key) -> usize>,
}

impl<Key> Default for CompileOptions<'_, Key> {
    fn default() -> Self {
        CompileOptions {
            work: USUAL_WORK,
            allowed: Allowed::NOTHING,
            key_bytes: None,
        }
    }
}

impl<Key> fmt::Debug for CompileOptions<'_, Key> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CompileOptions")
            .field("work", &self.work)
            .field("allowed", &self.allowed)
            .finish_non_exhaustive()
    }
}

/// Why a policy has no script.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompileError {
    /// No money should be sent to the policy itself, whatever its script is.
    Insane(Insane),
    /// Every script that was found is larger than its context allows, or asks for more than a witness may hold.
    TooLarge,
    /// It is no policy for an output script of its own: nodes relay those of one key, or of three at most, and no others.
    NotRelayed,
    /// The policy asks for more work than allowed.
    TooMuchWork,
    /// A key is written in more or fewer bytes than this kind of script allows.
    KeyLength(KeyLengthError),
    /// The policy has no key that spends alone, and no other was given for the taproot output.
    NoInternalKey,
}

impl fmt::Display for CompileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompileError::Insane(insane) => insane.fmt(formatter),
            CompileError::TooLarge => {
                formatter.write_str("its script would be larger than allowed")
            }
            CompileError::NotRelayed => {
                formatter.write_str("nodes relay no script of its own that asks for this")
            }
            CompileError::TooMuchWork => {
                formatter.write_str("it takes more work to compile than allowed")
            }
            CompileError::KeyLength(error) => error.fmt(formatter),
            CompileError::NoInternalKey => {
                formatter.write_str("no key of it spends alone, and none is given for the output")
            }
        }
    }
}

impl core::error::Error for CompileError {}

impl From<Insane> for CompileError {
    fn from(insane: Insane) -> CompileError {
        CompileError::Insane(insane)
    }
}

impl From<KeyLengthError> for CompileError {
    fn from(error: KeyLengthError) -> CompileError {
        CompileError::KeyLength(error)
    }
}

impl From<TooMuchWork> for CompileError {
    fn from(TooMuchWork: TooMuchWork) -> CompileError {
        CompileError::TooMuchWork
    }
}

/// What a compilation goes by, from one task to the next.
struct Compilation<'policy, Key> {
    conditions: &'policy Conditions<Key>,
    context: ScriptContext,
    options: &'policy CompileOptions<'policy, Key>,
    /// The places in the policy of the keys that are written with both their coordinates.
    long_key_places: Vec<u32>,
    /// How many more scripts may be compared.
    work_left: usize,
}

impl<Key: Ord + Clone> Policy<Key> {
    /// The expression that costs the least to spend, on average, when each way is taken as often as the policy says.
    ///
    /// What is counted is the bytes of the script, and those of the witness that spends it. The same policy always gives the same expression, but
    /// another version of this crate may find a better one: keep the expression, not the policy, to find your money again.
    ///
    /// ```
    /// use bitcoin2050_miniscript::ScriptContext;
    /// use bitcoin2050_miniscript::policy::Policy;
    ///
    /// // Alice spends nearly always. Bob can, a month after the money came.
    /// let text = "or(99@pk(alice),1@and(pk(bob),older(4320)))";
    /// let policy = Policy::parse(text, |name| Some(name.to_owned()))?;
    ///
    /// let expression = policy.compile(ScriptContext::WitnessV0)?;
    /// assert_eq!(expression.to_string(), "or_d(pk(alice),and_v(v:pkh(bob),older(4320)))");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// Why there is none.
    pub fn compile(&self, context: ScriptContext) -> Result<Miniscript<Key>, CompileError> {
        self.compile_with(context, &CompileOptions::default())
    }

    /// The same, for as long as you allow and with the flaws that you accept. The work grows with the length of the policy, and a policy may come
    /// from a stranger.
    ///
    /// # Errors
    ///
    /// Why there is none; [`CompileError::TooMuchWork`] when none was found in time. When the cheapest script is larger than allowed and the work
    /// ends while a smaller one is looked for, the cheapest of those that were found is given.
    pub fn compile_with(
        &self,
        context: ScriptContext,
        options: &CompileOptions<'_, Key>,
    ) -> Result<Miniscript<Key>, CompileError> {
        let mut compilation = Compilation::new(self, context, options)?;
        let least_bytes: usize = self.conditions.nodes.iter().map(least_script_bytes).sum();
        if least_bytes > context.max_script_bytes() {
            return Err(CompileError::TooLarge);
        }
        let tasks = plan(&self.conditions);
        let is_relayed = context != ScriptContext::Bare || plan::is_a_few_keys(&tasks);
        if !is_relayed && !options.allowed.has(Flaw::NotRelayed) {
            return Err(CompileError::NotRelayed);
        }
        let (cheapest, _) = compilation.compile(&tasks)?;
        Ok(cheapest)
    }
}

impl<'policy, Key: Ord + Clone> Compilation<'policy, Key> {
    fn new(
        policy: &'policy Policy<Key>,
        context: ScriptContext,
        options: &'policy CompileOptions<'policy, Key>,
    ) -> Result<Compilation<'policy, Key>, CompileError> {
        policy.check_allowing(options.allowed)?;
        let conditions = &policy.conditions;
        let mut long_key_places = Vec::new();
        let mut position = 0;
        for (place, node) in conditions.nodes.iter().enumerate() {
            let length = conditions.key_of(node).zip(options.key_bytes);
            let Some(length) = length.map(|(key, key_bytes)| key_bytes(key)) else {
                continue;
            };
            if !context.allows_key_bytes(length) {
                return Err(KeyLengthError { position, length }.into());
            }
            if length != context.key_bytes() {
                long_key_places.push(as_number(place));
            }
            position += 1;
        }
        Ok(Compilation {
            conditions,
            context,
            options,
            long_key_places,
            work_left: options.work,
        })
    }

    fn count_work(&mut self, count: usize) -> Result<(), TooMuchWork> {
        self.work_left = self.work_left.checked_sub(count).ok_or(TooMuchWork)?;
        Ok(())
    }

    /// The cheapest expression that is within the limits, and what it costs.
    fn compile(&mut self, tasks: &[Task]) -> Result<Compiled<Key>, CompileError> {
        let cheapest = Pass::without_surcharge(CHEAPEST, self.context.max_script_bytes());
        let found = self.compile_at(tasks, &cheapest, f64::INFINITY)?;
        let mut best = found.cheapest;
        if !found.is_first_choice {
            self.compile_smaller(tasks, &mut best)?;
        }
        if best.is_none() {
            let balanced = Pass {
                manner: BALANCED,
                ..cheapest
            };
            best = self.compile_at(tasks, &balanced, f64::INFINITY)?.cheapest;
        }
        best.ok_or(CompileError::TooLarge)
    }

    /// Looks for a smaller script in each manner, and keeps in `best` the cheapest of all those that are small enough.
    fn compile_smaller(
        &mut self,
        tasks: &[Task],
        best: &mut Option<Compiled<Key>>,
    ) -> Result<(), CompileError> {
        for manner in SMALLER {
            match self.search(tasks, manner, best) {
                Ok(()) => {}
                // The work that was left went into looking for a cheaper script: the one that is known stays.
                Err(CompileError::TooMuchWork) if best.is_some() => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// What a pass gives: every script of the whole policy that may be the best is made, then the ones that matter are written, as long as they
    /// cost less than `known_cost`.
    fn compile_at(
        &mut self,
        tasks: &[Task],
        pass: &Pass,
        known_cost: f64,
    ) -> Result<Found<Key>, CompileError> {
        let order = Order {
            context: self.context,
            manner: pass.manner,
            surcharge: pass.surcharge,
            max_script_bytes: pass.max_script_bytes,
            are_large_wholes_seen: pass.are_large_wholes_seen,
            place_count: as_number(self.conditions.nodes.len()),
            long_key_places: &self.long_key_places,
            may_be_malleable: self.options.allowed.has(Flaw::Malleable),
        };
        let mut workshop = Workshop::new(order, self.work_left);
        let found = self.find(&mut workshop, tasks, pass.surcharge, known_cost);
        self.work_left = workshop.work_left();
        found
    }

    fn find(
        &self,
        workshop: &mut Workshop<'_>,
        tasks: &[Task],
        surcharge: Surcharge,
        known_cost: f64,
    ) -> Result<Found<Key>, CompileError> {
        let made = make_all(workshop, tasks)?;
        let whole = made
            .iter()
            .flat_map(|made| made.frontier.having(kind!("B")));
        let mut candidates: Vec<&Candidate> = whole.collect();
        candidates.sort_by(|first, second| first.cost.total_cmp(&second.cost));
        let mut found = Found {
            cheapest: None,
            is_first_choice: false,
            lightest: Lightest::of_each_outline(workshop, &candidates, surcharge),
        };
        // A dearer one at this price may be small enough, and cost less to spend.
        let price = surcharge.price;
        candidates.sort_by(|first, second| {
            let costs = (first.cost_alone(price), second.cost_alone(price));
            costs.0.total_cmp(&costs.1)
        });
        let mut is_one_too_large = false;
        for candidate in candidates {
            let cost = candidate.cost_alone(price);
            if cost >= known_cost {
                break;
            }
            match self.write_whole(workshop, tasks, candidate)? {
                Err(NotTaken::Refused) => {}
                Err(NotTaken::TooLarge) => is_one_too_large = true,
                Ok(expression) => {
                    found.cheapest = Some((expression, cost));
                    found.is_first_choice = !is_one_too_large;
                    break;
                }
            }
        }
        Ok(found)
    }

    /// The expression of a candidate for the whole policy, if it is one that may be used.
    fn write_whole(
        &self,
        workshop: &mut Workshop<'_>,
        tasks: &[Task],
        candidate: &Candidate,
    ) -> Result<Result<Miniscript<Key>, NotTaken>, CompileError> {
        workshop.count_work(tasks.len())?;
        let Some(written) = written::write(workshop, self.conditions, candidate.recipe) else {
            return Ok(Err(NotTaken::Refused));
        };
        let measured = match self.options.key_bytes {
            Some(key_bytes) => written.with_key_lengths(key_bytes)?,
            None => written,
        };
        Ok(match measured.check_allowing(self.options.allowed) {
            Ok(()) => Ok(measured),
            Err(insane) if insane.flaw == Flaw::TooCostly => Err(NotTaken::TooLarge),
            Err(_) => Err(NotTaken::Refused),
        })
    }
}

/// One way through the policy.
struct Pass {
    manner: Manner,
    surcharge: Surcharge,
    /// Larger scripts are left aside on the way.
    max_script_bytes: usize,
    /// But for those of the whole policy, if this says so.
    are_large_wholes_seen: bool,
}

impl Pass {
    fn without_surcharge(manner: Manner, max_script_bytes: usize) -> Pass {
        Pass {
            manner,
            surcharge: Surcharge::NONE,
            max_script_bytes,
            are_large_wholes_seen: false,
        }
    }
}

/// How the cheapest script of all is looked for.
const CHEAPEST: Manner = Manner {
    thrift: Thrift::Cost,
    shares: Shares::Even,
    branches: BranchOrder::ByChance,
    max_prices: 0,
};
/// How a script is looked for when the witness of every other one has too many elements.
const BALANCED: Manner = Manner {
    branches: BranchOrder::Balanced,
    ..CHEAPEST
};
/// The prices that are tried in the manners that find the cheapest script most often: few policies need as many.
const USUAL_PRICES: usize = 10;
/// The same in the last manner, which seldom finds a cheaper one: the first prices tell whether it does.
const FEW_PRICES: usize = 3;
/// How a smaller script than the cheapest is looked for. None of the three is the best for every policy.
const SMALLER: [Manner; 3] = [
    Manner {
        thrift: Thrift::CostOfEachType,
        max_prices: USUAL_PRICES,
        ..CHEAPEST
    },
    Manner {
        thrift: Thrift::CostAndSize,
        shares: Shares::MoreForTheFirst,
        max_prices: USUAL_PRICES,
        ..CHEAPEST
    },
    Manner {
        thrift: Thrift::CostAndSize,
        shares: Shares::MoreForTheLast,
        max_prices: FEW_PRICES,
        ..CHEAPEST
    },
];

/// What a pass gives.
struct Found<Key> {
    /// The cheapest expression that is within the limits, and what it costs without the surcharge.
    cheapest: Option<Compiled<Key>>,
    /// Whether it is the cheapest of all, those that are too large included.
    is_first_choice: bool,
    lightest: Vec<Lightest>,
}

/// Why a candidate for the whole policy is not taken once it is written.
enum NotTaken {
    /// It is larger than its context allows, or asks for more than a witness may hold.
    TooLarge,
    /// It has another flaw that is not allowed.
    Refused,
}

/// An expression, and what it costs to spend on average.
type Compiled<Key> = (Miniscript<Key>, f64);

/// Keeps `found` in the place of `best` when it costs less.
fn keep_the_cheaper<Key>(best: &mut Option<Compiled<Key>>, found: Option<Compiled<Key>>) {
    let Some(found) = found else {
        return;
    };
    if best.as_ref().is_none_or(|best| found.1 < best.1) {
        *best = Some(found);
    }
}

/// The fewest bytes that a condition takes in a script: a key by its hash, for what is not a hash itself.
fn least_script_bytes(node: &Node) -> usize {
    if node.condition == Condition::Key {
        return 1 + SHORT_HASH_BYTES;
    }
    let is_a_lock = matches!(node.condition, Condition::After | Condition::Older);
    if is_a_lock {
        2
    } else {
        node.condition.hash_bytes()
    }
}

/// The scripts of the last task, which is the whole policy.
fn make_all(workshop: &mut Workshop<'_>, tasks: &[Task]) -> Result<Option<Made>, TooMuchWork> {
    let mut stopped = Ok(());
    let whole = evaluate(tasks, |_, task, parts: &[Made]| {
        match joints::make(workshop, task, parts) {
            Ok(made) => Some(made),
            Err(too_much) => {
                stopped = Err(too_much);
                None
            }
        }
    });
    stopped.map(|()| whole)
}
