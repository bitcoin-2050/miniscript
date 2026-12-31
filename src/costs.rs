// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What it costs at most to spend an expression.
//!
//! What one part costs is added to what the next one costs, and of two ways the dearer counts. Only the ways that a stranger cannot change
//! are looked at.

use alloc::vec::Vec;
use core::ops::{Add, BitOr};

use crate::context::SECOND_COORDINATE_BYTES;
use crate::fragment::Shape;
use crate::thresh::{dearest_choice, dearest_run};
use crate::to_script::PREIMAGE_BYTES;
use crate::tree::{Known, Node};
use crate::{Fragment, Kind, Miniscript, ScriptContext};

/// What it costs at most to spend an expression, by a way that nobody but its signers can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Costs {
    /// The operations, as the limit of 201 of a witness script counts them.
    pub operations: u32,
    /// The elements of the witness, without the script.
    pub witness_elements: u32,
    /// The bytes of these elements and of their lengths.
    pub witness_bytes: u32,
    /// The elements that the stack holds when it is at its highest.
    pub stack_elements: u32,
}

#[cfg(test)]
std::thread_local! {
    /// How many times this thread worked out the costs of an expression from each of its parts.
    static WORKED_OUT: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// The most of something over every way there is, `None` when there is no way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Most(pub(crate) Option<i64>);

/// Both.
impl Add for Most {
    type Output = Most;

    fn add(self, other: Most) -> Most {
        Most(self.0.zip(other.0).map(|(first, second)| first + second))
    }
}

/// One or the other.
impl BitOr for Most {
    type Output = Most;

    fn bitor(self, other: Most) -> Most {
        // `None` is below everything.
        Most(self.0.max(other.0))
    }
}

/// What a run does to the stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Effect {
    /// How many elements fewer there are at its end than at its start.
    pub(crate) taken: i64,
    /// How many more there are at the highest than at its end.
    pub(crate) highest: i64,
}

/// The most of both over every run there is, `None` when there is no run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Runs(pub(crate) Option<Effect>);

/// The first one, then the other.
impl Add for Runs {
    type Output = Runs;

    fn add(self, other: Runs) -> Runs {
        Runs(self.0.zip(other.0).map(|(first, second)| Effect {
            taken: first.taken + second.taken,
            highest: second.highest.max(second.taken + first.highest),
        }))
    }
}

/// One or the other.
impl BitOr for Runs {
    type Output = Runs;

    fn bitor(self, other: Runs) -> Runs {
        let (Some(first), Some(second)) = (self.0, other.0) else {
            return Runs(self.0.or(other.0));
        };
        Runs(Some(Effect {
            taken: first.taken.max(second.taken),
            highest: first.highest.max(second.highest),
        }))
    }
}

/// All that a run costs, but for the operations that count wherever the script goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Price {
    /// The keys of the `multi` that run: each counts as an operation.
    pub(crate) checked_keys: Most,
    pub(crate) witness_bytes: Most,
    pub(crate) stack: Runs,
}

impl Add for Price {
    type Output = Price;

    fn add(self, other: Price) -> Price {
        Price {
            checked_keys: self.checked_keys + other.checked_keys,
            witness_bytes: self.witness_bytes + other.witness_bytes,
            stack: self.stack + other.stack,
        }
    }
}

impl BitOr for Price {
    type Output = Price;

    fn bitor(self, other: Price) -> Price {
        Price {
            checked_keys: self.checked_keys | other.checked_keys,
            witness_bytes: self.witness_bytes | other.witness_bytes,
            stack: self.stack | other.stack,
        }
    }
}

impl Price {
    const IMPOSSIBLE: Price = Price {
        checked_keys: Most(None),
        witness_bytes: Most(None),
        stack: Runs(None),
    };

    /// An operation that takes `taken` elements more than it leaves, and never holds more than it takes.
    const fn operation(taken: i64) -> Price {
        let highest = if taken > 0 { taken } else { 0 };
        Price {
            checked_keys: Most(Some(0)),
            witness_bytes: Most(Some(0)),
            stack: Runs(Some(Effect { taken, highest })),
        }
    }

    /// Elements that the witness must have, with the byte of length of each.
    fn witness(bytes: usize) -> Price {
        Price {
            witness_bytes: Most(i64::try_from(bytes).ok()),
            ..NOTHING
        }
    }
}

const NOTHING: Price = Price::operation(0);
/// A key, a number or a hash of the script, or a copy of the top of the stack.
const PUSH: Price = Price::operation(-1);
/// `OP_IF`, `OP_NOTIF`.
const BRANCH: Price = Price::operation(1);
/// An operation that makes one element of two.
const JOIN: Price = Price::operation(1);
/// `OP_VERIFY`, or the operation that it is part of.
const VERIFY: Price = Price::operation(1);
/// `OP_EQUALVERIFY`.
const EQUAL_VERIFY: Price = Price::operation(2);

/// What one part of an expression costs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PartCosts {
    kind: Kind,
    /// The operations that count wherever the script goes.
    operations: i64,
    pub(crate) satisfied: Price,
    pub(crate) dissatisfied: Price,
}

impl AsRef<PartCosts> for PartCosts {
    fn as_ref(&self) -> &PartCosts {
        self
    }
}

impl PartCosts {
    /// What a part of this `kind` and this `shape` costs, from what the parts directly below it do.
    pub(crate) fn of_parts<Part: AsRef<PartCosts>>(
        kind: Kind,
        shape: &Shape,
        parts: &[Part],
    ) -> PartCosts {
        let below: i64 = parts.iter().map(|part| part.as_ref().operations).sum();
        let is_verified_apart = parts.iter().any(|part| part.as_ref().kind.has(kind!("x")));
        let own_operations = shape.own_operations(is_verified_apart);
        let (satisfied, dissatisfied) = prices(shape, parts);
        PartCosts {
            kind,
            operations: below + i64::try_from(own_operations).unwrap_or(i64::MAX),
            satisfied,
            dissatisfied,
        }
    }

    /// What it costs to satisfy it; `None` when no way satisfies it.
    pub(crate) fn to_satisfy(self) -> Option<Costs> {
        let run = self.satisfied.stack.0?;
        // Every type but `V` leaves an element.
        let left = i64::from(!self.kind.has(kind!("V")));
        let count = |count: i64| u32::try_from(count).unwrap_or(u32::MAX);
        Some(Costs {
            operations: count(self.operations + self.satisfied.checked_keys.0?),
            witness_elements: count(run.taken + left),
            witness_bytes: count(self.satisfied.witness_bytes.0?),
            stack_elements: count(run.highest + left),
        })
    }
}

impl Shape {
    /// The operations that the fragment adds and that count wherever the script goes: all but those that push.
    pub(crate) fn own_operations(&self, is_verified_apart: bool) -> usize {
        match self.fragment {
            Fragment::False | Fragment::True | Fragment::Key | Fragment::AndV => 0,
            Fragment::Verify => usize::from(is_verified_apart),
            Fragment::Older
            | Fragment::After
            | Fragment::Multi
            | Fragment::Swap
            | Fragment::Check
            | Fragment::ZeroNotEqual
            | Fragment::AndB
            | Fragment::OrB => 1,
            Fragment::Alt | Fragment::OrC => 2,
            Fragment::KeyHash
            | Fragment::DupIf
            | Fragment::OrD
            | Fragment::OrI
            | Fragment::AndOr => 3,
            Fragment::Sha256
            | Fragment::Hash256
            | Fragment::Ripemd160
            | Fragment::Hash160
            | Fragment::NonZero => 4,
            Fragment::MultiA => self.count + 1,
            Fragment::Thresh => self.count,
        }
    }
}

/// The price to satisfy a fragment that is made of no other, and the one to dissatisfy it.
fn prices_alone(shape: &Shape) -> (Price, Price) {
    let context = shape.context;
    let empty = Price::witness(1);
    match shape.fragment {
        Fragment::False => (Price::IMPOSSIBLE, PUSH),
        Fragment::True | Fragment::Older | Fragment::After => (PUSH, Price::IMPOSSIBLE),
        Fragment::Sha256 | Fragment::Hash256 | Fragment::Ripemd160 | Fragment::Hash160 => {
            let is_right_size = PUSH + PUSH + EQUAL_VERIFY;
            let shown = Price::witness(1 + PREIMAGE_BYTES);
            (shown + is_right_size + PUSH + JOIN, Price::IMPOSSIBLE)
        }
        Fragment::Key => (signatures(1, context) + PUSH, empty + PUSH),
        Fragment::KeyHash => {
            let key_bytes = context.key_bytes() + shape.long_key_count * SECOND_COORDINATE_BYTES;
            let shown = Price::witness(1 + key_bytes) + PUSH + PUSH + EQUAL_VERIFY;
            (signatures(1, context) + shown, empty + shown)
        }
        Fragment::Multi => multi(shape),
        Fragment::MultiA => multi_a(shape),
        Fragment::Alt
        | Fragment::Swap
        | Fragment::Check
        | Fragment::DupIf
        | Fragment::Verify
        | Fragment::NonZero
        | Fragment::ZeroNotEqual
        | Fragment::AndV
        | Fragment::AndB
        | Fragment::OrB
        | Fragment::OrC
        | Fragment::OrD
        | Fragment::OrI
        | Fragment::AndOr
        | Fragment::Thresh => (Price::IMPOSSIBLE, Price::IMPOSSIBLE),
    }
}

/// The bytes that the witness of a fragment made of no other takes when it is satisfied, and when it is not; `None` when it cannot be.
#[cfg(feature = "policy")]
pub(crate) fn witness_bytes_alone(shape: &Shape) -> (Option<i64>, Option<i64>) {
    let (satisfied, dissatisfied) = prices_alone(shape);
    (satisfied.witness_bytes.0, dissatisfied.witness_bytes.0)
}

/// The price to satisfy a part, and the one to dissatisfy it.
fn prices<Part: AsRef<PartCosts>>(shape: &Shape, parts: &[Part]) -> (Price, Price) {
    let part = |place: usize| {
        let there = parts.get(place).map(AsRef::as_ref);
        there.map_or((Price::IMPOSSIBLE, Price::IMPOSSIBLE), |part| {
            (part.satisfied, part.dissatisfied)
        })
    };
    let (first_yes, first_no) = part(0);
    let (second_yes, second_no) = part(1);
    let (third_yes, third_no) = part(2);
    let one = Price::witness(shape.context.first_branch_bytes());
    let empty = Price::witness(1);
    match shape.fragment {
        Fragment::False
        | Fragment::True
        | Fragment::Older
        | Fragment::After
        | Fragment::Sha256
        | Fragment::Hash256
        | Fragment::Ripemd160
        | Fragment::Hash160
        | Fragment::Key
        | Fragment::KeyHash
        | Fragment::Multi
        | Fragment::MultiA => prices_alone(shape),
        Fragment::Alt | Fragment::Swap | Fragment::ZeroNotEqual => (first_yes, first_no),
        Fragment::Check => (first_yes + JOIN, first_no + JOIN),
        Fragment::DupIf => (one + PUSH + BRANCH + first_yes, empty + PUSH + BRANCH),
        Fragment::Verify => (first_yes + VERIFY, Price::IMPOSSIBLE),
        Fragment::NonZero => (PUSH + BRANCH + first_yes, empty + PUSH + BRANCH),
        Fragment::AndV => (first_yes + second_yes, Price::IMPOSSIBLE),
        Fragment::AndB => (first_yes + second_yes + JOIN, first_no + second_no + JOIN),
        Fragment::OrB => {
            let either = (first_yes + second_no) | (first_no + second_yes);
            (either + JOIN, first_no + second_no + JOIN)
        }
        Fragment::OrC => {
            let either = (first_yes + BRANCH) | (first_no + BRANCH + second_yes);
            (either, Price::IMPOSSIBLE)
        }
        Fragment::OrD => {
            let either = (first_yes + PUSH + BRANCH) | (first_no + BRANCH + second_yes);
            (either, first_no + BRANCH + second_no)
        }
        Fragment::OrI => (
            (one + BRANCH + first_yes) | (empty + BRANCH + second_yes),
            (one + BRANCH + first_no) | (empty + BRANCH + second_no),
        ),
        Fragment::AndOr => {
            let either = (first_yes + BRANCH + second_yes) | (first_no + BRANCH + third_yes);
            (either, first_no + BRANCH + third_no)
        }
        Fragment::Thresh => thresh(parts, shape.number as usize),
    }
}

/// The largest signatures there are, their types and their lengths included.
fn signatures(count: usize, context: ScriptContext) -> Price {
    Price::witness(count * (1 + context.signature_bytes()))
}

fn effect(taken: usize, highest: usize) -> Runs {
    let count = |count: usize| i64::try_from(count).unwrap_or(i64::MAX);
    Runs(Some(Effect {
        taken: count(taken),
        highest: count(highest),
    }))
}

/// It finds an element that nothing reads and the signatures, puts the keys and two numbers above them, and leaves one element.
fn multi(shape: &Shape) -> (Price, Price) {
    let (needed, key_count) = (shape.number as usize, shape.count);
    let run = Price {
        checked_keys: Most(i64::try_from(key_count).ok()),
        witness_bytes: Most(Some(1)),
        stack: effect(needed, needed + key_count + 2),
    };
    let signed = signatures(needed, shape.context);
    (
        Price {
            witness_bytes: run.witness_bytes + signed.witness_bytes,
            ..run
        },
        Price {
            witness_bytes: run.witness_bytes + Price::witness(needed).witness_bytes,
            ..run
        },
    )
}

/// It finds an element for each key, signed or not, puts one key at a time above them, and leaves one element.
fn multi_a(shape: &Shape) -> (Price, Price) {
    let (needed, key_count) = (shape.number as usize, shape.count);
    let unsigned_count = key_count.saturating_sub(needed);
    let stack = effect(key_count.saturating_sub(1), key_count);
    let signed = Price::witness(unsigned_count) + signatures(needed, shape.context);
    let unsigned = Price::witness(key_count);
    (Price { stack, ..signed }, Price { stack, ..unsigned })
}

fn thresh<Part: AsRef<PartCosts>>(parts: &[Part], threshold: usize) -> (Price, Price) {
    let price = |satisfied_count: usize| {
        let choice = |measured: fn(&Price) -> Most| {
            let ways = parts.iter().map(AsRef::as_ref);
            let ways = ways.map(|part| (measured(&part.satisfied), measured(&part.dissatisfied)));
            dearest_choice(ways, satisfied_count)
        };
        let runs: Vec<(Runs, Runs)> = parts
            .iter()
            .map(AsRef::as_ref)
            .map(|part| (part.satisfied.stack, part.dissatisfied.stack))
            .collect();
        Price {
            checked_keys: choice(|price| price.checked_keys),
            witness_bytes: choice(|price| price.witness_bytes),
            stack: dearest_run(&runs, satisfied_count) + PUSH.stack + JOIN.stack,
        }
    };
    (price(threshold), price(0))
}

impl<Key> Miniscript<Key> {
    /// What it costs at most to spend the expression, `None` when nobody can without leaving to others the choice of the witness. It was
    /// worked out when the expression was made: asking costs nothing.
    #[must_use]
    pub fn costs(&self) -> Option<Costs> {
        if !self.kind().is_valid() {
            return None;
        }
        self.known?.costs.to_satisfy()
    }

    /// What is known of the whole expression, worked out again from each of its parts.
    pub(crate) fn known_of_every_part(&self) -> Option<Known> {
        #[cfg(test)]
        WORKED_OUT.set(WORKED_OUT.get() + 1);
        let known_of = |_, node: &Node, parts: &[Known]| {
            let shape = self.shape_of(node);
            Some(Known::of_parts(
                node.kind,
                &shape,
                node.script_bytes(),
                parts,
            ))
        };
        self.evaluate(known_of)
    }
}

#[cfg(test)]
mod tests {
    use std::string::{String, ToString};
    use std::vec::Vec;

    use super::*;

    /// A key written whole, as scripts before segwit may have them.
    const LONG_KEY_BYTES: usize = 65;
    const SHORT_KEY_BYTES: usize = 33;

    const EXPRESSIONS: [&str; 6] = [
        "pk(A)",
        "or_d(pk(A),and_v(v:pkh(B),older(4320)))",
        "andor(multi(2,A,B,C),or_i(and_v(v:pkh(D),older(1008)),pk(E)),and_v(v:multi(2,F,G),after(900000)))",
        "thresh(2,pk(A),s:pk(B),sln:older(144))",
        "and_v(v:sha256(0000000000000000000000000000000000000000000000000000000000000001),pkh(A))",
        "thresh(3,pkh(A),s:pk(B),s:pk(C),a:pkh(D))",
    ];

    fn read(text: &str) -> Miniscript<String> {
        let read_key = |key: &str| Some(key.to_string());
        Miniscript::parse_unchecked(text, ScriptContext::Legacy, read_key).unwrap()
    }

    /// Every other key is written whole.
    fn with_long_keys(expression: Miniscript<String>) -> Miniscript<String> {
        let length_of = |key: &String| {
            if key.as_str() < "C" {
                LONG_KEY_BYTES
            } else {
                SHORT_KEY_BYTES
            }
        };
        expression.with_key_lengths(length_of).unwrap()
    }

    #[test]
    fn passing_what_spending_costs_is_known_when_the_expression_is_made() {
        let costs = read("or_d(pk(A),and_v(v:pkh(B),older(4320)))")
            .costs()
            .unwrap();

        assert_eq!(costs.operations, 9);
        assert_eq!(costs.witness_elements, 3);
    }

    #[test]
    fn breaking_an_expression_whose_parts_do_not_fit_has_no_costs() {
        let misfit = read("and_v(pk(A),pk(B))");

        assert!(misfit.known.is_some());
        assert_eq!(misfit.costs(), None);
    }

    #[test]
    fn neutral_what_is_kept_is_what_every_part_gives_again() {
        for text in EXPRESSIONS {
            let made = read(text);
            assert_eq!(made.known, made.known_of_every_part(), "{text}");
            let longer = with_long_keys(made.clone());
            assert_eq!(longer.known, longer.known_of_every_part(), "{text}");
            let with_other_keys = longer.map_keys(String::len);
            assert_eq!(with_other_keys.known, longer.known, "{text}");
        }
    }

    #[test]
    fn inverse_a_key_written_whole_costs_its_bytes_more_and_back() {
        let short = read("pkh(A)");
        let long = with_long_keys(short.clone());
        let back = long.clone().with_key_lengths(|_| SHORT_KEY_BYTES).unwrap();
        let bytes_of = |expression: &Miniscript<String>| expression.costs().unwrap().witness_bytes;

        let added = u32::try_from(LONG_KEY_BYTES - SHORT_KEY_BYTES).unwrap();
        assert_eq!(bytes_of(&long), bytes_of(&short) + added);
        assert_eq!(bytes_of(&back), bytes_of(&short));
    }

    /// Reading works the costs out part by part as it goes; asking for them a thousand times looks at no part again.
    #[test]
    fn derived_asking_what_spending_costs_works_nothing_out() {
        const TIMES: usize = 1_000;
        let before = WORKED_OUT.get();
        let made: Vec<Miniscript<String>> = EXPRESSIONS.into_iter().map(read).collect();

        for expression in &made {
            for _ in 0..TIMES {
                assert!(expression.costs().is_some());
            }
        }
        assert_eq!(WORKED_OUT.get(), before);
    }
}
