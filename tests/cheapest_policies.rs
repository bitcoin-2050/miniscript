// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Every expression that there is over three conditions, and among those that ask for the same thing as a policy, the cheapest: that is the one
//! that the compiler finds.

#![cfg(feature = "policy")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

#[path = "support/policies.rs"]
mod policies;
mod support;

use std::collections::BTreeMap;

use bitcoin2050_miniscript::policy::{Condition, PolicyPart};
use bitcoin2050_miniscript::{Fragment, Miniscript, ScriptContext};
use policies::{Way, mean_cost, read_policy, ways, with_bytes};
use support::{CONTEXTS, key_named};

/// Three conditions, each one there or not.
const SHOWN_COUNT: usize = 8;
/// The bytes of a witness for each choice of what is shown, `None` where there is none.
type Witnesses = [Option<u32>; SHOWN_COUNT];

/// An expression, with what its witnesses weigh.
#[derive(Clone)]
struct Known {
    expression: Miniscript<String>,
    /// The conditions that it asks for, one bit for each.
    conditions: usize,
    satisfied: Witnesses,
    unsatisfied: Witnesses,
}

/// The best expressions found for each set of conditions.
type Catalogue = BTreeMap<usize, Vec<Known>>;

fn both(first: Witnesses, second: Witnesses) -> Witnesses {
    std::array::from_fn(|shown| Some(first[shown]? + second[shown]?))
}

fn either(first: Witnesses, second: Witnesses) -> Witnesses {
    std::array::from_fn(|shown| match (first[shown], second[shown]) {
        (Some(first), Some(second)) => Some(first.min(second)),
        (first, second) => first.or(second),
    })
}

fn with(added: u32, witnesses: Witnesses) -> Witnesses {
    witnesses.map(|bytes| Some(bytes? + added))
}

const NEVER: Witnesses = [None; SHOWN_COUNT];
const FREE: Witnesses = [Some(0); SHOWN_COUNT];

/// What a fragment does with the witnesses of its parts, `ONE` and `ZERO` being the elements that name a branch.
fn witnesses(fragment: Fragment, parts: &[&Known]) -> (Witnesses, Witnesses) {
    const ONE: u32 = 2;
    const ZERO: u32 = 1;
    let met = |place: usize| parts[place].satisfied;
    let not = |place: usize| parts[place].unsatisfied;
    match fragment {
        Fragment::Verify => (met(0), NEVER),
        Fragment::DupIf => (with(ONE, met(0)), with(ZERO, FREE)),
        Fragment::NonZero => (met(0), with(ZERO, FREE)),
        Fragment::AndV => (both(met(0), met(1)), NEVER),
        Fragment::AndB => (both(met(0), met(1)), both(not(0), not(1))),
        Fragment::OrB => {
            let one = either(both(met(0), not(1)), both(not(0), met(1)));
            (one, both(not(0), not(1)))
        }
        Fragment::OrC | Fragment::OrD => {
            (either(met(0), both(not(0), met(1))), both(not(0), not(1)))
        }
        Fragment::OrI => (
            either(with(ONE, met(0)), with(ZERO, met(1))),
            either(with(ONE, not(0)), with(ZERO, not(1))),
        ),
        Fragment::AndOr => (
            either(both(met(0), met(1)), both(not(0), met(2))),
            both(not(0), not(2)),
        ),
        Fragment::Alt | Fragment::Swap | Fragment::Check | Fragment::ZeroNotEqual => {
            (met(0), not(0))
        }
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
        | Fragment::Thresh => panic!("{fragment:?} is over no part, or over a list"),
    }
}

impl Known {
    fn joined(fragment: Fragment, parts: &[&Known]) -> Option<Known> {
        let expressions = parts.iter().map(|part| part.expression.clone());
        let expression = Miniscript::combine(fragment, expressions.collect()).ok()?;
        let (satisfied, unsatisfied) = witnesses(fragment, parts);
        Some(Known {
            expression,
            conditions: parts.iter().map(|part| part.conditions).sum(),
            satisfied,
            unsatisfied,
        })
        .filter(|known| known.expression.kind().has_letter('m'))
    }

    /// `needed` of `parts`, exactly.
    fn threshold(needed: usize, parts: &[&Known]) -> Option<Known> {
        let expressions = parts.iter().map(|part| part.expression.clone());
        let expression =
            Miniscript::thresh(u32::try_from(needed).unwrap(), expressions.collect()).ok()?;
        let mut satisfied = NEVER;
        for chosen in 0..1_usize << parts.len() {
            if chosen.count_ones() as usize != needed {
                continue;
            }
            let way = parts.iter().enumerate().fold(FREE, |sum, (place, part)| {
                let is_chosen = chosen >> place & 1 == 1;
                both(
                    sum,
                    if is_chosen {
                        part.satisfied
                    } else {
                        part.unsatisfied
                    },
                )
            });
            satisfied = either(satisfied, way);
        }
        Some(Known {
            expression,
            conditions: parts.iter().map(|part| part.conditions).sum(),
            satisfied,
            unsatisfied: parts
                .iter()
                .fold(FREE, |sum, part| both(sum, part.unsatisfied)),
        })
        .filter(|known| known.expression.kind().has_letter('m'))
    }

    /// Whether it does all that `other` does, at no higher price whatever is shown.
    fn is_as_good_as(&self, other: &Known) -> bool {
        let is_no_dearer = |own: Witnesses, others: Witnesses| {
            let mut pairs = own.into_iter().zip(others);
            pairs.all(|pair| match pair {
                (Some(own_bytes), Some(other_bytes)) => own_bytes <= other_bytes,
                (own_bytes, other_bytes) => own_bytes.is_none() == other_bytes.is_none(),
            })
        };
        self.expression.kind() == other.expression.kind()
            && self.expression.script_bytes() <= other.expression.script_bytes()
            && is_no_dearer(self.satisfied, other.satisfied)
            && is_no_dearer(self.unsatisfied, other.unsatisfied)
    }
}

const WRAPPERS: [Fragment; 7] = [
    Fragment::Alt,
    Fragment::Swap,
    Fragment::Check,
    Fragment::DupIf,
    Fragment::Verify,
    Fragment::NonZero,
    Fragment::ZeroNotEqual,
];
const PAIRS: [Fragment; 6] = [
    Fragment::AndV,
    Fragment::AndB,
    Fragment::OrB,
    Fragment::OrC,
    Fragment::OrD,
    Fragment::OrI,
];
/// How many wrappers there may be one over the other: with more, nothing changes any more.
const MAX_WRAPPERS: usize = 6;

/// Adds an expression, unless one that is known already is as good.
fn add(catalogue: &mut Catalogue, known: Known) -> bool {
    let same = catalogue.entry(known.conditions).or_default();
    if same.iter().any(|other| other.is_as_good_as(&known)) {
        return false;
    }
    same.retain(|other| !known.is_as_good_as(other));
    same.push(known);
    true
}

fn constants(context: ScriptContext) -> [Known; 2] {
    let known = |expression, satisfied, unsatisfied| Known {
        expression,
        conditions: 0,
        satisfied,
        unsatisfied,
    };
    [
        known(Miniscript::zero(context), NEVER, FREE),
        known(Miniscript::one(context), FREE, NEVER),
    ]
}

/// Every wrapper over what the catalogue has for these conditions, again and again. `0` and `1` make wrappers of `or_i` and `and_v`.
fn wrap(catalogue: &mut Catalogue, conditions: usize, context: ScriptContext) {
    let [zero, one] = constants(context);
    for _ in 0..MAX_WRAPPERS {
        let mut is_changed = false;
        for known in catalogue.get(&conditions).cloned().unwrap_or_default() {
            let mut made: Vec<Option<Known>> = WRAPPERS
                .iter()
                .map(|wrapper| Known::joined(*wrapper, &[&known]))
                .collect();
            for constant in [&zero, &one] {
                for pair in PAIRS {
                    made.push(Known::joined(pair, &[&known, constant]));
                    made.push(Known::joined(pair, &[constant, &known]));
                }
            }
            for wrapped in made.into_iter().flatten() {
                is_changed |= add(catalogue, wrapped);
            }
        }
        if !is_changed {
            return;
        }
    }
}

/// One of the three conditions.
#[derive(Clone, Copy, PartialEq)]
enum Asked {
    Key(&'static str),
    Older(u32),
    Secret,
}

const HASH: [u8; 32] = [7; 32];

impl Asked {
    fn text(self) -> String {
        match self {
            Asked::Key(name) => format!("pk({name})"),
            Asked::Older(lock) => format!("older({lock})"),
            Asked::Secret => format!("sha256({})", "07".repeat(32)),
        }
    }

    /// Its fragments, with their witnesses for each choice of what is shown: this one is the bit `place`.
    fn known(self, place: usize, context: ScriptContext) -> Vec<Known> {
        let signature = u32::try_from(1 + context.signature_bytes()).unwrap();
        let key = u32::try_from(1 + context.key_bytes()).unwrap();
        let when_shown = |bytes: u32| -> Witnesses {
            std::array::from_fn(|shown| (shown >> place & 1 == 1).then_some(bytes))
        };
        let known = |expression, satisfied, unsatisfied| Known {
            expression,
            conditions: 1 << place,
            satisfied: when_shown(satisfied),
            unsatisfied,
        };
        match self {
            Asked::Key(name) => {
                let name = name.to_owned();
                let shown = Miniscript::pk_k(context, name.clone());
                let hidden = Miniscript::pk_h(context, name);
                vec![
                    known(shown, signature, with(1, FREE)),
                    known(hidden, signature + key, with(1 + key, FREE)),
                ]
            }
            Asked::Older(lock) => {
                vec![known(Miniscript::older(context, lock).unwrap(), 0, NEVER)]
            }
            Asked::Secret => {
                // Any other 32 bytes: never used, since others could change them.
                vec![known(
                    Miniscript::sha256(context, &HASH),
                    33,
                    with(33, FREE),
                )]
            }
        }
    }
}

/// Several keys in one fragment.
fn add_multi(catalogue: &mut Catalogue, asked: &[Asked], context: ScriptContext) {
    for conditions in 1..1_usize << asked.len() {
        let places = (0..asked.len()).filter(|place| conditions >> place & 1 == 1);
        let names: Vec<Option<String>> = places
            .map(|place| match asked[place] {
                Asked::Key(name) => Some(name.to_owned()),
                Asked::Older(_) | Asked::Secret => None,
            })
            .collect();
        let Some(names) = names.into_iter().collect::<Option<Vec<String>>>() else {
            continue;
        };
        for needed in 1..=names.len() {
            let is_a_leaf = context == ScriptContext::Tapscript;
            let count = u32::try_from(names.len()).unwrap();
            let signed = u32::try_from(needed * (1 + context.signature_bytes())).unwrap();
            let needed_count = u32::try_from(needed).unwrap();
            let (unsigned, others) = if is_a_leaf {
                (count, count - needed_count)
            } else {
                (1 + needed_count, 1)
            };
            let satisfied: Witnesses = std::array::from_fn(|shown| {
                let signers = (shown & conditions).count_ones() as usize;
                (signers >= needed).then_some(signed + others)
            });
            let expression = Miniscript::multi(context, needed_count, names.clone()).unwrap();
            add(
                catalogue,
                Known {
                    expression,
                    conditions,
                    satisfied,
                    unsatisfied: with(unsigned, FREE),
                },
            );
        }
    }
}

/// The best expressions over each part of these conditions.
fn catalogue_of(asked: &[Asked], context: ScriptContext) -> Catalogue {
    let mut catalogue = Catalogue::new();
    for (place, one) in asked.iter().enumerate() {
        for known in one.known(place, context) {
            add(&mut catalogue, known);
        }
        wrap(&mut catalogue, 1 << place, context);
    }
    add_multi(&mut catalogue, asked, context);
    let several = [0b011, 0b101, 0b110, 0b111].into_iter();
    for conditions in several.filter(|conditions| conditions >> asked.len() == 0) {
        for first in 1..SHOWN_COUNT {
            let others = conditions ^ first;
            if first & !conditions == 0 && others != 0 {
                add_pairs(&mut catalogue, first, others);
                add_and_or(&mut catalogue, first, others, context);
            }
        }
        add_thresholds(&mut catalogue, conditions);
        wrap(&mut catalogue, conditions, context);
    }
    catalogue
}

fn known_for(catalogue: &Catalogue, conditions: usize) -> Vec<Known> {
    catalogue.get(&conditions).cloned().unwrap_or_default()
}

fn add_pairs(catalogue: &mut Catalogue, conditions: usize, others: usize) {
    let seconds = known_for(catalogue, others);
    for first in known_for(catalogue, conditions) {
        for second in &seconds {
            for pair in PAIRS {
                if let Some(known) = Known::joined(pair, &[&first, second]) {
                    add(catalogue, known);
                }
            }
        }
    }
}

/// `andor` over two parts and a constant, and over three parts.
fn add_and_or(catalogue: &mut Catalogue, asked: usize, others: usize, context: ScriptContext) {
    let constants = constants(context).to_vec();
    for asked_then in 0..=others {
        if asked_then & !others != 0 {
            continue;
        }
        let asked_instead = others ^ asked_then;
        let or_constant = |conditions: usize| match conditions {
            0 => constants.clone(),
            _ => known_for(catalogue, conditions),
        };
        let (seconds, thirds) = (or_constant(asked_then), or_constant(asked_instead));
        let firsts = known_for(catalogue, asked);
        let firsts = firsts.iter().filter(|known| {
            let kind = known.expression.kind();
            "Bdue".chars().all(|letter| kind.has_letter(letter))
        });
        for first in firsts {
            for second in &seconds {
                for third in &thirds {
                    let made = Known::joined(Fragment::AndOr, &[first, second, third]);
                    if let Some(known) = made {
                        add(catalogue, known);
                    }
                }
            }
        }
    }
}

/// `thresh` over the parts of one condition each.
fn add_thresholds(catalogue: &mut Catalogue, conditions: usize) {
    let places: Vec<usize> = (0..3)
        .map(|place| 1 << place)
        .filter(|bit| conditions & bit != 0)
        .collect();
    for turn in 0..places.len() {
        let mut in_order = places.clone();
        in_order.rotate_left(turn);
        let mut lists: Vec<Vec<Known>> = vec![Vec::new()];
        for (rank, place) in in_order.iter().enumerate() {
            let wanted = if rank == 0 { "Bdue" } else { "Wdue" };
            let parts = known_for(catalogue, *place);
            let parts = parts.iter().filter(|known| {
                let kind = known.expression.kind();
                wanted.chars().all(|letter| kind.has_letter(letter))
            });
            let parts: Vec<&Known> = parts.collect();
            lists = lists
                .iter()
                .flat_map(|before| {
                    parts.iter().map(|part| {
                        let mut longer = before.clone();
                        longer.push((*part).clone());
                        longer
                    })
                })
                .collect();
        }
        for list in lists {
            let list: Vec<&Known> = list.iter().collect();
            for needed in 1..=list.len() {
                if let Some(known) = Known::threshold(needed, &list) {
                    add(catalogue, known);
                }
            }
        }
    }
}

/// Whether what is shown satisfies the policy.
fn is_enough(part: PolicyPart<'_, String>, asked: &[Asked], shown: usize) -> bool {
    let children = part.children().into_iter();
    let met = children
        .filter(|child| is_enough(*child, asked, shown))
        .count();
    let has = |wanted: Asked| {
        let place = asked.iter().position(|asked| *asked == wanted).unwrap();
        shown >> place & 1 == 1
    };
    match part.condition() {
        Condition::Key => {
            let name = part.key().unwrap();
            let place = asked
                .iter()
                .position(|asked| asked.text() == format!("pk({name})"));
            shown >> place.unwrap() & 1 == 1
        }
        Condition::Older => has(Asked::Older(part.number())),
        Condition::Sha256 => has(Asked::Secret),
        Condition::AllOf | Condition::AnyOf | Condition::Threshold => {
            met >= usize::try_from(part.number()).unwrap()
        }
        Condition::Unsatisfiable
        | Condition::Trivial
        | Condition::After
        | Condition::Hash256
        | Condition::Ripemd160
        | Condition::Hash160 => panic!("no policy of these tests has it: {part:?}"),
    }
}

/// The policies over two conditions, `X` and `Y`, then those over three.
const SHAPES_OF_TWO: [&str; 3] = ["or(1@X,1@Y)", "or(1@Y,1@X)", "and(X,Y)"];
const SHAPES_OF_THREE: [&str; 10] = [
    "and(X,and(Y,Z))",
    "thresh(2,X,Y,Z)",
    "or(1@X,1@and(Y,Z))",
    "or(1@Y,1@and(X,Z))",
    "or(1@Z,1@and(X,Y))",
    "or(1@X,1@or(1@Y,1@Z))",
    "and(X,or(1@Y,1@Z))",
    "and(Y,or(1@X,1@Z))",
    "and(Z,or(1@X,1@Y))",
    "or(1@or(1@X,1@Z),1@Y)",
];
const WEIGHTS: [(&str, &str); 5] = [
    ("1", "1"),
    ("9", "1"),
    ("1", "9"),
    ("999", "1"),
    ("1", "999"),
];

/// `shape` with these conditions, the first branch of its first `or` weighed against the second.
fn policy_text(shape: &str, asked: &[Asked], weights: (&str, &str)) -> String {
    let (first, second) = weights;
    let mut text = shape.replacen("1@", &format!("{first}@"), 1);
    text = text.replacen(",1@", &format!(",{second}@"), 1);
    for (letter, one) in ['X', 'Y', 'Z'].into_iter().zip(asked) {
        text = text.replace(letter, &one.text());
    }
    text
}

/// Which bits stand for what this way shows.
fn shown_by(way: &Way, asked: &[Asked], context: ScriptContext) -> usize {
    let is_shown = |one: &Asked| match one {
        Asked::Key(name) => way.shown.keys.contains(&key_named(name, context).unwrap()),
        Asked::Older(lock) => way.shown.open_older.contains(lock),
        Asked::Secret => !way.shown.preimages.is_empty(),
    };
    let places = asked.iter().enumerate();
    places
        .filter(|(_, one)| is_shown(one))
        .map(|(place, _)| 1 << place)
        .sum()
}

/// The script and the witnesses of each way, as often as it is taken.
fn cost_of(known: &Known, chances: &[(usize, f64)]) -> f64 {
    let script_bytes = u32::try_from(known.expression.script_bytes()).unwrap();
    let witness =
        |(shown, chance): &(usize, f64)| chance * f64::from(known.satisfied[*shown].unwrap());
    f64::from(script_bytes) + chances.iter().map(witness).sum::<f64>()
}

/// Compiles the policies of these shapes, and looks for a cheaper expression among all those that there are. Gives how many were compared.
fn compare_with_all(asked: &[Asked], shapes: &[&str], context: ScriptContext) -> usize {
    let catalogue = catalogue_of(asked, context);
    let mut whole: Vec<&Known> = catalogue.values().flatten().collect();
    whole.retain(|known| known.expression.check().is_ok());
    let mut compared = 0;
    for (shape, weights) in shapes
        .iter()
        .flat_map(|shape| WEIGHTS.map(move |weights| (shape, weights)))
    {
        let text = policy_text(shape, asked, weights);
        let policy = read_policy(&text);
        if policy.check().is_err() {
            continue;
        }
        let ways = ways(policy.root(), context);
        let chances: Vec<(usize, f64)> = ways
            .iter()
            .map(|way| (shown_by(way, asked, context), way.chance))
            .collect();
        let asks_the_same = |known: &&&Known| {
            let mut all_shown = 0..SHOWN_COUNT;
            all_shown.all(|shown| {
                known.satisfied[shown].is_some() == is_enough(policy.root(), asked, shown)
            })
        };
        let costs = whole.iter().filter(asks_the_same);
        let costs = costs.map(|known| (cost_of(known, &chances), &known.expression));
        let (least, cheapest) = costs
            .reduce(|first, second| if second.0 < first.0 { second } else { first })
            .unwrap();
        let ours = policy.compile(context).unwrap();
        let our_cost = mean_cost(&with_bytes(&ours), &ways);
        assert!(
            (our_cost - least).abs() < 1e-6,
            "{context:?} {text}: {our_cost} for {ours}, {least} for {cheapest}"
        );
        compared += 1;
    }
    compared
}

const ALICE: Asked = Asked::Key("A");
const BOB: Asked = Asked::Key("B");
const CAROL: Asked = Asked::Key("C");
const DAY: Asked = Asked::Older(144);

#[test]
fn passing_no_expression_that_asks_for_the_same_two_conditions_costs_less() {
    let mut compared = 0;
    for context in CONTEXTS {
        for asked in [[ALICE, BOB], [ALICE, DAY], [ALICE, Asked::Secret]] {
            compared += compare_with_all(&asked, &SHAPES_OF_TWO, context);
        }
    }
    assert_eq!(compared, 50);
}

/// Up to nine thousand expressions for each set of three conditions, out of the millions that are put together.
#[test]
#[ignore = "two minutes: cargo test --release -- --ignored"]
fn passing_no_expression_that_asks_for_the_same_three_conditions_costs_less() {
    let triples = [
        [ALICE, BOB, CAROL],
        [ALICE, BOB, DAY],
        [ALICE, BOB, Asked::Secret],
        [ALICE, Asked::Secret, DAY],
    ];
    let mut compared = 0;
    for context in CONTEXTS {
        for asked in triples {
            compared += compare_with_all(&asked, &SHAPES_OF_THREE, context);
        }
    }
    assert_eq!(compared, 250);
}
