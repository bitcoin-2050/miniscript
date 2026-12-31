// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Puts candidates together: the type, the costs and the recipe of what they make.

use alloc::vec::Vec;

use super::candidate::{Candidate, Frontier, Thrift};
use super::selection::Selection;
use crate::costs::witness_bytes_alone;
use crate::fragment::Shape;
use crate::kind::{self, Parts};
use crate::number::as_number;
use crate::to_script::PREIMAGE_BYTES;
use crate::{Fragment, Kind, ScriptContext};

/// How a candidate is written, from the recipes of its parts.
#[derive(Debug, Clone, Copy)]
pub(super) enum Recipe {
    /// A fragment that is made of no other, with what the policy has at this place.
    Alone { fragment: Fragment, place: u32 },
    /// A fragment over one, two or three others; those that are not there are 0.
    Joined { fragment: Fragment, parts: [u32; 3] },
    /// `needed` of the recipes, or of the keys at these places of the policy, that the list has from `first` on.
    Several {
        fragment: Fragment,
        needed: u32,
        first: u32,
        count: u32,
    },
}

/// The recipe of `0`, then that of `1`.
pub(super) const FALSE_RECIPE: u32 = 0;
pub(super) const TRUE_RECIPE: u32 = 1;

/// How a script is weighed, to find a smaller one when the cheapest is larger than its context allows.
#[derive(Debug, Clone, Copy)]
pub(super) struct Scale {
    pub(super) per_operation: f64,
    pub(super) per_script_byte: f64,
}

impl Scale {
    pub(super) fn weigh(self, script_bytes: u32, operations: u32) -> f64 {
        self.per_script_byte * f64::from(script_bytes) + self.per_operation * f64::from(operations)
    }
}

/// What a script costs on top of its bytes: this price for each unit of its weight.
#[derive(Debug, Clone, Copy)]
pub(super) struct Surcharge {
    pub(super) scale: Scale,
    pub(super) price: f64,
}

impl Surcharge {
    pub(super) const NONE: Surcharge = Surcharge {
        scale: Scale {
            per_operation: 0.0,
            per_script_byte: 0.0,
        },
        price: 0.0,
    };
}

/// The first two fragments of a script: the whole one, and the first of those that it is made of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Outline {
    pub(super) whole: Fragment,
    pub(super) first: Option<Fragment>,
}

/// How the many branches of an `or` are put together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum BranchOrder {
    /// The likely ones behind few others.
    ByChance,
    /// None behind more than a few others, for a policy of so many branches that the witness of the least likely would not fit in the stack.
    Balanced,
}

/// How the conditions of a policy share a surcharge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Shares {
    /// Each one pays the same.
    Even,
    /// The first ones pay more than the last.
    MoreForTheFirst,
    /// The last ones pay more than the first.
    MoreForTheLast,
}

/// Which scripts are looked at.
#[derive(Debug, Clone, Copy)]
pub(super) struct Manner {
    pub(super) thrift: Thrift,
    pub(super) shares: Shares,
    pub(super) branches: BranchOrder,
    /// How many surcharges are tried between none and the highest one, at most.
    pub(super) max_prices: usize,
}

/// What the scripts are made for.
#[derive(Clone, Copy)]
pub(super) struct Order<'keys> {
    pub(super) context: ScriptContext,
    pub(super) manner: Manner,
    pub(super) surcharge: Surcharge,
    /// The largest script that is kept.
    pub(super) max_script_bytes: usize,
    /// Whether larger ones are kept for what is satisfied in every spending.
    pub(super) are_large_wholes_seen: bool,
    /// How many places the policy has.
    pub(super) place_count: u32,
    /// The places in the policy of the keys that are written with both their coordinates, in their order.
    pub(super) long_key_places: &'keys [u32],
    /// Whether somebody else than the signers may change the witness.
    pub(super) may_be_malleable: bool,
}

/// There is more to try than the caller allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TooMuchWork;

/// A fragment over one, two or three others, before what these weigh is added.
#[derive(Clone, Copy)]
struct Draft {
    fragment: Fragment,
    /// [`Kind::NONE`], or more than one basic type, when the parts do not fit together.
    kind: Kind,
    /// What the fragment adds to the script by itself.
    own: OwnSize,
    cost: f64,
    unsatisfied_bytes: f64,
    /// The keys of the `multi` that do not run when another branch does: the fewest that are left out.
    keys_left_out: u32,
}

/// What a fragment adds to the script by itself.
#[derive(Clone, Copy)]
struct OwnSize {
    script_bytes: u32,
    operations: u32,
}

impl OwnSize {
    /// For a fragment over one, two or three others.
    #[inline]
    fn over_others(fragment: Fragment, context: ScriptContext) -> OwnSize {
        let shape = Shape {
            fragment,
            number: 0,
            count: 0,
            long_key_count: 0,
            context,
        };
        OwnSize {
            script_bytes: as_number(shape.own_bytes()),
            operations: as_number(shape.own_operations(false)),
        }
    }

    /// For `v:` over a script of this type, whose last operation has a form that verifies as well, or needs one more after it.
    fn of_verify(inside: Kind) -> OwnSize {
        let more_operations = u32::from(inside.has(kind!("x")));
        OwnSize {
            script_bytes: more_operations,
            operations: more_operations,
        }
    }
}

pub(super) struct Workshop<'keys> {
    pub(super) context: ScriptContext,
    surcharge: Surcharge,
    pub(super) manner: Manner,
    max_script_bytes: usize,
    are_large_wholes_seen: bool,
    place_count: u32,
    long_key_places: &'keys [u32],
    may_be_malleable: bool,
    pub(super) recipes: Vec<Recipe>,
    pub(super) lists: Vec<u32>,
    /// How many more candidates may be looked at.
    work_left: usize,
    /// The bytes that name the first branch of an `or_i`, and the second.
    one_bytes: f64,
    zero_bytes: f64,
}

/// How much more the condition that pays the most for a surcharge pays than the one that pays the least, when they do not all pay the same:
/// from 0.85 to 1.15 times the price.
const SPREAD_OF_SHARES: f64 = 0.3;
/// The element that names the second branch of an `or_i`, or that takes the place of a signature.
const EMPTY_ELEMENT_BYTES: f64 = 1.0;

/// A count of bytes, as the costs are: exact, since no script has as many as this type cannot count.
fn bytes(count: usize) -> f64 {
    f64::from(as_number(count))
}

/// A list of a stranger may be so long that its sum is not counted: it is then as large as can be, and larger than any script.
fn sum_of(parts: &[&Candidate], measured: impl Fn(&Candidate) -> u32) -> u32 {
    parts
        .iter()
        .fold(0, |sum: u32, part| sum.saturating_add(measured(part)))
}

impl<'keys> Workshop<'keys> {
    pub(super) fn new(order: Order<'keys>, work: usize) -> Workshop<'keys> {
        let constant = |fragment| Recipe::Joined {
            fragment,
            parts: [0; 3],
        };
        Workshop {
            context: order.context,
            surcharge: order.surcharge,
            manner: order.manner,
            max_script_bytes: order.max_script_bytes,
            are_large_wholes_seen: order.are_large_wholes_seen,
            place_count: order.place_count,
            long_key_places: order.long_key_places,
            may_be_malleable: order.may_be_malleable,
            recipes: [Fragment::False, Fragment::True].map(constant).to_vec(),
            lists: Vec::new(),
            work_left: work,
            one_bytes: bytes(order.context.first_branch_bytes()),
            zero_bytes: EMPTY_ELEMENT_BYTES,
        }
    }

    pub(super) fn outline_of(&self, recipe: u32) -> Outline {
        let (whole, first) = self.top_of(recipe);
        Outline {
            whole,
            first: first.map(|part| self.top_of(part).0),
        }
    }

    /// The fragment of a recipe, and the recipe of the first of its parts.
    fn top_of(&self, recipe: u32) -> (Fragment, Option<u32>) {
        match self.recipes.get(recipe as usize) {
            Some(Recipe::Joined {
                fragment,
                parts: [first, ..],
            }) => (*fragment, Some(*first)),
            Some(Recipe::Alone { fragment, .. } | Recipe::Several { fragment, .. }) => {
                (*fragment, None)
            }
            None => (Fragment::False, None),
        }
    }

    pub(super) fn work_left(&self) -> usize {
        self.work_left
    }

    /// The type `wanted`, for a part that may be left unsatisfied. It has `e`, unless others than the signers may change the witness.
    pub(super) fn unsatisfiable(&self, wanted: Kind) -> Kind {
        if self.may_be_malleable {
            wanted
        } else {
            wanted | kind!("e")
        }
    }

    /// A type without what no script around it can use.
    ///
    /// A part that has `d` and not `e` lets others change the witness when it is left unsatisfied. And a part that never is needs none of the
    /// letters that say how it can be: among scripts that cost the same, the first one is then kept, in the order of the policy.
    fn useful(&self, target: &Frontier, kind: Kind) -> Kind {
        let is_one_type_enough = target.is_always_satisfied()
            && self.context != ScriptContext::Bare
            && self.manner.thrift != Thrift::CostOfEachType;
        if is_one_type_enough {
            kind.without(kind!("zonduef"))
        } else if self.may_be_malleable || kind.has(kind!("e")) {
            kind
        } else {
            kind.without(kind!("d"))
        }
    }

    /// A fragment that has these keys of the policy, or the lock `number`.
    pub(super) fn shape_alone(&self, fragment: Fragment, number: u32, places: &[u32]) -> Shape {
        let is_long = |place: &&u32| self.long_key_places.binary_search(place).is_ok();
        Shape {
            fragment,
            number,
            count: places.len(),
            long_key_count: places.iter().filter(is_long).count(),
            context: self.context,
        }
    }

    /// Counts one more candidate.
    pub(super) fn count_work(&mut self, count: usize) -> Result<(), TooMuchWork> {
        let Some(work_left) = self.work_left.checked_sub(count) else {
            // Nothing else is tried once the work is over.
            self.work_left = 0;
            return Err(TooMuchWork);
        };
        self.work_left = work_left;
        Ok(())
    }

    fn add_recipe(&mut self, recipe: Recipe) -> u32 {
        self.recipes.push(recipe);
        as_number(self.recipes.len() - 1)
    }

    pub(super) fn add_list(&mut self, places: impl IntoIterator<Item = u32>) -> (u32, u32) {
        let first = self.lists.len();
        self.lists.extend(places);
        (as_number(first), as_number(self.lists.len() - first))
    }

    /// What the bytes and the operations of a fragment weigh, for a part of the policy whose first condition is at this place.
    ///
    /// Many conditions are often alike, and would all change at the same surcharge when it is enough that a few do: when they do not pay the same,
    /// they change one after the other. The first ones pay more, or the last: which is better depends on where the likely ones are, which lose
    /// the least when their script is made smaller. A key that signs often is written in full at little cost.
    fn weight_at(&self, place: u32, size: OwnSize) -> f64 {
        let whole = self
            .surcharge
            .scale
            .weigh(size.script_bytes, size.operations);
        let how_late = f64::from(place.min(self.place_count)) / f64::from(self.place_count.max(1));
        let share = match self.manner.shares {
            Shares::Even => return whole,
            Shares::MoreForTheFirst => 1.0 + SPREAD_OF_SHARES * (0.5 - how_late),
            Shares::MoreForTheLast => 1.0 + SPREAD_OF_SHARES * (how_late - 0.5),
        };
        share * whole
    }

    /// `0` or `1`, which some fragments have as a part.
    fn constant(&self, recipe: u32, letters: Kind) -> Candidate {
        let weight = self.surcharge.scale.weigh(1, 0);
        Candidate {
            kind: letters,
            cost: 1.0 + self.surcharge.price * weight,
            weight,
            unsatisfied_bytes: 0.0,
            script_bytes: 1,
            operations: 0,
            checked_keys: 0,
            place: u32::MAX,
            recipe,
        }
    }

    fn zero(&self) -> Candidate {
        self.constant(FALSE_RECIPE, kind!("Bzudemsxk"))
    }

    fn one(&self) -> Candidate {
        self.constant(TRUE_RECIPE, kind!("Bzufmxk"))
    }

    /// A fragment that is made of no other, satisfied with this `chance`. `count` is how many keys it has.
    pub(super) fn add_alone(
        &mut self,
        target: &mut Frontier,
        shape: Shape,
        chance: f64,
        recipe: Recipe,
    ) -> Result<(), TooMuchWork> {
        self.count_work(1)?;
        let children: &[Kind] = &[];
        let kind = Kind::compute(&Parts {
            fragment: shape.fragment,
            number: shape.number,
            children,
            context: self.context,
        });
        let (satisfied, unsatisfied) = witness_bytes_alone(&shape);
        // Any 32 bytes but the secret, which others may change: that is no price elsewhere.
        let another_secret = shape.fragment.hash_bytes().map(|_| 1 + PREIMAGE_BYTES);
        let another_secret = another_secret.and_then(|bytes| i64::try_from(bytes).ok());
        let as_bytes = |witness: Option<i64>| {
            let count = witness.and_then(|witness| u32::try_from(witness).ok());
            count.map_or(0.0, f64::from)
        };
        let is_a_multi = shape.fragment == Fragment::Multi;
        let checked_keys = if is_a_multi { shape.count } else { 0 };
        let own = OwnSize {
            script_bytes: as_number(shape.own_bytes()),
            operations: as_number(shape.own_operations(false) + checked_keys),
        };
        let place = self.place_of(recipe);
        let weight = self.weight_at(place, own);
        let candidate = Candidate {
            kind: self.useful(target, kind),
            cost: chance * as_bytes(satisfied)
                + f64::from(own.script_bytes)
                + self.surcharge.price * weight,
            weight,
            unsatisfied_bytes: as_bytes(unsatisfied.or(another_secret)),
            script_bytes: own.script_bytes,
            operations: own.operations,
            checked_keys: as_number(checked_keys),
            place,
            recipe: 0,
        };
        self.offer(target, candidate, recipe);
        Ok(())
    }

    /// Where the first condition of a fragment that is made of no other is in the policy, whatever the order of its keys.
    fn place_of(&self, recipe: Recipe) -> u32 {
        match recipe {
            Recipe::Alone { place, .. } => place,
            Recipe::Several { first, count, .. } => {
                let (first, count) = (first as usize, count as usize);
                let places = self.lists.get(first..first + count).unwrap_or_default();
                places.iter().copied().min().unwrap_or(0)
            }
            Recipe::Joined { .. } => 0,
        }
    }

    /// Keeps a candidate, and writes its recipe, if nothing beats it.
    fn offer(&mut self, target: &mut Frontier, candidate: Candidate, recipe: Recipe) {
        if self.is_kept(target, &candidate) {
            self.keep(target, candidate, recipe);
        }
    }

    /// Whether a candidate may be used, and nothing beats it.
    fn is_kept(&self, target: &mut Frontier, candidate: &Candidate) -> bool {
        let is_safe = self.may_be_malleable || candidate.kind.has(kind!("m"));
        let is_seen_anyway = self.are_large_wholes_seen && target.is_always_satisfied();
        let is_short = candidate.script_bytes as usize <= self.max_script_bytes || is_seen_anyway;
        is_safe && is_short && target.wants(candidate)
    }

    fn keep(&mut self, target: &mut Frontier, candidate: Candidate, recipe: Recipe) {
        let recipe = self.add_recipe(recipe);
        target.keep(Candidate {
            recipe,
            ..candidate
        });
    }

    /// `draft.fragment` over `parts`, whose costs are in the draft already, those of the script but for its own bytes.
    #[inline]
    fn join<const COUNT: usize>(
        &mut self,
        target: &mut Frontier,
        draft: Draft,
        parts: [&Candidate; COUNT],
    ) -> Result<(), TooMuchWork> {
        self.count_work(1)?;
        let kind = draft.kind.if_one_basic_type();
        let own = draft.own;
        let place = parts.iter().map(|part| part.place).min().unwrap_or(0);
        let own_weight = self.weight_at(place, own);
        let candidate = Candidate {
            kind: self.useful(target, kind),
            cost: draft.cost + f64::from(own.script_bytes) + self.surcharge.price * own_weight,
            weight: parts.iter().map(|part| part.weight).sum::<f64>() + own_weight,
            unsatisfied_bytes: draft.unsatisfied_bytes,
            script_bytes: sum_of(&parts, |part| part.script_bytes).saturating_add(own.script_bytes),
            operations: sum_of(&parts, |part| part.operations)
                .saturating_add(own.operations)
                .saturating_sub(draft.keys_left_out),
            checked_keys: sum_of(&parts, |part| part.checked_keys)
                .saturating_sub(draft.keys_left_out),
            place,
            recipe: 0,
        };
        if self.is_kept(target, &candidate) {
            let mut recipes = [0; 3];
            for (recipe, part) in recipes.iter_mut().zip(parts) {
                *recipe = part.recipe;
            }
            let recipe = Recipe::Joined {
                fragment: draft.fragment,
                parts: recipes,
            };
            self.keep(target, candidate, recipe);
        }
        Ok(())
    }

    /// `and_v` or `and_b`: both are satisfied, or both are not.
    pub(super) fn join_both(
        &mut self,
        target: &mut Frontier,
        fragment: Fragment,
        first: &Candidate,
        second: &Candidate,
    ) -> Result<(), TooMuchWork> {
        let kind = if fragment == Fragment::AndV {
            kind::and_v(first.kind, second.kind)
        } else {
            kind::and_b(first.kind, second.kind)
        };
        let draft = Draft {
            fragment,
            kind,
            own: OwnSize::over_others(fragment, self.context),
            cost: first.cost + second.cost,
            unsatisfied_bytes: first.unsatisfied_bytes + second.unsatisfied_bytes,
            keys_left_out: 0,
        };
        self.join(target, draft, [first, second])
    }

    /// `or_b`: one is satisfied and the other is not, with these chances.
    pub(super) fn join_beside(
        &mut self,
        target: &mut Frontier,
        (first, first_chance): (&Candidate, f64),
        (second, second_chance): (&Candidate, f64),
    ) -> Result<(), TooMuchWork> {
        let beside =
            first_chance * second.unsatisfied_bytes + second_chance * first.unsatisfied_bytes;
        let draft = Draft {
            fragment: Fragment::OrB,
            kind: kind::or_b(first.kind, second.kind),
            own: OwnSize::over_others(Fragment::OrB, self.context),
            cost: first.cost + second.cost + beside,
            unsatisfied_bytes: first.unsatisfied_bytes + second.unsatisfied_bytes,
            keys_left_out: 0,
        };
        self.join(target, draft, [first, second])
    }

    /// `or_c` and `or_d`: the second one is looked at once the first is not satisfied.
    pub(super) fn join_or_else(
        &mut self,
        target: &mut Frontier,
        fragment: Fragment,
        first: &Candidate,
        (second, second_chance): (&Candidate, f64),
    ) -> Result<(), TooMuchWork> {
        let kind = if fragment == Fragment::OrC {
            kind::or_c(first.kind, second.kind)
        } else {
            kind::or_d(first.kind, second.kind)
        };
        let draft = Draft {
            fragment,
            kind,
            own: OwnSize::over_others(fragment, self.context),
            cost: first.cost + second.cost + second_chance * first.unsatisfied_bytes,
            unsatisfied_bytes: first.unsatisfied_bytes + second.unsatisfied_bytes,
            keys_left_out: 0,
        };
        self.join(target, draft, [first, second])
    }

    /// `or_i`: the witness names the one that runs.
    pub(super) fn join_named(
        &mut self,
        target: &mut Frontier,
        (first, first_chance): (&Candidate, f64),
        (second, second_chance): (&Candidate, f64),
    ) -> Result<(), TooMuchWork> {
        let names = first_chance * self.one_bytes + second_chance * self.zero_bytes;
        let can_be_unsatisfied = |part: &Candidate| part.kind.has(kind!("d"));
        let by_first =
            can_be_unsatisfied(first).then_some(first.unsatisfied_bytes + self.one_bytes);
        let by_second =
            can_be_unsatisfied(second).then_some(second.unsatisfied_bytes + self.zero_bytes);
        let least = match (by_first, by_second) {
            (Some(by_first), Some(by_second)) => by_first.min(by_second),
            (by_first, by_second) => by_first.or(by_second).unwrap_or(0.0),
        };
        let draft = Draft {
            fragment: Fragment::OrI,
            kind: kind::or_i(first.kind, second.kind, self.context),
            own: OwnSize::over_others(Fragment::OrI, self.context),
            cost: first.cost + second.cost + names,
            unsatisfied_bytes: least,
            keys_left_out: first.checked_keys.min(second.checked_keys),
        };
        self.join(target, draft, [first, second])
    }

    /// `andor`: the first two, or the third once the first is not satisfied.
    pub(super) fn join_and_or(
        &mut self,
        target: &mut Frontier,
        first: &Candidate,
        second: &Candidate,
        (third, third_chance): (&Candidate, f64),
    ) -> Result<(), TooMuchWork> {
        let instead = third_chance * first.unsatisfied_bytes;
        let draft = Draft {
            fragment: Fragment::AndOr,
            kind: kind::and_or(first.kind, second.kind, third.kind),
            own: OwnSize::over_others(Fragment::AndOr, self.context),
            cost: first.cost + second.cost + third.cost + instead,
            unsatisfied_bytes: first.unsatisfied_bytes + third.unsatisfied_bytes,
            keys_left_out: second.checked_keys.min(third.checked_keys),
        };
        self.join(target, draft, [first, second, third])
    }

    /// `and_n`: both, in a script that may be left unsatisfied by the first alone.
    pub(super) fn join_and_n(
        &mut self,
        target: &mut Frontier,
        first: &Candidate,
        second: &Candidate,
    ) -> Result<(), TooMuchWork> {
        self.join_and_or(target, first, second, (&self.zero(), 0.0))
    }

    /// A `thresh` over the parts of `selection`, the first one on the stack and the others beside it.
    pub(super) fn join_several(
        &mut self,
        target: &mut Frontier,
        needed: u32,
        selection: &Selection<'_>,
    ) -> Result<(), TooMuchWork> {
        let parts = &selection.parts;
        self.count_work(parts.len())?;
        let kinds: Vec<Kind> = parts.iter().map(|part| part.kind).collect();
        let shape = Shape {
            fragment: Fragment::Thresh,
            number: needed,
            count: parts.len(),
            long_key_count: 0,
            context: self.context,
        };
        let kind = Kind::compute(&Parts {
            fragment: Fragment::Thresh,
            number: needed,
            children: &kinds,
            context: self.context,
        });
        let own = OwnSize {
            script_bytes: as_number(shape.own_bytes()),
            operations: as_number(shape.own_operations(false)),
        };
        let place = parts.iter().map(|part| part.place).min().unwrap_or(0);
        let own_weight = self.weight_at(place, own);
        let candidate = Candidate {
            kind: self.useful(target, kind),
            cost: selection.cost + f64::from(own.script_bytes) + self.surcharge.price * own_weight,
            weight: parts.iter().map(|part| part.weight).sum::<f64>() + own_weight,
            unsatisfied_bytes: selection.unsatisfied_bytes,
            script_bytes: sum_of(parts, |part| part.script_bytes).saturating_add(own.script_bytes),
            operations: sum_of(parts, |part| part.operations).saturating_add(own.operations),
            checked_keys: sum_of(parts, |part| part.checked_keys),
            place,
            recipe: 0,
        };
        let (first, count) = self.add_list(parts.iter().map(|part| part.recipe));
        let recipe = Recipe::Several {
            fragment: Fragment::Thresh,
            needed,
            first,
            count,
        };
        self.offer(target, candidate, recipe);
        Ok(())
    }

    /// Tries every wrapper on what `target` has, then on what that gives, until nothing better comes. A part that is satisfied with this
    /// `chance` pays as often for what a wrapper adds to its witness.
    pub(super) fn wrap(&mut self, target: &mut Frontier, chance: f64) -> Result<(), TooMuchWork> {
        target.leave_aside_the_never_best();
        while let Some(inside) = target.next_to_wrap() {
            self.wrap_one(target, &inside, chance)?;
        }
        target.leave_aside_the_never_best();
        Ok(())
    }

    fn wrap_one(
        &mut self,
        target: &mut Frontier,
        inside: &Candidate,
        chance: f64,
    ) -> Result<(), TooMuchWork> {
        let context = self.context;
        let over_inside = |fragment, kind| Draft {
            fragment,
            kind,
            own: OwnSize::over_others(fragment, context),
            cost: inside.cost,
            unsatisfied_bytes: inside.unsatisfied_bytes,
            keys_left_out: 0,
        };
        let kind = inside.kind;
        if kind.has(kind!("K")) {
            let checked = over_inside(Fragment::Check, kind::check(kind));
            self.join(target, checked, [inside])?;
        }
        if kind.has(kind!("V")) {
            self.join_both(target, Fragment::AndV, inside, &self.one())?;
        }
        if kind.has(kind!("Vz")) {
            let run_if_asked = Draft {
                cost: inside.cost + chance * self.one_bytes,
                unsatisfied_bytes: EMPTY_ELEMENT_BYTES,
                ..over_inside(Fragment::DupIf, kind::dup_if(kind, context))
            };
            self.join(target, run_if_asked, [inside])?;
        }
        if !kind.has(kind!("B")) {
            return Ok(());
        }
        let verified = Draft {
            own: OwnSize::of_verify(kind),
            ..over_inside(Fragment::Verify, kind::verify(kind))
        };
        self.join(target, verified, [inside])?;
        let put_aside = over_inside(Fragment::Alt, kind::alt(kind));
        self.join(target, put_aside, [inside])?;
        if kind.has(kind!("o")) {
            let below_the_top = over_inside(Fragment::Swap, kind::swap(kind));
            self.join(target, below_the_top, [inside])?;
        }
        if !kind.has(kind!("u")) {
            let exact = over_inside(Fragment::ZeroNotEqual, kind::zero_not_equal(kind));
            self.join(target, exact, [inside])?;
        }
        if kind.has(kind!("n")) {
            let run_unless_empty = Draft {
                unsatisfied_bytes: EMPTY_ELEMENT_BYTES,
                ..over_inside(Fragment::NonZero, kind::non_zero(kind))
            };
            self.join(target, run_unless_empty, [inside])?;
        }
        self.join_named(target, (inside, chance), (&self.zero(), 0.0))?;
        self.join_named(target, (&self.zero(), 0.0), (inside, chance))
    }
}
