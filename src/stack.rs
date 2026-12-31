// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The elements that satisfy an expression or dissatisfy it, and what is known of them: enough to choose between two ways.
//!
//! A script of a stranger may have thousands of ways to choose from. The elements are therefore put aside once, and never copied while the
//! ways are compared; and a stack that no script may hold is let go of at once.

use alloc::vec;
use alloc::vec::Vec;

use crate::limits::MAX_STACK_ELEMENTS;

/// Which elements a stack has, in their order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Elements {
    None,
    /// An empty element, read as 0.
    Zero,
    One,
    /// Something of the [`Pile`].
    Piled(usize),
}

/// What stacks are made of.
#[derive(Debug)]
enum Piled<Given> {
    Given(Given),
    /// The elements of a stack, then those of another. Neither is empty: there are fewer joints than elements.
    Joint(Elements, Elements),
}

/// The elements that stacks share: joining two stacks costs the same whatever they hold.
#[derive(Debug)]
pub(crate) struct Pile<Given>(Vec<Piled<Given>>);

/// One element of the stack that was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Chosen<'pile, Given> {
    Zero,
    One,
    Given(&'pile Given),
}

/// Which of two ways is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Preference {
    /// One that nobody but the signers can put another in the place of.
    Unchangeable,
    /// The smallest, whoever can change it.
    Smallest,
}

/// What is known of a stack, its elements aside.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Merit {
    is_available: bool,
    has_signature: bool,
    /// Whether a stranger can change it.
    is_malleable: bool,
    element_count: u32,
    /// With the byte of length of each element.
    size_bytes: usize,
}

/// Which of two stacks is better.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Better {
    First,
    Second,
}

impl Merit {
    const EMPTY: Merit = Merit {
        is_available: true,
        has_signature: false,
        is_malleable: false,
        element_count: 0,
        size_bytes: 0,
    };
    const UNAVAILABLE: Merit = Merit {
        is_available: false,
        ..Merit::EMPTY
    };

    const fn element(length: usize) -> Merit {
        Merit {
            element_count: 1,
            size_bytes: length + 1,
            ..Merit::EMPTY
        }
    }

    /// That of the elements of both: unavailable if either is, or if no stack holds them all.
    const fn join(self, other: Merit) -> Merit {
        let element_count = self.element_count + other.element_count;
        let is_held = element_count as usize <= MAX_STACK_ELEMENTS;
        if !self.is_available || !other.is_available || !is_held {
            return Merit::UNAVAILABLE;
        }
        Merit {
            is_available: true,
            has_signature: self.has_signature || other.has_signature,
            is_malleable: self.is_malleable || other.is_malleable,
            element_count,
            size_bytes: self.size_bytes + other.size_bytes,
        }
    }

    /// The better of two, one that is there before one that is not.
    const fn choose(self, other: Merit, preference: Preference) -> (Merit, Better) {
        if !self.is_available {
            return (other, Better::Second);
        }
        if !other.is_available {
            return (self, Better::First);
        }
        match preference {
            Preference::Unchangeable => self.choose_unchangeable(other),
            Preference::Smallest => self.choose_smallest(other),
        }
    }

    const fn choose_smallest(self, other: Merit) -> (Merit, Better) {
        if self.size_bytes <= other.size_bytes {
            (self, Better::First)
        } else {
            (other, Better::Second)
        }
    }

    /// One without a signature, which anybody could put in the place of the other; then one that nobody else can change; then the smaller. Two
    /// without signatures can be put in the place of each other.
    const fn choose_unchangeable(self, other: Merit) -> (Merit, Better) {
        let is_first_better = match (self.has_signature, other.has_signature) {
            (false, true) => true,
            (true, false) => false,
            (false, false) => {
                let (chosen, which) = self.choose_smallest(other);
                return (chosen.malleable(), which);
            }
            (true, true) if self.is_malleable == other.is_malleable => {
                return self.choose_smallest(other);
            }
            (true, true) => other.is_malleable,
        };
        if is_first_better {
            (self, Better::First)
        } else {
            (other, Better::Second)
        }
    }

    const fn malleable(self) -> Merit {
        Merit {
            is_malleable: self.is_available,
            ..self
        }
    }
}

/// Elements in their order, and what is known of them.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Stack {
    merit: Merit,
    elements: Elements,
}

impl Stack {
    /// No element, and none needed.
    pub(crate) const EMPTY: Stack = Stack {
        merit: Merit::EMPTY,
        elements: Elements::None,
    };
    /// No way.
    pub(crate) const UNAVAILABLE: Stack = Stack {
        merit: Merit::UNAVAILABLE,
        elements: Elements::None,
    };
    /// One empty element, read as 0.
    pub(crate) const ZERO: Stack = Stack {
        merit: Merit::element(0),
        elements: Elements::Zero,
    };

    /// The element that names the first of two branches, of `size_bytes` with its length.
    pub(crate) const fn one(size_bytes: usize) -> Stack {
        Stack {
            merit: Merit {
                size_bytes,
                ..Merit::element(1)
            },
            elements: Elements::One,
        }
    }

    pub(crate) const fn signed(mut self) -> Stack {
        self.merit.has_signature = true;
        self
    }

    pub(crate) const fn malleable(mut self) -> Stack {
        self.merit = self.merit.malleable();
        self
    }

    pub(crate) const fn is_available(&self) -> bool {
        self.merit.is_available
    }

    fn asks_for_nothing(&self) -> bool {
        self.merit == Merit::EMPTY && self.elements == Elements::None
    }

    pub(crate) const fn has_signature(&self) -> bool {
        self.merit.has_signature
    }

    pub(crate) const fn is_malleable(&self) -> bool {
        self.merit.is_malleable
    }

    /// The better of the two.
    pub(crate) const fn better(self, other: Stack, preference: Preference) -> Stack {
        let (merit, better) = self.merit.choose(other.merit, preference);
        let elements = match better {
            Better::First => self.elements,
            Better::Second => other.elements,
        };
        Stack { merit, elements }
    }
}

impl<Given> Pile<Given> {
    pub(crate) const fn new() -> Pile<Given> {
        Pile(Vec::new())
    }

    fn put(&mut self, piled: Piled<Given>) -> Elements {
        self.0.push(piled);
        Elements::Piled(self.0.len() - 1)
    }

    /// One element of `length` bytes.
    pub(crate) fn element(&mut self, given: Given, length: usize) -> Stack {
        Stack {
            merit: Merit::element(length),
            elements: self.put(Piled::Given(given)),
        }
    }

    /// Something that a way asks for and that the witness does not show: it weighs nothing.
    pub(crate) fn unseen(&mut self, given: Given) -> Stack {
        Stack {
            merit: Merit::EMPTY,
            elements: self.put(Piled::Given(given)),
        }
    }

    /// The elements of `below`, then those of `above`.
    pub(crate) fn join(&mut self, below: Stack, above: Stack) -> Stack {
        let merit = below.merit.join(above.merit);
        if !merit.is_available {
            return Stack::UNAVAILABLE;
        }
        let elements = self.join_elements(below.elements, above.elements);
        Stack { merit, elements }
    }

    fn join_elements(&mut self, below: Elements, above: Elements) -> Elements {
        match (below, above) {
            (Elements::None, only) | (only, Elements::None) => only,
            (below, above) => self.put(Piled::Joint(below, above)),
        }
    }

    /// The elements themselves, the one at the bottom first.
    pub(crate) fn elements_of(&self, stack: Stack) -> Vec<Chosen<'_, Given>> {
        let mut found = Vec::with_capacity(stack.merit.element_count as usize);
        let mut waiting = vec![stack.elements];
        while let Some(elements) = waiting.pop() {
            let place = match elements {
                Elements::None => continue,
                Elements::Zero => {
                    found.push(Chosen::Zero);
                    continue;
                }
                Elements::One => {
                    found.push(Chosen::One);
                    continue;
                }
                Elements::Piled(place) => place,
            };
            match self.0.get(place) {
                Some(Piled::Given(given)) => found.push(Chosen::Given(given)),
                Some(Piled::Joint(below, above)) => waiting.extend([*above, *below]),
                None => {}
            }
        }
        found
    }
}

/// What dissatisfies an expression, and what satisfies it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ways {
    pub(crate) dissatisfied: Stack,
    pub(crate) satisfied: Stack,
}

impl Ways {
    pub(crate) const fn new(dissatisfied: Stack, satisfied: Stack) -> Ways {
        Ways {
            dissatisfied,
            satisfied,
        }
    }

    /// What can only be satisfied.
    pub(crate) const fn only(satisfied: Stack) -> Ways {
        Ways::new(Stack::UNAVAILABLE, satisfied)
    }
}

/// The best stack for each count of satisfied parts, the parts taken one after the other.
///
/// Only what is known of the stacks is compared; the elements of one are put together once it is asked for. A part that takes elements
/// whether it is satisfied or not makes every stack longer: past [`MAX_STACK_ELEMENTS`] of them, no stack is left to compare.
pub(crate) struct CountedStacks<'parts> {
    start: Stack,
    preference: Preference,
    /// What the best stack of each count is worth. A greater count has none.
    merits: Vec<Merit>,
    steps: Vec<Counted<'parts>>,
}

/// A part, and whether the best stack of each count satisfies it.
struct Counted<'parts> {
    part: &'parts Ways,
    is_satisfied: Vec<bool>,
}

impl<'parts> CountedStacks<'parts> {
    /// `allows_comparisons` is asked before each part: once it refuses, no stack is left.
    pub(crate) fn over(
        start: Stack,
        preference: Preference,
        parts: impl Iterator<Item = &'parts Ways>,
        allows_comparisons: impl Fn(usize) -> bool,
    ) -> CountedStacks<'parts> {
        let mut counted = CountedStacks {
            start,
            preference,
            merits: vec![start.merit],
            steps: Vec::new(),
        };
        for part in parts {
            let is_always_left_out =
                part.dissatisfied.asks_for_nothing() && !part.satisfied.is_available();
            if is_always_left_out {
                continue;
            }
            let count = counted.merits.len() + 1;
            if count == 1 || !allows_comparisons(count) {
                counted.merits.clear();
                break;
            }
            counted.add(part);
        }
        counted
    }

    fn add(&mut self, part: &'parts Ways) {
        let (skipped, used) = (part.dissatisfied.merit, part.satisfied.merit);
        let mut merits = Vec::with_capacity(self.merits.len() + 1);
        let mut is_satisfied = Vec::with_capacity(self.merits.len() + 1);
        let mut fewer = Merit::UNAVAILABLE;
        let none_above = core::iter::once(Merit::UNAVAILABLE);
        for same in self.merits.iter().copied().chain(none_above) {
            let (left_out, taken) = (same.join(skipped), fewer.join(used));
            let (merit, better) = left_out.choose(taken, self.preference);
            merits.push(merit);
            is_satisfied.push(better == Better::Second);
            fewer = same;
        }
        while merits.last().is_some_and(|merit| !merit.is_available) {
            merits.pop();
        }
        self.merits = merits;
        self.steps.push(Counted { part, is_satisfied });
    }

    /// The best stack with `count` satisfied parts.
    pub(crate) fn with_count<Given>(&self, count: usize, pile: &mut Pile<Given>) -> Stack {
        let merit = self.merits.get(count).copied();
        let Some(merit) = merit.filter(|merit| merit.is_available) else {
            return Stack::UNAVAILABLE;
        };
        let mut left = count;
        let mut chosen = Vec::with_capacity(self.steps.len());
        for step in self.steps.iter().rev() {
            if step.is_satisfied.get(left) == Some(&true) {
                left = left.saturating_sub(1);
                chosen.push(step.part.satisfied.elements);
            } else {
                chosen.push(step.part.dissatisfied.elements);
            }
        }
        let mut elements = self.start.elements;
        for next in chosen.into_iter().rev() {
            elements = pile.join_elements(elements, next);
        }
        Stack { merit, elements }
    }

    /// The best stack with any other count than `count`. Only the one without any satisfied part is not malleable.
    pub(crate) fn with_another_count<Given>(&self, count: usize, pile: &mut Pile<Given>) -> Stack {
        let mut best = Merit::UNAVAILABLE;
        let mut best_count = 0;
        for (other_count, other_merit) in self.merits.iter().enumerate() {
            if other_count == count {
                continue;
            }
            let candidate = if other_count == 0 {
                *other_merit
            } else {
                other_merit.malleable()
            };
            let (merit, better) = best.choose(candidate, self.preference);
            best = merit;
            if better == Better::Second {
                best_count = other_count;
            }
        }
        if !best.is_available {
            return Stack::UNAVAILABLE;
        }
        Stack {
            merit: best,
            elements: self.with_count(best_count, pile).elements,
        }
    }
}
