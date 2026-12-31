// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The best way to satisfy an expression, whatever its elements are: bytes that are there, or the places of those that are still to be made.

use alloc::vec::Vec;

use crate::satisfy::{HashKind, Unsatisfied};
use crate::stack::{Chosen, CountedStacks, Pile, Preference, Stack, Ways};
use crate::tree::Node;
use crate::{Fragment, Kind, Miniscript};

/// An element and its bytes, without that of its length.
pub(crate) struct Piece<Element> {
    pub(crate) element: Element,
    pub(crate) length: usize,
}

/// Whether a lock is open.
pub(crate) enum Lock<Element> {
    Closed,
    Open,
    /// It is, and the way that takes it says so.
    Noted(Element),
}

/// Where the elements of a witness come from.
pub(crate) trait Source<'find, Key> {
    type Element;

    fn signature(&self, key: &'find Key) -> Option<Piece<Self::Element>>;

    /// The key itself, of `length` bytes, that a script has the hash of; `None` when only the hash is known.
    fn key(&self, key: &'find Key, length: usize) -> Option<Piece<Self::Element>>;

    fn preimage(&self, kind: HashKind, hash: &'find [u8]) -> Option<Piece<Self::Element>>;

    /// Something as long as a secret that is not one.
    fn any_preimage(&self) -> Piece<Self::Element>;

    fn after(&self, lock: u32) -> Lock<Self::Element>;

    fn older(&self, lock: u32) -> Lock<Self::Element>;

    fn allows_comparisons(&self, count: usize) -> bool;
}

/// Gives each element of the best way to `take`, the one at the bottom of the stack first.
pub(crate) fn find_witness<'find, Key, Provider: Source<'find, Key>>(
    tree: &'find Miniscript<Key>,
    source: &Provider,
    preference: Preference,
    take: impl FnMut(Chosen<'_, Provider::Element>),
) -> Result<(), Unsatisfied> {
    if !tree.kind().has(kind!("B")) {
        return Err(Unsatisfied::NotWhole);
    }
    let mut finder = Finder {
        tree,
        source,
        preference,
        one: Stack::one(tree.context.first_branch_bytes()),
        pile: Pile::new(),
    };
    let found = tree.evaluate(|_, node, parts| Some(finder.ways_of(node, parts)));
    let stack = found.map_or(Stack::UNAVAILABLE, |ways| ways.satisfied);
    if !stack.is_available() {
        return Err(Unsatisfied::Missing);
    }
    if preference == Preference::Unchangeable {
        check_unchangeable(stack)?;
    }
    finder.pile.elements_of(stack).into_iter().for_each(take);
    Ok(())
}

fn check_unchangeable(stack: Stack) -> Result<(), Unsatisfied> {
    if stack.is_malleable() {
        return Err(Unsatisfied::Malleable);
    }
    if !stack.has_signature() {
        return Err(Unsatisfied::NoSignature);
    }
    Ok(())
}

struct Finder<'find, 'source, Key, Provider: Source<'find, Key>> {
    tree: &'find Miniscript<Key>,
    source: &'source Provider,
    preference: Preference,
    /// What names the first of two branches.
    one: Stack,
    pile: Pile<Provider::Element>,
}

impl<'find, Key, Provider: Source<'find, Key>> Finder<'find, '_, Key, Provider> {
    fn ways_of(&mut self, node: &Node, parts: &[Ways]) -> Ways {
        let (first, second, third) = (part(parts, 0), part(parts, 1), part(parts, 2));
        match node.fragment {
            Fragment::False => Ways::new(Stack::EMPTY, Stack::UNAVAILABLE),
            Fragment::True => Ways::only(Stack::EMPTY),
            Fragment::Older => self.lock(self.source.older(node.number)),
            Fragment::After => self.lock(self.source.after(node.number)),
            Fragment::Sha256 => self.hash(node, HashKind::Sha256),
            Fragment::Hash256 => self.hash(node, HashKind::Hash256),
            Fragment::Ripemd160 => self.hash(node, HashKind::Ripemd160),
            Fragment::Hash160 => self.hash(node, HashKind::Hash160),
            Fragment::Key => self.key(node),
            Fragment::KeyHash => self.key_hash(node),
            Fragment::Multi => self.multi(node),
            Fragment::MultiA => self.multi_a(node),
            Fragment::Thresh => self.thresh(node, parts),
            Fragment::Alt | Fragment::Swap | Fragment::Check | Fragment::ZeroNotEqual => first,
            Fragment::DupIf => {
                let satisfied = self.pile.join(first.satisfied, self.one);
                Ways::new(Stack::ZERO, satisfied)
            }
            Fragment::Verify => Ways::only(first.satisfied),
            Fragment::NonZero => non_zero(first),
            Fragment::AndV => {
                let unsatisfied = self.pile.join(second.dissatisfied, first.satisfied);
                let both = self.pile.join(second.satisfied, first.satisfied);
                Ways::new(unsatisfied, both)
            }
            Fragment::AndB => self.and_b(first, second),
            Fragment::OrB => self.or_b(first, second),
            Fragment::OrC => {
                let second_alone = self.pile.join(second.satisfied, first.dissatisfied);
                Ways::only(self.better(first.satisfied, second_alone))
            }
            Fragment::OrD => {
                let neither = self.pile.join(second.dissatisfied, first.dissatisfied);
                let second_alone = self.pile.join(second.satisfied, first.dissatisfied);
                Ways::new(neither, self.better(first.satisfied, second_alone))
            }
            Fragment::OrI => Ways::new(
                self.named(first.dissatisfied, second.dissatisfied),
                self.named(first.satisfied, second.satisfied),
            ),
            Fragment::AndOr => Ways::new(
                self.and_or(first, second.dissatisfied, third.dissatisfied),
                self.and_or(first, second.satisfied, third.satisfied),
            ),
        }
    }

    fn better(&self, first: Stack, second: Stack) -> Stack {
        first.better(second, self.preference)
    }

    /// The witness shows nothing for a lock.
    fn lock(&mut self, lock: Lock<Provider::Element>) -> Ways {
        Ways::only(match lock {
            Lock::Closed => Stack::UNAVAILABLE,
            Lock::Open => Stack::EMPTY,
            Lock::Noted(noted) => self.pile.unseen(noted),
        })
    }

    fn piece(&mut self, element: Piece<Provider::Element>) -> Stack {
        self.pile.element(element.element, element.length)
    }

    /// Any 32 bytes but the secret dissatisfy it, so whoever sees them may put others.
    fn hash(&mut self, node: &Node, kind: HashKind) -> Ways {
        let source = self.source;
        let any = self.piece(source.any_preimage()).malleable();
        let hash = self.tree.hash_of(node);
        let found = source.preimage(kind, hash);
        let found = found.map(|preimage| self.piece(preimage));
        Ways::new(any, found.unwrap_or(Stack::UNAVAILABLE))
    }

    fn signature(&mut self, key: &'find Key) -> Stack {
        let signature = self.source.signature(key);
        let given = signature.map(|signature| self.piece(signature).signed());
        given.unwrap_or(Stack::UNAVAILABLE)
    }

    fn key(&mut self, node: &Node) -> Ways {
        let tree = self.tree;
        let key = tree.keys_of(node).first();
        let signed = key.map(|key| self.signature(key));
        Ways::new(Stack::ZERO, signed.unwrap_or(Stack::UNAVAILABLE))
    }

    fn key_hash(&mut self, node: &Node) -> Ways {
        let tree = self.tree;
        let Some(key) = tree.keys_of(node).first() else {
            return Ways::new(Stack::UNAVAILABLE, Stack::UNAVAILABLE);
        };
        let shown = self.source.key(key, tree.first_key_bytes(node));
        let shown = shown.map_or(Stack::UNAVAILABLE, |shown| self.piece(shown));
        let signed = self.signature(key);
        Ways::new(
            self.pile.join(Stack::ZERO, shown),
            self.pile.join(signed, shown),
        )
    }

    /// Each key with its signature, or `skipped`.
    fn signatures_or(&mut self, node: &Node, skipped: Stack) -> Vec<Ways> {
        let tree = self.tree;
        let keys = tree.keys_of(node).iter();
        keys.map(|key| Ways::new(skipped, self.signature(key)))
            .collect()
    }

    /// An element that nothing reads, then the signatures in the order of the keys.
    fn multi(&mut self, node: &Node) -> Ways {
        let keys = self.signatures_or(node, Stack::EMPTY);
        let mut unsigned = Stack::ZERO;
        for _ in 0..node.number {
            unsigned = self.pile.join(unsigned, Stack::ZERO);
        }
        let counted = self.counted(Stack::ZERO, keys.iter());
        let signed = counted.with_count(node.number as usize, &mut self.pile);
        Ways::new(unsigned, signed)
    }

    /// An element for each key, signed or not, that of the first key on the top.
    fn multi_a(&mut self, node: &Node) -> Ways {
        let keys = self.signatures_or(node, Stack::ZERO);
        let counted = self.counted(Stack::EMPTY, keys.iter().rev());
        Ways::new(
            counted.with_count(0, &mut self.pile),
            counted.with_count(node.number as usize, &mut self.pile),
        )
    }

    /// The first part runs first: what it takes is on the top.
    fn thresh(&mut self, node: &Node, parts: &[Ways]) -> Ways {
        let counted = self.counted(Stack::EMPTY, parts.iter().rev());
        let threshold = node.number as usize;
        Ways::new(
            counted.with_another_count(threshold, &mut self.pile),
            counted.with_count(threshold, &mut self.pile),
        )
    }

    fn counted<'parts>(
        &self,
        start: Stack,
        parts: impl Iterator<Item = &'parts Ways>,
    ) -> CountedStacks<'parts> {
        let source = self.source;
        CountedStacks::over(start, self.preference, parts, |count| {
            source.allows_comparisons(count)
        })
    }

    /// The first of two parts runs first, so what it takes is on the top.
    fn and_b(&mut self, first: Ways, second: Ways) -> Ways {
        let pile = &mut self.pile;
        let neither = pile.join(second.dissatisfied, first.dissatisfied);
        let second_alone = pile.join(second.satisfied, first.dissatisfied);
        let first_alone = pile.join(second.dissatisfied, first.satisfied);
        // An expression that is dissatisfied for its own sake always can be without a signature: a stranger puts this way in the place of the others.
        let both = pile.join(second.satisfied, first.satisfied);
        let unsatisfied = self.better(self.better(neither, second_alone), first_alone);
        Ways::new(unsatisfied, both)
    }

    fn or_b(&mut self, first: Ways, second: Ways) -> Ways {
        let pile = &mut self.pile;
        let first_alone = pile.join(second.dissatisfied, first.satisfied);
        let second_alone = pile.join(second.satisfied, first.dissatisfied);
        let both = pile.join(second.satisfied, first.satisfied);
        let neither = pile.join(second.dissatisfied, first.dissatisfied);
        let one = self.better(first_alone, second_alone);
        let satisfied = self.better(one, both.malleable());
        Ways::new(neither, satisfied)
    }

    /// One of two branches, with the element that names it on the top.
    fn named(&mut self, first: Stack, second: Stack) -> Stack {
        let first = self.pile.join(first, self.one);
        let second = self.pile.join(second, Stack::ZERO);
        self.better(first, second)
    }

    /// `second` with the first part satisfied, or `third` with the first part dissatisfied.
    fn and_or(&mut self, first: Ways, second: Stack, third: Stack) -> Stack {
        let with_first = self.pile.join(second, first.satisfied);
        let without_first = self.pile.join(third, first.dissatisfied);
        self.better(with_first, without_first)
    }
}

/// Whoever sees the empty element may put what dissatisfies the inside in its place, unless that asks for a signature.
fn non_zero(inside: Ways) -> Ways {
    let other = inside.dissatisfied;
    let is_malleable = other.is_available() && !other.has_signature();
    let zero = if is_malleable {
        Stack::ZERO.malleable()
    } else {
        Stack::ZERO
    };
    Ways::new(zero, inside.satisfied)
}

fn part(parts: &[Ways], place: usize) -> Ways {
    let missing = Ways::new(Stack::UNAVAILABLE, Stack::UNAVAILABLE);
    parts.get(place).copied().unwrap_or(missing)
}
