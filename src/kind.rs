// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The type of an expression (BIP379): what it takes from the stack, what it leaves there, and what a stranger may change of its witness.

use core::fmt;
use core::ops::{BitAnd, BitOr};

use crate::{Fragment, ScriptContext};

/// `Kind::from_letters` worked out when this is compiled.
macro_rules! kind {
    ($letters:literal) => {
        const { Kind::from_letters($letters) }
    };
}

/// The letters of a type, the four basic ones first, in the order of their bits.
const LETTERS: &[u8; 19] = b"BVKWzonduefsmxghijk";

/// The type of an expression: one basic type, `B`, `V`, `K` or `W`, and the properties `zonduefsmxghijk` that it has.
///
/// Those of the first line are the ones of BIP379:
///
/// - `z`, `o`, `n`, `d`, `u`: it takes no element, exactly one, one that is not zero; it can be dissatisfied; it leaves a 1 exactly;
/// - `e`, `f`, `s`, `m`: its dissatisfaction, its satisfaction and its witness, as a stranger may change them;
/// - `x`: its last operation has no form that verifies as well;
/// - `g`, `h`, `i`, `j`: it has a relative lock in time or in blocks, an absolute one in time or in blocks;
/// - `k`: no way to satisfy it needs locks in time and in blocks together.
#[derive(Clone, Copy, PartialEq, Eq, Default, Hash)]
pub struct Kind(u32);

impl Kind {
    /// No type at all: the parts of the expression do not fit together.
    pub(crate) const NONE: Kind = Kind(0);

    /// The type of `letters`.
    pub(crate) const fn from_letters(letters: &str) -> Kind {
        let mut letters = letters.as_bytes();
        let mut bits = 0;
        while let [letter, others @ ..] = letters {
            let bit = bit_of(*letter);
            assert!(bit != 0, "no type has this letter");
            bits |= bit;
            letters = others;
        }
        Kind(bits)
    }

    /// The type of `fragment` made of parts of these types, in the order in which they are written; `None` when they do not fit together. `number`
    /// is the threshold, or the value of a lock.
    ///
    /// ```
    /// use bitcoin2050_miniscript::{Fragment, Kind, ScriptContext};
    ///
    /// let context = ScriptContext::WitnessV0;
    /// let key = Kind::of_fragment(Fragment::Key, 0, &[], context).ok_or("a key has a type")?;
    /// let signed = Kind::of_fragment(Fragment::Check, 0, &[key], context).ok_or("a key can be checked")?;
    /// assert!(signed.has_letter('B') && signed.has_letter('s'));
    /// // `and_v` needs a first part that leaves nothing.
    /// assert_eq!(Kind::of_fragment(Fragment::AndV, 0, &[signed, signed], context), None);
    /// # Ok::<(), &str>(())
    /// ```
    #[must_use]
    pub fn of_fragment(
        fragment: Fragment,
        number: u32,
        parts: &[Kind],
        context: ScriptContext,
    ) -> Option<Kind> {
        let is_whole = match fragment.part_count() {
            Some(count) => count == parts.len(),
            None if fragment == Fragment::Thresh => !parts.is_empty(),
            None => parts.is_empty(),
        };
        let kind = Kind::compute(&Parts {
            fragment,
            number,
            children: parts,
            context,
        });
        Some(kind).filter(|kind| is_whole && kind.is_valid())
    }

    /// Whether it has every property of `other`: whatever takes a part of type `other` takes one of this type.
    #[must_use]
    pub const fn is_at_least(self, other: Kind) -> bool {
        self.has(other)
    }

    /// Whether it has every property of `wanted`.
    pub(crate) const fn has(self, wanted: Kind) -> bool {
        wanted.0 & !self.0 == 0
    }

    /// Itself, but for the letters of `other`.
    #[cfg(feature = "policy")]
    pub(crate) const fn without(self, other: Kind) -> Kind {
        Kind(self.0 & !other.0)
    }

    /// Itself, or nothing unless `condition`.
    const fn when(self, condition: bool) -> Kind {
        if condition { self } else { Kind::NONE }
    }

    /// Whether the parts of the expression fit together.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.0 != 0
    }

    /// Whether it has the property, or the basic type, of `letter`; `false` for a letter that is none.
    #[must_use]
    pub fn has_letter(self, letter: char) -> bool {
        let place = LETTERS
            .iter()
            .position(|known| char::from(*known) == letter);
        place.is_some_and(|place| self.0 >> place & 1 == 1)
    }

    /// The type of an expression from its parts; [`Kind::NONE`] when they do not fit together.
    pub(crate) fn compute<Child: AsRef<Kind>>(parts: &Parts<'_, Child>) -> Kind {
        parts.combined().if_one_basic_type()
    }

    /// Itself when it has one basic type; [`Kind::NONE`] otherwise: the parts do not fit together.
    pub(crate) fn if_one_basic_type(self) -> Kind {
        let basic_types = (self & kind!("BVKW")).0;
        if basic_types.is_power_of_two() {
            self
        } else {
            Kind::NONE
        }
    }
}

impl AsRef<Kind> for Kind {
    fn as_ref(&self) -> &Kind {
        self
    }
}

/// The bit of a letter, none for what is no letter of a type.
const fn bit_of(letter: u8) -> u32 {
    let mut letters = LETTERS.as_slice();
    let mut bit = 1;
    while let [known, others @ ..] = letters {
        if *known == letter {
            return bit;
        }
        letters = others;
        bit <<= 1;
    }
    0
}

impl fmt::Debug for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

/// Its letters, the basic type first.
impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for letter in LETTERS.iter().map(|letter| char::from(*letter)) {
            if self.has_letter(letter) {
                write!(formatter, "{letter}")?;
            }
        }
        Ok(())
    }
}

/// What the type of an expression depends on.
pub(crate) struct Parts<'children, Child> {
    pub(crate) fragment: Fragment,
    /// The threshold, or the value of a lock.
    pub(crate) number: u32,
    pub(crate) children: &'children [Child],
    pub(crate) context: ScriptContext,
}

/// The bit of a relative lock that counts time, and not blocks (BIP68).
const RELATIVE_TIME_FLAG: u32 = 1 << 22;
/// The first absolute lock that is a time, and not a height.
const FIRST_LOCK_TIME: u32 = 500_000_000;

impl<Child: AsRef<Kind>> Parts<'_, Child> {
    fn child(&self, place: usize) -> Kind {
        self.children
            .get(place)
            .map_or(Kind::NONE, |child| *child.as_ref())
    }

    fn combined(&self) -> Kind {
        let (first, second, third) = (self.child(0), self.child(1), self.child(2));
        match self.fragment {
            Fragment::False => kind!("Bzudemsxk"),
            Fragment::True => kind!("Bzufmxk"),
            Fragment::Key => kind!("Konudemsxk"),
            Fragment::KeyHash => kind!("Knudemsxk"),
            Fragment::Older if self.number & RELATIVE_TIME_FLAG != 0 => kind!("Bzfmxkg"),
            Fragment::Older => kind!("Bzfmxkh"),
            Fragment::After if self.number >= FIRST_LOCK_TIME => kind!("Bzfmxki"),
            Fragment::After => kind!("Bzfmxkj"),
            Fragment::Sha256 | Fragment::Hash256 | Fragment::Ripemd160 | Fragment::Hash160 => {
                kind!("Bonudmk")
            }
            Fragment::Multi => kind!("Bnudemsk"),
            Fragment::MultiA => kind!("Budemsk"),
            Fragment::Alt => alt(first),
            Fragment::Swap => swap(first),
            Fragment::Check => check(first),
            Fragment::DupIf => dup_if(first, self.context),
            Fragment::Verify => verify(first),
            Fragment::NonZero => non_zero(first),
            Fragment::ZeroNotEqual => zero_not_equal(first),
            Fragment::AndV => and_v(first, second),
            Fragment::AndB => and_b(first, second),
            Fragment::OrB => or_b(first, second),
            Fragment::OrC => or_c(first, second),
            Fragment::OrD => or_d(first, second),
            Fragment::OrI => or_i(first, second, self.context),
            Fragment::AndOr => and_or(first, second, third),
            Fragment::Thresh => self.thresh(),
        }
    }

    /// Every child leaves a 0 or a 1, the first one on the stack and the others beside it.
    fn thresh(&self) -> Kind {
        let mut argument_count = 0_u32;
        let mut signed_count = 0_usize;
        let mut common = kind!("em");
        let mut locks = kind!("k");
        let mut wanted = kind!("Bdu");
        for child in self.children.iter().map(|child| *child.as_ref()) {
            if !child.has(wanted) {
                return Kind::NONE;
            }
            wanted = kind!("Wdu");
            common = common & child;
            signed_count += usize::from(child.has(kind!("s")));
            argument_count = argument_count.saturating_add(child.argument_count());
            let stays_apart = self.number <= 1 || !locks.has_other_locks_than(child);
            let is_unmixed = (locks & child).has(kind!("k")) && stays_apart;
            locks = ((locks | child) & kind!("ghij")) | kind!("k").when(is_unmixed);
        }
        let threshold = usize::try_from(self.number).unwrap_or(usize::MAX);
        let left_out_count = self.children.len().saturating_sub(threshold);
        kind!("Bdu")
            | locks
            | kind!("z").when(argument_count == 0)
            | kind!("o").when(argument_count == 1)
            | kind!("e").when(common.has(kind!("e")) && signed_count == self.children.len())
            | kind!("m").when(common.has(kind!("em")) && signed_count >= left_out_count)
            | kind!("s").when(signed_count > left_out_count)
    }
}

impl Kind {
    /// How many elements it takes: none, one, or two for any other number.
    fn argument_count(self) -> u32 {
        if self.has(kind!("z")) {
            0
        } else if self.has(kind!("o")) {
            1
        } else {
            2
        }
    }

    /// The kind of lock that `fragment` is with this number: `g`, `h`, `i` or `j`.
    #[cfg(feature = "policy")]
    pub(crate) fn of_lock(fragment: Fragment, number: u32) -> Kind {
        let parts: Parts<'_, Kind> = Parts {
            fragment,
            number,
            children: &[],
            context: ScriptContext::WitnessV0,
        };
        Kind::compute(&parts) & kind!("ghij")
    }

    /// Whether one of the two has a lock in time where the other has one in blocks.
    pub(crate) fn has_other_locks_than(self, other: Kind) -> bool {
        let is_mixed = |time: Kind, blocks: Kind| {
            (self.has(time) && other.has(blocks)) || (self.has(blocks) && other.has(time))
        };
        is_mixed(kind!("g"), kind!("h")) || is_mixed(kind!("i"), kind!("j"))
    }

    /// `k` for two expressions that are satisfied together.
    fn locks_together(self, other: Kind) -> Kind {
        let is_unmixed = (self & other).has(kind!("k")) && !self.has_other_locks_than(other);
        kind!("k").when(is_unmixed) | ((self | other) & kind!("ghij"))
    }

    /// `k` for two expressions of which one is satisfied.
    fn locks_apart(self, other: Kind) -> Kind {
        ((self | other) & kind!("ghij")) | (self & other & kind!("k"))
    }
}

pub(crate) fn alt(inside: Kind) -> Kind {
    kind!("W").when(inside.has(kind!("B"))) | (inside & kind!("udfemsghijk")) | kind!("x")
}

pub(crate) fn swap(inside: Kind) -> Kind {
    kind!("W").when(inside.has(kind!("Bo"))) | (inside & kind!("udfemsxghijk"))
}

pub(crate) fn zero_not_equal(inside: Kind) -> Kind {
    (inside & kind!("Bzondfemsghijk")) | kind!("ux")
}

pub(crate) fn check(inside: Kind) -> Kind {
    kind!("B").when(inside.has(kind!("K"))) | (inside & kind!("ondfemghijk")) | kind!("us")
}

pub(crate) fn dup_if(inside: Kind, context: ScriptContext) -> Kind {
    // Inside a leaf the network itself asks that `OP_IF` reads an exact 1, and that 1 is what is left.
    let leaves_an_exact_one = context == ScriptContext::Tapscript;
    let is_choice_fixed = context.is_spent_by_a_witness();
    kind!("B").when(inside.has(kind!("Vz")))
        | kind!("u").when(leaves_an_exact_one)
        | kind!("o").when(inside.has(kind!("z")))
        | kind!("e").when(is_choice_fixed && inside.has(kind!("f")))
        | (inside & kind!("m")).when(is_choice_fixed)
        | (inside & kind!("sghijk"))
        | kind!("ndx")
}

pub(crate) fn verify(inside: Kind) -> Kind {
    kind!("V").when(inside.has(kind!("B"))) | (inside & kind!("zonmsghijk")) | kind!("fx")
}

pub(crate) fn non_zero(inside: Kind) -> Kind {
    kind!("B").when(inside.has(kind!("Bn")))
        | kind!("e").when(inside.has(kind!("f")))
        | (inside & kind!("oumsghijk"))
        | kind!("ndx")
}

/// What two expressions take one after the other: one element if one of them takes one and the other none, and one that is not zero if the first
/// that takes any does.
fn arguments_in_turn(first: Kind, second: Kind) -> Kind {
    let either = first | second;
    (either & kind!("o")).when(either.has(kind!("z")))
        | (first & kind!("n"))
        | (second & kind!("n")).when(first.has(kind!("z")))
}

#[inline]
pub(crate) fn and_v(first: Kind, second: Kind) -> Kind {
    (second & kind!("BVK")).when(first.has(kind!("V")))
        | arguments_in_turn(first, second)
        | first.locks_together(second)
        | (first & second & kind!("mz"))
        | ((first | second) & kind!("s"))
        | kind!("f").when(second.has(kind!("f")) || first.has(kind!("s")))
        | (second & kind!("ux"))
}

#[inline]
pub(crate) fn and_b(first: Kind, second: Kind) -> Kind {
    let both = first & second;
    let is_forced = both.has(kind!("f")) || first.has(kind!("sf")) || second.has(kind!("sf"));
    (first & kind!("B")).when(second.has(kind!("W")))
        | arguments_in_turn(first, second)
        | first.locks_together(second)
        | (both & kind!("e")).when(both.has(kind!("s")))
        | (both & kind!("dzm"))
        | ((first | second) & kind!("s"))
        | kind!("f").when(is_forced)
        | kind!("ux")
}

#[inline]
pub(crate) fn or_b(first: Kind, second: Kind) -> Kind {
    let (either, both) = (first | second, first & second);
    let is_safe = either.has(kind!("s")) && both.has(kind!("e"));
    kind!("B").when(first.has(kind!("Bd")) && second.has(kind!("Wd")))
        | first.locks_apart(second)
        | (either & kind!("o")).when(either.has(kind!("z")))
        | (both & kind!("m")).when(is_safe)
        | (both & kind!("zse"))
        | kind!("dux")
}

/// What `or_c` and `or_d` share: the second one is looked at when the first is dissatisfied.
fn or_else(first: Kind, second: Kind) -> Kind {
    let (either, both) = (first | second, first & second);
    first.locks_apart(second)
        | (first & kind!("o")).when(second.has(kind!("z")))
        | (both & kind!("m")).when(first.has(kind!("e")) && either.has(kind!("s")))
        | (both & kind!("zs"))
}

#[inline]
pub(crate) fn or_c(first: Kind, second: Kind) -> Kind {
    (second & kind!("V")).when(first.has(kind!("Bdu"))) | or_else(first, second) | kind!("fx")
}

#[inline]
pub(crate) fn or_d(first: Kind, second: Kind) -> Kind {
    (second & kind!("B")).when(first.has(kind!("Bdu")))
        | or_else(first, second)
        | (second & kind!("ufde"))
        | kind!("x")
}

/// A witness names a branch by an exact 1 or by nothing, or is not relayed. Before segwit any other true or false element names it as well: whoever
/// sees the spending may put one in its place.
#[inline]
pub(crate) fn or_i(first: Kind, second: Kind, context: ScriptContext) -> Kind {
    let (either, both) = (first | second, first & second);
    let is_choice_fixed = context.is_spent_by_a_witness();
    (both & kind!("VBKufs"))
        | first.locks_apart(second)
        | kind!("o").when(both.has(kind!("z")))
        | (either & kind!("e")).when(is_choice_fixed && either.has(kind!("f")))
        | (both & kind!("m")).when(is_choice_fixed && either.has(kind!("s")))
        | (either & kind!("d"))
        | kind!("x")
}

/// `first` and `second`, or else `third`.
#[inline]
pub(crate) fn and_or(first: Kind, second: Kind, third: Kind) -> Kind {
    let branches = second & third;
    let all = first & branches;
    let any = first | second | third;
    let arguments = first | branches;
    let is_forcing = first.has(kind!("s")) || second.has(kind!("f"));
    let is_unmixed = all.has(kind!("k")) && !first.has_other_locks_than(second);
    (branches & kind!("BVK")).when(first.has(kind!("Bdu")))
        | (all & kind!("z"))
        | (arguments & kind!("o")).when(arguments.has(kind!("z")))
        | (branches & kind!("u"))
        | (third & kind!("fe")).when(is_forcing)
        | (third & kind!("d"))
        | (all & kind!("m")).when(first.has(kind!("e")) && any.has(kind!("s")))
        | (third & (first | second) & kind!("s"))
        | (any & kind!("ghij"))
        | kind!("k").when(is_unmixed)
        | kind!("x")
}

impl BitOr for Kind {
    type Output = Kind;

    fn bitor(self, other: Kind) -> Kind {
        Kind(self.0 | other.0)
    }
}

impl BitAnd for Kind {
    type Output = Kind;

    fn bitand(self, other: Kind) -> Kind {
        Kind(self.0 & other.0)
    }
}
