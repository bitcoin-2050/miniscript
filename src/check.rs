// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Whether an expression says what it seems to say, and is safe to send money to.

use alloc::vec::Vec;
use core::fmt;

use crate::costs::{Costs, PartCosts};
use crate::limits::{
    MAX_BARE_MULTI_KEYS, MAX_INPUT_SCRIPT_BYTES, MAX_OPERATIONS, MAX_STACK_ELEMENTS,
    MAX_WITNESS_ELEMENTS,
};
use crate::number::as_number;
use crate::parse::ParseError;
use crate::sizes::pushed_bytes;
use crate::tree::Node;
use crate::{Expression, Fragment, Kind, Miniscript, ScriptContext};

/// Why no money should be sent to an expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flaw {
    /// Its parts do not fit together: they take from the stack, or leave there, something else than what the others need.
    Invalid,
    /// Somebody else than its signers can change the witness of a spending.
    Malleable,
    /// It can be spent without any signature: whoever sees the witness takes the money.
    NoSignature,
    /// A way to spend it waits for a number of blocks and for a time at once, which no transaction does.
    MixedLocks,
    /// The same key is there twice: a signature for one is good for the other.
    RepeatedKey,
    /// A witness may ask for more operations, or more elements, than there may be.
    TooCostly,
    /// It is only a part of an expression: it does not leave the 1 that a spending must end with.
    OnlyAPart,
    /// Nothing satisfies it.
    Unspendable,
    /// As an output script of its own, it is none of those that are relayed: `pk`, `pkh`, and `multi` of three keys at most.
    NotRelayed,
}

/// The flaws that are accepted, for whoever knows what they ask for: an expression that is already in use, or one that is being studied.
///
/// ```
/// use bitcoin2050_miniscript::{Allowed, Flaw, Miniscript, ScriptContext};
///
/// let text = "and_v(v:pk(alice),pk(alice))";
/// let read_key = |name: &str| Some(name.to_owned());
/// assert!(Miniscript::parse(text, ScriptContext::WitnessV0, read_key).is_err());
///
/// let repeated = Allowed::NOTHING.and(Flaw::RepeatedKey);
/// assert!(Miniscript::parse_allowing(text, ScriptContext::WitnessV0, repeated, read_key).is_ok());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Allowed(u16);

impl Allowed {
    /// An expression that money can be sent to has no flaw.
    pub const NOTHING: Allowed = Allowed(0);
    /// Whatever reads as an expression.
    pub const EVERYTHING: Allowed = Allowed(u16::MAX);

    /// This flaw as well.
    #[must_use]
    pub const fn and(self, flaw: Flaw) -> Allowed {
        Allowed(self.0 | 1 << flaw as u16)
    }

    /// Whether this flaw is accepted.
    #[must_use]
    pub const fn has(self, flaw: Flaw) -> bool {
        self.0 >> flaw as u16 & 1 == 1
    }
}

impl fmt::Display for Flaw {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Flaw::Invalid => "its parts do not fit together",
            Flaw::Malleable => "others than its signers can change its witness",
            Flaw::NoSignature => "it can be spent without any signature",
            Flaw::MixedLocks => {
                "a way to spend it waits for a number of blocks and for a time at once"
            }
            Flaw::RepeatedKey => "the same key is there twice",
            Flaw::TooCostly => "spending it may ask for more operations or elements than allowed",
            Flaw::OnlyAPart => "it is a part of an expression, not a whole one",
            Flaw::Unspendable => "nothing satisfies it",
            Flaw::NotRelayed => "an output with this script of its own is not relayed",
        })
    }
}

/// What is wrong with an expression, and in which part of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Insane {
    /// The smallest part that is wrong by itself, for [`Miniscript::expression`]; the whole expression when no part is.
    pub place: usize,
    /// What is wrong with it.
    pub flaw: Flaw,
}

impl fmt::Display for Insane {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "part {}: {}", self.place, self.flaw)
    }
}

impl core::error::Error for Insane {}

/// Why no expression that money can be sent to is read in a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The text is no expression.
    Unreadable(ParseError),
    /// It is one, and no money should be sent to it.
    Insane(Insane),
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unreadable(error) => error.fmt(formatter),
            Error::Insane(insane) => insane.fmt(formatter),
        }
    }
}

impl core::error::Error for Error {}

impl From<ParseError> for Error {
    fn from(error: ParseError) -> Error {
        Error::Unreadable(error)
    }
}

impl From<Insane> for Error {
    fn from(insane: Insane) -> Error {
        Error::Insane(insane)
    }
}

/// What is known of a part once it is found to be right.
struct Judged {
    costs: PartCosts,
    /// Where its keys start among those of the whole expression.
    first_key: usize,
    /// The last place, among those of the keys that one of its keys repeats.
    last_repeated: Option<usize>,
}

impl AsRef<PartCosts> for Judged {
    fn as_ref(&self) -> &PartCosts {
        &self.costs
    }
}

/// Whether what a witness may ask for is allowed.
pub(crate) fn is_affordable(
    costs: Option<Costs>,
    context: ScriptContext,
    script_bytes: usize,
) -> bool {
    costs.is_none_or(|costs| match context {
        ScriptContext::Bare => {
            costs.operations <= MAX_OPERATIONS
                && costs.witness_bytes as usize <= MAX_INPUT_SCRIPT_BYTES
        }
        ScriptContext::Legacy => {
            let input_bytes = costs.witness_bytes as usize + pushed_bytes(script_bytes);
            costs.operations <= MAX_OPERATIONS && input_bytes <= MAX_INPUT_SCRIPT_BYTES
        }
        ScriptContext::WitnessV0 => {
            costs.operations <= MAX_OPERATIONS && costs.witness_elements <= MAX_WITNESS_ELEMENTS
        }
        ScriptContext::Tapscript => costs.stack_elements <= as_number(MAX_STACK_ELEMENTS),
    })
}

/// For each key, where the same one was last.
pub(crate) fn earlier_places<Key: Ord>(keys: &[Key]) -> Vec<Option<usize>> {
    let mut sorted: Vec<(&Key, usize)> = keys.iter().zip(0..).collect();
    sorted.sort_unstable();
    let mut earlier = alloc::vec![None; keys.len()];
    for pair in sorted.windows(2) {
        if let [(first_key, first_place), (second_key, second_place)] = pair
            && first_key == second_key
            && let Some(before_second) = earlier.get_mut(*second_place)
        {
            *before_second = Some(*first_place);
        }
    }
    earlier
}

#[cfg(test)]
std::thread_local! {
    /// How many times this thread looked at every part of an expression to judge it.
    static JUDGED: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Up to as many keys, each is compared with every other: fewer steps than putting them in order, and nothing to keep.
const FEW_KEYS: usize = 8;

/// Whether the same key is there twice.
fn has_repeated_key<Key: Ord>(keys: &[Key]) -> bool {
    if keys.len() <= FEW_KEYS {
        let mut places = keys.iter().enumerate();
        return places.any(|(place, key)| keys.iter().take(place).any(|other| other == key));
    }
    let mut sorted: Vec<&Key> = keys.iter().collect();
    sorted.sort_unstable();
    sorted.windows(2).any(|pair| pair.first() == pair.last())
}

/// The bit of a relative lock that counts units of 512 seconds, and not blocks, and those of the count (BIP68).
const RELATIVE_LOCK_BITS: u32 = 1 << 22 | RELATIVE_COUNT_BITS;
const RELATIVE_COUNT_BITS: u32 = 0xffff;

impl<Key> Miniscript<Key> {
    /// The numbers of the `older` that open before they seem to: the network reads 65,535 blocks, or units of 512 seconds, at most. `older(4194304)`
    /// is one of them: it counts in units of 512 seconds, and waits for none.
    ///
    /// Nodes take such an expression, and [`Miniscript::check`] does as well. Whoever writes one is better told.
    ///
    /// ```
    /// use bitcoin2050_miniscript::{Miniscript, ScriptContext};
    ///
    /// // 455 days by its number, and no time at all.
    /// let text = "and_v(v:pk(alice),older(65536))";
    /// let read = Miniscript::parse(text, ScriptContext::WitnessV0, |name| Some(name.to_owned()))?;
    /// assert_eq!(read.misleading_locks().collect::<Vec<_>>(), [65_536]);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn misleading_locks(&self) -> impl Iterator<Item = u32> {
        let relative = self.nodes.iter();
        let relative = relative.filter(|node| node.fragment == Fragment::Older);
        relative
            .map(|node| node.number)
            .filter(|lock| lock & !RELATIVE_LOCK_BITS != 0 || lock & RELATIVE_COUNT_BITS == 0)
    }
}

impl<Key: Ord> Miniscript<Key> {
    /// Reads an expression that money can be sent to: one that its signers alone can spend, by the ways that it shows and by no other.
    ///
    /// `read_key` tells what a key is from its text. A key that is read twice must be equal both times: that is how a repeated one is seen.
    ///
    /// # Errors
    ///
    /// What is wrong in the text, and where; or what is wrong with the expression, and in which part.
    pub fn parse(
        text: &str,
        context: ScriptContext,
        read_key: impl FnMut(&str) -> Option<Key>,
    ) -> Result<Miniscript<Key>, Error> {
        Miniscript::parse_allowing(text, context, Allowed::NOTHING, read_key)
    }

    /// The same for an expression that may have the flaws that are `allowed`.
    ///
    /// # Errors
    ///
    /// What is wrong in the text, or the first flaw that is not allowed.
    pub fn parse_allowing(
        text: &str,
        context: ScriptContext,
        allowed: Allowed,
        read_key: impl FnMut(&str) -> Option<Key>,
    ) -> Result<Miniscript<Key>, Error> {
        let read = Miniscript::parse_unchecked(text, context, read_key)?;
        read.check_allowing(allowed)?;
        Ok(read)
    }

    /// Whether money can be sent to the expression: its signers alone can spend it, by the ways that it shows and by no other.
    ///
    /// # Errors
    ///
    /// The first part, in the order of [`Miniscript::expressions`], that is wrong by itself, and what is wrong with it.
    pub fn check(&self) -> Result<(), Insane> {
        self.check_allowing(Allowed::NOTHING)
    }

    /// The same for an expression that may have the flaws that are `allowed`.
    ///
    /// # Errors
    ///
    /// The first part that has a flaw that is not allowed, and that flaw.
    pub fn check_allowing(&self, allowed: Allowed) -> Result<(), Insane> {
        if self.has_no_flaw() {
            return Ok(());
        }
        self.judge_every_part(allowed)
    }

    /// Looks at each part after those that it is made of, and stops at the first that has a flaw that is not `allowed`.
    fn judge_every_part(&self, allowed: Allowed) -> Result<(), Insane> {
        #[cfg(test)]
        JUDGED.set(JUDGED.get() + 1);
        let earlier = earlier_places(&self.keys);
        let mut key_count = 0;
        let mut insane = None;
        let judge = |place: usize, node: &Node, parts: &[Judged]| {
            let own_keys = key_count..key_count + node.key_count();
            key_count = own_keys.end;
            let first_key = parts.first().map_or(own_keys.start, |part| part.first_key);
            let own_repeated = earlier.get(own_keys).and_then(|own| own.iter().max());
            let below = parts.iter().map(|part| part.last_repeated).max();
            let last_repeated = own_repeated.copied().max(below).flatten();
            let judged = Judged {
                costs: PartCosts::of_parts(node.kind, &self.shape_of(node), parts),
                first_key,
                last_repeated,
            };
            let flaw = self.flaw_of(place, node, &judged, allowed);
            match flaw {
                None => Some(judged),
                Some(flaw) => {
                    insane = Some(Insane { place, flaw });
                    None
                }
            }
        };
        self.evaluate(judge);
        insane.map_or(Ok(()), Err)
    }

    /// Whether nothing at all is wrong with it, by what was noted of every part when it was made: only the keys are looked at again.
    fn has_no_flaw(&self) -> bool {
        let (Some(known), Some(root)) = (self.known, self.nodes.last()) else {
            return false;
        };
        let is_relayed = self.context != ScriptContext::Bare || self.is_known_output();
        known.is_fit_everywhere
            && known.common_kind.has(kind!("mk"))
            && root.kind.has(kind!("Bs"))
            && known.costs.to_satisfy().is_some()
            && is_relayed
            && !has_repeated_key(&self.keys)
    }

    /// What is wrong with a part whose own parts are right, but for what is `allowed`.
    fn flaw_of(
        &self,
        place: usize,
        node: &Node,
        judged: &Judged,
        allowed: Allowed,
    ) -> Option<Flaw> {
        let is_whole = place + 1 == self.nodes.len();
        let costs = judged.costs.to_satisfy();
        let is_repeated = judged.last_repeated >= Some(judged.first_key);
        let is_right = |flaw: Flaw| match flaw {
            Flaw::Invalid => node.is_valid(self.context),
            Flaw::Malleable => node.kind.has(kind!("m")),
            Flaw::NoSignature => !is_whole || node.kind.has(kind!("s")),
            Flaw::MixedLocks => node.kind.has(kind!("k")),
            Flaw::RepeatedKey => !is_repeated,
            Flaw::TooCostly => is_affordable(costs, self.context, node.script_bytes()),
            Flaw::OnlyAPart => !is_whole || node.kind.has(kind!("B")),
            Flaw::Unspendable => !is_whole || costs.is_some(),
            Flaw::NotRelayed => {
                !is_whole || self.context != ScriptContext::Bare || self.is_known_output()
            }
        };
        let mut flaws = IN_ORDER.into_iter();
        flaws.find(|flaw| !allowed.has(*flaw) && !is_right(*flaw))
    }

    /// Whether the expression is, as an output script of its own, one of those that are relayed.
    fn is_known_output(&self) -> bool {
        let root = self.root();
        if root.fragment() == Fragment::Multi {
            return root.keys().len() <= MAX_BARE_MULTI_KEYS;
        }
        let is_a_key = |part: Expression<'_, Key>| {
            matches!(part.fragment(), Fragment::Key | Fragment::KeyHash)
        };
        root.fragment() == Fragment::Check && root.children().into_iter().all(is_a_key)
    }
}

/// The flaws, the one that is told first when there are several.
const IN_ORDER: [Flaw; 9] = [
    Flaw::Invalid,
    Flaw::Malleable,
    Flaw::NoSignature,
    Flaw::MixedLocks,
    Flaw::RepeatedKey,
    Flaw::TooCostly,
    Flaw::OnlyAPart,
    Flaw::Unspendable,
    Flaw::NotRelayed,
];

#[cfg(test)]
mod tests {
    use std::format;
    use std::string::{String, ToString};
    use std::vec::Vec;

    use super::*;

    const SOUND: [&str; 5] = [
        "pk(A)",
        "or_d(pk(A),and_v(v:pkh(B),older(4320)))",
        "andor(multi(2,A,B,C),or_i(and_v(v:pkh(D),older(1008)),pk(E)),and_v(v:multi(2,F,G),after(900000)))",
        "thresh(2,pk(A),s:pk(B),sln:older(144))",
        "thresh(3,pk(A),s:pk(B),s:pk(C),s:pk(D),s:pk(E),s:pk(F),s:pk(G),s:pk(H),s:pk(I),s:pk(J))",
    ];

    /// Each has one flaw, somewhere below its top or at its top.
    const FLAWED: [(&str, Flaw); 7] = [
        ("and_v(pk(A),pk(B))", Flaw::Invalid),
        ("or_b(un:multi(2,A,B),al:older(16))", Flaw::Malleable),
        ("or_d(pk(A),older(144))", Flaw::NoSignature),
        (
            "and_v(v:pk(A),and_v(v:after(100),after(500000001)))",
            Flaw::MixedLocks,
        ),
        ("or_d(pk(A),and_v(v:pk(B),pk(A)))", Flaw::RepeatedKey),
        ("pk_k(A)", Flaw::OnlyAPart),
        ("and_v(v:pk(A),0)", Flaw::Unspendable),
    ];

    fn read(text: &str) -> Miniscript<String> {
        let read_key = |key: &str| Some(key.to_string());
        Miniscript::parse_unchecked(text, ScriptContext::WitnessV0, read_key).unwrap()
    }

    /// More keys than are compared one with every other, the last one `last`.
    fn many_keys(last: &str) -> Miniscript<String> {
        let others: Vec<String> = (1..=FEW_KEYS)
            .map(|place| format!(",s:pk(K{place})"))
            .collect();
        read(&format!("thresh(2,pk(K0){},s:pk({last}))", others.concat()))
    }

    #[test]
    fn passing_a_sound_expression_is_found_sound_without_its_parts() {
        let before = JUDGED.get();
        for text in SOUND {
            assert_eq!(read(text).check(), Ok(()), "{text}");
        }
        assert_eq!(many_keys("other").check(), Ok(()));
        assert_eq!(JUDGED.get(), before);
    }

    #[test]
    fn breaking_a_flaw_is_told_with_its_place_by_the_long_way() {
        let before = JUDGED.get();
        for (text, flaw) in FLAWED {
            let found = read(text).check().map_err(|insane| insane.flaw);
            assert_eq!(found, Err(flaw), "{text}");
        }
        assert_eq!(JUDGED.get(), before + FLAWED.len());
        let repeated = many_keys("K3").check().unwrap_err();
        assert_eq!(repeated.flaw, Flaw::RepeatedKey);
    }

    #[test]
    fn neutral_the_short_way_and_the_long_one_say_the_same() {
        let flawed = FLAWED.into_iter().map(|(text, _)| text);
        for text in SOUND.into_iter().chain(flawed) {
            let expression = read(text);
            let by_every_part = expression.judge_every_part(Allowed::NOTHING);
            assert_eq!(expression.has_no_flaw(), by_every_part.is_ok(), "{text}");
            assert_eq!(expression.check(), by_every_part, "{text}");
        }
    }

    #[test]
    fn inverse_a_flaw_that_is_allowed_is_one_no_more() {
        for (text, flaw) in FLAWED {
            let expression = read(text);
            let allowed = Allowed::NOTHING.and(flaw);
            let others = expression.check_allowing(allowed);
            assert!(
                others.err().is_none_or(|insane| insane.flaw != flaw),
                "{text}"
            );
            assert_eq!(
                expression.check_allowing(Allowed::EVERYTHING),
                Ok(()),
                "{text}"
            );
        }
    }

    /// Keys written whole make a script longer, and what was noted of every part is noted again.
    #[test]
    fn derived_what_is_known_of_every_part_follows_the_lengths_of_the_keys() {
        const LONG_KEY_BYTES: usize = 65;
        let read_key = |key: &str| Some(key.to_string());
        let text = "or_d(pk(A),and_v(v:pkh(B),older(4320)))";
        let short = Miniscript::parse_unchecked(text, ScriptContext::Legacy, read_key).unwrap();

        let long = short.clone().with_key_lengths(|_| LONG_KEY_BYTES).unwrap();

        assert_ne!(long.known, short.known);
        assert_eq!(long.known, long.known_of_every_part());
        assert_eq!(long.check(), long.judge_every_part(Allowed::NOTHING));
    }
}
