// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! An expression read from its text.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::fragment::Shape;
use crate::text::Text;
use crate::tree::Builder;
use crate::{Fragment, Miniscript, ScriptContext};

/// Why a text is no expression, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError {
    /// Where the text stops making sense, in bytes from its start.
    pub position: usize,
    /// What is wrong there.
    pub reason: ParseErrorReason,
}

/// What is wrong in a text that is no expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseErrorReason {
    /// No fragment has this name.
    UnknownFragment,
    /// No condition of a policy has this name.
    UnknownCondition,
    /// No wrapper has this letter.
    UnknownWrapper,
    /// `vv:`: what is verified leaves nothing to verify again.
    VerifiedTwice,
    /// Another character is needed here.
    Expected(char),
    /// The expression is over, and the text is not.
    TextLeft,
    /// `read_key` does not know this key.
    UnknownKey,
    /// The hash is not in hexadecimal digits, or has too many of them or too few.
    BadHash,
    /// The number has something else than digits, or is out of its range.
    BadNumber,
    /// More are needed than there are, or none.
    BadThreshold,
    /// In a policy without weights, a threshold of all its parts, or of one of them: `and` and `or` say it, and each policy is written in one way.
    UselessThreshold,
    /// A `multi` of more than 20 keys, or a `multi_a` of more than 999.
    TooManyKeys,
    /// `multi` in a leaf, or `multi_a` in a witness script.
    WrongContext,
    /// The script would be larger than its context allows.
    TooLong,
}

impl fmt::Display for ParseErrorReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            ParseErrorReason::Expected(wanted) => {
                return write!(formatter, "'{wanted}' is missing");
            }
            ParseErrorReason::UnknownFragment => "no fragment has this name",
            ParseErrorReason::UnknownCondition => "no condition has this name",
            ParseErrorReason::UnknownWrapper => "no wrapper has this letter",
            ParseErrorReason::VerifiedTwice => "'v' twice in a row",
            ParseErrorReason::TextLeft => "the expression is over before the text",
            ParseErrorReason::UnknownKey => "this is no key",
            ParseErrorReason::BadHash => "this is no hash of the right length",
            ParseErrorReason::BadNumber => "the number is missing or out of range",
            ParseErrorReason::BadThreshold => "more are needed than there are, or none",
            ParseErrorReason::UselessThreshold => {
                "a threshold of all its parts is written 'and', and of one of them 'or'"
            }
            ParseErrorReason::TooManyKeys => "too many keys",
            ParseErrorReason::WrongContext => "this fragment is for the other kind of script",
            ParseErrorReason::TooLong => "the script would be too long",
        };
        formatter.write_str(reason)
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "at byte {}: {}", self.position, self.reason)
    }
}

impl core::error::Error for ParseErrorReason {}

impl core::error::Error for ParseError {}

/// What is left to do once the expression that is being read is over.
#[derive(Clone, Copy)]
enum Step {
    /// Read an expression and the wrappers before it.
    Expression,
    /// Read a character.
    Character(u8),
    /// The last expressions become parts of this one, `count` of them.
    Combine { fragment: Fragment, count: usize },
    /// A constant follows the last expression, as another part of the same.
    Constant(Fragment),
    /// The next part of a `thresh`, or its end.
    ThreshPart { threshold: u32, count: usize },
}

struct Reader<'text, Key, ReadKey> {
    text: Text<'text>,
    steps: Vec<Step>,
    builder: Builder<Key>,
    /// The bytes that the script has for what was read.
    script_bytes: usize,
    /// How many expressions must still come, for those that are open. Each will have a byte at least.
    awaited: usize,
    read_key: ReadKey,
}

impl<Key> Miniscript<Key> {
    /// Reads an expression and says nothing of what it is worth: it may be one that nobody can spend, or that anybody can.
    ///
    /// [`Miniscript::parse`] is the one to use for an expression that money will be sent to. This one is for whoever wants to show what is
    /// wrong with it, with [`Miniscript::check`].
    ///
    /// # Errors
    ///
    /// What is wrong in the text, and where.
    pub fn parse_unchecked(
        text: &str,
        context: ScriptContext,
        read_key: impl FnMut(&str) -> Option<Key>,
    ) -> Result<Miniscript<Key>, ParseError> {
        let mut reader = Reader {
            text: Text::new(text),
            steps: vec![Step::Expression],
            builder: Builder::new(context),
            script_bytes: 0,
            awaited: 1,
            read_key,
        };
        while let Some(step) = reader.steps.pop() {
            reader.take(step)?;
        }
        reader.text.finish()?;
        let end = reader.text.error(ParseErrorReason::TooLong);
        let is_short = |read: &Miniscript<Key>| read.script_bytes() <= context.max_script_bytes();
        reader.builder.finish().filter(is_short).ok_or(end)
    }
}

impl<Key, ReadKey: FnMut(&str) -> Option<Key>> Reader<'_, Key, ReadKey> {
    fn take(&mut self, step: Step) -> Result<(), ParseError> {
        match step {
            Step::Expression => {
                self.awaited = self.awaited.saturating_sub(1);
                self.wrappers()?;
                self.fragment()
            }
            Step::Character(wanted) => self.text.character(wanted),
            Step::Combine { fragment, count } => {
                self.builder.combine(fragment, 0, count);
                Ok(())
            }
            Step::Constant(fragment) => {
                self.builder.add_bare(fragment, 0);
                Ok(())
            }
            Step::ThreshPart { threshold, count } => self.thresh_part(threshold, count),
        }
    }

    /// Counts the bytes of a fragment before anything is kept for it: of one whose bytes depend on nothing else.
    fn make_room(&mut self, fragment: Fragment) -> Result<(), ParseError> {
        self.make_room_for(fragment, 0, 0)
    }

    /// The same for a lock, a `thresh` or a `multi`, with its number and what it has several of.
    fn make_room_for(
        &mut self,
        fragment: Fragment,
        number: u32,
        count: usize,
    ) -> Result<(), ParseError> {
        let context = self.builder.context();
        let shape = Shape {
            fragment,
            number,
            count,
            long_key_count: 0,
            context,
        };
        self.script_bytes = self.script_bytes.saturating_add(shape.own_bytes());
        self.check_room(self.script_bytes)
    }

    /// Whether a script has as many bytes.
    fn check_room(&self, needed_bytes: usize) -> Result<(), ParseError> {
        if needed_bytes > self.builder.context().max_script_bytes() {
            return Err(self.text.error(ParseErrorReason::TooLong));
        }
        Ok(())
    }

    /// An expression comes next.
    fn expect_expression(&mut self) {
        self.awaited = self.awaited.saturating_add(1);
        self.steps.push(Step::Expression);
    }

    fn combine_later(&mut self, fragment: Fragment, count: usize) -> Result<(), ParseError> {
        self.make_room(fragment)?;
        self.steps.push(Step::Combine { fragment, count });
        Ok(())
    }

    /// The letters before a colon, if there is one.
    fn wrappers(&mut self) -> Result<(), ParseError> {
        let bytes = self.text.left().as_bytes();
        let is_letter = |byte: &&u8| byte.is_ascii_lowercase();
        let letter_count = bytes.iter().skip(1).take_while(is_letter).count() + 1;
        if bytes.get(letter_count) != Some(&b':') {
            return Ok(());
        }
        let mut before = None;
        for letter in bytes.iter().take(letter_count).copied() {
            if letter == b'v' && before == Some(b'v') {
                return Err(self.text.error(ParseErrorReason::VerifiedTwice));
            }
            self.wrapper(letter)?;
            before = Some(letter);
            self.text.position += 1;
        }
        self.text.position += 1;
        Ok(())
    }

    /// One wrapper, or one of the three letters that stand for something longer: `t:X` for `and_v(X,1)`, `u:X` for `or_i(X,0)` and `l:X` for
    /// `or_i(0,X)`.
    fn wrapper(&mut self, letter: u8) -> Result<(), ParseError> {
        match letter {
            b't' => {
                self.make_room(Fragment::True)?;
                self.combine_later(Fragment::AndV, 2)?;
                self.steps.push(Step::Constant(Fragment::True));
            }
            b'u' => {
                self.make_room(Fragment::False)?;
                self.combine_later(Fragment::OrI, 2)?;
                self.steps.push(Step::Constant(Fragment::False));
            }
            b'l' => {
                self.make_room(Fragment::False)?;
                self.builder.add_bare(Fragment::False, 0);
                self.combine_later(Fragment::OrI, 2)?;
            }
            _ => {
                let fragment = Fragment::of_wrapper(char::from(letter));
                let unknown = self.text.error(ParseErrorReason::UnknownWrapper);
                self.combine_later(fragment.ok_or(unknown)?, 1)?;
            }
        }
        Ok(())
    }

    /// A constant, or a name and what is between its parentheses.
    fn fragment(&mut self) -> Result<(), ParseError> {
        let constant = match self.text.next_byte() {
            Some(b'0') => Some(Fragment::False),
            Some(b'1') => Some(Fragment::True),
            _ => None,
        };
        if let Some(constant) = constant {
            self.make_room(constant)?;
            self.text.position += 1;
            self.builder.add_bare(constant, 0);
            return Ok(());
        }
        let name = self.text.next_name();
        let unknown = self.text.error(ParseErrorReason::UnknownFragment);
        if !self.text.left()[name.len()..].starts_with('(') {
            return Err(unknown);
        }
        // `pk` and `pkh` stand for a key, or its hash, and the signature that is checked with it.
        match name {
            "pk" => self.checked_key(Fragment::Key, name.len()),
            "pkh" => self.checked_key(Fragment::KeyHash, name.len()),
            "and_n" => {
                self.text.position += name.len() + 1;
                self.make_room(Fragment::False)?;
                self.combine_later(Fragment::AndOr, 3)?;
                self.steps.push(Step::Constant(Fragment::False));
                self.parts_between_parentheses(2)
            }
            _ => {
                let fragment = Fragment::of_name(name).ok_or(unknown)?;
                self.text.position += name.len() + 1;
                self.named(fragment)
            }
        }
    }

    fn checked_key(&mut self, fragment: Fragment, name_bytes: usize) -> Result<(), ParseError> {
        self.text.position += name_bytes + 1;
        self.make_room(Fragment::Check)?;
        self.key(fragment)?;
        self.builder.combine(Fragment::Check, 0, 1);
        Ok(())
    }

    /// What is between the parentheses of `fragment`, the first one read.
    fn named(&mut self, fragment: Fragment) -> Result<(), ParseError> {
        match fragment {
            Fragment::Key | Fragment::KeyHash => self.key(fragment),
            Fragment::Older | Fragment::After => self.lock(fragment),
            Fragment::Sha256 | Fragment::Hash256 | Fragment::Ripemd160 | Fragment::Hash160 => {
                self.hash(fragment)
            }
            Fragment::Multi | Fragment::MultiA => self.multisig(fragment),
            Fragment::Thresh => {
                let threshold = self.text.number(Text::before_comma)?;
                self.make_room_for(fragment, threshold, 1)?;
                self.steps.push(Step::ThreshPart {
                    threshold,
                    count: 1,
                });
                self.expect_expression();
                Ok(())
            }
            Fragment::AndV
            | Fragment::AndB
            | Fragment::OrB
            | Fragment::OrC
            | Fragment::OrD
            | Fragment::OrI => self.parts_of(fragment, 2),
            Fragment::AndOr => self.parts_of(fragment, 3),
            Fragment::False
            | Fragment::True
            | Fragment::Alt
            | Fragment::Swap
            | Fragment::Check
            | Fragment::DupIf
            | Fragment::Verify
            | Fragment::NonZero
            | Fragment::ZeroNotEqual => Err(self.text.error(ParseErrorReason::UnknownFragment)),
        }
    }

    fn parts_of(&mut self, fragment: Fragment, count: usize) -> Result<(), ParseError> {
        self.combine_later(fragment, count)?;
        self.parts_between_parentheses(count)
    }

    /// `count` expressions, commas between them and a parenthesis after them.
    fn parts_between_parentheses(&mut self, count: usize) -> Result<(), ParseError> {
        self.steps.push(Step::Character(b')'));
        for _ in 1..count {
            self.expect_expression();
            self.steps.push(Step::Character(b','));
        }
        self.expect_expression();
        self.check_room(self.awaited)
    }

    fn key(&mut self, fragment: Fragment) -> Result<(), ParseError> {
        self.make_room(fragment)?;
        let unknown = self.text.error(ParseErrorReason::UnknownKey);
        let text = self.text.inside_parentheses()?;
        let key = (self.read_key)(text).ok_or(unknown)?;
        self.builder.add_key(key);
        self.builder.add_keys(fragment, 0, 1);
        Ok(())
    }

    fn lock(&mut self, fragment: Fragment) -> Result<(), ParseError> {
        let blocks_or_time = self.text.lock()?;
        self.make_room_for(fragment, blocks_or_time, 0)?;
        self.builder.add_bare(fragment, blocks_or_time);
        Ok(())
    }

    fn hash(&mut self, fragment: Fragment) -> Result<(), ParseError> {
        self.make_room(fragment)?;
        let hash = self.text.hash(fragment)?;
        self.builder.add_hash(fragment, hash.as_bytes());
        Ok(())
    }

    fn multisig(&mut self, fragment: Fragment) -> Result<(), ParseError> {
        let (multisig, max_keys) = self.builder.context().multisig();
        if fragment != multisig {
            return Err(self.text.error(ParseErrorReason::WrongContext));
        }
        let bad_threshold = self.text.error(ParseErrorReason::BadThreshold);
        let threshold = self.text.number(Text::before_comma)?;
        let mut key_count = 0;
        let mut is_last = false;
        while !is_last {
            let unknown = self.text.error(ParseErrorReason::UnknownKey);
            if key_count == max_keys {
                return Err(self.text.error(ParseErrorReason::TooManyKeys));
            }
            let left = self.text.left();
            let length = left.find([',', ')']);
            let missing = self.text.error(ParseErrorReason::Expected(')'));
            let text = left.get(..length.ok_or(missing)?).ok_or(missing)?;
            is_last = left.as_bytes().get(text.len()) == Some(&b')');
            // Between two commas there is no key to ask for.
            let named = Some(text).filter(|text| !text.is_empty());
            let key = named.and_then(&mut self.read_key).ok_or(unknown)?;
            self.builder.add_key(key);
            self.text.position += text.len() + 1;
            key_count += 1;
        }
        if threshold as usize > key_count {
            return Err(bad_threshold);
        }
        self.make_room_for(fragment, threshold, key_count)?;
        self.builder.add_keys(fragment, threshold, key_count);
        Ok(())
    }

    fn thresh_part(&mut self, threshold: u32, count: usize) -> Result<(), ParseError> {
        if self.text.next_byte() == Some(b',') {
            self.text.position += 1;
            // One more `OP_ADD`.
            self.script_bytes = self.script_bytes.saturating_add(1);
            self.steps.push(Step::ThreshPart {
                threshold,
                count: count + 1,
            });
            self.expect_expression();
            return Ok(());
        }
        self.text.character(b')')?;
        if threshold as usize > count {
            return Err(self.text.error(ParseErrorReason::BadThreshold));
        }
        self.builder.combine(Fragment::Thresh, threshold, count);
        Ok(())
    }
}
