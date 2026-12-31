// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A policy read from its text, and written.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use super::conditions::{Condition, Conditions, Node, PolicyPart};
use crate::gathered::Gathered;
use crate::hex_digits::write_hex;
use crate::number::as_number;
use crate::text::Text;
use crate::{ParseError, ParseErrorReason};

/// The two languages, which differ by what an `or` and a `thresh` may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Language {
    /// Each part of an `or` may have a weight, `99@pk(A)`, and a `thresh` may ask for one or for all.
    Concrete,
    /// No weight, and a `thresh` that asks for one or for all is written `or` or `and`.
    Abstract,
}

/// What comes after `UNSATISFIABLE` or `TRIVIAL`: nothing.
const CONSTANTS: [(&str, Condition); 2] = [
    ("UNSATISFIABLE", Condition::Unsatisfiable),
    ("TRIVIAL", Condition::Trivial),
];

/// The fewest parts of an `and` and of an `or`.
const FEWEST_JOINED: usize = 2;

/// Where a part is, which says whether a weight may come before it.
#[derive(Clone, Copy)]
enum Place {
    InAnOr,
    Elsewhere,
}

/// Conditions whose parts are being read.
#[derive(Clone, Copy)]
struct List {
    condition: Condition,
    /// How many must be satisfied; not looked at for an `and`.
    threshold: u32,
    /// How many are read once the next one is.
    count: usize,
}

/// What is left to do once the part that is being read is over.
#[derive(Clone, Copy)]
enum Step {
    Part(Place),
    /// The last part is taken this often.
    Weigh(u32),
    /// The next part of an `and`, an `or` or a `thresh`, or its end.
    NextOf(List),
}

struct Reader<'text, Key, ReadKey> {
    text: Text<'text>,
    language: Language,
    steps: Vec<Step>,
    read: Conditions<Key>,
    read_key: ReadKey,
}

/// Reads a policy of `language`, whatever it is worth.
pub(crate) fn read<Key>(
    text: &str,
    language: Language,
    read_key: impl FnMut(&str) -> Option<Key>,
) -> Result<Conditions<Key>, ParseError> {
    let mut reader = Reader {
        text: Text::new(text),
        language,
        steps: vec![Step::Part(Place::Elsewhere)],
        read: Conditions::new(),
        read_key,
    };
    while let Some(step) = reader.steps.pop() {
        match step {
            Step::Part(place) => reader.part(place)?,
            Step::Weigh(weight) => reader.read.weigh_last(weight),
            Step::NextOf(list) => reader.next_of(list)?,
        }
    }
    reader.text.finish()?;
    Ok(reader.read.completed())
}

impl<Key, ReadKey: FnMut(&str) -> Option<Key>> Reader<'_, Key, ReadKey> {
    fn part(&mut self, place: Place) -> Result<(), ParseError> {
        if matches!((place, self.language), (Place::InAnOr, Language::Concrete)) {
            self.weight()?;
        }
        let name = self.text.next_name();
        let unknown = self.text.error(ParseErrorReason::UnknownCondition);
        let constant = CONSTANTS.iter().find(|constant| constant.0 == name);
        if let Some((_, constant)) = constant {
            self.text.position += name.len();
            self.read.add_alone(*constant, 0, 0);
            return Ok(());
        }
        let condition = Condition::of_name(name).ok_or(unknown)?;
        self.text.position += name.len();
        self.text.character(b'(')?;
        self.named(condition)
    }

    /// Refuses the number that comes next when it starts with a zero: it would be written again without it, and a policy has one text.
    fn refuse_zeros_in_front(&self) -> Result<(), ParseError> {
        let left = self.text.left().as_bytes();
        let starts_with_zero = left.first() == Some(&b'0');
        if starts_with_zero && left.get(1).is_some_and(u8::is_ascii_digit) {
            return Err(self.text.error(ParseErrorReason::BadNumber));
        }
        Ok(())
    }

    /// The number before an `@`, if there is one.
    fn weight(&mut self) -> Result<(), ParseError> {
        let left = self.text.left();
        let digits = left.bytes().take_while(u8::is_ascii_digit).count();
        if left.as_bytes().get(digits) != Some(&b'@') {
            return Ok(());
        }
        let number = left.get(..digits).unwrap_or_default();
        self.refuse_zeros_in_front()?;
        let weight = self.text.number(|text| {
            text.position += digits + 1;
            Ok(number)
        })?;
        self.steps.push(Step::Weigh(weight));
        Ok(())
    }

    /// What is between the parentheses of `condition`, the first one read.
    fn named(&mut self, condition: Condition) -> Result<(), ParseError> {
        match condition {
            Condition::Key => self.key(),
            Condition::After | Condition::Older => {
                self.refuse_zeros_in_front()?;
                let lock = self.text.lock()?;
                self.read.add_alone(condition, lock, 0);
                Ok(())
            }
            Condition::Sha256 | Condition::Hash256 | Condition::Ripemd160 | Condition::Hash160 => {
                self.hash(condition)
            }
            Condition::AllOf | Condition::AnyOf => {
                self.read_next(List {
                    condition,
                    threshold: 1,
                    count: 1,
                });
                Ok(())
            }
            Condition::Threshold => {
                self.refuse_zeros_in_front()?;
                let threshold = self.text.number(Text::before_comma)?;
                self.read_next(List {
                    condition,
                    threshold,
                    count: 1,
                });
                Ok(())
            }
            Condition::Unsatisfiable | Condition::Trivial => {
                Err(self.text.error(ParseErrorReason::UnknownCondition))
            }
        }
    }

    fn key(&mut self) -> Result<(), ParseError> {
        let unknown = self.text.error(ParseErrorReason::UnknownKey);
        let text = self.text.inside_parentheses()?;
        // Read as one key, `pk(A,B)` would be written again as two.
        if let Some(comma) = comma_of_its_own(text) {
            return Err(ParseError {
                position: unknown.position + comma,
                reason: ParseErrorReason::Expected(')'),
            });
        }
        let key = (self.read_key)(text).ok_or(unknown)?;
        self.read.add_key(key);
        Ok(())
    }

    fn hash(&mut self, condition: Condition) -> Result<(), ParseError> {
        let unknown = self.text.error(ParseErrorReason::UnknownCondition);
        let fragment = condition.fragment().ok_or(unknown)?;
        let hash = self.text.hash(fragment)?;
        self.read.add_hash(condition, hash.as_bytes());
        Ok(())
    }

    fn read_next(&mut self, list: List) {
        let place = if list.condition == Condition::AnyOf {
            Place::InAnOr
        } else {
            Place::Elsewhere
        };
        self.steps.push(Step::NextOf(list));
        self.steps.push(Step::Part(place));
    }

    fn next_of(&mut self, list: List) -> Result<(), ParseError> {
        if self.text.next_byte() == Some(b',') {
            self.text.position += 1;
            self.read_next(List {
                count: list.count + 1,
                ..list
            });
            return Ok(());
        }
        let is_joined = list.condition != Condition::Threshold;
        if is_joined && list.count < FEWEST_JOINED {
            return Err(self.text.error(ParseErrorReason::Expected(',')));
        }
        self.text.character(b')')?;
        let needed = if list.condition == Condition::AllOf {
            list.count
        } else {
            list.threshold as usize
        };
        if needed > list.count {
            return Err(self.text.error(ParseErrorReason::BadThreshold));
        }
        let is_written_otherwise = self.language == Language::Abstract
            && !is_joined
            && Condition::of_threshold(needed, list.count) != Condition::Threshold;
        if is_written_otherwise {
            return Err(self.text.error(ParseErrorReason::UselessThreshold));
        }
        self.read.combine(list.condition, needed, list.count);
        Ok(())
    }
}

/// Where the text of a key has a comma that none of its own parentheses are around.
fn comma_of_its_own(key: &str) -> Option<usize> {
    let mut depth = 0_usize;
    for (position, byte) in key.bytes().enumerate() {
        match byte {
            b'(' | b'{' => depth += 1,
            b')' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => return Some(position),
            _ => {}
        }
    }
    None
}

/// What is left to write, the next piece last. It is as small as it can be: a condition leaves one for each of its parts.
#[derive(Clone, Copy)]
enum Piece {
    Close,
    Part {
        place: u32,
        /// Whether there is a comma before it.
        is_after_another: bool,
        /// Whether it is a part of an `or` whose weights are written.
        is_weighed: bool,
    },
}

const _: () = assert!(size_of::<Piece>() == 8);

/// Room for what is left to write of a usual policy: the list grows for the others.
const USUAL_PIECES: usize = 16;

/// Writes the part at the place `whole`, and what is below it.
pub(crate) fn write<Key: fmt::Display>(
    output: &mut impl fmt::Write,
    conditions: &Conditions<Key>,
    whole: usize,
    language: Language,
) -> fmt::Result {
    let mut pieces = Vec::with_capacity(USUAL_PIECES);
    pieces.push(Piece::Part {
        place: as_number(whole),
        is_after_another: false,
        is_weighed: false,
    });
    while let Some(piece) = pieces.pop() {
        let Piece::Part {
            place,
            is_after_another,
            is_weighed,
        } = piece
        else {
            output.write_str(")")?;
            continue;
        };
        if is_after_another {
            output.write_str(",")?;
        }
        let Some(node) = conditions.node(place as usize) else {
            continue;
        };
        if is_weighed {
            write!(output, "{}@", node.weight)?;
        }
        write_one(output, conditions, node)?;
        let weighs_parts = node.condition == Condition::AnyOf && language == Language::Concrete;
        push_children(&mut pieces, conditions, place as usize, weighs_parts);
    }
    Ok(())
}

/// The name of a condition and what it has of its own.
fn write_one<Key: fmt::Display>(
    output: &mut impl fmt::Write,
    conditions: &Conditions<Key>,
    node: &Node,
) -> fmt::Result {
    let Some(name) = node.condition.name() else {
        let constant = CONSTANTS.iter().find(|entry| entry.1 == node.condition);
        return output.write_str(constant.map_or("", |entry| entry.0));
    };
    output.write_str(name)?;
    output.write_str("(")?;
    if let Some(key) = conditions.key_of(node) {
        write!(output, "{key}")?;
    }
    write_hex(output, conditions.hash_of(node))?;
    if node.condition == Condition::Threshold {
        return write!(output, "{},", node.number);
    }
    if matches!(node.condition, Condition::After | Condition::Older) {
        write!(output, "{}", node.number)?;
    }
    let is_over = node.condition.fragment().is_some();
    output.write_str(if is_over { ")" } else { "" })
}

fn push_children<Key>(
    pieces: &mut Vec<Piece>,
    conditions: &Conditions<Key>,
    place: usize,
    is_weighed: bool,
) {
    let mut children = conditions.children_backwards(place).peekable();
    if children.peek().is_none() {
        return;
    }
    pieces.push(Piece::Close);
    while let Some(child) = children.next() {
        pieces.push(Piece::Part {
            place: as_number(child),
            is_after_another: children.peek().is_some(),
            is_weighed,
        });
    }
}

/// The text that is read back as the same part.
impl<Key: fmt::Display> fmt::Display for PolicyPart<'_, Key> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut gathered = Gathered::new(formatter);
        write(&mut gathered, self.conditions, self.place, self.language)?;
        gathered.finish()
    }
}
