// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A text of names and brackets, `or(pk(A),{B,C})`, whatever its names mean: for whoever has a language of their own beside miniscript.

use alloc::vec::Vec;
use core::fmt;

/// What is around the arguments of a part.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Brackets {
    /// It has no arguments: `A`.
    None,
    /// `name(…)`.
    Round,
    /// `{…}`, as in the tree of a taproot descriptor.
    Curly,
}

/// Why a text is no tree, and where.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextTreeError {
    /// Where, in bytes from the start of the text.
    pub position: usize,
    /// What is wrong there.
    pub reason: TextTreeErrorReason,
}

/// What is wrong in a text that is no tree, or whose part is not what was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextTreeErrorReason {
    /// This bracket or this comma has no place there, or the text ends before a bracket is closed.
    OutOfPlace,
    /// A name follows a bracket that closes.
    NameAfterBracket,
    /// The part has another number of arguments.
    ArgumentCount {
        /// How many it has.
        found: usize,
    },
    /// The part has another name.
    OtherName,
    /// It is no number, or one with a sign or a needless zero.
    BadNumber,
}

impl fmt::Display for TextTreeErrorReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            TextTreeErrorReason::ArgumentCount { found } => {
                return write!(formatter, "{found} arguments are not what this name takes");
            }
            TextTreeErrorReason::OutOfPlace => "a bracket or a comma is out of place",
            TextTreeErrorReason::NameAfterBracket => "a bracket is closed before this name",
            TextTreeErrorReason::OtherName => "another name is needed here",
            TextTreeErrorReason::BadNumber => "this is no number",
        })
    }
}

impl fmt::Display for TextTreeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "at byte {}: {}", self.position, self.reason)
    }
}

impl core::error::Error for TextTreeError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Node<'text> {
    name: &'text str,
    position: usize,
    brackets: Brackets,
    argument_count: usize,
    /// The part that it is an argument of; its own place for the whole text.
    parent: usize,
    /// The next argument of the same part.
    next: Option<usize>,
}

/// A text read as a tree: each part before its arguments, in the order of the text. No function calls itself on a part, however deep it is.
///
/// ```
/// use bitcoin2050_miniscript::TextTree;
///
/// let tree = TextTree::parse("vault(alice,cold(bob,144))")?;
///
/// let [owner, recovery] = tree.root().arguments_of("vault")?;
/// let [key, delay] = recovery.arguments_of("cold")?;
/// assert_eq!((owner.name(), key.name(), delay.number()?), ("alice", "bob", 144));
/// # Ok::<(), bitcoin2050_miniscript::TextTreeError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextTree<'text> {
    nodes: Vec<Node<'text>>,
}

/// A part of a [`TextTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextPart<'tree, 'text> {
    tree: &'tree TextTree<'text>,
    place: usize,
}

/// The most parts whose room is made before they are read: a text that is refused at its first letter costs no more, however long it is.
const MOST_PARTS_AHEAD: usize = 1_024;

impl<'text> TextTree<'text> {
    /// Reads `text`: the work and the memory grow with its length alone.
    ///
    /// # Errors
    ///
    /// The first bracket, comma or name that is out of place.
    pub fn parse(text: &'text str) -> Result<TextTree<'text>, TextTreeError> {
        let starts_a_part = |byte: &u8| matches!(byte, b'(' | b'{' | b',');
        let separator_count = text.bytes().filter(|byte| starts_a_part(byte)).count();
        let mut reader = TreeReader {
            nodes: Vec::with_capacity(separator_count.min(MOST_PARTS_AHEAD) + 1),
            open: Vec::new(),
            before: None,
        };
        let mut start = 0;
        for (position, byte) in text.bytes().enumerate() {
            if matches!(byte, b'(' | b')' | b'{' | b'}' | b',') {
                reader.name(text.get(start..position).unwrap_or_default(), start, byte)?;
                reader.bracket(byte, position)?;
                start = position + 1;
            }
        }
        reader.end(text.get(start..).unwrap_or_default(), start)?;
        Ok(TextTree {
            nodes: reader.nodes,
        })
    }

    /// The whole text.
    #[must_use]
    pub fn root(&self) -> TextPart<'_, 'text> {
        TextPart {
            tree: self,
            place: 0,
        }
    }

    /// Every part, each one before its arguments.
    pub fn parts(
        &self,
    ) -> impl DoubleEndedIterator<Item = TextPart<'_, 'text>> + ExactSizeIterator {
        (0..self.nodes.len()).map(|place| TextPart { tree: self, place })
    }
}

struct TreeReader<'text> {
    nodes: Vec<Node<'text>>,
    /// The parts whose brackets are open, and the last argument of each.
    open: Vec<(usize, Option<usize>)>,
    /// The bracket or the comma that was last read.
    before: Option<u8>,
}

impl<'text> TreeReader<'text> {
    fn error<Read>(position: usize, reason: TextTreeErrorReason) -> Result<Read, TextTreeError> {
        Err(TextTreeError { position, reason })
    }

    /// What is between two brackets or commas. After one that closes there is nothing; before one that opens, and after a comma, a part starts.
    fn name(&mut self, name: &'text str, position: usize, after: u8) -> Result<(), TextTreeError> {
        if matches!(self.before, Some(b')' | b'}')) {
            if !name.is_empty() {
                return TreeReader::error(position, TextTreeErrorReason::NameAfterBracket);
            }
            if matches!(after, b'(' | b'{') {
                return TreeReader::error(position, TextTreeErrorReason::OutOfPlace);
            }
            return Ok(());
        }
        let brackets = match after {
            b'(' => Brackets::Round,
            b'{' if name.is_empty() => Brackets::Curly,
            b'{' => return TreeReader::error(position, TextTreeErrorReason::OutOfPlace),
            _ => Brackets::None,
        };
        let place = self.nodes.len();
        let parent = self.open.last().map_or(place, |(parent, _)| *parent);
        self.nodes.push(Node {
            name,
            position,
            brackets,
            argument_count: 0,
            parent,
            next: None,
        });
        if let Some((_, last_argument)) = self.open.last_mut() {
            let before = last_argument.replace(place);
            if let Some(before) = before.and_then(|before| self.nodes.get_mut(before)) {
                before.next = Some(place);
            }
            if let Some(parent) = self.nodes.get_mut(parent) {
                parent.argument_count += 1;
            }
        }
        if brackets != Brackets::None {
            self.open.push((place, None));
        }
        Ok(())
    }

    fn bracket(&mut self, byte: u8, position: usize) -> Result<(), TextTreeError> {
        self.before = Some(byte);
        let closed = match byte {
            b')' => Brackets::Round,
            b'}' => Brackets::Curly,
            // A comma stands between two arguments.
            b',' if self.open.is_empty() => {
                return TreeReader::error(position, TextTreeErrorReason::OutOfPlace);
            }
            _ => return Ok(()),
        };
        let open = self.open.pop().and_then(|(place, _)| self.nodes.get(place));
        if open.is_some_and(|open| open.brackets == closed) {
            Ok(())
        } else {
            TreeReader::error(position, TextTreeErrorReason::OutOfPlace)
        }
    }

    fn end(&mut self, name: &'text str, position: usize) -> Result<(), TextTreeError> {
        self.name(name, position, b' ')?;
        if self.open.is_empty() {
            Ok(())
        } else {
            TreeReader::error(position + name.len(), TextTreeErrorReason::OutOfPlace)
        }
    }
}

impl<'tree, 'text> TextPart<'tree, 'text> {
    fn node(self) -> Option<&'tree Node<'text>> {
        self.tree.nodes.get(self.place)
    }

    /// What is before its brackets, or the part itself when it has none.
    #[must_use]
    pub fn name(self) -> &'text str {
        self.node().map_or("", |node| node.name)
    }

    /// The name in two, when `separator` is in it: the wrappers of a fragment and what they wrap, for instance.
    #[must_use]
    pub fn split_name(self, separator: char) -> (Option<&'text str>, &'text str) {
        match self.name().split_once(separator) {
            Some((before, after)) => (Some(before), after),
            None => (None, self.name()),
        }
    }

    /// Where its name starts, in bytes from the start of the text.
    #[must_use]
    pub fn position(self) -> usize {
        self.node().map_or(0, |node| node.position)
    }

    /// Where it is among [`TextTree::parts`].
    #[must_use]
    pub const fn place(self) -> usize {
        self.place
    }

    /// What is around its arguments.
    #[must_use]
    pub fn brackets(self) -> Brackets {
        self.node().map_or(Brackets::None, |node| node.brackets)
    }

    /// How many arguments it has. `a()` has one, whose name is empty.
    #[must_use]
    pub fn argument_count(self) -> usize {
        self.node().map_or(0, |node| node.argument_count)
    }

    /// Its arguments, in their order.
    pub fn arguments(self) -> impl Iterator<Item = TextPart<'tree, 'text>> {
        let first = (self.argument_count() > 0).then_some(self.place + 1);
        let tree = self.tree;
        core::iter::successors(first, |place| tree.nodes.get(*place)?.next)
            .map(move |place| TextPart { tree, place })
    }

    /// The part that it is an argument of; `None` for the whole text.
    #[must_use]
    pub fn parent(self) -> Option<TextPart<'tree, 'text>> {
        let place = self.node()?.parent;
        (place != self.place).then_some(TextPart {
            tree: self.tree,
            place,
        })
    }

    /// The next argument of the same part.
    #[must_use]
    pub fn next(self) -> Option<TextPart<'tree, 'text>> {
        let place = self.node()?.next?;
        Some(TextPart {
            tree: self.tree,
            place,
        })
    }

    /// Its arguments, when it is named `name` and has `COUNT` of them between round brackets.
    ///
    /// # Errors
    ///
    /// It has another name, or another number of arguments.
    pub fn arguments_of<const COUNT: usize>(
        self,
        name: &str,
    ) -> Result<[TextPart<'tree, 'text>; COUNT], TextTreeError> {
        if self.name() != name || self.brackets() == Brackets::Curly {
            return self.refused(TextTreeErrorReason::OtherName);
        }
        let arguments: Vec<TextPart<'tree, 'text>> = self.arguments().collect();
        let found = arguments.len();
        <[TextPart<'tree, 'text>; COUNT]>::try_from(arguments)
            .or_else(|_| self.refused(TextTreeErrorReason::ArgumentCount { found }))
    }

    /// Itself, when it has no arguments: a key, a hash, a number.
    ///
    /// # Errors
    ///
    /// It has some.
    pub fn alone(self) -> Result<&'text str, TextTreeError> {
        if self.brackets() == Brackets::None {
            return Ok(self.name());
        }
        let found = self.argument_count();
        self.refused(TextTreeErrorReason::ArgumentCount { found })
    }

    /// The number that it is: digits only, without any needless zero.
    ///
    /// # Errors
    ///
    /// It is none, or is more than [`u32::MAX`].
    pub fn number(self) -> Result<u32, TextTreeError> {
        let digits = self.alone()?;
        let is_only_digits = digits.bytes().all(|digit| digit.is_ascii_digit());
        let has_needless_zero = digits.len() > 1 && digits.starts_with('0');
        let number = digits.parse().ok();
        match number.filter(|_| is_only_digits && !has_needless_zero) {
            Some(number) => Ok(number),
            None => self.refused(TextTreeErrorReason::BadNumber),
        }
    }

    fn refused<Read>(self, reason: TextTreeErrorReason) -> Result<Read, TextTreeError> {
        let position = self.position();
        Err(TextTreeError { position, reason })
    }
}

/// The text of the part, as it was.
impl fmt::Display for TextPart<'_, '_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut closing: Vec<(usize, char)> = Vec::new();
        let last_parent = self.parent().map(TextPart::place);
        for part in self.tree.parts().skip(self.place) {
            let parent = part.parent().map(TextPart::place);
            if part.place != self.place && parent <= last_parent {
                break;
            }
            let mut is_after_another = false;
            while let Some((_, bracket)) = closing.pop_if(|(open, _)| Some(*open) != parent) {
                write!(formatter, "{bracket}")?;
                is_after_another = true;
            }
            let is_first_argument = parent.is_some_and(|parent| parent + 1 == part.place);
            if part.place != self.place && (is_after_another || !is_first_argument) {
                formatter.write_str(",")?;
            }
            formatter.write_str(part.name())?;
            let (opening, bracket) = match part.brackets() {
                Brackets::None => continue,
                Brackets::Round => ("(", ')'),
                Brackets::Curly => ("{", '}'),
            };
            formatter.write_str(opening)?;
            closing.push((part.place, bracket));
        }
        closing
            .into_iter()
            .rev()
            .try_for_each(|(_, bracket)| write!(formatter, "{bracket}"))
    }
}
