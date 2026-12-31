// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! An expression written as text, in its shortest form.

use alloc::vec::Vec;
use core::fmt::{self, Write as _};

use crate::gathered::Gathered;
use crate::hex_digits::write_hex;
use crate::postorder::Part as _;
use crate::tree::Node;
use crate::{Expression, Fragment, Miniscript};

/// What is left to write, the next piece last. It is as small as it can be: a `thresh` leaves one for each of its parts.
#[derive(Clone, Copy)]
enum Piece {
    /// The end of a part.
    Close,
    /// The part of the expression at `place`.
    Part { place: u32, before: Before },
}

const _: () = assert!(size_of::<Piece>() == 8);

/// What separates a part from what is written before it.
#[derive(Clone, Copy)]
enum Before {
    Nothing,
    Comma,
    /// Between the letters of the wrappers and what they wrap.
    Colon,
}

impl Before {
    const fn text(self) -> &'static str {
        match self {
            Before::Nothing => "",
            Before::Comma => ",",
            Before::Colon => ":",
        }
    }
}

impl Piece {
    fn part(place: usize, before: Before) -> Piece {
        // An expression counts its parts in four bytes.
        let place = u32::try_from(place).unwrap_or(u32::MAX);
        Piece::Part { place, before }
    }
}

/// How a part is written as one letter before the only part of it that matters.
struct ShortForm {
    letter: char,
    wrapped: usize,
}

impl<Key> Miniscript<Key> {
    fn is_constant(&self, place: usize, constant: Fragment) -> bool {
        self.node(place)
            .is_some_and(|node| node.fragment == constant)
    }

    /// The wrappers, and what the letters `t`, `l` and `u` stand for.
    fn short_form(&self, place: usize) -> Option<ShortForm> {
        let fragment = self.node(place)?.fragment;
        let [first, second, _] = self.children(place);
        let (letter, wrapped) = if let Some(letter) = fragment.wrapper_letter() {
            (letter, first)
        } else if fragment == Fragment::AndV && self.is_constant(second, Fragment::True) {
            ('t', first)
        } else if fragment == Fragment::OrI && self.is_constant(first, Fragment::False) {
            ('l', second)
        } else if fragment == Fragment::OrI && self.is_constant(second, Fragment::False) {
            ('u', first)
        } else {
            return None;
        };
        Some(ShortForm { letter, wrapped })
    }

    /// `pk` or `pkh`, and the part that has the key, for a signature that is checked with a key.
    fn checked_key(&self, place: usize) -> Option<(&'static str, &Node)> {
        if self.node(place)?.fragment != Fragment::Check {
            return None;
        }
        let [checked, ..] = self.children(place);
        let checked = self.node(checked)?;
        if checked.fragment == Fragment::Key {
            Some(("pk", checked))
        } else if checked.fragment == Fragment::KeyHash {
            Some(("pkh", checked))
        } else {
            None
        }
    }
}

/// An expression on its way to a text.
struct Printer<'tree, 'output, Key, Output, WriteKey> {
    tree: &'tree Miniscript<Key>,
    output: &'output mut Output,
    write_key: WriteKey,
    pieces: Vec<Piece>,
}

impl<Key, Output, WriteKey> Printer<'_, '_, Key, Output, WriteKey>
where
    Output: fmt::Write,
    WriteKey: FnMut(&Key, &mut Output) -> fmt::Result,
{
    fn write_all(mut self, place: usize) -> fmt::Result {
        self.pieces.push(Piece::part(place, Before::Nothing));
        while self.write_next()? {}
        Ok(())
    }

    /// Writes the next piece; `false` when none is left.
    fn write_next(&mut self) -> Result<bool, fmt::Error> {
        let Some(piece) = self.pieces.pop() else {
            return Ok(false);
        };
        match piece {
            Piece::Close => self.output.write_char(')')?,
            Piece::Part { place, before } => self.write_part(place as usize, before)?,
        }
        Ok(true)
    }

    /// Writes the part at `place`, but for those below it, which it leaves in `pieces`.
    fn write_part(&mut self, place: usize, before: Before) -> fmt::Result {
        let tree = self.tree;
        if let Some((name, checked)) = tree.checked_key(place) {
            self.output.write_str(before.text())?;
            self.output.write_str(name)?;
            self.output.write_char('(')?;
            self.write_keys(checked, "")?;
            return self.output.write_char(')');
        }
        if let Some(ShortForm { letter, wrapped }) = tree.short_form(place) {
            // The letters of the wrappers follow each other: the colon comes after the last one.
            if matches!(before, Before::Comma) {
                self.output.write_str(before.text())?;
            }
            self.pieces.push(Piece::part(wrapped, Before::Colon));
            return self.output.write_char(letter);
        }
        self.output.write_str(before.text())?;
        let Some(node) = tree.node(place) else {
            return Ok(());
        };
        let Some(name) = node.fragment.name() else {
            let is_true = node.fragment == Fragment::True;
            return self.output.write_char(if is_true { '1' } else { '0' });
        };
        self.write_named(name, node, place)
    }

    /// `name(`, the values of the part, and what is below it for later.
    fn write_named(&mut self, name: &str, node: &Node, place: usize) -> fmt::Result {
        let tree = self.tree;
        let mut children = tree.children_backwards(place).peekable();
        let is_without_third = node.fragment == Fragment::AndOr
            && children
                .next_if(|third| tree.is_constant(*third, Fragment::False))
                .is_some();
        let name = if is_without_third { "and_n" } else { name };
        self.output.write_str(name)?;
        self.output.write_char('(')?;
        self.write_values(node)?;
        // Not the exact room: under many levels, each would ask for a little more, and all that is left would be copied each time.
        self.pieces.reserve(node.child_count() + 1);
        self.pieces.push(Piece::Close);
        while let Some(child) = children.next() {
            let is_first = children.peek().is_none() && node.number == 0;
            let before = if is_first {
                Before::Nothing
            } else {
                Before::Comma
            };
            self.pieces.push(Piece::part(child, before));
        }
        Ok(())
    }

    /// The number, the keys and the hash of a part.
    fn write_values(&mut self, node: &Node) -> fmt::Result {
        let is_one_key = matches!(node.fragment, Fragment::Key | Fragment::KeyHash);
        if node.number != 0 {
            write!(self.output, "{}", node.number)?;
        }
        self.write_keys(node, if is_one_key { "" } else { "," })?;
        write_hex(self.output, self.tree.hash_of(node))
    }

    fn write_keys(&mut self, node: &Node, before_each: &str) -> fmt::Result {
        for key in self.tree.keys_of(node) {
            self.output.write_str(before_each)?;
            (self.write_key)(key, self.output)?;
        }
        Ok(())
    }
}

impl<Key> Expression<'_, Key> {
    /// Writes its text at the end of `output`, each key as `write_key` writes it.
    pub(crate) fn write_text<Output: fmt::Write>(
        self,
        output: &mut Output,
        write_key: impl FnMut(&Key, &mut Output) -> fmt::Result,
    ) -> fmt::Result {
        let printer = Printer {
            tree: self.tree,
            output,
            write_key,
            pieces: Vec::new(),
        };
        printer.write_all(self.place)
    }
}

/// The text that is read back as the same expression.
impl<Key: fmt::Display> fmt::Display for Expression<'_, Key> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut gathered = Gathered::new(formatter);
        self.write_text(&mut gathered, |key, gathered| write!(gathered, "{key}"))?;
        gathered.finish()
    }
}

/// The text that is read back as the same expression.
impl<Key: fmt::Display> fmt::Display for Miniscript<Key> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.root(), formatter)
    }
}

#[cfg(test)]
mod tests {
    use std::format;
    use std::string::String;

    use super::*;
    use crate::ScriptContext;

    /// The times that the list of what is left asks for more room while a text of `depth` levels is written.
    fn times_it_grows(depth: usize) -> usize {
        let text = format!(
            "{}pk(A){}",
            "and_v(v:pk(B),".repeat(depth),
            ")".repeat(depth)
        );
        let read = |key: &str| Some(String::from(key));
        let deep = Miniscript::parse_unchecked(&text, ScriptContext::Tapscript, read).unwrap();
        let mut output = String::new();
        let mut printer = Printer {
            tree: &deep,
            output: &mut output,
            write_key: |key: &String, written: &mut String| written.write_str(key),
            pieces: Vec::new(),
        };
        printer
            .pieces
            .push(Piece::part(deep.root().place, Before::Nothing));
        let mut growths = 0;
        let mut room = printer.pieces.capacity();
        while printer.write_next().unwrap() {
            growths += usize::from(printer.pieces.capacity() != room);
            room = printer.pieces.capacity();
        }
        assert_eq!(output, text);
        growths
    }

    /// A stranger may write as many levels as a script holds.
    #[test]
    fn derived_ten_times_the_levels_ask_for_room_a_few_times_more() {
        let (some, many) = (times_it_grows(500), times_it_grows(5_000));

        assert!(some <= 10, "{some}");
        assert!(many <= some + 5, "{some} then {many}");
    }
}
