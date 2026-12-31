// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The script of an expression.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::fragment::SHORT_HASH_BYTES;
use crate::number::{as_number, push_number};
use crate::opcode::{
    OP_0, OP_0NOTEQUAL, OP_1, OP_ADD, OP_BOOLAND, OP_BOOLOR, OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKMULTISIG, OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_CHECKSIGADD, OP_DUP, OP_ELSE,
    OP_ENDIF, OP_EQUAL, OP_EQUALVERIFY, OP_FROMALTSTACK, OP_HASH160, OP_HASH256, OP_IF, OP_IFDUP,
    OP_NOTIF, OP_NUMEQUAL, OP_RIPEMD160, OP_SHA256, OP_SIZE, OP_SWAP, OP_TOALTSTACK, OP_VERIFY,
};
use crate::postorder::Part as _;
use crate::tree::Node;
use crate::{Fragment, Kind, Miniscript};

/// The bytes of every secret whose hash is checked.
pub(crate) const PREIMAGE_BYTES: usize = 32;

/// A key that has not the length of those of its script: 33 bytes in a witness script, 32 in a leaf.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyLengthError {
    /// Where the key is among those of the expression.
    pub position: usize,
    /// The bytes that it has.
    pub length: usize,
}

impl fmt::Display for KeyLengthError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let KeyLengthError { position, length } = self;
        write!(
            formatter,
            "key {position} has {length} bytes: a witness script takes keys of 33 bytes, a leaf keys of 32"
        )
    }
}

impl core::error::Error for KeyLengthError {}

/// What follows an expression in the script.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Next {
    /// `OP_VERIFY`: the last operation does it at the same time, if it has such a form.
    Verified,
    Other,
}

/// One operation or two, or none.
#[derive(Clone, Copy)]
struct Operations {
    codes: [u8; 2],
    count: u8,
}

impl Operations {
    const NONE: Operations = Operations {
        codes: [OP_0; 2],
        count: 0,
    };

    const fn one(code: u8) -> Operations {
        Operations {
            codes: [code, OP_0],
            count: 1,
        }
    }

    const fn two(first: u8, second: u8) -> Operations {
        Operations {
            codes: [first, second],
            count: 2,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        self.codes
            .get(..usize::from(self.count))
            .unwrap_or_default()
    }
}

/// What is left to write, the next piece last. It is as small as it can be: a `thresh` leaves one for each of its parts.
#[derive(Clone, Copy)]
enum Piece {
    Operations(Operations),
    /// The end of `thresh`: its number, and what compares it.
    Threshold(u32, Next),
    /// What checks a signature.
    CheckSignature(Next),
    Part(u32, Next),
    /// A part of a `thresh`, whose result is added to that of the parts before it.
    AddedPart(u32),
}

const _: () = assert!(size_of::<Piece>() == 8);

impl Piece {
    fn part(place: usize, next: Next) -> Piece {
        Piece::Part(place_of(place), next)
    }
}

/// An expression counts its parts in four bytes.
fn place_of(place: usize) -> u32 {
    u32::try_from(place).unwrap_or(u32::MAX)
}

/// An operation, or its form that verifies as well: the next one in every case that there is.
const fn verified(operation: u8, next: Next) -> u8 {
    match next {
        Next::Verified => operation + 1,
        Next::Other => operation,
    }
}

struct Writer<'tree, Key, KeyBytes, Hash160> {
    tree: &'tree Miniscript<Key>,
    key_bytes: KeyBytes,
    hash160: Hash160,
    script: Vec<u8>,
    pieces: Vec<Piece>,
}

impl<Key: AsRef<[u8]>> Miniscript<Key> {
    /// The script of the expression. `hash160` gives the RIPEMD-160 of the SHA-256 of what it is given: it is asked for each key that `pkh`
    /// hides.
    ///
    /// # Errors
    ///
    /// A key has not the length of those of this kind of script.
    pub fn to_script(
        &self,
        hash160: impl Fn(&[u8]) -> [u8; SHORT_HASH_BYTES],
    ) -> Result<Vec<u8>, KeyLengthError> {
        self.write_script(AsRef::as_ref, hash160)
    }
}

impl<Key> Miniscript<Key> {
    /// Whether each key has the bytes that were counted for it, or those of a hash where the script has no more of it.
    fn check_key_lengths(&self, key_bytes: impl Fn(&Key) -> &[u8]) -> Result<(), KeyLengthError> {
        let of_a_key = self.nodes.iter().filter(|node| node.fragment.has_keys());
        let is_hidden = |node: &Node| node.fragment == Fragment::KeyHash;
        let mut positions = 0..;
        for node in of_a_key {
            for (key, position) in self.keys_of(node).iter().zip(&mut positions) {
                let length = key_bytes(key).len();
                let is_its_hash = is_hidden(node) && length == SHORT_HASH_BYTES;
                if length != self.key_bytes_at(position) && !is_its_hash {
                    return Err(KeyLengthError { position, length });
                }
            }
        }
        Ok(())
    }

    /// The script, where `key_bytes` gives each key, or its hash if that is all that the script has of it.
    pub(crate) fn write_script(
        &self,
        key_bytes: impl Fn(&Key) -> &[u8],
        hash160: impl Fn(&[u8]) -> [u8; SHORT_HASH_BYTES],
    ) -> Result<Vec<u8>, KeyLengthError> {
        self.check_key_lengths(&key_bytes)?;
        let mut writer = Writer {
            tree: self,
            key_bytes,
            hash160,
            script: Vec::with_capacity(self.script_bytes()),
            pieces: vec![Piece::part(self.root().place, Next::Other)],
        };
        while let Some(piece) = writer.pieces.pop() {
            writer.write(piece);
        }
        Ok(writer.script)
    }
}

impl<Key, KeyBytes, Hash160> Writer<'_, Key, KeyBytes, Hash160>
where
    KeyBytes: Fn(&Key) -> &[u8],
    Hash160: Fn(&[u8]) -> [u8; SHORT_HASH_BYTES],
{
    fn write(&mut self, piece: Piece) {
        match piece {
            Piece::Operations(operations) => self.script.extend_from_slice(operations.as_bytes()),
            Piece::Threshold(number, next) => {
                push_number(&mut self.script, number);
                self.script.push(verified(OP_EQUAL, next));
            }
            Piece::CheckSignature(next) => self.script.push(verified(OP_CHECKSIG, next)),
            Piece::Part(place, next) => self.part_at(place as usize, next),
            Piece::AddedPart(place) => {
                self.pieces.push(Piece::Operations(Operations::one(OP_ADD)));
                self.part_at(place as usize, Next::Other);
            }
        }
    }

    fn part_at(&mut self, place: usize, next: Next) {
        let tree = self.tree;
        if let Some(node) = tree.node(place) {
            self.part(node, place, next);
        }
    }

    fn part(&mut self, node: &Node, place: usize, next: Next) {
        let [first, second, third] = self.tree.children(place);
        let part = |child: usize| Piece::part(child, Next::Other);
        let one = Operations::one;
        match node.fragment {
            Fragment::False => self.script.push(OP_0),
            Fragment::True => self.script.push(OP_1),
            Fragment::Key => self.key(node),
            Fragment::KeyHash => self.key_hash(node),
            Fragment::Older => self.lock(node, OP_CHECKSEQUENCEVERIFY),
            Fragment::After => self.lock(node, OP_CHECKLOCKTIMEVERIFY),
            Fragment::Sha256 => self.hash(node, OP_SHA256, next),
            Fragment::Hash256 => self.hash(node, OP_HASH256, next),
            Fragment::Ripemd160 => self.hash(node, OP_RIPEMD160, next),
            Fragment::Hash160 => self.hash(node, OP_HASH160, next),
            Fragment::Multi => self.multi(node, next),
            Fragment::MultiA => self.multi_a(node, next),
            Fragment::Thresh => self.thresh(node, place, next),
            Fragment::Alt => self.wrap(&[OP_TOALTSTACK], part(first), one(OP_FROMALTSTACK)),
            Fragment::Swap => self.wrap(&[OP_SWAP], part(first), Operations::NONE),
            Fragment::Check => self.write_later([part(first), Piece::CheckSignature(next)]),
            Fragment::DupIf => self.wrap(&[OP_DUP, OP_IF], part(first), one(OP_ENDIF)),
            Fragment::Verify => self.verify(first),
            Fragment::NonZero => {
                let is_not_empty = &[OP_SIZE, OP_0NOTEQUAL, OP_IF];
                self.wrap(is_not_empty, part(first), one(OP_ENDIF));
            }
            Fragment::ZeroNotEqual => self.wrap(&[], part(first), one(OP_0NOTEQUAL)),
            Fragment::AndV => self.write_later([part(first), Piece::part(second, next)]),
            Fragment::AndB => self.join(first, Operations::NONE, second, OP_BOOLAND),
            Fragment::OrB => self.join(first, Operations::NONE, second, OP_BOOLOR),
            Fragment::OrC => self.join(first, one(OP_NOTIF), second, OP_ENDIF),
            Fragment::OrD => {
                self.join(first, Operations::two(OP_IFDUP, OP_NOTIF), second, OP_ENDIF);
            }
            Fragment::OrI => {
                self.script.push(OP_IF);
                self.join(first, one(OP_ELSE), second, OP_ENDIF);
            }
            Fragment::AndOr => {
                self.join(third, one(OP_ELSE), second, OP_ENDIF);
                self.write_later([part(first), Piece::Operations(one(OP_NOTIF))]);
            }
        }
    }

    /// Leaves `pieces` to be written, in their order, before those that were left already.
    fn write_later<const COUNT: usize>(&mut self, pieces: [Piece; COUNT]) {
        self.pieces.extend(pieces.into_iter().rev());
    }

    fn wrap(&mut self, before: &[u8], inside: Piece, after: Operations) {
        self.script.extend_from_slice(before);
        self.write_later([inside, Piece::Operations(after)]);
    }

    fn join(&mut self, first: usize, between: Operations, second: usize, after: u8) {
        self.write_later([
            Piece::part(first, Next::Other),
            Piece::Operations(between),
            Piece::part(second, Next::Other),
            Piece::Operations(Operations::one(after)),
        ]);
    }

    fn lock(&mut self, node: &Node, operation: u8) {
        push_number(&mut self.script, node.number);
        self.script.push(operation);
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        // Keys and hashes: always short enough for the length to be the operation.
        self.script.push(u8::try_from(bytes.len()).unwrap_or(0));
        self.script.extend_from_slice(bytes);
    }

    fn key(&mut self, node: &Node) {
        let tree = self.tree;
        for key in tree.keys_of(node) {
            let bytes = (self.key_bytes)(key);
            self.push_bytes(bytes);
        }
    }

    fn key_hash(&mut self, node: &Node) {
        let tree = self.tree;
        for key in tree.keys_of(node) {
            let bytes = (self.key_bytes)(key);
            let hash = <[u8; SHORT_HASH_BYTES]>::try_from(bytes);
            let hash = hash.unwrap_or_else(|_| (self.hash160)(bytes));
            self.script.extend_from_slice(&[OP_DUP, OP_HASH160]);
            self.push_bytes(&hash);
            self.script.push(OP_EQUALVERIFY);
        }
    }

    fn hash(&mut self, node: &Node, operation: u8, next: Next) {
        let tree = self.tree;
        self.script.push(OP_SIZE);
        push_number(&mut self.script, as_number(PREIMAGE_BYTES));
        self.script.extend_from_slice(&[OP_EQUALVERIFY, operation]);
        self.push_bytes(tree.hash_of(node));
        self.script.push(verified(OP_EQUAL, next));
    }

    fn multi(&mut self, node: &Node, next: Next) {
        push_number(&mut self.script, node.number);
        self.key(node);
        push_number(&mut self.script, as_number(node.key_count()));
        self.script.push(verified(OP_CHECKMULTISIG, next));
    }

    fn multi_a(&mut self, node: &Node, next: Next) {
        let tree = self.tree;
        let mut check = OP_CHECKSIG;
        for key in tree.keys_of(node) {
            let bytes = (self.key_bytes)(key);
            self.push_bytes(bytes);
            self.script.push(check);
            check = OP_CHECKSIGADD;
        }
        push_number(&mut self.script, node.number);
        self.script.push(verified(OP_NUMEQUAL, next));
    }

    fn thresh(&mut self, node: &Node, place: usize, next: Next) {
        let tree = self.tree;
        self.pieces.reserve(node.child_count() + 1);
        self.pieces.push(Piece::Threshold(node.number, next));
        let mut children = tree.children_backwards(place).peekable();
        while let Some(child) = children.next() {
            let is_first = children.peek().is_none();
            self.pieces.push(if is_first {
                Piece::part(child, Next::Other)
            } else {
                Piece::AddedPart(place_of(child))
            });
        }
    }

    fn verify(&mut self, inside: usize) {
        let is_apart = |node: &Node| node.kind.has(kind!("x"));
        if self.tree.node(inside).is_some_and(is_apart) {
            self.pieces
                .push(Piece::Operations(Operations::one(OP_VERIFY)));
        }
        self.pieces.push(Piece::part(inside, Next::Verified));
    }
}
