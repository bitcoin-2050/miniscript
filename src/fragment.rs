// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The fragments that an expression is made of, and the bytes that each one adds to the script.

use crate::ScriptContext;
use crate::context::SECOND_COORDINATE_BYTES;
use crate::number::{as_number, number_push_bytes};

/// What an expression does, without what it applies to.
///
/// `X`, `Y` and `Z` are its sub-expressions, in the order in which they are written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fragment {
    /// `0`: never satisfied.
    False,
    /// `1`: always satisfied.
    True,
    /// `pk_k(KEY)`: leaves the key on the stack.
    Key,
    /// `pk_h(KEY)`: leaves the key on the stack once its hash is checked.
    KeyHash,
    /// `older(n)`: `n` blocks, or units of 512 seconds when 4,194,304 is added to it, since the output was confirmed. The network reads its low
    /// sixteen bits alone (BIP68), so 65,535 is the longest: `older(65536)` waits for nothing, as [`Miniscript::misleading_locks`] tells.
    ///
    /// [`Miniscript::misleading_locks`]: crate::Miniscript::misleading_locks
    Older,
    /// `after(n)`: the block, or the time, `n` has come.
    After,
    /// `sha256(h)`: the 32 bytes whose hash is `h` are shown.
    Sha256,
    /// `hash256(h)`: the 32 bytes whose double SHA-256 is `h` are shown.
    Hash256,
    /// `ripemd160(h)`: the 32 bytes whose hash is `h` are shown.
    Ripemd160,
    /// `hash160(h)`: the 32 bytes of which `h` is the RIPEMD-160 of the SHA-256 are shown.
    Hash160,
    /// `multi(k,KEY,...)`: `k` of the keys sign, in a witness script.
    Multi,
    /// `multi_a(k,KEY,...)`: `k` of the keys sign, in a leaf.
    MultiA,
    /// `a:X`: `X` runs with the top of the stack put aside.
    Alt,
    /// `s:X`: `X` runs on the element below the top.
    Swap,
    /// `c:X`: a signature is checked with the key that `X` leaves.
    Check,
    /// `d:X`: `X` runs unless it is given a 0.
    DupIf,
    /// `v:X`: `X` must be satisfied, and leaves nothing.
    Verify,
    /// `j:X`: `X` runs unless it is given an empty element.
    NonZero,
    /// `n:X`: what `X` leaves becomes a 0 or a 1.
    ZeroNotEqual,
    /// `and_v(X,Y)`: both.
    AndV,
    /// `and_b(X,Y)`: both.
    AndB,
    /// `or_b(X,Y)`: one of the two.
    OrB,
    /// `or_c(X,Y)`: one of the two.
    OrC,
    /// `or_d(X,Y)`: one of the two.
    OrD,
    /// `or_i(X,Y)`: one of the two, which the witness names.
    OrI,
    /// `andor(X,Y,Z)`: `X` and `Y`, or else `Z`.
    AndOr,
    /// `thresh(k,X,...)`: `k` of the sub-expressions.
    Thresh,
}

/// `OP_SIZE <32> OP_EQUALVERIFY <hash operation>`, and `OP_EQUAL` after the hash.
const HASH_OPERATIONS_BYTES: usize = 6;
/// `OP_DUP OP_HASH160`, and `OP_EQUALVERIFY` after the hash.
const KEY_HASH_OPERATIONS_BYTES: usize = 3;
/// The byte before the bytes that are pushed.
const PUSH_BYTES: usize = 1;

/// What the bytes of a fragment depend on, those of its sub-expressions aside.
#[derive(Clone, Copy)]
pub(crate) struct Shape {
    pub(crate) fragment: Fragment,
    /// The threshold, or the value of a lock.
    pub(crate) number: u32,
    /// How many keys, or sub-expressions.
    pub(crate) count: usize,
    /// How many of its keys are written whole, in 65 bytes.
    pub(crate) long_key_count: usize,
    pub(crate) context: ScriptContext,
}

impl Shape {
    /// The bytes that the fragment adds to the script. The one that `v:` adds where the last operation has no form that verifies as well is not
    /// in it.
    #[inline]
    pub(crate) fn own_bytes(&self) -> usize {
        let number_bytes = number_push_bytes(self.number);
        let key_bytes = PUSH_BYTES + self.context.key_bytes();
        let second_coordinates = self.long_key_count * SECOND_COORDINATE_BYTES;
        match self.fragment {
            Fragment::AndV | Fragment::Verify => 0,
            Fragment::False
            | Fragment::True
            | Fragment::Swap
            | Fragment::Check
            | Fragment::ZeroNotEqual
            | Fragment::AndB
            | Fragment::OrB => 1,
            Fragment::Alt | Fragment::OrC => 2,
            Fragment::DupIf | Fragment::OrD | Fragment::OrI | Fragment::AndOr => 3,
            Fragment::NonZero => 4,
            Fragment::Key => key_bytes + second_coordinates,
            Fragment::KeyHash => KEY_HASH_OPERATIONS_BYTES + PUSH_BYTES + SHORT_HASH_BYTES,
            Fragment::Older | Fragment::After => number_bytes + 1,
            Fragment::Sha256 | Fragment::Hash256 => {
                HASH_OPERATIONS_BYTES + PUSH_BYTES + LONG_HASH_BYTES
            }
            Fragment::Ripemd160 | Fragment::Hash160 => {
                HASH_OPERATIONS_BYTES + PUSH_BYTES + SHORT_HASH_BYTES
            }
            Fragment::Multi => {
                let count_bytes = number_push_bytes(as_number(self.count));
                number_bytes + key_bytes * self.count + second_coordinates + count_bytes + 1
            }
            Fragment::MultiA => (key_bytes + 1) * self.count + number_bytes + 1,
            // One `OP_ADD` for each sub-expression but the first, and `OP_EQUAL`.
            Fragment::Thresh => self.count + number_bytes,
        }
    }
}

/// The bytes of a SHA-256.
pub(crate) const LONG_HASH_BYTES: usize = 32;
/// The bytes of a RIPEMD-160.
pub(crate) const SHORT_HASH_BYTES: usize = 20;

/// How the fragments with parentheses are written.
const NAMES: [(&str, Fragment); 18] = [
    ("and_v", Fragment::AndV),
    ("or_d", Fragment::OrD),
    ("multi", Fragment::Multi),
    ("multi_a", Fragment::MultiA),
    ("older", Fragment::Older),
    ("after", Fragment::After),
    ("thresh", Fragment::Thresh),
    ("andor", Fragment::AndOr),
    ("or_i", Fragment::OrI),
    ("or_b", Fragment::OrB),
    ("or_c", Fragment::OrC),
    ("and_b", Fragment::AndB),
    ("pk_k", Fragment::Key),
    ("pk_h", Fragment::KeyHash),
    ("sha256", Fragment::Sha256),
    ("hash160", Fragment::Hash160),
    ("hash256", Fragment::Hash256),
    ("ripemd160", Fragment::Ripemd160),
];

/// How the fragments before a colon are written.
const WRAPPERS: [(char, Fragment); 7] = [
    ('v', Fragment::Verify),
    ('s', Fragment::Swap),
    ('a', Fragment::Alt),
    ('c', Fragment::Check),
    ('d', Fragment::DupIf),
    ('j', Fragment::NonZero),
    ('n', Fragment::ZeroNotEqual),
];

impl Fragment {
    pub(crate) fn of_name(name: &str) -> Option<Fragment> {
        let mut known = NAMES.iter();
        known.find(|entry| entry.0 == name).map(|entry| entry.1)
    }

    /// Its name as it is written before a parenthesis; `None` for the constants and for what is written as a wrapper.
    pub(crate) fn name(self) -> Option<&'static str> {
        let mut known = NAMES.iter();
        known.find(|entry| entry.1 == self).map(|entry| entry.0)
    }

    pub(crate) fn of_wrapper(letter: char) -> Option<Fragment> {
        let mut known = WRAPPERS.iter();
        known.find(|entry| entry.0 == letter).map(|entry| entry.1)
    }

    /// Its letter as it is written before a colon; `None` for what is no wrapper.
    pub(crate) fn wrapper_letter(self) -> Option<char> {
        let mut known = WRAPPERS.iter();
        known.find(|entry| entry.1 == self).map(|entry| entry.0)
    }

    /// The bytes of the hash that it checks; `None` for what checks no hash of a secret.
    pub(crate) const fn hash_bytes(self) -> Option<usize> {
        if matches!(self, Fragment::Sha256 | Fragment::Hash256) {
            Some(LONG_HASH_BYTES)
        } else if matches!(self, Fragment::Ripemd160 | Fragment::Hash160) {
            Some(SHORT_HASH_BYTES)
        } else {
            None
        }
    }

    /// How many parts it is always made of; `None` for what is made of none, and for `thresh`.
    pub(crate) const fn part_count(self) -> Option<usize> {
        match self {
            Fragment::Alt
            | Fragment::Swap
            | Fragment::Check
            | Fragment::DupIf
            | Fragment::Verify
            | Fragment::NonZero
            | Fragment::ZeroNotEqual => Some(1),
            Fragment::AndV
            | Fragment::AndB
            | Fragment::OrB
            | Fragment::OrC
            | Fragment::OrD
            | Fragment::OrI => Some(2),
            Fragment::AndOr => Some(3),
            Fragment::False
            | Fragment::True
            | Fragment::Key
            | Fragment::KeyHash
            | Fragment::Older
            | Fragment::After
            | Fragment::Sha256
            | Fragment::Hash256
            | Fragment::Ripemd160
            | Fragment::Hash160
            | Fragment::Multi
            | Fragment::MultiA
            | Fragment::Thresh => None,
        }
    }

    /// Whether what it counts are keys.
    pub(crate) const fn has_keys(self) -> bool {
        matches!(
            self,
            Fragment::Key | Fragment::KeyHash | Fragment::Multi | Fragment::MultiA
        )
    }
}
