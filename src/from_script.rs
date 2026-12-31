// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! An expression read back from its script.
//!
//! The script is read from its end: the last operation of an expression is the one that tells which it is.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::fragment::{LONG_HASH_BYTES, SHORT_HASH_BYTES};
use crate::hidden::UnknownKeyHash;
use crate::number::{as_number, read_number};
use crate::opcode::{
    OP_0, OP_0NOTEQUAL, OP_1, OP_16, OP_ADD, OP_BOOLAND, OP_BOOLOR, OP_CHECKLOCKTIMEVERIFY,
    OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY, OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_CHECKSIGADD,
    OP_CHECKSIGVERIFY, OP_DUP, OP_ELSE, OP_ENDIF, OP_EQUAL, OP_EQUALVERIFY, OP_FROMALTSTACK,
    OP_HASH160, OP_HASH256, OP_IF, OP_IFDUP, OP_NOTIF, OP_NUMEQUAL, OP_NUMEQUALVERIFY,
    OP_PUSHDATA1, OP_PUSHDATA4, OP_RIPEMD160, OP_SHA256, OP_SIZE, OP_SWAP, OP_TOALTSTACK,
    OP_VERIFY,
};
use crate::text::MAX_LOCK;
use crate::to_script::PREIMAGE_BYTES;
use crate::tree::Builder;
use crate::{Fragment, Kind, Miniscript, ScriptContext};

/// Why a script is no expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScriptError {
    /// It is larger than its context allows.
    TooLong {
        /// Its bytes.
        length: usize,
    },
    /// No expression has these operations: there are many scripts, and few of them are miniscript.
    NotMiniscript {
        /// Where the operation that has no place there is, in bytes from the start of the script. What is after it was read.
        position: usize,
    },
    /// `read_key` does not know this key, or it has not the length of those of this kind of script.
    UnknownKey {
        /// Where the key is pushed.
        position: usize,
    },
    /// `key_of_hash` does not know which key has this hash: without it, nothing says what the script asks for.
    UnknownKeyHash {
        /// The RIPEMD-160 of the SHA-256 of the key.
        hash: [u8; SHORT_HASH_BYTES],
    },
}

impl fmt::Display for ScriptError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScriptError::TooLong { length } => {
                write!(
                    formatter,
                    "the script has {length} bytes: that is too many to be spent"
                )
            }
            ScriptError::NotMiniscript { position } => write!(
                formatter,
                "at byte {position}: the script is not miniscript from here to its end"
            ),
            ScriptError::UnknownKey { position } => {
                write!(formatter, "at byte {position}: this is no known key")
            }
            ScriptError::UnknownKeyHash { hash } => UnknownKeyHash(*hash).fmt(formatter),
        }
    }
}

impl core::error::Error for ScriptError {}

/// An operation of a script. One that verifies as well, such as `OP_EQUALVERIFY`, is read as two: the last operation of an expression is then the
/// same whatever follows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Operation<'script> {
    /// Its byte. For a push of up to 75 bytes, it is their count.
    pub code: u8,
    /// What it pushes; empty for an operation that pushes nothing, or a number by itself.
    pub pushed: &'script [u8],
    /// Where it is, in bytes from the start of the script.
    pub position: usize,
}

impl Operation<'_> {
    /// The number that it pushes, if it does.
    #[must_use]
    pub fn number(&self) -> Option<u32> {
        match self.code {
            OP_0 => Some(0),
            OP_1..=OP_16 => Some(u32::from(self.code - OP_1) + 1),
            _ if self.pushed.is_empty() => None,
            _ => read_number(self.pushed),
        }
    }
}

/// The operation without what makes it verify, for one that does.
const fn without_verify(code: u8) -> Option<u8> {
    match code {
        OP_CHECKSIGVERIFY | OP_CHECKMULTISIGVERIFY | OP_EQUALVERIFY | OP_NUMEQUALVERIFY => {
            Some(code - 1)
        }
        _ => None,
    }
}

/// The operation at the start of `script`, what it pushes, and what follows it; `None` when it is cut short, or when no expression has it: an
/// expression pushes nothing longer than a key, and a number that has its own operation is not pushed as a byte.
fn split_operation(script: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (code, after) = script.split_first()?;
    let pushed_bytes = match *code {
        OP_PUSHDATA1..=OP_PUSHDATA4 => return None,
        length @ ..OP_PUSHDATA1 => usize::from(length),
        _ => 0,
    };
    let (pushed, after) = after.split_at_checked(pushed_bytes)?;
    if matches!(pushed, [1..=16]) {
        return None;
    }
    Some((*code, pushed, after))
}

/// The operations of `script`, before anybody asks what they make together.
///
/// ```
/// use bitcoin2050_miniscript::operations_of;
///
/// // `OP_SIZE <32> OP_EQUALVERIFY`
/// let operations = operations_of(&[0x82, 0x01, 0x20, 0x88])?;
/// assert_eq!(operations[1].number(), Some(32));
/// // `OP_EQUAL`, then `OP_VERIFY`.
/// assert_eq!((operations[2].code, operations[3].code), (0x87, 0x69));
/// # Ok::<(), bitcoin2050_miniscript::ScriptError>(())
/// ```
///
/// # Errors
///
/// Where one is cut short, or is in no expression.
pub fn operations_of(script: &[u8]) -> Result<Vec<Operation<'_>>, ScriptError> {
    let mut operations = Vec::with_capacity(expected_operations(script));
    #[cfg(test)]
    let room = operations.capacity();
    let mut left = script;
    while !left.is_empty() {
        let position = script.len() - left.len();
        let not_miniscript = ScriptError::NotMiniscript { position };
        let (code, pushed, after) = split_operation(left).ok_or(not_miniscript)?;
        let mut operation = Operation {
            code,
            pushed,
            position,
        };
        if let Some(code) = without_verify(code) {
            operations.push(Operation { code, ..operation });
            operation.code = OP_VERIFY;
        } else if let (OP_CHECKSIG | OP_CHECKMULTISIG | OP_EQUAL | OP_NUMEQUAL, Some(&OP_VERIFY)) =
            (code, after.first())
        {
            // One operation does the same as these two.
            return Err(not_miniscript);
        }
        operations.push(operation);
        left = after;
    }
    #[cfg(test)]
    LISTS_THAT_GREW.set(LISTS_THAT_GREW.get() + usize::from(operations.capacity() != room));
    Ok(operations)
}

#[cfg(test)]
std::thread_local! {
    /// How many times this thread listed more operations than it had made room for, and had to move the list.
    static LISTS_THAT_GREW: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// The bytes that a script has for each of its operations, or more: most of its bytes are keys and hashes, of twenty bytes at least, and each
/// one comes with an operation or two.
const BYTES_FOR_ONE_OPERATION: usize = 8;
/// The operations that the shortest scripts have beside their keys.
const FEW_OPERATIONS: usize = 8;

/// How many operations a script of this length has, or a few more. The list is made once at this size, where it would be moved each time
/// it doubles; a script that is made of single bytes has more, and its list grows as any other does. The room is never more than a few times
/// the script.
const fn expected_operations(script: &[u8]) -> usize {
    script.len() / BYTES_FOR_ONE_OPERATION + FEW_OPERATIONS
}

/// What is left to read, before what was read already.
#[derive(Clone, Copy)]
enum Step {
    /// An expression, wrappers included, but for `and_v` and what is below the top of the stack.
    One,
    /// Any expression that leaves something on the top of the stack, or nothing.
    Any,
    /// An expression that runs beside the top of the stack: `a:` or `s:`.
    Beside,
    /// Another expression of an `and_v`, if there is one.
    MaybeAndV,
    /// The operation, then the last expression is wrapped.
    WrapAfter { code: u8, fragment: Fragment },
    /// The last expressions become parts of this one.
    Combine { fragment: Fragment, count: usize },
    /// The next part of a `thresh`, `read` of them after it.
    ThreshPart { threshold: u32, read: usize },
    /// The parts of a `thresh` are read.
    Thresh { threshold: u32, count: usize },
    /// What is before the last branch.
    Branch,
    /// What is before a branch that `OP_NOTIF` starts.
    NotIfBranch,
    /// What is before the first of two branches.
    ElseBranch,
}

struct Reader<'script, Key, ReadKey, KeyOfHash> {
    /// The operations that are not read yet: the last one is next.
    operations: Vec<Operation<'script>>,
    steps: Vec<Step>,
    builder: Builder<Key>,
    read_key: ReadKey,
    key_of_hash: KeyOfHash,
}

impl<Key> Miniscript<Key> {
    /// Reads the expression that `script` is, and says nothing of what it is worth: [`Miniscript::check`] does.
    ///
    /// `read_key` tells what a key of the script is, and `key_of_hash` which key `pkh` hides behind this RIPEMD-160 of a SHA-256. Neither is
    /// asked again once it has answered `None`.
    ///
    /// # Errors
    ///
    /// The script is not one of an expression, or has a key that nobody knows.
    pub fn from_script(
        script: &[u8],
        context: ScriptContext,
        read_key: impl FnMut(&[u8]) -> Option<Key>,
        key_of_hash: impl FnMut(&[u8; SHORT_HASH_BYTES]) -> Option<Key>,
    ) -> Result<Miniscript<Key>, ScriptError> {
        if script.len() > context.max_script_bytes() {
            return Err(ScriptError::TooLong {
                length: script.len(),
            });
        }
        let mut reader = Reader {
            operations: operations_of(script)?,
            steps: vec![Step::Any],
            builder: Builder::new(context),
            read_key,
            key_of_hash,
        };
        while let Some(step) = reader.steps.pop() {
            if !reader.builder.is_last_valid() {
                return Err(reader.not_miniscript());
            }
            reader.take(step)?;
        }
        let not_miniscript = reader.not_miniscript();
        let is_whole = reader.operations.is_empty() && reader.builder.is_last_valid();
        let is_spent_alone = |read: &Miniscript<Key>| read.kind().has(kind!("B"));
        let read = reader.builder.finish().filter(|_| is_whole);
        let read = read.filter(is_spent_alone).ok_or(not_miniscript)?;
        Ok(Miniscript::from_backwards(read))
    }
}

impl<Key, ReadKey, KeyOfHash> Reader<'_, Key, ReadKey, KeyOfHash>
where
    ReadKey: FnMut(&[u8]) -> Option<Key>,
    KeyOfHash: FnMut(&[u8; SHORT_HASH_BYTES]) -> Option<Key>,
{
    fn not_miniscript(&self) -> ScriptError {
        ScriptError::NotMiniscript {
            position: self.operations.last().map_or(0, |next| next.position),
        }
    }

    /// The operation `distance` places before the next one.
    fn ahead(&self, distance: usize) -> Option<&Operation<'_>> {
        let place = self.operations.len().checked_sub(distance + 1)?;
        self.operations.get(place)
    }

    fn code_ahead(&self, distance: usize) -> Option<u8> {
        self.ahead(distance).map(|operation| operation.code)
    }

    fn number_ahead(&self, distance: usize) -> Option<u32> {
        self.ahead(distance).and_then(Operation::number)
    }

    fn pass(&mut self, count: usize) {
        let left = self.operations.len().saturating_sub(count);
        self.operations.truncate(left);
    }

    fn then(&mut self, steps: &[Step]) {
        self.steps.extend(steps.iter().rev().copied());
    }

    fn take(&mut self, step: Step) -> Result<(), ScriptError> {
        match step {
            Step::One => return self.one_expression(),
            Step::Any => self.then(&[Step::One, Step::MaybeAndV]),
            Step::Beside => self.beside(),
            Step::MaybeAndV => self.maybe_and_v(),
            Step::WrapAfter { code, fragment } => {
                if self.code_ahead(0) != Some(code) {
                    return Err(self.not_miniscript());
                }
                self.pass(1);
                self.builder.combine_backwards(fragment, 0, 1);
            }
            Step::Combine { fragment, count } => {
                self.builder.combine_backwards(fragment, 0, count);
            }
            Step::ThreshPart { threshold, read } => self.thresh_part(threshold, read),
            Step::Thresh { threshold, count } => {
                if threshold as usize > count {
                    return Err(self.not_miniscript());
                }
                let fragment = Fragment::Thresh;
                self.builder.combine_backwards(fragment, threshold, count);
            }
            Step::Branch => return self.branch(),
            Step::NotIfBranch => self.not_if_branch(),
            Step::ElseBranch => return self.else_branch(),
        }
        Ok(())
    }

    /// A constant, a key, a lock, a hash, several keys, or the last operation of something longer.
    fn one_expression(&mut self) -> Result<(), ScriptError> {
        let Some(next) = self.ahead(0) else {
            return Err(self.not_miniscript());
        };
        let (code, length) = (next.code, next.pushed.len());
        if code == OP_0 || code == OP_1 {
            let is_true = code == OP_1;
            let constant = if is_true {
                Fragment::True
            } else {
                Fragment::False
            };
            self.pass(1);
            self.builder.add_bare(constant, 0);
            return Ok(());
        }
        if ScriptContext::is_length_of_a_key(length) {
            self.key_at(0)?;
            self.pass(1);
            self.builder.add_keys(Fragment::Key, 0, 1);
            return Ok(());
        }
        if self.is_key_hash_ahead() {
            return self.key_hash();
        }
        if let Some((fragment, number)) = self.lock_ahead() {
            if !(1..=MAX_LOCK).contains(&number) {
                return Err(self.not_miniscript());
            }
            self.pass(2);
            self.builder.add_bare(fragment, number);
            return Ok(());
        }
        if self.hash_of_a_secret() {
            return Ok(());
        }
        match (self.builder.context(), code) {
            (
                ScriptContext::Bare | ScriptContext::Legacy | ScriptContext::WitnessV0,
                OP_CHECKMULTISIG,
            ) => self.multi(),
            (ScriptContext::Tapscript, OP_NUMEQUAL) => self.multi_a(),
            _ => self.end_of_something_longer(code),
        }
    }

    /// The key pushed `distance` places before the next operation, for the next [`Builder::add_keys`].
    fn key_at(&mut self, distance: usize) -> Result<(), ScriptError> {
        let place = self.operations.len().checked_sub(distance + 1);
        let Some(operation) = place.and_then(|place| self.operations.get(place)) else {
            return Err(self.not_miniscript());
        };
        let position = operation.position;
        let unknown = ScriptError::UnknownKey { position };
        if !self
            .builder
            .context()
            .allows_key_bytes(operation.pushed.len())
        {
            return Err(unknown);
        }
        let length = operation.pushed.len();
        let key = (self.read_key)(operation.pushed).ok_or(unknown)?;
        self.builder.add_key_of(key, length);
        Ok(())
    }

    /// `OP_DUP OP_HASH160 <hash> OP_EQUALVERIFY`.
    fn is_key_hash_ahead(&self) -> bool {
        self.code_ahead(0) == Some(OP_VERIFY)
            && self.code_ahead(1) == Some(OP_EQUAL)
            && self
                .ahead(2)
                .is_some_and(|hash| hash.pushed.len() == SHORT_HASH_BYTES)
            && self.code_ahead(3) == Some(OP_HASH160)
            && self.code_ahead(4) == Some(OP_DUP)
    }

    fn key_hash(&mut self) -> Result<(), ScriptError> {
        let hash = self.ahead(2).and_then(|hash| hash.pushed.try_into().ok());
        let hash: [u8; SHORT_HASH_BYTES] = hash.ok_or(self.not_miniscript())?;
        let key = (self.key_of_hash)(&hash);
        let unknown = ScriptError::UnknownKeyHash { hash };
        self.builder.add_key(key.ok_or(unknown)?);
        self.pass(5);
        self.builder.add_keys(Fragment::KeyHash, 0, 1);
        Ok(())
    }

    /// `<number> OP_CHECKSEQUENCEVERIFY`, or the same for the time of the chain.
    fn lock_ahead(&self) -> Option<(Fragment, u32)> {
        let fragment = match self.code_ahead(0)? {
            OP_CHECKSEQUENCEVERIFY => Fragment::Older,
            OP_CHECKLOCKTIMEVERIFY => Fragment::After,
            _ => return None,
        };
        Some((fragment, self.number_ahead(1)?))
    }

    /// `OP_SIZE <32> OP_EQUALVERIFY <hash operation> <hash> OP_EQUAL`: whether it was there.
    fn hash_of_a_secret(&mut self) -> bool {
        let is_there = self.code_ahead(0) == Some(OP_EQUAL)
            && self.code_ahead(3) == Some(OP_VERIFY)
            && self.code_ahead(4) == Some(OP_EQUAL)
            && self.number_ahead(5) == Some(as_number(PREIMAGE_BYTES))
            && self.code_ahead(6) == Some(OP_SIZE);
        let place = self.operations.len().checked_sub(2);
        let hash = place.and_then(|place| self.operations.get(place));
        let (true, Some(hash)) = (is_there, hash) else {
            return false;
        };
        let fragment = match (self.code_ahead(2), hash.pushed.len()) {
            (Some(OP_SHA256), LONG_HASH_BYTES) => Fragment::Sha256,
            (Some(OP_HASH256), LONG_HASH_BYTES) => Fragment::Hash256,
            (Some(OP_RIPEMD160), SHORT_HASH_BYTES) => Fragment::Ripemd160,
            (Some(OP_HASH160), SHORT_HASH_BYTES) => Fragment::Hash160,
            _ => return false,
        };
        self.builder.add_hash(fragment, hash.pushed);
        self.pass(7);
        true
    }

    /// `<threshold> <key>... <how many> OP_CHECKMULTISIG`.
    fn multi(&mut self) -> Result<(), ScriptError> {
        let (fragment, max_keys) = self.builder.context().multisig();
        let not_miniscript = self.not_miniscript();
        let key_count = self.number_ahead(1).ok_or(not_miniscript)? as usize;
        if !(1..=max_keys).contains(&key_count) {
            return Err(not_miniscript);
        }
        let threshold = self.number_ahead(2 + key_count).ok_or(not_miniscript)?;
        if threshold == 0 || threshold as usize > key_count {
            return Err(not_miniscript);
        }
        for distance in 0..key_count {
            self.key_at(2 + distance)?;
        }
        self.pass(3 + key_count);
        self.builder.reverse_keys(key_count);
        self.builder.add_keys(fragment, threshold, key_count);
        Ok(())
    }

    /// `<key> OP_CHECKSIG (<key> OP_CHECKSIGADD)... <threshold> OP_NUMEQUAL`.
    fn multi_a(&mut self) -> Result<(), ScriptError> {
        let (fragment, max_keys) = self.builder.context().multisig();
        let not_miniscript = self.not_miniscript();
        let threshold = self.number_ahead(1).ok_or(not_miniscript)?;
        self.pass(2);
        let mut key_count = 0;
        let mut is_first = false;
        while !is_first {
            is_first = match self.code_ahead(0) {
                Some(OP_CHECKSIG) => true,
                Some(OP_CHECKSIGADD) => false,
                _ => return Err(self.not_miniscript()),
            };
            if key_count == max_keys {
                return Err(not_miniscript);
            }
            self.key_at(1)?;
            self.pass(2);
            key_count += 1;
        }
        if threshold == 0 || threshold as usize > key_count {
            return Err(not_miniscript);
        }
        self.builder.reverse_keys(key_count);
        self.builder.add_keys(fragment, threshold, key_count);
        Ok(())
    }

    fn end_of_something_longer(&mut self, code: u8) -> Result<(), ScriptError> {
        let wrap = |fragment| Step::Combine { fragment, count: 1 };
        let join = |fragment| Step::Combine { fragment, count: 2 };
        if code == OP_EQUAL {
            let threshold = self.number_ahead(1).filter(|threshold| *threshold > 0);
            let threshold = threshold.ok_or(self.not_miniscript())?;
            self.pass(2);
            self.then(&[Step::ThreshPart { threshold, read: 0 }]);
            return Ok(());
        }
        let steps: &[Step] = match code {
            OP_CHECKSIG => &[Step::One, wrap(Fragment::Check)],
            OP_VERIFY => &[Step::One, wrap(Fragment::Verify)],
            OP_0NOTEQUAL => &[Step::One, wrap(Fragment::ZeroNotEqual)],
            OP_ENDIF => &[Step::Any, Step::Branch],
            OP_BOOLAND => &[Step::Beside, Step::One, join(Fragment::AndB)],
            OP_BOOLOR => &[Step::Beside, Step::One, join(Fragment::OrB)],
            _ => return Err(self.not_miniscript()),
        };
        self.pass(1);
        self.then(steps);
        Ok(())
    }

    /// `OP_TOALTSTACK ... OP_FROMALTSTACK`, or `OP_SWAP ...`.
    fn beside(&mut self) {
        let is_put_aside = self.code_ahead(0) == Some(OP_FROMALTSTACK);
        let (code, fragment) = if is_put_aside {
            self.pass(1);
            (OP_TOALTSTACK, Fragment::Alt)
        } else {
            (OP_SWAP, Fragment::Swap)
        };
        self.then(&[Step::Any, Step::WrapAfter { code, fragment }]);
    }

    /// Something comes before in the same branch, unless the operation is one that starts a branch or a wrapper.
    fn maybe_and_v(&mut self) {
        let next = self.code_ahead(0);
        let is_a_start = matches!(
            next,
            None | Some(OP_IF | OP_ELSE | OP_NOTIF | OP_TOALTSTACK | OP_SWAP)
        );
        if !is_a_start {
            let fragment = Fragment::AndV;
            self.then(&[Step::Any, Step::Combine { fragment, count: 2 }]);
        }
    }

    /// The parts of a `thresh` have `OP_ADD` after them, but for the first one.
    fn thresh_part(&mut self, threshold: u32, read: usize) {
        let read = read + 1;
        if self.code_ahead(0) == Some(OP_ADD) {
            self.pass(1);
            self.then(&[Step::Beside, Step::ThreshPart { threshold, read }]);
        } else {
            let count = read;
            self.then(&[Step::One, Step::Thresh { threshold, count }]);
        }
    }

    fn branch(&mut self) -> Result<(), ScriptError> {
        let wrap = |fragment| Step::Combine { fragment, count: 1 };
        match (self.code_ahead(0), self.code_ahead(1), self.code_ahead(2)) {
            (Some(OP_ELSE), ..) => {
                self.pass(1);
                self.then(&[Step::Any, Step::ElseBranch]);
            }
            (Some(OP_IF), Some(OP_DUP), _) => {
                self.pass(2);
                self.then(&[wrap(Fragment::DupIf)]);
            }
            (Some(OP_IF), Some(OP_0NOTEQUAL), Some(OP_SIZE)) => {
                self.pass(3);
                self.then(&[wrap(Fragment::NonZero)]);
            }
            (Some(OP_NOTIF), ..) => {
                self.pass(1);
                self.then(&[Step::NotIfBranch]);
            }
            _ => return Err(self.not_miniscript()),
        }
        Ok(())
    }

    /// `OP_IFDUP` is what tells `or_d` from `or_c`.
    fn not_if_branch(&mut self) {
        let is_duplicated = self.code_ahead(0) == Some(OP_IFDUP);
        let fragment = if is_duplicated {
            self.pass(1);
            Fragment::OrD
        } else {
            Fragment::OrC
        };
        self.then(&[Step::One, Step::Combine { fragment, count: 2 }]);
    }

    fn else_branch(&mut self) -> Result<(), ScriptError> {
        let either = Step::Combine {
            fragment: Fragment::OrI,
            count: 2,
        };
        let and_or = Step::Combine {
            fragment: Fragment::AndOr,
            count: 3,
        };
        let steps: &[Step] = match self.code_ahead(0) {
            Some(OP_IF) => &[either],
            Some(OP_NOTIF) => &[Step::One, and_or],
            _ => return Err(self.not_miniscript()),
        };
        self.pass(1);
        self.then(steps);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::vec;
    use std::vec::Vec;

    use super::*;

    const KEY_BYTES: u8 = 33;

    /// A key, then `code`.
    fn key_then(code: u8) -> Vec<u8> {
        let mut script = vec![KEY_BYTES];
        script.extend([2; KEY_BYTES as usize]);
        script.push(code);
        script
    }

    /// As many keys, each one checked and verified.
    fn many_keys(count: usize) -> Vec<u8> {
        key_then(OP_CHECKSIGVERIFY).repeat(count)
    }

    #[test]
    fn passing_an_operation_that_verifies_as_well_is_listed_as_two() {
        let script = key_then(OP_CHECKSIGVERIFY);
        let operations = operations_of(&script).unwrap();

        let codes: Vec<u8> = operations.iter().map(|operation| operation.code).collect();
        assert_eq!(codes, [KEY_BYTES, OP_CHECKSIG, OP_VERIFY]);
        assert_eq!(operations[0].pushed.len(), usize::from(KEY_BYTES));
        assert_eq!(operations[2].position, usize::from(KEY_BYTES) + 1);
    }

    #[test]
    fn breaking_a_script_that_is_cut_short_is_refused_where_it_stops() {
        let mut cut = many_keys(3);
        cut.truncate(cut.len() - 5);
        let last_key = 2 * (usize::from(KEY_BYTES) + 2);

        let at_the_last_key = ScriptError::NotMiniscript { position: last_key };
        assert_eq!(operations_of(&cut).unwrap_err(), at_the_last_key);
        let two_for_one = [OP_CHECKSIG, OP_VERIFY];
        let at_the_start = ScriptError::NotMiniscript { position: 0 };
        assert_eq!(operations_of(&two_for_one).unwrap_err(), at_the_start);
        let cut_push = [OP_PUSHDATA1, 1, 0];
        assert_eq!(operations_of(&cut_push).unwrap_err(), at_the_start);
    }

    /// More operations than are expected of its length: the list grows, and is the same.
    #[test]
    fn neutral_a_script_of_single_bytes_is_listed_whole_all_the_same() {
        const COUNT: usize = 1_000;
        let before = LISTS_THAT_GREW.get();

        let operations = operations_of(&[OP_0; COUNT]).unwrap();

        assert_eq!(operations.len(), COUNT);
        assert!(operations.iter().all(|operation| operation.code == OP_0));
        assert_eq!(operations[COUNT - 1].position, COUNT - 1);
        assert_eq!(LISTS_THAT_GREW.get(), before + 1);
    }

    #[test]
    fn inverse_the_operations_put_together_are_the_script() {
        let script = [
            many_keys(2),
            key_then(OP_CHECKSIG),
            vec![OP_0, OP_EQUALVERIFY],
        ]
        .concat();

        let mut written = Vec::new();
        for operation in operations_of(&script).unwrap() {
            // What was read as two is written as the one that it was.
            let previous = written.last_mut().filter(|_| operation.code == OP_VERIFY);
            if let Some(previous) = previous {
                *previous += 1;
                continue;
            }
            written.push(operation.code);
            written.extend(operation.pushed);
        }

        assert_eq!(written, script);
    }

    /// Keys that are checked one after the other, from none to three hundred: the list is made once, and never moved to make room.
    #[test]
    fn derived_the_list_of_a_script_of_keys_is_made_once() {
        let before = LISTS_THAT_GREW.get();
        for count in 0..300 {
            assert!(operations_of(&many_keys(count)).is_ok());
            let mut cut = many_keys(count);
            cut.pop();
            cut.pop();
            assert_eq!(operations_of(&cut).is_ok(), count == 0);
        }
        assert_eq!(LISTS_THAT_GREW.get(), before);
    }
}
