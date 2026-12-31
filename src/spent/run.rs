// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! An expression run over the witness of a spending, as its script is.
//!
//! Each part runs once at most, and no function calls itself: the work grows with the length of the expression, whoever wrote it.

use alloc::vec::Vec;
use core::fmt;

use crate::to_script::PREIMAGE_BYTES;
use crate::tree::Node;
use crate::{Fragment, HashKind, Kind, Miniscript};

/// What a part leaves when it is satisfied, and what names the first of two branches.
const TRUE: &[u8] = &[1];
/// What a part leaves when it is not, and what names the second of two branches.
const FALSE: &[u8] = &[];

/// What is known of a signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The key made it, for this transaction.
    Right,
    /// The key did not.
    Wrong,
    /// Nobody looked.
    NotVerified,
}

/// What a script asks the machine that runs it.
///
/// The crate does no cryptography: the caller verifies and hashes.
pub trait Verifier<Key> {
    /// Whether `signature`, its type included, is one of `key` for the transaction.
    fn verify(&self, key: &Key, signature: &[u8]) -> Verdict;

    /// Whether `shown` are the bytes of `key`, of which the script has the hash.
    fn is_key(&self, key: &Key, shown: &[u8]) -> bool;

    /// Whether `hash` is the hash of `preimage`.
    fn is_preimage(&self, kind: HashKind, hash: &[u8], preimage: &[u8]) -> bool;

    /// Whether the transaction waits for the block, or the time, `lock` (BIP65). [`InputLocks`](crate::InputLocks) answers.
    fn is_after_open(&self, lock: u32) -> bool;

    /// Whether the input waits as long as `lock` asks (BIP112). [`InputLocks`](crate::InputLocks) answers.
    fn is_older_open(&self, lock: u32) -> bool;
}

/// Something that the script asked for and that the spending had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition<'spent, Key> {
    /// `key` signed.
    Signature {
        /// Who signed.
        key: &'spent Key,
        /// The signature, its type included.
        signature: &'spent [u8],
        /// Whether it was verified: never [`Verdict::Wrong`].
        verdict: Verdict,
    },
    /// Some of the keys of a `multi` signed. Only who verifies the signatures knows which.
    SomeSignatures {
        /// Those among whom they are.
        keys: &'spent [Key],
        /// As many as signed, in the order of their keys.
        signatures: Vec<&'spent [u8]>,
    },
    /// A secret was shown.
    Preimage {
        /// How the hash is made.
        kind: HashKind,
        /// The hash.
        hash: &'spent [u8],
        /// The secret, of 32 bytes.
        preimage: &'spent [u8],
    },
    /// The block, or the time, had come.
    After(u32),
    /// The output was old enough.
    Older(u32),
}

/// A condition, and the part of the expression that asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Met<'spent, Key> {
    /// The part, for [`Miniscript::expression`].
    pub place: usize,
    /// What it asked for.
    pub condition: Condition<'spent, Key>,
}

/// Why nodes refuse a witness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The parts of the expression do not fit together.
    Invalid,
    /// The witness has no element for it.
    MissingElement,
    /// Something else than an empty element, or a byte of 1, where the witness names a branch.
    NotABranch,
    /// The signature is not one of its key, for this transaction.
    WrongSignature,
    /// The key is not the one whose hash the script has.
    WrongKey,
    /// The secret has not 32 bytes.
    WrongPreimageLength,
    /// The lock is not open.
    Locked,
    /// Some signatures of a `multi` are there, and not as many as it needs; or the element that it does not read is not empty.
    WrongCount,
    /// It had to be satisfied, and is not.
    NotSatisfied,
    /// The witness has elements that nothing reads.
    LeftOver,
}

impl fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Refusal::Invalid => "its parts do not fit together",
            Refusal::MissingElement => "the witness has no element for it",
            Refusal::NotABranch => "the witness names no branch",
            Refusal::WrongSignature => "the signature is not one of the key",
            Refusal::WrongKey => "the key is not the one of the script",
            Refusal::WrongPreimageLength => "the secret has not 32 bytes",
            Refusal::Locked => "the lock is not open",
            Refusal::WrongCount => "the signatures are not as many as needed",
            Refusal::NotSatisfied => "it is not satisfied",
            Refusal::LeftOver => "the witness has elements that nothing reads",
        })
    }
}

/// Why a witness does not spend an expression, and which part says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused {
    /// The part, for [`Miniscript::expression`].
    pub place: usize,
    /// What is wrong there.
    pub refusal: Refusal,
}

impl fmt::Display for Refused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "part {}: {}", self.place, self.refusal)
    }
}

impl core::error::Error for Refused {}

impl<Key> Miniscript<Key> {
    /// Everything that the expression asked for and that `witness` had, in the order in which the script looks at it. The elements of the
    /// witness go without the script, the first one at the bottom of the stack.
    ///
    /// What was given for nothing is told too: the signature of `X` in `and_b(X,Y)`, when `Y` is not satisfied.
    ///
    /// ```
    /// use bitcoin2050_miniscript::{
    ///     Condition, HashKind, Miniscript, ScriptContext, Sequence, Verdict, Verifier,
    /// };
    ///
    /// /// Someone who looks at a spending in a block: nodes have verified it already.
    /// struct Reader;
    /// impl Verifier<String> for Reader {
    ///     fn verify(&self, _key: &String, _signature: &[u8]) -> Verdict {
    ///         Verdict::NotVerified
    ///     }
    ///     fn is_key(&self, _key: &String, _shown: &[u8]) -> bool {
    ///         false
    ///     }
    ///     fn is_preimage(&self, _kind: HashKind, _hash: &[u8], _preimage: &[u8]) -> bool {
    ///         false
    ///     }
    ///     fn is_after_open(&self, _lock: u32) -> bool {
    ///         false
    ///     }
    ///     fn is_older_open(&self, lock: u32) -> bool {
    ///         Sequence(4_320).opens(lock)
    ///     }
    /// }
    ///
    /// let text = "or_d(pk(alice),and_v(v:pk(bob),older(4320)))";
    /// let expression = Miniscript::parse(text, ScriptContext::WitnessV0, |name| Some(name.to_owned()))?;
    /// let witness = [&b"a signature"[..], b""];
    ///
    /// let met = expression.read_witness(&witness, &Reader)?;
    ///
    /// // It was Bob, a month later.
    /// assert!(matches!(met[0].condition, Condition::Signature { key, .. } if key == "bob"));
    /// assert_eq!(met[1].condition, Condition::Older(4_320));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    ///
    /// # Errors
    ///
    /// The first part that makes nodes refuse the witness, and why.
    pub fn read_witness<'spent, Element: AsRef<[u8]>>(
        &'spent self,
        witness: &'spent [Element],
        verifier: &impl Verifier<Key>,
    ) -> Result<Vec<Met<'spent, Key>>, Refused> {
        let root = self.nodes.len().saturating_sub(1);
        if !self.kind().has(kind!("B")) {
            return Err(Refused {
                place: root,
                refusal: Refusal::Invalid,
            });
        }
        let elements = witness.iter();
        let mut machine = Machine {
            tree: self,
            verifier,
            stack: elements
                .map(|element| Item::Element(element.as_ref()))
                .collect(),
            steps: alloc::vec![Step::Run(root)],
            counts: Vec::new(),
            met: Vec::new(),
        };
        while let Some(step) = machine.steps.pop() {
            let place = step.place();
            let done = machine.take(step);
            done.map_err(|refusal| Refused { place, refusal })?;
        }
        machine.end().map_err(|refusal| Refused {
            place: root,
            refusal,
        })?;
        Ok(machine.met)
    }
}

/// What the stack holds.
enum Item<'spent, Key> {
    Element(&'spent [u8]),
    /// A key that waits for its signature to be checked, and the part that left it.
    Key {
        key: &'spent Key,
        place: usize,
    },
}

/// What is left to do, the last one first.
#[derive(Clone, Copy)]
enum Step {
    Run(usize),
    /// `c:` checks the signature below the key that its inside left.
    CheckSignature(usize),
    /// `v:` asks that its inside is satisfied.
    Verify(usize),
    /// `d:` leaves the element that it was given.
    LeaveTrue(usize),
    /// What the first part of `or_c`, `or_d` or `andor` left tells which one runs.
    Choose(usize),
    /// A part of the fragment there has run: one more is satisfied, or not.
    Count(usize),
    /// All of them have run.
    Judge(usize, Needed),
}

/// How many of its parts a fragment needs.
#[derive(Clone, Copy)]
enum Needed {
    Exactly(u32),
    /// One of them, or more.
    One,
}

/// The parts of `and_b`.
const BOTH: u32 = 2;

impl Step {
    const fn place(self) -> usize {
        match self {
            Step::Run(place)
            | Step::CheckSignature(place)
            | Step::Verify(place)
            | Step::LeaveTrue(place)
            | Step::Choose(place)
            | Step::Count(place)
            | Step::Judge(place, _) => place,
        }
    }
}

struct Machine<'spent, 'verifier, Key, Checks> {
    tree: &'spent Miniscript<Key>,
    verifier: &'verifier Checks,
    stack: Vec<Item<'spent, Key>>,
    steps: Vec<Step>,
    /// How many parts are satisfied, for each fragment that counts its own and still runs.
    counts: Vec<u32>,
    met: Vec<Met<'spent, Key>>,
}

impl<'spent, Key, Checks: Verifier<Key>> Machine<'spent, '_, Key, Checks> {
    fn take(&mut self, step: Step) -> Result<(), Refusal> {
        match step {
            Step::Run(place) => self.run(place),
            Step::CheckSignature(_) => self.check_signature(),
            Step::Verify(_) => {
                let is_satisfied = self.pop_result()?;
                is_satisfied.then_some(()).ok_or(Refusal::NotSatisfied)
            }
            Step::LeaveTrue(_) => {
                self.leave(true);
                Ok(())
            }
            Step::Choose(place) => self.choose(place),
            Step::Count(_) => {
                let is_satisfied = self.pop_result()?;
                if let Some(count) = self.counts.last_mut() {
                    *count += u32::from(is_satisfied);
                }
                Ok(())
            }
            Step::Judge(_, needed) => self.judge(needed),
        }
    }

    /// The whole expression left what a spending must end with, and nothing else.
    fn end(&mut self) -> Result<(), Refusal> {
        if !self.pop_result()? {
            return Err(Refusal::NotSatisfied);
        }
        if !self.stack.is_empty() {
            return Err(Refusal::LeftOver);
        }
        Ok(())
    }

    fn run(&mut self, place: usize) -> Result<(), Refusal> {
        let tree = self.tree;
        let node = tree.node(place).ok_or(Refusal::Invalid)?;
        let [first, second, _third] = tree.children(place);
        match node.fragment {
            Fragment::False => self.leave(false),
            Fragment::True => self.leave(true),
            Fragment::Key => self.leave_key(place, node)?,
            Fragment::KeyHash => self.key_hash(place, node)?,
            Fragment::Older => {
                let is_open = self.verifier.is_older_open(node.number);
                self.lock(place, is_open, Condition::Older(node.number))?;
            }
            Fragment::After => {
                let is_open = self.verifier.is_after_open(node.number);
                self.lock(place, is_open, Condition::After(node.number))?;
            }
            Fragment::Sha256 => self.preimage(place, node, HashKind::Sha256)?,
            Fragment::Hash256 => self.preimage(place, node, HashKind::Hash256)?,
            Fragment::Ripemd160 => self.preimage(place, node, HashKind::Ripemd160)?,
            Fragment::Hash160 => self.preimage(place, node, HashKind::Hash160)?,
            Fragment::Multi => self.multi(place, node)?,
            Fragment::MultiA => self.multi_a(place, node)?,
            // What a part leaves is taken off the stack before the next one runs: there is nothing to put aside. And it is a 0 or a 1 already.
            Fragment::Alt | Fragment::Swap | Fragment::ZeroNotEqual => {
                self.then(&[Step::Run(first)]);
            }
            Fragment::Check => self.then(&[Step::Run(first), Step::CheckSignature(place)]),
            Fragment::Verify => self.then(&[Step::Run(first), Step::Verify(place)]),
            Fragment::DupIf => {
                if self.pop_branch()? {
                    self.then(&[Step::Run(first), Step::LeaveTrue(place)]);
                } else {
                    self.leave(false);
                }
            }
            Fragment::NonZero => {
                // An empty element stays there, and says that the inside is not satisfied.
                if !self.top_element()?.is_empty() {
                    self.then(&[Step::Run(first)]);
                }
            }
            Fragment::AndV => self.then(&[Step::Run(first), Step::Run(second)]),
            Fragment::OrC | Fragment::OrD | Fragment::AndOr => {
                self.then(&[Step::Run(first), Step::Choose(place)]);
            }
            Fragment::OrI => {
                let chosen = if self.pop_branch()? { first } else { second };
                self.then(&[Step::Run(chosen)]);
            }
            Fragment::AndB => self.count_parts(place, Needed::Exactly(BOTH)),
            Fragment::OrB => self.count_parts(place, Needed::One),
            Fragment::Thresh => self.count_parts(place, Needed::Exactly(node.number)),
        }
        Ok(())
    }

    fn then(&mut self, steps: &[Step]) {
        self.steps.extend(steps.iter().rev().copied());
    }

    /// Runs each part of the fragment at `place`, and counts those that are satisfied.
    fn count_parts(&mut self, place: usize, needed: Needed) {
        self.counts.push(0);
        self.steps.push(Step::Judge(place, needed));
        for child in self.tree.children_backwards(place) {
            self.steps.push(Step::Count(place));
            self.steps.push(Step::Run(child));
        }
    }

    fn judge(&mut self, needed: Needed) -> Result<(), Refusal> {
        let count = self.counts.pop().ok_or(Refusal::Invalid)?;
        self.leave(match needed {
            Needed::Exactly(wanted) => count == wanted,
            Needed::One => count > 0,
        });
        Ok(())
    }

    fn choose(&mut self, place: usize) -> Result<(), Refusal> {
        let is_satisfied = self.pop_result()?;
        let node = self.tree.node(place).ok_or(Refusal::Invalid)?;
        let [_first, second, third] = self.tree.children(place);
        let next = match (node.fragment, is_satisfied) {
            (Fragment::OrC, true) => return Ok(()),
            (Fragment::OrD, true) => {
                self.leave(true);
                return Ok(());
            }
            (Fragment::AndOr, false) => third,
            (_, _) => second,
        };
        self.then(&[Step::Run(next)]);
        Ok(())
    }

    fn leave(&mut self, is_satisfied: bool) {
        let left = if is_satisfied { TRUE } else { FALSE };
        self.stack.push(Item::Element(left));
    }

    fn leave_key(&mut self, place: usize, node: &Node) -> Result<(), Refusal> {
        let key = self.tree.keys_of(node).first().ok_or(Refusal::Invalid)?;
        self.stack.push(Item::Key { key, place });
        Ok(())
    }

    fn pop_element(&mut self) -> Result<&'spent [u8], Refusal> {
        match self.stack.pop() {
            Some(Item::Element(element)) => Ok(element),
            Some(Item::Key { .. }) => Err(Refusal::Invalid),
            None => Err(Refusal::MissingElement),
        }
    }

    fn top_element(&self) -> Result<&'spent [u8], Refusal> {
        match self.stack.last() {
            Some(Item::Element(element)) => Ok(element),
            Some(Item::Key { .. }) => Err(Refusal::Invalid),
            None => Err(Refusal::MissingElement),
        }
    }

    /// What names a branch: nodes relay nothing but these two (BIP342, and policy before it).
    fn pop_branch(&mut self) -> Result<bool, Refusal> {
        match self.pop_element()? {
            FALSE => Ok(false),
            TRUE => Ok(true),
            _ => Err(Refusal::NotABranch),
        }
    }

    /// What a part left.
    fn pop_result(&mut self) -> Result<bool, Refusal> {
        self.pop_element().map(|left| !left.is_empty())
    }

    fn keep(&mut self, place: usize, condition: Condition<'spent, Key>) {
        self.met.push(Met { place, condition });
    }

    fn lock(
        &mut self,
        place: usize,
        is_open: bool,
        condition: Condition<'spent, Key>,
    ) -> Result<(), Refusal> {
        if !is_open {
            return Err(Refusal::Locked);
        }
        self.keep(place, condition);
        self.leave(true);
        Ok(())
    }

    fn key_hash(&mut self, place: usize, node: &Node) -> Result<(), Refusal> {
        let shown = self.pop_element()?;
        let key = self.tree.keys_of(node).first().ok_or(Refusal::Invalid)?;
        if !self.verifier.is_key(key, shown) {
            return Err(Refusal::WrongKey);
        }
        self.leave_key(place, node)
    }

    fn preimage(&mut self, place: usize, node: &Node, kind: HashKind) -> Result<(), Refusal> {
        let preimage = self.pop_element()?;
        if preimage.len() != PREIMAGE_BYTES {
            return Err(Refusal::WrongPreimageLength);
        }
        let hash = self.tree.hash_of(node);
        let is_right = self.verifier.is_preimage(kind, hash, preimage);
        if is_right {
            let condition = Condition::Preimage {
                kind,
                hash,
                preimage,
            };
            self.keep(place, condition);
        }
        self.leave(is_right);
        Ok(())
    }

    fn check_signature(&mut self) -> Result<(), Refusal> {
        let Some(Item::Key { key, place }) = self.stack.pop() else {
            return Err(Refusal::Invalid);
        };
        let is_signed = self.signature(place, key)?;
        self.leave(is_signed);
        Ok(())
    }

    /// Whether the next element is a signature of `key`. One that is wrong is refused, unless it is empty (BIP146, BIP342).
    fn signature(&mut self, place: usize, key: &'spent Key) -> Result<bool, Refusal> {
        let signature = self.pop_element()?;
        if signature.is_empty() {
            return Ok(false);
        }
        let verdict = self.verifier.verify(key, signature);
        if verdict == Verdict::Wrong {
            return Err(Refusal::WrongSignature);
        }
        let condition = Condition::Signature {
            key,
            signature,
            verdict,
        };
        self.keep(place, condition);
        Ok(true)
    }

    /// An element for each key, that of the first key on the top.
    fn multi_a(&mut self, place: usize, node: &Node) -> Result<(), Refusal> {
        let tree = self.tree;
        let mut count = 0;
        for key in tree.keys_of(node) {
            count += u32::from(self.signature(place, key)?);
        }
        self.leave(count == node.number);
        Ok(())
    }

    /// The signatures in the order of the keys, the last one on the top, above an element that nothing reads.
    fn multi(&mut self, place: usize, node: &Node) -> Result<(), Refusal> {
        let tree = self.tree;
        let mut signatures = Vec::with_capacity(node.number as usize);
        for _ in 0..node.number {
            signatures.push(self.pop_element()?);
        }
        signatures.reverse();
        let is_unread_empty = self.pop_element()?.is_empty();
        let empty_count = signatures.iter().filter(|given| given.is_empty()).count();
        let is_unsigned = empty_count == signatures.len();
        // The element that nothing reads is empty too (BIP147).
        if !is_unread_empty || (empty_count > 0 && !is_unsigned) {
            return Err(Refusal::WrongCount);
        }
        if !is_unsigned {
            self.keep_signers(place, tree.keys_of(node), signatures)?;
        }
        self.leave(!is_unsigned);
        Ok(())
    }

    /// Finds the key of each signature: both are in the same order, and no key is tried twice.
    fn keep_signers(
        &mut self,
        place: usize,
        keys: &'spent [Key],
        signatures: Vec<&'spent [u8]>,
    ) -> Result<(), Refusal> {
        let mut found = Vec::with_capacity(signatures.len());
        let mut left = keys.iter();
        for signature in &signatures {
            let key = loop {
                let key = left.next().ok_or(Refusal::WrongSignature)?;
                match self.verifier.verify(key, signature) {
                    Verdict::Right => break key,
                    Verdict::Wrong => {}
                    Verdict::NotVerified => {
                        let condition = Condition::SomeSignatures { keys, signatures };
                        self.keep(place, condition);
                        return Ok(());
                    }
                }
            };
            found.push(Condition::Signature {
                key,
                signature,
                verdict: Verdict::Right,
            });
        }
        let found = found.into_iter();
        self.met
            .extend(found.map(|condition| Met { place, condition }));
        Ok(())
    }
}
