// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A machine that runs the scripts of expressions as the network does, and counts what they cost.
//!
//! It knows the operations that expressions have and no other. A signature is right when it is the one that `signature_of` makes, and a hash
//! when the wallet says so: what is tried here is the script, not the cryptography.

use bitcoin2050_miniscript::{HashKind, ScriptContext};

use super::{Wallet, fake_hash160, signature_of};

/// What a run cost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Run {
    /// The operations but for the pushes, and the keys of each `OP_CHECKMULTISIG` that ran.
    pub(crate) operations: usize,
    /// The elements at the highest.
    pub(crate) highest: usize,
}

struct Machine<'run> {
    stack: Vec<Vec<u8>>,
    aside: Vec<Vec<u8>>,
    /// For each `OP_IF` that is open, whether its branch runs.
    branches: Vec<bool>,
    wallet: &'run Wallet,
    run: Run,
}

/// Runs `script` over `elements`: what it cost, or what went wrong.
pub(crate) fn run(
    script: &[u8],
    elements: &[Vec<u8>],
    wallet: &Wallet,
    context: ScriptContext,
) -> Result<Run, String> {
    let mut machine = Machine {
        stack: elements.to_vec(),
        aside: Vec::new(),
        branches: Vec::new(),
        wallet,
        run: Run {
            operations: 0,
            highest: elements.len(),
        },
    };
    let mut left = script;
    while let Some((code, after)) = left.split_first() {
        let pushed_bytes = if (1..=0x4b).contains(code) {
            usize::from(*code)
        } else {
            0
        };
        let (pushed, after) = after.split_at(pushed_bytes);
        left = after;
        if *code > 0x60 {
            machine.run.operations += 1;
        }
        let is_run = machine.branches.iter().all(|runs| *runs);
        if is_run || (0x63..=0x68).contains(code) {
            let done = machine.step(*code, pushed, context);
            done.ok_or(format!(
                "0x{code:02x} fails, {} bytes before the end",
                left.len()
            ))?;
        }
        let held = machine.stack.len() + machine.aside.len();
        machine.run.highest = machine.run.highest.max(held);
    }
    match machine.stack.as_slice() {
        [only] if is_true(only) && machine.branches.is_empty() => Ok(machine.run),
        others => Err(format!("{} elements are left: {others:?}", others.len())),
    }
}

fn is_true(element: &[u8]) -> bool {
    element.iter().any(|byte| *byte != 0)
}

fn number_of(element: &[u8]) -> usize {
    let bytes = element.iter().rev();
    bytes.fold(0, |number, byte| number << 8 | usize::from(*byte))
}

fn element_of(number: usize) -> Vec<u8> {
    let mut element = number.to_le_bytes().to_vec();
    while element.last() == Some(&0) {
        element.pop();
    }
    if element.last().is_some_and(|last| last & 0x80 != 0) {
        element.push(0);
    }
    element
}

fn truth(is_true: bool) -> Vec<u8> {
    element_of(usize::from(is_true))
}

impl Machine<'_> {
    /// Always `Some`: the last thing that most operations do.
    #[expect(clippy::unnecessary_wraps, reason = "an operation ends with it")]
    fn push(&mut self, element: Vec<u8>) -> Option<()> {
        self.stack.push(element);
        Some(())
    }

    fn pop_number(&mut self) -> Option<usize> {
        self.stack.pop().map(|element| number_of(&element))
    }

    fn verify(&mut self) -> Option<()> {
        self.stack.pop().filter(|top| is_true(top)).map(|_| ())
    }

    fn step(&mut self, code: u8, pushed: &[u8], context: ScriptContext) -> Option<()> {
        match code {
            0x00 => self.push(Vec::new()),
            0x01..=0x4b => self.push(pushed.to_vec()),
            0x51..=0x60 => self.push(vec![code - 0x50]),
            0x63 | 0x64 => self.branch(code == 0x63),
            0x67 => {
                let last = self.branches.last_mut()?;
                *last = !*last;
                Some(())
            }
            0x68 => self.branches.pop().map(|_| ()),
            0x69 => self.verify(),
            0x6b | 0x6c | 0x73 | 0x76 | 0x7c => self.move_elements(code),
            0x82 => {
                let size = self.stack.last()?.len();
                self.push(element_of(size))
            }
            0x87 | 0x88 => {
                let is_equal = self.stack.pop()? == self.stack.pop()?;
                self.push(truth(is_equal))?;
                if code == 0x88 {
                    self.verify()
                } else {
                    Some(())
                }
            }
            0x92 => {
                let number = self.pop_number()?;
                self.push(truth(number != 0))
            }
            0x93 | 0x9a..=0x9d => self.of_two_numbers(code),
            0xa6 | 0xa8 | 0xa9 | 0xaa => self.hash(code),
            0xac | 0xad | 0xba => self.check_signature(code),
            0xae | 0xaf if context != ScriptContext::Tapscript => self.check_signatures(code),
            0xb1 => {
                let lock = u32::try_from(number_of(self.stack.last()?)).ok()?;
                self.wallet.open_after.contains(&lock).then_some(())
            }
            0xb2 => {
                let lock = u32::try_from(number_of(self.stack.last()?)).ok()?;
                self.wallet.open_older.contains(&lock).then_some(())
            }
            _ => None,
        }
    }

    /// The operations that move or copy elements, and look at them no further.
    fn move_elements(&mut self, code: u8) -> Option<()> {
        match code {
            0x6b => {
                let top = self.stack.pop()?;
                self.aside.push(top);
                Some(())
            }
            0x6c => {
                let top = self.aside.pop()?;
                self.push(top)
            }
            0x73 => {
                let top = self.stack.last()?.clone();
                if is_true(&top) {
                    self.push(top)
                } else {
                    Some(())
                }
            }
            0x76 => self.push(self.stack.last()?.clone()),
            0x7c => {
                let last = self.stack.len();
                let below = last.checked_sub(2)?;
                self.stack.swap(below, last - 1);
                Some(())
            }
            _ => None,
        }
    }

    /// `OP_IF` and `OP_NOTIF`. Nothing but an empty element or a 1 names a branch: the network asks for it in a leaf, and relays nothing
    /// else for a witness script.
    fn branch(&mut self, runs_when_true: bool) -> Option<()> {
        if !self.branches.iter().all(|runs| *runs) {
            self.branches.push(false);
            return Some(());
        }
        let condition = self.stack.pop()?;
        if !condition.is_empty() && condition != [1] {
            return None;
        }
        self.branches.push(condition.is_empty() != runs_when_true);
        Some(())
    }

    fn of_two_numbers(&mut self, code: u8) -> Option<()> {
        let (second, first) = (self.pop_number()?, self.pop_number()?);
        self.push(match code {
            0x93 => element_of(first + second),
            0x9a => truth(first != 0 && second != 0),
            0x9b => truth(first != 0 || second != 0),
            _ => truth(first == second),
        })?;
        if code == 0x9d {
            self.verify()
        } else {
            Some(())
        }
    }

    /// The hash of a secret that the wallet knows, or of a key.
    fn hash(&mut self, code: u8) -> Option<()> {
        let kind = match code {
            0xa6 => HashKind::Ripemd160,
            0xa8 => HashKind::Sha256,
            0xa9 => HashKind::Hash160,
            _ => HashKind::Hash256,
        };
        let hashed = self.stack.pop()?;
        let mut secrets = self.wallet.preimages.iter();
        let known = secrets.find(|secret| secret.0 == kind && secret.2 == hashed);
        let hash = match known {
            Some(secret) => secret.1.clone(),
            None => fake_hash160(&hashed).to_vec(),
        };
        self.push(hash)
    }

    /// Whether `signature` is right for `key`; one that is wrong and not empty stops the script (BIP146).
    fn is_signed(signature: &[u8], key: &[u8]) -> Option<bool> {
        if signature.is_empty() {
            return Some(false);
        }
        (signature == signature_of(key)).then_some(true)
    }

    fn check_signature(&mut self, code: u8) -> Option<()> {
        let key = self.stack.pop()?;
        let count = if code == 0xba { self.pop_number()? } else { 0 };
        let signature = self.stack.pop()?;
        let is_signed = Machine::is_signed(&signature, &key)?;
        self.push(element_of(count + usize::from(is_signed)))?;
        if code == 0xad {
            self.verify()
        } else {
            Some(())
        }
    }

    fn check_signatures(&mut self, code: u8) -> Option<()> {
        let key_count = self.pop_number()?;
        self.run.operations += key_count;
        let keys: Vec<Vec<u8>> = (0..key_count)
            .map(|_| self.stack.pop())
            .collect::<Option<_>>()?;
        let needed = self.pop_number()?;
        let signatures: Vec<Vec<u8>> = (0..needed)
            .map(|_| self.stack.pop())
            .collect::<Option<_>>()?;
        // The element that nothing reads must be empty (BIP147).
        self.stack.pop().filter(Vec::is_empty)?;
        let mut left = keys.iter();
        let is_signed = signatures
            .iter()
            .all(|signature| left.any(|key| *signature == signature_of(key)));
        let is_unsigned = signatures.iter().all(Vec::is_empty);
        if !is_signed && !is_unsigned {
            return None;
        }
        self.push(truth(is_signed))?;
        if code == 0xaf {
            self.verify()
        } else {
            Some(())
        }
    }
}
