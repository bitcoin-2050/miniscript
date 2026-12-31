// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What the tests share: the keys that the known expressions name, a machine that runs scripts, and expressions made at random.

#![allow(dead_code, reason = "each file of tests uses a part of it")]

pub(crate) mod keys;
pub(crate) mod machine;
#[cfg(feature = "psbt")]
pub(crate) mod payments;
pub(crate) mod random;

use bitcoin2050_miniscript::{
    HashKind, Miniscript, ParseErrorReason, Satisfier, ScriptContext, Unsatisfied,
};

pub(crate) use keys::fake_hash160;

pub(crate) const CONTEXTS: [ScriptContext; 2] =
    [ScriptContext::WitnessV0, ScriptContext::Tapscript];

/// An expression whose keys are bytes.
pub(crate) type Expression = Miniscript<Vec<u8>>;

/// A key of `name`, as long as those of `context`. It is no point of any curve: nothing here looks at that.
pub(crate) fn key_named(name: &str, context: ScriptContext) -> Option<Vec<u8>> {
    let is_a_name = !name.is_empty() && name.bytes().all(|letter| letter.is_ascii_alphanumeric());
    if !is_a_name || name.len() > 31 {
        return None;
    }
    let mut key = vec![0; context.key_bytes()];
    key[0] = 2;
    key[1..=name.len()].copy_from_slice(name.as_bytes());
    Some(key)
}

/// `bytes` in hexadecimal digits.
pub(crate) fn digits_of(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |digits, byte| {
        digits + &format!("{byte:02x}")
    })
}

/// What `form` makes of each number from 0, `count` of them, a comma before each.
pub(crate) fn listed(count: usize, mut form: impl FnMut(usize) -> String) -> String {
    (0..count).fold(String::new(), |list, number| list + "," + &form(number))
}

/// The name of a key made by [`key_named`].
pub(crate) fn name_of(key: &[u8]) -> String {
    let name = key[1..].iter().take_while(|letter| **letter != 0);
    name.map(|letter| char::from(*letter)).collect()
}

/// `text`, whose parts fit together. Whoever tries one that is refused reads it with [`read_any`]: an expression that is malformed by mistake
/// proves nothing of the others.
pub(crate) fn read(text: &str, context: ScriptContext) -> Expression {
    let read = read_any(text, context);
    assert!(
        read.kind().is_valid(),
        "{text}: its parts do not fit together"
    );
    read
}

/// `text`, whatever it is worth.
pub(crate) fn read_any(text: &str, context: ScriptContext) -> Expression {
    let read = read_unless_too_long(text, context);
    read.unwrap_or_else(|| panic!("{text}: its script is too long"))
}

/// `text`, or `None` when its script would be too long, which half a kilobyte is before segwit.
pub(crate) fn read_unless_too_long(text: &str, context: ScriptContext) -> Option<Expression> {
    let read = Miniscript::parse_unchecked(text, context, |name| key_named(name, context));
    match read {
        Ok(read) => Some(read),
        Err(error) if error.reason == ParseErrorReason::TooLong => None,
        Err(error) => panic!("{text}: {error}"),
    }
}

pub(crate) fn text_of(expression: &Expression) -> String {
    expression.map_keys(|key| name_of(key)).to_string()
}

pub(crate) fn script_of(expression: &Expression) -> Vec<u8> {
    expression.to_script(fake_hash160).unwrap()
}

/// What a signer has: the keys that it signs with, the secrets that it knows, and the locks that are open to it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Wallet {
    pub(crate) keys: Vec<Vec<u8>>,
    pub(crate) preimages: Vec<(HashKind, Vec<u8>, Vec<u8>)>,
    pub(crate) open_after: Vec<u32>,
    pub(crate) open_older: Vec<u32>,
}

/// A signature by `key`, as long as the largest of its kind. The machine knows it for what it is.
pub(crate) fn signature_of(key: &[u8]) -> Vec<u8> {
    let is_of_a_leaf = key.len() == ScriptContext::Tapscript.key_bytes();
    let mut signature = vec![0xee; if is_of_a_leaf { 65 } else { 72 }];
    signature[..key.len()].copy_from_slice(key);
    signature
}

impl Satisfier<Vec<u8>> for Wallet {
    fn sign(&self, key: &Vec<u8>) -> Option<Vec<u8>> {
        self.keys.contains(key).then(|| signature_of(key))
    }

    fn is_after_open(&self, lock: u32) -> bool {
        self.open_after.contains(&lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        self.open_older.contains(&lock)
    }

    fn preimage(&self, kind: HashKind, hash: &[u8]) -> Option<Vec<u8>> {
        let mut secrets = self.preimages.iter();
        let known = secrets.find(|secret| secret.0 == kind && secret.1 == hash);
        known.map(|secret| secret.2.clone())
    }
}

impl Wallet {
    /// One that signs with the keys of these names, in `context`.
    pub(crate) fn with_keys(names: &[&str], context: ScriptContext) -> Wallet {
        let keys = names.iter().map(|name| key_named(name, context).unwrap());
        Wallet {
            keys: keys.collect(),
            ..Wallet::default()
        }
    }
}

/// What is given to spend `expression`, once the machine has run it.
pub(crate) fn spend(expression: &Expression, wallet: &Wallet) -> Result<Vec<Vec<u8>>, Unsatisfied> {
    let elements = expression.satisfy(wallet)?;
    let run = machine::run(
        &script_of(expression),
        &elements,
        wallet,
        expression.context(),
    );
    assert!(run.is_ok(), "{}: {run:?}", text_of(expression));
    Ok(elements)
}
