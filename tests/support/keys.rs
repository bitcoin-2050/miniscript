// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The keys of the known expressions, and hashes for those that are made up.

use std::collections::BTreeMap;

use bitcoin2050_miniscript::ScriptContext;

/// The bytes that hexadecimal digits write.
pub(crate) fn bytes_of(digits: &str) -> Vec<u8> {
    let bytes = (0..digits.len()).step_by(2);
    bytes
        .map(|place| u8::from_str_radix(&digits[place..place + 2], 16).unwrap())
        .collect()
}

/// Something like a hash, for keys that are made up: it differs for two keys of the tests, and that is all that is asked of it.
pub(crate) fn fake_hash160(bytes: &[u8]) -> [u8; 20] {
    let mut hash = [0; 20];
    for (place, byte) in bytes.iter().enumerate() {
        let mixed = hash[place % 20] ^ byte;
        hash[place % 20] = mixed.rotate_left(3).wrapping_add(17);
    }
    hash
}

/// The real keys of `tests/data/known_keys.tsv`, by their names and by their hashes.
pub(crate) struct KnownKeys {
    context: ScriptContext,
    by_name: BTreeMap<String, Vec<u8>>,
    by_hash: BTreeMap<[u8; 20], Vec<u8>>,
}

impl KnownKeys {
    pub(crate) fn new(context: ScriptContext) -> KnownKeys {
        let (mut by_name, mut by_hash) = (BTreeMap::new(), BTreeMap::new());
        let table = include_str!("../data/known_keys.tsv");
        for line in table.lines().filter(|line| !line.starts_with('#')) {
            let columns: Vec<&str> = line.split('\t').collect();
            let compressed = bytes_of(columns[1]);
            let (key, hash) = match context {
                ScriptContext::Bare | ScriptContext::Legacy | ScriptContext::WitnessV0 => {
                    (compressed, columns[2])
                }
                ScriptContext::Tapscript => (compressed[1..].to_vec(), columns[3]),
            };
            by_hash.insert(bytes_of(hash).try_into().unwrap(), key.clone());
            by_name.insert(columns[0].to_owned(), key);
        }
        KnownKeys {
            context,
            by_name,
            by_hash,
        }
    }

    /// The key that `text` is: a letter, or the 33 bytes of the key itself.
    pub(crate) fn read(&self, text: &str) -> Option<Vec<u8>> {
        if let Some(key) = self.by_name.get(text) {
            return Some(key.clone());
        }
        let is_a_key = text.len() == 66 && text.bytes().all(|digit| digit.is_ascii_hexdigit());
        let skipped = 33 - self.context.key_bytes();
        is_a_key.then(|| bytes_of(text)[skipped..].to_vec())
    }

    pub(crate) fn of_hash(&self, hash: &[u8; 20]) -> Option<Vec<u8>> {
        self.by_hash.get(hash).cloned()
    }

    /// The hash of one of these keys.
    pub(crate) fn hash160(&self, key: &[u8]) -> [u8; 20] {
        let mut known = self.by_hash.iter();
        *known.find(|known| known.1 == key).unwrap().0
    }
}
