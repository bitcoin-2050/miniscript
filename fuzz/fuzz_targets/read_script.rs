// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Arbitrary bytes, read as a script: reading, checking, measuring and spending never panic, and an expression that is read has these bytes
//! for its script and no others.

#![no_main]
#![expect(
    clippy::expect_used,
    reason = "a broken promise must stop the fuzzer, which keeps the input"
)]

use bitcoin2050_miniscript::{HashKind, Miniscript, Satisfier, ScriptContext};
use libfuzzer_sys::fuzz_target;

/// The signature of every key: what else a witness has is shorter.
const SIGNATURE: [u8; 71] = [7; 71];

/// It signs with every key, knows every secret and has waited for everything; it stops after as much work as a node would do.
struct Everything;

impl Satisfier<Vec<u8>> for Everything {
    fn sign(&self, _key: &Vec<u8>) -> Option<Vec<u8>> {
        Some(SIGNATURE.to_vec())
    }

    fn is_after_open(&self, _lock: u32) -> bool {
        true
    }

    fn is_older_open(&self, _lock: u32) -> bool {
        true
    }

    fn preimage(&self, _kind: HashKind, _hash: &[u8]) -> Option<Vec<u8>> {
        Some(vec![8; 32])
    }
}

/// The key that stands for `hash`: [`hash_of`] gives the hash back.
fn key_of(hash: &[u8; 20], context: ScriptContext) -> Vec<u8> {
    let mut key = hash.to_vec();
    key.resize(context.key_bytes(), 0);
    key
}

fn hash_of(key: &[u8]) -> [u8; 20] {
    let mut hash = [0; 20];
    for (byte, known) in hash.iter_mut().zip(key) {
        *byte = *known;
    }
    hash
}

fuzz_target!(|bytes: &[u8]| {
    for context in [ScriptContext::WitnessV0, ScriptContext::Tapscript] {
        let read_key = |key: &[u8]| Some(key.to_vec());
        let key_of_hash = |hash: &[u8; 20]| Some(key_of(hash, context));
        let Ok(read) = Miniscript::from_script(bytes, context, read_key, key_of_hash) else {
            continue;
        };
        let script = read
            .to_script(hash_of)
            .expect("its keys come from a script");
        assert_eq!(script, bytes);
        assert_eq!(read.script_bytes(), bytes.len());
        let is_sane = read.check().is_ok();
        let witness = read.satisfy(&Everything);
        assert!(!is_sane || witness.is_ok());
        assert_eq!(
            read.satisfy(&Everything),
            witness,
            "the same script is spent in the same way"
        );
        if let Ok(elements) = &witness {
            assert!(
                elements.contains(&SIGNATURE.to_vec()),
                "nobody else could write it"
            );
        }
        if let (Some(costs), Ok(elements)) = (read.costs(), witness) {
            let element_count = u32::try_from(elements.len()).expect("a stack holds a thousand");
            assert!(element_count <= costs.witness_elements);
        }
    }
});
