// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Arbitrary text, read as an expression: reading and checking never panic, what is read is written as a text that reads the same, and its
//! script is as long as was said.

#![no_main]
#![expect(
    clippy::expect_used,
    reason = "a broken promise must stop the fuzzer, which keeps the input"
)]

use bitcoin2050_miniscript::{Miniscript, ScriptContext};
use libfuzzer_sys::fuzz_target;

/// A key is any name that no parenthesis or comma cuts.
fn read_name(name: &str) -> Option<String> {
    (!name.contains(['(', ')', '{', '}', ','])).then(|| name.to_owned())
}

/// A key as long as those of `context`, for any name.
fn key_named(name: &str, context: ScriptContext) -> Vec<u8> {
    let mut key = name.as_bytes().to_vec();
    key.resize(context.key_bytes(), 0);
    key
}

fuzz_target!(|text: &str| {
    for context in [ScriptContext::WitnessV0, ScriptContext::Tapscript] {
        let Ok(read) = Miniscript::parse_unchecked(text, context, read_name) else {
            continue;
        };
        let written = read.to_string();
        let again = Miniscript::parse_unchecked(&written, context, read_name);
        assert_eq!(again.as_ref(), Ok(&read), "{written}");
        let is_sane = read.check().is_ok();
        assert!(!is_sane || read.costs().is_some());
        let with_keys = read.map_keys(|name| key_named(name, context));
        let script = with_keys
            .to_script(|_| [0; 20])
            .expect("its keys are long enough");
        assert_eq!(script.len(), read.script_bytes());
    }
});
