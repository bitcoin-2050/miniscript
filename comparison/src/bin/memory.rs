// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The memory that an expression takes once it is read, and how many times it is asked for, here and in the crate that most programs use:
//! `cargo run --release --manifest-path comparison/Cargo.toml --bin memory`, a second.

#![expect(
    clippy::unwrap_used,
    reason = "a measure whose fixed input does not read must stop, not measure nothing"
)]

use std::hint::black_box;

use bitcoin2050_miniscript::{Miniscript, ScriptContext};
use bitcoin2050_miniscript_comparison::samples::{TheirNames, usual_expressions};
use dhat::{Alloc, HeapStats, Profiler};
use miniscript::Segwitv0;

#[global_allocator]
static ALLOCATOR: Alloc = Alloc;

fn main() {
    println!("| Expression | Memory kept, this crate | Other | Requests, this crate | Other |");
    println!("| --- | ---: | ---: | ---: | ---: |");
    for (name, text) in usual_expressions() {
        let (our_bytes, our_requests) = kept_by(|| {
            let read_key = |key: &str| Some(key.to_owned());
            Miniscript::parse(&text, ScriptContext::WitnessV0, read_key).unwrap()
        });
        let (their_bytes, their_requests) =
            kept_by(|| text.parse::<TheirNames<Segwitv0>>().unwrap());
        println!("| {name} | {our_bytes} | {their_bytes} | {our_requests} | {their_requests} |");
    }
}

/// The bytes that what `make` gives keeps, and the requests that were made for it.
fn kept_by<Made>(make: impl FnOnce() -> Made) -> (usize, u64) {
    let profiler = Profiler::builder().testing().build();
    let kept = black_box(make());
    let stats = HeapStats::get();
    drop(kept);
    drop(profiler);
    (stats.curr_bytes, stats.total_blocks)
}
