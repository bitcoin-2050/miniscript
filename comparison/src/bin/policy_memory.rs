// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The memory that a policy takes once it is read, and the most that its compiler holds, here and in the crate that most programs use:
//! `cargo run --release --manifest-path comparison/Cargo.toml --bin policy_memory`, a second.

#![expect(
    clippy::unwrap_used,
    reason = "a measure whose fixed input does not read must stop, not measure nothing"
)]

use std::hint::black_box;

use bitcoin2050_miniscript::{ScriptContext, Sequence};
use bitcoin2050_miniscript_comparison::policies::{
    TheirAbstractPolicy, TheirPolicy, our_abstract_policy, our_policy, usual_policies,
};
use dhat::{Alloc, HeapStats, Profiler};
use miniscript::Segwitv0;
use miniscript::bitcoin::relative;
use miniscript::policy::Liftable;

#[global_allocator]
static ALLOCATOR: Alloc = Alloc;

const AGE: u32 = 1_008;

/// What `make` asks of the allocator.
struct Memory {
    kept_bytes: usize,
    most_bytes: usize,
}

fn main() {
    println!("| Operation | Kept, this crate | Other | Most, this crate | Other |");
    println!("| --- | ---: | ---: | ---: | ---: |");
    for (name, text) in usual_policies() {
        let (ours, theirs) = (
            our_policy(&text).unwrap(),
            text.parse::<TheirPolicy>().unwrap(),
        );
        let nobody = || Some("nobody".to_owned());
        print_line(
            &format!("{name}: read the policy"),
            &memory_of(|| our_policy(&text).unwrap()),
            &memory_of(|| text.parse::<TheirPolicy>().unwrap()),
        );
        print_line(
            &format!("{name}: what it asks for"),
            &memory_of(|| ours.lift().unwrap()),
            &memory_of(|| theirs.lift().unwrap()),
        );
        print_line(
            &format!("{name}: the cheapest witness script"),
            &memory_of(|| ours.compile(ScriptContext::WitnessV0).unwrap()),
            &memory_of(|| theirs.compile::<Segwitv0>().unwrap()),
        );
        print_line(
            &format!("{name}: the cheapest taproot output"),
            &memory_of(|| ours.compile_taproot(nobody()).unwrap()),
            &memory_of(|| theirs.compile_tr(nobody()).unwrap()),
        );
        let asked = ours.lift().unwrap().to_string();
        let read_ours = || our_abstract_policy(&asked).unwrap();
        let read_theirs = || asked.parse::<TheirAbstractPolicy>().unwrap();
        print_line(
            &format!("{name}: read what it asks for"),
            &memory_of(read_ours),
            &memory_of(read_theirs),
        );
        print_line(
            &format!("{name}: read it, and whether it asks for as much as itself"),
            &memory_of(|| read_ours().entails(&read_ours())),
            &memory_of(|| read_theirs().entails(read_theirs())),
        );
        print_line(
            &format!("{name}: read it and put it in a fixed order"),
            &memory_of(|| read_ours().sorted()),
            &memory_of(|| read_theirs().sorted()),
        );
        print_line(
            &format!("{name}: read it and leave nothing useless"),
            &memory_of(|| read_ours().normalized()),
            &memory_of(|| read_theirs().normalized()),
        );
        print_line(
            &format!("{name}: read it, and what is left at an age"),
            &memory_of(|| read_ours().at_age(Sequence(AGE))),
            &memory_of(|| {
                let age = relative::LockTime::from_consensus(AGE).unwrap();
                read_theirs().at_age(age)
            }),
        );
    }
}

fn print_line(operation: &str, ours: &Memory, theirs: &Memory) {
    println!(
        "| {operation} | {} | {} | {} | {} |",
        ours.kept_bytes, theirs.kept_bytes, ours.most_bytes, theirs.most_bytes
    );
}

fn memory_of<Made>(make: impl FnOnce() -> Made) -> Memory {
    let profiler = Profiler::builder().testing().build();
    let kept = black_box(make());
    let stats = HeapStats::get();
    drop(kept);
    drop(profiler);
    Memory {
        kept_bytes: stats.curr_bytes,
        most_bytes: stats.max_bytes,
    }
}
