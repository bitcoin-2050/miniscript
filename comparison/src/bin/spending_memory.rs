// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The memory that a plan, a PSBT and what is read of a spending take, here and in the crate that most programs use:
//! `cargo run --release --manifest-path comparison/Cargo.toml --bin spending_memory`, a second.

use std::error::Error;

use bitcoin2050_miniscript_comparison::spending_memory::{
    memory_lines, memory_of_bytes_and_messages,
};
use dhat::Alloc;

#[global_allocator]
static ALLOCATOR: Alloc = Alloc;

fn main() -> Result<(), Box<dyn Error>> {
    println!("| Operation | Kept, this crate | Other | Most, this crate | Other |");
    println!("| --- | ---: | ---: | ---: | ---: |");
    for line in memory_lines()?
        .into_iter()
        .chain(memory_of_bytes_and_messages()?)
    {
        let (ours, theirs) = (line.ours, line.theirs);
        println!(
            "| {} | {} | {} | {} | {} |",
            line.operation, ours.kept_bytes, theirs.kept_bytes, ours.most_bytes, theirs.most_bytes
        );
    }
    Ok(())
}
