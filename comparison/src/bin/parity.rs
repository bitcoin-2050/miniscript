// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Holds `PARITY.md` against the source of both crates, and says what is missing: `cargo run --manifest-path comparison/Cargo.toml --bin parity`.
//!
//! With `--theirs` or `--ours`, it writes what that crate offers instead.

use std::path::Path;
use std::process::ExitCode;

use bitcoin2050_miniscript_comparison::parity::{problems, progress, read_sources};

fn main() -> ExitCode {
    let crate_folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let sources = match read_sources(&crate_folder) {
        Ok(sources) => sources,
        Err(error) => return failure(&error.to_string()),
    };
    let asked = std::env::args().nth(1);
    let listed = match asked.as_deref() {
        Some("--theirs") => &sources.theirs,
        Some("--ours") => &sources.ours,
        _ => return hold_the_table(&crate_folder.join("comparison/PARITY.md"), &sources),
    };
    for item in listed {
        println!("{item}");
    }
    ExitCode::SUCCESS
}

fn hold_the_table(
    path: &Path,
    sources: &bitcoin2050_miniscript_comparison::parity::Sources,
) -> ExitCode {
    let table = match std::fs::read_to_string(path) {
        Ok(table) => table,
        Err(error) => return failure(&format!("{}: {error}", path.display())),
    };
    let found = problems(&table, sources);
    for problem in &found {
        println!("{problem}");
    }
    println!("{}", progress(&found, sources.theirs.len()));
    if found.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn failure(reason: &str) -> ExitCode {
    eprintln!("{reason}");
    ExitCode::FAILURE
}
