// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The memory of a spending, beside the other crate. This program has one test: what another one asked for meanwhile would be counted with it.

#![allow(
    clippy::unwrap_used,
    reason = "test code: a failing unwrap is the test failure, with its location"
)]

use bitcoin2050_miniscript_comparison::spending_memory::memory_lines;
use dhat::Alloc;

#[global_allocator]
static ALLOCATOR: Alloc = Alloc;

/// To plan, describe, finish, take out and read each usual spending, and a payment of a hundred inputs: this crate keeps less, and never holds
/// more at once.
#[test]
fn derived_no_spending_takes_as_much_memory_here_as_in_the_other_crate() {
    let lines = memory_lines().unwrap();

    assert_eq!(lines.len(), 32);
    for line in lines {
        let (ours, theirs, operation) = (line.ours, line.theirs, line.operation);
        assert!(
            ours.kept_bytes < theirs.kept_bytes,
            "{operation}: {ours:?}, {theirs:?}"
        );
        assert!(
            ours.most_bytes < theirs.most_bytes,
            "{operation}: {ours:?}, {theirs:?}"
        );
    }
}
