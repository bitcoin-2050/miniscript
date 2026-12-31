// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Randomness for the tests: each process has its own, and no two calls give the same.

use core::hash::{BuildHasher, Hasher};
use std::collections::hash_map::RandomState;

use super::nonces::NoRandomness;

#[allow(
    clippy::unnecessary_wraps,
    reason = "the function that a wallet gives may fail"
)]
pub(super) fn system_randomness(bytes: &mut [u8; 32]) -> Result<(), NoRandomness> {
    for part in bytes.chunks_mut(size_of::<u64>()) {
        let drawn = RandomState::new().build_hasher().finish();
        part.copy_from_slice(&drawn.to_le_bytes());
    }
    Ok(())
}
