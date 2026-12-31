// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! How many bytes it takes to write something: its own, and those that say how many follow.

/// The bytes of the number that says how many bytes, or elements, follow (`CompactSize`).
#[cfg(feature = "descriptors")]
pub(crate) const fn count_bytes(count: usize) -> usize {
    match count {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        _ => 5,
    }
}

/// `length` bytes, with those that say how many they are.
#[cfg(feature = "descriptors")]
pub(crate) const fn with_its_length(length: usize) -> usize {
    count_bytes(length) + length
}

/// The bytes of `length` bytes that a script pushes, the operation that pushes them included.
pub(crate) const fn pushed_bytes(length: usize) -> usize {
    match length {
        0..=75 => length + 1,
        76..=0xff => length + 2,
        _ => length + 3,
    }
}
