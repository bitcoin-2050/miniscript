// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A secret looked for in the whole memory of this program: its heap, its stacks, whatever it can write. What a test looks for is held here with every
//! byte changed, so that the search does not find itself.

use std::fs::{File, read_to_string};
use std::io::BufRead;
use std::os::unix::fs::FileExt;
use std::sync::{Mutex, PoisonError};

const SECRET_BYTES: usize = 32;
const MASK: u8 = 0xa5;
const CHUNK_BYTES: usize = 1 << 20;

static ONE_SEARCH_AT_A_TIME: Mutex<()> = Mutex::new(());

/// A secret, every byte of it changed.
pub(super) struct Masked([u8; SECRET_BYTES]);

impl Masked {
    /// The secret that `bytes` starts with.
    pub(super) fn starting(bytes: &[u8]) -> Masked {
        let mut masked = [0; SECRET_BYTES];
        for (kept, byte) in masked.iter_mut().zip(bytes) {
            *kept = byte ^ MASK;
        }
        Masked(masked)
    }

    fn is_at(&self, place: &[u8]) -> bool {
        self.0
            .iter()
            .zip(place)
            .all(|(kept, byte)| kept ^ MASK == *byte)
    }

    fn places_in(&self, bytes: &[u8]) -> usize {
        let first_byte = self.0[0] ^ MASK;
        let mut found = 0;
        let mut rest = bytes;
        // The library goes from one first byte to the next: these tests are not built to be fast, and it is.
        while rest.skip_until(first_byte).unwrap() > 0 {
            let start = bytes.len() - rest.len() - 1;
            let place = bytes.get(start..start + SECRET_BYTES);
            if place.is_some_and(|place| self.is_at(place)) {
                found += 1;
            }
        }
        found
    }

    /// At how many places it is in the memory of this program.
    pub(super) fn places_in_memory(&self) -> usize {
        // Another search would have a copy of what it reads.
        let _alone = ONE_SEARCH_AT_A_TIME
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let memory = File::open("/proc/self/mem").unwrap();
        let mut chunk = vec![0; CHUNK_BYTES + SECRET_BYTES - 1];
        let own_start = u64::try_from(chunk.as_ptr().addr()).unwrap();
        let own_end = own_start + u64::try_from(chunk.len()).unwrap();
        let mut found = 0;
        for (start, end) in regions_without(own_start, own_end) {
            let mut address = start;
            while address < end {
                let wanted = usize::try_from(end - address).unwrap().min(chunk.len());
                // Another test may give a region back in the meantime: what is not there any more holds nothing.
                let read = memory.read_at(&mut chunk[..wanted], address).unwrap_or(0);
                found += self.places_in(&chunk[..read]);
                chunk[..read].fill(0);
                address += u64::try_from(CHUNK_BYTES).unwrap();
            }
        }
        found
    }
}

/// The writable memory but for what is between these two addresses, where the search puts what it reads: read into itself, it would show the same
/// secret again and again.
fn regions_without(own_start: u64, own_end: u64) -> Vec<(u64, u64)> {
    let mut regions = Vec::new();
    for (start, end) in writable_regions() {
        let before = (start, end.min(own_start));
        let after = (start.max(own_end), end);
        for part in [before, after] {
            if part.0 < part.1 {
                regions.push(part);
            }
        }
    }
    regions
}

/// Where the memory that this program writes starts and ends, the files that it maps aside.
fn writable_regions() -> Vec<(u64, u64)> {
    let mut regions = Vec::new();
    for line in read_to_string("/proc/self/maps").unwrap().lines() {
        let columns: Vec<&str> = line.split_whitespace().collect();
        let is_of_a_file = columns.get(5).is_some_and(|name| name.starts_with('/'));
        if !columns[1].starts_with("rw") || is_of_a_file {
            continue;
        }
        let (start, end) = columns[0].split_once('-').unwrap();
        let address = |digits: &str| u64::from_str_radix(digits, 16).unwrap();
        regions.push((address(start), address(end)));
    }
    regions
}

mod tests {
    use std::thread;

    use super::{Masked, SECRET_BYTES};

    const SEARCHES_AT_ONCE: usize = 4;
    const ROUNDS: usize = 25;

    /// Bytes that are at one place: each one is made where it is kept, from a number that this program has while it runs and no file holds.
    fn secret_kept_once() -> Vec<u8> {
        const ODD_MULTIPLIER: u64 = 0x9e37_79b9_7f4a_7c15;
        let seed = u64::from(std::process::id()) + 1;
        let byte_at = |place: u64| {
            let mixed = (seed + place).wrapping_mul(ODD_MULTIPLIER);
            mixed.to_be_bytes()[0]
        };
        (0..SECRET_BYTES as u64).map(byte_at).collect()
    }

    /// A search does not read itself, nor what another one read: each of those that run together finds the secret where it is, and nowhere
    /// else.
    #[test]
    fn derived_a_secret_at_one_place_is_found_once_by_searches_that_run_together() {
        let secret = secret_kept_once();
        let masked_secret = Masked::starting(&secret);
        let rounds = || -> Vec<usize> {
            (0..ROUNDS)
                .map(|_| masked_secret.places_in_memory())
                .collect()
        };

        let found: Vec<usize> = thread::scope(|scope| {
            let searches: Vec<_> = (0..SEARCHES_AT_ONCE).map(|_| scope.spawn(rounds)).collect();
            let found = searches.into_iter().map(|search| search.join().unwrap());
            found.flatten().collect()
        });

        assert_eq!(found, [1; SEARCHES_AT_ONCE * ROUNDS]);
        assert_eq!(secret.len(), SECRET_BYTES);
    }
}
