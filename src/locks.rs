// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The locks that a transaction opens: `after` by its lock time, `older` by the sequence of the input that spends.

use core::fmt;

/// From this number on, a lock time is a time and not a block (BIP65).
pub(crate) const FIRST_LOCK_IN_TIME: u32 = 500_000_000;
/// The sequence of an input that does not wait for the lock time of its transaction (BIP65).
const FINAL_SEQUENCE: u32 = u32::MAX;
/// A sequence with this bit waits for nothing (BIP68).
const WAITS_FOR_NOTHING: u32 = 1 << 31;
/// A sequence with this bit counts units of 512 seconds, and blocks without it (BIP68).
const COUNTS_TIME: u32 = 1 << 22;
/// The bits that count (BIP68).
const COUNTED: u32 = 0xffff;
/// The first version of a transaction whose sequences are locks (BIP68).
const FIRST_VERSION_WITH_SEQUENCES: u32 = 2;

/// The lock time of a transaction: a block below 500,000,000, a time from there on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LockTime(pub u32);

impl LockTime {
    /// Whether it is a time, in seconds since 1970, and not a block.
    #[must_use]
    pub const fn is_a_time(self) -> bool {
        self.0 >= FIRST_LOCK_IN_TIME
    }

    /// Whether a transaction with this lock time comes late enough for `after(lock)`. A block never opens a lock in time, nor a time one in
    /// blocks.
    #[must_use]
    pub const fn opens(self, lock: u32) -> bool {
        let is_same_unit = self.is_a_time() == LockTime(lock).is_a_time();
        is_same_unit && lock <= self.0
    }
}

/// The number, as `after()` writes it.
impl fmt::Display for LockTime {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// The sequence of an input: how long it waits since its output was confirmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sequence(pub u32);

impl Sequence {
    /// The blocks, or the units of 512 seconds, that it waits for.
    #[cfg(feature = "policy")]
    pub(crate) const fn counted(self) -> u32 {
        self.0 & COUNTED
    }

    /// It waits for nothing, and lets the lock time of its transaction count.
    pub const ZERO: Sequence = Sequence(0);

    /// So many blocks after the output was confirmed.
    #[must_use]
    pub const fn blocks(count: u16) -> Sequence {
        Sequence(count as u32)
    }

    /// So many times 512 seconds after the output was confirmed.
    #[must_use]
    pub const fn units_of_512_seconds(count: u16) -> Sequence {
        Sequence(COUNTS_TIME | count as u32)
    }

    /// Whether it counts time, and not blocks.
    #[must_use]
    pub const fn is_in_time(self) -> bool {
        self.0 & COUNTS_TIME != 0
    }

    /// Whether an input with this sequence waits long enough for `older(lock)`. Blocks never open a lock in time, nor the other way round.
    #[must_use]
    pub const fn opens(self, lock: u32) -> bool {
        let is_same_unit = self.is_in_time() == Sequence(lock).is_in_time();
        let is_a_lock = self.0 & WAITS_FOR_NOTHING == 0;
        is_a_lock && is_same_unit && lock & COUNTED <= self.0 & COUNTED
    }
}

/// The number, as `older()` writes it.
impl fmt::Display for Sequence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// What the locks of an output look at in the transaction that spends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InputLocks {
    /// The version of the transaction.
    pub transaction_version: u32,
    /// Its lock time.
    pub lock_time: LockTime,
    /// The sequence of the input.
    pub sequence: Sequence,
}

impl InputLocks {
    /// Whether the input may pass `after(lock)`.
    #[must_use]
    pub const fn is_after_open(&self, lock: u32) -> bool {
        self.sequence.0 != FINAL_SEQUENCE && self.lock_time.opens(lock)
    }

    /// Whether the input may pass `older(lock)`.
    #[must_use]
    pub const fn is_older_open(&self, lock: u32) -> bool {
        self.transaction_version >= FIRST_VERSION_WITH_SEQUENCES && self.sequence.opens(lock)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR_IN_UNITS: u32 = COUNTS_TIME | 7;

    #[test]
    fn passing_a_lock_opens_at_its_block_and_at_its_time() {
        assert!(LockTime(900_000).opens(900_000));
        assert!(LockTime(1_700_000_000).opens(1_699_999_999));
        assert!(Sequence(144).opens(144));
        assert!(Sequence(HOUR_IN_UNITS).opens(HOUR_IN_UNITS));
        assert_eq!(Sequence::blocks(144), Sequence(144));
        assert_eq!(Sequence::units_of_512_seconds(7), Sequence(HOUR_IN_UNITS));
        assert!(Sequence(HOUR_IN_UNITS).is_in_time() && !Sequence::blocks(7).is_in_time());
        assert!(LockTime(FIRST_LOCK_IN_TIME).is_a_time() && !LockTime(900_000).is_a_time());
    }

    /// Written out here, because a false one would be false on both sides of the other tests.
    #[test]
    fn derived_the_numbers_are_those_of_the_standards() {
        // BIP65: a lock time is a time from this number on.
        assert!(LockTime(500_000_000).is_a_time() && !LockTime(499_999_999).is_a_time());
        // BIP68: bit 22 counts time, and bit 31 waits for nothing.
        assert_eq!(Sequence::units_of_512_seconds(7).0, 0x0040_0007);
        assert_eq!(Sequence::blocks(7).0, 7);
        assert!(Sequence(0x0000_0007).opens(7) && !Sequence(0x8000_0007).opens(7));
        assert_eq!(Sequence::ZERO.0, 0);
    }

    #[test]
    fn breaking_a_lock_stays_closed_one_block_before_and_in_another_unit() {
        assert!(!LockTime(899_999).opens(900_000));
        assert!(!LockTime(FIRST_LOCK_IN_TIME).opens(FIRST_LOCK_IN_TIME - 1));
        assert!(!LockTime(FIRST_LOCK_IN_TIME - 1).opens(FIRST_LOCK_IN_TIME));
        assert!(!Sequence(143).opens(144));
        assert!(!Sequence(0xffff).opens(HOUR_IN_UNITS));
        assert!(!Sequence(COUNTS_TIME | 0xffff).opens(1));
    }

    /// The bits that count nothing are not looked at.
    #[test]
    fn neutral_the_other_bits_of_a_sequence_change_nothing() {
        assert!(Sequence(0x7fbf_0090).opens(144));
        assert!(!Sequence(0x7fbf_008f).opens(144));
    }

    /// What an input says of itself closes what the numbers open.
    #[test]
    fn inverse_an_input_that_waits_for_nothing_opens_nothing() {
        let waiting = InputLocks {
            transaction_version: 2,
            lock_time: LockTime(900_000),
            sequence: Sequence(144),
        };
        assert!(waiting.is_after_open(900_000) && waiting.is_older_open(144));

        let is_final = InputLocks {
            sequence: Sequence(FINAL_SEQUENCE),
            ..waiting
        };
        assert!(!is_final.is_after_open(900_000) && !is_final.is_older_open(1));
        let is_old = InputLocks {
            transaction_version: 1,
            ..waiting
        };
        assert!(is_old.is_after_open(900_000) && !is_old.is_older_open(1));
        let waits_for_nothing = InputLocks {
            sequence: Sequence(WAITS_FOR_NOTHING | waiting.sequence.0),
            ..waiting
        };
        assert!(waits_for_nothing.is_after_open(1) && !waits_for_nothing.is_older_open(1));
    }

    /// Later opens at least as much.
    #[test]
    fn derived_what_is_open_stays_open_for_whoever_waits_longer() {
        let numbers = [1, 2, 143, 144, 0xfffe, 0xffff];
        for (place, lock) in numbers.iter().enumerate() {
            for (other_place, waited) in numbers.iter().enumerate() {
                let is_late_enough = other_place >= place;
                assert_eq!(Sequence(*waited).opens(*lock), is_late_enough);
                assert_eq!(LockTime(*waited).opens(*lock), is_late_enough);
                let in_time = Sequence(COUNTS_TIME | waited);
                assert_eq!(in_time.opens(COUNTS_TIME | lock), is_late_enough);
            }
        }
    }
}
