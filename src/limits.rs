// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a script, an input and a block hold at most: the rules of the network, then those that nodes ask for before they relay a payment.

/// The heaviest block (BIP141).
pub const MAX_BLOCK_WEIGHT_UNITS: usize = 4_000_000;
/// The heaviest transaction that is relayed.
pub const MAX_TRANSACTION_WEIGHT_UNITS: usize = 400_000;

/// The largest script that is run before taproot.
pub const MAX_SCRIPT_BYTES: usize = 10_000;
/// The largest element that a script pushes, which the script behind a P2SH output is.
pub const MAX_ELEMENT_BYTES: usize = 520;
/// The largest witness script whose spending is relayed.
pub const MAX_WITNESS_SCRIPT_BYTES: usize = 3_600;
/// The largest script of an input that is relayed: what satisfies the script behind a P2SH output, and that script.
pub const MAX_INPUT_SCRIPT_BYTES: usize = 1_650;

/// The most elements that the stack of a script holds, those of its witness included.
pub const MAX_STACK_ELEMENTS: usize = 1_000;
/// The most elements of a P2WSH witness that is relayed, the witness script aside.
pub const MAX_WITNESS_ELEMENTS: u32 = 100;
/// The most operations of a script before taproot, pushes aside, with one more for each key of a `multi` that runs.
pub const MAX_OPERATIONS: u32 = 201;

/// The most keys of a `multi` (`OP_CHECKMULTISIG`).
pub const MAX_MULTI_KEYS: usize = 20;
/// The most keys of a `multi` that is an output script itself, for an output that is relayed.
pub const MAX_BARE_MULTI_KEYS: usize = 3;
/// The most keys of a `multi_a` (BIP387): their signatures and the count must fit in the stack.
pub const MAX_MULTI_A_KEYS: usize = 999;
