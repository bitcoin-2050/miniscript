// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Reads, checks, compiles and satisfies miniscript, the language of the conditions under which a Bitcoin output is spent.
//!
//! An expression such as `or_d(pk(A),and_v(v:pk(B),older(4320)))` says who can spend an output and when: `A` at any time, or `B` once
//! 4,320 blocks have passed. It is written as a script, and read back from it.
//!
//! ```
//! use bitcoin2050_miniscript::{Miniscript, Satisfier, ScriptContext};
//!
//! // The keys of a real wallet have 33 bytes too: how they are named is up to the caller.
//! let read_key = |name: &str| match name {
//!     "alice" => Some([2; 33]),
//!     "bob" => Some([3; 33]),
//!     _ => None,
//! };
//!
//! // Alice spends at any time, Bob a month after the output was confirmed.
//! let text = "or_d(pk(alice),and_v(v:pk(bob),older(4320)))";
//! let expression = Miniscript::parse(text, ScriptContext::WitnessV0, read_key)?;
//!
//! // The script to pay to. Only `pkh` asks for the hash of a key.
//! let script = expression.to_script(|_key| [0; 20])?;
//! assert_eq!(script.len(), expression.script_bytes());
//!
//! // What Bob has: his signature, and a transaction that waits long enough.
//! struct Bob;
//! impl Satisfier<[u8; 33]> for Bob {
//!     fn sign(&self, key: &[u8; 33]) -> Option<Vec<u8>> {
//!         (*key == [3; 33]).then(|| b"the signature of Bob".to_vec())
//!     }
//!     fn is_older_open(&self, lock: u32) -> bool {
//!         lock <= 4_320
//!     }
//! }
//!
//! // An empty element where Alice would have signed, below which is what Bob gives.
//! let witness = expression.satisfy(&Bob)?;
//! assert_eq!(witness, [b"the signature of Bob".to_vec(), Vec::new()]);
//!
//! // It is known before any payment what the spending will weigh at most.
//! let costs = expression.costs().ok_or("nobody can spend it")?;
//! assert_eq!((costs.witness_elements, costs.witness_bytes), (2, 74));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [`Miniscript::parse`] refuses an expression that anybody could spend, whose witness a stranger could change, or that would not be relayed.
//! [`Miniscript::from_script`] and [`Miniscript::parse_unchecked`] read any expression, and [`Miniscript::check`] says what is wrong with it.
//!
//! What is read may come from a stranger: nothing is kept beyond what a script of its context holds, no function calls itself, and the work
//! grows with the length of what is read. The one exception is the witness of a `thresh`: [`Satisfier::allows_comparisons`] is where you bound its cost, and it bounds nothing by itself.
//!
//! Around the expressions are the wallets: [`descriptor`] reads their keys and gives their addresses, [`policy`] finds the expression that costs the
//! least, [`psbt`] signs and finishes a payment, and [`spent`] says what a payment that was made shows. Without any option there is the language
//! alone, which has no dependency and does no cryptography: the caller signs, hashes and derives.

#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![warn(missing_debug_implementations)]

extern crate alloc;

#[macro_use]
mod kind;
mod build;
mod check;
mod context;
mod costs;
#[cfg(feature = "psbt")]
mod final_scripts;
mod find;
mod fragment;
mod from_script;
mod gathered;
mod hex_digits;
mod hidden;
pub mod limits;
mod locks;
mod number;
mod opcode;
mod parse;
pub mod plan;
#[cfg(feature = "policy")]
pub mod policy;
mod postorder;
mod print;
mod satisfy;
mod sizes;
pub mod spent;
mod stack;
mod text;
mod text_tree;
mod thresh;
mod threshold;
mod to_script;
mod tree;

#[cfg(feature = "descriptors")]
pub mod address;
#[cfg(feature = "psbt")]
mod base64;
#[cfg(feature = "bitcoin")]
pub mod bitcoin_types;
#[cfg(feature = "descriptors")]
pub mod descriptor;
#[cfg(feature = "descriptors")]
mod hashes;
#[cfg(feature = "descriptors")]
pub mod keys;
#[cfg(feature = "descriptors")]
mod known_outputs;
#[cfg(feature = "descriptors")]
mod network;
#[cfg(feature = "descriptors")]
mod output_scripts;
#[cfg(feature = "psbt")]
pub mod psbt;
#[cfg(feature = "descriptors")]
mod script_forms;
#[cfg(feature = "serde")]
pub mod serde_texts;
#[cfg(feature = "psbt")]
pub mod sighash;
#[cfg(feature = "psbt")]
mod signatures;
#[cfg(feature = "descriptors")]
pub mod small_map;

/// The crates whose types are in the functions of this one, at the version that it has.
#[cfg(feature = "bitcoin")]
pub use bitcoin;
#[cfg(feature = "descriptors")]
pub use bitcoin2050_primitives as primitives;
#[cfg(feature = "descriptors")]
pub use secp256k1;

pub use build::BuildError;
pub use check::{Allowed, Error, Flaw, Insane};
pub use context::ScriptContext;
pub use costs::Costs;
#[cfg(feature = "psbt")]
pub use final_scripts::FinalScripts;
pub use fragment::Fragment;
pub use from_script::{Operation, ScriptError, operations_of};
pub use hidden::{HiddenKey, UnknownKeyHash};
pub use kind::Kind;
pub use locks::{InputLocks, LockTime, Sequence};
#[cfg(feature = "descriptors")]
pub use network::{KeyNetwork, Network};
pub use number::number_push_bytes;
pub use parse::{ParseError, ParseErrorReason};
pub use plan::{AssetProvider, MissingElement, Placeholder, Plan};
pub use satisfy::{HashKind, Satisfier, Unsatisfied};
#[cfg(feature = "descriptors")]
pub use small_map::SmallMap;
pub use spent::{Condition, Met, Refusal, Refused, Verdict, Verifier};
pub use text_tree::{Brackets, TextPart, TextTree, TextTreeError, TextTreeErrorReason};
pub use threshold::Threshold;
pub use to_script::KeyLengthError;
pub use tree::{Expression, Miniscript};

/// Compiles the examples of the README with the doctests, so that they never go stale. They use policies, descriptors and PSBTs: without
/// one of these options there is nothing to compile.
#[cfg(all(doctest, feature = "policy", feature = "psbt", feature = "bitcoin"))]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
