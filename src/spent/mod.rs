// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! How an output was spent: who signed, which secrets were shown, which locks had opened.

#[cfg(feature = "psbt")]
mod key;
#[cfg(feature = "psbt")]
mod program;
#[cfg(feature = "psbt")]
mod pushes;
mod run;
#[cfg(feature = "psbt")]
mod spending;

#[cfg(feature = "psbt")]
pub use key::ScriptKey;
#[cfg(feature = "psbt")]
pub(crate) use program::Program;
pub use run::{Condition, Met, Refusal, Refused, Verdict, Verifier};
#[cfg(feature = "psbt")]
pub(crate) use spending::locks_from;
#[cfg(all(feature = "psbt", feature = "std"))]
pub(crate) use spending::read_script;
#[cfg(feature = "psbt")]
pub use spending::{InputScripts, SignatureKind, Spending, SpendingError, SpentKind, read_input};
