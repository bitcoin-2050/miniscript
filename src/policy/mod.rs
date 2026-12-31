// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Policies: what must be shown to spend an output, in words that say nothing of the script.
//!
//! A [`Policy`] is what somebody writes, with how often each way to spend is taken; [`Policy::compile`] finds the script that costs the least to
//! spend. An [`AbstractPolicy`] is what a script, or a policy, asks for, to read it and to compare it with another.

mod abstract_policy;
mod compile;
mod concrete;
mod conditions;
mod entails;
mod lift;
mod normal;
#[cfg(feature = "descriptors")]
mod output;
mod text;

pub use abstract_policy::AbstractPolicy;
pub use compile::{CompileError, CompileOptions, TaprootAim, TaprootTree};
pub use concrete::Policy;
pub use conditions::{Condition, PolicyPart};
#[cfg(feature = "descriptors")]
pub use output::OutputTarget;
