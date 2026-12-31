// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The policies that are timed and weighed, read by both crates.

use bitcoin2050_miniscript::policy::{AbstractPolicy, Policy};
use bitcoin2050_miniscript::{Error, ParseError};
use miniscript::policy::{Concrete, Semantic};

/// A policy of the other crate, its keys named.
pub type TheirPolicy = Concrete<String>;
/// What a policy asks for, at the other crate.
pub type TheirAbstractPolicy = Semantic<String>;

/// A wallet with a way back, a swap, a company with two deadlines, and a policy of twelve branches.
#[must_use]
pub fn usual_policies() -> Vec<(&'static str, String)> {
    let hash = "34".repeat(32);
    let branches = |place: u16| format!("and(pk(K{place}),older({}))", 100 + place);
    vec![
        (
            "2 keys",
            "or(99@pk(K0),1@and(pk(K1),older(4320)))".to_owned(),
        ),
        (
            "a swap",
            format!("or(9@and(pk(K0),sha256({hash})),1@and(pk(K1),older(144)))"),
        ),
        (
            "7 keys",
            "or(99@thresh(2,pk(K0),pk(K1),pk(K2)),1@or(9@and(or(pk(K3),pk(K4)),older(1008)),1@and(thresh(2,pk(K5),pk(K6)),older(12960))))".to_owned(),
        ),
        ("12 branches", halved(&(0..12).map(branches).collect::<Vec<_>>())),
    ]
}

/// Half of the branches on each side of an `or`, again and again.
fn halved(branches: &[String]) -> String {
    if let [only] = branches {
        return only.clone();
    }
    let (first, second) = branches.split_at(branches.len() / 2);
    format!("or({},{})", halved(first), halved(second))
}

/// `text` as ours reads it.
///
/// # Errors
///
/// What is wrong with it.
pub fn our_policy(text: &str) -> Result<Policy<String>, Error> {
    Policy::parse(text, |name| Some(name.to_owned()))
}

/// What a text without weights asks for, as ours reads it.
///
/// # Errors
///
/// What is wrong with it.
pub fn our_abstract_policy(text: &str) -> Result<AbstractPolicy<String>, ParseError> {
    AbstractPolicy::parse(text, |name| Some(name.to_owned()))
}
