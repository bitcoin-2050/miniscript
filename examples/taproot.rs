// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A policy of four keys as a taproot output: the likeliest key that spends alone is the internal one, and the other ways are leaves.

use std::collections::HashMap;
use std::error::Error;

use bitcoin2050_miniscript::Network;
use bitcoin2050_miniscript::descriptor::{ChecksumRequirement, parse};
use bitcoin2050_miniscript::policy::Policy;

const POLICY: &str =
    "or(99@thresh(2,pk(hot),pk(server)),1@or(99@pk(castle),1@and(pk(heir),older(9))))";

const KEYS: [(&str, &str); 4] = [
    (
        "hot",
        "1625290439febf260eb8c8856fe291b7f570642a45d2923cb3aaaef7e7e0dd34",
    ),
    (
        "server",
        "c2102f13e701008fcb0b2394654bc80f0e36ded01fcdbfd75045d67e0a7c6b9a",
    ),
    (
        "castle",
        "ca38a7f5330ac191d597427ad02b0a111199aa1d5985df86dcd4a68a02987a10",
    ),
    (
        "heir",
        "3217c204d5372ad243651703c3e41f467f4f15bca827863a13b5033feb679bd5",
    ),
];

/// The descriptor with the names of the keys, and its address with the keys themselves.
pub(crate) fn output_of_the_wallet() -> Result<(String, String), Box<dyn Error>> {
    let policy = Policy::parse(POLICY, |name| Some(name.to_owned()))?;
    let named = policy.compile_taproot(None)?.into_descriptor();

    let keys = HashMap::from(KEYS);
    let real =
        named.try_map_keys(|name| keys.get(name.as_str()).ok_or(format!("who is {name}?")))?;
    let parsed = parse(
        &real.to_string(),
        Network::MAINNET,
        ChecksumRequirement::Required,
    )?;
    let output = parsed.descriptors.first().ok_or("no descriptor")?.at(0)?;
    let address = output.address(Network::MAINNET).ok_or("no address")?;
    Ok((format!("{named:#}"), address))
}

fn main() -> Result<(), Box<dyn Error>> {
    let (descriptor, address) = output_of_the_wallet()?;
    println!("{descriptor}\npay to {address}");
    Ok(())
}
