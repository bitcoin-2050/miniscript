// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A payment against a secret: whoever redeems it shows the secret, or the payer takes the money back after 4,444 blocks. The policy says so, and
//! the crate finds the script that costs the least.

use std::error::Error;

use bitcoin2050_miniscript::Network;
use bitcoin2050_miniscript::descriptor::{ChecksumRequirement, parse};
use bitcoin2050_miniscript::policy::{OutputTarget, Policy};

/// Nine payments out of ten or more go well: the weights say so.
const POLICY: &str = "or(\
    10@and(sha256(1111111111111111111111111111111111111111111111111111111111111111),\
           pk(022222222222222222222222222222222222222222222222222222222222222222)),\
    1@and(older(4444),\
          pk(020202020202020202020202020202020202020202020202020202020202020202)))";

/// The descriptor of the output, what it asks for, and its address.
pub(crate) fn output_of_the_swap() -> Result<[String; 3], Box<dyn Error>> {
    let policy = Policy::parse(POLICY, |key| Some(key.to_owned()))?;
    let output = policy.compile_to_descriptor(OutputTarget::WitnessScriptHash)?;
    let asked = output.lift().map_err(|(_, insane)| insane)?;

    let descriptor = output.to_string();
    let parsed = parse(&descriptor, Network::MAINNET, ChecksumRequirement::Required)?;
    let address = parsed.descriptors.first().ok_or("no descriptor")?.at(0)?;
    let address = address.address(Network::MAINNET).ok_or("no address")?;
    Ok([descriptor, asked.to_string(), address])
}

fn main() -> Result<(), Box<dyn Error>> {
    let [descriptor, asked, address] = output_of_the_swap()?;
    println!("{descriptor}\nasks for {asked}\npay to {address}");
    Ok(())
}
