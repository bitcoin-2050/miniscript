// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A descriptor from its text: whether it can be spent, its output script, the script behind the hash, and what signatures sign.

use std::error::Error;

use bitcoin2050_miniscript::descriptor::{DerivedDescriptor, WalletDescriptor};
use bitcoin2050_miniscript::{Network, primitives};

pub(crate) const DESCRIPTOR: &str =
    "wsh(pk(020202020202020202020202020202020202020202020202020202020202020202))";
pub(crate) const BEHIND_AN_OLD_ADDRESS: &str =
    "sh(wsh(pk(020202020202020202020202020202020202020202020202020202020202020202)))";

/// The output of a descriptor without any range. Reading it refuses keys that are not on the curve, scripts that no miner takes, ways that ask for a time
/// and a height at once, and money that nobody signs for.
pub(crate) fn output_of(text: &str) -> Result<DerivedDescriptor, Box<dyn Error>> {
    let wallet: WalletDescriptor = text.parse()?;
    let descriptor = wallet.branches().first().ok_or("no descriptor")?;
    Ok(descriptor.at(0)?)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    primitives::hex::encode(bytes)
}

fn main() -> Result<(), Box<dyn Error>> {
    for text in [DESCRIPTOR, BEHIND_AN_OLD_ADDRESS] {
        let output = output_of(text)?;
        println!("{text}");
        println!("  type:           {:?}", output.output_type());
        println!("  address:        {:?}", output.address(Network::MAINNET));
        println!("  output script:  {}", hex(&output.script_pubkey()));
        let witness_script = output.witness_script().unwrap_or_default();
        println!("  witness script: {}", hex(&witness_script));
        let is_signed = output.script_code().as_ref() == Some(&witness_script);
        println!("  signatures sign the witness script: {is_signed}");
    }
    Ok(())
}
