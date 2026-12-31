// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Addresses of wallets from their extended public keys: one that never changes, and one for each position.

use std::error::Error;

use bitcoin2050_miniscript::Network;
use bitcoin2050_miniscript::descriptor::WalletDescriptor;

pub(crate) const ONE: &str = "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB";
pub(crate) const OTHER: &str = "xpub69H7F5d8KSRgmmdJg2KhpAK8SR3DjMwAdkxj3ZuxV27CprR9LgpeyGmXUbC6wb7ERfvrnKZjXoUmmDznezpbZb7ap6r1D3tgFxHmwMkQTPH";

/// The address of the first branch of `text` at `position`.
pub(crate) fn address_at(text: &str, position: u32) -> Result<String, Box<dyn Error>> {
    let wallet: WalletDescriptor = text.parse()?;
    let descriptor = wallet.branches().first().ok_or("no descriptor")?;
    let address = descriptor.at(position)?.address(Network::MAINNET);
    Ok(address.ok_or("no address")?)
}

/// One key of two: the keys are sorted in the script, so that their order in the text changes nothing.
pub(crate) fn address_of_two() -> Result<String, Box<dyn Error>> {
    let one_way = address_at(&format!("wsh(sortedmulti(1,{ONE},{OTHER}))"), 0)?;
    let other_way = address_at(&format!("wsh(sortedmulti(1,{OTHER},{ONE}))"), 0)?;
    assert_eq!(one_way, other_way);
    Ok(one_way)
}

/// The same behind an address from before segwit, with keys that change at each position.
pub(crate) fn address_of_two_at(position: u32) -> Result<String, Box<dyn Error>> {
    let text = format!("sh(wsh(sortedmulti(1,{ONE}/1/0/*,{OTHER}/0/0/*)))");
    address_at(&text, position)
}

fn main() -> Result<(), Box<dyn Error>> {
    println!("{}", address_of_two()?);
    for position in 0..=5 {
        println!("{position}: {}", address_of_two_at(position)?);
    }
    Ok(())
}
