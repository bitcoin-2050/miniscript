// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Addresses, by the network that they are for.

use alloc::string::String;

pub use bitcoin2050_primitives::address::{AddressError, Destination};

use crate::Network;

/// The address of `destination` on `network`.
#[must_use]
pub fn encode_destination(destination: &Destination, network: Network) -> String {
    bitcoin2050_primitives::address::encode_destination(destination, network.addresses())
}

/// What the address `text` pays to, on `network`.
///
/// # Errors
///
/// [`AddressError`].
pub fn decode_destination(text: &str, network: Network) -> Result<Destination, AddressError> {
    bitcoin2050_primitives::address::decode_destination(text, network.addresses())
}
