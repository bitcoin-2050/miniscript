// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What the texts of a chain start with: its addresses, its private keys and its extended keys.

use bitcoin2050_primitives::address::AddressPrefixes;

/// Whether keys are those of coins that have a value: their texts say no more of their chain (BIP32).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyNetwork {
    /// The main chain: `xpub…`, `xprv…`, and private keys that start with `K`, `L` or `5`.
    Main,
    /// Every chain made for tests: `tpub…`, `tprv…`, and private keys that start with `c` or `9`.
    Test,
}

/// What starts the extended keys of the chains made for tests.
const TEST_KEY_PREFIXES: [&str; 2] = ["tpub", "tprv"];

impl KeyNetwork {
    /// What the extended keys in `text` are for: coins that have a value when it has no such key.
    pub(crate) fn told_by(text: &str) -> KeyNetwork {
        if TEST_KEY_PREFIXES.iter().any(|prefix| text.contains(prefix)) {
            KeyNetwork::Test
        } else {
            KeyNetwork::Main
        }
    }

    /// A chain that has these keys.
    pub(crate) const fn usual_chain(self) -> Network {
        match self {
            KeyNetwork::Main => Network::MAINNET,
            KeyNetwork::Test => Network::TESTNET,
        }
    }

    /// The prefix of a private key alone (`WIF`).
    pub(crate) const fn secret_key_prefix(self) -> u8 {
        match self {
            KeyNetwork::Main => 128,
            KeyNetwork::Test => 239,
        }
    }

    /// The four bytes before an extended public key, and before an extended private one.
    pub(crate) const fn extended_key_versions(self) -> ([u8; 4], [u8; 4]) {
        match self {
            KeyNetwork::Main => ([0x04, 0x88, 0xb2, 0x1e], [0x04, 0x88, 0xad, 0xe4]),
            KeyNetwork::Test => ([0x04, 0x35, 0x87, 0xcf], [0x04, 0x35, 0x83, 0x94]),
        }
    }
}

/// A chain, as far as the texts of its addresses and of its keys go.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    addresses: AddressPrefixes,
    keys: KeyNetwork,
}

impl Network {
    /// The main chain.
    pub const MAINNET: Network = Network::new(AddressPrefixes::MAINNET, KeyNetwork::Main);
    /// Testnet, whatever its number, and signet: their texts are the same.
    pub const TESTNET: Network = Network::new(AddressPrefixes::TEST_CHAINS, KeyNetwork::Test);
    /// A chain that a developer makes alone.
    pub const REGTEST: Network = Network::new(AddressPrefixes::REGTEST, KeyNetwork::Test);

    /// Another chain, by the prefixes of its texts.
    #[must_use]
    pub const fn new(addresses: AddressPrefixes, keys: KeyNetwork) -> Network {
        Network { addresses, keys }
    }

    /// The prefixes of its addresses.
    #[must_use]
    pub const fn addresses(&self) -> &AddressPrefixes {
        &self.addresses
    }

    /// What its keys start with.
    #[must_use]
    pub const fn keys(&self) -> KeyNetwork {
        self.keys
    }
}
