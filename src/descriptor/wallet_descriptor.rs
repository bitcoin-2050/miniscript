// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The descriptor of a wallet as one text: it may be several descriptors, and it says which chain its keys are for.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;
use core::ops::Range;
use core::str::FromStr;

use super::display::StringForm;
use super::expand::ExpandError;
use super::parse::{ChecksumRequirement, DescriptorError, parse};
use super::{Descriptor, SigningKeys};
use crate::{KeyNetwork, Network};

/// The chains whose texts are tried, when nothing else is known of a descriptor.
const NETWORKS: [Network; 3] = [Network::MAINNET, Network::TESTNET, Network::REGTEST];

/// A descriptor as wallets give it to each other. One that ends its keys by `/<0;1>/*` is two: that of the coins that are received, then that of the
/// change (BIP389).
///
/// ```
/// use bitcoin2050_miniscript::descriptor::WalletDescriptor;
///
/// let text = "wpkh([6738736c/84'/0'/2']xpub6CRQzb8u9dmMcq5XAwwRn9gcoYCjndJkhKgD11WKzbVGd932UmrExWFxCAvRnDN3ez6ZujLmMvmLBaSWdfWVn75L83Qxu1qSX4fJNrJg2Gt/<0;1>/*)";
/// let wallet: WalletDescriptor = text.parse()?;
///
/// let [receive, change] = wallet.branches() else { panic!("two paths") };
/// let paid_to = change.at(7)?.script_pubkey();
/// assert_eq!(wallet.find(&paid_to, 0..20)?, Some((1, 7)));
/// assert_eq!(receive.at(0)?.address(wallet.network()).as_deref(), Some("bc1qrn466525s5kduhtp54qvc4jnj4cukufe35hzpq"));
/// assert_eq!(format!("{wallet:#}"), text);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletDescriptor {
    branches: Vec<Descriptor>,
    keys: SigningKeys,
    network: Network,
}

impl WalletDescriptor {
    /// Reads the descriptor of a wallet of `network`. Its checksum is checked when it has one.
    ///
    /// # Errors
    ///
    /// [`DescriptorError`]: a key of another chain is no key.
    pub fn parse(text: &str, network: Network) -> Result<WalletDescriptor, DescriptorError> {
        let parsed = parse(text, network, ChecksumRequirement::Optional)?;
        Ok(WalletDescriptor {
            branches: parsed.descriptors,
            keys: parsed.keys,
            network,
        })
    }

    /// The descriptors, one for each path: one only when no key has several.
    #[must_use]
    pub fn branches(&self) -> &[Descriptor] {
        &self.branches
    }

    /// The private keys that the text had.
    #[must_use]
    pub const fn signing_keys(&self) -> &SigningKeys {
        &self.keys
    }

    /// The chain of its keys and of its addresses.
    #[must_use]
    pub const fn network(&self) -> Network {
        self.network
    }

    /// The same without any private key, to give away.
    #[must_use]
    pub fn without_private_keys(self) -> WalletDescriptor {
        WalletDescriptor {
            keys: SigningKeys::new(),
            ..self
        }
    }

    /// Which of its [`branches`](WalletDescriptor::branches) pays to `script_pubkey`, and at which of `positions`. `None` when none does.
    ///
    /// # Errors
    ///
    /// [`ExpandError`]: a key has a hardened step, and its private key is not there; or the descriptor does not say how one output is spent.
    pub fn find(
        &self,
        script_pubkey: &[u8],
        positions: Range<u32>,
    ) -> Result<Option<(usize, u32)>, ExpandError> {
        for (branch, descriptor) in self.branches.iter().enumerate() {
            // Without any range, every position is the same.
            let positions = if descriptor.is_range() {
                positions.clone()
            } else {
                0..1
            };
            for position in positions {
                let output = descriptor.at_with(position, Some(&self.keys))?;
                if output.script_pubkey() == script_pubkey {
                    return Ok(Some((branch, position)));
                }
            }
        }
        Ok(None)
    }

    /// Its text in `form`, with public keys only, and its checksum.
    #[must_use]
    pub fn to_text(&self, form: StringForm) -> String {
        Descriptor::text_of_branches(&self.branches, form, self.network)
    }

    /// Its text with its private keys, and its checksum. Whoever reads it can take the coins.
    #[must_use]
    pub fn to_private_text(&self) -> String {
        Descriptor::private_text_of_branches(&self.branches, &self.keys, self.network)
    }
}

/// The chain is that of its keys, and of its address for `addr()`; the main one when it has only keys that say nothing of theirs.
impl FromStr for WalletDescriptor {
    type Err = DescriptorError;

    fn from_str(text: &str) -> Result<WalletDescriptor, DescriptorError> {
        let first = KeyNetwork::told_by(text).usual_chain();
        WalletDescriptor::parse(text, first).or_else(|error| {
            let mut others = NETWORKS.iter().filter(|network| **network != first);
            let read = others.find_map(|network| WalletDescriptor::parse(text, *network).ok());
            read.ok_or(error)
        })
    }
}

/// Its public text and its checksum, which `{:#}` leaves out.
impl fmt::Display for WalletDescriptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = self.to_text(StringForm::Public);
        if formatter.alternate() {
            let body = text
                .rsplit_once('#')
                .map_or(text.as_str(), |(body, _)| body);
            return formatter.write_str(body);
        }
        formatter.write_str(&text)
    }
}

impl From<&WalletDescriptor> for String {
    fn from(wallet: &WalletDescriptor) -> String {
        wallet.to_string()
    }
}
