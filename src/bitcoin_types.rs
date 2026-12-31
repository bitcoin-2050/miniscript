// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The types of the `bitcoin` crate as those of this one, and back.
//!
//! A script or a hash is bytes in both crates and asks for nothing here: `ScriptBuf::from_bytes(output.script_pubkey())`. A descriptor, a policy or an
//! address goes through its text, that both read.
//!
//! ```
//! use bitcoin2050_miniscript::bitcoin::bip32::{DerivationPath, Xpriv};
//! use bitcoin2050_miniscript::bitcoin::secp256k1::Secp256k1;
//! use bitcoin2050_miniscript::bitcoin::{Address, Network, NetworkKind, ScriptBuf};
//! use bitcoin2050_miniscript::descriptor::WalletDescriptor;
//! use bitcoin2050_miniscript::keys::extended::ExtendedPrivateKey;
//! use bitcoin2050_miniscript::keys::path::KeyPath;
//!
//! // What the program has already.
//! let master = Xpriv::new_master(NetworkKind::Main, &[7; 32])?;
//! let account: DerivationPath = "84'/0'/0'".parse()?;
//!
//! let own = ExtendedPrivateKey::try_from(&master)?;
//! let signer = own.derive_path(KeyPath::from(&account).steps())?;
//! let public = signer.to_public().to_bitcoin(NetworkKind::Main.into())?;
//! let wallet: WalletDescriptor = format!("wpkh({public}/0/*)").parse()?;
//!
//! let script = ScriptBuf::from_bytes(wallet.branches()[0].at(0)?.script_pubkey());
//! let address = Address::from_script(&script, Network::Bitcoin)?;
//! # let secp = Secp256k1::new();
//! # let path: DerivationPath = "84'/0'/0'/0/0".parse()?;
//! # let key = master.derive_priv(&secp, &path)?.to_priv().public_key(&secp);
//! # assert_eq!(script, ScriptBuf::new_p2wpkh(&key.wpubkey_hash()?));
//! # assert_eq!(address.script_pubkey(), script);
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

use alloc::string::{String, ToString};
use core::fmt;

use bitcoin::bip32::{self, DerivationPath, Fingerprint, Xpriv, Xpub};
use bitcoin::{NetworkKind, absolute, consensus};
use bitcoin2050_primitives::{
    SerializedAmount, Transaction, TransactionEncoding, TransactionOutput,
};
use zeroize::Zeroizing;

use crate::descriptor::KeyOrigin;
use crate::keys::extended::{ExtendedKey, ExtendedPrivateKey, ExtendedPublicKey};
use crate::keys::path::{ChildNumber, KeyPath};
use crate::keys::{PrivateKey, PublicKey, SECRET_KEY_BYTES};
#[cfg(feature = "psbt")]
use crate::{FinalScripts, psbt::Psbt};
use crate::{KeyNetwork, LockTime, Network, Sequence};

/// One crate made something that the other refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversionError {
    /// What was converted.
    pub converted: &'static str,
    /// Why it is refused, in the words of the crate that refuses it.
    pub reason: String,
}

impl ConversionError {
    fn new(converted: &'static str, reason: &impl ToString) -> ConversionError {
        ConversionError {
            converted,
            reason: reason.to_string(),
        }
    }
}

impl fmt::Display for ConversionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} is refused: {}", self.converted, self.reason)
    }
}

impl core::error::Error for ConversionError {}

// Chains.

/// Testnet, whatever its number, and signet have the same texts: they are one here.
impl From<bitcoin::Network> for Network {
    fn from(network: bitcoin::Network) -> Network {
        match network {
            bitcoin::Network::Bitcoin => Network::MAINNET,
            bitcoin::Network::Regtest => Network::REGTEST,
            bitcoin::Network::Testnet | bitcoin::Network::Testnet4 | bitcoin::Network::Signet => {
                Network::TESTNET
            }
        }
    }
}

impl From<NetworkKind> for KeyNetwork {
    fn from(kind: NetworkKind) -> KeyNetwork {
        match kind {
            NetworkKind::Main => KeyNetwork::Main,
            NetworkKind::Test => KeyNetwork::Test,
        }
    }
}

impl From<KeyNetwork> for NetworkKind {
    fn from(network: KeyNetwork) -> NetworkKind {
        match network {
            KeyNetwork::Main => NetworkKind::Main,
            KeyNetwork::Test => NetworkKind::Test,
        }
    }
}

// Keys.

const PUBLIC_KEY: &str = "a public key";
const PRIVATE_KEY: &str = "a private key";
const EXTENDED_KEY: &str = "an extended key";
const NO_SUCH_KEY: &str = "its bytes are those of no key";

impl TryFrom<&bitcoin::PublicKey> for PublicKey {
    type Error = ConversionError;

    fn try_from(key: &bitcoin::PublicKey) -> Result<PublicKey, ConversionError> {
        let read = PublicKey::from_slice(&key.to_bytes());
        read.ok_or_else(|| ConversionError::new(PUBLIC_KEY, &NO_SUCH_KEY))
    }
}

impl TryFrom<&PublicKey> for bitcoin::PublicKey {
    type Error = ConversionError;

    fn try_from(key: &PublicKey) -> Result<bitcoin::PublicKey, ConversionError> {
        let read = bitcoin::PublicKey::from_slice(&key.to_bytes());
        read.map_err(|error| ConversionError::new(PUBLIC_KEY, &error))
    }
}

impl TryFrom<&bitcoin::PrivateKey> for PrivateKey {
    type Error = ConversionError;

    fn try_from(key: &bitcoin::PrivateKey) -> Result<PrivateKey, ConversionError> {
        let bytes: Zeroizing<[u8; SECRET_KEY_BYTES]> = Zeroizing::new(key.inner.secret_bytes());
        let read = PrivateKey::from_bytes(&bytes, key.compressed);
        read.ok_or_else(|| ConversionError::new(PRIVATE_KEY, &NO_SUCH_KEY))
    }
}

impl PrivateKey {
    /// The same key for the `bitcoin` crate, which does not wipe it from the memory.
    ///
    /// # Errors
    ///
    /// [`ConversionError`].
    pub fn to_bitcoin(&self, network: KeyNetwork) -> Result<bitcoin::PrivateKey, ConversionError> {
        let secret = bitcoin::secp256k1::SecretKey::from_slice(self.secret_bytes().as_ref());
        let inner = secret.map_err(|error| ConversionError::new(PRIVATE_KEY, &error))?;
        Ok(bitcoin::PrivateKey {
            compressed: self.is_compressed(),
            network: network.into(),
            inner,
        })
    }
}

impl TryFrom<&Xpub> for ExtendedPublicKey {
    type Error = ConversionError;

    /// The chain of the key is not kept: [`KeyNetwork::from`] gives it.
    fn try_from(key: &Xpub) -> Result<ExtendedPublicKey, ConversionError> {
        match ExtendedKey::from_versioned_bytes(&key.encode(), key.network.into()) {
            Some(ExtendedKey::Public(key)) => Ok(key),
            Some(ExtendedKey::Private(_)) | None => {
                Err(ConversionError::new(EXTENDED_KEY, &NO_SUCH_KEY))
            }
        }
    }
}

impl ExtendedPublicKey {
    /// The same key for the `bitcoin` crate, which keeps the chain with it.
    ///
    /// # Errors
    ///
    /// [`ConversionError`].
    pub fn to_bitcoin(&self, network: KeyNetwork) -> Result<Xpub, ConversionError> {
        let read = Xpub::decode(&self.to_versioned_bytes(network));
        read.map_err(|error| ConversionError::new(EXTENDED_KEY, &error))
    }
}

impl TryFrom<&Xpriv> for ExtendedPrivateKey {
    type Error = ConversionError;

    fn try_from(key: &Xpriv) -> Result<ExtendedPrivateKey, ConversionError> {
        let bytes = Zeroizing::new(key.encode());
        match ExtendedKey::from_versioned_bytes(bytes.as_ref(), key.network.into()) {
            Some(ExtendedKey::Private(key)) => Ok(key),
            Some(ExtendedKey::Public(_)) | None => {
                Err(ConversionError::new(EXTENDED_KEY, &NO_SUCH_KEY))
            }
        }
    }
}

impl ExtendedPrivateKey {
    /// The same key for the `bitcoin` crate, which does not wipe it from the memory.
    ///
    /// # Errors
    ///
    /// [`ConversionError`].
    pub fn to_bitcoin(&self, network: KeyNetwork) -> Result<Xpriv, ConversionError> {
        let read = Xpriv::decode(&self.to_versioned_bytes(network));
        read.map_err(|error| ConversionError::new(EXTENDED_KEY, &error))
    }
}

// Paths.

impl From<bip32::ChildNumber> for ChildNumber {
    fn from(step: bip32::ChildNumber) -> ChildNumber {
        ChildNumber::from_encoded(step.into())
    }
}

impl From<ChildNumber> for bip32::ChildNumber {
    fn from(step: ChildNumber) -> bip32::ChildNumber {
        step.encoded().into()
    }
}

impl From<&DerivationPath> for KeyPath {
    fn from(path: &DerivationPath) -> KeyPath {
        let steps: &[bip32::ChildNumber] = path.as_ref();
        KeyPath::from_steps(steps.iter().copied().map(ChildNumber::from).collect())
    }
}

impl From<&KeyPath> for DerivationPath {
    fn from(path: &KeyPath) -> DerivationPath {
        let steps = path.steps().iter().copied();
        steps.map(bip32::ChildNumber::from).collect()
    }
}

/// What the `bitcoin` crate calls a `KeySource`.
impl From<&(Fingerprint, DerivationPath)> for KeyOrigin {
    fn from((fingerprint, path): &(Fingerprint, DerivationPath)) -> KeyOrigin {
        KeyOrigin {
            fingerprint: fingerprint.to_bytes(),
            path: path.into(),
        }
    }
}

impl From<&KeyOrigin> for (Fingerprint, DerivationPath) {
    fn from(origin: &KeyOrigin) -> (Fingerprint, DerivationPath) {
        (origin.fingerprint.into(), (&origin.path).into())
    }
}

// Locks.

impl From<absolute::LockTime> for LockTime {
    fn from(lock_time: absolute::LockTime) -> LockTime {
        LockTime(lock_time.to_consensus_u32())
    }
}

impl From<LockTime> for absolute::LockTime {
    fn from(lock_time: LockTime) -> absolute::LockTime {
        absolute::LockTime::from_consensus(lock_time.0)
    }
}

impl From<bitcoin::Sequence> for Sequence {
    fn from(sequence: bitcoin::Sequence) -> Sequence {
        Sequence(sequence.to_consensus_u32())
    }
}

impl From<Sequence> for bitcoin::Sequence {
    fn from(sequence: Sequence) -> bitcoin::Sequence {
        bitcoin::Sequence::from_consensus(sequence.0)
    }
}

// Transactions.

const TRANSACTION: &str = "a transaction";
const OUTPUT: &str = "an output";

/// The transaction of the `bitcoin` crate, for the functions of this one that read a payment.
///
/// # Errors
///
/// [`ConversionError`].
pub fn read_transaction(
    transaction: &bitcoin::Transaction,
) -> Result<Transaction, ConversionError> {
    let read = Transaction::decode_exact(&consensus::serialize(transaction));
    read.map_err(|error| ConversionError::new(TRANSACTION, &error))
}

/// The transaction of this crate, for the `bitcoin` one.
///
/// # Errors
///
/// [`ConversionError`].
pub fn write_transaction(
    transaction: &Transaction,
) -> Result<bitcoin::Transaction, ConversionError> {
    let read = consensus::deserialize(&transaction.encode(TransactionEncoding::WithWitness));
    read.map_err(|error| ConversionError::new(TRANSACTION, &error))
}

/// An output, for the functions that ask for what a payment spends.
///
/// # Errors
///
/// [`ConversionError`]: more satoshis than a transaction can write.
pub fn read_output(output: &bitcoin::TxOut) -> Result<TransactionOutput, ConversionError> {
    let amount_sats = i64::try_from(output.value.to_sat());
    let amount_sats = amount_sats.map_err(|error| ConversionError::new(OUTPUT, &error))?;
    Ok(TransactionOutput {
        value: SerializedAmount(amount_sats),
        script_pubkey: output.script_pubkey.as_bytes().into(),
    })
}

/// An output of this crate, for the `bitcoin` one.
///
/// # Errors
///
/// [`ConversionError`]: an amount below zero.
pub fn write_output(output: &TransactionOutput) -> Result<bitcoin::TxOut, ConversionError> {
    let amount_sats = u64::try_from(output.value.0);
    let amount_sats = amount_sats.map_err(|error| ConversionError::new(OUTPUT, &error))?;
    Ok(bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(amount_sats),
        script_pubkey: output.script_pubkey.to_vec().into(),
    })
}

#[cfg(feature = "psbt")]
const PSBT: &str = "a PSBT";

#[cfg(feature = "psbt")]
impl TryFrom<&bitcoin::Psbt> for Psbt {
    type Error = ConversionError;

    fn try_from(psbt: &bitcoin::Psbt) -> Result<Psbt, ConversionError> {
        let read = Psbt::decode(&psbt.serialize());
        read.map_err(|error| ConversionError::new(PSBT, &error))
    }
}

/// The `bitcoin` crate reads version 0 only.
#[cfg(feature = "psbt")]
impl TryFrom<&Psbt> for bitcoin::Psbt {
    type Error = ConversionError;

    fn try_from(psbt: &Psbt) -> Result<bitcoin::Psbt, ConversionError> {
        let bytes = psbt.encode();
        let bytes = bytes.map_err(|error| ConversionError::new(PSBT, &error))?;
        let read = bitcoin::Psbt::deserialize(&bytes);
        read.map_err(|error| ConversionError::new(PSBT, &error))
    }
}

/// The script and the witness of an input.
#[cfg(feature = "psbt")]
impl From<&FinalScripts> for (bitcoin::ScriptBuf, bitcoin::Witness) {
    fn from(scripts: &FinalScripts) -> (bitcoin::ScriptBuf, bitcoin::Witness) {
        (
            scripts.script_sig.clone().into(),
            bitcoin::Witness::from_slice(&scripts.witness),
        )
    }
}
