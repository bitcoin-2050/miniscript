// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Partially signed transactions: a transaction, and beside it what each signer needs and gives (BIP174, version 2 of BIP370, taproot of BIP371,
//! the fields of BIP373 for keys that several have).
//!
//! A PSBT goes from one program to another. Each of these roles is a function here:
//!
//! - it is made from a transaction, by [`Psbt::from_transaction`], or read, by [`Psbt::from_base64`] and [`Psbt::decode`];
//! - what is known of its inputs and outputs is told to the signers, by [`Psbt::describe_input`] and [`Psbt::describe_output`];
//! - it is signed, by [`Psbt::sign`], or by a device that is given the hash of [`Psbt::message`]; keys that several have together are signed for by
//!   each of them, by [`Psbt::sign_with_others`];
//! - what several signers did is brought together, by [`Psbt::combine`];
//! - its final scripts are made, by [`Psbt::finish`], and the transaction taken out of it, by [`Psbt::extract`].
//!
//! What is read comes from anyone: each length is checked before it is trusted, no function calls itself, and what the scripts ask for has a limit for
//! the whole payment.

mod combine;
mod decode;
mod describe;
mod encode;
mod finish;
pub mod musig;
mod named_keys;
mod records;
mod satisfier;
mod sign;
mod signing_pair;
mod small_set;
mod unsigned;
mod unsigned_transaction;
mod work;

pub use combine::{DifferentTransactions, SpentTwice};
pub use decode::PsbtDecodeError;
pub use describe::DescribeError;
pub use finish::{FinishError, InputError};
pub use satisfier::InputSatisfier;
pub use small_set::SmallSet;
pub use unsigned_transaction::{MessageError, MessageToSign, UnsignedTransaction};

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;

use bitcoin2050_primitives::{
    OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid, Witness,
};

use crate::HashKind;
use crate::descriptor::KeyOrigin;
use crate::hashes::{double_sha256, hash160, ripemd160, sha256};
use crate::locks::FIRST_LOCK_IN_TIME;
use crate::sighash::SighashType;

/// The sequence of an input that says none (BIP370).
const FINAL_SEQUENCE: u32 = u32::MAX;
/// The version of a transaction whose sequences are locks (BIP68).
const NEW_TRANSACTION_VERSION: i32 = 2;
/// From this number on, a lock time is a time and not a height (`LOCKTIME_THRESHOLD`).
pub const LOCK_TIME_THRESHOLD: u32 = FIRST_LOCK_IN_TIME;

/// The versions of the format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PsbtVersion {
    /// BIP174: the unsigned transaction whole.
    Zero,
    /// BIP370: the transaction in pieces, which may still be added to.
    Two,
}

impl PsbtVersion {
    /// Its number.
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            PsbtVersion::Zero => 0,
            PsbtVersion::Two => 2,
        }
    }

    /// The version numbered `number`, `None` for one that does not exist.
    #[must_use]
    pub const fn from_number(number: i64) -> Option<PsbtVersion> {
        match number {
            0 => Some(PsbtVersion::Zero),
            2 => Some(PsbtVersion::Two),
            _ => None,
        }
    }
}

/// An extended public key: 4 bytes of version, then the 74 of BIP32.
pub const EXTENDED_KEY_BYTES: usize = 78;

/// The signatures that an input has before it is final, by their keys. They are written in the order of the hashes of the keys, as the network's
/// software writes them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartialSignatures(BTreeMap<[u8; 20], (Vec<u8>, Vec<u8>)>);

impl PartialSignatures {
    /// Adds a signature, its type included; the first one of a key is kept.
    pub fn insert(&mut self, key: Vec<u8>, signature: Vec<u8>) {
        let key_hash = hash160(&key);
        self.0.entry(key_hash).or_insert((key, signature));
    }

    /// The signature of `key`.
    #[must_use]
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.of_hash(&hash160(key))
            .map(|(_key, signature)| signature)
    }

    /// Whether these very bytes signed. A key that only has the hash of one that signed has not: nothing was said of its bytes.
    fn has_key(&self, key: &[u8]) -> bool {
        self.of_hash(&hash160(key))
            .is_some_and(|(signer, _signature)| signer == key)
    }

    /// The key that has this hash, and its signature.
    #[must_use]
    pub fn of_hash(&self, key_hash: &[u8; 20]) -> Option<(&[u8], &[u8])> {
        let (key, signature) = self.0.get(key_hash)?;
        Some((key, signature))
    }

    /// The keys and their signatures.
    pub fn iter(&self) -> impl Iterator<Item = (&[u8], &[u8])> {
        self.0
            .values()
            .map(|(key, signature)| (key.as_slice(), signature.as_slice()))
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there is none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Forgets them all.
    pub fn clear(&mut self) {
        self.0.clear();
    }

    fn extend(&mut self, others: &PartialSignatures) {
        for (key_hash, signature) in &others.0 {
            self.0.entry(*key_hash).or_insert_with(|| signature.clone());
        }
    }
}

/// What a program keeps under its own name: the name, the kind it gives, the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProprietaryField {
    /// Its name.
    pub identifier: Vec<u8>,
    /// The kind that the program gives.
    pub subtype: u64,
    /// The value.
    pub value: Vec<u8>,
}

/// The proprietary fields, by whole key.
pub type ProprietaryFields = BTreeMap<Vec<u8>, ProprietaryField>;
/// The fields of no known kind, by whole key: kept and passed on.
pub type UnknownFields = BTreeMap<Vec<u8>, Vec<u8>>;
/// Where each public key comes from.
pub type KeyPaths = BTreeMap<Vec<u8>, KeyOrigin>;
/// For each x-only key, the leaves it signs in, and where it comes from.
pub type TaprootKeyPaths = BTreeMap<[u8; 32], (SmallSet<[u8; 32]>, KeyOrigin)>;
/// The participants of each aggregate key.
pub type MusigParticipants = BTreeMap<[u8; 33], Vec<[u8; 33]>>;
/// An aggregate key and the leaf it signs in, zeros for the key path.
pub type MusigSession = ([u8; 33], [u8; 32]);
/// The leaf of a signature that is in none.
pub const NO_LEAF: [u8; 32] = [0; 32];

/// A control block, the shortest first: the one a spend costs least with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlBlock(pub Vec<u8>);

impl PartialOrd for ControlBlock {
    fn partial_cmp(&self, other: &ControlBlock) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for ControlBlock {
    fn cmp(&self, other: &ControlBlock) -> core::cmp::Ordering {
        (self.0.len(), &self.0).cmp(&(other.0.len(), &other.0))
    }
}

/// The control blocks of each leaf, by its script and its version.
pub type TaprootLeafScripts = BTreeMap<(Vec<u8>, u8), SmallSet<ControlBlock>>;

/// A leaf of a taproot tree, depth first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeLeaf {
    /// How many branches are above it.
    pub depth: u8,
    /// Its version: 0xc0 for a script of today.
    pub leaf_version: u8,
    /// Its script.
    pub script: Vec<u8>,
}

/// The secrets that are known, by their hashes: [`Preimages::add`] works out the hash.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Preimages {
    /// By RIPEMD-160.
    pub ripemd160: BTreeMap<Vec<u8>, Vec<u8>>,
    /// By SHA-256.
    pub sha256: BTreeMap<Vec<u8>, Vec<u8>>,
    /// By the RIPEMD-160 of the SHA-256.
    pub hash160: BTreeMap<Vec<u8>, Vec<u8>>,
    /// By SHA-256 twice.
    pub hash256: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl Preimages {
    /// Adds a secret that a script asks for by a hash of this kind.
    pub fn add(&mut self, kind: HashKind, preimage: &[u8]) {
        let hash = match kind {
            HashKind::Sha256 => sha256(preimage).to_vec(),
            HashKind::Hash256 => double_sha256(preimage).to_vec(),
            HashKind::Ripemd160 => ripemd160(preimage).to_vec(),
            HashKind::Hash160 => hash160(preimage).to_vec(),
        };
        let known = match kind {
            HashKind::Sha256 => &mut self.sha256,
            HashKind::Hash256 => &mut self.hash256,
            HashKind::Ripemd160 => &mut self.ripemd160,
            HashKind::Hash160 => &mut self.hash160,
        };
        known.insert(hash, preimage.to_vec());
    }

    /// The secret that has this hash.
    #[must_use]
    pub fn get(&self, kind: HashKind, hash: &[u8]) -> Option<&[u8]> {
        let known = match kind {
            HashKind::Sha256 => &self.sha256,
            HashKind::Hash256 => &self.hash256,
            HashKind::Ripemd160 => &self.ripemd160,
            HashKind::Hash160 => &self.hash160,
        };
        known.get(hash).map(Vec::as_slice)
    }
}

/// One input and what its signers know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtInput {
    /// The output that it spends.
    pub previous_output: OutPoint,
    /// How long it waits (BIP68); the last number there is when nothing is said.
    pub sequence: Option<u32>,
    /// The earliest time this input asks for.
    pub required_time: Option<u32>,
    /// The earliest height this input asks for.
    pub required_height: Option<u32>,
    /// The whole transaction that holds the coin spent, always the one that `previous_output` names: it was compared when it was read or found.
    pub previous_transaction: Option<Arc<Transaction>>,
    /// The coin spent, alone.
    pub witness_utxo: Option<TransactionOutput>,
    /// The signatures from before taproot.
    pub partial_signatures: PartialSignatures,
    /// What the signatures must cover; everything when nothing is said.
    pub sighash_type: Option<SighashType>,
    /// The script behind a P2SH output, empty when it is not known.
    pub redeem_script: Vec<u8>,
    /// The script behind a P2WSH output, empty when it is not known.
    pub witness_script: Vec<u8>,
    /// The keys, and where they come from.
    pub key_paths: KeyPaths,
    /// The secrets that are known.
    pub preimages: Preimages,
    /// The script of the input, once it is final.
    pub final_script_sig: Vec<u8>,
    /// Its witness, once it is final: one block of memory, as a transaction keeps it.
    pub final_witness: Witness,
    /// The signature by the key of a taproot output, empty when there is none.
    pub taproot_key_signature: Vec<u8>,
    /// The signatures in a leaf, by key and leaf hash.
    pub taproot_script_signatures: BTreeMap<([u8; 32], [u8; 32]), Vec<u8>>,
    /// The leaves that are known, and where they are in the tree.
    pub taproot_leaf_scripts: TaprootLeafScripts,
    /// The keys of a taproot output, where they come from and the leaves that they sign in.
    pub taproot_key_paths: TaprootKeyPaths,
    /// The key before the tree is put in it.
    pub taproot_internal_key: Option<[u8; 32]>,
    /// The root of the tree.
    pub taproot_merkle_root: Option<[u8; 32]>,
    /// Who makes together the keys that several have.
    pub musig_participants: MusigParticipants,
    /// What each of them gave first (BIP373).
    pub musig_public_nonces: BTreeMap<MusigSession, BTreeMap<[u8; 33], Vec<u8>>>,
    /// What each of them signed then.
    pub musig_partial_signatures: BTreeMap<MusigSession, BTreeMap<[u8; 33], [u8; 32]>>,
    /// The programs' own fields.
    pub proprietary: ProprietaryFields,
    /// The fields that nothing here knows.
    pub unknown: UnknownFields,
}

impl PsbtInput {
    /// An input that spends `previous_output`, nothing else known.
    #[must_use]
    pub fn new(previous_output: OutPoint, sequence: Option<u32>) -> PsbtInput {
        PsbtInput {
            previous_output,
            sequence,
            required_time: None,
            required_height: None,
            previous_transaction: None,
            witness_utxo: None,
            partial_signatures: PartialSignatures::default(),
            sighash_type: None,
            redeem_script: Vec::new(),
            witness_script: Vec::new(),
            key_paths: KeyPaths::new(),
            preimages: Preimages::default(),
            final_script_sig: Vec::new(),
            final_witness: Witness::default(),
            taproot_key_signature: Vec::new(),
            taproot_script_signatures: BTreeMap::new(),
            taproot_leaf_scripts: TaprootLeafScripts::new(),
            taproot_key_paths: TaprootKeyPaths::new(),
            taproot_internal_key: None,
            taproot_merkle_root: None,
            musig_participants: MusigParticipants::new(),
            musig_public_nonces: BTreeMap::new(),
            musig_partial_signatures: BTreeMap::new(),
            proprietary: ProprietaryFields::new(),
            unknown: UnknownFields::new(),
        }
    }

    /// Whether its final scripts are there. They are not verified here.
    #[must_use]
    pub fn is_final(&self) -> bool {
        !self.final_script_sig.is_empty() || !self.final_witness.is_empty()
    }

    /// The sequence that it has in the transaction: the last number there is when it says none (BIP370).
    #[must_use]
    pub fn sequence_number(&self) -> u32 {
        self.sequence.unwrap_or(FINAL_SEQUENCE)
    }

    /// The coin it spends: from the whole transaction, or alone.
    #[must_use]
    pub fn spent_output(&self) -> Option<&TransactionOutput> {
        let Some(transaction) = &self.previous_transaction else {
            return self.witness_utxo.as_ref();
        };
        let index = usize::try_from(self.previous_output.output_index).ok()?;
        transaction.outputs.get(index)
    }
}

/// One output and what lets its owner recognize it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsbtOutput {
    /// What it pays.
    pub amount_sats: i64,
    /// The output script.
    pub script_pubkey: Vec<u8>,
    /// The script behind a P2SH output, empty when it is not known.
    pub redeem_script: Vec<u8>,
    /// The script behind a P2WSH output, empty when it is not known.
    pub witness_script: Vec<u8>,
    /// The keys, and where they come from.
    pub key_paths: KeyPaths,
    /// The key before the tree is put in it.
    pub taproot_internal_key: Option<[u8; 32]>,
    /// The leaves of its tree, depth first; none when it is not known.
    pub taproot_tree: Vec<TreeLeaf>,
    /// The keys of a taproot output, where they come from and the leaves that they sign in.
    pub taproot_key_paths: TaprootKeyPaths,
    /// Who makes together the keys that several have.
    pub musig_participants: MusigParticipants,
    /// The programs' own fields.
    pub proprietary: ProprietaryFields,
    /// The fields that nothing here knows.
    pub unknown: UnknownFields,
}

impl PsbtOutput {
    /// An output that pays `amount_sats` to `script_pubkey`, nothing else known.
    #[must_use]
    pub fn new(amount_sats: i64, script_pubkey: Vec<u8>) -> PsbtOutput {
        PsbtOutput {
            amount_sats,
            script_pubkey,
            redeem_script: Vec::new(),
            witness_script: Vec::new(),
            key_paths: KeyPaths::new(),
            taproot_internal_key: None,
            taproot_tree: Vec::new(),
            taproot_key_paths: TaprootKeyPaths::new(),
            musig_participants: MusigParticipants::new(),
            proprietary: ProprietaryFields::new(),
            unknown: UnknownFields::new(),
        }
    }
}

/// An extended public key of the signers, as serialized: 4 bytes of version, then the key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GlobalKey {
    /// The bytes of the key.
    pub serialized: [u8; EXTENDED_KEY_BYTES],
    /// Where it comes from.
    pub origin: KeyOrigin,
}

/// Which parts of the transaction may still change (BIP370, `PSBT_GLOBAL_TX_MODIFIABLE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ModifiableFlags(pub u8);

impl ModifiableFlags {
    /// Inputs may be added.
    pub const INPUTS: u8 = 1 << 0;
    /// Outputs may be added.
    pub const OUTPUTS: u8 = 1 << 1;
    /// A signature covers one output alone, at its own position.
    pub const HAS_SIGHASH_SINGLE: u8 = 1 << 2;

    /// Whether this flag is set.
    #[must_use]
    pub const fn has(self, flag: u8) -> bool {
        self.0 & flag != 0
    }
}

/// A partially signed transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Psbt {
    /// Which of the two formats it is written in.
    pub version: PsbtVersion,
    /// The version of the transaction.
    pub transaction_version: i32,
    /// The lock time when no input asks for one.
    pub fallback_lock_time: Option<u32>,
    /// What may still be added, in version 2.
    pub modifiable: Option<ModifiableFlags>,
    /// The signers' extended keys, in the order they are written.
    pub global_keys: Vec<GlobalKey>,
    /// The inputs.
    pub inputs: Vec<PsbtInput>,
    /// The outputs.
    pub outputs: Vec<PsbtOutput>,
    /// The programs' own fields.
    pub proprietary: ProprietaryFields,
    /// The fields that nothing here knows.
    pub unknown: UnknownFields,
}

/// The inputs ask for lock times that no transaction can satisfy together: a height for one, a
/// time for another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConflictingLockTimes;

impl fmt::Display for ConflictingLockTimes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(
            "the inputs ask for a height and for a time, and a transaction waits for one of them",
        )
    }
}

impl core::error::Error for ConflictingLockTimes {}

impl Psbt {
    /// A payment without any input or output yet, in a transaction of version 2: they are added to [`Psbt::inputs`] and [`Psbt::outputs`].
    #[must_use]
    pub fn new(version: PsbtVersion, lock_time: u32) -> Psbt {
        Psbt {
            version,
            transaction_version: NEW_TRANSACTION_VERSION,
            fallback_lock_time: Some(lock_time),
            modifiable: None,
            global_keys: Vec::new(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            proprietary: ProprietaryFields::new(),
            unknown: UnknownFields::new(),
        }
    }

    /// `transaction`, its signatures left out, as a new PSBT.
    #[must_use]
    pub fn from_transaction(transaction: &Transaction, version: PsbtVersion) -> Psbt {
        let inputs = transaction
            .inputs
            .iter()
            .map(|input| PsbtInput::new(input.previous_output, Some(input.sequence)));
        let outputs = transaction
            .outputs
            .iter()
            .map(|output| PsbtOutput::new(output.value.0, output.script_pubkey.to_vec()));
        Psbt {
            version,
            transaction_version: transaction.version,
            fallback_lock_time: Some(transaction.lock_time),
            modifiable: None,
            global_keys: Vec::new(),
            inputs: inputs.collect(),
            outputs: outputs.collect(),
            proprietary: ProprietaryFields::new(),
            unknown: UnknownFields::new(),
        }
    }

    /// The lock time (BIP370): the latest the inputs ask for, a height rather than a time when
    /// either would do, else the fallback.
    ///
    /// # Errors
    ///
    /// [`ConflictingLockTimes`].
    pub fn lock_time(&self) -> Result<u32, ConflictingLockTimes> {
        let fallback = self.fallback_lock_time.unwrap_or(0);
        if self.version == PsbtVersion::Zero {
            return Ok(fallback);
        }
        let mut latest_time = Some(0_u32);
        let mut latest_height = Some(0_u32);
        for input in &self.inputs {
            if input.required_time.is_none() && input.required_height.is_none() {
                continue;
            }
            latest_time = later(latest_time, input.required_time);
            latest_height = later(latest_height, input.required_height);
        }
        match (latest_height, latest_time) {
            (None, None) => Err(ConflictingLockTimes),
            (Some(height), _) if height > 0 => Ok(height),
            (_, Some(time)) if time > 0 => Ok(time),
            (_, _) => Ok(fallback),
        }
    }

    /// The transaction to sign, without a signature.
    ///
    /// # Errors
    ///
    /// [`ConflictingLockTimes`].
    pub fn unsigned_transaction(&self) -> Result<Transaction, ConflictingLockTimes> {
        let inputs = self.inputs.iter().map(|input| TransactionInput {
            previous_output: input.previous_output,
            script_sig: Vec::new(),
            sequence: input.sequence_number(),
            witness: Witness::default(),
        });
        let outputs = self.outputs.iter().map(|output| TransactionOutput {
            value: SerializedAmount(output.amount_sats),
            script_pubkey: output.script_pubkey.clone().into(),
        });
        Ok(Transaction {
            version: self.transaction_version,
            inputs: inputs.collect(),
            outputs: outputs.collect(),
            lock_time: self.lock_time()?,
        })
    }

    /// What tells two PSBTs of one transaction (BIP370): its txid, the sequences left out in
    /// version 2, where they may differ.
    ///
    /// # Errors
    ///
    /// [`ConflictingLockTimes`].
    pub fn unique_id(&self) -> Result<Txid, ConflictingLockTimes> {
        let mut transaction = self.unsigned_transaction()?;
        if self.version == PsbtVersion::Two {
            for input in &mut transaction.inputs {
                input.sequence = 0;
            }
        }
        Ok(transaction.txid())
    }
}

/// The later of a lock kept so far and the one an input asks for; `None` once an input that asks
/// for one asks for none of this kind.
fn later(kept: Option<u32>, asked: Option<u32>) -> Option<u32> {
    match (kept, asked) {
        (Some(kept), Some(asked)) => Some(kept.max(asked)),
        (Some(_) | None, None) | (None, Some(_)) => None,
    }
}

#[cfg(test)]
mod stranger_payments;
#[cfg(test)]
mod stranger_tests;
#[cfg(test)]
mod tests;
