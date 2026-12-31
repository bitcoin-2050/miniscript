// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Payments that a stranger writes, for the tests: every leaf, key and signature in them is what the stranger wants.

#![cfg_attr(
    not(feature = "std"),
    allow(dead_code, reason = "some are for wallets that sign with others")
)]

use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};
use secp256k1::PublicKey;
use secp256k1::musig::KeyAggCache;

use super::{ControlBlock, Psbt, PsbtVersion, SmallSet};
use crate::descriptor::KeyOrigin;
use crate::descriptor::taproot::{TAPSCRIPT_LEAF_VERSION, leaf_hash};
use crate::keys::PrivateKey;
use crate::keys::path::KeyPath;

pub(super) const OP_EQUAL: u8 = 0x87;
pub(super) const OP_ADD: u8 = 0x93;
pub(super) const OP_SWAP: u8 = 0x7c;
pub(super) const OP_CHECKSIG: u8 = 0xac;
pub(super) const OP_CHECKSIGVERIFY: u8 = 0xad;
/// A key of nobody, on the curve.
pub(super) const OUTPUT_KEY: [u8; 32] = [
    0x79, 0xbe, 0x66, 0x7e, 0xf9, 0xdc, 0xbb, 0xac, 0x55, 0xa0, 0x62, 0x95, 0xce, 0x87, 0x0b, 0x07,
    0x02, 0x9b, 0xfc, 0xdb, 0x2d, 0xce, 0x28, 0xd9, 0x59, 0xf2, 0x81, 0x5b, 0x16, 0xf8, 0x17, 0x98,
];

pub(super) fn push(leaf: &mut Vec<u8>, data: &[u8]) {
    leaf.push(u8::try_from(data.len()).unwrap());
    leaf.extend_from_slice(data);
}

/// A number from 128 to 32,767.
pub(super) fn push_number(leaf: &mut Vec<u8>, number: u16) {
    push(leaf, &number.to_le_bytes());
}

/// The script of the taproot output of `output_key`.
pub(super) fn pay_to(output_key: &[u8; 32]) -> Vec<u8> {
    [&[0x51, 0x20][..], output_key].concat()
}

/// A payment of one taproot output, which each of `leaves` may spend.
pub(super) fn payment_with_leaves(leaves: &[Vec<u8>]) -> Psbt {
    let transaction = Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output: OutPoint {
                txid: Txid::from_hash(Hash256::from_bytes([1; 32])),
                output_index: 0,
            },
            script_sig: Vec::new(),
            sequence: 0xffff_fffd,
            witness: Witness::default(),
        }],
        outputs: vec![TransactionOutput {
            value: SerializedAmount(90_000),
            script_pubkey: pay_to(&OUTPUT_KEY).into(),
        }],
        lock_time: 0,
    };
    let mut psbt = Psbt::from_transaction(&transaction, PsbtVersion::Two);
    psbt.inputs[0].witness_utxo = Some(TransactionOutput {
        value: SerializedAmount(100_000),
        script_pubkey: pay_to(&OUTPUT_KEY).into(),
    });
    for leaf in leaves {
        add_leaf(&mut psbt, leaf);
    }
    psbt
}

/// Each leaf at a place of its own in the tree.
pub(super) fn add_leaf(psbt: &mut Psbt, leaf: &[u8]) {
    let sibling = leaf_hash(TAPSCRIPT_LEAF_VERSION, leaf);
    let control_block = [&[TAPSCRIPT_LEAF_VERSION][..], &OUTPUT_KEY, &sibling].concat();
    let place = (leaf.to_vec(), TAPSCRIPT_LEAF_VERSION);
    let leaves = &mut psbt.inputs[0].taproot_leaf_scripts;
    leaves
        .entry(place)
        .or_default()
        .insert(ControlBlock(control_block));
}

/// 32 bytes that are the key of nobody.
pub(super) fn invented_key(number: u16) -> [u8; 32] {
    let mut key = [1; 32];
    key[..2].copy_from_slice(&number.to_le_bytes());
    key
}

pub(super) fn private_key(number: u32) -> PrivateKey {
    let mut secret = [0x42; 32];
    secret[..4].copy_from_slice(&number.to_be_bytes());
    PrivateKey::from_bytes(&secret, true).unwrap()
}

pub(super) fn public_key(number: u32) -> PublicKey {
    *private_key(number).public_key().inner()
}

pub(super) fn x_only(key: &PublicKey) -> [u8; 32] {
    key.x_only_public_key().0.to_byte_array()
}

pub(super) fn aggregate_of(participants: &[PublicKey]) -> PublicKey {
    let references: Vec<&PublicKey> = participants.iter().collect();
    KeyAggCache::new(&references).agg_pk_full()
}

/// Tells where `key` comes from: `path` from the key that has this fingerprint.
pub(super) fn tell_way(psbt: &mut Psbt, key: [u8; 32], fingerprint: [u8; 4], path: KeyPath) {
    let named = (SmallSet::new(), KeyOrigin { fingerprint, path });
    psbt.inputs[0].taproot_key_paths.insert(key, named);
}

/// Names `participants` as those who make their common key together, and asks for it in `leaf_count` leaves, each with another key.
pub(super) fn ask_together(psbt: &mut Psbt, participants: &[PublicKey], leaf_count: u16) {
    let common_key = aggregate_of(participants);
    let told = participants.iter().map(PublicKey::serialize).collect();
    let input = &mut psbt.inputs[0];
    input
        .musig_participants
        .insert(common_key.serialize(), told);
    for number in 0..leaf_count {
        let mut leaf = Vec::new();
        push(&mut leaf, &invented_key(number));
        leaf.push(OP_CHECKSIGVERIFY);
        push(&mut leaf, &x_only(&common_key));
        leaf.push(OP_CHECKSIG);
        add_leaf(psbt, &leaf);
    }
}
