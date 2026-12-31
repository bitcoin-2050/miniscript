// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Payments from descriptors made at random, which both crates look at.

#![allow(dead_code, reason = "each file of tests takes what it needs of it")]

#[path = "../../../tests/support/mod.rs"]
pub(crate) mod support;

use std::sync::Arc;

use bitcoin2050_miniscript::descriptor::{
    ChecksumRequirement, DerivedDescriptor, SigningKeys, parse,
};
use bitcoin2050_miniscript::keys::PrivateKey;
use bitcoin2050_miniscript::psbt::{Preimages, Psbt, PsbtVersion};
use bitcoin2050_miniscript::{Fragment, HashKind, Network, ScriptContext};
use bitcoin2050_primitives::{
    Hash256, OutPoint, SerializedAmount, Transaction, TransactionInput, TransactionOutput, Txid,
    Witness,
};
use miniscript::bitcoin;
use miniscript::bitcoin::hashes::{Hash, hash160, ripemd160, sha256};
use miniscript::{DefiniteDescriptorKey, Descriptor as TheirDescriptor, hash256};
use support::random::{self, Random};

pub(crate) type TheirPsbt = bitcoin::Psbt;

pub(crate) const KEY_COUNT: usize = 12;
pub(crate) const LOCK_TIMES: [u32; 6] = [0, 99, 100, 800_000, 500_000_001, 1_700_000_000];
pub(crate) const SEQUENCES: [u32; 8] = [
    0,
    1,
    144,
    4_194_305,
    4_194_449,
    0xffff_fffd,
    0xffff_fffe,
    0xffff_ffff,
];

pub(crate) fn case_count() -> usize {
    let asked = std::env::var("CASES").ok();
    asked.map_or(2_000, |count| count.parse().unwrap())
}

pub(crate) fn private_key(number: usize) -> PrivateKey {
    PrivateKey::from_bytes(&[u8::try_from(number + 1).unwrap(); 32], true).unwrap()
}

pub(crate) fn digits(bytes: &[u8]) -> String {
    bitcoin2050_primitives::hex::encode(bytes)
}

/// The text of a key, with a path that leads to it.
pub(crate) fn key_text(number: usize) -> String {
    let public_key = private_key(number).public_key().to_bytes();
    format!("[000000{number:02x}/48h/{number}]{}", digits(&public_key))
}

/// The secret number `number` of the expressions made at random, and its real hash.
pub(crate) fn real_hash(kind: HashKind, number: u8) -> (Vec<u8>, Vec<u8>) {
    let secret = vec![number + 0x40; 32];
    let hash = match kind {
        HashKind::Sha256 => sha256::Hash::hash(&secret).to_byte_array().to_vec(),
        HashKind::Hash256 => hash256::Hash::hash(&secret).to_byte_array().to_vec(),
        HashKind::Ripemd160 => ripemd160::Hash::hash(&secret).to_byte_array().to_vec(),
        HashKind::Hash160 => hash160::Hash::hash(&secret).to_byte_array().to_vec(),
    };
    (secret, hash)
}

pub(crate) const KINDS: [(Fragment, HashKind); 4] = [
    (Fragment::Sha256, HashKind::Sha256),
    (Fragment::Hash256, HashKind::Hash256),
    (Fragment::Ripemd160, HashKind::Ripemd160),
    (Fragment::Hash160, HashKind::Hash160),
];

/// A sane expression that both crates type alike, with real keys and real hashes.
pub(crate) fn script_text(random: &mut Random, context: ScriptContext) -> String {
    loop {
        let text = random::text(random, context);
        let Some(read) = support::read_unless_too_long(&text, context) else {
            continue;
        };
        let mut parts = read.expressions();
        let is_in_a_leaf = context == ScriptContext::Tapscript;
        let has_dup_if = parts.any(|part| part.fragment() == Fragment::DupIf);
        if read.check().is_err() || (is_in_a_leaf && has_dup_if) {
            continue;
        }
        let with_keys = read.map_keys(|key| {
            let name = support::name_of(key);
            key_text(name[1..].parse().unwrap())
        });
        let mut written = with_keys.to_string();
        for part in read.expressions().filter(|part| !part.hash().is_empty()) {
            let known = KINDS.iter().find(|known| known.0 == part.fragment());
            let (_, hash) = real_hash(known.unwrap().1, part.hash()[0]);
            written = written.replace(&digits(part.hash()), &digits(&hash));
        }
        return written;
    }
}

pub(crate) fn multi_text(random: &mut Random, name: &str, most: usize) -> String {
    let count = 1 + random.below(most);
    let threshold = 1 + random.below(count);
    let first = random.below(KEY_COUNT);
    let keys = (0..count).map(|place| format!(",{}", key_text((first + place) % KEY_COUNT)));
    format!("{name}({threshold}{})", keys.collect::<String>())
}

pub(crate) fn descriptor_text(random: &mut Random) -> String {
    let key = key_text(random.below(KEY_COUNT));
    let leaf = |dice: &mut Random| script_text(dice, ScriptContext::Tapscript);
    match random.below(16) {
        0 => format!("pk({key})"),
        1 => format!("pkh({key})"),
        2 => format!("wpkh({key})"),
        3 => format!("sh(wpkh({key}))"),
        4 => multi_text(random, "multi", 3),
        5 => format!("sh({})", multi_text(random, "sortedmulti", 5)),
        6 => format!("sh({})", script_text(random, ScriptContext::Legacy)),
        7 => format!("sh(wsh({}))", script_text(random, ScriptContext::WitnessV0)),
        8 => format!("wsh({})", multi_text(random, "sortedmulti", 9)),
        9 => format!("tr({key})"),
        10 => format!("tr({key},{})", leaf(random)),
        11 => format!("tr({key},{{{},{}}})", leaf(random), leaf(random)),
        12 => format!(
            "tr({key},{{{},{{{},{}}}}})",
            leaf(random),
            leaf(random),
            leaf(random)
        ),
        _ => format!("wsh({})", script_text(random, ScriptContext::WitnessV0)),
    }
}

/// A payment that both crates look at.
pub(crate) struct Payment {
    pub(crate) text: String,
    pub(crate) ours: DerivedDescriptor,
    pub(crate) theirs: TheirDescriptor<DefiniteDescriptorKey>,
    pub(crate) funding: Transaction,
    pub(crate) psbt: Psbt,
    pub(crate) signers: Vec<usize>,
    pub(crate) preimages: Preimages,
}

pub(crate) fn output(script: Vec<u8>, amount_sats: i64) -> TransactionOutput {
    TransactionOutput {
        value: SerializedAmount(amount_sats),
        script_pubkey: script.into(),
    }
}

impl Payment {
    /// One whose descriptor both crates accept.
    pub(crate) fn at_random(random: &mut Random) -> Payment {
        loop {
            let text = descriptor_text(random);
            let ours = parse(&text, Network::MAINNET, ChecksumRequirement::Optional);
            let theirs = text.parse::<TheirDescriptor<DefiniteDescriptorKey>>();
            if let (Ok(ours), Ok(theirs)) = (ours, theirs) {
                let ours = ours.descriptors[0].at(0).unwrap();
                assert_eq!(ours.script_pubkey(), theirs.script_pubkey().into_bytes());
                return Payment::paying_to(random, text, ours, theirs);
            }
        }
    }

    pub(crate) fn paying_to(
        random: &mut Random,
        text: String,
        ours: DerivedDescriptor,
        theirs: TheirDescriptor<DefiniteDescriptorKey>,
    ) -> Payment {
        let outputs = vec![output(vec![0x51], 7), output(ours.script_pubkey(), 100_000)];
        let first = OutPoint {
            txid: Txid::from_hash(Hash256::from_bytes([9; 32])),
            output_index: 1,
        };
        let funding = transaction(first, 0, outputs, 0);
        let previous_output = OutPoint {
            txid: funding.txid(),
            output_index: 1,
        };
        let sequence = SEQUENCES[random.below(SEQUENCES.len())];
        let lock_time = LOCK_TIMES[random.below(LOCK_TIMES.len())];
        let paid = vec![output(vec![0x51], 60_000), output(vec![0x52], 30_000)];
        let mut spending = transaction(previous_output, sequence, paid, lock_time);
        if random.below(8) == 0 {
            spending.version = 1;
        }
        let mut psbt = Psbt::from_transaction(&spending, PsbtVersion::Zero);
        psbt.inputs[0].previous_transaction = Some(Arc::new(funding.clone()));
        let generosity = 1 + random.below(4);
        let signers = (0..KEY_COUNT).filter(|_| random.below(4) < generosity);
        let signers = signers.collect();
        let mut preimages = Preimages::default();
        for (_, kind) in KINDS {
            for number in 1..=3 {
                if random.below(4) < generosity {
                    preimages.add(kind, &real_hash(kind, number).0);
                }
            }
        }
        Payment {
            text,
            ours,
            theirs,
            funding,
            psbt,
            signers,
            preimages,
        }
    }

    /// The PSBT, described by ours and signed by those who sign.
    pub(crate) fn signed(&self) -> Psbt {
        let mut psbt = self.psbt.clone();
        psbt.describe_input(0, &self.ours).unwrap();
        psbt.inputs[0].preimages = self.preimages.clone();
        let mut keys = SigningKeys::new();
        for number in &self.signers {
            keys.insert(private_key(*number));
        }
        psbt.sign(&keys).unwrap();
        psbt
    }

    pub(crate) fn spent_output(&self) -> bitcoin::TxOut {
        bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(100_000),
            script_pubkey: self.ours.script_pubkey().into(),
        }
    }
}

pub(crate) fn transaction(
    previous_output: OutPoint,
    sequence: u32,
    outputs: Vec<TransactionOutput>,
    lock_time: u32,
) -> Transaction {
    Transaction {
        version: 2,
        inputs: vec![TransactionInput {
            previous_output,
            script_sig: Vec::new(),
            sequence,
            witness: Witness::default(),
        }],
        outputs,
        lock_time,
    }
}

pub(crate) fn to_theirs(psbt: &Psbt) -> TheirPsbt {
    TheirPsbt::deserialize(&psbt.encode().unwrap()).unwrap()
}

pub(crate) fn to_ours(psbt: &TheirPsbt) -> Psbt {
    Psbt::decode(&psbt.serialize()).unwrap()
}

pub(crate) fn for_each_payment(seed: u64, mut case: impl FnMut(&Payment, &mut Random)) {
    let mut random = Random::new(seed);
    for _ in 0..case_count() {
        let payment = Payment::at_random(&mut random);
        case(&payment, &mut random);
    }
}
