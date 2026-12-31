// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! An output of three keys, two of which sign: what it will weigh, and its witness once the signatures are there.

use std::collections::BTreeMap;
use std::error::Error;

use bitcoin2050_miniscript::descriptor::{ChecksumRequirement, parse};
use bitcoin2050_miniscript::{FinalScripts, Network};
use bitcoin2050_primitives::hex;

pub(crate) const KEYS: [&str; 3] = [
    "020202020202020202020202020202020202020202020202020202020202020202",
    "020102030405060708010203040506070801020304050607080000000000000000",
    "030102030405060708010203040506070801020304050607080000000000000000",
];

/// The most weight units that spending the output adds, and what spends it with one signature, two and three.
type WeightAndWitnesses = (usize, Vec<Option<FinalScripts>>);

/// Nothing spends it with one signature, and the same with two and with three.
pub(crate) fn weight_and_witnesses() -> Result<WeightAndWitnesses, Box<dyn Error>> {
    let text = format!("wsh(multi(2,{}))", KEYS.join(","));
    let wallet = parse(&text, Network::MAINNET, ChecksumRequirement::Optional)?;
    let output = wallet.descriptors.first().ok_or("no descriptor")?.at(0)?;
    let weight = output.costs().ok_or("nobody can spend it")?.added_weight();

    // A signature of 71 bytes and its type: what is in it is not looked at here.
    let signature = [&[0x30][..], &[7; 70], &[1]].concat();
    let mut signatures: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    let mut witnesses = Vec::new();
    for signer in [1, 2, 0] {
        let key = KEYS.get(signer).ok_or("no such signer")?;
        signatures.insert(hex::decode(key)?, signature.clone());
        witnesses.push(output.satisfy(&signatures).ok());
    }
    Ok((weight, witnesses))
}

fn main() -> Result<(), Box<dyn Error>> {
    let (weight, witnesses) = weight_and_witnesses()?;
    println!("spending it adds {weight} weight units at most");
    for (place, witness) in witnesses.iter().enumerate() {
        let elements = witness.as_ref().map(|scripts| scripts.witness.len());
        println!("{} signatures: {elements:?} elements", place + 1);
    }
    Ok(())
}
