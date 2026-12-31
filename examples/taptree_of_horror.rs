// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Twelve people, a hundred keys, two secrets and four dates in one policy: its tree has ten leaves, and a spending shows one of them.

use std::error::Error;

use bitcoin2050_miniscript::descriptor::{
    ChecksumRequirement, OutputDescriptor, SigningKeys, parse,
};
use bitcoin2050_miniscript::policy::Policy;
use bitcoin2050_miniscript::psbt::{Psbt, PsbtInput, PsbtOutput, PsbtVersion};
use bitcoin2050_miniscript::{HashKind, Network};
use bitcoin2050_primitives::{
    OutPoint, SerializedAmount, Transaction, TransactionEncoding, TransactionOutput, hex,
};

const NORMAL: &str = "86'/1'/0'/0";
const UNHARDENED: &str = "86/1/0/0";
const WEIRD: &str = "69'/420'/999999999'/8008135'";

/// The one who can spend alone.
const INTERNAL: &str = "tprv8ZgxMBicQKsPfBJTWzMTQfRzcE3HCNKg6TUBpGBfigcFbqTXNBw6SuGPqBpD6D9pjLLASwq8bE7oZXCtMFPDKRizLy14xNqw4uz1zwrfo2c/86'/1'/0'/0/*";
/// Each of the others by a letter, with a private key and the path under which nine more are derived.
const PEOPLE: [(char, &str, &str); 12] = [
    (
        'a',
        "tprv8ZgxMBicQKsPeZjVFDhZR5wjfCvFNev9qKGPDPC77p5cAEgEMUCR8Cecaf8pYfY7NTz8QcjVnP8uR8NedPz8o7iG7qWgnFMyQy9BAhMVZgb",
        NORMAL,
    ),
    (
        'b',
        "tprv8ZgxMBicQKsPeHy2kPPVzYpbUqwTVBjSthMJUcGyqUiXk8eZTQ6xrJKEmdX8NYJKLLGCHGjuByqz2ahJXp52E8zCUV7njziJzwN7V7zfrKZ",
        NORMAL,
    ),
    (
        'c',
        "tprv8ZgxMBicQKsPdYaiWLUQCprj7Ej9Ka5GEq6giWHgTnbJvdLWnSuYnsF5sonVh6iy2HzvfkfxRDAmWEXNo3SJWTHCXM6XuxVZvqxtEyjdC29",
        NORMAL,
    ),
    (
        'd',
        "tprv8ZgxMBicQKsPfCRUoMSWthoE8aJKr7De5YkxS1y55PuiSoi5ACyYUbas8Kv4vVtDzhKnBgY7cVSuogg2QLqtFcSZVv4ZTeBEzkzSnF9cSUT",
        WEIRD,
    ),
    (
        'e',
        "tprv8ZgxMBicQKsPdYD5umCPZeh6tMqKfQATctqJbycgJ5N1rrJ15cHMgxds5iYENHZHmkMiXccAqUFx2k3ZNwU9qxPMjrKvTbCtgLFxk7mjMWD",
        NORMAL,
    ),
    (
        'f',
        "tprv8ZgxMBicQKsPemyPyxqZ85T1UjpToCbLQ7uSn4JpbtwMBCodjvrLbgjBZeGgT4tMHdHCqyieDwCNzE7RrtRMVCQjPKQbGJzrg5vfn4eT7og",
        NORMAL,
    ),
    (
        'h',
        "tprv8ZgxMBicQKsPefp99xLkwnQbU9LEEb8v4Aig3o4hwnjbaYotixkbJv3Ssmog68ptHij2LgExefNU96DYJKtFbDazTr1jm48twYhQLG775qw",
        NORMAL,
    ),
    (
        'i',
        "tprv8ZgxMBicQKsPfGsuwfAdg3xPP452wreLk7ZEgusb8zdMqh1fyKGKnzFbxyxeHY3qhg8ESDRp5F6RgWiQGcvkmLyERcMys5V8DuT4gvxMDmS",
        UNHARDENED,
    ),
    (
        'j',
        "tprv8ZgxMBicQKsPcz4VcN87e2e9k1LHDBLLajbVSAKAedpm1qakjtRT5xrdnmsQARWAfwg3REr6sNd5YHeWuWkHVvyey3rYmq9xYorMvwY3XAB",
        NORMAL,
    ),
    (
        'l',
        "tprv8ZgxMBicQKsPcycCJ2v7B1utZrhWJNdQTBm7m9eR6iX1D9a9YvjbCNeT6dTEdMh4JziVCHD4YHQ7AXkZNMLfaBVf3CCiVWQLxwdU2SnrPcT",
        NORMAL,
    ),
    (
        's',
        "tprv8ZgxMBicQKsPetPYYt5GUtNmQPChghNDBLbgJXz3cTZopeDrxHMendLpujaBHMPX3dXLZcv2NkgAvxMeuf1jWBU3iYxdeJAhktdeM9cKcYF",
        NORMAL,
    ),
    (
        'x',
        "tprv8ZgxMBicQKsPdf55kYg8pVPrUaW3VLZyt8XwxwrvSPkpskxDah1mAWypsTTZJeomWPrGf4e5RyT4zVzENHrwAsXxJP2EPYbfrYLRVFC1rLb",
        NORMAL,
    ),
];

/// `a0` is the first key of the one whose letter is `a`.
pub(crate) const POLICY: &str = "or(pk(internal),or(and(thresh(10,pk(a0),pk(b0),pk(c0),pk(d0),pk(e0),pk(f0),pk(h0),pk(\
    i0),pk(j0),pk(l0)),thresh(3,sha256(\
    2db9cdb5e102541f19b455fa798e0cb009f5faa6358b9d3507858caf797bca41),ripemd160(\
    8d60757ec290d055be92da400cff617b0423cb14),after(1729692000))),or(or(and(thresh(8,pk(a1),\
    pk(b1),pk(c1),pk(e1),pk(f1),pk(h1),pk(i1),pk(j1),pk(l1)),thresh(3,pk(d1),sha256(\
    2db9cdb5e102541f19b455fa798e0cb009f5faa6358b9d3507858caf797bca41),after(1729819800))),\
    and(thresh(4,pk(a2),pk(b2),pk(c2),pk(e2),pk(f2),pk(h2),pk(i2),pk(l2)),and(thresh(4,pk(\
    d2),pk(j2),ripemd160(8d60757ec290d055be92da400cff617b0423cb14),after(1729819800)),or(pk(\
    s2),pk(x2))))),or(or(or(and(thresh(6,pk(a3),pk(b3),pk(c3),pk(e3),pk(f3),pk(h3),pk(i3),\
    pk(l3)),thresh(4,pk(d3),pk(j3),sha256(\
    2db9cdb5e102541f19b455fa798e0cb009f5faa6358b9d3507858caf797bca41),after(1729877400))),\
    thresh(14,pk(a8),pk(b8),pk(c8),pk(d8),pk(e8),pk(f8),pk(h8),pk(i8),pk(j8),pk(l8),pk(s8),\
    pk(x8),sha256(2db9cdb5e102541f19b455fa798e0cb009f5faa6358b9d3507858caf797bca41),\
    ripemd160(8d60757ec290d055be92da400cff617b0423cb14))),or(and(thresh(9,pk(a4),pk(b4),pk(\
    c4),pk(d4),pk(e4),pk(f4),pk(h4),pk(i4),pk(j4),pk(l4),pk(s4),pk(x4)),thresh(2,sha256(\
    2db9cdb5e102541f19b455fa798e0cb009f5faa6358b9d3507858caf797bca41),after(1729942200))),\
    and(thresh(10,pk(a5),pk(b5),pk(c5),pk(d5),pk(e5),pk(f5),pk(h5),pk(i5),pk(j5),pk(l5),pk(\
    s5),pk(x5)),after(1729942200)))),or(and(thresh(4,pk(a6),pk(b6),pk(c6),pk(e6),pk(f6),pk(\
    h6),pk(i6),pk(l6)),thresh(5,pk(d6),pk(x6),pk(j6),ripemd160(\
    8d60757ec290d055be92da400cff617b0423cb14),after(1729877400))),and(thresh(4,pk(a7),pk(\
    b7),pk(c7),pk(e7),pk(f7),pk(h7),pk(i7),pk(l7)),thresh(5,pk(d7),pk(s7),pk(j7),ripemd160(\
    8d60757ec290d055be92da400cff617b0423cb14),after(1729877400))))))))";

/// The secrets behind the two hashes of the policy.
const RIPEMD160_SECRET: &str = "9250ecce1169d94cf17baaecddcef779ff1b0d07d347d24afcd5b2231f95a500";
const SHA256_SECRET: &str = "9562ef4e826d891eaa72f2cee753b80a3f7f6b5aed07b850227e83546fa61857";

/// The ten people who sign together, with their first keys, from the 23rd of October on.
const SIGNERS: &str = "abcdefhijl";
const LOCK_TIME: u32 = 1_729_692_000;

const DEPOSIT_TXID: &str = "8888888899999999aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffff";
pub(crate) const DEPOSIT_SATS: i64 = 100_000_000;
const PAID_SATS: i64 = 99_999_000;
/// The script of bcrt1p2tl8zasepqe3j6m7hx4tdmqzndddr5wa9ugglpdzgenjwv42rkws66dk5a.
const RECEIVER: &str = "512052fe7176190833196b7eb9aab6ec029b5ad1d1dd2f108f85a246672732aa1d9d";

/// The key that a name of the policy stands for, as a descriptor writes it.
fn key_named(name: &str) -> Option<String> {
    if name == "internal" {
        return Some(INTERNAL.to_owned());
    }
    let letter = name.chars().next()?;
    let (_, key, path) = PEOPLE.iter().find(|person| person.0 == letter)?;
    Some(format!("{key}/{path}/{}", name.get(1..)?))
}

/// The output, with the names of the keys.
pub(crate) fn output() -> Result<OutputDescriptor<String>, Box<dyn Error>> {
    let policy = Policy::parse(POLICY, |name| Some(name.to_owned()))?;
    Ok(policy.compile_taproot(None)?.into_descriptor())
}

/// The address of the output, and the payment that ten people sign together.
pub(crate) fn address_and_payment() -> Result<(String, Transaction), Box<dyn Error>> {
    let with_keys =
        output()?.try_map_keys(|name| key_named(name).ok_or(format!("who is {name}?")))?;
    let parsed = parse(
        &with_keys.to_string(),
        Network::REGTEST,
        ChecksumRequirement::Required,
    )?;
    let descriptor = parsed.descriptors.first().ok_or("no descriptor")?;
    // Some steps are hardened: only the private keys take them.
    let output = descriptor.at_with(0, Some(&parsed.keys))?;
    let address = output.address(Network::REGTEST).ok_or("no address")?;

    let mut psbt = Psbt::new(PsbtVersion::Two, LOCK_TIME);
    let deposit = OutPoint {
        txid: DEPOSIT_TXID.parse()?,
        output_index: 0,
    };
    let mut input = PsbtInput::new(deposit, Some(0));
    input.witness_utxo = Some(TransactionOutput {
        value: SerializedAmount(DEPOSIT_SATS),
        script_pubkey: output.script_pubkey().into(),
    });
    input
        .preimages
        .add(HashKind::Ripemd160, &hex::decode(RIPEMD160_SECRET)?);
    input
        .preimages
        .add(HashKind::Sha256, &hex::decode(SHA256_SECRET)?);
    psbt.inputs.push(input);
    psbt.outputs
        .push(PsbtOutput::new(PAID_SATS, hex::decode(RECEIVER)?));
    psbt.describe_input(0, &output)?;

    let mut keys = SigningKeys::new();
    for signer in SIGNERS.chars() {
        let key = key_named(&format!("{signer}0")).ok_or("nobody has this letter")?;
        let alone = parse(
            &format!("pk({key})"),
            Network::REGTEST,
            ChecksumRequirement::Optional,
        )?;
        let alone_descriptor = alone.descriptors.first().ok_or("no descriptor")?;
        keys.merge(alone_descriptor.private_keys_at(0, &alone.keys)?);
    }
    psbt.sign(&keys)?;
    psbt.finish()?;
    Ok((address, psbt.extract()?))
}

fn main() -> Result<(), Box<dyn Error>> {
    let (address, payment) = address_and_payment()?;
    println!("{:#}\npaid to {address}", output()?);
    println!(
        "{}",
        hex::encode(&payment.encode(TransactionEncoding::WithWitness))
    );
    Ok(())
}
