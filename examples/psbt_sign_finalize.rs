// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A payment from an output of several keys, from its descriptor to the transaction that is sent.

use std::error::Error;
use std::sync::Arc;

use bitcoin2050_miniscript::Network;
use bitcoin2050_miniscript::descriptor::{ChecksumRequirement, SigningKeys, parse};
use bitcoin2050_miniscript::keys::PrivateKey;
use bitcoin2050_miniscript::psbt::{Psbt, PsbtInput, PsbtOutput, PsbtVersion};
use bitcoin2050_primitives::{OutPoint, Transaction, TransactionEncoding, hex};

/// One key, and one of three others that takes its place.
pub(crate) const DESCRIPTOR: &str = "wsh(t:or_c(pk(027a3565454fe1b749bccaef22aff72843a9c3efefd7b16ac54537a0c23f0ec0de),\
    v:thresh(1,pkh(032d672a1a91cc39d154d366cd231983661b0785c7f27bc338447565844f4a6813),\
    a:pkh(03417129311ed34c242c012cd0a3e0b9bca0065f742d0dfb63c78083ea6a02d4d9),\
    a:pkh(025a687659658baeabdfc415164528065be7bcaade19342241941e556557f01e28))))#7hut9ukn";
/// The private key of the first of the three.
pub(crate) const SIGNER: &str = "cWA34TkfWyHa3d4Vb2jNQvsWJGAHdCTNH73Rht7kAz6vQJcassky";
/// The transaction that paid to the descriptor.
pub(crate) const DEPOSIT: &str = "\
    020000000001018ff27041f3d738f5f84fd5ee62f1c5b36afebfb15f6da0c9d1382ddd0eaaa23c0000000000feff\
    ffff02b3884703010000001600142ca3b4e53f17991582d47b15a053b3201891df5200e1f50500000000220020c0\
    ebf552acd2a6f5dee4e067daaef17b3521e283aeaa44a475278617e3d2238a0247304402207b820860a9d425833f\
    729775880b0ed59dd12b64b9a3d1ab677e27e4d6b370700220576003163f8420fe0b9dc8df726cff22cbc191104a\
    2d4ae4f9dfedb087fcec72012103817e1da42a7701df4db94db8576f0e3605f3ab3701608b7e56f92321e4d89991\
    00000000";
/// Who is paid: the script of bcrt1qsdks5za4t6sevaph6tz9ddfjzvhkdkxe9tfrcy.
pub(crate) const RECEIVER: &str = "0014836d0a0bb55ea1967437d2c456b532132f66d8d9";
pub(crate) const PAID_SATS: i64 = 100_000_000 / 5 - 500;
pub(crate) const CHANGE_SATS: i64 = 100_000_000 * 4 / 5;
pub(crate) const LOCK_TIME: u32 = 5_000;
pub(crate) const SEQUENCE: u32 = 26;

/// The address of the descriptor, what spending it weighs at most, and the signed payment.
pub(crate) fn address_weight_and_payment() -> Result<(String, usize, Transaction), Box<dyn Error>> {
    let wallet = parse(DESCRIPTOR, Network::REGTEST, ChecksumRequirement::Required)?;
    let output = wallet.descriptors.first().ok_or("no descriptor")?.at(0)?;
    let address = output.address(Network::REGTEST).ok_or("no address")?;
    let weight = output.costs().ok_or("nobody can spend it")?.added_weight();

    // What is spent: the output of the deposit that has the script of the descriptor.
    let deposit = Transaction::decode_exact(&hex::decode(DEPOSIT)?)?;
    let script = output.script_pubkey();
    let mut outputs = deposit.outputs.iter();
    let place = outputs.position(|paid| *paid.script_pubkey == *script);
    let previous_output = OutPoint {
        txid: deposit.txid(),
        output_index: u32::try_from(place.ok_or("the deposit pays someone else")?)?,
    };

    let mut psbt = Psbt::new(PsbtVersion::Two, LOCK_TIME);
    let mut input = PsbtInput::new(previous_output, Some(SEQUENCE));
    input.previous_transaction = Some(Arc::new(deposit));
    psbt.inputs.push(input);
    psbt.outputs
        .push(PsbtOutput::new(PAID_SATS, hex::decode(RECEIVER)?));
    psbt.outputs.push(PsbtOutput::new(CHANGE_SATS, script));

    psbt.describe_input(0, &output)?;
    psbt.describe_output(1, &output)?;

    let mut keys = SigningKeys::new();
    keys.insert(PrivateKey::from_wif(SIGNER, Network::REGTEST).ok_or("not a private key")?);
    psbt.sign(&keys)?;
    psbt.finish()?;
    Ok((address, weight, psbt.extract()?))
}

fn main() -> Result<(), Box<dyn Error>> {
    let (address, weight, payment) = address_weight_and_payment()?;
    println!("paid to {address}");
    println!("spending it adds {weight} weight units at most");
    println!(
        "{}",
        hex::encode(&payment.encode(TransactionEncoding::WithWitness))
    );
    Ok(())
}
