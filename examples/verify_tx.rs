// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Who signed a transaction that is in a block, first as nodes left it, then with each signature verified again.

use std::error::Error;

use bitcoin2050_miniscript::sighash::SignatureHashes;
use bitcoin2050_miniscript::spent::read_input;
use bitcoin2050_miniscript::{Condition, HiddenKey};
use bitcoin2050_primitives::Transaction;
use bitcoin2050_primitives::hex;

/// Transaction f27eba163c38ad3f34971198687a3f1882b7ec818599ffe469a8440d82261c98.
pub(crate) const TRANSACTION: &str = "\
    0100000002c5111db79350c170284139e8e34eb0edba647b6c887e9f928ffd9b5c4a4b52d001000000da00473044\
    02201ccc1be9af734a109f66fbedeb77b7a1f4b3c5ff3d7f46f6de5069bb527f269d022075372f6bd70cf6457ac7\
    0e826fc6a75bf7cf108c92eacffcb5d9fd7766a358a901483045022100fe825be1d5fd716783f455efe66d6158ff\
    f8c32b931c5f3ff98e0665a9fd8e64022022010fdb538d0fa68bd7f5205dc1dfa6c4281b7bb76fc253f7514d8348\
    525f0d0147522103d0bf267c9378b318b580c210a678c4bb60d8448b520d2125a1bd372b23aea649210211a82aa6\
    9463990a6cdd483676366a44ac3c98e7685469840bf27a724e405a7e52aefdffffffea511f337af572bbadcd2e03\
    0771623a60cc7182ad74533ea32fc8aa47d20e7101000000da00483045022100fa2bfb4d49b76d9fb4c69cc78c36\
    d2669240e45714c7190685f7e51394ac4e37022004952cf7751c459d8a8b647676ce86f3bd69ff3917cb998514bd\
    73b7fc04f64c01473044022031ae811e357e800001c757277a2244a72bd59d0a00bede490a96123e54ce034c0220\
    05a29f14301e5e2fdc7cee4943ec7878df73de962700a4d9436bce24d6c3a35701475221034e74de0b843faa6044\
    3df476f1f6144a5b0e76499e8a267107365b32fad5d0fd2103b4a682c86ad906388f995276f08492723a8c5f323c\
    6af6929717405d2e1b2f7052aefdffffff02a7327501000000001976a914fbf776ffeb3bb889b201a53f5fb0554f\
    6e6fa25688ac198856010000000017a914d3b61d34f6337cd7c028b790b0cf43e027d91de787095d0700";
/// The output that its first input spends.
pub(crate) const OUTPUT_SCRIPT: &str = "a9149209a8f90c584bb5974d58687249e532de59f4bc87";

/// The descriptor of the output, and the keys that signed.
pub(crate) fn descriptor_and_signers() -> Result<(String, Vec<String>), Box<dyn Error>> {
    let transaction = Transaction::decode_exact(&hex::decode(TRANSACTION)?)?;
    let output_script = hex::decode(OUTPUT_SCRIPT)?;
    let spending = read_input(&transaction, 0, &output_script)?;
    let descriptor = spending.descriptor_text().ok_or("a part of it is hidden")?;

    // Nodes have verified it: of a `multi`, it is known that two keys signed, and not which ones.
    for met in spending.conditions()? {
        println!("part {}: {:?}", met.place, met.condition);
    }

    // Before segwit, the signatures do not say what is spent: nothing has to be known of it.
    let hashes = SignatureHashes::new(&transaction, Vec::new());
    let mut signers = Vec::new();
    for met in spending.verified_conditions(&hashes, 0)? {
        if let Condition::Signature {
            key: HiddenKey::Known(key),
            ..
        } = met.condition
        {
            signers.push(key.to_string());
        }
    }

    // The same signatures are wrong for another input, and it is said where.
    let refused = spending.verified_conditions(&hashes, 1);
    println!(
        "for the other input: {}",
        refused.err().ok_or("they are taken")?
    );
    Ok((descriptor, signers))
}

fn main() -> Result<(), Box<dyn Error>> {
    let (descriptor, signers) = descriptor_and_signers()?;
    println!("{descriptor}");
    for signer in signers {
        println!("signed by {signer}");
    }
    Ok(())
}
