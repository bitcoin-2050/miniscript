// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What the fuzzer starts from for `psbt` and `read_spending`: the payments of the tests, not signed, signed and finished, and the known PSBTs.
//! `cargo run --example make_seeds` in `fuzz/` writes them in `corpus/`.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use bitcoin2050_miniscript::descriptor::DerivedDescriptor;
use bitcoin2050_miniscript::psbt::{Psbt, PsbtVersion};
use bitcoin2050_primitives::{Transaction, TransactionEncoding};

#[path = "../../tests/support/payments.rs"]
#[expect(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "the tests use the rest of it"
)]
mod payments;

use payments::{PAYMENTS, descriptor, keys, payment};

const KNOWN_PSBTS: &str = include_str!("../../tests/data/known_psbts.json");
/// `psbt` and the byte after it, in base64: every PSBT starts so.
const START_OF_A_PSBT: &str = "cHNidP";

struct Corpus(PathBuf);

impl Corpus {
    fn of_target(target: &str) -> Result<Corpus, Box<dyn Error>> {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("corpus")
            .join(target);
        fs::create_dir_all(&folder)?;
        Ok(Corpus(folder))
    }

    fn keep(&self, name: &str, bytes: &[u8]) -> Result<(), Box<dyn Error>> {
        Ok(fs::write(self.0.join(name), bytes)?)
    }
}

/// The input, the length of the script, the script, the transaction: what `read_spending` reads.
fn spending(
    input: u8,
    output_script: &[u8],
    transaction: &Transaction,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let script_length = u16::try_from(output_script.len())?.to_le_bytes();
    let transaction = transaction.encode(TransactionEncoding::WithWitness);
    Ok([&[input][..], &script_length, output_script, &transaction].concat())
}

fn main() -> Result<(), Box<dyn Error>> {
    let (psbts, spendings) = (
        Corpus::of_target("psbt")?,
        Corpus::of_target("read_spending")?,
    );
    for (number, (text, signers, ..)) in PAYMENTS.into_iter().enumerate() {
        let paid = [descriptor(text)];
        for version in [PsbtVersion::Zero, PsbtVersion::Two] {
            let name = format!("payment-{number}-{}", version.number());
            let mut psbt = payment(&paid, version);
            psbts.keep(&format!("{name}-described"), &psbt.encode()?)?;
            psbt.sign(&keys(signers))?;
            psbts.keep(&format!("{name}-signed"), &psbt.encode()?)?;
            psbt.finish()?;
            psbts.keep(&format!("{name}-finished"), &psbt.encode()?)?;
            let [paid_script] = paid.each_ref().map(DerivedDescriptor::script_pubkey);
            spendings.keep(&name, &spending(0, &paid_script, &psbt.extract()?)?)?;
        }
    }
    let texts = KNOWN_PSBTS.split('"');
    let known = texts.filter(|text| text.starts_with(START_OF_A_PSBT));
    for (number, psbt) in known
        .filter_map(|text| Psbt::from_base64(text).ok())
        .enumerate()
    {
        psbts.keep(&format!("known-{number}"), &psbt.encode()?)?;
    }
    Ok(())
}
