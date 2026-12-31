// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Assets that say aloud what they are asked.

use alloc::format;
use alloc::string::String;

use super::output::{OutputAssets, SigningPlace};
use crate::HashKind;
use crate::descriptor::DerivedKey;
use crate::descriptor::display::hex_of;

/// Assets that tell each question that they are asked, with its answer: how an output comes to a plan, or to none, is then seen.
///
/// ```
/// use std::cell::RefCell;
///
/// use bitcoin2050_miniscript::descriptor::{ChecksumRequirement, parse};
/// use bitcoin2050_miniscript::plan::{Assets, Traced};
/// use bitcoin2050_miniscript::{Network, Sequence};
///
/// let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
/// let text = format!("wsh(and_v(v:pk({key}),older(144)))");
/// let parsed = parse(&text, Network::MAINNET, ChecksumRequirement::Optional)?;
/// let output = parsed.descriptors[0].at(0)?;
///
/// let told = RefCell::new(Vec::new());
/// let assets = Assets::new().with_keys_of(&output).older(Sequence::blocks(143));
/// let traced = Traced::new(&assets, |question| told.borrow_mut().push(question));
/// assert!(output.plan(&traced).is_err());
///
/// let signature = format!("a signature of {key}: 72 bytes");
/// assert_eq!(*told.borrow(), [signature, "older(144): no".to_owned()]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct Traced<'assets, Assets, Tell> {
    assets: &'assets Assets,
    tell: Tell,
}

impl<'assets, Assets, Tell: Fn(String)> Traced<'assets, Assets, Tell> {
    /// `assets`, whose questions and answers are given to `tell`.
    pub const fn new(assets: &'assets Assets, tell: Tell) -> Traced<'assets, Assets, Tell> {
        Traced { assets, tell }
    }

    fn answer(&self, question: &str, is_yes: bool) -> bool {
        let answer = if is_yes { "yes" } else { "no" };
        (self.tell)(format!("{question}: {answer}"));
        is_yes
    }
}

impl<Assets: OutputAssets, Tell: Fn(String)> OutputAssets for Traced<'_, Assets, Tell> {
    fn signature_bytes(&self, key: &DerivedKey, place: SigningPlace) -> Option<usize> {
        let length = self.assets.signature_bytes(key, place);
        let question = format!("a signature of {}", hex_of(key.bytes()));
        match length {
            Some(length) => (self.tell)(format!("{question}: {length} bytes")),
            None => (self.tell)(format!("{question}: no")),
        }
        length
    }

    fn has_preimage(&self, kind: HashKind, hash: &[u8]) -> bool {
        let is_known = self.assets.has_preimage(kind, hash);
        self.answer(&format!("{}({})", kind.name(), hex_of(hash)), is_known)
    }

    fn allows_after(&self, lock: u32) -> bool {
        self.answer(&format!("after({lock})"), self.assets.allows_after(lock))
    }

    fn allows_older(&self, lock: u32) -> bool {
        self.answer(&format!("older({lock})"), self.assets.allows_older(lock))
    }

    fn allows_work(&self, count: usize) -> bool {
        self.assets.allows_work(count)
    }
}
