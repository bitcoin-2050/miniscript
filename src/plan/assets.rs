// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a wallet will have to spend its outputs: the keys of its signers, by the paths that lead to them, the secrets that it knows, and how long it
//! may wait.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use super::output::{OutputAssets, SigningPlace};
use crate::descriptor::{DerivedDescriptor, DerivedKey, KeyExpression, KeyOrigin, KeySource};
use crate::keys::path::KeyPath;
use crate::sighash::TaprootPlace;
use crate::{HashKind, LockTime, ScriptContext, Sequence};

/// A signature of BIP340 with the default hash type, which is not written.
const SHORT_SCHNORR_BYTES: usize = 64;

/// What a signer does for a taproot output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaprootSigning {
    /// Whether it signs by the key of the output.
    pub signs_by_the_key: bool,
    /// The leaves that it signs in; `None` for all of them.
    pub leaves: Option<BTreeSet<[u8; 32]>>,
    /// Whether its signatures cover everything by the default hash type, which takes one byte less.
    pub is_default_sighash_type: bool,
}

/// A signer that signs wherever its key is.
impl Default for TaprootSigning {
    fn default() -> TaprootSigning {
        TaprootSigning {
            signs_by_the_key: true,
            leaves: None,
            is_default_sighash_type: true,
        }
    }
}

/// What a signer does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signing {
    /// Whether it signs for outputs from before taproot.
    pub signs_ecdsa: bool,
    /// What it does for a taproot output; `None` when it does nothing.
    pub taproot: Option<TaprootSigning>,
}

/// A signer that signs for every kind of output.
impl Default for Signing {
    fn default() -> Signing {
        Signing {
            signs_ecdsa: true,
            taproot: Some(TaprootSigning::default()),
        }
    }
}

impl Signing {
    /// The bytes of its signature there, `None` when it does not sign.
    fn signature_bytes(&self, place: SigningPlace) -> Option<usize> {
        let SigningPlace::Taproot(place) = place else {
            let length = ScriptContext::WitnessV0.signature_bytes();
            return self.signs_ecdsa.then_some(length);
        };
        let taproot = self.taproot.as_ref()?;
        let does_sign = match place {
            TaprootPlace::Key => taproot.signs_by_the_key,
            TaprootPlace::Leaf(leaf) => {
                let leaves = taproot.leaves.as_ref();
                leaves.is_none_or(|leaves| leaves.contains(&leaf))
            }
        };
        let length = if taproot.is_default_sighash_type {
            SHORT_SCHNORR_BYTES
        } else {
            ScriptContext::Tapscript.signature_bytes()
        };
        does_sign.then_some(length)
    }
}

/// What there will be to spend an output, for [`DerivedDescriptor::plan`](crate::descriptor::DerivedDescriptor::plan).
///
/// ```
/// use bitcoin2050_miniscript::descriptor::{ChecksumRequirement, parse};
/// use bitcoin2050_miniscript::plan::Assets;
/// use bitcoin2050_miniscript::{Network, Sequence};
///
/// // Alice, or Bob after a month.
/// let alice = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
/// let bob = "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
/// let text = format!("wsh(or_d(pk({alice}),and_v(v:pk({bob}),older(4320))))");
/// let parsed = parse(&text, Network::MAINNET, ChecksumRequirement::Optional)?;
/// let output = parsed.descriptors[0].at(0)?;
///
/// // Bob signs, with a coin that is two months old.
/// let descriptor_of_bob = parse(&format!("pk({bob})"), Network::MAINNET, ChecksumRequirement::Optional)?;
/// let bobs_keys = descriptor_of_bob.descriptors[0].at(0)?;
/// let assets = Assets::new().with_keys_of(&bobs_keys).older(Sequence(8_640));
///
/// let plan = output.plan(&assets)?;
///
/// assert_eq!(plan.elements().older(), Some(4_320));
/// // A signature of 72 bytes, the empty one of Alice, and the script of 77 bytes.
/// assert_eq!(plan.costs().weight_units(), 157);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Assets {
    signers: Vec<(KeyOrigin, Signing)>,
    secrets: BTreeSet<(HashKind, Vec<u8>)>,
    after: Option<LockTime>,
    older: Option<Sequence>,
}

impl Assets {
    /// Nothing.
    #[must_use]
    pub fn new() -> Assets {
        Assets::default()
    }

    /// A signer that has the key of `origin`, and so every key that is derived from it.
    #[must_use]
    pub fn with_signer(self, origin: KeyOrigin) -> Assets {
        self.with_signer_that(origin, Signing::default())
    }

    /// The same, for a signer that does not sign everywhere.
    #[must_use]
    pub fn with_signer_that(mut self, origin: KeyOrigin, signing: Signing) -> Assets {
        self.signers.push((origin, signing));
        self
    }

    /// A signer for the key of a descriptor, whatever the position; for one that several make together, [`Assets::with_keys_of`] is asked instead.
    #[must_use]
    pub fn with_key(self, key: &KeyExpression) -> Assets {
        let (own, steps) = match &key.source {
            KeySource::Single {
                key: public_key, ..
            } => (public_key.key_id(), &[][..]),
            KeySource::Extended { root, path, .. } => (root.public_key.key_id(), path.steps()),
            KeySource::Musig(_) => return self,
        };
        let written = key.origin.clone().unwrap_or_else(|| KeyOrigin {
            fingerprint: own.fingerprint(),
            path: KeyPath::default(),
        });
        let whole_path = [written.path.steps(), steps].concat();
        self.with_signer(KeyOrigin {
            fingerprint: written.fingerprint,
            path: KeyPath::from_steps(whole_path),
        })
    }

    /// Signers for all the keys of `descriptor`, wherever they are.
    #[must_use]
    pub fn with_keys_of(self, descriptor: &DerivedDescriptor) -> Assets {
        let origins: Vec<KeyOrigin> = descriptor.keys().map(|key| key.origin().clone()).collect();
        origins.into_iter().fold(self, Assets::with_signer)
    }

    /// The 32 bytes whose hash is `hash`.
    #[must_use]
    pub fn with_secret(mut self, kind: HashKind, hash: &[u8]) -> Assets {
        self.secrets.insert((kind, hash.to_vec()));
        self
    }

    /// The latest lock time that the transaction may have.
    #[must_use]
    pub fn after(mut self, latest: LockTime) -> Assets {
        self.after = Some(latest);
        self
    }

    /// How old the output will be, as a sequence says it.
    #[must_use]
    pub fn older(mut self, age: Sequence) -> Assets {
        self.older = Some(age);
        self
    }

    /// These, and those of `others`, whose locks count when there are both.
    #[must_use]
    pub fn and(mut self, others: Assets) -> Assets {
        self.signers.extend(others.signers);
        self.secrets.extend(others.secrets);
        self.after = others.after.or(self.after);
        self.older = others.older.or(self.older);
        self
    }
}

/// Whether the key of `origin` is `ancestor` itself, or is derived from it.
fn is_below(origin: &KeyOrigin, ancestor: &KeyOrigin) -> bool {
    origin.fingerprint == ancestor.fingerprint
        && origin.path.steps().starts_with(ancestor.path.steps())
}

impl OutputAssets for Assets {
    fn signature_bytes(&self, key: &DerivedKey, place: SigningPlace) -> Option<usize> {
        let signers = self.signers.iter();
        let mut own = signers.filter(|(origin, _signing)| is_below(key.origin(), origin));
        own.find_map(|(_origin, signing)| signing.signature_bytes(place))
    }

    fn has_preimage(&self, kind: HashKind, hash: &[u8]) -> bool {
        self.secrets.contains(&(kind, hash.to_vec()))
    }

    fn allows_after(&self, lock: u32) -> bool {
        self.after.is_some_and(|latest| latest.opens(lock))
    }

    fn allows_older(&self, lock: u32) -> bool {
        self.older.is_some_and(|age| age.opens(lock))
    }
}
