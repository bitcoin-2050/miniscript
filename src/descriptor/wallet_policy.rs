// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Wallet policies (BIP388): the shape of a wallet with a number in the place of each key, and the keys beside it. A signing device shows the
//! shape once, and stores little.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use super::display::prefix_origin;
use super::output::{OutputDescriptor, OutputError};
use super::parse::{ParsedDescriptors, parse_origin};
use super::{Derivation, Descriptor, KeyExpression, KeyOrigin, KeySource, MusigKey, Remembered};
use crate::Network;
use crate::keys::extended::ExtendedPublicKey;
use crate::keys::path::{ChildNumber, HARDENED_FLAG, HardenedMarker, KeyPath};

/// The usual two steps: 0 for the coins that are received, 1 for the change.
const USUAL_STEPS: (u32, u32) = (0, 1);

/// Who signs for a placeholder.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PlaceholderSigner {
    /// `@N`: the key of this number.
    Key(u32),
    /// `musig(@N,@M,...)`: the key that those of these numbers make together.
    Musig(Vec<u32>),
}

/// `@N/**` or `@N/<A;B>/*`: a key of the shape.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyPlaceholder {
    signer: PlaceholderSigner,
    receive: u32,
    change: u32,
}

impl KeyPlaceholder {
    /// Who signs for it.
    #[must_use]
    pub const fn signer(&self) -> &PlaceholderSigner {
        &self.signer
    }

    /// The step of the coins that are received, then that of the change.
    #[must_use]
    pub const fn steps(&self) -> (u32, u32) {
        (self.receive, self.change)
    }

    fn numbers(&self) -> &[u32] {
        match &self.signer {
            PlaceholderSigner::Key(number) => core::slice::from_ref(number),
            PlaceholderSigner::Musig(numbers) => numbers,
        }
    }

    /// Whether it names each key once, and is one key alone outside a taproot output.
    fn is_in_its_place(&self, is_taproot: bool) -> bool {
        let PlaceholderSigner::Musig(numbers) = &self.signer else {
            return true;
        };
        let mut sorted = numbers.clone();
        sorted.sort_unstable();
        is_taproot && sorted.windows(2).all(|pair| pair.first() != pair.last())
    }

    fn read(text: &str) -> Option<KeyPlaceholder> {
        let (signer, steps) = if let Some(after) = text.strip_prefix("musig(") {
            let (inside, steps) = after.split_once(")/")?;
            let numbers = inside.split(',').map(read_number_of_key);
            let signers = numbers.collect::<Option<Vec<u32>>>()?;
            (PlaceholderSigner::Musig(signers), steps)
        } else {
            let (number, steps) = text.split_once('/')?;
            (PlaceholderSigner::Key(read_number_of_key(number)?), steps)
        };
        let (receive, change) = if steps == "**" {
            USUAL_STEPS
        } else {
            let numbers = steps.strip_prefix('<')?.strip_suffix(">/*")?;
            let (receive, change) = numbers.split_once(';')?;
            (read_step(receive)?, read_step(change)?)
        };
        (receive != change).then_some(KeyPlaceholder {
            signer,
            receive,
            change,
        })
    }
}

impl fmt::Display for KeyPlaceholder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.signer {
            PlaceholderSigner::Key(number) => write!(formatter, "@{number}")?,
            PlaceholderSigner::Musig(numbers) => {
                formatter.write_str("musig(")?;
                for (place, number) in numbers.iter().enumerate() {
                    let before = if place == 0 { "" } else { "," };
                    write!(formatter, "{before}@{number}")?;
                }
                formatter.write_str(")")?;
            }
        }
        if self.steps() == USUAL_STEPS {
            return formatter.write_str("/**");
        }
        write!(formatter, "/<{};{}>/*", self.receive, self.change)
    }
}

/// A number without any sign or needless zero: each has one text only.
fn read_canonical(text: &str) -> Option<u32> {
    let is_only_digits = text.bytes().all(|digit| digit.is_ascii_digit());
    let has_needless_zero = text.len() > 1 && text.starts_with('0');
    let number = text.parse().ok()?;
    (is_only_digits && !has_needless_zero).then_some(number)
}

fn read_number_of_key(text: &str) -> Option<u32> {
    read_canonical(text.strip_prefix('@')?)
}

/// A step that is not hardened.
fn read_step(text: &str) -> Option<u32> {
    read_canonical(text).filter(|step| step & HARDENED_FLAG == 0)
}

/// Why this is no wallet policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletPolicyError {
    /// The shape is no descriptor, or not one that money can be sent to.
    Shape(OutputError),
    /// This is no placeholder: `@N/**` or `@N/<A;B>/*` with two steps that differ, `N` alone or in a `musig()`.
    Placeholder(String),
    /// Only `sh`, `wsh`, `pkh`, `wpkh` and `tr` have a policy.
    BareScript,
    /// The shape has no key at all.
    NoKey,
    /// The first time that each number is there, they are not 0, then 1, and so on.
    NumbersOutOfOrder,
    /// Two placeholders of one key have a step in common: both would be the same key.
    SharedStep,
    /// `musig()` is somewhere else than in a `tr()`, or names the same key twice.
    MusigPlace,
    /// Not as many keys as the shape has numbers.
    KeyCount {
        /// How many numbers the shape has.
        wanted: usize,
        /// How many keys were given.
        given: usize,
    },
    /// The same key was given twice.
    SameKeyTwice {
        /// The place of the second one.
        position: usize,
    },
    /// This is no extended public key, with where it comes from before it and nothing after it.
    KeyInformation(String),
    /// The descriptors are not those that a policy gives: one for the coins that are received and one for the change, that differ by one step.
    OtherDescriptors,
}

impl fmt::Display for WalletPolicyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let told = match self {
            WalletPolicyError::Shape(error) => return error.fmt(formatter),
            WalletPolicyError::Placeholder(text) => {
                return write!(formatter, "{text:?} is no key placeholder");
            }
            WalletPolicyError::KeyCount { wanted, given } => {
                return write!(formatter, "the policy has {wanted} keys, not {given}");
            }
            WalletPolicyError::SameKeyTwice { position } => {
                return write!(formatter, "key {position} was given before");
            }
            WalletPolicyError::KeyInformation(text) => {
                return write!(formatter, "{text:?} is no extended public key alone");
            }
            WalletPolicyError::BareScript => "a policy is one of sh, wsh, pkh, wpkh or tr",
            WalletPolicyError::NoKey => "a policy has one key at least",
            WalletPolicyError::NumbersOutOfOrder => "the keys are not numbered in their order",
            WalletPolicyError::SharedStep => "two placeholders of one key have a step in common",
            WalletPolicyError::MusigPlace => {
                "musig() has its place in a tr(), and names each key once"
            }
            WalletPolicyError::OtherDescriptors => {
                "these are not the descriptors of a policy, one to receive and one for the change"
            }
        };
        formatter.write_str(told)
    }
}

impl core::error::Error for WalletPolicyError {}

/// The shape of a wallet, without its keys: the descriptor template of BIP388.
///
/// ```
/// use bitcoin2050_miniscript::descriptor::WalletPolicyTemplate;
///
/// let shape = WalletPolicyTemplate::parse("wsh(or_d(pk(@0/**),and_v(v:pk(@1/**),older(65535))))")?;
/// assert_eq!(shape.key_count(), 2);
/// # Ok::<(), bitcoin2050_miniscript::descriptor::WalletPolicyError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletPolicyTemplate {
    shape: OutputDescriptor<KeyPlaceholder>,
    key_count: usize,
}

impl WalletPolicyTemplate {
    /// Reads a shape.
    ///
    /// # Errors
    ///
    /// [`WalletPolicyError`].
    pub fn parse(text: &str) -> Result<WalletPolicyTemplate, WalletPolicyError> {
        let read = OutputDescriptor::parse(text, KeyPlaceholder::read);
        let shape = read.map_err(|error| {
            if let OutputError::UnknownKey(unknown) = error {
                WalletPolicyError::Placeholder(unknown)
            } else {
                WalletPolicyError::Shape(error)
            }
        })?;
        WalletPolicyTemplate::new(shape)
    }

    /// The template of `shape`.
    ///
    /// # Errors
    ///
    /// [`WalletPolicyError`]: the numbers of its keys are out of order, or two of its keys are the same.
    pub fn new(
        shape: OutputDescriptor<KeyPlaceholder>,
    ) -> Result<WalletPolicyTemplate, WalletPolicyError> {
        if matches!(shape, OutputDescriptor::Bare(_)) {
            return Err(WalletPolicyError::BareScript);
        }
        let placeholders = shape.keys();
        let mut key_count = 0;
        for number in placeholders.iter().flat_map(|key| key.numbers()) {
            if *number > key_count {
                return Err(WalletPolicyError::NumbersOutOfOrder);
            }
            key_count = key_count.max(number.saturating_add(1));
        }
        if key_count == 0 {
            return Err(WalletPolicyError::NoKey);
        }
        let is_taproot = matches!(shape, OutputDescriptor::Taproot(_));
        if !placeholders
            .iter()
            .all(|key| key.is_in_its_place(is_taproot))
        {
            return Err(WalletPolicyError::MusigPlace);
        }
        if has_a_common_key(&placeholders) {
            return Err(WalletPolicyError::SharedStep);
        }
        let key_count = key_count as usize;
        Ok(WalletPolicyTemplate { shape, key_count })
    }

    /// The descriptor, with placeholders for its keys.
    #[must_use]
    pub const fn shape(&self) -> &OutputDescriptor<KeyPlaceholder> {
        &self.shape
    }

    /// How many keys it asks for.
    #[must_use]
    pub const fn key_count(&self) -> usize {
        self.key_count
    }
}

/// Whether two placeholders give the same key. Those who sign together make the same one in whatever order they are named.
fn has_a_common_key(placeholders: &[&KeyPlaceholder]) -> bool {
    let mut steps: Vec<(PlaceholderSigner, u32)> = Vec::new();
    for placeholder in placeholders {
        let mut signer = placeholder.signer.clone();
        if let PlaceholderSigner::Musig(numbers) = &mut signer {
            numbers.sort_unstable();
        }
        steps.push((signer.clone(), placeholder.receive));
        steps.push((signer, placeholder.change));
    }
    steps.sort_unstable();
    steps.windows(2).any(|pair| pair.first() == pair.last())
}

/// The text of the shape, as BIP388 writes it.
impl fmt::Display for WalletPolicyTemplate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:#}", self.shape)
    }
}

/// An extended public key and where it comes from: the key information of BIP388.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KeyInformation {
    /// The master key and the path that lead to it, when they are known.
    pub origin: Option<KeyOrigin>,
    /// The key.
    pub key: ExtendedPublicKey,
}

impl KeyInformation {
    /// Reads `[fingerprint/path]xpub`, or the key alone.
    ///
    /// # Errors
    ///
    /// [`WalletPolicyError::KeyInformation`].
    pub fn parse(text: &str, network: Network) -> Result<KeyInformation, WalletPolicyError> {
        let refused = || WalletPolicyError::KeyInformation(text.to_string());
        let (origin, key) = match text.split_once(']') {
            Some((origin, key)) => {
                let mut marker = HardenedMarker::Letter;
                let origin = parse_origin(origin, &mut marker).map_err(|_| refused())?;
                (Some(origin), key)
            }
            None => (None, text),
        };
        let key = ExtendedPublicKey::decode(key, network).ok_or_else(refused)?;
        Ok(KeyInformation { origin, key })
    }

    /// Its text on `network`.
    #[must_use]
    pub fn to_text(&self, network: Network) -> String {
        let marker = HardenedMarker::Apostrophe;
        prefix_origin(self.origin.as_ref(), marker, &self.key.encode(network))
    }

    /// The key at `step`, then at each position; or at none, for one of those who sign together.
    fn expression(&self, step: Option<u32>) -> KeyExpression {
        let steps = step.map(ChildNumber::normal);
        KeyExpression {
            expression_index: 0,
            origin: self.origin.clone(),
            source: KeySource::Extended {
                root: self.key.clone(),
                path: KeyPath::from_steps(steps.into_iter().collect()),
                derivation: if step.is_some() {
                    Derivation::Unhardened
                } else {
                    Derivation::NonRanged
                },
            },
            marker: HardenedMarker::Letter,
        }
    }
}

/// A wallet: its shape and its keys.
///
/// ```
/// use bitcoin2050_miniscript::Network;
/// use bitcoin2050_miniscript::descriptor::{KeyInformation, WalletPolicy, WalletPolicyTemplate};
///
/// let key = "[6738736c/84'/0'/2']xpub6CRQzb8u9dmMcq5XAwwRn9gcoYCjndJkhKgD11WKzbVGd932UmrExWFxCAvRnDN3ez6ZujLmMvmLBaSWdfWVn75L83Qxu1qSX4fJNrJg2Gt";
/// let key = KeyInformation::parse(key, Network::MAINNET)?;
/// let policy = WalletPolicyTemplate::parse("wpkh(@0/**)")?.with_keys(vec![key])?;
///
/// let receive = policy.receive()?.at(0)?;
/// assert_eq!(receive.address(Network::MAINNET).as_deref(), Some("bc1qrn466525s5kduhtp54qvc4jnj4cukufe35hzpq"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalletPolicy {
    template: WalletPolicyTemplate,
    keys: Vec<KeyInformation>,
}

/// Up to as many keys, each is compared with every other: nothing is written nor kept for that.
const FEW_KEYS: usize = 8;

/// Whether two of a few keys are the same one.
fn has_a_pair(keys: &[KeyInformation]) -> bool {
    let mut places = keys.iter().enumerate();
    places.any(|(place, one)| keys.iter().take(place).any(|other| other.key == one.key))
}

/// The place of a key that was given before, by the order of the bytes of the keys.
fn place_of_a_second_one(keys: &[KeyInformation]) -> Option<usize> {
    if keys.len() <= FEW_KEYS && !has_a_pair(keys) {
        return None;
    }
    let mut sorted: Vec<(&KeyInformation, usize)> = keys.iter().zip(0..).collect();
    sorted.sort_by_cached_key(|(information, position)| {
        (information.key.to_unversioned_bytes(), *position)
    });
    sorted.windows(2).find_map(|pair| match pair {
        [(one, _), (other, position)] if one.key == other.key => Some(*position),
        _ => None,
    })
}

impl WalletPolicyTemplate {
    /// The wallet that has this shape and these keys, the first one for `@0`.
    ///
    /// # Errors
    ///
    /// Not as many keys as [`WalletPolicyTemplate::key_count`], or the same one twice.
    pub fn with_keys(self, keys: Vec<KeyInformation>) -> Result<WalletPolicy, WalletPolicyError> {
        let wrong_count = WalletPolicyError::KeyCount {
            wanted: self.key_count,
            given: keys.len(),
        };
        if self.key_count != keys.len() {
            return Err(wrong_count);
        }
        if let Some(position) = place_of_a_second_one(&keys) {
            return Err(WalletPolicyError::SameKeyTwice { position });
        }
        Ok(WalletPolicy {
            template: self,
            keys,
        })
    }
}

/// The key of `placeholder` after `step`; `None` when it is not among `keys`.
fn expression_of(
    placeholder: &KeyPlaceholder,
    keys: &[KeyInformation],
    step: u32,
) -> Option<KeyExpression> {
    let numbers = match &placeholder.signer {
        PlaceholderSigner::Key(number) => {
            return Some(keys.get(*number as usize)?.expression(Some(step)));
        }
        PlaceholderSigner::Musig(numbers) => numbers,
    };
    let participants = numbers.iter().map(|number| {
        let information = keys.get(*number as usize)?;
        Some(information.expression(None))
    });
    Some(KeyExpression {
        expression_index: 0,
        origin: None,
        source: KeySource::Musig(MusigKey {
            participants: participants.collect::<Option<_>>()?,
            path: KeyPath::from_steps(alloc::vec![ChildNumber::normal(step)]),
            derivation: Derivation::Unhardened,
            aggregate: Remembered::default(),
        }),
        marker: HardenedMarker::Letter,
    })
}

impl WalletPolicy {
    /// Its shape.
    #[must_use]
    pub const fn template(&self) -> &WalletPolicyTemplate {
        &self.template
    }

    /// Its keys, that of `@0` first.
    #[must_use]
    pub fn keys(&self) -> &[KeyInformation] {
        &self.keys
    }

    /// The descriptor of the coins that are received. It is made when it is asked for, and the policy keeps only its shape and its keys: whoever
    /// needs it more than once keeps it.
    ///
    /// # Errors
    ///
    /// [`WalletPolicyError::KeyCount`], which a policy made by [`WalletPolicyTemplate::with_keys`] never gives: its keys were counted.
    pub fn receive(&self) -> Result<Descriptor, WalletPolicyError> {
        self.descriptor_of(|placeholder| placeholder.receive)
    }

    /// The descriptor of the change, made in the same way.
    ///
    /// # Errors
    ///
    /// Those of [`WalletPolicy::receive`].
    pub fn change(&self) -> Result<Descriptor, WalletPolicyError> {
        self.descriptor_of(|placeholder| placeholder.change)
    }

    /// The descriptor whose keys go by the step that `step_of` chooses.
    fn descriptor_of(
        &self,
        step_of: fn(&KeyPlaceholder) -> u32,
    ) -> Result<Descriptor, WalletPolicyError> {
        let with_keys = |placeholder: &KeyPlaceholder| {
            let expression = expression_of(placeholder, &self.keys, step_of(placeholder));
            expression.ok_or(WalletPolicyError::KeyCount {
                wanted: self.template.key_count,
                given: self.keys.len(),
            })
        };
        let with_keys = self.template.shape.try_map_keys(with_keys)?;
        Ok(Descriptor::from(with_keys))
    }

    /// The policy of a wallet that is known by its descriptors: that of the coins that are received, and that of the change. A text that ends its keys
    /// by `/<0;1>/*` is read as both.
    ///
    /// # Errors
    ///
    /// No policy gives these descriptors: each of their keys is an extended public key, then one step, then the position.
    pub fn from_descriptors(
        receive: &Descriptor,
        change: &Descriptor,
    ) -> Result<WalletPolicy, WalletPolicyError> {
        let other = WalletPolicyError::OtherDescriptors;
        let received = receive.output().ok_or(other.clone())?;
        let changed = change.output().ok_or(other.clone())?;
        // The keys are compared one by one below, and here what is around them.
        if !received.has_the_shape_of(&changed) {
            return Err(other);
        }
        let mut changed_keys = changed.keys().into_iter();
        let mut keys = Vec::new();
        let shape = received.try_map_keys(|key| {
            let changed_key = changed_keys.next();
            let placeholder =
                changed_key.and_then(|other_key| placeholder_of(key, other_key, &mut keys));
            placeholder.ok_or(other.clone())
        })?;
        WalletPolicyTemplate::new(shape)?.with_keys(keys)
    }

    /// The policy of what [`parse`](super::parse()) read.
    ///
    /// # Errors
    ///
    /// Those of [`WalletPolicy::from_descriptors`], or not two descriptors.
    pub fn from_parsed(parsed: &ParsedDescriptors) -> Result<WalletPolicy, WalletPolicyError> {
        match parsed.descriptors.as_slice() {
            [receive, change] => WalletPolicy::from_descriptors(receive, change),
            _ => Err(WalletPolicyError::OtherDescriptors),
        }
    }
}

/// The only step of `path`, when it is not hardened.
fn only_step(path: &KeyPath) -> Option<u32> {
    let [step] = path.steps() else {
        return None;
    };
    (!step.is_hardened()).then_some(step.index())
}

/// The number of a key among `keys`, where it is added when it is not there yet.
fn number_of(
    origin: Option<&KeyOrigin>,
    root: &ExtendedPublicKey,
    keys: &mut Vec<KeyInformation>,
) -> Option<u32> {
    let known = keys
        .iter()
        .position(|known| known.key == *root && known.origin.as_ref() == origin);
    let number = known.unwrap_or_else(|| {
        keys.push(KeyInformation {
            origin: origin.cloned(),
            key: root.clone(),
        });
        keys.len() - 1
    });
    u32::try_from(number).ok()
}

/// Whether those who sign together are the same in both descriptors, each with the same origin, whatever the way they are written.
fn have_the_same_keys(received: &[KeyExpression], changed: &[KeyExpression]) -> bool {
    let is_same = |(one, other): (&KeyExpression, &KeyExpression)| {
        one.origin == other.origin && one.source == other.source
    };
    received.len() == changed.len() && received.iter().zip(changed).all(is_same)
}

/// The placeholder of a key that is `received` in one descriptor and `changed` in the other.
fn placeholder_of(
    received: &KeyExpression,
    changed: &KeyExpression,
    keys: &mut Vec<KeyInformation>,
) -> Option<KeyPlaceholder> {
    let (signer, received_path, changed_path) = match (&received.source, &changed.source) {
        (
            KeySource::Extended {
                root,
                path,
                derivation: Derivation::Unhardened,
            },
            KeySource::Extended {
                root: changed_root,
                path: changed_path,
                derivation: Derivation::Unhardened,
            },
        ) if root == changed_root && received.origin == changed.origin => {
            let number = number_of(received.origin.as_ref(), root, keys)?;
            (PlaceholderSigner::Key(number), path, changed_path)
        }
        (KeySource::Musig(musig), KeySource::Musig(changed_musig))
            if musig.derivation == Derivation::Unhardened
                && changed_musig.derivation == Derivation::Unhardened
                && have_the_same_keys(&musig.participants, &changed_musig.participants) =>
        {
            let numbers = musig.participants.iter().map(|participant| {
                let KeySource::Extended {
                    root,
                    path,
                    derivation: Derivation::NonRanged,
                } = &participant.source
                else {
                    return None;
                };
                let is_alone = path.steps().is_empty();
                is_alone.then(|| number_of(participant.origin.as_ref(), root, keys))?
            });
            let numbers = numbers.collect::<Option<_>>()?;
            (
                PlaceholderSigner::Musig(numbers),
                &musig.path,
                &changed_musig.path,
            )
        }
        _ => return None,
    };
    let (receive, change) = (only_step(received_path)?, only_step(changed_path)?);
    (receive != change).then_some(KeyPlaceholder {
        signer,
        receive,
        change,
    })
}

#[cfg(test)]
#[path = "wallet_policy_tests.rs"]
mod wallet_policy_tests;
