// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! A descriptor back to text, followed by `#` and its checksum.

use alloc::borrow::ToOwned;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::{self, Write as _};

use super::checksum::descriptor_checksum;
use super::miniscript::DescribedMiniscript;
use super::{
    Derivation, Descriptor, DescriptorCache, KeyExpression, KeyOrigin, KeySource, MusigKey,
    ScriptExpression, SigningKeys, TapLeafExpression,
};
use crate::Network;
use crate::address::encode_destination;
use crate::hex_digits::write_hex;
use crate::keys::extended::{ExtendedPrivateKey, ExtendedPublicKey};
use crate::keys::path::{ChildNumber, HardenedMarker, KeyPath};

/// Which public string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringForm {
    /// The markers as written (`ToString`).
    Public,
    /// Always `h`.
    Canonical,
    /// Always `'`.
    Compatible,
}

/// How each key is written.
#[derive(Debug, Clone, Copy)]
enum Rendering<'keys> {
    Public(StringForm),
    Private(&'keys SigningKeys),
    Normalized {
        keys: Option<&'keys SigningKeys>,
        cache: Option<&'keys DescriptorCache>,
    },
}

/// The key expressions that one text gave, one for each of its paths, by the number that they share.
type Branches<'keys> = BTreeMap<u32, Vec<&'keys KeyExpression>>;

fn branches_of<'keys>(keys: impl Iterator<Item = &'keys KeyExpression>) -> Branches<'keys> {
    let mut branches = Branches::new();
    for key in keys {
        let is_musig = matches!(key.source, KeySource::Musig(_));
        let participants = if is_musig { key.signers() } else { &[] };
        for expression in core::iter::once(key).chain(participants) {
            let known = branches.entry(expression.expression_index).or_default();
            known.push(expression);
        }
    }
    branches
}

/// The steps of a key, where those that change from one path to another are between `<` and `>` (BIP389).
fn steps_text(paths: &[&KeyPath], marker: HardenedMarker) -> String {
    let Some(first) = paths.first() else {
        return String::new();
    };
    let mut text = String::new();
    for (place, step) in first.steps().iter().enumerate() {
        let steps: Vec<ChildNumber> = paths
            .iter()
            .filter_map(|path| path.steps().get(place))
            .copied()
            .collect();
        let is_the_same = steps.iter().all(|other| other == step);
        text.push('/');
        if is_the_same {
            text.push_str(&step.to_text(marker));
            continue;
        }
        let written: Vec<String> = steps.iter().map(|other| other.to_text(marker)).collect();
        text.push('<');
        text.push_str(&written.join(";"));
        text.push('>');
    }
    text
}

/// One rendering of a descriptor: the chain its keys and addresses are written for, how keys are
/// written, and whether a private key was written so far.
struct Renderer<'keys> {
    chain: Network,
    rendering: Rendering<'keys>,
    has_private_key: bool,
    /// What is written so far.
    text: String,
    /// The other paths of each key, when the text is that of several descriptors.
    branches: Branches<'keys>,
}

/// The text and its checksum.
/// What is written around the leaves of a tree, given their depths from left to right.
#[derive(Default)]
struct Braces {
    /// The path from the root to the next leaf: `false` on a left branch, `true` on a right one.
    path: Vec<bool>,
    has_a_leaf: bool,
}

impl Braces {
    fn write_before(&mut self, depth: usize, text: &mut String) {
        if self.has_a_leaf {
            text.push(',');
        }
        self.has_a_leaf = true;
        while self.path.len() <= depth {
            if !self.path.is_empty() {
                text.push('{');
            }
            self.path.push(false);
        }
    }

    fn write_after(&mut self, text: &mut String) {
        while self.path.last() == Some(&true) {
            if self.path.len() > 1 {
                text.push('}');
            }
            self.path.pop();
        }
        if let Some(last) = self.path.last_mut() {
            *last = true;
        }
    }
}

/// The tree of a `tr()`, from the depth and the text of each leaf, left to right.
pub(super) fn tree_text(leaves: &[(usize, String)]) -> String {
    let mut text = String::new();
    let mut braces = Braces::default();
    for (depth, leaf) in leaves {
        braces.write_before(*depth, &mut text);
        text.push_str(leaf);
        braces.write_after(&mut text);
    }
    text
}

impl Descriptor {
    /// The public string in `form`, with its checksum.
    #[must_use]
    pub fn to_string_form(&self, form: StringForm, chain: Network) -> String {
        let mut renderer = Renderer::new(chain, Rendering::Public(form));
        renderer.finished(self.root()).unwrap_or_default()
    }

    /// `ToString()`: the public string as written, with its checksum.
    #[must_use]
    pub fn to_string_public(&self, chain: Network) -> String {
        self.to_string_form(StringForm::Public, chain)
    }

    /// Each key with its private key from `keys` when there, and whether at least one was.
    #[must_use]
    pub fn to_private_string(&self, keys: &SigningKeys, chain: Network) -> (String, bool) {
        let mut renderer = Renderer::new(chain, Rendering::Private(keys));
        let text = renderer.finished(self.root()).unwrap_or_default();
        (text, renderer.has_private_key)
    }

    /// The one text of `branches`, that differ by the paths of their keys, in `form`.
    pub(super) fn text_of_branches(
        branches: &[Descriptor],
        form: StringForm,
        chain: Network,
    ) -> String {
        Descriptor::written_together(branches, Rendering::Public(form), chain)
    }

    /// The same with the private keys of `keys`.
    pub(super) fn private_text_of_branches(
        branches: &[Descriptor],
        keys: &SigningKeys,
        chain: Network,
    ) -> String {
        Descriptor::written_together(branches, Rendering::Private(keys), chain)
    }

    fn written_together(
        branches: &[Descriptor],
        rendering: Rendering<'_>,
        chain: Network,
    ) -> String {
        let mut renderer = Renderer {
            branches: branches_of(branches.iter().flat_map(Descriptor::key_expressions)),
            ..Renderer::new(chain, rendering)
        };
        let first = branches.first();
        let text = first.and_then(|first| renderer.finished(first.root()));
        text.unwrap_or_default()
    }

    /// Each extended key replaced by the key at its last hardened step, read from `cache` or
    /// derived with `keys`; `None` when neither has it.
    #[must_use]
    pub fn to_normalized_string(
        &self,
        keys: Option<&SigningKeys>,
        cache: Option<&DescriptorCache>,
        chain: Network,
    ) -> Option<String> {
        let mut renderer = Renderer::new(chain, Rendering::Normalized { keys, cache });
        renderer.finished(self.root())
    }
}

impl<'keys> Renderer<'keys> {
    fn new(chain: Network, rendering: Rendering<'keys>) -> Renderer<'keys> {
        Renderer {
            chain,
            rendering,
            has_private_key: false,
            text: String::new(),
            branches: Branches::new(),
        }
    }

    /// The steps after `key`, with those of the other paths that the same text gives.
    fn steps(&self, key: &KeyExpression, own: &KeyPath, marker: HardenedMarker) -> String {
        let branches = self.branches.get(&key.expression_index);
        let paths = branches
            .into_iter()
            .flatten()
            .filter_map(|branch| match &branch.source {
                KeySource::Extended { path, .. } => Some(path),
                KeySource::Musig(musig) => Some(&musig.path),
                KeySource::Single { .. } => None,
            });
        let paths: Vec<&KeyPath> = paths.collect();
        if paths.len() > 1 {
            steps_text(&paths, marker)
        } else {
            own.to_suffix(marker)
        }
    }

    /// The whole text of `expression`, with its checksum; `None` when a key has no form of the kind that is asked for.
    fn finished(&mut self, expression: &ScriptExpression) -> Option<String> {
        self.expression(expression)?;
        let mut text = core::mem::take(&mut self.text);
        let checksum = descriptor_checksum(&text);
        text.push('#');
        text.push_str(&checksum);
        Some(text)
    }

    fn expression(&mut self, expression: &ScriptExpression) -> Option<()> {
        match expression {
            ScriptExpression::PublicKey(key) => self.one_key("pk", key),
            ScriptExpression::Pkh(key) => self.one_key("pkh", key),
            ScriptExpression::Wpkh(key) => self.one_key("wpkh", key),
            ScriptExpression::Combo(key) => self.one_key("combo", key),
            ScriptExpression::RawTr(key) => self.one_key("rawtr", key),
            ScriptExpression::Unused(key) => self.one_key("unused", key),
            ScriptExpression::Multi {
                threshold,
                keys,
                is_sorted,
            } => {
                let name = if *is_sorted { "sortedmulti" } else { "multi" };
                self.multisig(name, *threshold, keys)
            }
            ScriptExpression::MultiA {
                threshold,
                keys,
                is_sorted,
            } => {
                let name = if *is_sorted {
                    "sortedmulti_a"
                } else {
                    "multi_a"
                };
                self.multisig(name, *threshold, keys)
            }
            ScriptExpression::Miniscript(expression) => self.miniscript(expression),
            ScriptExpression::ScriptHash(inner) => self.wrapped("sh", inner),
            ScriptExpression::Wsh(inner) => self.wrapped("wsh", inner),
            ScriptExpression::Taproot {
                internal_key,
                leaves,
            } => self.taproot(internal_key, leaves),
            ScriptExpression::Addr(destination) => {
                let address = encode_destination(destination, self.chain);
                self.in_parentheses("addr", &address);
                Some(())
            }
            ScriptExpression::Raw(script) => {
                self.in_parentheses("raw", &hex_of(script));
                Some(())
            }
        }
    }

    fn in_parentheses(&mut self, name: &str, inside: &str) {
        self.open(name);
        self.text.push_str(inside);
        self.text.push(')');
    }

    fn open(&mut self, name: &str) {
        self.text.push_str(name);
        self.text.push('(');
    }

    fn one_key(&mut self, name: &str, key: &KeyExpression) -> Option<()> {
        let key = self.key(key)?;
        self.in_parentheses(name, &key);
        Some(())
    }

    fn wrapped(&mut self, name: &str, inner: &ScriptExpression) -> Option<()> {
        self.open(name);
        self.expression(inner)?;
        self.text.push(')');
        Some(())
    }

    fn multisig(&mut self, name: &str, threshold: u32, keys: &[KeyExpression]) -> Option<()> {
        self.open(name);
        // Writing to a String cannot fail.
        write!(self.text, "{threshold}").ok()?;
        for key in keys {
            let key = self.key(key)?;
            self.text.push(',');
            self.text.push_str(&key);
        }
        self.text.push(')');
        Some(())
    }

    fn miniscript(&mut self, expression: &DescribedMiniscript) -> Option<()> {
        // Wallets knew their descriptors by this text before it had another form: the keys of a Miniscript stay as they were written.
        let rendering = self.rendering;
        if let Rendering::Public(StringForm::Compatible) = rendering {
            self.rendering = Rendering::Public(StringForm::Public);
        }
        let mut text = core::mem::take(&mut self.text);
        let written = expression.root().write_text(&mut text, |key, text| {
            text.push_str(&self.key(key).ok_or(fmt::Error)?);
            Ok(())
        });
        self.text = text;
        self.rendering = rendering;
        written.ok()
    }

    /// `tr(KEY)` or `tr(KEY,TREE)`, the tree written with braces.
    fn taproot(
        &mut self,
        internal_key: &KeyExpression,
        leaves: &[TapLeafExpression],
    ) -> Option<()> {
        let key = self.key(internal_key)?;
        self.open("tr");
        self.text.push_str(&key);
        if !leaves.is_empty() {
            self.text.push(',');
        }
        let mut braces = Braces::default();
        for leaf in leaves {
            braces.write_before(usize::from(leaf.depth), &mut self.text);
            self.expression(&leaf.script)?;
            braces.write_after(&mut self.text);
        }
        self.text.push(')');
        Some(())
    }

    /// One key expression.
    fn key(&mut self, key: &KeyExpression) -> Option<String> {
        if let KeySource::Musig(musig) = &key.source {
            let steps = self.steps(key, &musig.path, HardenedMarker::Letter);
            return musig_text(musig, &steps, |participant| self.key(participant));
        }
        match self.rendering {
            Rendering::Public(form) => {
                let marker = marker_for(form, key.marker);
                let inner = self.source_public(key, marker);
                Some(prefix_origin(key.origin.as_ref(), marker, &inner))
            }
            Rendering::Private(keys) => {
                let inner = self.source_private(key, keys);
                Some(prefix_origin(key.origin.as_ref(), key.marker, &inner))
            }
            Rendering::Normalized { keys, cache } => {
                render_key_normalized(key, keys, cache, self.chain)
            }
        }
    }

    fn source_public(&self, key: &KeyExpression, marker: HardenedMarker) -> String {
        match &key.source {
            KeySource::Extended {
                root,
                path,
                derivation,
            } => {
                let steps = self.steps(key, path, marker);
                let range = range_suffix(*derivation, marker);
                format!("{}{steps}{range}", root.encode(self.chain))
            }
            KeySource::Single { .. } | KeySource::Musig(_) => {
                render_source_public(&key.source, self.chain, marker)
            }
        }
    }

    /// The private form of a key's source, or its public form when the key is not held.
    fn source_private(&mut self, key: &KeyExpression, keys: &SigningKeys) -> String {
        match &key.source {
            KeySource::Single {
                key: public,
                is_x_only,
            } => {
                let Some(private) = keys.get_as_written(public, *is_x_only) else {
                    return render_source_public(&key.source, self.chain, key.marker);
                };
                self.has_private_key = true;
                private.to_wif(self.chain)
            }
            KeySource::Extended {
                root,
                path,
                derivation,
            } => {
                let Some(private) = extended_private_of(root, keys) else {
                    return self.source_public(key, key.marker);
                };
                self.has_private_key = true;
                let steps = self.steps(key, path, key.marker);
                let range = range_suffix(*derivation, key.marker);
                format!("{}{steps}{range}", private.encode(self.chain))
            }
            KeySource::Musig(_) => render_source_public(&key.source, self.chain, key.marker),
        }
    }
}

/// The text of a key with its private keys that `keys` holds; `None` when it holds none.
pub(super) fn private_key_text(
    key: &KeyExpression,
    keys: &SigningKeys,
    chain: Network,
) -> Option<String> {
    let mut renderer = Renderer::new(chain, Rendering::Private(keys));
    let text = renderer.key(key);
    text.filter(|_| renderer.has_private_key)
}

/// The public text of a key, as it was written.
pub(super) fn public_key_text(key: &KeyExpression, chain: Network) -> String {
    let rendering = Rendering::Public(StringForm::Public);
    let mut renderer = Renderer::new(chain, rendering);
    renderer.key(key).unwrap_or_default()
}

/// The one public text of `branches`, that differ by their paths, as it was written.
pub(super) fn public_key_text_of_branches(branches: &[KeyExpression], chain: Network) -> String {
    let rendering = Rendering::Public(StringForm::Public);
    let mut renderer = Renderer {
        branches: branches_of(branches.iter()),
        ..Renderer::new(chain, rendering)
    };
    let text = branches.first().and_then(|first| renderer.key(first));
    text.unwrap_or_default()
}

/// Whether hardened steps are written with an apostrophe.
fn marker_for(form: StringForm, written: HardenedMarker) -> HardenedMarker {
    match form {
        StringForm::Public => written,
        StringForm::Canonical => HardenedMarker::Letter,
        StringForm::Compatible => HardenedMarker::Apostrophe,
    }
}

pub(super) fn prefix_origin(
    origin: Option<&KeyOrigin>,
    marker: HardenedMarker,
    inner: &str,
) -> String {
    match origin {
        Some(origin) => format!("[{}]{inner}", origin_text(origin, marker)),
        None => inner.to_owned(),
    }
}

/// `fingerprint/path` of an origin.
fn origin_text(origin: &KeyOrigin, marker: HardenedMarker) -> String {
    format!(
        "{}{}",
        hex_of(&origin.fingerprint),
        origin.path.to_suffix(marker)
    )
}

/// The range suffix of an extended key: `/*`, `/*h` or `/*'`.
fn range_suffix(derivation: Derivation, marker: HardenedMarker) -> String {
    match derivation {
        Derivation::NonRanged => String::new(),
        Derivation::Unhardened => "/*".to_owned(),
        Derivation::Hardened => format!("/*{}", marker.character()),
    }
}

fn render_source_public(source: &KeySource, chain: Network, marker: HardenedMarker) -> String {
    match source {
        KeySource::Single { key, is_x_only } => single_key_hex(&key.to_bytes(), *is_x_only),
        KeySource::Extended {
            root,
            path,
            derivation,
        } => format!(
            "{}{}{}",
            root.encode(chain),
            path.to_suffix(marker),
            range_suffix(*derivation, marker)
        ),
        KeySource::Musig(musig) => {
            let text_of = |participant: &KeyExpression| Some(public_key_text(participant, chain));
            let steps = musig.path.to_suffix(HardenedMarker::Letter);
            musig_text(musig, &steps, text_of).unwrap_or_default()
        }
    }
}

/// `musig(KEY,...)/NUM/.../*`, each key as `text_of` writes it, and `steps` after them. None of those is hardened.
fn musig_text(
    musig: &MusigKey,
    steps: &str,
    text_of: impl FnMut(&KeyExpression) -> Option<String>,
) -> Option<String> {
    let participants: Vec<String> = musig
        .participants
        .iter()
        .map(text_of)
        .collect::<Option<_>>()?;
    let marker = HardenedMarker::Letter;
    Some(format!(
        "musig({}){steps}{}",
        participants.join(","),
        range_suffix(musig.derivation, marker)
    ))
}

/// A single key in hex: x-only keys lose their first byte.
fn single_key_hex(bytes: &[u8], is_x_only: bool) -> String {
    let shown = if is_x_only {
        bytes.get(1..).unwrap_or_default()
    } else {
        bytes
    };
    hex_of(shown)
}

/// The extended private key of `root`, when its private key is held.
#[must_use]
pub fn extended_private_of(
    root: &ExtendedPublicKey,
    keys: &SigningKeys,
) -> Option<ExtendedPrivateKey> {
    let private_key = keys.get(&root.public_key.key_id())?.clone();
    Some(ExtendedPrivateKey {
        place: root.place,
        chain_code: root.chain_code.clone(),
        private_key,
    })
}

/// One key in its normalized form.
fn render_key_normalized(
    key: &KeyExpression,
    keys: Option<&SigningKeys>,
    cache: Option<&DescriptorCache>,
    chain: Network,
) -> Option<String> {
    let inner = render_source_normalized(key, keys, cache, chain)?;
    let Some(origin) = key.origin.as_ref() else {
        return Some(inner);
    };
    let origin_part = origin_text(origin, HardenedMarker::Letter);
    // The inner text may itself start with an origin `[xxxxxxxx…`: its fingerprint gives way to the
    // outer one, and its path follows the outer path.
    match inner.strip_prefix('[') {
        Some(inner_origin) => Some(format!("[{origin_part}{}", inner_origin.get(8..)?)),
        None => Some(format!("[{origin_part}]{inner}")),
    }
}

fn render_source_normalized(
    key: &KeyExpression,
    keys: Option<&SigningKeys>,
    cache: Option<&DescriptorCache>,
    chain: Network,
) -> Option<String> {
    let KeySource::Extended {
        root,
        path,
        derivation,
    } = &key.source
    else {
        return Some(render_source_public(&key.source, chain, key.marker));
    };
    if *derivation == Derivation::Hardened {
        return Some(render_source_public(
            &key.source,
            chain,
            HardenedMarker::Letter,
        ));
    }
    let Some(last_hardened) = path.last_hardened_position() else {
        return Some(render_source_public(&key.source, chain, key.marker));
    };
    let split_at = last_hardened.saturating_add(1);
    let (to_hardened, after) = path.steps().split_at_checked(split_at)?;
    let hardened_key = last_hardened_key(key, root, to_hardened, keys, cache)?;
    let origin_path = KeyPath::from_steps(to_hardened.to_vec());
    let rest_path = KeyPath::from_steps(after.to_vec());
    Some(format!(
        "[{}{}]{}{}{}",
        hex_of(&root.fingerprint()),
        origin_path.to_suffix(HardenedMarker::Letter),
        hardened_key.encode(chain),
        rest_path.to_suffix(HardenedMarker::Letter),
        range_suffix(*derivation, HardenedMarker::Letter)
    ))
}

/// The key at the last hardened step: from the cache, or derived from the private key.
fn last_hardened_key(
    key: &KeyExpression,
    root: &ExtendedPublicKey,
    to_hardened: &[ChildNumber],
    keys: Option<&SigningKeys>,
    cache: Option<&DescriptorCache>,
) -> Option<ExtendedPublicKey> {
    if let Some(cached) =
        cache.and_then(|cache| cache.last_hardened_keys.get(&key.expression_index))
    {
        return Some(cached.clone());
    }
    let private = extended_private_of(root, keys?)?;
    let derived = private.derive_path(to_hardened).ok()?;
    Some(derived.to_public())
}

/// Lower-case hex.
#[must_use]
pub fn hex_of(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    // Writing to a String cannot fail.
    write_hex(&mut text, bytes).ok();
    text
}

#[cfg(test)]
mod tests {
    use super::super::parse::{ChecksumRequirement, parse};
    use super::*;

    fn master() -> ExtendedPrivateKey {
        let seed: Vec<u8> = (0_u8..16).collect();
        ExtendedPrivateKey::from_seed(&seed).unwrap()
    }

    fn parse_one(text: &str) -> (Descriptor, SigningKeys) {
        let parsed = parse(text, Network::REGTEST, ChecksumRequirement::Optional).unwrap();
        (parsed.descriptors[0].clone(), parsed.keys)
    }

    #[test]
    fn passing_the_public_string_is_the_text_with_its_checksum() {
        let tpub = master().to_public().encode(Network::REGTEST);
        let text = format!("wpkh([d34db33f/84'/1'/0']{tpub}/0/*)");
        let (descriptor, _) = parse_one(&text);
        let written = descriptor.to_string_public(Network::REGTEST);
        assert_eq!(written, format!("{text}#{}", descriptor_checksum(&text)));
    }

    #[test]
    fn breaking_a_hardened_path_without_key_or_cache_has_no_normalized_form() {
        let tpub = master().to_public().encode(Network::REGTEST);
        let (descriptor, _) = parse_one(&format!("wpkh({tpub}/84h/1h/0h/0/*)"));
        assert_eq!(
            descriptor.to_normalized_string(None, None, Network::REGTEST),
            None
        );
    }

    #[test]
    fn neutral_the_canonical_form_ignores_the_written_marker() {
        let tpub = master().to_public().encode(Network::REGTEST);
        let (apostrophes, _) = parse_one(&format!("pkh({tpub}/44'/1'/0'/0/*)"));
        let (letters, _) = parse_one(&format!("pkh({tpub}/44h/1h/0h/0/*)"));
        assert_eq!(
            apostrophes.to_string_form(StringForm::Canonical, Network::REGTEST),
            letters.to_string_form(StringForm::Canonical, Network::REGTEST)
        );
        assert_ne!(
            apostrophes.to_string_public(Network::REGTEST),
            letters.to_string_public(Network::REGTEST)
        );
    }

    #[test]
    fn inverse_the_private_string_parses_back_to_the_same_descriptor_and_keys() {
        let tprv = master().encode(Network::REGTEST);
        let (descriptor, keys) = parse_one(&format!("tr({tprv}/86h/1h/0h/0/*)"));
        let (private_text, has_private) = descriptor.to_private_string(&keys, Network::REGTEST);
        assert!(has_private);
        assert!(private_text.starts_with(&format!("tr({tprv}/86h/1h/0h/0/*)#")));
        let reparsed = parse(
            &private_text,
            Network::REGTEST,
            ChecksumRequirement::Required,
        )
        .unwrap();
        assert_eq!(reparsed.descriptors[0], descriptor);
        assert_eq!(reparsed.keys, keys);
    }

    #[test]
    fn derived_the_normalized_form_starts_at_the_last_hardened_key() {
        let tprv = master().encode(Network::REGTEST);
        let (descriptor, keys) = parse_one(&format!("wpkh({tprv}/84h/1h/0h/0/*)"));
        let account = master()
            .derive_path(&[
                ChildNumber::hardened(84),
                ChildNumber::hardened(1),
                ChildNumber::hardened(0),
            ])
            .unwrap()
            .to_public()
            .encode(Network::REGTEST);
        let fingerprint = hex_of(&master().to_public().fingerprint());
        let body = format!("wpkh([{fingerprint}/84h/1h/0h]{account}/0/*)");
        assert_eq!(
            descriptor.to_normalized_string(Some(&keys), None, Network::REGTEST),
            Some(format!("{body}#{}", descriptor_checksum(&body)))
        );
    }

    #[test]
    fn derived_a_tree_is_written_back_with_its_braces() {
        let key = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let x_only = &key[2..];
        let text = format!("tr({key},{{pk({x_only}),{{pk({x_only}),pk({x_only})}}}})");
        let (descriptor, _) = parse_one(&text);
        let written = descriptor.to_string_public(Network::REGTEST);
        assert_eq!(written, format!("{text}#{}", descriptor_checksum(&text)));
    }
}
