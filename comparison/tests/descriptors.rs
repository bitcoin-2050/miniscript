// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Descriptors made at random, read, derived and written by both crates. `CASES=100000` asks for more of them than the usual two thousand.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

#[path = "../../tests/support/mod.rs"]
mod support;

use std::collections::BTreeMap;

use bitcoin2050_miniscript::descriptor::display::StringForm;
use bitcoin2050_miniscript::descriptor::{
    ChecksumRequirement, DerivedDescriptor, Descriptor, OutputDescriptor, WalletKey, WalletPolicy,
    parse,
};
use bitcoin2050_miniscript::keys::extended::ExtendedPrivateKey;
use bitcoin2050_miniscript::{Allowed, Expression, Fragment, Miniscript, Network, ScriptContext};
use miniscript::bitcoin::secp256k1::Secp256k1;
use miniscript::bitcoin::{Network as TheirNetwork, ScriptBuf};
use miniscript::descriptor::WalletPolicy as TheirWalletPolicy;
use miniscript::{Descriptor as TheirDescriptor, DescriptorPublicKey};
use support::random::{self, Random};

const POSITIONS: [u32; 3] = [0, 7, 2_147_483_647];
const NETWORK: Network = Network::MAINNET;

fn case_count() -> usize {
    let asked = std::env::var("CASES").ok();
    asked.map_or(2_000, |count| count.parse().unwrap())
}

/// Key expressions of every kind that both crates read, for keys that nobody uses.
struct KeyMaker {
    masters: Vec<ExtendedPrivateKey>,
}

impl KeyMaker {
    fn new() -> KeyMaker {
        let seeds = (1..=12_u8).map(|byte| [byte; 32]);
        let masters = seeds.map(|seed| ExtendedPrivateKey::from_seed(&seed).unwrap());
        KeyMaker {
            masters: masters.collect(),
        }
    }

    /// The key number `number`, written in one of the ways there are.
    fn text(&self, random: &mut Random, number: usize, context: ScriptContext) -> String {
        let master = &self.masters[number % self.masters.len()];
        let public = master.to_public();
        let origin = ["", "[deadbeef/48h/0h]", "[01020304]"][random.below(3)];
        let path = ["", "/0", "/1/2147483647", "/0/*", "/*", "/3/4/*"][random.below(6)];
        if random.below(3) > 0 {
            return format!("{origin}{}{path}", public.encode(NETWORK));
        }
        let compressed = public.public_key.to_bytes();
        let bytes = if context == ScriptContext::Tapscript && random.below(2) == 0 {
            &compressed[1..]
        } else {
            &compressed[..]
        };
        let digits = support::digits_of(bytes);
        format!("{origin}{digits}")
    }

    /// `expression` with a key of a wallet in the place of each name, a different one for each.
    fn with_keys(&self, random: &mut Random, expression: &support::Expression) -> Option<String> {
        let mut texts: BTreeMap<Vec<u8>, String> = BTreeMap::new();
        for key in expression.keys() {
            let number = texts.len();
            if number == self.masters.len() {
                return None;
            }
            let text = || self.text(random, number, expression.context());
            texts.entry(key.clone()).or_insert_with(text);
        }
        Some(expression.map_keys(|key| texts[key].clone()).to_string())
    }
}

/// Whether the other crate types a part otherwise: `d:` in a leaf, where the network makes sure that it leaves an exact 1.
fn is_typed_otherwise(expression: &support::Expression) -> bool {
    let mut parts = expression.expressions();
    let is_in_a_leaf = expression.context() == ScriptContext::Tapscript;
    is_in_a_leaf && parts.any(|part| part.fragment() == Fragment::DupIf)
}

/// A sane expression of `context`, with the keys of wallets.
fn script_text(random: &mut Random, keys: &KeyMaker, context: ScriptContext) -> String {
    loop {
        let text = random::text(random, context);
        let Some(read) = support::read_unless_too_long(&text, context) else {
            continue;
        };
        if read.check().is_ok()
            && !is_typed_otherwise(&read)
            && let Some(written) = keys.with_keys(random, &read)
        {
            return written;
        }
    }
}

fn multi_text(random: &mut Random, keys: &KeyMaker, context: ScriptContext, most: usize) -> String {
    let key_count = random.below(most) + 1;
    let threshold = random.below(key_count) + 1;
    // The other crate has no `sortedmulti_a`.
    let name = if context == ScriptContext::Tapscript {
        "multi_a"
    } else {
        ["multi", "sortedmulti"][random.below(2)]
    };
    let keys = support::listed(key_count, |number| keys.text(random, number, context));
    format!("{name}({threshold}{keys})")
}

/// Either of the two kinds of scripts.
fn inner_text(random: &mut Random, keys: &KeyMaker, context: ScriptContext) -> String {
    if random.below(3) == 0 {
        multi_text(random, keys, context, 5)
    } else {
        script_text(random, keys, context)
    }
}

fn tree_text(random: &mut Random, keys: &KeyMaker, depth: usize) -> String {
    if depth == 0 || random.below(3) == 0 {
        return inner_text(random, keys, ScriptContext::Tapscript);
    }
    let left = tree_text(random, keys, depth - 1);
    format!("{{{left},{}}}", tree_text(random, keys, depth - 1))
}

fn descriptor_text(random: &mut Random, keys: &KeyMaker) -> String {
    use ScriptContext::{Bare, Legacy, Tapscript, WitnessV0};
    match random.below(10) {
        0 => format!("pk({})", keys.text(random, 0, Bare)),
        1 => format!("pkh({})", keys.text(random, 0, Legacy)),
        2 => format!("wpkh({})", keys.text(random, 0, WitnessV0)),
        3 => format!("sh(wpkh({}))", keys.text(random, 0, WitnessV0)),
        4 => format!("sh({})", multi_text(random, keys, Legacy, 5)),
        5 => format!("sh(wsh({}))", inner_text(random, keys, WitnessV0)),
        6 | 7 => format!("wsh({})", inner_text(random, keys, WitnessV0)),
        8 => format!("tr({})", keys.text(random, 0, Tapscript)),
        _ => {
            let internal_key = keys.text(random, 11, Tapscript);
            format!("tr({internal_key},{})", tree_text(random, keys, 3))
        }
    }
}

fn read_ours(text: &str) -> Descriptor {
    let read = parse(text, NETWORK, ChecksumRequirement::Optional);
    let read = read.unwrap_or_else(|error| panic!("{text}: {error}"));
    assert_eq!(read.descriptors.len(), 1);
    read.descriptors.into_iter().next().unwrap()
}

fn read_theirs(text: &str) -> TheirDescriptor<DescriptorPublicKey> {
    let read = text.parse();
    read.unwrap_or_else(|error| panic!("{text}: {error}"))
}

/// The script that the hash of the output hides, or the output script itself.
fn script_behind(derived: &DerivedDescriptor) -> Vec<u8> {
    let behind = derived.witness_script().or_else(|| derived.redeem_script());
    behind.unwrap_or_else(|| derived.script_pubkey())
}

#[test]
fn passing_both_crates_derive_the_same_outputs() {
    let keys = KeyMaker::new();
    let mut random = Random::new(61);
    for _ in 0..case_count() {
        let text = descriptor_text(&mut random, &keys);
        let (ours, theirs) = (read_ours(&text), read_theirs(&text));
        assert_eq!(ours.is_range(), theirs.has_wildcard(), "{text}");
        for position in POSITIONS {
            let our_output = ours.at(position).unwrap();
            let their_output = theirs.at_derivation_index(position).unwrap();
            let their_script = their_output.script_pubkey();
            assert_eq!(
                our_output.script_pubkey(),
                their_script.to_bytes(),
                "{text}"
            );
            let their_address = their_output.address(TheirNetwork::Bitcoin).ok();
            let their_address = their_address.map(|address| address.to_string());
            assert_eq!(our_output.address(NETWORK), their_address, "{text}");
            if let Ok(script) = their_output.explicit_script() {
                assert_eq!(script_behind(&our_output), script.to_bytes(), "{text}");
            }
        }
    }
}

/// What ECDSA signatures sign, and what an input holds before anybody signs.
#[test]
fn derived_both_crates_sign_the_same_script() {
    let keys = KeyMaker::new();
    let mut random = Random::new(67);
    let mut nested = 0;
    for _ in 0..case_count() {
        let text = descriptor_text(&mut random, &keys);
        let ours = read_ours(&text).at(7).unwrap();
        let theirs = read_theirs(&text).at_derivation_index(7).unwrap();
        let their_code = theirs.script_code().ok().map(ScriptBuf::into_bytes);
        assert_eq!(ours.script_code(), their_code, "{text}");
        let script_sig = theirs.unsigned_script_sig().into_bytes();
        nested += usize::from(!script_sig.is_empty());
        assert_eq!(ours.unsigned_script_sig(), script_sig, "{text}");
    }
    assert!(nested > 0);
}

/// A key by itself: read, written, equal, and in the same place of the same policy.
#[test]
fn inverse_both_crates_read_the_same_key_by_itself() {
    let keys = KeyMaker::new();
    let mut random = Random::new(68);
    let contexts = [ScriptContext::WitnessV0, ScriptContext::Tapscript];
    for _ in 0..case_count() {
        let number = random.below(keys.masters.len());
        let context = contexts[random.below(contexts.len())];
        let mut text = keys.text(&mut random, number, context);
        text = text.replace("48h/0h", "48'/0'");
        if random.below(3) == 0 {
            text = text.replace("/0/*", "/<0;1>/*");
        }
        let ours: WalletKey = text.parse().unwrap();
        let theirs: DescriptorPublicKey = text.parse().unwrap();
        assert_eq!(ours.to_string(), theirs.to_string());
        assert_eq!(theirs.to_string().parse::<WalletKey>().unwrap(), ours);
        let branches = theirs.into_single_keys();
        assert_eq!(ours.branches().len(), branches.len(), "{text}");
        for (own, other) in ours.branches().iter().zip(branches) {
            let own_key = own.derive(3, context).unwrap();
            let other_key = other.at_derivation_index(3).unwrap();
            let other_key = other_key.derive_public_key(&Secp256k1::verification_only());
            let other_bytes = other_key.to_bytes();
            let from = other_bytes.len() - own_key.bytes().len();
            assert_eq!(own_key.bytes(), &other_bytes[from..], "{text}");
        }
    }
}

/// The text of each is read by the other, with the same checksum: they write `h` and `'` for a hardened step as each likes.
#[test]
fn inverse_both_crates_write_what_the_other_reads() {
    let keys = KeyMaker::new();
    let mut random = Random::new(62);
    for _ in 0..case_count() {
        let text = descriptor_text(&mut random, &keys);
        let (ours, theirs) = (read_ours(&text), read_theirs(&text));
        let our_text = ours.to_string_form(StringForm::Canonical, NETWORK);
        assert_eq!(read_theirs(&our_text), theirs, "{text}");
        assert_eq!(read_ours(&theirs.to_string()).at(1), ours.at(1), "{text}");
        let generic = OutputDescriptor::parse(&our_text, |key| Some(key.to_owned())).unwrap();
        assert_eq!(generic.to_string(), our_text);
    }
}

/// `sh()` takes any expression in the other crate, and in ours when it is read with keys of any type.
#[test]
fn passing_both_crates_take_any_expression_behind_the_hash_of_a_script() {
    let mut random = Random::new(63);
    let mut read_count = 0;
    while read_count < case_count() / 4 {
        let text = format!("sh({})", random::text(&mut random, ScriptContext::Legacy));
        let read_key = |name: &str| Some(name.to_owned());
        let Ok(ours) = OutputDescriptor::parse(&text, read_key) else {
            continue;
        };
        let theirs = text.parse::<TheirDescriptor<String>>();
        let theirs = theirs.unwrap_or_else(|error| panic!("{text}: {error}"));
        assert_eq!(ours.to_string(), theirs.to_string());
        assert_eq!(
            ours.keys(),
            theirs
                .iter_pk()
                .collect::<Vec<_>>()
                .iter()
                .collect::<Vec<_>>()
        );
        read_count += 1;
    }
}

#[test]
fn breaking_both_crates_refuse_the_same_broken_texts() {
    const NO_FRAGMENT: &str = "no fragment has this name";
    const OUT_OF_PLACE: &str = "a bracket or a comma is out of place";
    for (text, reason) in [
        ("wsh(pk(A)", "')' is missing"),
        ("wsh(pk(A)))", "the expression is over before the text"),
        ("wsh()", NO_FRAGMENT),
        ("tr(A,)", NO_FRAGMENT),
        ("tr(A,{pk(B)})", OUT_OF_PLACE),
        ("tr(A,{pk(B),pk(C),pk(D)})", OUT_OF_PLACE),
        ("tr(A,{pk(B),pk(C)", OUT_OF_PLACE),
        ("tr(A,pk(B),pk(C))", OUT_OF_PLACE),
        (
            "wsh(sortedpk(A))",
            "only the keys of multi and multi_a are sorted",
        ),
        (
            "wsh(pk(A))#aaaaaaaa",
            "does not match computed checksum '5wp9m2z3'",
        ),
        ("nothing(A)", NO_FRAGMENT),
        ("wsh(wpkh(A))", NO_FRAGMENT),
        ("tr({pk(A),pk(B)})", "is no key"),
        ("pkh(A,B)", "\"A,B\" is no key"),
    ] {
        let Err(their_refusal) = text.parse::<TheirDescriptor<String>>() else {
            panic!("the other crate reads {text}");
        };
        assert_ne!(their_refusal.to_string(), "");
        let read_key = |name: &str| (!name.contains(',')).then(|| name.to_owned());
        let refused = OutputDescriptor::parse(text, read_key).unwrap_err();
        assert!(refused.to_string().ends_with(reason), "{text}: {refused}");
    }
    let read = OutputDescriptor::parse("wsh(pk(A))", |name| Some(name.to_owned())).unwrap();
    assert_eq!(read.keys(), ["A"]);
}

/// A flaw that is accepted in one is accepted in the other.
#[test]
fn neutral_what_is_accepted_on_demand_is_written_the_same() {
    let context = ScriptContext::WitnessV0;
    let text = "or_i(sha256(1111111111111111111111111111111111111111111111111111111111111111),and_v(v:pk(A),pk(A)))";
    let read_key = |name: &str| Some(name.to_owned());
    assert!(Miniscript::parse(text, context, read_key).is_err());
    let ours = Miniscript::parse_allowing(text, context, Allowed::EVERYTHING, read_key).unwrap();
    let everything = miniscript::ExtParams::allow_all();
    let theirs =
        miniscript::Miniscript::<String, miniscript::Segwitv0>::from_str_ext(text, &everything)
            .unwrap();
    assert_eq!(ours.to_string(), theirs.to_string());
}

/// What a spending weighs at most, before anybody signs. The other crate counts as well the ways that a stranger can change, which showing a secret
/// makes.
#[test]
fn derived_both_crates_weigh_the_same_spending() {
    let keys = KeyMaker::new();
    let mut random = Random::new(64);
    let mut compared = 0;
    for _ in 0..case_count() {
        let text = descriptor_text(&mut random, &keys);
        let ours = OutputDescriptor::parse(&text, |key| Some(key.to_owned())).unwrap();
        let is_counted_otherwise = |part: Expression<'_, String>| {
            let fragment = part.fragment();
            !part.hash().is_empty() || matches!(fragment, Fragment::DupIf | Fragment::False)
        };
        let mut scripts = ours.scripts().into_iter();
        if scripts.any(|script| script.expression().expressions().any(is_counted_otherwise)) {
            continue;
        }
        let theirs = read_theirs(&text).max_weight_to_satisfy().unwrap();
        let theirs = usize::try_from(theirs.to_wu()).unwrap();
        let weight = ours.max_spending_weight().unwrap();
        // The other crate adds some bytes to a `thresh`.
        let is_less = text.contains("thresh(") && weight < theirs;
        assert!(weight == theirs || is_less, "{text}: {weight}, {theirs}");
        compared += 1;
    }
    assert!(compared > case_count() / 3, "{compared}");
}

/// The policy of a wallet, from its descriptor: both write the same shape, and find the same keys.
#[test]
fn inverse_both_crates_find_the_same_wallet_policy() {
    let keys = KeyMaker::new();
    let mut random = Random::new(65);
    let mut found = 0;
    while found < case_count() / 4 {
        let without_keys = random::text(&mut random, ScriptContext::WitnessV0);
        let context = ScriptContext::WitnessV0;
        let read = support::read_unless_too_long(&without_keys, context);
        let Some(expression) = read.filter(|read| read.check().is_ok()) else {
            continue;
        };
        let names: Vec<Vec<u8>> = expression.keys().to_vec();
        // `or_i(0,0)` has two short forms.
        let has_a_zero = |part: Expression<'_, Vec<u8>>| part.fragment() == Fragment::False;
        if names.len() > keys.masters.len() || expression.expressions().any(has_a_zero) {
            continue;
        }
        let first_step = random.below(3);
        let written = expression.map_keys(|key| {
            let number = names.iter().position(|name| name == key).unwrap();
            let public = keys.masters[number].to_public().encode(NETWORK);
            let origin = ["", "[deadbeef/48'/0']"][number % 2];
            format!("{origin}{public}/<{first_step};{}>/*", first_step + 1)
        });
        let text = format!("wsh({written})");
        let parsed = parse(&text, NETWORK, ChecksumRequirement::Optional).unwrap();
        let ours = WalletPolicy::from_parsed(&parsed).unwrap();
        let theirs = TheirWalletPolicy::from_descriptor(&read_theirs(&text)).unwrap();

        assert_eq!(ours.template().to_string(), theirs.to_string(), "{text}");
        let our_keys: Vec<String> = ours.keys().iter().map(|key| key.to_text(NETWORK)).collect();
        let their_keys: Vec<String> = theirs.key_info().iter().map(ToString::to_string).collect();
        assert_eq!(our_keys, their_keys);

        let change = theirs
            .into_descriptor()
            .unwrap()
            .into_single_descriptors()
            .unwrap();
        let their_change = change[1].at_derivation_index(9).unwrap().script_pubkey();
        assert_eq!(
            ours.change().unwrap().at(9).unwrap().script_pubkey(),
            their_change.to_bytes()
        );
        found += 1;
    }
}
