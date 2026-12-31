// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The Miniscript of descriptors: what is read, what is refused and in which words, and what is written back from a script. The answers are
//! those that another node gave to the same questions.

use crate::ScriptContext;

use super::ExpandedOutput;
use crate::Network;
use crate::descriptor::infer::{infer_descriptor, miniscript_text};
use crate::descriptor::parse::{ChecksumRequirement, ParsedDescriptors, parse};
use bitcoin2050_primitives::hex::{decode as decode_hex, encode as hex_string};

const XPUB: &str = "tpubD6NzVbkrYhZ4WaWSyoBvQwbpLkojyoTZPRsgXELWz3Popb3qkjcJyJUGLnL4qHHoQvao8ESaAstxYSnhyswJ76uZPStJRJCTKvosUCJZL5B";
/// The public keys of the private keys 1 and 2, without the byte of their parity.
const KEY_ONE: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const KEY_TWO: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";

fn read(text: &str) -> Result<ParsedDescriptors, String> {
    let parsed = parse(text, Network::REGTEST, ChecksumRequirement::Optional);
    parsed.map_err(|error| error.message)
}

/// The scripts of the first position of `text`, and what is known behind them.
fn expanded(text: &str) -> ExpandedOutput {
    let parsed = read(text).unwrap();
    let (output, _) = parsed.descriptors[0].expand(0, None, None).unwrap();
    output
}

/// `text` with its keys: `X` for the extended one, `A` and `B` for the others.
fn with_keys(text: &str) -> String {
    let mut written = text.replace('X', XPUB);
    for (name, key) in [('A', KEY_ONE), ('B', KEY_TWO)] {
        for after in [',', ')'] {
            written = written.replace(&format!("({name}{after}"), &format!("(02{key}{after}"));
        }
    }
    written
}

#[test]
fn passing_expressions_are_read_in_a_witness_script_and_in_leaves() {
    for text in [
        "wsh(or_d(pk(A),and_v(v:pkh(B),older(144))))",
        "sh(wsh(and_v(v:pk(X/1/*),pk(B))))",
        "tr(A,pkh(B))",
        "tr(A,{pkh(B),pk(A)})",
        "tr(X/1/*,{pk(A),{and_v(v:pk(B),older(9)),multi_a(1,X/2/*,X/3/*)}})",
        // Keys that cannot be derived here are told apart by their texts.
        "wsh(and_v(v:pk(X/1h/*),pk(X/2h/*)))",
    ] {
        let text = with_keys(text);

        let parsed = read(&text).unwrap_or_else(|error| panic!("{text}: {error}"));

        let written = parsed.descriptors[0].to_string_public(Network::REGTEST);
        assert_eq!(written.split_once('#').unwrap().0, text);
    }
}

/// `<0;1>`: two descriptors, a key without paths in both.
#[test]
fn passing_each_path_makes_a_descriptor() {
    let parsed = read(&with_keys("wsh(and_v(v:pk(X/<0;1>/*),pk(B)))")).unwrap();

    let written = parsed.descriptors.iter().map(|descriptor| {
        let text = descriptor.to_string_public(Network::REGTEST);
        text.split_once('#').unwrap().0.to_owned()
    });
    let each = [
        "wsh(and_v(v:pk(X/0/*),pk(B)))",
        "wsh(and_v(v:pk(X/1/*),pk(B)))",
    ];
    assert_eq!(written.collect::<Vec<_>>(), each.map(with_keys));
}

#[test]
fn breaking_what_is_wrong_is_refused_in_the_words_of_other_nodes() {
    let cases = [
        (
            "wsh(and_v(v:pk(X/1h/*),pk(X/1h/*)))",
            "and_v(v:pk(X/1h/*),pk(X/1h/*)) is not sane: contains duplicate public keys",
        ),
        // Two texts for the same key at the first position.
        (
            "wsh(and_v(v:pk(X/1/*),pk(X/1/0)))",
            "and_v(v:pk(X/1/*),pk(X/1/0)) is not sane: contains duplicate public keys",
        ),
        (
            "wsh(older(1))",
            "older(1) is not sane: witnesses without signature exist",
        ),
        (
            "wsh(and_v(v:pk(A),0))",
            "and_v(v:pk(A),0) is not satisfiable",
        ),
        ("wsh(pk_k(A))", "pk_k(A) is not sane"),
        (
            "wsh(or_d(older(1),pk(A)))",
            "or_d(older(1),pk(A)) is invalid",
        ),
        (
            "and_v(v:pk(A),pk(B))",
            "Miniscript expressions can only be used in wsh or tr.",
        ),
        (
            "sh(and_v(v:pk(A),older(1)))",
            "Miniscript expressions can only be used in wsh or tr.",
        ),
        ("wsh(foo(A))", "A function is needed within P2WSH"),
        (
            "tr(A,foo(A))",
            "'foo(A)' is not a valid descriptor function",
        ),
        ("wsh(and_v(v:pk(zz),pk(B)))", "key 'zz' is not valid"),
        (
            "wsh(and_v(v:pk(X/<0;1>/*),pk(X/<2;3;4>/*)))",
            "Miniscript: Multipath derivation paths have mismatched lengths",
        ),
    ];
    for (text, message) in cases {
        assert_eq!(read(&with_keys(text)), Err(with_keys(message)), "{text}");
    }
}

/// The parity of a key says nothing in a leaf, but two keys that differ by it alone are two keys.
#[test]
fn neutral_the_parity_of_a_key_of_a_leaf_changes_no_script() {
    let leaf = |first: &str| format!("tr({KEY_ONE},and_v(v:pk({first}{KEY_ONE}),pk({KEY_TWO})))");
    let without_parity = expanded(&leaf(""));
    for parity in ["02", "03"] {
        assert_eq!(
            expanded(&leaf(parity)).script_pubkeys,
            without_parity.script_pubkeys
        );
    }
    let both = format!("tr({KEY_ONE},and_v(v:pk({KEY_ONE}),pk(03{KEY_ONE})))");
    assert_eq!(read(&both).map(|parsed| parsed.descriptors.len()), Ok(1));
}

/// A script that hides its conditions behind a hash is written back as the descriptor that made it, with where its keys come from.
#[test]
fn inverse_a_script_is_written_back_as_its_descriptor() {
    for text in [
        "wsh(or_d(pk(X/7/*),and_v(v:pkh(B),older(144))))",
        "sh(wsh(thresh(2,pk(X/1/*),s:pk(X/2/*),sln:after(900000))))",
        "tr(X/3/*,{and_v(v:pkh(X/4/*),older(9)),pk(B)})",
    ] {
        let output = expanded(&with_keys(text));
        let script = &output.script_pubkeys[0];

        let written = infer_descriptor(script, &output).unwrap();

        assert_eq!(expanded(&written).script_pubkeys[0], *script, "{written}");
    }
}

/// `or_d(pk(A),older(144))`, that anybody spends after a day, and the script of a key whose hash alone is known.
#[test]
fn derived_only_what_a_wallet_should_be_paid_by_is_written_back() {
    let checked = format!("2102{KEY_ONE}ac");
    let nobody_known = ExpandedOutput::default();
    let written = |script: String| {
        let script = decode_hex(&script).unwrap();
        miniscript_text(&script, ScriptContext::WitnessV0, &nobody_known)
    };

    let with_a_key = format!("{checked}73642102{KEY_TWO}ad029000b268");
    let without_any = format!("{checked}7364029000b268");
    let hidden_key = format!("{checked}736476a914{}88ad029000b268", hex_string(&[6; 20]));

    let text = format!("or_d(pk(02{KEY_ONE}),and_v(v:pk(02{KEY_TWO}),older(144)))");
    assert_eq!(written(with_a_key), Some(text));
    assert_eq!(written(without_any), None);
    assert_eq!(written(hidden_key), None);
}

/// One warning for each lock that is read shorter than it is written. The one that waits for no unit at all is told by `misleading_locks`
/// alone: who asks a node for its warnings has the same as elsewhere.
#[test]
fn neutral_the_warnings_of_a_descriptor_are_those_of_the_other_nodes() {
    let warnings = |lock: u32| {
        let text = with_keys(&format!("wsh(and_v(v:pk(A),older({lock})))"));
        read(&text).unwrap().descriptors[0].warnings()
    };
    let told = "height-based relative locktime: older(65536) > 65535 blocks is unsafe";
    assert_eq!(warnings(65_536), [told]);
    assert!(warnings(1 << 22).is_empty() && warnings(144).is_empty());
}
