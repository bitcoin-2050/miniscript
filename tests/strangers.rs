// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The largest expressions that a stranger can send: as deep, as wide or as full of choices as a script allows.

mod support;

use std::cell::Cell;
use std::thread;

use bitcoin2050_miniscript::{
    Flaw, Miniscript, ParseErrorReason, Satisfier, ScriptContext, ScriptError, Unsatisfied,
};

use ScriptContext::{Tapscript, WitnessV0};
use support::{Wallet, key_named, read, script_of, signature_of, text_of};

/// Less than a thread ever has: a function that called itself for each level would need a hundred times more.
const SMALL_STACK_BYTES: usize = 64 * 1024;
/// The most elements of a stack.
const MAX_STACK_ELEMENTS: usize = 1_000;
/// Two witnesses are compared for the first part of a `thresh`, one more for each of the next, and none once they are all too long.
const MOST_COMPARISONS: usize = (MAX_STACK_ELEMENTS + 2) * (MAX_STACK_ELEMENTS + 3) / 2;

/// It signs with every key, and counts the witnesses that are compared, up to `most`.
struct Counting {
    compared: Cell<usize>,
    most: usize,
}

impl Counting {
    fn up_to(most: usize) -> Counting {
        Counting {
            compared: Cell::new(0),
            most,
        }
    }
}

impl Satisfier<Vec<u8>> for Counting {
    fn sign(&self, key: &Vec<u8>) -> Option<Vec<u8>> {
        Some(signature_of(key))
    }

    fn allows_comparisons(&self, count: usize) -> bool {
        self.compared.set(self.compared.get() + count);
        self.compared.get() <= self.most
    }
}

/// `thresh(threshold, ...)`, whose first part is `first`, with `count` others.
fn thresh(threshold: usize, first: &str, other: impl Fn(usize) -> String, count: usize) -> String {
    let others: Vec<String> = (0..count)
        .map(|place| format!(",{}", other(place)))
        .collect();
    format!("thresh({threshold},{first}{})", others.concat())
}

/// Reading, checking, writing and spending an expression of more than 300,000 levels takes no more stack than a flat one.
#[test]
fn derived_a_deep_expression_takes_no_more_stack_than_a_flat_one() {
    let work = || {
        let levels = Tapscript.max_script_bytes() - 40;
        let text = format!("{}:pk(A)", "n".repeat(levels));
        let expression = read(&text, Tapscript);
        assert_eq!(text_of(&expression), text);
        assert_eq!(expression.check(), Ok(()));
        let script = script_of(&expression);
        let read_key = |key: &[u8]| Some(key.to_vec());
        let back = Miniscript::from_script(&script, Tapscript, read_key, |_| None).unwrap();
        assert_eq!(back, expression);
        let wallet = Wallet::with_keys(&["A"], Tapscript);
        assert_eq!(back.satisfy(&wallet).unwrap().len(), 1);
    };
    let thread = thread::Builder::new().stack_size(SMALL_STACK_BYTES);
    thread.spawn(work).unwrap().join().unwrap();
}

/// With one more key no stack holds the signatures. It is said before any money is sent, and no witness is found.
#[test]
fn breaking_a_thresh_that_no_stack_holds_is_not_sane_and_not_spent() {
    let keys = |count: usize| {
        let text = thresh(1, "pk(A)", |place| format!("s:pk(K{place})"), count - 1);
        read(&text, Tapscript)
    };
    let flaw = |expression: &support::Expression| expression.check().map_err(|insane| insane.flaw);

    // The keys come one at a time above the signatures.
    assert_eq!(flaw(&keys(MAX_STACK_ELEMENTS - 1)), Ok(()));
    assert_eq!(flaw(&keys(MAX_STACK_ELEMENTS + 1)), Err(Flaw::TooCostly));
    let signer = Counting::up_to(usize::MAX);
    let refused = keys(9_000).satisfy(&signer);
    assert_eq!(refused, Err(Unsatisfied::Missing));
    assert!(
        signer.compared.get() <= MOST_COMPARISONS,
        "{}",
        signer.compared.get()
    );
}

/// An expression that goes on for ever is left where its script becomes too long, before the rest of it is read: whatever it is made of.
#[test]
fn breaking_an_endless_text_is_left_where_its_script_is_too_long() {
    let long_hash = "11".repeat(32);
    let short_hash = "22".repeat(20);
    // What is repeated, and the bytes of the script for each time.
    let endless = [
        ("and_v(v:older(9),".to_owned(), 2),
        ("and_v(v:after(1000),".to_owned(), 4),
        ("and_v(v:pk(A),".to_owned(), 35),
        ("and_v(v:pkh(A),".to_owned(), 25),
        (format!("and_v(v:sha256({long_hash}),"), 39),
        (format!("and_v(v:hash160({short_hash}),"), 27),
        ("and_v(v:multi(1,A),".to_owned(), 37),
        ("and_v(vl:pk(A),".to_owned(), 39),
        ("and_v(vu:pk(A),".to_owned(), 39),
        ("and_v(tv:pk(A),".to_owned(), 36),
        ("and_v(v:and_n(pk(A),1),".to_owned(), 40),
        ("or_d(0,".to_owned(), 4),
    ];
    for (part, script_bytes) in endless {
        let fitting = WitnessV0.max_script_bytes() / script_bytes;
        let text = part.repeat(2 * fitting);

        let error =
            Miniscript::parse_unchecked(&text, WitnessV0, |name| key_named(name, WitnessV0))
                .unwrap_err();

        assert_eq!(error.reason, ParseErrorReason::TooLong, "{part}");
        assert_eq!(error.position / part.len(), fitting, "{part}");
    }
    // One part more of a `thresh`, `a:0`, takes four bytes: an operation to add, two to put it aside, and the 0. Before them, 35 for the key and
    // two for the threshold.
    let (first, other) = ("thresh(1,pk(A)", ",a:0");
    let text = format!("{first}{}", other.repeat(2_000));
    let error = Miniscript::parse_unchecked(&text, WitnessV0, |name| key_named(name, WitnessV0));
    let error = error.unwrap_err();
    assert_eq!(error.reason, ParseErrorReason::TooLong);
    let fitting = (WitnessV0.max_script_bytes() - 37) / 4;
    assert_eq!((error.position - first.len()) / other.len(), fitting);
}

/// `and_v` adds no byte to a script, and each of its two parts does: a text that opens more of them than a script can hold is left there.
#[test]
fn breaking_an_endless_and_v_is_left_where_no_script_can_hold_its_parts() {
    // Each time, one more part is awaited, or two.
    for (part, awaited) in [("and_v(", 1), ("and_v(v:", 1), ("and_v(v:and_v(", 2)] {
        let text = part.repeat(2 * WitnessV0.max_script_bytes());

        let error =
            Miniscript::parse_unchecked(&text, WitnessV0, |name| key_named(name, WitnessV0))
                .unwrap_err();

        assert_eq!(error.reason, ParseErrorReason::TooLong, "{part}");
        let fitting = WitnessV0.max_script_bytes() / awaited;
        let left_at = error.position / part.len();
        assert!(
            (fitting - 2..=fitting).contains(&left_at),
            "{part}: {left_at}"
        );
    }
}

/// Whoever has worked enough says so, and is left alone at once.
#[test]
fn breaking_a_signer_that_has_worked_enough_is_not_asked_for_more() {
    // The first keys alone would be enough for one signature: what was found when the work stops is no witness.
    for threshold in [1, 400] {
        let text = thresh(threshold, "pk(A)", |place| format!("s:pk(K{place})"), 900);
        let expression = read(&text, Tapscript);
        let signer = Counting::up_to(1_000);

        let refused = expression.satisfy(&signer);

        assert_eq!(refused, Err(Unsatisfied::Missing));
        assert!(signer.compared.get() < 1_100, "{}", signer.compared.get());
    }
}

/// Parts that take nothing and are never satisfied add nothing to what a spending costs, however many there are.
#[test]
fn neutral_parts_that_never_count_add_no_cost() {
    let expression = read(&thresh(1, "pk(A)", |_| "a:0".to_owned(), 80_000), Tapscript);

    let costs = expression.costs().unwrap();

    assert_eq!((costs.witness_elements, costs.witness_bytes), (1, 66));
}

/// A script full of nothing is refused where it stops being an expression, whatever its length.
#[test]
fn inverse_the_largest_scripts_are_read_or_refused() {
    let largest = Tapscript.max_script_bytes();
    let read_script = |script: &[u8]| {
        let read_key = |key: &[u8]| Some(key.to_vec());
        Miniscript::from_script(script, Tapscript, read_key, |_| None)
    };
    // 0 before 0 before 0: a `v:` is missing between them.
    let zeros = read_script(&vec![0; largest]).unwrap_err();
    assert!(
        matches!(zeros, ScriptError::NotMiniscript { .. }),
        "{zeros}"
    );
    let ends = read_script(&vec![0x68; largest]).unwrap_err();
    assert_eq!(ends, ScriptError::NotMiniscript { position: 0 });
    let wide = read(&thresh(1, "pk(A)", |_| "a:0".to_owned(), 80_000), Tapscript);
    assert_eq!(read_script(&script_of(&wide)), Ok(wide));
    let too_long = read_script(&vec![0; largest + 1]).unwrap_err();
    assert_eq!(
        too_long,
        ScriptError::TooLong {
            length: largest + 1
        }
    );
}
