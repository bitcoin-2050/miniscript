// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What is refused, and what is said of it: a text, a script, an expression, a key, a witness.

mod support;

use bitcoin2050_miniscript::{
    Error, Flaw, HashKind, Insane, Miniscript, ParseError, ParseErrorReason, Satisfier,
    ScriptContext, ScriptError, Unsatisfied,
};

use ParseErrorReason::{
    BadHash, BadNumber, BadThreshold, Expected, TextLeft, TooLong, TooManyKeys, UnknownFragment,
    UnknownKey, UnknownWrapper, VerifiedTwice, WrongContext,
};
use ScriptContext::{Tapscript, WitnessV0};
use support::{
    Expression, Wallet, fake_hash160, key_named, read, read_any, script_of, signature_of, spend,
    text_of,
};

const OP_VERIFY: u8 = 0x69;
const OP_SWAP: u8 = 0x7c;
const OP_EQUAL: u8 = 0x87;
const OP_NUMEQUAL: u8 = 0x9c;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKMULTISIG: u8 = 0xae;
const OP_CHECKSEQUENCEVERIFY: u8 = 0xb2;

fn parse_error(text: &str, context: ScriptContext) -> Option<(usize, ParseErrorReason)> {
    let read = Miniscript::parse_unchecked(text, context, |name| key_named(name, context));
    read.err().map(|error| (error.position, error.reason))
}

#[test]
fn breaking_a_text_that_is_no_expression_says_what_and_where() {
    let hash = "11".repeat(32);
    let cases = [
        (String::new(), 0, UnknownFragment),
        ("pk".to_owned(), 0, UnknownFragment),
        ("pk_z(A)".to_owned(), 0, UnknownFragment),
        ("or_d(pk(A),PK(B))".to_owned(), 11, UnknownFragment),
        ("vs:v(1)".to_owned(), 3, UnknownFragment),
        (":pk(A)".to_owned(), 0, UnknownFragment),
        ("avx:pk(A)".to_owned(), 2, UnknownWrapper),
        ("Z:pk(A)".to_owned(), 0, UnknownWrapper),
        ("tvv:pk(A)".to_owned(), 2, VerifiedTwice),
        ("and_v(v:pk(A)".to_owned(), 13, Expected(',')),
        ("and_v(v:pk(A))".to_owned(), 13, Expected(',')),
        ("and_v(v:pk(A),pk(B)".to_owned(), 19, Expected(')')),
        ("and_v(v:pk(A),pk(B),pk(C))".to_owned(), 19, Expected(')')),
        ("thresh(1,pk(A)".to_owned(), 14, Expected(')')),
        ("thresh(1)".to_owned(), 7, Expected(',')),
        ("pk(A".to_owned(), 3, Expected(')')),
        ("multi(1,A,B".to_owned(), 10, Expected(')')),
        ("0,".to_owned(), 1, TextLeft),
        ("1pk(B)".to_owned(), 1, TextLeft),
        ("pk(A)B".to_owned(), 3, Expected(')')),
        // As far as the expression goes, its last parenthesis is the one that closes it.
        ("pk(A)pk(B)".to_owned(), 3, UnknownKey),
        ("older(9)(9)".to_owned(), 6, BadNumber),
        ("pk()".to_owned(), 3, UnknownKey),
        ("pk(A,B)".to_owned(), 3, UnknownKey),
        ("pk(a(b)c)".to_owned(), 3, UnknownKey),
        ("multi(1,A,)".to_owned(), 10, UnknownKey),
        (format!("sha256({})", &hash[2..]), 7, BadHash),
        (format!("ripemd160({hash})"), 10, BadHash),
        (format!("sha256({}xy)", &hash[2..]), 7, BadHash),
        // The first letter that is no digit.
        (format!("sha256({}0g)", &hash[2..]), 7, BadHash),
        ("older()".to_owned(), 6, BadNumber),
        ("older(0)".to_owned(), 6, BadNumber),
        ("older(+1)".to_owned(), 6, BadNumber),
        ("older(-1)".to_owned(), 6, BadNumber),
        ("older(2147483648)".to_owned(), 6, BadNumber),
        ("after(4294967296)".to_owned(), 6, BadNumber),
        ("thresh(0,pk(A))".to_owned(), 7, BadNumber),
        ("multi(0,A)".to_owned(), 6, BadNumber),
        ("multi(3,A,B)".to_owned(), 6, BadThreshold),
        ("thresh(3,pk(A),s:pk(B))".to_owned(), 23, BadThreshold),
        ("multi_a(1,A)".to_owned(), 8, WrongContext),
    ];
    for (text, position, reason) in cases {
        assert_eq!(
            parse_error(&text, WitnessV0),
            Some((position, reason)),
            "{text}"
        );
    }
    assert_eq!(
        parse_error("multi(1,A)", Tapscript),
        Some((6, WrongContext))
    );
}

/// The largest lock, the most keys and the largest script are read; one more of each is not.
#[test]
fn breaking_one_more_than_the_most_is_refused() {
    let keys = |count: usize| {
        let keys: Vec<String> = (0..count).map(|number| format!(",K{number}")).collect();
        keys.concat()
    };
    let (twenty, all) = (
        format!("multi(1{})", keys(20)),
        format!("multi_a(1{})", keys(999)),
    );
    assert_eq!(parse_error(&twenty, WitnessV0), None);
    assert_eq!(parse_error(&all, Tapscript), None);
    for (text, context) in [
        (format!("multi(1{})", keys(21)), WitnessV0),
        (format!("multi_a(1{})", keys(1_000)), Tapscript),
    ] {
        let place = text.rfind('K').unwrap();
        assert_eq!(parse_error(&text, context), Some((place, TooManyKeys)));
    }
    assert_eq!(parse_error("older(2147483647)", WitnessV0), None);

    // One byte for each `n:`, and one for what they wrap.
    let nested = |script_bytes: usize| format!("{}:0", "n".repeat(script_bytes - 1));
    for context in support::CONTEXTS {
        let most = context.max_script_bytes();
        assert_eq!(parse_error(&nested(most), context), None);
        let (position, reason) = parse_error(&nested(most + 1), context).unwrap();
        assert_eq!((position, reason), (most + 1, TooLong));
    }
}

/// `and_v(v:older(70000),…and_v(v:older(16777216),…pk(A)))`, whose script has `byte_count` bytes: six for each of the first locks, seven for each
/// of the others, and 34 for the key.
fn leaf_of(byte_count: usize) -> String {
    let of_locks = byte_count - 34;
    let short_count = (7 - of_locks % 7) % 7;
    let long_count = (of_locks - 6 * short_count) / 7;
    let mut text = "and_v(v:older(70000),".repeat(short_count);
    text.push_str(&"and_v(v:older(16777216),".repeat(long_count));
    text.push_str("pk(A)");
    text.push_str(&")".repeat(short_count + long_count));
    text
}

/// A leaf with room beside it for the fullest witness, in the heaviest transaction that is relayed.
#[test]
fn breaking_a_leaf_one_byte_longer_than_the_longest_is_too_long() {
    const LONGEST_LEAF_BYTES: usize = 329_482;
    let read_leaf = |byte_count: usize| {
        Miniscript::parse_unchecked(&leaf_of(byte_count), Tapscript, |name| {
            key_named(name, Tapscript)
        })
    };

    let longest = read_leaf(LONGEST_LEAF_BYTES).unwrap();
    let too_long = read_leaf(LONGEST_LEAF_BYTES + 1).unwrap_err();

    assert_eq!(longest.script_bytes(), LONGEST_LEAF_BYTES);
    assert_eq!(Tapscript.max_script_bytes(), LONGEST_LEAF_BYTES);
    assert_eq!(too_long.reason, TooLong);
}

/// A push of `bytes`.
fn pushed(bytes: &[u8]) -> Vec<u8> {
    let length = u8::try_from(bytes.len()).unwrap();
    [&[length], bytes].concat()
}

fn script_error(script: &[u8], context: ScriptContext) -> ScriptError {
    let read_key = |key: &[u8]| (key[0] == 2).then(|| key.to_vec());
    Miniscript::from_script(script, context, read_key, |_| None).unwrap_err()
}

#[test]
fn breaking_a_script_that_is_no_expression_says_what_and_where() {
    let key = key_named("A", WitnessV0).unwrap();
    let leaf_key = key_named("A", Tapscript).unwrap();
    let checked = [pushed(&key), vec![OP_CHECKSIG]].concat();
    let not_miniscript = |position: usize| ScriptError::NotMiniscript { position };
    let cases = [
        // Nothing at all.
        (Vec::new(), not_miniscript(0)),
        // A key alone is a part of an expression.
        (pushed(&key), not_miniscript(0)),
        // `OP_DROP` is in no expression.
        (
            [&[0x51, 0x75], checked.as_slice()].concat(),
            not_miniscript(1),
        ),
        // The second byte of the push is missing.
        (vec![0x51, 0x02, 0x01], not_miniscript(1)),
        // 5 is `OP_5`, and never one byte that is pushed.
        (vec![0x01, 0x05, 0xb2], not_miniscript(0)),
        // Something is left before a whole expression.
        (
            [&[0x51, OP_SWAP], checked.as_slice()].concat(),
            not_miniscript(1),
        ),
        // Two operations where one does the same.
        (
            [checked.as_slice(), &[OP_VERIFY, 0x51]].concat(),
            not_miniscript(34),
        ),
        // `thresh(3,pk(A),s:pk(A))`: three of two.
        (
            [&checked, &[OP_SWAP][..], &checked, &[0x93, 0x53, OP_EQUAL]].concat(),
            not_miniscript(0),
        ),
        // A key as long as those of a leaf.
        (
            [pushed(&leaf_key), vec![OP_CHECKSIG]].concat(),
            ScriptError::UnknownKey { position: 0 },
        ),
        // One that starts with something else.
        (
            [&[0x21, 0x05], &key[1..], &[OP_CHECKSIG]].concat(),
            ScriptError::UnknownKey { position: 0 },
        ),
        (
            [
                &[0x76, 0xa9],
                pushed(&[7; 20]).as_slice(),
                &[0x88, OP_CHECKSIG],
            ]
            .concat(),
            ScriptError::UnknownKeyHash { hash: [7; 20] },
        ),
        (vec![0x51; 3_601], ScriptError::TooLong { length: 3_601 }),
    ];
    for (script, wanted) in cases {
        assert_eq!(script_error(&script, WitnessV0), wanted, "{script:02x?}");
    }
    // `multi` in a leaf, and `multi_a` in a witness script.
    let multi = [&[0x51], pushed(&leaf_key).as_slice(), &[0x51, 0xae]].concat();
    assert_eq!(
        script_error(&multi, Tapscript),
        not_miniscript(multi.len() - 1)
    );
    let multi_a = [pushed(&key), vec![OP_CHECKSIG, 0x51, 0x9c]].concat();
    assert_eq!(
        script_error(&multi_a, WitnessV0),
        not_miniscript(multi_a.len() - 1)
    );
}

/// The same push written with a longer operation, and the numbers that no expression has: a script has one way to say each thing.
#[test]
fn breaking_a_push_longer_than_it_needs_to_be_is_in_no_expression() {
    let key = key_named("A", WitnessV0).unwrap();
    let key_and_check = [key.as_slice(), &[OP_CHECKSIG]].concat();
    let checked = [&[0x21], key_and_check.as_slice()].concat();
    let known = |bytes: &[u8]| Some(bytes.to_vec());
    assert!(Miniscript::from_script(&checked, WitnessV0, known, |_| None).is_ok());
    let starts: [&[u8]; 4] = [
        &[0x4c, 0x21],
        &[0x4d, 0x21, 0],
        &[0x4e, 0x21, 0, 0, 0],
        &[0x4c],
    ];
    for start in starts {
        let script = [start, key_and_check.as_slice()].concat();
        assert_eq!(
            script_error(&script, WitnessV0),
            ScriptError::NotMiniscript { position: 0 },
            "{start:02x?}"
        );
    }

    // No lock at all, a lock of -1, and `thresh` of none.
    let numbers: [&[u8]; 4] = [
        &[0, OP_CHECKSEQUENCEVERIFY],
        &[1, 0x81, OP_CHECKSEQUENCEVERIFY],
        &[1, 0, OP_CHECKSEQUENCEVERIFY],
        &[2, 9, 0, OP_CHECKSEQUENCEVERIFY],
    ];
    let leaf_key = key_named("A", Tapscript).unwrap();
    let of_no_key = [&[0x21], key.as_slice(), &[0x51, OP_CHECKMULTISIG]].concat();
    let none_of_a_leaf = [&[0x20], leaf_key.as_slice(), &[OP_CHECKSIG, 0, OP_NUMEQUAL]].concat();
    let thresholds = [
        ([&[0], of_no_key.as_slice()].concat(), WitnessV0),
        (none_of_a_leaf, Tapscript),
        ([checked.as_slice(), &[0, OP_EQUAL]].concat(), WitnessV0),
    ];
    for (script, context) in &thresholds {
        let refused = matches!(
            script_error(script, *context),
            ScriptError::NotMiniscript { .. }
        );
        assert!(refused, "{script:02x?}");
    }
    let one_of_one = [&[0x51], of_no_key.as_slice()].concat();
    assert!(Miniscript::from_script(&one_of_one, WitnessV0, known, |_| None).is_ok());
    for script in numbers {
        let refused = matches!(
            script_error(script, WitnessV0),
            ScriptError::NotMiniscript { .. }
        );
        assert!(refused, "{script:02x?}");
    }
}

/// Each number of a script is read as it was written, whatever the operation that pushes it.
#[test]
fn inverse_every_number_of_a_script_is_read_again() {
    let edges = [
        127,
        128,
        255,
        256,
        32_767,
        32_768,
        65_535,
        65_536,
        8_388_607,
        8_388_608,
        0x7fff_ffff,
    ];
    for number in (1..=33).chain(edges) {
        let text = format!("and_v(v:pkh(A),older({number}))");
        assert_eq!(text_read_from_its_script(&text, Tapscript), text);
    }
    for threshold in 1..=20 {
        let keys = "ABCDEFGHIJKLMNOPQRST".chars().map(String::from);
        let keys: Vec<String> = keys.collect();
        let text = format!("multi({threshold},{})", keys.join(","));
        assert_eq!(text_read_from_its_script(&text, WitnessV0), text);
    }
}

fn text_read_from_its_script(text: &str, context: ScriptContext) -> String {
    let read = Miniscript::parse_unchecked(text, context, |name| key_named(name, context)).unwrap();
    let script = script_of(&read);
    let known = |bytes: &[u8]| Some(bytes.to_vec());
    let of_the_hash = |hash: &[u8; 20]| {
        let mut keys = read.keys().iter();
        keys.find(|key| fake_hash160(key) == *hash).cloned()
    };
    let again = Miniscript::from_script(&script, context, known, of_the_hash).unwrap();
    assert_eq!(again, read);
    text_of(&again)
}

/// Why `text` is no expression to send money to, and the text of the part that is wrong.
fn flaw_of(text: &str, context: ScriptContext) -> Option<(Flaw, String)> {
    let expression = read_any(text, context);
    let insane = expression.check().err()?;
    let names: Miniscript<String> = expression.map_keys(|key| support::name_of(key));
    let part = names.expression(insane.place).unwrap();
    Some((insane.flaw, part.to_string()))
}

#[test]
fn breaking_an_expression_that_is_not_sane_says_which_part_is_wrong() {
    let secret = "11".repeat(32);
    let many = |count: usize| {
        let keys: Vec<String> = (0..count)
            .map(|number| format!(",s:pk(K{number})"))
            .collect();
        format!("thresh(1,pk(A){})", keys.concat())
    };
    let cases = [
        ("and_v(pk(A),pk(B))".to_owned(), Flaw::Invalid, None),
        (
            "or_d(pk(A),and_b(pk(B),pk(C)))".to_owned(),
            Flaw::Invalid,
            Some("and_b(pk(B),pk(C))".to_owned()),
        ),
        (
            format!("and_v(v:pk(A),or_d(sha256({secret}),older(9)))"),
            Flaw::Malleable,
            Some(format!("or_d(sha256({secret}),older(9))")),
        ),
        ("or_d(pk(A),older(9))".to_owned(), Flaw::NoSignature, None),
        (
            "and_v(v:pk(A),and_v(v:after(1),after(500000000)))".to_owned(),
            Flaw::MixedLocks,
            Some("and_v(v:after(1),after(500000000))".to_owned()),
        ),
        (
            "or_i(pk(C),and_v(v:pk(A),or_d(pk(B),pk(A))))".to_owned(),
            Flaw::RepeatedKey,
            Some("and_v(v:pk(A),or_d(pk(B),pk(A)))".to_owned()),
        ),
        (
            "and_v(v:pk(A),multi(1,B,C,B))".to_owned(),
            Flaw::RepeatedKey,
            Some("multi(1,B,C,B)".to_owned()),
        ),
        (many(67), Flaw::TooCostly, None),
        ("pk_k(A)".to_owned(), Flaw::OnlyAPart, None),
        ("v:pk(A)".to_owned(), Flaw::OnlyAPart, None),
        ("0".to_owned(), Flaw::Unspendable, None),
        ("and_v(v:pk(A),0)".to_owned(), Flaw::Unspendable, None),
    ];
    for (text, flaw, part) in cases {
        let wanted = Some((flaw, part.unwrap_or_else(|| text.clone())));
        assert_eq!(flaw_of(&text, WitnessV0), wanted, "{text}");
    }
    // Three operations for each key but the first: 200 of the 201 that there may be.
    assert_eq!(flaw_of(&many(66), WitnessV0), None);
}

#[test]
fn passing_what_is_read_with_care_is_what_money_can_be_sent_to() {
    let careful =
        |text: &str| Miniscript::parse(text, WitnessV0, |name| key_named(name, WitnessV0));
    let text = "or_d(pk(A),and_v(v:pkh(B),older(4320)))";

    let read_with_care: Expression = careful(text).unwrap();

    assert_eq!(text_of(&read_with_care), text);
    assert_eq!(read_with_care, read(text, WitnessV0));
    let unreadable = ParseError {
        position: 3,
        reason: UnknownKey,
    };
    assert_eq!(careful("pk()"), Err(Error::Unreadable(unreadable)));
    let Err(Error::Insane(insane)) = careful("or_d(pk(A),older(9))") else {
        panic!("money would be sent to it");
    };
    assert_eq!(insane.flaw, Flaw::NoSignature);
}

/// A key may be written with parentheses and commas of its own: its text goes to the end of its expression.
#[test]
fn passing_a_key_is_any_text_that_closes_its_parentheses() {
    let any_text = |name: &str| Some(name.to_owned());
    let text = "and_v(v:pk(both(alice,one(bob))),pkh({carol}))";

    let read = Miniscript::parse(text, WitnessV0, any_text).unwrap();

    assert_eq!(read.keys(), ["both(alice,one(bob))", "{carol}"]);
    assert_eq!(read.to_string(), text);
}

/// A key of a leaf in a witness script, or the other way round, makes no script.
#[test]
fn breaking_a_key_of_another_length_makes_no_script() {
    let expression = read("and_v(v:pk(A),pkh(B))", WitnessV0);
    let shortened = expression.map_keys(|key| key[usize::from(key[1] == b'B')..].to_vec());

    let error = shortened.to_script(fake_hash160).unwrap_err();

    assert_eq!((error.position, error.length), (1, 32));
    let told = error.to_string();
    assert_eq!(
        told,
        "key 1 has 32 bytes: a witness script takes keys of 33 bytes, a leaf keys of 32"
    );
}

/// Something missing, a witness that somebody could change, one that anybody could write.
#[test]
fn breaking_a_witness_that_is_not_safe_is_not_given() {
    let secret = "11".repeat(32);
    let mut knows_it = Wallet::with_keys(&["A"], WitnessV0);
    knows_it
        .preimages
        .push((HashKind::Sha256, vec![0x11; 32], vec![0x22; 32]));
    knows_it.open_older.push(9);
    let has_nothing = Wallet::default();

    let cases = [
        ("pk(A)".to_owned(), &has_nothing, Unsatisfied::Missing),
        // Whoever sees the secret takes it away, and the 32 bytes in its place are as good.
        (
            format!("and_v(v:pk(A),or_b(sha256({secret}),a:sha256({secret})))"),
            &knows_it,
            Unsatisfied::Malleable,
        ),
        (
            "or_d(pk(B),older(9))".to_owned(),
            &knows_it,
            Unsatisfied::NoSignature,
        ),
        (
            format!("sha256({secret})"),
            &knows_it,
            Unsatisfied::NoSignature,
        ),
        // `j:` takes an empty element in the place of another way that needs no signature either.
        (
            "or_d(j:pk(B),pk(A))".to_owned(),
            &knows_it,
            Unsatisfied::Malleable,
        ),
    ];
    for (text, wallet, reason) in cases {
        assert_eq!(
            spend(&read(&text, WitnessV0), wallet),
            Err(reason),
            "{text}"
        );
    }
}

/// It signs, and says nothing of the locks and of the secrets.
struct OnlySigns;

impl Satisfier<Vec<u8>> for OnlySigns {
    fn sign(&self, key: &Vec<u8>) -> Option<Vec<u8>> {
        Some(signature_of(key))
    }
}

/// A lock is closed, and a secret unknown, until somebody says otherwise.
#[test]
fn neutral_what_a_signer_does_not_say_is_not_there() {
    let secret = "11".repeat(32);
    for closed in ["older(9)", "after(9)", &format!("sha256({secret})")] {
        let expression = read(&format!("and_v(v:pk(A),{closed})"), WitnessV0);
        assert_eq!(expression.satisfy(&OnlySigns), Err(Unsatisfied::Missing));
    }
    let expression = read("and_v(v:pk(A),pk(B))", WitnessV0);
    assert_eq!(expression.satisfy(&OnlySigns).unwrap().len(), 2);
}

/// `j:` puts an empty element in the place of what is inside. Nobody can change it when the inside has no other way to be dissatisfied.
#[test]
fn passing_the_way_beside_a_closed_one_is_taken() {
    let expression = read("or_d(j:and_v(v:pk(A),n:older(9)),pk(B))", WitnessV0);
    let bob = Wallet::with_keys(&["B"], WitnessV0);

    let elements = spend(&expression, &bob).unwrap();

    assert_eq!(elements, [signature_of(&bob.keys[0]), Vec::new()]);
}

/// `older` leaves the number that it waits for, not a 1, and `or_d` asks its first part for a 1: without `n:`, the same expression is refused, and
/// has no witness for anybody.
#[test]
fn breaking_the_way_beside_a_closed_one_needs_a_first_part_that_leaves_a_one() {
    let expression = read_any("or_d(j:and_v(v:pk(A),older(9)),pk(B))", WitnessV0);
    let root = expression.expressions().count() - 1;
    let invalid = Insane {
        place: root,
        flaw: Flaw::Invalid,
    };
    assert_eq!(expression.check(), Err(invalid));

    let everybody = Wallet {
        open_older: vec![9],
        ..Wallet::with_keys(&["A", "B"], WitnessV0)
    };
    let refused = Err(Unsatisfied::NotWhole);
    assert_eq!(expression.satisfy(&everybody), refused);
    assert_eq!(expression.satisfy_even_if_malleable(&everybody), refused);
}

/// Of two ways, the one of fewer bytes, with the byte of length of each element: twenty choices and a signature are less than a secret of 32
/// bytes and a signature, and thirty-four are as much.
#[test]
fn derived_the_smallest_witness_is_the_one_of_fewer_bytes() {
    let secret = "11".repeat(32);
    let mut knows_all = Wallet::with_keys(&["A", "B"], Tapscript);
    let known = (HashKind::Sha256, vec![0x11; 32], vec![0x22; 32]);
    knows_all.preimages.push(known);
    let elements_with = |choices: usize| {
        let nested = format!("{}pk(B){}", "or_i(0,".repeat(choices), ")".repeat(choices));
        let text = format!("or_i(and_v(v:pk(A),sha256({secret})),{nested})");
        spend(&read(&text, Tapscript), &knows_all).unwrap().len()
    };

    // The signature, the choices, and the one between the two ways.
    assert_eq!(elements_with(20), 1 + 20 + 1);
    assert_eq!(elements_with(33), 1 + 33 + 1);
    // As many bytes on both sides: the first way.
    assert_eq!(elements_with(34), 1 + 1 + 1);
}

/// What each error says to who reads it.
#[test]
fn derived_errors_say_what_is_wrong_in_plain_words() {
    let told = |text: &str| {
        let read = Miniscript::parse(text, WitnessV0, |name| key_named(name, WitnessV0));
        read.unwrap_err().to_string()
    };
    assert_eq!(told("and_v(v:pk(A)"), "at byte 13: ',' is missing");
    assert_eq!(told("pk()"), "at byte 3: this is no key");
    assert_eq!(
        told("or_d(pk(A),older(9))"),
        "part 3: it can be spent without any signature"
    );
    let unknown = ScriptError::UnknownKeyHash { hash: [0xab; 20] };
    assert_eq!(
        unknown.to_string(),
        format!("no known key has the hash {}", "ab".repeat(20))
    );
    let wrong = ScriptError::NotMiniscript { position: 7 };
    assert_eq!(
        wrong.to_string(),
        "at byte 7: the script is not miniscript from here to its end"
    );
    assert_eq!(
        Unsatisfied::Missing.to_string(),
        "every way to spend it misses something"
    );
}

/// A key that is missing between two commas is told as such, and nobody is asked what it is; one that is empty by itself is asked for.
#[test]
fn neutral_only_what_is_there_is_asked_for() {
    let asked_in = |text: &str| {
        let mut asked = Vec::new();
        let read = Miniscript::parse_unchecked(text, WitnessV0, |name| {
            asked.push(name.to_owned());
            key_named(name, WitnessV0)
        });
        (read.map_err(|error| error.position).err(), asked)
    };

    assert_eq!(asked_in("multi(1,A,,B)"), (Some(10), vec!["A".to_owned()]));
    assert_eq!(asked_in("pk()"), (Some(3), vec![String::new()]));
}

/// The network reads sixteen bits of a relative lock (BIP68): a longer one opens before it seems to, and whoever wrote it can know.
#[test]
fn derived_a_relative_lock_that_is_read_shorter_is_told() {
    let told = |lock: u32| {
        let expression = read(&format!("and_v(v:pk(A),older({lock}))"), WitnessV0);
        assert_eq!(expression.check(), Ok(()));
        expression.misleading_locks().collect::<Vec<_>>()
    };
    let in_time = 1_u32 << 22;
    for whole in [1, 65_535, in_time | 1, in_time | 0xffff] {
        assert_eq!(told(whole), [], "{whole}");
    }
    // The last one counts units of 512 seconds, and none of them.
    for cut in [65_536, 70_000, in_time | 0x1_0000, 1 << 23 | 0x90, in_time] {
        assert_eq!(told(cut), [cut]);
    }
    let absolute = read("and_v(v:pk(A),after(800000))", WitnessV0);
    assert_eq!(absolute.misleading_locks().count(), 0);
}

fn read_script(script: &[u8], context: ScriptContext) -> Result<Expression, ScriptError> {
    Miniscript::from_script(script, context, |key| Some(key.to_vec()), |_| None)
}

/// `multi(3,A,B)` as a script: more signatures than keys.
#[test]
fn breaking_a_script_of_more_signatures_than_keys_is_no_expression() {
    let two_of_two = script_of(&read("multi(2,A,B)", WitnessV0));
    assert!(read_script(&two_of_two, WitnessV0).is_ok());
    let mut three_of_two = two_of_two;
    three_of_two[0] += 1;

    let refused = read_script(&three_of_two, WitnessV0);

    assert!(matches!(refused, Err(ScriptError::NotMiniscript { .. })));
}

/// `OP_NUMEQUAL OP_VERIFY` where `OP_NUMEQUALVERIFY` does the same: two scripts for one expression.
#[test]
fn breaking_two_operations_for_one_after_a_multi_a_are_no_expression() {
    const OP_NUMEQUAL: u8 = 0x9c;
    const OP_NUMEQUALVERIFY: u8 = 0x9d;
    const OP_VERIFY: u8 = 0x69;
    let script = script_of(&read("and_v(v:multi_a(1,A,B),pk(C))", Tapscript));
    assert!(read_script(&script, Tapscript).is_ok());
    let place = script
        .iter()
        .rposition(|code| *code == OP_NUMEQUALVERIFY)
        .unwrap();
    let longer = [
        &script[..place],
        &[OP_NUMEQUAL, OP_VERIFY],
        &script[place + 1..],
    ]
    .concat();

    assert_eq!(
        read_script(&longer, Tapscript),
        Err(ScriptError::NotMiniscript { position: place })
    );
}

/// A `multi_a` of 999 keys is read from a script, and one of 1,000 is not, as from a text.
#[test]
fn neutral_a_script_has_no_more_keys_than_a_text() {
    let multi_a = |count: usize| {
        let mut script = Vec::new();
        for number in 0..count {
            script.push(32);
            script.extend(key_named(&format!("K{number}"), Tapscript).unwrap());
            script.push(if number == 0 { 0xac } else { 0xba });
        }
        script.extend([0x51, 0x9c]);
        script
    };

    assert_eq!(
        read_script(&multi_a(999), Tapscript).unwrap().keys().len(),
        999
    );
    assert!(matches!(
        read_script(&multi_a(1_000), Tapscript),
        Err(ScriptError::NotMiniscript { .. })
    ));
}
