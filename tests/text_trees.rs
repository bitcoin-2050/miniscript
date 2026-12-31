// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Texts of names and brackets, whatever the names mean, and so many out of several.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "test code: a failing unwrap or index is the test failure, with its location"
)]

use bitcoin2050_miniscript::{
    Brackets, BuildError, TextPart, TextTree, TextTreeError, TextTreeErrorReason, Threshold,
};

fn names<'text>(tree: &TextTree<'text>) -> Vec<&'text str> {
    tree.parts().map(TextPart::name).collect()
}

fn error_of(text: &str) -> TextTreeError {
    TextTree::parse(text).unwrap_err()
}

#[test]
fn passing_each_part_knows_what_is_around_it() {
    let tree = TextTree::parse("tr(A,{pk(B),{s:pk(C),D}})").unwrap();
    assert_eq!(
        names(&tree),
        ["tr", "A", "", "pk", "B", "", "s:pk", "C", "D"]
    );

    let [key, branches] = tree.root().arguments_of("tr").unwrap();
    assert_eq!(
        (key.name(), key.brackets(), key.argument_count()),
        ("A", Brackets::None, 0)
    );
    assert_eq!(
        (branches.brackets(), branches.argument_count()),
        (Brackets::Curly, 2)
    );
    assert_eq!(key.next(), Some(branches));
    assert_eq!(branches.next(), None);
    assert_eq!(branches.parent(), Some(tree.root()));
    assert_eq!(tree.root().parent(), None);
    let wrapped = tree.parts().nth(6).unwrap();
    assert_eq!(wrapped.split_name(':'), (Some("s"), "pk"));
    assert_eq!(wrapped.position(), 13);
    assert_eq!(key.split_name(':'), (None, "A"));
}

#[test]
fn breaking_each_bracket_out_of_place_is_told_where_it_is() {
    use TextTreeErrorReason::{NameAfterBracket, OutOfPlace};
    let at = |position, reason| TextTreeError { position, reason };
    for (text, error) in [
        ("a(b", at(3, OutOfPlace)),
        ("a(", at(2, OutOfPlace)),
        ("a)", at(1, OutOfPlace)),
        ("a(b))", at(4, OutOfPlace)),
        ("a(b}", at(3, OutOfPlace)),
        ("{a,b)", at(4, OutOfPlace)),
        ("a,b", at(1, OutOfPlace)),
        ("a{b}", at(0, OutOfPlace)),
        ("a(b)(c)", at(4, OutOfPlace)),
        ("a(b)c", at(4, NameAfterBracket)),
        ("a(b(c)d,e)", at(6, NameAfterBracket)),
    ] {
        assert_eq!(error_of(text), error, "{text}");
    }
}

#[test]
fn breaking_a_part_that_is_not_what_was_asked_for_is_refused() {
    use TextTreeErrorReason::{ArgumentCount, BadNumber, OtherName};
    let tree = TextTree::parse("multi(02,A)").unwrap();
    let root = tree.root();
    assert_eq!(
        root.arguments_of::<2>("thresh").unwrap_err().reason,
        OtherName
    );
    assert_eq!(
        root.arguments_of::<3>("multi").unwrap_err().reason,
        ArgumentCount { found: 2 }
    );
    let [needed, key] = root.arguments_of("multi").unwrap();
    assert_eq!(
        needed.number(),
        Err(TextTreeError {
            position: 6,
            reason: BadNumber
        })
    );
    assert_eq!(key.number().unwrap_err().reason, BadNumber);
    assert_eq!(root.alone().unwrap_err().reason, ArgumentCount { found: 2 });
    for (text, number) in [
        ("0", Some(0)),
        ("4294967295", Some(u32::MAX)),
        ("4294967296", None),
        ("+1", None),
        ("", None),
    ] {
        assert_eq!(
            TextTree::parse(text).unwrap().root().number().ok(),
            number,
            "{text}"
        );
    }
}

/// An endless text is read at once, and one that opens a million brackets asks for no more stack than a flat one.
#[test]
fn breaking_a_text_as_deep_as_a_stranger_likes_is_read_or_refused() {
    let deep = "a(".repeat(1_000_000);
    assert_eq!(error_of(&deep).position, deep.len());
    let closed = format!("{deep}b{}", ")".repeat(1_000_000));
    let tree = TextTree::parse(&closed).unwrap();
    assert_eq!(tree.parts().len(), 1_000_001);
    assert_eq!(tree.root().to_string(), closed);
}

#[test]
fn inverse_every_part_is_written_as_it_was() {
    for text in [
        "a",
        "",
        "a()",
        "a(,)",
        "a(b,c(d),e)",
        "{a,{b,c}}",
        "tr(A,{pk(B),{s:pk(C),D}})",
        "a(b(c(d)),e)",
    ] {
        let tree = TextTree::parse(text).unwrap();
        assert_eq!(tree.root().to_string(), text);
        for part in tree.parts() {
            let written = part.to_string();
            assert!(
                text[part.position()..].starts_with(&written),
                "{text}: {written}"
            );
            assert_eq!(names(&TextTree::parse(&written).unwrap())[0], part.name());
        }
    }
}

/// `a()` has an argument without a name, as one comma more gives one more.
#[test]
fn neutral_an_empty_argument_is_an_argument() {
    let count = |text: &str| TextTree::parse(text).unwrap().root().argument_count();
    assert_eq!((count("a"), count("a()"), count("a(,)")), (0, 1, 2));
}

#[test]
fn derived_so_many_out_of_several_stays_so() {
    type AtMostThree<Item> = Threshold<Item, 3>;
    let make = |needed: usize, count: u8| AtMostThree::new(needed, (0..count).collect());
    assert_eq!(make(0, 2), Err(BuildError::BadThreshold));
    assert_eq!(make(3, 2), Err(BuildError::BadThreshold));
    assert_eq!(make(1, 0), Err(BuildError::BadThreshold));
    assert_eq!(make(1, 4), Err(BuildError::TooManyKeys));
    let two_of_three = make(2, 3).unwrap();
    assert!(!two_of_three.needs_all() && !two_of_three.needs_one());
    assert_eq!(two_of_three.clone().map(u32::from).to_string(), "2,0,1,2");
    assert_eq!(
        two_of_three.clone().with_most::<2>(),
        Err(BuildError::TooManyKeys)
    );
    assert_eq!(
        two_of_three
            .clone()
            .try_map(|item| if item == 1 { Err(item) } else { Ok(item) }),
        Err(1)
    );
    assert_eq!(two_of_three.into_iter().collect::<Vec<_>>(), [0, 1, 2]);
    assert!(AtMostThree::all_of(vec![1]).unwrap().needs_one());
}
