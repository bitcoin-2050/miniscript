// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The program that holds `PARITY.md` against both crates sees what is forgotten, what is not done and what does not exist.

use std::collections::BTreeSet;

use bitcoin2050_miniscript_comparison::parity::{Problem, Sources, problems};

const HEAD: &str = "| theirs | ours | same answers | faster | lighter | safer |\n| --- | --- | --- | --- | --- | --- |\n";
const DONE: &str =
    "| `fn Tree::root` | `Miniscript::root` | `passing_roots` | 2.0× | 3.0× | no work |\n";

fn set(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn sources() -> Sources {
    Sources {
        theirs: set(&["fn Tree::root"]),
        ours: set(&["fn Miniscript::root", "impl Display for Miniscript"]),
        tests: set(&["passing_roots"]),
    }
}

fn problems_of(lines: &str) -> Vec<Problem> {
    problems(&format!("{HEAD}{lines}"), &sources())
}

#[test]
fn passing_a_line_for_each_item_with_all_its_cells_is_enough() {
    assert_eq!(problems_of(DONE), []);
}

#[test]
fn breaking_an_item_without_a_line_is_named() {
    assert_eq!(
        problems_of(""),
        [Problem::NoLine("fn Tree::root".to_owned())]
    );
}

#[test]
fn breaking_a_cell_that_is_empty_or_not_done_is_named() {
    let undone = "| `fn Tree::root` | missing |  | missing | 3.0× | no work |\n";
    let columns = ["ours", "same answers", "faster"];
    let expected = columns.map(|column| Problem::NotDone {
        item: "fn Tree::root".to_owned(),
        column,
    });
    assert_eq!(problems_of(undone), expected);
}

#[test]
fn breaking_names_that_lead_nowhere_are_refused() {
    let item = || "fn Tree::root".to_owned();
    let wrong = DONE
        .replace("Miniscript::root", "Miniscript::top")
        .replace("passing_roots", "passing_tops");
    let expected = [
        Problem::NotOurs {
            item: item(),
            name: "Miniscript::top".to_owned(),
        },
        Problem::NoSuchTest {
            item: item(),
            name: "passing_tops".to_owned(),
        },
    ];
    assert_eq!(problems_of(&wrong), expected);
}

#[test]
fn inverse_a_line_about_what_the_other_crate_does_not_have_is_refused() {
    let more = format!("{DONE}{}", DONE.replace("Tree::root", "Tree::leaf"));
    assert_eq!(
        problems_of(&more),
        [Problem::NotTheirs("fn Tree::leaf".to_owned())]
    );
    assert_eq!(
        problems_of(&format!("{DONE}{DONE}")),
        [Problem::TwoLines("fn Tree::root".to_owned())]
    );
}

#[test]
fn neutral_the_text_around_the_table_says_nothing_of_the_items() {
    assert_eq!(
        problems_of(&format!("# Items\n\nSome `words`.\n\n{DONE}")),
        []
    );
}

#[test]
fn derived_a_conversion_is_named_with_its_trait() {
    let conversion = DONE.replace("`Miniscript::root`", "`impl Display for Miniscript`");
    assert_eq!(problems_of(&conversion), []);
}
