// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The table of `PARITY.md`: a line for each public item of the other crate, with what does the same here and the test that compares both.
//!
//! The table is held against the source of the two crates, so that no line is forgotten, and none names what does not exist.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::public_items::{UnreadableSource, public_items};

/// The cells of a line, in their order.
const COLUMNS: [&str; 6] = [
    "theirs",
    "ours",
    "same answers",
    "faster",
    "lighter",
    "safer",
];
/// What a cell holds until its work is done.
pub const NOT_DONE: &str = "missing";
/// The folders where the tests are, from the folder of the crate.
const TEST_FOLDERS: [&str; 3] = ["src", "tests", "comparison/tests"];

/// What the table is held against.
#[derive(Debug, Default)]
pub struct Sources {
    /// The public items of the other crate.
    pub theirs: BTreeSet<String>,
    /// The public items of this crate.
    pub ours: BTreeSet<String>,
    /// The names of the tests of this crate and of the comparison.
    pub tests: BTreeSet<String>,
}

/// What is wrong with the table.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Problem {
    /// The other crate has this item, and the table does not.
    NoLine(String),
    /// Two lines are about this item.
    TwoLines(String),
    /// The other crate has no such item.
    NotTheirs(String),
    /// The line has more or fewer cells than the table.
    CellCount(String),
    /// This cell of the line of the item is empty, or not done.
    NotDone {
        /// The item of the other crate.
        item: String,
        /// The column of the cell.
        column: &'static str,
    },
    /// The line of the item names something that this crate does not have.
    NotOurs {
        /// The item of the other crate.
        item: String,
        /// The name that leads nowhere.
        name: String,
    },
    /// The line of the item names a test that does not exist.
    NoSuchTest {
        /// The item of the other crate.
        item: String,
        /// The name of the test.
        name: String,
    },
}

impl fmt::Display for Problem {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Problem::NoLine(item) => write!(formatter, "no line for `{item}`"),
            Problem::TwoLines(item) => write!(formatter, "two lines for `{item}`"),
            Problem::NotTheirs(item) => write!(formatter, "the other crate has no `{item}`"),
            Problem::CellCount(line) => {
                write!(formatter, "not {} cells: {line}", COLUMNS.len())
            }
            Problem::NotDone { item, column } => {
                write!(formatter, "`{item}`: {column} is not done")
            }
            Problem::NotOurs { item, name } => {
                write!(formatter, "`{item}`: this crate has no `{name}`")
            }
            Problem::NoSuchTest { item, name } => {
                write!(formatter, "`{item}`: there is no test `{name}`")
            }
        }
    }
}

/// Everything that is wrong with `table`, in the order of its lines; nothing when both crates are at the same point.
#[must_use]
pub fn problems(table: &str, sources: &Sources) -> Vec<Problem> {
    let names_of_ours = names_without_kinds(&sources.ours);
    let mut found = Vec::new();
    let mut seen = BTreeSet::new();
    for line in table.lines().filter(|line| line.starts_with("| `")) {
        let cells: Vec<&str> = line.trim_matches('|').split(" | ").map(str::trim).collect();
        let [theirs, ours, tests, measures @ ..] = cells.as_slice() else {
            found.push(Problem::CellCount(line.to_owned()));
            continue;
        };
        if cells.len() != COLUMNS.len() {
            found.push(Problem::CellCount(line.to_owned()));
            continue;
        }
        let item = theirs.trim_matches('`').to_owned();
        if !sources.theirs.contains(&item) {
            found.push(Problem::NotTheirs(item));
            continue;
        }
        found.extend(undone_cells(&item, ours, tests, measures));
        found.extend(
            unknown_names(ours, &names_of_ours).map(|name| Problem::NotOurs {
                item: item.clone(),
                name,
            }),
        );
        found.extend(
            unknown_names(tests, &sources.tests).map(|name| Problem::NoSuchTest {
                item: item.clone(),
                name,
            }),
        );
        if !seen.insert(item.clone()) {
            found.push(Problem::TwoLines(item));
        }
    }
    let forgotten = sources.theirs.difference(&seen).cloned();
    found.extend(forgotten.map(Problem::NoLine));
    found
}

fn undone_cells(item: &str, ours: &str, tests: &str, measures: &[&str]) -> Vec<Problem> {
    let has_no_name = |cell: &str| quoted(cell).next().is_none();
    let named = [ours, tests].map(has_no_name);
    let unmeasured = measures
        .iter()
        .map(|cell| cell.is_empty() || *cell == NOT_DONE);
    let undone = named.into_iter().chain(unmeasured);
    let columns = COLUMNS.iter().skip(1).zip(undone);
    let undone_columns = columns.filter(|(_column, is_undone)| *is_undone);
    undone_columns
        .map(|(column, _)| Problem::NotDone {
            item: item.to_owned(),
            column,
        })
        .collect()
}

/// The names between backquotes in a cell.
fn quoted(cell: &str) -> impl Iterator<Item = &str> {
    cell.split('`').skip(1).step_by(2)
}

fn unknown_names<'cell>(
    cell: &'cell str,
    known: &'cell BTreeSet<String>,
) -> impl Iterator<Item = String> + 'cell {
    let unknown = quoted(cell).filter(|name| !known.contains(*name));
    unknown.map(str::to_owned)
}

/// `Descriptor::address` for `fn Descriptor::address`; an `impl` keeps its words, which are its name.
fn names_without_kinds(items: &BTreeSet<String>) -> BTreeSet<String> {
    let name = |item: &String| match item.split_once(' ') {
        Some((kind, name)) if kind != "impl" => name.to_owned(),
        _ => item.clone(),
    };
    items.iter().map(name).collect()
}

/// How many lines have all their cells, how many are left, and how many cells of each column are done.
#[must_use]
pub fn progress(found: &[Problem], line_count: usize) -> String {
    let mut undone: BTreeMap<&str, usize> = BTreeMap::new();
    let mut unfinished: BTreeSet<&str> = BTreeSet::new();
    for problem in found {
        if let Problem::NotDone { item, column } = problem {
            *undone.entry(column).or_default() += 1;
            unfinished.insert(item);
        }
    }
    let counts = COLUMNS.iter().skip(1).map(|column| {
        let done = line_count.saturating_sub(undone.get(column).copied().unwrap_or(0));
        format!("{column} {done}")
    });
    let counts: Vec<String> = counts.collect();
    let left = unfinished.len();
    let finished = line_count.saturating_sub(left);
    let cells = counts.join(", ");
    format!("{line_count} items: {finished} finished, {left} left; cells done: {cells}")
}

/// Why the two crates were not read.
#[derive(Debug)]
pub enum ReadError {
    /// `cargo metadata` did not say where the other crate is.
    OtherCrateNotFound(String),
    /// A file of one of them was not read.
    Unreadable(UnreadableSource),
    /// A folder of tests was not read.
    Tests(std::io::Error),
}

impl fmt::Display for ReadError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::OtherCrateNotFound(reason) => {
                write!(
                    formatter,
                    "the source of the other crate was not found: {reason}"
                )
            }
            ReadError::Unreadable(error) => error.fmt(formatter),
            ReadError::Tests(error) => write!(formatter, "the tests were not read: {error}"),
        }
    }
}

impl std::error::Error for ReadError {}

/// Reads the source of both crates. `crate_folder` is the folder of this one.
///
/// # Errors
///
/// [`ReadError`].
pub fn read_sources(crate_folder: &Path) -> Result<Sources, ReadError> {
    let other = folder_of_the_other_crate(crate_folder)?;
    let mut tests = BTreeSet::new();
    for folder in TEST_FOLDERS {
        add_tests(&crate_folder.join(folder), &mut tests).map_err(ReadError::Tests)?;
    }
    Ok(Sources {
        theirs: public_items(&other).map_err(ReadError::Unreadable)?,
        ours: public_items(crate_folder).map_err(ReadError::Unreadable)?,
        tests,
    })
}

/// Where cargo keeps the source of the crate that ours is compared with.
fn folder_of_the_other_crate(crate_folder: &Path) -> Result<PathBuf, ReadError> {
    let not_found = |reason: String| ReadError::OtherCrateNotFound(reason);
    let output = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--manifest-path"])
        .arg(crate_folder.join("comparison/Cargo.toml"))
        .output()
        .map_err(|error| not_found(error.to_string()))?;
    let described: serde_json::Value =
        serde_json::from_slice(&output.stdout).map_err(|error| not_found(error.to_string()))?;
    let packages = described.get("packages").and_then(|list| list.as_array());
    let mut names = packages
        .into_iter()
        .flatten()
        .filter(|package| package.get("name").and_then(|name| name.as_str()) == Some("miniscript"));
    let manifest = names
        .next()
        .and_then(|package| package.get("manifest_path")?.as_str());
    let folder = manifest.and_then(|path| Path::new(path).parent());
    folder
        .map(Path::to_owned)
        .ok_or_else(|| not_found("cargo does not name it".to_owned()))
}

/// Adds the names of the tests of the Rust files under `folder`.
fn add_tests(folder: &Path, tests: &mut BTreeSet<String>) -> Result<(), std::io::Error> {
    for entry in std::fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            add_tests(&path, tests)?;
            continue;
        }
        if path.extension().is_none_or(|extension| extension != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path)?;
        let after_marks = text.split("#[test]").skip(1);
        let names = after_marks.filter_map(|after| after.split_once("fn ")?.1.split_once('('));
        tests.extend(names.map(|(name, _)| name.to_owned()));
    }
    Ok(())
}
