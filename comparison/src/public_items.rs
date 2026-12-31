// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a crate offers to the programs that use it, read in its source: its functions, types, traits, constants, macros, options and examples.
//!
//! Each item has the shortest path that names it from outside, whatever the private module that it is written in.

#![expect(
    clippy::wildcard_enum_match_arm,
    reason = "an item of a kind that is not named here is none of those that are listed"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use quote::ToTokens;
use syn::{
    Attribute, ImplItem, Item, ItemImpl, ItemMacro, ItemUse, TraitItem, Type, UseTree, Visibility,
};

/// The names of the modules that lead somewhere, then the name of what is there.
type FullPath = Vec<String>;

/// The traits that nearly every type has: a line for each would hide the others.
const TRAITS_OF_EVERY_TYPE: [&str; 13] = [
    "Clone",
    "Copy",
    "Debug",
    "DoubleEndedIterator",
    "Drop",
    "Eq",
    "Error",
    "ExactSizeIterator",
    "FusedIterator",
    "Hash",
    "Ord",
    "PartialEq",
    "PartialOrd",
];

/// Why the source of a crate was not read.
#[derive(Debug)]
pub struct UnreadableSource {
    file: PathBuf,
    reason: String,
}

impl std::fmt::Display for UnreadableSource {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.file.display(), self.reason)
    }
}

impl std::error::Error for UnreadableSource {}

fn unreadable(file: &Path, reason: &impl ToString) -> UnreadableSource {
    UnreadableSource {
        file: file.to_owned(),
        reason: reason.to_string(),
    }
}

/// Every public item of the crate in `folder`, written as `fn Descriptor::address` or `impl FromStr for Descriptor`.
///
/// # Errors
///
/// A file of the crate is missing, or is not Rust.
pub fn public_items(folder: &Path) -> Result<BTreeSet<String>, UnreadableSource> {
    let mut source = Source::default();
    source.load(&folder.join("src/lib.rs"), Vec::new(), true)?;
    let mut offered = Offered::default();
    source.publish(&[], &[], &mut offered);
    source.add_what_types_do(&mut offered);
    offered.lines.extend(features(folder)?);
    offered.lines.extend(examples(folder)?);
    Ok(offered.lines)
}

/// The modules of a crate, by their paths.
#[derive(Default)]
struct Source {
    modules: BTreeMap<FullPath, Vec<Item>>,
}

/// What can be named from outside.
#[derive(Default)]
struct Offered {
    /// The shortest public path of each item, by the path of where it is written.
    names: BTreeMap<FullPath, FullPath>,
    lines: BTreeSet<String>,
}

/// What a path leads to.
enum Target {
    Module(FullPath),
    Item(FullPath),
}

impl Source {
    /// Reads the module of `file`, then those that it declares.
    fn load(
        &mut self,
        file: &Path,
        path: FullPath,
        is_a_folder: bool,
    ) -> Result<(), UnreadableSource> {
        let text = std::fs::read_to_string(file).map_err(|error| unreadable(file, &error))?;
        let parsed = syn::parse_file(&text).map_err(|error| unreadable(file, &error))?;
        let beside = file.parent().unwrap_or(file);
        let folder = match path.last() {
            Some(name) if !is_a_folder => beside.join(name),
            _ => beside.to_owned(),
        };
        self.add_module(path, parsed.items, &folder)
    }

    fn add_module(
        &mut self,
        path: FullPath,
        items: Vec<Item>,
        folder: &Path,
    ) -> Result<(), UnreadableSource> {
        for item in &items {
            let Item::Mod(module) = item else { continue };
            if is_only_for_tests(&module.attrs) {
                continue;
            }
            let name = module.ident.to_string();
            let child = joined(&path, &name);
            if let Some((_brace, inner)) = &module.content {
                self.add_module(child, inner.clone(), &folder.join(&name))?;
                continue;
            }
            let as_a_folder = folder.join(&name).join("mod.rs");
            if as_a_folder.exists() {
                self.load(&as_a_folder, child, true)?;
            } else {
                self.load(&folder.join(format!("{name}.rs")), child, false)?;
            }
        }
        self.modules.insert(path, items);
        Ok(())
    }

    /// Adds what `module` offers, when a program names it `public_path`.
    fn publish(&self, module: &[String], public_path: &[String], offered: &mut Offered) {
        let Some(items) = self.modules.get(module) else {
            return;
        };
        for item in items {
            if let Item::Use(line) = item {
                self.publish_imports(module, public_path, line, offered);
                continue;
            }
            let Some((name, attributes)) = public_name(item) else {
                continue;
            };
            if is_only_for_tests(attributes) {
                continue;
            }
            if matches!(item, Item::Mod(_)) {
                self.publish(&joined(module, &name), &joined(public_path, &name), offered);
            } else {
                offered.name(joined(module, &name), joined(public_path, &name));
            }
        }
    }

    fn publish_imports(
        &self,
        module: &[String],
        public_path: &[String],
        line: &ItemUse,
        offered: &mut Offered,
    ) {
        if !matches!(line.vis, Visibility::Public(_)) || is_only_for_tests(&line.attrs) {
            return;
        }
        for (path, name) in imports(&line.tree) {
            let public = joined(public_path, &name);
            match self.resolve(module, &path) {
                Some(Target::Module(there)) => self.publish(&there, &public, offered),
                Some(Target::Item(there)) => offered.name(there, public),
                None => {
                    offered.lines.insert(format!("crate {}", path.join("::")));
                }
            }
        }
    }

    /// Where `path`, written in `module`, leads in this crate.
    fn resolve(&self, module: &[String], path: &[String]) -> Option<Target> {
        let (first, rest) = path.split_first()?;
        let start = match first.as_str() {
            "crate" => Vec::new(),
            "self" => module.to_vec(),
            "super" => module.split_last()?.1.to_vec(),
            _ => return self.resolve_name(module, first, rest),
        };
        match rest.split_first() {
            None => Some(Target::Module(start)),
            Some((next, _)) if next == "super" => self.resolve(&start, rest),
            Some((next, others)) => self.resolve_name(&start, next, others),
        }
    }

    /// Where `name`, then `rest`, leads from `module`: what is written there, or what is imported there.
    fn resolve_name(&self, module: &[String], name: &str, rest: &[String]) -> Option<Target> {
        let here = joined(module, name);
        if self.modules.contains_key(&here) {
            return match rest.split_first() {
                None => Some(Target::Module(here)),
                Some((next, others)) => self.resolve_name(&here, next, others),
            };
        }
        let items = self.modules.get(module)?;
        if items
            .iter()
            .any(|item| written_name(item).is_some_and(|written| written == name))
        {
            return Some(Target::Item(here));
        }
        let lines = items.iter().filter_map(|item| match item {
            Item::Use(line) => Some(line),
            _ => None,
        });
        let found = lines
            .flat_map(|line| imports(&line.tree))
            .find(|(_path, alias)| alias == name);
        let (mut path, _alias) = found?;
        if path.first().is_some_and(|first| first == name) {
            return None;
        }
        path.extend_from_slice(rest);
        self.resolve(module, &path)
    }

    /// Adds the functions of the public types and traits, and the traits that the types have.
    fn add_what_types_do(&self, offered: &mut Offered) {
        for (module, items) in &self.modules {
            for item in items {
                if let Item::Impl(block) = item {
                    self.add_block(module, block, offered);
                }
                if let Item::Macro(definition) = item {
                    offered.lines.extend(exported_macro(definition));
                }
                let written_here = written_name(item).map(|name| joined(module, &name));
                let Some(public) = written_here.and_then(|path| offered.names.get(&path)) else {
                    continue;
                };
                let public = public.join("::");
                offered.lines.insert(format!("{} {public}", kind_of(item)));
                if let Item::Trait(definition) = item {
                    offered
                        .lines
                        .extend(functions_of_a_trait(&definition.items, &public));
                }
            }
        }
    }

    fn add_block(&self, module: &[String], block: &ItemImpl, offered: &mut Offered) {
        if is_only_for_tests(&block.attrs) {
            return;
        }
        let public = |path: &[String]| match self.resolve(module, path) {
            Some(Target::Item(there)) => offered.names.get(&there).map(|name| name.join("::")),
            Some(Target::Module(_)) | None => None,
        };
        let owner_path = path_of_type(&block.self_ty);
        let owner = owner_path.as_deref().and_then(public);
        let Some((implemented, _)) = &block.trait_ else {
            if let Some(owner) = owner {
                offered
                    .lines
                    .extend(functions_of_a_type(&block.items, &owner));
            }
            return;
        };
        let names: Vec<String> = implemented
            .segments
            .iter()
            .map(|part| part.ident.to_string())
            .collect();
        let Some(short_name) = names.last() else {
            return;
        };
        if TRAITS_OF_EVERY_TYPE.contains(&short_name.as_str()) {
            return;
        }
        if owner.as_ref().is_some_and(|owner| owner.ends_with("Error")) {
            return;
        }
        let is_hidden = matches!(self.resolve(module, &names), Some(Target::Item(_)));
        let is_offered = public(&names).is_some();
        if is_hidden && !is_offered {
            return;
        }
        let shown_trait = shown_trait(implemented, short_name);
        let line = match (owner, is_offered) {
            (Some(owner), _) => format!("impl {shown_trait} for {owner}"),
            (None, true) => format!("impl {shown_trait} for {}", without_spaces(&block.self_ty)),
            (None, false) => return,
        };
        offered.lines.insert(line);
    }
}

impl Offered {
    fn name(&mut self, written_at: FullPath, public: FullPath) {
        let known = self
            .names
            .entry(written_at)
            .or_insert_with(|| public.clone());
        if public.len() < known.len() {
            *known = public;
        }
    }
}

/// A macro that the crate exports is named from its root, whatever the module that it is written in.
fn exported_macro(definition: &ItemMacro) -> Option<String> {
    let name = definition.ident.as_ref()?;
    let mut attributes = definition.attrs.iter();
    let is_exported = attributes.any(|attribute| attribute.path().is_ident("macro_export"));
    is_exported.then(|| format!("macro {name}"))
}

fn joined(path: &[String], name: &str) -> FullPath {
    let mut longer = path.to_vec();
    longer.push(name.to_owned());
    longer
}

/// Whether the compiler leaves the item out, unless it builds tests or measures.
fn is_only_for_tests(attributes: &[Attribute]) -> bool {
    attributes.iter().any(|attribute| {
        let condition = attribute.meta.to_token_stream().to_string();
        let words: Vec<&str> = condition
            .split(|letter: char| !letter.is_alphanumeric())
            .collect();
        words.first() == Some(&"cfg")
            && !words.contains(&"not")
            && (words.contains(&"test") || words.contains(&"bench"))
    })
}

/// The name of an item, public or not, and its attributes.
fn written_name(item: &Item) -> Option<String> {
    name_of(item).map(|(name, _, _)| name)
}

fn public_name(item: &Item) -> Option<(String, &[Attribute])> {
    let (name, visibility, attributes) = name_of(item)?;
    matches!(visibility, Visibility::Public(_)).then_some((name, attributes))
}

fn name_of(item: &Item) -> Option<(String, &Visibility, &[Attribute])> {
    let (name, visibility, attributes) = match item {
        Item::Const(item) => (&item.ident, &item.vis, &item.attrs),
        Item::Enum(item) => (&item.ident, &item.vis, &item.attrs),
        Item::Fn(item) => (&item.sig.ident, &item.vis, &item.attrs),
        Item::Mod(item) => (&item.ident, &item.vis, &item.attrs),
        Item::Struct(item) => (&item.ident, &item.vis, &item.attrs),
        Item::Trait(item) => (&item.ident, &item.vis, &item.attrs),
        Item::Type(item) => (&item.ident, &item.vis, &item.attrs),
        _ => return None,
    };
    Some((name.to_string(), visibility, attributes))
}

fn kind_of(item: &Item) -> &'static str {
    match item {
        Item::Const(_) => "const",
        Item::Enum(_) => "enum",
        Item::Fn(_) => "fn",
        Item::Struct(_) => "struct",
        Item::Trait(_) => "trait",
        _ => "type",
    }
}

/// Each path that a `use` imports, and the name that it has here.
fn imports(tree: &UseTree) -> Vec<(FullPath, String)> {
    match tree {
        UseTree::Name(leaf) => {
            let name = leaf.ident.to_string();
            vec![(vec![name.clone()], name)]
        }
        UseTree::Rename(leaf) => vec![(vec![leaf.ident.to_string()], leaf.rename.to_string())],
        UseTree::Group(group) => group.items.iter().flat_map(imports).collect(),
        UseTree::Path(branch) => {
            let before = branch.ident.to_string();
            let with_before = |(path, name): (FullPath, String)| {
                let mut longer = vec![before.clone()];
                longer.extend(path);
                if name == "self" {
                    longer.pop();
                    return (longer, before.clone());
                }
                (longer, name)
            };
            imports(&branch.tree).into_iter().map(with_before).collect()
        }
        UseTree::Glob(_) => Vec::new(),
    }
}

/// The path of a type, without its parameters; `None` for a reference, a tuple and the like.
fn path_of_type(written: &Type) -> Option<FullPath> {
    let Type::Path(named) = written else {
        return None;
    };
    Some(
        named
            .path
            .segments
            .iter()
            .map(|part| part.ident.to_string())
            .collect(),
    )
}

fn functions_of_a_trait(items: &[TraitItem], owner: &str) -> Vec<String> {
    let line = |item: &TraitItem| match item {
        TraitItem::Fn(function) => Some(format!("fn {owner}::{}", function.sig.ident)),
        TraitItem::Type(named) => Some(format!("type {owner}::{}", named.ident)),
        _ => None,
    };
    items.iter().filter_map(line).collect()
}

fn functions_of_a_type(items: &[ImplItem], owner: &str) -> Vec<String> {
    let line = |item: &ImplItem| match item {
        ImplItem::Fn(function) if matches!(function.vis, Visibility::Public(_)) => {
            Some(format!("fn {owner}::{}", function.sig.ident))
        }
        ImplItem::Const(constant) if matches!(constant.vis, Visibility::Public(_)) => {
            Some(format!("const {owner}::{}", constant.ident))
        }
        _ => None,
    };
    items.iter().filter_map(line).collect()
}

/// The last name of a trait and its parameters: `FromStr` for `core::str::FromStr`.
fn shown_trait(implemented: &syn::Path, short_name: &str) -> String {
    let parameters = implemented
        .segments
        .last()
        .map(|part| without_spaces(&part.arguments));
    format!("{short_name}{}", parameters.unwrap_or_default())
}

fn without_spaces(tokens: &impl ToTokens) -> String {
    let text = tokens.to_token_stream().to_string();
    text.replace(' ', "").replace(',', ", ")
}

/// The options of the crate, `default` aside.
fn features(folder: &Path) -> Result<Vec<String>, UnreadableSource> {
    let manifest = folder.join("Cargo.toml");
    let text = std::fs::read_to_string(&manifest).map_err(|error| unreadable(&manifest, &error))?;
    let section = text
        .lines()
        .skip_while(|line| *line != "[features]")
        .skip(1);
    let lines = section.take_while(|line| !line.starts_with('['));
    let names = lines
        .filter_map(|line| line.split_once(" = "))
        .map(|(name, _)| name);
    let options = names.filter(|name| *name != "default" && !name.starts_with('#'));
    Ok(options.map(|name| format!("feature {name}")).collect())
}

/// The programs of the folder `examples`.
fn examples(folder: &Path) -> Result<Vec<String>, UnreadableSource> {
    let place = folder.join("examples");
    if !place.exists() {
        return Ok(Vec::new());
    }
    let mut lines = Vec::new();
    for entry in std::fs::read_dir(&place).map_err(|error| unreadable(&place, &error))? {
        let entry = entry.map_err(|error| unreadable(&place, &error))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        lines.push(format!("example {}", name.trim_end_matches(".rs")));
    }
    Ok(lines)
}
