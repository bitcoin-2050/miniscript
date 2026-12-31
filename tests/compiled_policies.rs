// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The scripts and the taproot outputs that policies become, spent in every way that the policies say.

#![cfg(feature = "policy")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a failing unwrap, index or panic is the test failure, with its location"
)]

mod support;
#[path = "support/policies.rs"]
mod written;

use std::collections::BTreeSet;

use bitcoin2050_miniscript::policy::{
    AbstractPolicy, CompileError, CompileOptions, Condition, Policy, PolicyPart, TaprootAim,
    TaprootTree,
};
use bitcoin2050_miniscript::{Allowed, Flaw, KeyLengthError, Miniscript, ScriptContext};
use support::random::Random;
use support::{CONTEXTS, Wallet, key_named, name_of, script_of, spend};
use written::{
    Way, Writer, mean_cost, mean_cost_if_malleable, mean_tree_cost, read_policy, ways, with_bytes,
};

const EVERY_CONTEXT: [ScriptContext; 4] = [
    ScriptContext::Bare,
    ScriptContext::Legacy,
    ScriptContext::WitnessV0,
    ScriptContext::Tapscript,
];

fn compiled(text: &str, context: ScriptContext) -> String {
    let made = read_policy(text).compile(context);
    made.unwrap_or_else(|error| panic!("{text}: {error}"))
        .to_string()
}

fn refused(text: &str, context: ScriptContext) -> CompileError {
    read_policy(text).compile(context).unwrap_err()
}

fn tree_of(text: &str) -> TaprootTree<String> {
    let made = read_policy(text).compile_taproot(None);
    made.unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn leaves_of(tree: &TaprootTree<String>) -> Vec<(u8, String)> {
    let leaves = tree.leaves.iter();
    leaves
        .map(|(depth, script)| (*depth, script.to_string()))
        .collect()
}

/// The policies of `count` that are worth compiling, of up to `most` conditions.
fn sane_policies(seed: u64, count: usize, most: usize) -> Vec<Policy<String>> {
    let mut random = Random::new(seed);
    let mut found = Vec::new();
    while found.len() < count {
        let text = Writer::new(&mut random).policy(1 + found.len() % most);
        let policy = read_policy(&text);
        if policy.check().is_ok() {
            found.push(policy);
        }
    }
    found
}

#[test]
fn passing_usual_policies_become_the_scripts_that_wallets_know() {
    let witness_script = ScriptContext::WitnessV0;
    let hash = "34".repeat(32);
    let swap = format!("or(9@and(pk(bob),sha256({hash})),1@and(pk(alice),older(144)))");
    let wanted_swap = format!("andor(pk(bob),sha256({hash}),and_v(v:pkh(alice),older(144)))");
    let cases = [
        ("pk(A)", "pk(A)"),
        ("and(pk(A),pk(B))", "and_v(v:pk(A),pk(B))"),
        ("or(pk(A),pk(B))", "multi(1,A,B)"),
        ("thresh(2,pk(A),pk(B),pk(C))", "multi(2,A,B,C)"),
        (
            "or(99@pk(A),1@and(pk(B),older(4320)))",
            "or_d(pk(A),and_v(v:pkh(B),older(4320)))",
        ),
        (swap.as_str(), wanted_swap.as_str()),
        (
            "or(9@thresh(2,pk(A),pk(B)),1@and(older(12960),pk(C)))",
            "andor(pk(A),pk(B),and_v(v:pkh(C),older(12960)))",
        ),
        (
            "or(9@thresh(2,pk(A),pk(B),pk(C)),1@and(older(12960),pk(D)))",
            "or_d(multi(2,A,B,C),and_v(v:pkh(D),older(12960)))",
        ),
    ];
    for (text, wanted) in cases {
        assert_eq!(compiled(text, witness_script), wanted, "{text}");
    }
    let leaf = compiled("thresh(2,pk(A),pk(B),pk(C))", ScriptContext::Tapscript);
    assert_eq!(leaf, "multi_a(2,A,B,C)");
}

/// Two conditions of which the first alone can be left unsatisfied, in a leaf, where no `multi` tells an empty signature from another.
#[test]
fn passing_a_part_that_is_left_out_is_skipped_by_its_first_condition() {
    let leaf = |text: &str| compiled(text, ScriptContext::Tapscript);
    assert_eq!(
        leaf("thresh(2,and(or(pk(A),pk(B)),older(5)),pk(C),pk(D))"),
        "thresh(2,and_n(or_b(pk(A),s:pk(B)),n:older(5)),s:pk(C),s:pk(D))"
    );
    assert_eq!(
        leaf("thresh(2,and(thresh(2,pk(A),pk(B),pk(E)),after(5)),pk(C),pk(D))"),
        "thresh(2,and_n(multi_a(2,A,B,E),n:after(5)),s:pk(C),s:pk(D))"
    );
}

/// A part that is left out more often than not is skipped by nothing at all, and one that is taken more often is run by nothing at all.
#[test]
fn passing_the_shorter_name_is_for_what_happens_more_often() {
    let part = "and(or(9@pk(A),pk(B)),older(5))";
    let witness_script = |text: String| compiled(&text, ScriptContext::WitnessV0);
    let others = "pk(C),pk(D),pk(E),pk(F)";
    assert_eq!(
        witness_script(format!("thresh(2,{part},{others})")),
        "thresh(2,u:and_v(or_c(pk(A),v:pkh(B)),n:older(5)),s:pk(C),s:pk(D),s:pk(E),s:pk(F))"
    );
    assert_eq!(
        witness_script(format!("thresh(3,{part},{others})")),
        "thresh(3,l:and_v(or_c(pk(A),v:pkh(B)),n:older(5)),s:pk(C),s:pk(D),s:pk(E),s:pk(F))"
    );
}

/// Each branch is taken as often as all those after it: put together by their chances, they are one behind the other, and a witness names
/// a branch by one element for each of those before it. A leaf has a thousand elements at most, so they are put together evenly.
#[test]
fn passing_more_branches_than_a_stack_has_elements_fit_in_a_leaf() {
    const BRANCH_COUNT: usize = 1_100;
    let branch = |number: usize| format!("and(pk(K{number}),older({}))", 1 + number);
    let one_behind_the_other = (1..BRANCH_COUNT).rev().fold(branch(0), |inside, number| {
        format!("or({},{inside})", branch(number))
    });
    let policy = read_policy(&one_behind_the_other);
    let made = policy.compile(ScriptContext::Tapscript).unwrap();
    assert_eq!(made.keys().len(), BRANCH_COUNT);
    let elements = made.costs().unwrap().stack_elements;
    assert!(elements < 20, "{elements}");
}

/// Whether what `wallet` has is enough, by what the policy says and nothing of its script.
fn is_enough(part: PolicyPart<'_, String>, wallet: &Wallet, context: ScriptContext) -> bool {
    let children = part.children().into_iter();
    let met = children
        .filter(|child| is_enough(*child, wallet, context))
        .count();
    match part.condition() {
        Condition::Trivial => true,
        Condition::Unsatisfiable => false,
        Condition::Key => {
            let key = key_named(part.key().unwrap(), context).unwrap();
            wallet.keys.contains(&key)
        }
        Condition::Older => wallet.open_older.contains(&part.number()),
        Condition::After => wallet.open_after.contains(&part.number()),
        Condition::AllOf | Condition::AnyOf | Condition::Threshold => {
            met >= usize::try_from(part.number()).unwrap()
        }
        Condition::Sha256 | Condition::Hash256 | Condition::Ripemd160 | Condition::Hash160 => {
            wallet.preimages.iter().any(|known| known.1 == part.hash())
        }
    }
}

/// Some of all that the ways to spend show.
fn some_of(ways: &[Way], random: &mut Random) -> Wallet {
    let mut some = Wallet::default();
    let generosity = 1 + random.below(4);
    let mut has = || random.below(4) < generosity;
    for way in ways {
        let shown = &way.shown;
        some.keys
            .extend(shown.keys.iter().filter(|_| has()).cloned());
        some.preimages
            .extend(shown.preimages.iter().filter(|_| has()).cloned());
        some.open_older
            .extend(shown.open_older.iter().filter(|_| has()));
        some.open_after
            .extend(shown.open_after.iter().filter(|_| has()));
    }
    some
}

/// Each way to spend that the policy says is tried on the machine, then signers who have something, enough or not.
#[test]
fn passing_whoever_the_policy_names_spends_and_nobody_else() {
    let mut random = Random::new(71);
    let (mut spent, mut stopped) = (0, 0);
    for policy in sane_policies(72, 600, 9) {
        for context in CONTEXTS {
            let expression = with_bytes(&policy.compile(context).unwrap());
            let ways = ways(policy.root(), context);
            mean_cost(&expression, &ways);
            for _ in 0..6 {
                let wallet = some_of(&ways, &mut random);
                let can_spend = is_enough(policy.root(), &wallet, context);
                assert_eq!(
                    spend(&expression, &wallet).is_ok(),
                    can_spend,
                    "{policy} {wallet:?}"
                );
                *(if can_spend { &mut spent } else { &mut stopped }) += 1;
            }
        }
    }
    assert!(spent > 1_000 && stopped > 1_000, "{spent} {stopped}");
}

#[test]
fn passing_the_likeliest_key_spends_a_taproot_output_alone() {
    let tree = tree_of("or(5@pk(A),or(9@pk(B),1@and(pk(C),older(10))))");
    // Five chances in six for A, and nine tenths of what is left for B.
    assert_eq!(tree.internal_key, "A");
    let wanted = [
        (1, "and_v(v:pk(C),older(10))".to_owned()),
        (1, "pk(B)".to_owned()),
    ];
    assert_eq!(leaves_of(&tree), wanted);

    let alone = tree_of("pk(A)");
    assert_eq!((alone.internal_key.as_str(), alone.leaves.len()), ("A", 0));
}

/// Whatever is taken often is near the top.
#[test]
fn passing_a_leaf_is_the_deeper_the_less_it_is_taken() {
    let tree = tree_of(
        "or(1000@pk(A),or(64@and(pk(B),older(1)),or(16@and(pk(C),older(2)),or(4@and(pk(D),older(3)),1@and(pk(E),older(4))))))",
    );
    let depth_of = |name: &str| {
        let mut leaves = tree.leaves.iter();
        let found = leaves.find(|(_, script)| script.keys() == [name]);
        found.unwrap().0
    };
    let depths = ["B", "C", "D", "E"].map(depth_of);
    assert_eq!(depths, [1, 2, 3, 3]);
}

/// What is as likely stays in the order of the policy: the first key is that of the output, and the first branches are the first leaves.
#[test]
fn derived_what_is_as_likely_in_a_tree_is_in_the_order_of_the_policy() {
    let delayed = |name: &str, blocks: usize| format!("and(pk({name}),older({blocks}))");
    let branches = [
        "pk(Z)".to_owned(),
        "pk(A)".to_owned(),
        delayed("D", 1),
        delayed("C", 2),
        delayed("B", 3),
    ];
    let tree = tree_of(&format!("thresh(1,{})", branches.join(",")));
    assert_eq!(tree.internal_key, "Z");
    let keys: Vec<String> = tree
        .leaves
        .iter()
        .map(|(_, script)| script.keys().concat())
        .collect();
    assert_eq!(keys, ["A", "D", "C", "B"]);
}

/// Thirty-six keys, each one behind those before it: written by their hashes, which costs the least, they take more operations than a script may
/// have. With one check of a signature for them all, only the likeliest keys have to be written in full.
#[test]
fn passing_a_script_too_large_at_its_cheapest_is_made_smaller_at_the_least_cost() {
    /// Just above what the script costs to spend, in bytes: 1,097.062.
    const COST_WITH_ONE_CHECK: f64 = 1_097.1;
    let policy = read_policy(&keys_behind_each_other(36));
    let context = ScriptContext::WitnessV0;
    let made = policy.compile(context).unwrap();
    assert!(made.script_bytes() <= context.max_script_bytes(), "{made}");
    let asked = policy.lift().unwrap();
    assert_eq!(read_back(&made, context).sorted(), asked.sorted());
    let cost = mean_cost(&with_bytes(&made), &ways(policy.root(), context));
    assert!(cost < COST_WITH_ONE_CHECK, "{cost}: {made}");
}

/// `or(pk(K0),or(pk(K1),…))`.
fn keys_behind_each_other(count: usize) -> String {
    let keys: Vec<String> = (0..count).map(|number| format!("pk(K{number})")).collect();
    let (last, others) = keys.split_last().unwrap();
    let others = others.iter().rev();
    others.fold(last.clone(), |inside, key| format!("or({key},{inside})"))
}

/// What a script asks for, read from its bytes and the hashes of its keys.
fn read_back(made: &Miniscript<String>, context: ScriptContext) -> AbstractPolicy<String> {
    let expression = with_bytes(made);
    let keys = expression.keys().to_vec();
    let of_hash = |hash: &[u8; 20]| {
        let mut known = keys.iter();
        known
            .find(|key| support::fake_hash160(key) == *hash)
            .cloned()
    };
    let read_key = |key: &[u8]| Some(key.to_vec());
    let read = Miniscript::from_script(&script_of(&expression), context, read_key, of_hash);
    read.unwrap().lift().unwrap().map_keys(|key| name_of(key))
}

/// Sixteen keys with a delay each, in a script of 520 bytes at most. Paying for operations gives a script that is small enough; paying for bytes
/// gives another one, cheaper to spend. Every way to make the script smaller is looked at before the cheapest is kept.
#[test]
fn passing_the_smaller_script_is_the_cheapest_of_every_way_to_make_it_smaller() {
    /// Just above what the script found by paying for bytes costs to spend, in bytes: 732.625.
    const COST_BY_PAYING_FOR_BYTES: f64 = 732.7;
    let delayed_keys: Vec<String> = (0..16)
        .map(|number| format!("and(pk(K{number}),older({}))", 100 + number))
        .collect();
    let policy = read_policy(&format!("thresh(1,{})", delayed_keys.join(",")));
    let script_hash = ScriptContext::Legacy;
    let expression = with_bytes(&policy.compile(script_hash).unwrap());
    let cost = mean_cost(&expression, &ways(policy.root(), script_hash));
    assert!(cost < COST_BY_PAYING_FOR_BYTES, "{cost}");
}

/// The same sixteen keys. One script is exactly as large as allowed, and cheaper to spend than every smaller one. The cheapest script at each
/// surcharge goes from too large to smaller than needed without ever being that one: it is found by stopping at the first surcharge where some
/// script is small enough.
#[test]
fn passing_a_script_that_is_just_small_enough_is_found() {
    /// Just above what the script of 520 bytes costs to spend, in bytes: 711.188.
    const COST_OF_THE_LARGEST_ALLOWED: f64 = 711.2;
    let delayed_keys: Vec<String> = (0..16)
        .map(|number| format!("and(pk(K{number}),older({}))", 100 + number))
        .collect();
    let policy = read_policy(&format!("thresh(1,{})", delayed_keys.join(",")));
    let script_hash = ScriptContext::Legacy;
    let expression = with_bytes(&policy.compile(script_hash).unwrap());
    let cost = mean_cost(&expression, &ways(policy.root(), script_hash));
    assert!(cost < COST_OF_THE_LARGEST_ALLOWED, "{cost}");
}

#[test]
fn breaking_a_policy_that_is_not_safe_has_no_script() {
    let witness_script = ScriptContext::WitnessV0;
    let flaw = |text: &str| {
        let CompileError::Insane(insane) = refused(text, witness_script) else {
            panic!("{text} is refused for its script");
        };
        insane.flaw
    };
    assert_eq!(flaw("or(pk(A),older(5))"), Flaw::NoSignature);
    assert_eq!(flaw("and(pk(A),pk(A))"), Flaw::RepeatedKey);
    assert_eq!(flaw("and(pk(A),or(older(5),older(6)))"), Flaw::Malleable);
    assert_eq!(
        flaw("and(pk(A),and(older(5),older(4194305)))"),
        Flaw::MixedLocks
    );
    assert_eq!(flaw("UNSATISFIABLE"), Flaw::Unspendable);
}

#[test]
fn breaking_a_policy_that_no_script_can_hold_is_told_so() {
    let keys = |count: usize| {
        let keys: Vec<String> = (0..count).map(|number| format!("pk(K{number})")).collect();
        keys.join(",")
    };
    // A signature for each, and a witness has a hundred elements at most.
    let all_sign = format!("thresh(101,{})", keys(101));
    let too_long = format!("thresh(1,{})", keys(180));
    for text in [&all_sign, &too_long] {
        assert_eq!(
            refused(text, ScriptContext::WitnessV0),
            CompileError::TooLarge
        );
        assert!(read_policy(text).compile(ScriptContext::Tapscript).is_ok());
    }
    let five = format!("thresh(3,{})", keys(5));
    assert!(read_policy(&five).compile(ScriptContext::Legacy).is_ok());
    // Three keys at most in an output script of its own, and no lock.
    for text in [five.as_str(), "and(pk(A),older(5))"] {
        assert_eq!(refused(text, ScriptContext::Bare), CompileError::NotRelayed);
    }
}

/// The least work with which `compile` has an answer.
fn least_work<Made>(compile: impl Fn(usize) -> Result<Made, CompileError>) -> usize {
    let (mut too_little, mut enough) = (0, CompileOptions::<String>::default().work);
    while enough - too_little > 1 {
        let work = usize::midpoint(too_little, enough);
        match compile(work) {
            Ok(_) => enough = work,
            Err(CompileError::TooMuchWork) => too_little = work,
            Err(error) => panic!("{error}"),
        }
    }
    enough
}

fn compile_within(
    policy: &Policy<String>,
    context: ScriptContext,
    work: usize,
) -> Result<Miniscript<String>, CompileError> {
    let options = CompileOptions {
        work,
        ..CompileOptions::default()
    };
    policy.compile_with(context, &options)
}

/// The cheapest script is too large, and the work ends while a smaller one is looked for: before one is found there is no answer, and once one is
/// known it is given, though a cheaper one was to come.
#[test]
fn breaking_the_work_that_ends_before_a_smaller_script_is_found_leaves_none() {
    let context = ScriptContext::WitnessV0;
    let policy = read_policy(&keys_behind_each_other(36));
    let least = least_work(|work| compile_within(&policy, context, work));
    let one_less = compile_within(&policy, context, least - 1);
    assert_eq!(one_less, Err(CompileError::TooMuchWork));
    let ways = ways(policy.root(), context);
    let cost_within = |work: usize| {
        let made = compile_within(&policy, context, work).unwrap();
        mean_cost(&with_bytes(&made), &ways)
    };
    let mut costs = vec![cost_within(least)];
    for doublings in 1..8 {
        costs.push(cost_within(least << doublings));
    }
    assert!(
        costs.is_sorted_by(|sooner, later| later <= sooner),
        "{costs:?}"
    );
    assert!(costs.last() < costs.first(), "{costs:?}");
}

/// Leaves are cut in smaller ones as long as there is work left. Wherever it ends, each way to spend has its leaf.
#[test]
fn breaking_the_work_that_ends_while_leaves_are_cut_takes_no_way_away() {
    let policy = read_policy(
        "or(thresh(2,pk(A),pk(B),pk(C),pk(D)),and(pk(E),or(older(5),and(pk(F),or(pk(G),pk(H))))))",
    );
    let ways = ways(policy.root(), ScriptContext::Tapscript);
    let tree_within = |work: usize| {
        let options = CompileOptions {
            work,
            ..CompileOptions::default()
        };
        let nobody = Some("nobody".to_owned());
        policy.compile_taproot_with(nobody, TaprootAim::LeastShown, &options)
    };
    let least = least_work(tree_within);
    let mut leaf_counts = BTreeSet::new();
    for work in least..3 * least {
        let tree = tree_within(work).unwrap();
        // Each way is tried on the leaves, and one of them must open.
        mean_tree_cost(&tree, &ways);
        leaf_counts.insert(tree.leaves.len());
    }
    let (fewest, most) = (leaf_counts.first(), leaf_counts.last());
    assert_eq!((fewest, most), (Some(&2), Some(&9)));
}

/// Six keys of twelve are 924 leaves, and five of fourteen would be 2,002: more than a tree is cut in.
#[test]
fn breaking_a_choice_of_too_many_leaves_stays_whole() {
    let leaf_count = |needed: usize, count: usize| {
        let keys: Vec<String> = (0..count).map(|number| format!("pk(K{number})")).collect();
        let policy = read_policy(&format!("thresh({needed},{})", keys.join(",")));
        let options = CompileOptions::default();
        let nobody = Some("nobody".to_owned());
        let tree = policy.compile_taproot_with(nobody, TaprootAim::LeastShown, &options);
        tree.unwrap().leaves.len()
    };
    assert_eq!(leaf_count(6, 12), 924);
    assert_eq!(leaf_count(5, 14), 1);
}

/// Nodes relay an output script of its own for three keys, and for no more.
#[test]
fn breaking_a_fourth_key_is_one_too_many_for_an_output_script_of_its_own() {
    let three = "thresh(2,pk(A),pk(B),pk(C))";
    assert_eq!(compiled(three, ScriptContext::Bare), "multi(2,A,B,C)");
    let four = "thresh(2,pk(A),pk(B),pk(C),pk(D))";
    assert_eq!(refused(four, ScriptContext::Bare), CompileError::NotRelayed);
}

/// The key that is refused is told by its rank among the keys of the policy, whatever stands between them.
#[test]
fn breaking_a_key_of_a_length_that_is_not_allowed_is_told_by_its_rank() {
    let policy = read_policy("or(pk(A),and(older(5),and(pk(B),pk(C))))");
    let length_of = |key: &String| if key == "C" { 65 } else { 33 };
    let options = CompileOptions {
        key_bytes: Some(&length_of),
        ..CompileOptions::default()
    };
    let refused = policy.compile_with(ScriptContext::WitnessV0, &options);
    let third_key = KeyLengthError {
        position: 2,
        length: 65,
    };
    assert_eq!(refused, Err(CompileError::KeyLength(third_key)));
}

#[test]
fn breaking_a_taproot_output_needs_a_key_that_spends_alone_or_another() {
    let policy = read_policy("and(pk(A),pk(B))");
    assert_eq!(
        policy.compile_taproot(None),
        Err(CompileError::NoInternalKey)
    );
    let nobody = policy.compile_taproot(Some("nobody".to_owned())).unwrap();
    assert_eq!(nobody.internal_key, "nobody");
    assert_eq!(leaves_of(&nobody), [(0, "and_v(v:pk(A),pk(B))".to_owned())]);
    // The key that is given is not asked for when the policy has one.
    let own = read_policy("or(pk(A),and(pk(B),older(5)))");
    let own = own.compile_taproot(Some("nobody".to_owned())).unwrap();
    assert_eq!(own.internal_key, "A");
}

/// Only the way to write the script changes with the place where it is.
#[test]
fn neutral_every_kind_of_script_asks_for_the_same() {
    let policy = read_policy("or(9@pk(A),1@and(pk(B),older(4320)))");
    let asked = policy.lift().unwrap();
    for context in EVERY_CONTEXT {
        match policy.compile(context) {
            Ok(expression) => assert_eq!(expression.lift().unwrap(), asked, "{context:?}"),
            Err(error) => assert_eq!(
                (context, error),
                (ScriptContext::Bare, CompileError::NotRelayed)
            ),
        }
    }
    for text in [
        "or(pk(A),pk(B))",
        "and(pk(A),pk(B))",
        "thresh(2,pk(A),pk(B),pk(C))",
    ] {
        assert!(
            compiled(text, ScriptContext::Bare).starts_with("multi("),
            "{text}"
        );
    }
}

/// What nothing satisfies, and what asks for nothing, takes no byte.
#[test]
fn neutral_what_is_useless_in_a_policy_is_not_in_its_script() {
    let plain = compiled("or(pk(A),and(pk(B),older(5)))", ScriptContext::WitnessV0);
    for text in [
        "or(pk(A),and(and(pk(B),TRIVIAL),older(5)))",
        "or(or(1@pk(A),7@UNSATISFIABLE),and(pk(B),older(5)))",
        "thresh(1,pk(A),thresh(2,pk(B),older(5),UNSATISFIABLE))",
        "thresh(2,TRIVIAL,pk(A),and(pk(B),older(5)))",
    ] {
        assert_eq!(compiled(text, ScriptContext::WitnessV0), plain, "{text}");
    }
}

/// The same branches, the usual one and the other exchanged.
#[test]
fn inverse_the_weights_say_which_branch_is_cheap() {
    let witness_script = ScriptContext::WitnessV0;
    let policy = |first: u32, second: u32| {
        read_policy(&format!(
            "or({first}@and(pk(A),older(5)),{second}@and(pk(B),older(6)))"
        ))
    };
    let cost_for = |made_for: &Policy<String>, used_as: &Policy<String>| {
        let expression = with_bytes(&made_for.compile(witness_script).unwrap());
        mean_cost(&expression, &ways(used_as.root(), witness_script))
    };
    let (first, second) = (policy(99, 1), policy(1, 99));
    assert!(cost_for(&first, &first) < cost_for(&second, &first));
    assert!(cost_for(&second, &second) < cost_for(&first, &second));
}

#[test]
fn inverse_a_script_is_read_back_as_what_the_policy_asks_for() {
    for policy in sane_policies(73, 300, 8) {
        for context in CONTEXTS {
            let lifted = read_back(&policy.compile(context).unwrap(), context);
            let asked = policy.lift().unwrap();
            assert_eq!(lifted.sorted(), asked.sorted(), "{policy}");
        }
    }
}

/// Wide policies, whose cheapest script is too large: the one that takes its place asks for the same.
#[test]
fn inverse_a_script_made_smaller_is_read_back_as_what_the_policy_asks_for() {
    let mut compared = 0;
    for text in include_str!("data/policies_that_once_cost_more.txt").lines() {
        let policy = read_policy(text);
        for context in [ScriptContext::Legacy, ScriptContext::WitnessV0] {
            let made = match policy.compile(context) {
                Ok(made) => made,
                Err(error) => {
                    assert_eq!(error, CompileError::TooLarge);
                    continue;
                }
            };
            let asked = policy.lift().unwrap();
            assert_eq!(read_back(&made, context).sorted(), asked.sorted());
            compared += 1;
        }
    }
    assert!(compared >= 11, "{compared}");
}

/// The expression that the compiler makes is, part by part, the one that its text reads as.
#[test]
fn inverse_an_expression_of_the_compiler_is_the_one_that_its_text_reads_as() {
    for policy in sane_policies(77, 300, 9) {
        for context in CONTEXTS {
            let made = policy.compile(context).unwrap();
            let read = Miniscript::parse(&made.to_string(), context, |name| Some(name.to_owned()));
            assert_eq!(read.unwrap(), made, "{policy}");
        }
    }
}

/// Keys that are written with both their coordinates cost more in the script, and the choice of the script knows it.
#[test]
fn derived_a_long_key_is_hidden_behind_its_hash_sooner() {
    let policy = read_policy("or(3@pk(A),2@and(pk(B),older(5)))");
    let legacy = ScriptContext::Legacy;
    let length_of = |_key: &String| 65;
    let options = CompileOptions {
        key_bytes: Some(&length_of),
        ..CompileOptions::default()
    };
    let long = policy.compile_with(legacy, &options).unwrap();
    let short = policy.compile(legacy).unwrap();
    assert_eq!(short.to_string(), "or_d(pk(A),and_v(v:pk(B),older(5)))");
    assert_eq!(long.to_string(), "or_d(pk(A),and_v(v:pkh(B),older(5)))");
    // A key of 65 bytes for one of 33, and a hash of 20 with three operations for another of 33.
    assert_eq!(long.script_bytes(), short.script_bytes() + 32 - 13 + 3);

    let refused = policy.compile_with(ScriptContext::WitnessV0, &options);
    let error = KeyLengthError {
        position: 0,
        length: 65,
    };
    assert_eq!(refused, Err(CompileError::KeyLength(error)));
}

/// Before segwit, nodes let anybody change what names a branch: some policies have no script there that its signers alone can spend, unless the
/// caller accepts it.
#[test]
fn derived_a_flaw_that_is_accepted_gives_a_script_where_there_was_none() {
    let policy = read_policy("thresh(2,pk(A),older(5),pk(B))");
    let legacy = ScriptContext::Legacy;
    assert_eq!(policy.compile(legacy), Err(CompileError::TooLarge));
    let options = CompileOptions {
        allowed: Allowed::NOTHING.and(Flaw::Malleable),
        ..CompileOptions::default()
    };
    let made = policy.compile_with(legacy, &options).unwrap();
    let (done, asked) = (made.lift().unwrap(), policy.lift().unwrap());
    assert_eq!(done.sorted(), asked.sorted());
    let expression = with_bytes(&made);
    for way in ways(policy.root(), legacy) {
        let witness = expression.satisfy_even_if_malleable(&way.shown).unwrap();
        let run = support::machine::run(&script_of(&expression), &witness, &way.shown, legacy);
        assert!(run.is_ok(), "{made}: {run:?}");
    }
}

/// A secret beside signatures: anybody may put another value in the place of one that is not shown, and the script guards against it. Whoever
/// accepts that has a cheaper script.
#[test]
fn derived_a_script_that_others_may_change_costs_less() {
    let policy = read_policy(&format!(
        "thresh(2,pk(A),pk(B),sha256({}))",
        "34".repeat(32)
    ));
    let context = ScriptContext::WitnessV0;
    let options = CompileOptions {
        allowed: Allowed::NOTHING.and(Flaw::Malleable),
        ..CompileOptions::default()
    };
    let guarded = policy.compile(context).unwrap();
    let open = policy.compile_with(context, &options).unwrap();
    assert!(
        open.script_bytes() < guarded.script_bytes(),
        "{open} {guarded}"
    );
    let ways = ways(policy.root(), context);
    let cost = mean_cost_if_malleable(&with_bytes(&open), &ways);
    assert!(
        cost < mean_cost(&with_bytes(&guarded), &ways),
        "{open} {guarded}"
    );
}

/// Every leaf of the tree that shows the least asks for its keys together, and the tree asks for what the policy does.
#[test]
fn derived_the_tree_that_shows_the_least_has_no_choice_left_in_its_leaves() {
    let options = CompileOptions::default();
    let nobody = Some("nobody".to_owned());
    for policy in sane_policies(74, 300, 7) {
        let tree = policy
            .compile_taproot_with(nobody.clone(), TaprootAim::LeastShown, &options)
            .unwrap();
        for (_, script) in &tree.leaves {
            let shown = script.lift().unwrap();
            let is_a_choice =
                |condition: Condition| matches!(condition, Condition::AnyOf | Condition::Threshold);
            let mut parts = shown.parts();
            assert!(
                !parts.any(|part| is_a_choice(part.condition())),
                "{policy}: {script}"
            );
        }
        let mut wanted: BTreeSet<Vec<String>> = BTreeSet::new();
        for way in ways(policy.root(), ScriptContext::Tapscript) {
            wanted.insert(sorted_names(&way));
        }
        let mut found: BTreeSet<Vec<String>> = BTreeSet::new();
        for (_, script) in &tree.leaves {
            let mut names = script.keys().to_vec();
            names.sort();
            found.insert(names);
        }
        if tree.internal_key != "nobody" {
            found.insert(vec![tree.internal_key.clone()]);
        }
        assert_eq!(found, wanted, "{policy}");
    }
}

fn sorted_names(way: &Way) -> Vec<String> {
    let mut names: Vec<String> = way.shown.keys.iter().map(|key| name_of(key)).collect();
    names.sort();
    names
}

/// The same answer each time, whatever was compiled before.
#[test]
fn derived_a_policy_always_becomes_the_same_script() {
    for policy in sane_policies(75, 200, 9) {
        let first = policy.compile(ScriptContext::WitnessV0).unwrap();
        assert_eq!(policy.compile(ScriptContext::WitnessV0).unwrap(), first);
        // The names of the keys count for nothing.
        let renamed = policy.map_keys(|name| format!("other{name}"));
        let renamed = renamed.compile(ScriptContext::WitnessV0).unwrap();
        assert_eq!(renamed, first.map_keys(|name| format!("other{name}")));
    }
}
