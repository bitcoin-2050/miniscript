// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! How expressions made at random will be spent, told before anything is signed, then done; and the witnesses that others could change, for whoever
//! asks for them.

mod support;

use std::collections::BTreeMap;

use bitcoin2050_miniscript::{
    AssetProvider, Expression as Part, Fragment, HashKind, InputLocks, LockTime, MissingElement,
    Placeholder, Plan, ScriptContext, Sequence, Unsatisfied,
};

use support::random::{Random, is_enough, valid_expressions, wallet};
use support::{
    CONTEXTS, Expression, Wallet, key_named, machine, read, read_any, script_of, text_of,
};

const EXPRESSION_COUNT: usize = 4_000;
const LONGEST_SIGNATURE: usize = 72;

/// What a wallet will have, told without a signature.
struct Promise<'wallet>(&'wallet Wallet);

impl AssetProvider<Vec<u8>> for Promise<'_> {
    fn signature_bytes(&self, key: &Vec<u8>) -> Option<usize> {
        let is_of_a_leaf = key.len() == ScriptContext::Tapscript.key_bytes();
        let length = if is_of_a_leaf { 65 } else { LONGEST_SIGNATURE };
        self.0.keys.contains(key).then_some(length)
    }

    fn has_preimage(&self, kind: HashKind, hash: &[u8]) -> bool {
        let mut known = self.0.preimages.iter();
        known.any(|known| known.0 == kind && known.1 == hash)
    }

    fn allows_after(&self, lock: u32) -> bool {
        self.0.open_after.contains(&lock)
    }

    fn allows_older(&self, lock: u32) -> bool {
        self.0.open_older.contains(&lock)
    }
}

/// Only what `plan` asks for, of what there is in `wallet`.
fn asked_by(plan: &Plan<Vec<u8>>, wallet: &Wallet) -> Wallet {
    let secrets: Vec<(HashKind, &[u8])> = plan.secrets().collect();
    let preimages = wallet.preimages.iter();
    let is_asked = |known: &&(HashKind, Vec<u8>, Vec<u8>)| secrets.contains(&(known.0, &known.1));
    Wallet {
        keys: plan.signers().cloned().collect(),
        preimages: preimages.filter(is_asked).cloned().collect(),
        // A transaction has one lock time and one sequence: what they open is what is not above them.
        open_after: below(&wallet.open_after, plan.after()),
        open_older: below(&wallet.open_older, plan.older()),
    }
}

fn below(locks: &[u32], latest: Option<u32>) -> Vec<u32> {
    let mut open = locks.to_vec();
    open.retain(|lock| Some(*lock) <= latest);
    open
}

fn is_run(expression: &Expression, elements: &[Vec<u8>], wallet: &Wallet) {
    let run = machine::run(
        &script_of(expression),
        elements,
        wallet,
        expression.context(),
    );
    assert!(run.is_ok(), "{}: {run:?}", text_of(expression));
}

/// Expressions and wallets, sane or not.
fn for_each_case(seed: u64, mut case: impl FnMut(&Expression, &Wallet)) {
    for context in CONTEXTS {
        let mut random = Random::new(seed);
        for expression in valid_expressions(seed, EXPRESSION_COUNT, context) {
            case(&expression, &wallet(&mut random, context));
        }
    }
}

/// The plan, filled, is the witness that is found once everything is there.
#[test]
fn passing_what_was_planned_is_what_is_done() {
    let mut planned = [0; 2];
    for_each_case(31, |expression, wallet| {
        let promise = Promise(wallet);
        let both = [
            (expression.plan(&promise), expression.satisfy(wallet)),
            (
                expression.plan_even_if_malleable(&promise),
                expression.satisfy_even_if_malleable(wallet),
            ),
        ];
        for (count, (plan, witness)) in planned.iter_mut().zip(both) {
            let filled = plan.map(|plan| plan.fill(wallet).unwrap());
            assert_eq!(filled, witness, "{}", text_of(expression));
            *count += usize::from(witness.is_ok());
        }
    });
    assert!(planned.iter().all(|count| *count > 1_000), "{planned:?}");
}

/// Whoever has enough spends, even when others could change how; and the script takes it.
#[test]
fn passing_what_is_enough_spends_any_expression_for_whoever_accepts_that_it_changes() {
    let (mut refused_before, mut missing) = (0, 0);
    for_each_case(32, |expression, wallet| {
        let elements = expression.satisfy_even_if_malleable(wallet);
        if !is_enough(expression.root(), wallet) {
            assert_eq!(elements, Err(Unsatisfied::Missing));
            missing += 1;
            return;
        }
        let elements = elements.unwrap_or_else(|error| panic!("{}: {error}", text_of(expression)));
        is_run(expression, &elements, wallet);
        refused_before += usize::from(expression.satisfy(wallet).is_err());
    });
    assert!(
        refused_before > 200 && missing > 1_000,
        "{refused_before} {missing}"
    );
}

/// A witness that others could change is never given to whoever did not ask for one, and the reason is told.
#[test]
fn breaking_a_way_that_others_could_change_is_not_planned() {
    let context = ScriptContext::WitnessV0;
    let has_a = Wallet::with_keys(&["A"], context);
    let either = read("or_i(pk(A),pk(A))", context);
    assert!(either.plan(&Promise(&has_a)).is_ok());

    let without_signature = read("older(1)", context);
    let open = Wallet {
        open_older: vec![1],
        ..Wallet::default()
    };
    let refused = without_signature.plan(&Promise(&open));
    assert_eq!(refused, Err(Unsatisfied::NoSignature));
    let nothing = without_signature.plan_even_if_malleable(&Promise(&open));
    assert_eq!(nothing.unwrap().elements(), []);

    let two_ways = read("and_v(or_c(pk(B),v:older(1)),pk(A))", context);
    let open_to_a = Wallet {
        open_older: vec![1],
        ..Wallet::with_keys(&["A"], context)
    };
    assert_eq!(
        two_ways.plan(&Promise(&Wallet::default())),
        Err(Unsatisfied::Missing)
    );
    assert!(two_ways.plan(&Promise(&open_to_a)).is_ok());

    let named = read("and_v(v:or_i(older(1),older(1)),pk(A))", context);
    assert_eq!(
        named.plan(&Promise(&open_to_a)),
        Err(Unsatisfied::Malleable)
    );
    let plan = named.plan_even_if_malleable(&Promise(&open_to_a)).unwrap();
    // The empty element is smaller than the 1 that names the first branch.
    let signature = Placeholder::Signature {
        key: key_named("A", context).unwrap(),
        length: LONGEST_SIGNATURE,
    };
    assert_eq!(plan.elements(), [signature, Placeholder::Zero]);
}

/// A script takes 32 bytes and nothing else: a secret of another length opens nothing, and leaves the other way as it was.
#[test]
fn breaking_a_secret_of_another_length_is_no_secret() {
    let context = ScriptContext::WitnessV0;
    let hash = "11".repeat(32);
    let text = format!("or_i(and_v(v:pk(A),sha256({hash})),and_v(v:pkh(B),older(144)))");
    let expression = read(&text, context);
    for length in [0, 31, 33] {
        let wallet = Wallet {
            preimages: vec![(HashKind::Sha256, vec![0x11; 32], vec![0x22; length])],
            open_older: vec![144],
            ..Wallet::with_keys(&["A", "B"], context)
        };
        let elements = expression.satisfy(&wallet).unwrap();
        is_run(&expression, &elements, &wallet);
        let plan = expression.plan(&wallet).unwrap();
        assert_eq!(plan.fill(&wallet), Ok(elements));
    }
}

/// What is no whole expression has no costs. It has no witness either: no script takes one.
#[test]
fn breaking_parts_that_do_not_fit_together_have_no_witness() {
    let context = ScriptContext::WitnessV0;
    let wallet = Wallet::with_keys(&["A", "B"], context);
    let parts = [
        "and_v(pk(A),pk(B))",
        "pk_k(A)",
        "v:pk(A)",
        "and_b(pk(A),pk(B))",
    ];
    for text in parts {
        let expression = read_any(text, context);
        let refused = Err(Unsatisfied::NotWhole);
        assert_eq!(expression.satisfy(&wallet), refused, "{text}");
        assert_eq!(expression.satisfy_even_if_malleable(&wallet), refused);
        assert_eq!(expression.plan(&wallet), Err(Unsatisfied::NotWhole));
    }
}

/// The first element that nobody gives is named by its place.
#[test]
fn breaking_a_plan_is_not_filled_without_all_that_it_asks_for() {
    let context = ScriptContext::WitnessV0;
    let hash = "0101010101010101010101010101010101010101010101010101010101010101";
    let expression = read(
        &format!("and_v(v:pk(A),and_v(v:sha256({hash}),pk(B)))"),
        context,
    );
    let mut wallet = Wallet::with_keys(&["A", "B"], context);
    wallet
        .preimages
        .push((HashKind::Sha256, vec![1; 32], vec![9; 32]));
    let plan = expression.plan(&Promise(&wallet)).unwrap();
    assert_eq!(
        plan.secrets().collect::<Vec<_>>(),
        [(HashKind::Sha256, &[1; 32][..])]
    );

    let only_b = Wallet::with_keys(&["B"], context);
    assert_eq!(plan.fill(&only_b), Err(MissingElement { place: 1 }));
    let only_keys = Wallet::with_keys(&["A", "B"], context);
    assert_eq!(plan.fill(&only_keys), Err(MissingElement { place: 1 }));
    let only_a = Wallet::with_keys(&["A"], context);
    assert_eq!(plan.fill(&only_a), Err(MissingElement { place: 0 }));
    let said = MissingElement { place: 0 }.to_string();
    assert_eq!(said, "nobody gives element 0 of the plan");
    assert_eq!(plan.fill(&wallet), Ok(expression.satisfy(&wallet).unwrap()));
}

/// A lock that is open and that the way does not pass is not asked of the transaction.
#[test]
fn neutral_a_lock_that_is_not_used_is_not_asked() {
    let context = ScriptContext::WitnessV0;
    let text = "or_d(pk(A),and_v(v:pk(B),and_v(v:older(144),after(800000))))";
    let expression = read(text, context);
    let open = |names: &[&str]| Wallet {
        open_older: vec![1, 144],
        open_after: vec![100, 800_000],
        ..Wallet::with_keys(names, context)
    };

    let by_a = expression.plan(&Promise(&open(&["A", "B"]))).unwrap();
    assert_eq!((by_a.older(), by_a.after()), (None, None));

    let by_b = expression.plan(&Promise(&open(&["B"]))).unwrap();
    assert_eq!((by_b.older(), by_b.after()), (Some(144), Some(800_000)));
}

/// Keys that are only names give the same plan once the names become keys.
#[test]
fn neutral_the_names_of_the_keys_change_nothing_in_a_plan() {
    for_each_case(33, |expression, wallet| {
        let Ok(plan) = expression.plan(&Promise(wallet)) else {
            return;
        };
        let renamed = plan.map_keys(|key| (key.clone(), "a wallet"));
        assert_eq!(renamed.witness_bytes(), plan.witness_bytes());
        assert_eq!(
            (renamed.older(), renamed.after()),
            (plan.older(), plan.after())
        );
        assert_eq!(renamed.map_keys(|key| key.0.clone()), plan);
    });
}

/// What the plan asks for is enough, without anything else, and nothing of it is there for nothing.
#[test]
fn inverse_what_a_plan_asks_for_is_enough_and_all_of_it_is_needed() {
    let mut taken_away = 0;
    for_each_case(34, |expression, wallet| {
        let Ok(plan) = expression.plan(&Promise(wallet)) else {
            return;
        };
        let asked = asked_by(&plan, wallet);
        let text = text_of(expression);
        assert_eq!(plan.fill(&asked), Ok(plan.fill(wallet).unwrap()), "{text}");
        assert!(is_enough(expression.root(), &asked), "{text}");
        let mut keys = asked.keys.clone();
        keys.sort_unstable();
        keys.dedup();
        for key in keys {
            let mut without = asked.clone();
            without.keys.retain(|kept| *kept != key);
            assert!(plan.fill(&without).is_err(), "{text}");
            taken_away += 1;
        }
    });
    assert!(taken_away > 1_000, "{taken_away}");
}

/// What a plan weighs is what its witness weighs, and never more than what was said of any witness.
#[test]
fn derived_a_plan_weighs_what_its_witness_does() {
    for_each_case(35, |expression, wallet| {
        let promise = Promise(wallet);
        if let Ok(plan) = expression.plan(&promise) {
            let witness = plan.fill(wallet).unwrap();
            assert_eq!(plan.witness_bytes(), bytes_of(&witness));
            let lengths = plan.elements().iter().map(Placeholder::length);
            assert!(lengths.eq(witness.iter().map(Vec::len)));
            let costs = expression.costs().unwrap();
            assert!(plan.witness_bytes() <= costs.witness_bytes as usize);
        }
    });
}

fn bytes_of(witness: &[Vec<u8>]) -> usize {
    witness.iter().map(|element| element.len() + 1).sum()
}

/// The bytes of the smallest witness, worked out by trying every way of every part: whoever accepts any witness gets no larger one.
#[test]
fn derived_no_witness_is_smaller_than_the_one_that_is_given() {
    let mut smaller = 0;
    for_each_case(36, |expression, wallet| {
        let given = expression.satisfy_even_if_malleable(wallet);
        let given = given.ok().map(|witness| bytes_of(&witness));
        let (smallest, _) = smallest(expression.root(), wallet);
        assert_eq!(given, smallest, "{}", text_of(expression));
        let safe = expression.satisfy(wallet).ok();
        let safe = safe.map(|witness| bytes_of(&witness));
        assert!(safe.is_none() || given <= safe);
        smaller += usize::from(safe.is_some() && given < safe);
    });
    assert!(smaller >= 10, "{smaller}");
}

type Bytes = Option<usize>;

fn both(first: Bytes, second: Bytes) -> Bytes {
    Some(first? + second?)
}

fn least(ways: &[Bytes]) -> Bytes {
    ways.iter().copied().flatten().min()
}

/// The bytes that satisfy `part` at least, and those that dissatisfy it, by the table of BIP379.
fn smallest(part: Part<'_, Vec<u8>>, wallet: &Wallet) -> (Bytes, Bytes) {
    let children = part.children().into_iter();
    let parts: Vec<(Bytes, Bytes)> = children.map(|child| smallest(child, wallet)).collect();
    if parts.is_empty() {
        return smallest_alone(&part, wallet);
    }
    let yes = |place: usize| parts[place].0;
    let not = |place: usize| parts[place].1;
    match part.fragment() {
        Fragment::Thresh => {
            let mut by_count = every_choice(&parts);
            let satisfied = by_count[part.number() as usize].take();
            (satisfied, least(&by_count))
        }
        Fragment::DupIf => (both(yes(0), Some(2)), Some(1)),
        Fragment::Verify => (yes(0), None),
        Fragment::NonZero => (yes(0), Some(1)),
        Fragment::AndV => (both(yes(0), yes(1)), both(yes(0), not(1))),
        Fragment::AndB => {
            let ways = [
                both(not(0), not(1)),
                both(not(0), yes(1)),
                both(yes(0), not(1)),
            ];
            (both(yes(0), yes(1)), least(&ways))
        }
        Fragment::OrB => {
            let ways = [
                both(yes(0), not(1)),
                both(not(0), yes(1)),
                both(yes(0), yes(1)),
            ];
            (least(&ways), both(not(0), not(1)))
        }
        Fragment::OrC => (least(&[yes(0), both(not(0), yes(1))]), None),
        Fragment::OrD => {
            let satisfied = least(&[yes(0), both(not(0), yes(1))]);
            (satisfied, both(not(0), not(1)))
        }
        Fragment::OrI => {
            let named = |first, second| least(&[both(first, Some(2)), both(second, Some(1))]);
            (named(yes(0), yes(1)), named(not(0), not(1)))
        }
        Fragment::AndOr => (
            least(&[both(yes(0), yes(1)), both(not(0), yes(2))]),
            least(&[both(not(0), not(2)), both(yes(0), not(1))]),
        ),
        Fragment::Alt | Fragment::Swap | Fragment::Check | Fragment::ZeroNotEqual => parts[0],
        Fragment::False
        | Fragment::True
        | Fragment::Key
        | Fragment::KeyHash
        | Fragment::Older
        | Fragment::After
        | Fragment::Sha256
        | Fragment::Hash256
        | Fragment::Ripemd160
        | Fragment::Hash160
        | Fragment::Multi
        | Fragment::MultiA => unreachable!("a part that has none in it"),
    }
}

/// The same for a part made of no other.
fn smallest_alone(part: &Part<'_, Vec<u8>>, wallet: &Wallet) -> (Bytes, Bytes) {
    let signature = |key: &Vec<u8>| Promise(wallet).signature_bytes(key).map(|bytes| bytes + 1);
    let when = |is_open: bool| is_open.then_some(0);
    let secret = |kind| {
        let is_known = Promise(wallet).has_preimage(kind, part.hash());
        (is_known.then_some(33), Some(33))
    };
    let needed = part.number() as usize;
    match part.fragment() {
        Fragment::True => (Some(0), None),
        Fragment::Key => (signature(&part.keys()[0]), Some(1)),
        Fragment::KeyHash => {
            let shown = part.keys()[0].len() + 1;
            let signed = both(signature(&part.keys()[0]), Some(shown));
            (signed, Some(1 + shown))
        }
        Fragment::Older => (when(wallet.open_older.contains(&part.number())), None),
        Fragment::After => (when(wallet.open_after.contains(&part.number())), None),
        Fragment::Sha256 => secret(HashKind::Sha256),
        Fragment::Hash256 => secret(HashKind::Hash256),
        Fragment::Ripemd160 => secret(HashKind::Ripemd160),
        Fragment::Hash160 => secret(HashKind::Hash160),
        Fragment::Multi => {
            let signed = part.keys().iter().filter_map(signature).take(needed);
            let signed: Vec<usize> = signed.collect();
            let is_enough = signed.len() == needed;
            let total = 1 + signed.iter().sum::<usize>();
            (is_enough.then_some(total), Some(1 + needed))
        }
        Fragment::MultiA => {
            let choice = |key| (signature(key), Some(1));
            let keys: Vec<(Bytes, Bytes)> = part.keys().iter().map(choice).collect();
            (every_choice(&keys)[needed], Some(keys.len()))
        }
        Fragment::False => (None, Some(0)),
        Fragment::Alt
        | Fragment::Swap
        | Fragment::Check
        | Fragment::DupIf
        | Fragment::Verify
        | Fragment::NonZero
        | Fragment::ZeroNotEqual
        | Fragment::AndV
        | Fragment::AndB
        | Fragment::AndOr
        | Fragment::OrB
        | Fragment::OrC
        | Fragment::OrD
        | Fragment::OrI
        | Fragment::Thresh => unreachable!("a part that has others in it"),
    }
}

/// The least bytes for each count of satisfied parts, every choice tried.
fn every_choice(parts: &[(Bytes, Bytes)]) -> Vec<Bytes> {
    let mut by_count = vec![None; parts.len() + 1];
    for choice in 0..1_u32 << parts.len() {
        let mut total = Some(0);
        for (place, part) in parts.iter().enumerate() {
            let is_satisfied = choice >> place & 1 == 1;
            total = both(total, if is_satisfied { part.0 } else { part.1 });
        }
        let best = &mut by_count[choice.count_ones() as usize];
        *best = least(&[*best, total]);
    }
    by_count
}

/// The places of a plan are said in words, for whoever shows them to a signer.
#[test]
fn neutral_the_places_of_a_plan_are_said_in_words() {
    let context = ScriptContext::WitnessV0;
    let hash = "02".repeat(20);
    let text = format!("or_i(and_v(v:pkh(A),hash160({hash})),0)");
    let expression = read(&text, context);
    let wallet = Wallet {
        preimages: vec![(HashKind::Hash160, vec![2; 20], vec![7; 32])],
        ..Wallet::with_keys(&["A"], context)
    };
    let plan = expression.plan(&wallet).unwrap();
    let named = plan.map_keys(|key| support::name_of(key));
    let said: Vec<String> = named
        .elements()
        .iter()
        .map(Placeholder::to_string)
        .collect();
    let secret = format!("the secret of hash160({hash})");
    assert_eq!(
        said,
        [secret.as_str(), "a signature of A", "the key A", "1"]
    );
    assert_eq!(Placeholder::<String>::Zero.to_string(), "0");
    assert_eq!(
        Placeholder::<String>::AnyPreimage.to_string(),
        "any 32 bytes"
    );
}

/// Who only tells its keys promises nothing else: neither a secret, nor to wait.
struct OnlyKeys<'wallet>(&'wallet Wallet);

impl AssetProvider<Vec<u8>> for OnlyKeys<'_> {
    fn signature_bytes(&self, key: &Vec<u8>) -> Option<usize> {
        Promise(self.0).signature_bytes(key)
    }
}

#[test]
fn neutral_what_a_provider_does_not_tell_is_not_there() {
    let context = ScriptContext::WitnessV0;
    let wallet = Wallet::with_keys(&["A"], context);
    let secret = format!("sha256({})", "11".repeat(32));
    for asked in [secret.as_str(), "after(1)", "older(1)"] {
        let expression = read(&format!("and_v(v:pk(A),{asked})"), context);
        let plan = expression.plan(&OnlyKeys(&wallet));
        assert_eq!(plan, Err(Unsatisfied::Missing), "{asked}");
    }
    let alone = read("pk(A)", context).plan(&OnlyKeys(&wallet));
    assert_eq!(alone.unwrap().signers().count(), 1);
}

/// Signatures, a lock time and a sequence, each known by someone else, are as good together as in one hand.
#[test]
fn inverse_what_several_have_is_enough_together() {
    let context = ScriptContext::WitnessV0;
    let expression = read("and_v(v:pk(A),and_v(v:older(144),after(800000)))", context);
    let key = key_named("A", context).unwrap();
    let signatures = BTreeMap::from([(key, vec![7; 70])]);
    let (age, height) = (Sequence::blocks(144), LockTime(800_000));

    let elements = expression.satisfy(&(&signatures, (age, height))).unwrap();

    assert_eq!(elements, [vec![7; 70]]);
    let locks = InputLocks {
        transaction_version: 2,
        lock_time: height,
        sequence: age,
    };
    assert_eq!(expression.satisfy(&(&signatures, locks)), Ok(elements));
    for lacking in [
        expression.satisfy(&(&signatures, age)),
        expression.satisfy(&(&signatures, height)),
        expression.satisfy(&(age, height)),
        expression.satisfy(&()),
    ] {
        assert_eq!(lacking, Err(Unsatisfied::Missing));
    }
}
