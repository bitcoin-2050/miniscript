// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! What a spending says of who spent: read from the witnesses that expressions made at random were given, and from the same ones changed.

mod support;

use bitcoin2050_miniscript::{
    Condition, Fragment, HashKind, Met, Refusal, Refused, ScriptContext, Unsatisfied, Verdict,
    Verifier,
};

use support::random::{Random, valid_expressions, wallet};
use support::{
    CONTEXTS, Expression, Wallet, key_named, machine, read, script_of, signature_of, text_of,
};

const EXPRESSION_COUNT: usize = 4_000;
const WITNESS_V0: ScriptContext = ScriptContext::WitnessV0;

/// The same answers as the machine that runs the scripts.
impl Verifier<Vec<u8>> for Wallet {
    fn verify(&self, key: &Vec<u8>, signature: &[u8]) -> Verdict {
        if signature == signature_of(key) {
            Verdict::Right
        } else {
            Verdict::Wrong
        }
    }

    fn is_key(&self, key: &Vec<u8>, shown: &[u8]) -> bool {
        key == shown
    }

    fn is_preimage(&self, kind: HashKind, hash: &[u8], preimage: &[u8]) -> bool {
        let mut known = self.preimages.iter();
        known.any(|known| (known.0, &*known.1, &*known.2) == (kind, hash, preimage))
    }

    fn is_after_open(&self, lock: u32) -> bool {
        self.open_after.contains(&lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        self.open_older.contains(&lock)
    }
}

/// Someone who verifies no signature.
struct Trusting<'wallet>(&'wallet Wallet);

impl Verifier<Vec<u8>> for Trusting<'_> {
    fn verify(&self, _key: &Vec<u8>, _signature: &[u8]) -> Verdict {
        Verdict::NotVerified
    }

    fn is_key(&self, key: &Vec<u8>, shown: &[u8]) -> bool {
        self.0.is_key(key, shown)
    }

    fn is_preimage(&self, kind: HashKind, hash: &[u8], preimage: &[u8]) -> bool {
        self.0.is_preimage(kind, hash, preimage)
    }

    fn is_after_open(&self, lock: u32) -> bool {
        Verifier::is_after_open(self.0, lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        Verifier::is_older_open(self.0, lock)
    }
}

/// Expressions, wallets, and the witnesses that are found for them.
fn for_each_spending(seed: u64, mut case: impl FnMut(&Expression, &Wallet, &[Vec<u8>])) {
    let mut spent = 0;
    for context in CONTEXTS {
        let mut random = Random::new(seed);
        for expression in valid_expressions(seed, EXPRESSION_COUNT, context) {
            let wallet = wallet(&mut random, context);
            let found: Result<_, Unsatisfied> = expression.satisfy_even_if_malleable(&wallet);
            if let Ok(elements) = found {
                case(&expression, &wallet, &elements);
                spent += 1;
            }
        }
    }
    assert!(spent > 1_000, "{spent}");
}

fn refused(place: usize, refusal: Refusal) -> Result<Vec<Met<'static, Vec<u8>>>, Refused> {
    Err(Refused { place, refusal })
}

/// The signatures, the secrets and the locks that were read are those that were planned, no more and no less.
#[test]
fn passing_what_is_read_in_a_witness_is_what_was_planned() {
    for_each_spending(41, |expression, wallet, elements| {
        let plan = expression.plan_even_if_malleable(wallet).unwrap();
        let text = text_of(expression);
        let met = expression.read_witness(elements, wallet);
        let met = met.unwrap_or_else(|error| panic!("{text}: {error}"));
        let mut signers = Vec::new();
        let mut secrets = Vec::new();
        let (mut after, mut older) = (None, None);
        for one in &met {
            match &one.condition {
                Condition::Signature {
                    key,
                    signature,
                    verdict,
                } => {
                    assert_eq!(
                        (*signature, *verdict),
                        (&*signature_of(key), Verdict::Right)
                    );
                    signers.push(*key);
                }
                Condition::SomeSignatures { .. } => panic!("{text}: every signature is verified"),
                Condition::Preimage { kind, hash, .. } => secrets.push((*kind, *hash)),
                Condition::After(lock) => after = after.max(Some(*lock)),
                Condition::Older(lock) => older = older.max(Some(*lock)),
            }
        }
        let mut planned: Vec<&Vec<u8>> = plan.signers().collect();
        signers.sort_unstable();
        planned.sort_unstable();
        assert_eq!(signers, planned, "{text}");
        let mut planned_secrets: Vec<(HashKind, &[u8])> = plan.secrets().collect();
        let by_hash = |secret: &(HashKind, &[u8])| (format!("{:?}", secret.0), secret.1.to_vec());
        secrets.sort_by_key(by_hash);
        planned_secrets.sort_by_key(by_hash);
        assert_eq!(secrets, planned_secrets, "{text}");
        assert_eq!((after, older), (plan.after(), plan.older()), "{text}");
    });
}

/// One element changed, added or taken away: what is read is refused when the machine that runs the script refuses it, and only then.
#[test]
fn breaking_a_changed_witness_is_refused_when_its_script_refuses_it() {
    let mut random = Random::new(42);
    let (mut taken, mut refused) = (0, 0);
    for_each_spending(42, |expression, wallet, elements| {
        let script = script_of(expression);
        for _ in 0..8 {
            let changed = changed(elements, wallet, &mut random);
            let read = expression.read_witness(&changed, wallet);
            let run = machine::run(&script, &changed, wallet, expression.context());
            let text = text_of(expression);
            assert_eq!(read.is_ok(), run.is_ok(), "{text}: {changed:?} {read:?}");
            let count = if run.is_ok() {
                &mut taken
            } else {
                &mut refused
            };
            *count += 1;
        }
    });
    assert!(taken > 100 && refused > 10_000, "{taken} {refused}");
}

fn changed(elements: &[Vec<u8>], wallet: &Wallet, random: &mut Random) -> Vec<Vec<u8>> {
    let mut changed = elements.to_vec();
    let place = random.below(changed.len() + 1);
    let key = wallet.keys.get(random.below(wallet.keys.len() + 1));
    let element = match random.below(6) {
        0 => Vec::new(),
        1 => vec![1],
        2 => vec![0; 32],
        3 => key.cloned().unwrap_or_default(),
        4 => vec![2, 1],
        _ => key.map(|key| signature_of(key)).unwrap_or_default(),
    };
    match random.below(3) {
        0 if place < changed.len() => {
            changed.remove(place);
        }
        1 if place < changed.len() => changed[place] = element,
        _ => changed.insert(place, element),
    }
    changed
}

/// Each reason, and the part that it is told of. A letter is a signature of its key, `k` before it the key itself, `-` an empty element, and digits are
/// themselves.
const REFUSALS: [(&str, &[&str], usize, Refusal); 13] = [
    ("pk(A)", &[], 1, Refusal::MissingElement),
    ("pk(A)", &["B"], 1, Refusal::WrongSignature),
    ("pk(A)", &["-"], 1, Refusal::NotSatisfied),
    ("pk(A)", &["-", "A"], 1, Refusal::LeftOver),
    ("pkh(A)", &["B", "kB"], 0, Refusal::WrongKey),
    ("or_i(pk(A),pk(B))", &["A", "2"], 4, Refusal::NotABranch),
    ("and_v(v:pk(A),older(1))", &["-"], 2, Refusal::NotSatisfied),
    ("and_v(v:pk(A),older(2))", &["A"], 3, Refusal::Locked),
    ("and_v(v:pk(A),after(2))", &["A"], 3, Refusal::Locked),
    ("multi(2,A,B)", &["-", "-", "B"], 0, Refusal::WrongCount),
    ("multi(1,A,B)", &["1", "B"], 0, Refusal::WrongCount),
    ("multi(2,A,B)", &["-", "B", "A"], 0, Refusal::WrongSignature),
    ("multi(2,A,B)", &["A", "B"], 0, Refusal::MissingElement),
];

fn element_named(name: &str) -> Vec<u8> {
    if name == "-" {
        return Vec::new();
    }
    if let Ok(number) = name.parse() {
        return vec![number];
    }
    let key = |letter: &str| key_named(letter, WITNESS_V0).unwrap();
    let shown = name.strip_prefix('k');
    shown.map_or_else(|| signature_of(&key(name)), key)
}

#[test]
fn breaking_each_refusal_names_its_part() {
    let wallet = Wallet {
        open_older: vec![1],
        ..Wallet::default()
    };
    for (text, names, place, refusal) in REFUSALS {
        let witness: Vec<Vec<u8>> = names.iter().map(|name| element_named(name)).collect();
        let expression = read(text, WITNESS_V0);
        let read = expression.read_witness(&witness, &wallet);
        assert_eq!(read, refused(place, refusal), "{text}");
    }
    let part = read("pk_k(A)", WITNESS_V0);
    let nothing: [Vec<u8>; 0] = [];
    let read = part.read_witness(&nothing, &wallet);
    assert_eq!(read, refused(0, Refusal::Invalid));
}

#[test]
fn breaking_a_secret_of_another_length_is_refused() {
    let hash = "01".repeat(32);
    let secret = read(&format!("sha256({hash})"), WITNESS_V0);
    let too_short = [vec![1; 31]];
    let read = secret.read_witness(&too_short, &Wallet::default());
    assert_eq!(read, refused(0, Refusal::WrongPreimageLength));
    let said = read.unwrap_err().to_string();
    assert_eq!(said, "part 0: the secret has not 32 bytes");
}

/// Without a look at the signatures the same ones are found; of a `multi`, among which keys they are, and not whose.
#[test]
fn neutral_signatures_that_nobody_verifies_are_told_as_such() {
    let mut among_several = 0;
    for_each_spending(43, |expression, wallet, elements| {
        let verified = expression.read_witness(elements, wallet).unwrap();
        let trusted = expression
            .read_witness(elements, &Trusting(wallet))
            .unwrap();
        let mut left = verified.iter();
        for one in &trusted {
            match &one.condition {
                Condition::SomeSignatures { keys, signatures } => {
                    assert_eq!(expression.expression(one.place).unwrap().keys(), *keys);
                    for signature in signatures {
                        let same = left.next().unwrap();
                        assert_eq!(same.place, one.place);
                        assert!(matches!(&same.condition,
                            Condition::Signature { key, signature: shown, .. }
                                if keys.contains(key) && shown == signature));
                    }
                    among_several += 1;
                }
                Condition::Signature {
                    key,
                    signature,
                    verdict,
                } => {
                    assert_eq!(*verdict, Verdict::NotVerified);
                    let expected = Met {
                        place: one.place,
                        condition: Condition::Signature {
                            key: *key,
                            signature,
                            verdict: Verdict::Right,
                        },
                    };
                    assert_eq!(left.next(), Some(&expected));
                }
                Condition::Preimage { .. } | Condition::After(_) | Condition::Older(_) => {
                    assert_eq!(left.next(), Some(one));
                }
            }
        }
        assert_eq!(left.next(), None);
    });
    assert!(among_several > 100, "{among_several}");
}

/// Somebody else than the one who should have it signs: a signature given for nothing is told, and the spending refused.
#[test]
fn inverse_a_signature_of_two_keys_out_of_three_says_whose_they_are() {
    let expression = read("multi(2,A,B,C)", WITNESS_V0);
    for signers in [["A", "B"], ["A", "C"], ["B", "C"]] {
        let wallet = Wallet::with_keys(&signers, WITNESS_V0);
        let elements = expression.satisfy(&wallet).unwrap();
        let met = expression.read_witness(&elements, &wallet).unwrap();
        let keys = met.iter().filter_map(|one| match one.condition {
            Condition::Signature { key, .. } => Some(key.clone()),
            Condition::SomeSignatures { .. }
            | Condition::Preimage { .. }
            | Condition::After(_)
            | Condition::Older(_) => None,
        });
        assert_eq!(keys.collect::<Vec<_>>(), wallet.keys);
    }
}

/// Each part that a condition names is one that asks for it.
#[test]
fn derived_every_condition_is_one_of_the_part_that_it_names() {
    for_each_spending(44, |expression, wallet, elements| {
        for one in expression.read_witness(elements, wallet).unwrap() {
            let part = expression.expression(one.place).unwrap();
            let is_asked = match one.condition {
                Condition::Signature { key, .. } => part.keys().contains(key),
                Condition::SomeSignatures { .. } => false,
                Condition::Preimage { hash, .. } => part.hash() == hash,
                Condition::After(lock) => {
                    (part.fragment(), part.number()) == (Fragment::After, lock)
                }
                Condition::Older(lock) => {
                    (part.fragment(), part.number()) == (Fragment::Older, lock)
                }
            };
            assert!(is_asked, "{}: {one:?}", text_of(expression));
        }
    });
}
