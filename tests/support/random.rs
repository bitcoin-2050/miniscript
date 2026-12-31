// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! Expressions and wallets made at random, always the same ones for a seed.

use bitcoin2050_miniscript::{Expression as Part, Fragment, HashKind, ScriptContext};

use super::{Expression, Wallet, key_named};

/// The generator of Marsaglia, with 64 bits of state: enough to choose, and nothing to install.
pub(crate) struct Random(u64);

impl Random {
    pub(crate) fn new(seed: u64) -> Random {
        Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub(crate) fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from((self.0 >> 11) % u64::try_from(bound).unwrap()).unwrap()
    }

    fn pick<'list>(&mut self, list: &[&'list str]) -> &'list str {
        list[self.below(list.len())]
    }
}

/// Two in blocks and two in time.
const OLDER: [&str; 4] = ["1", "144", "4194305", "4194449"];
const AFTER: [&str; 4] = ["100", "800000", "500000001", "1700000000"];
const KEY_COUNT: usize = 12;
const SECRET_COUNT: u8 = 3;
const HASHES: [(&str, HashKind, usize); 4] = [
    ("sha256", HashKind::Sha256, 32),
    ("hash256", HashKind::Hash256, 32),
    ("ripemd160", HashKind::Ripemd160, 20),
    ("hash160", HashKind::Hash160, 20),
];

/// The hash of `secret`, whose bytes all differ: one written the other way round is another one.
fn hash_of(secret: u8, length: usize) -> Vec<u8> {
    (secret..).step_by(3).take(length).collect()
}

/// What a part leaves on the stack, by the letter of its type.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Leaves {
    AnElement,
    Nothing,
    AKey,
    AnElementBeside,
}

use Leaves::{AKey, AnElement, AnElementBeside, Nothing};

struct Maker<'random> {
    random: &'random mut Random,
    context: ScriptContext,
}

impl Maker<'_> {
    fn key(&mut self) -> String {
        format!("K{}", self.random.below(KEY_COUNT))
    }

    fn keys(&mut self) -> String {
        let count = 1 + self.random.below(3);
        let threshold = 1 + self.random.below(count);
        let first = self.random.below(KEY_COUNT);
        let keys: Vec<String> = (0..count)
            .map(|place| format!("K{}", (first + place) % KEY_COUNT))
            .collect();
        let name = match self.context {
            ScriptContext::Bare | ScriptContext::Legacy | ScriptContext::WitnessV0 => "multi",
            ScriptContext::Tapscript => "multi_a",
        };
        format!("{name}({threshold},{})", keys.join(","))
    }

    fn hash(&mut self) -> String {
        let (name, _, length) = HASHES[self.random.below(HASHES.len())];
        let secret = self.random.below(usize::from(SECRET_COUNT)) + 1;
        let hash = hash_of(u8::try_from(secret).unwrap(), length);
        let digits = hash.iter().map(|byte| format!("{byte:02x}"));
        format!("{name}({})", digits.collect::<String>())
    }

    fn small(&mut self, leaves: Leaves) -> String {
        match (leaves, self.random.below(9)) {
            (AnElement, 0..=2) => format!("pk({})", self.key()),
            (AnElement, 3) => format!("pkh({})", self.key()),
            (AnElement, 4) => self.keys(),
            (AnElement, 5) => self.hash(),
            (AnElement, 6) => format!("older({})", self.random.pick(&OLDER)),
            (AnElement, 7) => format!("after({})", self.random.pick(&AFTER)),
            (AnElement, _) => self.random.pick(&["0", "1"]).to_owned(),
            (AKey, 0..=5) => format!("pk_k({})", self.key()),
            (AKey, _) => format!("pk_h({})", self.key()),
            (Nothing, _) => wrapped('v', &self.small(AnElement)),
            (AnElementBeside, 0..=3) => wrapped('s', &self.small(AnElement)),
            (AnElementBeside, _) => wrapped('a', &self.small(AnElement)),
        }
    }

    fn part(&mut self, leaves: Leaves, depth: usize) -> String {
        if depth == 0 {
            return self.small(leaves);
        }
        match leaves {
            AnElement => self.element(depth - 1),
            Nothing => match self.random.below(6) {
                0..=2 => wrapped('v', &self.part(AnElement, depth - 1)),
                3 => self.named("and_v", &[Nothing, Nothing], depth),
                4 => self.named("or_c", &[AnElement, Nothing], depth),
                _ => self.named("andor", &[AnElement, Nothing, Nothing], depth),
            },
            AKey => match self.random.below(3) {
                0 => self.named("and_v", &[Nothing, AKey], depth),
                1 => self.named("or_i", &[AKey, AKey], depth),
                _ => self.named("andor", &[AnElement, AKey, AKey], depth),
            },
            AnElementBeside => {
                let letter = if self.random.below(2) == 0 { 'a' } else { 's' };
                wrapped(letter, &self.part(AnElement, depth - 1))
            }
        }
    }

    fn element(&mut self, depth: usize) -> String {
        let both = [AnElement, AnElement];
        let beside = [AnElement, AnElementBeside];
        match self.random.below(16) {
            0 | 1 => self.named("and_v", &[Nothing, AnElement], depth + 1),
            2 => self.named("and_b", &beside, depth + 1),
            3 => self.named("or_b", &beside, depth + 1),
            4 | 5 => self.named("or_d", &both, depth + 1),
            6 => self.named("or_i", &both, depth + 1),
            7 => self.named("andor", &[AnElement; 3], depth + 1),
            8 => self.named("and_n", &both, depth + 1),
            9 | 10 => self.thresh(depth),
            11 => wrapped('c', &self.part(AKey, depth)),
            12 => wrapped('d', &self.part(Nothing, depth)),
            13 => wrapped('t', &self.part(Nothing, depth)),
            _ => {
                let letter = ['j', 'n', 'l', 'u'][self.random.below(4)];
                wrapped(letter, &self.part(AnElement, depth))
            }
        }
    }

    fn named(&mut self, name: &str, parts: &[Leaves], depth: usize) -> String {
        let parts: Vec<String> = parts
            .iter()
            .map(|leaves| self.part(*leaves, depth - 1))
            .collect();
        format!("{name}({})", parts.join(","))
    }

    fn thresh(&mut self, depth: usize) -> String {
        let others = self.random.below(4);
        let mut parts = vec![self.part(AnElement, depth)];
        parts.extend((0..others).map(|_| self.part(AnElementBeside, depth)));
        let threshold = 1 + self.random.below(parts.len());
        format!("thresh({threshold},{})", parts.join(","))
    }
}

/// `inside` with one wrapper more.
fn wrapped(letter: char, inside: &str) -> String {
    let letters = inside.bytes().take_while(u8::is_ascii_lowercase).count();
    if inside.as_bytes().get(letters) == Some(&b':') {
        format!("{letter}{inside}")
    } else {
        format!("{letter}:{inside}")
    }
}

/// The text of an expression, whose parts may not fit together.
pub(crate) fn text(random: &mut Random, context: ScriptContext) -> String {
    let depth = random.below(4);
    let mut maker = Maker { random, context };
    maker.part(AnElement, depth)
}

/// A signer who has some of what the expressions ask for.
pub(crate) fn wallet(random: &mut Random, context: ScriptContext) -> Wallet {
    let mut wallet = Wallet::default();
    let generosity = 1 + random.below(4);
    let mut has = || random.below(4) < generosity;
    for number in 0..KEY_COUNT {
        if has() {
            let key = key_named(&format!("K{number}"), context);
            wallet.keys.extend(key);
        }
    }
    for secret in 1..=SECRET_COUNT {
        for (_, kind, length) in HASHES {
            if has() {
                let known = (kind, hash_of(secret, length), vec![secret + 0x40; 32]);
                wallet.preimages.push(known);
            }
        }
    }
    for lock in OLDER.iter().filter(|_| has()) {
        wallet.open_older.push(lock.parse().unwrap());
    }
    for lock in AFTER.iter().filter(|_| has()) {
        wallet.open_after.push(lock.parse().unwrap());
    }
    wallet
}

/// Whether what `wallet` has is enough for `part`, by what the expression says and nothing of how it is written.
pub(crate) fn is_enough(part: Part<'_, Vec<u8>>, wallet: &Wallet) -> bool {
    let parts: Vec<bool> = part
        .children()
        .into_iter()
        .map(|child| is_enough(child, wallet))
        .collect();
    let signed = part.keys().iter().filter(|key| wallet.keys.contains(key));
    let knows = |kind: HashKind| {
        let mut known = wallet.preimages.iter();
        known.any(|known| known.0 == kind && known.1 == part.hash())
    };
    let needed = usize::try_from(part.number()).unwrap();
    match part.fragment() {
        Fragment::False => false,
        Fragment::True => true,
        Fragment::Key | Fragment::KeyHash => signed.count() == 1,
        Fragment::Multi | Fragment::MultiA => signed.count() >= needed,
        Fragment::Older => wallet.open_older.contains(&part.number()),
        Fragment::After => wallet.open_after.contains(&part.number()),
        Fragment::Sha256 => knows(HashKind::Sha256),
        Fragment::Hash256 => knows(HashKind::Hash256),
        Fragment::Ripemd160 => knows(HashKind::Ripemd160),
        Fragment::Hash160 => knows(HashKind::Hash160),
        Fragment::AndV | Fragment::AndB => parts[0] && parts[1],
        Fragment::OrB | Fragment::OrC | Fragment::OrD | Fragment::OrI => parts[0] || parts[1],
        Fragment::AndOr => (parts[0] && parts[1]) || parts[2],
        Fragment::Thresh => parts.iter().filter(|is_met| **is_met).count() >= needed,
        Fragment::Alt
        | Fragment::Swap
        | Fragment::Check
        | Fragment::DupIf
        | Fragment::Verify
        | Fragment::NonZero
        | Fragment::ZeroNotEqual => parts[0],
    }
}

/// The first `count` expressions that are worth a script, of those that `seed` gives.
pub(crate) fn valid_expressions(
    seed: u64,
    count: usize,
    context: ScriptContext,
) -> Vec<Expression> {
    let mut random = Random::new(seed);
    let mut found = Vec::new();
    while found.len() < count {
        let read = super::read_unless_too_long(&text(&mut random, context), context);
        found.extend(read.filter(|read| read.kind().has_letter('B')));
    }
    found
}
