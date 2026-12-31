// Copyright 2026 Mounir R'Quiba
// SPDX-License-Identifier: Apache-2.0

//! The expressions, the keys, the signatures and the secrets that both crates are given.

use std::collections::BTreeMap;
use std::str::FromStr;

use bitcoin2050_miniscript::keys::extended::ExtendedPrivateKey;
use bitcoin2050_miniscript::{HashKind, Miniscript, Network, Satisfier, ScriptContext};
use miniscript::bitcoin::hashes::{Hash, hash160, ripemd160, sha256};
use miniscript::bitcoin::secp256k1::{Secp256k1, SecretKey, ecdsa};
use miniscript::bitcoin::{EcdsaSighashType, PublicKey, absolute, ecdsa as typed, relative};
use miniscript::{Preimage32, Segwitv0, Tap, Translator, hash256};

/// An expression whose keys are named, read by the other crate.
pub type TheirNames<Context> = miniscript::Miniscript<String, Context>;
/// The same with real keys, in a witness script.
pub type Theirs = miniscript::Miniscript<PublicKey, Segwitv0>;

/// Real keys, by the names that expressions give them.
#[derive(Debug, Default)]
pub struct Keys(BTreeMap<String, PublicKey>);

impl Keys {
    /// The keys `K0`, `K1` and so on, `count` of them.
    #[must_use]
    pub fn new(count: u16) -> Keys {
        let curve = Secp256k1::new();
        let key = |number: u16| {
            let mut secret = [1; 32];
            let (_, last) = secret.split_at_mut(30);
            last.copy_from_slice(&number.to_be_bytes());
            let secret = SecretKey::from_slice(&secret).ok()?;
            Some((
                format!("K{number}"),
                PublicKey::new(secret.public_key(&curve)),
            ))
        };
        Keys((0..count).filter_map(key).collect())
    }

    /// The key that `name` names.
    #[must_use]
    pub fn named(&self, name: &str) -> Option<PublicKey> {
        self.0.get(name).copied()
    }
}

/// A key as ours writes it: that of the other crate is no slice of bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct KeyBytes(pub [u8; 33]);

impl AsRef<[u8]> for KeyBytes {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<PublicKey> for KeyBytes {
    fn from(key: PublicKey) -> KeyBytes {
        KeyBytes(key.inner.serialize())
    }
}

/// What a signer has, which each crate asks for in its own way.
#[derive(Debug, Clone, Default)]
pub struct Holder {
    by_key: BTreeMap<PublicKey, typed::Signature>,
    by_bytes: BTreeMap<KeyBytes, typed::Signature>,
    /// Secrets, by their hashes.
    pub secrets: BTreeMap<Vec<u8>, Preimage32>,
    /// The locks that are open: as the scripts write them.
    pub open_after: Vec<u32>,
    /// The same for those that count from the confirmation of the output.
    pub open_older: Vec<u32>,
}

impl Holder {
    /// A signature by `key`. It signs nothing: neither crate looks at that.
    pub fn sign_with(&mut self, key: PublicKey) {
        if let Ok(signature) = ecdsa::Signature::from_compact(&[0x21; 64]) {
            let sighash_type = EcdsaSighashType::All;
            let signature = typed::Signature {
                signature,
                sighash_type,
            };
            self.by_key.insert(key, signature);
            self.by_bytes.insert(key.into(), signature);
        }
    }
}

impl Satisfier<KeyBytes> for Holder {
    fn sign(&self, key: &KeyBytes) -> Option<Vec<u8>> {
        self.by_bytes.get(key).map(|signature| signature.to_vec())
    }

    fn is_after_open(&self, lock: u32) -> bool {
        self.open_after.contains(&lock)
    }

    fn is_older_open(&self, lock: u32) -> bool {
        self.open_older.contains(&lock)
    }

    fn preimage(&self, _kind: HashKind, hash: &[u8]) -> Option<Vec<u8>> {
        self.secrets.get(hash).map(|secret| secret.to_vec())
    }
}

impl miniscript::Satisfier<PublicKey> for Holder {
    fn lookup_ecdsa_sig(&self, key: &PublicKey) -> Option<typed::Signature> {
        self.by_key.get(key).copied()
    }

    fn lookup_sha256(&self, hash: &sha256::Hash) -> Option<Preimage32> {
        self.secrets.get(hash.as_byte_array().as_slice()).copied()
    }

    fn lookup_hash256(&self, hash: &hash256::Hash) -> Option<Preimage32> {
        self.secrets.get(hash.as_byte_array().as_slice()).copied()
    }

    fn lookup_ripemd160(&self, hash: &ripemd160::Hash) -> Option<Preimage32> {
        self.secrets.get(hash.as_byte_array().as_slice()).copied()
    }

    fn lookup_hash160(&self, hash: &hash160::Hash) -> Option<Preimage32> {
        self.secrets.get(hash.as_byte_array().as_slice()).copied()
    }

    fn check_older(&self, lock: relative::LockTime) -> bool {
        self.open_older.contains(&lock.to_consensus_u32())
    }

    fn check_after(&self, lock: absolute::LockTime) -> bool {
        self.open_after.contains(&lock.to_consensus_u32())
    }
}

/// The RIPEMD-160 of the SHA-256, by the library that the other crate uses.
#[must_use]
pub fn hash160_of(bytes: &[u8]) -> [u8; 20] {
    hash160::Hash::hash(bytes).to_byte_array()
}

/// The keys and the hashes for their texts, in an expression of the other crate.
struct WithKeys<'keys>(&'keys Keys);

impl Translator<String> for WithKeys<'_> {
    type TargetPk = PublicKey;
    type Error = ();

    fn pk(&mut self, name: &String) -> Result<PublicKey, ()> {
        self.0.named(name).ok_or(())
    }

    fn sha256(&mut self, text: &String) -> Result<sha256::Hash, ()> {
        sha256::Hash::from_str(text).map_err(|_| ())
    }

    fn hash256(&mut self, text: &String) -> Result<hash256::Hash, ()> {
        hash256::Hash::from_str(text).map_err(|_| ())
    }

    fn ripemd160(&mut self, text: &String) -> Result<ripemd160::Hash, ()> {
        ripemd160::Hash::from_str(text).map_err(|_| ())
    }

    fn hash160(&mut self, text: &String) -> Result<hash160::Hash, ()> {
        hash160::Hash::from_str(text).map_err(|_| ())
    }
}

/// Each key and each hash by the text that it has already.
pub struct SameNames;

impl Translator<String> for SameNames {
    type TargetPk = String;
    type Error = core::convert::Infallible;

    fn pk(&mut self, name: &String) -> Result<String, Self::Error> {
        Ok(name.clone())
    }

    fn sha256(&mut self, text: &String) -> Result<String, Self::Error> {
        Ok(text.clone())
    }

    fn hash256(&mut self, text: &String) -> Result<String, Self::Error> {
        Ok(text.clone())
    }

    fn ripemd160(&mut self, text: &String) -> Result<String, Self::Error> {
        Ok(text.clone())
    }

    fn hash160(&mut self, text: &String) -> Result<String, Self::Error> {
        Ok(text.clone())
    }
}

/// `text` as the other crate reads it, with real keys; `None` when it refuses.
#[must_use]
pub fn theirs(text: &str, keys: &Keys) -> Option<Theirs> {
    let read = TheirNames::<Segwitv0>::from_str_insane(text).ok()?;
    read.translate_pk(&mut WithKeys(keys)).ok()
}

/// `text` as ours reads it, with the same keys; `None` when it refuses, or when no script is made of it.
#[must_use]
pub fn ours(text: &str, keys: &Keys) -> Option<Miniscript<KeyBytes>> {
    let read_key = |name: &str| keys.named(name).map(KeyBytes::from);
    let read = Miniscript::parse_unchecked(text, ScriptContext::WitnessV0, read_key).ok();
    read.filter(|read| read.kind().has_letter('B'))
}

/// What the other crate says of `text`: `None` when it is no expression, or whether it is sane.
#[must_use]
pub fn their_verdict(text: &str, context: ScriptContext) -> Option<bool> {
    match context {
        ScriptContext::Bare | ScriptContext::Legacy | ScriptContext::WitnessV0 => {
            let read = TheirNames::<Segwitv0>::from_str_insane(text).ok()?;
            Some(read.sanity_check().is_ok())
        }
        ScriptContext::Tapscript => {
            let read = TheirNames::<Tap>::from_str_insane(text).ok()?;
            Some(read.sanity_check().is_ok())
        }
    }
}

/// The same for ours.
#[must_use]
pub fn our_verdict(text: &str, context: ScriptContext) -> Option<bool> {
    let read = Miniscript::parse_unchecked(text, context, |name| Some(name.to_owned())).ok()?;
    let is_whole = read.kind().has_letter('B');
    is_whole.then(|| read.check().is_ok())
}

/// The expressions that are timed, by their names: a wallet with a way back, a company with a deadline, and the most keys of a `thresh`.
#[must_use]
pub fn usual_expressions() -> Vec<(&'static str, String)> {
    let others: Vec<String> = (1..60).map(|place| format!(",s:pk(K{place})")).collect();
    vec![
        ("2 keys", "or_d(pk(K0),and_v(v:pk(K1),older(4320)))".to_owned()),
        (
            "7 keys",
            "andor(multi(2,K0,K1,K2),or_i(and_v(v:pk(K3),older(1008)),pk(K4)),and_v(v:multi(2,K5,K6),after(900000)))".to_owned(),
        ),
        ("60 keys", format!("thresh(20,pk(K0){})", others.concat())),
    ]
}

/// How many keys the descriptors that are timed have, at most.
const WALLET_COUNT: u8 = 10;

/// The descriptors that are timed, by their names: one key, two keys out of three, a way back in time, and a tree of eight leaves. Each key is an
/// extended one, with where it comes from, for the coins that are received and for the change.
#[must_use]
pub fn usual_descriptors() -> Vec<(&'static str, String)> {
    let keys: Vec<String> = (1..=WALLET_COUNT)
        .filter_map(|seed| {
            let master = ExtendedPrivateKey::from_seed(&[seed; 32]).ok()?;
            let public = master.to_public().encode(Network::MAINNET);
            Some(format!("[deadbe{seed:02x}/48'/0'/0']{public}/<0;1>/*"))
        })
        .collect();
    let key = |place: usize| keys.get(place).map_or("", String::as_str);
    let leaf = |place: usize| format!("and_v(v:pk({}),older({}))", key(place), 144 * place);
    let pair = |place: usize| format!("{{{},{}}}", leaf(place), leaf(place + 1));
    let half = |place: usize| format!("{{{},{}}}", pair(place), pair(place + 2));
    let (first, second, third) = (key(0), key(1), key(2));
    vec![
        ("one key", format!("wpkh({first})")),
        (
            "2 keys of 3",
            format!("wsh(sortedmulti(2,{first},{second},{third}))"),
        ),
        (
            "a way back",
            format!("wsh(or_d(pk({first}),and_v(v:pkh({second}),older(4320))))"),
        ),
        (
            "a tree of 8 leaves",
            format!("tr({first},{{{},{}}})", half(1), half(5)),
        ),
    ]
}
