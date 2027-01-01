# bitcoin2050-miniscript

[![tests](https://github.com/bitcoin-2050/miniscript/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/miniscript/actions/workflows/tests.yml) [![crates.io](https://img.shields.io/crates/v/bitcoin2050-miniscript)](https://crates.io/crates/bitcoin2050-miniscript) [![docs.rs](https://img.shields.io/docsrs/bitcoin2050-miniscript)](https://docs.rs/bitcoin2050-miniscript) [![license](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/bitcoin-2050/miniscript/blob/main/LICENSE)

![bitcoin2050-miniscript reads the conditions to spend a bitcoin, says if they are safe, writes the script, gives the addresses, and signs.](https://bitcoin2050.org/pictures/miniscript/cover.svg)

A Bitcoin output can ask for more than one signature: two keys out of three, or one key now and another one in six months. You say who can spend, and when; this crate tells you if the conditions are safe, writes the script, gives the addresses of the wallet, and signs and finishes what spends the money.

```sh
cargo add bitcoin2050-miniscript
```

It builds a C library, that of the curve of Bitcoin's keys: a C compiler has to be there. Paste this in `src/main.rs`, then `cargo run --release`:

```rust
use bitcoin2050_miniscript::Network;
use bitcoin2050_miniscript::descriptor::WalletDescriptor;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Their public keys.
    let alice = "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    let bob = "03e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13";

    // Alice spends when she wants. If she loses her key, Bob can, a month after the money came.
    let conditions = format!("wsh(or_d(pk({alice}),and_v(v:pk({bob}),older(4320))))");
    let wallet: WalletDescriptor = conditions.parse()?;
    let address = wallet.branches()[0].at(0)?.address(Network::TESTNET);
    println!("pay to {}", address.ok_or("no address")?);

    // The same without Bob's key: after a month, anybody could take the money.
    let mistake = format!("wsh(or_d(pk({alice}),older(4320)))");
    if let Err(refusal) = mistake.parse::<WalletDescriptor>() {
        println!("{refusal}");
    }
    Ok(())
}
```

```text
pay to tb1qtpar6nlzyycl77ewv0j08t9j4879pnll3m36e5w5ufwm3wzkc6ks04z68r
or_d(pk(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9),older(4320)) is not sane: witnesses without signature exist
```

| You want to | Look at |
| --- | --- |
| write your conditions, and know that they are safe | [read them](#read-your-conditions), and [the words](#the-words-of-miniscript) |
| get the addresses of a wallet | [from its descriptor](#from-the-descriptor-of-a-wallet-to-its-addresses) |
| sign and send a payment | [sign and finish](#sign-and-finish-a-payment) |
| say who can spend, and have the script found for you | [a policy](#say-what-you-want-and-let-it-find-the-script) |
| check a script before you sign or pay | [the script of somebody else](#read-the-script-of-somebody-else) |
| make the script and the witness yourself | [write the script](#write-the-script), then [spend it](#spend-it) |
| keep the crate `bitcoin` | [its types become these](#if-your-program-has-the-bitcoin-crate-already) |
| change from the crate `miniscript` | [where each thing is](#beside-the-crate-that-most-programs-use) |

## Read your conditions

The language of the conditions is miniscript. While you look for the right ones, names can stand for the keys. This says what the spending will cost, before there is any key:

```rust
use bitcoin2050_miniscript::{Miniscript, ScriptContext};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Alice spends when she wants. If she loses her key, Bob can, a month after the money came.
    let text = "or_d(pk(alice),and_v(v:pk(bob),older(4320)))";

    let expression = Miniscript::parse(text, ScriptContext::WitnessV0, |name| Some(name.to_owned()))?;

    let costs = expression.costs().ok_or("nobody can spend it")?;
    println!("a script of {} bytes, a witness of {} bytes at most", expression.script_bytes(), costs.witness_bytes);
    Ok(())
}
```

```text
a script of 77 bytes, a witness of 74 bytes at most
```

`Miniscript::parse` refuses an expression that you should not send money to, and says which part is wrong: one that can be spent without any signature, one whose spending a stranger can change on its way to a block, one that waits for a number of blocks and for a date at once, one that has the same key twice, or one that no node would relay the spending of. `or_d(pk(alice),older(4320))` looks fine, and gives the money to whoever comes first after a month.

## From the descriptor of a wallet to its addresses

![One line, the descriptor, gives the addresses that receive and those of the change.](https://bitcoin2050.org/pictures/miniscript/descriptor.svg)

A wallet gives its conditions and its keys in one line, its output descriptor. `<0;1>` makes two branches, the addresses that receive and those of the change, and `*` is the position of an address.

```rust
use bitcoin2050_miniscript::Network;
use bitcoin2050_miniscript::descriptor::WalletDescriptor;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = "[6738736c/84'/0'/2']xpub6CRQzb8u9dmMcq5XAwwRn9gcoYCjndJkhKgD11WKzbVGd932UmrExWFxCAvRnDN3ez6ZujLmMvmLBaSWdfWVn75L83Qxu1qSX4fJNrJg2Gt";
    let wallet: WalletDescriptor = format!("wpkh({key}/<0;1>/*)").parse()?;

    let [receive, change] = wallet.branches() else {
        return Err("two branches are expected".into());
    };
    for position in 0..3 {
        let address = receive.at(position)?.address(Network::MAINNET);
        println!("{}", address.ok_or("no address")?);
    }

    // Whose is this output? Here, the one at position 1 of the change.
    let paid = change.at(1)?.script_pubkey();
    assert_eq!(wallet.find(&paid, 0..1000)?, Some((1, 1)));
    Ok(())
}
```

It prints:

```text
bc1qrn466525s5kduhtp54qvc4jnj4cukufe35hzpq
bc1qx2pzftfcz0aqtq7du72m8nrtw96vcfyzhk237g
bc1q4zxz6e4r82falmf488pmavd6mtfndhnww34q9k
```

`pkh`, `wpkh`, `sh`, `wsh`, `tr` with its tree of scripts, `multi`, `sortedmulti`, any expression of miniscript, and `musig` for keys that sign together (BIP380 to 390). A text that is wrong is refused with the reason, and a checksum that does not match too. `WalletPolicyTemplate` and `WalletPolicy` read and write the wallet policies that signing devices show (BIP388).

A private key in the text (`xprv…`) is kept apart, in `wallet.signing_keys()`. It is wiped from the memory when it is dropped, and no log shows it. `to_text` leaves it out, `to_private_text` writes it. The text that you gave is yours to wipe.

## Sign and finish a payment

![A PSBT goes from one signer to the other, and is finished when there are enough signatures.](https://bitcoin2050.org/pictures/miniscript/payment.svg)

What spends goes from hand to hand as a PSBT (BIP174, BIP370), which your wallet program makes, or `Psbt::from_transaction`. Say which descriptor each input spends, sign with the keys that you have, and finish when there are enough signatures:

```rust
use bitcoin2050_miniscript::descriptor::{DerivedDescriptor, SigningKeys};
use bitcoin2050_miniscript::primitives::TransactionEncoding;
use bitcoin2050_miniscript::psbt::Psbt;

/// The bytes to send to the network, once the PSBT in `text` has what it needs.
fn signed(text: &str, spent: &DerivedDescriptor, keys: &SigningKeys) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut psbt = Psbt::from_base64(text)?;
    psbt.describe_input(0, spent)?;

    let signature_count = psbt.sign(keys)?;
    println!("{signature_count} signatures made");

    // It looks at every way to spend, and takes the smallest one that nobody else can change.
    psbt.finish()?;
    Ok(psbt.extract()?.encode(TransactionEncoding::WithWitness))
}
```

Before anybody signs, `DerivedDescriptor::plan` says whose signatures are needed and what the input will weigh, for the fee. After a payment, `spent::read_input` says which keys signed it, which secrets it shows and which delays it waited for. The programs of [`examples/`](examples) are whole. In a copy of this repository, `cargo run --example psbt_sign_finalize` runs one; the others are `sign_multisig`, `verify_tx`, `taproot`, `htlc` and `xpub_descriptors`.

## Write the script

A descriptor does this for you, and what follows is for a program that has no descriptor. An expression by itself has names, or anything that you call a key. To write its script, give the real keys, and the function that hashes one:

```rust
use std::collections::HashMap;

use bitcoin2050_miniscript::Miniscript;

/// The script to pay to: its SHA-256 goes in a P2WSH address.
fn script_of(
    expression: &Miniscript<String>,
    keys: &HashMap<String, [u8; 33]>,
    hash160: impl Fn(&[u8]) -> [u8; 20],
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let with_keys = expression.try_map_keys(|name| keys.get(name).copied().ok_or(format!("who is {name}?")))?;
    Ok(with_keys.to_script(hash160)?)
}
```

For a leaf of a taproot output, take `ScriptContext::Tapscript`: the keys have 32 bytes, and `multi_a` replaces `multi`.

## Spend it

Say what you have, one question at a time. The crate looks at every way to spend and takes the smallest witness that nobody else can change.

```rust
use bitcoin2050_miniscript::{Miniscript, Satisfier, Unsatisfied};

struct Bob {
    key: [u8; 33],
    signature: Vec<u8>,
    blocks_waited: u32,
}

impl Satisfier<[u8; 33]> for Bob {
    fn sign(&self, key: &[u8; 33]) -> Option<Vec<u8>> {
        (*key == self.key).then(|| self.signature.clone())
    }

    fn is_older_open(&self, lock: u32) -> bool {
        // Locks in time have this bit; Bob counts in blocks.
        lock & (1 << 22) == 0 && lock <= self.blocks_waited
    }
}

/// The elements of the witness. The script goes after them.
fn witness_of(expression: &Miniscript<[u8; 33]>, bob: &Bob) -> Result<Vec<Vec<u8>>, Unsatisfied> {
    expression.satisfy(bob)
}
```

If the expression has the hash of a secret, as in a swap between two chains, the secret is asked for by `preimage`.

## Read the script of somebody else

A co-signer sends you a script and says that it is a wallet with a way back. Read it before you sign or pay:

```rust
use bitcoin2050_miniscript::{Miniscript, ScriptContext};

/// What `script` asks for, in words; `known_keys` are those whose hashes it may hide.
fn explain(
    script: &[u8],
    known_keys: &[Vec<u8>],
    hash160: impl Fn(&[u8]) -> [u8; 20],
) -> Result<String, Box<dyn std::error::Error>> {
    let hex = |key: &Vec<u8>| key.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let key_of_hash = |hash: &[u8; 20]| known_keys.iter().find(|key| hash160(key) == *hash).cloned();

    let read = Miniscript::from_script(script, ScriptContext::WitnessV0, |key| Some(key.to_vec()), key_of_hash)?;

    let words = read.map_keys(hex);
    match read.check() {
        Ok(()) => Ok(words.to_string()),
        Err(insane) => {
            let part = words.expression(insane.place).ok_or("no such part")?;
            Ok(format!("do not pay: {}, because of {part}", insane.flaw))
        }
    }
}
```

A script comes from a stranger, and may be made to keep your program busy. Nothing is kept beyond what a script may hold, no function calls itself, whatever the depth, and the work grows with the length of the script. One thing costs more: to choose the signers of a very large `thresh`. `Satisfier::allows_comparisons` is asked before. It accepts all of them unless you write it: do so when the script comes from a stranger.

## Say what you want, and let it find the script

![You say who can spend, when and how often; the crate finds the cheapest expression, and its script.](https://bitcoin2050.org/pictures/miniscript/policy.svg)

A policy says who can spend, when, and how often each way is taken. It does not say how: the crate looks for the expression that costs the least to spend, on average.

```rust
use bitcoin2050_miniscript::ScriptContext;
use bitcoin2050_miniscript::policy::Policy;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Two of three directors sign nearly always. After three months, the lawyer can sign alone.
    let text = "or(99@thresh(2,pk(anna),pk(ben),pk(chloe)),1@and(pk(lawyer),older(12960)))";
    let policy = Policy::parse(text, |name| Some(name.to_owned()))?;

    let script = policy.compile(ScriptContext::WitnessV0)?;
    assert_eq!(script.to_string(), "or_d(multi(2,anna,ben,chloe),and_v(v:pkh(lawyer),older(12960)))");

    // In a taproot output each way has its own leaf, and a spending shows one of them.
    let output = policy.compile_taproot(Some("nobody".to_owned()))?;
    for (depth, leaf) in &output.leaves {
        println!("at depth {depth}: {leaf}");
    }
    Ok(())
}
```

It prints:

```text
at depth 2: and_v(v:pk(lawyer),older(12960))
at depth 2: and_v(v:pk(anna),pk(ben))
at depth 2: and_v(v:pk(anna),pk(chloe))
at depth 2: and_v(v:pk(ben),pk(chloe))
```

The number before `@` is a weight: `99@` against `1@` is 99 spendings out of 100. The script of the way that is taken often is short, and the other one pays for it. `Policy::parse` refuses what `Miniscript::parse` would: a policy that somebody can spend without any signature, or whose spending a stranger can change.

Keep the expression, or its descriptor, and not the policy: a later version may find a better script, which has another address.

A policy may come from a stranger too. `CompileOptions` says how much work you allow, and the work grows with the length of the policy.

### What does it really ask for?

`lift` goes the other way, from an expression, a policy or a descriptor to what it asks for, without the script. Two wallets that look different can then be compared:

```rust
use bitcoin2050_miniscript::policy::AbstractPolicy;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let read = |text| AbstractPolicy::parse(text, |name| Some(name.to_owned()));
    let asked = read("or(pk(alice),and(pk(bob),older(4320)))")?;
    let proposed = read("or(pk(alice),and(pk(bob),older(144)))")?;

    // Whoever spends what was asked for can spend what is proposed; not the other way round: Bob would wait a day, and not a month.
    assert_eq!(asked.entails(&proposed), Some(true));
    assert_eq!(proposed.entails(&asked), Some(false));

    // What is left for an output that is a week old.
    let now = proposed.at_age(bitcoin2050_miniscript::Sequence(1_008));
    assert_eq!(now.to_string(), "or(pk(alice),and(pk(bob),older(144)))");
    Ok(())
}
```

## The words of miniscript

| You want | Write |
| --- | --- |
| a key | `pk(A)`, or `pkh(A)` to show the key only when it is spent |
| two keys | `and_v(v:pk(A),pk(B))` |
| two keys out of three | `multi(2,A,B,C)`, or `multi_a(2,A,B,C)` in a leaf |
| one key, or another | `or_d(pk(A),pkh(B))` |
| to wait 144 blocks after the payment, 65,535 at most | `older(144)` |
| to wait for the block 900,000 | `after(900000)` |
| a secret of 32 bytes, by its hash | `sha256(...)` |
| two conditions out of three | `thresh(2,pk(A),s:pk(B),sln:older(144))` |

**A larger number in `older` opens sooner, even at once**: the network reads no more than 65,535 of it, and takes the payment all the same. `Miniscript::parse` does not refuse it; ask `misleading_locks` before you send money there.

The letters before a colon make a part fit where it is: `v:` before the first part of `and_v`, `s:` or `a:` before every part of a `thresh` but the first. When one is missing, the expression is refused, with the part that does not fit. The whole language is in [BIP379](https://github.com/bitcoin/bips/blob/master/bip-0379.md).

## If your program has the `bitcoin` crate already

```sh
cargo add bitcoin2050-miniscript --features bitcoin
```

Its networks, keys, paths, locks, transactions and PSBTs then become those of this crate, and come back:

```rust
use bitcoin2050_miniscript::bitcoin;
use bitcoin2050_miniscript::descriptor::SigningKeys;
use bitcoin2050_miniscript::keys::extended::ExtendedPrivateKey;
use bitcoin2050_miniscript::keys::path::KeyPath;
use bitcoin2050_miniscript::psbt::Psbt;

/// Signs with the key of `master` at `path`.
fn sign(
    psbt: &bitcoin::Psbt,
    master: &bitcoin::bip32::Xpriv,
    path: &bitcoin::bip32::DerivationPath,
) -> Result<bitcoin::Psbt, Box<dyn std::error::Error>> {
    let signer = ExtendedPrivateKey::try_from(master)?.derive_path(KeyPath::from(path).steps())?;
    let mut keys = SigningKeys::new();
    keys.insert(signer.private_key);

    let mut own = Psbt::try_from(psbt)?;
    own.sign(&keys)?;
    Ok(bitcoin::Psbt::try_from(&own)?)
}
```

Scripts and hashes are bytes on both sides, and descriptors, policies and addresses go through their text.

## Beside the crate that most programs use

What a program does with [`miniscript`](https://crates.io/crates/miniscript), and where it is here. Every public item of that crate has its line in [`comparison/PARITY.md`](comparison/PARITY.md), with the test that asks both the same thing.

| `miniscript` | This crate |
| --- | --- |
| `Descriptor::<DescriptorPublicKey>::from_str` | `WalletDescriptor`, by `parse` |
| `Descriptor::<bitcoin::PublicKey>::from_str` | `OutputDescriptor::parse`, for keys of any type |
| `descriptor.at_derivation_index(7)?.address(network)?` | `descriptor.at(7)?.address(network)` |
| `into_single_descriptors` | `WalletDescriptor::branches` |
| `find_derivation_index_for_spk` | `WalletDescriptor::find` |
| `DescriptorPublicKey` | `WalletKey` |
| `KeyMap` | `SigningKeys` |
| `Concrete::from_str`, `compile`, `compile_tr` | `Policy::parse`, `compile`, `compile_taproot` |
| `lift`, `Semantic` | `lift`, `AbstractPolicy` |
| `Miniscript::<_, Segwitv0>::from_str` | `Miniscript::parse`, with `ScriptContext::WitnessV0` |
| `Miniscript::decode` | `Miniscript::from_script` |
| `Satisfier`, `get_satisfaction` | `Satisfier`, `satisfy` |
| `descriptor.plan(&assets)` | `DerivedDescriptor::plan` |
| `PsbtExt::finalize_mut`, `extract` | `Psbt::finish`, `Psbt::extract` |
| `Interpreter` | `spent::read_input` |

It has two things more: `musig` in descriptors with the signature that several make together, and `sortedmulti_a`. For what both have, each reads what the other wrote.

The same work on each side, one thread, on a 64-bit ARM processor and on an x86-64 one without instructions for SHA-256:

| | This crate, ARM 64 | `miniscript` 13.2.0 | This crate, x86-64 | `miniscript` 13.2.0 |
| --- | ---: | ---: | ---: | ---: |
| read the descriptor of a wallet of 2 keys out of 3 | 16.7 µs | 23.8 µs | 30.4 µs | 40.2 µs |
| the address of a position | 34.0 µs | 67.8 µs | 87.9 µs | 177 µs |
| find a script among ten positions | 336 µs | 684 µs | 891 µs | 1,833 µs |
| write the descriptor | 20.5 µs | 23.3 µs | 27.8 µs | 38.0 µs |
| read a policy of 7 keys and check it | 997 ns | 2,606 ns | 1.6 µs | 4.2 µs |
| find its cheapest witness script | 44.2 µs | 24,293 µs | 74.9 µs | 47,698 µs |
| find its cheapest taproot output | 22.2 µs | 1,285 µs | 34.1 µs | 2,316 µs |
| who has to sign, and what it will weigh | 519 ns | 1,784 ns | 596 ns | 3,793 ns |
| read a signed PSBT | 9.0 µs | 13.3 µs | 19.8 µs | 27.1 µs |
| finish it, its signatures verified | 48.0 µs | 60.9 µs | 128 µs | 156 µs |
| read a payment, its signatures verified | 45.9 µs | 50.3 µs | 122 µs | 132 µs |
| 2 keys and a delay: read the text and check it | 492 ns | 923 ns | 876 ns | 1,435 ns |
| write the script | 145 ns | 152 ns | 165 ns | 219 ns |
| read the script | 5.6 µs | 5.5 µs | 11.2 µs | 10.9 µs |
| find the witness | 267 ns | 709 ns | 311 ns | 1,335 ns |
| 20 keys out of 60: read the text and check it | 9.8 µs | 14.6 µs | 19.5 µs | 28.5 µs |
| read the script | 160 µs | 161 µs | 319 µs | 320 µs |
| find the witness | 14.7 µs | 37.6 µs | 28.1 µs | 67.3 µs |
| memory kept by the descriptor of a wallet, 2 keys out of 3 | 2,320 bytes | 3,032 bytes | 2,320 bytes | 3,032 bytes |
| by a tree of 8 leaves | 22,304 bytes | 29,720 bytes | 22,304 bytes | 29,720 bytes |
| by an expression of 60 keys | 9,114 bytes | 35,226 bytes | 9,114 bytes | 35,226 bytes |

The compiler is not faster by finding less: over the policies that both were given, no script of the other crate costs less to spend.

Where `miniscript` takes as long, or less (every other case is in `comparison/PARITY.md`):

- **Reading a script, deriving a key.** The same time, within 3 %. Nearly all of it goes to the curve, which the same C library works out for both.
- **Reading a descriptor that has a private key.** 23 µs against 15 on ARM, 57 against 31 on x86-64. Each time a secret has served, our version of that library changes the numbers that hide it from whoever measures the processor, and that takes as long as the work itself. It is a protection, and it stays.
- **What the spending of a single key weighs, and the type of one part.** Under 10 nanoseconds on both sides, and less there.
- **Memory, for the text of a descriptor whose keys are not looked at.** 395 bytes against 323 for one key: what a spending costs is counted once, when the text is read, and kept with it.
- **Memory, after the first address.** A descriptor keeps about 100 bytes for each of its keys, the key before the last step: each of the next addresses then takes one step for each key, and no more.

Rust 1.100.1, the middle one of three passes, `bitcoin` 0.32 for the bytes of a PSBT. Measure it again from `comparison/`: `cargo run --release`, then `--bin pieces_times`, `spending_times`, `policy_times`, and `pieces_memory`, `spending_memory`, `policy_memory`.

## Check it yourself

`cargo test` takes a few seconds. The next line asks the same things to this crate and to the crate `miniscript`. The one after looks for bytes that break it, until you stop it, and needs the nightly compiler and `cargo-fuzz`. The last one makes payments of every kind, to start the fuzz targets `psbt` and `read_spending` from.

```sh
git clone https://github.com/bitcoin-2050/miniscript && cd miniscript
cargo test
(cd comparison && cargo test --release)
(cd fuzz && cargo +nightly fuzz run --fuzz-dir . read_script)
(cd fuzz && cargo run --example make_seeds)
```

- The known expressions of nodes and a part of the vectors of BIP379: the same scripts, the same types, the same limits.
- Thousands of expressions drawn at random are spent by a machine written for the tests, which runs their scripts: who has enough spends, nobody else does, and no witness costs more than was said.
- What is written reads back the same, from the text and from the script.
- Every expression that there is over two and three conditions: none that asks for the same as a policy costs less than the one that the compiler finds.
- The largest scripts that a stranger can send, as deep or as wide as can be, on a stack of 64 KB, their work counted.

To read the code, start with `src/tree.rs`, how an expression is kept in memory, then `src/kind.rs`, the rules that say which parts fit together. The compiler is in `src/policy/compile`: `candidate.rs` says which scripts are kept for each part of a policy, and why one of them is always the best.

## Options

| Option | What it brings | Without being asked |
| --- | --- | --- |
| `policy` | policies and their compiler | yes |
| `descriptors` | keys, addresses, descriptors, wallet policies | yes |
| `psbt` | PSBTs, plans, the reading of payments | yes |
| `std` | the standard library; without it, an allocator is enough | yes |
| `serde` | what has a text is stored as that text, and checked when it is read back | no |
| `rand` | new keys from the randomness of the system | no |
| `bitcoin` | the types of the `bitcoin` crate | no |

With `default-features = false` there is the language alone, from its text to its script and back, and no dependency at all: no C compiler either, which `descriptors` asks for.

## Limits

A script that no expression makes is refused, even when it can be spent. PSBTs are signed with the private keys that the program holds: a signing device is asked by its own library.

Rust 1.89 or later, on Linux, macOS and Windows, and a C compiler for the option `descriptors`.

## License

Copyright 2026 Mounir R'Quiba. Apache License 2.0: keep the LICENSE and NOTICE files if you reuse this code.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
