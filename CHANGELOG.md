# Changelog

Versions follow [semantic versioning](https://semver.org).

## 1.0.0

First version. Reads, checks, compiles and spends miniscript, the language of the conditions under which a Bitcoin output is spent.

### Expressions

- Read an expression with `Miniscript::parse`, which refuses one that you should not send money to.
- Accept some flaws, for an expression that is in use already, with `parse_allowing` and `Allowed`; read any with `parse_unchecked`.
- Learn what is wrong, and in which part, with `check`, `Insane` and `Flaw`: no signature, a repeated key, mixed locks and others.
- Find the numbers of `older` that open sooner than they seem to: `misleading_locks`.
- Choose where the script goes with `ScriptContext`: an output of its own, P2SH, P2WSH or a leaf of a taproot output.
- Make an expression in code, one part at a time: `pk`, `pkh`, `older`, `after`, `sha256`, `multi`, `thresh`, `combine` and others.
- Use any type for a key, a name or its bytes, and change it later with `map_keys` or `try_map_keys`.
- Look at each part of an expression with `root`, `expressions` and `Fragment`, and at its type with `Kind`.

### Scripts

- Write the script of an expression with `to_script`, and know its size before with `script_bytes`.
- Read an expression back from its script with `from_script`, or list the operations of that script with `operations_of`.
- Read a script whose keys are hidden behind hashes, then give the keys: `from_script_with_hidden_keys`, `hidden_keys`, `reveal`.

### Spending an expression

- Get the smallest witness that nobody but the signers can change, from what your `Satisfier` has: `satisfy`.
- Spend a coin that is there already, even when others could change the witness on its way: `satisfy_even_if_malleable`.
- Know what a spending costs at most, in bytes, elements and operations: `Costs`, by `costs`.
- Plan a spending before anybody signs, who signs and how long to wait: `Miniscript::plan`, `AssetProvider`, `Plan::fill`.
- Ask whether a transaction opens a lock: `LockTime`, `Sequence`, `InputLocks`.
- Run an expression over the witness of a spending, with your own `Verifier`: `read_witness`.
- Look up what a script, an input and a block may hold, in the module `limits`.

### Policies, with the feature `policy`, on by default

- Say who can spend, when, and how often each way is taken, with `Policy::parse`; or make a policy in code with `any_of`, `all_of`.
- Find the script that costs the least to spend, on average, with `Policy::compile`.
- Compile to a taproot output, a key and a tree of scripts: `compile_taproot`, with `TaprootAim` for the least cost or the least shown.
- Compile to the descriptor of an output with `compile_to_descriptor` and `OutputTarget`.
- Bound the work of the compiler, when a policy comes from a stranger, with `CompileOptions`.
- See what an expression, a policy or a descriptor asks for, without its script: `lift` gives an `AbstractPolicy`.
- Ask whether whoever satisfies one policy satisfies another: `entails`, `entails_within`.
- See what is left of a policy at a given age or lock time, or without a key: `at_age`, `at_lock_time`, `without_key`.
- Take what is useless out of a policy with `normalized`, put its parts in one order with `sorted`, and count its `fewest_keys`.

### Keys and addresses, with the feature `descriptors`, on by default

- Read and write keys: `PublicKey`, and `PrivateKey` in WIF.
- Derive extended keys (BIP32) from a seed or from a text such as `xpub`: `ExtendedPrivateKey`, `ExtendedPublicKey`, `KeyPath`.
- Write and read addresses, `encode_destination` and `decode_destination`, on the chain of a `Network`: main, test or your own.
- Draw new keys from the randomness of the system with `random`, with the feature `rand`.
- Private keys are wiped from the memory when they are dropped, and no log shows them.

### Descriptors

- Read the descriptor of a wallet, all its branches included, with `WalletDescriptor`, and get the output at each position with `at`.
- Get the address, the output script and the scripts behind it from a `DerivedDescriptor`.
- Find which branch and which position pay to a script: `WalletDescriptor::find`.
- Read `pkh`, `wpkh`, `sh`, `wsh`, `tr`, `combo`, `multi`, `sortedmulti`, `multi_a`, `sortedmulti_a`, `rawtr`, `addr` and `raw`.
- Read `musig`, for keys that sign together, and any expression inside `wsh` and `tr`.
- Keep the private keys of a text apart with `signing_keys`: `to_text` leaves them out, `to_private_text` writes them.
- Derive hardened steps with the private keys that they need, `at_with`, or without them from a `DescriptorCache`.
- Write a descriptor back with its checksum, `to_text`, and check the one of a text with `verify_checksum`.
- Read or make a descriptor whose keys are of any type, names for example: `OutputDescriptor`.
- Know what an input that spends the output weighs at most: `max_spending_weight`, `InputCosts`.
- Exchange the wallet policies that signing devices show (BIP388): `WalletPolicy`, `WalletPolicyTemplate`, `KeyInformation`.
- Read a key by itself, with its origin and its paths: `WalletKey`, `KeyExpression`.
- Write the descriptor of a script of your wallet from the script: `infer_descriptor`.
- Build a taproot output from its key and its leaves: `build_output`, `leaf_hash`, `tap_tweak`, `control_block`.

### PSBTs, with the feature `psbt`, on by default

- Read and write a PSBT, of version 0 (BIP174) or 2 (BIP370): `from_base64`, `to_base64`, `decode`, `encode`.
- Start one from a transaction with `Psbt::from_transaction`, or empty with `Psbt::new`.
- Tell the signers how inputs and outputs are made: `describe_input`, `describe_output`, `describe_plan`.
- Sign with the private keys at hand: `sign`, or `sign_covering` for another `SighashType`.
- Give the hash to sign to a program or a device of yours: `message`, `MessageToSign`, `SignatureHashes`.
- Bring together what several signers did with `combine`, or make one transaction of several with `join`.
- Finish the inputs, their signatures verified, with `finish` or `finish_input`, and take the transaction out with `extract`.
- Sign with others for one key (BIP327): `sign_with_others`, `Cosigner`, `SecretNonces`, which need the feature `std`.
- Know who must sign and what the input will weigh, for the fee: `DerivedDescriptor::plan`, `Assets`, `OutputPlan`.
- Spend an output without a PSBT, from an `OutputSatisfier` of yours: `DerivedDescriptor::satisfy`.
- Learn how an input was spent, which keys signed, which secrets it shows, which delays passed: `read_input`, `conditions`.
- Verify its signatures as well with `verified_conditions`: `conditions` takes them as they are.

### Options and limits

- Take the language alone, without any dependency, by leaving out the default features; without `std`, `alloc` is enough.
- Store policies, descriptors and expressions as their text, checked when it is read back, with the feature `serde`: `serde_texts`.
- Turn keys, paths, locks, transactions and PSBTs of the crate `bitcoin` into those of this one, and back, with the feature `bitcoin`.
- Read a small language of your own, made of names and brackets, with `TextTree`, and check a count out of several with `Threshold`.
- The work grows with the length of what a stranger sends, but for a large `thresh`: `satisfy` bounds that one only if you write `allows_comparisons`.
- A script that no expression makes is refused, even when it can be spent.
- It talks to no signing device: a PSBT is signed with the private keys that the program holds, or with signatures that you bring.
- Rust 1.89 or later, on Linux, macOS and Windows, without `unsafe` code; a C compiler with the feature `descriptors`.
