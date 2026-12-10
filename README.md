<p align="center">
  <img src="docs/assets/hero.svg" alt="Quantum-safe HBAR: HBAR held in a Hedera smart contract that moves only when an ML-DSA-87 signature and an LMS signature both verify on-chain" width="100%">
</p>

<h3 align="center">The most secure post‑quantum wallet infrastructure. Built on Hedera.</h3>

<p align="center">
  <a href="LICENSE"><img alt="License: AGPL-3.0" src="https://img.shields.io/badge/license-AGPL--3.0-7fdbff?style=flat-square"></a>
  <img alt="ML-DSA-87, FIPS 204, NIST category 5" src="https://img.shields.io/badge/ML--DSA--87-FIPS%20204%20%C2%B7%20category%205-a78bfa?style=flat-square">
  <img alt="LMS, RFC 8554" src="https://img.shields.io/badge/LMS-RFC%208554%20%C2%B7%20SHA--256-6ee7b7?style=flat-square">
  <img alt="Runs on Hedera's EVM" src="https://img.shields.io/badge/Hedera-EVM%20%C2%B7%20testnet-fbbf24?style=flat-square">
  <img alt="Status: testnet prototype, not yet audited" src="https://img.shields.io/badge/status-testnet%20prototype-ff7a7a?style=flat-square">
</p>

<p align="center">
  <a href="https://coldai-org.github.io/quantum-safe-hbar/"><b>Website</b></a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#why-we-call-it-the-most-secure">Why it is secure</a> ·
  <a href="#built-on-hedera">Built on Hedera</a> ·
  <a href="#run-it">Run it</a> ·
  <a href="https://github.com/ColdAI-org/quantum-safe-chat">quantum‑safe‑chat</a>
</p>

---

Every account on Hedera, and on almost every other blockchain, is guarded by a single **Ed25519 or ECDSA** key. A large quantum computer running **Shor's algorithm** turns a public key into its private key, and public keys are on the ledger for everyone to read. When that computer exists, any account whose key it can see is open.

**Quantum‑safe HBAR** keeps HBAR in a smart contract on Hedera, **ColdVault**, that moves money only when **two post‑quantum signatures from unrelated families** check out on‑chain:

| Scheme | Standard | Security rests on | Checked by |
|---|---|---|---|
| **ML‑DSA‑87** | FIPS 204, NIST category 5 (the highest) | Module lattices | [`ColdMLDSA87.sol`](contracts/src/ColdMLDSA87.sol) |
| **LMS** (H10, W4) | RFC 8554 · NIST SP 800‑208 | SHA‑256 alone | [`LMS.sol`](contracts/src/LMS.sol), through Hedera's SHA‑256 precompile |

An attacker has to break **both**: a lattice problem and a hash function. No known quantum algorithm breaks either at these sizes. And it needs **no change to Hedera**: it all runs in Hedera's EVM today.

<p align="center"><img src="docs/assets/quantum-attack.svg" alt="A quantum computer derives a classical account's private key and empties it; the vault needs an ML-DSA-87 and an LMS signature and stays shut" width="100%"></p>

## Why we call it the most secure

Every claim below is checkable in this repository.

* **Two post‑quantum signature families, both required, both verified on‑chain.** Not "post‑quantum ready", not a hybrid where a classical key can still move money: every transfer needs ML‑DSA‑87 **and** LMS, checked by the contract itself.
* **The highest NIST security level.** ML‑DSA‑87 is FIPS 204's category‑5 parameter set. LMS uses full 256‑bit SHA‑256, the most conservative signature there is: it relies on nothing but the hash function.
* **Classical keys never control the money.** Hedera still needs a classical key to pay gas, so each **gas key pays for exactly one operation**. Its public key appears on the ledger only after that single job, it holds only leftover gas, and it can never move HBAR out of the vault.
* **Every signature works once, for one thing, in one place.** The signed digest binds the network, the contract, the wallet, the operation and its amounts, the next gas key, the refill and the nonce. A copied or replayed transaction does exactly what you signed, or nothing.
* **One‑time keys enforced twice.** The vault accepts an LMS key only as the wallet's next one, and the device re‑signs a lost operation only as itself, so a one‑time key never signs two different things.
* **No owner, no admin key, no upgrade path.** Nobody, ColdAI included, can freeze, move or change a wallet.
* **Three implementations check each other.** The Solidity ML‑DSA‑87 verifier, a line‑by‑line Rust model of it, and Cryspen's libcrux (large parts formally verified) are tested against each other on valid signatures and on every single‑bit change at the boundaries of each field.
* **One seed, 24 words.** Every key derives from the wallet's 256‑bit seed, so the recovery phrase restores the wallet, including where its one‑time keys are.

## How it works

<p align="center"><img src="docs/assets/vault-flow.svg" alt="The device signs an operation with ML-DSA-87 and its next LMS key; a one-time gas key sends it to ColdVault on Hedera, which checks the one-time key index and both signatures, refills the next gas key and moves the HBAR" width="100%"></p>

1. **Keys.** Everything derives from your recovery key: an ML‑DSA‑87 key, a series of LMS trees (1,024 one‑time keys each), and a series of one‑time secp256k1 **gas keys**.
2. **Register once.** The wallet stores its ML‑DSA‑87 public key expanded for the EVM (47,168 bytes: tr, the matrix Â and NTT(t1·2¹³), in two SSTORE2 data contracts), then registers both halves with its LMS public key. The wallet's ID commits to both keys, so nobody can claim it with other keys, and a wallet can never be reset.
3. **Fund it.** Send HBAR to the current gas key from any wallet or exchange. Registration and every later operation sweep what a gas key holds beyond its gas into the vault. Anyone can deposit to any wallet.
4. **Operate.** Sending HBAR, moving HBAR to another vault wallet and rotating keys are *signed operations*. The device signs
   `keccak256(abi.encode(DOMAIN, chainId, vault, walletId, op, a, b, nextGas, refill, nonce))` with both keys. The vault checks the one‑time key index and both signatures, pays `refill` to `nextGas`, then acts.
5. **Gas keys pay once each.** Gas key *n + 1* sends the operation with nonce *n* and hands over to gas key *n + 2*, which the vault funds. A key's public key is on the ledger only once it has done its job; the next one is known only by its address, a hash.

<p align="center"><img src="docs/assets/gas-keys.svg" alt="A chain of one-time gas keys: spent, sending now, funded next, and future; the vault sweeps leftovers in and refills the next key" width="100%"></p>

### What is and is not post‑quantum

| Part | Post‑quantum? |
|---|---|
| HBAR in the vault | **Yes.** Moves only with ML‑DSA‑87 + LMS signatures from your device. |
| Transfers between vault wallets (`OP_TRANSFER`) | **Yes**, end to end. |
| Gas keys | No: secp256k1, like every Hedera key today. Each is used once and keeps only its leftover gas. When Hedera ships post‑quantum account keys, gas can be paid with those and the vault stays as it is. |
| Where you send HBAR | A recipient's own account is as safe as its key. |
| Hedera itself | Consensus and node signatures are Hedera's; post‑quantum upgrades there are on Hedera's roadmap. |

The full design, with the costs and the testnet runs, is in [docs/HOW-IT-WORKS.md](docs/HOW-IT-WORKS.md).

## Theft, loss and Q-Day

Post‑quantum signatures stop a quantum computer from moving what is in the vault. Four more parts deal with what signatures alone cannot:

* **Stolen words: the guarded vault.** [`ColdGuardedVault.sol`](contracts/src/ColdGuardedVault.sol) makes every withdrawal of HBAR or tokens wait out a delay that a guardian, with ML‑DSA‑87 and LMS keys of its own, can cancel. Owner and guardian together act at once, and a key rotation voids everything a thief queued. An escape lane outlasts a guardian who cancels everything. Built and tested in a local EVM, not deployed: [docs/GUARDED-VAULT.md](docs/GUARDED-VAULT.md).
* **Q-Day on Hedera: Cold Safe Haven.** [`ColdSafeHaven.sol`](contracts/src/ColdSafeHaven.sol) sweeps enrolled Hedera accounts into their guarded vaults when a canary dies (an account nobody holds the key of, so only a broken key can empty it) or a quorum of attesters raises the alarm. Enrolling is one tap: allowances and `enroll`, and nothing moves until the alarm. Built and tested in a local EVM with stand‑ins for Hedera's token service, not deployed: [docs/SAFE-HAVEN.md](docs/SAFE-HAVEN.md).
* **Lost words: DeRec recovery.** [`cq-recovery`](crates/cq-recovery) protects the recovery key with helpers through the DeRec Alliance's own SDK. Helpers hold Shamir shares over ML‑KEM‑1024 channels, and a share goes out only after the owner reads a channel fingerprint out to the helper on a call. The words bring back the vault, swept or not: [docs/DEREC-RECOVERY.md](docs/DEREC-RECOVERY.md).
* **Everyone else: a HIP draft.** Accounts that named a post‑quantum successor pass to it the moment the emergency is declared; Ed25519 accounts without one move to post‑quantum keys by proving they know the seed their key was hashed from (commit, wait, reveal, earliest commitment wins). [`cq-qday`](crates/cq-qday) models it, attacks included: [docs/HIP-QDAY-KEY-ROTATION.md](docs/HIP-QDAY-KEY-ROTATION.md).

## Built on Hedera

Hedera runs the Ethereum Virtual Machine with **fixed, US‑dollar‑denominated gas prices** and **fast, final consensus**, which is what makes on‑chain post‑quantum verification practical: an ML‑DSA‑87 check costs about 3.6 million gas, a few cents.

| Hedera service | What it does here |
|---|---|
| Smart Contract Service (EVM) | Runs ColdVault, the ML‑DSA‑87 verifier and the LMS verifier |
| SHA‑256 precompile | Every LMS hash, at native speed |
| JSON‑RPC relay (Hashio) | Sends the signed operations |
| Mirror nodes and HashScan | Read balances, receipts and events, publicly |
| Network exchange rate | Prices gas in HBAR without any oracle |

**Live on Hedera testnet:**

| Contract | Address |
|---|---|
| ColdVault v2 | [`0x9e79f0D6EFd0191572e90e385eE37F96CFCBaF59`](https://hashscan.io/testnet/contract/0x9e79f0D6EFd0191572e90e385eE37F96CFCBaF59) |
| ML‑DSA‑87 verifier | [`0x039508AC8A714fc95833606ddFc38ACB5b9b9e3F`](https://hashscan.io/testnet/contract/0x039508AC8A714fc95833606ddFc38ACB5b9b9e3F) |
| Keccak‑f[1600] helper | [`0x398535c82EEbBaDE1539D30EC1Cd793EeA884EF6`](https://hashscan.io/testnet/contract/0x398535c82EEbBaDE1539D30EC1Cd793EeA884EF6) |
| Deployer (for code over 24 KB) | [`0xEb1bFE4455a60869B16cC7a95Aa73bE56d3f48D0`](https://hashscan.io/testnet/contract/0xEb1bFE4455a60869B16cC7a95Aa73bE56d3f48D0) |

The demo run (registration, a purchase, a send, and refused replays and forgeries) is recorded with links in [`contracts/deployments/testnet-demo.json`](contracts/deployments/testnet-demo.json).

**What it costs** at mainnet's gas price (December 2026, about $0.000000085 per gas):

| Action | Gas | About |
|---|---:|---:|
| Store the key halves (once) | 5,346,621 + 5,012,282 | $0.88 |
| Register (once) | 768,206 | $0.07 |
| Move HBAR into the vault | 48,086 | $0.004 |
| Send HBAR out of the vault | 4,558,510 | $0.39 |

## Run it

You need Rust 1.93 or newer, `protoc` (the Protocol Buffers compiler, which the DeRec SDK needs), and Git 2.30 or newer: this repository names its history with SHA‑256, not Git's default SHA‑1.

```sh
git clone https://github.com/ColdAI-org/quantum-safe-hbar
cd quantum-safe-hbar
cargo test --release
```

That runs the key derivation, the LMS signer and verifier, the expanded ML‑DSA‑87 key and its Rust model, then the **compiled Solidity verifier in a local EVM against libcrux** (4 keys × 3 messages × 22 single‑bit changes each) and **the whole vault flow in a local EVM**: registration, deposits, sends, transfers, rotation, replays and forgeries. It also runs the guarded vault against a thief and a hostile guardian, Safe Haven's alarm and sweep against a thief who broke a key, a DeRec recovery from two of three helpers, and the Q-Day model against its attacks.

Rebuild the contracts with solc 0.8.30 (via‑IR, optimizer, Cancun):

```sh
python3 contracts/build.py /path/to/solc-0.8.30
```

Deploy and run the demo on Hedera testnet with a funded throwaway key (free test HBAR at [portal.hedera.com](https://portal.hedera.com)); the tool refuses to run anywhere but testnet:

```sh
cargo run -p cq-wallet --release --example testnet -- deploy deployer.json
cargo run -p cq-wallet --release --example testnet -- demo   deployer.json
```

`deployer.json` is `{"address": "0x…", "key": "<hex secp256k1 key>"}`. Keep it out of git.

## Repository

```
contracts/
  src/ColdVault.sol      the vault: balances, nonces, one-time keys, gas-key refills; no owner
  src/ColdGuardedVault.sol  the vault with a delay, a guardian, a fast lane and an escape lane
  src/ColdSafeHaven.sol  the Q-Day sweep of enrolled accounts into their vaults
  src/ColdMLDSA87.sol    FIPS 204 ML-DSA-87 verifier for keys expanded into two SSTORE2 halves
  src/LMS.sol            RFC 8554 LMS verifier (SHA-256 precompile)
  src/Deployer.sol       deploys contracts over Hedera's 24 KB creation limit
  test/                  stand-ins for the local tests: an ERC-20, a Hedera account, the token service
  vendor/                ZKNOX SHAKE helpers, Fireblocks Keccak-f[1600], SSTORE2 (MIT, with commits)
  out/                   compiled ABI and bytecode
  deployments/           Hedera testnet addresses and demo transactions
crates/
  cq-wallet              keys, LMS, the expanded ML-DSA-87 key and its reference verifier,
                         the vault's calls and events, EIP-155 transactions, JSON-RPC
  cq-core                the 256-bit seed and 24-word recovery phrase, hybrid signatures, KDFs
  cq-recovery            the recovery key protected with DeRec helpers
  cq-qday                reference model of the Q-Day HIP draft: successors, seed proofs, allowances
docs/                    how it works, the guarded vault, Safe Haven, DeRec recovery, the HIP draft,
                         audit scope, the website and its illustrations
```

## Security

**Status: testnet prototype.** The ML‑DSA‑87 verifier is our own implementation of FIPS 204, tested as described above, and nothing here has had an external audit yet. Do not put mainnet money in a vault until the contracts are audited; the scope we will hand auditors is in [docs/AUDIT.md](docs/AUDIT.md). Please report weaknesses privately through a [security advisory](https://github.com/ColdAI-org/quantum-safe-hbar/security/advisories/new), see [SECURITY.md](SECURITY.md).

## Part of Cold Quantum

This is the wallet half of **Cold Quantum**, the post‑quantum messenger by [ColdAI](https://coldai.org). The messaging half, device to device with hybrid ML‑KEM‑1024 and triple signatures, is [**quantum‑safe‑chat**](https://github.com/ColdAI-org/quantum-safe-chat).

## License

[AGPL‑3.0](LICENSE). The Solidity in `contracts/src` is AGPL‑3.0‑or‑later; the vendored code in `contracts/vendor` keeps its MIT licences and source commits. Copyright © 2026 ColdAI LLC.
