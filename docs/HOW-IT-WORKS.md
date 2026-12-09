# How quantum-safe HBAR works

This is the design of the vault behind Cold Quantum's HBAR wallet: money that moves only with **post-quantum signatures**, with **no change to Hedera**. It runs today as a prototype on Hedera testnet. This page describes vault v2: ML-DSA-87 and one-time gas keys.

> **Status: testnet prototype.** The ML-DSA-87 verifier contract is Cold Quantum's own, and nothing here has had an external audit ([scope](AUDIT.md)). Do not put mainnet money in a vault until the contracts are audited.

## Why a contract

Every Hedera account today is secured by an Ed25519 or ECDSA (secp256k1) key. A large quantum computer running Shor's algorithm breaks both, so whoever has one could sign for any account whose public key is known. Hedera intends to add post-quantum account keys to the network itself; until that ships, an account key cannot be made post-quantum.

A smart contract can be. Hedera runs the Ethereum Virtual Machine, so a contract can check any signature scheme written for it. The Cold Quantum vault (`contracts/src/ColdVault.sol`) holds HBAR and releases it only when **two** post-quantum signatures check out on-chain:

| Scheme | Standard | Security rests on | Verified by |
|---|---|---|---|
| ML-DSA-87 | FIPS 204, NIST category 5 | Module lattices | `contracts/src/ColdMLDSA87.sol`, with Fireblocks' Keccak-f[1600] helper for SHAKE256 |
| LMS (H10, W4) | RFC 8554 / NIST SP 800-208 | SHA-256 only | `contracts/src/LMS.sol` (SHA-256 precompile) |

An attacker has to break both: a lattice scheme and a hash-based scheme. LMS is the most conservative choice there is, since it relies only on the hash function, and ML-DSA covers LMS's weak spot (its keys are one-time keys, see below).

## How it works

```
  your device                                          Hedera (EVM)
 ┌──────────────────────────────┐  signed operation  ┌────────────────────────────────┐
 │ recovery key (24 words)      │ ─────────────────▶ │ ColdVault                      │
 │  ├ ML-DSA-87 key             │  sent by this      │  ├ ColdMLDSA87 verifier        │
 │  ├ LMS tree: 1,024 one-time  │  operation's gas   │  ├ LMS.sol                     │
 │  │   keys, then a new tree   │  key; names and    │  ├ balances, nonces, one-time  │
 │  └ gas keys 0, 1, 2, …       │  funds the next    │  │   key index per wallet      │
 │    (secp256k1, one per tx)   │                    │  └ ColdAI's treasury wallet    │
 └──────────────────────────────┘                    └────────────────────────────────┘
```

1. **Keys.** Everything derives from your recovery key: an ML-DSA-87 key, a series of LMS trees, and a series of one-time secp256k1 **gas keys**. Recovering your identity recovers the wallet.
2. **Register once.** The wallet stores its ML-DSA-87 public key expanded for the EVM (47,168 bytes: tr, the matrix Â and NTT(t1·2¹³), 23 bits per coefficient, in two SSTORE2 data contracts of 24,352 and 22,816 bytes), then registers both halves with its LMS public key. The wallet's ID commits to both keys (the code hashes of the two halves and the LMS key), so nobody can claim your ID with other keys, and a wallet can never be reset.
3. **Fund it.** Send HBAR to your current gas key's EVM address from any wallet or exchange. Registration moves everything beyond its gas into the vault, and every later operation sweeps what its gas key holds beyond its gas into the vault too. Anyone can deposit to any wallet.
4. **Operate.** Sending HBAR, moving HBAR to another vault wallet and rotating keys are *signed operations*. The device signs
   `keccak256(abi.encode(DOMAIN, chainId, vault, walletId, op, a, b, nextGas, refill, nonce))` with both keys. The vault checks the one-time key index and both signatures, pays `refill` to `nextGas`, then acts. The digest binds the network, the contract, the wallet, the operation and its amounts, the next gas key and the wallet's nonce, so a signature works once, for one thing, in one place.
5. **Gas keys only pay, once each.** Hedera has no post-quantum account keys yet, so a classical key still has to pay gas. Gas key *n + 1* sends the operation with nonce *n* and hands over to gas key *n + 2*, which the vault funds out of the wallet. A key's public key appears on the ledger only once it has done its single job; by then it holds only what its gas left over, and the next key is known only by its address (a hash). A gas key can never move money out of the vault.

### One-time keys, handled for you

Each LMS key signs exactly once; signing two different things with the same key would weaken it. The vault accepts a key only as the wallet's *next* one (key index = nonce − tree start). The device also remembers what it signed, refill included, before sending it: if a transaction gets lost, only the same operation can be signed again with that key. Once both signatures check out, the nonce moves on even if the operation then fails (for example for lack of balance): a published signature is never followed by a different one under the same key. Each tree has 1,024 keys; the app moves to a fresh tree by itself after 1,000 operations, and a restored device finds the current tree from the vault.

### What the wallet is for

The wallet holds and moves HBAR; it does not pay for anything in the app. The Cold Quantum subscription is sold in the App Store and on Google Play, as their rules require for digital subscriptions. The deployed contract still has the operations of earlier versions (`OP_BUY_MESSAGES`, a treasury wallet and payment-address windows for memo payments); the apps no longer use them, and they can go in the next contract revision, before the audit.

## What is and is not post-quantum

| Part | Post-quantum? |
|---|---|
| HBAR in the vault | **Yes.** Moves only with ML-DSA-87 + LMS signatures from your device. |
| Gas keys | No: secp256k1, like every Hedera key today. Each is used once and keeps only its leftover gas afterwards. When Hedera ships post-quantum account keys, gas can be paid with those. |
| Where you send HBAR | A recipient's own account is as safe as its key. `OP_TRANSFER` to another vault wallet keeps the HBAR post-quantum end to end. |
| Hedera itself | Consensus and node signatures are Hedera's; post-quantum upgrades there are Hedera's roadmap. |

Other properties worth knowing:

* **No owner, no admin, no upgrade.** Nobody, ColdAI included, can freeze, move or change a wallet. The flip side: a bug cannot be patched in place. A fixed vault would be a new contract that people move to with a normal `send`.
* **Front-running is harmless.** Someone who copies a signed operation and submits it first only does exactly what you signed, refill included.
* **Privacy.** Like any Hedera account, the vault and the gas keys are public. Nothing links them to your Cold Quantum identity unless you link them (for example by funding a gas key from an exchange account in your name).

## The ML-DSA-87 verifier

`ColdMLDSA87.sol` implements FIPS 204 verification as written: one coefficient per EVM word, `mulmod` for products, lazy additions in the NTT (values stay below 10q forward and 256q in the inverse), the matrix product and the c·t₁ term fused per coefficient, SampleInBall with τ = 60 over all 64 bytes of c̃, and UseHint for γ2 = (q−1)/32 without branches. SHAKE256 runs on the Fireblocks Keccak-f[1600] helper, bound by its code hash.

Three implementations check each other:

* `verify_expanded` in `crates/cq-wallet/src/mldsa.rs` is a line-by-line Rust model of the contract; tests compare it with libcrux on valid signatures and on every single-bit change at the boundaries of c̃, z and h.
* `crates/cq-wallet/tests/mldsa87_evm.rs` runs the compiled contract in a local EVM against libcrux on 4 keys × 3 messages × 22 bit flips each.
* On the device, signatures come from libcrux; elsewhere in Cold Quantum, ML-DSA-87 signatures are accepted only when libcrux and RustCrypto's `ml-dsa` both verify them.

The verifier uses about 3.6 million gas. ZKNOX's ML-DSA-44 verifier, which vault v1 used, reached 1.2 million with lane-packed Montgomery arithmetic; the same technique could take the ML-DSA-87 verifier lower, at the price of much harder code to review.

## Costs

Measured on Hedera testnet (the demo below), priced at mainnet's gas price on 7 December 2026 (Hedera fixes gas in US dollars: about $0.0000000852 per gas, 171 tinybars at 4.98 cents per HBAR):

| Action | Gas | Mainnet, about |
|---|---:|---:|
| Store the key halves (once) | 5,346,621 + 5,012,282 | 17.7 HBAR, $0.88 |
| Register (once) | 768,206 | 1.3 HBAR, $0.07 |
| Move HBAR into the vault | 48,086 | 0.08 HBAR, $0.004 |
| Move HBAR to another vault wallet (`OP_TRANSFER`) | about 4.6 million (the same work as the measured message purchase, 4,584,385) | 7.8 HBAR, $0.39 |
| Send HBAR from the vault | 4,558,510 | 7.8 HBAR, $0.39 |
| Deploy the verifier and the vault (ColdAI, once) | 2,608,840 + 2,333,791 | 8.5 HBAR, $0.42 |

About 3.6 million gas of each operation is the ML-DSA-87 check. About 0.6 million (5 cents) is Hedera creating the account of the next gas key: the price of using every classical key only once.

Hedera charges the gas used, but its JSON-RPC relay wants a transaction's whole gas limit covered up front. So the vault funds each gas key with the largest operation's gas at 1.5 times the current price, and the next operation sweeps the rest back into the vault. A spent gas key keeps only the difference between its gas limit and the gas it used: 0.52, 0.79 and 0.84 test HBAR in the demo, 3 to 4 cents at mainnet prices. A send reserves room to create the recipient's account, so after a send to an existing account up to about 2.5 HBAR (12 cents) stays behind. To register, a new gas key needs about 38 HBAR at today's price: about 19 for gas and about 15 that become the next gas key's share; anything beyond goes into the vault.

## On Hedera testnet

| Contract | Address |
|---|---|
| ColdVault v2 | [`0x9e79f0D6EFd0191572e90e385eE37F96CFCBaF59`](https://hashscan.io/testnet/contract/0x9e79f0D6EFd0191572e90e385eE37F96CFCBaF59) |
| ML-DSA-87 verifier | [`0x039508AC8A714fc95833606ddFc38ACB5b9b9e3F`](https://hashscan.io/testnet/contract/0x039508AC8A714fc95833606ddFc38ACB5b9b9e3F) |
| Keccak-f[1600] helper (Fireblocks) | [`0x398535c82EEbBaDE1539D30EC1Cd793EeA884EF6`](https://hashscan.io/testnet/contract/0x398535c82EEbBaDE1539D30EC1Cd793EeA884EF6) |
| Deployer (for code over 24 KB) | [`0xEb1bFE4455a60869B16cC7a95Aa73bE56d3f48D0`](https://hashscan.io/testnet/contract/0xEb1bFE4455a60869B16cC7a95Aa73bE56d3f48D0) |

The test vault's treasury wallet is a throwaway test wallet. `contracts/deployments/testnet.json` has the deployment, `contracts/deployments/testnet-demo.json` the demo run:

* key halves stored at [0x0d32…3B0A](https://hashscan.io/testnet/contract/0x0d323CdA0c9A0c011Ce1181ce07409B4649A3B0A) and [0xe972…264A](https://hashscan.io/testnet/contract/0xe97244646dd06254a225411C2b0FDEE7E00b264A)
* register: [0x013d…aaa6](https://hashscan.io/testnet/transaction/0x013d8add8352ae61b411a67f3e4b244064009487d60753bbd42fc33af221aaa6)
* buy 50 messages, 5 HBAR credited to ColdAI's vault wallet: [0xf5ec…1726](https://hashscan.io/testnet/transaction/0xf5eca2a3622e4e53a16c2eb874adceb0dcf1424691742d58b346f623344f1726)
* send 1 HBAR: [0x796a…acb4](https://hashscan.io/testnet/transaction/0x796aee8667f78a7174964749fdff3e269e144e20bc199c98d5643434b1d8acb4)
* refused without spending anything (free `eth_call`s): a replayed purchase (`WrongOneTimeKey`), a tampered ML-DSA-87 signature, a tampered LMS signature, valid signatures moved to a different payment, and a refill redirected to another gas key (all `BadSignature`)
* afterwards the next gas key held 12.76 test HBAR, with its public key not yet on the ledger

Vault v1 (ML-DSA-44) stays at [`0x9AEF20D16b6Db8D81A4E806671e458445789fC17`](https://hashscan.io/testnet/contract/0x9AEF20D16b6Db8D81A4E806671e458445789fC17) with its demo in `testnet-v1-demo.json`.

## Use it

* **In Cold Quantum:** the Wallet tab of the app, and `coldd wallet` on the command line.
* **Code:** the `cq-wallet` crate has the keys, the LMS signer and verifier, the expanded ML-DSA-87 key and its reference verifier, the vault's call data and events, EIP-155 transactions and a JSON-RPC client. `crates/cq-wallet/examples/testnet.rs` deploys to testnet and runs the demo.

## Contracts

```sh
python3 contracts/build.py /path/to/solc-0.8.30   # via-IR, optimizer, Cancun; writes contracts/out/*.json
cargo test --release                              # unit tests, the verifier against libcrux, the whole vault in a local EVM
```

`contracts/vendor/` holds the third-party code with its licences and source commits: ZKNOX's ETHDILITHIUM (MIT; its SHAKE256 helpers are used), SSTORE2 (MIT) and the Fireblocks Keccak-f[1600] helper (MIT). The verifier only accepts the helper whose code hash it was built for.

## Before mainnet

1. An external audit of `ColdVault.sol`, `ColdMLDSA87.sol`, `LMS.sol` and `cq-wallet` ([scope and shortlist](AUDIT.md)).
2. Make ColdAI's treasury wallet from a seed kept offline, then deploy the verifier and `ColdVault(verifier, treasuryWalletId)` from a deployer key used for nothing else, as in Cold Quantum's release checklist. The example tool refuses to run off testnet on purpose.
3. Build the apps with `COLD_VAULT=0x…`; the wallet appears once that is set.
4. When Hedera ships post-quantum account keys, gas keys can become post-quantum too, and the vault stays as it is.
