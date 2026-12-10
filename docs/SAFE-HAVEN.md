# Cold Safe Haven: the Q-Day sweep into vaults

A Hedera account's key is public, so the day a quantum computer can break Ed25519 or ECDSA keys, every account that still answers to one is open. `ColdSafeHaven` gets enrolled accounts out first: when the alarm goes off, anyone can move their HBAR and tokens into the post-quantum [guarded vault](GUARDED-VAULT.md) wallets their owners named, where only ML-DSA-87 and LMS signatures move them on. It works on today's Hedera, with no network upgrade.

> **Status: built and tested in a local EVM, with stand-ins for Hedera's accounts and token service; not deployed, not audited.** How the real token service answers has to be checked on testnet first (see the end of this page).

## Before Q-Day: one tap

"Protect against Q-Day" in Cold Quantum:

1. registers a guarded vault wallet whose keys come from the same 24 words;
2. with the account's own key, gives Safe Haven an HBAR allowance (`CryptoApproveAllowance`, or [HIP-906](https://hips.hedera.com/hip/hip-906) `hbarApprove`) and a token allowance per token (`approve` on the token's ERC-20 facade);
3. calls `enroll(wallet)` from the account;
4. splits the words among [DeRec](DEREC-RECOVERY.md) helpers.

Nothing moves. The account is spent as usual, and `leave()` undoes the enrollment. The owner can also move everything into the vault at any time with the same call the keepers use, `evacuate`.

## The alarm

The alarm goes off once, for good, in one of two ways.

**A canary dies.** A canary is an ECDSA account whose public key is a point found by hashing: x = keccak256(abi.encode(`CANARY_DOMAIN`, seed, counter)) for the first counter that lands on secp256k1, and the even y. Nobody knows the private key of such a point, so only a broken key can move the canary's HBAR. The contract is deployed with commitments `keccak256(abi.encode(seed, floor))`; anyone who knows a seed can call `tripCanary(seed, floor)` once the canary holds less than its floor. `canaryAddress(seed)` derives the address on-chain, so anyone can check that a canary is one. On Hedera, sending HBAR to the address creates the account, and nobody can ever sign for it.

- **Public canaries** have their seeds published. Their HBAR is a bounty: whoever breaks the key can take it, and doing so raises the alarm.
- **Hidden canaries** are revealed only when they trip. An attacker emptying dormant-looking accounts cannot tell them apart from real ones.

**A quorum of attesters says so.** The contract can be deployed with named attesters and a quorum (for example 3 of 5); the list may not repeat anyone or hold the zero address. An attester can take its word back while the alarm is still off. Attesters sign with ordinary keys, so after Q-Day someone who breaks enough of them could raise a false alarm.

Public canaries have to hold more than their floor before the contract is deployed, or anyone could trip them at once. A canary is judged by its balance when `tripCanary` is called, so someone who empties one and puts the HBAR back before anyone calls it gets away with it; watchers call it as soon as a balance drops, and attesters cover what they miss. Hidden canaries are only as honest as whoever deploys the contract: their commitments cannot be checked until they trip, so a deployer could commit to a canary it never funds and raise the alarm at will. That costs nobody money, since a sweep only moves into owners' own vaults, and the plan is to publish every commitment and fund every canary in public transactions that a reveal later ties to it.

A canary proves a break; it cannot prove there was none. An attacker who knows which accounts are canaries avoids them, and the first machine may go after the largest balances before anyone else's. Hidden canaries help against the first; only moving early helps against the second.

## The sweep

After the alarm, anyone calls `evacuate(account, hbar, tokens)` (`hbar` tinybars of HBAR, or with 0 all that the account's allowance covers, and each listed token) or `evacuateMany(accounts)` (the HBAR of many accounts). HBAR moves through the token service's `cryptoTransfer` under the account's allowance, read with HIP-906 `hbarAllowance`; tokens through `transferFrom`; both go straight into the vault wallet with `deposit` and `depositToken`. Each asset of each account is a step of its own, with gas kept back: one that cannot move (no allowance left, a token that refuses, burns its gas or has custom fees the vault refuses) is reported with `Missed`, and the rest go on. Enrollment freezes when the alarm goes off, so a forged signature cannot point a sweep elsewhere. HBAR sent to Safe Haven outside a sweep is refused, since nothing could take it out again; tokens sent to it directly cannot be refused, and stay there.

A sweep only ever moves an account's money into its owner's own vault wallet. A false alarm costs no money, only the vault's delay to take it out again. But the alarm cannot be turned off and enrollment stays frozen, so anyone can keep sweeping what an enrolled account holds; its owner stops that by withdrawing the allowances, which the account's own key can still do.

## The race

The sweep is a race against whoever breaks keys. [Google Quantum AI's 2026 estimate](https://arxiv.org/abs/2603.28846) for the first fast machines is about 9 minutes per key once the public key is known; one such machine breaks about 150 keys a day. A keeper that sweeps every enrolled account in the first hour leaves an attacker a handful, but the attacker picks the largest balances first. So the app keeps the large part of a balance in the vault before Q-Day, and the sweep is the safety net for the rest. The tests play the race both ways.

## What it costs here

Local EVM figures with the stand-ins (`cargo test -p cq-wallet --release --test safe_haven_evm -- --nocapture`). Hedera prices calls to its system contracts its own way, so these only compare steps with each other.

| Step | Gas |
|---|---:|
| Deploy | about 1.65 million |
| `enroll` (through the account) | 65,175 |
| `tripCanary` | 103,576 |
| `evacuate`, HBAR and one token | 183,644 |
| `evacuateMany`, per account | about 51,000 |

## Check on testnet before mainnet

- A contract spending an account's HBAR allowance through `cryptoTransfer` with `isApproval` ([HIP-336](https://hips.hedera.com/hip/hip-336)), for accounts with a long-zero address and with an EVM alias, and whether failures come back as a response code or a revert.
- That `address(this).balance` sees HBAR the token service moved earlier in the same call, and that a reverted step undoes the transfer.
- HIP-906 `hbarAllowance` at 0x16a, and that the address an account enrolls with is the one the sweep uses.
- Token allowances through the ERC-20 facade ([HIP-376](https://hips.hedera.com/HIP/hip-376)), association with `associate(token)` for Safe Haven and the vault, and `getTokenCustomFees` for HTS tokens and for EVM tokens.
- A canary created by sending HBAR to its address, `tripCanary` reading its balance, and that nothing (renewal, rent) lowers it.
- The modexp precompile and transient storage.
- How many child records one transaction may create (each HTS call is one; a token sweep is three), which caps batch sizes, and the gas and throughput of `evacuateMany`.

## With the Q-Day HIP

If Hedera adopts the [Q-Day HIP](HIP-QDAY-KEY-ROTATION.md), classical signatures stop counting in emergency mode, but allowances held by contracts without an admin key keep working. Safe Haven has no admin key, so opted-in sweeps go on after the network freezes everything else. An account can also name its vault as successor and pass to it the moment the emergency is declared.

## Tests

```sh
python3 contracts/build.py /path/to/solc-0.8.30
cargo test -p cq-wallet --release --test safe_haven_evm
```

- `an_enrolled_account_is_swept_into_its_vault_when_a_canary_dies`: the one tap; a canary computed the same in Rust and on-chain; alive, unknown and wrong-floor canaries refused; the canary emptied; enrollment frozen; HBAR and tokens swept into the vault; the owner pays from it with post-quantum signatures.
- `attesters_raise_the_alarm_by_quorum`: one is not enough; outsiders and repeats are refused; a word taken back; the quorum raises it; it never goes back.
- `the_sweep_races_a_broken_key`: the thief reaches one account first, withdraws the allowance of another, and finds the third already swept.
- `an_account_sweeps_itself_any_time_and_failures_stay_local`: a self-sweep before any alarm takes what the HBAR allowance covers and the token; with nothing left allowed the next try misses; a reverting token misses alone; leaving.
- `many_accounts_at_once`: five enrolled accounts in one call; one that never enrolled is untouched.
- `stray_payments_and_bad_attester_lists_are_refused`: HBAR sent outside a sweep, an attester listed twice, and the zero address as attester.

## Code

- `contracts/src/ColdSafeHaven.sol`: the contract.
- `contracts/test/TestHts.sol`, `contracts/test/TestHas.sol`, `contracts/test/TestHederaAccount.sol`: the stand-ins for the token service, the account service and accounts.
- `crates/cq-wallet/src/haven.rs`: call data and canary commitments.
- `crates/cq-wallet/tests/safe_haven_evm.rs`: the tests above.
