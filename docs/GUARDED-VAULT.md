# The guarded vault: a delay and a guardian against stolen words

The vault already makes HBAR safe from a quantum computer: money moves only with an ML-DSA-87 signature and an LMS signature. It cannot tell its owner from someone who has copied the owner's 24 words, though. `ColdGuardedVault` adds what can: time, and a second person. It also holds tokens, and it is where [Cold Safe Haven](SAFE-HAVEN.md) sweeps enrolled accounts at Q-Day.

> **Status: built and tested in a local EVM; not deployed, not audited.** Today's vault (v2) stays as it is. An owner would opt in by moving HBAR across with a normal send.

## How it works

Every owner request waits out a **delay** (24 hours by default) before anyone can release it. During the wait, a **guardian** can cancel it. The guardian is a key set of its own, ML-DSA-87 and LMS, held by another person or another device. It can cancel and co-sign. It can never move money or change keys on its own.

| Action | Owner alone | Guardian alone | Owner and guardian |
|---|---|---|---|
| Send HBAR or tokens, or move them to another wallet in the vault | After the delay | No | At once |
| Rotate keys, change the guardian or the delays | After the delay | No | At once |
| Cancel a pending request | Yes | Yes, except escape requests | Not needed |
| Escape request (any action) | After the escape delay (30 days by default); only the owner can cancel it | No | Not needed |
| Fund the next gas key | Up to a daily allowance (100 HBAR by default), less HBAR attached to the same call | No | Without limit |

A rotation of the owner's keys voids every pending request.

- **Words stolen.** The thief's request waits; the guardian cancels it. Owner and guardian then rotate to fresh keys at once, which voids anything else the thief queued, escape requests included.
- **Guardian lost or hostile.** Requests still go through after the delay. A guardian who cancels everything is outlasted by the escape lane.
- **Words lost.** That is [DeRec recovery](DEREC-RECOVERY.md), off-chain. The guardian has no recovery power, by design.

Without a guardian, the contract is a time-locked vault. The owner can cancel, but so can a thief holding the words, so a theft ends in a stalemate instead.

## Rules the contract enforces

- With a guardian, the delay is at least 1 hour and the escape delay at least 7 days, so there is time to see a request and to rotate away from a thief. Delays are at most 30 and 365 days.
- **Every LMS tree's identifier is fixed by the contract:** `lmsIdFor(context, role, generation, tree)`, where the context is the network, this contract, the code hashes of the owner's (and guardian's) ML-DSA-87 key halves, the delays and the gas allowance. The owner is role 1; each guardian is role 2 with a generation of its own; trees are numbered from 0. Since the identifier is part of every LMS hash, a tree is new in every wallet and every contract even when it comes from the same seed, a rotation never goes back to a tree whose one-time keys were used, and nobody can take an identifier another signer is about to use. `nextLmsIds(wallet)` gives the next ones.
- The wallet ID is `keccak256(abi.encode(context, ownerLmsRoot, guardianLmsRoot))`, so it commits to the owner's keys, the guardian's keys, both delays and the gas allowance. Registering the same keys with another guardian makes another wallet with other trees; nobody can take over this one.
- Once a signer's signatures check out, nothing reverts: the nonce has moved on and the one-time key is spent, as in vault v2. A refused step is reported with a `Failed` event. Every call out (a payment, a token transfer, a gas key) keeps 100,000 gas back and copies at most one word of what comes back, so a recipient that burns its gas or floods the vault with return data only fails its own call.
- A request is stored before anything is paid, and one lock covers every entry point, so a payment can never run code that changes what the request records.
- In the fast lane, owner and guardian each sign their own digest: the action, the gas key and their own nonce. If one signer's nonce moves on (a thief spending the owner's keys, say), the other signer's signature stays good and is sent again unchanged. Both one-time keys are checked before either signature.
- Clients never give a second message to a one-time key the vault has not spent, and never sign with a lower key of a tree they already used: `sign_guarded` and `Guardian::sign` take the last signature given (`Given`) and refuse anything else. LMS signing is deterministic, so the same message gives the same signature. The lower-key rule matters because anyone can register a look-alike wallet with the same context and another guardian root, which has the same LMS identifiers; clients sign only for wallet IDs they computed, and keep the latest `Given` per identifier on every device.
- **Abandon.** A fast-lane signature only lands together with the other signer's. If the other side never submits, `abandon` lets a signer spend its own signature alone, with the same message: its nonce moves on and nothing else happens. Without it, a thief could ask the guardian to co-sign something and never submit it, and the guardian, whose client refuses a second message with that key, could no longer cancel anything. The owner may abandon only with keys it may use alone, short of the last one, which only rotates.
- The guardian's cancels and rotations carry no gas refill, so a guardian can never pay itself out of the wallet.
- Refills the owner signs alone count against a daily allowance, less the HBAR attached to the same call; nothing is counted unless the payment goes through. Without it, a refill to a thief's own "gas key" would skip the delay; with it, a thief gets at most the allowance a UTC day (twice that across midnight) until owner and guardian rotate. The allowance is part of the wallet ID and changes only through the lanes.
- With a guardian, the owner alone may use the first 1,016 one-time LMS keys of a tree; the last 8 are kept for owner and guardian together. A thief who burns the owner's keys with useless calls cannot stop them rotating. Without a guardian there is nobody to keep them for, and the owner may use all 1,024.
- **The last key only rotates.** The last key the owner may use alone (1,016th with a guardian, 1,024th without) and the last key of its tree in the fast lane are only for a move to the owner's next tree, with the right identifier; with a guardian, alone, it has to be an escape request, which the guardian cannot cancel. So the owner can always get to a fresh tree, alone or with the guardian. `owner_may_sign` in the client says the same before anything is signed.
- The guardian may use the first 1,022 keys of its tree for cancels and co-signatures; the last 2 are kept for its own LMS rotation, so a flood of requests to cancel cannot leave it unable to move to a new tree.
- `release` reverts and keeps the request when it cannot run (for example for lack of balance, or a token that refuses the transfer), so it can be released again later, for up to 30 days after its wait (`RELEASE_WINDOW`). After that the request is dead, so a forgotten one (say, a key rotation to keys since thrown away) cannot run years later. Anyone may release, in any order, and a rotation of the owner's keys voids every request still waiting, so the app never queues one beside requests it still wants to run.
- Registering a wallet that is already registered is the same wallet (the ID commits to everything): the call only deposits and pays the gas key, so copying someone's registration first achieves nothing.

## Tokens

The vault holds ERC-20 tokens per wallet, and HTS tokens such as USDC through their ERC-20 facade. `depositToken(wallet, token, amount)` takes the tokens from the caller and credits what actually arrived. `ACT_SEND_TOKEN` and `ACT_TRANSFER_TOKEN` wait in the same lanes as HBAR. A token that returns `false`, reverts, burns its gas or floods the vault with return data fails the step without reverting it. On Hedera the vault has to be associated with an HTS token before it can hold it; `associate(token)` does that, and anyone may call it.

**HTS custom fees.** Hedera charges a token's fixed custom fees to the sender of a transfer, in HBAR or in another token. When the vault sends, the vault is the sender, so a token with a fixed fee as large as the vault's HBAR would empty every wallet's HBAR in one call. The vault therefore asks the token service (`getTokenCustomFees`) and refuses, on deposit and on every send, any HTS token with custom fees of any kind; a fee added after a deposit stops sends of that token only. Each send also runs in a call of its own that is undone unless exactly the amount left the vault and none of its HBAR did. Tokens with fees stay in ordinary Hedera accounts.

The per-wallet ledgers can still run short of what the vault really holds when the issuer wipes tokens from the vault or the token rebases; then the last to withdraw that token cannot. A token frozen or paused for the vault cannot leave until the issuer lifts that. Both risks stay with the token. Deploy the vault with an auto-renew account of its own, so that Hedera's renewal never charges the wallets' HBAR.

## Keys

The owner's trees come from the wallet seed under a label of their own, `cq/guarded/v1/owner-lms/<identifier>`, so they share no one-time key with vault v2's trees. A guardian uses one ML-DSA-87 key for every wallet it guards (`cq/guardian/v1/ml-dsa-87` from its seed) and builds each LMS tree from the identifier the vault names (`cq/guardian/v1/lms/<identifier>`).

## Costs

Measured in the local EVM (`cargo test -p cq-wallet --release --test guarded_vault_evm -- --nocapture`), priced at mainnet's gas price on 7 December 2026, about $0.0000000852 per gas. On Hedera, an operation that funds a new gas key adds about 0.6 million gas for the account it creates.

| Action | Gas | About |
|---|---:|---:|
| Deploy (once) | 4,791,909 | $0.41 |
| Register (after storing the key halves) | 377,350 | $0.03 |
| Request (one ML-DSA-87 and one LMS check) | about 3.99 million | $0.34 |
| Guardian cancels | about 3.95 million | $0.34 |
| Release a send | 73,640 | under 1 cent |
| Owner and guardian together (two of each check) | about 7.85 million | $0.67 |

ML-DSA-87 signing is randomized, so every action with a signature check varies by about a thousand gas from one run to the next. The contract is 21,986 bytes, compiled with 2,000 optimizer runs so it stays well under the 24,576-byte limit; vault v2 and the verifier keep their 1,000,000-run build, byte for byte.

## Tests

```sh
python3 contracts/build.py /path/to/solc-0.8.30
cargo test -p cq-wallet --release --test guarded_vault_evm
```

- `stolen_words_lose_to_the_guardian`: a send waits a day; a thief with the same 24 words is cancelled; the thief's escape request cannot be cancelled by the guardian, but owner and guardian rotate keys together and it is void; the stolen keys no longer sign; the owner pays at once on fresh keys.
- `a_reentrant_gas_key_cannot_carry_an_escape_past_a_rotation`: a thief's "gas key" tries to release a matured key rotation from inside the thief's own escape request; the release is refused, and the escape stays void.
- `the_fast_lane_survives_a_thief_moving_the_owners_nonce`: the thief spends the owner's next key before a co-signed rotation lands; the guardian's client refuses to sign anything else, its stored signature is sent again unchanged, and the rotation goes through.
- `refills_cannot_skip_the_delay`: a thief's refill to its own address is refused beyond the day's allowance; attached HBAR offsets only its own call; a payment that fails counts nothing; the allowance resets the next day.
- `burning_the_owners_one_time_keys_cannot_freeze_the_wallet`: a thief spends the owner's keys up to the last one it may use alone; there, a cancel, a send and a rotation the guardian could cancel are refused, and only an escape rotation goes in; past it nothing goes in alone; owner and guardian still rotate at once, which voids the thief's escape rotation.
- `without_a_guardian_the_owner_may_use_every_key`: an owner without a guardian uses 1,023 keys alone; the last one refuses a cancel and moves it to its next tree.
- `callees_cannot_make_a_signed_step_revert`: a recipient that floods the vault with 400 KB of return data is paid; one that burns all its gas fails alone; the same for gas keys.
- `a_co_signer_who_never_submits_cannot_pin_the_other`: both sign a fast-lane send that never comes; the guardian's client refuses its key to anything else, the guardian abandons its signature alone, the owner too, and the guardian cancels a thief's request again.
- `matured_requests_expire`: a request released in the last second of its window runs; one a second later is dead.
- `a_hostile_guardian_is_outlasted_by_the_escape_lane`: the guardian cancels a send and cannot take the owner's next LMS identifier; the owner escapes, rotates its tree, then removes the guardian the same way.
- `the_guardian_keeps_two_keys_to_rotate_its_tree`: after 1,022 cancels the guardian can still move to its next tree, and works again.
- `registration_signatures_and_one_time_keys_are_checked`: delay rules, a tree the contract did not name (vault v2's) refused, an immediate wallet without a guardian, replays, tampered signatures of either kind, signatures moved to another action, rotations to the wrong identifier, the same keys in another wallet getting other trees, a second registration that only deposits, and a look-alike wallet the owner's client refuses to sign for.
- `tokens_wait_like_hbar_and_failures_never_revert_signed_steps`: deposits, a token send through the delay, a token that answers `false` and one that reverts, transfers between wallets, HTS tokens with custom fees refused on deposit and on send, and association on Hedera.
- `a_refill_too_large_to_count_is_refused_not_reverted`: a hand-made refill of 2^256 − 1 tinybars is refused with `Failed`, and the one-time key is still spent.

## Code

- `contracts/src/ColdGuardedVault.sol`: the contract.
- `crates/cq-wallet/src/guarded.rs`: call data, digests, LMS identifiers, the owner's and the guardian's keys, state decoding.
- `crates/cq-wallet/tests/guarded_vault_evm.rs`: the tests above.
