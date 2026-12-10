---
hip: <assigned by the HIP editor>
title: Quantum emergency mode with successor keys and Ed25519 seed rotation
author: Shayan Salehi (ColdAI) <https://github.com/shayansal>
type: Standards Track
category: Core
needs-council-approval: Yes
status: Draft
created: 2026-12-10
discussions-to: <to be opened>
updated: 2026-12-10
---

## Abstract

When a quantum computer can derive private keys from public keys ("Q-Day"), every Ed25519 and ECDSA signature on Hedera stops proving anything: the attacker's signatures are as valid as the owner's. This HIP adds an emergency mode in which classical signatures no longer authorize transfers or key changes, and two ways out of it. An entity that named a post-quantum successor (a key, or a contract key such as a vault's) at least 30 days before passes to it the moment the emergency is declared. Any other Ed25519 entity gets out by proving its seed: the owner commits to the 32-byte seed the key was made from, waits, then reveals the seed together with a new post-quantum key. Shor's algorithm yields the signing scalar, not the seed behind SHA-512, so knowing the seed still tells the owner apart from an attacker. The earliest commitment wins, which defeats anyone who copies a reveal. Allowances keep working in emergency mode only for spenders that are themselves post-quantum or cannot be changed, so opted-in sweeps into vaults go on.

## Motivation

Hedera accounts publish their keys in state, so every Ed25519 and ECDSA account is exposed the day a cryptographically relevant quantum computer exists. A 2026 estimate puts the first fast machines at about 9 minutes per key once the public key is known ([Google Quantum AI, 2026](https://arxiv.org/abs/2603.28846)). Owners who move to post-quantum keys in time are safe. Many will not have moved by then, though they could prepare today with one signature: naming a successor costs nothing until Q-Day and changes nothing before it. Everyone else, including holders of dormant accounts, lost devices and keys nobody has touched in years, has no way to prove ownership once signatures are worthless. Without rules like these, the network faces a choice between letting attackers drain those accounts and freezing them forever.

## Rationale

An RFC 8032 Ed25519 secret key is a 32-byte seed. The signing scalar is the first half of SHA-512(seed), clamped. Shor's algorithm recovers the scalar from the public key; recovering the seed means inverting SHA-512, which stays infeasible, since Grover's algorithm only halves its 256-bit security. A protocol that asks for the seed therefore still separates owners from attackers after Q-Day.

Revealing the seed in a single transaction would let anyone who sees it in flight copy it. Commit, wait, reveal fixes that: the commitment is a hash and reveals nothing, a reveal is accepted only for a commitment at least D old, and a later reveal with an older commitment replaces a pending one within a challenge window W. Whoever learns the seed from a reveal can only commit after the owner did.

This needs no new proof system in consensus nodes, only SHA-384, SHA-512 and Ed25519 key derivation, which nodes already run.

## User stories

- As an HBAR holder who prepared, I named my vault as successor once; the moment Q-Day is declared, my account answers to it and nobody else.
- As an HBAR holder who did not migrate before Q-Day, I can still move my account to a post-quantum key, or into a vault, with my recovery phrase.
- As a holder of a dormant account, I know a quantum attacker cannot take it while I am away; it waits for me.
- As a token issuer, I can rotate my token's admin and supply keys the same way.
- As a wallet developer, I can offer "rescue my account" as one flow: commit for every entity that uses the key, then reveal.

## Specification

### Emergency mode

A council-controlled network property, `quantum.emergency.enabled` (default `false`), switches the network into emergency mode. While it is on:

1. A signature by an Ed25519 or ECDSA_SECP256K1 key no longer counts toward any key's signing requirement. Transactions that need such a signature fail with `CLASSICAL_SIGNATURES_FROZEN`. Contract-ID keys and post-quantum keys are unaffected.
2. Payers must hold a post-quantum key. Wallets, exchanges and the council can run relays that pay for other people's rotation transactions; a commitment tells a relay nothing.
3. Entities with a mature successor pass to it (below), and the two transactions below become available to the others.
4. Allowances follow the rule below.

### Successor keys

`CryptoUpdate` (and the update transaction of every entity type with keys) gains an optional field, `quantum_successor` (a `Key` that contains no Ed25519 or ECDSA keys; a Contract-ID key is allowed), signed like any other key update. Setting it changes nothing before Q-Day. The network keeps each entity's successor history with consensus timestamps. Clearing it is recorded the same way.

When emergency mode is enabled at time T, every entity whose key contains classical keys takes as its key the latest successor recorded at or before `T - quantum.successor.maturity` (proposed 30 days), if that record names one. A successor set, changed or cleared after that point does not count, so a hidden attacker who holds a classical key cannot rewrite it at the last minute; the owner of such an entity uses the seed rotation below. Entities that pass are no longer frozen, and their pending commitments are dropped.

### Allowances in emergency mode

While emergency mode is on, an HBAR, token or NFT allowance can be spent only by a spender whose key is post-quantum, or by a contract that has no admin key. A classical spender, or a contract whose admin key is classical, could be steered by a broken key; their allowances are suspended (not deleted). This keeps opted-in sweeps working: a contract that moves enrolled accounts into post-quantum vaults under allowances granted before Q-Day, such as Cold Safe Haven, has no admin key. Classical owners cannot grant new allowances in emergency mode.

### CommitKeyRotation

```protobuf
message CommitKeyRotationTransactionBody {
  EntityID entity = 1;      // account, token, topic, file, contract or schedule
  KeyPath key_path = 2;     // which key of the entity (account key, token admin key, ...)
  bytes commitment = 3;     // 48 bytes
}
```

`commitment = SHA-384("hedera/qday-key-rotation/v1" ‖ entity ‖ key_path ‖ n ‖ (slot ‖ seed) × n ‖ len(new_key) ‖ new_key)`, with the openings in increasing slot order. The network stores it with its consensus timestamp. It is accepted for any entity whose key at `key_path` contains Ed25519 keys; commitments nobody opens are never used.

### RevealKeyRotation

```protobuf
message RevealKeyRotationTransactionBody {
  EntityID entity = 1;
  KeyPath key_path = 2;
  repeated Opening openings = 3;   // { uint32 slot; bytes seed (32 bytes) }
  Key new_key = 4;
}
```

The network:

1. Numbers the Ed25519 keys inside the key at `key_path` depth-first, starting at 0, and requires the openings' slots to be distinct and increasing.
2. Derives each opening's public key from its seed (RFC 8032) and requires it to equal the key at that slot.
3. Requires the opened keys to satisfy the key's structure (KeyList and ThresholdKey rules, counting only opened Ed25519 keys).
4. Requires `new_key` to contain no Ed25519 or ECDSA keys.
5. Computes the commitment and finds the earliest stored one that matches. It must be at least `quantum.rotation.minCommitAge` old (D, proposed 3,600 seconds).
6. If no rotation is pending for this key, records one. If one is pending and this reveal's commitment is older, it replaces it; otherwise the reveal fails with `LATER_COMMITMENT_PENDING`.

### Finalization

A pending rotation becomes final `quantum.rotation.challengeWindow` (W, proposed 86,400 seconds) after its reveal: the key at `key_path` is replaced with `new_key`, and the entity's stored commitments are deleted. A replacement restarts the window.

### Fees and limits

Both transactions are normal fee-paying transactions. Commitments older than 90 days without a reveal expire, so storage stays bounded.

## Backwards Compatibility

Nothing changes until the council enables emergency mode. After that, classical signatures stop working by design. Entities with post-quantum keys, and contracts that check post-quantum signatures themselves (such as vaults that verify ML-DSA and LMS in the EVM), keep working.

## Security Implications

- **Copying a reveal.** A copier's commitment is younger than the owner's, so it loses (reference tests: `copying_a_reveal_comes_too_late`).
- **Censorship.** A node that drops a reveal learns the seed. The attacker's own reveal becomes pending at the earliest D after its commitment; the owner's reveal through any other node, sent within W of it, replaces it. W bounds how long censorship can last (`a_censored_reveal_still_wins_inside_the_window`, `the_window_is_the_bound_on_censorship`).
- **Shared keys.** One key can control several entities. A reveal publishes the seed, so owners must commit for every entity using the key before revealing any (`a_shared_key_needs_every_commitment_first`). Wallets should do this automatically.
- **Seed hygiene.** A revealed seed is public; it must never be used again. Keys derived with SLIP-10 use hardened derivation only, so revealing one account's seed exposes neither the recovery phrase nor sibling keys.
- **Keys without an exportable seed.** Keys generated inside hardware that never releases the seed cannot use this path; their owners must migrate before Q-Day.
- **Lost seeds.** An entity whose seed is lost stays frozen. Nobody can take it.
- **ECDSA keys.** Out of scope. Their private keys are not hashed from a seed per key, and revealing a BIP-32 parent would expose all its non-hardened children. They need a zero-knowledge proof of the seed instead, in a separate HIP.
- **Scheduled transactions.** Classical signatures already attached to a schedule stop counting in emergency mode.
- **Successors.** An attacker who held a classical key for more than `quantum.successor.maturity` before Q-Day could have named its own successor; nothing short of the owner moving earlier helps against that, and the owner can see the change in their wallet during those 30 days. A change inside the last 30 days does not count, whether it adds, changes or clears a successor (`a_last_minute_change_does_not_count`). The cost: an owner who names a successor late falls back to the seed rotation.
- **Allowances.** Suspending classical spenders closes the path in which a broken spender key moves funds out of a frozen account; contracts without an admin key cannot be changed, so their allowances keep the meaning their owners gave them (`allowances_freeze_except_for_post_quantum_spenders`).
- **Recovery phrases.** Successors and seed rotation both end at the recovery phrase. Wallets that split it among helpers with the DeRec protocol let an owner who lost it rebuild it, and with it a vault named as successor.

## How to Teach This

"Name your vault as successor today; at Q-Day your account follows it on its own. If you didn't: after Q-Day, your signature proves nothing, but your recovery phrase still does. Commit, wait an hour, reveal, and a day later your account is yours again with a post-quantum key. Best of all: move to a post-quantum key before Q-Day."

## Reference Implementation

`crates/cq-qday` in [ColdAI-org/quantum-safe-hbar](https://github.com/ColdAI-org/quantum-safe-hbar) models these rules in about 500 lines of Rust. Its tests play a quantum attacker who has the signing scalar and can forge Ed25519 signatures, a copier, a censoring node, shared keys, threshold keys, ECDSA keys, last-minute successor changes, and spenders of every kind in emergency mode. `contracts/src/ColdSafeHaven.sol` in the same repository is a contract without an admin key that sweeps enrolled accounts into post-quantum vaults under their allowances.

## Rejected Ideas

- **Freeze classical entities forever.** Safe, but it destroys the funds of everyone who did not migrate in time.
- **A zero-knowledge proof of the seed now.** It works in one step and never reveals the seed ([Mysten Labs, eprint 2025/1368](https://eprint.iacr.org/2025/1368)), but it needs a proof system in every consensus node. Commit, wait, reveal can ship first; a later HIP can add the proof.
- **Roll back to before the theft.** Proposed for Ethereum ([Buterin, 2024](https://ethresear.ch/t/how-to-hard-fork-to-save-most-users-funds-in-a-quantum-emergency/18901)); Hedera's finality rules it out.
- **Move every unprotected balance into one custody contract at Q-Day.** It would put everyone's funds behind one contract and its upgrade path. Freezing in place protects the same funds, and a successor or a seed proof can still point an account at a vault.
- **Successors that take effect at once.** A hidden attacker could rewrite them in the last days before Q-Day.

## Open Issues

- The values of D, W and the successor maturity, and whether W should grow with network load.
- Whether naming a successor should also be possible through the Hedera Account Service system contract, so contracts can name one for the accounts they manage.
- The `KeyPath` encoding for every entity type.
- Whether relays should get a dedicated throttle.

## References

- [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032): Ed25519 key generation from a 32-byte seed.
- [SLIP-0010](https://github.com/satoshilabs/slips/blob/master/slip-0010.md): hardened-only derivation for Ed25519.
- [Post-quantum BIP-86 recovery via zk-STARK proof of BIP-32 seed knowledge](https://groups.google.com/g/bitcoindev/c/Q06piCEJhkI) (Bitcoin, April 2026).
- Bonneau and Miller, "Fawkescoin" (2014): commit, delay, reveal with hashes alone.
- [BIP-361](https://bips.dev/361/): Post Quantum Migration and Legacy Signature Sunset (Bitcoin draft): freeze legacy signatures, then recover by seed proof.
- [Google Quantum AI, 2026](https://arxiv.org/abs/2603.28846): resource estimates for breaking 256-bit ECDLP.
- [HIP-336](https://hips.hedera.com/hip/hip-336) and [HIP-906](https://hips.hedera.com/hip/hip-906): allowances, and HBAR allowances from the EVM.

## Copyright/license

This document is licensed under the Apache License, Version 2.0, as HIPs are.
