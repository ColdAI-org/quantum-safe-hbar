# External audit: scope

Nothing here has had an external audit yet. The vault holds real money on mainnet only after one. This is what we hand auditors, in priority order.

## 1. The post-quantum vault (highest priority: it holds money)

| Code | Size | What to check |
|---|---|---|
| `contracts/src/ColdMLDSA87.sol` | ~400 lines, mostly Yul | FIPS 204 ML-DSA-87 verification: hint decoding (Algorithm 21), the z norm check (`[121, 1048455]` on the 20-bit fields), SampleInBall with τ = 60 over all 64 bytes of c̃, the lazy-reduction bounds in the NTT (< 10q) and inverse NTT (< 256q, offset 1024q), UseHint for γ2 = (q−1)/32 including r1 = 16, w1Encode, memory safety of the assembly, and that malformed input returns false instead of reverting. The reference model is `verify_expanded` in `crates/cq-wallet/src/mldsa.rs`. |
| `contracts/src/ColdVault.sol` | ~280 lines | The digest (it binds network, contract, wallet, operation, next gas key, refill and nonce); LMS one-time key enforcement; nonce advance on failed operations; the refill and sweep logic; reentrancy around the two value-transferring calls; `walletId` as a commitment to both keys (code hashes of the SSTORE2 halves plus the LMS key); payment-address windows and the no-reuse rule; transfers to unregistered IDs. |
| `contracts/src/LMS.sol` | 114 lines | RFC 8554 LMS (SHA-256, H10, W4) verification. |
| Vendored | | ZKNOX's SHAKE256 helpers (`vendor/zknox/ZKNOX_shake_fast.sol`) and the Fireblocks Keccak-f[1600] helper bytecode, bound by code hash. |
| `crates/cq-wallet` | ~1,900 lines of Rust | Key derivation; the expanded-key format (23-bit packing, ExpandA, NTT(t1·2¹³)); the rule that a signed but unconfirmed operation can only be re-signed as itself; one-time gas keys (index nonce + 1); refill amounts. |

Proposed additions, if they ship before the audit (one engagement is cheaper than two):

| Code | Size | What to check |
|---|---|---|
| `contracts/src/ColdGuardedVault.sol` | ~910 lines | The same signature checks as `ColdVault.sol`, plus: tickets and their epoch (a key rotation must void every pending request), the escape lane the guardian cannot cancel, each signer's own digest in the fast lane, the delay bounds, LMS identifiers fixed by wallet, role, generation and tree, that nothing reverts after a signer's signatures check out, that a request is stored before anything is paid and the lock on every entry point, that guardian signatures can never pay out of the wallet, the daily gas allowance for owner-only refills, the one-time keys kept for the fast lane and for the guardian's rotation, the last key that only rotates, `abandon`, the release window, the gas reserve and one-word return data on every call out, token custody, and the refusal of HTS tokens with custom fees. Design: [GUARDED-VAULT.md](GUARDED-VAULT.md). |
| `contracts/src/ColdSafeHaven.sol` | ~370 lines | That a sweep can only move an enrolled account's assets into the vault wallet it named; that enrollment freezes at the alarm and the alarm never resets; the canary derivation (a secp256k1 point with no known private key) and its commitments; the attesters' quorum; that one asset's failure undoes only its own step; the HBAR allowance cap; that stray HBAR is refused. Design: [SAFE-HAVEN.md](SAFE-HAVEN.md). |
| `crates/cq-recovery` | ~700 lines of Rust | The use of the DeRec SDK, and the rule that a helper links a recovery channel only after a spoken fingerprint match. Design: [DEREC-RECOVERY.md](DEREC-RECOVERY.md). |

Hedera specifics to confirm: value transfers from a contract to a new EVM address (the next gas key) and the gas they cost; that `block.timestamp` is consensus time; the JSON-RPC relay's up-front gas check; for Safe Haven and the guarded vault, a contract spending an HBAR allowance through `cryptoTransfer`, HIP-906 `hbarAllowance`, token allowances through the ERC-20 facade, token associations, `getTokenCustomFees`, and the child-record limit per transaction.

Tests that already exist: `cargo test --release` runs the Solidity verifier against libcrux on 4 keys × 3 messages × 22 single-bit changes each, and the whole vault flow in revm (registration, purchases, sends, transfers, failures, replays, rotation, payment addresses).

## 2. Core cryptography (`crates/cq-core`)

* `sig.rs`: device signatures Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256f, root signatures Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s; all must verify. ML-DSA-87 is checked by libcrux *and* RustCrypto `ml-dsa`, and both must accept.
* `kem.rs`: X25519 + ML-KEM-1024 (+ HQC-256 behind a switch), the combiner (shared secrets in, ciphertexts and public key bound into the info string), and the downgrade check that a ciphertext without the HQC part never opens under the HQC mode.
* `envelope.rs`, `keyfile.rs` (Argon2id + XChaCha20-Poly1305, 12-word passphrases), `identity.rs`, `prekeys.rs`.

## Known limitations (not findings)

* Gas keys are secp256k1, as every Hedera account key is today. Each is used once; what a spent key holds afterwards is measured in `contracts/deployments/testnet-demo.json`.
* libcrux has had verification bugs fixed in 0.0.8 and 0.0.9 (RUSTSEC-2026-0076, -0077, -0125, -0126). The workspace pins 0.0.12, and ML-DSA verification requires a second, independent implementation to agree.

