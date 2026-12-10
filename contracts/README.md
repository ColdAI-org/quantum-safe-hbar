# Contracts

The post-quantum vault behind Cold Quantum's HBAR wallet. The design, the costs and the testnet deployment are in [../docs/WALLET.md](../docs/WALLET.md).

| File | What it is |
|---|---|
| `src/ColdVault.sol` | Holds HBAR per wallet; moves it only with ML-DSA-87 **and** LMS signatures. One-time gas keys, ColdAI's earnings in its own vault wallet, payment-address windows. No owner, no upgrade path. |
| `src/ColdGuardedVault.sol` | The vault with a delay a guardian can cancel, an owner-and-guardian fast lane and an escape lane; key rotation voids pending requests; HBAR and tokens. Same signatures, no owner. Not deployed. See [../docs/GUARDED-VAULT.md](../docs/GUARDED-VAULT.md). |
| `src/ColdSafeHaven.sol` | The Q-Day sweep: enrolled Hedera accounts move into their guarded-vault wallets when a canary dies or a quorum of attesters says so. No owner. Not deployed. See [../docs/SAFE-HAVEN.md](../docs/SAFE-HAVEN.md). |
| `src/ColdMLDSA87.sol` | FIPS 204 ML-DSA-87 verifier (NIST category 5) for keys expanded into two SSTORE2 halves. Plain FIPS 204 arithmetic; its reference model is `verify_expanded` in `crates/cq-wallet/src/mldsa.rs`. |
| `src/LMS.sol` | RFC 8554 verifier: LMS_SHA256_M32_H10 with LMOTS_SHA256_N32_W4, through the SHA-256 precompile. |
| `src/Deployer.sol` | Runs creation code that arrives as call data, for contracts over Hedera's 24 KB creation limit. |
| `vendor/zknox/` | ZKNOX's ML-DSA code (MIT, experimental branch; see `COMMIT`). Only its SHAKE256 helpers are used now; its ML-DSA-44 verifier served vault v1. |
| `vendor/fireblocks/` | The Keccak-f[1600] helper used for SHAKE256 (MIT), bound by code hash. |
| `vendor/sstore2/`, `vendor/InterfaceVerifier/` | Small MIT dependencies. |
| `test/` | Stand-ins for the local EVM tests only: an ERC-20, a Hedera account, and Hedera's token service at 0x167. |
| `out/` | Compiled ABI and bytecode, read by the tests and the deploy tool. |
| `deployments/` | Addresses and transactions on Hedera testnet (`testnet.json`: v2; `testnet-v1*.json`: the earlier ML-DSA-44 vault). |

```sh
python3 build.py /path/to/solc-0.8.30      # solc 0.8.30, via-IR, optimizer, Cancun -> out/
cargo test -p cq-wallet --release           # the verifier against libcrux, the vaults and Safe Haven, in a local EVM (revm)
cargo run -p cq-wallet --release --example testnet -- deploy <deployer.json>   # testnet only
```

`build.py` compiles vault v2, the ML-DSA-87 verifier and the deployer with 1,000,000 optimizer runs (their audited build, unchanged), and the newer contracts with 2,000, which keeps the guarded vault well under the 24,576-byte limit.

The Solidity in `src/` and `test/` is AGPL-3.0-or-later like the rest of Cold Quantum; the vendored code keeps its MIT licences.
