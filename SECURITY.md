# Security

## Reporting a weakness

Please report it privately through a [GitHub security advisory](https://github.com/ColdAI-org/quantum-safe-hbar/security/advisories/new), not a public issue. We answer within a few days and credit reporters who want it.

## Status

**Testnet prototype, not yet audited.** The vault has no owner and no upgrade path, so a bug cannot be patched in place: a fixed vault would be a new contract that people move to with a normal send. Do not put mainnet money in a vault until the contracts have had an external audit. The scope is in [docs/AUDIT.md](docs/AUDIT.md).

## What protects the HBAR

| Threat | Protection |
|---|---|
| A quantum computer forges a signature | Every operation needs an ML-DSA-87 signature (FIPS 204, lattices, NIST category 5) **and** an LMS signature (RFC 8554, SHA-256 only), both verified by the contract. |
| A copied or replayed transaction | The signed digest binds the network, the contract, the wallet, the operation and amounts, the next gas key, the refill and the nonce. A copy does exactly what was signed, once. |
| An LMS one-time key signing twice | The vault accepts only the wallet's next key; the device re-signs a lost operation only as itself. |
| A stolen or broken gas key | Gas keys pay gas once each and can never move HBAR out of the vault; a spent key holds only leftover gas. |
| A bug in one ML-DSA implementation | The Solidity verifier, a line-by-line Rust model and libcrux are tested against each other on valid signatures and every single-bit change at the field boundaries. |
| An admin who could take the HBAR | There is none: no owner, no admin key, no upgrade path. |

## Known limitations

* Gas keys are secp256k1, as every Hedera account key is today. When Hedera ships post-quantum account keys, gas can be paid with those.
* The vault and the gas keys are public, like any Hedera account. Nothing links them to a person unless they link them (for example by funding a gas key from an exchange account in their name).
* libcrux had ML-DSA verification bugs fixed in 0.0.8 and 0.0.9 (RUSTSEC-2026-0076, -0077, -0125, -0126). This workspace pins 0.0.12.
