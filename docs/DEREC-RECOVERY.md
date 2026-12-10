# Getting the recovery key back with DeRec

If the phone and the 24 words are both gone, the identity and the post-quantum HBAR vault are gone too: nobody can reset them, ColdAI included. DeRec gives the owner a way back through people they trust, without any of them ever holding the key.

> **Status: built and tested in `crates/cq-recovery`; app screens and the messenger transport come next.** It uses the DeRec Alliance's Rust SDK, `derec-library` 1.0.0-alpha.4 (Apache-2.0), pinned because it is a pre-release.

## How it works

1. **Pair with helpers.** The owner pairs with three to five helpers: Cold Quantum contacts, a relative's device, or an institution that runs DeRec. Each pairing starts from a contact the owner's device makes, sent as a deep link or shown as a QR code. The SDK sets the channel up with ML-KEM-1024 plus an ECIES leg, so traffic recorded today stays unreadable after Q-Day.
2. **Protect.** The SDK encrypts the 32-byte recovery secret under a fresh AES-256-GCM key and splits only that key with Shamir's scheme. Each helper holds one share and the ciphertext, never the words. Below the threshold (2 of up to four helpers, 3 from five on), shares reveal nothing, even to a quantum computer.
3. **Verify.** The owner's device challenges helpers to prove they still hold their share.
4. **Recover.** A new device pairs with each helper again. The helper releases its share only under Cold Quantum's rule, below.
5. **Restore.** With the threshold reached, the new device rebuilds the secret, shows the 24 words for the owner to check, restores identity and vault, and publishes a fresh version to the helpers. The helpers it re-paired with stay on their new channels, whose keys never touched the lost device; it tells the others where it is now.

## Cold Quantum's rule: a spoken fingerprint before a share goes out

DeRec leaves it to each wallet to decide how a helper confirms that a recovery request really comes from the owner. Cold Quantum's answer:

1. The helper calls the owner, or the owner calls the helper.
2. The helper must recognize the person.
3. The owner reads out the fingerprint their new device shows for the new channel; the helper's screen shows the fingerprint of the same channel. They must match.

Only then does the helper's app link the new channel to the channel it holds the owner's share on, and only a linked channel ever gets a share back. The first check stops an impostor; the second stops someone who swapped the contact in the middle, because their channel shows a different fingerprint. After Q-Day, a classical signature would prove nothing; a voice the helper knows and a fingerprint read from the right screen still do.

## After Q-Day

The vault keys come from the recovery key, so recovering the key recovers the vault: vault v2's wallet, and the guarded vault wallet that [Cold Safe Haven](SAFE-HAVEN.md) sweeps an enrolled Hedera account into at Q-Day. An owner who lost the phone after the sweep gets the words back from the helpers and finds everything in the same vault wallet. The test checks both wallet IDs.

## Limits

- DeRec covers **lost** words, not stolen ones. Against theft there is the [guarded vault](GUARDED-VAULT.md).
- Helpers who reach the threshold together could rebuild the secret. Pick people who do not know each other well, and keep the threshold at two or more.
- The SDK is a pre-release. We pin the version and will move with the DeRec Alliance's releases.

## Tests

```sh
cargo test -p cq-recovery --release
```

`a_new_phone_recovers_the_key_through_two_of_three_helpers`: Alice pairs with Bob, Carol and Dave and protects her key, 2 of 3; no helper's share contains the key; all three pass verification. She loses her phone. On a new phone she re-pairs with Bob and Carol, each hears her read out the fingerprint, and the new phone gets back the same 24 words, the same vault wallet ID and the same guarded vault wallet ID. Mallory calls Dave claiming to be Alice: Dave doesn't recognize her, and Alice's fingerprint doesn't match Mallory's channel, so Dave's device never links it and Mallory finds nothing. The new phone restores and protects the key again.

## Next

- Screens: choose helpers, the helper's "Alice wants her share back" prompt with the fingerprint, recovery on a new device.
- Carry DeRec messages over the post-quantum messenger instead of the in-memory outbox.
- Keep the DeRec stores in the app's encrypted local database.

## Code

- `crates/cq-recovery/src/lib.rs`: devices, the rule above, the recovery key as a DeRec secret.
- `crates/cq-recovery/src/memory.rs`: in-memory stores and outbox.
- `crates/cq-recovery/tests/recovery.rs`: the test above.
