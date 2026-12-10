//! Cold Safe Haven (`contracts/src/ColdSafeHaven.sol`): the Q-Day sweep of
//! enrolled Hedera accounts into their guarded-vault wallets. Call data, the
//! canary commitments the contract is deployed with, and its state.
//!
//! Enrolling takes three things the account's own key signs: an HBAR
//! allowance to the contract (CryptoApproveAllowance, or HIP-906
//! `hbarApprove`), a token allowance per token (`approve` on the token's
//! ERC-20 facade), and `enroll(wallet)`. Nothing moves until the alarm.

use crate::evm::{Address, keccak256};
use crate::vault::{Arg, WalletId, address_word, call, encode, uint};

/// The label behind `CANARY_DOMAIN`.
pub const CANARY_DOMAIN_LABEL: &[u8] = b"cold-quantum/safe-haven/canary/v1";

/// A canary as the contract is deployed with it: `keccak256(abi.encode(seed,
/// floor))`. A public canary's seed is published; a hidden one's is kept
/// until it trips. `floor` is in tinybars: the canary trips below it.
pub fn canary_commitment(seed: &[u8; 32], floor: u128) -> [u8; 32] {
    keccak256(&encode(&[Arg::Word(*seed), Arg::Word(uint(floor))]))
}

/// Constructor arguments: the vault, the canary commitments, the attesters
/// and how many of them raise the alarm (zero: attesters off).
pub fn constructor_args(vault: &Address, canaries: &[[u8; 32]], attesters: &[Address], quorum: u64) -> Vec<u8> {
    let attesters: Vec<[u8; 32]> = attesters.iter().map(address_word).collect();
    encode(&[Arg::Word(address_word(vault)), Arg::Words(canaries), Arg::Words(&attesters), Arg::Word(uint(quorum as u128))])
}

pub fn enroll_call(wallet: &WalletId) -> Vec<u8> {
    call("enroll(bytes32)", &[Arg::Word(*wallet)])
}

pub fn leave_call() -> Vec<u8> {
    call("leave()", &[])
}

/// Sweep `account`: `hbar` tinybars (zero: all it holds) and its balance of
/// each of `tokens`.
pub fn evacuate_call(account: &Address, hbar: u128, tokens: &[Address]) -> Vec<u8> {
    let tokens: Vec<[u8; 32]> = tokens.iter().map(address_word).collect();
    call("evacuate(address,uint256,address[])", &[Arg::Word(address_word(account)), Arg::Word(uint(hbar)), Arg::Words(&tokens)])
}

/// All the HBAR of many accounts.
pub fn evacuate_many_call(accounts: &[Address]) -> Vec<u8> {
    let accounts: Vec<[u8; 32]> = accounts.iter().map(address_word).collect();
    call("evacuateMany(address[])", &[Arg::Words(&accounts)])
}

pub fn trip_canary_call(seed: &[u8; 32], floor: u128) -> Vec<u8> {
    call("tripCanary(bytes32,uint256)", &[Arg::Word(*seed), Arg::Word(uint(floor))])
}

pub fn attest_call() -> Vec<u8> {
    call("attest()", &[])
}

pub fn withdraw_attestation_call() -> Vec<u8> {
    call("withdrawAttestation()", &[])
}

pub fn canary_address_call(seed: &[u8; 32]) -> Vec<u8> {
    call("canaryAddress(bytes32)", &[Arg::Word(*seed)])
}

pub fn alarm_at_call() -> Vec<u8> {
    call("alarmAt()", &[])
}

pub fn alarm_cause_call() -> Vec<u8> {
    call("alarmCause()", &[])
}

pub fn enrolled_in_call(account: &Address) -> Vec<u8> {
    call("enrolledIn(address)", &[Arg::Word(address_word(account))])
}

/// On Hedera, associate Safe Haven with an HTS token it should pass on.
pub fn associate_call(token: &Address) -> Vec<u8> {
    call("associate(address)", &[Arg::Word(address_word(token))])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commitments_bind_seed_and_floor() {
        let seed = [7u8; 32];
        assert_ne!(canary_commitment(&seed, 100), canary_commitment(&seed, 101));
        assert_ne!(canary_commitment(&seed, 100), canary_commitment(&[8u8; 32], 100));
    }

    #[test]
    fn arrays_are_encoded_after_the_head() {
        let data = evacuate_many_call(&[[1u8; 20], [2u8; 20]]);
        assert_eq!(data.len(), 4 + 32 * 4);
        assert_eq!(data[4 + 31], 32, "offset of the array");
        assert_eq!(data[4 + 63], 2, "two accounts");
        assert_eq!(&data[4 + 76..4 + 96], &[1u8; 20]);
    }
}
