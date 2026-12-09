//! The ML-DSA-87 verifier contract against libcrux, in a local EVM.

mod common;

use common::*;
use cq_wallet::evm::Address;
use cq_wallet::mldsa::{self, MlDsaKey};

const CTX: &[u8] = b"cold-quantum/vault/v2";

#[test]
fn the_contract_agrees_with_libcrux() {
    let deployer: Address = [0xd0; 20];
    let mut chain = Chain::new(&[deployer]);
    let verifier = chain.deploy_verifier(deployer);

    let mut gas = Vec::new();
    for seed in 0..4u8 {
        let k = MlDsaKey::from_seed([seed; 32]);
        let pk = k.public_key();
        let chunks = mldsa::expanded_key(&pk);
        let key = [chain.deploy(deployer, data_contract(&chunks[0])), chain.deploy(deployer, data_contract(&chunks[1]))];
        let mut check = |chain: &mut Chain, m: &[u8], sig: &[u8], ctx: &[u8]| -> bool {
            let r = chain.run(deployer, Some(verifier), 0, verify_call(&key, m, sig, ctx));
            assert!(r.ok, "verify reverted: {}", hex::encode(&r.output));
            gas.push(r.gas);
            r.output[31] == 1
        };
        for n in 0..3u8 {
            let msg = [n.wrapping_mul(37) ^ seed; 32];
            let sig = k.sign(CTX, &msg);
            assert!(check(&mut chain, &msg, &sig, CTX), "a valid signature (key {seed}, message {n})");
            assert!(!check(&mut chain, &[msg[0] ^ 1; 32], &sig, CTX), "another message");
            assert!(!check(&mut chain, &msg, &sig, b"cold-quantum/vault/v1"), "another context");
            for pos in [0usize, 31, 63, 64, 700, 3000, 4543, 4544, 4618, 4619, 4626] {
                for bit in [0x01u8, 0x80] {
                    let mut bad = sig.clone();
                    bad[pos] ^= bit;
                    assert_eq!(check(&mut chain, &msg, &bad, CTX), mldsa::verify(&pk, CTX, &msg, &bad), "flip {bit:#x} at {pos}");
                }
            }
        }
        // Wrong lengths are refused, not reverted.
        let sig = k.sign(CTX, &[1; 32]);
        assert!(!check(&mut chain, &[1; 32], &sig[..4626], CTX));
        let r = chain.run(deployer, Some(verifier), 0, verify_call(&[key[1], key[0]], &[1; 32], &sig, CTX));
        assert!(r.ok && r.output[31] == 0, "halves swapped");
    }
    gas.sort();
    println!("ML-DSA-87 verify (whole transaction): median {} gas, max {}", gas[gas.len() / 2], gas[gas.len() - 1]);
}
