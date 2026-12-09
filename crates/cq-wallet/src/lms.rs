//! LMS hash-based signatures (RFC 8554): LMS_SHA256_M32_H10 with
//! LMOTS_SHA256_N32_W4. Security rests only on SHA-256, a different kind of
//! mathematics from ML-DSA's lattices.
//!
//! LMS is *stateful*: each of the 1,024 one-time keys must sign once only.
//! The vault contract enforces this: it accepts one-time key `q` only as the
//! wallet's next operation, so a phone restored from a backup cannot sign
//! twice with the same key. Read the next index from the vault before
//! signing.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const LMS_SHA256_M32_H10: u32 = 6;
pub const LMOTS_SHA256_N32_W4: u32 = 3;
pub const H: usize = 10;
pub const LEAVES: u32 = 1 << H;
/// Winternitz chains for n = 32, w = 4.
pub const P: usize = 67;
pub const SIG_LEN: usize = 4 + (4 + 32 + P * 32) + 4 + H * 32;

const D_PBLC: [u8; 2] = [0x80, 0x80];
const D_MESG: [u8; 2] = [0x81, 0x81];
const D_LEAF: [u8; 2] = [0x82, 0x82];
const D_INTR: [u8; 2] = [0x83, 0x83];

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

/// The i-th 4-bit digit, high nibble first.
fn digit(bytes: &[u8], i: usize) -> u8 {
    (bytes[i / 2] >> (4 * (1 - (i % 2)))) & 0x0f
}

/// Message digits followed by three checksum digits (p = 67).
fn digits(q_hash: &[u8; 32]) -> [u8; P] {
    let mut out = [0u8; P];
    let mut sum: u16 = 0;
    for (i, o) in out.iter_mut().enumerate().take(64) {
        *o = digit(q_hash, i);
        sum += 15 - *o as u16;
    }
    let cksm = (sum << 4).to_be_bytes();
    for i in 0..3 {
        out[64 + i] = digit(&cksm, i);
    }
    out
}

/// Hash `x` along chain `i` of one-time key `q`, from step `from` to `to`.
fn chain(id: &[u8; 16], q: u32, i: u16, x: [u8; 32], from: u8, to: u8) -> [u8; 32] {
    let mut tmp = x;
    for j in from..to {
        tmp = h(&[id, &q.to_be_bytes(), &i.to_be_bytes(), &[j], &tmp]);
    }
    tmp
}

/// A public LMS key: identifier and Merkle root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublicKey {
    pub id: [u8; 16],
    pub root: [u8; 32],
}

/// The private side: a seed, the identifier, and the Merkle tree (public
/// data, kept so signing does not recompute 1,024 one-time keys).
pub struct Signer {
    seed: Zeroizing<[u8; 32]>,
    id: [u8; 16],
    /// Nodes 1..2^(H+1), node r has children 2r and 2r+1; leaves at 2^H + q.
    tree: Vec<[u8; 32]>,
}

impl Signer {
    /// Derive the whole key from a 32-byte seed and 16-byte identifier
    /// (RFC 8554, Appendix A). About a million SHA-256 calls.
    pub fn new(seed: [u8; 32], id: [u8; 16]) -> Self {
        let mut tree = vec![[0u8; 32]; 2 * LEAVES as usize];
        for q in 0..LEAVES {
            let k = Self::ots_public(&seed, &id, q);
            let r = LEAVES + q;
            tree[r as usize] = h(&[&id, &r.to_be_bytes(), &D_LEAF, &k]);
        }
        for r in (1..LEAVES).rev() {
            let (l, rr) = (tree[2 * r as usize], tree[2 * r as usize + 1]);
            tree[r as usize] = h(&[&id, &r.to_be_bytes(), &D_INTR, &l, &rr]);
        }
        Self { seed: Zeroizing::new(seed), id, tree }
    }

    fn secret(seed: &[u8; 32], id: &[u8; 16], q: u32, i: u16) -> [u8; 32] {
        h(&[id, &q.to_be_bytes(), &i.to_be_bytes(), &[0xff], seed])
    }

    fn ots_public(seed: &[u8; 32], id: &[u8; 16], q: u32) -> [u8; 32] {
        let mut d = Sha256::new();
        d.update(id);
        d.update(q.to_be_bytes());
        d.update(D_PBLC);
        for i in 0..P as u16 {
            d.update(chain(id, q, i, Self::secret(seed, id, q, i), 0, 15));
        }
        d.finalize().into()
    }

    pub fn public_key(&self) -> PublicKey {
        PublicKey { id: self.id, root: self.tree[1] }
    }

    /// Sign `message` with one-time key `q`. The caller must make sure `q`
    /// was never used before (the vault refuses anything but its next key).
    pub fn sign(&self, q: u32, message: &[u8]) -> Vec<u8> {
        assert!(q < LEAVES, "one-time keys used up");
        // Deterministic randomizer C: the same (q, message) gives the same
        // signature, so a retried transaction never leaks a second one.
        let c = h(&[b"cq/v1/lms/c", self.seed.as_ref(), &q.to_be_bytes(), message]);
        let q_hash = h(&[&self.id, &q.to_be_bytes(), &D_MESG, &c, message]);
        let a = digits(&q_hash);
        let mut sig = Vec::with_capacity(SIG_LEN);
        sig.extend_from_slice(&q.to_be_bytes());
        sig.extend_from_slice(&LMOTS_SHA256_N32_W4.to_be_bytes());
        sig.extend_from_slice(&c);
        for (i, steps) in a.iter().enumerate() {
            let x = Self::secret(&self.seed, &self.id, q, i as u16);
            sig.extend_from_slice(&chain(&self.id, q, i as u16, x, 0, *steps));
        }
        sig.extend_from_slice(&LMS_SHA256_M32_H10.to_be_bytes());
        let mut r = LEAVES + q;
        while r > 1 {
            sig.extend_from_slice(&self.tree[(r ^ 1) as usize]);
            r >>= 1;
        }
        debug_assert_eq!(sig.len(), SIG_LEN);
        sig
    }
}

/// Verify an LMS signature (RFC 8554, Algorithm 6). Mirrors `LMS.sol`.
pub fn verify(pk: &PublicKey, message: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SIG_LEN {
        return false;
    }
    let be32 = |b: &[u8]| u32::from_be_bytes(b.try_into().expect("4 bytes"));
    let q = be32(&sig[0..4]);
    let lms_at = 8 + 32 + P * 32;
    if be32(&sig[4..8]) != LMOTS_SHA256_N32_W4 || be32(&sig[lms_at..lms_at + 4]) != LMS_SHA256_M32_H10 || q >= LEAVES {
        return false;
    }
    let c: [u8; 32] = sig[8..40].try_into().expect("32 bytes");
    let q_hash = h(&[&pk.id, &q.to_be_bytes(), &D_MESG, &c, message]);
    let a = digits(&q_hash);
    let mut d = Sha256::new();
    d.update(pk.id);
    d.update(q.to_be_bytes());
    d.update(D_PBLC);
    for i in 0..P {
        let y: [u8; 32] = sig[40 + i * 32..72 + i * 32].try_into().expect("32 bytes");
        d.update(chain(&pk.id, q, i as u16, y, a[i], 15));
    }
    let kc: [u8; 32] = d.finalize().into();
    let mut node = LEAVES + q;
    let mut tmp = h(&[&pk.id, &node.to_be_bytes(), &D_LEAF, &kc]);
    let path = &sig[lms_at + 4..];
    for i in 0..H {
        let sib = &path[i * 32..i * 32 + 32];
        let parent = (node >> 1).to_be_bytes();
        tmp = if node & 1 == 1 { h(&[&pk.id, &parent, &D_INTR, sib, &tmp]) } else { h(&[&pk.id, &parent, &D_INTR, &tmp, sib]) };
        node >>= 1;
    }
    tmp == pk.root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies_and_rejects_tampering() {
        let s = Signer::new([7u8; 32], [9u8; 16]);
        let pk = s.public_key();
        let msg = b"0123456789abcdef0123456789abcdef";
        for q in [0u32, 1, 2, 511, 1023] {
            let sig = s.sign(q, msg);
            assert_eq!(sig.len(), SIG_LEN);
            assert!(verify(&pk, msg, &sig), "q = {q}");
            assert!(!verify(&pk, b"another message, 32 bytes long!!", &sig));
            let mut bad = sig.clone();
            bad[100] ^= 1;
            assert!(!verify(&pk, msg, &bad));
            // Claiming another one-time key breaks the path.
            let mut other = sig.clone();
            other[0..4].copy_from_slice(&((q + 1) % LEAVES).to_be_bytes());
            assert!(!verify(&pk, msg, &other));
        }
        assert!(!verify(&Signer::new([8u8; 32], [9u8; 16]).public_key(), msg, &s.sign(0, msg)));
    }

    #[test]
    fn signatures_are_deterministic() {
        let s = Signer::new([1u8; 32], [2u8; 16]);
        assert_eq!(s.sign(3, b"m"), s.sign(3, b"m"));
    }
}
