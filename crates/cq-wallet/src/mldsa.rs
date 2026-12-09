//! ML-DSA-87 (FIPS 204, NIST security category 5) keys for the vault, the
//! expanded public key the on-chain verifier reads, and a reference
//! verifier that does exactly what `contracts/src/ColdMLDSA87.sol` does.
//!
//! Keys and signatures come from Cryspen's libcrux, large parts of which are
//! formally verified (hax and F*).
//!
//! Verifying on-chain needs the matrix Â and NTT(t1·2^d) rather than the
//! 2,592-byte public key; computing Â in the EVM would cost millions of gas
//! per signature. The wallet computes them once and registers the result
//! (47,168 bytes, in two SSTORE2 data contracts) with the vault. The vault's
//! wallet ID commits to both, so a wrong expansion can only ever lock its own
//! creator out.
//!
//! The expanded key: `tr ‖ NTT(t1·2^13)[0..8] ‖ Â[0][0] … Â[7][6]` (row by
//! row). Each polynomial is 256 coefficients in [0, q), 23 bits each, packed
//! most significant bit first: 736 bytes. Chunk 0 holds tr, the eight t̂
//! polynomials and Â's first 25 polynomials (24,352 bytes); chunk 1 the other
//! 31 (22,816 bytes). Both stay under the EVM's 24,576-byte code limit.

use libcrux_ml_dsa::ml_dsa_87 as mldsa;
use shake::{ExtendableOutput, Shake128, Shake256, Update, XofReader};
use zeroize::Zeroize;

pub const Q: u32 = 8_380_417;
const D: u32 = 13;
const K: usize = 8;
const L: usize = 7;
const TAU: usize = 60;
const BETA: u32 = 120;
const GAMMA1: u32 = 1 << 19;
const GAMMA2: u32 = (Q - 1) / 32;
const OMEGA: usize = 75;
const C_TILDE: usize = 64;
pub const PUBLIC_KEY_LEN: usize = 2592;
pub const SIGNATURE_LEN: usize = 4627;

/// One packed polynomial: 256 × 23 bits.
pub const POLY_BYTES: usize = 736;
/// Â polynomials in chunk 0.
pub const A_IN_CHUNK0: usize = 25;
pub const CHUNK0_LEN: usize = 64 + K * POLY_BYTES + A_IN_CHUNK0 * POLY_BYTES;
pub const CHUNK1_LEN: usize = (K * L - A_IN_CHUNK0) * POLY_BYTES;

/// The ML-DSA-87 half of a vault wallet.
pub struct MlDsaKey {
    sk: mldsa::MLDSA87SigningKey,
    vk: mldsa::MLDSA87VerificationKey,
}

impl MlDsaKey {
    /// FIPS 204 ML-DSA.KeyGen_internal(ξ).
    pub fn from_seed(xi: [u8; 32]) -> Self {
        let kp = mldsa::generate_key_pair(xi);
        Self { sk: kp.signing_key, vk: kp.verification_key }
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.vk.as_slice().to_vec()
    }

    /// Sign with a context string (FIPS 204 ML-DSA.Sign, hedged).
    pub fn sign(&self, ctx: &[u8], message: &[u8]) -> Vec<u8> {
        assert!(ctx.len() <= 255);
        loop {
            match mldsa::sign(&self.sk, message, ctx, cq_core::rand::array::<32>()) {
                Ok(sig) => return sig.as_slice().to_vec(),
                Err(libcrux_ml_dsa::SigningError::RejectionSamplingError) => continue,
                Err(e) => panic!("ML-DSA signing failed: {e:?}"),
            }
        }
    }
}

impl Drop for MlDsaKey {
    fn drop(&mut self) {
        self.sk.as_ref_mut().zeroize();
    }
}

/// FIPS 204 verification against the wire public key (libcrux).
pub fn verify(public_key: &[u8], ctx: &[u8], message: &[u8], sig: &[u8]) -> bool {
    let (Ok(vk), Ok(sig)) = (<[u8; PUBLIC_KEY_LEN]>::try_from(public_key), <[u8; SIGNATURE_LEN]>::try_from(sig)) else {
        return false;
    };
    mldsa::verify(&mldsa::MLDSA87VerificationKey::new(vk), message, ctx, &mldsa::MLDSA87Signature::new(sig)).is_ok()
}

// -- arithmetic ---------------------------------------------------------------------

type Poly = [u32; 256];

fn pow_mod(mut b: u64, mut e: u64) -> u64 {
    let mut r = 1u64;
    b %= Q as u64;
    while e > 0 {
        if e & 1 == 1 {
            r = r * b % Q as u64;
        }
        b = b * b % Q as u64;
        e >>= 1;
    }
    r
}

/// ζ^brv8(m) (ζ = 1753, a primitive 512th root of unity mod q).
pub fn zetas() -> [u32; 256] {
    let mut z = [0u32; 256];
    for (m, v) in z.iter_mut().enumerate() {
        *v = pow_mod(1753, (m as u8).reverse_bits() as u64) as u32;
    }
    z
}

/// FIPS 204 Algorithm 41 (NTT); coefficients in [0, q).
fn ntt(w: &mut Poly, zetas: &[u32; 256]) {
    let q = Q as u64;
    let mut m = 0usize;
    let mut len = 128usize;
    while len >= 1 {
        let mut start = 0usize;
        while start < 256 {
            m += 1;
            let z = zetas[m] as u64;
            for j in start..start + len {
                let t = z * w[j + len] as u64 % q;
                w[j + len] = ((w[j] as u64 + q - t) % q) as u32;
                w[j] = ((w[j] as u64 + t) % q) as u32;
            }
            start += 2 * len;
        }
        len /= 2;
    }
}

/// FIPS 204 Algorithm 42 (NTT⁻¹).
fn ntt_inverse(w: &mut Poly, zetas: &[u32; 256]) {
    let q = Q as u64;
    let mut m = 256usize;
    let mut len = 1usize;
    while len < 256 {
        let mut start = 0usize;
        while start < 256 {
            m -= 1;
            let z = q - zetas[m] as u64;
            for j in start..start + len {
                let t = w[j] as u64;
                let u = w[j + len] as u64;
                w[j] = ((t + u) % q) as u32;
                w[j + len] = (z * ((t + q - u) % q) % q) as u32;
            }
            start += 2 * len;
        }
        len *= 2;
    }
    for c in w.iter_mut() {
        *c = (*c as u64 * 8_347_681 % q) as u32;
    }
}

/// FIPS 204 Algorithm 30 (RejNTTPoly): a uniform polynomial in NTT form.
fn rej_ntt_poly(rho: &[u8], s: u8, r: u8) -> Poly {
    let mut xof = Shake128::default();
    xof.update(rho);
    xof.update(&[s, r]);
    let mut reader = xof.finalize_xof();
    let mut out = [0u32; 256];
    let mut j = 0;
    let mut b = [0u8; 3];
    while j < 256 {
        reader.read(&mut b);
        let z = u32::from(b[0]) | (u32::from(b[1]) << 8) | (u32::from(b[2] & 0x7f) << 16);
        if z < Q {
            out[j] = z;
            j += 1;
        }
    }
    out
}

/// t1 (10-bit coefficients, little-endian bit order) from the public key.
fn unpack_t1(pk: &[u8]) -> [Poly; K] {
    let mut t1 = [[0u32; 256]; K];
    for (i, poly) in t1.iter_mut().enumerate() {
        let bytes = &pk[32 + i * 320..32 + (i + 1) * 320];
        for (g, chunk) in bytes.chunks(5).enumerate() {
            let v = chunk.iter().enumerate().fold(0u64, |acc, (k, &x)| acc | (u64::from(x) << (8 * k)));
            for c in 0..4 {
                poly[g * 4 + c] = ((v >> (10 * c)) & 0x3ff) as u32;
            }
        }
    }
    t1
}

fn shake256(parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    for p in parts {
        h.update(p);
    }
    h.finalize_xof().read(out);
}

// -- the expanded key -----------------------------------------------------------------

/// 256 coefficients of 23 bits, most significant bit first.
fn pack23(poly: &Poly) -> [u8; POLY_BYTES] {
    let mut out = [0u8; POLY_BYTES];
    let mut acc = 0u64;
    let mut bits = 0u32;
    let mut o = 0;
    for &c in poly {
        acc = (acc << 23) | u64::from(c);
        bits += 23;
        while bits >= 8 {
            bits -= 8;
            out[o] = (acc >> bits) as u8;
            o += 1;
        }
        acc &= (1u64 << bits) - 1;
    }
    debug_assert_eq!((o, bits), (POLY_BYTES, 0));
    out
}

fn unpack23(bytes: &[u8]) -> Poly {
    let mut p = [0u32; 256];
    for (n, c) in p.iter_mut().enumerate() {
        let bit = 23 * n;
        let mut v = 0u64;
        for b in 0..4 {
            v = (v << 8) | u64::from(*bytes.get(bit / 8 + b).unwrap_or(&0));
        }
        *c = ((v >> (32 - 23 - (bit % 8))) & 0x7f_ffff) as u32;
    }
    p
}

/// The two SSTORE2 chunks of the expanded key for `public_key`.
pub fn expanded_key(public_key: &[u8]) -> [Vec<u8>; 2] {
    assert_eq!(public_key.len(), PUBLIC_KEY_LEN);
    let z = zetas();
    let rho = &public_key[..32];
    let mut tr = [0u8; 64];
    shake256(&[public_key], &mut tr);
    let mut data = Vec::with_capacity(CHUNK0_LEN + CHUNK1_LEN);
    data.extend_from_slice(&tr);
    for mut t in unpack_t1(public_key) {
        for c in t.iter_mut() {
            *c <<= D;
        }
        ntt(&mut t, &z);
        data.extend_from_slice(&pack23(&t));
    }
    for i in 0..K {
        for j in 0..L {
            data.extend_from_slice(&pack23(&rej_ntt_poly(rho, j as u8, i as u8)));
        }
    }
    let chunk1 = data.split_off(CHUNK0_LEN);
    [data, chunk1]
}

// -- the verifier, as the contract runs it ----------------------------------------------

/// FIPS 204 Algorithm 21 (HintBitUnpack): one 256-bit mask per polynomial.
fn unpack_hint(y: &[u8]) -> Option<[[bool; 256]; K]> {
    let mut h = [[false; 256]; K];
    let mut index = 0usize;
    for (i, hi) in h.iter_mut().enumerate() {
        let limit = y[OMEGA + i] as usize;
        if limit < index || limit > OMEGA {
            return None;
        }
        let first = index;
        while index < limit {
            if index > first && y[index - 1] >= y[index] {
                return None;
            }
            hi[y[index] as usize] = true;
            index += 1;
        }
    }
    y[index..OMEGA].iter().all(|&b| b == 0).then_some(h)
}

/// FIPS 204 Algorithm 29 (SampleInBall) with τ = 60 and ρ = c̃ (64 bytes).
fn sample_in_ball(c_tilde: &[u8]) -> Poly {
    let mut h = Shake256::default();
    h.update(c_tilde);
    let mut r = h.finalize_xof();
    let mut s = [0u8; 8];
    r.read(&mut s);
    let signs = u64::from_le_bytes(s);
    let mut c = [0u32; 256];
    for (k, i) in (256 - TAU..256).enumerate() {
        let mut j = [0u8; 1];
        loop {
            r.read(&mut j);
            if j[0] as usize <= i {
                break;
            }
        }
        let j = j[0] as usize;
        c[i] = c[j];
        c[j] = if (signs >> k) & 1 == 1 { Q - 1 } else { 1 };
    }
    c
}

/// FIPS 204 UseHint for γ2 = (q−1)/32.
pub fn use_hint(r: u32, h: bool) -> u32 {
    let r0p = r % (2 * GAMMA2);
    let mut r1 = r / (2 * GAMMA2) + u32::from(r0p > GAMMA2);
    let mut positive = r0p != 0 && r0p <= GAMMA2;
    if r1 == 16 {
        r1 = 0;
        positive = false;
    }
    match (h, positive) {
        (false, _) => r1,
        (true, true) => (r1 + 1) & 15,
        (true, false) => (r1 + 15) & 15,
    }
}

/// ML-DSA.Verify with context against the expanded key (both chunks).
pub fn verify_expanded(chunks: &[Vec<u8>; 2], ctx: &[u8], message: &[u8], sig: &[u8]) -> bool {
    if sig.len() != SIGNATURE_LEN || ctx.len() > 255 || chunks[0].len() != CHUNK0_LEN || chunks[1].len() != CHUNK1_LEN {
        return false;
    }
    let poly = |p: usize| -> Poly {
        if p < 8 {
            unpack23(&chunks[0][64 + p * POLY_BYTES..])
        } else if p - 8 < A_IN_CHUNK0 {
            unpack23(&chunks[0][64 + 8 * POLY_BYTES + (p - 8) * POLY_BYTES..])
        } else {
            unpack23(&chunks[1][(p - 8 - A_IN_CHUNK0) * POLY_BYTES..])
        }
    };
    let (c_tilde, rest) = sig.split_at(C_TILDE);
    let (z_bytes, h_bytes) = rest.split_at(L * 640);
    let Some(h) = unpack_hint(h_bytes) else { return false };

    // z: 20-bit fields f, z = γ1 − f; ‖z‖∞ < γ1 − β
    let z_ = zetas();
    let mut z = [[0u32; 256]; L];
    for (j, zj) in z.iter_mut().enumerate() {
        for g in 0..128 {
            let b = &z_bytes[j * 640 + g * 5..j * 640 + g * 5 + 5];
            let v = b.iter().rev().fold(0u64, |acc, &x| (acc << 8) | u64::from(x));
            for (k, f) in [(v & 0xfffff) as u32, (v >> 20) as u32].into_iter().enumerate() {
                if f <= BETA || f >= 2 * GAMMA1 - BETA {
                    return false;
                }
                zj[2 * g + k] = (GAMMA1 + Q - f) % Q;
            }
        }
        ntt(zj, &z_);
    }

    let mut mu = [0u8; 64];
    shake256(&[&chunks[0][..64], &[0, ctx.len() as u8], ctx, message], &mut mu);
    let mut c = sample_in_ball(c_tilde);
    ntt(&mut c, &z_);

    let mut w1 = Vec::with_capacity(K * 128);
    for (i, hi) in h.iter().enumerate() {
        let t = poly(i);
        let mut acc = [0u32; 256];
        for (n, a) in acc.iter_mut().enumerate() {
            let mut s = 0u64;
            for (j, zj) in z.iter().enumerate() {
                s += u64::from(poly(8 + i * L + j)[n]) * u64::from(zj[n]);
            }
            let q = Q as u64;
            *a = ((s + q * q - u64::from(c[n]) * u64::from(t[n])) % q) as u32;
        }
        ntt_inverse(&mut acc, &z_);
        for pair in acc.chunks(2).enumerate() {
            let (n, v) = pair;
            let lo = use_hint(v[0], hi[2 * n]);
            let up = use_hint(v[1], hi[2 * n + 1]);
            w1.push((lo | (up << 4)) as u8);
        }
    }
    let mut c2 = [0u8; C_TILDE];
    shake256(&[&mu, &w1], &mut c2);
    c2 == c_tilde
}

#[cfg(test)]
mod tests {
    use super::*;

    const CTX: &[u8] = b"cold-quantum/vault/v2";

    #[test]
    fn signs_and_verifies_with_context() {
        let k = MlDsaKey::from_seed([7u8; 32]);
        let pk = k.public_key();
        assert_eq!(pk.len(), PUBLIC_KEY_LEN);
        let sig = k.sign(CTX, b"digest");
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert!(verify(&pk, CTX, b"digest", &sig));
        assert!(!verify(&pk, b"other", b"digest", &sig));
        assert!(!verify(&pk, CTX, b"digest!", &sig));
    }

    #[test]
    fn ntt_round_trips_and_matches_the_slow_definition() {
        let z = zetas();
        let mut a = [0u32; 256];
        for (i, c) in a.iter_mut().enumerate() {
            *c = (i as u32 * 7919 + 13) % Q;
        }
        let orig = a;
        ntt(&mut a, &z);
        // FIPS 204 §7.5: NTT(a)[j] = a(ζ^(2·brv8(j)+1)).
        for j in [0usize, 1, 100, 255] {
            let root = pow_mod(1753, 2 * u64::from((j as u8).reverse_bits()) + 1);
            let eval = orig.iter().rev().fold(0u64, |acc, &c| (acc * root + u64::from(c)) % Q as u64);
            assert_eq!(u64::from(a[j]), eval, "index {j}");
        }
        ntt_inverse(&mut a, &z);
        assert_eq!(a, orig);
    }

    #[test]
    fn packing_round_trips() {
        let mut p = [0u32; 256];
        for (i, c) in p.iter_mut().enumerate() {
            *c = (i as u32 * 32_771 + 5) % Q;
        }
        p[255] = Q - 1;
        assert_eq!(unpack23(&pack23(&p)), p);
    }

    #[test]
    fn use_hint_matches_fips_204_decompose() {
        // Decompose and UseHint straight from FIPS 204 (Algorithms 36 and 40).
        let slow = |r: u32, h: bool| -> u32 {
            let a = 2 * GAMMA2 as i64;
            let rp = r as i64;
            let mut r0 = rp.rem_euclid(a);
            if r0 > a / 2 {
                r0 -= a;
            }
            let (r1, r0) = if rp - r0 == Q as i64 - 1 { (0, r0 - 1) } else { ((rp - r0) / a, r0) };
            match (h, r0 > 0) {
                (false, _) => r1 as u32,
                (true, true) => ((r1 + 1).rem_euclid(16)) as u32,
                (true, false) => ((r1 - 1).rem_euclid(16)) as u32,
            }
        };
        for r in (0..Q).step_by(97).chain([0, 1, GAMMA2, GAMMA2 + 1, 2 * GAMMA2, Q - GAMMA2 - 1, Q - GAMMA2, Q - 2, Q - 1]) {
            for h in [false, true] {
                assert_eq!(use_hint(r, h), slow(r, h), "r = {r}, h = {h}");
            }
        }
    }

    #[test]
    fn the_contracts_algorithm_accepts_exactly_the_valid_signatures() {
        for seed in 0..6u8 {
            let k = MlDsaKey::from_seed([seed; 32]);
            let pk = k.public_key();
            let chunks = expanded_key(&pk);
            assert_eq!((chunks[0].len(), chunks[1].len()), (CHUNK0_LEN, CHUNK1_LEN));
            for m in 0..4u8 {
                let msg = [m; 32];
                let sig = k.sign(CTX, &msg);
                assert!(verify(&pk, CTX, &msg, &sig));
                assert!(verify_expanded(&chunks, CTX, &msg, &sig), "seed {seed}, message {m}");
                assert!(!verify_expanded(&chunks, CTX, &[m ^ 1; 32], &sig));
                assert!(!verify_expanded(&chunks, b"cold-quantum/vault/v1", &msg, &sig));
                for pos in [0, 63, 64, 2000, 4543, 4544, 4600, 4626] {
                    let mut bad = sig.clone();
                    bad[pos] ^= 0x10;
                    assert_eq!(verify_expanded(&chunks, CTX, &msg, &bad), verify(&pk, CTX, &msg, &bad), "flip at {pos}");
                }
            }
            let other = expanded_key(&MlDsaKey::from_seed([seed ^ 0x80; 32]).public_key());
            assert!(!verify_expanded(&other, CTX, &[0; 32], &k.sign(CTX, &[0; 32])));
        }
    }
}
