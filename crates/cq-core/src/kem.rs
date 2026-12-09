//! Hybrid KEM for sealing to a device: X25519 + ML-KEM-1024, and optionally
//! HQC-256 as a third, code-based component.
//!
//! * **X25519** (classical) and **ML-KEM-1024** (FIPS 203, module lattices,
//!   NIST category 5) are always used. ML-KEM comes from Cryspen's libcrux,
//!   which is formally verified (hax and F*).
//! * **HQC-256** (error-correcting codes, NIST's chosen backup to ML-KEM, to
//!   be standardized as FIPS 207) joins when [`set_hqc`] turns it on. Every
//!   public key carries an HQC key, so the switch needs no re-keying. It is
//!   off by default until FIPS 207 is final.
//!
//! The shared secret is `HKDF(ss_mlkem || ss_x25519 [|| ss_hqc], info)` where
//! `info` binds the mode, the X25519 ciphertext and public key (as in X-Wing)
//! and hashes of the other ciphertexts. An attacker must break every
//! component used: lattices, codes (when on) and X25519.

use std::sync::atomic::{AtomicBool, Ordering};

use crate::encoding::{Reader, Writer};
use crate::{CoreError, kdf, rand};
use libcrux_ml_kem::mlkem1024;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const X25519_LEN: usize = 32;
pub const MLKEM1024_EK_LEN: usize = 1568;
pub const MLKEM1024_CT_LEN: usize = 1568;
pub const HQC256_EK_LEN: usize = hqc_kem::hqc256::PUBLIC_KEY_SIZE;
pub const HQC256_CT_LEN: usize = hqc_kem::hqc256::CIPHERTEXT_SIZE;
pub const PUBLIC_KEY_LEN: usize = X25519_LEN + MLKEM1024_EK_LEN + HQC256_EK_LEN;
/// Ciphertext without HQC: mode byte, X25519, ML-KEM-1024.
pub const CIPHERTEXT_LEN: usize = 1 + X25519_LEN + MLKEM1024_CT_LEN;
/// Ciphertext with HQC-256 as well.
pub const CIPHERTEXT_LEN_HQC: usize = CIPHERTEXT_LEN + HQC256_CT_LEN;

const MODE_PLAIN: u8 = 0;
const MODE_HQC: u8 = 1;
const COMBINER_LABEL: &[u8] = b"cq/v2/hybrid-kem/x25519+ml-kem-1024+hqc-256";

static HQC: AtomicBool = AtomicBool::new(false);

/// Turn the HQC-256 component on or off for new encapsulations on this
/// device. Decapsulation always accepts both forms.
pub fn set_hqc(enabled: bool) {
    HQC.store(enabled, Ordering::Relaxed);
}

pub fn hqc_enabled() -> bool {
    HQC.load(Ordering::Relaxed)
}

/// The length of the KEM ciphertext at the start of `b`, from its mode byte.
pub fn ciphertext_len(b: &[u8]) -> Option<usize> {
    match *b.first()? {
        MODE_PLAIN => Some(CIPHERTEXT_LEN),
        MODE_HQC => Some(CIPHERTEXT_LEN_HQC),
        _ => None,
    }
}

/// Public key: X25519, the ML-KEM-1024 and the HQC-256 encapsulation keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridKemPublicKey {
    pub x25519: [u8; X25519_LEN],
    pub mlkem1024: Vec<u8>,
    pub hqc256: Vec<u8>,
}

/// Secret key, kept as a 32-byte seed; the post-quantum keys are expanded
/// from it when needed and dropped right after.
pub struct HybridKemSecretKey {
    seed: Zeroizing<[u8; 32]>,
    x25519: x25519_dalek::StaticSecret,
    public: HybridKemPublicKey,
}

fn mlkem_seed(seed: &[u8; 32]) -> Zeroizing<[u8; 64]> {
    kdf::derive::<64>(seed, b"cq/v2/hybrid-kem/ml-kem-1024")
}

fn hqc_seed(seed: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    kdf::derive::<32>(seed, b"cq/v2/hybrid-kem/hqc-256")
}

fn sha256(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}

impl HybridKemPublicKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.x25519[..], &self.mlkem1024, &self.hqc256].concat()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, CoreError> {
        if b.len() != PUBLIC_KEY_LEN {
            return Err(CoreError::Encoding("hybrid KEM public key length"));
        }
        let x25519: [u8; X25519_LEN] = b[..X25519_LEN].try_into().expect("32 bytes");
        let mlkem1024 = b[X25519_LEN..X25519_LEN + MLKEM1024_EK_LEN].to_vec();
        let hqc256 = b[X25519_LEN + MLKEM1024_EK_LEN..].to_vec();
        // Validate the ML-KEM key now (FIPS 203 input checks) rather than at use.
        parse_ek(&mlkem1024)?;
        Ok(Self { x25519, mlkem1024, hqc256 })
    }

    /// Encapsulate to this key (with HQC when [`set_hqc`] turned it on):
    /// returns `(ciphertext, shared_secret)`.
    pub fn encapsulate(&self) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CoreError> {
        self.encapsulate_with(hqc_enabled())
    }

    pub fn encapsulate_with(&self, hqc: bool) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CoreError> {
        // X25519.
        let eph = x25519_dalek::StaticSecret::from(rand::array::<32>());
        let eph_pub = x25519_dalek::PublicKey::from(&eph);
        let ss_x = eph.diffie_hellman(&x25519_dalek::PublicKey::from(self.x25519));
        if !ss_x.was_contributory() {
            return Err(CoreError::Encoding("low-order X25519 key"));
        }
        // ML-KEM-1024.
        let ek = parse_ek(&self.mlkem1024)?;
        let (ct_m, ss_m) = mlkem1024::encapsulate(&ek, rand::array::<32>());
        let mut ct = Vec::with_capacity(if hqc { CIPHERTEXT_LEN_HQC } else { CIPHERTEXT_LEN });
        ct.push(if hqc { MODE_HQC } else { MODE_PLAIN });
        ct.extend_from_slice(eph_pub.as_bytes());
        ct.extend_from_slice(ct_m.as_slice());
        let mut ss_h = None;
        if hqc {
            let ek = hqc_kem::hqc256::EncapsulationKey::try_from(&self.hqc256[..])
                .map_err(|_| CoreError::Encoding("hqc key length"))?;
            let (ct_h, ss) = ek
                .encapsulate_deterministic(&rand::array::<32>(), &rand::array::<16>())
                .map_err(|_| CoreError::Encoding("hqc encapsulation"))?;
            ct.extend_from_slice(ct_h.as_ref());
            ss_h = Some(Zeroizing::new(ss.as_ref().to_vec()));
        }
        let ss = combine(&ct, &ss_m, ss_x.as_bytes(), ss_h.as_deref().map(|v| &v[..]), &self.x25519);
        Ok((ct, ss))
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        kdf::hash_parts(b"cq/v2/kem-key-fingerprint", &[&self.to_bytes()])
    }
}

fn parse_ek(bytes: &[u8]) -> Result<mlkem1024::MlKem1024PublicKey, CoreError> {
    let arr: [u8; MLKEM1024_EK_LEN] = bytes.try_into().map_err(|_| CoreError::Encoding("ml-kem key length"))?;
    let ek = mlkem1024::MlKem1024PublicKey::from(arr);
    if !mlkem1024::validate_public_key(&ek) {
        return Err(CoreError::Encoding("ml-kem key"));
    }
    Ok(ek)
}

/// `ct` is the whole ciphertext (mode byte first).
fn combine(ct: &[u8], ss_m: &[u8], ss_x: &[u8; 32], ss_h: Option<&[u8]>, pk_x: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    ikm.extend_from_slice(ss_m);
    ikm.extend_from_slice(ss_x);
    if let Some(h) = ss_h {
        ikm.extend_from_slice(h);
    }
    let ct_x = &ct[1..1 + X25519_LEN];
    let ct_m = &ct[1 + X25519_LEN..CIPHERTEXT_LEN];
    let ct_h = &ct[CIPHERTEXT_LEN..];
    let info =
        Writer::new().bytes(COMBINER_LABEL).u8(ct[0]).bytes(ct_x).bytes(pk_x).bytes(&sha256(ct_m)).bytes(&sha256(ct_h)).finish();
    kdf::derive::<32>(&ikm, &info)
}

impl HybridKemSecretKey {
    pub fn generate() -> Self {
        Self::from_seed(rand::array::<32>())
    }

    pub fn from_seed(seed: [u8; 32]) -> Self {
        let x_seed = kdf::derive::<32>(&seed, b"cq/v2/hybrid-kem/x25519");
        let x25519 = x25519_dalek::StaticSecret::from(*x_seed);
        let kp = mlkem1024::generate_key_pair(*mlkem_seed(&seed));
        let (hqc_ek, _) = hqc_kem::hqc256::generate_key_deterministic(&hqc_seed(&seed));
        let public = HybridKemPublicKey {
            x25519: x25519_dalek::PublicKey::from(&x25519).to_bytes(),
            mlkem1024: kp.public_key().as_slice().to_vec(),
            hqc256: hqc_ek.as_ref().to_vec(),
        };
        Self { seed: Zeroizing::new(seed), x25519, public }
    }

    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    pub fn public_key(&self) -> HybridKemPublicKey {
        self.public.clone()
    }

    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
        let mode = *ct.first().ok_or(CoreError::Decrypt)?;
        if Some(ct.len()) != ciphertext_len(ct) {
            return Err(CoreError::Encoding("hybrid KEM ciphertext length"));
        }
        let ct_x: [u8; 32] = ct[1..1 + X25519_LEN].try_into().expect("32 bytes");
        let ss_x = self.x25519.diffie_hellman(&x25519_dalek::PublicKey::from(ct_x));
        if !ss_x.was_contributory() {
            return Err(CoreError::Decrypt);
        }
        let ct_m: [u8; MLKEM1024_CT_LEN] = ct[1 + X25519_LEN..CIPHERTEXT_LEN].try_into().expect("ciphertext length");
        let ss_m = {
            let kp = mlkem1024::generate_key_pair(*mlkem_seed(&self.seed));
            Zeroizing::new(mlkem1024::decapsulate(kp.private_key(), &mlkem1024::MlKem1024Ciphertext::from(ct_m)))
        };
        let ss_h = if mode == MODE_HQC {
            let (_, dk) = hqc_kem::hqc256::generate_key_deterministic(&hqc_seed(&self.seed));
            let c = hqc_kem::hqc256::Ciphertext::try_from(&ct[CIPHERTEXT_LEN..]).map_err(|_| CoreError::Decrypt)?;
            Some(Zeroizing::new(dk.decapsulate(&c).as_ref().to_vec()))
        } else {
            None
        };
        Ok(combine(ct, &ss_m[..], ss_x.as_bytes(), ss_h.as_deref().map(|v| &v[..]), &self.public.x25519))
    }
}

/// Serialise a public key with a version byte for storage in records.
pub fn encode_public(pk: &HybridKemPublicKey) -> Vec<u8> {
    Writer::new().u8(2).bytes(&pk.to_bytes()).finish()
}

pub fn decode_public(b: &[u8]) -> Result<HybridKemPublicKey, CoreError> {
    let mut r = Reader::new(b);
    if r.u8()? != 2 {
        return Err(CoreError::Encoding("kem key version"));
    }
    let pk = HybridKemPublicKey::from_bytes(r.bytes()?)?;
    r.expect_end()?;
    Ok(pk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encapsulate_decapsulate_with_and_without_hqc() {
        let sk = HybridKemSecretKey::generate();
        let pk = sk.public_key();
        assert_eq!(pk.to_bytes().len(), PUBLIC_KEY_LEN);
        for (hqc, len) in [(false, CIPHERTEXT_LEN), (true, CIPHERTEXT_LEN_HQC)] {
            let (ct, ss1) = pk.encapsulate_with(hqc).unwrap();
            assert_eq!(ct.len(), len);
            assert_eq!(ciphertext_len(&ct), Some(len));
            assert_eq!(*sk.decapsulate(&ct).unwrap(), *ss1);
        }
    }

    #[test]
    fn wrong_key_or_tampering_gives_a_different_secret() {
        let sk = HybridKemSecretKey::generate();
        let other = HybridKemSecretKey::generate();
        for hqc in [false, true] {
            let (ct, ss) = sk.public_key().encapsulate_with(hqc).unwrap();
            assert_ne!(*other.decapsulate(&ct).unwrap(), *ss);
            for at in [1, 100, CIPHERTEXT_LEN - 1] {
                let mut bad = ct.clone();
                bad[at] ^= 1; // X25519, ML-KEM (implicit rejection)
                let r = sk.decapsulate(&bad);
                assert!(r.is_err() || *r.unwrap() != *ss, "byte {at}");
            }
            if hqc {
                let mut bad = ct.clone();
                bad[CIPHERTEXT_LEN + 50] ^= 1; // HQC
                assert_ne!(*sk.decapsulate(&bad).unwrap(), *ss);
                // Dropping the HQC part (a downgrade) changes the secret too.
                let mut cut = ct[..CIPHERTEXT_LEN].to_vec();
                cut[0] = MODE_PLAIN;
                assert_ne!(*sk.decapsulate(&cut).unwrap(), *ss);
            }
        }
    }

    #[test]
    fn deterministic_from_seed_and_roundtrip_encoding() {
        let seed = rand::array::<32>();
        let a = HybridKemSecretKey::from_seed(seed).public_key();
        let b = HybridKemSecretKey::from_seed(seed).public_key();
        assert_eq!(a, b);
        assert_eq!(decode_public(&encode_public(&a)).unwrap(), a);
    }
}
