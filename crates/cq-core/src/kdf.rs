//! Key derivation: HKDF-SHA512 for keys, Argon2id for passphrases.

use crate::CoreError;
use hkdf::Hkdf;
use sha2::Sha512;
use zeroize::Zeroizing;

/// Salt used for all HKDF derivations in protocol version 1.
const HKDF_SALT: &[u8] = b"cold-quantum/v1/hkdf-salt";

/// HKDF-SHA512 with an explicit label, writing into `out`.
pub fn hkdf_into(ikm: &[u8], label: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha512>::new(Some(HKDF_SALT), ikm);
    hk.expand(label, out).expect("HKDF output length is always within limits here");
}

/// HKDF-SHA512 returning a fixed-size, zeroize-on-drop array.
pub fn derive<const N: usize>(ikm: &[u8], label: &[u8]) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0u8; N]);
    hkdf_into(ikm, label, out.as_mut());
    out
}

/// Argon2id cost parameters, stored alongside anything they protect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Argon2Params {
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Number of passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl Argon2Params {
    /// Default for recovery-key files: 128 MiB, 3 passes. Takes roughly a second
    /// on a recent phone and makes offline guessing expensive.
    pub const RECOVERY: Argon2Params = Argon2Params { m_kib: 128 * 1024, t: 3, p: 1 };
    /// Cheap parameters for tests only.
    pub const TESTING: Argon2Params = Argon2Params { m_kib: 64, t: 1, p: 1 };

    /// Reject parameter sets that are too weak to be trusted when importing.
    pub fn is_acceptable(&self, allow_testing: bool) -> bool {
        if allow_testing {
            return self.m_kib >= 8 && self.t >= 1 && self.p >= 1;
        }
        self.m_kib >= 64 * 1024 && self.t >= 2 && self.p >= 1 && self.m_kib <= 4 * 1024 * 1024
    }
}

/// Stretch a passphrase into a 32-byte key with Argon2id.
pub fn argon2id(passphrase: &[u8], salt: &[u8], params: Argon2Params) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    use argon2::{Algorithm, Argon2, Params, Version};
    let p = Params::new(params.m_kib, params.t, params.p, Some(32)).map_err(|_| CoreError::Kdf)?;
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; 32]);
    a.hash_password_into(passphrase, salt, out.as_mut()).map_err(|_| CoreError::Kdf)?;
    Ok(out)
}

/// SHA-256 of the concatenation of `parts`, each prefixed by its length so
/// that different splits can never collide.
pub fn hash_parts(domain: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain);
    for p in parts {
        h.update((p.len() as u32).to_be_bytes());
        h.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    out
}
