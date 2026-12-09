//! Post-quantum sealed envelopes.
//!
//! An envelope hides everything about a message from the server except the
//! recipient mailbox it is dropped into: the sender's identity, the handshake
//! authentication and the Signal-protocol ciphertext all travel inside.
//!
//! Layout: `version (1) || hybrid-KEM ciphertext || XChaCha20-Poly1305 box`. The
//! KEM ciphertext is X25519 + ML-KEM-1024 (1,601 bytes), plus HQC-256 (14,421
//! more) when that is switched on; its first byte says which.
//! The plaintext is padded to a size bucket before sealing.

use crate::kem::{self, HybridKemPublicKey, HybridKemSecretKey};
use crate::{CoreError, aead, kdf, padding};

const VERSION: u8 = 2;
const KEY_LABEL: &[u8] = b"cq/v1/envelope/key";

fn aad(recipient_fingerprint: &[u8; 32], context: &[u8]) -> Vec<u8> {
    crate::encoding::Writer::new().bytes(b"cq/v1/envelope").bytes(recipient_fingerprint).bytes(context).finish()
}

/// Seal `plaintext` for the holder of `recipient`'s secret key. `context` is
/// bound as associated data (for example the recipient mailbox ID).
pub fn seal(recipient: &HybridKemPublicKey, context: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CoreError> {
    seal_with(recipient, context, plaintext, kem::hqc_enabled())
}

/// [`seal`], choosing whether HQC-256 joins the KEM.
pub fn seal_with(recipient: &HybridKemPublicKey, context: &[u8], plaintext: &[u8], hqc: bool) -> Result<Vec<u8>, CoreError> {
    let (kem_ct, ss) = recipient.encapsulate_with(hqc)?;
    let key = kdf::derive::<32>(ss.as_ref(), KEY_LABEL);
    let boxed = aead::seal(&key, &aad(&recipient.fingerprint(), context), &padding::pad(plaintext));
    let mut out = Vec::with_capacity(1 + kem_ct.len() + boxed.len());
    out.push(VERSION);
    out.extend_from_slice(&kem_ct);
    out.extend_from_slice(&boxed);
    Ok(out)
}

/// Open an envelope sealed to `recipient`.
pub fn open(recipient: &HybridKemSecretKey, context: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CoreError> {
    if sealed.len() < 2 {
        return Err(CoreError::Decrypt);
    }
    if sealed[0] != VERSION {
        return Err(CoreError::Version(sealed[0] as u32));
    }
    let kem_len = kem::ciphertext_len(&sealed[1..]).ok_or(CoreError::Decrypt)?;
    if sealed.len() < 1 + kem_len + aead::NONCE_LEN + aead::TAG_LEN {
        return Err(CoreError::Decrypt);
    }
    let kem_ct = &sealed[1..1 + kem_len];
    let boxed = &sealed[1 + kem_len..];
    let ss = recipient.decapsulate(kem_ct)?;
    let key = kdf::derive::<32>(ss.as_ref(), KEY_LABEL);
    let fp = recipient.public_key().fingerprint();
    let padded = aead::open(&key, &aad(&fp, context), boxed)?;
    Ok(padding::unpad(&padded)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_with_and_without_the_hqc_layer() {
        let sk = HybridKemSecretKey::generate();
        let with = seal_with(&sk.public_key(), b"m", b"hello", true).unwrap();
        let without = seal_with(&sk.public_key(), b"m", b"hello", false).unwrap();
        assert!(with.len() > without.len() + 14_000);
        assert_eq!(open(&sk, b"m", &with).unwrap(), b"hello");
        assert_eq!(open(&sk, b"m", &without).unwrap(), b"hello");
    }

    #[test]
    fn seal_open_and_bind_context() {
        let sk = HybridKemSecretKey::generate();
        let pk = sk.public_key();
        let env = seal(&pk, b"mailbox-1", b"secret sender + message").unwrap();
        assert_eq!(open(&sk, b"mailbox-1", &env).unwrap(), b"secret sender + message");
        assert!(open(&sk, b"mailbox-2", &env).is_err());
        let other = HybridKemSecretKey::generate();
        assert!(open(&other, b"mailbox-1", &env).is_err());
        // Length is a padded bucket, not the message length.
        let short = seal_with(&pk, b"m", b"hi", false).unwrap();
        let longer = seal_with(&pk, b"m", &[7u8; 200], false).unwrap();
        assert_eq!(short.len(), longer.len());
    }
}
