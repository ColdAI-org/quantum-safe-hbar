//! Accounts, handles, the master seed, the 24-word recovery phrase and device
//! certificates.
//!
//! ```text
//! master seed (256 bits) ──HKDF──► root keys: Ed25519 + ML-DSA-87 + SLH-DSA-256s
//!        │                                  │
//!        │                                  └─ signs ─► device certificates
//!        └─ 24 words (BIP-39 wordlist)          (device signing key, envelope KEM
//!                                                key, Signal identity key)
//! ```

use crate::encoding::{Reader, Writer};
use crate::kem::{self, HybridKemPublicKey};
use crate::sig::{Context, DeviceVerifyingKey, RootSignature, RootSigningKey, RootVerifyingKey};
use crate::{CoreError, kdf, rand};
use zeroize::Zeroizing;

/// The account's 256-bit master secret. Whoever holds it owns the account.
pub struct MasterSeed(Zeroizing<[u8; 32]>);

impl MasterSeed {
    pub fn generate() -> Self {
        Self(Zeroizing::new(rand::array::<32>()))
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The 24-word recovery phrase (BIP-39 English wordlist, 256 bits of
    /// entropy plus an 8-bit checksum). Used as the master seed directly, not
    /// through BIP-39's password-based seed stretching.
    pub fn recovery_phrase(&self) -> String {
        let m = bip39::Mnemonic::from_entropy(self.0.as_ref()).expect("32 bytes is valid entropy");
        m.words().collect::<Vec<_>>().join(" ")
    }

    /// Parse a recovery phrase typed by the user. Case and extra whitespace are
    /// forgiven; the checksum catches most typos.
    pub fn from_phrase(phrase: &str) -> Result<Self, CoreError> {
        let normalized = phrase.split_whitespace().map(|w| w.to_lowercase()).collect::<Vec<_>>().join(" ");
        let m = bip39::Mnemonic::parse_normalized(&normalized).map_err(|_| CoreError::BadPhrase)?;
        if m.word_count() != 24 {
            return Err(CoreError::BadPhrase);
        }
        let entropy = Zeroizing::new(m.to_entropy());
        let seed: [u8; 32] = entropy.as_slice().try_into().map_err(|_| CoreError::BadPhrase)?;
        Ok(Self::from_bytes(seed))
    }

    pub fn root_key(&self) -> RootSigningKey {
        RootSigningKey::derive(&self.0)
    }

    /// Key for the optional encrypted contact list and backup files.
    pub fn backup_key(&self) -> Zeroizing<[u8; 32]> {
        kdf::derive::<32>(self.0.as_ref(), b"cq/v1/backup-key")
    }
}

/// Lower-case hex form of an account ID.
pub fn account_id_hex(id: &[u8; 32]) -> String {
    hex::encode(id)
}

// ---------------------------------------------------------------------------
// Handles
// ---------------------------------------------------------------------------

const RESERVED: &[&str] = &[
    "admin",
    "administrator",
    "support",
    "security",
    "coldai",
    "coldquantum",
    "cold_quantum",
    "help",
    "root",
    "system",
    "official",
    "staff",
    "moderator",
    "abuse",
    "legal",
    "billing",
];

/// Normalise and validate an @handle: 3 to 30 characters of `a-z`, `0-9` and
/// `_`, not starting with `_`, and not reserved. A leading `@` is accepted.
/// Upper-case input is folded; anything outside ASCII is rejected, which also
/// rules out look-alike Unicode characters.
pub fn normalize_handle(input: &str) -> Result<String, CoreError> {
    let h = input.trim().trim_start_matches('@').to_ascii_lowercase();
    if h.len() < 3 || h.len() > 30 {
        return Err(CoreError::Encoding("handle must be 3 to 30 characters"));
    }
    if !h.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_') {
        return Err(CoreError::Encoding("handle may use only a-z, 0-9 and _"));
    }
    if h.starts_with('_') || h.ends_with('_') || h.contains("__") {
        return Err(CoreError::Encoding("handle underscores must sit between characters"));
    }
    if RESERVED.contains(&h.as_str()) {
        return Err(CoreError::Encoding("handle is reserved"));
    }
    Ok(h)
}

// ---------------------------------------------------------------------------
// Device certificates
// ---------------------------------------------------------------------------

/// A root-signed statement that a device belongs to an account. It binds the
/// device's post-quantum signing key, its envelope KEM key and its Signal
/// identity key, so a server cannot substitute any of them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceCertificate {
    pub account_id: [u8; 32],
    pub device_id: u32,
    pub signing_key: DeviceVerifyingKey,
    pub envelope_key: HybridKemPublicKey,
    /// libsignal `IdentityKey` bytes (opaque here).
    pub signal_identity_key: Vec<u8>,
    pub created_at: u64,
    pub root_signature: RootSignature,
}

impl DeviceCertificate {
    fn body(
        account_id: &[u8; 32],
        device_id: u32,
        signing_key: &DeviceVerifyingKey,
        envelope_key: &HybridKemPublicKey,
        signal_identity_key: &[u8],
        created_at: u64,
    ) -> Vec<u8> {
        Writer::new()
            .u8(1)
            .bytes(account_id)
            .u32(device_id)
            .bytes(&signing_key.to_bytes())
            .bytes(&kem::encode_public(envelope_key))
            .bytes(signal_identity_key)
            .u64(created_at)
            .finish()
    }

    /// Issue a certificate for a device with the account root key.
    pub fn issue(
        root: &RootSigningKey,
        device_id: u32,
        signing_key: DeviceVerifyingKey,
        envelope_key: HybridKemPublicKey,
        signal_identity_key: Vec<u8>,
        created_at: u64,
    ) -> Self {
        let account_id = root.verifying_key().account_id();
        let body = Self::body(&account_id, device_id, &signing_key, &envelope_key, &signal_identity_key, created_at);
        let root_signature = root.sign(Context::DeviceCertificate, &body);
        Self { account_id, device_id, signing_key, envelope_key, signal_identity_key, created_at, root_signature }
    }

    /// Check that `root` is this account's root key and that it signed this
    /// certificate with all three signature schemes.
    pub fn verify(&self, root: &RootVerifyingKey) -> Result<(), CoreError> {
        if root.account_id() != self.account_id {
            return Err(CoreError::Certificate("root key does not match account"));
        }
        let body = Self::body(
            &self.account_id,
            self.device_id,
            &self.signing_key,
            &self.envelope_key,
            &self.signal_identity_key,
            self.created_at,
        );
        root.verify(Context::DeviceCertificate, &body, &self.root_signature)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new()
            .u8(1)
            .bytes(&self.account_id)
            .u32(self.device_id)
            .bytes(&self.signing_key.to_bytes())
            .bytes(&kem::encode_public(&self.envelope_key))
            .bytes(&self.signal_identity_key)
            .u64(self.created_at)
            .bytes(&self.root_signature.to_bytes())
            .finish()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, CoreError> {
        let mut r = Reader::new(b);
        if r.u8()? != 1 {
            return Err(CoreError::Encoding("certificate version"));
        }
        let account_id: [u8; 32] = r.bytes()?.try_into().map_err(|_| CoreError::Encoding("account id"))?;
        let device_id = r.u32()?;
        let signing_key = DeviceVerifyingKey::from_bytes(r.bytes()?)?;
        let envelope_key = kem::decode_public(r.bytes()?)?;
        let signal_identity_key = r.bytes()?.to_vec();
        let created_at = r.u64()?;
        let root_signature = RootSignature::from_bytes(r.bytes()?)?;
        r.expect_end()?;
        Ok(Self { account_id, device_id, signing_key, envelope_key, signal_identity_key, created_at, root_signature })
    }
}

/// Human-comparable safety code for a contact: 12 groups of 5 digits derived
/// from both parties' root keys (order-independent), like Signal's safety
/// numbers. Users compare it in person or by scanning a QR code.
pub fn safety_code(a: &RootVerifyingKey, b: &RootVerifyingKey) -> String {
    let (x, y) = {
        let (ka, kb) = (a.to_bytes(), b.to_bytes());
        if ka <= kb { (ka, kb) } else { (kb, ka) }
    };
    let digest = kdf::derive::<60>(&[x, y].concat(), b"cq/v1/safety-code");
    digest
        .chunks(5)
        .map(|c| {
            let v = c.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64);
            format!("{:05}", v % 100_000)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kem::HybridKemSecretKey;
    use crate::sig::DeviceSigningKey;

    #[test]
    fn phrase_round_trip_and_typos() {
        let seed = MasterSeed::generate();
        let phrase = seed.recovery_phrase();
        assert_eq!(phrase.split(' ').count(), 24);
        let back = MasterSeed::from_phrase(&format!("  {}  ", phrase.to_uppercase())).unwrap();
        assert_eq!(back.as_bytes(), seed.as_bytes());
        assert!(MasterSeed::from_phrase("abandon abandon").is_err());
        assert!(MasterSeed::from_phrase(&phrase.replacen(' ', " notaword ", 1)).is_err());
    }

    #[test]
    fn handles() {
        assert_eq!(normalize_handle("@Shayan_S").unwrap(), "shayan_s");
        assert!(normalize_handle("ab").is_err());
        assert!(normalize_handle("_bad").is_err());
        assert!(normalize_handle("bad__name").is_err());
        assert!(normalize_handle("admin").is_err());
        assert!(normalize_handle("шayan").is_err());
        assert!(normalize_handle("has space").is_err());
    }

    #[test]
    fn certificate_issue_verify_and_tamper() {
        let seed = MasterSeed::generate();
        let root = seed.root_key();
        let device = DeviceSigningKey::generate();
        let kem = HybridKemSecretKey::generate();
        let cert = DeviceCertificate::issue(&root, 1, device.verifying_key(), kem.public_key(), vec![5u8; 33], 1_700_000_000);
        let rvk = root.verifying_key();
        cert.verify(&rvk).unwrap();
        let parsed = DeviceCertificate::from_bytes(&cert.to_bytes()).unwrap();
        assert_eq!(parsed, cert);
        parsed.verify(&rvk).unwrap();

        // A server swapping the envelope key is caught.
        let mut evil = cert.clone();
        evil.envelope_key = HybridKemSecretKey::generate().public_key();
        assert!(evil.verify(&rvk).is_err());

        // Another account's root key is rejected.
        let other = MasterSeed::generate().root_key().verifying_key();
        assert!(cert.verify(&other).is_err());
    }

    #[test]
    fn safety_code_is_symmetric() {
        let a = MasterSeed::generate().root_key().verifying_key();
        let b = MasterSeed::generate().root_key().verifying_key();
        let c1 = safety_code(&a, &b);
        assert_eq!(c1, safety_code(&b, &a));
        assert_eq!(c1.split(' ').count(), 12);
    }
}
