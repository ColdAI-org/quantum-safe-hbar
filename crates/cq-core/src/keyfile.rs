//! The `.coldkey` recovery file.
//!
//! A JSON document that holds the master seed encrypted with
//! XChaCha20-Poly1305 under a key stretched from a passphrase with Argon2id.
//! Both are symmetric constructions with 256-bit keys, so the file stays safe
//! against quantum attackers as long as the passphrase is strong. It is meant
//! for cloud storage (iCloud Drive, Google Drive, ...) and cold USB drives.
//! The raw 24 words never go into it unencrypted.

use crate::encoding::{Writer, b64, unb64};
use crate::identity::{MasterSeed, account_id_hex};
use crate::kdf::{self, Argon2Params};
use crate::{CoreError, aead, rand};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const FORMAT: &str = "cold-quantum-recovery-key";
pub const VERSION: u32 = 1;
pub const FILE_NAME: &str = "cold-recovery.coldkey";

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct KeyFile {
    pub format: String,
    pub version: u32,
    pub kdf: KdfSection,
    pub cipher: String,
    /// `nonce || ciphertext || tag`, base64.
    pub ciphertext: String,
    pub created_at: u64,
    /// Optional reminder chosen by the user. Never the passphrase itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct KdfSection {
    pub alg: String,
    pub params: Argon2Params,
    pub salt: String,
}

#[derive(Serialize, Deserialize)]
struct Inner {
    seed: String,
    handle: Option<String>,
    account_id: String,
}

/// What a successful import returns.
pub struct Recovered {
    pub seed: MasterSeed,
    pub handle: Option<String>,
}

fn header_aad(f: &KeyFile) -> Vec<u8> {
    Writer::new()
        .bytes(f.format.as_bytes())
        .u32(f.version)
        .bytes(f.kdf.alg.as_bytes())
        .u32(f.kdf.params.m_kib)
        .u32(f.kdf.params.t)
        .u32(f.kdf.params.p)
        .bytes(f.kdf.salt.as_bytes())
        .bytes(f.cipher.as_bytes())
        .u64(f.created_at)
        .finish()
}

/// Words in a generated backup passphrase: 12 words are 132 bits, so even a
/// quantum search (Grover) through Argon2id leaves more than 64 bits of work,
/// for a file that may sit in a cloud for decades. Older 7-word backups still
/// import.
pub const BACKUP_PASSPHRASE_WORDS: usize = 12;

/// Minimal passphrase policy for user-chosen passphrases.
pub fn check_passphrase(p: &str) -> Result<(), CoreError> {
    let chars = p.chars().count();
    if chars < 12 {
        return Err(CoreError::WeakPassphrase("use at least 12 characters, or the generated passphrase"));
    }
    let distinct: std::collections::HashSet<char> = p.chars().collect();
    if distinct.len() < 6 {
        return Err(CoreError::WeakPassphrase("too repetitive"));
    }
    const COMMON: &[&str] = &["password1234", "123456789012", "qwertyuiopas", "iloveyou1234"];
    if COMMON.contains(&p.to_lowercase().as_str()) {
        return Err(CoreError::WeakPassphrase("too common"));
    }
    Ok(())
}

/// A random passphrase of `words` words from the 2,048-word BIP-39 English
/// list (11 bits per word). Backups use [`BACKUP_PASSPHRASE_WORDS`].
pub fn generate_passphrase(words: usize) -> String {
    let list = bip39::Language::English.word_list();
    (0..words).map(|_| list[rand::below(list.len() as u32) as usize]).collect::<Vec<_>>().join("-")
}

/// Encrypt the master seed into a `.coldkey` JSON document.
pub fn export(
    seed: &MasterSeed,
    handle: Option<&str>,
    passphrase: &str,
    params: Argon2Params,
    hint: Option<String>,
) -> Result<String, CoreError> {
    let salt = rand::array::<16>();
    let mut file = KeyFile {
        format: FORMAT.to_string(),
        version: VERSION,
        kdf: KdfSection { alg: "argon2id".into(), params, salt: b64(&salt) },
        cipher: "xchacha20poly1305".into(),
        ciphertext: String::new(),
        created_at: crate::now_unix(),
        hint,
    };
    let key = kdf::argon2id(passphrase.as_bytes(), &salt, params)?;
    let inner = Zeroizing::new(
        serde_json::to_vec(&Inner {
            seed: b64(seed.as_bytes()),
            handle: handle.map(str::to_string),
            account_id: account_id_hex(&seed.root_key().verifying_key().account_id()),
        })
        .expect("serializable"),
    );
    file.ciphertext = b64(&aead::seal(&key, &header_aad(&file), &inner));
    Ok(serde_json::to_string_pretty(&file).expect("serializable"))
}

/// Decrypt a `.coldkey` document. Rejects weak KDF parameters unless
/// `allow_test_params` is set (tests only).
pub fn import(json: &str, passphrase: &str, allow_test_params: bool) -> Result<Recovered, CoreError> {
    let file: KeyFile = serde_json::from_str(json).map_err(|_| CoreError::Encoding("not a .coldkey file"))?;
    if file.format != FORMAT {
        return Err(CoreError::Encoding("not a .coldkey file"));
    }
    if file.version != VERSION {
        return Err(CoreError::Version(file.version));
    }
    if file.kdf.alg != "argon2id" || file.cipher != "xchacha20poly1305" {
        return Err(CoreError::Encoding("unsupported algorithm"));
    }
    if !file.kdf.params.is_acceptable(allow_test_params) {
        return Err(CoreError::Encoding("key file KDF parameters are too weak"));
    }
    let salt = unb64(&file.kdf.salt)?;
    let key = kdf::argon2id(passphrase.as_bytes(), &salt, file.kdf.params)?;
    let sealed = unb64(&file.ciphertext)?;
    let plain = Zeroizing::new(aead::open(&key, &header_aad(&file), &sealed).map_err(|_| CoreError::BadPassphrase)?);
    let inner: Inner = serde_json::from_slice(&plain).map_err(|_| CoreError::Encoding("key file contents"))?;
    let seed_bytes = Zeroizing::new(unb64(&inner.seed)?);
    let seed: [u8; 32] = seed_bytes.as_slice().try_into().map_err(|_| CoreError::Encoding("seed length"))?;
    let seed = MasterSeed::from_bytes(seed);
    if account_id_hex(&seed.root_key().verifying_key().account_id()) != inner.account_id {
        return Err(CoreError::Encoding("key file is internally inconsistent"));
    }
    Ok(Recovered { seed, handle: inner.handle })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_import_round_trip() {
        let seed = MasterSeed::generate();
        let pass = generate_passphrase(BACKUP_PASSPHRASE_WORDS);
        assert_eq!(pass.split('-').count(), 12);
        let json = export(&seed, Some("alice"), &pass, Argon2Params::TESTING, Some("blue notebook".into())).unwrap();
        assert!(!json.contains(&seed.recovery_phrase()));
        let rec = import(&json, &pass, true).unwrap();
        assert_eq!(rec.seed.as_bytes(), seed.as_bytes());
        assert_eq!(rec.handle.as_deref(), Some("alice"));
        assert_eq!(import(&json, "wrong passphrase!!", true).err(), Some(CoreError::BadPassphrase));
        // Weak parameters are refused outside tests.
        assert!(import(&json, &pass, false).is_err());
    }

    #[test]
    fn tampered_header_is_rejected() {
        let seed = MasterSeed::generate();
        let json = export(&seed, None, "correct horse battery staple", Argon2Params::TESTING, None).unwrap();
        let mut f: KeyFile = serde_json::from_str(&json).unwrap();
        f.created_at += 1;
        let tampered = serde_json::to_string(&f).unwrap();
        assert!(import(&tampered, "correct horse battery staple", true).is_err());
    }

    #[test]
    fn passphrase_policy() {
        assert!(check_passphrase("short").is_err());
        assert!(check_passphrase("aaaaaaaaaaaaaaaa").is_err());
        assert!(check_passphrase("correct horse battery staple").is_ok());
    }
}
