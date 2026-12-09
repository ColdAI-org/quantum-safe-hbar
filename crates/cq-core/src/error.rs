use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    #[error("invalid encoding: {0}")]
    Encoding(&'static str),
    #[error("signature verification failed: {0}")]
    BadSignature(&'static str),
    #[error("decryption failed")]
    Decrypt,
    #[error("invalid recovery phrase")]
    BadPhrase,
    #[error("wrong passphrase or corrupted key file")]
    BadPassphrase,
    #[error("passphrase too weak: {0}")]
    WeakPassphrase(&'static str),
    #[error("unsupported version {0}")]
    Version(u32),
    #[error("certificate error: {0}")]
    Certificate(&'static str),
    #[error("key derivation failed")]
    Kdf,
}
