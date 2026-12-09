//! Cold Quantum core cryptography.
//!
//! Everything here is built from standardised primitives: Cryspen's libcrux
//! for ML-DSA and ML-KEM (large parts formally verified with hax and F*),
//! RustCrypto for SLH-DSA, HQC and the symmetric parts, and dalek for the
//! curves. Nothing in this crate invents a new primitive; it only composes
//! them, and every composition is domain-separated. Every post-quantum scheme
//! is at NIST's highest level, category 5.
//!
//! * [`sig`]: hybrid signatures from three unrelated families, all required.
//!   Device keys sign with Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256f; account
//!   root keys with Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s. Lattice,
//!   hash-based and elliptic-curve security must all fail before anything can
//!   be forged.
//! * [`kem`]: hybrid KEM, X25519 + ML-KEM-1024, plus HQC-256 (code-based)
//!   when switched on, with an X-Wing-style combiner.
//! * [`identity`]: the 256-bit master seed, the 24-word recovery phrase, the
//!   root keys derived from it, account IDs and device certificates.
//! * [`keyfile`]: the passphrase-encrypted `.coldkey` recovery file
//!   (Argon2id + XChaCha20-Poly1305) for cloud storage and cold USB drives.
//! * [`envelope`]: post-quantum sealed envelopes that hide the sender from the
//!   server (hybrid KEM to the recipient device + AEAD).
//! * [`padding`]: size-bucket padding so ciphertext length reveals little.

pub mod aead;
pub mod encoding;
pub mod envelope;
pub mod error;
pub mod identity;
pub mod kdf;
pub mod kem;
pub mod keyfile;
pub mod merkle;
pub mod padding;
pub mod prekeys;
pub mod rand;
pub mod sig;

pub use error::CoreError;

/// Protocol version tag mixed into every domain separator.
pub const PROTOCOL_VERSION: u8 = 1;

/// Seconds since the Unix epoch, from the system clock.
pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}
