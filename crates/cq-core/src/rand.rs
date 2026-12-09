//! Randomness straight from the operating system CSPRNG.
//!
//! All key material in Cold Quantum is either drawn here or derived
//! deterministically from bytes drawn here, which keeps us independent of the
//! `rand_core` versions used by individual primitive crates.

/// Fill `buf` from the OS random number generator. Aborts the process if the
/// OS cannot provide randomness, because continuing without it is never safe.
pub fn fill(buf: &mut [u8]) {
    if getrandom::fill(buf).is_err() {
        // There is no safe fallback for a broken RNG.
        std::process::abort();
    }
}

/// A fresh array of `N` random bytes.
pub fn array<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    fill(&mut out);
    out
}

/// A uniformly random index below `bound` (rejection sampling, no modulo bias).
pub fn below(bound: u32) -> u32 {
    assert!(bound > 0);
    let zone = u32::MAX - (u32::MAX % bound);
    loop {
        let v = u32::from_le_bytes(array::<4>());
        if v < zone {
            return v % bound;
        }
    }
}
