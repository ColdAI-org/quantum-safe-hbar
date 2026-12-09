//! Hybrid signatures, at NIST's highest security level (category 5).
//!
//! * **Device keys**: Ed25519 + ML-DSA-87 (FIPS 204, lattices) +
//!   SLH-DSA-SHA2-256f (FIPS 205, hashes only). Used for the peer-to-peer
//!   hello, prekey bundles and session handshakes. All three must verify, so a
//!   break of lattices alone does not let anyone pose as a device.
//! * **Root (account) keys**: Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s. Used
//!   only for rare events (device certificates, rotation, @handle claims), so
//!   the small-but-slow SLH-DSA variant fits. All three must verify.
//!
//! Two post-quantum families of unrelated mathematics sign everything, next
//! to a classical one. ML-DSA comes from Cryspen's libcrux, whose field
//! arithmetic, NTT and serialization are formally verified (hax and F*).
//!
//! Every signature is bound to a [`Context`]: FIPS 204/205 context strings for
//! the post-quantum schemes and an explicit prefix for Ed25519.

use crate::encoding::{Reader, Writer};
use crate::{CoreError, kdf, rand};
use ed25519_dalek::Signer as _;
use libcrux_ml_dsa::ml_dsa_87 as mldsa;
use slh_dsa::{Sha2_256f, Sha2_256s};
use zeroize::{Zeroize, Zeroizing};

pub const ED25519_VK_LEN: usize = 32;
pub const ED25519_SIG_LEN: usize = 64;
pub const MLDSA87_VK_LEN: usize = 2592;
pub const MLDSA87_SIG_LEN: usize = 4627;
/// SLH-DSA-SHA2-256s/f public keys are 2n = 64 bytes.
pub const SLH256_VK_LEN: usize = 64;
pub const SLH256S_SIG_LEN: usize = 29_792;
pub const SLH256F_SIG_LEN: usize = 49_856;
/// Encodings: version 2 is the category-5 set above.
const VERSION: u8 = 2;

/// What a signature is for. Signatures made for one context never verify in
/// another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    DeviceCertificate,
    PrekeyBundle,
    Handshake,
    Registration,
    Rotation,
    MailboxAuth,
    Revocation,
    TokenRequest,
    DeviceLink,
    TreeHead,
    RequestAuth,
    /// Binds a peer-to-peer connection's TLS session to a device identity.
    PeerHello,
    /// A @handle claim published on the Hedera registry.
    HandleClaim,
}

impl Context {
    pub fn label(self) -> &'static [u8] {
        match self {
            Context::DeviceCertificate => b"cq/v1/device-certificate",
            Context::PrekeyBundle => b"cq/v1/prekey-bundle",
            Context::Handshake => b"cq/v1/handshake",
            Context::Registration => b"cq/v1/registration",
            Context::Rotation => b"cq/v1/root-rotation",
            Context::MailboxAuth => b"cq/v1/mailbox-auth",
            Context::Revocation => b"cq/v1/device-revocation",
            Context::TokenRequest => b"cq/v1/token-request",
            Context::DeviceLink => b"cq/v1/device-link",
            Context::TreeHead => b"cq/v1/kt-tree-head",
            Context::RequestAuth => b"cq/v1/request-auth",
            Context::PeerHello => b"cq/v1/peer-hello",
            Context::HandleClaim => b"cq/v1/handle-claim",
        }
    }
}

fn ed_message(ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + ctx.len() + msg.len());
    m.extend_from_slice(b"cq-ed25519-ctx\x00");
    m.push(ctx.len() as u8);
    m.extend_from_slice(ctx);
    m.extend_from_slice(msg);
    m
}

fn ed_verify(vk: &[u8; 32], ctx: &[u8], msg: &[u8], sig: &[u8; 64]) -> bool {
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(vk) else {
        return false;
    };
    let sig = ed25519_dalek::Signature::from_bytes(sig);
    vk.verify_strict(&ed_message(ctx, msg), &sig).is_ok()
}

/// An ML-DSA-87 key pair (libcrux), wiped when dropped.
struct MlDsaKey {
    sk: mldsa::MLDSA87SigningKey,
    vk: mldsa::MLDSA87VerificationKey,
}

impl MlDsaKey {
    /// FIPS 204 ML-DSA.KeyGen_internal(xi).
    fn from_seed(xi: &[u8; 32]) -> Self {
        let kp = mldsa::generate_key_pair(*xi);
        Self { sk: kp.signing_key, vk: kp.verification_key }
    }

    fn public(&self) -> Vec<u8> {
        self.vk.as_slice().to_vec()
    }

    /// Hedged signing (fresh randomness, FIPS 204 Algorithm 2). A rejection
    /// sampling failure is astronomically rare; it is retried.
    fn sign(&self, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
        loop {
            match mldsa::sign(&self.sk, msg, ctx, rand::array::<32>()) {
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

/// ML-DSA-87 verification by two independent implementations, both of
/// which must accept: libcrux (partly formally verified) and RustCrypto's
/// `ml-dsa`. libcrux versions before 0.0.9 accepted some invalid signatures
/// (RUSTSEC-2026-0077, RUSTSEC-2026-0125); a bug like that now also has to
/// exist in the other implementation to matter.
fn mldsa_verify(vk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(vk_bytes), Ok(sig_bytes)) = (<[u8; MLDSA87_VK_LEN]>::try_from(vk), <[u8; MLDSA87_SIG_LEN]>::try_from(sig)) else {
        return false;
    };
    let libcrux_ok =
        mldsa::verify(&mldsa::MLDSA87VerificationKey::new(vk_bytes), msg, ctx, &mldsa::MLDSA87Signature::new(sig_bytes)).is_ok();
    libcrux_ok && rustcrypto_verify(vk, ctx, msg, sig)
}

fn rustcrypto_verify(vk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, VerifyingKey};
    let Ok(enc) = EncodedVerifyingKey::<MlDsa87>::try_from(vk) else { return false };
    let Ok(sig) = Signature::<MlDsa87>::try_from(sig) else { return false };
    VerifyingKey::<MlDsa87>::decode(&enc).verify_with_context(msg, ctx, &sig)
}

/// SLH-DSA key generation from 3n bytes (FIPS 205 slh_keygen_internal).
fn slh_keygen<P: slh_dsa::ParameterSet>(seed: &[u8; 96]) -> slh_dsa::SigningKey<P> {
    slh_dsa::SigningKey::<P>::slh_keygen_internal(&seed[0..32], &seed[32..64], &seed[64..96])
}

fn slh_public<P: slh_dsa::ParameterSet>(sk: &slh_dsa::SigningKey<P>) -> [u8; SLH256_VK_LEN] {
    let vk: &slh_dsa::VerifyingKey<P> = sk.as_ref();
    arr(&vk.to_bytes(), "slh-dsa key").expect("2n = 64 bytes")
}

fn slh_sign<P: slh_dsa::ParameterSet>(sk: &slh_dsa::SigningKey<P>, ctx: &[u8], msg: &[u8]) -> Vec<u8> {
    let opt_rand = rand::array::<32>();
    sk.try_sign_with_context(msg, ctx, Some(&opt_rand[..])).expect("context strings are shorter than 256 bytes").to_vec()
}

fn slh_verify<P: slh_dsa::ParameterSet>(vk: &[u8], ctx: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(vk) = slh_dsa::VerifyingKey::<P>::try_from(vk) else {
        return false;
    };
    let Ok(sig) = slh_dsa::Signature::<P>::try_from(sig) else {
        return false;
    };
    vk.try_verify_with_context(msg, ctx, &sig).is_ok()
}

fn arr<const N: usize>(b: &[u8], what: &'static str) -> Result<[u8; N], CoreError> {
    b.try_into().map_err(|_| CoreError::Encoding(what))
}

fn check_version(r: &mut Reader, what: &'static str) -> Result<(), CoreError> {
    if r.u8()? != VERSION {
        return Err(CoreError::Encoding(what));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Device keys: Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256f
// ---------------------------------------------------------------------------

/// Public device signing key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceVerifyingKey {
    pub ed25519: [u8; ED25519_VK_LEN],
    pub mldsa87: Vec<u8>,
    pub slh256f: [u8; SLH256_VK_LEN],
}

/// A device signature: all three must verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSignature {
    pub ed25519: [u8; ED25519_SIG_LEN],
    pub mldsa87: Vec<u8>,
    pub slh256f: Vec<u8>,
}

impl DeviceVerifyingKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new().u8(VERSION).bytes(&self.ed25519).bytes(&self.mldsa87).bytes(&self.slh256f).finish()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, CoreError> {
        let mut r = Reader::new(b);
        check_version(&mut r, "device key version")?;
        let ed25519 = arr(r.bytes()?, "ed25519 key")?;
        let mldsa87 = r.bytes()?.to_vec();
        let slh256f = arr(r.bytes()?, "slh-dsa key")?;
        r.expect_end()?;
        if mldsa87.len() != MLDSA87_VK_LEN {
            return Err(CoreError::Encoding("ml-dsa-87 key length"));
        }
        Ok(Self { ed25519, mldsa87, slh256f })
    }

    /// Verify a hybrid signature. Ed25519, ML-DSA-87 and SLH-DSA must all accept.
    pub fn verify(&self, ctx: Context, msg: &[u8], sig: &HybridSignature) -> Result<(), CoreError> {
        let label = ctx.label();
        let ok_ed = ed_verify(&self.ed25519, label, msg, &sig.ed25519);
        let ok_ml = mldsa_verify(&self.mldsa87, label, msg, &sig.mldsa87);
        let ok_slh = slh_verify::<Sha2_256f>(&self.slh256f, label, msg, &sig.slh256f);
        if ok_ed && ok_ml && ok_slh {
            Ok(())
        } else {
            Err(CoreError::BadSignature("device signature (all three schemes required)"))
        }
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        kdf::hash_parts(b"cq/v1/device-key-fingerprint", &[&self.to_bytes()])
    }
}

impl HybridSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new().u8(VERSION).bytes(&self.ed25519).bytes(&self.mldsa87).bytes(&self.slh256f).finish()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, CoreError> {
        let mut r = Reader::new(b);
        check_version(&mut r, "signature version")?;
        let ed25519 = arr(r.bytes()?, "ed25519 signature")?;
        let mldsa87 = r.bytes()?.to_vec();
        let slh256f = r.bytes()?.to_vec();
        r.expect_end()?;
        if mldsa87.len() != MLDSA87_SIG_LEN || slh256f.len() != SLH256F_SIG_LEN {
            return Err(CoreError::Encoding("device signature length"));
        }
        Ok(Self { ed25519, mldsa87, slh256f })
    }
}

/// Secret device signing key. Generated at random per device (never derived
/// from the account seed), so losing one device never exposes another.
pub struct DeviceSigningKey {
    seed: Zeroizing<[u8; 64]>,
    ed: ed25519_dalek::SigningKey,
    mldsa: MlDsaKey,
    slh: slh_dsa::SigningKey<Sha2_256f>,
}

impl DeviceSigningKey {
    pub fn generate() -> Self {
        Self::from_seed(rand::array::<64>())
    }

    pub fn from_seed(seed: [u8; 64]) -> Self {
        let ed_seed = kdf::derive::<32>(&seed, b"cq/v1/device/ed25519");
        let ml_seed = kdf::derive::<32>(&seed, b"cq/v2/device/ml-dsa-87");
        let slh_seed = kdf::derive::<96>(&seed, b"cq/v2/device/slh-dsa-sha2-256f");
        Self {
            seed: Zeroizing::new(seed),
            ed: ed25519_dalek::SigningKey::from_bytes(&ed_seed),
            mldsa: MlDsaKey::from_seed(&ml_seed),
            slh: slh_keygen::<Sha2_256f>(&slh_seed),
        }
    }

    /// The 64-byte secret seed, for encrypted local storage only.
    pub fn seed(&self) -> &[u8; 64] {
        &self.seed
    }

    pub fn verifying_key(&self) -> DeviceVerifyingKey {
        DeviceVerifyingKey {
            ed25519: self.ed.verifying_key().to_bytes(),
            mldsa87: self.mldsa.public(),
            slh256f: slh_public(&self.slh),
        }
    }

    pub fn sign(&self, ctx: Context, msg: &[u8]) -> HybridSignature {
        let label = ctx.label();
        HybridSignature {
            ed25519: self.ed.sign(&ed_message(label, msg)).to_bytes(),
            mldsa87: self.mldsa.sign(label, msg),
            slh256f: slh_sign(&self.slh, label, msg),
        }
    }
}

// ---------------------------------------------------------------------------
// Root keys: Ed25519 + ML-DSA-87 + SLH-DSA-SHA2-256s
// ---------------------------------------------------------------------------

/// Public account root key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootVerifyingKey {
    pub ed25519: [u8; ED25519_VK_LEN],
    pub mldsa87: Vec<u8>,
    pub slh256s: [u8; SLH256_VK_LEN],
}

/// A root signature: all three schemes must verify.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootSignature {
    pub ed25519: [u8; ED25519_SIG_LEN],
    pub mldsa87: Vec<u8>,
    pub slh256s: Vec<u8>,
}

impl RootVerifyingKey {
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new().u8(VERSION).bytes(&self.ed25519).bytes(&self.mldsa87).bytes(&self.slh256s).finish()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, CoreError> {
        let mut r = Reader::new(b);
        check_version(&mut r, "root key version")?;
        let ed25519 = arr(r.bytes()?, "ed25519 key")?;
        let mldsa87 = r.bytes()?.to_vec();
        let slh256s = arr(r.bytes()?, "slh-dsa key")?;
        r.expect_end()?;
        if mldsa87.len() != MLDSA87_VK_LEN {
            return Err(CoreError::Encoding("ml-dsa-87 key length"));
        }
        Ok(Self { ed25519, mldsa87, slh256s })
    }

    /// Verify a root signature. Ed25519, ML-DSA-87 and SLH-DSA must all accept.
    pub fn verify(&self, ctx: Context, msg: &[u8], sig: &RootSignature) -> Result<(), CoreError> {
        let label = ctx.label();
        let ok_ed = ed_verify(&self.ed25519, label, msg, &sig.ed25519);
        let ok_ml = mldsa_verify(&self.mldsa87, label, msg, &sig.mldsa87);
        let ok_slh = slh_verify::<Sha2_256s>(&self.slh256s, label, msg, &sig.slh256s);
        if ok_ed && ok_ml && ok_slh {
            Ok(())
        } else {
            Err(CoreError::BadSignature("root signature (all three schemes required)"))
        }
    }

    /// The account ID is the hash of the root public keys.
    pub fn account_id(&self) -> [u8; 32] {
        kdf::hash_parts(b"cq/v1/account-id", &[&self.to_bytes()])
    }
}

impl RootSignature {
    pub fn to_bytes(&self) -> Vec<u8> {
        Writer::new().u8(VERSION).bytes(&self.ed25519).bytes(&self.mldsa87).bytes(&self.slh256s).finish()
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, CoreError> {
        let mut r = Reader::new(b);
        check_version(&mut r, "root signature version")?;
        let ed25519 = arr(r.bytes()?, "ed25519 signature")?;
        let mldsa87 = r.bytes()?.to_vec();
        let slh256s = r.bytes()?.to_vec();
        r.expect_end()?;
        if mldsa87.len() != MLDSA87_SIG_LEN || slh256s.len() != SLH256S_SIG_LEN {
            return Err(CoreError::Encoding("root signature length"));
        }
        Ok(Self { ed25519, mldsa87, slh256s })
    }
}

/// Secret account root key, derived deterministically from the master seed so
/// the 24-word recovery phrase alone can rebuild it.
pub struct RootSigningKey {
    ed: ed25519_dalek::SigningKey,
    mldsa: MlDsaKey,
    slh: slh_dsa::SigningKey<Sha2_256s>,
}

impl RootSigningKey {
    pub fn derive(master_seed: &[u8; 32]) -> Self {
        let ed_seed = kdf::derive::<32>(master_seed, b"cq/v1/root/ed25519");
        let ml_seed = kdf::derive::<32>(master_seed, b"cq/v2/root/ml-dsa-87");
        let slh_seed = kdf::derive::<96>(master_seed, b"cq/v2/root/slh-dsa-sha2-256s");
        Self {
            ed: ed25519_dalek::SigningKey::from_bytes(&ed_seed),
            mldsa: MlDsaKey::from_seed(&ml_seed),
            slh: slh_keygen::<Sha2_256s>(&slh_seed),
        }
    }

    pub fn verifying_key(&self) -> RootVerifyingKey {
        RootVerifyingKey {
            ed25519: self.ed.verifying_key().to_bytes(),
            mldsa87: self.mldsa.public(),
            slh256s: slh_public(&self.slh),
        }
    }

    /// Takes a few hundred milliseconds (SLH-DSA-256s): roots sign rarely.
    pub fn sign(&self, ctx: Context, msg: &[u8]) -> RootSignature {
        let label = ctx.label();
        RootSignature {
            ed25519: self.ed.sign(&ed_message(label, msg)).to_bytes(),
            mldsa87: self.mldsa.sign(label, msg),
            slh256s: slh_sign(&self.slh, label, msg),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_sign_verify_and_context_separation() {
        let sk = DeviceSigningKey::generate();
        let vk = sk.verifying_key();
        assert_eq!(vk.mldsa87.len(), MLDSA87_VK_LEN);
        let sig = sk.sign(Context::PrekeyBundle, b"bundle");
        assert_eq!(sig.mldsa87.len(), MLDSA87_SIG_LEN);
        assert_eq!(sig.slh256f.len(), SLH256F_SIG_LEN);
        vk.verify(Context::PrekeyBundle, b"bundle", &sig).unwrap();
        // Wrong context, wrong message.
        assert!(vk.verify(Context::Handshake, b"bundle", &sig).is_err());
        assert!(vk.verify(Context::PrekeyBundle, b"other", &sig).is_err());
        // Round-trip encodings.
        let vk2 = DeviceVerifyingKey::from_bytes(&vk.to_bytes()).unwrap();
        let sig2 = HybridSignature::from_bytes(&sig.to_bytes()).unwrap();
        vk2.verify(Context::PrekeyBundle, b"bundle", &sig2).unwrap();
    }

    #[test]
    fn device_signature_needs_all_three() {
        let sk = DeviceSigningKey::generate();
        let vk = sk.verifying_key();
        let mut sig = sk.sign(Context::Handshake, b"m");
        sig.ed25519[0] ^= 1; // break only the classical part
        assert!(vk.verify(Context::Handshake, b"m", &sig).is_err());
        let mut sig = sk.sign(Context::Handshake, b"m");
        sig.mldsa87[10] ^= 1; // break only the lattice part
        assert!(vk.verify(Context::Handshake, b"m", &sig).is_err());
        let mut sig = sk.sign(Context::Handshake, b"m");
        sig.slh256f[10] ^= 1; // break only the hash-based part
        assert!(vk.verify(Context::Handshake, b"m", &sig).is_err());
    }

    #[test]
    fn libcrux_ml_dsa_matches_fips_204_key_generation() {
        // The same seed gives the same ML-DSA-87 key in an independent
        // implementation (RustCrypto ml-dsa), and signatures cross-verify.
        use ml_dsa::{B32, EncodedVerifyingKey, Keypair as _, MlDsa87};
        let xi = [7u8; 32];
        let ours = MlDsaKey::from_seed(&xi);
        let theirs = ml_dsa::SigningKey::<MlDsa87>::from_seed(&B32::from(xi));
        assert_eq!(ours.public(), theirs.verifying_key().encode().to_vec());
        let sig = ours.sign(b"ctx", b"message");
        let enc = EncodedVerifyingKey::<MlDsa87>::try_from(&ours.public()[..]).unwrap();
        let vk = ml_dsa::VerifyingKey::<MlDsa87>::decode(&enc);
        assert!(vk.verify_with_context(b"message", b"ctx", &ml_dsa::Signature::<MlDsa87>::try_from(&sig[..]).unwrap()));
    }

    #[test]
    fn device_key_from_seed_is_deterministic() {
        let seed = rand::array::<64>();
        let a = DeviceSigningKey::from_seed(seed);
        let b = DeviceSigningKey::from_seed(seed);
        assert_eq!(a.verifying_key(), b.verifying_key());
    }

    #[test]
    fn root_keys_derive_and_need_all_three() {
        let seed = rand::array::<32>();
        let root = RootSigningKey::derive(&seed);
        let vk = root.verifying_key();
        assert_eq!(RootSigningKey::derive(&seed).verifying_key(), vk);
        let sig = root.sign(Context::DeviceCertificate, b"cert");
        assert_eq!(sig.slh256s.len(), SLH256S_SIG_LEN);
        assert_eq!(sig.mldsa87.len(), MLDSA87_SIG_LEN);
        vk.verify(Context::DeviceCertificate, b"cert", &sig).unwrap();

        let mut bad = sig.clone();
        bad.slh256s[100] ^= 1; // only the hash-based part broken
        assert!(vk.verify(Context::DeviceCertificate, b"cert", &bad).is_err());

        let sig2 = RootSignature::from_bytes(&sig.to_bytes()).unwrap();
        let vk2 = RootVerifyingKey::from_bytes(&vk.to_bytes()).unwrap();
        vk2.verify(Context::DeviceCertificate, b"cert", &sig2).unwrap();
        assert_eq!(vk2.account_id(), vk.account_id());
    }
}
