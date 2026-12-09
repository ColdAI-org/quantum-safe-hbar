//! Post-quantum signed prekey bundles (wire types and signature checks).
//!
//! libsignal signs prekeys with the X25519/XEdDSA identity key. Cold Quantum
//! adds a hybrid Ed25519 + ML-DSA-87 + SLH-DSA-256f signature by the device
//! key, and the device key is certified by the account root key (Ed25519 +
//! ML-DSA-87 + SLH-DSA-256s). These types carry no libsignal dependency so the server can check
//! them too.

use crate::CoreError;
use crate::encoding::{Writer, serde_b64};
use crate::identity::DeviceCertificate;
use crate::sig::{Context, HybridSignature, RootVerifyingKey};
use serde::{Deserialize, Serialize};

/// The device's medium-term keys: a signed X25519 prekey and a signed
/// ML-KEM-1024 last-resort prekey.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedPrekeys {
    pub registration_id: u32,
    pub signed_prekey_id: u32,
    #[serde(with = "serde_b64")]
    pub signed_prekey: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub signed_prekey_signature: Vec<u8>,
    pub kyber_prekey_id: u32,
    #[serde(with = "serde_b64")]
    pub kyber_prekey: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub kyber_prekey_signature: Vec<u8>,
    /// Hybrid device signature over all of the above.
    #[serde(with = "serde_b64")]
    pub pq_signature: Vec<u8>,
}

/// A one-time X25519 prekey with its own hybrid device signature.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct OneTimePrekey {
    pub id: u32,
    #[serde(with = "serde_b64")]
    pub public: Vec<u8>,
    #[serde(with = "serde_b64")]
    pub pq_signature: Vec<u8>,
}

/// Everything a sender needs to start a session with one device.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceBundle {
    pub device_id: u8,
    #[serde(with = "serde_b64")]
    pub certificate: Vec<u8>,
    pub prekeys: SignedPrekeys,
    pub one_time: Option<OneTimePrekey>,
}

impl SignedPrekeys {
    pub fn body(&self, account_id: &[u8; 32], device_id: u32) -> Vec<u8> {
        Writer::new()
            .u8(1)
            .bytes(account_id)
            .u32(device_id)
            .u32(self.registration_id)
            .u32(self.signed_prekey_id)
            .bytes(&self.signed_prekey)
            .bytes(&self.signed_prekey_signature)
            .u32(self.kyber_prekey_id)
            .bytes(&self.kyber_prekey)
            .bytes(&self.kyber_prekey_signature)
            .finish()
    }

    pub fn verify(&self, cert: &DeviceCertificate) -> Result<(), CoreError> {
        let sig = HybridSignature::from_bytes(&self.pq_signature)?;
        cert.signing_key.verify(Context::PrekeyBundle, &self.body(&cert.account_id, cert.device_id), &sig)?;
        Ok(())
    }
}

impl OneTimePrekey {
    pub fn body(account_id: &[u8; 32], device_id: u32, id: u32, public: &[u8]) -> Vec<u8> {
        Writer::new().u8(2).bytes(account_id).u32(device_id).u32(id).bytes(public).finish()
    }

    pub fn verify(&self, cert: &DeviceCertificate) -> Result<(), CoreError> {
        let sig = HybridSignature::from_bytes(&self.pq_signature)?;
        cert.signing_key.verify(
            Context::PrekeyBundle,
            &Self::body(&cert.account_id, cert.device_id, self.id, &self.public),
            &sig,
        )?;
        Ok(())
    }
}

impl DeviceBundle {
    /// Verify root → certificate → prekeys without touching libsignal.
    pub fn verify_chain(&self, root: &RootVerifyingKey) -> Result<DeviceCertificate, CoreError> {
        let cert = DeviceCertificate::from_bytes(&self.certificate)?;
        cert.verify(root)?;
        if cert.device_id != self.device_id as u32 {
            return Err(CoreError::Certificate("bundle device id does not match certificate"));
        }
        self.prekeys.verify(&cert)?;
        if let Some(o) = &self.one_time {
            o.verify(&cert)?;
        }
        Ok(cert)
    }
}
