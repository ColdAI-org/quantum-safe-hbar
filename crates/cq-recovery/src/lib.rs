//! # Recovering the Cold Quantum recovery key with DeRec
//!
//! Cold Quantum has no server that could reset an identity, so a lost device
//! and lost 24 words used to mean a lost identity and a lost vault. This
//! crate protects the 32-byte recovery secret behind the 24 words with
//! [DeRec](https://derec.org), using the DeRec Alliance's own Rust SDK
//! (`derec-library`), so any DeRec wallet can act as a helper:
//!
//! 1. **Pair.** The owner's device makes a contact; each helper scans it.
//!    The SDK sets the channel up with ML-KEM-1024 plus an ECIES leg, so
//!    traffic recorded today stays unreadable after Q-Day.
//! 2. **Protect.** The SDK encrypts the secret under a fresh AES-256-GCM key
//!    and splits only that key with Shamir: helpers hold a share and the
//!    ciphertext, never the words. Below the threshold, shares reveal nothing,
//!    even to a quantum computer.
//! 3. **Verify.** The owner challenges helpers to prove they still hold
//!    their share.
//! 4. **Recover.** A new device pairs with each helper again. Here Cold
//!    Quantum adds one rule to the standard (see [`Device::approve_recovery`]):
//!    a helper links the new channel to the old one, which is what lets its
//!    share go out, only after recognizing the owner on a call and hearing
//!    the owner read out the same channel fingerprint the helper's screen
//!    shows. That binds the person the helper knows to the device that will
//!    receive the share, so neither an impostor nor someone in the middle of
//!    the pairing gets it.
//! 5. **Restore.** With the threshold reached, the new device rebuilds the
//!    secret, and with it the identity and the post-quantum HBAR vault,
//!    whose keys derive from it.
//!
//! DeRec covers lost words. Stolen words are the guarded vault's job (a
//! delay a guardian can cancel), not this crate's.
//!
//! The stores here are in memory ([`memory`]); the app keeps the same rows
//! in its encrypted local database and carries [`memory::Outbox`] messages
//! over the post-quantum messenger.

pub mod memory;

use std::collections::HashMap;

use cq_core::identity::MasterSeed;
use derec_library::protocol::{
    ChannelQuery, DeRecChannelStore, DeRecEvent, DeRecFlow, DeRecProtocol, DeRecProtocolBuilder, KeepRecoveryChannel, Secret,
    Target, UserSecret,
};
use derec_library::types::ChannelId;
use derec_proto::{ContactMessage, ContactMode, SenderKind, TransportProtocol};

use memory::{MemoryChannels, MemorySecrets, MemoryShares, MemoryState, MemoryUserSecrets, Outbox};

/// The DeRec secret ID Cold Quantum's recovery key lives under. A helper
/// keeps one DeRec instance per person it helps, so one fixed ID is enough,
/// and a new device needs nothing from the lost one to ask for it.
pub const SECRET_ID: u64 = 0x4351_5245_434b_0001;

/// The recovery key's entry in the DeRec roster.
pub const USER_SECRET_ID: &[u8] = b"cold-quantum/recovery-key/v1";
pub const USER_SECRET_NAME: &str = "Cold Quantum recovery key";

/// Shares needed to recover: 2 of up to four helpers, 3 from five on.
pub fn default_threshold(helpers: usize) -> u32 {
    if helpers >= 5 { 3 } else { 2 }
}

#[derive(Debug, thiserror::Error)]
pub enum RecoveryError {
    #[error(transparent)]
    DeRec(#[from] derec_library::Error),
    #[error(transparent)]
    Process(#[from] derec_library::protocol::ProcessError),
    #[error(transparent)]
    Channels(#[from] derec_library::protocol::ChannelStoreError),
    #[error("the recovered secret holds no Cold Quantum recovery key")]
    NotFound,
    #[error("the recovered recovery key is not 32 bytes")]
    BadLength,
    #[error("the helper did not recognize the person asking")]
    NotRecognized,
    #[error("the fingerprint read out does not match this channel: someone may be in the middle")]
    FingerprintMismatch,
    #[error("no such channel")]
    UnknownChannel,
}

pub type Result<T> = std::result::Result<T, RecoveryError>;

/// The recovery key as a DeRec user secret.
pub fn user_secret(seed: &MasterSeed) -> UserSecret {
    UserSecret { id: USER_SECRET_ID.to_vec(), name: USER_SECRET_NAME.to_owned(), data: seed.as_bytes().to_vec() }
}

/// The recovery key in a recovered DeRec secret.
pub fn recovered_seed(secret: &Secret) -> Result<MasterSeed> {
    let entry = secret.secrets.iter().find(|s| s.id == USER_SECRET_ID).ok_or(RecoveryError::NotFound)?;
    let bytes: [u8; 32] = entry.data.as_slice().try_into().map_err(|_| RecoveryError::BadLength)?;
    Ok(MasterSeed::from_bytes(bytes))
}

/// Fingerprints are compared as people say them: case, spaces and
/// punctuation do not count.
fn spoken(fp: &str) -> Vec<u8> {
    fp.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase() as u8).collect()
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub type Protocol = DeRecProtocol<MemoryChannels, MemoryShares, MemorySecrets, MemoryUserSecrets, MemoryState, Outbox>;

/// One device's DeRec endpoint: the owner's phone, a helper's phone, or a
/// new device recovering.
pub struct Device {
    pub name: String,
    /// Where its messages go. In the app: the device's messenger address.
    pub uri: String,
    pub protocol: Protocol,
    pub channels: MemoryChannels,
    pub shares: MemoryShares,
    outbox: Outbox,
}

impl Device {
    pub fn new(name: &str, uri: &str, threshold: u32) -> Result<Self> {
        let channels = MemoryChannels::default();
        let shares = MemoryShares::default();
        let outbox = Outbox::default();
        let protocol = DeRecProtocolBuilder::new(SECRET_ID)
            .with_channel_store(channels.clone())
            .with_share_store(shares.clone())
            .with_secret_store(MemorySecrets::default())
            .with_user_secret_store(MemoryUserSecrets::default())
            .with_state_store(MemoryState::default())
            .with_transport(outbox.clone())
            .with_own_transports([uri])
            .with_threshold(threshold as usize)
            .build()?;
        Ok(Self { name: name.to_owned(), uri: uri.to_owned(), protocol, channels, shares, outbox })
    }

    /// Owner: a contact for one helper to scan, sent as a deep link over
    /// the messenger or shown as a QR code. It carries the full keys, so
    /// the scanner checks them itself.
    pub async fn invite(&mut self) -> Result<ContactMessage> {
        Ok(self.protocol.create_contact(None, ContactMode::InlineKeys, None).await?)
    }

    /// Helper: pair with the owner whose contact this is.
    pub async fn join(&mut self, contact: ContactMessage, owner_name: &str) -> Result<Vec<DeRecEvent>> {
        let info = HashMap::from([("name".to_owned(), owner_name.to_owned())]);
        Ok(self.protocol.start(DeRecFlow::Pairing { kind: SenderKind::Helper, contact, peer_communication_info: info }).await?)
    }

    /// Owner: protect the recovery key with every paired helper.
    pub async fn protect(&mut self, seed: &MasterSeed, threshold: u32) -> Result<Vec<DeRecEvent>> {
        Ok(self
            .protocol
            .start(DeRecFlow::ProtectSecret {
                secrets: vec![user_secret(seed)],
                description: Some(USER_SECRET_NAME.to_owned()),
                weights: HashMap::new(),
                threshold: Some(threshold),
            })
            .await?)
    }

    /// The channel's fingerprint, the same on both devices, to read out.
    pub async fn fingerprint(&self, channel: ChannelId) -> Result<String> {
        Ok(self.protocol.get_fingerprint(channel).await?)
    }

    /// Helper, during a recovery: Cold Quantum's rule before a share may go
    /// out. The helper must have recognized the person on a call
    /// (`recognized`), and the fingerprint that person read out from their
    /// new device must be the one this helper's screen shows for
    /// `recovery_channel`. Only then is the recovery channel linked to
    /// `old_channel`, the channel this helper holds the owner's share on.
    /// Until it is linked, the SDK answers a request for the share with
    /// "no such share".
    pub async fn approve_recovery(
        &mut self,
        recovery_channel: ChannelId,
        old_channel: ChannelId,
        recognized: bool,
        read_out: &str,
    ) -> Result<()> {
        if !recognized {
            return Err(RecoveryError::NotRecognized);
        }
        let shown = self.fingerprint(recovery_channel).await?;
        if !same(&spoken(&shown), &spoken(read_out)) {
            return Err(RecoveryError::FingerprintMismatch);
        }
        let old = self.channels.load(SECRET_ID, ChannelQuery::Helper { channel_id: old_channel }).await?;
        if old.is_none() {
            return Err(RecoveryError::UnknownChannel);
        }
        self.channels.link_channel(SECRET_ID, old_channel, recovery_channel).await?;
        Ok(())
    }

    /// New device: ask the helpers on `channels` what they hold.
    pub async fn discover(&mut self, channels: Vec<ChannelId>) -> Result<Vec<DeRecEvent>> {
        Ok(self.protocol.start(DeRecFlow::Discovery { target: Target::Many(channels) }).await?)
    }

    /// New device: collect shares of `version` and rebuild the secret.
    pub async fn recover(&mut self, version: u32) -> Result<Vec<DeRecEvent>> {
        Ok(self.protocol.start(DeRecFlow::RecoverSecret { secret_id: SECRET_ID, version }).await?)
    }

    /// New device: commit the recovered secret (`version`, the newest any
    /// helper reported) and tell every helper where this device is now.
    /// `keep` swaps the helpers this device re-paired with onto their
    /// recovery channels, whose keys never touched the lost device; the
    /// others stay on the channel they had.
    pub async fn restore(&mut self, secret: &Secret, version: u32, keep: &[KeepRecoveryChannel]) -> Result<Vec<DeRecEvent>> {
        let mut events = self.protocol.restore(secret, version, version, keep).await?;
        let here = TransportProtocol { uri: self.uri.clone(), protocol: derec_proto::Protocol::Https as i32 };
        events.extend(
            self.protocol
                .start(DeRecFlow::UpdateChannelInfo { target: Target::All, communication_info: None, own_transports: vec![here] })
                .await?,
        );
        Ok(events)
    }

    /// Owner: challenge every helper to prove it still holds `version`.
    pub async fn verify(&mut self, version: u32) -> Result<Vec<DeRecEvent>> {
        Ok(self.protocol.start(DeRecFlow::VerifyShares { secret_id: SECRET_ID, version, target: Target::All }).await?)
    }

    pub fn drain(&self) -> Vec<memory::Message> {
        self.outbox.drain()
    }

    /// Hand an incoming message to the protocol and answer what it asks.
    /// Requests are accepted here: what a helper releases was decided
    /// earlier, in [`Device::approve_recovery`], because only a linked
    /// channel ever gets a share back.
    pub async fn deliver(&mut self, bytes: &[u8]) -> Result<Vec<DeRecEvent>> {
        let mut out = Vec::new();
        for event in self.protocol.process(bytes).await? {
            match event {
                DeRecEvent::ActionRequired { action, .. } => out.extend(self.protocol.accept(action).await?),
                other => out.push(other),
            }
        }
        for e in &out {
            if let DeRecEvent::SharingComplete { version, threshold_met: true, .. } = e {
                self.shares.committed(SECRET_ID, *version);
            }
        }
        Ok(out)
    }
}

/// Devices that reach each other in-process, standing in for the messenger.
#[derive(Default)]
pub struct Network {
    pub devices: Vec<Device>,
}

impl Network {
    pub fn add(&mut self, device: Device) -> usize {
        self.devices.push(device);
        self.devices.len() - 1
    }

    pub fn get(&mut self, i: usize) -> &mut Device {
        &mut self.devices[i]
    }

    /// Deliver every queued message, and the answers, until all is quiet.
    /// Returns what happened, by device index. A message for a device that
    /// is not on the network (a lost phone) is dropped.
    pub async fn pump(&mut self) -> Result<Vec<(usize, DeRecEvent)>> {
        let mut seen = Vec::new();
        loop {
            let mut queued = Vec::new();
            for d in &self.devices {
                queued.extend(d.drain());
            }
            if queued.is_empty() {
                return Ok(seen);
            }
            for (to, bytes) in queued {
                if let Some(i) = self.devices.iter().position(|d| d.uri == to) {
                    for e in self.devices[i].deliver(&bytes).await? {
                        seen.push((i, e));
                    }
                }
            }
        }
    }
}

/// The channel a pairing ended on, as reported on device `on`.
pub fn paired_channel(events: &[(usize, DeRecEvent)], on: usize) -> Option<ChannelId> {
    events.iter().rev().find_map(|(i, e)| match e {
        DeRecEvent::PairingCompleted { channel_id, .. } if *i == on => Some(*channel_id),
        _ => None,
    })
}
