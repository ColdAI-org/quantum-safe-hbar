//! # Quantum emergency key rotation for Ed25519 keys (reference model)
//!
//! A model of the network rules proposed in `docs/hip-qday-key-rotation.md`,
//! small enough to read in one sitting, with the attacks as tests.
//!
//! An Ed25519 key is made from a 32-byte secret, the *seed* of RFC 8032: the
//! signing scalar is the first half of SHA-512(seed), clamped. A quantum
//! computer running Shor's algorithm recovers the scalar from the public key,
//! and with it can sign anything, but it learns nothing about the seed behind
//! the hash. So after Q-Day, knowing the seed still tells the real owner
//! apart from an attacker, while a signature no longer does.
//!
//! The rules:
//!
//! 1. **Emergency mode.** Once declared, classical signatures (Ed25519,
//!    ECDSA) no longer authorize anything for an entity whose key is
//!    classical. Before that, owners can and should move to post-quantum
//!    keys the normal way, with a signed key update.
//! 2. **Commit.** `CommitKeyRotation` records a SHA-384 commitment to the
//!    entity, the seed(s) and the new post-quantum key, with its consensus
//!    time. It reveals nothing and anyone may pay for it.
//! 3. **Wait.** A commitment opens only once it is `min_commit_age` old.
//! 4. **Reveal.** `RevealKeyRotation` carries the seed(s) and the new key.
//!    The network derives each public key from its seed, checks it is the
//!    entity's key, and finds the matching commitment.
//! 5. **Challenge window.** The rotation becomes final `challenge_window`
//!    after the reveal. Until then, a reveal whose commitment is *older*
//!    replaces it. Whoever learns a seed from a reveal can only commit after
//!    the owner did, so the earliest commitment is the owner's.
//!
//! The model gives each entity one key; the HIP's key paths (a token's
//! admin key, its supply key, ...) work the same way, one rotation each.
//!
//! What owners must do: commit for every entity that shares a key before
//! revealing any of them (a reveal publishes the seed), and never use the
//! seed again. ECDSA keys are out of scope: revealing a BIP-32 parent would
//! expose its other keys, so they need a zero-knowledge proof instead.
//!
//! Two more rules make it automatic for those who prepare, and keep opted-in
//! sweeps (Cold Safe Haven) working for everyone else:
//!
//! 6. **Successors.** Before Q-Day an entity may name a post-quantum
//!    successor: a key, or a contract key such as a Cold vault's. When the
//!    emergency is declared, control passes at once to the successor named
//!    at least `successor_maturity` earlier; a successor named, changed or
//!    removed later than that does not count, so a hidden attacker cannot
//!    rewrite it at the last minute. Entities without one stay frozen and
//!    use the commit, wait, reveal path.
//! 7. **Allowances.** In emergency mode an allowance can still be spent only
//!    by a post-quantum account or a contract without an admin key (Safe
//!    Haven is one). A classical spender, or a contract whose admin key is
//!    classical, could be steered by a broken key.

use std::collections::BTreeMap;
use std::fmt;

use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha384};

/// Domain separation for commitments and classical key updates.
pub const DOMAIN: &[u8] = b"hedera/qday-key-rotation/v1";

/// An entity on the ledger (`shard.realm.num`): an account, a token, a
/// topic, a file or a contract. Every key slot works the same way here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntityId {
    pub shard: u64,
    pub realm: u64,
    pub num: u64,
}

impl EntityId {
    pub const fn new(shard: u64, realm: u64, num: u64) -> Self {
        Self { shard, realm, num }
    }

    fn bytes(&self) -> [u8; 24] {
        let mut b = [0u8; 24];
        b[..8].copy_from_slice(&self.shard.to_be_bytes());
        b[8..16].copy_from_slice(&self.realm.to_be_bytes());
        b[16..].copy_from_slice(&self.num.to_be_bytes());
        b
    }
}

impl fmt::Display for EntityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.shard, self.realm, self.num)
    }
}

/// A classical key as an entity holds it today.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassicalKey {
    Ed25519([u8; 32]),
    /// `threshold` of `keys` must agree (a Hedera ThresholdKey; a KeyList is
    /// the case `threshold == keys.len()`).
    Ed25519Threshold {
        threshold: usize,
        keys: Vec<[u8; 32]>,
    },
    /// Out of scope for this rule (see the crate docs).
    EcdsaSecp256k1([u8; 33]),
}

impl ClassicalKey {
    /// The Ed25519 keys and how many must be opened; `None` for other keys.
    fn ed25519(&self) -> Option<(Vec<[u8; 32]>, usize)> {
        match self {
            ClassicalKey::Ed25519(k) => Some((vec![*k], 1)),
            ClassicalKey::Ed25519Threshold { threshold, keys } => Some((keys.clone(), *threshold)),
            ClassicalKey::EcdsaSecp256k1(_) => None,
        }
    }
}

/// The post-quantum key an entity moves to, encoded as the network encodes
/// keys (opaque here). Cold Quantum would pick an ML-DSA key together with a
/// hash-based one, so that no single family of mathematics holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PqKey(pub Vec<u8>);

/// One seed opened in a reveal: the position of its key in the entity's key
/// (0 for a single key) and the 32-byte RFC 8032 secret key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opening {
    pub slot: u32,
    pub seed: [u8; 32],
}

/// The Ed25519 public key an RFC 8032 secret key (seed) gives.
pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// The 48 bytes of `CommitKeyRotation`: SHA-384 over the domain, the
/// entity, the openings in slot order, and the new key.
pub fn commitment(entity: &EntityId, openings: &[Opening], new_key: &PqKey) -> [u8; 48] {
    let mut h = Sha384::new();
    h.update(DOMAIN);
    h.update(entity.bytes());
    h.update((openings.len() as u32).to_be_bytes());
    for o in openings {
        h.update(o.slot.to_be_bytes());
        h.update(o.seed);
    }
    h.update((new_key.0.len() as u32).to_be_bytes());
    h.update(&new_key.0);
    h.finalize().into()
}

/// The message a classical key update signs (the normal path, before Q-Day).
pub fn update_message(entity: &EntityId, new_key: &PqKey) -> Vec<u8> {
    let mut m = DOMAIN.to_vec();
    m.extend_from_slice(b"/update");
    m.extend_from_slice(&entity.bytes());
    m.extend_from_slice(&new_key.0);
    m
}

/// The message a classical key signs to name (or, with `None`, remove) a
/// successor.
pub fn successor_message(entity: &EntityId, successor: Option<&PqKey>) -> Vec<u8> {
    let mut m = DOMAIN.to_vec();
    m.extend_from_slice(b"/successor");
    m.extend_from_slice(&entity.bytes());
    if let Some(k) = successor {
        m.push(1);
        m.extend_from_slice(&k.0);
    } else {
        m.push(0);
    }
    m
}

impl PqKey {
    /// A contract key: the contract (a Cold vault, say) decides, with the
    /// post-quantum signatures it checks.
    pub fn contract(id: &EntityId) -> Self {
        let mut k = b"contract:".to_vec();
        k.extend_from_slice(&id.bytes());
        Self(k)
    }
}

/// Network parameters, in seconds of consensus time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Params {
    /// D: how old a commitment must be before it opens.
    pub min_commit_age: u64,
    /// W: how long a reveal can still be replaced by one with an older
    /// commitment. It bounds how long a censored reveal can be delayed.
    pub challenge_window: u64,
    /// How long before the emergency a successor must have been named.
    pub successor_maturity: u64,
}

impl Default for Params {
    /// The HIP draft's proposal: one hour, one day, thirty days.
    fn default() -> Self {
        Self { min_commit_age: 3_600, challenge_window: 86_400, successor_maturity: 30 * 86_400 }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("the network is not in quantum emergency mode")]
    NotInEmergency,
    #[error("classical signatures no longer authorize anything in emergency mode")]
    ClassicalSignaturesFrozen,
    #[error("no such entity")]
    UnknownEntity,
    #[error("only Ed25519 keys rotate this way; ECDSA keys need a zero-knowledge proof of their seed")]
    UnsupportedKey,
    #[error("the entity already has a post-quantum key")]
    AlreadyPostQuantum,
    #[error("the signature does not verify")]
    BadSignature,
    #[error("openings must name distinct key slots in increasing order")]
    BadSlots,
    #[error("the seed for slot {slot} does not give the entity's key there")]
    WrongSeed { slot: u32 },
    #[error("{have} seeds opened; the key needs {need}")]
    BelowThreshold { have: usize, need: usize },
    #[error("no commitment matches this reveal")]
    NoCommit,
    #[error("the commitment opens at {ready_at}")]
    CommitTooRecent { ready_at: u64 },
    #[error("a reveal with an older commitment is pending")]
    LaterCommit,
    #[error("no allowance covers this")]
    NoAllowance,
    #[error("in emergency mode only post-quantum accounts and contracts without an admin key spend allowances")]
    AllowanceSuspended,
    #[error("the balance is too low")]
    InsufficientBalance,
}

/// An entity's key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyState {
    Classical(ClassicalKey),
    PostQuantum(PqKey),
    /// A smart contract. `admin` can change it; `None` means nobody can.
    Contract {
        admin: Option<ClassicalKey>,
    },
}

/// A revealed rotation that is not final yet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending {
    /// When its commitment reached consensus: the earliest wins.
    pub commit_time: u64,
    pub new_key: PqKey,
    pub revealed_at: u64,
}

/// What a reveal did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Revealed {
    /// The rotation is pending and becomes final at `final_at`.
    Pending { final_at: u64 },
    /// It replaced a pending reveal whose commitment was younger.
    Replaced { final_at: u64 },
}

#[derive(Clone, Debug)]
struct Entity {
    key: KeyState,
    commits: Vec<([u8; 48], u64)>,
    pending: Option<Pending>,
    /// Successors as named, with when: the latest mature one counts.
    successors: Vec<(Option<PqKey>, u64)>,
    balance: u128,
    /// Spender -> what it may still move.
    allowances: BTreeMap<EntityId, u128>,
}

impl Entity {
    fn new(key: KeyState) -> Self {
        Self { key, commits: Vec::new(), pending: None, successors: Vec::new(), balance: 0, allowances: BTreeMap::new() }
    }
}

/// The ledger state these rules act on, with a consensus clock.
#[derive(Clone, Debug)]
pub struct Ledger {
    params: Params,
    now: u64,
    emergency: bool,
    entities: BTreeMap<EntityId, Entity>,
}

impl Ledger {
    pub fn new(params: Params, now: u64) -> Self {
        Self { params, now, emergency: false, entities: BTreeMap::new() }
    }

    pub fn now(&self) -> u64 {
        self.now
    }

    pub fn params(&self) -> Params {
        self.params
    }

    pub fn create(&mut self, id: EntityId, key: ClassicalKey) {
        self.entities.insert(id, Entity::new(KeyState::Classical(key)));
    }

    /// A contract, with the classical admin key that can change it, if any.
    pub fn create_contract(&mut self, id: EntityId, admin: Option<ClassicalKey>) {
        self.entities.insert(id, Entity::new(KeyState::Contract { admin }));
    }

    pub fn key(&self, id: &EntityId) -> Option<&KeyState> {
        self.entities.get(id).map(|e| &e.key)
    }

    pub fn pending(&self, id: &EntityId) -> Option<&Pending> {
        self.entities.get(id).and_then(|e| e.pending.as_ref())
    }

    /// The council declares Q-Day. Entities with a mature successor pass to
    /// it at once; the others are frozen. Returns those that passed.
    pub fn declare_emergency(&mut self) -> Vec<EntityId> {
        self.emergency = true;
        let cutoff = self.now.saturating_sub(self.params.successor_maturity);
        let mut passed = Vec::new();
        for (id, e) in self.entities.iter_mut() {
            if !matches!(e.key, KeyState::Classical(_)) {
                continue;
            }
            let named = e.successors.iter().rev().find(|(_, t)| *t <= cutoff).and_then(|(k, _)| k.clone());
            if let Some(k) = named {
                e.key = KeyState::PostQuantum(k);
                e.commits.clear();
                e.pending = None;
                passed.push(*id);
            }
        }
        passed
    }

    /// Name a successor (or, with `None`, remove it), signed by the current
    /// single Ed25519 key. Before Q-Day only.
    pub fn set_successor(&mut self, id: &EntityId, successor: Option<PqKey>, signature: &[u8; 64]) -> Result<(), Error> {
        if self.emergency {
            return Err(Error::ClassicalSignaturesFrozen);
        }
        let now = self.now;
        let e = self.entities.get_mut(id).ok_or(Error::UnknownEntity)?;
        let KeyState::Classical(ClassicalKey::Ed25519(pk)) = &e.key else {
            return Err(Error::UnsupportedKey);
        };
        let vk = VerifyingKey::from_bytes(pk).map_err(|_| Error::BadSignature)?;
        vk.verify(&successor_message(id, successor.as_ref()), &Signature::from_bytes(signature))
            .map_err(|_| Error::BadSignature)?;
        e.successors.push((successor, now));
        Ok(())
    }

    /// Add to an entity's balance (a model helper).
    pub fn fund(&mut self, id: &EntityId, amount: u128) {
        if let Some(e) = self.entities.get_mut(id) {
            e.balance += amount;
        }
    }

    pub fn balance(&self, id: &EntityId) -> u128 {
        self.entities.get(id).map_or(0, |e| e.balance)
    }

    /// The owner gives `spender` an allowance. A classical owner's key can no
    /// longer sign one in emergency mode.
    pub fn approve(&mut self, owner: &EntityId, spender: &EntityId, amount: u128) -> Result<(), Error> {
        let emergency = self.emergency;
        let e = self.entities.get_mut(owner).ok_or(Error::UnknownEntity)?;
        if emergency && matches!(e.key, KeyState::Classical(_)) {
            return Err(Error::ClassicalSignaturesFrozen);
        }
        e.allowances.insert(*spender, amount);
        Ok(())
    }

    /// `spender` moves `amount` from `owner` to `to` under its allowance.
    pub fn spend_allowance(&mut self, spender: &EntityId, owner: &EntityId, to: &EntityId, amount: u128) -> Result<(), Error> {
        let s = self.entities.get(spender).ok_or(Error::UnknownEntity)?;
        let trusted = matches!(s.key, KeyState::PostQuantum(_) | KeyState::Contract { admin: None });
        if self.emergency && !trusted {
            return Err(Error::AllowanceSuspended);
        }
        if !self.entities.contains_key(to) {
            return Err(Error::UnknownEntity);
        }
        let e = self.entities.get_mut(owner).ok_or(Error::UnknownEntity)?;
        let allowed = e.allowances.get(spender).copied().unwrap_or(0);
        if allowed < amount {
            return Err(Error::NoAllowance);
        }
        if e.balance < amount {
            return Err(Error::InsufficientBalance);
        }
        e.allowances.insert(*spender, allowed - amount);
        e.balance -= amount;
        self.entities.get_mut(to).expect("checked above").balance += amount;
        Ok(())
    }

    /// Move the consensus clock on; rotations whose window has passed
    /// become final.
    pub fn advance_to(&mut self, t: u64) {
        assert!(t >= self.now, "consensus time only moves forward");
        self.now = t;
        let window = self.params.challenge_window;
        for e in self.entities.values_mut() {
            if let Some(p) = &e.pending
                && t >= p.revealed_at + window
            {
                e.key = KeyState::PostQuantum(p.new_key.clone());
                e.commits.clear();
                e.pending = None;
            }
        }
    }

    pub fn advance_by(&mut self, seconds: u64) {
        self.advance_to(self.now + seconds);
    }

    /// The normal way to move to a post-quantum key: an update signed by
    /// the current (single) Ed25519 key. Open before Q-Day; frozen after,
    /// because by then a valid signature proves nothing.
    pub fn update_with_signature(&mut self, id: &EntityId, new_key: PqKey, signature: &[u8; 64]) -> Result<(), Error> {
        if self.emergency {
            return Err(Error::ClassicalSignaturesFrozen);
        }
        let e = self.entities.get_mut(id).ok_or(Error::UnknownEntity)?;
        let KeyState::Classical(ClassicalKey::Ed25519(pk)) = &e.key else {
            return Err(Error::UnsupportedKey);
        };
        let vk = VerifyingKey::from_bytes(pk).map_err(|_| Error::BadSignature)?;
        vk.verify(&update_message(id, &new_key), &Signature::from_bytes(signature)).map_err(|_| Error::BadSignature)?;
        e.key = KeyState::PostQuantum(new_key);
        Ok(())
    }

    fn classical_entity(&mut self, id: &EntityId) -> Result<&mut Entity, Error> {
        if !self.emergency {
            return Err(Error::NotInEmergency);
        }
        let e = self.entities.get_mut(id).ok_or(Error::UnknownEntity)?;
        match &e.key {
            KeyState::PostQuantum(_) => Err(Error::AlreadyPostQuantum),
            KeyState::Contract { .. } => Err(Error::UnsupportedKey),
            KeyState::Classical(k) if k.ed25519().is_none() => Err(Error::UnsupportedKey),
            KeyState::Classical(_) => Ok(e),
        }
    }

    /// `CommitKeyRotation`. Anyone may submit one for any entity: a
    /// commitment nobody can open is never used.
    pub fn commit(&mut self, id: &EntityId, commitment: [u8; 48]) -> Result<(), Error> {
        let now = self.now;
        let e = self.classical_entity(id)?;
        e.commits.push((commitment, now));
        Ok(())
    }

    /// `RevealKeyRotation`.
    pub fn reveal(&mut self, id: &EntityId, openings: &[Opening], new_key: PqKey) -> Result<Revealed, Error> {
        let Params { min_commit_age, challenge_window, .. } = self.params;
        let now = self.now;
        let e = self.classical_entity(id)?;
        let KeyState::Classical(key) = &e.key else { unreachable!("checked above") };
        let (keys, need) = key.ed25519().expect("checked above");

        if openings.windows(2).any(|w| w[0].slot >= w[1].slot) {
            return Err(Error::BadSlots);
        }
        for o in openings {
            let Some(k) = keys.get(o.slot as usize) else { return Err(Error::BadSlots) };
            if public_key(&o.seed) != *k {
                return Err(Error::WrongSeed { slot: o.slot });
            }
        }
        if openings.len() < need {
            return Err(Error::BelowThreshold { have: openings.len(), need });
        }

        let c = commitment(id, openings, &new_key);
        let commit_time = e.commits.iter().filter(|(h, _)| *h == c).map(|&(_, t)| t).min().ok_or(Error::NoCommit)?;
        if now < commit_time + min_commit_age {
            return Err(Error::CommitTooRecent { ready_at: commit_time + min_commit_age });
        }
        let final_at = now + challenge_window;
        let replaced = match &e.pending {
            None => false,
            Some(p) if commit_time < p.commit_time => true,
            Some(_) => return Err(Error::LaterCommit),
        };
        e.pending = Some(Pending { commit_time, new_key, revealed_at: now });
        Ok(if replaced { Revealed::Replaced { final_at } } else { Revealed::Pending { final_at } })
    }
}
