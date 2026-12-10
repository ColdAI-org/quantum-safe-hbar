//! The guarded vault (`contracts/src/ColdGuardedVault.sol`): the Cold Quantum
//! vault's two post-quantum signatures, plus a delay a guardian can cancel,
//! an owner-and-guardian fast lane, and an escape lane against a guardian
//! who cancels everything. This module has its call data, the digests the
//! owner and the guardian sign, the keys both of them hold, and decoding of
//! the contract's state.
//!
//! Every LMS tree in the guarded vault has an identifier the contract fixes:
//! `lms_id_for(context, role, generation, tree)`, where the context names
//! the wallet (network, vault, ML-DSA keys, delays, allowance). Since the
//! identifier is part of every LMS hash, a tree is new in every wallet and
//! every contract even when it comes from the same seed, and a rotation can
//! never go back to a tree whose one-time keys were used.

use cq_core::kdf;
use zeroize::Zeroizing;

use crate::evm::{Address, keccak256};
use crate::vault::{Arg, Refill, WalletId, address_word, call, encode, key_hash, uint};
use crate::{Result, Wallet, WalletError, lms, mldsa};

/// The ML-DSA context string the guarded vault verifies with.
pub const MLDSA_CONTEXT: &[u8] = b"cold-quantum/guarded-vault/v1";
const DOMAIN_LABEL: &[u8] = b"cold-quantum/guarded-vault/v1";

pub const ACT_SEND: u8 = 1;
pub const ACT_TRANSFER: u8 = 2;
pub const ACT_ROTATE_LMS: u8 = 3;
pub const ACT_ROTATE_KEYS: u8 = 4;
pub const ACT_SET_GUARDIAN: u8 = 5;
pub const ACT_SET_DELAYS: u8 = 6;
pub const ACT_SET_GAS_ALLOWANCE: u8 = 7;
pub const ACT_SEND_TOKEN: u8 = 8;
pub const ACT_TRANSFER_TOKEN: u8 = 9;

/// One-time LMS keys per tree; how many the owner may use alone while there
/// is a guardian (the last ones are kept for owner and guardian together);
/// and how many the guardian may use for cancels and co-signatures (its last
/// two are kept for its own LMS rotation).
pub const LMS_LEAVES: u64 = 1024;
pub const OWNER_LEAVES: u64 = 1016;
pub const GUARDIAN_LEAVES: u64 = 1022;

pub const HOUR: u64 = 3600;
pub const DAY: u64 = 24 * HOUR;
/// The app's defaults: a day's delay, a month for escape requests, and
/// 100 HBAR a day the owner alone may refill gas keys with (net).
pub const DEFAULT_DELAY: u64 = DAY;
pub const DEFAULT_ESCAPE_DELAY: u64 = 30 * DAY;
pub const DEFAULT_GAS_ALLOWANCE: u128 = 100 * 100_000_000;
/// How long a matured request can be released; after that it is dead.
pub const RELEASE_WINDOW: u64 = 30 * DAY;

/// What a signature is for: the `kind` word in its digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Request,
    Escape,
    Cancel,
    Together,
    GuardianTogether,
    GuardianCancel,
    GuardianLms,
}

impl Kind {
    pub fn word(self) -> [u8; 32] {
        let label: &[u8] = match self {
            Kind::Request => b"cold-quantum/guarded-vault/request",
            Kind::Escape => b"cold-quantum/guarded-vault/escape",
            Kind::Cancel => b"cold-quantum/guarded-vault/cancel",
            Kind::Together => b"cold-quantum/guarded-vault/together",
            Kind::GuardianTogether => b"cold-quantum/guarded-vault/guardian-together",
            Kind::GuardianCancel => b"cold-quantum/guarded-vault/guardian-cancel",
            Kind::GuardianLms => b"cold-quantum/guarded-vault/guardian-lms",
        };
        keccak256(label)
    }
}

/// Who holds a key set: part of every LMS identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    Owner,
    Guardian,
}

fn lms_word(id: &[u8; 16]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[..16].copy_from_slice(id);
    w
}

/// The code hashes of the two stored halves of an expanded ML-DSA-87 key.
pub fn key_hashes(key: &[Vec<u8>; 2]) -> [[u8; 32]; 2] {
    [key_hash(&key[0]), key_hash(&key[1])]
}

/// What a wallet's LMS identifiers are made from: `keccak256(abi.encode(
/// DOMAIN, chainid, vault, ownerKey, guardianKey, delay, escapeDelay,
/// gasAllowance))`, all zeros for no guardian.
pub fn wallet_context(
    chain_id: u64,
    vault: &Address,
    owner_key: &[[u8; 32]; 2],
    guardian_key: Option<&[[u8; 32]; 2]>,
    delay: u64,
    escape_delay: u64,
    gas_allowance: u128,
) -> [u8; 32] {
    let g = guardian_key.copied().unwrap_or([[0u8; 32]; 2]);
    keccak256(&encode(&[
        Arg::Word(keccak256(DOMAIN_LABEL)),
        Arg::Word(uint(chain_id as u128)),
        Arg::Word(address_word(vault)),
        Arg::Word(owner_key[0]),
        Arg::Word(owner_key[1]),
        Arg::Word(g[0]),
        Arg::Word(g[1]),
        Arg::Word(uint(delay as u128)),
        Arg::Word(uint(escape_delay as u128)),
        Arg::Word(uint(gas_allowance)),
    ]))
}

/// The identifier of LMS tree `tree`: the owner's (generation 0), or the
/// guardian's of generation `generation` (the first guardian is generation 1).
pub fn lms_id_for(context: &[u8; 32], role: Role, generation: u32, tree: u32) -> [u8; 16] {
    let role = match role {
        Role::Owner => 1,
        Role::Guardian => 2,
    };
    let h = keccak256(&encode(&[
        Arg::Word(*context),
        Arg::Word(uint(role)),
        Arg::Word(uint(generation as u128)),
        Arg::Word(uint(tree as u128)),
    ]));
    h[..16].try_into().expect("16 bytes")
}

/// The wallet's ID: `keccak256(abi.encode(context, ownerLmsRoot,
/// guardianLmsRoot))`, zeros for no guardian.
pub fn wallet_id(context: &[u8; 32], owner_lms_root: &[u8; 32], guardian_lms_root: Option<&[u8; 32]>) -> WalletId {
    let g = guardian_lms_root.copied().unwrap_or([0u8; 32]);
    keccak256(&encode(&[Arg::Word(*context), Arg::Word(*owner_lms_root), Arg::Word(g)]))
}

/// Public keys as the contract takes them: the addresses of the two stored
/// key halves and the LMS key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySpec {
    pub key0: Address,
    pub key1: Address,
    pub lms_id: [u8; 16],
    pub lms_root: [u8; 32],
}

impl KeySpec {
    pub fn new(key: &[Address; 2], lms: &lms::PublicKey) -> Self {
        Self { key0: key[0], key1: key[1], lms_id: lms.id, lms_root: lms.root }
    }

    /// No guardian.
    pub fn none() -> Self {
        Self { key0: [0; 20], key1: [0; 20], lms_id: [0; 16], lms_root: [0; 32] }
    }

    fn words(&self) -> [[u8; 32]; 4] {
        [address_word(&self.key0), address_word(&self.key1), lms_word(&self.lms_id), self.lms_root]
    }
}

/// What a request does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Action {
    pub act: u8,
    pub a: [u8; 32],
    pub b: [u8; 32],
    pub c: [u8; 32],
    pub d: [u8; 32],
}

impl Action {
    fn new(act: u8, a: [u8; 32], b: [u8; 32], c: [u8; 32], d: [u8; 32]) -> Self {
        Self { act, a, b, c, d }
    }

    pub fn send(to: &Address, tinybar: u128) -> Self {
        Self::new(ACT_SEND, address_word(to), uint(tinybar), [0; 32], [0; 32])
    }

    /// To another wallet in the same guarded vault.
    pub fn transfer(to: &WalletId, tinybar: u128) -> Self {
        Self::new(ACT_TRANSFER, *to, uint(tinybar), [0; 32], [0; 32])
    }

    /// `amount` of `token` (an ERC-20, or an HTS token's facade) to an address.
    pub fn send_token(token: &Address, to: &Address, amount: u128) -> Self {
        Self::new(ACT_SEND_TOKEN, address_word(token), address_word(to), uint(amount), [0; 32])
    }

    /// `amount` of `token` to another wallet in the same guarded vault.
    pub fn transfer_token(token: &Address, to: &WalletId, amount: u128) -> Self {
        Self::new(ACT_TRANSFER_TOKEN, address_word(token), *to, uint(amount), [0; 32])
    }

    /// The owner's next LMS tree; its identifier is `nextLmsIds().0`.
    pub fn rotate_lms(lms: &lms::PublicKey) -> Self {
        Self::new(ACT_ROTATE_LMS, lms_word(&lms.id), lms.root, [0; 32], [0; 32])
    }

    /// New owner keys (stored first with `storeKey`), with the owner's next
    /// LMS tree. Voids every pending request.
    pub fn rotate_keys(keys: &KeySpec) -> Self {
        let [a, b, c, d] = keys.words();
        Self::new(ACT_ROTATE_KEYS, a, b, c, d)
    }

    /// A new guardian (its first tree's identifier is `nextLmsIds().2`), or none.
    pub fn set_guardian(keys: Option<&KeySpec>) -> Self {
        let [a, b, c, d] = keys.copied().unwrap_or_else(KeySpec::none).words();
        Self::new(ACT_SET_GUARDIAN, a, b, c, d)
    }

    pub fn set_delays(delay: u64, escape_delay: u64) -> Self {
        Self::new(ACT_SET_DELAYS, uint(delay as u128), uint(escape_delay as u128), [0; 32], [0; 32])
    }

    /// Tinybars a day the owner alone may refill gas keys with.
    pub fn set_gas_allowance(tinybar_per_day: u128) -> Self {
        Self::new(ACT_SET_GAS_ALLOWANCE, uint(tinybar_per_day), [0; 32], [0; 32], [0; 32])
    }

    fn words(&self) -> [[u8; 32]; 5] {
        [uint(self.act as u128), self.a, self.b, self.c, self.d]
    }

    /// `keccak256(abi.encode(act, a, b, c, d))`.
    pub fn hash(&self) -> [u8; 32] {
        let w = self.words();
        keccak256(&encode(&w.map(Arg::Word)))
    }
}

/// What a signature signs: `keccak256(abi.encode(DOMAIN, chainid, vault, id,
/// kind, body, nextGas, refill, nonce))`. Guardian cancels and rotations
/// carry no gas key (`refill` is `None`). In the fast lane each signer signs
/// the action's hash with its own kind and nonce.
pub fn digest(
    chain_id: u64,
    vault: &Address,
    wallet: &WalletId,
    kind: Kind,
    body: &[u8; 32],
    refill: Option<&Refill>,
    nonce: u64,
) -> [u8; 32] {
    let (next, tinybar) = refill.map_or(([0u8; 20], 0), |r| (r.next, r.tinybar));
    keccak256(&encode(&[
        Arg::Word(keccak256(DOMAIN_LABEL)),
        Arg::Word(uint(chain_id as u128)),
        Arg::Word(address_word(vault)),
        Arg::Word(*wallet),
        Arg::Word(kind.word()),
        Arg::Word(*body),
        Arg::Word(address_word(&next)),
        Arg::Word(uint(tinybar)),
        Arg::Word(uint(nonce as u128)),
    ]))
}

/// The body of a ticket's cancellation.
pub fn ticket_body(ticket: u64) -> [u8; 32] {
    uint(ticket as u128)
}

/// The body of the guardian's move to a new LMS tree.
pub fn guardian_lms_body(lms: &lms::PublicKey) -> [u8; 32] {
    keccak256(&encode(&[Arg::Word(lms_word(&lms.id)), Arg::Word(lms.root)]))
}

// -- call data -----------------------------------------------------------------

const ACTION: &str = "(uint8,bytes32,bytes32,bytes32,bytes32)";
const GAS: &str = "(address,uint256)";
const KEYSPEC: &str = "(address,address,bytes16,bytes32)";

fn gas_words(refill: &Refill) -> [Arg<'static>; 2] {
    [Arg::Word(address_word(&refill.next)), Arg::Word(uint(refill.tinybar))]
}

pub fn register_call(
    owner: &KeySpec,
    guardian: Option<&KeySpec>,
    delay: u64,
    escape_delay: u64,
    gas_allowance: u128,
    refill: &Refill,
) -> Vec<u8> {
    let g = guardian.copied().unwrap_or_else(KeySpec::none);
    let mut args: Vec<Arg> = owner.words().into_iter().map(Arg::Word).collect();
    args.extend(g.words().into_iter().map(Arg::Word));
    args.push(Arg::Word(uint(delay as u128)));
    args.push(Arg::Word(uint(escape_delay as u128)));
    args.push(Arg::Word(uint(gas_allowance)));
    args.extend(gas_words(refill));
    call(&format!("register({KEYSPEC},{KEYSPEC},uint64,uint64,uint256,{GAS})"), &args)
}

pub fn deposit_call(wallet: &WalletId) -> Vec<u8> {
    call("deposit(bytes32)", &[Arg::Word(*wallet)])
}

/// Take `amount` of `token` from the caller (who has approved the vault) into `wallet`.
pub fn deposit_token_call(wallet: &WalletId, token: &Address, amount: u128) -> Vec<u8> {
    call("depositToken(bytes32,address,uint256)", &[Arg::Word(*wallet), Arg::Word(address_word(token)), Arg::Word(uint(amount))])
}

/// On Hedera, associate the vault with an HTS token.
pub fn associate_call(token: &Address) -> Vec<u8> {
    call("associate(address)", &[Arg::Word(address_word(token))])
}

pub fn request_call(
    wallet: &WalletId,
    action: &Action,
    escape: bool,
    refill: &Refill,
    mldsa_sig: &[u8],
    lms_sig: &[u8],
) -> Vec<u8> {
    let mut args = vec![Arg::Word(*wallet)];
    args.extend(action.words().map(Arg::Word));
    args.push(Arg::Word(uint(escape as u128)));
    args.extend(gas_words(refill));
    args.push(Arg::Bytes(mldsa_sig));
    args.push(Arg::Bytes(lms_sig));
    call(&format!("request(bytes32,{ACTION},bool,{GAS},bytes,bytes)"), &args)
}

pub fn cancel_call(wallet: &WalletId, ticket: u64, refill: &Refill, mldsa_sig: &[u8], lms_sig: &[u8]) -> Vec<u8> {
    let mut args = vec![Arg::Word(*wallet), Arg::Word(uint(ticket as u128))];
    args.extend(gas_words(refill));
    args.push(Arg::Bytes(mldsa_sig));
    args.push(Arg::Bytes(lms_sig));
    call(&format!("cancel(bytes32,uint64,{GAS},bytes,bytes)"), &args)
}

/// The fast lane: `owner` and `guardian` are each `(ML-DSA-87, LMS)` signatures.
pub fn together_call(
    wallet: &WalletId,
    action: &Action,
    refill: &Refill,
    owner: (&[u8], &[u8]),
    guardian: (&[u8], &[u8]),
) -> Vec<u8> {
    let mut args = vec![Arg::Word(*wallet)];
    args.extend(action.words().map(Arg::Word));
    args.extend(gas_words(refill));
    args.extend([Arg::Bytes(owner.0), Arg::Bytes(owner.1), Arg::Bytes(guardian.0), Arg::Bytes(guardian.1)]);
    call(&format!("together(bytes32,{ACTION},{GAS},bytes,bytes,bytes,bytes)"), &args)
}

/// A signer spends its own fast-lane signature alone: `signature` is the one
/// it gave over `Kind::Together` (owner) or `Kind::GuardianTogether`
/// (guardian) for `action` and `refill`, at its current nonce.
pub fn abandon_call(
    wallet: &WalletId,
    by_guardian: bool,
    action: &Action,
    refill: &Refill,
    mldsa_sig: &[u8],
    lms_sig: &[u8],
) -> Vec<u8> {
    let mut args = vec![Arg::Word(*wallet), Arg::Word(uint(by_guardian as u128))];
    args.extend(action.words().map(Arg::Word));
    args.extend(gas_words(refill));
    args.push(Arg::Bytes(mldsa_sig));
    args.push(Arg::Bytes(lms_sig));
    call(&format!("abandon(bytes32,bool,{ACTION},{GAS},bytes,bytes)"), &args)
}

pub fn release_call(wallet: &WalletId, ticket: u64, action: &Action) -> Vec<u8> {
    let mut args = vec![Arg::Word(*wallet), Arg::Word(uint(ticket as u128))];
    args.extend(action.words().map(Arg::Word));
    call(&format!("release(bytes32,uint64,{ACTION})"), &args)
}

pub fn guardian_cancel_call(wallet: &WalletId, ticket: u64, mldsa_sig: &[u8], lms_sig: &[u8]) -> Vec<u8> {
    call(
        "guardianCancel(bytes32,uint64,bytes,bytes)",
        &[Arg::Word(*wallet), Arg::Word(uint(ticket as u128)), Arg::Bytes(mldsa_sig), Arg::Bytes(lms_sig)],
    )
}

pub fn guardian_rotate_lms_call(wallet: &WalletId, lms: &lms::PublicKey, mldsa_sig: &[u8], lms_sig: &[u8]) -> Vec<u8> {
    call(
        "guardianRotateLms(bytes32,bytes16,bytes32,bytes,bytes)",
        &[Arg::Word(*wallet), Arg::Word(lms_word(&lms.id)), Arg::Word(lms.root), Arg::Bytes(mldsa_sig), Arg::Bytes(lms_sig)],
    )
}

pub fn owner_call(wallet: &WalletId) -> Vec<u8> {
    call("owner(bytes32)", &[Arg::Word(*wallet)])
}

pub fn guardian_call(wallet: &WalletId) -> Vec<u8> {
    call("guardian(bytes32)", &[Arg::Word(*wallet)])
}

pub fn config_call(wallet: &WalletId) -> Vec<u8> {
    call("config(bytes32)", &[Arg::Word(*wallet)])
}

pub fn next_lms_ids_call(wallet: &WalletId) -> Vec<u8> {
    call("nextLmsIds(bytes32)", &[Arg::Word(*wallet)])
}

pub fn ticket_call(wallet: &WalletId, ticket: u64) -> Vec<u8> {
    call("tickets(bytes32,uint64)", &[Arg::Word(*wallet), Arg::Word(uint(ticket as u128))])
}

pub fn token_balance_call(wallet: &WalletId, token: &Address) -> Vec<u8> {
    call("tokenBalance(bytes32,address)", &[Arg::Word(*wallet), Arg::Word(address_word(token))])
}

// -- state ---------------------------------------------------------------------

/// A word that holds an unsigned number below 2^128.
pub fn word_u128(w: &[u8]) -> Option<u128> {
    if w.len() < 32 || w[..16].iter().any(|&b| b != 0) {
        return None;
    }
    Some(u128::from_be_bytes(w[16..32].try_into().ok()?))
}

/// One key set as the contract holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeysState {
    pub key: [Address; 2],
    pub nonce: u64,
    pub lms_base: u64,
    pub lms_id: [u8; 16],
    pub tree: u32,
    pub lms_root: [u8; 32],
}

impl KeysState {
    /// The one-time LMS key the next signature must use.
    pub fn next_leaf(&self) -> u64 {
        self.nonce - self.lms_base
    }
}

/// Decode `owner(bytes32)` or `guardian(bytes32)`; `None` when there is no
/// such key set.
pub fn decode_keys(ret: &[u8]) -> Option<KeysState> {
    if ret.len() < 7 * 32 {
        return None;
    }
    let w = |i: usize| &ret[i * 32..i * 32 + 32];
    let key0: Address = w(0)[12..].try_into().ok()?;
    if key0 == [0u8; 20] {
        return None;
    }
    Some(KeysState {
        key: [key0, w(2)[12..].try_into().ok()?],
        nonce: word_u128(w(1))? as u64,
        lms_base: word_u128(w(3))? as u64,
        lms_id: w(4)[..16].try_into().ok()?,
        tree: word_u128(w(5))? as u32,
        lms_root: w(6).try_into().ok()?,
    })
}

/// A wallet's delays (seconds), key epoch, daily gas allowance and what is
/// left of it today, and balance (all tinybars).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Config {
    pub delay: u64,
    pub escape_delay: u64,
    pub epoch: u64,
    pub gas_allowance: u128,
    pub gas_left: u128,
    pub balance: u128,
}

pub fn decode_config(ret: &[u8]) -> Option<Config> {
    if ret.len() < 6 * 32 {
        return None;
    }
    let w = |i: usize| word_u128(&ret[i * 32..i * 32 + 32]);
    Some(Config {
        delay: w(0)? as u64,
        escape_delay: w(1)? as u64,
        epoch: w(2)? as u64,
        gas_allowance: w(3)?,
        gas_left: w(4)?,
        balance: w(5)?,
    })
}

/// The identifiers the next LMS trees must have (`nextLmsIds`): the owner's
/// next tree, the current guardian's next tree, a new guardian's first tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NextLmsIds {
    pub owner: [u8; 16],
    pub guardian: [u8; 16],
    pub new_guardian: [u8; 16],
}

pub fn decode_next_lms_ids(ret: &[u8]) -> Option<NextLmsIds> {
    if ret.len() < 3 * 32 {
        return None;
    }
    let id = |i: usize| -> Option<[u8; 16]> { ret[i * 32..i * 32 + 16].try_into().ok() };
    Some(NextLmsIds { owner: id(0)?, guardian: id(1)?, new_guardian: id(2)? })
}

/// A pending request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub action: [u8; 32],
    pub ready_at: u64,
    pub epoch: u64,
    pub escape: bool,
}

/// Decode `tickets(bytes32,uint64)`; `None` when there is no such request.
pub fn decode_ticket(ret: &[u8]) -> Option<Ticket> {
    if ret.len() < 4 * 32 {
        return None;
    }
    let ready_at = word_u128(&ret[32..64])? as u64;
    (ready_at != 0).then(|| Ticket {
        action: ret[..32].try_into().expect("32 bytes"),
        ready_at,
        epoch: word_u128(&ret[64..96]).unwrap_or(0) as u64,
        escape: ret[127] == 1,
    })
}

// -- signing -------------------------------------------------------------------

/// A signature given with a one-time key. Until the vault has spent that
/// key, the signer gives only the same digest again: a signature that was
/// sent once is public (a reverted transaction still shows it), and a second
/// message under the same one-time LMS key would weaken it. Nor does the
/// signer ever sign with a lower key of the same tree, which keeps a
/// look-alike wallet with the same tree (same context, other roots) from
/// getting signatures with keys already used. Keep the latest `Given` per
/// LMS identifier, on every device, and sign only for wallet IDs computed
/// here. If a co-signer never submits, `abandon` spends the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Given {
    pub lms_id: [u8; 16],
    pub leaf: u64,
    pub digest: [u8; 32],
}

/// Both signatures of one signer, and what they give away.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub mldsa: Vec<u8>,
    pub lms: Vec<u8>,
    pub given: Given,
}

/// How many one-time keys of its tree the owner may use: all of them
/// together with the guardian or without a guardian; alone with a guardian,
/// all but the last eight.
pub fn owner_leaves(together: bool, guarded: bool) -> u64 {
    if together || !guarded { LMS_LEAVES } else { OWNER_LEAVES }
}

/// Whether the owner may sign `action` with the next one-time key the vault
/// holds for it (`leaf`), as the contract will check: the last key it may use
/// alone, and the last key of its tree, only ask for its next tree (with a
/// guardian, alone, as an escape), and are never used for a cancel or an
/// abandon. `action` is `None` for a cancel or an abandon.
pub fn owner_may_sign(leaf: u64, guarded: bool, together: bool, escape: bool, action: Option<&Action>) -> bool {
    let rotation = action.is_some_and(|a| a.act == ACT_ROTATE_LMS || a.act == ACT_ROTATE_KEYS);
    if together {
        return !(leaf + 1 == OWNER_LEAVES || leaf + 1 == LMS_LEAVES) || rotation;
    }
    if leaf + 1 != owner_leaves(false, guarded) {
        return true;
    }
    action.is_some() && rotation && (escape || !guarded)
}

/// How many the guardian may use: all of them for its own LMS rotation, all
/// but the last two otherwise.
pub fn guardian_leaves(rotation: bool) -> u64 {
    if rotation { LMS_LEAVES } else { GUARDIAN_LEAVES }
}

fn sign_with(
    mldsa: &mldsa::MlDsaKey,
    tree: &lms::Signer,
    keys: &KeysState,
    digest: &[u8; 32],
    leaves: u64,
    last: Option<&Given>,
) -> Result<Signature> {
    let pk = tree.public_key();
    if keys.lms_id != pk.id || keys.lms_root != pk.root {
        return Err(WalletError::WrongLmsTree);
    }
    let leaf = keys.next_leaf();
    if leaf >= leaves {
        return Err(WalletError::OneTimeKeysUsedUp);
    }
    if let Some(l) = last
        && l.lms_id == pk.id
        && (leaf < l.leaf || (leaf == l.leaf && l.digest != *digest))
    {
        return Err(WalletError::PendingOperation);
    }
    Ok(Signature {
        mldsa: mldsa.sign(MLDSA_CONTEXT, digest),
        lms: tree.sign(leaf as u32, digest),
        given: Given { lms_id: pk.id, leaf, digest: *digest },
    })
}

impl Wallet {
    /// The code hashes of the owner's stored ML-DSA-87 key halves.
    pub fn key_hashes(&self) -> [[u8; 32]; 2] {
        key_hashes(self.expanded_key())
    }

    /// The owner's LMS tree with identifier `id` in a guarded vault (about
    /// 60 ms to build). It comes from the wallet seed under a label of its
    /// own, so it shares no one-time key with vault v2's trees.
    pub fn guarded_tree(&self, id: &[u8; 16]) -> lms::Signer {
        let s = kdf::derive::<32>(&self.seed[..], format!("cq/guarded/v1/owner-lms/{}", hex::encode(id)).as_bytes());
        lms::Signer::new(*s, *id)
    }

    /// Sign a guarded-vault digest with the owner keys: ML-DSA-87 and the
    /// next one-time key of `tree`, as `keys` (the contract's state) says.
    /// `last` is the owner's previous signature, if the vault has not spent
    /// its key yet.
    pub fn sign_guarded(
        &self,
        tree: &lms::Signer,
        keys: &KeysState,
        digest: &[u8; 32],
        leaves: u64,
        last: Option<&Given>,
    ) -> Result<Signature> {
        sign_with(&self.mldsa, tree, keys, digest, leaves, last)
    }
}

/// The keys one person holds as a guardian: an ML-DSA-87 key shared by every
/// wallet they guard, and an LMS tree per identifier the vault names.
pub struct Guardian {
    seed: Zeroizing<[u8; 32]>,
    mldsa: mldsa::MlDsaKey,
    key: [Vec<u8>; 2],
}

impl Guardian {
    pub fn new(seed: &[u8; 32]) -> Self {
        let ml = kdf::derive::<32>(seed, b"cq/guardian/v1/ml-dsa-87");
        let mldsa = mldsa::MlDsaKey::from_seed(*ml);
        let key = mldsa::expanded_key(&mldsa.public_key());
        Self { seed: Zeroizing::new(*seed), mldsa, key }
    }

    /// The guardian's LMS tree with identifier `id` (about 60 ms to build).
    pub fn tree(&self, id: &[u8; 16]) -> lms::Signer {
        let s = kdf::derive::<32>(&self.seed[..], format!("cq/guardian/v1/lms/{}", hex::encode(id)).as_bytes());
        lms::Signer::new(*s, *id)
    }

    pub fn expanded_key(&self) -> &[Vec<u8>; 2] {
        &self.key
    }

    pub fn key_hashes(&self) -> [[u8; 32]; 2] {
        key_hashes(&self.key)
    }

    /// Sign a guarded-vault digest with the next one-time key of `tree`, as
    /// `keys` (the contract's state for this guardian) says.
    pub fn sign(
        &self,
        tree: &lms::Signer,
        keys: &KeysState,
        digest: &[u8; 32],
        leaves: u64,
        last: Option<&Given>,
    ) -> Result<Signature> {
        sign_with(&self.mldsa, tree, keys, digest, leaves, last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digests_bind_kind_body_and_nonce() {
        let vault = [7u8; 20];
        let id = [9u8; 32];
        let body = Action::send(&[1u8; 20], 5).hash();
        let d = digest(296, &vault, &id, Kind::Request, &body, None, 0);
        assert_ne!(d, digest(296, &vault, &id, Kind::Escape, &body, None, 0));
        assert_ne!(d, digest(296, &vault, &id, Kind::Request, &body, None, 1));
        assert_ne!(d, digest(295, &vault, &id, Kind::Request, &body, None, 0));
        assert_ne!(
            digest(296, &vault, &id, Kind::Together, &body, None, 0),
            digest(296, &vault, &id, Kind::GuardianTogether, &body, None, 0)
        );
        assert_ne!(body, Action::send(&[1u8; 20], 6).hash());
    }

    #[test]
    fn the_last_keys_only_rotate() {
        let send = Action::send(&[1; 20], 1);
        let rotate = Action::rotate_lms(&lms::PublicKey { id: [1; 16], root: [2; 32] });
        // With a guardian, alone: the last key asks for the next tree, as an escape.
        assert!(owner_may_sign(OWNER_LEAVES - 2, true, false, false, Some(&send)));
        assert!(!owner_may_sign(OWNER_LEAVES - 1, true, false, false, Some(&send)));
        assert!(!owner_may_sign(OWNER_LEAVES - 1, true, false, false, Some(&rotate)));
        assert!(owner_may_sign(OWNER_LEAVES - 1, true, false, true, Some(&rotate)));
        assert!(!owner_may_sign(OWNER_LEAVES - 1, true, false, false, None), "no cancel, no abandon");
        // Without one, the last key of the tree.
        assert!(owner_may_sign(OWNER_LEAVES - 1, false, false, false, Some(&send)));
        assert!(owner_may_sign(LMS_LEAVES - 1, false, false, false, Some(&rotate)));
        assert!(!owner_may_sign(LMS_LEAVES - 1, false, false, false, None));
        // Together: the owner's last key alone and the tree's last key rotate.
        assert!(!owner_may_sign(OWNER_LEAVES - 1, true, true, false, Some(&send)));
        assert!(owner_may_sign(OWNER_LEAVES, true, true, false, Some(&send)));
        assert!(!owner_may_sign(LMS_LEAVES - 1, true, true, false, Some(&send)));
        assert!(owner_may_sign(LMS_LEAVES - 1, true, true, false, Some(&rotate)));
    }

    #[test]
    fn identifiers_are_fixed_by_wallet_role_generation_and_tree() {
        let owner = [[1u8; 32]; 2];
        let guardian = [[2u8; 32]; 2];
        let vault = [7u8; 20];
        let ctx = wallet_context(296, &vault, &owner, Some(&guardian), DAY, 30 * DAY, DEFAULT_GAS_ALLOWANCE);
        assert_ne!(ctx, wallet_context(296, &vault, &owner, None, DAY, 30 * DAY, DEFAULT_GAS_ALLOWANCE));
        assert_ne!(ctx, wallet_context(295, &vault, &owner, Some(&guardian), DAY, 30 * DAY, DEFAULT_GAS_ALLOWANCE));
        assert_ne!(ctx, wallet_context(296, &[8u8; 20], &owner, Some(&guardian), DAY, 30 * DAY, DEFAULT_GAS_ALLOWANCE));
        assert_ne!(ctx, wallet_context(296, &vault, &owner, Some(&guardian), HOUR, 30 * DAY, DEFAULT_GAS_ALLOWANCE));
        assert_ne!(ctx, wallet_context(296, &vault, &owner, Some(&guardian), DAY, 30 * DAY, 0));
        let ids = [
            lms_id_for(&ctx, Role::Owner, 0, 0),
            lms_id_for(&ctx, Role::Owner, 0, 1),
            lms_id_for(&ctx, Role::Guardian, 1, 0),
            lms_id_for(&ctx, Role::Guardian, 2, 0),
            lms_id_for(&ctx, Role::Guardian, 1, 1),
        ];
        for (i, a) in ids.iter().enumerate() {
            for b in &ids[i + 1..] {
                assert_ne!(a, b);
            }
        }
        let root = [3u8; 32];
        assert_ne!(wallet_id(&ctx, &root, None), wallet_id(&ctx, &root, Some(&[4u8; 32])));
    }
}
