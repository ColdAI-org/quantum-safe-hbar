//! The on-chain vault (`contracts/src/ColdVault.sol`, v2): call data, the
//! digest both post-quantum signatures sign, and decoding of its events and
//! state.

use crate::evm::{Address, keccak256};
use crate::lms;

/// The vault's `MESSAGE_PRICE` for `OP_BUY_MESSAGES`: 0.1 HBAR (10,000,000
/// tinybars), from the per-message pricing. The apps now sell a subscription
/// and pay it with `OP_TRANSFER` to the treasury; the operation stays here
/// because the deployed contract still has it.
pub const MESSAGE_PRICE_TINYBAR: u128 = 10_000_000;
/// The ML-DSA context string the vault verifies with.
pub const MLDSA_CONTEXT: &[u8] = b"cold-quantum/vault/v2";
const DOMAIN_LABEL: &[u8] = b"cold-quantum/vault/v2";

pub const OP_SEND: u8 = 1;
pub const OP_BUY_MESSAGES: u8 = 2;
pub const OP_ROTATE_LMS: u8 = 3;
pub const OP_TRANSFER: u8 = 4;
pub const OP_SET_PAYMENT_ADDRESS: u8 = 5;

pub type WalletId = [u8; 32];

/// An operation the wallet's owner signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// Send tinybars from the vault to an address.
    Send { to: Address, tinybar: u128 },
    /// Buy messages at 0.1 HBAR each; the HBAR goes to ColdAI's vault wallet.
    /// (The deployed contract's older pricing; the apps no longer use it.)
    BuyMessages { messages: u64 },
    /// Switch to a fresh LMS tree before the one-time keys run out.
    RotateLms { id: [u8; 16], root: [u8; 32] },
    /// Move tinybars to another vault wallet: post-quantum end to end.
    Transfer { to: WalletId, tinybar: u128 },
    /// ColdAI's treasury wallet only: where memo payments go from now on.
    SetPaymentAddress { address: Address },
}

impl Op {
    pub fn code(&self) -> u8 {
        match self {
            Op::Send { .. } => OP_SEND,
            Op::BuyMessages { .. } => OP_BUY_MESSAGES,
            Op::RotateLms { .. } => OP_ROTATE_LMS,
            Op::Transfer { .. } => OP_TRANSFER,
            Op::SetPaymentAddress { .. } => OP_SET_PAYMENT_ADDRESS,
        }
    }

    /// The two words the digest binds (`a`, `b` in the contract).
    pub fn words(&self) -> ([u8; 32], [u8; 32]) {
        match self {
            Op::Send { to, tinybar } => (address_word(to), uint(*tinybar)),
            Op::BuyMessages { messages } => (uint(*messages as u128), uint(*messages as u128 * MESSAGE_PRICE_TINYBAR)),
            Op::RotateLms { id, root } => {
                let mut a = [0u8; 32];
                a[..16].copy_from_slice(id);
                (a, *root)
            }
            Op::Transfer { to, tinybar } => (*to, uint(*tinybar)),
            Op::SetPaymentAddress { address } => (address_word(address), [0u8; 32]),
        }
    }

    /// Tinybars the operation takes from the wallet.
    pub fn cost(&self) -> u128 {
        match self {
            Op::Send { tinybar, .. } | Op::Transfer { tinybar, .. } => *tinybar,
            Op::BuyMessages { messages } => *messages as u128 * MESSAGE_PRICE_TINYBAR,
            Op::RotateLms { .. } | Op::SetPaymentAddress { .. } => 0,
        }
    }
}

/// The one-time gas key the operation hands over to: its address and the
/// tinybars the vault sends it (both signed).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refill {
    pub next: Address,
    pub tinybar: u128,
}

// -- ABI -------------------------------------------------------------------

pub fn uint(v: u128) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[16..].copy_from_slice(&v.to_be_bytes());
    w
}

pub fn address_word(a: &Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

pub fn selector(signature: &str) -> [u8; 4] {
    keccak256(signature.as_bytes())[..4].try_into().expect("4 bytes")
}

/// A function argument: a static word, dynamic `bytes`, or a dynamic array
/// of static words (`address[]`, `bytes32[]`, `uint256[]`).
pub enum Arg<'a> {
    Word([u8; 32]),
    Bytes(&'a [u8]),
    Words(&'a [[u8; 32]]),
}

/// `abi.encode(args...)`.
pub fn encode(args: &[Arg]) -> Vec<u8> {
    let mut head = Vec::new();
    let mut tail = Vec::new();
    let head_len = 32 * args.len();
    for a in args {
        match a {
            Arg::Word(w) => head.extend_from_slice(w),
            Arg::Bytes(b) => {
                head.extend_from_slice(&uint((head_len + tail.len()) as u128));
                tail.extend_from_slice(&uint(b.len() as u128));
                tail.extend_from_slice(b);
                tail.resize(tail.len().div_ceil(32) * 32, 0);
            }
            Arg::Words(ws) => {
                head.extend_from_slice(&uint((head_len + tail.len()) as u128));
                tail.extend_from_slice(&uint(ws.len() as u128));
                for w in ws.iter() {
                    tail.extend_from_slice(w);
                }
            }
        }
    }
    head.extend(tail);
    head
}

pub fn call(signature: &str, args: &[Arg]) -> Vec<u8> {
    let mut out = selector(signature).to_vec();
    out.extend(encode(args));
    out
}

// -- the vault ---------------------------------------------------------------

/// What the vault commits to for one half of the key: the code hash of its
/// SSTORE2 data contract, `keccak256(0x00 ‖ data)`.
pub fn key_hash(chunk: &[u8]) -> [u8; 32] {
    let mut code = Vec::with_capacity(chunk.len() + 1);
    code.push(0);
    code.extend_from_slice(chunk);
    keccak256(&code)
}

/// The wallet's ID: `keccak256(abi.encode(DOMAIN, key0Hash, key1Hash, lmsId, lmsRoot))`.
pub fn wallet_id(key: &[Vec<u8>; 2], lms: &lms::PublicKey) -> WalletId {
    let mut lms_id = [0u8; 32];
    lms_id[..16].copy_from_slice(&lms.id);
    keccak256(&encode(&[
        Arg::Word(keccak256(DOMAIN_LABEL)),
        Arg::Word(key_hash(&key[0])),
        Arg::Word(key_hash(&key[1])),
        Arg::Word(lms_id),
        Arg::Word(lms.root),
    ]))
}

/// What both signatures sign: `keccak256(abi.encode(DOMAIN, chainid, vault,
/// id, op, a, b, nextGas, refill, nonce))`.
pub fn digest(chain_id: u64, vault: &Address, wallet: &WalletId, op: &Op, refill: &Refill, nonce: u64) -> [u8; 32] {
    let (a, b) = op.words();
    keccak256(&encode(&[
        Arg::Word(keccak256(DOMAIN_LABEL)),
        Arg::Word(uint(chain_id as u128)),
        Arg::Word(address_word(vault)),
        Arg::Word(*wallet),
        Arg::Word(uint(op.code() as u128)),
        Arg::Word(a),
        Arg::Word(b),
        Arg::Word(address_word(&refill.next)),
        Arg::Word(uint(refill.tinybar)),
        Arg::Word(uint(nonce as u128)),
    ]))
}

pub fn store_key_call(chunk: &[u8]) -> Vec<u8> {
    call("storeKey(bytes)", &[Arg::Bytes(chunk)])
}

pub fn register_call(key: &[Address; 2], lms: &lms::PublicKey, refill: &Refill) -> Vec<u8> {
    let mut id = [0u8; 32];
    id[..16].copy_from_slice(&lms.id);
    call(
        "register(address,address,bytes16,bytes32,address,uint256)",
        &[
            Arg::Word(address_word(&key[0])),
            Arg::Word(address_word(&key[1])),
            Arg::Word(id),
            Arg::Word(lms.root),
            Arg::Word(address_word(&refill.next)),
            Arg::Word(uint(refill.tinybar)),
        ],
    )
}

pub fn deposit_call(wallet: &WalletId) -> Vec<u8> {
    call("deposit(bytes32)", &[Arg::Word(*wallet)])
}

/// The call data for a signed operation.
pub fn execute_call(wallet: &WalletId, op: &Op, refill: &Refill, mldsa_sig: &[u8], lms_sig: &[u8]) -> Vec<u8> {
    let (a, b) = op.words();
    call(
        "execute(bytes32,uint8,bytes32,bytes32,address,uint256,bytes,bytes)",
        &[
            Arg::Word(*wallet),
            Arg::Word(uint(op.code() as u128)),
            Arg::Word(a),
            Arg::Word(b),
            Arg::Word(address_word(&refill.next)),
            Arg::Word(uint(refill.tinybar)),
            Arg::Bytes(mldsa_sig),
            Arg::Bytes(lms_sig),
        ],
    )
}

/// The operation code in `execute` call data.
pub fn execute_call_op(data: &[u8]) -> Option<u8> {
    (data.len() >= 4 + 64 && data[..4] == selector("execute(bytes32,uint8,bytes32,bytes32,address,uint256,bytes,bytes)"))
        .then(|| data[4 + 63])
}

pub fn wallets_call(wallet: &WalletId) -> Vec<u8> {
    call("wallets(bytes32)", &[Arg::Word(*wallet)])
}

pub fn payment_address_call() -> Vec<u8> {
    call("paymentAddress()", &[])
}

pub fn treasury_call() -> Vec<u8> {
    call("treasury()", &[])
}

pub fn payment_window_call(address: &Address) -> Vec<u8> {
    call("paymentWindows(address)", &[Arg::Word(address_word(address))])
}

/// When a payment address was in use: `(since, until)` in Unix seconds,
/// `until` 0 while current; `None` if it never was one.
pub fn decode_payment_window(ret: &[u8]) -> Option<(u64, u64)> {
    if ret.len() < 64 {
        return None;
    }
    let since = word_u128(&ret[..32])? as u64;
    let until = word_u128(&ret[32..64])? as u64;
    (since != 0).then_some((since, until))
}

/// A wallet as the vault holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletState {
    pub key: [Address; 2],
    pub lms_id: [u8; 16],
    pub lms_root: [u8; 32],
    pub nonce: u64,
    pub lms_base: u64,
    /// Tinybars.
    pub balance: u128,
}

impl WalletState {
    /// The one-time LMS key the next operation must use.
    pub fn next_leaf(&self) -> u64 {
        self.nonce - self.lms_base
    }
}

fn word_u128(w: &[u8]) -> Option<u128> {
    if w[..16].iter().any(|&b| b != 0) {
        return None;
    }
    Some(u128::from_be_bytes(w[16..32].try_into().ok()?))
}

/// An address returned in a word.
pub fn decode_address(ret: &[u8]) -> Option<Address> {
    ret.get(12..32)?.try_into().ok()
}

/// Decode the `wallets(bytes32)` return value: `(key0, nonce, key1,
/// lmsBase, lmsId, lmsRoot, balance)`; `None` for an unknown wallet.
pub fn decode_wallet(ret: &[u8]) -> Option<WalletState> {
    if ret.len() < 7 * 32 {
        return None;
    }
    let w = |i: usize| &ret[i * 32..i * 32 + 32];
    let key0: Address = w(0)[12..].try_into().ok()?;
    if key0 == [0u8; 20] {
        return None;
    }
    Some(WalletState {
        key: [key0, w(2)[12..].try_into().ok()?],
        nonce: word_u128(w(1))? as u64,
        lms_base: word_u128(w(3))? as u64,
        lms_id: w(4)[..16].try_into().ok()?,
        lms_root: w(5).try_into().ok()?,
        balance: word_u128(w(6))?,
    })
}

/// Event signatures, for matching receipt logs (`topics[0]`).
pub mod events {
    use crate::evm::keccak256;

    pub fn key_stored() -> [u8; 32] {
        keccak256(b"KeyStored(address,bytes32)")
    }
    pub fn registered() -> [u8; 32] {
        keccak256(b"Registered(bytes32,address,address,bytes16,bytes32)")
    }
    pub fn deposited() -> [u8; 32] {
        keccak256(b"Deposited(bytes32,address,uint256)")
    }
    pub fn sent() -> [u8; 32] {
        keccak256(b"Sent(bytes32,address,uint256,uint64)")
    }
    pub fn transferred() -> [u8; 32] {
        keccak256(b"Transferred(bytes32,bytes32,uint256,uint64)")
    }
    pub fn messages_bought() -> [u8; 32] {
        keccak256(b"MessagesBought(bytes32,uint256,uint256,uint64)")
    }
    pub fn lms_rotated() -> [u8; 32] {
        keccak256(b"LmsRotated(bytes32,bytes16,bytes32,uint64)")
    }
    pub fn payment_address_set() -> [u8; 32] {
        keccak256(b"PaymentAddressSet(address,uint64)")
    }
    pub fn gas_refilled() -> [u8; 32] {
        keccak256(b"GasRefilled(bytes32,address,uint256,uint64)")
    }
    pub fn failed() -> [u8; 32] {
        keccak256(b"Failed(bytes32,uint8,uint64,bytes32)")
    }
    pub fn deployed() -> [u8; 32] {
        keccak256(b"Deployed(address,bytes32)")
    }
}

/// A log entry from a receipt.
#[derive(Clone, Debug)]
pub struct Log {
    pub address: Address,
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}

/// How many messages a purchase bought, from its receipt logs: the vault's
/// `MessagesBought` event for this wallet.
pub fn messages_bought(logs: &[Log], vault: &Address, wallet: &WalletId) -> Option<u64> {
    let topic = events::messages_bought();
    logs.iter().find_map(|l| {
        if &l.address != vault || l.topics.len() != 2 || l.topics[0] != topic || &l.topics[1] != wallet || l.data.len() < 96 {
            return None;
        }
        let messages = word_u128(&l.data[..32])?;
        let amount = word_u128(&l.data[32..64])?;
        (amount == messages * MESSAGE_PRICE_TINYBAR).then_some(messages as u64)
    })
}

/// Where a transfer to another vault wallet went and how much it moved, from
/// its receipt logs: the vault's `Transferred` event for this wallet.
pub fn transferred(logs: &[Log], vault: &Address, wallet: &WalletId) -> Option<(WalletId, u128)> {
    let topic = events::transferred();
    logs.iter().find_map(|l| {
        if &l.address != vault || l.topics.len() != 3 || l.topics[0] != topic || &l.topics[1] != wallet || l.data.len() < 64 {
            return None;
        }
        Some((l.topics[2], word_u128(&l.data[..32])?))
    })
}

/// The data contract a `storeKey` call created, from its receipt logs.
pub fn stored_key(logs: &[Log], vault: &Address) -> Option<Address> {
    let topic = events::key_stored();
    logs.iter().find_map(|l| {
        (&l.address == vault && l.topics.first() == Some(&topic) && l.data.len() >= 64)
            .then(|| l.data[12..32].try_into().ok())
            .flatten()
    })
}

/// The reason a signed operation failed, if the vault reported one.
pub fn failure(logs: &[Log], vault: &Address, wallet: &WalletId) -> Option<String> {
    let topic = events::failed();
    logs.iter().find_map(|l| {
        if &l.address != vault || l.topics.len() != 2 || l.topics[0] != topic || &l.topics[1] != wallet || l.data.len() < 96 {
            return None;
        }
        let reason = &l.data[64..96];
        let end = reason.iter().position(|&b| b == 0).unwrap_or(32);
        Some(String::from_utf8_lossy(&reason[..end]).into_owned())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transfers_are_read_from_receipts() {
        let (vault, wallet, to) = ([7u8; 20], [1u8; 32], [2u8; 32]);
        let mut data = uint(4_500_000_000).to_vec();
        data.extend_from_slice(&uint(3));
        let log = Log { address: vault, topics: vec![events::transferred(), wallet, to], data };
        assert_eq!(transferred(std::slice::from_ref(&log), &vault, &wallet), Some((to, 4_500_000_000)));
        assert_eq!(transferred(std::slice::from_ref(&log), &vault, &[9u8; 32]), None, "another wallet's transfer");
        assert_eq!(transferred(&[log], &[8u8; 20], &wallet), None, "another contract's event");
    }

    #[test]
    fn selectors_match_solidity() {
        // Well-known selectors, to check the hashing.
        assert_eq!(hex::encode(selector("transfer(address,uint256)")), "a9059cbb");
        assert_eq!(hex::encode(selector("balanceOf(address)")), "70a08231");
    }

    #[test]
    fn dynamic_bytes_are_encoded_with_offsets() {
        let enc = encode(&[Arg::Word(uint(7)), Arg::Bytes(b"abc"), Arg::Bytes(&[1u8; 33])]);
        assert_eq!(enc.len(), 3 * 32 + (32 + 32) + (32 + 64));
        assert_eq!(enc[32..64], uint(96));
        assert_eq!(enc[64..96], uint(160));
        assert_eq!(enc[96..128], uint(3));
        assert_eq!(&enc[128..131], b"abc");
        assert_eq!(enc[160..192], uint(33));
    }

    #[test]
    fn the_operation_is_read_back_from_call_data() {
        let r = Refill { next: [5u8; 20], tinybar: 1 };
        for op in [Op::Send { to: [1u8; 20], tinybar: 2 }, Op::BuyMessages { messages: 3 }] {
            assert_eq!(execute_call_op(&execute_call(&[1u8; 32], &op, &r, b"m", b"l")), Some(op.code()));
        }
        assert_eq!(execute_call_op(&deposit_call(&[1u8; 32])), None);
    }

    #[test]
    fn digests_bind_everything() {
        let w = [1u8; 32];
        let v = [2u8; 20];
        let op = Op::BuyMessages { messages: 200 };
        let r = Refill { next: [5u8; 20], tinybar: 600_000_000 };
        let d = digest(296, &v, &w, &op, &r, 0);
        assert_ne!(d, digest(295, &v, &w, &op, &r, 0));
        assert_ne!(d, digest(296, &[3u8; 20], &w, &op, &r, 0));
        assert_ne!(d, digest(296, &v, &[4u8; 32], &op, &r, 0));
        assert_ne!(d, digest(296, &v, &w, &Op::BuyMessages { messages: 201 }, &r, 0));
        assert_ne!(d, digest(296, &v, &w, &op, &r, 1));
        assert_ne!(d, digest(296, &v, &w, &Op::Send { to: [0u8; 20], tinybar: 2_000_000_000 }, &r, 0));
        assert_ne!(d, digest(296, &v, &w, &op, &Refill { next: [6u8; 20], ..r }, 0));
        assert_ne!(d, digest(296, &v, &w, &op, &Refill { tinybar: 1, ..r }, 0));
        assert_ne!(d, digest(296, &v, &w, &Op::Transfer { to: [0u8; 32], tinybar: 2_000_000_000 }, &r, 0));
    }
}
