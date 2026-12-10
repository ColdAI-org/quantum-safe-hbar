//! Cold Quantum's post-quantum HBAR wallet.
//!
//! Hedera accounts are secured by Ed25519 or secp256k1 keys today, which a
//! large quantum computer could break. This wallet keeps HBAR in a smart
//! contract instead (`contracts/src/ColdVault.sol`) that moves money only
//! when two post-quantum signatures check out on-chain:
//!
//! * **ML-DSA-87** (FIPS 204, lattice-based, NIST category 5), verified by
//!   `ColdMLDSA87.sol`;
//! * **LMS** (RFC 8554, hash-based), verified by `LMS.sol`.
//!
//! Forging an operation needs both broken. No change to Hedera itself is
//! needed: it all runs in Hedera's EVM.
//!
//! Classical secp256k1 keys still pay gas (Hedera has no post-quantum account
//! keys yet), but never control the money and are used once each: every
//! signed operation names the next gas key and the HBAR the vault sends it,
//! and sweeps what the sending key has left into the vault. A gas key's
//! public key is only revealed once it has done its job.
//!
//! All keys derive from the account's 32-byte master seed, so the Cold
//! Quantum recovery key restores the wallet too.

pub mod evm;
pub mod guarded;
pub mod haven;
pub mod lms;
pub mod mldsa;
pub mod rpc;
pub mod vault;

use std::time::Duration;

use cq_core::kdf;
use zeroize::Zeroizing;

pub use evm::{Address, FeeKey};
pub use rpc::{Receipt, Rpc, RpcError};
pub use vault::{Op, Refill, WalletId, WalletState};

#[derive(Debug, thiserror::Error)]
pub enum WalletError {
    #[error(transparent)]
    Rpc(#[from] RpcError),
    #[error("this wallet is not registered with the vault yet")]
    NotRegistered,
    #[error("the vault holds another LMS key for this wallet: rotate or restore the right tree")]
    WrongLmsTree,
    #[error("all 1,024 one-time keys of this LMS tree are used: rotate to a new tree")]
    OneTimeKeysUsedUp,
    #[error("an earlier operation was signed but not confirmed: send it again before a new one")]
    PendingOperation,
    #[error("the vault holds {have} tinybars; {need} are needed")]
    InsufficientBalance { have: u128, need: u128 },
    #[error("the gas account {address} holds {have} tinybars; this needs about {need} for gas")]
    GasAccountLow { address: String, have: u128, need: u128 },
    #[error("the transaction failed: {0}")]
    Failed(String),
}

pub type Result<T> = std::result::Result<T, WalletError>;

/// Gas limits that cover each call with room to spare (measured on Hedera
/// testnet; see `contracts/deployments/testnet-demo.json`). Hedera charges
/// the gas used, but its relay wants the whole limit covered up front.
pub mod gas {
    /// Storing one half of the expanded ML-DSA-87 key (5.0–5.35 million).
    pub const STORE_KEY: u64 = 5_900_000;
    /// Registering, including creating gas key 1's account (0.77 million).
    pub const REGISTER: u64 = 1_000_000;
    pub const DEPOSIT: u64 = 100_000;
    /// A signed operation: the ML-DSA-87 and LMS checks, creating the next
    /// gas key's account, and the operation (4.56–4.58 million).
    pub const SIGNED_OP: u64 = 4_850_000;
    /// A send, which may also create the recipient's account.
    pub const SEND_OP: u64 = 5_600_000;

    /// The limit for a signed operation with code `op`.
    pub fn for_op(op: u8) -> u64 {
        if op == crate::vault::OP_SEND { SEND_OP } else { SIGNED_OP }
    }
}

fn lms_tree(seed: &[u8; 32], tree: u32) -> lms::Signer {
    let label = |what: &str| format!("cq/v2/wallet/lms/{tree}/{what}");
    let s = kdf::derive::<32>(seed, label("seed").as_bytes());
    let id = kdf::derive::<16>(seed, label("id").as_bytes());
    lms::Signer::new(*s, *id)
}

/// The public key of LMS tree `tree` (builds the tree: about 60 ms).
pub fn lms_tree_public_key(seed: &[u8; 32], tree: u32) -> lms::PublicKey {
    lms_tree(seed, tree).public_key()
}

/// The LMS identifier of tree `tree`, cheap to compute (no Merkle tree).
pub fn lms_tree_id(seed: &[u8; 32], tree: u32) -> [u8; 16] {
    *kdf::derive::<16>(seed, format!("cq/v2/wallet/lms/{tree}/id").as_bytes())
}

/// What the owner signed for one operation: keep it until the operation is
/// confirmed, so a lost transaction is sent again rather than replaced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Signed {
    pub nonce: u64,
    pub digest: [u8; 32],
    /// The refill signed for the next gas key, reused if the same operation
    /// has to be signed again.
    #[serde(default)]
    pub refill: u128,
}

pub struct Wallet {
    seed: Zeroizing<[u8; 32]>,
    mldsa: mldsa::MlDsaKey,
    key: [Vec<u8>; 2],
    lms: lms::Signer,
    tree: u32,
    id: WalletId,
}

impl Wallet {
    /// The wallet as first registered (LMS tree 0). Takes about a second:
    /// the LMS tree has 1,024 one-time keys.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let ml = kdf::derive::<32>(seed, b"cq/v2/wallet/ml-dsa-87");
        let mldsa = mldsa::MlDsaKey::from_seed(*ml);
        let key = mldsa::expanded_key(&mldsa.public_key());
        let lms = lms_tree(seed, 0);
        let id = vault::wallet_id(&key, &lms.public_key());
        Self { seed: Zeroizing::new(*seed), mldsa, key, lms, tree: 0, id }
    }

    /// Switch signing to LMS tree `tree` (after a rotation); the wallet's ID
    /// stays the one it was registered with.
    pub fn use_tree(&mut self, tree: u32) {
        if tree != self.tree {
            self.lms = lms_tree(&self.seed, tree);
            self.tree = tree;
        }
    }

    pub fn tree(&self) -> u32 {
        self.tree
    }

    /// The vault's name for this wallet.
    pub fn id(&self) -> WalletId {
        self.id
    }

    /// One-time gas key `index`. Key 0 registers the wallet; the operation
    /// with nonce n is sent by key n + 1 and hands over to key n + 2.
    pub fn gas_key(&self, index: u64) -> FeeKey {
        let mut n = 0u32;
        loop {
            let s = kdf::derive::<32>(&self.seed[..], format!("cq/v2/wallet/gas-secp256k1/{index}/{n}").as_bytes());
            if let Some(k) = FeeKey::from_bytes(&s) {
                return k;
            }
            n += 1;
        }
    }

    /// Which gas key pays next: 0 before registration, then nonce + 1.
    pub fn gas_index(state: Option<&WalletState>) -> u64 {
        state.map_or(0, |s| s.nonce + 1)
    }

    /// The two halves of the expanded ML-DSA-87 key the vault stores.
    pub fn expanded_key(&self) -> &[Vec<u8>; 2] {
        &self.key
    }

    pub fn mldsa_public_key(&self) -> Vec<u8> {
        self.mldsa.public_key()
    }

    pub fn lms_public_key(&self) -> lms::PublicKey {
        self.lms.public_key()
    }

    /// Sign `op` as the wallet's next operation, handing over to `refill`.
    /// `last` is what this device signed before (if it was never confirmed,
    /// only the same operation may be signed again: LMS keys are one-time).
    pub fn sign(
        &self,
        chain_id: u64,
        vault_address: &Address,
        state: &WalletState,
        op: &Op,
        refill: &Refill,
        last: Option<Signed>,
    ) -> Result<(Signed, Vec<u8>, Vec<u8>)> {
        let pk = self.lms.public_key();
        if state.lms_id != pk.id || state.lms_root != pk.root {
            return Err(WalletError::WrongLmsTree);
        }
        let leaf = state.next_leaf();
        if leaf >= lms::LEAVES as u64 {
            return Err(WalletError::OneTimeKeysUsedUp);
        }
        let digest = vault::digest(chain_id, vault_address, &self.id, op, refill, state.nonce);
        if let Some(l) = last
            && l.nonce == state.nonce
            && l.digest != digest
        {
            return Err(WalletError::PendingOperation);
        }
        let mldsa_sig = self.mldsa.sign(vault::MLDSA_CONTEXT, &digest);
        let lms_sig = self.lms.sign(leaf as u32, &digest);
        Ok((Signed { nonce: state.nonce, digest, refill: refill.tinybar }, mldsa_sig, lms_sig))
    }
}

/// How much HBAR a transaction attaches.
#[derive(Clone, Copy, Debug)]
enum Value {
    Exact(u128),
    /// Everything the gas key holds beyond the gas reserve.
    Sweep,
}

/// A vault deployment on one network.
pub struct Vault {
    pub rpc: Rpc,
    pub chain_id: u64,
    pub address: Address,
}

impl Vault {
    pub fn new(rpc: Rpc, chain_id: u64, address: Address) -> Self {
        Self { rpc, chain_id, address }
    }

    /// The wallet's state, or `None` before it is registered.
    pub async fn state(&self, id: &WalletId) -> Result<Option<WalletState>> {
        let ret = self.rpc.call(None, &self.address, &vault::wallets_call(id)).await?;
        Ok(vault::decode_wallet(&ret))
    }

    /// ColdAI's own wallet in the vault, which subscription payments go to.
    pub async fn treasury(&self) -> Result<WalletId> {
        let ret = self.rpc.call(None, &self.address, &vault::treasury_call()).await?;
        ret.get(..32).and_then(|w| w.try_into().ok()).ok_or_else(|| RpcError::Bad("treasury()".into()).into())
    }

    /// Where memo payments go, as ColdAI's treasury wallet last named it.
    pub async fn payment_address(&self) -> Result<Option<Address>> {
        let ret = self.rpc.call(None, &self.address, &vault::payment_address_call()).await?;
        Ok(vault::decode_address(&ret).filter(|a| a != &[0u8; 20]))
    }

    /// When `address` was ColdAI's payment address: `(since, until)` in Unix
    /// seconds, `until` 0 while it still is.
    pub async fn payment_window(&self, address: &Address) -> Result<Option<(u64, u64)>> {
        let ret = self.rpc.call(None, &self.address, &vault::payment_window_call(address)).await?;
        Ok(vault::decode_payment_window(&ret))
    }

    /// Tinybars the relay wants covered for `gas` at the offered price
    /// ([`rpc::GAS_PRICE_MARGIN_PERCENT`]), plus a hair for rounding. Kept
    /// tight on purpose: what a gas key holds beyond this is swept into the
    /// vault, so this margin is most of what a spent key keeps.
    async fn gas_cost(&self, gas: u64) -> Result<u128> {
        let offered = self.rpc.gas_price().await? * rpc::GAS_PRICE_MARGIN_PERCENT / 100;
        Ok((gas as u128 * offered).div_ceil(evm::WEIBAR_PER_TINYBAR) + 10_000)
    }

    /// A balance once the relay's view has caught up with earlier
    /// transactions from the same account (two equal reads in a row).
    async fn settled_balance(&self, a: &Address) -> Result<u128> {
        let mut last = self.rpc.balance(a).await?;
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let now = self.rpc.balance(a).await?;
            if now == last {
                return Ok(now);
            }
            last = now;
        }
        Ok(last)
    }

    /// What the vault sends the next gas key: the largest operation's gas at
    /// 1.5 times today's price. Whatever is left is swept back into the vault
    /// by the operation that spends it.
    pub async fn refill_amount(&self) -> Result<u128> {
        Ok(gas::SEND_OP as u128 * self.rpc.gas_price().await? * 3 / 2 / evm::WEIBAR_PER_TINYBAR)
    }

    async fn transact(&self, key: &FeeKey, value: Value, data: Vec<u8>, gas: u64) -> Result<Receipt> {
        // The relay wants the whole gas limit covered up front (only the gas
        // used is charged): say so clearly instead of passing on its refusal.
        let fee = key.address();
        let reserve = self.gas_cost(gas).await?;
        let have = self.rpc.balance(&fee).await?;
        let tinybar = match value {
            Value::Exact(v) => v,
            Value::Sweep => have.saturating_sub(reserve),
        };
        let need = tinybar + reserve;
        if have < need {
            return Err(WalletError::GasAccountLow { address: evm::checksum(&fee), have, need });
        }
        let r = self.rpc.transact(key, Some(&self.address), tinybar, data, Some(gas)).await?;
        if !r.success {
            return Err(WalletError::Failed(r.revert_reason.clone().unwrap_or_else(|| "reverted".into())));
        }
        Ok(r)
    }

    /// Store one half of the expanded key (paid by gas key 0). Keep the
    /// returned address: registering needs both.
    pub async fn store_key(&self, w: &Wallet, half: usize) -> Result<Address> {
        let r = self.transact(&w.gas_key(0), Value::Exact(0), vault::store_key_call(&w.key[half]), gas::STORE_KEY).await?;
        vault::stored_key(&r.logs, &self.address).ok_or_else(|| WalletError::Failed("no KeyStored event".into()))
    }

    /// Register the wallet with the two stored key halves. Everything gas key
    /// 0 holds beyond its gas goes into the vault, and gas key 1 is funded.
    pub async fn register(&self, w: &Wallet, key: [Address; 2]) -> Result<Receipt> {
        let refill = Refill { next: w.gas_key(1).address(), tinybar: self.refill_amount().await? };
        let data = vault::register_call(&key, &w.lms_public_key(), &refill);
        let reserve = self.gas_cost(gas::REGISTER).await?;
        // Gas key 0 has just paid for storing the key halves.
        let have = self.settled_balance(&w.gas_key(0).address()).await?;
        if have < reserve + refill.tinybar {
            return Err(WalletError::GasAccountLow {
                address: evm::checksum(&w.gas_key(0).address()),
                have,
                need: reserve + refill.tinybar,
            });
        }
        self.transact(&w.gas_key(0), Value::Sweep, data, gas::REGISTER).await
    }

    /// Move `tinybar` from the current gas key into the vault.
    pub async fn deposit(&self, w: &Wallet, tinybar: u128) -> Result<Receipt> {
        let state = self.state(&w.id).await?.ok_or(WalletError::NotRegistered)?;
        let key = w.gas_key(Wallet::gas_index(Some(&state)));
        self.transact(&key, Value::Exact(tinybar), vault::deposit_call(&w.id), gas::DEPOSIT).await
    }

    /// Read the wallet's state, check the balance and sign `op`. Keep the
    /// returned [`Signed`] (see [`Wallet::sign`]) before sending the call
    /// data with [`Vault::send_prepared`].
    pub async fn prepare(&self, w: &Wallet, op: &Op, last: Option<Signed>) -> Result<(Signed, Vec<u8>)> {
        let state = self.state(&w.id).await?.ok_or(WalletError::NotRegistered)?;
        let tinybar = match last {
            Some(l) if l.nonce == state.nonce && l.refill > 0 => l.refill,
            _ => self.refill_amount().await?,
        };
        let refill = Refill { next: w.gas_key(state.nonce + 2).address(), tinybar };
        let need = op.cost() + refill.tinybar;
        if state.balance < need {
            return Err(WalletError::InsufficientBalance { have: state.balance, need });
        }
        let (signed, mldsa_sig, lms_sig) = w.sign(self.chain_id, &self.address, &state, op, &refill, last)?;
        Ok((signed, vault::execute_call(&w.id, op, &refill, &mldsa_sig, &lms_sig)))
    }

    /// Send a signed operation from its gas key, sweeping what that key holds
    /// beyond the gas into the vault.
    pub async fn send_prepared(&self, w: &Wallet, signed: &Signed, data: Vec<u8>) -> Result<Receipt> {
        let limit = gas::for_op(vault::execute_call_op(&data).unwrap_or(vault::OP_SEND));
        self.transact(&w.gas_key(signed.nonce + 1), Value::Sweep, data, limit).await
    }

    /// Sign and submit `op`. Returns the receipt and what was signed; check
    /// the receipt with [`vault::failure`] for operations the vault refused
    /// after checking the signatures (for example for lack of balance).
    pub async fn submit(&self, w: &Wallet, op: &Op, last: Option<Signed>) -> Result<(Signed, Receipt)> {
        let (signed, data) = self.prepare(w, op, last).await?;
        Ok((signed, self.send_prepared(w, &signed, data).await?))
    }

    /// Wait until the relay's mirror shows the wallet's nonce at `nonce` or
    /// later (reads lag consensus by a few seconds).
    pub async fn wait_for_nonce(&self, id: &WalletId, nonce: u64, timeout: Duration) -> Result<WalletState> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(s) = self.state(id).await?
                && s.nonce >= nonce
            {
                return Ok(s);
            }
            if tokio::time::Instant::now() > deadline {
                return Err(WalletError::Rpc(RpcError::Timeout("wallet state".into())));
            }
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_derive_from_the_seed() {
        let a = Wallet::from_seed(&[1u8; 32]);
        let b = Wallet::from_seed(&[1u8; 32]);
        let c = Wallet::from_seed(&[2u8; 32]);
        assert_eq!(a.id(), b.id());
        assert_eq!(a.gas_key(3).address(), b.gas_key(3).address());
        assert_ne!(a.id(), c.id());
        assert_ne!(a.gas_key(0).address(), c.gas_key(0).address());
        assert_ne!(a.gas_key(0).address(), a.gas_key(1).address(), "one gas key per transaction");
        assert_eq!(a.lms_public_key().id, lms_tree_id(&[1u8; 32], 0));
        assert_eq!(a.expanded_key()[0].len(), mldsa::CHUNK0_LEN);
    }

    #[test]
    fn a_pending_operation_blocks_a_different_one() {
        let w = Wallet::from_seed(&[3u8; 32]);
        let pk = w.lms_public_key();
        let state = WalletState {
            key: [[9u8; 20], [8u8; 20]],
            lms_id: pk.id,
            lms_root: pk.root,
            nonce: 4,
            lms_base: 0,
            balance: 1_000_000_000,
        };
        let vault = [7u8; 20];
        let refill = Refill { next: w.gas_key(6).address(), tinybar: 500_000_000 };
        let buy = Op::BuyMessages { messages: 50 };
        let (signed, m, l) = w.sign(296, &vault, &state, &buy, &refill, None).unwrap();
        assert_eq!((signed.nonce, signed.refill), (4, 500_000_000));
        assert!(lms::verify(&pk, &signed.digest, &l));
        assert!(mldsa::verify(&w.mldsa_public_key(), vault::MLDSA_CONTEXT, &signed.digest, &m));
        assert!(mldsa::verify_expanded(w.expanded_key(), vault::MLDSA_CONTEXT, &signed.digest, &m));
        // The same operation may be signed again, a different one not, nor the
        // same one with another refill.
        assert!(w.sign(296, &vault, &state, &buy, &refill, Some(signed)).is_ok());
        let other = Op::BuyMessages { messages: 51 };
        assert!(matches!(w.sign(296, &vault, &state, &other, &refill, Some(signed)), Err(WalletError::PendingOperation)));
        let more = Refill { tinybar: 600_000_000, ..refill };
        assert!(matches!(w.sign(296, &vault, &state, &buy, &more, Some(signed)), Err(WalletError::PendingOperation)));
        // Once the nonce moved on, anything goes.
        let next = WalletState { nonce: 5, ..state.clone() };
        assert!(w.sign(296, &vault, &next, &other, &refill, Some(signed)).is_ok());
        // Another tree's key is refused.
        let wrong = WalletState { lms_root: [0u8; 32], ..state };
        assert!(matches!(w.sign(296, &vault, &wrong, &buy, &refill, None), Err(WalletError::WrongLmsTree)));
    }
}
