//! A small client for Hedera's Ethereum JSON-RPC relay (Hashio or your own).

use std::time::Duration;

use serde_json::{Value, json};

use crate::evm::{Address, FeeKey, LegacyTx, WEIBAR_PER_TINYBAR};
use crate::vault::Log;

#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    #[error("network error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("the relay refused: {0}")]
    Relay(String),
    #[error("unexpected answer from the relay: {0}")]
    Bad(String),
    #[error("transaction {0} was not confirmed in time")]
    Timeout(String),
}

pub type Result<T> = std::result::Result<T, RpcError>;

/// A transaction receipt.
#[derive(Clone, Debug)]
pub struct Receipt {
    pub hash: [u8; 32],
    pub success: bool,
    pub contract_address: Option<Address>,
    pub gas_used: u64,
    pub logs: Vec<Log>,
    /// Hedera's relay reports the revert data of a failed transaction.
    pub revert_reason: Option<String>,
}

/// Transactions offer this percentage of the network's gas price, so a
/// small rise between reading the price and the relay's check does not
/// refuse them. The relay wants `gas limit × offered price` covered up front.
pub const GAS_PRICE_MARGIN_PERCENT: u128 = 102;

pub struct Rpc {
    http: reqwest::Client,
    url: String,
}

fn hex_str(v: &Value) -> Result<&str> {
    v.as_str().and_then(|s| s.strip_prefix("0x")).ok_or_else(|| RpcError::Bad(v.to_string()))
}

fn hex_u128(v: &Value) -> Result<u128> {
    let s = hex_str(v)?;
    if s.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(s, 16).map_err(|_| RpcError::Bad(v.to_string()))
}

fn hex_bytes(v: &Value) -> Result<Vec<u8>> {
    hex::decode(hex_str(v)?).map_err(|_| RpcError::Bad(v.to_string()))
}

fn h256(v: &Value) -> Result<[u8; 32]> {
    hex_bytes(v)?.try_into().map_err(|_| RpcError::Bad(v.to_string()))
}

fn addr(v: &Value) -> Result<Address> {
    hex_bytes(v)?.try_into().map_err(|_| RpcError::Bad(v.to_string()))
}

fn hex0x(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

/// An HTTP client that also trusts the certificates in `SSL_CERT_FILE`, if
/// set (for networks behind a TLS-inspecting proxy). The built-in roots stay.
pub fn http_client() -> reqwest::Client {
    let mut b = reqwest::Client::builder();
    if let Some(pem) = std::env::var_os("SSL_CERT_FILE").and_then(|p| std::fs::read(p).ok()) {
        for c in reqwest::Certificate::from_pem_bundle(&pem).unwrap_or_default() {
            b = b.add_root_certificate(c);
        }
    }
    b.build().unwrap_or_default()
}

impl Rpc {
    pub fn new(url: impl Into<String>) -> Self {
        Self::with_client(http_client(), url)
    }

    pub fn with_client(http: reqwest::Client, url: impl Into<String>) -> Self {
        Self { http, url: url.into() }
    }

    async fn request(&self, method: &str, params: Value) -> Result<Value> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let resp: Value = self.http.post(&self.url).json(&body).timeout(Duration::from_secs(60)).send().await?.json().await?;
        if let Some(err) = resp.get("error") {
            let mut msg = err.get("message").and_then(Value::as_str).unwrap_or("error").to_string();
            if let Some(data) = err.get("data").and_then(Value::as_str) {
                msg.push_str(": ");
                msg.push_str(data);
            }
            return Err(RpcError::Relay(msg));
        }
        resp.get("result").cloned().ok_or_else(|| RpcError::Bad(resp.to_string()))
    }

    pub async fn chain_id(&self) -> Result<u64> {
        Ok(hex_u128(&self.request("eth_chainId", json!([])).await?)? as u64)
    }

    /// Weibars per gas.
    pub async fn gas_price(&self) -> Result<u128> {
        hex_u128(&self.request("eth_gasPrice", json!([])).await?)
    }

    pub async fn nonce(&self, a: &Address) -> Result<u64> {
        Ok(hex_u128(&self.request("eth_getTransactionCount", json!([hex0x(a), "latest"])).await?)? as u64)
    }

    /// The balance in tinybars.
    pub async fn balance(&self, a: &Address) -> Result<u128> {
        Ok(hex_u128(&self.request("eth_getBalance", json!([hex0x(a), "latest"])).await?)? / WEIBAR_PER_TINYBAR)
    }

    /// A read-only call. A revert comes back as [`RpcError::Relay`] with
    /// the revert data.
    pub async fn call(&self, from: Option<&Address>, to: &Address, data: &[u8]) -> Result<Vec<u8>> {
        let mut tx = json!({"to": hex0x(to), "data": hex0x(data)});
        if let Some(f) = from {
            tx["from"] = json!(hex0x(f));
        }
        hex_bytes(&self.request("eth_call", json!([tx, "latest"])).await?)
    }

    pub async fn estimate_gas(&self, from: &Address, to: Option<&Address>, tinybar: u128, data: &[u8]) -> Result<u64> {
        let mut tx = json!({"from": hex0x(from), "data": hex0x(data)});
        if let Some(t) = to {
            tx["to"] = json!(hex0x(t));
        }
        if tinybar > 0 {
            tx["value"] = json!(format!("0x{:x}", tinybar * WEIBAR_PER_TINYBAR));
        }
        Ok(hex_u128(&self.request("eth_estimateGas", json!([tx])).await?)? as u64)
    }

    pub async fn send_raw(&self, raw: &[u8]) -> Result<[u8; 32]> {
        h256(&self.request("eth_sendRawTransaction", json!([hex0x(raw)])).await?)
    }

    pub async fn receipt(&self, hash: &[u8; 32]) -> Result<Option<Receipt>> {
        let r = self.request("eth_getTransactionReceipt", json!([hex0x(hash)])).await?;
        if r.is_null() {
            return Ok(None);
        }
        let mut logs = Vec::new();
        for l in r.get("logs").and_then(Value::as_array).into_iter().flatten() {
            logs.push(Log {
                address: addr(&l["address"])?,
                topics: l["topics"].as_array().into_iter().flatten().map(h256).collect::<Result<_>>()?,
                data: hex_bytes(&l["data"])?,
            });
        }
        let contract_address = match r.get("contractAddress") {
            Some(v) if !v.is_null() => Some(addr(v)?),
            _ => None,
        };
        let revert_reason = r.get("revertReason").and_then(Value::as_str).filter(|s| *s != "0x").map(str::to_string);
        Ok(Some(Receipt {
            hash: *hash,
            success: hex_u128(&r["status"])? == 1,
            contract_address,
            gas_used: hex_u128(&r["gasUsed"])? as u64,
            logs,
            revert_reason,
        }))
    }

    /// Wait for a transaction to reach consensus and the relay's mirror.
    pub async fn wait(&self, hash: &[u8; 32], timeout: Duration) -> Result<Receipt> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let Some(r) = self.receipt(hash).await? {
                return Ok(r);
            }
            if tokio::time::Instant::now() > deadline {
                return Err(RpcError::Timeout(hex0x(hash)));
            }
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
    }

    /// Sign and send a transaction from `key`, and wait for its receipt.
    /// `gas` of `None` asks the relay for an estimate and adds a margin.
    pub async fn transact(
        &self,
        key: &FeeKey,
        to: Option<&Address>,
        tinybar: u128,
        data: Vec<u8>,
        gas: Option<u64>,
    ) -> Result<Receipt> {
        let from = key.address();
        let gas = match gas {
            Some(g) => g,
            None => self.estimate_gas(&from, to, tinybar, &data).await? * 6 / 5 + 25_000,
        };
        let tx = LegacyTx {
            nonce: self.nonce(&from).await?,
            gas_price: self.gas_price().await? * GAS_PRICE_MARGIN_PERCENT / 100,
            gas,
            to: to.copied(),
            value: tinybar * WEIBAR_PER_TINYBAR,
            data,
            chain_id: self.chain_id().await?,
        };
        let hash = self.send_raw(&tx.sign(key)).await?;
        self.wait(&hash, Duration::from_secs(120)).await
    }
}
