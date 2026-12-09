//! Deploy the post-quantum vault to Hedera testnet and run a demo on it.
//!
//! ```text
//! cargo run -p cq-wallet --release --example testnet -- deploy <deployer.json>
//! cargo run -p cq-wallet --release --example testnet -- demo   <deployer.json>
//! cargo run -p cq-wallet --release --example testnet -- fund   <deployer.json> <0x address> <hbar>
//! ```
//!
//! `deployer.json` is `{"address": "0x…", "key": "<hex secp256k1 key>"}` for
//! a funded testnet account (the faucet at portal.hedera.com takes an EVM
//! address). Keep it out of git. ColdAI's treasury wallet and the demo
//! wallet get seeds of their own next to it. Environment: `CQ_RPC` (default Hashio testnet),
//! `SSL_CERT_FILE` (extra trusted CAs, for networks behind a TLS proxy).

use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use cq_wallet::evm::{self, Address, FeeKey};
use cq_wallet::vault::{self, Arg, Op, Refill};
use cq_wallet::{Receipt, Rpc, Vault, Wallet};
use serde_json::{Value, json};

const HBAR: u128 = 100_000_000;
const TESTNET: u64 = 296;

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn deployments() -> PathBuf {
    repo().join("contracts/deployments/testnet.json")
}

fn creation_code(name: &str) -> Result<Vec<u8>> {
    let path = repo().join(format!("contracts/out/{name}.json"));
    let json: Value = serde_json::from_str(&std::fs::read_to_string(&path).context("run contracts/build.py first")?)?;
    Ok(hex::decode(json["bytecode"].as_str().unwrap_or_default().trim_start_matches("0x"))?)
}

fn f1600_creation_code() -> Result<Vec<u8>> {
    let runtime = hex::decode(std::fs::read_to_string(repo().join("contracts/vendor/fireblocks/f1600_170.hex"))?.trim())?;
    let len = runtime.len() as u16;
    let mut code = vec![0x61, (len >> 8) as u8, len as u8, 0x80, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3];
    code.extend(runtime);
    Ok(code)
}

fn tx_link(r: &Receipt) -> String {
    format!("https://hashscan.io/testnet/transaction/0x{}", hex::encode(r.hash))
}

fn contract_link(a: &Address) -> String {
    format!("https://hashscan.io/testnet/contract/{}", evm::checksum(a))
}

fn load_key(path: &Path) -> Result<FeeKey> {
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path)?)?;
    let bytes: [u8; 32] = hex::decode(v["key"].as_str().ok_or_else(|| anyhow!("no key"))?.trim_start_matches("0x"))?
        .try_into()
        .map_err(|_| anyhow!("key must be 32 bytes"))?;
    FeeKey::from_bytes(&bytes).ok_or_else(|| anyhow!("not a secp256k1 key"))
}

fn addr_of(v: &Value, k: &str) -> Result<Address> {
    evm::parse_address(v[k].as_str().ok_or_else(|| anyhow!("deployments: no {k}"))?).ok_or_else(|| anyhow!("bad {k}"))
}

fn ok(r: Receipt, what: &str) -> Result<Receipt> {
    if !r.success {
        bail!("{what} failed: {} ({})", r.revert_reason.clone().unwrap_or_default(), tx_link(&r));
    }
    println!("  {what}: {} gas  {}", r.gas_used, tx_link(&r));
    Ok(r)
}

fn deployed_address(r: &Receipt) -> Result<Address> {
    let log = r
        .logs
        .iter()
        .find(|l| l.topics.first() == Some(&vault::events::deployed()))
        .ok_or_else(|| anyhow!("no Deployed event"))?;
    Ok(log.topics[1][12..].try_into()?)
}

fn v1_deployments() -> PathBuf {
    repo().join("contracts/deployments/testnet-v1.json")
}

/// A wallet seed kept next to the deployer key, out of git.
fn seed_from(secrets: &Path, name: &str) -> Result<[u8; 32]> {
    let file = secrets.join(name);
    if file.exists() {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&file)?)?;
        return hex::decode(v["seed"].as_str().unwrap_or_default())?.try_into().map_err(|_| anyhow!("bad seed in {name}"));
    }
    let s = cq_core::rand::array::<32>();
    std::fs::write(&file, json!({"seed": hex::encode(s)}).to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(s)
}

async fn deploy(rpc: &Rpc, key: &FeeKey, secrets: &Path) -> Result<()> {
    if deployments().exists() {
        println!("Already deployed: {}", deployments().display());
        return Ok(());
    }
    let me = key.address();
    println!("Deploying from {} ({} HBAR)", evm::checksum(&me), rpc.balance(&me).await? / HBAR);
    // ColdAI's treasury is a vault wallet of its own (on testnet: a seed in the secrets folder).
    let treasury = Wallet::from_seed(&seed_from(secrets, "treasury-wallet.json")?);

    // The Keccak-f[1600] helper and the CREATE factory from v1 stay in use.
    let (factory, helper, mut txs) = if v1_deployments().exists() {
        let d: Value = serde_json::from_str(&std::fs::read_to_string(v1_deployments())?)?;
        let t =
            json!({"deployer_factory": d["transactions"]["deployer_factory"], "f1600_helper": d["transactions"]["f1600_helper"]});
        (addr_of(&d, "deployer_factory")?, addr_of(&d, "f1600_helper")?, t)
    } else {
        let factory_r = ok(rpc.transact(key, None, 0, creation_code("Deployer")?, Some(400_000)).await?, "Deployer")?;
        let factory = factory_r.contract_address.ok_or_else(|| anyhow!("no contract address"))?;
        let call = vault::call("deploy(bytes)", &[Arg::Bytes(&f1600_creation_code()?)]);
        let helper_r = ok(rpc.transact(key, Some(&factory), 0, call, Some(6_500_000)).await?, "Keccak-f[1600] helper")?;
        let t = json!({"deployer_factory": tx_link(&factory_r), "f1600_helper": tx_link(&helper_r)});
        (factory, deployed_address(&helper_r)?, t)
    };

    let mut init = creation_code("ColdMLDSA87")?;
    init.extend(vault::address_word(&helper));
    let call = vault::call("deploy(bytes)", &[Arg::Bytes(&init)]);
    let verifier_r = ok(rpc.transact(key, Some(&factory), 0, call, Some(3_500_000)).await?, "ML-DSA-87 verifier")?;
    let verifier = deployed_address(&verifier_r)?;

    let mut init = creation_code("ColdVault")?;
    init.extend(vault::encode(&[Arg::Word(vault::address_word(&verifier)), Arg::Word(treasury.id())]));
    let vault_r = ok(rpc.transact(key, None, 0, init, Some(3_200_000)).await?, "ColdVault v2")?;
    let vault_addr = vault_r.contract_address.ok_or_else(|| anyhow!("no contract address"))?;

    txs["mldsa87_verifier"] = json!(tx_link(&verifier_r));
    txs["vault"] = json!(tx_link(&vault_r));
    let out = json!({
        "network": "testnet",
        "version": 2,
        "chainId": TESTNET,
        "rpc": "https://testnet.hashio.io/api",
        "deployer": evm::checksum(&me),
        "treasury_wallet": format!("0x{}", hex::encode(treasury.id())),
        "deployer_factory": evm::checksum(&factory),
        "f1600_helper": evm::checksum(&helper),
        "mldsa87_verifier": evm::checksum(&verifier),
        "vault": evm::checksum(&vault_addr),
        "transactions": txs,
    });
    std::fs::create_dir_all(deployments().parent().unwrap())?;
    std::fs::write(deployments(), serde_json::to_string_pretty(&out)? + "\n")?;
    println!("\nVault: {}\nSaved {}", contract_link(&vault_addr), deployments().display());
    Ok(())
}

/// A refused call must come back with this custom error.
async fn expect_revert(rpc: &Rpc, from: &Address, to: &Address, data: Vec<u8>, error: &str, what: &str) -> Result<()> {
    let sel = hex::encode(vault::selector(error));
    match rpc.call(Some(from), to, &data).await {
        Ok(_) => bail!("{what}: the vault accepted it"),
        Err(e) if e.to_string().contains(&sel) => {
            println!("  {what}: refused with {error}");
            Ok(())
        }
        Err(e) => bail!("{what}: refused, but not with {error}: {e}"),
    }
}

/// What a spent gas key still holds: all that a quantum attacker could take
/// from it once its public key is on the ledger.
async fn leftover(rpc: &Rpc, w: &Wallet, index: u64, report: &mut serde_json::Map<String, Value>, what: &str) -> Result<()> {
    let left = rpc.balance(&w.gas_key(index).address()).await?;
    println!("    spent gas key {index} keeps {left} tinybars ({:.4} HBAR)", left as f64 / HBAR as f64);
    report.insert(format!("{what}_gas_key_leftover_tinybar"), json!(left));
    Ok(())
}

async fn demo(rpc: Rpc, key: &FeeKey, secrets: &Path) -> Result<()> {
    let d: Value = serde_json::from_str(&std::fs::read_to_string(deployments()).context("deploy first")?)?;
    let vault_addr = addr_of(&d, "vault")?;
    let treasury_id: [u8; 32] = hex::decode(d["treasury_wallet"].as_str().unwrap_or_default().trim_start_matches("0x"))?
        .try_into()
        .map_err(|_| anyhow!("bad treasury_wallet"))?;
    let chain_id = rpc.chain_id().await?;

    let t = std::time::Instant::now();
    let wallet = Wallet::from_seed(&seed_from(secrets, "demo-wallet-v2.json")?);
    let id = wallet.id();
    println!("Wallet {} (keys in {:.1?})", hex::encode(id), t.elapsed());
    println!(
        "  ML-DSA-87 public key: {} bytes; expanded for the EVM: {} + {} bytes",
        wallet.mldsa_public_key().len(),
        wallet.expanded_key()[0].len(),
        wallet.expanded_key()[1].len()
    );
    let v = Vault::new(rpc, chain_id, vault_addr);
    let rpc = &v.rpc;
    let mut report = serde_json::Map::new();
    let state_file = secrets.join("demo-wallet-v2-keys.json");

    if v.state(&id).await?.is_none() {
        let g0 = wallet.gas_key(0).address();
        println!("  gas key 0: {}", evm::checksum(&g0));
        // Storing the two key halves takes about 18 HBAR of gas; registering
        // needs about 15 more (its gas and the first refill), and the rest
        // goes into the vault for the purchase and the send below.
        let target = if state_file.exists() { 45 * HBAR } else { 75 * HBAR };
        let have = rpc.balance(&g0).await?;
        if have < target {
            let amount = target - have + 5 * HBAR;
            let gas = rpc.estimate_gas(&key.address(), Some(&g0), amount, &[]).await.unwrap_or(800_000) * 3 / 2;
            let what = format!("fund gas key 0 with {} HBAR", amount / HBAR);
            let r = ok(rpc.transact(key, Some(&g0), amount, vec![], Some(gas)).await?, &what)?;
            report.insert("fund_gas_key_0".into(), json!(tx_link(&r)));
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        // Key halves already stored by an earlier, interrupted run are reused.
        let mut stored: Vec<Option<Address>> = if state_file.exists() {
            serde_json::from_str::<Vec<Option<String>>>(&std::fs::read_to_string(&state_file)?)?
                .into_iter()
                .map(|a| a.and_then(|a| evm::parse_address(&a)))
                .collect()
        } else {
            vec![None, None]
        };
        for half in 0..2 {
            if stored[half].is_none() {
                let a = v.store_key(&wallet, half).await?;
                println!("  stored key half {half} at {}", contract_link(&a));
                stored[half] = Some(a);
                let s: Vec<Option<String>> = stored.iter().map(|a| a.map(|a| evm::checksum(&a))).collect();
                std::fs::write(&state_file, serde_json::to_string(&s)?)?;
                tokio::time::sleep(Duration::from_secs(4)).await;
            }
        }
        let key_halves = [stored[0].unwrap(), stored[1].unwrap()];
        report.insert("key_halves".into(), json!([contract_link(&key_halves[0]), contract_link(&key_halves[1])]));
        let r = ok(v.register(&wallet, key_halves).await?, "register (HBAR from gas key 0 swept into the vault)")?;
        report.insert("register".into(), json!({"tx": tx_link(&r), "gas": r.gas_used}));
        v.wait_for_nonce(&id, 0, Duration::from_secs(60)).await?;
        tokio::time::sleep(Duration::from_secs(4)).await;
        leftover(rpc, &wallet, 0, &mut report, "register").await?;
    }

    let s = v.state(&id).await?.ok_or_else(|| anyhow!("not registered"))?;
    let treasury_before = v.state(&treasury_id).await?.map(|t| t.balance);
    let raw = rpc.call(None, &vault_addr, &vault::wallets_call(&treasury_id)).await?;
    let treasury_credit_before = u128::from_be_bytes(raw[6 * 32 + 16..7 * 32].try_into()?);
    println!("  vault balance {} tinybars, nonce {}, next one-time key {}", s.balance, s.nonce, s.next_leaf());

    // Buy 50 messages: 5 HBAR to ColdAI's vault wallet.
    let buy = Op::BuyMessages { messages: 50 };
    let (signed, data) = v.prepare(&wallet, &buy, None).await?;
    let r = ok(v.send_prepared(&wallet, &signed, data.clone()).await?, "buy 50 messages (ML-DSA-87 + LMS)")?;
    let bought = vault::messages_bought(&r.logs, &vault_addr, &id).ok_or_else(|| anyhow!("no MessagesBought event"))?;
    println!("    MessagesBought: {bought} messages");
    report.insert("buy_messages".into(), json!({"tx": tx_link(&r), "gas": r.gas_used, "messages": bought}));
    let s = v.wait_for_nonce(&id, s.nonce + 1, Duration::from_secs(60)).await?;
    tokio::time::sleep(Duration::from_secs(4)).await;
    leftover(rpc, &wallet, signed.nonce + 1, &mut report, "buy").await?;

    // Send 1 HBAR out of the vault, after checks that cost nothing.
    let send = Op::Send { to: key.address(), tinybar: HBAR };
    let refill = Refill { next: wallet.gas_key(s.nonce + 2).address(), tinybar: v.refill_amount().await? };
    let (_, m, l) = wallet.sign(chain_id, &vault_addr, &s, &send, &refill, None)?;
    let from = wallet.gas_key(s.nonce + 1).address();
    println!("Checks with free eth_calls (nothing is spent):");
    expect_revert(rpc, &from, &vault_addr, data, "WrongOneTimeKey(uint64,uint64)", "replayed purchase").await?;
    let mut bad = m.clone();
    bad[100] ^= 1;
    let call = vault::execute_call(&id, &send, &refill, &bad, &l);
    expect_revert(rpc, &from, &vault_addr, call, "BadSignature()", "tampered ML-DSA-87 signature").await?;
    let mut bad = l.clone();
    bad[100] ^= 1;
    let call = vault::execute_call(&id, &send, &refill, &m, &bad);
    expect_revert(rpc, &from, &vault_addr, call, "BadSignature()", "tampered LMS signature").await?;
    let theft = Op::Send { to: from, tinybar: HBAR };
    let call = vault::execute_call(&id, &theft, &refill, &m, &l);
    expect_revert(rpc, &from, &vault_addr, call, "BadSignature()", "signatures moved to another payment").await?;
    let redirect = Refill { next: from, ..refill };
    let call = vault::execute_call(&id, &send, &redirect, &m, &l);
    expect_revert(rpc, &from, &vault_addr, call, "BadSignature()", "refill redirected to another gas key").await?;
    let (signed, r) = v.submit(&wallet, &send, None).await?;
    let r = ok(r, "send 1 HBAR from the vault")?;
    report.insert("send".into(), json!({"tx": tx_link(&r), "gas": r.gas_used}));
    let s = v.wait_for_nonce(&id, s.nonce + 1, Duration::from_secs(60)).await?;
    tokio::time::sleep(Duration::from_secs(4)).await;
    leftover(rpc, &wallet, signed.nonce + 1, &mut report, "send").await?;

    let raw = rpc.call(None, &vault_addr, &vault::wallets_call(&treasury_id)).await?;
    let treasury_credit = u128::from_be_bytes(raw[6 * 32 + 16..7 * 32].try_into()?);
    println!(
        "ColdAI's vault wallet +{} tinybars (registered: {})",
        treasury_credit - treasury_credit_before,
        treasury_before.is_some()
    );
    println!("Vault now: {} tinybars, nonce {}, next one-time key {}", s.balance, s.nonce, s.next_leaf());
    let next_gas = wallet.gas_key(s.nonce + 1).address();
    println!(
        "Next gas key {} holds {} tinybars (its public key is not on the ledger yet)",
        evm::checksum(&next_gas),
        rpc.balance(&next_gas).await?
    );
    report.insert("wallet".into(), json!(hex::encode(id)));
    report.insert("vault".into(), json!(contract_link(&vault_addr)));
    let path = repo().join("contracts/deployments/testnet-demo.json");
    std::fs::write(&path, serde_json::to_string_pretty(&Value::Object(report))? + "\n")?;
    println!("Saved {}", path.display());
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let (Some(cmd), Some(key_file)) = (args.get(1), args.get(2)) else {
        bail!("usage: testnet deploy|demo|fund <deployer.json>");
    };
    let key_file = PathBuf::from(key_file);
    let key = load_key(&key_file)?;
    let url = std::env::var("CQ_RPC").unwrap_or_else(|_| "https://testnet.hashio.io/api".into());
    let rpc = Rpc::new(url);
    let chain = rpc.chain_id().await?;
    if chain != TESTNET {
        bail!("this tool runs on testnet (chain 296) only; the relay says {chain}");
    }
    match cmd.as_str() {
        "fund" => {
            let (Some(to), Some(amount)) = (args.get(3).and_then(|a| evm::parse_address(a)), args.get(4)) else {
                bail!("usage: testnet fund <deployer.json> <0x address> <hbar>");
            };
            let tinybar = (amount.parse::<f64>()? * HBAR as f64) as u128;
            let gas = rpc.estimate_gas(&key.address(), Some(&to), tinybar, &[]).await.unwrap_or(800_000) * 3 / 2;
            ok(rpc.transact(&key, Some(&to), tinybar, vec![], Some(gas)).await?, &format!("send {amount} HBAR"))?;
            Ok(())
        }
        "deploy" => deploy(&rpc, &key, key_file.parent().unwrap_or(Path::new("."))).await,
        "demo" => demo(rpc, &key, key_file.parent().unwrap_or(Path::new("."))).await,
        _ => bail!("usage: testnet deploy|demo <deployer.json>"),
    }
}
