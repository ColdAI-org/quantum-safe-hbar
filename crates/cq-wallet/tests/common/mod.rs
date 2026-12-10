//! A local EVM (revm) with the compiled contracts from `contracts/out` and
//! the real Keccak-f[1600] helper.
#![allow(dead_code)]

use std::path::PathBuf;

use cq_wallet::evm::Address;
use cq_wallet::vault::{self, Arg, Log};
use revm::bytecode::Bytecode;
use revm::context::TxEnv;
use revm::context_interface::ContextTr;
use revm::context_interface::result::ExecutionResult;
use revm::database::{CacheDB, EmptyDB};
use revm::handler::{MainnetContext, MainnetEvm};
use revm::primitives::hardfork::SpecId;
use revm::primitives::{Bytes, TxKind, U256};
use revm::state::AccountInfo;
use revm::{Context, ExecuteCommitEvm, MainBuilder, MainContext};

pub const CHAIN_ID: u64 = 296;
pub const HBAR: u128 = 100_000_000;

pub fn contracts() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts")
}

pub fn creation_code(name: &str) -> Vec<u8> {
    let path = contracts().join(format!("out/{name}.json"));
    let json: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).expect("run contracts/build.py")).unwrap();
    hex::decode(json["bytecode"].as_str().unwrap().trim_start_matches("0x")).unwrap()
}

/// Creation code whose constructor returns `runtime` as the contract's code.
pub fn returning(runtime: &[u8]) -> Vec<u8> {
    let len = runtime.len() as u16;
    let mut code = vec![0x61, (len >> 8) as u8, len as u8, 0x80, 0x60, 0x0c, 0x60, 0x00, 0x39, 0x60, 0x00, 0xf3];
    code.extend_from_slice(runtime);
    code
}

/// The helper's runtime behind a constructor that returns it.
pub fn f1600_creation_code() -> Vec<u8> {
    let runtime =
        hex::decode(std::fs::read_to_string(contracts().join("vendor/fireblocks/f1600_170.hex")).unwrap().trim()).unwrap();
    returning(&runtime)
}

/// An SSTORE2-style data contract: STOP, then the data.
pub fn data_contract(data: &[u8]) -> Vec<u8> {
    let mut code = vec![0u8];
    code.extend_from_slice(data);
    returning(&code)
}

fn a(addr: &Address) -> revm::primitives::Address {
    revm::primitives::Address::from(*addr)
}

pub struct Outcome {
    pub ok: bool,
    pub output: Vec<u8>,
    pub logs: Vec<Log>,
    pub gas: u64,
    pub created: Option<Address>,
}

pub struct Chain {
    evm: MainnetEvm<MainnetContext<CacheDB<EmptyDB>>>,
}

impl Chain {
    /// A chain where each of `funded` holds 1,000 HBAR.
    pub fn new(funded: &[Address]) -> Self {
        let mut db = CacheDB::<EmptyDB>::default();
        for who in funded {
            db.insert_account_info(a(who), AccountInfo { balance: U256::from(1_000u128 * HBAR), ..Default::default() });
        }
        let evm = Context::mainnet()
            .with_db(db)
            .modify_cfg_chained(|c| {
                c.spec = SpecId::CANCUN;
                c.chain_id = CHAIN_ID;
                c.disable_nonce_check = true;
            })
            .build_mainnet();
        Self { evm }
    }

    pub fn run(&mut self, caller: Address, to: Option<Address>, tinybar: u128, data: Vec<u8>) -> Outcome {
        let tx = TxEnv {
            caller: a(&caller),
            gas_limit: 15_000_000,
            kind: to.map(|t| TxKind::Call(a(&t))).unwrap_or(TxKind::Create),
            value: U256::from(tinybar),
            data: Bytes::from(data),
            chain_id: Some(CHAIN_ID),
            ..Default::default()
        };
        let r = self.evm.transact_commit(tx).expect("valid transaction");
        let gas = r.tx_gas_used();
        let created = r.created_address().map(|x| x.into_array());
        match r {
            ExecutionResult::Success { logs, output, .. } => Outcome {
                ok: true,
                output: output.into_data().to_vec(),
                logs: logs
                    .into_iter()
                    .map(|l| Log {
                        address: l.address.into_array(),
                        topics: l.data.topics().iter().map(|t| t.0).collect(),
                        data: l.data.data.to_vec(),
                    })
                    .collect(),
                gas,
                created,
            },
            ExecutionResult::Revert { output, .. } => Outcome { ok: false, output: output.to_vec(), logs: vec![], gas, created },
            ExecutionResult::Halt { reason, .. } => panic!("halted: {reason:?}"),
        }
    }

    /// Set the block timestamp (Unix seconds) for the transactions that follow.
    pub fn set_time(&mut self, t: u64) {
        self.evm.ctx.modify_block(|b| b.timestamp = U256::from(t));
    }

    /// Put `runtime` at `at` as it is, as Hedera's system contracts sit at
    /// fixed addresses (0x167 for the token service).
    pub fn set_code(&mut self, at: &Address, runtime: &[u8]) {
        let info = AccountInfo::from_bytecode(Bytecode::new_raw(Bytes::copy_from_slice(runtime)));
        self.evm.ctx.db_mut().insert_account_info(a(at), info);
    }

    /// Set an account's balance, as only its key could: for tests where a
    /// key is broken and the account emptied.
    pub fn set_balance(&mut self, who: &Address, tinybar: u128) {
        let db = self.evm.ctx.db_mut();
        let mut info = db.load_account(a(who)).expect("account").info.clone();
        info.balance = U256::from(tinybar);
        // Inserting marks the account as existing, even if it was not yet.
        db.insert_account_info(a(who), info);
    }

    /// The runtime code of a compiled contract (`deployedBytecode`).
    pub fn runtime_code(name: &str) -> Vec<u8> {
        let path = contracts().join(format!("out/{name}.json"));
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("run contracts/build.py")).unwrap();
        hex::decode(json["deployedBytecode"].as_str().unwrap().trim_start_matches("0x")).unwrap()
    }

    pub fn deploy(&mut self, caller: Address, code: Vec<u8>) -> Address {
        let r = self.run(caller, None, 0, code);
        r.created.unwrap_or_else(|| panic!("deployment reverted: {}", hex::encode(&r.output)))
    }

    /// An account's balance: a contract creation whose constructor returns
    /// `BALANCE(who)` as its "runtime code".
    pub fn balance(&mut self, who: &Address) -> u128 {
        // PUSH20 who, BALANCE, PUSH1 0, MSTORE, PUSH1 32, PUSH1 0, RETURN
        let mut code = vec![0x73];
        code.extend_from_slice(who);
        code.extend_from_slice(&[0x31, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        let out = self.run([0xee; 20], None, 0, code).output;
        u128::from_be_bytes(out[16..32].try_into().unwrap())
    }

    /// The ML-DSA-87 verifier behind its Keccak-f[1600] helper.
    pub fn deploy_verifier(&mut self, deployer: Address) -> Address {
        let helper = self.deploy(deployer, f1600_creation_code());
        let mut init = creation_code("ColdMLDSA87");
        init.extend(vault::address_word(&helper));
        let r = self.run(deployer, None, 0, init);
        println!("ML-DSA-87 verifier deployment: {} gas", r.gas);
        r.created.expect("verifier")
    }
}

pub fn error(sig: &str, args: &[[u8; 32]]) -> Vec<u8> {
    let words: Vec<Arg> = args.iter().map(|w| Arg::Word(*w)).collect();
    vault::call(sig, &words)
}

pub fn verify_call(key: &[Address; 2], m: &[u8], sig: &[u8], ctx: &[u8]) -> Vec<u8> {
    vault::call(
        "verify(address,address,bytes,bytes,bytes)",
        &[
            Arg::Word(vault::address_word(&key[0])),
            Arg::Word(vault::address_word(&key[1])),
            Arg::Bytes(m),
            Arg::Bytes(sig),
            Arg::Bytes(ctx),
        ],
    )
}
