//! Cold Safe Haven in a local EVM (revm): enrollment, the alarm (canaries and
//! attesters), the sweep of enrolled accounts into their guarded-vault
//! wallets, and the race against a thief who broke an account's key.
//!
//! Hedera accounts and the token service are stand-ins here
//! (`TestHederaAccount`, `TestHts` at 0x167): they model HBAR allowances and
//! the one `cryptoTransfer` shape Safe Haven sends, so that the contract's own
//! logic can be tested. How the real service answers is for testnet.

mod common;

use common::*;
use cq_wallet::Wallet;
use cq_wallet::evm::{Address, keccak256};
use cq_wallet::guarded::{self, Action, KeySpec, Kind, LMS_LEAVES, Role};
use cq_wallet::haven;
use cq_wallet::vault::{self, Arg, Log, Refill};
use revm::primitives::U256;

const T0: u64 = 1_765_000_000;
const HTS: Address = {
    let mut a = [0u8; 20];
    a[18] = 0x01;
    a[19] = 0x67;
    a
};
const HAS: Address = {
    let mut a = [0u8; 20];
    a[18] = 0x01;
    a[19] = 0x6a;
    a
};
const MAX: u128 = u128::MAX;

fn word(a: &Address) -> [u8; 32] {
    vault::address_word(a)
}

fn uint(v: u128) -> [u8; 32] {
    vault::uint(v)
}

fn bytes32(text: &str) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[..text.len()].copy_from_slice(text.as_bytes());
    w
}

/// The canary for `seed`, computed here independently of the contract.
fn canary_address(seed: &[u8; 32]) -> Address {
    let p = U256::from_str_radix("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16).unwrap();
    let domain = keccak256(haven::CANARY_DOMAIN_LABEL);
    for counter in 0u128.. {
        let h = keccak256(&vault::encode(&[Arg::Word(domain), Arg::Word(*seed), Arg::Word(uint(counter))]));
        let x = U256::from_be_bytes(h);
        if x >= p {
            continue;
        }
        let y2 = x.mul_mod(x, p).mul_mod(x, p).add_mod(U256::from(7), p);
        let y = y2.pow_mod((p + U256::from(1)) / U256::from(4), p);
        if y.mul_mod(y, p) != y2 {
            continue;
        }
        let y = if y.bit(0) { p - y } else { y };
        let mut point = [0u8; 64];
        point[..32].copy_from_slice(&x.to_be_bytes::<32>());
        point[32..].copy_from_slice(&y.to_be_bytes::<32>());
        return keccak256(&point)[12..].try_into().unwrap();
    }
    unreachable!()
}

fn logs<'a>(r: &'a Outcome, signature: &str) -> Vec<&'a Log> {
    let topic = keccak256(signature.as_bytes());
    r.logs.iter().filter(|l| l.topics.first() == Some(&topic)).collect()
}

/// `(account, token, amount)` of every `Evacuated` event.
fn evacuated(r: &Outcome) -> Vec<(Address, Address, u128)> {
    logs(r, "Evacuated(address,bytes32,address,uint256)")
        .iter()
        .map(|l| {
            let a: Address = l.topics[1][12..].try_into().unwrap();
            let t: Address = l.topics[3][12..].try_into().unwrap();
            (a, t, u128::from_be_bytes(l.data[16..32].try_into().unwrap()))
        })
        .collect()
}

/// `(account, token)` of every `Missed` event.
fn missed(r: &Outcome) -> Vec<(Address, Address)> {
    logs(r, "Missed(address,address)")
        .iter()
        .map(|l| (l.topics[1][12..].try_into().unwrap(), l.topics[2][12..].try_into().unwrap()))
        .collect()
}

struct World {
    chain: Chain,
    vault: Address,
    haven: Address,
    token: Address,
    payer: Address,
    owner: Wallet,
    wallet: [u8; 32],
}

const KEEPER: Address = [0x4b; 20];

fn world(canaries: &[[u8; 32]], attesters: &[Address], quorum: u64) -> World {
    let deployer: Address = [0xd0; 20];
    let payer: Address = [0xfa; 20];
    let mut chain = Chain::new(&[deployer, payer]);
    chain.set_time(T0);
    let verifier = chain.deploy_verifier(deployer);
    let mut init = creation_code("ColdGuardedVault");
    init.extend(vault::encode(&[Arg::Word(word(&verifier))]));
    let vault = chain.deploy(deployer, init);
    chain.set_code(&HTS, &Chain::runtime_code("TestHts"));
    chain.set_code(&HAS, &Chain::runtime_code("TestHas"));
    let mut init = creation_code("ColdSafeHaven");
    init.extend(haven::constructor_args(&vault, canaries, attesters, quorum));
    let r = chain.run(deployer, None, 0, init);
    println!("Safe Haven deployment: {} gas", r.gas);
    let haven = r.created.unwrap_or_else(|| panic!("Safe Haven: {}", hex::encode(&r.output)));
    let token = chain.deploy(deployer, creation_code("TestToken"));

    // The owner's vault wallet: no guardian, no delay, keys from its 24 words.
    let owner = Wallet::from_seed(&[0x61; 32]);
    let mut stored = [[0u8; 20]; 2];
    for (k, half) in stored.iter_mut().zip(owner.expanded_key()) {
        let r = chain.run(payer, Some(vault), 0, vault::store_key_call(half));
        *k = vault::stored_key(&r.logs, &vault).expect("KeyStored");
    }
    let ctx = guarded::wallet_context(CHAIN_ID, &vault, &owner.key_hashes(), None, 0, 0, 0);
    let tree = owner.guarded_tree(&guarded::lms_id_for(&ctx, Role::Owner, 0, 0));
    let spec = KeySpec::new(&stored, &tree.public_key());
    let r =
        chain.run(payer, Some(vault), 0, guarded::register_call(&spec, None, 0, 0, 0, &Refill { next: [0x9a; 20], tinybar: 0 }));
    assert!(r.ok, "register reverted: {}", hex::encode(&r.output));
    let wallet = guarded::wallet_id(&ctx, &spec.lms_root, None);
    World { chain, vault, haven, token, payer, owner, wallet }
}

impl World {
    fn view(&mut self, to: Address, data: Vec<u8>) -> Vec<u8> {
        self.chain.run(self.payer, Some(to), 0, data).output
    }

    fn word_at(&mut self, to: Address, data: Vec<u8>) -> u128 {
        let out = self.view(to, data);
        u128::from_be_bytes(out[16..32].try_into().unwrap())
    }

    /// A Hedera account whose key is `key`, holding `hbar` tinybars and
    /// `tokens` of the test token.
    fn account(&mut self, key: Address, hbar: u128, tokens: u128) -> Address {
        let mut init = creation_code("TestHederaAccount");
        init.extend(word(&key));
        let a = self.chain.deploy(self.payer, init);
        self.chain.set_balance(&a, hbar);
        let mint = vault::call("mint(address,uint256)", &[Arg::Word(word(&a)), Arg::Word(uint(tokens))]);
        assert!(self.chain.run(self.payer, Some(self.token), 0, mint).ok);
        a
    }

    /// A transaction `account`'s key signs.
    fn exec(&mut self, key: Address, account: Address, target: Address, value: u128, data: Vec<u8>) -> Outcome {
        let call =
            vault::call("exec(address,uint256,bytes)", &[Arg::Word(word(&target)), Arg::Word(uint(value)), Arg::Bytes(&data)]);
        self.chain.run(key, Some(account), 0, call)
    }

    /// The one tap: allowances for HBAR and the token, then `enroll`.
    fn enroll(&mut self, key: Address, account: Address, hbar_allowance: u128) -> Outcome {
        let haven = self.haven;
        let approve_hbar =
            vault::call("approveHbar(address,uint256)", &[Arg::Word(word(&haven)), Arg::Word(uint(hbar_allowance))]);
        assert!(self.exec(key, account, HTS, 0, approve_hbar).ok);
        let approve = vault::call("approve(address,uint256)", &[Arg::Word(word(&haven)), Arg::Word(uint(MAX))]);
        let token = self.token;
        assert!(self.exec(key, account, token, 0, approve).ok);
        let wallet = self.wallet;
        self.exec(key, account, haven, 0, haven::enroll_call(&wallet))
    }

    fn evacuate(&mut self, caller: Address, account: Address, hbar: u128, tokens: &[Address]) -> Outcome {
        self.chain.run(caller, Some(self.haven), 0, haven::evacuate_call(&account, hbar, tokens))
    }

    fn vault_balance(&mut self) -> u128 {
        let out = self.view(self.vault, guarded::config_call(&self.wallet.clone()));
        guarded::decode_config(&out).expect("config").balance
    }

    fn vault_tokens(&mut self) -> u128 {
        let (wallet, token) = (self.wallet, self.token);
        self.word_at(self.vault, guarded::token_balance_call(&wallet, &token))
    }

    fn alarm(&mut self) -> (u64, [u8; 32]) {
        let at = self.word_at(self.haven, haven::alarm_at_call()) as u64;
        let cause: [u8; 32] = self.view(self.haven, haven::alarm_cause_call())[..32].try_into().unwrap();
        (at, cause)
    }
}

#[test]
fn an_enrolled_account_is_swept_into_its_vault_when_a_canary_dies() {
    let seed = keccak256(b"public canary 1");
    let floor = 100 * HBAR;
    let mut w = world(&[haven::canary_commitment(&seed, floor)], &[], 0);
    let key: Address = [0xa1; 20];
    let alice = w.account(key, 500 * HBAR, 1000);

    // The one tap; nothing moves.
    let r = w.enroll(key, alice, MAX);
    assert!(r.ok, "enroll reverted: {}", hex::encode(&r.output));
    println!("enroll: {} gas", r.gas);
    assert_eq!(w.view(w.haven, haven::enrolled_in_call(&alice)), w.wallet.to_vec());
    assert_eq!(w.chain.balance(&alice), 500 * HBAR);
    let haven = w.haven;
    let r = w.exec(key, alice, haven, 0, haven::enroll_call(&[0x01; 32]));
    assert_eq!(r.output, error("UnknownWallet()", &[]));
    let token = w.token;
    assert_eq!(w.evacuate(KEEPER, alice, 0, &[token]).output, error("BeforeAlarm()", &[]));

    // The canary: computed the same here and on-chain, funded, alive.
    let canary = canary_address(&seed);
    assert_eq!(w.view(w.haven, haven::canary_address_call(&seed))[12..32], canary);
    w.chain.set_balance(&canary, floor);
    let r = w.chain.run(KEEPER, Some(w.haven), 0, haven::trip_canary_call(&seed, floor));
    assert_eq!(r.output, error("CanaryAlive(uint256)", &[uint(floor)]));
    let other = keccak256(b"not a canary");
    let r = w.chain.run(KEEPER, Some(w.haven), 0, haven::trip_canary_call(&other, floor));
    assert_eq!(r.output, error("UnknownCanary()", &[]));
    let r = w.chain.run(KEEPER, Some(w.haven), 0, haven::trip_canary_call(&seed, floor - 1));
    assert_eq!(r.output, error("UnknownCanary()", &[]), "the floor is part of the commitment");

    // A broken key empties the canary: anyone raises the alarm.
    w.chain.set_time(T0 + 3600);
    w.chain.set_balance(&canary, 0);
    let r = w.chain.run(KEEPER, Some(w.haven), 0, haven::trip_canary_call(&seed, floor));
    assert!(r.ok, "tripCanary reverted: {}", hex::encode(&r.output));
    println!("tripCanary: {} gas", r.gas);
    assert_eq!(w.alarm(), (T0 + 3600, bytes32("canary")));

    // Enrollment is frozen now.
    let r = w.exec(key, alice, haven, 0, haven::enroll_call(&[0x01; 32]));
    assert_eq!(r.output, error("AfterAlarm()", &[]));

    // The keeper sweeps: everything lands in the vault wallet.
    let r = w.evacuate(KEEPER, alice, 0, &[token]);
    assert!(r.ok, "evacuate reverted: {}", hex::encode(&r.output));
    println!("evacuate (HBAR and one token): {} gas", r.gas);
    assert_eq!(evacuated(&r), [(alice, [0u8; 20], 500 * HBAR), (alice, token, 1000)]);
    assert!(missed(&r).is_empty());
    assert_eq!((w.chain.balance(&alice), w.vault_balance(), w.vault_tokens()), (0, 500 * HBAR, 1000));
    let r = w.evacuate(KEEPER, alice, 0, &[token]);
    assert!(r.ok && evacuated(&r).is_empty() && missed(&r).is_empty(), "nothing left, nothing to report");

    // From here on only the owner's post-quantum signatures move it.
    let keys = guarded::decode_keys(&w.view(w.vault, guarded::owner_call(&w.wallet.clone()))).unwrap();
    let pay = Action::send(&[0x5e; 20], 10 * HBAR);
    let refill = Refill { next: [0x9a; 20], tinybar: 0 };
    let d = guarded::digest(CHAIN_ID, &w.vault, &w.wallet, Kind::Request, &pay.hash(), Some(&refill), keys.nonce);
    let tree = w.owner.guarded_tree(&keys.lms_id);
    let s = w.owner.sign_guarded(&tree, &keys, &d, LMS_LEAVES, None).unwrap();
    let r = w.chain.run(w.payer, Some(w.vault), 0, guarded::request_call(&w.wallet, &pay, false, &refill, &s.mldsa, &s.lms));
    assert!(r.ok, "request reverted: {}", hex::encode(&r.output));
    assert_eq!(w.chain.balance(&[0x5e; 20]), 10 * HBAR);
}

#[test]
fn attesters_raise_the_alarm_by_quorum() {
    let attesters: [Address; 3] = [[0xc1; 20], [0xc2; 20], [0xc3; 20]];
    let mut w = world(&[], &attesters, 2);
    let attest = |w: &mut World, who: Address| w.chain.run(who, Some(w.haven), 0, haven::attest_call());

    assert!(attest(&mut w, attesters[0]).ok);
    assert_eq!(w.alarm().0, 0, "one is not a quorum");
    assert_eq!(attest(&mut w, [0xc9; 20]).output, error("NotAttester()", &[]));
    assert_eq!(attest(&mut w, attesters[0]).output, error("AlreadyAttested()", &[]));
    assert!(w.chain.run(attesters[0], Some(w.haven), 0, haven::withdraw_attestation_call()).ok, "a word taken back");
    assert!(attest(&mut w, attesters[0]).ok);
    let r = attest(&mut w, attesters[1]);
    assert!(r.ok);
    assert_eq!(w.alarm(), (T0, bytes32("attesters")));
    assert!(attest(&mut w, attesters[2]).ok, "late attesters change nothing");
    let r = w.chain.run(attesters[0], Some(w.haven), 0, haven::withdraw_attestation_call());
    assert_eq!(r.output, error("AfterAlarm()", &[]), "the alarm never goes back");

    // A quorum larger than the attesters is refused at deployment.
    let mut init = creation_code("ColdSafeHaven");
    init.extend(haven::constructor_args(&w.vault, &[], &attesters, 4));
    let r = w.chain.run(w.payer, None, 0, init);
    assert_eq!(r.output, error("BadQuorum()", &[]));
}

#[test]
fn the_sweep_races_a_broken_key() {
    let attester: Address = [0xc1; 20];
    let mut w = world(&[], &[attester], 1);
    let (ka, kb, kc): (Address, Address, Address) = ([0xa1; 20], [0xb1; 20], [0xe1; 20]);
    let a = w.account(ka, 100 * HBAR, 0);
    let b = w.account(kb, 100 * HBAR, 0);
    let c = w.account(kc, 100 * HBAR, 0);
    for (k, acct) in [(ka, a), (kb, b), (kc, c)] {
        assert!(w.enroll(k, acct, MAX).ok);
    }
    assert!(w.chain.run(attester, Some(w.haven), 0, haven::attest_call()).ok);

    // The thief reached A first: nothing is left to sweep.
    let pocket: Address = [0x7f; 20];
    assert!(w.exec(ka, a, pocket, 100 * HBAR, vec![]).ok);
    let r = w.evacuate(KEEPER, a, 0, &[]);
    assert!(r.ok && evacuated(&r).is_empty());

    // On B the thief withdrew the allowance: the sweep misses, and says so.
    let haven = w.haven;
    let revoke = vault::call("approveHbar(address,uint256)", &[Arg::Word(word(&haven)), Arg::Word(uint(0))]);
    assert!(w.exec(kb, b, HTS, 0, revoke).ok);
    let r = w.evacuate(KEEPER, b, 0, &[]);
    assert!(r.ok);
    assert_eq!(missed(&r), [(b, [0u8; 20])]);

    // The keeper reached C first: the thief finds nothing and cannot point
    // the enrollment elsewhere.
    let r = w.evacuate(KEEPER, c, 0, &[]);
    assert_eq!(evacuated(&r), [(c, [0u8; 20], 100 * HBAR)]);
    assert!(!w.exec(kc, c, pocket, HBAR, vec![]).ok);
    let r = w.exec(kc, c, haven, 0, haven::enroll_call(&[0x01; 32]));
    assert_eq!(r.output, error("AfterAlarm()", &[]));
    assert_eq!(w.chain.balance(&pocket), 100 * HBAR, "the thief kept only what it reached first");
    assert_eq!(w.vault_balance(), 100 * HBAR);
}

#[test]
fn an_account_sweeps_itself_any_time_and_failures_stay_local() {
    let mut w = world(&[], &[], 0);
    let key: Address = [0xa2; 20];
    let alice = w.account(key, 400 * HBAR, 300);
    assert!(w.enroll(key, alice, 100 * HBAR).ok);
    let (haven, token) = (w.haven, w.token);

    // Before any alarm, a stranger cannot sweep; the account itself can.
    assert_eq!(w.evacuate(KEEPER, alice, 0, &[token]).output, error("BeforeAlarm()", &[]));

    // "All of it" means all the allowance covers (HIP-906 `hbarAllowance`):
    // 100 of the 400 HBAR, and the token beside it. With nothing left
    // allowed, the next try misses and says so.
    let r = w.exec(key, alice, haven, 0, haven::evacuate_call(&alice, 0, &[token]));
    assert!(r.ok, "evacuate reverted: {}", hex::encode(&r.output));
    assert_eq!(evacuated(&r), [(alice, [0u8; 20], 100 * HBAR), (alice, token, 300)]);
    assert!(missed(&r).is_empty());
    let r = w.exec(key, alice, haven, 0, haven::evacuate_call(&alice, 0, &[]));
    assert_eq!(missed(&r), [(alice, [0u8; 20])]);
    assert_eq!((w.vault_balance(), w.vault_tokens(), w.chain.balance(&alice)), (100 * HBAR, 300, 300 * HBAR));

    // A token that reverts misses alone; HBAR beside it still moves.
    let mint = vault::call("mint(address,uint256)", &[Arg::Word(word(&alice)), Arg::Word(uint(50))]);
    assert!(w.chain.run(w.payer, Some(token), 0, mint).ok);
    assert!(w.chain.run(w.payer, Some(token), 0, vault::call("setMode(uint8)", &[Arg::Word(uint(2))])).ok);
    let more = vault::call("approveHbar(address,uint256)", &[Arg::Word(word(&haven)), Arg::Word(uint(MAX))]);
    assert!(w.exec(key, alice, HTS, 0, more).ok);
    let r = w.exec(key, alice, haven, 0, haven::evacuate_call(&alice, 0, &[token]));
    assert_eq!(evacuated(&r), [(alice, [0u8; 20], 300 * HBAR)]);
    assert_eq!(missed(&r), [(alice, token)]);
    assert_eq!((w.vault_balance(), w.vault_tokens()), (400 * HBAR, 300));

    // Accounts that never enrolled are refused; leaving works before an alarm.
    assert_eq!(w.evacuate([0x33; 20], [0x33; 20], 0, &[]).output, error("NotEnrolled()", &[]));
    assert!(w.exec(key, alice, haven, 0, haven::leave_call()).ok);
    assert_eq!(w.exec(key, alice, haven, 0, haven::evacuate_call(&alice, 0, &[])).output, error("NotEnrolled()", &[]));
}

#[test]
fn many_accounts_at_once() {
    let attester: Address = [0xc1; 20];
    let mut w = world(&[], &[attester], 1);
    let mut accounts = Vec::new();
    for i in 0..5u8 {
        let key: Address = [0x10 + i; 20];
        let a = w.account(key, (i as u128 + 1) * HBAR, 0);
        assert!(w.enroll(key, a, MAX).ok);
        accounts.push(a);
    }
    accounts.push(w.account([0x2f; 20], 7 * HBAR, 0)); // never enrolled
    let r = w.chain.run(KEEPER, Some(w.haven), 0, haven::evacuate_many_call(&accounts));
    assert_eq!(r.output, error("BeforeAlarm()", &[]));
    assert!(w.chain.run(attester, Some(w.haven), 0, haven::attest_call()).ok);
    let r = w.chain.run(KEEPER, Some(w.haven), 0, haven::evacuate_many_call(&accounts));
    assert!(r.ok, "evacuateMany reverted: {}", hex::encode(&r.output));
    println!("evacuateMany, 5 accounts: {} gas ({} each)", r.gas, r.gas / 5);
    assert_eq!(evacuated(&r).len(), 5);
    assert_eq!(w.vault_balance(), 15 * HBAR);
    assert_eq!(w.chain.balance(&accounts[5]), 7 * HBAR, "the one that never enrolled is untouched");
}

#[test]
fn stray_payments_and_bad_attester_lists_are_refused() {
    let mut w = world(&[], &[], 0);

    // HBAR sent straight to Safe Haven could never leave it again.
    let r = w.chain.run(w.payer, Some(w.haven), HBAR, vec![]);
    assert_eq!(r.output, error("NotSweeping()", &[]));

    // An attester listed twice, or the zero address, would let a quorum look
    // reachable when it is not.
    for list in [vec![[0xc1; 20], [0xc1; 20]], vec![[0xc1; 20], [0u8; 20]]] {
        let mut init = creation_code("ColdSafeHaven");
        init.extend(haven::constructor_args(&w.vault, &[], &list, 1));
        assert_eq!(w.chain.run(w.payer, None, 0, init).output, error("BadAttesters()", &[]));
    }
}
