//! The guarded vault, run in a local EVM (revm) with the real ML-DSA-87
//! verifier: a delay the guardian can cancel, the owner-and-guardian fast
//! lane, the escape lane, the daily gas allowance, the kept one-time keys,
//! tokens, and a thief who holds the owner's recovery words.

mod common;

use std::collections::HashMap;
use std::rc::Rc;

use common::*;
use cq_wallet::evm::{Address, keccak256};
use cq_wallet::guarded::{
    self, Action, Config, DAY, GUARDIAN_LEAVES, Guardian, KeySpec, KeysState, Kind, LMS_LEAVES, NextLmsIds, OWNER_LEAVES,
    RELEASE_WINDOW, Role, Signature, Ticket,
};
use cq_wallet::vault::{self, Arg, Refill};
use cq_wallet::{Wallet, WalletError, lms};

const T0: u64 = 1_765_000_000;
/// What the owner alone may refill gas keys with each day, in these tests.
const ALLOWANCE: u128 = 10 * HBAR;

/// Whoever signs: the owner's keys (or a thief's copy of them), or a guardian.
#[derive(Clone, Copy)]
enum Signer<'a> {
    Owner(&'a Wallet),
    Guardian(&'a Guardian),
}

impl Signer<'_> {
    fn tag(&self) -> [u8; 32] {
        match self {
            Signer::Owner(w) => w.key_hashes()[0],
            Signer::Guardian(g) => g.key_hashes()[0],
        }
    }

    fn tree(&self, id: &[u8; 16]) -> lms::Signer {
        match self {
            Signer::Owner(w) => w.guarded_tree(id),
            Signer::Guardian(g) => g.tree(id),
        }
    }
}

struct Setup {
    chain: Chain,
    vault: Address,
    payer: Address,
    id: [u8; 32],
    trees: HashMap<([u8; 32], [u8; 16]), Rc<lms::Signer>>,
}

fn deploy() -> Setup {
    let deployer: Address = [0xd0; 20];
    let payer: Address = [0xfa; 20];
    let mut chain = Chain::new(&[deployer, payer]);
    chain.set_time(T0);
    let verifier = chain.deploy_verifier(deployer);
    let mut init = creation_code("ColdGuardedVault");
    init.extend(vault::encode(&[Arg::Word(vault::address_word(&verifier))]));
    let r = chain.run(deployer, None, 0, init);
    println!("guarded vault deployment: {} gas", r.gas);
    Setup { chain, vault: r.created.expect("guarded vault"), payer, id: [0; 32], trees: HashMap::new() }
}

fn uint(v: u128) -> [u8; 32] {
    vault::uint(v)
}

/// The reason of the first `Failed` event in a transaction's logs.
fn failed(r: &Outcome) -> Option<String> {
    let topic = keccak256(b"Failed(bytes32,bytes32)");
    r.logs
        .iter()
        .find(|l| l.topics.first() == Some(&topic))
        .map(|l| String::from_utf8(l.data[..32].iter().copied().take_while(|&b| b != 0).collect()).unwrap())
}

/// The reasons of every `Failed` event, in order.
fn failures(r: &Outcome) -> Vec<String> {
    let topic = keccak256(b"Failed(bytes32,bytes32)");
    r.logs
        .iter()
        .filter(|l| l.topics.first() == Some(&topic))
        .map(|l| String::from_utf8(l.data[..32].iter().copied().take_while(|&b| b != 0).collect()).unwrap())
        .collect()
}

fn has_event(r: &Outcome, signature: &str) -> bool {
    let topic = keccak256(signature.as_bytes());
    r.logs.iter().any(|l| l.topics.first() == Some(&topic))
}

/// A contract that, whenever it is called or paid, calls `target` with
/// `data`, and reverts if that call reverts.
fn caller_contract(target: &Address, data: &[u8]) -> Vec<u8> {
    let len = data.len() as u16;
    let (hi, lo) = ((len >> 8) as u8, len as u8);
    // CODECOPY(0, 54, len); CALL(gas, target, 0, 0, len, 0, 0); revert on failure
    let mut rt =
        vec![0x61, hi, lo, 0x61, 0x00, 54, 0x60, 0x00, 0x39, 0x60, 0x00, 0x60, 0x00, 0x61, hi, lo, 0x60, 0x00, 0x60, 0x00, 0x73];
    rt.extend_from_slice(target);
    rt.extend_from_slice(&[0x5a, 0xf1, 0x15, 0x60, 48, 0x57, 0x00, 0x5b, 0x60, 0x00, 0x60, 0x00, 0xfd]);
    assert_eq!(rt.len(), 54);
    rt.extend_from_slice(data);
    returning(&rt)
}

/// A contract that refuses every payment.
fn refusing_contract() -> Vec<u8> {
    returning(&[0x60, 0x00, 0x60, 0x00, 0xfd])
}

/// A contract that burns its gas down to what returning 400,000 bytes costs,
/// then returns them: a caller that copied them would run out of gas.
fn return_bomb() -> Vec<u8> {
    // loop: JUMPDEST; if GAS > 350,192 jump loop; RETURN(0, 400,000)
    returning(&[0x5b, 0x62, 0x05, 0x57, 0xf0, 0x5a, 0x11, 0x60, 0x00, 0x57, 0x62, 0x06, 0x1a, 0x80, 0x60, 0x00, 0xf3])
}

/// A contract that burns all the gas it is given.
fn gas_burner() -> Vec<u8> {
    returning(&[0x5b, 0x60, 0x00, 0x56])
}

/// A stand-in for Hedera's token service that answers every call with `code`.
fn hts_answering(code: u8) -> Vec<u8> {
    vec![0x60, code, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]
}

impl Setup {
    fn call(&mut self, data: Vec<u8>) -> Vec<u8> {
        self.chain.run(self.payer, Some(self.vault), 0, data).output
    }

    fn store(&mut self, halves: &[Vec<u8>; 2]) -> [Address; 2] {
        let mut out = [[0u8; 20]; 2];
        for (k, half) in out.iter_mut().zip(halves) {
            let r = self.chain.run(self.payer, Some(self.vault), 0, vault::store_key_call(half));
            assert!(r.ok, "storeKey reverted");
            *k = vault::stored_key(&r.logs, &self.vault).expect("KeyStored");
        }
        out
    }

    /// The LMS tree `s` holds under identifier `id` (built once per test).
    fn tree(&mut self, s: Signer, id: &[u8; 16]) -> Rc<lms::Signer> {
        self.trees.entry((s.tag(), *id)).or_insert_with(|| Rc::new(s.tree(id))).clone()
    }

    fn owner(&mut self) -> KeysState {
        let out = self.call(guarded::owner_call(&self.id));
        guarded::decode_keys(&out).expect("owner keys")
    }

    fn guardian(&mut self) -> Option<KeysState> {
        let out = self.call(guarded::guardian_call(&self.id));
        guarded::decode_keys(&out)
    }

    fn config(&mut self) -> Config {
        let out = self.call(guarded::config_call(&self.id));
        guarded::decode_config(&out).expect("config")
    }

    fn next_ids(&mut self) -> NextLmsIds {
        let out = self.call(guarded::next_lms_ids_call(&self.id));
        guarded::decode_next_lms_ids(&out).expect("next LMS identifiers")
    }

    fn ticket(&mut self, ticket: u64) -> Option<Ticket> {
        let out = self.call(guarded::ticket_call(&self.id, ticket));
        guarded::decode_ticket(&out)
    }

    fn token_balance(&mut self, wallet: &[u8; 32], token: &Address) -> u128 {
        let out = self.call(guarded::token_balance_call(wallet, token));
        guarded::word_u128(&out).expect("balance")
    }

    fn no_gas() -> Refill {
        Refill { next: [0x9a; 20], tinybar: 0 }
    }

    /// Sign `d` with the next one-time key of the tree the vault holds for `s`.
    fn sign(&mut self, s: Signer, keys: &KeysState, d: &[u8; 32], leaves: u64) -> Signature {
        let tree = self.tree(s, &keys.lms_id);
        match s {
            Signer::Owner(w) => w.sign_guarded(&tree, keys, d, leaves, None),
            Signer::Guardian(g) => g.sign(&tree, keys, d, leaves, None),
        }
        .expect("sign")
    }

    /// The owner's next key set: `w`'s keys, stored, with the owner's next tree.
    fn next_owner_keys(&mut self, w: &Wallet) -> KeySpec {
        let stored = self.store(w.expanded_key());
        let id = self.next_ids().owner;
        let tree = self.tree(Signer::Owner(w), &id);
        KeySpec::new(&stored, &tree.public_key())
    }

    /// The owner (or whoever holds the owner's words) asks for `x`.
    fn request(&mut self, w: &Wallet, x: &Action, escape: bool, refill: Refill) -> (u64, Outcome) {
        let keys = self.owner();
        let kind = if escape { Kind::Escape } else { Kind::Request };
        let d = guarded::digest(CHAIN_ID, &self.vault, &self.id, kind, &x.hash(), Some(&refill), keys.nonce);
        let guarded = self.guardian().is_some();
        let s = self.sign(Signer::Owner(w), &keys, &d, guarded::owner_leaves(false, guarded));
        let call = guarded::request_call(&self.id, x, escape, &refill, &s.mldsa, &s.lms);
        (keys.nonce, self.chain.run(self.payer, Some(self.vault), 0, call))
    }

    fn cancel(&mut self, w: &Wallet, ticket: u64) -> Outcome {
        self.cancel_with(w, ticket, Self::no_gas(), 0)
    }

    /// A cancel signed with the owner keys that also refills a gas key and
    /// attaches `attach` tinybars: the cheapest signed call, for spending
    /// one-time keys and trying refills.
    fn cancel_with(&mut self, w: &Wallet, ticket: u64, refill: Refill, attach: u128) -> Outcome {
        let keys = self.owner();
        let body = guarded::ticket_body(ticket);
        let d = guarded::digest(CHAIN_ID, &self.vault, &self.id, Kind::Cancel, &body, Some(&refill), keys.nonce);
        let guarded = self.guardian().is_some();
        let s = self.sign(Signer::Owner(w), &keys, &d, guarded::owner_leaves(false, guarded));
        self.chain.run(self.payer, Some(self.vault), attach, guarded::cancel_call(&self.id, ticket, &refill, &s.mldsa, &s.lms))
    }

    fn guardian_cancel(&mut self, g: &Guardian, ticket: u64) -> Outcome {
        let keys = self.guardian().expect("a guardian");
        let body = guarded::ticket_body(ticket);
        let d = guarded::digest(CHAIN_ID, &self.vault, &self.id, Kind::GuardianCancel, &body, None, keys.nonce);
        let s = self.sign(Signer::Guardian(g), &keys, &d, GUARDIAN_LEAVES);
        self.chain.run(self.payer, Some(self.vault), 0, guarded::guardian_cancel_call(&self.id, ticket, &s.mldsa, &s.lms))
    }

    /// Both signatures for the fast lane, each over its own digest.
    fn together_sigs(&mut self, w: &Wallet, g: &Guardian, x: &Action, refill: &Refill) -> (Signature, Signature) {
        let owner = self.owner();
        let guardian = self.guardian().expect("a guardian");
        let body = x.hash();
        let od = guarded::digest(CHAIN_ID, &self.vault, &self.id, Kind::Together, &body, Some(refill), owner.nonce);
        let gd = guarded::digest(CHAIN_ID, &self.vault, &self.id, Kind::GuardianTogether, &body, Some(refill), guardian.nonce);
        let os = self.sign(Signer::Owner(w), &owner, &od, guarded::owner_leaves(true, true));
        let gs = self.sign(Signer::Guardian(g), &guardian, &gd, GUARDIAN_LEAVES);
        (os, gs)
    }

    fn submit_together(&mut self, x: &Action, refill: &Refill, os: &Signature, gs: &Signature) -> Outcome {
        let call = guarded::together_call(&self.id, x, refill, (&os.mldsa, &os.lms), (&gs.mldsa, &gs.lms));
        self.chain.run(self.payer, Some(self.vault), 0, call)
    }

    fn together(&mut self, w: &Wallet, g: &Guardian, x: &Action) -> Outcome {
        let refill = Self::no_gas();
        let (os, gs) = self.together_sigs(w, g, x, &refill);
        self.submit_together(x, &refill, &os, &gs)
    }

    fn release(&mut self, ticket: u64, x: &Action) -> Outcome {
        self.chain.run([0xee; 20], Some(self.vault), 0, guarded::release_call(&self.id, ticket, x))
    }
}

/// Owner and guardian keys stored and registered with `hbar` attached; the
/// LMS trees are the wallet's first ones, as the contract names them.
fn register(
    t: &mut Setup,
    owner: &Wallet,
    guardian: Option<&Guardian>,
    delay: u64,
    escape: u64,
    hbar: u128,
    refill: Refill,
) -> Outcome {
    let ok = t.store(owner.expanded_key());
    let gk = guardian.map(|g| t.store(g.expanded_key()));
    let gh = guardian.map(|g| g.key_hashes());
    let ctx = guarded::wallet_context(CHAIN_ID, &t.vault, &owner.key_hashes(), gh.as_ref(), delay, escape, ALLOWANCE);
    let otree = t.tree(Signer::Owner(owner), &guarded::lms_id_for(&ctx, Role::Owner, 0, 0));
    let ospec = KeySpec::new(&ok, &otree.public_key());
    let gspec = guardian.zip(gk).map(|(g, k)| {
        let tree = t.tree(Signer::Guardian(g), &guarded::lms_id_for(&ctx, Role::Guardian, 1, 0));
        KeySpec::new(&k, &tree.public_key())
    });
    let call = guarded::register_call(&ospec, gspec.as_ref(), delay, escape, ALLOWANCE, &refill);
    let r = t.chain.run(t.payer, Some(t.vault), hbar * HBAR, call);
    t.id = guarded::wallet_id(&ctx, &ospec.lms_root, gspec.as_ref().map(|g| &g.lms_root));
    r
}

#[test]
fn stolen_words_lose_to_the_guardian() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0x11; 32]);
    let guardian = Guardian::new(&[0x22; 32]);

    // -- register: 100 HBAR, 2 of them to the owner's first gas key ------------
    let gas1: Address = [0x91; 20];
    let r = register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 100, Refill { next: gas1, tinybar: 2 * HBAR });
    assert!(r.ok, "register reverted: {}", hex::encode(&r.output));
    println!("register: {} gas", r.gas);
    assert_eq!(r.logs[0].topics[1], t.id, "the contract computes the same wallet ID");
    assert_eq!(t.chain.balance(&gas1), 2 * HBAR, "first gas key funded");
    let expected = Config {
        delay: DAY,
        escape_delay: 30 * DAY,
        epoch: 0,
        gas_allowance: ALLOWANCE,
        gas_left: ALLOWANCE,
        balance: 98 * HBAR,
    };
    assert_eq!(t.config(), expected);

    // -- the owner's own send waits a day, then anyone releases it -------------
    let recipient: Address = [0x5e; 20];
    let pay = Action::send(&recipient, HBAR);
    let (t1, r) = t.request(&owner, &pay, false, Setup::no_gas());
    assert!(r.ok, "request reverted: {}", hex::encode(&r.output));
    println!("request: {} gas", r.gas);
    let ticket = t.ticket(t1).expect("pending");
    assert_eq!((ticket.ready_at, ticket.escape, ticket.action), (T0 + DAY, false, pay.hash()));
    let early = t.release(t1, &pay);
    assert_eq!(early.output, error("NotReady(uint64)", &[uint((T0 + DAY) as u128)]));
    t.chain.set_time(T0 + DAY);
    let wrong = t.release(t1, &Action::send(&recipient, 2 * HBAR));
    assert_eq!(wrong.output, error("WrongAction()", &[]), "release must name the action that was signed");
    let r = t.release(t1, &pay);
    assert!(r.ok, "release reverted: {}", hex::encode(&r.output));
    println!("release (send): {} gas", r.gas);
    assert_eq!(t.chain.balance(&recipient), HBAR);
    assert_eq!(t.config().balance, 97 * HBAR);
    assert_eq!(t.release(t1, &pay).output, error("NoSuchRequest()", &[]));

    // -- a thief with the same 24 words asks for everything --------------------
    let thief = Wallet::from_seed(&[0x11; 32]);
    let loot = Action::send(&[0x7f; 20], 90 * HBAR);
    let (t2, r) = t.request(&thief, &loot, false, Setup::no_gas());
    assert!(r.ok);
    let r = t.guardian_cancel(&guardian, t2);
    assert!(r.ok, "guardianCancel reverted: {}", hex::encode(&r.output));
    println!("guardian cancel: {} gas", r.gas);
    assert!(has_event(&r, "Cancelled(bytes32,uint64,bool)"));
    assert_eq!(t.ticket(t2), None);

    // The thief escapes instead: the guardian cannot cancel that one.
    let (t3, r) = t.request(&thief, &loot, true, Setup::no_gas());
    assert!(r.ok);
    assert_eq!(t.ticket(t3).map(|k| (k.ready_at, k.escape)), Some((T0 + DAY + 30 * DAY, true)));
    let r = t.guardian_cancel(&guardian, t3);
    assert!(r.ok, "a refused cancel still spends the guardian's one-time key");
    assert_eq!(failed(&r).as_deref(), Some("escape"));
    assert!(t.ticket(t3).is_some());

    // -- owner and guardian rotate to fresh keys together, at once -------------
    let fresh = Wallet::from_seed(&[0x33; 32]);
    let spec = t.next_owner_keys(&fresh);
    let old = t.owner();
    let r = t.together(&owner, &guardian, &Action::rotate_keys(&spec));
    assert!(r.ok, "together reverted: {}", hex::encode(&r.output));
    assert_eq!(failed(&r), None);
    println!("together (rotate keys): {} gas", r.gas);
    let now = t.owner();
    assert_eq!((now.key, now.nonce, now.lms_base, now.tree), ([spec.key0, spec.key1], old.nonce + 1, old.nonce + 1, 1));
    assert_eq!(t.config().epoch, 1);

    // Everything the thief queued is void, even after its wait.
    t.chain.set_time(T0 + 40 * DAY);
    assert_eq!(t.release(t3, &loot).output, error("Voided()", &[]));

    // The stolen keys no longer sign anything: signed with the old LMS tree at
    // the next index, the request fails the signature check.
    let stale = KeysState { lms_id: old.lms_id, lms_root: old.lms_root, ..t.owner() };
    let refill = Setup::no_gas();
    let d = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::Request, &loot.hash(), Some(&refill), stale.nonce);
    let s = t.sign(Signer::Owner(&thief), &stale, &d, OWNER_LEAVES);
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::request_call(&t.id, &loot, false, &refill, &s.mldsa, &s.lms));
    assert_eq!(r.output, error("BadSignature()", &[]));

    // -- the owner, on fresh keys, pays at once with the guardian --------------
    let r = t.together(&fresh, &guardian, &Action::send(&recipient, 5 * HBAR));
    assert!(r.ok && failed(&r).is_none());
    println!("together (send): {} gas", r.gas);
    assert_eq!(t.chain.balance(&recipient), 6 * HBAR);
    assert_eq!(t.config().balance, 92 * HBAR);
}

#[test]
fn a_reentrant_gas_key_cannot_carry_an_escape_past_a_rotation() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0x12; 32]);
    let guardian = Guardian::new(&[0x23; 32]);
    assert!(register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 100, Setup::no_gas()).ok);

    // The owner rotates its keys alone, through the delay; the day passes and
    // nobody has released it yet.
    let fresh = Wallet::from_seed(&[0x34; 32]);
    let rotate = Action::rotate_keys(&t.next_owner_keys(&fresh));
    let (tr, r) = t.request(&owner, &rotate, false, Setup::no_gas());
    assert!(r.ok);
    t.chain.set_time(T0 + DAY);

    // The thief's escape names a "gas key" that, when paid, releases the
    // rotation from inside the request, hoping its ticket is then stored
    // under the new epoch.
    let thief = Wallet::from_seed(&[0x12; 32]);
    let hook = t.chain.deploy([0xbe; 20], caller_contract(&t.vault, &guarded::release_call(&t.id, tr, &rotate)));
    let loot = Action::send(&[0x7f; 20], 90 * HBAR);
    let (te, r) = t.request(&thief, &loot, true, Refill { next: hook, tinybar: 1 });
    assert!(r.ok, "request reverted: {}", hex::encode(&r.output));
    assert_eq!(failed(&r).as_deref(), Some("refill"), "the release from inside is refused, so the payment fails");
    assert_eq!(t.ticket(te).map(|k| k.epoch), Some(0), "the escape is stored before anything is paid");
    assert!(t.ticket(tr).is_some(), "the rotation is still waiting");

    // Released properly, the rotation voids the thief's escape.
    assert!(t.release(tr, &rotate).ok);
    assert_eq!(t.config().epoch, 1);
    t.chain.set_time(T0 + DAY + 30 * DAY);
    assert_eq!(t.release(te, &loot).output, error("Voided()", &[]));
}

#[test]
fn the_fast_lane_survives_a_thief_moving_the_owners_nonce() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0x13; 32]);
    let guardian = Guardian::new(&[0x24; 32]);
    assert!(register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 10, Setup::no_gas()).ok);

    // Owner and guardian sign a rotation; before it lands, the thief spends
    // the owner's next one-time key on a useless cancel.
    let fresh = Wallet::from_seed(&[0x35; 32]);
    let rotate = Action::rotate_keys(&t.next_owner_keys(&fresh));
    let refill = Setup::no_gas();
    let (os, gs) = t.together_sigs(&owner, &guardian, &rotate, &refill);
    let thief = Wallet::from_seed(&[0x13; 32]);
    assert!(t.cancel(&thief, 999).ok);
    let r = t.submit_together(&rotate, &refill, &os, &gs);
    assert_eq!(r.output, error("WrongOneTimeKey(uint64,uint64)", &[uint(1), uint(0)]));

    // The guardian's signature is public now. Its client refuses to sign
    // anything else with that one-time key, and gives the same signature back.
    let gkeys = t.guardian().expect("guardian");
    let gtree = t.tree(Signer::Guardian(&guardian), &gkeys.lms_id);
    let other = [0x42u8; 32];
    assert!(matches!(
        guardian.sign(&gtree, &gkeys, &other, GUARDIAN_LEAVES, Some(&gs.given)),
        Err(WalletError::PendingOperation)
    ));
    let again = guardian.sign(&gtree, &gkeys, &gs.given.digest, GUARDIAN_LEAVES, Some(&gs.given)).unwrap();
    assert_eq!((again.lms, again.given), (gs.lms.clone(), gs.given), "LMS signatures are deterministic: nothing new given away");

    // The guardian's digest names only its own nonce, so it is still good:
    // the owner signs again at its next key and the rotation goes through.
    let okeys = t.owner();
    let od = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::Together, &rotate.hash(), Some(&refill), okeys.nonce);
    let otree = t.tree(Signer::Owner(&owner), &okeys.lms_id);
    let os2 = owner.sign_guarded(&otree, &okeys, &od, LMS_LEAVES, Some(&os.given)).expect("a new one-time key");
    let r = t.submit_together(&rotate, &refill, &os2, &gs);
    assert!(r.ok && failed(&r).is_none(), "together reverted: {}", hex::encode(&r.output));
    assert_eq!(t.config().epoch, 1);
}

#[test]
fn refills_cannot_skip_the_delay() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0x88; 32]);
    let guardian = Guardian::new(&[0x99; 32]);
    assert!(register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 100, Setup::no_gas()).ok);

    // The thief's own "gas key" asks for everything: refused, nothing paid.
    let thief = Wallet::from_seed(&[0x88; 32]);
    let pocket: Address = [0x7c; 20];
    let r = t.cancel_with(&thief, 999, Refill { next: pocket, tinybar: 50 * HBAR }, 0);
    assert!(r.ok, "a refused refill still spends the one-time key");
    assert_eq!(failures(&r), ["no request", "gas allowance"]);
    assert_eq!(t.chain.balance(&pocket), 0);

    // Within the day's allowance it goes through; past it, it does not.
    assert!(t.cancel_with(&thief, 999, Refill { next: pocket, tinybar: 6 * HBAR }, 0).ok);
    assert_eq!(t.chain.balance(&pocket), 6 * HBAR);
    let r = t.cancel_with(&thief, 999, Refill { next: pocket, tinybar: 6 * HBAR }, 0);
    assert_eq!(failures(&r), ["no request", "gas allowance"]);
    assert_eq!(t.config().gas_left, 4 * HBAR);

    // HBAR swept in with the call counts against its own refill, and only
    // that one: nothing is left over as credit for later calls.
    let r = t.cancel_with(&thief, 999, Refill { next: pocket, tinybar: 6 * HBAR }, 10 * HBAR);
    assert_eq!(failures(&r), ["no request"], "paid: the only failure is the missing request");
    assert_eq!(t.chain.balance(&pocket), 12 * HBAR);
    assert_eq!(t.config().gas_left, 4 * HBAR);
    let r = t.cancel_with(&thief, 999, Refill { next: pocket, tinybar: 6 * HBAR }, 0);
    assert_eq!(failures(&r), ["no request", "gas allowance"]);

    // A payment that does not go through counts nothing.
    let refuser = t.chain.deploy([0xbe; 20], refusing_contract());
    let r = t.cancel_with(&thief, 999, Refill { next: refuser, tinybar: 3 * HBAR }, 0);
    assert_eq!(failures(&r), ["no request", "refill"]);
    assert_eq!(t.config().gas_left, 4 * HBAR);

    // The next day the allowance is back, and that is all a thief gets
    // until owner and guardian rotate the keys.
    t.chain.set_time(T0 + DAY);
    assert!(t.cancel_with(&thief, 999, Refill { next: pocket, tinybar: 6 * HBAR }, 0).ok);
    assert_eq!(t.chain.balance(&pocket), 18 * HBAR);
    assert_eq!(t.config().balance, 100 * HBAR + 10 * HBAR - 18 * HBAR);
}

#[test]
fn burning_the_owners_one_time_keys_cannot_freeze_the_wallet() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0xaa; 32]);
    let guardian = Guardian::new(&[0xbb; 32]);
    assert!(register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 10, Setup::no_gas()).ok);

    // A thief with the words signs useless cancels up to the last key the
    // owner may use alone.
    let thief = Wallet::from_seed(&[0xaa; 32]);
    for _ in 0..OWNER_LEAVES - 1 {
        assert!(t.cancel(&thief, 999).ok);
    }
    assert_eq!(t.owner().next_leaf(), OWNER_LEAVES - 1);

    // That key only asks for the owner's next tree, as an escape: no cancel,
    // no send, no rotation the guardian could cancel.
    let pay = Action::send(&[0x7f; 20], HBAR);
    assert!(!guarded::owner_may_sign(OWNER_LEAVES - 1, true, false, false, Some(&pay)));
    let keys = t.owner();
    let refill = Setup::no_gas();
    let d = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::Cancel, &guarded::ticket_body(999), Some(&refill), keys.nonce);
    let s = t.sign(Signer::Owner(&thief), &keys, &d, OWNER_LEAVES);
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::cancel_call(&t.id, 999, &refill, &s.mldsa, &s.lms));
    assert_eq!(r.output, error("LastKey()", &[]));
    let d = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::Request, &pay.hash(), Some(&refill), keys.nonce);
    let tree = t.tree(Signer::Owner(&thief), &keys.lms_id);
    let s = thief.sign_guarded(&tree, &keys, &d, OWNER_LEAVES, None).unwrap();
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::request_call(&t.id, &pay, false, &refill, &s.mldsa, &s.lms));
    assert_eq!(r.output, error("LastKey()", &[]));
    let mine = Wallet::from_seed(&[0xa9; 32]);
    let takeover = Action::rotate_keys(&t.next_owner_keys(&mine));
    assert!(guarded::owner_may_sign(OWNER_LEAVES - 1, true, false, true, Some(&takeover)));
    let (te, r) = t.request(&thief, &takeover, true, Setup::no_gas());
    assert!(r.ok && failed(&r).is_none(), "the escape rotation is the one thing allowed");

    // Past it, the owner alone signs nothing.
    let keys = t.owner();
    assert_eq!(keys.next_leaf(), OWNER_LEAVES);
    let d = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::Request, &pay.hash(), Some(&refill), keys.nonce);
    let tree = t.tree(Signer::Owner(&thief), &keys.lms_id);
    assert!(matches!(thief.sign_guarded(&tree, &keys, &d, OWNER_LEAVES, None), Err(WalletError::OneTimeKeysUsedUp)));
    let s = thief.sign_guarded(&tree, &keys, &d, LMS_LEAVES, None).unwrap();
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::request_call(&t.id, &pay, false, &refill, &s.mldsa, &s.lms));
    assert_eq!(r.output, error("OneTimeKeysUsedUp()", &[]), "the contract refuses it too");

    // Owner and guardian still have the kept keys: they rotate at once, and
    // the thief's escape rotation is void.
    let fresh = Wallet::from_seed(&[0xcc; 32]);
    let spec = t.next_owner_keys(&fresh);
    let r = t.together(&owner, &guardian, &Action::rotate_keys(&spec));
    assert!(r.ok && failed(&r).is_none(), "together reverted: {}", hex::encode(&r.output));
    assert_eq!(t.owner().next_leaf(), 0);
    t.chain.set_time(T0 + 30 * DAY);
    assert_eq!(t.release(te, &takeover).output, error("Voided()", &[]));
}

#[test]
fn without_a_guardian_the_owner_may_use_every_key() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0xab; 32]);
    assert!(register(&mut t, &owner, None, 0, 0, 10, Setup::no_gas()).ok);
    for _ in 0..LMS_LEAVES - 1 {
        assert!(t.cancel(&owner, 999).ok);
    }
    // Nobody to keep keys for: the owner goes on alone to the tree's last
    // key, which only moves it to its next tree.
    let keys = t.owner();
    let refill = Setup::no_gas();
    let d = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::Cancel, &guarded::ticket_body(999), Some(&refill), keys.nonce);
    let s = t.sign(Signer::Owner(&owner), &keys, &d, LMS_LEAVES);
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::cancel_call(&t.id, 999, &refill, &s.mldsa, &s.lms));
    assert_eq!(r.output, error("LastKey()", &[]));
    let next = t.next_ids().owner;
    let tree = t.tree(Signer::Owner(&owner), &next);
    let rotate = Action::rotate_lms(&tree.public_key());
    assert!(guarded::owner_may_sign(LMS_LEAVES - 1, false, false, false, Some(&rotate)));
    let (_, r) = t.request(&owner, &rotate, false, Setup::no_gas());
    assert!(r.ok && failed(&r).is_none(), "request reverted: {}", hex::encode(&r.output));
    let keys = t.owner();
    assert_eq!((keys.lms_id, keys.tree, keys.next_leaf()), (next, 1, 0));
}

#[test]
fn callees_cannot_make_a_signed_step_revert() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0x16; 32]);
    let guardian = Guardian::new(&[0x27; 32]);
    assert!(register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 100, Setup::no_gas()).ok);
    let bomb = t.chain.deploy([0xbe; 20], return_bomb());
    let burner = t.chain.deploy([0xbe; 20], gas_burner());

    // A recipient that floods the vault with return data is paid; the vault
    // never copies the flood.
    let r = t.together(&owner, &guardian, &Action::send(&bomb, HBAR));
    assert!(r.ok, "together reverted: {}", hex::encode(&r.output));
    assert!(has_event(&r, "Sent(bytes32,address,uint256)"));
    assert_eq!(t.chain.balance(&bomb), HBAR);

    // One that burns its gas fails alone; the signed step lands and says so.
    let r = t.together(&owner, &guardian, &Action::send(&burner, HBAR));
    assert!(r.ok, "together reverted: {}", hex::encode(&r.output));
    assert_eq!(failures(&r), ["transfer"]);
    assert_eq!(t.chain.balance(&burner), 0);
    assert_eq!(t.config().balance, 99 * HBAR);

    // The same for gas keys.
    let r = t.cancel_with(&owner, 999, Refill { next: burner, tinybar: HBAR }, 0);
    assert!(r.ok);
    assert_eq!(failures(&r), ["no request", "refill"]);
    let r = t.cancel_with(&owner, 999, Refill { next: bomb, tinybar: HBAR }, 0);
    assert!(r.ok);
    assert_eq!(failures(&r), ["no request"]);
    assert_eq!(t.chain.balance(&bomb), 2 * HBAR);
}

#[test]
fn a_co_signer_who_never_submits_cannot_pin_the_other() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0x17; 32]);
    let guardian = Guardian::new(&[0x28; 32]);
    assert!(register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 10, Setup::no_gas()).ok);

    // Both co-sign a send; the call never comes.
    let pay = Action::send(&[0x5e; 20], HBAR);
    let refill = Setup::no_gas();
    let (os, gs) = t.together_sigs(&owner, &guardian, &pay, &refill);

    // The guardian's client will not give its next key to anything else...
    let gkeys = t.guardian().expect("guardian");
    let gtree = t.tree(Signer::Guardian(&guardian), &gkeys.lms_id);
    let cancel = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::GuardianCancel, &guarded::ticket_body(5), None, gkeys.nonce);
    assert!(matches!(
        guardian.sign(&gtree, &gkeys, &cancel, GUARDIAN_LEAVES, Some(&gs.given)),
        Err(WalletError::PendingOperation)
    ));

    // ...so it spends it with the same signature, alone. Anyone may submit it.
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::abandon_call(&t.id, true, &pay, &refill, &gs.mldsa, &gs.lms));
    assert!(r.ok, "abandon reverted: {}", hex::encode(&r.output));
    assert!(has_event(&r, "Abandoned(bytes32,bool,uint64)"));
    assert_eq!(t.guardian().unwrap().nonce, gkeys.nonce + 1);
    assert_eq!(t.config().balance, 10 * HBAR, "nothing else happened");

    // The owner does the same, and both carry on.
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::abandon_call(&t.id, false, &pay, &refill, &os.mldsa, &os.lms));
    assert!(r.ok, "abandon reverted: {}", hex::encode(&r.output));
    let thief = Wallet::from_seed(&[0x17; 32]);
    let (tt, _) = t.request(&thief, &Action::send(&[0x7f; 20], 9 * HBAR), false, Setup::no_gas());
    assert!(t.guardian_cancel(&guardian, tt).ok);
    assert_eq!(t.ticket(tt), None);

    // A spent co-signature cannot be abandoned twice or used after.
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::abandon_call(&t.id, true, &pay, &refill, &gs.mldsa, &gs.lms));
    assert_eq!(r.output, error("WrongOneTimeKey(uint64,uint64)", &[uint(2), uint(0)]));
}

#[test]
fn matured_requests_expire() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0x18; 32]);
    let guardian = Guardian::new(&[0x29; 32]);
    assert!(register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 10, Setup::no_gas()).ok);
    let pay = Action::send(&[0x5e; 20], HBAR);
    let (t1, _) = t.request(&owner, &pay, false, Setup::no_gas());
    let (t2, _) = t.request(&owner, &pay, false, Setup::no_gas());
    t.chain.set_time(T0 + DAY + RELEASE_WINDOW);
    assert!(t.release(t1, &pay).ok, "the last second of the window");
    t.chain.set_time(T0 + DAY + RELEASE_WINDOW + 1);
    assert_eq!(t.release(t2, &pay).output, error("Expired()", &[]));
}

#[test]
fn a_hostile_guardian_is_outlasted_by_the_escape_lane() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0x44; 32]);
    let guardian = Guardian::new(&[0x55; 32]);
    let r = register(&mut t, &owner, Some(&guardian), DAY, 7 * DAY, 20, Setup::no_gas());
    assert!(r.ok, "register reverted: {}", hex::encode(&r.output));

    let recipient: Address = [0x6e; 20];
    let pay = Action::send(&recipient, HBAR);
    let (t1, _) = t.request(&owner, &pay, false, Setup::no_gas());
    assert!(t.guardian_cancel(&guardian, t1).ok);

    // The owner moves to a new LMS tree. Its identifier is public while the
    // request waits, but the guardian cannot take it: every signer's next
    // identifier is fixed by its own role.
    let next = t.next_ids().owner;
    let otree = t.tree(Signer::Owner(&owner), &next);
    let rotate = Action::rotate_lms(&otree.public_key());
    let (tr, r) = t.request(&owner, &rotate, true, Setup::no_gas());
    assert!(r.ok);
    let gkeys = t.guardian().expect("guardian");
    let squat = lms::PublicKey { id: next, root: otree.public_key().root };
    let d = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::GuardianLms, &guarded::guardian_lms_body(&squat), None, gkeys.nonce);
    let s = t.sign(Signer::Guardian(&guardian), &gkeys, &d, LMS_LEAVES);
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::guardian_rotate_lms_call(&t.id, &squat, &s.mldsa, &s.lms));
    assert_eq!(r.output, error("BadKey()", &[]));

    // The owner escapes; the guardian's cancel is refused; a week later it runs.
    let (t2, r) = t.request(&owner, &pay, true, Setup::no_gas());
    assert!(r.ok);
    let r = t.guardian_cancel(&guardian, t2);
    assert_eq!(failed(&r).as_deref(), Some("escape"));
    t.chain.set_time(T0 + 7 * DAY);
    assert!(t.release(t2, &pay).ok);
    assert_eq!(t.chain.balance(&recipient), HBAR);
    let r = t.release(tr, &rotate);
    assert!(r.ok, "release reverted: {}", hex::encode(&r.output));
    assert_eq!((t.owner().lms_id, t.owner().tree), (next, 1));

    // The owner removes the guardian the same way.
    let last = t.guardian().expect("guardian");
    let drop = Action::set_guardian(None);
    let (t3, _) = t.request(&owner, &drop, true, Setup::no_gas());
    t.chain.set_time(T0 + 14 * DAY);
    let r = t.release(t3, &drop);
    assert!(r.ok && has_event(&r, "GuardianSet(bytes32,(address,address,bytes16,bytes32))"));
    assert_eq!(t.guardian(), None);
    let body = guarded::ticket_body(t3);
    let d = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::GuardianCancel, &body, None, last.nonce);
    let s = t.sign(Signer::Guardian(&guardian), &last, &d, GUARDIAN_LEAVES);
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::guardian_cancel_call(&t.id, t3, &s.mldsa, &s.lms));
    assert_eq!(r.output, error("NoGuardian()", &[]));

    // The owner can always withdraw a request of its own.
    let (t4, _) = t.request(&owner, &pay, false, Setup::no_gas());
    let r = t.cancel(&owner, t4);
    assert!(r.ok && has_event(&r, "Cancelled(bytes32,uint64,bool)"));
    assert_eq!(t.ticket(t4), None);
}

#[test]
fn the_guardian_keeps_two_keys_to_rotate_its_tree() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0x14; 32]);
    let guardian = Guardian::new(&[0x25; 32]);
    assert!(register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 10, Setup::no_gas()).ok);

    // A flood of requests to cancel uses up the guardian's working keys.
    for _ in 0..GUARDIAN_LEAVES {
        assert!(t.guardian_cancel(&guardian, 999).ok);
    }
    let keys = t.guardian().expect("guardian");
    let d = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::GuardianCancel, &guarded::ticket_body(999), None, keys.nonce);
    let tree = t.tree(Signer::Guardian(&guardian), &keys.lms_id);
    assert!(matches!(guardian.sign(&tree, &keys, &d, GUARDIAN_LEAVES, None), Err(WalletError::OneTimeKeysUsedUp)));
    let s = guardian.sign(&tree, &keys, &d, LMS_LEAVES, None).unwrap();
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::guardian_cancel_call(&t.id, 999, &s.mldsa, &s.lms));
    assert_eq!(r.output, error("OneTimeKeysUsedUp()", &[]));

    // The kept keys move it to its next tree; then it works again.
    let next = t.next_ids().guardian;
    let ntree = t.tree(Signer::Guardian(&guardian), &next);
    let pk = ntree.public_key();
    let d = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::GuardianLms, &guarded::guardian_lms_body(&pk), None, keys.nonce);
    let s = t.sign(Signer::Guardian(&guardian), &keys, &d, LMS_LEAVES);
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::guardian_rotate_lms_call(&t.id, &pk, &s.mldsa, &s.lms));
    assert!(r.ok, "guardianRotateLms reverted: {}", hex::encode(&r.output));
    let now = t.guardian().expect("guardian");
    assert_eq!((now.lms_id, now.tree, now.next_leaf()), (next, 1, 0));
    assert!(t.guardian_cancel(&guardian, 999).ok);
}

#[test]
fn registration_signatures_and_one_time_keys_are_checked() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0x66; 32]);
    let guardian = Guardian::new(&[0x77; 32]);

    // A guardian needs time to see requests and to rotate away from a thief.
    let r = register(&mut t, &owner, Some(&guardian), 1800, 30 * DAY, 1, Setup::no_gas());
    assert_eq!(r.output, error("BadDelays()", &[]));
    let r = register(&mut t, &owner, Some(&guardian), DAY, 3 * DAY, 1, Setup::no_gas());
    assert_eq!(r.output, error("BadDelays()", &[]));

    // A tree the contract did not name is refused, vault v2's included.
    let ok = t.store(owner.expanded_key());
    let v2 = KeySpec::new(&ok, &owner.lms_public_key());
    let call = guarded::register_call(&v2, None, 0, 0, ALLOWANCE, &Setup::no_gas());
    assert_eq!(t.chain.run(t.payer, Some(t.vault), 0, call).output, error("BadKey()", &[]));

    // Without a guardian and without a delay, a request runs at once.
    let r = register(&mut t, &owner, None, 0, 0, 10, Setup::no_gas());
    assert!(r.ok, "register reverted: {}", hex::encode(&r.output));
    let plain = t.id;
    let plain_tree = t.owner().lms_id;
    let recipient: Address = [0x7e; 20];
    let pay = Action::send(&recipient, HBAR);
    let gas: Address = [0x92; 20];
    let (t1, r) = t.request(&owner, &pay, false, Refill { next: gas, tinybar: HBAR / 2 });
    assert!(r.ok && has_event(&r, "Sent(bytes32,address,uint256)"));
    assert_eq!(t.ticket(t1), None, "nothing waits");
    assert_eq!((t.chain.balance(&recipient), t.chain.balance(&gas)), (HBAR, HBAR / 2), "sent and gas refilled");

    // The same signatures twice: the one-time key has moved on.
    let keys = t.owner();
    let refill = Setup::no_gas();
    let d = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::Request, &pay.hash(), Some(&refill), keys.nonce);
    let s = t.sign(Signer::Owner(&owner), &keys, &d, LMS_LEAVES);
    let call = guarded::request_call(&t.id, &pay, false, &refill, &s.mldsa, &s.lms);
    assert!(t.chain.run(t.payer, Some(t.vault), 0, call.clone()).ok);
    let again = t.chain.run(t.payer, Some(t.vault), 0, call);
    assert_eq!(again.output, error("WrongOneTimeKey(uint64,uint64)", &[uint(2), uint(1)]));

    // Tampered signatures, either kind.
    let keys = t.owner();
    let d = guarded::digest(CHAIN_ID, &t.vault, &t.id, Kind::Request, &pay.hash(), Some(&refill), keys.nonce);
    let Signature { mldsa: mut m, lms: mut l, .. } = t.sign(Signer::Owner(&owner), &keys, &d, LMS_LEAVES);
    m[100] ^= 1;
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::request_call(&t.id, &pay, false, &refill, &m, &l));
    assert_eq!(r.output, error("BadSignature()", &[]));
    m[100] ^= 1;
    l[500] ^= 1;
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::request_call(&t.id, &pay, false, &refill, &m, &l));
    assert_eq!(r.output, error("BadSignature()", &[]));

    // Signatures for one action do not carry over to another.
    l[500] ^= 1;
    let more = Action::send(&recipient, 5 * HBAR);
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::request_call(&t.id, &more, false, &refill, &m, &l));
    assert_eq!(r.output, error("BadSignature()", &[]));
    // (Those same, untampered signatures go through, for the same action.)
    assert!(t.chain.run(t.payer, Some(t.vault), 0, guarded::request_call(&t.id, &pay, false, &refill, &m, &l)).ok);

    // A rotation must use the owner's next identifier: never the current
    // tree again, never one from another wallet.
    let (_, r) =
        t.request(&owner, &Action::rotate_lms(&lms::PublicKey { id: plain_tree, root: [1; 32] }), false, Setup::no_gas());
    assert!(r.ok);
    assert_eq!(failed(&r).as_deref(), Some("lms id"));

    // The same owner keys with a guardian (or other delays) are another
    // wallet, with trees of their own: registering them cannot take over this
    // one, and no one-time key is shared.
    let r = register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 1, Setup::no_gas());
    assert!(r.ok);
    assert_ne!(t.id, plain);
    assert_ne!(t.owner().lms_id, plain_tree);

    // Registering it again (someone copying the call first, say) is the same
    // wallet: the second call only deposits.
    let r = register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 2, Setup::no_gas());
    let registered =
        "Registered(bytes32,(address,address,bytes16,bytes32),(address,address,bytes16,bytes32),uint64,uint64,uint256)";
    assert!(r.ok && !has_event(&r, registered));
    assert_eq!(t.config().balance, 3 * HBAR);

    // A look-alike wallet with the same context but another guardian root
    // has the same LMS identifiers. The owner's client, holding its latest
    // signature from the real wallet, refuses to sign there with a lower key.
    let real = t.id;
    let keys = t.owner();
    let send = Action::send(&recipient, HBAR);
    let d = guarded::digest(CHAIN_ID, &t.vault, &real, Kind::Request, &send.hash(), Some(&refill), keys.nonce);
    let tree = t.tree(Signer::Owner(&owner), &keys.lms_id);
    let s1 = owner.sign_guarded(&tree, &keys, &d, OWNER_LEAVES, None).unwrap();
    let call = guarded::request_call(&real, &send, false, &refill, &s1.mldsa, &s1.lms);
    assert!(t.chain.run(t.payer, Some(t.vault), 0, call).ok);
    let ok = t.store(owner.expanded_key());
    let gk = t.store(guardian.expanded_key());
    let ctx =
        guarded::wallet_context(CHAIN_ID, &t.vault, &owner.key_hashes(), Some(&guardian.key_hashes()), DAY, 30 * DAY, ALLOWANCE);
    let ospec = KeySpec::new(&ok, &tree.public_key());
    let fake =
        KeySpec { key0: gk[0], key1: gk[1], lms_id: guarded::lms_id_for(&ctx, Role::Guardian, 1, 0), lms_root: [0x66; 32] };
    let call = guarded::register_call(&ospec, Some(&fake), DAY, 30 * DAY, ALLOWANCE, &refill);
    assert!(t.chain.run(t.payer, Some(t.vault), 0, call).ok, "anyone may register it");
    let twin = guarded::wallet_id(&ctx, &ospec.lms_root, Some(&fake.lms_root));
    assert_ne!(twin, real);
    let twin_keys = guarded::decode_keys(&t.call(guarded::owner_call(&twin))).unwrap();
    assert_eq!((twin_keys.lms_id, twin_keys.next_leaf()), (keys.lms_id, 0));
    let bait = guarded::digest(CHAIN_ID, &t.vault, &twin, Kind::Request, &send.hash(), Some(&refill), 0);
    let refused = owner.sign_guarded(&tree, &twin_keys, &bait, OWNER_LEAVES, Some(&s1.given));
    assert!(matches!(refused, Err(WalletError::PendingOperation)));
}

#[test]
fn tokens_wait_like_hbar_and_failures_never_revert_signed_steps() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0x15; 32]);
    let guardian = Guardian::new(&[0x26; 32]);
    assert!(register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 1, Setup::no_gas()).ok);
    let token = t.chain.deploy(t.payer, creation_code("TestToken"));
    let tcall = |sig: &str, args: &[Arg]| vault::call(sig, args);
    let vault_word = vault::address_word(&t.vault);
    assert!(
        t.chain
            .run(
                t.payer,
                Some(token),
                0,
                tcall("mint(address,uint256)", &[Arg::Word(vault::address_word(&t.payer)), Arg::Word(uint(1000))])
            )
            .ok
    );
    assert!(
        t.chain
            .run(t.payer, Some(token), 0, tcall("approve(address,uint256)", &[Arg::Word(vault_word), Arg::Word(uint(600))]))
            .ok
    );

    // Anyone deposits; the wallet gets what arrived. Unknown wallets are refused.
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::deposit_token_call(&t.id, &token, 500));
    assert!(r.ok, "depositToken reverted: {}", hex::encode(&r.output));
    assert_eq!(t.token_balance(&t.id.clone(), &token), 500);
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::deposit_token_call(&[0x01; 32], &token, 50));
    assert_eq!(r.output, error("UnknownWallet()", &[]));

    // A token send waits out the delay like HBAR.
    let recipient: Address = [0x6f; 20];
    let send = Action::send_token(&token, &recipient, 100);
    let (t1, r) = t.request(&owner, &send, false, Setup::no_gas());
    assert!(r.ok);
    t.chain.set_time(T0 + DAY);

    // A token that answers `false` fails the release, which keeps the request.
    assert!(t.chain.run(t.payer, Some(token), 0, tcall("setMode(uint8)", &[Arg::Word(uint(1))])).ok);
    let mut reason = [0u8; 32];
    reason[..14].copy_from_slice(b"token transfer");
    assert_eq!(t.release(t1, &send).output, error("ActionFailed(bytes32)", &[reason]));
    assert_eq!(t.token_balance(&t.id.clone(), &token), 500);
    assert!(t.chain.run(t.payer, Some(token), 0, tcall("setMode(uint8)", &[Arg::Word(uint(0))])).ok);
    assert!(t.release(t1, &send).ok);
    assert_eq!(t.token_balance(&t.id.clone(), &token), 400);

    // Owner and guardian move tokens to another wallet at once; a token
    // that reverts fails the step without reverting it.
    let other = [0x02; 32];
    let r = t.together(&owner, &guardian, &Action::transfer_token(&token, &other, 150));
    assert!(r.ok && failed(&r).is_none());
    assert_eq!((t.token_balance(&t.id.clone(), &token), t.token_balance(&other, &token)), (250, 150));
    assert!(t.chain.run(t.payer, Some(token), 0, tcall("setMode(uint8)", &[Arg::Word(uint(2))])).ok);
    let r = t.together(&owner, &guardian, &Action::send_token(&token, &recipient, 50));
    assert!(r.ok, "nothing reverts once the signatures checked out: {}", hex::encode(&r.output));
    assert_eq!(failed(&r).as_deref(), Some("token transfer"));
    assert_eq!(t.token_balance(&t.id.clone(), &token), 250);
    let r = t.together(&owner, &guardian, &Action::send_token(&token, &recipient, 251));
    assert_eq!(failed(&r).as_deref(), Some("token balance"));

    // On Hedera, an HTS token with custom fees is refused: Hedera would
    // charge its fees to the vault, out of every wallet's money.
    let hts: Address = {
        let mut a = [0u8; 20];
        a[18] = 0x01;
        a[19] = 0x67;
        a
    };
    assert!(t.chain.run(t.payer, Some(token), 0, tcall("setMode(uint8)", &[Arg::Word(uint(0))])).ok);
    t.chain.set_code(&hts, &Chain::runtime_code("TestHts"));
    let fees = |n: u128| {
        vault::call(
            "setToken(address,bool,uint256)",
            &[Arg::Word(vault::address_word(&token)), Arg::Word(uint(1)), Arg::Word(uint(n))],
        )
    };
    assert!(t.chain.run(t.payer, Some(hts), 0, fees(1)).ok);
    let r = t.chain.run(t.payer, Some(t.vault), 0, guarded::deposit_token_call(&t.id, &token, 10));
    assert_eq!(r.output, error("TokenFailed()", &[]));
    assert!(t.chain.run(t.payer, Some(hts), 0, fees(0)).ok);
    assert!(t.chain.run(t.payer, Some(t.vault), 0, guarded::deposit_token_call(&t.id, &token, 10)).ok, "no fees: welcome");
    assert_eq!(t.token_balance(&t.id.clone(), &token), 260);
    // A fee added later stops sends of that token, and only of that token.
    assert!(t.chain.run(t.payer, Some(hts), 0, fees(1)).ok);
    let r = t.together(&owner, &guardian, &Action::send_token(&token, &recipient, 10));
    assert!(r.ok);
    assert_eq!(failed(&r).as_deref(), Some("token transfer"));
    assert_eq!(t.token_balance(&t.id.clone(), &token), 260);
    assert!(t.chain.run(t.payer, Some(hts), 0, fees(0)).ok);
    let r = t.together(&owner, &guardian, &Action::send_token(&token, &recipient, 10));
    assert!(r.ok && failed(&r).is_none());
    assert_eq!(t.token_balance(&t.id.clone(), &token), 250);

    // On Hedera the vault associates itself with HTS tokens; anyone may ask.
    t.chain.set_code(&hts, &[]);
    assert_eq!(t.chain.run(t.payer, Some(t.vault), 0, guarded::associate_call(&token)).output, error("TokenFailed()", &[]));
    t.chain.set_code(&hts, &hts_answering(22));
    assert!(t.chain.run(t.payer, Some(t.vault), 0, guarded::associate_call(&token)).ok);
    t.chain.set_code(&hts, &hts_answering(194));
    assert!(t.chain.run(t.payer, Some(t.vault), 0, guarded::associate_call(&token)).ok, "already associated is fine");
    t.chain.set_code(&hts, &hts_answering(167));
    assert_eq!(t.chain.run(t.payer, Some(t.vault), 0, guarded::associate_call(&token)).output, error("TokenFailed()", &[]));
}

#[test]
fn a_refill_too_large_to_count_is_refused_not_reverted() {
    let mut t = deploy();
    let owner = Wallet::from_seed(&[0xdd; 32]);
    let guardian = Guardian::new(&[0xee; 32]);
    assert!(register(&mut t, &owner, Some(&guardian), DAY, 30 * DAY, 10, Setup::no_gas()).ok);

    // Signed by hand: a refill of 2^256 - 1 tinybars, which the client's
    // types cannot even express. Counting it must not overflow and revert.
    let keys = t.owner();
    let next: Address = [0x7d; 20];
    let huge = [0xffu8; 32];
    let d = keccak256(&vault::encode(&[
        Arg::Word(keccak256(b"cold-quantum/guarded-vault/v1")),
        Arg::Word(uint(CHAIN_ID as u128)),
        Arg::Word(vault::address_word(&t.vault)),
        Arg::Word(t.id),
        Arg::Word(Kind::Cancel.word()),
        Arg::Word(guarded::ticket_body(999)),
        Arg::Word(vault::address_word(&next)),
        Arg::Word(huge),
        Arg::Word(uint(keys.nonce as u128)),
    ]));
    let s = t.sign(Signer::Owner(&owner), &keys, &d, OWNER_LEAVES);
    let call = vault::call(
        "cancel(bytes32,uint64,(address,uint256),bytes,bytes)",
        &[
            Arg::Word(t.id),
            Arg::Word(uint(999)),
            Arg::Word(vault::address_word(&next)),
            Arg::Word(huge),
            Arg::Bytes(&s.mldsa),
            Arg::Bytes(&s.lms),
        ],
    );
    let r = t.chain.run(t.payer, Some(t.vault), 0, call);
    assert!(r.ok, "nothing reverts once the signatures checked out: {}", hex::encode(&r.output));
    assert_eq!(failures(&r), ["no request", "gas allowance"]);
    assert_eq!(t.owner().nonce, keys.nonce + 1, "the one-time key is spent");
}
