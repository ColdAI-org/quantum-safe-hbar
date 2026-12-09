//! The whole vault (v2), run in a local EVM (revm): the compiled contracts
//! from `contracts/out`, the real Keccak-f[1600] helper, keys and signatures
//! from this crate. Checks what the testnet deployment then repeats on Hedera.

mod common;

use common::*;
use cq_wallet::evm::Address;
use cq_wallet::vault::{self, Arg, Op, Refill};
use cq_wallet::{Wallet, WalletState};

struct Setup {
    chain: Chain,
    vault: Address,
}

impl Setup {
    fn state(&mut self, id: &[u8; 32]) -> Option<WalletState> {
        let out = self.chain.run([0xee; 20], Some(self.vault), 0, vault::wallets_call(id)).output;
        vault::decode_wallet(&out)
    }

    /// The raw balance word of `wallets(id)` (also for unregistered IDs).
    fn credit(&mut self, id: &[u8; 32]) -> u128 {
        let out = self.chain.run([0xee; 20], Some(self.vault), 0, vault::wallets_call(id)).output;
        u128::from_be_bytes(out[6 * 32 + 16..7 * 32].try_into().unwrap())
    }

    /// Sign `op` for `w` with the refill for the next gas key and send it
    /// from the current gas key with `attach` tinybars.
    fn execute(&mut self, w: &Wallet, op: &Op, refill: u128, attach: u128) -> (Outcome, Vec<u8>, Vec<u8>, Refill) {
        let s = self.state(&w.id()).expect("registered");
        let refill = Refill { next: w.gas_key(s.nonce + 2).address(), tinybar: refill };
        let (_, m, l) = w.sign(CHAIN_ID, &self.vault, &s, op, &refill, None).unwrap();
        let sender = w.gas_key(s.nonce + 1).address();
        let r = self.chain.run(sender, Some(self.vault), attach, vault::execute_call(&w.id(), op, &refill, &m, &l));
        (r, m, l, refill)
    }
}

#[test]
fn the_vault_moves_money_only_with_both_post_quantum_signatures() {
    let deployer: Address = [0xd0; 20];
    let recipient: Address = [0x5e; 20];
    let seed = [42u8; 32];
    let mut wallet = Wallet::from_seed(&seed);
    let treasury = Wallet::from_seed(&[0x7e; 32]);
    let id = wallet.id();
    let gas0 = wallet.gas_key(0).address();

    let mut chain = Chain::new(&[deployer, gas0, wallet.gas_key(1).address(), treasury.gas_key(0).address()]);
    let verifier = chain.deploy_verifier(deployer);
    let mut init = creation_code("ColdVault");
    init.extend(vault::encode(&[Arg::Word(vault::address_word(&verifier)), Arg::Word(treasury.id())]));
    let v = chain.run(deployer, None, 0, init);
    println!("vault deployment: {} gas", v.gas);
    let mut t = Setup { chain, vault: v.created.expect("vault") };
    let va = t.vault;
    assert_eq!(t.state(&id), None);

    // -- store the key halves, then register with 50 HBAR ------------------------------
    let mut key = [[0u8; 20]; 2];
    for (half, k) in key.iter_mut().enumerate() {
        let r = t.chain.run(gas0, Some(va), 0, vault::store_key_call(&wallet.expanded_key()[half]));
        assert!(r.ok, "storeKey reverted");
        println!("storeKey({half}): {} gas ({} bytes)", r.gas, wallet.expanded_key()[half].len());
        *k = vault::stored_key(&r.logs, &va).expect("KeyStored");
    }
    let bad = t.chain.run(gas0, Some(va), 0, vault::store_key_call(&[1u8; 100]));
    assert_eq!(bad.output, error("BadKey()", &[]));

    const R: u128 = 5 * HBAR; // refill for each next gas key
    let gas1 = wallet.gas_key(1).address();
    let before = t.chain.balance(&gas1);
    let refill = Refill { next: gas1, tinybar: R };
    let r = t.chain.run(gas0, Some(va), 50 * HBAR, vault::register_call(&key, &wallet.lms_public_key(), &refill));
    assert!(r.ok, "register reverted: {}", hex::encode(&r.output));
    println!("register: {} gas", r.gas);
    assert_eq!(r.logs[0].topics[1], id, "the vault computes the same wallet ID");
    assert_eq!(t.chain.balance(&gas1) - before, R, "gas key 1 funded");
    let free = Refill { tinybar: 0, ..refill };
    let again = t.chain.run(gas0, Some(va), 0, vault::register_call(&key, &wallet.lms_public_key(), &free));
    assert_eq!(again.output, error("AlreadyRegistered()", &[]));
    let unpaid = t.chain.run(gas0, Some(va), 0, vault::register_call(&key, &wallet.lms_public_key(), &refill));
    assert_eq!(unpaid.output, error("BadKey()", &[]), "a refill needs the HBAR attached");
    let swapped = t.chain.run(gas0, Some(va), 0, vault::register_call(&[key[1], key[0]], &wallet.lms_public_key(), &refill));
    assert_eq!(swapped.output, error("BadKey()", &[]));
    let s = t.state(&id).unwrap();
    assert_eq!((s.key, s.nonce, s.lms_base, s.balance), (key, 0, 0, 45 * HBAR));

    // -- buy 50 messages: 5 HBAR to ColdAI's vault wallet, 2 HBAR swept in -------------
    let buy = Op::BuyMessages { messages: 50 };
    let (r, m, l, refill) = t.execute(&wallet, &buy, R, 2 * HBAR);
    assert!(r.ok, "buy reverted: {}", hex::encode(&r.output));
    println!("buyMessages: {} gas (ML-DSA-87 + LMS, refill, sweep)", r.gas);
    assert_eq!(vault::messages_bought(&r.logs, &va, &id), Some(50));
    assert_eq!(t.credit(&treasury.id()), 5 * HBAR, "ColdAI's earnings stay in the vault");
    assert_eq!(t.chain.balance(&refill.next), R, "gas key 2 funded");
    let s = t.state(&id).unwrap();
    assert_eq!((s.nonce, s.balance), (1, 45 * HBAR + 2 * HBAR - R - 5 * HBAR));

    // A replay names a spent one-time key.
    let replay = t.chain.run(gas1, Some(va), 0, vault::execute_call(&id, &buy, &refill, &m, &l));
    assert_eq!(replay.output, error("WrongOneTimeKey(uint64,uint64)", &[vault::uint(1), vault::uint(0)]));

    // -- send 1 HBAR; tampering with either signature or the refill is refused --------------
    let send = Op::Send { to: recipient, tinybar: HBAR };
    let s = t.state(&id).unwrap();
    let refill = Refill { next: wallet.gas_key(3).address(), tinybar: R };
    let (_, m, l) = wallet.sign(CHAIN_ID, &va, &s, &send, &refill, None).unwrap();
    let gas2 = wallet.gas_key(2).address();
    let bad_signature = error("BadSignature()", &[]);
    let mut m2 = m.clone();
    m2[100] ^= 1;
    assert_eq!(t.chain.run(gas2, Some(va), 0, vault::execute_call(&id, &send, &refill, &m2, &l)).output, bad_signature);
    let mut l2 = l.clone();
    l2[100] ^= 1;
    assert_eq!(t.chain.run(gas2, Some(va), 0, vault::execute_call(&id, &send, &refill, &m, &l2)).output, bad_signature);
    let theft = Op::Send { to: deployer, tinybar: HBAR };
    assert_eq!(t.chain.run(gas2, Some(va), 0, vault::execute_call(&id, &theft, &refill, &m, &l)).output, bad_signature);
    let redirect = Refill { next: deployer, ..refill };
    assert_eq!(t.chain.run(gas2, Some(va), 0, vault::execute_call(&id, &send, &redirect, &m, &l)).output, bad_signature);
    let r = t.chain.run(deployer, Some(va), 0, vault::execute_call(&id, &send, &refill, &m, &l));
    assert!(r.ok, "anyone may submit a signed operation");
    println!("send: {} gas", r.gas);
    assert_eq!(t.chain.balance(&recipient), HBAR);
    let s = t.state(&id).unwrap();
    assert_eq!((s.nonce, s.balance), (2, 37 * HBAR - R - HBAR));

    // -- an operation that fails after the signatures still spends its key -------------------
    let (r, ..) = t.execute(&wallet, &Op::BuyMessages { messages: 10_000 }, R, 0);
    assert!(r.ok);
    assert_eq!(vault::failure(&r.logs, &va, &id).as_deref(), Some("balance"));
    let s = t.state(&id).unwrap();
    assert_eq!((s.nonce, s.balance), (3, 31 * HBAR - R), "the refill still goes out");

    // -- move HBAR to another vault wallet, post-quantum end to end -------------------------------
    let friend = Wallet::from_seed(&[7u8; 32]).id();
    let (r, ..) = t.execute(&wallet, &Op::Transfer { to: friend, tinybar: 3 * HBAR }, R, 0);
    assert!(r.ok && vault::failure(&r.logs, &va, &id).is_none());
    assert_eq!(t.credit(&friend), 3 * HBAR, "held for the friend's wallet ID until it registers");

    // -- only ColdAI's treasury wallet names the payment address -----------------------------------
    let pay: Address = [0xa1; 20];
    let (r, ..) = t.execute(&wallet, &Op::SetPaymentAddress { address: pay }, 0, 0);
    assert_eq!(vault::failure(&r.logs, &va, &id).as_deref(), Some("treasury"));
    let tg0 = treasury.gas_key(0).address();
    let tkey = [
        vault::stored_key(&t.chain.run(tg0, Some(va), 0, vault::store_key_call(&treasury.expanded_key()[0])).logs, &va).unwrap(),
        vault::stored_key(&t.chain.run(tg0, Some(va), 0, vault::store_key_call(&treasury.expanded_key()[1])).logs, &va).unwrap(),
    ];
    let none = Refill { next: [0u8; 20], tinybar: 0 };
    assert!(t.chain.run(tg0, Some(va), 0, vault::register_call(&tkey, &treasury.lms_public_key(), &none)).ok);
    assert_eq!(t.state(&treasury.id()).unwrap().balance, 5 * HBAR, "earned before registering");
    let s = t.state(&treasury.id()).unwrap();
    let (_, m, l) = treasury.sign(CHAIN_ID, &va, &s, &Op::SetPaymentAddress { address: pay }, &none, None).unwrap();
    let r = t.chain.run(
        deployer,
        Some(va),
        0,
        vault::execute_call(&treasury.id(), &Op::SetPaymentAddress { address: pay }, &none, &m, &l),
    );
    assert!(r.ok && r.logs.iter().any(|g| g.topics[0] == vault::events::payment_address_set()));
    let out = t.chain.run(deployer, Some(va), 0, vault::payment_address_call()).output;
    assert_eq!(vault::decode_address(&out), Some(pay));
    let window = |t: &mut Setup, a: &Address| {
        vault::decode_payment_window(&t.chain.run(deployer, Some(va), 0, vault::payment_window_call(a)).output)
    };
    assert!(matches!(window(&mut t, &pay), Some((since, 0)) if since > 0));
    assert_eq!(window(&mut t, &[0xa2; 20]), None);
    // Moving on closes the old window; an address is never used twice.
    let next: Address = [0xa2; 20];
    let s = t.state(&treasury.id()).unwrap();
    let (_, m, l) = treasury.sign(CHAIN_ID, &va, &s, &Op::SetPaymentAddress { address: next }, &none, None).unwrap();
    assert!(
        t.chain
            .run(
                deployer,
                Some(va),
                0,
                vault::execute_call(&treasury.id(), &Op::SetPaymentAddress { address: next }, &none, &m, &l)
            )
            .ok
    );
    assert!(window(&mut t, &pay).is_some() && window(&mut t, &next).is_some());
    let s = t.state(&treasury.id()).unwrap();
    let (_, m, l) = treasury.sign(CHAIN_ID, &va, &s, &Op::SetPaymentAddress { address: pay }, &none, None).unwrap();
    let r = t.chain.run(
        deployer,
        Some(va),
        0,
        vault::execute_call(&treasury.id(), &Op::SetPaymentAddress { address: pay }, &none, &m, &l),
    );
    assert_eq!(vault::failure(&r.logs, &va, &treasury.id()).as_deref(), Some("used"));

    // -- rotate to LMS tree 1 and keep going -----------------------------------------------------------
    let next = {
        let mut w1 = Wallet::from_seed(&seed);
        w1.use_tree(1);
        w1.lms_public_key()
    };
    let (r, ..) = t.execute(&wallet, &Op::RotateLms { id: next.id, root: next.root }, R, 0);
    assert!(r.ok);
    let s = t.state(&id).unwrap();
    assert_eq!((s.nonce, s.lms_base, s.lms_id, s.lms_root), (6, 6, next.id, next.root));
    let refill = Refill { next: wallet.gas_key(8).address(), tinybar: R };
    assert!(matches!(
        wallet.sign(CHAIN_ID, &va, &s, &Op::BuyMessages { messages: 1 }, &refill, None),
        Err(cq_wallet::WalletError::WrongLmsTree)
    ));
    wallet.use_tree(1);
    let (r, _, l, _) = t.execute(&wallet, &Op::BuyMessages { messages: 40 }, R, 0);
    assert_eq!(&l[..4], &[0, 0, 0, 0], "tree 1 starts at one-time key 0");
    assert_eq!(vault::messages_bought(&r.logs, &va, &id), Some(40));
    assert_eq!(t.state(&treasury.id()).unwrap().balance, 9 * HBAR);

    // Unknown wallets are refused before anything else.
    let stranger = t.chain.run(deployer, Some(va), HBAR, vault::deposit_call(&[9u8; 32]));
    assert_eq!(stranger.output, error("UnknownWallet()", &[]));
}
