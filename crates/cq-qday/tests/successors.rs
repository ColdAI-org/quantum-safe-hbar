//! Successor keys and allowances in emergency mode: wallets that prepared
//! pass to post-quantum keys the moment Q-Day is declared, a hidden attacker
//! cannot rewrite that at the last minute, and opted-in sweeps (Cold Safe
//! Haven) keep working while everything classical is frozen.

use cq_qday::*;
use ed25519_dalek::{Signer, SigningKey};

const T0: u64 = 1_900_000_000;
const DAY: u64 = 86_400;

const ALICE: EntityId = EntityId::new(0, 0, 1001);
const BOB: EntityId = EntityId::new(0, 0, 1002);
const CAROL: EntityId = EntityId::new(0, 0, 1003);
const DAVE: EntityId = EntityId::new(0, 0, 1004);
/// A Cold vault contract.
const VAULT: EntityId = EntityId::new(0, 0, 2001);
/// Cold Safe Haven: a contract nobody can change.
const HAVEN: EntityId = EntityId::new(0, 0, 2002);
/// A contract whose admin key is classical.
const DEX: EntityId = EntityId::new(0, 0, 2003);
const THIEF: EntityId = EntityId::new(0, 0, 6666);

fn key(n: u8) -> SigningKey {
    SigningKey::from_bytes(&[n; 32])
}

fn pq(label: &str) -> PqKey {
    PqKey(format!("ml-dsa-87+lms:{label}").into_bytes())
}

fn account(l: &mut Ledger, id: EntityId, k: &SigningKey) {
    l.create(id, ClassicalKey::Ed25519(k.verifying_key().to_bytes()));
}

/// `k` signs a successor for `id` (the owner, or a thief who broke `k`).
fn name(l: &mut Ledger, id: EntityId, k: &SigningKey, successor: Option<PqKey>) -> Result<(), Error> {
    let sig = k.sign(&successor_message(&id, successor.as_ref())).to_bytes();
    l.set_successor(&id, successor, &sig)
}

#[test]
fn a_successor_named_in_time_takes_over_at_q_day() {
    let mut l = Ledger::new(Params::default(), T0);
    let k = key(1);
    account(&mut l, ALICE, &k);
    l.create_contract(VAULT, None);
    let vault = PqKey::contract(&VAULT);
    name(&mut l, ALICE, &k, Some(vault.clone())).unwrap();
    assert_eq!(name(&mut l, ALICE, &key(2), Some(pq("x"))), Err(Error::BadSignature));

    l.advance_by(31 * DAY);
    assert_eq!(l.declare_emergency(), [ALICE]);
    assert_eq!(l.key(&ALICE), Some(&KeyState::PostQuantum(vault)));

    // A broken classical key signs nothing any more.
    let sig = k.sign(&successor_message(&ALICE, Some(&pq("thief")))).to_bytes();
    assert_eq!(l.set_successor(&ALICE, Some(pq("thief")), &sig), Err(Error::ClassicalSignaturesFrozen));
    let sig = k.sign(&update_message(&ALICE, &pq("thief"))).to_bytes();
    assert_eq!(l.update_with_signature(&ALICE, pq("thief"), &sig), Err(Error::ClassicalSignaturesFrozen));
}

#[test]
fn a_last_minute_change_does_not_count() {
    let mut l = Ledger::new(Params::default(), T0);
    let (ka, kb, kc, kd) = (key(1), key(2), key(3), key(4));
    for (id, k) in [(ALICE, &ka), (BOB, &kb), (CAROL, &kc), (DAVE, &kd)] {
        account(&mut l, id, k);
    }
    name(&mut l, ALICE, &ka, Some(pq("alice"))).unwrap();
    name(&mut l, DAVE, &kd, Some(pq("dave"))).unwrap();

    // Nine days before Q-Day, someone holding the broken keys rewrites
    // successors: ALICE's to theirs, BOB's to theirs, DAVE's to none. CAROL,
    // late, names her own.
    l.advance_by(31 * DAY);
    name(&mut l, ALICE, &ka, Some(pq("thief"))).unwrap();
    name(&mut l, BOB, &kb, Some(pq("thief"))).unwrap();
    name(&mut l, DAVE, &kd, None).unwrap();
    name(&mut l, CAROL, &kc, Some(pq("carol"))).unwrap();

    l.advance_by(9 * DAY);
    assert_eq!(l.declare_emergency(), [ALICE, DAVE]);
    assert_eq!(l.key(&ALICE), Some(&KeyState::PostQuantum(pq("alice"))), "the mature successor counts");
    assert_eq!(l.key(&DAVE), Some(&KeyState::PostQuantum(pq("dave"))), "so does a removal that came too late");
    // Too late for BOB's thief, and for CAROL too: both are frozen, and the
    // real owner gets out with the seed proof, as before.
    assert!(matches!(l.key(&BOB), Some(KeyState::Classical(_))));
    assert!(matches!(l.key(&CAROL), Some(KeyState::Classical(_))));
}

#[test]
fn without_a_successor_the_owner_claims_into_a_vault() {
    let mut l = Ledger::new(Params::default(), T0);
    let seed = [9u8; 32];
    l.create(BOB, ClassicalKey::Ed25519(public_key(&seed)));
    l.create_contract(VAULT, None);
    assert!(l.declare_emergency().is_empty());
    let vault = PqKey::contract(&VAULT);
    let opened = vec![Opening { slot: 0, seed }];
    l.commit(&BOB, commitment(&BOB, &opened, &vault)).unwrap();
    l.advance_by(3_600);
    assert!(matches!(l.reveal(&BOB, &opened, vault.clone()), Ok(Revealed::Pending { .. })));
    l.advance_by(DAY);
    assert_eq!(l.key(&BOB), Some(&KeyState::PostQuantum(vault)));
    // A contract's own state has no seed to prove.
    assert_eq!(l.commit(&VAULT, [0u8; 48]), Err(Error::UnsupportedKey));
}

#[test]
fn allowances_freeze_except_for_post_quantum_spenders() {
    let mut l = Ledger::new(Params::default(), T0);
    let (ka, kb, kt) = (key(1), key(2), key(6));
    account(&mut l, ALICE, &ka);
    account(&mut l, BOB, &kb);
    account(&mut l, THIEF, &kt);
    l.create_contract(VAULT, None);
    l.create_contract(HAVEN, None);
    l.create_contract(DEX, Some(ClassicalKey::Ed25519(key(7).verifying_key().to_bytes())));
    l.fund(&ALICE, 100);

    // Before Q-Day: BOB moves to a post-quantum key the normal way; ALICE
    // gives allowances to Safe Haven, a DEX, the thief's account and BOB.
    let sig = kb.sign(&update_message(&BOB, &pq("bob"))).to_bytes();
    l.update_with_signature(&BOB, pq("bob"), &sig).unwrap();
    for (spender, amount) in [(HAVEN, 100), (DEX, 100), (THIEF, 100), (BOB, 10)] {
        l.approve(&ALICE, &spender, amount).unwrap();
    }

    l.declare_emergency();
    assert_eq!(l.spend_allowance(&THIEF, &ALICE, &THIEF, 50), Err(Error::AllowanceSuspended));
    assert_eq!(l.spend_allowance(&DEX, &ALICE, &THIEF, 50), Err(Error::AllowanceSuspended), "its admin key is classical");
    assert_eq!(l.approve(&ALICE, &THIEF, 1_000), Err(Error::ClassicalSignaturesFrozen));

    // Safe Haven sweeps into the vault; a post-quantum spender still spends.
    l.spend_allowance(&HAVEN, &ALICE, &VAULT, 60).unwrap();
    l.spend_allowance(&BOB, &ALICE, &BOB, 10).unwrap();
    assert_eq!((l.balance(&ALICE), l.balance(&VAULT), l.balance(&BOB)), (30, 60, 10));
    assert_eq!(l.spend_allowance(&HAVEN, &ALICE, &VAULT, 41), Err(Error::NoAllowance));
    assert_eq!(l.spend_allowance(&HAVEN, &ALICE, &VAULT, 31), Err(Error::InsufficientBalance));
    l.spend_allowance(&HAVEN, &ALICE, &VAULT, 30).unwrap();
    assert_eq!(l.balance(&VAULT), 90);
}
