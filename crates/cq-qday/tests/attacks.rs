//! The rotation rules against the attacks they exist for.

use cq_qday::*;
use ed25519_dalek::hazmat::{ExpandedSecretKey, raw_sign};
use ed25519_dalek::{Signer, SigningKey, Verifier};
use sha2::{Digest, Sha512};

const T0: u64 = 1_900_000_000;
const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;

const ALICE: EntityId = EntityId::new(0, 0, 1001);
const SAVINGS: EntityId = EntityId::new(0, 0, 1002);

fn seed(n: u8) -> [u8; 32] {
    [n; 32]
}

fn pq(label: &str) -> PqKey {
    PqKey(format!("ml-dsa-87+lms:{label}").into_bytes())
}

fn open(s: [u8; 32]) -> Vec<Opening> {
    vec![Opening { slot: 0, seed: s }]
}

/// A ledger in emergency mode where `ALICE` holds the Ed25519 key of seed 7.
fn after_q_day() -> Ledger {
    let mut l = Ledger::new(Params::default(), T0);
    l.create(ALICE, ClassicalKey::Ed25519(public_key(&seed(7))));
    l.declare_emergency();
    l
}

#[test]
fn the_owner_rotates_after_q_day() {
    let mut l = after_q_day();
    let key = pq("alice");
    l.commit(&ALICE, commitment(&ALICE, &open(seed(7)), &key)).unwrap();
    assert_eq!(
        l.reveal(&ALICE, &open(seed(7)), key.clone()),
        Err(Error::CommitTooRecent { ready_at: T0 + HOUR }),
        "a commitment must age first"
    );
    l.advance_by(HOUR);
    assert_eq!(l.reveal(&ALICE, &open(seed(7)), key.clone()), Ok(Revealed::Pending { final_at: T0 + HOUR + DAY }));
    l.advance_by(DAY - 1);
    assert!(l.pending(&ALICE).is_some(), "not final inside the window");
    l.advance_by(1);
    assert_eq!(l.key(&ALICE), Some(&KeyState::PostQuantum(key)));
}

#[test]
fn a_quantum_attacker_can_sign_but_cannot_rotate() {
    let mut l = Ledger::new(Params::default(), T0);
    l.create(ALICE, ClassicalKey::Ed25519(public_key(&seed(7))));
    let vk = SigningKey::from_bytes(&seed(7)).verifying_key();

    // Shor's algorithm hands the attacker the signing scalar, nothing more.
    let expanded = ExpandedSecretKey::from_bytes(&Sha512::digest(seed(7)).into());
    let forger = ExpandedSecretKey { scalar: expanded.scalar, hash_prefix: [0x42; 32] };
    let theirs = pq("mallory");
    let msg = update_message(&ALICE, &theirs);
    let forged = raw_sign::<Sha512>(&forger, &msg, &vk);
    assert!(vk.verify(&msg, &forged).is_ok(), "the forgery is a valid Ed25519 signature");

    // After Q-Day a valid signature no longer moves anything...
    l.declare_emergency();
    assert_eq!(l.update_with_signature(&ALICE, theirs.clone(), &forged.to_bytes()), Err(Error::ClassicalSignaturesFrozen));

    // ...and without the seed there is nothing to reveal: the scalar is not it.
    let guess = expanded.scalar.to_bytes();
    l.commit(&ALICE, commitment(&ALICE, &open(guess), &theirs)).unwrap();
    l.advance_by(HOUR);
    assert_eq!(l.reveal(&ALICE, &open(guess), theirs), Err(Error::WrongSeed { slot: 0 }));
}

#[test]
fn before_q_day_the_normal_signed_update_works() {
    let mut l = Ledger::new(Params::default(), T0);
    l.create(ALICE, ClassicalKey::Ed25519(public_key(&seed(7))));
    let key = pq("alice");
    let sig = SigningKey::from_bytes(&seed(7)).sign(&update_message(&ALICE, &key));
    l.update_with_signature(&ALICE, key.clone(), &sig.to_bytes()).unwrap();
    assert_eq!(l.key(&ALICE), Some(&KeyState::PostQuantum(key)));
    assert_eq!(l.commit(&ALICE, [0; 48]), Err(Error::NotInEmergency), "the emergency path is closed until the council opens it");
}

#[test]
fn copying_a_reveal_comes_too_late() {
    let mut l = after_q_day();
    let key = pq("alice");
    l.commit(&ALICE, commitment(&ALICE, &open(seed(7)), &key)).unwrap();
    l.advance_by(HOUR);
    l.reveal(&ALICE, &open(seed(7)), key.clone()).unwrap();

    // The reveal is public: the attacker now knows the seed and commits at once.
    let theirs = pq("mallory");
    l.commit(&ALICE, commitment(&ALICE, &open(seed(7)), &theirs)).unwrap();
    l.advance_by(HOUR);
    assert_eq!(l.reveal(&ALICE, &open(seed(7)), theirs), Err(Error::LaterCommit));
    l.advance_by(DAY);
    assert_eq!(l.key(&ALICE), Some(&KeyState::PostQuantum(key)));
}

#[test]
fn a_censored_reveal_still_wins_inside_the_window() {
    let mut l = after_q_day();
    let key = pq("alice");
    l.commit(&ALICE, commitment(&ALICE, &open(seed(7)), &key)).unwrap();
    l.advance_by(HOUR);

    // The owner's reveal is dropped by a malicious node that reads it first.
    let theirs = pq("mallory");
    l.commit(&ALICE, commitment(&ALICE, &open(seed(7)), &theirs)).unwrap();
    l.advance_by(HOUR);
    assert_eq!(l.reveal(&ALICE, &open(seed(7)), theirs), Ok(Revealed::Pending { final_at: T0 + 2 * HOUR + DAY }));

    // Through another node, within the window, the older commitment takes over.
    l.advance_by(12 * HOUR);
    assert!(matches!(l.reveal(&ALICE, &open(seed(7)), key.clone()), Ok(Revealed::Replaced { .. })));
    l.advance_by(DAY);
    assert_eq!(l.key(&ALICE), Some(&KeyState::PostQuantum(key)));
}

#[test]
fn the_window_is_the_bound_on_censorship() {
    let mut l = after_q_day();
    let key = pq("alice");
    l.commit(&ALICE, commitment(&ALICE, &open(seed(7)), &key)).unwrap();
    l.advance_by(HOUR);
    let theirs = pq("mallory");
    l.commit(&ALICE, commitment(&ALICE, &open(seed(7)), &theirs)).unwrap();
    l.advance_by(HOUR);
    l.reveal(&ALICE, &open(seed(7)), theirs.clone()).unwrap();
    // Censored for longer than W: the attacker's rotation is final.
    l.advance_by(DAY);
    assert_eq!(l.reveal(&ALICE, &open(seed(7)), key), Err(Error::AlreadyPostQuantum));
    assert_eq!(l.key(&ALICE), Some(&KeyState::PostQuantum(theirs)));
}

#[test]
fn a_shared_key_needs_every_commitment_first() {
    // Alice's key also controls her savings account.
    let mut l = after_q_day();
    l.create(SAVINGS, ClassicalKey::Ed25519(public_key(&seed(7))));
    let (key, savings_key, theirs) = (pq("alice"), pq("alice-savings"), pq("mallory"));

    // Wrong order: one reveal hands the seed to everyone.
    let mut wrong = l.clone();
    wrong.commit(&ALICE, commitment(&ALICE, &open(seed(7)), &key)).unwrap();
    wrong.advance_by(HOUR);
    wrong.reveal(&ALICE, &open(seed(7)), key.clone()).unwrap();
    wrong.commit(&SAVINGS, commitment(&SAVINGS, &open(seed(7)), &theirs)).unwrap(); // the attacker, first
    wrong.advance_by(1);
    wrong.commit(&SAVINGS, commitment(&SAVINGS, &open(seed(7)), &savings_key)).unwrap();
    wrong.advance_by(HOUR);
    wrong.reveal(&SAVINGS, &open(seed(7)), theirs.clone()).unwrap();
    assert_eq!(wrong.reveal(&SAVINGS, &open(seed(7)), savings_key.clone()), Err(Error::LaterCommit));
    wrong.advance_by(DAY);
    assert_eq!(wrong.key(&SAVINGS), Some(&KeyState::PostQuantum(theirs.clone())));

    // Right order: commit for both, then reveal.
    l.commit(&ALICE, commitment(&ALICE, &open(seed(7)), &key)).unwrap();
    l.commit(&SAVINGS, commitment(&SAVINGS, &open(seed(7)), &savings_key)).unwrap();
    l.advance_by(HOUR);
    l.reveal(&ALICE, &open(seed(7)), key.clone()).unwrap();
    l.commit(&SAVINGS, commitment(&SAVINGS, &open(seed(7)), &theirs)).unwrap();
    l.reveal(&SAVINGS, &open(seed(7)), savings_key.clone()).unwrap();
    l.advance_by(HOUR);
    assert_eq!(l.reveal(&SAVINGS, &open(seed(7)), theirs), Err(Error::LaterCommit));
    l.advance_by(DAY);
    assert_eq!(l.key(&ALICE), Some(&KeyState::PostQuantum(key)));
    assert_eq!(l.key(&SAVINGS), Some(&KeyState::PostQuantum(savings_key)));
}

#[test]
fn threshold_keys_need_enough_seeds_in_slot_order() {
    let mut l = Ledger::new(Params::default(), T0);
    let keys = vec![public_key(&seed(1)), public_key(&seed(2)), public_key(&seed(3))];
    l.create(ALICE, ClassicalKey::Ed25519Threshold { threshold: 2, keys });
    l.declare_emergency();
    let key = pq("alice");
    let one = vec![Opening { slot: 0, seed: seed(1) }];
    let two = vec![Opening { slot: 0, seed: seed(1) }, Opening { slot: 2, seed: seed(3) }];
    let swapped = vec![two[1].clone(), two[0].clone()];
    let wrong = vec![Opening { slot: 0, seed: seed(1) }, Opening { slot: 1, seed: seed(3) }];
    for o in [&one, &two] {
        l.commit(&ALICE, commitment(&ALICE, o, &key)).unwrap();
    }
    l.advance_by(HOUR);
    assert_eq!(l.reveal(&ALICE, &one, key.clone()), Err(Error::BelowThreshold { have: 1, need: 2 }));
    assert_eq!(l.reveal(&ALICE, &swapped, key.clone()), Err(Error::BadSlots));
    assert_eq!(l.reveal(&ALICE, &wrong, key.clone()), Err(Error::WrongSeed { slot: 1 }));
    assert!(l.reveal(&ALICE, &two, key).is_ok());
}

#[test]
fn ecdsa_keys_and_unknown_reveals_are_refused() {
    let mut l = after_q_day();
    l.create(SAVINGS, ClassicalKey::EcdsaSecp256k1([2; 33]));
    assert_eq!(l.commit(&SAVINGS, [0; 48]), Err(Error::UnsupportedKey));
    l.advance_by(HOUR);
    assert_eq!(l.reveal(&ALICE, &open(seed(7)), pq("alice")), Err(Error::NoCommit), "no commitment, no reveal");
    let other = EntityId::new(0, 0, 9);
    assert_eq!(l.commit(&other, [0; 48]), Err(Error::UnknownEntity));
    // A commitment binds the entity: one made for another account never opens here.
    l.commit(&ALICE, commitment(&SAVINGS, &open(seed(7)), &pq("alice"))).unwrap();
    l.advance_by(HOUR);
    assert_eq!(l.reveal(&ALICE, &open(seed(7)), pq("alice")), Err(Error::NoCommit));
}
