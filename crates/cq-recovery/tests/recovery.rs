//! Alice protects her recovery key with three helpers, loses her phone, and
//! gets the key back on a new one through two of them. An impostor who
//! calls the third gets nothing.

use cq_core::identity::MasterSeed;
use cq_core::kdf;
use cq_recovery::*;
use derec_library::protocol::{DeRecEvent, KeepRecoveryChannel};
use derec_library::types::ChannelId;

/// The vault wallet a recovery key opens, as the app derives it.
fn wallet_id(seed: &MasterSeed) -> [u8; 32] {
    let wallet_seed = kdf::derive::<32>(seed.as_bytes(), b"cq/v1/wallet-seed");
    cq_wallet::Wallet::from_seed(&wallet_seed).id()
}

/// The guarded-vault wallet the same key opens: where Cold Safe Haven sweeps
/// an enrolled Hedera account at Q-Day.
fn haven_wallet_id(seed: &MasterSeed) -> [u8; 32] {
    use cq_wallet::guarded::{self, DEFAULT_GAS_ALLOWANCE, Role};
    let wallet_seed = kdf::derive::<32>(seed.as_bytes(), b"cq/v1/wallet-seed");
    let w = cq_wallet::Wallet::from_seed(&wallet_seed);
    let vault = [0x6a; 20];
    let ctx = guarded::wallet_context(295, &vault, &w.key_hashes(), None, 0, 0, DEFAULT_GAS_ALLOWANCE);
    let root = w.guarded_tree(&guarded::lms_id_for(&ctx, Role::Owner, 0, 0)).public_key().root;
    guarded::wallet_id(&ctx, &root, None)
}

fn on(events: &[(usize, DeRecEvent)], device: usize, f: impl Fn(&DeRecEvent) -> bool) -> usize {
    events.iter().filter(|(i, e)| *i == device && f(e)).count()
}

#[tokio::test]
async fn a_new_phone_recovers_the_key_through_two_of_three_helpers() {
    let seed = MasterSeed::from_bytes([0x5a; 32]);
    let words = seed.recovery_phrase();
    let vault = wallet_id(&seed);
    let haven = haven_wallet_id(&seed);

    let mut net = Network::default();
    let alice = net.add(Device::new("Alice's phone", "https://alice-phone.cq.test", 2).unwrap());
    let helpers: Vec<usize> =
        ["bob", "carol", "dave"].iter().map(|n| net.add(Device::new(n, &format!("https://{n}.cq.test"), 2).unwrap())).collect();

    // -- pair: Alice invites, each helper scans; both screens agree --------------
    let mut held_on = Vec::new();
    for &h in &helpers {
        let contact = net.get(alice).invite().await.unwrap();
        net.get(h).join(contact, "Alice").await.unwrap();
        let events = net.pump().await.unwrap();
        let channel = paired_channel(&events, h).expect("paired on the helper's side");
        assert_eq!(paired_channel(&events, alice), Some(channel), "one channel, both sides");
        let mine = net.get(alice).fingerprint(channel).await.unwrap();
        assert_eq!(mine, net.get(h).fingerprint(channel).await.unwrap());
        held_on.push((h, channel));
    }

    // -- protect the recovery key, 2 of 3 ----------------------------------------
    net.get(alice).protect(&seed, default_threshold(3)).await.unwrap();
    let events = net.pump().await.unwrap();
    let version = events
        .iter()
        .find_map(|(i, e)| match e {
            DeRecEvent::SharingComplete { version, threshold_met: true, confirmed_count: 3, .. } if *i == alice => Some(*version),
            _ => None,
        })
        .expect("all three helpers confirmed");
    for &h in &helpers {
        let held = net.get(h).shares.all(SECRET_ID);
        assert_eq!(held.len(), 1, "one share per helper");
        assert!(!held[0].bytes.windows(32).any(|w| w == seed.as_bytes()), "a helper never holds the key itself");
    }

    // -- verify: every helper proves it still holds its share --------------------
    net.get(alice).verify(version).await.unwrap();
    let events = net.pump().await.unwrap();
    assert_eq!(on(&events, alice, |e| matches!(e, DeRecEvent::ShareVerified { .. })), 3);

    // -- Alice's phone is gone ---------------------------------------------------
    net.get(alice).uri = "https://lost.cq.test".into();
    let phone = net.add(Device::new("Alice's new phone", "https://alice-new-phone.cq.test", 2).unwrap());

    // Bob and Carol: a call, Alice reads her new screen out, it matches theirs.
    let mut keep = Vec::new();
    for &(h, old) in &held_on[..2] {
        let contact = net.get(phone).invite().await.unwrap();
        net.get(h).join(contact, "Alice (new phone)").await.unwrap();
        let events = net.pump().await.unwrap();
        let channel = paired_channel(&events, h).expect("re-paired");
        let read_out = net.get(phone).fingerprint(channel).await.unwrap();
        net.get(h).approve_recovery(channel, old, true, &read_out.to_uppercase()).await.unwrap();
        keep.push(KeepRecoveryChannel { roster_channel_id: old, recovery_channel_id: channel });
    }

    // -- Mallory calls Dave, claiming to be Alice -------------------------------
    let mallory = net.add(Device::new("Mallory", "https://mallory.cq.test", 2).unwrap());
    let (dave, daves_share) = held_on[2];
    let contact = net.get(mallory).invite().await.unwrap();
    net.get(dave).join(contact, "Alice (new phone)").await.unwrap();
    let events = net.pump().await.unwrap();
    let theirs = paired_channel(&events, dave).expect("Dave paired with Mallory's device");
    let mallorys = net.get(mallory).fingerprint(theirs).await.unwrap();
    // Dave does not know the voice...
    assert!(matches!(
        net.get(dave).approve_recovery(theirs, daves_share, false, &mallorys).await,
        Err(RecoveryError::NotRecognized)
    ));
    // ...and when the real Alice reads her screen, it is not this channel:
    // the device Dave paired with is not hers.
    let alices = net.get(phone).fingerprint(keep[0].recovery_channel_id).await.unwrap();
    assert!(matches!(
        net.get(dave).approve_recovery(theirs, daves_share, true, &alices).await,
        Err(RecoveryError::FingerprintMismatch)
    ));
    // Without a link, Dave's device finds nothing for Mallory.
    net.get(mallory).discover(vec![theirs]).await.unwrap();
    let events = net.pump().await.unwrap();
    assert!(!events.iter().any(|(i, e)| *i == mallory
        && matches!(e, DeRecEvent::SecretsDiscovered { secrets, .. } if secrets.iter().any(|s| s.secret_id == SECRET_ID))));
    net.get(mallory).recover(version).await.unwrap();
    let events = net.pump().await.unwrap();
    assert_eq!(on(&events, mallory, |e| matches!(e, DeRecEvent::SecretRecovered { .. })), 0);

    // -- the new phone finds the key and rebuilds it ----------------------------
    let recovery: Vec<ChannelId> = keep.iter().map(|k| k.recovery_channel_id).collect();
    net.get(phone).discover(recovery).await.unwrap();
    let events = net.pump().await.unwrap();
    let newest = events
        .iter()
        .filter(|(i, _)| *i == phone)
        .filter_map(|(_, e)| match e {
            DeRecEvent::SecretsDiscovered { secrets, .. } => Some(secrets),
            _ => None,
        })
        .flatten()
        .filter(|s| s.secret_id == SECRET_ID)
        .flat_map(|s| s.versions.iter().map(|v| v.version))
        .max()
        .expect("both helpers report the key");
    assert_eq!(newest, version);

    net.get(phone).recover(newest).await.unwrap();
    let events = net.pump().await.unwrap();
    let secret = events
        .iter()
        .find_map(|(i, e)| match e {
            DeRecEvent::SecretRecovered { secret } if *i == phone => Some(secret.clone()),
            _ => None,
        })
        .expect("recovered from two helpers");
    let back = recovered_seed(&secret).unwrap();
    assert_eq!(back.recovery_phrase(), words, "the same 24 words");
    assert_eq!(wallet_id(&back), vault, "the same post-quantum HBAR vault");
    assert_eq!(haven_wallet_id(&back), haven, "the same guarded vault, where Safe Haven sweeps to");

    // -- restore on the new phone, keeping the fresh channels, and republish ----
    // The recovery channels' keys never touched the lost phone; Dave stays on
    // the channel he had.
    net.get(phone).restore(&secret, newest, &keep).await.unwrap();
    net.pump().await.unwrap();
    net.get(phone).protect(&back, default_threshold(3)).await.unwrap();
    let events = net.pump().await.unwrap();
    assert!(
        events.iter().any(|(i, e)| *i == phone
            && matches!(e, DeRecEvent::SharingComplete { version: v, threshold_met: true, .. } if *v == newest + 1)),
        "the new phone protects the key again: {:?}",
        events.iter().filter(|(i, _)| *i == phone).map(|(_, e)| format!("{e:?}")).collect::<Vec<_>>()
    );
}

#[test]
fn a_recovered_secret_must_hold_the_key() {
    let seed = MasterSeed::from_bytes([7; 32]);
    let entry = user_secret(&seed);
    assert_eq!(entry.id, USER_SECRET_ID);
    assert_eq!(default_threshold(3), 2);
    assert_eq!(default_threshold(5), 3);
}
