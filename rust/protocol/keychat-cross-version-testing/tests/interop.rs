// SPDX-License-Identifier: AGPL-3.0-only

//! Exercise the exact previous Keychat fork against the current fork. Only
//! generated test identities are used; session records cross the upgrade
//! boundary as bytes, not through shared Rust types.

use std::time::SystemTime;

use futures_util::FutureExt as _;
use rand::{SeedableRng as _, rngs::StdRng};

struct Bundle {
    registration: u32,
    identity: Vec<u8>,
    signed: Vec<u8>,
    signed_signature: Vec<u8>,
    one_time: Vec<u8>,
    kyber: Option<(Vec<u8>, Vec<u8>)>,
}

struct Wire {
    prekey: bool,
    bytes: Vec<u8>,
}

macro_rules! helpers {
    ($module:ident, $lib:ident $(, $local:ident)?) => {
        mod $module {
            use super::*;
            use $lib::*;

            pub fn address(name: &str) -> ProtocolAddress {
                ProtocolAddress::new(name.to_owned(), DeviceId::new(1).unwrap())
            }

            pub fn store(rng: &mut StdRng) -> InMemSignalProtocolStore {
                InMemSignalProtocolStore::new(IdentityKeyPair::generate(rng), 42).unwrap()
            }

            pub async fn make_bundle(
                store: &mut InMemSignalProtocolStore,
                pq: bool,
                rng: &mut StdRng,
            ) -> Bundle {
                let identity = store.get_identity_key_pair().await.unwrap();
                let signed = KeyPair::generate(rng);
                let signed_pub = signed.public_key.serialize().to_vec();
                let sig = identity.private_key().calculate_signature(&signed_pub, rng).unwrap();
                let signed_id = 1.into();
                store.save_signed_pre_key(
                    signed_id,
                    &SignedPreKeyRecord::new(
                        signed_id, Timestamp::from_epoch_millis(42), &signed, &sig
                    ),
                ).await.unwrap();
                let opk = KeyPair::generate(rng);
                store.save_pre_key(2.into(), &PreKeyRecord::new(2.into(), &opk)).await.unwrap();
                let kyber = if pq {
                    let kp = kem::KeyPair::generate(kem::KeyType::Kyber1024, rng);
                    let public = kp.public_key.serialize().to_vec();
                    let sig = identity.private_key().calculate_signature(&public, rng).unwrap();
                    store.save_kyber_pre_key(
                        3.into(),
                        &KyberPreKeyRecord::new(3.into(), Timestamp::from_epoch_millis(42), &kp, &sig),
                    ).await.unwrap();
                    Some((public, sig.to_vec()))
                } else {
                    None
                };

                Bundle {
                    registration: 42,
                    identity: identity.identity_key().serialize().to_vec(),
                    signed: signed_pub,
                    signed_signature: sig.to_vec(),
                    one_time: opk.public_key.serialize().to_vec(),
                    kyber
                }
            }

            pub async fn initiate(
                store: &mut InMemSignalProtocolStore,
                from: &str,
                to: &str,
                bundle: &Bundle,
                rng: &mut StdRng,
            ) {
                let identity = IdentityKey::try_from(bundle.identity.as_slice()).unwrap();
                let signed = PublicKey::deserialize(&bundle.signed).unwrap();
                let opk = Some((2.into(), PublicKey::deserialize(&bundle.one_time).unwrap()));
                let bundle = if let Some((kyber, sig)) = &bundle.kyber {
                    PreKeyBundle::new(
                        bundle.registration, DeviceId::new(1).unwrap(), opk,
                        1.into(), signed, bundle.signed_signature.clone(),
                        3.into(), kem::PublicKey::deserialize(kyber).unwrap(), sig.clone(), identity,
                    )
                } else {
                    PreKeyBundle::new_without_kyber(
                        bundle.registration, DeviceId::new(1).unwrap(), opk,
                        1.into(), signed, bundle.signed_signature.clone(), identity,
                    )
                }.unwrap();
                let _local = address(from);
                $(let $local = &_local;)?
                process_prekey_bundle(
                    &address(to), $($local,)?
                    &mut store.session_store, &mut store.identity_store, &bundle,
                    SystemTime::now(), rng,
                ).await.unwrap();
            }

            pub async fn send(
                store: &mut InMemSignalProtocolStore,
                from: &str,
                to: &str,
                text: &[u8],
                rng: &mut StdRng,
            ) -> Wire {
                let _local = address(from);
                $(let $local = &_local;)?
                let msg = message_encrypt(
                    text, &address(to), $($local,)?
                    &mut store.session_store, &mut store.identity_store,
                    SystemTime::now(), rng,
                ).await.unwrap();
                Wire {
                    prekey: msg.message_type() == CiphertextMessageType::PreKey,
                    bytes: msg.serialize().to_vec(),
                }
            }

            pub async fn receive(
                store: &mut InMemSignalProtocolStore,
                from: &str,
                to: &str,
                wire: &Wire,
                rng: &mut StdRng,
            ) -> Vec<u8> {
                let msg = if wire.prekey {
                    CiphertextMessage::PreKeySignalMessage(
                        PreKeySignalMessage::try_from(wire.bytes.as_slice()).unwrap()
                    )
                } else {
                    CiphertextMessage::SignalMessage(
                        SignalMessage::try_from(wire.bytes.as_slice()).unwrap()
                    )
                };
                let _local = address(to);
                $(let $local = &_local;)?
                message_decrypt(
                    &msg, &address(from), $($local,)?
                    &mut store.session_store, &mut store.identity_store,
                    &mut store.pre_key_store, &store.signed_pre_key_store,
                    &mut store.kyber_pre_key_store, rng,
                ).await.unwrap()
            }

            pub async fn record(store: &InMemSignalProtocolStore, peer: &str) -> SessionRecord {
                store.load_session(&address(peer)).await.unwrap().unwrap()
            }


        }
    };
}

helpers!(old, previous);
helpers!(new, current, local);
helpers!(base, previous_main);

async fn old_seeds(
    store: &previous::InMemSignalProtocolStore,
    peer: &str,
) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
    let record = old::record(store, peer).await;
    (
        record.sender_chain_address_seed().unwrap(),
        record.latest_receiver_chain_address_seed().unwrap(),
    )
}

async fn new_seeds(
    store: &current::InMemSignalProtocolStore,
    peer: &str,
) -> (Option<[u8; 32]>, Option<[u8; 32]>) {
    let record = new::record(store, peer).await;
    (
        record.sender_chain_address_seed().unwrap(),
        record.latest_receiver_chain_address_seed().unwrap(),
    )
}

async fn upgrade(
    old: &previous::InMemSignalProtocolStore,
    peer: &str,
) -> current::InMemSignalProtocolStore {
    use current::{IdentityKeyStore as _, SessionStore as _};
    use previous::IdentityKeyStore as _;
    let identity = old.get_identity_key_pair().await.unwrap().serialize();
    let mut new = current::InMemSignalProtocolStore::new(
        current::IdentityKeyPair::try_from(identity.as_ref()).unwrap(),
        old.get_local_registration_id().await.unwrap(),
    )
    .unwrap();
    let peer_addr = new::address(peer);
    let remote = old
        .get_identity(&old::address(peer))
        .await
        .unwrap()
        .unwrap()
        .serialize();
    new.save_identity(
        &peer_addr,
        &current::IdentityKey::try_from(remote.as_ref()).unwrap(),
    )
    .await
    .unwrap();
    let old_record = old::record(old, peer).await;
    let bytes = old_record.serialize().unwrap();
    let new_record = current::SessionRecord::deserialize(&bytes).unwrap();
    assert_eq!(
        new_record.alice_base_key().unwrap(),
        old_record.alice_base_key().unwrap()
    );
    assert_eq!(
        new_record.session_version().unwrap(),
        old_record.session_version().unwrap()
    );
    assert_eq!(
        new_record.sender_chain_address_seed().unwrap(),
        old_record.sender_chain_address_seed().unwrap()
    );
    assert_eq!(
        new_record.latest_receiver_chain_address_seed().unwrap(),
        old_record.latest_receiver_chain_address_seed().unwrap()
    );
    new.store_session(&peer_addr, &new_record).await.unwrap();
    new
}

async fn run_upgrade(pq: bool) {
    use current::SessionStore as _;
    let mut rng = StdRng::seed_from_u64(42);
    let mut alice = old::store(&mut rng);
    let mut bob = old::store(&mut rng);
    let bundle = old::make_bundle(&mut bob, pq, &mut rng).await;
    old::initiate(&mut alice, "alice", "bob", &bundle, &mut rng).await;
    let first = old::send(&mut alice, "alice", "bob", b"first", &mut rng).await;
    assert_eq!(
        old::receive(&mut bob, "alice", "bob", &first, &mut rng).await,
        b"first"
    );
    let reply = old::send(&mut bob, "bob", "alice", b"reply", &mut rng).await;
    assert_eq!(
        old::receive(&mut alice, "bob", "alice", &reply, &mut rng).await,
        b"reply"
    );
    let queued = old::send(&mut bob, "bob", "alice", b"queued", &mut rng).await;
    let mut alice = upgrade(&alice, "bob").await;
    let before = new_seeds(&alice, "bob").await;
    assert_eq!(before.0.is_some(), pq);
    assert_eq!(before.1.is_some(), pq);
    // Same-chain decrypt must preserve both persisted seeds.
    assert_eq!(
        new::receive(&mut alice, "bob", "alice", &queued, &mut rng).await,
        b"queued"
    );
    assert_eq!(new_seeds(&alice, "bob").await, before);
    let next = new::send(&mut alice, "alice", "bob", b"after upgrade", &mut rng).await;
    assert_eq!(
        old::receive(&mut bob, "alice", "bob", &next, &mut rng).await,
        b"after upgrade"
    );
    assert_eq!(
        new_seeds(&alice, "bob").await.0,
        old_seeds(&bob, "alice").await.1
    );
    let next = old::send(&mut bob, "bob", "alice", b"old peer", &mut rng).await;
    assert_eq!(
        new::receive(&mut alice, "bob", "alice", &next, &mut rng).await,
        b"old peer"
    );
    let after = new_seeds(&alice, "bob").await;
    assert_eq!(after.1, old_seeds(&bob, "alice").await.0);
    if pq {
        assert_ne!(after.0, before.0);
    } else {
        assert_eq!(after, (None, None));
    }
    // Re-open the new record and keep communicating with the previous build.
    let bytes = new::record(&alice, "bob").await.serialize().unwrap();
    alice
        .store_session(
            &new::address("bob"),
            &current::SessionRecord::deserialize(&bytes).unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_seeds(&alice, "bob").await, after);
    let next = new::send(&mut alice, "alice", "bob", b"restart", &mut rng).await;
    assert_eq!(
        old::receive(&mut bob, "alice", "bob", &next, &mut rng).await,
        b"restart"
    );
}

async fn run_fresh(pq: bool, new_initiates: bool) {
    let mut rng = StdRng::seed_from_u64(43);
    let mut alice = new::store(&mut rng);
    let mut bob = old::store(&mut rng);
    if new_initiates {
        let bundle = old::make_bundle(&mut bob, pq, &mut rng).await;
        new::initiate(&mut alice, "alice", "bob", &bundle, &mut rng).await;
        let first = new::send(&mut alice, "alice", "bob", b"new first", &mut rng).await;
        assert_eq!(
            old::receive(&mut bob, "alice", "bob", &first, &mut rng).await,
            b"new first"
        );
        let reply = old::send(&mut bob, "bob", "alice", b"old reply", &mut rng).await;
        assert_eq!(
            new::receive(&mut alice, "bob", "alice", &reply, &mut rng).await,
            b"old reply"
        );
        assert_eq!(
            new_seeds(&alice, "bob").await.1,
            old_seeds(&bob, "alice").await.0
        );
    } else {
        let bundle = new::make_bundle(&mut alice, pq, &mut rng).await;
        old::initiate(&mut bob, "bob", "alice", &bundle, &mut rng).await;
        let first = old::send(&mut bob, "bob", "alice", b"old first", &mut rng).await;
        assert_eq!(
            new::receive(&mut alice, "bob", "alice", &first, &mut rng).await,
            b"old first"
        );
        let reply = new::send(&mut alice, "alice", "bob", b"new reply", &mut rng).await;
        assert_eq!(
            old::receive(&mut bob, "alice", "bob", &reply, &mut rng).await,
            b"new reply"
        );
        assert_eq!(
            new_seeds(&alice, "bob").await.0,
            old_seeds(&bob, "alice").await.1
        );
    }
    assert_eq!(
        new::record(&alice, "bob").await.session_version().unwrap(),
        if pq { 4 } else { 3 }
    );
}

#[test]
fn existing_pqxdh_session_upgrade() {
    run_upgrade(true).now_or_never().unwrap();
}
#[test]
fn existing_x3dh_session_upgrade() {
    run_upgrade(false).now_or_never().unwrap();
}
#[test]
fn fresh_pqxdh_new_to_old() {
    run_fresh(true, true).now_or_never().unwrap();
}
#[test]
fn fresh_pqxdh_old_to_new() {
    run_fresh(true, false).now_or_never().unwrap();
}
#[test]
fn fresh_x3dh_new_to_old() {
    run_fresh(false, true).now_or_never().unwrap();
}
#[test]
fn fresh_x3dh_old_to_new() {
    run_fresh(false, false).now_or_never().unwrap();
}

// Keychat main before the address-v2 PR had no persisted seed field.
async fn run_main_upgrade(pq: bool) {
    use current::{IdentityKeyStore as _, SessionStore as _};
    use previous_main::IdentityKeyStore as _;
    let mut rng = StdRng::seed_from_u64(44);
    let mut alice = base::store(&mut rng);
    let mut bob = base::store(&mut rng);
    let bundle = base::make_bundle(&mut bob, pq, &mut rng).await;
    base::initiate(&mut alice, "alice", "bob", &bundle, &mut rng).await;
    let first = base::send(&mut alice, "alice", "bob", b"first", &mut rng).await;
    assert_eq!(
        base::receive(&mut bob, "alice", "bob", &first, &mut rng).await,
        b"first"
    );
    let reply = base::send(&mut bob, "bob", "alice", b"reply", &mut rng).await;
    assert_eq!(
        base::receive(&mut alice, "bob", "alice", &reply, &mut rng).await,
        b"reply"
    );
    let queued = base::send(&mut bob, "bob", "alice", b"queued", &mut rng).await;

    let identity = alice.get_identity_key_pair().await.unwrap().serialize();
    let mut up = current::InMemSignalProtocolStore::new(
        current::IdentityKeyPair::try_from(identity.as_ref()).unwrap(),
        alice.get_local_registration_id().await.unwrap(),
    )
    .unwrap();
    let remote = alice
        .get_identity(&base::address("bob"))
        .await
        .unwrap()
        .unwrap()
        .serialize();
    up.save_identity(
        &new::address("bob"),
        &current::IdentityKey::try_from(remote.as_ref()).unwrap(),
    )
    .await
    .unwrap();
    let old_record = base::record(&alice, "bob").await;
    let record = current::SessionRecord::deserialize(&old_record.serialize().unwrap()).unwrap();
    assert_eq!(
        record.session_version().unwrap(),
        old_record.session_version().unwrap()
    );
    assert_eq!(
        record.alice_base_key().unwrap(),
        old_record.alice_base_key().unwrap()
    );
    up.store_session(&new::address("bob"), &record)
        .await
        .unwrap();
    assert_eq!(new_seeds(&up, "bob").await, (None, None));
    assert_eq!(
        new::receive(&mut up, "bob", "alice", &queued, &mut rng).await,
        b"queued"
    );
    // Keep the old peer active and continue without restarting the friendship.
    let first = new::send(&mut up, "alice", "bob", b"updated", &mut rng).await;
    assert_eq!(
        base::receive(&mut bob, "alice", "bob", &first, &mut rng).await,
        b"updated"
    );
    let reply = base::send(&mut bob, "bob", "alice", b"reply after upgrade", &mut rng).await;
    assert_eq!(
        new::receive(&mut up, "bob", "alice", &reply, &mut rng).await,
        b"reply after upgrade"
    );
    let seeds = new_seeds(&up, "bob").await;
    assert_eq!(seeds.0.is_some(), pq);
    assert_eq!(seeds.1.is_some(), pq);
}

#[test]
fn previous_main_pqxdh_session_upgrade() {
    run_main_upgrade(true).now_or_never().unwrap();
}

#[test]
fn previous_main_x3dh_session_upgrade() {
    run_main_upgrade(false).now_or_never().unwrap();
}
