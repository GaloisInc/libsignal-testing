mod support;

use std::collections::VecDeque;
use std::time::{Duration, SystemTime};

use assert_matches::assert_matches;
use futures_util::FutureExt;
use libsignal_protocol::*;
use proptest::proptest;
use rand::rngs::OsRng;
use rand::{RngCore, TryRngCore as _};
use rand_core::UnwrapErr;
use support::*;

// This is a simplified version of the tests in:
// https://github.com/signalapp/libsignal/blob/main/rust/protocol/tests/session.rs

pub fn handshake(
    alice_address: &ProtocolAddress,
    bob_address: &ProtocolAddress,
    mut csprng: &mut UnwrapErr<OsRng>,
) -> (InMemSignalProtocolStore, InMemSignalProtocolStore) {
    // Mocks Alice and Bob's storage:
    // This TestStoreBuilder stores their keys, their rng, and a range
    // of ids tha the protocol can use
    let mut bob_store_builder = TestStoreBuilder::new();
    let mut alice_store_builder = TestStoreBuilder::new();

    // Bob start by generating his initial keys
    bob_store_builder.add_pre_key(IdChoice::Next);
    bob_store_builder.add_signed_pre_key(IdChoice::Next);
    bob_store_builder.add_kyber_pre_key(IdChoice::Next);

    // Alice does the same
    alice_store_builder.add_pre_key(IdChoice::Next);
    alice_store_builder.add_signed_pre_key(IdChoice::Next);
    alice_store_builder.add_kyber_pre_key(IdChoice::Next);

    // Bob submits pre key bundles to the signal server
    let bob_pre_key_bundle =
        bob_store_builder.make_bundle_with_latest_keys(DeviceId::new(1).unwrap());

    // Alice submits pre key bundles to the signal server
    let alice_pre_key_bundle =
        alice_store_builder.make_bundle_with_latest_keys(DeviceId::new(1).unwrap());
    let alice_store = &mut alice_store_builder.store.clone();
    let mut bob_store = &mut bob_store_builder.store.clone();

    async {
        let first_message = "Toshiro is a fiend";
        // Alice fetches one of Bob's pre-key bundles and derives
        // the keys that she will use for her first message
        process_prekey_bundle(
            &bob_address,
            &alice_address,
            &mut alice_store.session_store,
            &mut alice_store.identity_store,
            &bob_pre_key_bundle,
            SystemTime::now(),
            &mut csprng,
        )
        .await
        .unwrap();

        process_prekey_bundle(
            &alice_address,
            &bob_address,
            &mut bob_store.session_store,
            &mut bob_store.identity_store,
            &alice_pre_key_bundle,
            SystemTime::now(),
            &mut csprng,
        )
        .await
        .unwrap();

        // Alice sends a first message to Bob
        let message_for_bob = encrypt(alice_store, &bob_address, &alice_address, first_message)
            .await
            .unwrap();

        // Bob receives the first message and handles it in a way that is specific to pre-keys
        let incoming_message = CiphertextMessage::PreKeySignalMessage(
            PreKeySignalMessage::try_from(message_for_bob.serialize()).unwrap(),
        );
        // Bob decrypts the message
        let ptext = decrypt(
            &mut bob_store,
            &alice_address,
            &bob_address,
            &incoming_message,
        )
        .await
        .unwrap();
        assert_eq!(first_message, String::from_utf8(ptext).unwrap());
        (alice_store_builder.store, bob_store_builder.store)
    }
    .now_or_never()
    .expect("sync")
}

#[test]
fn test_pdxdh() {
    let mut csprng = OsRng.unwrap_err();
    // A useful struct that will help us emulate two people talking to each
    let alice_address = ProtocolAddress::new("+14151111111".to_owned(), DeviceId::new(1).unwrap());
    let bob_address = ProtocolAddress::new("+14151111112".to_owned(), DeviceId::new(1).unwrap());
    let (_alice_store, _bob_store) = handshake(&alice_address, &bob_address, &mut csprng);
    println!("Hello, world");
}
