#[cfg(test)]
mod integration_tests {
    use std::time::Duration;
    use zealot::{Account, AccountConfig, PreKeyBundle, Session};

    /// Stands in for the server: publishes `account`'s pre-key bundle and returns
    /// what a peer fetching it would receive — the self-certified identity and
    /// hybrid signed pre-key, plus at most one claimed hybrid one-time pre-key.
    fn create_test_pkb(account: &mut Account) -> PreKeyBundle {
        let pkb = account.prekey_bundle();
        let otpk = pkb.otpks.values().next().cloned();
        PreKeyBundle::new(pkb.identity, pkb.spk, otpk)
    }

    #[test]
    fn test_full_protocol_lifecycle() {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);

        let b_pkb = create_test_pkb(&mut b_acc);
        assert!(b_pkb.verify().is_ok(), "bundle verification failed");

        let mut a_ses = a_acc.create_outbound_session(&b_pkb).unwrap();

        let a_msg_1 = "Hey Bob, this is a secure message!";
        let ciphertext_1 = a_ses.encrypt(a_msg_1.as_bytes()).unwrap();
        let outbound_keys = a_ses.handshake_keys().unwrap().clone();

        let (mut b_ses, plaintext_1) = b_acc
            .create_inbound_session(&a_acc.identity_public(), &outbound_keys, &ciphertext_1)
            .unwrap();
        assert_eq!(String::from_utf8(plaintext_1).unwrap(), a_msg_1);

        let b_msg_1 = "Hi Alice! I received your secure message.";
        let ciphertext_2 = b_ses.encrypt(b_msg_1.as_bytes()).unwrap();
        let plaintext_2 = a_ses.decrypt(&ciphertext_2).unwrap();
        assert_eq!(String::from_utf8(plaintext_2).unwrap(), b_msg_1);

        let a_ser_ses = a_ses.serialize().unwrap();
        let b_ser_ses = b_ses.serialize().unwrap();

        let mut a_unser_ses = Session::deserialize(&a_ser_ses).unwrap();
        let mut b_unser_ses = Session::deserialize(&b_ser_ses).unwrap();

        let a_msg_2 = "How's the weather there?";
        let ciphertext_3 = a_unser_ses.encrypt(a_msg_2.as_bytes()).unwrap();
        let plaintext_3 = b_unser_ses.decrypt(&ciphertext_3).unwrap();
        assert_eq!(String::from_utf8(plaintext_3).unwrap(), a_msg_2);

        let a_msgs = vec![
            "Message A - third",
            "Message B - first",
            "Message C - second",
        ];
        let mut ciphertexts = Vec::new();
        for msg in a_msgs.iter() {
            ciphertexts.push(a_unser_ses.encrypt(msg.as_bytes()).unwrap());
        }

        // Bob receives them out of order: B, C, A
        let plaintext_b = b_unser_ses.decrypt(&ciphertexts[1]).unwrap();
        assert_eq!(String::from_utf8(plaintext_b).unwrap(), a_msgs[1]);

        let plaintext_c = b_unser_ses.decrypt(&ciphertexts[2]).unwrap();
        assert_eq!(String::from_utf8(plaintext_c).unwrap(), a_msgs[2]);

        let plaintext_a = b_unser_ses.decrypt(&ciphertexts[0]).unwrap();
        assert_eq!(String::from_utf8(plaintext_a).unwrap(), a_msgs[0]);

        for i in 0..3 {
            // Bob to Alice
            let b_msg = format!("Rotation test from Bob {i}");
            let ciphertext = b_unser_ses.encrypt(b_msg.as_bytes()).unwrap();
            let plaintext = a_unser_ses.decrypt(&ciphertext).unwrap();
            assert_eq!(String::from_utf8(plaintext).unwrap(), b_msg);

            // Alice to Bob
            let a_msg = format!("Rotation test from Alice {i}");
            let ciphertext = a_unser_ses.encrypt(a_msg.as_bytes()).unwrap();
            let plaintext = b_unser_ses.decrypt(&ciphertext).unwrap();
            assert_eq!(String::from_utf8(plaintext).unwrap(), a_msg);
        }

        let msg = vec![b'X'; 100 * 1024]; // 100 KB
        let ciphertext = a_unser_ses.encrypt(&msg).unwrap();
        let plaintext = b_unser_ses.decrypt(&ciphertext).unwrap();
        assert_eq!(plaintext, msg);
    }

    #[test]
    fn test_wire_bundle_deserialization_and_last_resort_fallback() {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);

        let published = b_acc.prekey_bundle();
        let wire_bundle = PreKeyBundle::try_from_bytes(
            (
                published.identity.dh_public.to_bytes(),
                published.identity.signing_public.to_bytes(),
                published.identity.binding_signature.to_bytes(),
            ),
            (
                published.spk.id,
                published.spk.dh_public.to_bytes(),
                published.spk.kem_public.as_bytes(),
                published.spk.signature.to_bytes(),
            ),
            None,
        )
        .unwrap();

        let mut a_ses = a_acc.create_outbound_session(&wire_bundle).unwrap();
        let ct = a_ses.encrypt(b"last-resort hybrid handshake").unwrap();
        let keys = a_ses.handshake_keys().unwrap().clone();
        let (_b_ses, plaintext) = b_acc
            .create_inbound_session(&a_acc.identity_public(), &keys, &ct)
            .unwrap();

        assert_eq!(plaintext, b"last-resort hybrid handshake");
    }

    #[test]
    fn test_multiple_sessions() {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);
        let mut c_acc = Account::new(None);

        let b_pkb = create_test_pkb(&mut b_acc);
        let c_pkb = create_test_pkb(&mut c_acc);

        let mut a_b_out_ses = a_acc.create_outbound_session(&b_pkb).unwrap();
        let mut a_c_out_ses = a_acc.create_outbound_session(&c_pkb).unwrap();

        let a_b_msg = "Hey Bob, it's Alice!";
        let a_c_msg = "Hey Charlie, it's Alice!";

        let a_b_ciphertext = a_b_out_ses.encrypt(a_b_msg.as_bytes()).unwrap();
        let a_c_ciphertext = a_c_out_ses.encrypt(a_c_msg.as_bytes()).unwrap();

        let a_b_keys = a_b_out_ses.handshake_keys().unwrap().clone();
        let (mut a_b_in_ses, a_b_plaintext) = b_acc
            .create_inbound_session(&a_acc.identity_public(), &a_b_keys, &a_b_ciphertext)
            .unwrap();

        let a_c_keys = a_c_out_ses.handshake_keys().unwrap().clone();
        let (mut a_c_in_ses, a_c_plaintext) = c_acc
            .create_inbound_session(&a_acc.identity_public(), &a_c_keys, &a_c_ciphertext)
            .unwrap();

        assert_eq!(String::from_utf8(a_b_plaintext).unwrap(), a_b_msg);
        assert_eq!(String::from_utf8(a_c_plaintext).unwrap(), a_c_msg);

        let b_a_msg = "Hi Alice, it's Bob!";
        let c_a_msg = "Hey Alice, Charlie here!";

        let b_a_ciphertext = a_b_in_ses.encrypt(b_a_msg.as_bytes()).unwrap();
        let c_a_ciphertext = a_c_in_ses.encrypt(c_a_msg.as_bytes()).unwrap();

        let b_a_plaintext = a_b_out_ses.decrypt(&b_a_ciphertext).unwrap();
        let c_a_plaintext = a_c_out_ses.decrypt(&c_a_ciphertext).unwrap();

        assert_eq!(String::from_utf8(b_a_plaintext).unwrap(), b_a_msg);
        assert_eq!(String::from_utf8(c_a_plaintext).unwrap(), c_a_msg);

        let a_b_ser_ses = a_b_out_ses.serialize().unwrap();
        let a_c_ser_ses = a_c_out_ses.serialize().unwrap();

        let mut a_b_unser_ses = Session::deserialize(&a_b_ser_ses).unwrap();
        let mut a_c_unser_ses = Session::deserialize(&a_c_ser_ses).unwrap();

        // Verify sessions work independently after restoration
        let a_b_msg_2 = "New message to Bob";
        let a_c_msg_2 = "New message to Charlie";

        let a_b_ciphertext_2 = a_b_unser_ses.encrypt(a_b_msg_2.as_bytes()).unwrap();
        let a_c_ciphertext_2 = a_c_unser_ses.encrypt(a_c_msg_2.as_bytes()).unwrap();

        let a_b_plaintext_2 = a_b_in_ses.decrypt(&a_b_ciphertext_2).unwrap();
        let a_c_plaintext_2 = a_c_in_ses.decrypt(&a_c_ciphertext_2).unwrap();

        assert_eq!(String::from_utf8(a_b_plaintext_2).unwrap(), a_b_msg_2);
        assert_eq!(String::from_utf8(a_c_plaintext_2).unwrap(), a_c_msg_2);
    }

    #[test]
    fn test_session_resumption_after_key_loss() {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);

        let b_bundle = create_test_pkb(&mut b_acc);

        let mut a_ses = a_acc.create_outbound_session(&b_bundle).unwrap();
        let init_ct = a_ses.encrypt(b"init").unwrap();
        let outbound_keys = a_ses.handshake_keys().unwrap().clone();
        let (mut b_ses, init_pt) = b_acc
            .create_inbound_session(&a_acc.identity_public(), &outbound_keys, &init_ct)
            .unwrap();
        assert_eq!(init_pt, b"init");

        for i in 0..3 {
            // Alice to Bob
            let msg = format!("Message {i}");
            let ciphertext = a_ses.encrypt(msg.as_bytes()).unwrap();
            let plaintext = b_ses.decrypt(&ciphertext).unwrap();
            assert_eq!(String::from_utf8(plaintext).unwrap(), msg);

            // Bob to Alice
            let msg = format!("Reply {i}");
            let ciphertext = b_ses.encrypt(msg.as_bytes()).unwrap();
            let plaintext = a_ses.decrypt(&ciphertext).unwrap();
            assert_eq!(String::from_utf8(plaintext).unwrap(), msg);
        }

        // Bob loses his session state and creates a new account with fresh keys
        let mut b_new_acc = Account::new(None);
        let b_new_bundle = create_test_pkb(&mut b_new_acc);

        let mut a_new_ses = a_acc.create_outbound_session(&b_new_bundle).unwrap();
        let a_msg_2 = "Hey Bob, reconnecting with you!";
        let a_ciphertext_2 = a_new_ses.encrypt(a_msg_2.as_bytes()).unwrap();
        let new_outbound_keys = a_new_ses.handshake_keys().unwrap().clone();
        let (mut b_new_ses, a_plaintext_2) = b_new_acc
            .create_inbound_session(&a_acc.identity_public(), &new_outbound_keys, &a_ciphertext_2)
            .unwrap();

        assert_eq!(String::from_utf8(a_plaintext_2).unwrap(), a_msg_2);

        let b_msg_2 = "Welcome back, Alice!";
        let b_ciphertext_2 = b_new_ses.encrypt(b_msg_2.as_bytes()).unwrap();
        let b_plaintext_2 = a_new_ses.decrypt(&b_ciphertext_2).unwrap();

        assert_eq!(String::from_utf8(b_plaintext_2).unwrap(), b_msg_2);

        let a_ser_acc = a_acc.serialize().unwrap();
        let b_ser_acc = b_new_acc.serialize().unwrap();

        let a_unser_acc = Account::deserialize(&a_ser_acc).unwrap();
        let b_unser_acc = Account::deserialize(&b_ser_acc).unwrap();

        assert_eq!(
            a_acc.ik_public().as_bytes(),
            a_unser_acc.ik_public().as_bytes()
        );
        assert_eq!(
            b_new_acc.ik_public().as_bytes(),
            b_unser_acc.ik_public().as_bytes()
        );
    }

    #[test]
    fn test_concurrent_session_serialization() {
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);

        let b_bundle = create_test_pkb(&mut b_acc);
        let mut a_ses = a_acc.create_outbound_session(&b_bundle).unwrap();
        let init_ct = a_ses.encrypt(b"start").unwrap();
        let outbound_keys = a_ses.handshake_keys().unwrap().clone();
        let (b_ses, init_pt) = b_acc
            .create_inbound_session(&a_acc.identity_public(), &outbound_keys, &init_ct)
            .unwrap();
        assert_eq!(init_pt, b"start");

        // Simulate mobile app pattern: serialize after every operation
        let msgs = ["Message 1", "Message 2", "Message 3"];
        let mut a_ser_ses = a_ses.serialize().unwrap();
        let mut b_ser_ses = b_ses.serialize().unwrap();

        for msg in msgs.iter() {
            let mut a_unser_ses = Session::deserialize(&a_ser_ses).unwrap();
            let ciphertext = a_unser_ses.encrypt(msg.as_bytes()).unwrap();
            a_ser_ses = a_unser_ses.serialize().unwrap();

            let mut b_unser_ses = Session::deserialize(&b_ser_ses).unwrap();
            let plaintext = b_unser_ses.decrypt(&ciphertext).unwrap();
            b_ser_ses = b_unser_ses.serialize().unwrap();

            assert_eq!(String::from_utf8(plaintext).unwrap(), *msg);
        }
    }

    #[test]
    fn test_account_key_rotation_and_replenishment() {
        let mut a_acc = Account::new(Some(AccountConfig {
            spk_rotation_interval: Duration::from_millis(1),
            ..AccountConfig::default()
        }));

        let pkb = a_acc.prekey_bundle();
        let spk_id = pkb.spk.id;
        assert_eq!(pkb.otpks.len(), a_acc.config().max_otpks);

        std::thread::sleep(Duration::from_millis(10));

        let rotated = a_acc
            .rotate_spk()
            .expect("key rotation should have occurred");
        assert_ne!(spk_id, rotated.id, "spk id should have changed");

        // Calling prekey_bundle again carries the new SPK without re-listing old OTPKs.
        let new_pkb = a_acc.prekey_bundle();
        assert_eq!(new_pkb.spk.id, rotated.id);
        assert!(new_pkb.otpks.is_empty());

        // Replenish only triggers when server_remaining < min_otpks.
        assert!(a_acc.replenish_otpks(a_acc.config().min_otpks).is_empty());
        let replenished = a_acc.replenish_otpks(0);
        assert_eq!(replenished.len(), a_acc.config().max_otpks);
    }

    /// Both ends of a pairwise session from `initiator` to `responder`.
    fn create_session_pair(initiator: &Account, responder: &mut Account) -> (Session, Session) {
        let mut outbound = initiator
            .create_outbound_session(&create_test_pkb(responder))
            .unwrap();
        let init_msg = outbound.encrypt(b"init").unwrap();
        let keys = outbound.handshake_keys().unwrap().clone();
        let (inbound, plaintext) = responder
            .create_inbound_session(&initiator.identity_public(), &keys, &init_msg)
            .unwrap();
        assert_eq!(plaintext, b"init");
        (outbound, inbound)
    }

    #[test]
    fn test_group_messaging_lifecycle() {
        use std::collections::HashMap;
        use zealot::{GroupMessage, InboundGroupSession, OutboundGroupSession, RatchetMessage};

        let group_id = b"hiking trip";
        let a_acc = Account::new(None);
        let mut b_acc = Account::new(None);
        let mut c_acc = Account::new(None);

        let (mut a_b, mut b_a) = create_session_pair(&a_acc, &mut b_acc);
        let (mut a_c, mut c_a) = create_session_pair(&a_acc, &mut c_acc);

        let mut b_inbound: HashMap<[u8; 32], InboundGroupSession> = HashMap::new();
        let mut c_inbound: HashMap<[u8; 32], InboundGroupSession> = HashMap::new();

        let mut a_group = a_acc.create_outbound_group_session(group_id).unwrap();
        for (session, peer_session, store) in [
            (&mut a_b, &mut b_a, &mut b_inbound),
            (&mut a_c, &mut c_a, &mut c_inbound),
        ] {
            assert!(!a_group.is_shared_with(session));
            let wire = a_group.share_with(session).unwrap().to_bytes();
            assert!(a_group.is_shared_with(session));

            let inbound = peer_session
                .accept_group_session(&RatchetMessage::from_bytes(&wire).unwrap())
                .unwrap();
            assert_eq!(inbound.group_id(), group_id);
            assert_eq!(inbound.sender_ik_public(), a_acc.ik_public());
            store.insert(inbound.session_id(), inbound);
        }

        let wire = a_group
            .encrypt(b"who is bringing the map?")
            .unwrap()
            .to_bytes();
        let a_group = OutboundGroupSession::deserialize(&a_group.serialize().unwrap()).unwrap();
        for store in [&mut b_inbound, &mut c_inbound] {
            let message = GroupMessage::from_bytes(&wire).unwrap();
            let stored = store.remove(message.session_id()).unwrap();
            let mut inbound =
                InboundGroupSession::deserialize(&stored.serialize().unwrap()).unwrap();
            assert_eq!(
                inbound.decrypt(&message).unwrap(),
                b"who is bringing the map?"
            );
            store.insert(inbound.session_id(), inbound);
        }

        let direct = a_b.encrypt(b"just between us").unwrap();
        assert_eq!(b_a.decrypt(&direct).unwrap(), b"just between us");

        // Carol leaves. Alice replaces her key and shares it with Bob only.
        let old_session_id = a_group.session_id();
        let mut a_group = a_acc.create_outbound_group_session(group_id).unwrap();
        assert_ne!(a_group.session_id(), old_session_id);
        assert!(!a_group.is_shared_with(&a_b));

        let inbound = b_a
            .accept_group_session(&a_group.share_with(&mut a_b).unwrap())
            .unwrap();
        b_inbound.insert(inbound.session_id(), inbound);

        let message = a_group.encrypt(b"carol is gone").unwrap();
        assert_eq!(
            b_inbound
                .get_mut(message.session_id())
                .unwrap()
                .decrypt(&message)
                .unwrap(),
            b"carol is gone"
        );
        assert!(!c_inbound.contains_key(message.session_id()));
        assert!(
            c_inbound
                .get_mut(&old_session_id)
                .unwrap()
                .decrypt(&message)
                .is_err()
        );
    }
}
