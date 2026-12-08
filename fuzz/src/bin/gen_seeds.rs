//! Writes valid serialized blobs into the seed directories of the deserialization
//! harnesses.
//!
//! Both harnesses decode Protocol Buffers, so a placeholder seed is rejected on the
//! first byte and leaves the fuzzer with nothing to mutate. Starting from a real
//! blob lets AFL explore the structure instead of rediscovering it.

use std::fs;
use std::path::Path;
use zealot::{Account, PreKeyBundle};

fn main() {
    let a_acc = Account::new(None);
    let mut b_acc = Account::new(None);

    let b_pkb = b_acc.prekey_bundle();
    let b_bundle = PreKeyBundle::new(
        b_pkb.identity,
        b_pkb.spk,
        b_pkb.otpks.values().next().cloned(),
    );

    let mut a_ses = a_acc
        .create_outbound_session(&b_bundle)
        .expect("outbound session");
    let init_msg = a_ses.encrypt(b"seed init").expect("encrypt");
    let outbound_keys = a_ses.handshake_keys().expect("handshake keys").clone();
    let (mut b_ses, _) = b_acc
        .create_inbound_session(&a_acc.identity_public(), &outbound_keys, &init_msg)
        .expect("inbound session");

    // Exercise both chains, and leave skipped message keys behind, so the seed
    // covers more of the session state than a freshly created session would.
    let msgs: Vec<_> = (0..5)
        .map(|i| {
            a_ses
                .encrypt(format!("seed message {i}").as_bytes())
                .expect("encrypt")
        })
        .collect();
    b_ses.decrypt(&msgs[4]).expect("decrypt");
    let reply = b_ses.encrypt(b"seed reply").expect("encrypt");
    a_ses.decrypt(&reply).expect("decrypt");

    write("in/account_decode/account.bin", &b_acc.serialize().expect("account"));
    write("in/session_decode/session.bin", &b_ses.serialize().expect("session"));

    // A sender key with messages sent, one of them skipped by the recipient.
    let mut group = a_acc
        .create_outbound_group_session(b"seed group")
        .expect("group session");
    let key_message = group.share_with(&mut a_ses).expect("share");
    let mut inbound = b_ses.accept_group_session(&key_message).expect("accept");
    group.encrypt(b"seed group message 0").expect("encrypt");
    let group_msg = group.encrypt(b"seed group message 1").expect("encrypt");
    inbound.decrypt(&group_msg).expect("decrypt");

    write(
        "in/group_session_decode/outbound.bin",
        &group.serialize().expect("outbound group session"),
    );
    write(
        "in/group_session_decode/inbound.bin",
        &inbound.serialize().expect("inbound group session"),
    );
    write("in/group_msg_decrypt/message.bin", &group_msg.to_bytes());
}

fn write(path: &str, bytes: &[u8]) {
    let path = Path::new(path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create seed directory");
    }
    fs::write(path, bytes).expect("write seed");
    println!("wrote {} ({} bytes)", path.display(), bytes.len());
}
