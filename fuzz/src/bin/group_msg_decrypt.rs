#[macro_use]
extern crate afl;
use zealot::{Account, GroupMessage, InboundGroupSession, PreKeyBundle};

fn get_inbound_group_session() -> InboundGroupSession {
    let a = Account::new(None);
    let mut b = Account::new(None);
    let b_bundle = b.prekey_bundle();

    let b_public = PreKeyBundle::new(b_bundle.identity, b_bundle.spk, None);

    let mut a_ses = a.create_outbound_session(&b_public).expect("Setup failed");
    let init_msg = a_ses.encrypt(b"fuzz init").expect("Setup failed");
    let keys = a_ses.handshake_keys().expect("Setup failed").clone();
    let (mut b_ses, _) = b
        .create_inbound_session(&a.identity_public(), &keys, &init_msg)
        .expect("Setup failed");

    let mut group = a
        .create_outbound_group_session(b"fuzz")
        .expect("Setup failed");
    let key_message = group.share_with(&mut a_ses).expect("Setup failed");

    b_ses
        .accept_group_session(&key_message)
        .expect("Setup failed")
}

fn main() {
    let mut session = get_inbound_group_session();
    fuzz!(|data: &[u8]| {
        if let Ok(msg) = GroupMessage::from_bytes(data) {
            let _ = session.decrypt(&msg);
        }
    });
}
