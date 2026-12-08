#[macro_use]
extern crate afl;
use zealot::{Account, PreKeyBundle, RatchetMessage, Session};

fn get_session() -> Session {
    let a = Account::new(None);

    let mut b = Account::new(None);
    let b_bundle = b.prekey_bundle();

    let b_public = PreKeyBundle::new(
        b_bundle.identity,
        b_bundle.spk,
        b_bundle.otpks.values().next().cloned(),
    );

    a.create_outbound_session(&b_public).expect("Setup failed")
}

fn main() {
    let mut session = get_session();
    fuzz!(|data: &[u8]| {
        if let Ok(msg) = RatchetMessage::from_bytes(data) {
            let _ = session.decrypt(&msg);
        }
    });
}
