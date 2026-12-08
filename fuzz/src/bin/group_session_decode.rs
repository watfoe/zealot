#[macro_use]
extern crate afl;
use zealot::{InboundGroupSession, OutboundGroupSession};

fn main() {
    fuzz!(|data: &[u8]| {
        let _ = InboundGroupSession::deserialize(data);
        let _ = OutboundGroupSession::deserialize(data);
    });
}
