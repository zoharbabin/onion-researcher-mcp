//! The SOCKS5 client reading the proxy's replies (`onion-researcher-net::socks`, plan 7.1). The
//! proxy is not a trusted peer. The input is every byte the proxy sends, from the method choice
//! to the bound address.
//!
//! Promise: the handshake succeeds exactly when a plain reading of RFC 1928 and 1929 says the
//! replies are whole and good: method 2, auth status 0, version 5, code 0, reserved byte 0, a
//! known address type and the full bound address. A malformed or refused reply is never `Ok`,
//! and the greeting check accepts only `05 00`.
#![no_main]
#![forbid(unsafe_code)]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use onion_researcher_fuzz::canned::{Canned, runtime};
use onion_researcher_fuzz::cursor::Cursor;
use onion_researcher_fuzz::fixtures::onion_host;
use onion_researcher_net::socks::{Isolation, greet_over, handshake};

fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(runtime)
}

/// A plain reading of the three replies.
fn reference(b: &[u8]) -> bool {
    let Some(rest) = b.strip_prefix(&[5, 2]) else {
        return false;
    };
    let Some(rest) = rest.strip_prefix(&[1, 0]) else {
        return false;
    };
    if rest.len() < 4 || rest[0] != 5 || rest[1] != 0 || rest[2] != 0 {
        return false;
    }
    let addr = match rest[3] {
        1 => 4,
        4 => 16,
        3 => match rest.get(4) {
            Some(n) => 1 + usize::from(*n),
            None => return false,
        },
        _ => return false,
    };
    rest.len() >= 4 + addr + 2
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let chunk = usize::from(c.u8() % 16) + 1;
    let replies = c.rest().to_vec();
    let iso = Isolation::new(b"user", b"pass").expect("isolation");

    let mut s = Canned::new(replies.clone(), chunk);
    let host = onion_host(1);
    let got = rt().block_on(handshake(&mut s, &host, 80, &iso)).is_ok();
    assert_eq!(got, reference(&replies), "handshake and the plain reading disagree on {replies:02x?}");

    let mut g = Canned::new(replies.clone(), chunk);
    let ok = rt().block_on(greet_over(&mut g)).is_ok();
    assert_eq!(ok, replies.starts_with(&[5, 0]), "greeting check disagrees on {replies:02x?}");
});
