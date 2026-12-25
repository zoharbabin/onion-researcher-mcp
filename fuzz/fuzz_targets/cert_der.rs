//! The DER certificate reader of the HTTPS certificate report (`core::cert`, plan 13.1). The
//! bytes come from a server's TLS handshake. Promises: every string in the report is cut to
//! 200 characters and sanitized, the caps on names and chain length hold, and the reader never
//! reports a certificate that ends before it starts.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::cert::{
    MAX_CHAIN, MAX_NAMES, MAX_TEXT_CHARS, Trust, parse, parse_for, report,
};
use onion_researcher_fuzz::cursor::{Cursor, lossy};
use onion_researcher_fuzz::oracle::sanitized_problem;

fn check_text(what: &str, s: &str) {
    assert!(s.chars().count() <= MAX_TEXT_CHARS + 16, "{what} too long");
    if let Some(why) = sanitized_problem(s) {
        panic!("{what} has a {why}: {s:?}");
    }
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let now = i64::from(c.u16()) * 1_000_000 + i64::from(c.u16());
    let host = lossy(c.small(69));
    let first = c.part();
    let mut chain: Vec<Vec<u8>> = vec![first.to_vec()];
    while chain.len() < MAX_CHAIN + 3 {
        let p = c.part();
        if p.is_empty() {
            break;
        }
        chain.push(p.to_vec());
    }

    if let Ok(f) = parse_for(first, now, &host) {
        check_text("subject", &f.subject);
        check_text("issuer", &f.issuer);
        assert!(f.names.len() <= MAX_NAMES && f.names.len() <= f.names_total);
        f.names.iter().for_each(|n| check_text("name", n));
        assert!(f.not_before <= f.not_after, "validity ends before it starts");
        if let Some(bits) = f.key_bits {
            assert!(bits > 0);
        }
    }
    assert_eq!(parse(first, now).is_ok(), parse_for(first, now, "").is_ok());

    let r = report(&chain, chain.len(), Trust::Trusted, true, &host, now);
    assert!(r.certs.len() <= MAX_CHAIN);
    // One line for each fact: "cert N subject: " plus a value of at most MAX_TEXT_CHARS.
    for line in r.text().lines() {
        check_text("report line", line);
    }
});
