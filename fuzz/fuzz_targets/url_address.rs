//! URL and onion address parsing (plan 7.2). Input is a string the model or a page supplied.
//! Promise: an accepted URL has a canonical form that parses back to the same value, fits the
//! limit, and holds only visible ASCII. An accepted address is a lower case `<56 chars>.onion`.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::outbound;
use onion_researcher_core::url::{MAX_URL_BYTES, OnionUrl};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(url) = OnionUrl::parse(s) {
        let canon = url.to_string();
        assert!(canon.len() <= MAX_URL_BYTES, "canonical form too long");
        assert!(
            canon.bytes().all(|b| (0x21..=0x7e).contains(&b)),
            "canonical form is not graphic ASCII"
        );
        let again = OnionUrl::parse(&canon).expect("canonical form must parse");
        assert_eq!(again, url, "canonical form changed the value");
        assert!(url.path_and_query().starts_with('/'));
        assert!(!url.path_and_query().contains('#'));
        assert!(OnionAddress::parse(url.host().host()).is_ok());
    }
    if let Ok(a) = OnionAddress::parse(s) {
        let h = a.host();
        assert_eq!(h.len(), 62, "a v3 host is 56 characters and .onion");
        assert!(h.ends_with(".onion"));
        assert!(
            h.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.')
        );
        assert_eq!(OnionAddress::parse(h).as_ref(), Ok(&a));
    }
    // The outbound scanner reads the same strings. It must answer, never panic.
    let _ = outbound::scan_url(s);
    let _ = outbound::scan_query(s);
});
