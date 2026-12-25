//! Charset decoding and HTML to text (`core::extract`), for hostile pages: deep nesting, huge
//! attribute values, odd charsets, NUL bytes, UTF-16. Promises: the caps hold, a link target is
//! never a clearnet URL, and a body that is mostly NUL is read as UTF-16 or stripped.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::extract::{
    MAX_HREF_BYTES, MAX_LINK_TEXT_CHARS, MAX_LINKS, MAX_TEXT_BYTES, MAX_TITLE_CHARS, Charset,
    decode, extract,
};
use onion_researcher_fuzz::cursor::{Cursor, lossy};

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let label = lossy(c.small(23));
    let body = c.rest();
    let label = (!label.is_empty()).then_some(label.as_str());

    let (text, charset) = decode(body, label);
    // Up to one byte in ten may be NUL and stay (`NulPattern::Few`). More than that is read as
    // UTF-16 or stripped. The sanitizer removes the NULs that stay.
    if text.contains('\0') && !matches!(charset, Charset::Utf16Le | Charset::Utf16Be) {
        let nuls = body.iter().filter(|b| **b == 0).count();
        assert!(nuls * 10 <= body.len(), "NUL bytes survived a body that is mostly NUL");
    }

    let e = extract(body, label);
    assert!(e.text.len() <= MAX_TEXT_BYTES);
    assert!(e.links.len() <= MAX_LINKS);
    if let Some(t) = &e.title {
        assert!(t.chars().count() <= MAX_TITLE_CHARS);
    }
    for l in &e.links {
        assert!(l.text.chars().count() <= MAX_LINK_TEXT_CHARS);
        if let Some(t) = &l.target {
            assert!(t.len() <= MAX_HREF_BYTES);
            // A clearnet absolute URL is never returned (module docs of `Link::target`).
            let lower = t.to_ascii_lowercase();
            for scheme in ["http://", "https://"] {
                if lower.starts_with(scheme) {
                    // The authority ends at the first `/`, `\`, `?` or `#`. The host is what
                    // follows the last `@`, without a port.
                    let rest = &lower[scheme.len()..];
                    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
                    let host_port = authority.rsplit('@').next().unwrap_or("");
                    let host = host_port.split(':').next().unwrap_or("");
                    // `x.onion.` is the same host as `x.onion` (the code trims the dots).
                    let host = host.trim_end_matches('.');
                    assert!(
                        host.ends_with(".onion") || host.is_empty(),
                        "clearnet link target {t:?}"
                    );
                }
            }
            for bad in ["javascript:", "mailto:", "data:"] {
                assert!(!lower.starts_with(bad), "scheme {bad} kept as a target");
            }
        }
    }
});
