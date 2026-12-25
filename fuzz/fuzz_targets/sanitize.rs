//! The output sanitizer (plan 9.4, invariant 14). Every string from the network goes through it.
//! Promises, checked from the character classes and not from the sanitizer's own tables:
//! the output holds no control, bidi, invisible, tag or private use character and no markdown
//! link opener, and a second run changes nothing.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::sanitize::{LIMIT_PLACEHOLDER, sanitize, sanitize_without_blobs};
use onion_researcher_fuzz::oracle::{has_no_escape, sanitized_problem};
use sha2::{Digest, Sha256};

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fuzz_target!(|data: &[u8]| {
    let input = String::from_utf8_lossy(data);
    let with = sanitize(&input, sha256);
    let without = sanitize_without_blobs(&input);
    for s in [&with, &without] {
        if let Some(why) = sanitized_problem(&s.text) {
            panic!("sanitizer output has a {why}: {:?}", s.text);
        }
        assert!(has_no_escape(&s.text));
        if s.report.limit_hit {
            assert_eq!(s.text, LIMIT_PLACEHOLDER);
        }
    }
    assert_eq!(
        sanitize(&with.text, sha256).text,
        with.text,
        "sanitize is not idempotent"
    );
    assert_eq!(
        sanitize_without_blobs(&without.text).text,
        without.text,
        "sanitize_without_blobs is not idempotent"
    );
});
