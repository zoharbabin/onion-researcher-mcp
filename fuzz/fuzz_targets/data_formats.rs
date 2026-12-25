//! The strict binary and text formats the server reads back or downloads: the run log record of
//! the watcher (`core::runlog`), the local index file (`core::index`), the abuse denylist snapshot
//! (`core::denylist`) and an HTTP `Date` header (`core::selfcheck`). The first byte picks one.
//!
//! Promises: a record that decodes encodes again and decodes to the same value; an index that
//! loads saves and loads again; a denylist that parses has counts that add up; a date that
//! parses is a time the code can use.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::denylist::DenyList;
use onion_researcher_core::index::{Index, Limits};
use onion_researcher_core::runlog;
use onion_researcher_core::selfcheck::parse_http_date;

fuzz_target!(|data: &[u8]| {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    match pick % 4 {
        0 => {
            if let Ok(r) = runlog::decode(rest) {
                let enc = runlog::encode(&r).expect("a decoded record encodes");
                assert_eq!(runlog::decode(&enc).expect("a record decodes again"), r);
            }
        }
        1 => {
            let small = Limits {
                docs: 64,
                terms: 256,
                postings: 4096,
            };
            if let Ok(i) = Index::from_bytes(rest, small) {
                let saved = i.to_bytes();
                let back = Index::from_bytes(&saved, small).expect("a saved index loads");
                assert_eq!(back.to_bytes(), saved, "an index changed in a save and a load");
            }
        }
        2 => {
            if let Ok(l) = DenyList::parse(rest, 1_800_000_000) {
                let s = l.stats();
                assert_eq!(s.entries + s.duplicates + s.blank <= s.lines, true);
                let _ = l.assess(1_800_000_000 + u64::from(*pick) * 86_400);
            }
        }
        _ => {
            if let Ok(text) = std::str::from_utf8(rest) {
                if let Some(t) = parse_http_date(text) {
                    // A date from 1970 to year 9999.
                    assert!(t < 253_402_300_800, "date past year 9999: {t}");
                }
            }
        }
    }
});
