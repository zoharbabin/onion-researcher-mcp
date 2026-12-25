//! The operator's TOML files: `engagement.toml`, `monitors.toml`, `policy.toml` and the catalog
//! manifest. They are not network input, but a copied file can be hostile, and each parser feeds
//! a gate (scope, schedule, access mode). The first byte picks the parser.
//!
//! Promises: any bytes give a typed answer; an accepted engagement ends after it starts, names at
//! least one mode, and every subject is found again by its opaque id (and by its label); an accepted policy is never open
//! mode unless it allows it.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::catalog::manifest;
use onion_researcher_core::engagement::{Engagement, SubjectKey};
use onion_researcher_core::monitors_file::MonitorsFile;
use onion_researcher_core::policy::{Mode, Policy};

fuzz_target!(|data: &[u8]| {
    let Some((pick, rest)) = data.split_first() else {
        return;
    };
    match pick % 4 {
        0 => {
            if let Ok(e) = Engagement::parse(rest, &SubjectKey::stable([7; 32])) {
                assert!(e.starts() < e.expires(), "an engagement that ends before it starts");
                assert!(!e.modes().is_empty(), "an engagement with no mode");
                for s in e.subjects() {
                    assert!(e.subject(s.id()).is_some());
                    // The id is opaque: `s-` and 10 hex characters, never the label.
                    assert!(s.id().len() == 12 && s.id().starts_with("s-"), "an id that is not opaque");
                    // A label that does not look like a term still reaches its subject.
                    if !s.label_reveals_term() {
                        assert!(e.subject(s.label()).is_some(), "a label that finds no subject");
                    }
                }
                for now in [0, e.starts(), e.expires().saturating_sub(1), e.expires(), u64::MAX] {
                    let _ = e.check(now);
                }
            }
        }
        1 => {
            if let Ok(m) = MonitorsFile::parse(rest) {
                for mon in m.monitors() {
                    for src in mon.sources() {
                        assert!(src.url().starts_with("http"), "monitor source is not a URL");
                    }
                }
            }
        }
        2 => {
            if let Ok(text) = std::str::from_utf8(rest) {
                if let Ok(p) = Policy::from_toml(text) {
                    if p.mode() == Mode::Open {
                        assert!(p.allow_open_mode(), "open mode without the allow flag");
                    }
                }
            }
        }
        _ => {
            if let Ok(text) = std::str::from_utf8(rest) {
                if let Ok(entries) = manifest::parse(text) {
                    for e in entries.into_iter().flatten() {
                        assert!(manifest::is_plain_file_name(&e.file), "manifest names a path");
                    }
                }
            }
        }
    }
});
