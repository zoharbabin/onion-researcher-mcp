//! The three Onion Mirror Guideline files a site serves: `/pgp.txt`, `/mirrors.txt`,
//! `/canary.txt` (`core::omg`, `core::mirrors::select`, plan 13.1). A hostile site controls all
//! three. The fixture key is the only key that signs.
//!
//! Promises: a verified signature is the fixture key's, a verified mirror list holds only
//! addresses that a fixture list names, a verified canary holds only a date that a fixture canary
//! names, and a level at or above `self_consistent` needs a fresh canary and a signed list that
//! names the address asked about. A canary is fresh exactly when its date is from 13 days before
//! the clock to 1 day after it (the dates come from the plan, in `fixtures::FRESH_DAYS`). A lookalike
//! never goes above `unverified`, and `pinned_match` needs a pin. A pin that is not the key that
//! signs (a changed key) holds the level at `unverified`, whatever else the files say.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::mirrors;
use onion_researcher_core::omg::{Fetched, Input, Pin, Signature, evaluate};
use onion_researcher_core::openpgp::Fingerprint;
use onion_researcher_core::verify::Level;
use onion_researcher_fuzz::cursor::Cursor;
use onion_researcher_fuzz::fixtures::{
    CANARY_DAYS, FRESH_DAYS, NOW, day, onion_host, public_key_block, signer,
};

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let flags = c.u8();
    let pgp_part = c.part();
    let mirrors_part = c.part();
    let canary_part = c.part();

    // With bit 0 the fixture key is served, followed by whatever the input adds. Without it the
    // key file is the input alone, so a bad key file is tried too.
    let mut pgp_body = Vec::new();
    if flags & 1 != 0 {
        pgp_body.extend_from_slice(public_key_block().as_bytes());
    }
    pgp_body.extend_from_slice(pgp_part);

    let fp = Fingerprint::from_hex(&signer().fingerprint()).expect("fixture fingerprint");
    // Bit 1 pins the fixture key. Bit 3 pins another key, so the key that signs is not the pinned one.
    let other = Fingerprint::from_hex(&"0123456789".repeat(4)).expect("fingerprint");
    let mut pins: Vec<Fingerprint> = Vec::new();
    if flags & 2 != 0 {
        pins.push(fp);
    }
    if flags & 8 != 0 {
        pins.push(other);
    }
    let host = OnionAddress::parse(&onion_host(1)).expect("fixture host");
    let lookalike = flags & 4 != 0;

    let r = evaluate(&Input {
        host: &host,
        pins: &pins,
        now: NOW,
        lookalike,
        pgp: Fetched::Body(&pgp_body),
        mirrors: Fetched::Body(mirrors_part),
        canary: Fetched::Body(canary_part),
    });

    if let Signature::Verified { signer, .. } = r.mirrors.signature {
        assert_eq!(signer, fp, "mirror list verified under another key");
        let allowed = [onion_host(1), onion_host(2), onion_host(3)];
        for m in &r.mirrors.mirrors {
            assert!(allowed.contains(m), "verified list names an address nobody signed");
        }
    }
    if let Signature::Verified { signer, .. } = r.canary.signature {
        assert_eq!(signer, fp, "canary verified under another key");
        if let Some(d) = &r.canary.date {
            let allowed: Vec<String> = CANARY_DAYS.iter().map(|o| day(*o)).collect();
            assert!(allowed.contains(d), "verified canary holds a date nobody signed: {d}");
            // The plan says which dates are fresh. A stale canary and one from the future never
            // count, whatever the file around them says.
            let fresh_dates: Vec<String> = FRESH_DAYS.map(day).collect();
            assert_eq!(
                r.canary.fresh,
                fresh_dates.contains(d),
                "freshness of the canary dated {d} is wrong (problem: {:?})",
                r.canary.problem
            );
            if !fresh_dates.contains(d) {
                assert!(r.level < Level::SelfConsistent, "a canary dated {d} gave level {:?}", r.level);
            }
        }
    }
    if r.level >= Level::SelfConsistent {
        assert!(r.mirrors.signature.is_verified() && r.mirrors.lists_this_address);
        assert!(r.canary.fresh && r.canary.signature.is_verified());
    }
    if lookalike {
        assert!(r.level <= Level::Unverified, "a lookalike got a level");
    }
    if matches!(r.key.pin, Pin::Mismatch | Pin::Partial) {
        assert!(r.level <= Level::Unverified, "level {:?} with a key that is not the pinned one", r.level);
    }
    if r.level == Level::PinnedMatch {
        assert!(!pins.is_empty() && r.key.pin == Pin::Pinned, "pinned_match without a pin");
    }
    // The selection of mirrors to fetch reads the same report.
    if let mirrors::Selection::Run { selected, .. } = mirrors::select(&host, &r) {
        assert!(selected.len() <= mirrors::MAX_MIRRORS_CHECKED);
        assert!(!selected.contains(&host.host().to_owned()));
    }
});
