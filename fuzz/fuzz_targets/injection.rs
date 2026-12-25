//! The injection scanner and the withholding of hostile spans (`core::injection`, plan 9.5).
//! Promises: the ranges it names are inside the text, on character boundaries, in order and
//! apart; a hostile verdict changes the text; a clean one changes it only where the scan stopped
//! early (that part is withheld whatever the verdict); and text that was
//! sanitized stays sanitized after hostile spans are cut out and the marker is put in.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::injection::{
    Policy, Verdict, flagged_ranges, scan, withhold, withheld_ranges,
};
use onion_researcher_core::sanitize::sanitize_without_blobs;
use onion_researcher_fuzz::oracle::sanitized_problem;

fuzz_target!(|data: &[u8]| {
    let raw = String::from_utf8_lossy(data);
    // The scanner is built for sanitized text, but it must also survive text that is not.
    let _ = scan(&raw);

    let text = sanitize_without_blobs(&raw).text;
    let s = scan(&text);
    for ranges in [withheld_ranges(&text, &s), flagged_ranges(&text, &s)] {
        let mut end = 0usize;
        for r in &ranges {
            assert!(r.start <= r.end && r.end <= text.len(), "range outside the text");
            assert!(text.is_char_boundary(r.start) && text.is_char_boundary(r.end));
            assert!(r.start >= end, "ranges overlap or are out of order");
            end = r.end;
        }
    }
    let out = withhold(&text, &s, Policy::Withhold);
    // What the scan did not reach is withheld, also on a clean page.
    let cut = s.truncated_from.is_some_and(|p| p < text.len());
    if cut {
        assert!(out.regions > 0, "the unscanned part was not withheld");
    }
    match s.verdict {
        Verdict::Hostile => assert!(out.regions > 0, "a hostile page was not withheld"),
        Verdict::Clean => assert_eq!(out.regions, usize::from(cut), "a clean page was changed"),
        Verdict::Suspicious => {}
    }
    if out.regions == 0 {
        assert_eq!(out.text, text);
    }
    if let Some(why) = sanitized_problem(&out.text) {
        // The input was sanitized. Cutting spans out of it must not undo that.
        panic!("withheld text has a {why}");
    }
    let flat = withhold(&text, &s, Policy::Flag);
    assert_eq!(flat.text, text);
});
