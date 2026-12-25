//! Redaction of secrets, cards, IDs, phones, addresses, emails and special-category sentences
//! (`core::redact`, plan 15). The input is a page. A key shaped value and a card number that
//! passes the Luhn check are planted in it at a place the input picks. The card has a line of its
//! own. The key has one, or it is put straight into the page, glued to a letter, a digit, `_` or
//! a hash prefix before it and to a letter, a digit or `_` after it.
//!
//! Promises: at both levels the planted key and card do not appear in the output; the same input
//! gives the same output; `Off` changes nothing; and the output is not much longer than the input.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::redact::{Level, OffPermit, redact};
use onion_researcher_core::sanitize::sanitize_without_blobs;
use onion_researcher_fuzz::cursor::{Cursor, lossy};
use onion_researcher_fuzz::fixtures::{aws_like_key, card_number};

/// What the planted key follows and is followed by. The empty string glues it to the page.
const BEFORE: [&str; 7] = ["\n", "", "x", "7", "_", "$5$", "eyJabc"];
const AFTER: [&str; 5] = ["\n", "", "x", "7", "_"];

thread_local! {
    static KEY: String = aws_like_key();
    static CARD: String = card_number();
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let at = usize::from(c.u16());
    let plant = c.u8() & 1 == 0;
    let glue = c.u8();
    let raw = lossy(c.rest());
    let page = sanitize_without_blobs(&raw).text;
    let mut cut = at.min(page.len());
    while !page.is_char_boundary(cut) {
        cut -= 1;
    }
    let keep = ["corp.example"];

    KEY.with(|key| {
        CARD.with(|card| {
            // Planted: the secret must be hidden whatever the page around it says.
            let text = if plant {
                let before = BEFORE[usize::from(glue >> 4) % BEFORE.len()];
                let after = AFTER[usize::from(glue & 15) % AFTER.len()];
                format!("{}{before}{key}{after}\n{card}\n{}", &page[..cut], &page[cut..])
            } else {
                page.clone()
            };
            let std = redact(&text, Level::Standard, &keep);
            assert_eq!(std, redact(&text, Level::Standard, &keep), "redaction is not deterministic");
            let strict = redact(&text, Level::Strict, &keep);
            assert_eq!(strict, redact(&text, Level::Strict, &keep), "strict redaction is not deterministic");
            if plant {
                // The page may hold the same text itself (the fuzzer copies a constant it compares
                // against), and it may stay there, for example the card inside a longer token. Only a
                // copy more than the page had can be the planted one.
                for (name, out) in [("standard", &std), ("strict", &strict)] {
                    for (what, secret) in [("key", key.as_str()), ("card", card.as_str())] {
                        assert!(
                            out.text.matches(secret).count() <= page.matches(secret).count(),
                            "the planted {what} is shown at level {name}"
                        );
                    }
                }
            }
            let off = redact(&text, Level::Off(OffPermit::from_policy(true).expect("permit")), &keep);
            assert_eq!(off.text, text);
            assert!(off.report.off);
            // Redaction replaces a hit by a short mark. It must not blow the text up.
            assert!(std.text.len() <= text.len() * 4 + 256, "redacted text grew too much");
        })
    });
});
