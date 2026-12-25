//! `payment_fraud` excerpts (`core::hunt`, controls HNT-02). The mode reads a page before
//! redaction, so a card number is in memory, and the one way out is the excerpt with its seal.
//! The input is a page. A card number with the owned prefix is planted in it, at a place the
//! input picks, written in one of the forms a page uses.
//!
//! Promise: an excerpt holds no digit of any script, except the owned prefix in front of the card
//! marker and a bare prefix after the word `bin`.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::hunt::{PageContext, Plan};
use onion_researcher_core::redact::Level;
use onion_researcher_fuzz::cursor::{Cursor, lossy};
use onion_researcher_fuzz::fixtures::{CARD_PREFIX, hunt_plan_payment};

const CARD: &str = "4111111111111111";

thread_local! {
    static PLAN: Plan = hunt_plan_payment();
}

/// The card written the way a page may: plain, grouped, with separators, as entities, wide digits.
fn written(form: u8) -> String {
    let groups = |sep: &str| {
        CARD.as_bytes()
            .chunks(4)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join(sep)
    };
    match form % 9 {
        0 => CARD.to_owned(),
        1 => groups(" "),
        2 => groups("-"),
        3 => groups("\n"),
        4 => groups("/"),
        5 => CARD.chars().map(|c| format!("&#{};", u32::from(c))).collect(),
        6 => CARD
            .chars()
            .filter_map(|c| char::from_u32(0xFF10 + c.to_digit(10)?))
            .collect(),
        7 => groups("\u{a0}"),
        _ => format!("BIN: {CARD_PREFIX}"),
    }
}

/// A digit that the excerpt shows and the seal rule does not allow.
fn leaked_digit(excerpt: &str) -> Option<char> {
    let kept = format!("{CARD_PREFIX}[card masked]");
    let rest = excerpt.replace(&kept, "\u{1}");
    // A bare owned prefix after the word `bin` is kept as well.
    let lower = rest.to_ascii_lowercase();
    let mut out = String::new();
    let mut at = 0;
    while let Some(i) = lower[at..].find(CARD_PREFIX) {
        let start = at + i;
        let before_from = (start.saturating_sub(12)..start)
            .find(|j| rest.is_char_boundary(*j))
            .unwrap_or(start);
        let before = &lower[before_from..start];
        out.push_str(&rest[at..start]);
        if before.contains("bin") {
            out.push('\u{1}');
        } else {
            out.push_str(CARD_PREFIX);
        }
        at = start + CARD_PREFIX.len();
    }
    out.push_str(&rest[at..]);
    out.chars().find(|c| c.is_numeric())
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let form = c.u8();
    let at = usize::from(c.u16());
    let level = if c.u8() & 1 == 0 {
        Level::Standard
    } else {
        Level::Strict
    };
    let page = lossy(c.rest());

    // Plant the card at a character boundary, with a space on each side.
    let mut cut = at.min(page.len());
    while !page.is_char_boundary(cut) {
        cut -= 1;
    }
    let planted = format!("{} {} {}", &page[..cut], written(form), &page[cut..]);

    PLAN.with(|plan| {
        let ctx = PageContext {
            level,
            ..PageContext::default()
        };
        let Ok(a) = plan.read(&planted, &ctx) else {
            return;
        };
        for m in &a.matches {
            if m.excerpt_withheld {
                continue;
            }
            if let Some(d) = leaked_digit(&m.excerpt) {
                panic!("payment excerpt shows a digit {d:?}: {:?}", m.excerpt);
            }
        }
    });
});
