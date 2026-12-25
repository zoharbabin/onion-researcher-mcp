//! `secret_leak` excerpts (`core::hunt`, `core::hunt::scrub`, control HNT-01). The mode reads a
//! page before redaction, so the planted honeytoken is in memory, and an excerpt must never show
//! it. The input is a page, and the token is planted in it at a place the input picks, in a
//! form the input picks (plain, other case, with separators).
//!
//! The honeytoken is made of words and digits, so redaction does not mask it: only the scrubber
//! of `secret_leak` can hide it. A piece of the token can also be planted before or after it at a
//! chosen distance, so the edge of an excerpt can cut through that piece.
//!
//! Promises: no excerpt holds the token, in any case, with its separators removed. The first
//! piece of an excerpt does not start with the end of the token, and the last does not end with
//! the start of it, when that piece is 4 or more characters (the rule of `hunt::scrub`, here read
//! from its documentation). The person scrubber and the token scrubber find ranges that are
//! inside the text.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::hunt::scrub::{MARKER, MIN_FRAGMENT, Scrubber, TokenScrub};
use onion_researcher_core::hunt::{PageContext, Plan};
use onion_researcher_core::redact::Level;
use onion_researcher_fuzz::cursor::{Cursor, lossy};
use onion_researcher_fuzz::fixtures::{honeytoken, hunt_plan_secret};

thread_local! {
    static PLAN: Plan = hunt_plan_secret();
    static TOKEN: String = honeytoken();
}

fn squeeze(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The text as the scrubber reads it at an edge: any letter or digit of any script counts, so a
/// letter before a fragment means the fragment is not at the edge.
fn squeeze_edge(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

fn written(token: &str, form: u8) -> String {
    match form % 6 {
        0 => token.to_owned(),
        1 => token.to_ascii_lowercase(),
        2 => token.to_ascii_uppercase(),
        3 => token
            .chars()
            .enumerate()
            .map(|(i, c)| if i % 4 == 3 { format!("{c}-") } else { c.to_string() })
            .collect(),
        4 => token.chars().map(|c| format!("{c} ")).collect(),
        _ => format!("key={token}"),
    }
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let form = c.u8();
    let at = usize::from(c.u16());
    let level = if c.u8() & 1 == 0 { Level::Standard } else { Level::Strict };
    // A piece of the token, `piece` characters long, from its end (before the token) or its
    // start (after it), `gap` filler characters away from it.
    let piece = usize::from(c.u8());
    let gap = usize::from(c.u8());
    let page = lossy(c.rest());

    TOKEN.with(|token| {
        let mut cut = at.min(page.len());
        while !page.is_char_boundary(cut) {
            cut -= 1;
        }
        let want = squeeze(token);
        let k = piece % want.len();
        let filler = "x ".repeat(gap).chars().take(gap).collect::<String>();
        let (before, after) = if piece & 0x80 == 0 {
            (format!("{}{filler}", &want[want.len() - k..]), String::new())
        } else {
            (String::new(), format!("{filler}{}", &want[..k]))
        };
        let planted = format!(
            "{} {before} {} {after} {}",
            &page[..cut],
            written(token, form),
            &page[cut..]
        );

        let scrub = TokenScrub::new([token.as_str()]);
        for r in scrub.find(&planted) {
            assert!(r.end <= planted.len() && planted.is_char_boundary(r.start) && planted.is_char_boundary(r.end));
        }
        let people = Scrubber::new(["Jane Doe", "jane.doe@example.com"]);
        for r in people.find(&planted) {
            assert!(r.end <= planted.len() && planted.is_char_boundary(r.start) && planted.is_char_boundary(r.end));
        }

        PLAN.with(|plan| {
            let ctx = PageContext {
                level,
                ..PageContext::default()
            };
            let Ok(a) = plan.read(&planted, &ctx) else {
                return;
            };
            for m in &a.matches {
                let seen = squeeze_edge(&m.excerpt);
                assert!(!seen.contains(&want), "a secret excerpt shows the honeytoken: {:?}", m.excerpt);
                let pieces: Vec<&str> = m.excerpt.split(MARKER).collect();
                let first = squeeze_edge(pieces.first().copied().unwrap_or(""));
                let last = squeeze_edge(pieces.last().copied().unwrap_or(""));
                for from in 1..want.len() {
                    let tail = &want[from..];
                    assert!(
                        tail.len() < MIN_FRAGMENT || !first.starts_with(tail),
                        "an excerpt starts with the end of the token: {:?}",
                        m.excerpt
                    );
                }
                for upto in MIN_FRAGMENT..want.len() {
                    assert!(
                        !last.ends_with(&want[..upto]),
                        "an excerpt ends with the start of the token: {:?}",
                        m.excerpt
                    );
                }
            }
        });
    });
});
