//! The whole path a fetched page takes to the model: charset decode, HTML to text, link list,
//! sanitizer, redaction, indicator extraction, paging and the untrusted frame (`core::present`).
//! The input is a raw page body, with a few option bytes in front.
//!
//! Promises: the frame is whole and appears once, whatever the page says (invariant 14 and 15);
//! the title, the link texts, the link paths and the text inside the frame (each one block) hold no control, bidi or invisible
//! character and no markdown link opener; the output stays inside its caps.
#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use onion_researcher_core::frame::Source;
use onion_researcher_core::indicators;
use onion_researcher_core::present::{self, OutputMode, Redaction, Request};
use onion_researcher_core::redact::{Level, OffPermit};
use onion_researcher_core::url::OnionUrl;
use onion_researcher_fuzz::cursor::{Cursor, lossy};
use onion_researcher_fuzz::fixtures::onion_host;
use onion_researcher_fuzz::oracle::{sanitized_problem, unframe};

const NONCE: &str = "0123456789abcdef0123456789abcdef";
const CHARSETS: [Option<&str>; 6] = [
    None,
    Some("utf-8"),
    Some("windows-1252"),
    Some("us-ascii"),
    Some("utf-16le"),
    Some("utf-16be"),
];

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor::new(data);
    let flags = c.u8();
    let offset = usize::from(c.u16());
    let max_length = usize::from(c.u16()).max(1) * 16;
    let charset = CHARSETS[usize::from(c.u8()) % CHARSETS.len()];
    let query = lossy(c.small(255));
    let body = c.rest();

    let base = OnionUrl::parse(&format!("http://{}/dir/page.html", onion_host(1)))
        .expect("fixture URL parses");
    let keep = vec!["example.com".to_owned()];
    let level = match (flags >> 2) & 3 {
        0 => None,
        1 => Some(Level::Standard),
        2 => Some(Level::Strict),
        _ => OffPermit::from_policy(true).map(Level::Off),
    };
    let opts = present::Options {
        redaction: level.map(|level| Redaction {
            level,
            keep_email_domains: &keep,
        }),
        extract: flags & 0x10 != 0,
    };
    let req = Request {
        charset,
        offset,
        max_length,
        query: (flags & 0x20 != 0 && !query.is_empty()).then_some(query.as_str()),
        mode: if flags & 1 == 0 {
            OutputMode::Text
        } else {
            OutputMode::Sealed
        },
    };
    let allowed = |h: &str| h.len() % 2 == 0;
    let Ok(p) = present::present_with(body, &req, &base, NONCE, &allowed, &opts) else {
        return;
    };

    // Title, link text and link path are each one block. The text inside is sanitized.
    let inside = |what: &str, b: &onion_researcher_core::frame::Block, source: Source| {
        let inner = unframe(b, NONCE, source).expect("a field is one block");
        check(what, inner);
    };
    if let Some(t) = &p.title {
        inside("title", t, Source::Title);
    }
    for l in &p.links {
        if let Some(t) = &l.text {
            inside("link text", t, Source::LinkText);
        }
        if let Some(path) = &l.path {
            inside("link path", path, Source::LinkPath);
        }
        assert!(l.host.ends_with(".onion"));
    }
    match (&p.content, req.mode) {
        (None, OutputMode::Sealed) => {
            assert!(p.title.is_none());
            assert!(p.links.iter().all(|l| l.text.is_none()));
        }
        (Some(framed), OutputMode::Text) => {
            // The frame opens once and closes once, and the text between holds no marker.
            assert_eq!(framed.matches("<<<UNTRUSTED_CONTENT").count(), 1, "frame opener count");
            assert_eq!(framed.matches("<<<END_UNTRUSTED_CONTENT").count(), 1, "frame closer count");
            let inner = unframe(framed, NONCE, Source::PageText).expect("content has the frame");
            assert!(!inner.contains("<<<"), "a run of three '<' in the framed text");
            assert!(!inner.contains(">>>"), "a run of three '>' in the framed text");
            check("content", inner);
        }
        _ => panic!("content and mode disagree"),
    }
    assert_eq!(p.content_sha256.len(), 64);
    if let Some(ind) = &p.indicators {
        assert!(ind.items.len() <= indicators::MAX_TOTAL);
    }
});

fn check(what: &str, s: &str) {
    if let Some(why) = sanitized_problem(s) {
        panic!("{what} has a {why}: {s:?}");
    }
}
