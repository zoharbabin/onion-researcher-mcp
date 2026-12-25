#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A small page must not grow into a huge text or a huge allocation on its way through
//! `extract` and `present`. To measure the peak memory of a test by hand, run it with
//! `/usr/bin/time -l <test binary> <name> --exact`.

use onion_researcher_core::extract::{self, extract};
use onion_researcher_core::frame;
use onion_researcher_core::present::{OutputMode, Request, present};
use onion_researcher_core::sanitize::sanitize;
use onion_researcher_core::url::OnionUrl;

const NONCE: &str = "5f1c9e0a7b2d4c3e8f6a1b0d9c8e7f6a";
const MB: usize = 1024 * 1024;

/// 127 nested lists, then list items until the page is `total` bytes. Each item is 5 bytes
/// and sits at depth 127. An unbounded indent writes about 250 bytes of spaces per item.
fn nested_lists(total: usize) -> Vec<u8> {
    let mut html = "<ul><li>".repeat(127);
    while html.len() < total {
        html.push_str("<li>x");
    }
    html.into_bytes()
}

fn base() -> OnionUrl {
    OnionUrl::parse("http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/")
        .unwrap()
}

fn assert_extract_is_bounded(total: usize) {
    let body = nested_lists(total);
    let e = extract(&body, None);
    eprintln!(
        "extract: {} bytes in, {} bytes of text out",
        body.len(),
        e.text.len()
    );
    assert!(e.text.len() <= extract::MAX_TEXT_BYTES, "{}", e.text.len());
    assert!(e.truncated, "a cut text must say so");
    // The cut text is still a list: the first items are there.
    assert!(e.text.starts_with("- "), "{:?}", &e.text[..20]);
}

fn assert_present_is_bounded(total: usize) {
    let body = nested_lists(total);
    let req = Request {
        charset: None,
        offset: 0,
        max_length: 100_000,
        query: None,
        mode: OutputMode::Text,
    };
    let p = present(&body, &req, &base(), NONCE, &|_| false).unwrap();
    eprintln!(
        "present: {} bytes in, {} bytes of sanitized text",
        body.len(),
        p.total_length
    );
    assert!(p.total_length <= extract::MAX_TEXT_BYTES);
    assert!(p.truncated);
    assert!(frame::is_valid_nonce(NONCE));
}

#[test]
fn nested_lists_2mb_extract_is_bounded() {
    assert_extract_is_bounded(2 * MB);
}

#[test]
fn nested_lists_5mb_extract_is_bounded() {
    assert_extract_is_bounded(5 * MB);
}

#[test]
fn nested_lists_2mb_present_is_bounded() {
    assert_present_is_bounded(2 * MB);
}

#[test]
fn nested_lists_5mb_present_is_bounded() {
    assert_present_is_bounded(5 * MB);
}

#[test]
fn indent_depth_is_capped() {
    // 20 nested lists, an item with text at each level.
    let html = "<ul><li>x".repeat(20);
    let e = extract(html.as_bytes(), None);
    let lines: Vec<&str> = e.text.lines().collect();
    assert_eq!(lines.len(), 20);
    for (level, line) in lines.iter().enumerate() {
        let indent = level.min(extract::MAX_LIST_INDENT);
        assert_eq!(
            *line,
            format!("{}- x", "  ".repeat(indent)),
            "level {level}"
        );
    }
}

#[test]
fn small_inputs_are_not_cut() {
    // The multiple of the input leaves room for the markers that markup adds.
    let html = format!("<ol><li>x{}", "<li>y".repeat(1000));
    let e = extract(html.as_bytes(), None);
    assert!(!e.truncated);
    assert_eq!(e.text.lines().count(), 1001);
}

fn sha(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, b) in data.iter().enumerate() {
        out[i % 32] = out[i % 32].wrapping_mul(31).wrapping_add(*b);
    }
    out
}

/// Every stage has work to do, so every stage copies. The output is about the input size.
#[test]
fn sanitize_of_5mb_mixed_text_stays_small() {
    let unit = "Prose with [a link](http://example.com/a) and https://example.org/x.html, \
                <b>bold</b> text, 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
                and \u{200b}hidden\u{e000} marks.\n";
    let mut text = String::new();
    while text.len() < 5 * MB {
        text.push_str(unit);
    }
    let out = sanitize(&text, sha);
    eprintln!(
        "sanitize: {} bytes in, {} bytes out",
        text.len(),
        out.text.len()
    );
    assert!(!out.report.limit_hit);
    assert!(out.text.len() < text.len());
    assert!(out.report.blobs_replaced > 0 && out.report.invisible_chars > 0);
}
