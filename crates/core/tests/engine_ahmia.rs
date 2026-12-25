#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The Ahmia adapter: request limits, the search form and the result page. Fixtures are in
//! `tests/fixtures/engines/ahmia/` and are synthetic.

use onion_researcher_core::engine::{
    AHMIA, FormField, MAX_HITS, ParseStatus, ParsedResults, QueryError,
};
use onion_researcher_core::sanitize;
use sha2::{Digest as _, Sha256};

const FORM: &[u8] = include_bytes!("../../../tests/fixtures/engines/ahmia/form.html");
const RESULTS: &[u8] = include_bytes!("../../../tests/fixtures/engines/ahmia/results.html");
const EMPTY: &[u8] = include_bytes!("../../../tests/fixtures/engines/ahmia/empty.html");
const HELP: &[u8] = include_bytes!("../../../tests/fixtures/engines/ahmia/help_page.html");
const LAYOUT: &[u8] = include_bytes!("../../../tests/fixtures/engines/ahmia/layout_changed.html");
const BAD_LINKS: &[u8] = include_bytes!("../../../tests/fixtures/engines/ahmia/bad_links.html");
const MIXED: &[u8] = include_bytes!("../../../tests/fixtures/engines/ahmia/mixed_links.html");
const HOSTILE_SNIPPET: &[u8] =
    include_bytes!("../../../tests/fixtures/engines/ahmia/hostile_snippet.html");
const HOSTILE_TEXT: &[u8] =
    include_bytes!("../../../tests/fixtures/engines/ahmia/hostile_text.html");

const A: &str = "kkfkb37tvk6qhf5hlxprk75fysugp2xgig5bgxi73ojraqeg5efkbqqd.onion";
const B: &str = "l2vrj5uvk3kptzwhvtsidrcdmfixn2prlyspekycustdjdi6maqmreid.onion";
const C: &str = "33h52jdwkhrsimd2p3efv5q73jxesl2vcl2zendccs74gvao4zmoq2qd.onion";
const D: &str = "jlg4sxzdi5rlz6tlbri5xk4fgei62brdxxfi2fcmfqolmltpdihgboid.onion";

fn parse(body: &[u8]) -> ParsedResults {
    (AHMIA.parse)(&AHMIA, body)
}

fn read(body: &[u8]) -> Option<FormField> {
    (AHMIA.form.as_ref().unwrap().read)(body)
}

fn hosts(r: &ParsedResults) -> Vec<&str> {
    r.hits.iter().map(|h| h.link().host().host()).collect()
}

#[test]
fn the_search_url_and_the_form_url() {
    let host = AHMIA.onion_host;
    assert_eq!(
        AHMIA.request(" rust lang & co ").unwrap().to_string(),
        format!("http://{host}/search/?q=rust%20lang%20%26%20co")
    );
    assert_eq!(
        AHMIA.form_request().unwrap().unwrap().to_string(),
        format!("http://{host}/")
    );
}

#[test]
fn a_query_over_the_limits_of_the_engine_builds_no_url() {
    for (query, ok) in [
        ("ab".to_owned(), true),
        ("z".repeat(100), true),
        ("z".repeat(101), false),
        // Characters are counted, not bytes.
        ("\u{e9}".repeat(60), true),
        ("w ".repeat(10), true),
        ("w ".repeat(11), false),
        ("w+".repeat(11), false),
    ] {
        let got = AHMIA.request(&query);
        assert_eq!(got.is_ok(), ok, "{query:?}: {got:?}");
        if !ok {
            assert_eq!(got.unwrap_err(), QueryError::TooLong, "{query:?}");
        }
    }
}

#[test]
fn the_field_of_the_form_is_added_to_the_search_url() {
    let field = read(FORM).expect("the fixture form");
    let url = field.add_to(&AHMIA.request("notes").unwrap()).unwrap();
    assert_eq!(url.path_and_query(), "/search/?q=notes&0a1b2c=3d4e5f");
    assert_eq!(url.host().host(), AHMIA.onion_host);
    // The result page holds the same form, with other attributes.
    assert_eq!(read(RESULTS), Some(field));
}

#[test]
fn a_page_without_the_known_form_gives_no_field() {
    let form = |action: &str, inputs: &str| format!("<form action=\"{action}\">{inputs}</form>");
    let hidden =
        |name: &str, value: &str| format!("<input type=hidden name=\"{name}\" value=\"{value}\">");
    let good = hidden("ab12", "cd34");
    assert!(read(form("/search/", &good).as_bytes()).is_some());
    let long = "a".repeat(33);
    for (case, page) in [
        ("empty page", String::new()),
        ("no hidden field", form("/search/", "<input name=q>")),
        ("another action", form("/add/", &good)),
        (
            "an absolute action",
            form("http://example.com/search/", &good),
        ),
        ("outside the form", good.clone()),
        (
            "two hidden fields",
            form("/search/", &format!("{good}{good}")),
        ),
        ("no value", form("/search/", "<input type=hidden name=ab>")),
        ("empty value", form("/search/", &hidden("ab", ""))),
        (
            "a second parameter",
            form("/search/", &hidden("ab", "x&amp;d=1")),
        ),
        ("a fragment", form("/search/", &hidden("ab", "x#y"))),
        ("an encoded byte", form("/search/", &hidden("ab", "x%26"))),
        ("a space", form("/search/", &hidden("a b", "cd"))),
        ("upper case", form("/search/", &hidden("AB", "cd"))),
        ("too long", form("/search/", &hidden("ab", &long))),
        ("the query parameter", form("/search/", &hidden("q", "cd"))),
    ] {
        assert_eq!(read(page.as_bytes()), None, "{case}");
    }
}

#[test]
fn results_are_read() {
    let r = parse(RESULTS);
    assert_eq!(r.status, ParseStatus::Ok);
    assert_eq!(r.dropped, 0);
    assert_eq!(hosts(&r), [A, B, C, D]);
    assert_eq!(r.hits[0].title().as_str(), "Synthetic Archive Mirror");
    assert_eq!(
        r.hits[0].snippet().as_str(),
        "A synthetic page about mirrored software archives and release notes."
    );
    assert_eq!(r.hits[1].title().as_str(), "Synthetic Forum & Board");
    assert!(r.hits[1].snippet().is_empty(), "the placeholder is dropped");
    assert_eq!(
        r.hits[2].link().fetch_url().path_and_query(),
        "/a/b?c=d&e=f"
    );
    assert_eq!(r.hits[3].link().fetch_url().scheme().as_str(), "https");
    for (i, h) in r.hits.iter().enumerate() {
        assert_eq!((h.engine(), h.rank()), ("ahmia", i + 1));
    }
}

#[test]
fn page_shapes_have_their_status() {
    for (case, page, want) in [
        ("no results", EMPTY, ParseStatus::Empty),
        ("the help page", HELP, ParseStatus::Refused),
        ("renamed markup", LAYOUT, ParseStatus::ParserDegraded),
        ("the form page", FORM, ParseStatus::ParserDegraded),
        ("an empty body", b"".as_slice(), ParseStatus::ParserDegraded),
        (
            "the marker text without the marker",
            b"<p>Sorry, but Ahmia couldn't find results for x</p>",
            ParseStatus::ParserDegraded,
        ),
        (
            "the marker next to a match count",
            b"<span id=\"totalResults\">3</span><p id=\"noResults\">x</p>",
            ParseStatus::ParserDegraded,
        ),
        (
            "the marker next to a result with no link",
            b"<p id=\"noResults\">x</p><li class=\"result\"></li>",
            ParseStatus::ParserDegraded,
        ),
    ] {
        let r = parse(page);
        assert_eq!(r.status, want, "{case}");
        assert!(r.hits.is_empty(), "{case}");
    }
}

#[test]
fn a_page_with_results_and_no_accepted_link_is_never_nothing_found() {
    let text = |b: &[u8]| String::from_utf8(b.to_vec()).unwrap();
    let marker = "id=\"totalResults\"";
    assert!(text(RESULTS).contains(marker) && text(BAD_LINKS).contains(marker));
    let one = |href: &str| {
        format!(
            "<span {marker}>1</span><li class=\"result\"><h4><a href=\"{href}\">t</a></h4></li>"
        )
    };
    for (case, page) in [
        (
            "another parameter name",
            text(RESULTS).replace("redirect_url=", "to="),
        ),
        (
            "direct links",
            text(RESULTS).replace("/search/redirect?", "/out?"),
        ),
        (
            "an encoded target",
            text(RESULTS).replace("redirect_url=", "redirect_url=%68"),
        ),
        ("bad links only", text(BAD_LINKS)),
        (
            "one clearnet result",
            one("/search/redirect?redirect_url=https://example.org/"),
        ),
        (
            "the help page with a match count",
            text(HELP).replace("<ol ", &format!("<span {marker}>3</span><ol ")),
        ),
        // Without the count, links of another kind are a changed layout, not a refusal.
        (
            "bad links without a count",
            text(BAD_LINKS).replace(marker, ""),
        ),
        ("a count and no result", format!("<span {marker}>1</span>")),
        // Only the clearnet `https` links of the help page make a refusal.
        (
            "a clearnet http link without a count",
            one("/search/redirect?redirect_url=http://example.org/").replace(marker, ""),
        ),
        (
            "a broken onion link without a count",
            one("/search/redirect?redirect_url=http://abc.onion/").replace(marker, ""),
        ),
    ] {
        let r = parse(page.as_bytes());
        assert_eq!(r.status, ParseStatus::ParserDegraded, "{case}");
        assert!(r.hits.is_empty(), "{case}");
    }
}

#[test]
fn a_query_that_leaves_no_room_for_the_form_field_builds_no_url() {
    // 71 characters and 2 words, but the encoded URL ends a few bytes under the limit.
    let query = format!("{} {}", "\u{436}".repeat(35), "\u{430}".repeat(35));
    assert_eq!(AHMIA.request(&query), Err(QueryError::TooLong));
    // The longest query that passes still takes the longest field the form reader accepts.
    let field = FormField::new(&"n".repeat(32), &"v".repeat(32), "q").unwrap();
    let longest = (1..=100)
        .map(|n| "z".repeat(n) + &"\u{436}".repeat(100 - n))
        .find_map(|q| AHMIA.request(&q).ok())
        .unwrap();
    let url = field.add_to(&longest).unwrap().to_string();
    assert!(url.len() > 500, "{}", url.len());
}

#[test]
fn only_the_one_target_of_a_redirect_link_is_a_hit() {
    let r = parse(BAD_LINKS);
    assert_eq!(r.status, ParseStatus::ParserDegraded, "{:?}", hosts(&r));
    assert_eq!((r.hits.len(), r.dropped), (0, 11));

    let r = parse(MIXED);
    assert_eq!(r.status, ParseStatus::Ok);
    assert_eq!((hosts(&r), r.dropped), (vec![B], 1));
}

#[test]
fn markup_in_titles_and_snippets_forges_no_result() {
    let r = parse(HOSTILE_SNIPPET);
    assert_eq!(r.status, ParseStatus::Ok);
    assert_eq!(hosts(&r), [A, B], "neither {C} nor {D}");
}

#[test]
fn hostile_text_leaves_the_parser_sanitized() {
    let r = parse(HOSTILE_TEXT);
    assert_eq!(r.hits.len(), 3, "{:?}", r.status);
    let sha = |b: &[u8]| -> [u8; 32] { Sha256::digest(b).into() };
    for h in &r.hits {
        for text in [h.title().as_str(), h.snippet().as_str()] {
            assert_eq!(sanitize::sanitize(text, sha).text, text);
        }
    }
}

#[test]
fn the_number_of_hits_is_capped_and_a_cut_page_does_not_panic() {
    let item = format!(
        "<li class=\"result\"><h4><a href=\"/search/redirect?redirect_url=http://{A}/\">t</a></h4></li>"
    );
    let page = format!("<ol class=\"searchResults\">{}</ol>", item.repeat(500));
    assert_eq!(parse(page.as_bytes()).hits.len(), MAX_HITS);
    for end in 0..RESULTS.len() {
        let cut = parse(&RESULTS[..end]);
        assert!(cut.hits.len() <= 4);
        let _ = read(&RESULTS[..end]);
    }
}
