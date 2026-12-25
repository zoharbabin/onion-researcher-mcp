#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Fixture and hostile-markup tests for `extract`. Fixtures are in `tests/fixtures/extract/`.

use onion_researcher_core::extract::{
    Charset, Extracted, MAX_DEPTH, MAX_LINK_TEXT_CHARS, MAX_LINKS, MAX_TITLE_CHARS, extract,
};

const HIDDEN: &[u8] = include_bytes!("../../../tests/fixtures/extract/hidden_text.html");
const ATTRS: &[u8] = include_bytes!("../../../tests/fixtures/extract/script_in_attributes.html");
const UNCLOSED: &[u8] = include_bytes!("../../../tests/fixtures/extract/unclosed_tags.html");
const COMMENTS: &[u8] = include_bytes!("../../../tests/fixtures/extract/nested_comments.html");
const ARTICLE: &[u8] = include_bytes!("../../../tests/fixtures/extract/article.html");
const ARTICLE_TEXT: &str = include_str!("../../../tests/fixtures/extract/article.expected.txt");

/// A published Tor Project address.
const ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

/// Every `KEEP-` marker named in the fixture appears. No `LEAK` appears.
fn assert_keep_and_no_leak(fixture: &[u8], e: &Extracted) {
    assert!(!e.text.contains("LEAK"), "leaked:\n{}", e.text);
    let src = String::from_utf8_lossy(fixture);
    let expected: Vec<&str> = src
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| w.starts_with("KEEP-"))
        .collect();
    assert!(!expected.is_empty());
    for k in expected {
        assert!(e.text.contains(k), "missing {k}:\n{}", e.text);
    }
    assert!(e.links.iter().all(|l| !l.text.contains("LEAK")));
    assert!(
        e.links
            .iter()
            .all(|l| l.target.as_deref().is_none_or(|t| !t.contains("LEAK")))
    );
}

#[test]
fn article_fixture_gives_exact_text_title_and_links() {
    let e = extract(ARTICLE, Some("utf-8"));
    assert_eq!(e.text, ARTICLE_TEXT.trim_end());
    assert_eq!(e.title.as_deref(), Some("Example Article Title"));
    assert_eq!(e.charset, Charset::Utf8);
    assert!(!e.truncated);
    let links: Vec<_> = e
        .links
        .iter()
        .map(|l| (l.text.as_str(), l.target.as_deref(), l.is_onion))
        .collect();
    let onion_target = format!("http://{ONION}/about");
    assert_eq!(
        links,
        vec![
            ("the onion page", Some(onion_target.as_str()), true),
            ("a local page", Some("/local/page"), false),
            ("a clearnet page", None, false),
        ]
    );
}

#[test]
fn hidden_text_fixture_leaks_nothing() {
    let e = extract(HIDDEN, None);
    assert_keep_and_no_leak(HIDDEN, &e);
    assert_eq!(e.title.as_deref(), Some("Hidden text fixture"));
    assert!(e.links.is_empty());
}

#[test]
fn attribute_fixture_leaks_nothing() {
    let e = extract(ATTRS, None);
    assert_keep_and_no_leak(ATTRS, &e);
    // The `javascript:` link is listed, with no target.
    assert_eq!(e.links.len(), 1);
    assert_eq!(e.links[0].target, None);
}

#[test]
fn unclosed_tags_fixture_keeps_visible_text_and_hides_the_tail() {
    let e = extract(UNCLOSED, None);
    assert_keep_and_no_leak(UNCLOSED, &e);
    assert!(!e.truncated);
    assert_eq!(e.links.len(), 1);
    assert!(e.links[0].is_onion);
    // Implied end tags keep lists and cells apart.
    assert!(e.text.contains("- KEEP-li-1\n- KEEP-li-2"), "{}", e.text);
    assert!(
        e.text.contains("KEEP-c1 | KEEP-c2\nKEEP-c3 | KEEP-c4"),
        "{}",
        e.text
    );
}

#[test]
fn nested_comment_fixture_leaks_nothing() {
    let e = extract(COMMENTS, None);
    assert_keep_and_no_leak(COMMENTS, &e);
    // Comments do not nest: text after the first `-->` is page text.
    assert!(
        e.text.contains("KEEP-after-first-close --> KEEP-trailing"),
        "{}",
        e.text
    );
}

#[test]
fn script_text_never_becomes_markup() {
    // A real parser reads this as one script. Reading it as markup would show LEAK.
    let e = extract(b"<script>var a = '</div><p>LEAK</p>';</script>KEEP", None);
    assert_eq!(e.text, "KEEP");
    let e = extract(b"<style>a</style><p>LEAK</p></style>KEEP", None);
    assert_eq!(e.text, "LEAK\n\nKEEP");
}

#[test]
fn invalid_utf8_nul_and_mixed_charsets() {
    // Invalid UTF-8 under a UTF-8 label: replacement characters, same visible text.
    let e = extract(b"<p>caf\xe9 \xff\xfe ok</p>", Some("utf-8"));
    assert_eq!(e.text, "caf\u{fffd} \u{fffd}\u{fffd} ok");
    // The same bytes under a Latin-1 label decode to real letters.
    let e = extract(b"<p>caf\xe9</p>", Some("ISO-8859-1"));
    assert_eq!(
        (e.text.as_str(), e.charset),
        ("caf\u{e9}", Charset::Windows1252)
    );
    // UTF-8 bytes under a Latin-1 label are wrong but safe.
    let e = extract("<p>caf\u{e9}</p>".as_bytes(), Some("latin1"));
    assert_eq!(e.text, "caf\u{c3}\u{a9}");
    // ASCII label: high bytes are replaced.
    let e = extract("<p>caf\u{e9}</p>".as_bytes(), Some("us-ascii"));
    assert_eq!(e.text, "caf\u{fffd}\u{fffd}");
    // Unknown label falls back to UTF-8.
    let e = extract("<p>caf\u{e9}</p>".as_bytes(), Some("x-unknown"));
    assert_eq!((e.text.as_str(), e.charset), ("caf\u{e9}", Charset::Utf8));
    // A meta charset in the page does not change the declared one.
    let e = extract(b"<meta charset=iso-8859-1><p>\xc3\xa9</p>", Some("utf-8"));
    assert_eq!(e.text, "\u{e9}");
    // Valid UTF-8 first, Latin-1 after.
    let e = extract(b"<p>\xe4\xb8\xad then \xe9</p>", Some("utf-8"));
    assert_eq!(e.text, "\u{4e2d} then \u{fffd}");
    // NUL bytes in text, tags, attributes and after `<`.
    let e = extract(
        b"<p>a\0b</p><di\0v hidden>x</di\0v><p tit\0le='z'>c</p><\0>d",
        None,
    );
    assert!(!e.text.contains('\0'), "{:?}", e.text);
    assert!(e.text.contains('a') && e.text.contains('c'));
    let e = extract(b"<a href=\"/x\0y\">t\0ext</a>", None);
    assert!(e.links.iter().all(|l| !l.text.contains('\0')));
}

#[test]
fn deep_nesting_is_cut_not_recursed() {
    for n in [MAX_DEPTH - 1, MAX_DEPTH, MAX_DEPTH + 1, 100_000] {
        let html = format!("{}x{}", "<div>".repeat(n), "</div>".repeat(n));
        let e = extract(html.as_bytes(), None);
        assert_eq!(e.truncated, n > MAX_DEPTH, "n={n}");
    }
    let html = format!("{}secret", "<span hidden>".repeat(100_000));
    let e = extract(html.as_bytes(), None);
    assert!(e.truncated);
    assert!(!e.text.contains("secret"));
    let html = format!("{}KEEP", "<b>".repeat(50));
    assert_eq!(extract(html.as_bytes(), None).text, "KEEP");
}

#[test]
fn unmatched_end_tags_do_not_stall() {
    let html = format!(
        "{}{}",
        "<div>".repeat(MAX_DEPTH - 1),
        "</x>".repeat(300_000)
    );
    let e = extract(html.as_bytes(), None);
    assert!(!e.truncated);
}

#[test]
fn giant_attributes_and_many_attributes() {
    // 3 MB attribute value.
    let big = "A".repeat(3_000_000);
    let html = format!("<div title=\"{big}\">KEEP</div><a href=\"/{big}\">l</a>");
    let e = extract(html.as_bytes(), None);
    assert_eq!(e.text, "KEEP\nl");
    assert_eq!(e.links.len(), 1);
    assert_eq!(e.links[0].target, None);

    // 600 000 distinct attributes (about 4 MB), with `hidden` last. A parser that
    // compares each attribute with all earlier ones needs minutes for this. It must still hide the element.
    let mut attrs = String::new();
    for i in 0..600_000 {
        attrs.push_str(&format!(" a{i}=1"));
    }
    let html = format!("<div{attrs} hidden>LEAK</div>KEEP");
    let e = extract(html.as_bytes(), None);
    assert_eq!(e.text, "KEEP");

    // `aria-hidden` with a giant value.
    let html = format!("<p aria-hidden=\"{big}\">LEAK</p>KEEP");
    assert_eq!(extract(html.as_bytes(), None).text, "KEEP");
}

#[test]
fn output_fields_stay_bounded() {
    let long = "w ".repeat(50_000);
    let html = format!("<title>{long}</title><a href='/x'>{long}</a>");
    let e = extract(html.as_bytes(), None);
    assert!(
        e.title
            .as_deref()
            .is_some_and(|t| t.chars().count() <= MAX_TITLE_CHARS)
    );
    assert!(e.links[0].text.chars().count() <= MAX_LINK_TEXT_CHARS);
    let html = "<a href='/x'>x</a>".repeat(MAX_LINKS + 100);
    let e = extract(html.as_bytes(), None);
    assert_eq!(e.links.len(), MAX_LINKS);
    assert!(e.truncated && e.links_capped);
}

#[test]
fn large_plain_body_is_handled() {
    let html = format!("<p>{}</p>", "word ".repeat(400_000));
    let e = extract(html.as_bytes(), None);
    assert_eq!(e.text.len(), 400_000 * 5 - 1);
}

// ---------------------------------------------------------------- never panics

/// xorshift64, seeded.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n.max(1)).unwrap()).unwrap()
    }
}

const FRAGMENTS: &[&str] = &[
    "<",
    ">",
    "</",
    "/>",
    "<!--",
    "-->",
    "<!",
    "<?",
    "<![CDATA[",
    "]]>",
    "<script>",
    "</script>",
    "<style>",
    "</style>",
    "<svg>",
    "</svg>",
    "<template>",
    "<noscript>",
    "<title>",
    "</title>",
    "<textarea>",
    "<plaintext>",
    "<a href='",
    "<a href=\"http://",
    ".onion/",
    "<div hidden>",
    "<p aria-hidden=true>",
    "</div>",
    "</p>",
    "<li>",
    "<td>",
    "<tr>",
    "<table>",
    "<h1>",
    "</h3>",
    "<br>",
    "<pre>",
    "<ul>",
    "<ol>",
    "&amp;",
    "&#",
    "&#x",
    "&#0;",
    "&#xD800;",
    "&bogus;",
    "'",
    "\"",
    "=",
    " ",
    "\n",
    "\0",
    "\u{fffd}",
    "\u{e9}",
    "\u{4e2d}",
    "\u{1f600}",
    "\u{feff}",
    "hidden",
    "href",
    "aria-hidden",
    "x",
    "word ",
    "\u{202e}",
];

fn mutate(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for _ in 0..=rng.below(6) {
        let len = v.len();
        match rng.below(6) {
            0 if len > 0 => {
                let i = rng.below(len);
                v[i] = u8::try_from(rng.below(256)).unwrap();
            }
            1 => {
                let at = rng.below(len + 1);
                let frag = FRAGMENTS[rng.below(FRAGMENTS.len())].as_bytes();
                v.splice(at..at, frag.iter().copied());
            }
            2 if len > 0 => {
                let a = rng.below(len);
                let b = (a + rng.below(64)).min(len);
                v.drain(a..b);
            }
            3 if len > 0 => {
                let a = rng.below(len);
                let b = (a + rng.below(256)).min(len);
                let dup: Vec<u8> = v[a..b].to_vec();
                v.splice(b..b, dup);
            }
            4 => {
                let keep = rng.below(len + 1);
                v.truncate(keep);
            }
            _ => v.push(u8::try_from(rng.below(256)).unwrap()),
        }
    }
    v
}

fn check_invariants(e: &Extracted) {
    assert!(!e.text.contains('\0'));
    assert!(e.links.len() <= MAX_LINKS);
    for l in &e.links {
        assert!(l.text.chars().count() <= MAX_LINK_TEXT_CHARS);
        assert!(!l.text.contains('\0'));
        // The hint and the target agree: an onion link always carries its target.
        assert!(!l.is_onion || l.target.is_some());
    }
    if let Some(t) = &e.title {
        assert!(t.chars().count() <= MAX_TITLE_CHARS);
    }
}

#[test]
fn never_panics_on_random_and_mutated_input() {
    let labels = [
        None,
        Some("utf-8"),
        Some("iso-8859-1"),
        Some("us-ascii"),
        Some("bogus"),
    ];
    let seeds: Vec<&[u8]> = vec![
        HIDDEN,
        ATTRS,
        UNCLOSED,
        COMMENTS,
        ARTICLE,
        b"",
        b"<",
        b"<a href='",
    ];
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let mut count = 0usize;

    // Mutated fixtures.
    for round in 0..4000 {
        let seed = seeds[round % seeds.len()];
        let input = mutate(&mut rng, seed);
        let e = extract(&input, labels[rng.below(labels.len())]);
        check_invariants(&e);
        count += 1;
    }
    // Fragment soup.
    for _ in 0..2000 {
        let mut input = Vec::new();
        for _ in 0..rng.below(120) {
            input.extend_from_slice(FRAGMENTS[rng.below(FRAGMENTS.len())].as_bytes());
        }
        let e = extract(&input, labels[rng.below(labels.len())]);
        check_invariants(&e);
        count += 1;
    }
    // Raw random bytes.
    for _ in 0..1000 {
        let n = rng.below(600);
        let input: Vec<u8> = (0..n)
            .map(|_| u8::try_from(rng.below(256)).unwrap())
            .collect();
        let e = extract(&input, labels[rng.below(labels.len())]);
        check_invariants(&e);
        count += 1;
    }
    assert_eq!(count, 7000);
}

#[test]
fn known_false_hidden_content_would_be_caught_by_the_leak_check() {
    // Guard for the guard: the fixture check must fail on text that leaks.
    let leaky = Extracted {
        title: None,
        text: "KEEP-visible-1 LEAK-hidden-attr".to_owned(),
        links: Vec::new(),
        refs: Vec::new(),
        base: None,
        charset: Charset::Utf8,
        truncated: false,
        links_capped: false,
    };
    let result = std::panic::catch_unwind(|| assert_keep_and_no_leak(HIDDEN, &leaky));
    assert!(result.is_err());
}

// ------------------------------------------------------------------ UTF-16 and NUL bytes

/// Every kind of unrendered content, plus non-ASCII text and a character outside the BMP.
const UNRENDERED: &str = "<html><head><title>Page T\u{e9}</title><style>p{}STYLE-LEAK</style></head>\
<body><p>Shown one.</p><div hidden>HIDDEN-LEAK<span>deep</span></div><p aria-hidden=true>ARIA-LEAK</p>\
<script>SCRIPT-LEAK()</script><template>TEMPLATE-LEAK</template><noscript>NOSCRIPT-LEAK</noscript>\
<svg><text>SVG-LEAK</text></svg><!-- COMMENT-LEAK --><iframe>IFRAME-LEAK</iframe>\
<a href='/x'>Link</a> Shown two. caf\u{e9} \u{1f600}</body></html>";

fn utf16(text: &str, little: bool, bom: bool) -> Vec<u8> {
    let mut units: Vec<u16> = Vec::new();
    if bom {
        units.push(0xfeff);
    }
    units.extend(text.encode_utf16());
    units
        .iter()
        .flat_map(|u| {
            if little {
                u.to_le_bytes()
            } else {
                u.to_be_bytes()
            }
        })
        .collect()
}

/// What extraction shows, without the charset field (it differs by design).
fn shown(e: &Extracted) -> String {
    format!("{:?}|{:?}|{:?}|{}", e.text, e.title, e.links, e.truncated)
}

#[test]
fn utf16_pages_extract_like_utf8_pages() {
    let want = extract(UNRENDERED.as_bytes(), None);
    assert!(!want.text.contains("LEAK"), "{}", want.text);
    assert_eq!(
        want.text,
        "Shown one.\n\nLink Shown two. caf\u{e9} \u{1f600}"
    );
    assert_eq!(want.title.as_deref(), Some("Page T\u{e9}"));
    let mut cases = 0;
    for little in [true, false] {
        let own = if little { "utf-16le" } else { "utf-16be" };
        // Labels that fit, labels that lie, and none.
        for label in [
            None,
            Some("utf-16"),
            Some(own),
            Some("utf-8"),
            Some("latin1"),
        ] {
            if label == Some("utf-16") && !little {
                continue; // `utf-16` means little endian when no BOM says otherwise.
            }
            for bom in [true, false] {
                let body = utf16(UNRENDERED, little, bom);
                let got = extract(&body, label);
                let name = format!("little {little} bom {bom} label {label:?}");
                assert_eq!(shown(&got), shown(&want), "{name}");
                let cs = if little {
                    Charset::Utf16Le
                } else {
                    Charset::Utf16Be
                };
                assert_eq!(got.charset, cs, "{name}");
                cases += 1;
            }
        }
    }
    // A BOM also overrides a label for the other endianness.
    let got = extract(&utf16(UNRENDERED, false, true), Some("utf-16le"));
    assert_eq!(shown(&got), shown(&want));
    assert!(cases >= 16);
}

#[test]
fn utf16_decode_edges() {
    use onion_researcher_core::extract::decode;
    // Unpaired surrogate and an odd trailing byte.
    let bytes = [0x41, 0x00, 0x00, 0xd8, 0x42, 0x00, 0x43];
    assert_eq!(
        decode(&bytes, Some("utf-16le")),
        ("A\u{fffd}B\u{fffd}".to_owned(), Charset::Utf16Le)
    );
    // The BOM is not part of the text.
    assert_eq!(
        decode(&[0xff, 0xfe, 0x41, 0x00], None),
        ("A".to_owned(), Charset::Utf16Le)
    );
    assert_eq!(
        decode(&[0xfe, 0xff, 0x00, 0x41], Some("utf-8")),
        ("A".to_owned(), Charset::Utf16Be)
    );
    // No NUL byte in the body: only the BOM says it is UTF-16.
    for little in [true, false] {
        let cs = if little {
            Charset::Utf16Le
        } else {
            Charset::Utf16Be
        };
        assert_eq!(
            decode(&utf16("\u{65e5}\u{672c}\u{8a9e}", little, true), None),
            ("\u{65e5}\u{672c}\u{8a9e}".to_owned(), cs)
        );
    }
    // Plain text with a few NULs is not UTF-16. The NULs stay in the string, as before.
    let mut few = b"hello world, this is plain text".to_vec();
    few.push(0);
    assert_eq!(decode(&few, None).1, Charset::Utf8);
}

#[test]
fn nul_heavy_bytes_without_a_utf16_pattern_cannot_split_tags() {
    // One or two NULs after every byte: more than a tenth NUL, on both byte parities.
    let page =
        "<p>shown</p><div hidden>HIDDEN-LEAK</div><script>SCRIPT-LEAK()</script><p>also shown</p>";
    let mut body = Vec::new();
    for (i, b) in page.bytes().enumerate() {
        body.push(b);
        body.push(0);
        if i % 3 == 0 {
            body.push(0);
        }
    }
    for label in [None, Some("utf-8"), Some("latin1"), Some("us-ascii")] {
        let e = extract(&body, label);
        assert_eq!(e.text, "shown\n\nalso shown", "label {label:?}");
        assert_ne!(e.charset, Charset::Utf16Le);
        assert_ne!(e.charset, Charset::Utf16Be);
    }
}
