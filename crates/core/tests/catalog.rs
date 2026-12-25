#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Fixture and hostile-input tests for `catalog`. Fixtures are in `tests/fixtures/catalog/` and
//! are synthetic: see the README there. Time bounds are for a debug build.

use std::time::{Duration, Instant};

use onion_researcher_core::audit::Digest;
use onion_researcher_core::catalog::{
    Catalog, Format, ImportError, ImportRequest, MAX_ENTRIES, MAX_INPUT_BYTES, StatusHint, import,
};
use sha3::{Digest as _, Sha3_256};

const MARKDOWN: &[u8] = include_bytes!("../../../tests/fixtures/catalog/markdown_table.md");
const CSV: &[u8] = include_bytes!("../../../tests/fixtures/catalog/master.csv");
const LIST: &[u8] = include_bytes!("../../../tests/fixtures/catalog/address_list.txt");
const HTML: &[u8] = include_bytes!("../../../tests/fixtures/catalog/torproject_list.html");

/// A published Tor Project address.
const TOR_PROJECT: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
const MB: usize = 1024 * 1024;
/// Debug-build bound for one hostile input. It catches a hang. Growth is checked by ratios,
/// which do not depend on the speed of the machine. The slowest input takes about 3 s on a fast
/// machine and shared CI runners can be 7 times slower.
const BOUND: Duration = Duration::from_secs(60);
/// The same for a full catalog. Importing [`MAX_ENTRIES`] rows is slow work on a busy machine, so
/// this is far above it, and the ratio is what catches superlinear time.
const FULL_BOUND: Duration = Duration::from_secs(120);

fn encode_label(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    out
}

/// The address a fixture uses for seed `n`: key = SHA-256("onion-researcher synthetic fixture n").
fn host(n: u32) -> String {
    host_with(n, 0)
}

/// Same, with `flip` XORed into the first checksum byte. Non-zero gives a bad checksum.
fn host_with(n: u32, flip: u8) -> String {
    let key =
        *Digest::sha256(format!("onion-researcher synthetic fixture {n}").as_bytes()).as_bytes();
    let mut h = Sha3_256::new();
    h.update(b".onion checksum");
    h.update(key);
    h.update([3u8]);
    let d = h.finalize();
    let mut bytes = key.to_vec();
    bytes.extend_from_slice(&[d[0] ^ flip, d[1]]);
    bytes.push(3);
    format!("{}.onion", encode_label(&bytes))
}

fn request(format: Format) -> ImportRequest<'static> {
    ImportRequest {
        format,
        source_label: "synthetic fixture",
        license_note: "synthetic test data, no license",
        category: Some("Fixture"),
        imported_at: 1_700_000_000,
    }
}

fn run(format: Format, input: &[u8]) -> Catalog {
    import(input, &request(format)).unwrap()
}

/// Every row is accepted or refused, never lost.
fn assert_consistent(c: &Catalog) {
    let r = &c.report;
    assert_eq!(r.rows_seen, r.accepted + r.rejected.total());
    assert_eq!(r.accepted, r.entries + r.duplicates_merged);
    assert_eq!(r.entries, c.entries.len());
    assert_eq!(c.provenance.entry_count, c.entries.len());
}

fn rejected(c: &Catalog) -> Vec<(&'static str, usize)> {
    c.report
        .rejected
        .iter()
        .filter(|&(_, n)| n > 0)
        .map(|(r, n)| (r.code(), n))
        .collect()
}

fn seeds(c: &Catalog) -> Vec<String> {
    c.entries
        .iter()
        .map(|e| e.address.host().to_owned())
        .collect()
}

/// Every string an import holds. `Debug` hides them, so the checks read the fields.
fn all_text(c: &Catalog) -> String {
    let mut out = format!(
        "{} {}",
        c.provenance.source_label, c.provenance.license_note
    );
    for e in &c.entries {
        out.push_str(&format!(
            " {} {} {}",
            e.address.host(),
            e.name.as_deref().unwrap_or(""),
            e.tags.join(" ")
        ));
    }
    out
}

fn assert_no_secret(c: &Catalog) {
    let dump = all_text(c);
    for marker in ["FIXTURE-SECRET", "fixture-user", "example.invalid"] {
        assert!(!dump.contains(marker), "{marker} leaked");
    }
    // Addresses that sit only in columns, lines or places that are not read.
    for n in [
        110, 111, 112, 114, 115, 116, 117, 118, 119, 121, 122, 123, 124,
    ] {
        assert!(!dump.contains(&host(n)), "seed {n} leaked");
    }
    // `Debug` shows counts only.
    let debug = format!("{c:?}");
    assert!(
        !debug.contains(".onion") && !debug.contains("Example"),
        "{debug}"
    );
}

// ---- fixtures

#[test]
fn markdown_fixture() {
    let c = run(Format::MarkdownTable, MARKDOWN);
    assert_consistent(&c);
    let want: Vec<String> = [101, 102, 103, 104, 106, 107, 109]
        .into_iter()
        .map(host)
        .chain([TOR_PROJECT.to_owned(), host(113)])
        .collect();
    assert_eq!(seeds(&c), want);

    let by = |h: &str| c.entries.iter().find(|e| e.address.host() == h).unwrap();
    let rows: [(String, Option<&str>, StatusHint); 9] = [
        (host(101), Some("Example Group One"), StatusHint::Online),
        (host(102), Some("Example Group Two"), StatusHint::Offline),
        (host(103), None, StatusHint::Online),
        (host(104), Some("Example Group Four"), StatusHint::Offline),
        (host(106), Some("Example Group Six"), StatusHint::Online),
        (host(107), Some("Example Group Seven"), StatusHint::Offline),
        (host(109), Some("Example Group Nine"), StatusHint::Online),
        (
            TOR_PROJECT.to_owned(),
            Some("Ragged One"),
            StatusHint::Unknown,
        ),
        (host(113), Some("Ragged Two"), StatusHint::Online),
    ];
    for (h, name, status) in rows {
        let e = by(&h);
        assert_eq!(e.name.as_deref(), name, "{h}");
        assert_eq!(e.status, status, "{h}");
        assert_eq!(e.tags, ["fixture"], "{h}");
        assert_eq!(e.source_kind, Format::MarkdownTable);
    }

    let r = &c.report;
    assert_eq!((r.rows_seen, r.accepted, r.entries), (19, 10, 9));
    assert_eq!(r.duplicates_merged, 1);
    assert_eq!((r.url_parts_dropped, r.port_dropped), (1, 1));
    assert_eq!(r.names_sanitized, 1);
    assert_eq!((r.names_dropped, r.onion_tokens_removed), (0, 0));
    assert_eq!(r.no_recognised_header, 0);
    assert_eq!(
        rejected(&c),
        [
            ("no_address", 3),
            ("userinfo", 2),
            ("not_onion", 1),
            ("v2_address", 1),
            ("bad_checksum", 1),
            ("name_control_chars", 1),
        ]
    );
    assert_no_secret(&c);
    assert_eq!(c.provenance.fingerprint, Digest::sha256(MARKDOWN));
}

#[test]
fn csv_fixture() {
    let c = run(Format::MasterCsv, CSV);
    assert_consistent(&c);
    assert_eq!(seeds(&c), [101, 102, 103, 104, 107].map(host));
    let name = |n: u32| {
        c.entries
            .iter()
            .find(|e| e.address.host() == host(n))
            .unwrap()
    };
    assert_eq!(name(101).name.as_deref(), Some("Example Search"));
    assert_eq!(name(101).tags, ["fixture", "search-engines"]);
    assert_eq!(name(102).name.as_deref(), Some("Example \"Quoted\" Forum"));
    assert_eq!(name(102).tags, ["fixture", "forums"]);
    assert_eq!(name(103).name.as_deref(), Some("Fallback Name"));
    assert_eq!(name(104).tags, ["fixture", "markets-vendors"]);
    assert_eq!(name(107).name.as_deref(), Some("Extra Columns"));
    assert_eq!(name(107).tags, ["fixture", "misc"]);
    assert!(c.entries.iter().all(|e| e.status == StatusHint::Unknown));
    let r = &c.report;
    assert_eq!((r.rows_seen, r.accepted, r.entries), (12, 6, 5));
    assert_eq!(r.duplicates_merged, 1);
    assert_eq!((r.url_parts_dropped, r.port_dropped), (2, 0));
    assert_eq!(
        rejected(&c),
        [
            ("no_address", 1),
            ("userinfo", 1),
            ("not_onion", 1),
            ("v2_address", 1),
            ("bad_checksum", 1),
            ("name_control_chars", 1),
        ]
    );
    assert_no_secret(&c);
}

#[test]
fn list_fixture() {
    let c = run(Format::AddressList, LIST);
    assert_consistent(&c);
    assert_eq!(seeds(&c), [101, 102, 103, 107].map(host));
    let r = &c.report;
    assert_eq!((r.rows_seen, r.accepted, r.entries), (11, 5, 4));
    assert_eq!(r.duplicates_merged, 1);
    assert_eq!((r.url_parts_dropped, r.port_dropped), (1, 1));
    assert_eq!(
        rejected(&c),
        [
            ("userinfo", 1),
            ("bad_port", 1),
            ("not_onion", 1),
            ("subdomain", 1),
            ("v2_address", 1),
            ("bad_checksum", 1),
        ]
    );
}

#[test]
fn html_fixture() {
    let c = run(Format::TorProjectHtml, HTML);
    assert_consistent(&c);
    assert_eq!(
        seeds(&c),
        [TOR_PROJECT.to_owned(), host(102), host(103), host(104)]
    );
    let names: Vec<_> = c.entries.iter().map(|e| e.name.as_deref()).collect();
    assert_eq!(
        names,
        [
            Some("Example Project"),
            Some("example-blog"),
            Some("Example Upper"),
            None
        ]
    );
    let r = &c.report;
    assert_eq!((r.rows_seen, r.accepted, r.entries), (7, 5, 4));
    assert_eq!(rejected(&c), [("userinfo", 1), ("not_onion", 1)]);
    // Not read: comments, script and style content, text, other attributes, anchors outside an item.
    assert_no_secret(&c);
    assert!(!all_text(&c).contains(&host(106)));
}

#[test]
fn fixtures_are_synthetic() {
    // Every v3 address in a fixture is a generated one or the Tor Project's own.
    let known: Vec<String> = (101..=125)
        .map(host)
        .chain([TOR_PROJECT.to_owned()])
        .collect();
    for (name, bytes) in [
        ("markdown", MARKDOWN),
        ("csv", CSV),
        ("list", LIST),
        ("html", HTML),
    ] {
        let text = String::from_utf8_lossy(bytes).to_ascii_lowercase();
        let mut rest = text.as_str();
        while let Some(i) = rest.find(".onion") {
            let start = i.saturating_sub(56);
            let label = &rest[start..i];
            if label.len() == 56 && label.bytes().all(|b| b.is_ascii_alphanumeric()) {
                let h = format!("{label}.onion");
                assert!(
                    known.contains(&h) || h == host_with(120, 1),
                    "{name}: address {h} is not generated"
                );
            }
            rest = &rest[i + 6..];
        }
    }
}

// ---- hostile input

fn timed(label: &str, format: Format, input: &[u8]) -> Result<Catalog, ImportError> {
    timed_within(BOUND, label, format, input)
}

fn timed_within(
    bound: Duration,
    label: &str,
    format: Format,
    input: &[u8],
) -> Result<Catalog, ImportError> {
    assert!(
        input.len() <= MAX_INPUT_BYTES + 16,
        "{label}: test input too large"
    );
    let t = Instant::now();
    let out = import(input, &request(format));
    let took = t.elapsed();
    assert!(took < bound, "{label}: {took:?}");
    if let Ok(c) = &out {
        assert_consistent(c);
    }
    out
}

fn cap(mut s: String) -> String {
    s.truncate(MAX_INPUT_BYTES);
    s
}

#[test]
fn markdown_floods() {
    let table = "| Name | Status |\n|---|---|\n";
    let inputs: Vec<(&str, String)> = vec![
        ("8 MB of pipes, one line", cap("|".repeat(MAX_INPUT_BYTES))),
        ("pipe lines", cap("|\n".repeat(MAX_INPUT_BYTES / 2))),
        (
            "header then pipes",
            cap(format!("{table}{}", "|".repeat(8 * MB))),
        ),
        (
            "escaped pipes",
            cap(format!("{table}{}", "\\|".repeat(4 * MB))),
        ),
        (
            "backslash run",
            cap(format!("{table}| {}", "\\".repeat(8 * MB))),
        ),
        (
            "one 8 MB cell of [",
            cap(format!("{table}| {}", "[".repeat(8 * MB))),
        ),
        (
            "many short [ cells",
            cap(format!(
                "{table}{}",
                format!("| {} |\n", "[".repeat(1900)).repeat(4000)
            )),
        ),
        (
            "many ]( cells",
            cap(format!(
                "{table}{}",
                format!("| {} |\n", "](".repeat(900)).repeat(4000)
            )),
        ),
        (
            "nested links",
            cap(format!(
                "{table}{}",
                format!("| {}x{} |\n", "[".repeat(900), "](".repeat(500)).repeat(4000)
            )),
        ),
        (
            "table headers only",
            cap("| a |\n\n".repeat(MAX_INPUT_BYTES / 7)),
        ),
        (
            "separator rows",
            cap(format!(
                "{table}{}",
                "|---|---|\n".repeat(MAX_INPUT_BYTES / 10)
            )),
        ),
        (
            "64+ cells per row",
            cap(format!(
                "{table}{}",
                format!("{}\n", "| x ".repeat(1000)).repeat(8000)
            )),
        ),
    ];
    for (label, text) in inputs {
        let c = timed(label, Format::MarkdownTable, text.as_bytes()).unwrap();
        assert!(c.entries.is_empty(), "{label}");
    }
}

/// A name that needs `depth` sanitizer passes: `<<<<x>b>b>` rebuilds a tag after each pass.
fn nest(depth: usize, row: usize) -> String {
    format!("{}x{row}{}", "<".repeat(depth), "b>".repeat(depth))
}

/// Best of five runs for each of two inputs, taken in turns so that load hits both.
fn best_times(format: Format, small: &str, large: &str) -> (Duration, Duration) {
    best_of(5, BOUND, format, small, large)
}

fn best_of(
    runs: usize,
    bound: Duration,
    format: Format,
    small: &str,
    large: &str,
) -> (Duration, Duration) {
    let once = |text: &str| {
        let t = Instant::now();
        timed_within(bound, "scaling", format, text.as_bytes()).unwrap();
        t.elapsed()
    };
    let mut best = (Duration::MAX, Duration::MAX);
    for _ in 0..runs {
        best.0 = best.0.min(once(small));
        best.1 = best.1.min(once(large));
    }
    best
}

#[test]
fn markdown_rows_with_hostile_names() {
    const BYTES: usize = 192 * 1024;
    // One larger input, under the hang guard only.
    const LARGE_BYTES: usize = 512 * 1024;
    let a = host(1);
    // Every row has its own name, so no result is reused.
    let table = |depth: usize, bytes: usize| {
        let mut s = String::from("| Name | Status |\n|---|---|\n");
        let mut rows = 0;
        while s.len() < bytes {
            let name = nest(depth, rows);
            s.push_str(&format!("| [{name}](http://{a}/) | ONLINE |\n"));
            rows += 1;
        }
        (s, rows)
    };
    let (large, rows) = table(500, LARGE_BYTES);
    let c = timed(
        "nested markup names",
        Format::MarkdownTable,
        large.as_bytes(),
    )
    .unwrap();
    assert_eq!(c.entries.len(), 1);
    assert_eq!(c.report.accepted, rows);
    // Every name ran into the pass limit and was dropped.
    assert_eq!(c.report.names_dropped, rows);
    assert_eq!(c.entries[0].name, None);
    // The same bytes in names four times as long. Linear: about the same time. Quadratic in the
    // name length: about four times.
    let (short, _) = table(125, BYTES);
    let (long, _) = table(500, BYTES);
    let (short, long) = best_times(Format::MarkdownTable, &short, &long);
    assert!(long < short * 5 / 2, "{short:?} then {long:?}");
}

#[test]
fn import_time_grows_linearly_with_rows() {
    // Rows with no name and each with its own address. They are cheap, so a step that looks back
    // over earlier rows or entries is not hidden behind the cost of one row.
    let hosts: Vec<String> = (0..16_000).map(host).collect();
    let table = |rows: usize| {
        let mut s = String::from("| Link |\n|---|\n");
        for h in &hosts[..rows] {
            s.push_str(&format!("| http://{h}/ |\n"));
        }
        s
    };
    let (small, large) = best_times(Format::MarkdownTable, &table(2000), &table(16_000));
    // Eight times the rows. Linear: about 8. Quadratic: up to 64.
    assert!(large < small * 16, "{small:?} then {large:?}");
}

#[test]
fn a_name_shared_by_many_anchors_is_cleaned_once() {
    let a = host(1);
    let hostile = nest(500, 0);
    let anchors = format!("<a href=http://{a}/>").repeat(2000);
    let item = |id: &str| format!("<li id=\"{id}\">{anchors}");
    let plain = item("x");
    let (plain, shared) = best_times(Format::TorProjectHtml, &plain, &item(&hostile));
    // The shared name is cleaned once, so it adds almost nothing. Cleaned for every anchor, it
    // takes about a hundred times as long. The floor keeps a very short baseline from deciding.
    let limit = plain.max(Duration::from_millis(20)) * 20;
    assert!(shared < limit, "{plain:?} then {shared:?}");
}

/// Reusing the cleaned name changes nothing: an import of many rows gives each entry the name,
/// and the report the counts, that the row gives when it is imported alone.
#[test]
fn a_reused_name_gives_the_same_result_as_a_single_row() {
    let long = "long name ".repeat(30);
    let hostile = nest(40, 0);
    let token = format!("see {} now", host(2));
    // Same start as `long`, past the length a name is cut to. The counts still differ.
    let long_tail = format!("{long}{token}");
    let names = [
        "Example",
        "",
        "  ",
        "<b>Bold</b> name",
        "[x](http://example.invalid/)",
        "http://example.invalid/a.b",
        "p\u{430}ypal",
        "zero\u{200b}width",
        "control\u{1}char",
        &long,
        &hostile,
        &token,
    ];
    let items = |rows: &[(u32, &str)]| {
        let mut s = String::new();
        let mut open = None;
        for &(n, name) in rows {
            if open != Some(name) {
                s.push_str(&format!("<li id=\"{name}\">"));
                open = Some(name);
            }
            s.push_str(&format!("<a href=http://{}/>", host(n)));
        }
        s
    };
    let csv = |rows: &[(u32, &str)]| {
        let mut s = String::from("site_name,onion_url\n");
        for &(n, name) in rows {
            s.push_str(&format!("{name},{}\n", host(n)));
        }
        s
    };
    // Runs of one to four rows with one name.
    let mut state = 0x9e37_79b9_u32;
    let mut below = |n: usize| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (state >> 16) as usize % n
    };
    let mut rows: Vec<(u32, &str)> = Vec::new();
    while rows.len() < 120 {
        let name = names[below(names.len())];
        for _ in 0..=below(4) {
            rows.push((1000 + rows.len() as u32, name));
        }
    }
    // Next to each other, so one follows the other in the importer.
    for name in [&long, &long_tail, &long] {
        rows.push((1000 + rows.len() as u32, name));
    }
    type Build<'a> = &'a dyn Fn(&[(u32, &str)]) -> String;
    let builders: [(Format, Build<'_>); 2] =
        [(Format::TorProjectHtml, &items), (Format::MasterCsv, &csv)];
    for (format, build) in builders {
        let all = run(format, build(&rows).as_bytes());
        assert_consistent(&all);
        let alone: Vec<Catalog> = rows
            .iter()
            .map(|r| run(format, build(&[*r]).as_bytes()))
            .collect();
        let want: Vec<_> = alone
            .iter()
            .flat_map(|c| &c.entries)
            .map(|e| (e.address.host(), e.name.as_deref()))
            .collect();
        let got: Vec<_> = all
            .entries
            .iter()
            .map(|e| (e.address.host(), e.name.as_deref()))
            .collect();
        assert_eq!(got, want, "{}", format.code());
        let counts = |c: &Catalog| {
            let r = &c.report;
            [
                r.accepted,
                r.rejected.total(),
                r.names_sanitized,
                r.names_truncated,
                r.names_dropped,
                r.onion_tokens_removed,
            ]
        };
        let mut sum = [0; 6];
        for c in &alone {
            for (total, n) in sum.iter_mut().zip(counts(c)) {
                *total += n;
            }
        }
        assert_eq!(counts(&all), sum, "{}", format.code());
        // Every kind of count is in play, or the comparison shows little.
        assert!(sum.iter().all(|&n| n > 0), "{sum:?}");
    }
}

#[test]
fn csv_floods() {
    let head = "category,flaky,site_name,onion_url,onion_name,proof_url,comment\n";
    let inputs: Vec<(&str, String)> = vec![
        (
            "8 MB of quotes",
            cap(format!("{head}{}", "\"".repeat(8 * MB))),
        ),
        (
            "quote pairs",
            cap(format!("{head}{}", "\"\"".repeat(4 * MB))),
        ),
        (
            "opening quotes with commas",
            cap(format!("{head}{}", "\",".repeat(4 * MB))),
        ),
        (
            "many records of a quote",
            cap(format!("{head}{}", "\"\n".repeat(4 * MB))),
        ),
        (
            "quote in every field",
            cap(format!("{head}{}", "a\"b,\"c\"d,".repeat(MB))),
        ),
        ("commas", cap(format!("{head}{}", ",".repeat(8 * MB)))),
        (
            "comma lines",
            cap(format!("{head}{}", ",\n".repeat(4 * MB))),
        ),
        ("newlines", cap(format!("{head}{}", "\n".repeat(8 * MB)))),
        ("crlf", cap(format!("{head}{}", "\r\n".repeat(4 * MB)))),
        (
            "one long field",
            cap(format!("{head}{}", "x".repeat(8 * MB))),
        ),
        (
            "header of 8 MB",
            cap(format!("{}onion_url\n", "a,".repeat(4 * MB - 8))),
        ),
    ];
    for (label, text) in inputs {
        match timed(label, Format::MasterCsv, text.as_bytes()) {
            Ok(c) => assert!(c.entries.is_empty(), "{label}"),
            Err(e) => assert!(
                matches!(e, ImportError::BadHeader | ImportError::MalformedCsv),
                "{label}: {e:?}"
            ),
        }
    }
}

#[test]
fn list_floods() {
    let inputs: Vec<(&str, String)> = vec![
        ("one 8 MB line", "a".repeat(MAX_INPUT_BYTES)),
        ("newlines", "\n".repeat(MAX_INPUT_BYTES)),
        ("comments", "#\n".repeat(MAX_INPUT_BYTES / 2)),
        ("http://", "http://\n".repeat(MAX_INPUT_BYTES / 8)),
        ("at signs", "@".repeat(MAX_INPUT_BYTES)),
        ("dots", ".onion.".repeat(MAX_INPUT_BYTES / 7)),
        ("colons", ":".repeat(MAX_INPUT_BYTES)),
    ];
    for (label, text) in inputs {
        let c = timed(label, Format::AddressList, text.as_bytes()).unwrap();
        assert!(c.entries.is_empty(), "{label}");
    }
}

#[test]
fn html_floods() {
    let a = host(1);
    let inputs: Vec<(&str, String)> = vec![
        ("<li> flood", "<li>".repeat(MAX_INPUT_BYTES / 4)),
        ("<li flood, no >", "<li ".repeat(MAX_INPUT_BYTES / 4)),
        (
            "<li id=\" unclosed",
            cap(format!("<li id=\"{}", "a".repeat(8 * MB))),
        ),
        ("attributes", cap(format!("<li {}>", "a=a ".repeat(2 * MB)))),
        ("equals", cap(format!("<li {}>", "=".repeat(8 * MB)))),
        ("quotes", cap(format!("<li {}>", "\"='".repeat(2 * MB)))),
        ("http flood", cap(format!("<li>{}", "http".repeat(2 * MB)))),
        (
            "http:// flood",
            cap(format!("<li>{}", "http://".repeat(MAX_INPUT_BYTES / 7 - 1))),
        ),
        (
            "one 8 MB URL",
            cap(format!("<li>http://{}", "a".repeat(8 * MB))),
        ),
        ("angle brackets", "<".repeat(MAX_INPUT_BYTES)),
        ("nested lists", cap("<ul><li>".repeat(MAX_INPUT_BYTES / 8))),
        (
            "li then close tags",
            cap("<li></li></ul></ol>".repeat(MAX_INPUT_BYTES / 19)),
        ),
        (
            "non-ASCII near tags",
            cap(format!(
                "<li id=\"\u{e9}\">{}",
                "\u{1F600}http://".repeat(MB / 2)
            )),
        ),
        (
            "li list of valid hosts with no end",
            cap(format!(
                "<li id=x>{}",
                format!("<a href=\"http://{a}/\"> ").repeat(MB / 16)
            )),
        ),
        ("comment opens", cap("<!--".repeat(2 * MB))),
        ("empty comments", cap("<!---->".repeat(MAX_INPUT_BYTES / 7))),
        (
            "comment then anchors",
            cap(format!("<li><!--{}", "<a href=http://x>".repeat(MB / 2))),
        ),
        ("script opens", cap("<script>".repeat(MAX_INPUT_BYTES / 8))),
        (
            "script unclosed",
            cap(format!("<script>{}", "a".repeat(8 * MB))),
        ),
        (
            "empty scripts",
            cap("<script></script>".repeat(MAX_INPUT_BYTES / 17)),
        ),
        ("style opens", cap("<style>".repeat(MAX_INPUT_BYTES / 7))),
        (
            "anchor quote opens",
            cap(format!("<li>{}", "<a href=\"".repeat(MB))),
        ),
        (
            "anchors, no item",
            cap(format!("<a href=\"http://{a}/\">x</a>").repeat(MAX_INPUT_BYTES / 40)),
        ),
        (
            "garbage hrefs in an item",
            cap(format!("<li>{}", "<a href=\"x\">".repeat(MB / 2))),
        ),
        (
            "equals then quotes",
            cap(format!("<li><a {}>", "=\"".repeat(2 * MB))),
        ),
    ];
    for (label, text) in inputs {
        let c = timed(label, Format::TorProjectHtml, text.as_bytes()).unwrap();
        if label.starts_with("li list") {
            assert_eq!(c.entries.len(), 1);
        } else {
            assert!(c.entries.is_empty(), "{label}");
        }
    }
}

// ---- 100 000 rows

#[test]
fn a_full_catalog_imports_and_one_more_row_is_refused() {
    let hosts: Vec<String> = (0..MAX_ENTRIES as u32).map(host).collect();
    let extra = host(MAX_ENTRIES as u32);

    let md = |hs: &[&String]| {
        let mut s = String::from("| Name | Status |\n|---|---|\n");
        for h in hs {
            s.push_str(&format!("| {h} |\n"));
        }
        s
    };
    let csv = |hs: &[&String]| {
        let mut s = String::from("category,site_name,onion_url\n");
        for h in hs {
            s.push_str(&format!("f,s,{h}\n"));
        }
        s
    };
    let list = |hs: &[&String]| hs.iter().map(|h| format!("{h}\n")).collect::<String>();
    let html = |hs: &[&String]| {
        hs.iter()
            .map(|h| format!("<a href=http://{h}>"))
            .collect::<String>()
            .replacen("<a", "<li id=x><a", 1)
    };
    let all: Vec<&String> = hosts.iter().collect();
    let mut over = all.clone();
    over.push(&extra);

    type Build<'a> = &'a dyn Fn(&[&String]) -> String;
    let builders: [(Format, Build<'_>); 4] = [
        (Format::MarkdownTable, &md),
        (Format::MasterCsv, &csv),
        (Format::AddressList, &list),
        (Format::TorProjectHtml, &html),
    ];
    for (format, build) in builders {
        let label = format.code();
        let ok = build(&all);
        assert!(ok.len() < MAX_INPUT_BYTES, "{label}: {}", ok.len());
        let c = timed_within(FULL_BOUND, label, format, ok.as_bytes()).unwrap();
        assert_eq!(c.entries.len(), MAX_ENTRIES, "{label}");
        assert_eq!(c.report.accepted, MAX_ENTRIES, "{label}");

        let too_many = build(&over);
        assert_eq!(
            timed_within(FULL_BOUND, label, format, too_many.as_bytes()).unwrap_err(),
            ImportError::TooManyEntries,
            "{label}"
        );

        // An eighth of a catalog against a full one, so the factor does not depend on the speed
        // of the machine. Linear time gives about 8 and quadratic time about 64. The limit is 2.5
        // times the linear factor. A bad ratio is measured again, so one stall on a busy machine
        // does not fail the test.
        let small = build(&all[..MAX_ENTRIES / 8]);
        let mut seen = Vec::new();
        let linear = (0..3).any(|_| {
            let (small, large) = best_of(1, FULL_BOUND, format, &small, &ok);
            eprintln!("{label}: {small:?} then {large:?} for eight times the rows");
            seen.push((small, large));
            large < small * 20
        });
        assert!(linear, "{label}: eight times the rows cost {seen:?}");
    }
}

#[test]
fn oversize_input_is_refused_before_any_parsing() {
    let over = vec![b'|'; MAX_INPUT_BYTES + 1];
    for format in [
        Format::MarkdownTable,
        Format::MasterCsv,
        Format::AddressList,
        Format::TorProjectHtml,
    ] {
        let t = Instant::now();
        assert_eq!(
            import(&over, &request(format)).unwrap_err(),
            ImportError::TooLarge
        );
        assert!(t.elapsed() < Duration::from_secs(1));
    }
}

/// `examples/catalogs/` is what a user copies. Every row loads, and the tags reach the modes the
/// hunt how-to names.
#[test]
fn the_shipped_sample_catalogs_import_in_full() {
    use onion_researcher_core::catalog::manifest;
    use onion_researcher_core::engagement::HuntMode;
    use onion_researcher_core::hunt::source_tags;

    let text = include_str!("../../../examples/catalogs/catalogs.toml");
    let entries = manifest::parse(text).unwrap();
    assert_eq!(entries.len(), 2);
    let mut tags = Vec::new();
    for entry in entries {
        let e = entry.unwrap();
        let bytes: &[u8] = match e.file.as_str() {
            "official.txt" => include_bytes!("../../../examples/catalogs/official.txt"),
            "sample-sites.csv" => include_bytes!("../../../examples/catalogs/sample-sites.csv"),
            other => panic!("the test does not read {other}"),
        };
        let c = import(
            bytes,
            &ImportRequest {
                format: e.format,
                source_label: &e.source,
                license_note: &e.license,
                category: e.category.as_deref(),
                imported_at: 0,
            },
        )
        .unwrap();
        assert!(!c.entries.is_empty(), "{}", e.file);
        assert_eq!(c.report.accepted, c.report.rows_seen, "{}", e.file);
        tags.extend(c.entries.iter().flat_map(|x| x.tags.iter().cloned()));
    }
    for mode in [
        HuntMode::LeakSiteWatch,
        HuntMode::CredentialExposure,
        HuntMode::PaymentFraud,
    ] {
        let wanted = source_tags(mode).unwrap();
        assert!(
            tags.iter().any(|t| wanted.contains(&t.as_str())),
            "{mode:?}"
        );
    }
}
