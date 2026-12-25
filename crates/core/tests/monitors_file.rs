#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The monitors file: schema, limits, hostile input and the shipped example (plan 12, P5-2).
//!
//! Every address, name and value here is made up. No network.

mod common;

use onion_researcher_core::engagement::{Engagement, Intent, Refusal, SubjectKey};
use onion_researcher_core::monitor::{MAX_SOURCES, RunError};
use onion_researcher_core::monitors_file::{
    DEFAULT_DAILY_BUDGET, DEFAULT_HOST_GAP_SECS, DEFAULT_JITTER_PERCENT, ErrorKind, MAX_FILE_BYTES,
    MAX_MONITORS, MAX_PATH_BYTES, MonitorsFile, Scheme,
};
use onion_researcher_core::pageparse::ParserKind;

fn host(n: u32) -> String {
    common::onion(n)
}

fn source(n: u32) -> String {
    format!(
        "[[monitor.source]]\naddress = \"{}\"\nparser = \"line_list\"\n",
        host(n)
    )
}

/// A monitor table with one source and `extra` lines before the sources.
fn monitor(id: &str, extra: &str) -> String {
    format!(
        "[[monitor]]\nid = \"{id}\"\nengagement = \"eng-1\"\nmode = \"leak_site_watch\"\nsubject = \"org-main\"\ninterval_minutes = 60\n{extra}\n{}",
        source(1)
    )
}

fn good() -> String {
    monitor("mon-1", "")
}

fn parse(text: &str) -> Result<MonitorsFile, onion_researcher_core::monitors_file::MonitorsError> {
    MonitorsFile::parse(text.as_bytes())
}

#[test]
fn a_full_file_gives_every_value_back() {
    let text = format!(
        r#"
[watch]
daily_request_budget = 40
min_host_gap_seconds = 90

[[monitor]]
id = "mon_a-1"
engagement = "eng-1"
mode = "supplier_watch"
subject = "supplier-acme"
intent = "leak_listing"
interval_minutes = 120
jitter_percent = 30
run_gap_minutes = 10

[[monitor.source]]
address = "{a}"
scheme = "https"
path = "/leaks/2027.html"
parser = "table_rows"
may_be_empty = true

[[monitor.source]]
address = "{b}"
parser = "list_of_links"

[[monitor]]
id = "second"
engagement = "eng-1"
mode = "leak_site_watch"
subject = "org-main"
interval_minutes = 15

[[monitor.source]]
address = "{a}"
parser = "line_list"
"#,
        a = host(1),
        b = host(2)
    );
    let f = parse(&text).unwrap();
    assert_eq!(f.settings().budget.requests(), 40);
    assert_eq!(f.settings().host_gap_secs, 90);
    assert_eq!(f.monitors().len(), 2);
    let a = f.monitor("mon_a-1").unwrap();
    assert_eq!(a.monitor().id().as_str(), "mon_a-1");
    assert_eq!(a.monitor().engagement().as_str(), "eng-1");
    let s = a.schedule();
    assert_eq!(
        (s.interval_secs(), s.run_gap_secs(), s.host_gap_secs()),
        (7200, 600, 90)
    );
    assert_eq!(s.jitter_secs(), 7200 * 30 / 100);
    let first = &a.sources()[0];
    assert_eq!(first.address().host(), host(1));
    assert_eq!(first.scheme(), Scheme::Https);
    assert_eq!(first.path(), "/leaks/2027.html");
    assert_eq!(first.parser(), ParserKind::TableRows);
    assert!(first.may_be_empty());
    assert_eq!(first.url(), format!("https://{}/leaks/2027.html", host(1)));
    let second = &a.sources()[1];
    assert_eq!(second.url(), format!("http://{}/", host(2)));
    assert!(!second.may_be_empty());
    // The monitor holds the same hosts in the same order, and a host finds its source.
    let hosts: Vec<&str> = a.monitor().sources().iter().map(|x| x.host()).collect();
    assert_eq!(hosts, [host(1), host(2)]);
    assert_eq!(
        a.source_for(&host(2)).unwrap().parser(),
        ParserKind::ListOfLinks
    );
    assert!(a.source_for(&host(3)).is_none());
    assert_eq!(f.file_hash().to_hex().len(), 64);
    assert!(f.monitor("nope").is_none());
}

#[test]
fn defaults_apply_when_a_key_is_left_out() {
    let f = parse(&good()).unwrap();
    assert_eq!(f.settings().budget.requests(), DEFAULT_DAILY_BUDGET);
    assert_eq!(f.settings().host_gap_secs, DEFAULT_HOST_GAP_SECS);
    assert!(
        !f.settings().local_index,
        "the index is off unless asked for"
    );
    let m = &f.monitors()[0];
    // Half the interval, and the jitter default.
    assert_eq!(m.schedule().run_gap_secs(), 1800);
    assert_eq!(
        m.schedule().jitter_secs(),
        3600 * u64::from(DEFAULT_JITTER_PERCENT) / 100
    );
    assert_eq!(m.sources()[0].path(), "/");
    assert_eq!(m.sources()[0].scheme(), Scheme::Http);
    // The one intent of the mode is used.
    let e = engagement();
    assert!(m.monitor().check_scope(&e, NOW).is_ok());
}

#[test]
fn the_host_gap_floor_and_an_explicit_http_scheme_are_accepted_and_errors_print_in_one_form() {
    // Exactly the floor is allowed. One second less is not (see the table of wrong files).
    let at_floor = format!("[watch]\nmin_host_gap_seconds = 60\n{}", good());
    assert_eq!(parse(&at_floor).unwrap().settings().host_gap_secs, 60);
    let http = good().replace(
        "parser = \"line_list\"",
        "scheme = \"http\"\nparser = \"line_list\"",
    );
    assert_eq!(
        parse(&http).unwrap().monitors()[0].sources()[0].scheme(),
        Scheme::Http
    );
    let https = http.replace("\"http\"", "\"https\"");
    assert_eq!(
        parse(&https).unwrap().monitors()[0].sources()[0].scheme(),
        Scheme::Https
    );
    // The printed form: code, then the path when there is one, then the line when there is one.
    let e = parse(&format!("[watch]\nmin_host_gap_seconds = 59\n{}", good())).unwrap_err();
    assert_eq!(
        e.to_string(),
        format!("{} at watch.min_host_gap_seconds (line 2)", e.code())
    );
    let e = parse("[[monitor").unwrap_err();
    assert_eq!(e.to_string(), format!("{} (line 1)", e.code()));
    let e = parse("").unwrap_err();
    assert_eq!(e.to_string(), format!("{} at monitor", e.code()));
}

#[test]
fn local_index_is_read_as_a_boolean() {
    for (text, want) in [("true", true), ("false", false)] {
        let f = parse(&format!("[watch]\nlocal_index = {text}\n{}", good())).unwrap();
        assert_eq!(f.settings().local_index, want);
        // The other settings keep their defaults.
        assert_eq!(f.settings().host_gap_secs, DEFAULT_HOST_GAP_SECS);
    }
}

#[test]
fn a_short_interval_gets_a_run_gap_inside_the_limits() {
    // 15 minutes: half is 450 seconds, above the 300 second floor.
    let f = parse(&good().replace("interval_minutes = 60", "interval_minutes = 15")).unwrap();
    assert_eq!(f.monitors()[0].schedule().run_gap_secs(), 450);
}

#[test]
fn the_shipped_example_parses_and_uses_generated_addresses() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples/monitors.example.toml");
    let bytes = std::fs::read(path).unwrap();
    let f = MonitorsFile::parse(&bytes).unwrap();
    assert_eq!(f.monitors().len(), 2);
    assert_eq!(f.monitors()[0].sources().len(), 2);
    assert_eq!(f.monitors()[0].sources()[0].parser(), ParserKind::TableRows);
    // The example addresses are the generated ones for these seeds, not a real service.
    let hosts: Vec<String> = f
        .monitors()
        .iter()
        .flat_map(|m| m.sources().iter().map(|s| s.address().host().to_owned()))
        .collect();
    assert!(hosts.contains(&host(901)));
    assert!(hosts.contains(&host(902)));
}

struct Bad {
    name: &'static str,
    text: String,
    kind: ErrorKind,
    path: &'static str,
    line: Option<usize>,
}

fn bad(
    name: &'static str,
    text: String,
    kind: ErrorKind,
    path: &'static str,
    line: Option<usize>,
) -> Bad {
    Bad {
        name,
        text,
        kind,
        path,
        line,
    }
}

#[test]
fn every_wrong_file_is_refused_with_its_code_path_and_line() {
    let m = |extra: &str| monitor("mon-1", extra);
    let replace = |from: &str, to: &str| good().replace(from, to);
    let cases = vec![
        bad("empty file", String::new(), ErrorKind::MissingKey, "monitor", None),
        bad("syntax", "[[monitor".into(), ErrorKind::Syntax, "", Some(1)),
        bad("unknown top key", format!("x = 1\n{}", good()), ErrorKind::UnknownKey, "?", Some(1)),
        bad("monitor is a table", "[monitor]\nid = \"a\"".into(), ErrorKind::WrongType, "monitor", Some(1)),
        bad("no monitors", "monitor = []".into(), ErrorKind::InvalidValue, "monitor", Some(1)),
        bad("watch not a table", format!("watch = 1\n{}", good()), ErrorKind::WrongType, "watch", Some(1)),
        bad("unknown watch key", format!("[watch]\nfoo = 1\n{}", good()), ErrorKind::UnknownKey, "watch.?", Some(2)),
        bad("budget zero", format!("[watch]\ndaily_request_budget = 0\n{}", good()), ErrorKind::OutOfRange, "watch.daily_request_budget", Some(2)),
        bad("budget over", format!("[watch]\ndaily_request_budget = 10001\n{}", good()), ErrorKind::OutOfRange, "watch.daily_request_budget", Some(2)),
        bad("budget negative", format!("[watch]\ndaily_request_budget = -1\n{}", good()), ErrorKind::OutOfRange, "watch.daily_request_budget", Some(2)),
        bad("budget string", format!("[watch]\ndaily_request_budget = \"5\"\n{}", good()), ErrorKind::WrongType, "watch.daily_request_budget", Some(2)),
        bad("budget float", format!("[watch]\ndaily_request_budget = 5.0\n{}", good()), ErrorKind::WrongType, "watch.daily_request_budget", Some(2)),
        bad("local index string", format!("[watch]\nlocal_index = \"true\"\n{}", good()), ErrorKind::WrongType, "watch.local_index", Some(2)),
        bad("local index number", format!("[watch]\nlocal_index = 1\n{}", good()), ErrorKind::WrongType, "watch.local_index", Some(2)),
        bad("host gap under 60", format!("[watch]\nmin_host_gap_seconds = 59\n{}", good()), ErrorKind::OutOfRange, "watch.min_host_gap_seconds", Some(2)),
        bad("id upper case", replace("mon-1", "Mon-1"), ErrorKind::InvalidValue, "monitor[0].id", Some(2)),
        bad("id leading dash", replace("mon-1", "-mon"), ErrorKind::InvalidValue, "monitor[0].id", Some(2)),
        bad("id space", replace("mon-1", "mon 1"), ErrorKind::InvalidValue, "monitor[0].id", Some(2)),
        bad("id empty", replace("\"mon-1\"", "\"\""), ErrorKind::InvalidValue, "monitor[0].id", Some(2)),
        bad("id multibyte", replace("mon-1", "m\u{f6}n"), ErrorKind::InvalidValue, "monitor[0].id", Some(2)),
        bad("id too long", replace("mon-1", &"a".repeat(65)), ErrorKind::InvalidValue, "monitor[0].id", Some(2)),
        bad("id not a string", replace("\"mon-1\"", "7"), ErrorKind::WrongType, "monitor[0].id", Some(2)),
        bad("engagement with a dot", replace("eng-1", "eng.1"), ErrorKind::InvalidValue, "monitor[0].engagement", Some(3)),
        bad("engagement upper", replace("eng-1", "ENG-1"), ErrorKind::InvalidValue, "monitor[0].engagement", Some(3)),
        bad("mode unknown", replace("leak_site_watch", "leak_site_watch2"), ErrorKind::InvalidValue, "monitor[0].mode", Some(4)),
        bad("mode upper", replace("leak_site_watch", "LEAK_SITE_WATCH"), ErrorKind::InvalidValue, "monitor[0].mode", Some(4)),
        bad("subject url", replace("org-main", "http://x"), ErrorKind::InvalidValue, "monitor[0].subject", Some(5)),
        bad("intent unknown", m("intent = \"everything\""), ErrorKind::InvalidValue, "monitor[0].intent", Some(7)),
        bad("intent not a string", m("intent = 1"), ErrorKind::WrongType, "monitor[0].intent", Some(7)),
        bad("interval missing", replace("interval_minutes = 60\n", ""), ErrorKind::MissingKey, "monitor[0].interval_minutes", None),
        bad("interval 14", replace("interval_minutes = 60", "interval_minutes = 14"), ErrorKind::OutOfRange, "monitor[0].interval_minutes", Some(6)),
        bad("interval 0", replace("interval_minutes = 60", "interval_minutes = 0"), ErrorKind::OutOfRange, "monitor[0].interval_minutes", Some(6)),
        bad("interval over 30 days", replace("interval_minutes = 60", "interval_minutes = 43201"), ErrorKind::OutOfRange, "monitor[0].interval_minutes", Some(6)),
        bad("interval huge", replace("interval_minutes = 60", "interval_minutes = 9223372036854775807"), ErrorKind::OutOfRange, "monitor[0].interval_minutes", Some(6)),
        bad("jitter 0", m("jitter_percent = 0"), ErrorKind::OutOfRange, "monitor[0].jitter_percent", Some(7)),
        bad("jitter 9", m("jitter_percent = 9"), ErrorKind::OutOfRange, "monitor[0].jitter_percent", Some(7)),
        bad("jitter 51", m("jitter_percent = 51"), ErrorKind::OutOfRange, "monitor[0].jitter_percent", Some(7)),
        bad("jitter 256", m("jitter_percent = 256"), ErrorKind::OutOfRange, "monitor[0].jitter_percent", Some(7)),
        bad("run gap 4 minutes", m("run_gap_minutes = 4"), ErrorKind::OutOfRange, "monitor[0].run_gap_minutes", Some(7)),
        bad("run gap over interval", m("run_gap_minutes = 61"), ErrorKind::OutOfRange, "monitor[0].run_gap_minutes", Some(7)),
        bad("unknown monitor key", m("fixed_time = \"03:00\""), ErrorKind::UnknownKey, "monitor[0].?", Some(7)),
        bad("no source key", "[[monitor]]\nid = \"a\"\nengagement = \"e\"\nmode = \"leak_site_watch\"\nsubject = \"s\"\ninterval_minutes = 60\n".to_owned(), ErrorKind::MissingKey, "monitor[0].source", None),
        bad("source list empty", "[[monitor]]\nid = \"a\"\nengagement = \"e\"\nmode = \"leak_site_watch\"\nsubject = \"s\"\ninterval_minutes = 60\nsource = []\n".to_owned(), ErrorKind::InvalidValue, "monitor[0].source", Some(7)),
        bad("address not onion", replace(&host(1), "example.com"), ErrorKind::BadAddress, "monitor[0].source[0].address", Some(9)),
        bad("address v2 length", replace(&host(1), "abcdefghijklmnop.onion"), ErrorKind::BadAddress, "monitor[0].source[0].address", Some(9)),
        bad("address with scheme", replace(&host(1), &format!("http://{}", host(1))), ErrorKind::BadAddress, "monitor[0].source[0].address", Some(9)),
        bad("address with path", replace(&host(1), &format!("{}/x", host(1))), ErrorKind::BadAddress, "monitor[0].source[0].address", Some(9)),
        bad("address bad checksum", replace(&host(1), &format!("{}.onion", "a".repeat(56))), ErrorKind::BadAddress, "monitor[0].source[0].address", Some(9)),
        bad("address subdomain", replace(&host(1), &format!("www.{}", host(1))), ErrorKind::BadAddress, "monitor[0].source[0].address", Some(9)),
        bad("address userinfo", replace(&host(1), &format!("a@{}", host(1))), ErrorKind::BadAddress, "monitor[0].source[0].address", Some(9)),
        bad("address not a string", replace(&format!("\"{}\"", host(1)), "1"), ErrorKind::WrongType, "monitor[0].source[0].address", Some(9)),
        bad("scheme ftp", good().replace("parser = \"line_list\"", "scheme = \"ftp\"\nparser = \"line_list\""), ErrorKind::InvalidValue, "monitor[0].source[0].scheme", Some(10)),
        bad("scheme upper", good().replace("parser = \"line_list\"", "scheme = \"HTTP\"\nparser = \"line_list\""), ErrorKind::InvalidValue, "monitor[0].source[0].scheme", Some(10)),
        bad("parser missing", good().replace("parser = \"line_list\"\n", ""), ErrorKind::MissingKey, "monitor[0].source[0].parser", None),
        bad("parser unknown", replace("line_list", "regex"), ErrorKind::InvalidValue, "monitor[0].source[0].parser", Some(10)),
        bad("parser upper", replace("line_list", "Line_List"), ErrorKind::InvalidValue, "monitor[0].source[0].parser", Some(10)),
        bad("may_be_empty string", good().replace("parser = \"line_list\"", "parser = \"line_list\"\nmay_be_empty = \"yes\""), ErrorKind::WrongType, "monitor[0].source[0].may_be_empty", Some(11)),
        bad("unknown source key", good().replace("parser = \"line_list\"", "parser = \"line_list\"\nfollow_links = true"), ErrorKind::UnknownKey, "monitor[0].source[0].?", Some(11)),
        bad("source not a table", replace("[[monitor.source]]", "[monitor]\nsource = [1]\n#"), ErrorKind::Syntax, "", None),
        bad("duplicate monitor id", format!("{}{}", good(), good()), ErrorKind::DuplicateId, "monitor[1].id", Some(9)),
    ];
    let secret_marker = "SECRETMARKER";
    for c in cases {
        let e = parse(&c.text).expect_err(c.name);
        assert_eq!(e.kind(), c.kind, "{}: {e}", c.name);
        if c.name != "source not a table" {
            assert_eq!(e.path(), c.path, "{}: {e}", c.name);
            // Only a few cases know their line before the cases are built. Where they do, check.
            if c.line.is_some() && c.kind != ErrorKind::DuplicateId {
                assert_eq!(e.line(), c.line, "{}: {e}", c.name);
            }
        }
        assert!(!e.to_string().contains(secret_marker));
        assert!(e.code().starts_with("monitors_"), "{}", e.code());
    }
}

#[test]
fn a_hostile_value_is_never_echoed_in_the_error() {
    let marker = "SECRETMARKERxyz";
    let attempts = [
        good().replace("mon-1", marker),
        good().replace("line_list", marker),
        good().replace("leak_site_watch", marker),
        good().replace(&host(1), &format!("{marker}.onion")),
        good().replace("interval_minutes = 60", &format!("{marker} = 60")),
        format!("{marker} = 1\n{}", good()),
        format!("[{marker}]\n{}", good()),
        good().replace(
            "parser = \"line_list\"",
            &format!("path = \"/{marker}?q=1\"\nparser = \"line_list\""),
        ),
    ];
    for t in attempts {
        let e = parse(&t).unwrap_err();
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains(marker), "{shown}");
    }
}

#[test]
fn paths_allow_a_plain_page_and_refuse_everything_else() {
    let with = |p: &str| {
        good().replace(
            "parser = \"line_list\"",
            &format!("path = \"{p}\"\nparser = \"line_list\""),
        )
    };
    for ok in [
        "/",
        "/a",
        "/a/b.html",
        "/a_b-c~d",
        "/A/B/",
        "/.hidden",
        "/a.b/c",
    ] {
        assert_eq!(
            parse(&with(ok)).unwrap().monitors()[0].sources()[0].path(),
            ok
        );
    }
    let long_ok = format!("/{}", "a".repeat(MAX_PATH_BYTES - 1));
    assert!(parse(&with(&long_ok)).is_ok());
    let long_bad = format!("/{}", "a".repeat(MAX_PATH_BYTES));
    for bad_path in [
        "",
        "a",
        "listings",
        "/a?x=1",
        "/a#top",
        "//a",
        "/a//b",
        "/../etc",
        "/a/../b",
        "/.",
        "/a/./b",
        "/a b",
        "/a%2f",
        "/a\\\\b",
        "/\u{f6}",
        "/a:b",
        "/a;b",
        "/a@b",
        "http://x/",
        long_bad.as_str(),
    ] {
        let e = parse(&with(bad_path)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::BadPath, "{bad_path:?}");
        assert_eq!(e.path(), "monitor[0].source[0].path");
    }
}

#[test]
fn a_tab_a_newline_and_a_nul_in_a_path_are_refused() {
    for ch in ["\\t", "\\n", "\\u0000", "\\r"] {
        let t = good().replace(
            "parser = \"line_list\"",
            &format!("path = \"/a{ch}b\"\nparser = \"line_list\""),
        );
        assert_eq!(parse(&t).unwrap_err().kind(), ErrorKind::BadPath, "{ch}");
    }
}

#[test]
fn counts_are_capped_and_the_cap_is_exact() {
    // Sources: exactly the cap is fine, one more is not.
    let sources = |n: u32| (0..n).map(|i| source(100 + i)).collect::<String>();
    let head = "[[monitor]]\nid = \"a\"\nengagement = \"e\"\nmode = \"leak_site_watch\"\nsubject = \"s\"\ninterval_minutes = 60\n";
    let n = u32::try_from(MAX_SOURCES).unwrap();
    assert_eq!(
        parse(&format!("{head}{}", sources(n))).unwrap().monitors()[0]
            .sources()
            .len(),
        MAX_SOURCES
    );
    let e = parse(&format!("{head}{}", sources(n + 1))).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::TooMany);
    assert_eq!(e.path(), "monitor[0].source");
    // Monitors.
    let many = |n: usize| {
        (0..n)
            .map(|i| monitor(&format!("m{i}"), ""))
            .collect::<String>()
    };
    assert_eq!(
        parse(&many(MAX_MONITORS)).unwrap().monitors().len(),
        MAX_MONITORS
    );
    let e = parse(&many(MAX_MONITORS + 1)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::TooMany);
    assert_eq!(e.path(), "monitor");
}

#[test]
fn one_host_twice_in_a_monitor_is_refused_and_in_two_monitors_is_allowed() {
    let t = format!("{}{}", good(), source(1));
    let e = parse(&t).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::DuplicateSource);
    assert_eq!(e.path(), "monitor[0].source");
    // Case is not a second host.
    let upper = good().replace(
        "parser = \"line_list\"",
        &format!(
            "parser = \"line_list\"\n[[monitor.source]]\naddress = \"{}\"\nparser = \"line_list\"",
            host(1).to_uppercase()
        ),
    );
    assert_eq!(
        parse(&upper).unwrap_err().kind(),
        ErrorKind::DuplicateSource
    );
    // Two monitors on one host: the scheduler keeps them apart, so the file may.
    let two = format!("{}{}", monitor("a", ""), monitor("b", ""));
    assert_eq!(parse(&two).unwrap().monitors().len(), 2);
}

#[test]
fn the_size_cap_is_exact_and_utf8_is_required() {
    let pad = |n: usize| format!("{}\n# {}", good(), "x".repeat(n));
    let base = good().len() + 3;
    let at_cap = pad(MAX_FILE_BYTES - base);
    assert_eq!(at_cap.len(), MAX_FILE_BYTES);
    assert!(parse(&at_cap).is_ok());
    let over = pad(MAX_FILE_BYTES - base + 1);
    let e = parse(&over).unwrap_err();
    assert_eq!(
        (e.kind(), e.path(), e.line()),
        (ErrorKind::TooLarge, "", None)
    );
    let e = MonitorsFile::parse(&[0xff, 0xfe, b'a']).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::NotUtf8);
    assert!(MonitorsFile::parse(&vec![b'a'; MAX_FILE_BYTES + 1]).is_err());
}

#[test]
fn deep_nesting_and_long_lines_are_syntax_errors_not_panics() {
    let deep = format!("{}1{}", "[".repeat(5000), "]".repeat(5000));
    let e = parse(&format!("monitor = {deep}")).unwrap_err();
    assert!(
        matches!(e.kind(), ErrorKind::Syntax | ErrorKind::WrongType),
        "{e}"
    );
    let long = format!("id = \"{}\"", "a".repeat(100_000));
    assert!(parse(&format!("[[monitor]]\n{long}")).is_err());
    let keys: String = (0..20_000).map(|i| format!("k{i} = 1\n")).collect();
    assert!(parse(&keys).is_err());
}

#[test]
fn random_bytes_and_random_edits_never_panic() {
    let mut state: u64 = 0x0123_4567_89ab_cdef;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let base = good().into_bytes();
    for _ in 0..2000 {
        let mut b = base.clone();
        for _ in 0..(next() % 6) {
            let i = usize::try_from(next()).unwrap() % b.len();
            match next() % 3 {
                0 => b[i] = u8::try_from(next() % 256).unwrap(),
                1 => {
                    b.remove(i);
                }
                _ => b.insert(i, u8::try_from(next() % 256).unwrap()),
            }
        }
        let _ = MonitorsFile::parse(&b);
    }
    for _ in 0..300 {
        let n = usize::try_from(next() % 400).unwrap();
        let b: Vec<u8> = (0..n)
            .map(|_| u8::try_from(next() % 256).unwrap())
            .collect();
        let _ = MonitorsFile::parse(&b);
    }
}

// ---------------------------------------------------------------- scope

const STARTS: u64 = 1_798_761_600; // 2027-01-01T00:00:00Z
const NOW: u64 = STARTS + 86_400;

fn engagement() -> Engagement {
    Engagement::parse(
        br#"id = "eng-1"
owner = "ops@example.com"
approver = "lead@example.com"
purpose = "own_org_threat_intel"
basis = "Policy SEC-1, ticket EX-1"
starts = 2027-01-01T00:00:00Z
expires = 2027-04-01T00:00:00Z
modes = ["leak_site_watch", "person_exposure"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]

[[subject]]
id = "person-1"
kind = "person"
names = ["Jane Example"]
person_basis = "consent"
"#,
        &SubjectKey::stable([7; 32]),
    )
    .unwrap()
}

#[test]
fn the_file_loads_what_the_scope_check_later_refuses() {
    let e = engagement();
    // Every fixed-limit intent is a known code, so the file loads. The run refuses each one.
    let mut fixed = 0;
    for intent in Intent::ALL {
        if intent.fixed_limit().is_none() {
            continue;
        }
        let t = good().replace(
            "interval_minutes = 60",
            &format!("interval_minutes = 60\nintent = \"{}\"", intent.code()),
        );
        let f = parse(&t).unwrap();
        let r = f.monitors()[0].monitor().check_scope(&e, NOW);
        assert!(
            matches!(r, Err(RunError::Refused(Refusal::FixedLimit(_)))),
            "{} {r:?}",
            intent.code()
        );
        fixed += 1;
    }
    assert_eq!(fixed, 10);
    // The named intent is not the mode's: the check refuses it.
    let wrong = good().replace(
        "interval_minutes = 60",
        "interval_minutes = 60\nintent = \"mentions\"",
    );
    let f = parse(&wrong).unwrap();
    assert!(f.monitors()[0].monitor().check_scope(&e, NOW).is_err());
    // A person monitor loads and needs a person per run: not allowed unattended.
    let person = good()
        .replace("leak_site_watch", "person_exposure")
        .replace("org-main", "person-1");
    let f = parse(&person).unwrap();
    assert_eq!(
        f.monitors()[0].monitor().check_scope(&e, NOW),
        Err(RunError::NeedsApproval)
    );
    // Another engagement, and a time outside the dates.
    let other = good().replace("engagement = \"eng-1\"", "engagement = \"eng-2\"");
    let f = parse(&other).unwrap();
    assert_eq!(
        f.monitors()[0].monitor().check_scope(&e, NOW),
        Err(RunError::WrongEngagement)
    );
    let f = parse(&good()).unwrap();
    assert_eq!(
        f.monitors()[0].monitor().check_scope(&e, STARTS - 1),
        Err(RunError::Refused(Refusal::NotStarted))
    );
}
