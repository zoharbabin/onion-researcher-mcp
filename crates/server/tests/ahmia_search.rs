#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The engine that is on by default, Ahmia, through the real server over stdio: two requests per
//! search, the budget, failures and the off switch. The engine is a fake SOCKS origin that serves
//! the hand-written pages of `tests/fixtures/engines/`. No Tor traffic.

mod common;

use std::net::SocketAddr;
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Fake, Mcp, TempDir, Tripwire, denylist_dir, http_ok, now_secs, policy, routes};
use onion_researcher_testkit::{Handshake, Script};
use serde_json::{Value, json};

/// The engine hosts, from the engine table.
const AHMIA: &str = "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion";
const VORMWEB: &str = "volkancfgpi4c7ghph6id2t7vcntenuly66qjt6oedwtjmyj4tkk5oqd.onion";
/// The hosts of `ahmia/results.html`, in page order.
const H1: &str = "kkfkb37tvk6qhf5hlxprk75fysugp2xgig5bgxi73ojraqeg5efkbqqd.onion";
const H2: &str = "l2vrj5uvk3kptzwhvtsidrcdmfixn2prlyspekycustdjdi6maqmreid.onion";
const H3: &str = "33h52jdwkhrsimd2p3efv5q73jxesl2vcl2zendccs74gvao4zmoq2qd.onion";
const H4: &str = "jlg4sxzdi5rlz6tlbri5xk4fgei62brdxxfi2fcmfqolmltpdihgboid.onion";
const QUERY: &str = "synthetic archive";

fn fixture(name: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/engines")
        .join(name);
    std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

fn answer(status: &str, headers: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status}\r\n{headers}Content-Length: 0\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

/// Ahmia answers `form` at `/` and `search` at its search path with the field of the form.
/// VormWeb answers its result fixture.
fn engines(form: Vec<u8>, search: Vec<u8>) -> Script {
    let vormweb = fixture("vormweb/results.html");
    routes(move |host, path| {
        if host == AHMIA && path == "/" {
            form.clone()
        } else if host == AHMIA
            && path.starts_with("/search/?q=")
            && path.ends_with("&0a1b2c=3d4e5f")
        {
            search.clone()
        } else if host == VORMWEB {
            http_ok("text/html; charset=utf-8", &vormweb)
        } else {
            answer("404 Not Found", "")
        }
    })
}

fn page(name: &str) -> Vec<u8> {
    http_ok("text/html; charset=utf-8", &fixture(name))
}

fn good() -> Script {
    engines(page("ahmia/form.html"), page("ahmia/results.html"))
}

struct Rig {
    mcp: Mcp,
    _dirs: Vec<TempDir>,
}

/// A `discover` server. `extra` is added to `policy.toml`: nothing turns Ahmia on.
fn start(tag: &str, extra: &str, proxy: SocketAddr, denied: Option<&[&str]>) -> Rig {
    let config = TempDir::with_policy(
        &format!("ahmia-{tag}"),
        &policy(&[], &format!("mode = \"discover\"\n{extra}\n")),
    );
    let deny = denied.map(|d| denylist_dir(&format!("ahmia-deny-{tag}"), d, 1200, now_secs()));
    let env: Vec<(&str, &str)> = deny
        .iter()
        .map(|d| ("ONION_DENYLIST_DIR", d.0.to_str().unwrap()))
        .collect();
    let mcp = Mcp::start_with_env(&config.0, Some(proxy), &env);
    let mut dirs = vec![config];
    dirs.extend(deny);
    Rig { mcp, _dirs: dirs }
}

fn call(s: &mut Mcp, tool: &str, args: Value) -> Value {
    s.call(tool, args)["result"]["structuredContent"].clone()
}

fn search(s: &mut Mcp) -> Value {
    call(s, "onion_search", json!({ "query": QUERY }))
}

fn engine<'a>(r: &'a Value, id: &str) -> &'a Value {
    r["coverage"]["engines"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == id)
        .unwrap_or_else(|| panic!("no engine {id} in {r}"))
}

fn hosts_of(r: &Value) -> Vec<&str> {
    r["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["host"].as_str().unwrap())
        .collect()
}

fn heads(seen: &[Handshake]) -> Vec<String> {
    seen.iter()
        .map(|h| String::from_utf8_lossy(&h.request_head).into_owned())
        .collect()
}

#[test]
fn a_default_search_reads_the_form_and_then_searches() {
    let fake = Fake::start(good());
    let mut rig = start("two", "", fake.addr, None);
    let s = &mut rig.mcp;
    let before = call(s, "onion_status", json!({}));
    assert_eq!(before["search"]["engines"][0]["id"], "ahmia", "{before}");
    assert_eq!(before["search"]["engines"].as_array().unwrap().len(), 1);

    let r = search(s);
    assert_eq!(r["outcome"], "results", "{r}");
    assert_eq!(engine(&r, "ahmia")["outcome"], "ok", "{r}");
    assert_eq!(hosts_of(&r), [H1, H2, H3, H4]);
    assert_eq!(r["budget"]["requests_left"], 198, "{r}");
    assert_eq!(r["budget"]["searches_left"], 49, "one search, two requests");
    let read = fixture("ahmia/form.html").len() + fixture("ahmia/results.html").len();
    assert_eq!(
        before["budget"]["bytes_left"].as_u64().unwrap()
            - r["budget"]["bytes_left"].as_u64().unwrap(),
        read as u64
    );

    let sent = heads(&fake.handshakes());
    assert_eq!(sent.len(), 2);
    assert!(sent[0].starts_with("GET / HTTP/1.1\r\n"), "{}", sent[0]);
    assert!(
        sent[1].starts_with("GET /search/?q=synthetic%20archive&0a1b2c=3d4e5f HTTP/1.1\r\n"),
        "{}",
        sent[1]
    );
    for head in &sent {
        let head = head.to_ascii_lowercase();
        assert!(!head.contains("cookie:"), "{head}");
        assert!(!head.contains("referer:"), "{head}");
    }

    let done = rig.mcp.finish();
    let notice = done
        .stderr
        .lines()
        .find(|l| l.contains("search engine ahmia is on"))
        .unwrap_or_else(|| panic!("no engine notice: {}", done.stderr));
    assert!(notice.contains("sees every query"), "{notice}");
    assert!(!notice.contains(".onion"), "{notice}");
    let lines: Vec<Value> = done
        .stderr
        .lines()
        .filter(|l| l.starts_with("{\"seq\":"))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let on: Vec<&Value> = lines
        .iter()
        .filter(|l| l["kind"] == "engine_enabled")
        .collect();
    assert_eq!(on.len(), 1);
    assert_eq!(on[0]["reason"], "ahmia");
    let line = lines.iter().find(|l| l.get("search").is_some()).unwrap();
    assert_eq!(line["attempts"], 2, "{line}");
    assert_eq!(line["search"]["engines"], json!({ "ahmia": "ok" }));
}

#[test]
fn a_result_on_the_denylist_is_tagged() {
    let fake = Fake::start(good());
    let mut rig = start("tag", "", fake.addr, Some(&[H2]));
    let r = search(&mut rig.mcp);
    assert_eq!(r["coverage"]["tagged_denylist"], 1, "{r}");
    let tagged: Vec<&str> = r["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|x| x["denylisted"] == true)
        .map(|x| x["host"].as_str().unwrap())
        .collect();
    assert_eq!(tagged, [H2]);
}

#[test]
fn a_failed_request_ends_the_engine_call_with_a_typed_outcome() {
    let form = || page("ahmia/form.html");
    // (case, form answer, search answer, outcome, reason, requests)
    let cases = [
        (
            "no form field",
            http_ok("text/html; charset=utf-8", "<p>No form here.</p>"),
            page("ahmia/results.html"),
            "parser_degraded",
            None,
            1,
        ),
        (
            "form page fails",
            answer("500 Oops", "Content-Type: text/html\r\n"),
            page("ahmia/results.html"),
            "error",
            Some("http_status"),
            1,
        ),
        (
            "the search redirects",
            form(),
            answer("302 Found", "Location: /\r\n"),
            "error",
            Some("redirect_not_allowed"),
            2,
        ),
        (
            "result links of another form",
            form(),
            http_ok(
                "text/html; charset=utf-8",
                &fixture("ahmia/results.html").replace("redirect_url=", "to="),
            ),
            "parser_degraded",
            None,
            2,
        ),
        (
            "a page of another shape",
            form(),
            page("ahmia/layout_changed.html"),
            "parser_degraded",
            None,
            2,
        ),
    ];
    for (i, (case, form, results, outcome, reason, requests)) in cases.into_iter().enumerate() {
        let fake = Fake::start(engines(form, results));
        let mut rig = start(&format!("fail-{i}"), "", fake.addr, None);
        let r = search(&mut rig.mcp);
        let e = engine(&r, "ahmia");
        assert_eq!(e["outcome"], outcome, "{case}: {r}");
        assert_eq!(e["reason"].as_str(), reason, "{case}: {r}");
        assert_eq!(r["outcome"], "could_not_look", "{case}: {r}");
        assert_eq!(r["budget"]["requests_left"], 200 - requests, "{case}: {r}");
        assert_eq!(fake.handshakes().len(), requests, "{case}");
    }
}

#[test]
fn one_engine_that_fails_does_not_fail_the_search() {
    let fake = Fake::start(engines(
        answer("500 Oops", "Content-Type: text/html\r\n"),
        answer("500 Oops", "Content-Type: text/html\r\n"),
    ));
    let mut rig = start(
        "other",
        "[search]\nengines = [\"vormweb\"]\nacknowledged = [\"vormweb\"]",
        fake.addr,
        None,
    );
    let r = search(&mut rig.mcp);
    assert_eq!(engine(&r, "ahmia")["outcome"], "error", "{r}");
    assert_eq!(engine(&r, "vormweb")["outcome"], "ok", "{r}");
    assert_eq!(r["outcome"], "results", "{r}");
}

#[test]
fn with_room_for_one_request_nothing_is_sent() {
    let trip = Tripwire::new();
    let mut rig = start(
        "budget",
        "[budget.session]\nmax_requests = 1",
        trip.addr,
        None,
    );
    let r = search(&mut rig.mcp);
    assert_eq!(engine(&r, "ahmia")["reason"], "budget_requests", "{r}");
    assert_eq!(r["outcome"], "could_not_look");
    assert_eq!(r["budget"]["requests_left"], 1);
    let st = call(&mut rig.mcp, "onion_status", json!({}));
    assert_eq!(st["search"]["engines"][0]["breaker"], "closed");
    trip.assert_never_dialed("a call the budget cannot pay for");
}

#[test]
fn disabled_turns_the_default_engine_off() {
    let trip = Tripwire::new();
    let mut rig = start("off", "[search]\ndisabled = [\"ahmia\"]", trip.addr, None);
    let st = call(&mut rig.mcp, "onion_status", json!({}));
    assert_eq!(st["search"]["engines"], json!([]), "{st}");
    let r = search(&mut rig.mcp);
    assert_eq!(r["coverage"]["remote_skipped"], "no_engine_on", "{r}");
    trip.assert_never_dialed("a search with the engine off");
    let done = rig.mcp.finish();
    assert!(
        !done.stderr.contains("search engine ahmia"),
        "{}",
        done.stderr
    );
}

#[test]
fn a_query_the_engine_cannot_take_is_not_sent() {
    let trip = Tripwire::new();
    let mut rig = start("long", "", trip.addr, None);
    // Too many words, and short enough in words and characters but too long once encoded.
    let words = ["word"; 11].join(" ");
    let encoded = format!("{} {}", "\u{436}".repeat(35), "\u{430}".repeat(35));
    for query in [words, encoded.clone(), encoded.clone(), encoded] {
        let r = call(&mut rig.mcp, "onion_search", json!({ "query": query }));
        assert_eq!(engine(&r, "ahmia")["reason"], "query_too_long", "{r}");
        assert_eq!(r["budget"]["requests_left"], 200, "{r}");
    }
    assert_closed(&mut rig.mcp);
    trip.assert_never_dialed("a query over the engine limit");
}

/// Ahmia's breaker is closed and counts no failure.
fn assert_closed(s: &mut Mcp) {
    let st = call(s, "onion_status", json!({}));
    let e = &st["search"]["engines"][0];
    assert_eq!(e["breaker"], "closed", "{st}");
    assert_eq!(e["consecutive_failures"], 0, "{st}");
}

#[test]
fn a_refused_query_is_could_not_look_and_does_not_open_the_breaker() {
    let form = page("ahmia/form.html");
    let help = page("ahmia/help_page.html");
    let results = page("ahmia/results.html");
    let fake = Fake::start(routes(move |_, path| {
        if path == "/" {
            form.clone()
        } else if path.starts_with("/search/?q=unwanted&") {
            help.clone()
        } else {
            results.clone()
        }
    }));
    let mut rig = start("refused", "", fake.addr, None);
    let s = &mut rig.mcp;
    // More than `breaker_failures`.
    for _ in 0..4 {
        let r = call(s, "onion_search", json!({ "query": "unwanted" }));
        assert_eq!(r["outcome"], "could_not_look", "{r}");
        let e = engine(&r, "ahmia");
        assert_eq!(e["outcome"], "refused", "{r}");
        assert_eq!(e["read"], false, "{r}");
        assert!(
            !r["warnings"].to_string().contains("parser_degraded"),
            "{r}"
        );
    }
    assert_closed(s);
    let r = search(s);
    assert_eq!(engine(&r, "ahmia")["outcome"], "ok", "{r}");
}

#[test]
fn both_requests_share_one_deadline() {
    let (form, results) = (page("ahmia/form.html"), page("ahmia/results.html"));
    // Each answer is inside the deadline, and the two together are not.
    let fake = Fake::start(Script::Dynamic(Arc::new(move |h: &Handshake| {
        let first = h.request_head.starts_with(b"GET / ");
        let answer = if first { &form } else { &results };
        (Duration::from_millis(1200), answer.clone())
    })));
    let mut rig = start("deadline", "[search]\ndeadline_ms = 2000", fake.addr, None);
    let r = search(&mut rig.mcp);
    let e = engine(&r, "ahmia");
    assert_eq!(e["outcome"], "timeout", "{r}");
    assert_eq!(e["reason"], "deadline", "{r}");
    assert_eq!(r["outcome"], "could_not_look", "{r}");
    assert_eq!(r["budget"]["requests_left"], 198, "{r}");
    assert_eq!(fake.handshakes().len(), 2);
    // The second request is cut at the deadline, so its page is never read.
    let form_bytes = fixture("ahmia/form.html").len() as u64;
    assert_eq!(r["budget"]["bytes_left"], 50_000_000 - form_bytes, "{r}");
}

#[test]
fn a_net_service_that_never_answers_is_cut_at_the_deadline() {
    let config = TempDir::with_policy(
        "an",
        &policy(&[], "mode = \"discover\"\n[search]\ndeadline_ms = 1000\n"),
    );
    let socket = config.0.join("s");
    let listener = UnixListener::bind(&socket).unwrap();
    // Every connection stays open and gets no answer.
    // `incoming` has no end, so `collect` cannot be used.
    std::thread::spawn(move || {
        let mut held = Vec::new();
        for stream in listener.incoming() {
            held.push(stream);
        }
    });
    let env = [("ONION_NET_SOCKET", socket.to_str().unwrap())];
    let mut s = Mcp::start_with_env(&config.0, None, &env);
    let started = Instant::now();
    let r = search(&mut s);
    // The socket client on its own gives up 5 s after the deadline.
    let took = started.elapsed();
    assert!(took < Duration::from_secs(4), "{took:?}: {r}");
    let e = engine(&r, "ahmia");
    assert_eq!(e["outcome"], "timeout", "{r}");
    assert_eq!(e["reason"], "deadline", "{r}");
}

#[test]
fn a_budget_that_ends_between_the_two_requests_is_not_a_failure_of_the_engine() {
    let fake = Fake::start(good());
    // The form page takes every byte the session has.
    let bytes = fixture("ahmia/form.html").len();
    let mut rig = start(
        "midcall",
        &format!("[budget.session]\nmax_bytes = {bytes}"),
        fake.addr,
        None,
    );
    let r = search(&mut rig.mcp);
    let e = engine(&r, "ahmia");
    assert_eq!(e["reason"], "budget_bytes", "{r}");
    assert_eq!(r["outcome"], "could_not_look", "{r}");
    assert_eq!(r["budget"]["requests_left"], 199, "{r}");
    assert_eq!(fake.handshakes().len(), 1);
    assert_closed(&mut rig.mcp);
}

#[test]
fn strict_mode_says_nothing_about_an_engine_the_file_does_not_name() {
    let trip = Tripwire::new();
    let config = TempDir::with_policy("ahmia-strict", &policy(&[], ""));
    let done = Mcp::start_with_env(&config.0, Some(trip.addr), &[]).finish();
    assert!(
        !done.stderr.contains("search is off") && !done.stderr.contains("search engine"),
        "{}",
        done.stderr
    );
}

#[test]
fn a_protected_term_is_not_sent_to_the_default_engine() {
    let engagement = r#"id = "eng-ahmia"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "breach_response"
basis = "Synthetic test engagement, ticket EXAMPLE-1"
starts = 2020-01-01T00:00:00Z
expires = 2099-01-01T00:00:00Z
modes = ["person_exposure"]
allow_remote_sensitive_terms = false

[[subject]]
id = "p1"
kind = "person"
names = ["Jane Doe"]
person_basis = "consent"
"#;
    let fake = Fake::start(good());
    let config = TempDir::with_policy("ahmia-ladder", &policy(&[], "mode = \"discover\"\n"));
    std::fs::write(config.0.join("engagement.toml"), engagement).unwrap();
    let mut s = Mcp::start_with_env(&config.0, Some(fake.addr), &[]);
    let r = call(
        &mut s,
        "onion_search",
        json!({ "query": "jane doe archive" }),
    );
    assert_eq!(r["coverage"]["remote_skipped"], "protected_term", "{r}");
    assert_eq!(r["coverage"]["engines_asked"], 0, "{r}");
    assert_eq!(fake.handshakes().len(), 0);
    // A query with no term of the engagement is sent.
    let r = search(&mut s);
    assert_eq!(engine(&r, "ahmia")["outcome"], "ok", "{r}");
    assert_eq!(fake.handshakes().len(), 2);
}
