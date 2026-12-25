#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! `onion_hunt` reads a few sources at once. The result, the audit trail, the budgets and the
//! stops must be what reading them one at a time gives. Every page is synthetic, every address is
//! generated, and the only peer is the fake proxy on loopback.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use common::{Client, Fake, Mcp, TempDir, routes_timed};
use serde_json::{Value, json};
use sha3::{Digest, Sha3_256};

const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// A valid v3 host from a synthetic key. It belongs to no service.
fn host(i: u64) -> String {
    let mut key = [0u8; 32];
    key[..8].copy_from_slice(&i.to_le_bytes());
    key[8] = 0x6a;
    let mut h = Sha3_256::new();
    h.update(b".onion checksum");
    h.update(key);
    h.update([3u8]);
    let sum = h.finalize();
    let mut bytes = [0u8; 35];
    bytes[..32].copy_from_slice(&key);
    bytes[32..34].copy_from_slice(&sum[..2]);
    bytes[34] = 3;
    let mut out = String::with_capacity(62);
    let (mut acc, mut bits) = (0u32, 0u32);
    for b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    out.push_str(".onion");
    out
}

const ENGAGEMENT: &str = r#"id = "eng-1"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "breach_response"
basis = "Synthetic test engagement, ticket EXAMPLE-1"
starts = 2020-01-01T00:00:00Z
expires = 2090-01-01T00:00:00Z
modes = ["brand_exposure"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
"#;

/// The config folder of a run: `hosts` as one catalog, `allow` on the allowlist. `policy_top`
/// holds the top-level keys and tables of `policy.toml` other than the allowlist.
fn config(tag: &str, hosts: &[String], allow: &[String], policy_top: &str) -> TempDir {
    let mut policy = policy_top.to_owned();
    for h in allow {
        policy.push_str(&format!("\n[[allow]]\nhost = \"{h}\"\n"));
    }
    let dir = TempDir::with_policy(&format!("hunt-par-{tag}"), &policy);
    std::fs::write(dir.0.join("engagement.toml"), ENGAGEMENT).unwrap();
    common::write_state_key(&dir.0);
    let cat = dir.0.join("catalogs");
    std::fs::create_dir_all(&cat).unwrap();
    std::fs::write(cat.join("c.txt"), hosts.join("\n")).unwrap();
    std::fs::write(
        cat.join("catalogs.toml"),
        "[[catalog]]\nfile = \"c.txt\"\nformat = \"list\"\nsource = \"Fixture\"\nlicense = \"synthetic\"\ncategory = \"fixture\"\n",
    )
    .unwrap();
    dir
}

/// A server over `hosts`, all on the allowlist.
fn boot(tag: &str, hosts: &[String], policy_top: &str, fake: &Fake) -> (Mcp, TempDir) {
    let dir = config(tag, hosts, hosts, policy_top);
    let mcp = Mcp::start(&dir.0, Some(fake.addr));
    (mcp, dir)
}

fn hosts(n: u64) -> Vec<String> {
    (0..n).map(host).collect()
}

fn page(body: &str) -> Vec<u8> {
    common::http_ok(
        "text/html; charset=utf-8",
        &format!("<html><head><title>t</title></head><body><p>{body}</p></body></html>"),
    )
}

/// `policy.toml` tables: no gap between requests to one host, and these session budgets.
fn budgets(extra: &str) -> String {
    format!("[budget.host]\nmin_gap_ms = 0\n[budget.session]\n{extra}\n")
}

fn brand() -> Value {
    json!({ "mode": "brand_exposure", "subject_id": "org-main" })
}

fn hunt_with(mcp: &mut Mcp, args: Value) -> Value {
    let resp = mcp.call("onion_hunt", args);
    let r = resp["result"]["structuredContent"].clone();
    assert!(r.is_object(), "{resp}");
    r
}

fn hunt(mcp: &mut Mcp) -> Value {
    hunt_with(mcp, brand())
}

fn audit_lines(stderr: &str) -> Vec<Value> {
    stderr
        .lines()
        .filter(|l| l.starts_with("{\"seq\":"))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// The fetch lines of the hunts: one for each source that was tried.
fn read_lines(stderr: &str) -> Vec<Value> {
    audit_lines(stderr)
        .into_iter()
        .filter(|l| l["tool"] == "onion_hunt" && l.get("attempts").is_some())
        .collect()
}

// ---------------------------------------------------------------------------------------------
// The same answers give the same result and trail

/// `v` without what differs between any two runs: clock values, and random or keyed hex, which
/// becomes its number of first appearance. The requests left (`requests_left` in a result,
/// `requests` in the `budget` of a line) become the requests used, so runs with other limits
/// compare.
fn stable(v: &Value, max_requests: u64, seen: &mut Vec<String>) -> Value {
    match v {
        Value::Object(o) => o
            .iter()
            .filter(|(k, _)| !["t", "prev", "h", "elapsed_ms", "first_seen"].contains(&k.as_str()))
            .map(|(k, x)| {
                let x = match (
                    k.as_str(),
                    x.as_u64(),
                    x.get("requests").and_then(Value::as_u64),
                ) {
                    ("requests_left", Some(left), _) => json!(max_requests - left),
                    ("budget", _, Some(left)) => {
                        let mut b = x.clone();
                        b["requests"] = json!(max_requests - left);
                        b
                    }
                    _ => stable(x, max_requests, seen),
                };
                (k.clone(), x)
            })
            .collect::<serde_json::Map<_, _>>()
            .into(),
        Value::Array(a) => a.iter().map(|x| stable(x, max_requests, seen)).collect(),
        // A time of the clock.
        Value::String(s) if s.starts_with("20") && s.ends_with('Z') => json!("time"),
        Value::String(s) => Value::String(stable_text(s, seen)),
        other => other.clone(),
    }
}

/// Every run of 16 or more hex characters as `#n`.
fn stable_text(s: &str, seen: &mut Vec<String>) -> String {
    let mut out = String::new();
    let mut run = String::new();
    for c in s.chars().chain(['\0']) {
        if c.is_ascii_hexdigit() {
            run.push(c);
            continue;
        }
        if run.len() >= 16 {
            let n = seen.iter().position(|x| *x == run).unwrap_or_else(|| {
                seen.push(run.clone());
                seen.len() - 1
            });
            out.push_str(&format!("#{n}"));
        } else {
            out.push_str(&run);
        }
        run.clear();
        if c != '\0' {
            out.push(c);
        }
    }
    out
}

struct Run {
    result: Value,
    trail: Vec<Value>,
    report: Value,
    most_at_once: usize,
}

/// One hunt over eight sources of every kind. `delay(i)` is the wait of source `i`.
fn mixed_run(tag: &str, max_requests: u64, delay: fn(usize) -> Duration) -> Run {
    let catalog = hosts(8);
    let target = host(50);
    let mut allow = catalog.clone();
    // Source 4 is not allowed by the policy.
    allow.remove(4);
    allow.push(target.clone());
    let routes: Vec<(String, Vec<u8>)> = vec![
        (catalog[0].clone(), page("Example Corp customer list.")),
        (catalog[1].clone(), Vec::new()),
        (
            catalog[2].clone(),
            page("Nothing to see on this page today."),
        ),
        (
            catalog[3].clone(),
            common::http_redirect(302, &format!("http://{target}/")),
        ),
        (
            target.clone(),
            page("Example Corp mirror post, moved here."),
        ),
        (
            catalog[5].clone(),
            page("Internal files of Example Corp are for sale now."),
        ),
        (catalog[6].clone(), Vec::new()),
        (
            catalog[7].clone(),
            page("Example Corp was named in a post on this forum page."),
        ),
    ];
    let sources = catalog.clone();
    let fake = Fake::start(routes_timed(move |h, _path| {
        let bytes = routes
            .iter()
            .find(|(host, _)| host == h)
            .map_or_else(Vec::new, |(_, b)| b.clone());
        let i = sources.iter().position(|x| x == h).unwrap_or(0);
        (delay(i), bytes)
    }));
    let policy = budgets(&format!("max_requests = {max_requests}"));
    let dir = config(tag, &catalog, &allow, &policy);
    let mut mcp = Mcp::start(&dir.0, Some(fake.addr));
    let result = hunt(&mut mcp);
    let report = mcp.call("onion_report", json!({ "format": "json" }))["result"]
        ["structuredContent"]["view_json"]
        .clone();
    assert!(report.is_object());
    let most_at_once = fake.max_in_flight();
    let done = mcp.finish();
    let seen = &mut Vec::new();
    let result = stable(&result, max_requests, seen);
    // The hunt lines only: the report call and the session lines follow them.
    let lines = &mut Vec::new();
    let trail = audit_lines(&done.stderr)
        .iter()
        .filter(|l| l["tool"] == "onion_hunt")
        .map(|l| stable(l, max_requests, lines))
        .collect();
    let report = stable(&report["hunts"], max_requests, &mut Vec::new());
    Run {
        result,
        trail,
        report,
        most_at_once,
    }
}

#[test]
fn the_result_and_the_trail_do_not_depend_on_the_order_the_pages_arrive_in() {
    let slowest_first = |i: usize| Duration::from_millis(100 * (8 - i as u64));
    let fastest_first = |i: usize| Duration::from_millis(100 * i as u64);
    // With fewer requests left than two sources can take at worst, sources are read one at a
    // time. That run is the one the others must equal.
    let one = mixed_run("order-one", 23, fastest_first);
    assert_eq!(one.most_at_once, 1);
    assert_eq!(
        one.result["findings"].as_array().unwrap().len(),
        4,
        "{}",
        one.result
    );
    assert_eq!(
        one.result["coverage"]["sources"]["failed"], 3,
        "{}",
        one.result
    );
    // Seven reads, one redirect, the hunt source lines, the findings and the hunt line.
    assert!(one.trail.len() > 16, "{}", one.trail.len());
    assert_eq!(one.report["total"], 1, "{}", one.report);
    for (tag, delay) in [
        ("order-slowest", slowest_first as fn(usize) -> Duration),
        ("order-fastest", fastest_first),
    ] {
        let many = mixed_run(tag, 200, delay);
        assert_eq!(many.most_at_once, 3, "{tag}");
        assert_eq!(many.result, one.result, "{tag}");
        assert_eq!(many.trail, one.trail, "{tag}");
        assert_eq!(many.report, one.report, "{tag}");
    }
}

// ---------------------------------------------------------------------------------------------
// Budgets

/// A reservation holds a whole page of the byte budget. Reads in flight must not use up what a
/// later source needs.
#[test]
fn reads_in_flight_never_take_the_bytes_of_a_later_source() {
    let catalog = hosts(10);
    let body = page("nothing here");
    let fake = Fake::start(routes_timed(move |_h, _p| {
        (Duration::from_millis(200), body.clone())
    }));
    // Four pages of the largest size: two reads and two spare requests, not three reads.
    let (mut mcp, _dir) = boot("bytes", &catalog, &budgets("max_bytes = 22000000"), &fake);
    let r = hunt(&mut mcp);
    assert_eq!(r["coverage"]["sources"]["answered"], 10, "{r}");
    assert_eq!(r["warnings"], json!([]), "{r}");
    assert_eq!(r["complete"], true, "{r}");
    assert_eq!(fake.max_in_flight(), 2);
    let done = mcp.finish();
    let read: u64 = read_lines(&done.stderr)
        .iter()
        .map(|l| l["bytes"].as_u64().unwrap())
        .sum();
    assert_eq!(r["budget"]["bytes_left"], 22_000_000 - read, "{r}");
}

/// Twelve dead sources take 36 dials. With 30 allowed, the first ten sources get three each and
/// the last two get none, as one at a time: no retry goes past the budget.
#[test]
fn reads_in_flight_never_pass_the_request_budget() {
    let catalog = hosts(12);
    let fake = Fake::start(routes_timed(|_h, _p| (Duration::ZERO, Vec::new())));
    let (mut mcp, _dir) = boot("requests", &catalog, &budgets("max_requests = 30"), &fake);
    let r = hunt(&mut mcp);
    assert_eq!(fake.handshakes().len(), 30, "{r}");
    assert_eq!(r["budget"]["requests_left"], 0, "{r}");
    assert_eq!(r["warnings"], json!(["budget_requests"]), "{r}");
    assert!(fake.max_in_flight() >= 2);
    let done = mcp.finish();
    let lines = read_lines(&done.stderr);
    let attempts: Vec<u64> = lines
        .iter()
        .map(|l| l["attempts"].as_u64().unwrap())
        .collect();
    assert_eq!(attempts, [3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 0, 0]);
    let left: Vec<u64> = lines
        .iter()
        .map(|l| l["budget"]["requests"].as_u64().unwrap())
        .collect();
    assert_eq!(left, [27, 24, 21, 18, 15, 12, 9, 6, 3, 0, 0, 0]);
}

/// Each source redirects to a host of its own. With fourteen new hosts, one at a time reads the
/// first seven sources and their targets, and refuses the rest. Reads in flight must not give a
/// new host to a later source that an earlier one needs for its redirect.
#[test]
fn reads_in_flight_never_take_the_new_host_of_an_earlier_redirect() {
    let catalog = hosts(10);
    let targets: Vec<String> = (200..210).map(host).collect();
    let (from, to) = (catalog.clone(), targets.clone());
    let fake = Fake::start(routes_timed(move |h, _p| {
        let wait = Duration::from_millis(100);
        match from.iter().position(|x| x == h) {
            Some(i) => (
                wait,
                common::http_redirect(302, &format!("http://{}/", to[i])),
            ),
            None => (wait, page("Example Corp is here.")),
        }
    }));
    let allow: Vec<String> = catalog.iter().chain(&targets).cloned().collect();
    let dir = config("newhosts", &catalog, &allow, &budgets("max_new_hosts = 14"));
    let mut mcp = Mcp::start(&dir.0, Some(fake.addr));
    let r = hunt(&mut mcp);
    assert_eq!(r["coverage"]["sources"]["answered"], 7, "{r}");
    assert_eq!(r["coverage"]["sources"]["failed"], 3, "{r}");
    assert_eq!(r["warnings"], json!(["budget_new_hosts"]), "{r}");
    assert_eq!(r["budget"]["new_hosts_left"], 0, "{r}");
    let mut got = fake.hosts();
    got.sort();
    let mut want: Vec<String> = catalog[..7].iter().chain(&targets[..7]).cloned().collect();
    want.sort();
    assert_eq!(got, want);
    assert_eq!(fake.max_in_flight(), 3);
    mcp.finish();
}

/// With no new host left, sources that were reached before cannot interfere: they are still read
/// a few at a time. A session with `max_new_hosts` used up keeps its speed on a repeat.
#[test]
fn with_no_new_host_left_the_hosts_reached_before_are_still_read_at_once() {
    let catalog = hosts(8);
    let fake = Fake::start(routes_timed(|_h, _p| {
        (Duration::from_millis(200), page("nothing here"))
    }));
    let (mut mcp, _dir) = boot("known", &catalog, &budgets("max_new_hosts = 8"), &fake);
    let first = hunt(&mut mcp);
    assert_eq!(first["budget"]["new_hosts_left"], 0, "{first}");
    // Eight new hosts do not cover two sources and the spare requests.
    assert_eq!(fake.max_in_flight(), 1);
    let mut again = brand();
    again["sources"] = json!("same");
    let r = hunt_with(&mut mcp, again);
    assert_eq!(r["coverage"]["sources"]["answered"], 8, "{r}");
    assert_eq!(r["warnings"], json!([]), "{r}");
    assert_eq!(fake.max_in_flight(), 3);
    mcp.finish();
}

/// Each source redirects to a host of its own, and the later sources answer first. The line of a
/// source counts its own host and the hosts of its redirects, and those of the sources before it.
#[test]
fn the_line_of_a_source_counts_the_new_hosts_of_its_redirect() {
    let catalog = hosts(4);
    let targets: Vec<String> = (200..204).map(host).collect();
    let (from, to) = (catalog.clone(), targets.clone());
    let fake = Fake::start(routes_timed(move |h, _p| {
        match from.iter().position(|x| x == h) {
            Some(i) => (
                Duration::from_millis(100 * (4 - i as u64)),
                common::http_redirect(302, &format!("http://{}/", to[i])),
            ),
            None => (Duration::ZERO, page("nothing here")),
        }
    }));
    let allow: Vec<String> = catalog.iter().chain(&targets).cloned().collect();
    let dir = config("hopcount", &catalog, &allow, &budgets(""));
    let mut mcp = Mcp::start(&dir.0, Some(fake.addr));
    let r = hunt(&mut mcp);
    assert_eq!(r["budget"]["new_hosts_left"], 92, "{r}");
    assert_eq!(fake.max_in_flight(), 3);
    let done = mcp.finish();
    let left: Vec<u64> = read_lines(&done.stderr)
        .iter()
        .map(|l| l["budget"]["new_hosts"].as_u64().unwrap())
        .collect();
    assert_eq!(left, [98, 96, 94, 92]);
}

// ---------------------------------------------------------------------------------------------
// Other calls beside a hunt

/// Eight hunt sources that hang, and `others` further hosts that answer at once, all allowed.
/// The hunt is sent and `reads` of its sources are open when this returns.
fn beside_a_hung_hunt(
    tag: &str,
    others: &[String],
    policy_top: &str,
    reads: usize,
) -> (Fake, Mcp, TempDir) {
    let catalog = hosts(8);
    let hung = catalog.clone();
    let fake = Fake::start(routes_timed(move |h, _p| {
        let wait = if hung.iter().any(|q| q == h) {
            Duration::from_secs(50)
        } else {
            Duration::from_millis(200)
        };
        (wait, page("nothing here"))
    }));
    let allow: Vec<String> = catalog.iter().chain(others).cloned().collect();
    let dir = config(tag, &catalog, &allow, policy_top);
    let mut mcp = Mcp::start(&dir.0, Some(fake.addr));
    mcp.send_call("onion_hunt", brand());
    settle(&fake, reads, reads);
    (fake, mcp, dir)
}

fn fetch_all(mcp: &mut Mcp, others: &[String]) -> Vec<Value> {
    let args = others
        .iter()
        .map(|h| json!({ "url": format!("http://{h}/") }))
        .collect();
    mcp.call_all("onion_fetch", args)
}

/// A hunt leaves three of the six streams free.
#[test]
fn three_fetches_beside_a_hunt_start_at_once() {
    let others: Vec<String> = (300..303).map(host).collect();
    let (_fake, mut mcp, _dir) = beside_a_hung_hunt("streams", &others, &budgets(""), 3);
    let start = Instant::now();
    for a in fetch_all(&mut mcp, &others) {
        let r = &a["result"]["structuredContent"]["results"][0];
        assert_eq!(r["status"], "fetched", "{a}");
    }
    assert!(
        start.elapsed() < Duration::from_secs(20),
        "{:?}",
        start.elapsed()
    );
}

/// Three whole pages of budget. A hunt that read two or three sources at once would hold what
/// two fetches beside it need, so it reads one.
#[test]
fn two_fetches_beside_a_hunt_keep_their_bytes() {
    let others: Vec<String> = (300..302).map(host).collect();
    let policy = budgets("max_bytes = 15728640");
    let (_fake, mut mcp, _dir) = beside_a_hung_hunt("spare", &others, &policy, 1);
    for a in fetch_all(&mut mcp, &others) {
        let r = &a["result"]["structuredContent"]["results"][0];
        assert_eq!(r["status"], "fetched", "{a}");
    }
}

// ---------------------------------------------------------------------------------------------
// The bound, the stops and the person

#[test]
fn all_hunts_of_a_session_together_read_at_most_three_sources_at_once() {
    let catalog = hosts(30);
    let fake = Fake::start(routes_timed(|_h, _p| {
        (Duration::from_millis(100), page("nothing here"))
    }));
    let (mut mcp, _dir) = boot(
        "bound",
        &catalog,
        &budgets("max_requests = 400\nmax_new_hosts = 100"),
        &fake,
    );
    mcp.drain_stderr();
    let answers = mcp.call_all("onion_hunt", vec![brand(), brand()]);
    for a in answers {
        let r = &a["result"]["structuredContent"];
        assert_eq!(
            r["coverage"]["sources"]["answered"],
            r["coverage"]["sources"]["tried"]
        );
    }
    assert_eq!(fake.handshakes().len(), 30);
    assert_eq!(fake.max_in_flight(), 3);
    mcp.finish();
}

/// Two hunts at once with a budget that is nearly used up: together they never dial past it.
#[test]
fn hunts_that_run_together_never_pass_the_request_budget() {
    let catalog = hosts(12);
    let fake = Fake::start(routes_timed(|_h, _p| {
        (Duration::from_millis(50), Vec::new())
    }));
    let (mut mcp, _dir) = boot("two-tight", &catalog, &budgets("max_requests = 30"), &fake);
    mcp.drain_stderr();
    let answers = mcp.call_all("onion_hunt", vec![brand(), brand()]);
    for a in answers {
        let r = &a["result"]["structuredContent"];
        assert_eq!(r["coverage"]["sources"]["tried"], 12, "{r}");
    }
    assert_eq!(fake.handshakes().len(), 30);
    // 30 requests hold the worst case of two sources, and no more.
    assert_eq!(fake.max_in_flight(), 2);
    mcp.finish();
}

/// With no proxy the first failure opens the global breaker. Only the reads that were already on
/// their way dial: every later source is refused before a request.
#[test]
fn a_proxy_that_cannot_be_reached_stops_the_dials() {
    let catalog = hosts(12);
    let dir = config("noproxy", &catalog, &catalog, &budgets(""));
    let mut mcp = Mcp::start(&dir.0, Some(common::closed_port()));
    let r = hunt(&mut mcp);
    assert_eq!(r["outcome"], "could_not_look", "{r}");
    assert_eq!(r["batch"]["left"], 12, "{r}");
    let done = mcp.finish();
    let lines = read_lines(&done.stderr);
    assert_eq!(lines.len(), 12);
    let dialed = lines.iter().filter(|l| l["attempts"] != 0).count();
    assert!((1..=3).contains(&dialed), "{dialed}");
    for l in &lines[3..] {
        assert_eq!(l["reason"], "proxy_breaker_open", "{l}");
        assert_eq!(l["attempts"], 0, "{l}");
    }
}

/// Sources 1 and 2 of eight hang: 0 is done and has its line, 3 is done and waits for them, and
/// no later source starts.
fn two_hung_sources(tag: &str) -> (Fake, Mcp, TempDir) {
    let catalog = hosts(8);
    let hung: Vec<String> = catalog[1..3].to_vec();
    let fake = Fake::start(routes_timed(move |h, _p| {
        let wait = if hung.iter().any(|q| q == h) {
            Duration::from_secs(50)
        } else {
            Duration::ZERO
        };
        (wait, page("nothing here"))
    }));
    let (mcp, dir) = boot(tag, &catalog, &budgets(""), &fake);
    (fake, mcp, dir)
}

/// Waits for `dials` handshakes with `open` of them not answered, then a moment more, in which
/// the server handles what it read and may start no other source.
fn settle(fake: &Fake, dials: usize, open: usize) {
    let end = Instant::now() + Duration::from_secs(30);
    while fake.handshakes().len() < dials || fake.open_now() != open {
        assert!(Instant::now() < end, "{} dials", fake.handshakes().len());
        std::thread::sleep(Duration::from_millis(20));
    }
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(fake.handshakes().len(), dials);
}

/// A cancel ends the reads in flight, starts no other, and keeps the line of each read that had
/// ended, also the ones that wait for a slower source before them.
#[test]
fn a_cancelled_hunt_leaves_nothing_running_and_keeps_the_lines_of_finished_reads() {
    let (fake, mut mcp, _dir) = two_hung_sources("cancel");
    let id = mcp.send_call("onion_hunt", brand());
    settle(&fake, 4, 2);
    mcp.cancel(id);
    fake.wait_open(0, Duration::from_secs(10));
    // An answer to a later call shows the cancel was handled.
    let status = mcp.call("onion_status", json!({}));
    assert!(status["result"].is_object(), "{status}");
    assert_eq!(
        fake.handshakes().len(),
        4,
        "a source started after the cancel"
    );
    assert!(!mcp.answered(id));
    let done = mcp.finish();
    let hunts: Vec<Value> = audit_lines(&done.stderr)
        .into_iter()
        .filter(|l| l["tool"] == "onion_hunt")
        .collect();
    let statuses: Vec<&str> = hunts
        .iter()
        .map(|l| l["status"].as_str().or(l["reason"].as_str()).unwrap())
        .collect();
    assert_eq!(statuses, ["fetched", "fetched", "cancelled"], "{hunts:#?}");
}

/// A server that is killed writes nothing more. Sources start only within a few places of the
/// first one with no line, so only that many dialed sources are missing from the trail, however
/// long the list behind them.
#[test]
fn a_killed_server_loses_the_lines_of_three_sources_at_most() {
    let catalog = hosts(20);
    let hung = catalog[5].clone();
    let fake = Fake::start(routes_timed(move |h, _p| {
        let wait = if h == hung {
            Duration::from_secs(50)
        } else {
            Duration::ZERO
        };
        (wait, page("nothing here"))
    }));
    let (mut mcp, _dir) = boot("killed", &catalog, &budgets(""), &fake);
    mcp.send_call("onion_hunt", brand());
    // Sources 0 to 4 have their lines. 5 hangs, 6 and 7 are done and wait for it.
    settle(&fake, 8, 1);
    let stderr = mcp.kill();
    assert_eq!(read_lines(&stderr).len(), 5, "{stderr}");
}

/// A hunt asks no person, also when its client can be asked and several sources are not on the
/// allowlist at once.
#[test]
fn a_hunt_over_unlisted_hosts_asks_the_person_nothing() {
    let catalog = hosts(8);
    let fake = Fake::start(routes_timed(|_h, _p| {
        (Duration::from_millis(50), page("nothing here"))
    }));
    let dir = config(
        "ask",
        &catalog,
        &catalog[..2],
        &format!("mode = \"discover\"\n{}", budgets("")),
    );
    let mut mcp = Mcp::start_as(
        &dir.0,
        Some(fake.addr),
        &[],
        Client::elicits(|_| common::approve(true)),
    );
    let r = hunt(&mut mcp);
    assert_eq!(r["coverage"]["sources"]["answered"], 2, "{r}");
    assert_eq!(r["coverage"]["sources"]["failed"], 6, "{r}");
    assert!(mcp.prompts.is_empty(), "{:?}", mcp.prompts);
    assert_eq!(fake.handshakes().len(), 2);
    mcp.finish();
}

/// The Tor check fails while the first sources are read. They end, and no other source dials.
#[test]
fn a_tor_check_that_fails_during_a_hunt_stops_new_reads() {
    use onion_researcher_core::engagement::{NoteKey, SubjectKey};
    use onion_researcher_core::policy::Policy;
    use onion_researcher_core::selfcheck::CanaryOutcome;
    use onion_researcher_mcp::audit::AuditLog;
    use onion_researcher_mcp::catalogs::CatalogSet;
    use onion_researcher_mcp::engagement::EngagementState;
    use onion_researcher_mcp::fetch_tool::FetchTool;
    use onion_researcher_mcp::hunt_tool::HuntTool;
    use onion_researcher_mcp::mirror_groups::MirrorGroups;
    use onion_researcher_mcp::selfcheck::Health;
    use onion_researcher_mcp::session_scope::{SessionKeys, SessionState};
    use onion_researcher_testkit::{FakeSocks, Script};

    let catalog = hosts(12);
    let dir = config("tordown", &catalog, &catalog, &budgets(""));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let health = Arc::new(Health::new());
        health.record_canary(CanaryOutcome::Pass, 0);
        let (flip, served) = (Arc::clone(&health), AtomicUsize::new(0));
        let body = page("nothing here");
        let fake = FakeSocks::start(Script::Dynamic(Arc::new(move |_| {
            if served.fetch_add(1, Ordering::SeqCst) == 0 {
                flip.record_canary(CanaryOutcome::Unreachable, 1);
            }
            (Duration::from_millis(100), body.clone())
        })))
        .await;
        let policy =
            Policy::from_toml(&std::fs::read_to_string(dir.0.join("policy.toml")).unwrap())
                .unwrap();
        let fetch = FetchTool::new(&policy, Some(fake.addr.into()), health).unwrap();
        let subjects = SubjectKey::stable([7; 32]);
        let engagement = Arc::new(EngagementState::load_with(&dir.0, &subjects));
        let session = Arc::new(SessionState::new(SessionKeys {
            subject: subjects,
            note: NoteKey::per_start([9; 32]),
            seal: None,
        }));
        let audit = Arc::new(
            AuditLog::from_os(Arc::new(|| 1_700_000_000_000), Box::new(std::io::sink())).unwrap(),
        );
        let hunt = HuntTool::new(
            engagement,
            Arc::new(CatalogSet::load(&dir.0, 1_700_000_000)),
            audit,
            session,
            policy.mode(),
            Arc::new(MirrorGroups::default()),
        );
        let args = brand().as_object().cloned().unwrap();
        let (result, _) = hunt.call(&fetch, Some(&args)).await.unwrap();
        let r = result.structured_content.unwrap();
        assert_eq!(fake.handshakes().len(), 3, "{r}");
        assert_eq!(r["coverage"]["sources"]["tried"], 12, "{r}");
        assert_eq!(r["coverage"]["sources"]["answered"], 3, "{r}");
        assert_eq!(r["batch"]["left"], 9, "{r}");
        assert_eq!(fake.open_now(), 0);
    });
}

// ---------------------------------------------------------------------------------------------
// The deadline of the call. These run in real time, with the smallest deadline that is allowed,
// except one. Lower bounds are exact. Upper bounds leave room for a slow runner.

/// The smallest `budget.hunt.deadline_secs`.
const SHORT: Duration = Duration::from_secs(30);

/// `budgets`, and the smallest call deadline.
fn short() -> String {
    format!("{}[budget.hunt]\ndeadline_secs = 30\n", budgets(""))
}

/// A source that does not answer while a test runs.
const HUNG: Duration = Duration::from_secs(300);

/// Reads that run beside each other reach the proxy in any order.
fn sorted(hosts: &[String]) -> Vec<String> {
    let mut v = hosts.to_vec();
    v.sort();
    v
}

fn timed_hunt(mcp: &mut Mcp) -> (Value, Duration) {
    let start = Instant::now();
    let r = hunt(mcp);
    (r, start.elapsed())
}

fn warnings(r: &Value) -> Vec<&str> {
    r["warnings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w.as_str().unwrap())
        .collect()
}

/// Three slow sources stand at the front and take every place. The first call gets nothing. The
/// next one must still read every other source, so they never starve.
#[test]
fn slow_sources_at_the_front_never_keep_the_others_from_their_turn() {
    let catalog = hosts(23);
    let hung: Vec<String> = catalog[..3].to_vec();
    let slow = hung.clone();
    let fake = Fake::start(routes_timed(move |h, _p| {
        let wait = if slow.iter().any(|q| q == h) {
            HUNG
        } else {
            Duration::ZERO
        };
        (wait, page("nothing here"))
    }));
    let (mut mcp, _dir) = boot("dl-front", &catalog, &short(), &fake);

    let (first, took) = timed_hunt(&mut mcp);
    assert!(took >= SHORT - Duration::from_secs(1), "{took:?}");
    assert!(took < SHORT + Duration::from_secs(20), "{took:?}");
    assert_eq!(first["outcome"], "could_not_look", "{first}");
    // Nothing was read, and the next call can read it: not `stop`.
    assert_eq!(first["reason"], "call_deadline", "{first}");
    assert_eq!(first["next_step"], "wait_and_retry", "{first}");
    assert_eq!(warnings(&first), ["call_deadline_reached"], "{first}");
    let sources = &first["coverage"]["sources"];
    assert_eq!(sources["tried"], 0, "{first}");
    assert_eq!(sources["failures"], json!([]), "{first}");
    assert_eq!(sources["not_tried"], 23, "{first}");
    assert_eq!(first["batch"]["left"], 23, "{first}");
    assert_eq!(first["budget"]["requests_left"], 197, "{first}");
    let detail = first["batch"]["detail"].as_str().unwrap();
    assert!(
        detail.starts_with("The call deadline was reached before any source was read."),
        "{detail}"
    );
    assert!(
        detail.ends_with("If that also says wait_and_retry, stop and report it."),
        "{detail}"
    );

    let (second, took) = timed_hunt(&mut mcp);
    assert!(took < SHORT - Duration::from_secs(5), "{took:?}");
    assert_eq!(second["coverage"]["sources"]["answered"], 20, "{second}");
    assert_eq!(second["batch"]["left"], 3, "{second}");
    assert_eq!(second["outcome"], "partly_read", "{second}");
    assert_eq!(second["next_step"], Value::Null, "{second}");
    assert_eq!(warnings(&second), [] as [&str; 0], "{second}");
    assert_eq!(sorted(&fake.hosts()[3..23]), sorted(&catalog[3..23]));

    let report = mcp.call("onion_report", json!({ "format": "json" }))["result"]
        ["structuredContent"]["view_json"]
        .to_string();
    assert!(report.contains("call_deadline_reached"), "{report}");
    assert!(!report.contains("differ_from_result"), "{report}");
    let done = mcp.finish();
    // Every dialed source has its line, with the true dial count and budget.
    let lines = read_lines(&done.stderr);
    assert_eq!(lines.len(), 23);
    for (i, line) in lines[..3].iter().enumerate() {
        assert_eq!(line["status"], "timeout", "{line}");
        assert_eq!(line["reason"], "call_deadline", "{line}");
        assert_eq!(line["attempts"], 1, "{line}");
        assert_eq!(line["budget"]["requests"], 199 - i as u64, "{line}");
    }
}

/// A source that started late and was cut stays in front: the next call reads it first. And a
/// source that had the whole call gives up its place.
#[test]
fn a_source_that_the_deadline_cut_late_is_the_first_one_of_the_next_call() {
    let catalog = hosts(23);
    let c = catalog.clone();
    let late_dials = AtomicUsize::new(0);
    let fake = Fake::start(routes_timed(move |h, _p| {
        let i = c.iter().position(|x| x == h).unwrap();
        let wait = match i {
            // Holds the window, so source 3 starts 3 s into the call.
            0 => Duration::from_secs(3),
            1 | 2 => HUNG,
            3 if late_dials.fetch_add(1, Ordering::SeqCst) == 0 => HUNG,
            _ => Duration::ZERO,
        };
        (wait, page("nothing here"))
    }));
    let (mut mcp, _dir) = boot("dl-late", &catalog, &short(), &fake);
    let first = hunt(&mut mcp);
    assert_eq!(first["coverage"]["sources"]["answered"], 1, "{first}");
    assert_eq!(first["coverage"]["sources"]["not_tried"], 22, "{first}");
    assert_eq!(first["batch"]["left"], 22, "{first}");
    assert_eq!(sorted(&fake.hosts()), sorted(&catalog[..4]));
    let detail = first["batch"]["detail"].as_str().unwrap();
    assert!(detail.contains("a later call reads them"), "{detail}");
    let second = hunt(&mut mcp);
    assert_eq!(second["coverage"]["sources"]["answered"], 20, "{second}");
    assert_eq!(second["batch"]["first"], 4, "{second}");
    assert!(fake.hosts()[4..7].contains(&catalog[3]));
    // Sources 1 and 2 had the whole first call: they are behind the ones that wait.
    assert!(!fake.hosts()[4..].contains(&catalog[1]));
    assert_eq!(second["batch"]["left"], 2, "{second}");
    mcp.finish();
}

/// No source starts with less than 10 s left: each takes 7 s, so the waves start at 0, 7 and 14 s
/// and none at 21 s. Nothing is cut, and the call returns before its deadline.
#[test]
fn no_source_starts_when_too_little_of_the_call_is_left() {
    let catalog = hosts(12);
    let fake = Fake::start(routes_timed(|_h, _p| {
        (Duration::from_secs(7), page("nothing here"))
    }));
    let (mut mcp, _dir) = boot("dl-little", &catalog, &short(), &fake);
    let (r, took) = timed_hunt(&mut mcp);
    assert!(took >= Duration::from_secs(21), "{took:?}");
    assert!(took < SHORT, "{took:?}");
    assert_eq!(fake.handshakes().len(), 9, "{r}");
    assert_eq!(r["coverage"]["sources"]["answered"], 9, "{r}");
    assert_eq!(r["coverage"]["sources"]["not_tried"], 3, "{r}");
    assert_eq!(r["batch"]["left"], 3, "{r}");
    assert_eq!(r["outcome"], "partly_read", "{r}");
    assert_eq!(r["complete"], false, "{r}");
    assert_eq!(warnings(&r), ["call_deadline_reached"], "{r}");
    assert_eq!(r["budget"]["requests_left"], 191, "{r}");
    let done = mcp.finish();
    assert_eq!(read_lines(&done.stderr).len(), 9);
}

/// The default deadline is 90 s. A source that fails on its own 60 s deadline is a failed source,
/// as without a call deadline. One that the call cuts is not, and the call does not wait the 60 s
/// that its request may take.
#[test]
fn by_default_a_hunt_returns_at_90_seconds_and_only_its_own_deadline_fails_a_source() {
    let catalog = hosts(8);
    let hung = [catalog[0].clone(), catalog[5].clone()];
    let fake = Fake::start(routes_timed(move |h, _p| {
        let wait = if hung.iter().any(|q| q == h) {
            HUNG
        } else {
            Duration::ZERO
        };
        (wait, page("nothing here"))
    }));
    let (mut mcp, _dir) = boot("dl-default", &catalog, &budgets(""), &fake);
    let (r, took) = timed_hunt(&mut mcp);
    assert!(took >= Duration::from_secs(89), "{took:?}");
    assert!(took < Duration::from_secs(110), "{took:?}");
    let sources = &r["coverage"]["sources"];
    assert_eq!(sources["answered"], 6, "{r}");
    assert_eq!(sources["failed"], 1, "{r}");
    assert_eq!(sources["failures"][0]["reason"], "timeout", "{r}");
    assert_eq!(sources["not_tried"], 1, "{r}");
    assert_eq!(r["batch"]["left"], 1, "{r}");
    assert_eq!(warnings(&r), ["call_deadline_reached"], "{r}");
    let done = mcp.finish();
    let reasons: Vec<String> = read_lines(&done.stderr)
        .iter()
        .filter(|l| l["status"] == "timeout")
        .map(|l| l["reason"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(reasons.len(), 2, "{reasons:?}");
    assert_ne!(reasons[0], "call_deadline");
    assert_eq!(reasons[1], "call_deadline");
}

/// A hunt that waits for another hunt's places gives up in time and dials nothing.
#[test]
fn a_hunt_that_waits_for_a_place_still_ends_at_its_deadline() {
    let catalog = hosts(8);
    let fake = Fake::start(routes_timed(|_h, _p| (HUNG, Vec::new())));
    let (mut mcp, _dir) = boot("dl-wait", &catalog, &short(), &fake);
    let holder = mcp.send_call("onion_hunt", brand());
    settle(&fake, 3, 3);
    let (r, took) = timed_hunt(&mut mcp);
    // It may start a source only in its first 20 s, and the places are free after about 30.
    assert!(took < Duration::from_secs(28), "{took:?}");
    assert_eq!(r["outcome"], "could_not_look", "{r}");
    assert_eq!(r["next_step"], "wait_and_retry", "{r}");
    assert_eq!(r["coverage"]["sources"]["not_tried"], 8, "{r}");
    assert_eq!(warnings(&r), ["call_deadline_reached"], "{r}");
    assert_eq!(fake.handshakes().len(), 3, "{r}");
    mcp.wait_call(holder);
    mcp.finish();
}

/// A cancel before the deadline moves nothing and leaves no deadline behind: the next call takes
/// the same sources.
#[test]
fn a_cancel_before_the_deadline_moves_nothing() {
    let catalog = hosts(8);
    let fake = Fake::start(routes_timed(|_h, _p| (HUNG, Vec::new())));
    let (mut mcp, _dir) = boot("dl-cancel", &catalog, &short(), &fake);
    for dials in [3, 6] {
        let id = mcp.send_call("onion_hunt", brand());
        settle(&fake, dials, 3);
        mcp.cancel(id);
        fake.wait_open(0, Duration::from_secs(10));
        assert!(!mcp.answered(id));
    }
    assert_eq!(sorted(&fake.hosts()[..3]), sorted(&fake.hosts()[3..]));
    let done = mcp.finish();
    assert!(!done.stderr.contains("call_deadline"), "{}", done.stderr);
}

/// A source that still waits for the gap of its host when the call ends was never requested. It
/// keeps its place, although it started with the first reads.
#[test]
fn a_source_that_was_never_dialed_keeps_its_place() {
    let catalog = hosts(23);
    let fake = Fake::start(routes_timed(|_h, _p| {
        (Duration::ZERO, page("nothing here"))
    }));
    let policy = "[budget.host]\nmin_gap_ms = 45000\n[budget.hunt]\ndeadline_secs = 30\n";
    let (mut mcp, _dir) = boot("dl-gap", &catalog, policy, &fake);
    // Starts the gap of the first source.
    let url = format!("http://{}/", catalog[0]);
    mcp.call("onion_fetch", json!({ "url": url }));
    let first = hunt(&mut mcp);
    assert_eq!(first["coverage"]["sources"]["answered"], 2, "{first}");
    assert_eq!(first["batch"]["left"], 21, "{first}");
    assert_eq!(fake.handshakes().len(), 3, "{first}");
    let second = hunt(&mut mcp);
    assert_eq!(second["batch"]["first"], 1, "{second}");
    assert_eq!(second["coverage"]["sources"]["answered"], 20, "{second}");
    assert_eq!(second["batch"]["left"], 1, "{second}");
    let done = mcp.finish();
    let lines = read_lines(&done.stderr);
    assert_eq!(lines[0]["reason"], "call_deadline", "{}", lines[0]);
    assert_eq!(lines[0]["attempts"], 0, "{}", lines[0]);
}

/// The engagement ends while sources are read, and the call deadline then cuts two of them.
/// Source 0 takes `first` to give `answer`. It must end after the engagement did, 36 s from here,
/// and before the last start at 50 s. The server may take most of the 36 s to start.
fn expires_mid_hunt(tag: &str, first: Duration, answer: Vec<u8>) -> (Value, usize) {
    let catalog = hosts(8);
    let c = catalog.clone();
    let fake = Fake::start(routes_timed(move |h, _p| {
        match c.iter().position(|x| x == h).unwrap() {
            0 => (first, answer.clone()),
            1 | 2 => (HUNG, Vec::new()),
            _ => (Duration::ZERO, page("nothing here")),
        }
    }));
    // The longest deadline that still cuts the two hung sources.
    let policy = format!("{}[budget.hunt]\ndeadline_secs = 60\n", budgets(""));
    let dir = config(tag, &catalog, &catalog, &policy);
    let expires = common::rfc3339(common::now_secs() + 36);
    let text = ENGAGEMENT.replace("2090-01-01T00:00:00Z", &expires);
    std::fs::write(dir.0.join("engagement.toml"), text).unwrap();
    let mut mcp = Mcp::start(&dir.0, Some(fake.addr));
    let r = hunt(&mut mcp);
    let dials = fake.handshakes().len();
    mcp.finish();
    (r, dials)
}

/// The result names both stops.
#[test]
fn the_end_of_the_engagement_and_the_deadline_can_both_stop_one_hunt() {
    let (r, dials) = expires_mid_hunt("dl-expiry", Duration::from_secs(42), page("nothing"));
    assert_eq!(
        warnings(&r),
        ["call_deadline_reached", "engagement_expired_mid_hunt"],
        "{r}"
    );
    assert_eq!(r["coverage"]["sources"]["answered"], 1, "{r}");
    assert_eq!(r["coverage"]["sources"]["not_tried"], 7, "{r}");
    assert_eq!(r["batch"]["left"], 7, "{r}");
    assert_eq!(dials, 3, "{r}");
}

/// Nothing was read, and no later call can help: the engagement is over. So `stop`, and no
/// detail that says a later call reads on.
#[test]
fn a_deadline_cut_after_the_engagement_ended_is_no_reason_to_retry() {
    // Each of the three tries hangs up after 13 s, so source 0 fails after about 41 s.
    let (r, _) = expires_mid_hunt("dl-expiry-dead", Duration::from_secs(13), Vec::new());
    assert_eq!(r["outcome"], "could_not_look", "{r}");
    assert_eq!(
        warnings(&r),
        ["call_deadline_reached", "engagement_expired_mid_hunt"],
        "{r}"
    );
    assert_eq!(r["next_step"], "stop", "{r}");
    assert_eq!(r["reason"], Value::Null, "{r}");
    assert_eq!(r["batch"]["detail"], Value::Null, "{r}");
}

// ---------------------------------------------------------------------------------------------
// Speed

/// Twenty sources, twelve of them dead: the server hangs up with no answer after a wait, and the
/// fetch tries three times. The times are real, so one at a time takes at least
/// `12 * (3 * WAIT + 1.5 s of backoff) + 8 * WAIT`, which is 26.8 s and over `LIMIT`. Three at a
/// time takes about half of `LIMIT` on a fast machine.
#[test]
fn twenty_sources_with_twelve_dead_ones_are_read_much_faster_than_one_at_a_time() {
    const WAIT: Duration = Duration::from_millis(200);
    const LIMIT: Duration = Duration::from_secs(24);
    let hosts: Vec<String> = (0..20).map(host).collect();
    let dead: Vec<String> = hosts
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 5 != 1 && i % 5 != 3)
        .map(|(_, h)| h.clone())
        .collect();
    assert_eq!(dead.len(), 12);
    let fake = Fake::start(routes_timed(move |h, _path| {
        if dead.iter().any(|d| d == h) {
            (WAIT, Vec::new())
        } else {
            (WAIT, page("nothing here"))
        }
    }));
    let (mut mcp, _dir) = boot("speed", &hosts, "[budget.host]\nmin_gap_ms = 0\n", &fake);
    let start = Instant::now();
    let r = hunt(&mut mcp);
    let took = start.elapsed();
    println!("20 sources, 12 dead: {} ms", took.as_millis());
    assert_eq!(r["coverage"]["sources"]["tried"], 20, "{r}");
    assert_eq!(r["coverage"]["sources"]["answered"], 8, "{r}");
    assert_eq!(fake.handshakes().len(), 8 + 12 * 3);
    assert!(took < LIMIT, "{took:?}");
    mcp.finish();
}
