#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! More `onion_fetch` checks, from an audit: byte reservation under
//! parallel calls, redirect hops in the host budget, request accounting, port
//! pairing, mirrors and hostile header text. Same harness as `fetch_stdio.rs`.

mod common;

use std::time::Duration;

use common::{
    A, B, C, Fake, Mcp, TempDir, Tripwire, first, html, http_ok, http_redirect, policy, routes,
};
use onion_researcher_testkit::Script;
use serde_json::{Value, json};

fn url(host: &str, path: &str) -> String {
    format!("http://{host}{path}")
}

fn server(tag: &str, policy_text: &str, addr: std::net::SocketAddr) -> (Mcp, TempDir) {
    let dir = TempDir::with_policy(tag, policy_text);
    let s = Mcp::start(&dir.0, Some(addr));
    (s, dir)
}

fn record(answer: &Value) -> &Value {
    first(&answer["result"]["structuredContent"])
}

// ------------------------------------------------------------ byte budget

/// A page of about `n` bytes that the fake serves after `delay_ms`.
fn slow_page(n: usize, delay_ms: u64) -> Script {
    let body = format!("<html><body><p>{}</p></body></html>", "x ".repeat(n / 2));
    Script::Dynamic(std::sync::Arc::new(move |_| {
        (Duration::from_millis(delay_ms), http_ok("text/html", &body))
    }))
}

#[test]
fn parallel_calls_cannot_overspend_the_byte_budget() {
    // Five calls start before any of them has read a byte. A check on settled
    // bytes alone lets all five through (2000 bytes against a budget of 1000).
    let fake = Fake::start(slow_page(400, 300));
    let text = policy(&[A], "\n[budget.session]\nmax_bytes = 1000\n");
    let (mut s, _dir) = server("bytes-parallel", &text, fake.addr);
    let answers = s.call_all("onion_fetch", vec![json!({ "url": url(A, "/") }); 5]);
    let mut fetched_bytes = 0;
    let mut refused = 0;
    for a in &answers {
        let e = record(a);
        match e["status"].as_str().unwrap() {
            "fetched" => fetched_bytes += e["bytes"].as_u64().unwrap(),
            _ => {
                assert_eq!(e["reason"], "budget_bytes", "{a}");
                refused += 1;
            }
        }
    }
    assert!(
        fetched_bytes > 0 && fetched_bytes <= 1000,
        "{fetched_bytes}"
    );
    assert!(refused >= 1, "no call was refused");
    assert_eq!(
        fake.handshakes().len(),
        5 - refused,
        "a refused call dialed"
    );
    // The reservation was swapped for the real size: the rest can be used.
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
}

#[test]
fn a_failed_call_gives_its_byte_reservation_back() {
    let fake = Fake::start(Script::Reject(0xF0));
    let text = policy(&[A], "\n[budget.session]\nmax_bytes = 1000\n");
    let (mut s, _dir) = server("bytes-refund", &text, fake.addr);
    for _ in 0..3 {
        let r = s.fetch(json!({ "url": url(A, "/") }));
        assert_eq!(first(&r)["status"], "descriptor_not_found", "{r}");
        assert_eq!(r["budget"]["bytes_left"], 1000, "reservation kept: {r}");
    }
}

// ---------------------------------------------------------- host budget

fn chain() -> Script {
    routes(|host, path| match (host, path) {
        (h, "/") if h == A => http_redirect(302, &format!("http://{B}/")),
        (h, "/") if h == B => http_redirect(302, &format!("http://{C}/")),
        _ => http_ok("text/html", "<p>end of the chain</p>"),
    })
}

#[test]
fn a_redirect_hop_to_a_new_host_is_refused_when_the_budget_is_used_up() {
    let fake = Fake::start(chain());
    let text = policy(&[A, B, C], "\n[budget.session]\nmax_new_hosts = 1\n");
    let (mut s, _dir) = server("hop-budget-1", &text, fake.addr);
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "refused_policy", "{r}");
    assert_eq!(first(&r)["reason"], "redirect_not_allowed");
    assert_eq!(fake.hosts(), vec![A.to_owned()], "a hop was dialed");
    assert_eq!(r["budget"]["new_hosts_left"], 0);
}

#[test]
fn every_host_on_a_redirect_chain_is_counted() {
    let fake = Fake::start(chain());
    let text = policy(&[A, B, C], "\n[budget.session]\nmax_new_hosts = 2\n");
    let (mut s, _dir) = server("hop-budget-2", &text, fake.addr);
    // A and the middle host B are counted. The hop to C is refused and not dialed.
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["reason"], "redirect_not_allowed", "{r}");
    assert_eq!(fake.hosts(), vec![A.to_owned(), B.to_owned()]);
    assert_eq!(r["budget"]["new_hosts_left"], 0, "B was not counted: {r}");
    // B now counts as reached: a later call to it is not a new host.
    let r = s.fetch(json!({ "url": url(B, "/direct") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    // C was refused as a hop, so it is still new. It is refused as a target too.
    let r = s.fetch(json!({ "url": url(C, "/") }));
    assert_eq!(first(&r)["reason"], "budget_new_hosts", "{r}");
    assert_eq!(fake.hosts().len(), 3, "C was dialed");
}

// ----------------------------------------------------- request accounting

fn redirect_to_b() -> Script {
    Script::Http {
        status: 302,
        headers: vec![("Location".into(), format!("http://{B}/"))],
        body: Vec::new(),
    }
}

#[test]
fn retries_and_redirect_hops_are_each_counted_once() {
    // (script per connection, requests used). The call itself is one request.
    let page = || html("<p>done</p>");
    let cases: Vec<(&str, Vec<Script>, u64)> = vec![
        ("plain", vec![page()], 1),
        // A failed try, then a good one: 1 request and 1 retry.
        ("one retry", vec![Script::Reject(1), page()], 2),
        // One redirect hop, no retry.
        ("one hop", vec![redirect_to_b(), page()], 2),
        // A retry and a hop: 3 dials, 3 requests. Counting hops twice would give 4.
        (
            "retry and hop",
            vec![Script::Reject(1), redirect_to_b(), page()],
            3,
        ),
        (
            "two retries",
            vec![Script::Reject(1), Script::Reject(1), page()],
            3,
        ),
    ];
    for (i, (case, scripts, used)) in cases.into_iter().enumerate() {
        let fake = Fake::start(Script::Sequence(scripts));
        let (mut s, _dir) = server(&format!("attempts-{i}"), &policy(&[A, B], ""), fake.addr);
        let r = s.fetch(json!({ "url": url(A, "/") }));
        assert_eq!(first(&r)["status"], "fetched", "{case}: {r}");
        assert_eq!(r["budget"]["requests_left"], 200 - used, "{case}: {r}");
    }
}

/// The `onion_fetch` audit lines of a finished session, parsed.
fn fetch_lines(stderr: &str) -> Vec<Value> {
    stderr
        .lines()
        .filter(|l| l.starts_with("{\"seq\":"))
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .filter(|v| v["tool"] == "onion_fetch")
        .collect()
}

#[test]
fn the_audit_line_counts_every_dial_as_the_budget_does() {
    // (script per connection, extra arguments, attempts, redirects). The budget charge equals
    // `attempts` in every case.
    let page = || html("<p>done</p>");
    let cases: Vec<(&str, Vec<Script>, Value, u64, u64)> = vec![
        ("plain", vec![page()], json!({}), 1, 0),
        (
            "two retries",
            vec![Script::Reject(1), Script::Reject(1), page()],
            json!({}),
            3,
            0,
        ),
        ("one hop", vec![redirect_to_b(), page()], json!({}), 2, 1),
        (
            "retry and hop",
            vec![Script::Reject(1), redirect_to_b(), page()],
            json!({}),
            3,
            1,
        ),
        // The second request of `second_fetch` is a dial of the same call.
        (
            "second fetch",
            vec![page(), page()],
            json!({ "evidence": true, "second_fetch": true }),
            2,
            0,
        ),
        // A hop of the second request counts as a dial and as a redirect of the call.
        (
            "second fetch with a hop",
            vec![page(), redirect_to_b(), page()],
            json!({ "evidence": true, "second_fetch": true }),
            3,
            1,
        ),
    ];
    for (i, (case, scripts, extra, attempts, redirects)) in cases.into_iter().enumerate() {
        let fake = Fake::start(Script::Sequence(scripts));
        let (mut s, _dir) = server(&format!("audit-dials-{i}"), &policy(&[A, B], ""), fake.addr);
        let mut args = json!({ "url": url(A, "/") });
        for (k, v) in extra.as_object().unwrap() {
            args[k] = v.clone();
        }
        let r = s.fetch(args);
        assert_eq!(first(&r)["status"], "fetched", "{case}: {r}");
        assert_eq!(r["budget"]["requests_left"], 200 - attempts, "{case}: {r}");
        let lines = fetch_lines(&s.finish().stderr);
        assert_eq!(lines.len(), 1, "{case}");
        assert_eq!(lines[0]["attempts"], attempts, "{case}: {}", lines[0]);
        assert_eq!(lines[0]["redirects"], redirects, "{case}: {}", lines[0]);
    }
}

#[test]
fn a_source_that_never_answers_is_dialed_three_times_and_the_line_says_so() {
    let fake = Fake::start(Script::Sequence(vec![
        Script::Reject(1),
        Script::Reject(1),
        Script::Reject(1),
    ]));
    let (mut s, _dir) = server("audit-dials-dead", &policy(&[A], ""), fake.addr);
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_ne!(first(&r)["status"], "fetched", "{r}");
    assert_eq!(r["budget"]["requests_left"], 200 - 3, "{r}");
    let lines = fetch_lines(&s.finish().stderr);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["attempts"], 3, "{}", lines[0]);
    assert_eq!(lines[0]["redirects"], 0, "{}", lines[0]);
}

#[test]
fn a_call_stopped_by_a_breaker_before_its_first_dial_says_zero_attempts_and_still_charges_one() {
    let fake = Fake::start(Script::Reject(0xF3));
    let (mut s, _dir) = server("audit-dials-breaker", &policy(&[A], ""), fake.addr);
    let mut left = 200;
    let mut blocked = None;
    for _ in 0..6 {
        let r = s.fetch(json!({ "url": url(A, "/") }));
        let now = r["budget"]["requests_left"].as_u64().unwrap();
        if first(&r)["reason"] == "host_breaker_open" {
            blocked = Some(left - now);
            break;
        }
        left = now;
    }
    // The breaker opened after the failed calls, and the blocked call took one request.
    assert_eq!(blocked, Some(1), "the breaker never blocked a call");
    let dials = fake.handshakes().len();
    let lines = fetch_lines(&s.finish().stderr);
    let last = lines.last().unwrap();
    assert_eq!(last["reason"], "host_breaker_open", "{last}");
    assert_eq!(last["attempts"], 0, "{last}");
    assert_eq!(last["redirects"], 0, "{last}");
    // Known-false: every earlier line dialed, and their attempts add up to the dials the proxy saw.
    let earlier: u64 = lines[..lines.len() - 1]
        .iter()
        .map(|l| {
            let n = l["attempts"].as_u64().unwrap();
            assert!(n >= 1, "{l}");
            n
        })
        .sum();
    assert_eq!(earlier, dials as u64);
}

#[test]
fn a_refused_call_says_zero_attempts_and_dials_nothing() {
    let fake = Fake::start(html("<p>never</p>"));
    // `C` is not on the allowlist.
    let (mut s, _dir) = server("audit-dials-refused", &policy(&[A], ""), fake.addr);
    let r = s.fetch(json!({ "url": url(C, "/") }));
    assert_eq!(first(&r)["status"], "refused_policy", "{r}");
    assert_eq!(r["budget"]["requests_left"], 200, "{r}");
    let lines = fetch_lines(&s.finish().stderr);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["attempts"], 0, "{}", lines[0]);
    assert_eq!(lines[0]["redirects"], 0, "{}", lines[0]);
    assert!(fake.hosts().is_empty());
}

// ------------------------------------------------------------ port pairing

#[test]
fn http_is_for_port_80_and_https_for_443_unless_the_allowlist_names_the_port() {
    // Plan 7.2. A pairing off the default needs a named port.
    let trip = Tripwire::new();
    let (mut s, _dir) = server("pairing", &policy(&[A], ""), trip.addr);
    for u in [
        format!("http://{A}:443/"),
        format!("https://{A}:80/"),
        format!("http://{A}:8080/"),
    ] {
        let r = s.fetch(json!({ "url": u }));
        assert_eq!(first(&r)["status"], "refused_policy", "{u}: {r}");
        assert_eq!(first(&r)["reason"], "port_not_allowed", "{u}");
    }
    trip.assert_never_dialed("pairing");

    // Known-false: with the ports named, the same pairing goes through.
    let fake = Fake::start(html("<p>ok</p>"));
    let text =
        format!("[budget.host]\nmin_gap_ms = 0\n\n[[allow]]\nhost = \"{A}\"\nports = [80, 443]\n");
    let (mut s, _dir) = server("pairing-named", &text, fake.addr);
    let r = s.fetch(json!({ "url": format!("http://{A}:443/") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert_eq!(fake.handshakes()[0].port, 443);
    let r = s.fetch(json!({ "url": format!("http://{A}:80/") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
}

#[test]
fn a_redirect_hop_obeys_the_same_pairing() {
    let fake = Fake::start(routes(|_, path| match path {
        "/" => http_redirect(302, &format!("http://{A}:443/next")),
        _ => http_ok("text/html", "<p>SHOULD-NOT-BE-READ</p>"),
    }));
    let (mut s, _dir) = server("pairing-hop", &policy(&[A], ""), fake.addr);
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["reason"], "redirect_not_allowed", "{r}");
    assert_eq!(fake.handshakes().len(), 1, "the hop was dialed");
}

#[test]
fn a_link_is_allowed_when_its_host_may_be_fetched_on_port_80_or_443() {
    let page = format!(
        "<a href=\"https://{A}/\">a</a><a href=\"http://{C}:8080/\">c</a><a href=\"http://{B}/\">b</a>"
    );
    let fake = Fake::start(html(&page));
    // A: https only. C: a port that is neither default. B: the defaults.
    let text = format!(
        "[budget.host]\nmin_gap_ms = 0\n\n[[allow]]\nhost = \"{B}\"\n\n[[allow]]\nhost = \"{A}\"\nports = [443]\n\n[[allow]]\nhost = \"{C}\"\nports = [8080]\n"
    );
    let (mut s, _dir) = server("link-allowed", &text, fake.addr);
    let r = s.fetch(json!({ "url": url(B, "/") }));
    let links = first(&r)["links"].as_array().unwrap().clone();
    let allowed = |h: &str| {
        links
            .iter()
            .find(|l| l["host"] == h)
            .unwrap_or_else(|| panic!("no link to {h}: {links:?}"))["allowed"]
            .clone()
    };
    assert_eq!(allowed(A), true, "an https-only host can be fetched");
    assert_eq!(allowed(B), true);
    // The link record has no port, and the host has no default port allowed.
    assert_eq!(allowed(C), false);
}

// ------------------------------------------------------------------ mirror

#[test]
fn a_mirror_of_an_allowlisted_host_may_carry_a_query_string() {
    let fake = Fake::start(html("<p>ok</p>"));
    let text = format!(
        "[budget.host]\nmin_gap_ms = 0\n\n[[allow]]\nhost = \"{A}\"\nmirrors = [\"{B}\"]\n"
    );
    let (mut s, _dir) = server("mirror-query", &text, fake.addr);
    for h in [A, B] {
        let r = s.fetch(json!({ "url": url(h, "/search?q=x") }));
        assert_eq!(first(&r)["status"], "fetched", "{h}: {r}");
    }
    // Known-false: an unlisted host is refused in open mode.
    let open = format!(
        "mode = \"open\"\nallow_open_mode = true\n\n[budget.host]\nmin_gap_ms = 0\n\n[[allow]]\nhost = \"{A}\"\nmirrors = [\"{B}\"]\n"
    );
    let (mut s, _dir) = server("mirror-query-open", &open, fake.addr);
    let r = s.fetch(json!({ "url": url(C, "/search?q=x") }));
    assert_eq!(first(&r)["reason"], "query_string_not_allowed", "{r}");
    let r = s.fetch(json!({ "url": url(B, "/search?q=x") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
}

// ---------------------------------------------------- hostile header text

fn markup_free(s: &str) -> bool {
    !s.contains('<')
        && !s.contains('>')
        && !s.contains("](")
        && !s.to_ascii_lowercase().contains("http://")
        && !s.chars().any(char::is_control)
}

#[test]
fn a_hostile_content_type_is_sanitized_in_the_result() {
    let hostile = "application/x-<script>alert(1)</script>![a](http://evil.example/p)+json";
    let fake = Fake::start(routes(move |_, path| {
        if path == "/image" {
            let ct = "image/<b>bold</b>![a](http://evil.example/p)";
            format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc"
            )
            .into_bytes()
        } else {
            http_ok(hostile, "{\"a\":1}")
        }
    }));
    let (mut s, _dir) = server("hostile-ct", &policy(&[A], ""), fake.addr);
    // A readable type with markup in its name.
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let ct = common::framed_field(&first(&r)["content_type"]);
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert!(markup_free(&ct), "content_type {ct:?}");
    assert!(ct.chars().count() <= 64);
    // A type we do not read.
    let r = s.fetch(json!({ "url": url(A, "/image") }));
    assert_eq!(first(&r)["status"], "unsupported_content", "{r}");
    let ct = common::framed_field(&first(&r)["content_type"]);
    assert!(markup_free(&ct), "content_type {ct:?}");
    // Sealed mode shows neither.
    let r = s.fetch(json!({ "url": url(A, "/image"), "output": "sealed" }));
    assert!(!r.to_string().contains("evil.example"), "{r}");
    // The checker has teeth.
    assert!(!markup_free(hostile));
}

#[test]
fn a_hostile_link_path_is_sanitized_in_the_result() {
    let page = format!(
        "<a href=\"/p<script>x</script>![a](http://evil.example/q)\">t</a><a href=\"http://{B}/ok\">b</a>"
    );
    let fake = Fake::start(html(&page));
    let (mut s, _dir) = server("hostile-path", &policy(&[A], ""), fake.addr);
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let links = first(&r)["links"].as_array().unwrap().clone();
    assert!(!links.is_empty(), "{r}");
    for l in &links {
        let path = common::framed_field(&l["path"]);
        assert!(markup_free(&path), "path {path:?}");
    }
}
