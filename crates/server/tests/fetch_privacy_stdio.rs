#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The query privacy ladder for `onion_fetch` (plan 9.3, last row, control ENG-04): a URL path or
//! a query string that holds a protected term of the engagement is held before any connection.
//! The real server over stdio, a fake SOCKS proxy, and a `Tripwire` that counts every connection
//! where a test needs zero. Every name here is made up. No Tor traffic.

mod common;

use common::{
    A, Answer, B, Client, Fake, Mcp, TempDir, Tripwire, first, html, http_ok, http_redirect,
    policy, routes,
};
use serde_json::{Value, json};

const PAGE: &str = "<html><head><title>t</title></head><body><p>hello</p></body></html>";

fn url(host: &str, path: &str) -> String {
    format!("http://{host}{path}")
}

/// One organization, one person and two honeytokens, all synthetic. `flag` is
/// `allow_remote_sensitive_terms`.
fn engagement(flag: bool) -> String {
    format!(
        r#"id = "eng-fetch"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "breach_response"
basis = "Synthetic test engagement, ticket EXAMPLE-2"
starts = 2020-01-01T00:00:00Z
expires = 2099-01-01T00:00:00Z
modes = ["brand_exposure", "person_exposure", "secret_leak"]
allow_remote_sensitive_terms = {flag}

[[subject]]
id = "org-main"
kind = "organization"
names = ["Quillfeather Holdings"]

[[subject]]
id = "p1"
kind = "person"
names = ["Jane Doe"]
person_basis = "consent"

[[subject]]
id = "honey"
kind = "honeytoken"
values = ["Project Falcon", "ZXQ-INTERNAL-HOST"]
"#
    )
}

/// Starts a server. `engagement` is the text of `engagement.toml`, or none.
fn start(
    tag: &str,
    policy_text: &str,
    engagement: Option<&str>,
    proxy: std::net::SocketAddr,
    client: Client,
) -> (Mcp, TempDir) {
    let dir = TempDir::with_policy(&format!("fetch-privacy-{tag}"), policy_text);
    if let Some(e) = engagement {
        std::fs::write(dir.0.join("engagement.toml"), e).unwrap();
    }
    let s = Mcp::start_as(&dir.0, Some(proxy), &[], client);
    (s, dir)
}

fn strict(tag: &str, engagement: Option<&str>, proxy: std::net::SocketAddr) -> (Mcp, TempDir) {
    start(
        tag,
        &policy(&[A, B], ""),
        engagement,
        proxy,
        Client::plain(),
    )
}

fn audit_lines(stderr: &str) -> Vec<Value> {
    stderr
        .lines()
        .filter(|l| l.starts_with("{\"seq\":"))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// Words of the cases below that must appear nowhere in a result or an audit line.
const TERM_BITS: [&str; 6] = ["jane", "doe", "falcon", "zxq", "/people", "/search"];

/// One code for every class of term (owner decision D2, 2026-12-12).
const HELD: &str = "protected_term";

#[test]
fn a_url_with_a_protected_term_is_held_before_any_connection() {
    let trip = Tripwire::new();
    let off = engagement(false);
    let (mut s, _dir) = strict("held", Some(&off), trip.addr);
    let long_hit = format!("/{}jane-doe", "news-about-the-weather/".repeat(10));
    // (name, arguments, reason)
    let cases: Vec<(&str, Value, &str)> = vec![
        ("hyphen", json!({ "url": url(A, "/people/jane-doe") }), HELD),
        (
            "underscore",
            json!({ "url": url(A, "/people/jane_doe.html") }),
            HELD,
        ),
        (
            "capitals",
            json!({ "url": url(A, "/PEOPLE/JANE-DOE") }),
            HELD,
        ),
        (
            "query string",
            json!({ "url": url(A, "/search?q=Jane+Doe") }),
            HELD,
        ),
        (
            "encoded space",
            json!({ "url": url(A, "/search?q=jane%20doe") }),
            HELD,
        ),
        (
            "encoded letter",
            json!({ "url": url(A, "/people/%6Aane-doe") }),
            HELD,
        ),
        (
            "encoded twice",
            json!({ "url": url(A, "/people/jane%252Ddoe") }),
            HELD,
        ),
        (
            "surname first",
            json!({ "url": url(A, "/people/doe-jane") }),
            HELD,
        ),
        (
            "at the end of a long path",
            json!({ "url": url(A, &long_hit) }),
            HELD,
        ),
        (
            "other port form",
            json!({ "url": format!("http://{A}:80/people/jane-doe") }),
            HELD,
        ),
        (
            "an internal name",
            json!({ "url": url(A, "/hosts/zxq-internal-host") }),
            HELD,
        ),
        (
            "a honeytoken in a query",
            json!({ "url": url(A, "/p?x=project%20falcon") }),
            HELD,
        ),
        (
            "with every option",
            json!({
                "url": url(A, "/people/jane-doe"),
                "new_circuit": true,
                "evidence": true,
                "second_fetch": true,
                "extract": true,
                "output": "sealed"
            }),
            HELD,
        ),
    ];
    for (name, args, reason) in cases {
        let r = s.fetch(args);
        let e = first(&r);
        assert_eq!(e["status"], "refused_outbound_secret", "{name}: {r}");
        assert_eq!(e["reason"], reason, "{name}: {r}");
        assert_eq!(e["retryable"], false, "{name}");
        // The result shows the origin and no path.
        assert_eq!(e["url"], format!("http://{A}:80/"), "{name}: {r}");
        let shown = r.to_string().to_lowercase();
        for bit in TERM_BITS {
            assert!(!shown.contains(bit), "{name}: {bit} in {r}");
        }
        // No request, no new host, no byte was charged.
        assert_eq!(r["budget"]["requests_left"], 200, "{name}: {r}");
        assert_eq!(r["budget"]["new_hosts_left"], 100, "{name}: {r}");
        trip.assert_never_dialed(name);
    }
    assert_eq!(trip.hits(), 0);
    // The audit lines carry the fixed code, the status and a hashed host, and no term or URL.
    let done = s.finish();
    let lines = audit_lines(&done.stderr);
    let fetches: Vec<&Value> = lines
        .iter()
        .filter(|l| l["tool"] == "onion_fetch")
        .collect();
    assert_eq!(fetches.len(), 13, "{}", done.stderr);
    for l in fetches {
        assert_eq!(l["status"], "refused_outbound_secret", "{l}");
        assert!(l["reason"] == HELD, "unexpected reason in {l}");
    }
    let stderr = done.stderr.to_lowercase();
    for bit in TERM_BITS
        .into_iter()
        .chain(["quillfeather", ".onion", "project"])
    {
        assert!(!stderr.contains(bit), "{bit} on stderr: {}", done.stderr);
    }
}

/// Owner decision D2: a person term and a secret term give the same reply, byte for byte, in
/// the path, in the query string and in a redirect hop. The reply never says which class matched.
#[test]
fn a_held_person_url_and_a_held_secret_url_get_the_same_reply() {
    let trip = Tripwire::new();
    let off = engagement(false);
    let (mut s, _dir) = strict("same", Some(&off), trip.addr);
    // (name, a person URL, a secret URL) of the same shape.
    for (name, person, secret) in [
        ("path", "/people/jane-doe", "/people/project-falcon"),
        (
            "query string",
            "/search?q=jane+doe",
            "/search?q=project+falcon",
        ),
        (
            "encoded",
            "/search?q=jane%20doe",
            "/search?q=project%20falcon",
        ),
    ] {
        let p = s.fetch(json!({ "url": url(A, person) }));
        let q = s.fetch(json!({ "url": url(A, secret) }));
        assert_eq!(first(&p)["reason"], HELD, "{name}: {p}");
        assert_eq!(p.to_string(), q.to_string(), "{name}: the replies differ");
        for old in ["protected_sensitive_term", "protected_secret_term"] {
            assert!(!p.to_string().contains(old), "{name}: {old} in {p}");
        }
    }
    trip.assert_never_dialed("same reply");
    let done = s.finish();
    let reasons: Vec<Value> = audit_lines(&done.stderr)
        .into_iter()
        .filter(|l| l["tool"] == "onion_fetch")
        .map(|l| {
            let mut l = l;
            // The sequence number, hash and time differ per line. The rest must not.
            for k in ["seq", "t", "ts", "time", "prev", "hash", "call", "id"] {
                l.as_object_mut().unwrap().remove(k);
            }
            l
        })
        .collect();
    assert_eq!(reasons.len(), 6, "{}", done.stderr);
    for pair in reasons.chunks(2) {
        assert_eq!(pair[0], pair[1], "audit lines differ");
        assert_eq!(pair[0]["reason"], HELD);
    }
}

/// Owner decision D2 for a redirect hop: a hop with a person term and a hop with a secret term
/// give the same reply and the same audit line, and neither hop is dialed.
#[test]
fn a_held_person_hop_and_a_held_secret_hop_get_the_same_reply() {
    // A listed host redirects to `location`. Returns the reply, the hosts dialed and the audit line.
    fn follow(tag: &str, location: &str) -> (Value, Vec<String>, Value) {
        let location = location.to_owned();
        let fake = Fake::start(routes(move |host, path| {
            if host == A && path == "/" {
                http_redirect(302, &location)
            } else {
                http_ok("text/html", "<p>reached</p>")
            }
        }));
        let eng = engagement(false);
        let (mut s, _dir) = strict(tag, Some(&eng), fake.addr);
        let mut r = s.fetch(json!({ "url": url(A, "/") }));
        // The first request to the listed host is dialed, so the time it took is a fact of the
        // run and not of the class.
        r["results"][0]
            .as_object_mut()
            .unwrap()
            .remove("elapsed_ms");
        let done = s.finish();
        let mut lines: Vec<Value> = audit_lines(&done.stderr)
            .into_iter()
            .filter(|l| l["tool"] == "onion_fetch")
            .collect();
        assert_eq!(lines.len(), 1, "{}", done.stderr);
        let mut line = lines.remove(0);
        // Fields that differ per session, not per class. The host is a hash with a key per session.
        let host = line["host"].as_str().unwrap();
        assert!(
            host.len() >= 8 && host.bytes().all(|b| b.is_ascii_hexdigit()),
            "{host}"
        );
        for k in [
            "seq", "t", "ts", "time", "prev", "hash", "call", "id", "session", "host",
        ] {
            line.as_object_mut().unwrap().remove(k);
        }
        (r, fake.hosts(), line)
    }
    for (name, person, secret) in [
        (
            "other host",
            format!("http://{B}/people/jane-doe"),
            format!("http://{B}/people/project-falcon"),
        ),
        (
            "same host",
            "/people/jane-doe".to_owned(),
            "/people/project-falcon".to_owned(),
        ),
        (
            "query string",
            format!("http://{B}/s?q=jane%20doe"),
            format!("http://{B}/s?q=project%20falcon"),
        ),
    ] {
        let (rp, dp, lp) = follow(&format!("hop-same-p-{}", name.replace(' ', "-")), &person);
        let (rs, ds, ls) = follow(&format!("hop-same-s-{}", name.replace(' ', "-")), &secret);
        assert_eq!(first(&rp)["reason"], HELD, "{name}: {rp}");
        assert_eq!(
            first(&rp)["status"],
            "refused_outbound_secret",
            "{name}: {rp}"
        );
        assert_eq!(rp.to_string(), rs.to_string(), "{name}: the replies differ");
        assert_eq!(lp, ls, "{name}: the audit lines differ");
        assert_eq!(lp["reason"], HELD, "{name}: {lp}");
        assert_eq!(
            (dp, ds),
            (vec![A.to_owned()], vec![A.to_owned()]),
            "{name}: a hop was dialed"
        );
    }
}

/// Owner decision D3: the `query` option is read from the page text and sent nowhere, so it is
/// not checked. The URL still is.
#[test]
fn the_query_argument_is_not_checked_but_the_url_still_is() {
    let fake = Fake::start(html(PAGE));
    let off = engagement(false);
    let (mut s, _dir) = strict("query-arg", Some(&off), fake.addr);
    for (name, q) in [
        ("a person", "jane doe"),
        ("a honeytoken", "Project Falcon"),
        ("an internal name", "zxq-internal-host"),
        ("a clean query", "weather report"),
    ] {
        let r = s.fetch(json!({ "url": url(A, "/"), "query": q }));
        assert_eq!(first(&r)["status"], "fetched", "{name}: {r}");
    }
    assert_eq!(fake.handshakes().len(), 4);
    // Known false: a protected URL with a harmless `query` is held, and so is one with a
    // protected `query`. Nothing more was dialed.
    for (name, path, q) in [
        ("a path", "/people/jane-doe", "weather"),
        ("a query string", "/search?q=project+falcon", "weather"),
        ("both", "/people/jane-doe", "jane doe"),
    ] {
        let r = s.fetch(json!({ "url": url(A, path), "query": q }));
        assert_eq!(
            first(&r)["status"],
            "refused_outbound_secret",
            "{name}: {r}"
        );
        assert_eq!(first(&r)["reason"], HELD, "{name}: {r}");
    }
    assert_eq!(fake.handshakes().len(), 4, "a held URL was sent");
}

#[test]
fn urls_that_look_like_names_but_are_not_terms_are_fetched() {
    let fake = Fake::start(html(PAGE));
    let off = engagement(false);
    let (mut s, _dir) = strict("benign", Some(&off), fake.addr);
    let long = format!("/{}end.html", "news-about-the-weather-today/".repeat(10));
    assert!(long.len() > 290 && url(A, &long).len() <= 512);
    let paths = [
        "/",
        "/index.html",
        "/forum/thread-12345.html?page=2&sort=new",
        "/a-b-c/d.e.f/g_h_i?x=1&y=2",
        "/v2.1.0/release-notes/IMG_0001.jpg",
        "/archive/2027/01/22/some-long-article-title-about-nothing.html",
        "/%7Euser/page",
        "/a%20b/c%2Fd",
        // One word of a name, a longer word, words run together, another name.
        "/people/jane",
        "/people/doe",
        "/people/janes-doe",
        "/people/janedoe",
        "/people/john-doe",
        // An open term is not protected, and neither is half a token.
        "/quillfeather-holdings/news",
        "/project/falcons",
        "/zxq-internal",
        long.as_str(),
    ];
    for path in paths {
        let r = s.fetch(json!({ "url": url(A, path) }));
        assert_eq!(first(&r)["status"], "fetched", "{path}: {r}");
    }
    let r = s.fetch(json!({ "url": url(A, "/"), "query": "weather report" }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert_eq!(fake.handshakes().len(), paths.len() + 1);
}

#[test]
fn the_flag_lets_a_person_through_and_never_a_honeytoken() {
    let fake = Fake::start(html(PAGE));
    let on = engagement(true);
    let (mut s, _dir) = strict("flag", Some(&on), fake.addr);
    let r = s.fetch(json!({ "url": url(A, "/people/jane-doe") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    let r = s.fetch(json!({ "url": url(A, "/"), "query": "jane doe" }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert_eq!(fake.handshakes().len(), 2);
    for path in ["/hosts/zxq-internal-host", "/p?x=project+falcon"] {
        let r = s.fetch(json!({ "url": url(A, path) }));
        assert_eq!(
            first(&r)["status"],
            "refused_outbound_secret",
            "{path}: {r}"
        );
        assert_eq!(first(&r)["reason"], HELD, "{path}");
    }
    assert_eq!(fake.handshakes().len(), 2, "a held URL was sent");
}

#[test]
fn no_engagement_file_protects_nothing() {
    let fake = Fake::start(html(PAGE));
    let (mut s, _dir) = strict("absent", None, fake.addr);
    for path in ["/people/jane-doe", "/hosts/zxq-internal-host"] {
        let r = s.fetch(json!({ "url": url(A, path) }));
        assert_eq!(first(&r)["status"], "fetched", "{path}: {r}");
    }
    assert_eq!(fake.handshakes().len(), 2);
}

#[test]
fn a_broken_engagement_file_holds_every_fetch() {
    let trip = Tripwire::new();
    // Present but not valid: the protected terms are not known.
    let (mut s, _dir) = strict("broken", Some("id = [this is not valid"), trip.addr);
    for (name, args) in [
        ("a benign url", json!({ "url": url(A, "/index.html") })),
        ("the root", json!({ "url": url(A, "/") })),
        ("a named url", json!({ "url": url(A, "/people/jane-doe") })),
        ("a query", json!({ "url": url(A, "/"), "query": "weather" })),
    ] {
        let r = s.fetch(args);
        assert_eq!(
            first(&r)["status"],
            "refused_outbound_secret",
            "{name}: {r}"
        );
        assert_eq!(first(&r)["reason"], "engagement_invalid", "{name}: {r}");
        assert_eq!(r["budget"]["requests_left"], 200, "{name}");
        trip.assert_never_dialed(name);
    }
    // A policy refusal still comes first: the host is not listed.
    let r = s.fetch(json!({ "url": url(common::C, "/") }));
    assert_eq!(first(&r)["reason"], "host_not_allowed", "{r}");
}

#[test]
fn a_held_url_asks_no_person_and_a_clean_one_does() {
    let trip = Tripwire::new();
    let off = engagement(false);
    // `discover` mode: the host is not listed, so a clean call asks a person.
    let text = policy(&[], "mode = \"discover\"\n");
    let (mut s, _dir) = start(
        "discover",
        &text,
        Some(&off),
        trip.addr,
        Client::elicits(|_| Answer::Decline),
    );
    let r = s.fetch(json!({ "url": url(A, "/people/jane-doe") }));
    assert_eq!(first(&r)["status"], "refused_outbound_secret", "{r}");
    assert_eq!(first(&r)["reason"], HELD, "{r}");
    assert!(s.prompts.is_empty(), "a held URL asked a person");
    // Control: the same host with a clean URL is asked about.
    let r = s.fetch(json!({ "url": url(A, "/index.html") }));
    assert_eq!(first(&r)["reason"], "approval_declined", "{r}");
    assert_eq!(s.prompts.len(), 1);
    trip.assert_never_dialed("discover mode");
}

#[test]
fn a_redirect_hop_that_carries_a_protected_term_is_not_dialed() {
    // A listed host redirects to `location`. Returns the result and the hosts dialed.
    fn follow(tag: &str, location: &str, flag: bool) -> (Value, Vec<String>) {
        let location = location.to_owned();
        let fake = Fake::start(routes(move |host, path| {
            if host == A && path == "/" {
                http_redirect(302, &location)
            } else {
                http_ok("text/html", "<p>reached</p>")
            }
        }));
        let eng = engagement(flag);
        let (mut s, _dir) = strict(tag, Some(&eng), fake.addr);
        let r = s.fetch(json!({ "url": url(A, "/") }));
        (r, fake.hosts())
    }
    for (tag, location, reason) in [
        (
            "hop-other-host",
            format!("http://{B}/people/jane-doe"),
            HELD,
        ),
        ("hop-same-host", "/people/jane-doe".to_owned(), HELD),
        ("hop-encoded", format!("http://{B}/s?q=jane%20doe"), HELD),
        ("hop-token", format!("http://{B}/x/zxq-internal-host"), HELD),
    ] {
        let (r, dialed) = follow(tag, &location, false);
        assert_eq!(first(&r)["status"], "refused_outbound_secret", "{tag}: {r}");
        assert_eq!(first(&r)["reason"], reason, "{tag}: {r}");
        assert_eq!(dialed, vec![A.to_owned()], "{tag}: the hop was dialed");
        // A refused hop uses no new-host slot.
        assert_eq!(r["budget"]["new_hosts_left"], 99, "{tag}: {r}");
        let shown = r.to_string().to_lowercase();
        for bit in TERM_BITS {
            assert!(!shown.contains(bit), "{tag}: {bit} in {r}");
        }
    }
    // Controls: a clean hop is followed, and so is a person hop when the engagement allows it.
    let (r, dialed) = follow("hop-clean", &format!("http://{B}/next"), false);
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert_eq!(dialed, vec![A.to_owned(), B.to_owned()]);
    let (r, dialed) = follow("hop-flag", &format!("http://{B}/people/jane-doe"), true);
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert_eq!(dialed, vec![A.to_owned(), B.to_owned()]);
}

#[test]
fn the_checks_of_onion_verify_use_fixed_paths_and_are_not_held() {
    // The OMG check asks for three files of fixed names. A broken engagement file does not stop
    // it, because no caller text is in those requests.
    let fake = Fake::start(html(PAGE));
    let (mut s, _dir) = strict("verify", Some("id = [this is not valid"), fake.addr);
    let r = s.call(
        "onion_verify",
        json!({ "address": A, "checks": ["omg_files"] }),
    );
    assert!(r["result"]["structuredContent"].is_object(), "{r}");
    assert_eq!(fake.handshakes().len(), 3, "{r}");
}

/// A declared person is held in a URL and in a hop like a person of the file (ENG-04 and ENG-06).
#[test]
fn a_declared_person_name_is_held_in_a_fetch_url_and_a_hop() {
    for (flag, tag) in [(false, "declared-off"), (true, "declared-on")] {
        let fake = Fake::start(routes(move |host, path| {
            if host == A && path == "/hop" {
                http_redirect(302, &format!("http://{B}/people/mira-holloway"))
            } else {
                http_ok("text/html", PAGE)
            }
        }));
        let eng = engagement(flag);
        let (mut s, _dir) = strict(tag, Some(&eng), fake.addr);
        // Before the declare the name is nothing special.
        let r = s.fetch(json!({ "url": url(A, "/people/mira-holloway") }));
        assert_eq!(first(&r)["status"], "fetched", "{tag}: {r}");
        let before = fake.handshakes().len();
        let resp = s.call(
            "onion_hunt",
            json!({
                "mode": "person_exposure", "subject_id": "org-main",
                "declare": { "kind": "person", "values": ["Mira Holloway"], "why": "user_asked" }
            }),
        );
        let hunt = &resp["result"]["structuredContent"];
        assert_eq!(hunt["subject_origin"], "agent_declared", "{tag}: {resp}");
        assert_eq!(fake.handshakes().len(), before, "{tag}: the declare dialed");
        // A declared organization is open, like an organization of the file.
        let resp = s.call(
            "onion_hunt",
            json!({
                "mode": "brand_exposure", "subject_id": "org-main",
                "declare": { "kind": "organization", "values": ["Zorblax Traders"], "why": "same_entity" }
            }),
        );
        assert_eq!(
            resp["result"]["structuredContent"]["subject_origin"], "agent_declared",
            "{tag}: {resp}"
        );
        let r = s.fetch(json!({ "url": url(A, "/orgs/zorblax-traders") }));
        assert_eq!(first(&r)["status"], "fetched", "{tag}: {r}");
        let sent = fake.handshakes().len();
        let held = [
            "/people/mira-holloway",
            "/search?q=Mira+Holloway",
            "/p/holloway-mira",
        ];
        for path in held {
            let r = s.fetch(json!({ "url": url(A, path) }));
            if flag {
                // The flag lets a person through, as for a person of the file.
                assert_eq!(first(&r)["status"], "fetched", "{tag}: {path}: {r}");
            } else {
                assert_eq!(
                    first(&r)["status"],
                    "refused_outbound_secret",
                    "{tag}: {path}: {r}"
                );
                assert_eq!(first(&r)["reason"], HELD, "{tag}: {path}");
                let shown = r.to_string().to_lowercase();
                assert!(
                    !shown.contains("mira") && !shown.contains("holloway"),
                    "{r}"
                );
            }
        }
        let r = s.fetch(json!({ "url": url(A, "/hop") }));
        if flag {
            assert_eq!(first(&r)["status"], "fetched", "{tag}: {r}");
        } else {
            assert_eq!(first(&r)["status"], "refused_outbound_secret", "{tag}: {r}");
            assert!(
                !fake.hosts().contains(&B.to_owned()),
                "{tag}: the hop was dialed"
            );
        }
        if !flag {
            // Only the clean fetch of the hop start reached the proxy.
            assert_eq!(fake.handshakes().len(), sent + 1, "{tag}");
        }
        let done = s.finish();
        assert!(
            !done.stderr.to_lowercase().contains("holloway"),
            "{}",
            done.stderr
        );
    }
}
