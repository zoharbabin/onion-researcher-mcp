#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! `denylist = "tag"` through the real server over stdio, with a fake SOCKS proxy (control
//! POL-07). In tag mode a listed host loads through the normal gates and every result about it
//! carries a static tag that names its source. `tag` is the default (owner decision, 2026-12-19);
//! `block` is an explicit operator choice. Synthetic lists only. No Tor traffic.

mod common;

use common::{
    A, B, C, Client, Fake, Mcp, TempDir, approve, denylist_dir, first, html, http_ok,
    http_redirect, now_secs, policy, routes,
};
use onion_researcher_core::denylist::host_hash_hex;
use serde_json::{Value, json};

fn url(host: &str, path: &str) -> String {
    format!("http://{host}{path}")
}

/// A server with `extra` at the top of `policy.toml`, the proxy at `addr`, and a denylist.
fn server(
    tag: &str,
    extra: &str,
    hosts: &[&str],
    addr: Option<std::net::SocketAddr>,
    deny: &std::path::Path,
) -> (Mcp, TempDir) {
    let dir = TempDir::with_policy(tag, &policy(hosts, extra));
    let s = Mcp::start_with_env(
        &dir.0,
        addr,
        &[("ONION_DENYLIST_DIR", deny.to_str().unwrap())],
    );
    (s, dir)
}

fn audit_lines(stderr: &str) -> Vec<Value> {
    stderr
        .lines()
        .filter(|l| l.starts_with("{\"seq\":"))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn status_of(s: &mut Mcp) -> Value {
    s.call("onion_status", json!({}))["result"]["structuredContent"].clone()
}

fn has_warning(e: &Value, code: &str) -> bool {
    e["warnings"]
        .as_array()
        .is_some_and(|w| w.iter().any(|x| x == code))
}

#[test]
fn the_default_is_tag_and_a_listed_host_is_read_and_tagged() {
    // (policy extra, loads, status mode)
    let cases = [
        ("", true, "tag"),
        ("denylist = \"tag\"\n", true, "tag"),
        ("denylist = \"block\"\n", false, "block"),
    ];
    for (i, (extra, loads, mode)) in cases.into_iter().enumerate() {
        let fake = Fake::start(html("<p>page</p>"));
        let deny = denylist_dir(&format!("mode-{i}"), &[A], 1200, now_secs());
        let (mut s, _dir) = server(&format!("mode-{i}"), extra, &[A], Some(fake.addr), &deny.0);
        assert_eq!(status_of(&mut s)["denylist"]["mode"], mode, "{extra}");
        let r = s.fetch(json!({ "url": url(A, "/") }));
        let e = first(&r);
        if loads {
            assert_eq!(e["status"], "fetched", "{extra}: {r}");
            assert_eq!(fake.handshakes().len(), 1);
            assert_eq!(e["denylisted"], true, "{extra}: {e}");
        } else {
            assert_eq!(e["status"], "refused_denylist", "{extra}: {r}");
            assert_eq!(
                fake.handshakes().len(),
                0,
                "block mode dialed a listed host"
            );
            assert!(
                e.get("denylisted").is_none(),
                "block mode tags nothing: {e}"
            );
        }
        s.finish();
    }
}

#[test]
fn a_fetch_of_a_listed_host_is_tagged_and_an_unlisted_host_is_not() {
    let fake = Fake::start(html("<title>T</title><p>page</p>"));
    let deny = denylist_dir("tag-fetch", &[A], 1200, now_secs());
    let (mut s, _dir) = server(
        "tag-fetch",
        "denylist = \"tag\"\n",
        &[A, B],
        Some(fake.addr),
        &deny.0,
    );
    let before = status_of(&mut s)["budget"].clone();
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let e = first(&r);
    assert_eq!(e["status"], "fetched", "{r}");
    assert_eq!(e["denylisted"], true);
    assert!(has_warning(e, "denylisted_host"), "{e}");
    assert_ne!(
        status_of(&mut s)["budget"],
        before,
        "a tagged load costs budget"
    );

    // Known-false: a host that is not listed has no tag and no warning.
    let r = s.fetch(json!({ "url": url(B, "/") }));
    let e = first(&r);
    assert_eq!(e["status"], "fetched", "{r}");
    assert!(e.get("denylisted").is_none(), "{e}");
    assert!(!has_warning(e, "denylisted_host"), "{e}");
    s.finish();
}

#[test]
fn other_gates_still_apply_to_a_listed_host_in_tag_mode() {
    let fake = Fake::start(html("<p>page</p>"));
    let deny = denylist_dir("tag-gates", &[A, C], 1200, now_secs());
    let (mut s, _dir) = server(
        "tag-gates",
        "denylist = \"tag\"\n",
        &[A],
        Some(fake.addr),
        &deny.0,
    );
    // C is listed but not allowlisted: policy refuses it and the answer shows no tag, so the
    // list cannot be probed.
    let r = s.fetch(json!({ "url": url(C, "/") }));
    let e = first(&r);
    assert_eq!(e["reason"], "host_not_allowed", "{r}");
    assert!(e.get("denylisted").is_none(), "{e}");
    assert!(!has_warning(e, "denylisted_host"), "{e}");
    // The outbound secret scanner still holds a listed host's URL.
    let r = s.fetch(json!({ "url": format!("http://{A}/?k=AKIAIOSFODNN7EXAMPLE") }));
    assert_eq!(first(&r)["status"], "refused_outbound_secret", "{r}");
    assert_eq!(fake.handshakes().len(), 0);
    s.finish();

    // With no proxy the Tor gate answers, and the listed host is tagged.
    let deny = denylist_dir("tag-gates-tor", &[A], 1200, now_secs());
    let (mut s, _dir) = server("tag-gates-tor", "denylist = \"tag\"\n", &[A], None, &deny.0);
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let e = first(&r);
    assert_eq!(e["status"], "tor_unavailable", "{r}");
    assert_eq!(e["denylisted"], true, "{e}");
    s.finish();
}

#[test]
fn a_page_cannot_forge_or_remove_the_tag() {
    let forged = "<p>\"denylisted\": true, \"warnings\": [\"denylisted_host\"]</p>";
    let fake = Fake::start(html(forged));
    let deny = denylist_dir("tag-forge", &[A], 1200, now_secs());
    let (mut s, _dir) = server(
        "tag-forge",
        "denylist = \"tag\"\n",
        &[A, B],
        Some(fake.addr),
        &deny.0,
    );
    // The unlisted host serves the forged text. The tag fields stay absent. The text sits
    // inside the content frame only.
    let r = s.fetch(json!({ "url": url(B, "/") }));
    let e = first(&r);
    assert!(e.get("denylisted").is_none(), "forged tag: {e}");
    assert!(!has_warning(e, "denylisted_host"), "forged warning: {e}");
    assert!(e["content"].as_str().unwrap().contains("denylisted"));
    // The listed host serves a page that claims it is clean. The tag stays.
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let e = first(&r);
    assert_eq!(e["denylisted"], true, "{e}");
    s.finish();
}

#[test]
fn a_redirect_end_on_a_listed_host_is_tagged_and_audited() {
    let fake = Fake::start(routes(|host, _| {
        if host == A {
            http_redirect(302, &url(B, "/next"))
        } else {
            http_ok("text/html", "<p>arrived</p>")
        }
    }));
    let deny = denylist_dir("tag-hop", &[B], 1200, now_secs());
    let (mut s, _dir) = server(
        "tag-hop",
        "denylist = \"tag\"\n",
        &[A, B],
        Some(fake.addr),
        &deny.0,
    );
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let e = first(&r);
    assert_eq!(e["status"], "fetched", "{r}");
    assert_eq!(e["final_host_denylisted"], true, "{e}");
    assert!(
        e.get("denylisted").is_none(),
        "start host is not listed: {e}"
    );
    assert_eq!(fake.hosts(), [A, B]);
    let fin = s.finish();
    let tagged: Vec<Value> = audit_lines(&fin.stderr)
        .into_iter()
        .filter(|l| l["reason"] == "denylist_tagged")
        .collect();
    assert_eq!(tagged.len(), 1, "{}", fin.stderr);
}

/// A listed host in the middle of a redirect chain is read, so the result and the trail say so.
#[test]
fn a_listed_host_in_the_middle_of_a_chain_is_tagged_and_audited() {
    // (listed hosts, start of the chain, denylisted, denylisted_hops, final_host_denylisted,
    // tag events). The chain is always A -> B -> C.
    type Case = (&'static [&'static str], bool, Option<u64>, bool, usize);
    let cases: [Case; 5] = [
        // The first hop target is listed, and it is also the middle.
        (&[B], false, Some(1), false, 1),
        // The start is listed and so is the middle: two hosts, two events.
        (&[A, B], true, Some(1), false, 2),
        // Middle and last are listed: the last has its own field, the middle is counted.
        (&[B, C], false, Some(1), true, 2),
        // Only the last is listed: no hop is counted.
        (&[C], false, None, true, 1),
        // None listed: no tag anywhere.
        (&[], false, None, false, 0),
    ];
    for (i, (listed, start, hops, last, events)) in cases.into_iter().enumerate() {
        let fake = Fake::start(routes(|host, _| {
            if host == A {
                http_redirect(302, &url(B, "/one"))
            } else if host == B {
                http_redirect(302, &url(C, "/two"))
            } else {
                http_ok("text/html", "<p>arrived</p>")
            }
        }));
        let deny = denylist_dir(&format!("chain-{i}"), listed, 1200, now_secs());
        let (mut s, _dir) = server(
            &format!("chain-{i}"),
            "denylist = \"tag\"\n",
            &[A, B, C],
            Some(fake.addr),
            &deny.0,
        );
        let r = s.fetch(json!({ "url": url(A, "/") }));
        let e = first(&r);
        assert_eq!(e["status"], "fetched", "{i}: {r}");
        assert_eq!(e["redirects"], 2, "{i}: {e}");
        assert_eq!(fake.hosts(), [A, B, C], "{i}");
        assert_eq!(e.get("denylisted").is_some(), start, "{i}: {e}");
        assert_eq!(e["denylisted_hops"].as_u64(), hops, "{i}: {e}");
        assert_eq!(has_warning(e, "denylisted_hop"), hops.is_some(), "{i}: {e}");
        assert_eq!(e.get("final_host_denylisted").is_some(), last, "{i}: {e}");
        let any = start || hops.is_some() || last;
        assert_eq!(
            has_warning(e, "denylisted_host"),
            any && (start || last),
            "{i}: {e}"
        );
        let fin = s.finish();
        let tagged = audit_lines(&fin.stderr)
            .into_iter()
            .filter(|l| l["reason"] == "denylist_tagged")
            .count();
        assert_eq!(tagged, events, "{i}: {}", fin.stderr);
        assert!(!fin.stderr.contains(".onion"), "{i}");
    }

    // Block mode stops the chain at the listed hop, and nothing is tagged.
    let fake = Fake::start(routes(|host, _| {
        if host == A {
            http_redirect(302, &url(B, "/one"))
        } else {
            http_ok("text/html", "<p>arrived</p>")
        }
    }));
    let deny = denylist_dir("chain-block", &[B], 1200, now_secs());
    let (mut s, _dir) = server(
        "chain-block",
        "denylist = \"block\"\n",
        &[A, B, C],
        Some(fake.addr),
        &deny.0,
    );
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let e = first(&r);
    assert_eq!(e["status"], "refused_denylist", "{r}");
    assert!(e.get("denylisted_hops").is_none(), "{e}");
    assert_eq!(fake.hosts(), [A]);
    s.finish();
}

/// A host that sits in the chain twice, on two paths, is one hop and one event.
#[test]
fn a_listed_host_met_twice_in_one_chain_is_one_hop_and_one_event() {
    // A -> B/one -> B/two -> C. B is listed, C is not. The limit is three redirects.
    let fake = Fake::start(routes(|host, path| match (host, path) {
        (h, "/") if h == A => http_redirect(302, &url(B, "/one")),
        (h, "/one") if h == B => http_redirect(302, &url(B, "/two")),
        (h, "/two") if h == B => http_redirect(302, &url(C, "/end")),
        _ => http_ok("text/html", "<p>arrived</p>"),
    }));
    let deny = denylist_dir("chain-twice", &[B], 1200, now_secs());
    let (mut s, _dir) = server(
        "chain-twice",
        "denylist = \"tag\"\n",
        &[A, B, C],
        Some(fake.addr),
        &deny.0,
    );
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let e = first(&r);
    assert_eq!(e["status"], "fetched", "{r}");
    assert_eq!(e["redirects"], 3, "{e}");
    assert_eq!(fake.hosts(), [A, B, B, C]);
    assert_eq!(e["denylisted_hops"], 1, "{e}");
    let fin = s.finish();
    let tagged = audit_lines(&fin.stderr)
        .into_iter()
        .filter(|l| l["reason"] == "denylist_tagged")
        .count();
    assert_eq!(tagged, 1, "{}", fin.stderr);
}

#[test]
fn tag_mode_is_stated_at_the_start_and_the_audit_holds_no_address() {
    let fake = Fake::start(html("<p>page</p>"));
    let deny = denylist_dir("tag-audit", &[A], 1200, now_secs());
    let (mut s, _dir) = server(
        "tag-audit",
        "denylist = \"tag\"\n",
        &[A, B],
        Some(fake.addr),
        &deny.0,
    );
    s.fetch(json!({ "url": url(A, "/") }));
    s.fetch(json!({ "url": url(B, "/") }));
    let fin = s.finish();
    assert!(
        fin.stderr.contains(
            "denylist mode is tag (the default): hosts on the abuse denylist are not refused"
        ),
        "{}",
        fin.stderr
    );
    // A plain notice, not an alarm, and no demand to consult anyone.
    assert!(!fin.stderr.contains("WARNING"), "{}", fin.stderr);
    assert!(!fin.stderr.to_lowercase().contains("counsel"));
    let lines = audit_lines(&fin.stderr);
    let on = lines
        .iter()
        .filter(|l| l["reason"] == "denylist_tag_mode_on")
        .count();
    assert_eq!(on, 1, "one start event: {}", fin.stderr);
    let tagged: Vec<&Value> = lines
        .iter()
        .filter(|l| l["reason"] == "denylist_tagged")
        .collect();
    assert_eq!(tagged.len(), 1, "one tag event, for A only: {}", fin.stderr);
    assert_eq!(tagged[0]["tool"], "onion_fetch");
    assert_eq!(tagged[0]["host"].as_str().unwrap().len(), 16);
    // The tag event comes before the call line of the same call.
    let tag_at = lines.iter().position(|l| l["reason"] == "denylist_tagged");
    let call_at = lines
        .iter()
        .position(|l| l["kind"] == "tool_call" && l["tool"] == "onion_fetch");
    assert!(tag_at < call_at, "{}", fin.stderr);
    // No address, label or list hash on stderr.
    assert!(!fin.stderr.contains(".onion"));
    assert!(!fin.stderr.contains(&A[..16]));
    assert!(!fin.stderr.contains(&host_hash_hex(A)));
}

#[test]
fn block_mode_writes_no_tag_events_and_no_warning() {
    let fake = Fake::start(html("<p>page</p>"));
    let deny = denylist_dir("block-audit", &[A], 1200, now_secs());
    let (mut s, _dir) = server(
        "block-audit",
        "denylist = \"block\"\n",
        &[A],
        Some(fake.addr),
        &deny.0,
    );
    s.fetch(json!({ "url": url(A, "/") }));
    let fin = s.finish();
    assert!(!fin.stderr.contains("denylist_tag"), "{}", fin.stderr);
    assert!(!fin.stderr.contains("WARNING"), "{}", fin.stderr);
}

#[test]
fn an_explicit_block_still_refuses_fetch_and_verify_and_dials_nothing() {
    let fake = Fake::start(html("<p>page</p>"));
    let deny = denylist_dir("block-explicit", &[A], 1200, now_secs());
    let (mut s, _dir) = server(
        "block-explicit",
        "denylist = \"block\"\n",
        &[A],
        Some(fake.addr),
        &deny.0,
    );
    assert_eq!(status_of(&mut s)["denylist"]["mode"], "block");
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let e = first(&r);
    assert_eq!(e["status"], "refused_denylist", "{r}");
    assert_eq!(e["reason"], "denylist_hit", "{r}");
    let r = s.call("onion_verify", json!({ "address": A }));
    assert_eq!(r["result"]["isError"], true, "{r}");
    assert!(r.to_string().contains("refused_denylist"), "{r}");
    assert_eq!(
        fake.handshakes().len(),
        0,
        "block mode dialed a listed host"
    );
    // A refusal states no tag: the host was never read.
    let text = r.to_string();
    assert!(!text.contains("\"denylisted\""), "{text}");
    s.finish();
}

#[test]
fn onion_verify_tags_a_listed_address_in_tag_mode_and_refuses_it_in_block_mode() {
    let fake = Fake::start(html("<p>page</p>"));
    let deny = denylist_dir("tag-verify", &[A], 1200, now_secs());
    let (mut s, _dir) = server(
        "tag-verify",
        "denylist = \"tag\"\n",
        &[A, B],
        Some(fake.addr),
        &deny.0,
    );
    let r = s.call("onion_verify", json!({ "address": A }));
    let v = &r["result"]["structuredContent"];
    assert_eq!(r["result"]["isError"], false, "{r}");
    assert_eq!(v["denylisted"], true, "{v}");
    // Known-false: an address that is not listed has no tag.
    let r = s.call("onion_verify", json!({ "address": B }));
    assert!(r["result"]["structuredContent"].get("denylisted").is_none());
    let fin = s.finish();
    assert_eq!(
        audit_lines(&fin.stderr)
            .iter()
            .filter(|l| l["reason"] == "denylist_tagged" && l["tool"] == "onion_verify")
            .count(),
        1,
        "{}",
        fin.stderr
    );

    let deny = denylist_dir("block-verify", &[A], 1200, now_secs());
    let (mut s, _dir) = server(
        "block-verify",
        "denylist = \"block\"\n",
        &[A],
        Some(fake.addr),
        &deny.0,
    );
    let r = s.call("onion_verify", json!({ "address": A }));
    assert_eq!(r["result"]["isError"], true, "{r}");
    s.finish();
}

#[test]
fn a_broken_or_missing_list_keeps_todays_behavior_in_tag_mode() {
    // No list can be read: nothing is tagged, and the host loads like before the list was
    // missing (the untrusted warning stays).
    let fake = Fake::start(html("<p>page</p>"));
    let missing = TempDir::new("tag-missing");
    let absent = missing.0.join("absent");
    let (mut s, _dir) = server(
        "tag-missing",
        "denylist = \"tag\"\n",
        &[A],
        Some(fake.addr),
        &absent,
    );
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let e = first(&r);
    assert_eq!(e["status"], "fetched", "{r}");
    assert!(e.get("denylisted").is_none(), "{e}");
    assert!(has_warning(e, "denylist_untrusted"), "{e}");
    s.finish();
}

/// Same engagement shape as `fetch_privacy_stdio.rs`. The person name is a protected term.
const ENGAGEMENT: &str = r#"id = "eng-tag"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "breach_response"
basis = "Synthetic test engagement, ticket EXAMPLE-3"
starts = 2020-01-01T00:00:00Z
expires = 2099-01-01T00:00:00Z
modes = ["brand_exposure", "person_exposure"]
allow_remote_sensitive_terms = false

[[subject]]
id = "org-main"
kind = "organization"
names = ["Quillfeather Holdings"]

[[subject]]
id = "p1"
kind = "person"
names = ["Jane Doe"]
person_basis = "consent"
"#;

#[test]
fn a_listed_host_still_meets_ports_protected_terms_the_media_ban_and_the_budget() {
    let fake = Fake::start(routes(|_, path| {
        if path == "/media" {
            http_ok("image/png", "PNGDATA-MARK")
        } else {
            http_ok("text/html", "<p>page</p>")
        }
    }));
    let deny = denylist_dir("tag-more-gates", &[A], 1200, now_secs());
    let text = policy(
        &[A],
        "denylist = \"tag\"\n[budget.session]\nmax_requests = 2\n",
    );
    let dir = TempDir::with_policy("tag-more-gates", &text);
    std::fs::write(dir.0.join("engagement.toml"), ENGAGEMENT).unwrap();
    let mut s = Mcp::start_with_env(
        &dir.0,
        Some(fake.addr),
        &[("ONION_DENYLIST_DIR", deny.0.to_str().unwrap())],
    );
    // Ports: only 80 and 443. Nothing is dialed and no tag is shown.
    let r = s.fetch(json!({ "url": url(A, ":8080/") }));
    let e = first(&r);
    assert_eq!(e["status"], "refused_policy", "{r}");
    assert_eq!(e["reason"], "port_not_allowed", "{r}");
    assert!(e.get("denylisted").is_none(), "{e}");
    // A protected term in the URL is held before any connection.
    let r = s.fetch(json!({ "url": url(A, "/people/jane-doe") }));
    let e = first(&r);
    assert_eq!(e["status"], "refused_outbound_secret", "{r}");
    assert_eq!(e["reason"], "protected_term", "{r}");
    assert_eq!(fake.handshakes().len(), 0, "a held URL was dialed");
    // The media ban: type and size only, never the bytes.
    let r = s.fetch(json!({ "url": url(A, "/media") }));
    let e = first(&r);
    assert_eq!(e["status"], "unsupported_content", "{r}");
    assert!(e.get("content").is_none(), "{e}");
    assert!(!r.to_string().contains("PNGDATA-MARK"), "{r}");
    // The budget: the second request is allowed, the third is refused and tagged nothing.
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let e = first(&r);
    assert_eq!(e["status"], "fetched", "{r}");
    assert_eq!(e["denylisted"], true, "{e}");
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let e = first(&r);
    assert_eq!(e["status"], "refused_policy", "{r}");
    assert_eq!(e["reason"], "budget_requests", "{r}");
    assert_eq!(fake.handshakes().len(), 2);
    s.finish();
}

#[test]
fn a_missing_or_broken_list_in_the_default_mode_tags_nothing_and_writes_no_tag_notice() {
    let fake = Fake::start(html("<p>page</p>"));
    let missing = TempDir::new("default-missing");
    let bad_hash = denylist_dir("default-badhash", &[A], 1200, now_secs());
    std::fs::write(
        bad_hash.0.join("denylist.meta"),
        format!("fetched_at=1700000000\nsha256={}\n", "0".repeat(64)),
    )
    .unwrap();
    let bad_meta = denylist_dir("default-badmeta", &[A], 1200, now_secs());
    std::fs::write(bad_meta.0.join("denylist.meta"), "not a meta file\n").unwrap();
    let cases = [
        ("missing", missing.0.join("absent")),
        ("bad hash", bad_hash.0.clone()),
        ("bad meta", bad_meta.0.clone()),
    ];
    for (name, path) in cases {
        // No `denylist` key: the default mode, `tag`.
        let (mut s, _dir) = server(
            &format!("default-{}", name.replace(' ', "")),
            "",
            &[A],
            Some(fake.addr),
            &path,
        );
        let r = s.fetch(json!({ "url": url(A, "/") }));
        let e = first(&r);
        assert_eq!(e["status"], "fetched", "{name}: {r}");
        assert!(e.get("denylisted").is_none(), "{name}: {e}");
        assert!(has_warning(e, "denylist_untrusted"), "{name}: {e}");
        let fin = s.finish();
        assert!(
            !fin.stderr.contains("denylist mode is tag"),
            "{name}: {}",
            fin.stderr
        );
        assert!(
            !fin.stderr.contains("denylist_tag"),
            "{name}: {}",
            fin.stderr
        );
    }
}

/// The question a person answers in `discover` mode says the host is listed, and the audit
/// trail says it too. In `block` mode the host is refused before any question. Both the
/// `input_required` path (2026-07-28) and the elicitation path (older clients) are covered.
#[test]
fn the_approval_question_for_a_listed_host_says_listed_and_the_trail_has_the_tag() {
    // (client speaks 2026-07-28, host, the prompt must say LISTED)
    let cases = [
        (true, A, true),
        (false, A, true),
        (true, B, false),
        (false, B, false),
    ];
    for (i, (mrtr, host, listed)) in cases.into_iter().enumerate() {
        let fake = Fake::start(html("<p>page</p>"));
        let deny = denylist_dir(&format!("ask-{i}"), &[A], 1200, now_secs());
        let extra = "mode = \"discover\"\ndenylist = \"tag\"\n";
        let client = if mrtr {
            Client::elicits_mrtr(|_| approve(false))
        } else {
            Client::elicits(|_| approve(false))
        };
        let dir = TempDir::with_policy(&format!("ask-{i}"), &policy(&[], extra));
        let mut s = Mcp::start_as(
            &dir.0,
            Some(fake.addr),
            &[("ONION_DENYLIST_DIR", deny.0.to_str().unwrap())],
            client,
        );
        let r = s.fetch(json!({ "url": url(host, "/") }));
        assert_eq!(first(&r)["status"], "fetched", "{i}: {r}");
        assert_eq!(s.prompts.len(), 1, "{i}");
        let msg = s.prompts[0]["message"].as_str().unwrap().to_owned();
        let line = msg.lines().find(|l| l.starts_with("Denylist: ")).unwrap();
        if listed {
            assert!(
                line.starts_with("Denylist: LISTED on the abuse denylist (tag mode)"),
                "{i}: {line}"
            );
        } else {
            assert!(line.starts_with("Denylist: not listed"), "{i}: {line}");
        }
        let fin = s.finish();
        let tagged = audit_lines(&fin.stderr)
            .into_iter()
            .filter(|l| l["reason"] == "denylist_tagged")
            .count();
        // One event next to the question, and one on the call that ends in a result.
        let want = if listed { 2 } else { 0 };
        assert_eq!(tagged, want, "{i}: {}", fin.stderr);
        assert!(!fin.stderr.contains(".onion"), "{i}: {}", fin.stderr);
    }

    // Block mode: a listed host is refused before any question, with no connection.
    for mrtr in [true, false] {
        let fake = Fake::start(html("<p>page</p>"));
        let deny = denylist_dir("ask-block", &[A], 1200, now_secs());
        let client = if mrtr {
            Client::elicits_mrtr(|_| approve(false))
        } else {
            Client::elicits(|_| approve(false))
        };
        let dir = TempDir::with_policy(
            "ask-block",
            &policy(&[], "mode = \"discover\"\ndenylist = \"block\"\n"),
        );
        let mut s = Mcp::start_as(
            &dir.0,
            Some(fake.addr),
            &[("ONION_DENYLIST_DIR", deny.0.to_str().unwrap())],
            client,
        );
        let r = s.fetch(json!({ "url": url(A, "/") }));
        assert_eq!(first(&r)["status"], "refused_denylist", "{r}");
        assert!(s.prompts.is_empty(), "block mode asked about a listed host");
        assert_eq!(fake.handshakes().len(), 0);
        s.finish();
    }
}
