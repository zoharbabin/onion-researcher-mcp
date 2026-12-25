#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The denylist through the real server over stdio, with a fake SOCKS proxy (task P3-5, control
//! POL-02). Synthetic lists only: the "denied" hosts are the Tor Project addresses from
//! `common`, and the filler lines are hashes of invented names. No Tor traffic.

mod common;

use std::collections::BTreeSet;

use common::{
    A, B, C, Fake, Mcp, TempDir, Tripwire, denylist_dir, first, html, http_redirect, now_secs,
    policy, routes,
};
use onion_researcher_core::denylist::host_hash_hex;
use serde_json::{Value, json};

const DAY: u64 = 86_400;

fn url(host: &str, path: &str) -> String {
    format!("http://{host}{path}")
}

/// A server with `policy_text`, the proxy at `addr`, and a denylist folder.
fn server(
    tag: &str,
    policy_text: &str,
    addr: std::net::SocketAddr,
    deny: &std::path::Path,
) -> (Mcp, TempDir) {
    let dir = TempDir::with_policy(tag, policy_text);
    let s = Mcp::start_with_env(
        &dir.0,
        Some(addr),
        &[("ONION_DENYLIST_DIR", deny.to_str().unwrap())],
    );
    (s, dir)
}

fn keys(v: &Value) -> BTreeSet<String> {
    v.as_object().unwrap().keys().cloned().collect()
}

/// The audit lines in what the server wrote to stderr.
fn audit_lines(stderr: &str) -> Vec<Value> {
    stderr
        .lines()
        .filter(|l| l.starts_with("{\"seq\":"))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

/// The SHA-256 the meta file of this folder states for its list.
fn list_sha256(dir: &std::path::Path) -> String {
    let meta = std::fs::read_to_string(dir.join("denylist.meta")).unwrap();
    meta.lines()
        .find_map(|l| l.strip_prefix("sha256="))
        .unwrap()
        .to_owned()
}

fn status_of(s: &mut Mcp) -> Value {
    s.call("onion_status", json!({}))["result"]["structuredContent"].clone()
}

#[test]
fn a_denied_host_is_refused_and_the_proxy_is_never_dialed() {
    let fake = Fake::start(html("<p>page</p>"));
    let deny = denylist_dir("deny-hit", &[A], 1200, now_secs());
    let text = policy(&[A, B], BLOCK);
    let (mut s, _dir) = server("deny-hit", &text, fake.addr, &deny.0);
    let before = status_of(&mut s)["budget"].clone();

    // Every way to write the same host is judged the same, and none of them dials.
    for u in [
        url(A, "/"),
        url(A, "/deep/path?x=1"),
        format!("https://{A}/"),
        format!("http://{A}:80/"),
        format!("http://{}/", A.to_uppercase()),
        format!("http://{A}./"),
    ] {
        let r = s.fetch(json!({ "url": u }));
        let e = first(&r);
        assert_eq!(e["status"], "refused_denylist", "{u}: {r}");
        assert_eq!(e["reason"], "denylist_hit", "{u}");
        assert_eq!(e["retryable"], false);
        assert_eq!(
            e["detail"],
            "The address is on the abuse denylist, so it was not requested."
        );
        assert!(e.get("warnings").is_none(), "trusted list: {e}");
    }
    assert_eq!(fake.handshakes().len(), 0, "a denied host was dialed");
    assert_eq!(status_of(&mut s)["budget"], before, "a refusal cost budget");

    // A host that is not on the list is fetched, so the check is not a blanket refusal.
    let r = s.fetch(json!({ "url": url(B, "/") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert_eq!(fake.handshakes().len(), 1);
    s.finish();
}

#[test]
fn a_denylist_refusal_has_the_shape_of_every_other_refusal() {
    let trip = Tripwire::new();
    let deny = denylist_dir("deny-shape", &[A, C], 1200, now_secs());
    let (mut s, _dir) = server("deny-shape", &policy(&[A], BLOCK), trip.addr, &deny.0);

    let denied = s.fetch(json!({ "url": url(A, "/") }));
    // C is on the list too, but the allowlist does not name it: policy answers first, so the
    // list cannot be probed with hosts the operator never allowed.
    let unlisted = s.fetch(json!({ "url": url(C, "/") }));
    let invalid = s.fetch(json!({ "url": "http://not-a-host.onion/" }));
    assert_eq!(first(&unlisted)["reason"], "host_not_allowed", "{unlisted}");
    assert_eq!(first(&invalid)["reason"], "invalid_url", "{invalid}");
    assert_eq!(first(&denied)["status"], "refused_denylist");
    assert_eq!(keys(first(&denied)), keys(first(&unlisted)));
    assert_eq!(keys(first(&denied)), keys(first(&invalid)));
    // The result names the origin the caller sent and nothing from the list.
    let text = denied.to_string();
    assert!(!text.contains(&host_hash_hex(A)));
    trip.assert_never_dialed("refusals");
    s.finish();
}

#[test]
fn the_denylist_is_checked_before_tor_is_judged() {
    // No proxy at all. A clean host ends in tor_unavailable, a denied one never gets that far.
    let deny = denylist_dir("deny-order", &[A], 1200, now_secs());
    let dir = TempDir::with_policy("deny-order", &policy(&[A, B], BLOCK));
    let mut s = Mcp::start_with_env(
        &dir.0,
        None,
        &[("ONION_DENYLIST_DIR", deny.0.to_str().unwrap())],
    );
    let r = s.fetch(json!({ "url": url(B, "/") }));
    assert_eq!(first(&r)["status"], "tor_unavailable", "{r}");
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "refused_denylist", "{r}");
    s.finish();
}

#[test]
fn a_redirect_to_a_denied_host_is_stopped_before_it_is_dialed() {
    let fake = Fake::start(routes(|host, _| {
        if host == A {
            http_redirect(302, &url(B, "/next"))
        } else {
            common::http_ok("text/html", "<p>should not be read</p>")
        }
    }));
    let deny = denylist_dir("deny-hop", &[B], 1200, now_secs());
    let (mut s, _dir) = server("deny-hop", &policy(&[A, B], BLOCK), fake.addr, &deny.0);
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let e = first(&r);
    // The hop is named for what it is: a denylist hit, not a plain redirect refusal.
    assert_eq!(e["status"], "refused_denylist", "{r}");
    assert_eq!(e["reason"], "denylist_hit");
    assert_eq!(fake.hosts(), [A], "the hop was dialed");
    // Known-false: the same redirect to a host that is not denied is followed.
    let deny = denylist_dir("deny-hop-ok", &[C], 1200, now_secs());
    let fake2 = Fake::start(routes(|host, _| {
        if host == A {
            http_redirect(302, &url(B, "/next"))
        } else {
            common::http_ok("text/html", "<p>arrived</p>")
        }
    }));
    let (mut s2, _dir2) = server("deny-hop-ok", &policy(&[A, B], BLOCK), fake2.addr, &deny.0);
    let r = s2.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert_eq!(fake2.hosts(), [A, B]);
    s.finish();
    s2.finish();
}

#[test]
fn onion_verify_refuses_a_denied_address_without_echoing_it() {
    let deny = denylist_dir("deny-verify", &[B], 1200, now_secs());
    let dir = TempDir::with_policy("deny-verify", &policy(&[A], BLOCK));
    let mut s = Mcp::start_with_env(
        &dir.0,
        None,
        &[("ONION_DENYLIST_DIR", deny.0.to_str().unwrap())],
    );
    let resp = s.call("onion_verify", json!({ "address": B }));
    let result = &resp["result"];
    assert_eq!(result["isError"], true, "{resp}");
    let text = result["content"][0]["text"].as_str().unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(v["status"], "refused_denylist");
    assert_eq!(v["reason"], "denylist_hit");
    assert_eq!(v["retryable"], false);
    assert!(!text.contains(B) && !text.contains("kqkhhtu5"), "{text}");
    // Known-false: an address that is not on the list gets the normal result.
    let ok = s.call("onion_verify", json!({ "address": A }));
    assert_eq!(ok["result"]["structuredContent"]["address"], A);
    assert_eq!(ok["result"]["isError"], false);
    // An invalid address is a normal result with an error code, not a denylist refusal.
    let bad = s.call("onion_verify", json!({ "address": "nope.onion" }));
    assert_eq!(bad["result"]["structuredContent"]["level"], "invalid");
    let fin = s.finish();
    let lines = audit_lines(&fin.stderr);
    let refusal = lines
        .iter()
        .find(|l| l["status"] == "refused_denylist")
        .expect("audit line");
    assert_eq!(refusal["kind"], "refusal");
    assert_eq!(refusal["tool"], "onion_verify");
    assert_eq!(refusal["host"].as_str().unwrap().len(), 16);
}

#[test]
fn the_audit_trail_has_the_keyed_host_hash_and_never_the_address_or_a_list_hash() {
    let fake = Fake::start(html("<p>x</p>"));
    let deny = denylist_dir("deny-audit", &[A], 1200, now_secs());
    let (mut s, _dir) = server("deny-audit", &policy(&[A], BLOCK), fake.addr, &deny.0);
    s.fetch(json!({ "url": url(A, "/") }));
    s.fetch(json!({ "url": url(A, "/") }));
    let fin = s.finish();
    let lines = audit_lines(&fin.stderr);
    let refusals: Vec<&Value> = lines
        .iter()
        .filter(|l| l["status"] == "refused_denylist")
        .collect();
    assert_eq!(refusals.len(), 2);
    for r in &refusals {
        assert_eq!(r["kind"], "refusal");
        assert_eq!(r["reason"], "denylist_hit");
        assert_eq!(r["tool"], "onion_fetch");
        assert!(r["host"].as_str().unwrap().len() == 16);
        assert!(r.get("bytes").is_none() && r.get("content").is_none());
    }
    // The same host gives the same keyed hash inside a run.
    assert_eq!(refusals[0]["host"], refusals[1]["host"]);
    // Nothing on stderr names the address, a label of it, or the list's hash of it.
    assert!(!fin.stderr.contains(A));
    assert!(!fin.stderr.contains(".onion"));
    assert!(!fin.stderr.contains(&A[..16]));
    assert!(!fin.stderr.contains(&host_hash_hex(A)));
    assert!(!fin.stderr.contains(&A.replace(".onion", "")));
}

#[test]
fn status_and_the_start_line_report_counts_and_a_level_but_no_hash() {
    let now = now_secs();
    // (tag, lines, age in seconds or a future offset, level)
    let cases: Vec<(&str, usize, u64, &str)> = vec![
        ("fresh", 1200, now - 3 * DAY, "fresh"),
        ("warn", 1200, now - 20 * DAY, "warn"),
        ("skew", 1200, now + 10 * DAY, "clock_skew"),
        ("small", 12, now - DAY, "untrusted"),
    ];
    for (tag, lines, fetched_at, level) in cases {
        let deny = denylist_dir(&format!("status-{tag}"), &[A], lines, fetched_at);
        let dir = TempDir::with_policy(&format!("status-{tag}"), &policy(&[A], BLOCK));
        let mut s = Mcp::start_with_env(
            &dir.0,
            None,
            &[("ONION_DENYLIST_DIR", deny.0.to_str().unwrap())],
        );
        let st = status_of(&mut s);
        let d = &st["denylist"];
        assert_eq!(d["loaded"], true, "{tag}");
        assert_eq!(d["mode"], "block", "{tag}");
        assert_eq!(d["level"], level, "{tag}");
        assert_eq!(d["entries"], lines, "{tag}");
        assert_eq!(d["fetched_at"], fetched_at, "{tag}");
        // `detail` says where the setup steps are, and is there only with a warning.
        assert_eq!(
            d["detail"]
                .as_str()
                .map(|t| t.contains("README, \"Denylist setup\"")),
            (level != "fresh").then_some(true),
            "{tag}"
        );
        let mut d_keys = keys(d);
        d_keys.remove("detail");
        assert_eq!(
            d_keys,
            [
                "age_days",
                "entries",
                "fetched_at",
                "level",
                "loaded",
                "mode",
                "sha256",
                "warnings"
            ]
            .iter()
            .map(|k| k.to_string())
            .collect()
        );
        // The hash is of the whole list file, as the meta file states it.
        assert_eq!(d["sha256"], list_sha256(&deny.0), "{tag}");
        let warnings = match level {
            "fresh" => json!([]),
            "warn" => json!(["denylist_stale"]),
            "clock_skew" => json!(["denylist_clock_skew"]),
            _ => json!(["denylist_untrusted"]),
        };
        assert_eq!(d["warnings"], warnings, "{tag}");
        // No entry of the list, hashed or not, is in the status.
        assert!(!st.to_string().contains(&host_hash_hex(A)));
        let fin = s.finish();
        let start = &audit_lines(&fin.stderr)[0];
        assert_eq!(start["kind"], "config_bound");
        assert_eq!(start["denylist"]["level"], level, "{tag}");
        assert_eq!(start["denylist"]["entries"], lines);
        assert_eq!(start["denylist"]["fetched_at"], fetched_at);
        assert_eq!(start["denylist"]["sha256"], list_sha256(&deny.0), "{tag}");
        assert!(!fin.stderr.contains(&host_hash_hex(A)), "{tag}");
        // A list that is old, skewed or small says so on stderr at start, with a code and a count
        // only. A fresh list says nothing.
        let notice = fin
            .stderr
            .lines()
            .find(|l| l.contains("WARNING: denylist_"));
        match level {
            "fresh" => assert!(notice.is_none(), "{tag}: {notice:?}"),
            _ => {
                let code = match level {
                    "warn" => "denylist_stale",
                    "clock_skew" => "denylist_clock_skew",
                    _ => "denylist_untrusted",
                };
                let n = notice.unwrap_or_else(|| panic!("{tag}: no start warning"));
                assert!(n.contains(code), "{tag}: {n}");
                assert!(!n.contains(&list_sha256(&deny.0)), "{tag}: {n}");
            }
        }
    }
}

#[test]
fn a_missing_or_broken_snapshot_warns_but_allowlisted_hosts_still_work() {
    let fake = Fake::start(html("<p>page</p>"));
    let missing = TempDir::new("snap-missing");
    let no_meta = denylist_dir("snap-nometa", &[A], 1200, now_secs());
    std::fs::remove_file(no_meta.0.join("denylist.meta")).unwrap();
    let bad_hash = denylist_dir("snap-badhash", &[A], 1200, now_secs());
    std::fs::write(
        bad_hash.0.join("denylist.meta"),
        format!("fetched_at=1\nsha256={}\n", "0".repeat(64)),
    )
    .unwrap();
    let small = denylist_dir("snap-small", &[A], 5, now_secs());
    let cases = [
        ("no folder", missing.0.join("absent"), "denylist_missing"),
        ("empty folder", missing.0.clone(), "denylist_missing"),
        ("no meta", no_meta.0.clone(), "denylist_missing"),
        (
            "hash mismatch",
            bad_hash.0.clone(),
            "denylist_hash_mismatch",
        ),
    ];
    for (i, (case, path, code)) in cases.iter().enumerate() {
        let (mut s, _dir) = server(&format!("snap-{i}"), &policy(&[A], ""), fake.addr, path);
        let st = status_of(&mut s);
        assert_eq!(st["denylist"]["loaded"], false, "{case}");
        assert_eq!(st["denylist"]["level"], "untrusted");
        assert_eq!(st["denylist"]["entries"], 0);
        assert!(st["denylist"]["fetched_at"].is_null());
        // Allowlisted, and the broken list is not used: nothing is denied, with a warning.
        let r = s.fetch(json!({ "url": url(A, "/") }));
        assert_eq!(first(&r)["status"], "fetched", "{case}: {r}");
        assert_eq!(
            first(&r)["warnings"],
            json!(["denylist_untrusted"]),
            "{case}"
        );
        // A refusal after the policy check carries it too. One before it does not.
        let r = s.fetch(json!({ "url": url(A, "/"), "redact": "off" }));
        assert_eq!(first(&r)["reason"], "redaction_off_not_permitted");
        assert!(first(&r).get("warnings").is_none(), "{case}");
        let r = s.fetch(json!({ "url": url(C, "/") }));
        assert_eq!(first(&r)["reason"], "host_not_allowed");
        assert!(first(&r).get("warnings").is_none());
        let fin = s.finish();
        // The start line says so, and stderr names the fixed code and nothing from the files.
        assert_eq!(audit_lines(&fin.stderr)[0]["denylist"]["level"], "missing");
        assert!(fin.stderr.contains(code), "{case}: {}", fin.stderr);
        assert!(!fin.stderr.contains(&host_hash_hex(A)));
    }
    // A list under 1000 entries loads and is not relied on, so it warns. In `tag` mode it still
    // tags what it names.
    let (mut s, _dir) = server("snap-small", &policy(&[A, B], ""), fake.addr, &small.0);
    let st = status_of(&mut s);
    assert_eq!(st["denylist"]["level"], "untrusted");
    assert_eq!(st["denylist"]["loaded"], true);
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert_eq!(first(&r)["denylisted"], true, "{r}");
    let r = s.fetch(json!({ "url": url(B, "/") }));
    assert_eq!(first(&r)["status"], "fetched");
    assert_eq!(first(&r)["warnings"], json!(["denylist_untrusted"]));
    s.finish();
}

#[test]
fn an_old_list_still_denies_and_warns_that_it_is_stale_on_every_result() {
    let fake = Fake::start(html("<p>page</p>"));
    let deny = denylist_dir("deny-old", &[A], 1200, now_secs() - 60 * DAY);
    let (mut s, _dir) = server("deny-old", &policy(&[A, B], BLOCK), fake.addr, &deny.0);
    assert_eq!(status_of(&mut s)["denylist"]["level"], "warn");
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "refused_denylist");
    // A denylist hit carries it too.
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["warnings"], json!(["denylist_stale"]), "{r}");
    let r = s.fetch(json!({ "url": url(B, "/") }));
    assert_eq!(first(&r)["status"], "fetched");
    assert_eq!(first(&r)["warnings"], json!(["denylist_stale"]), "{r}");
    // Known-false: a list that is not old adds no warning to the same call.
    let fresh = denylist_dir("deny-old-fresh", &[A], 1200, now_secs() - 13 * DAY);
    let (mut s2, _dir2) = server("deny-old-fresh", &policy(&[B], BLOCK), fake.addr, &fresh.0);
    let r = s2.fetch(json!({ "url": url(B, "/") }));
    assert!(first(&r).get("warnings").is_none(), "{r}");
    s.finish();
    s2.finish();
}

#[test]
fn reasons_are_fixed_codes_in_every_denylist_path() {
    let fake = Fake::start(html("<p>page</p>"));
    let deny = denylist_dir("deny-codes", &[A], 1200, now_secs());
    let (mut s, _dir) = server("deny-codes", &policy(&[A, B], BLOCK), fake.addr, &deny.0);
    for u in [url(A, "/"), url(B, "/"), url(C, "/"), "junk".to_owned()] {
        let r = s.fetch(json!({ "url": u }));
        let reason = first(&r)["reason"].as_str().unwrap_or("none").to_owned();
        assert!(
            reason == "none"
                || (reason.len() <= 40
                    && reason.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')),
            "{reason}"
        );
    }
    s.finish();
}

/// These tests pin what `denylist = "block"` does. The default is `tag`, tested in
/// `denylist_tag_stdio.rs`.
const BLOCK: &str = "denylist = \"block\"\n";
const OPEN: &str = "mode = \"open\"\nallow_open_mode = true\n";
const DISCOVER: &str = "mode = \"discover\"\n";

#[test]
fn discover_and_open_refuse_unlisted_hosts_when_no_list_can_be_relied_on() {
    let fake = Fake::start(html("<p>page</p>"));
    let missing = TempDir::new("open-missing");
    let small = denylist_dir("open-small", &[], 5, now_secs());
    let fresh = denylist_dir("open-fresh", &[], 1200, now_secs());
    for (mode_name, mode) in [("open", OPEN), ("discover", DISCOVER)] {
        for (list_name, path) in [
            ("missing", missing.0.join("absent")),
            ("small", small.0.clone()),
        ] {
            let tag = format!("{mode_name}-{list_name}");
            let (mut s, _dir) = server(&tag, &policy(&[A], mode), fake.addr, &path);
            let before = fake.handshakes().len();
            // Not listed: refused before any connection, with the reason and the warning.
            let r = s.fetch(json!({ "url": url(C, "/") }));
            let e = first(&r);
            assert_eq!(e["status"], "refused_policy", "{tag}: {r}");
            assert_eq!(e["reason"], "denylist_untrusted", "{tag}");
            assert_eq!(
                e["detail"],
                "No usable abuse denylist is loaded, so nothing is requested. Ask the operator to set it up (README, \"Denylist setup\"), then start a new session.",
                "{tag}"
            );
            assert_eq!(e["warnings"], json!(["denylist_untrusted"]), "{tag}");
            assert_eq!(
                fake.handshakes().len(),
                before,
                "{tag}: the host was dialed"
            );
            // The same refusal for a different unlisted host, and with a path and a port.
            for u in [
                url(B, "/deep"),
                format!("http://{C}:80/"),
                format!("https://{B}/"),
            ] {
                let r = s.fetch(json!({ "url": u }));
                assert_eq!(first(&r)["reason"], "denylist_untrusted", "{tag}: {r}");
            }
            assert_eq!(fake.handshakes().len(), before, "{tag}");
            // Listed: still works, with the warning.
            let r = s.fetch(json!({ "url": url(A, "/") }));
            assert_eq!(first(&r)["status"], "fetched", "{tag}: {r}");
            assert_eq!(
                first(&r)["warnings"],
                json!(["denylist_untrusted"]),
                "{tag}"
            );
            assert_eq!(fake.handshakes().len(), before + 1, "{tag}");
            let fin = s.finish();
            let refusals: Vec<Value> = audit_lines(&fin.stderr)
                .into_iter()
                .filter(|l| l["reason"] == "denylist_untrusted")
                .collect();
            assert_eq!(refusals.len(), 4, "{tag}");
            assert!(refusals.iter().all(|l| l["kind"] == "refusal"
                && l["status"] == "refused_policy"
                && l["host"].as_str().unwrap().len() == 16));
            assert!(!fin.stderr.contains(".onion"), "{tag}");
        }
    }
    // Known-false: with a list to rely on, `open` fetches an unlisted host and `discover` keeps
    // its own answer. The new rule is about the list, not about the modes.
    let (mut s, _dir) = server("open-fresh", &policy(&[A], OPEN), fake.addr, &fresh.0);
    let r = s.fetch(json!({ "url": url(C, "/") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert!(first(&r).get("warnings").is_none());
    s.finish();
    let (mut s, _dir) = server(
        "discover-fresh",
        &policy(&[A], DISCOVER),
        fake.addr,
        &fresh.0,
    );
    let r = s.fetch(json!({ "url": url(C, "/") }));
    assert_eq!(first(&r)["status"], "approval_required", "{r}");
    assert_eq!(first(&r)["reason"], "no_elicitation", "{r}");
    s.finish();
    // Known-false: in `tag` mode (the default) strict mode keeps serving its allowlist with no
    // list. `block` mode is in `block_mode_with_no_usable_list_refuses_every_tool`.
    let (mut s, _dir) = server("strict-missing", &policy(&[A], ""), fake.addr, &missing.0);
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    let r = s.fetch(json!({ "url": url(C, "/") }));
    assert_eq!(first(&r)["reason"], "host_not_allowed", "{r}");
    s.finish();
}

#[test]
fn an_untrusted_list_stops_an_unlisted_redirect_target_in_open_mode() {
    let script = || {
        routes(|host, _| {
            if host == A {
                http_redirect(302, &url(B, "/next"))
            } else {
                common::http_ok("text/html", "<p>arrived</p>")
            }
        })
    };
    let fake = Fake::start(script());
    let small = denylist_dir("open-hop", &[], 5, now_secs());
    let (mut s, _dir) = server("open-hop", &policy(&[A], OPEN), fake.addr, &small.0);
    let r = s.fetch(json!({ "url": url(A, "/") }));
    let e = first(&r);
    assert_eq!(e["status"], "refused_policy", "{r}");
    assert_eq!(e["reason"], "denylist_untrusted");
    assert_eq!(fake.hosts(), [A], "the hop was dialed");
    s.finish();
    // Known-false: the same redirect with a list to rely on is followed. So is one to a listed host.
    let fake2 = Fake::start(script());
    let fresh = denylist_dir("open-hop-fresh", &[], 1200, now_secs());
    let (mut s, _dir) = server("open-hop-fresh", &policy(&[A], OPEN), fake2.addr, &fresh.0);
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert_eq!(fake2.hosts(), [A, B]);
    s.finish();
    let fake3 = Fake::start(script());
    let (mut s, _dir) = server(
        "open-hop-listed",
        &policy(&[A, B], OPEN),
        fake3.addr,
        &small.0,
    );
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert_eq!(fake3.hosts(), [A, B]);
    s.finish();
}

#[test]
fn the_list_is_read_from_the_denylist_folder_of_the_config_folder() {
    let list = denylist_dir("cfg-source", &[A], 1200, now_secs());
    let dir = TempDir::with_policy("cfg-list", &policy(&[A], BLOCK));
    // Empty means unset: the server reads `<config>/denylist`, as in the shipped compose file.
    let env = [("ONION_DENYLIST_DIR", "")];

    let mut s = Mcp::start_with_env(&dir.0, None, &env);
    let d = status_of(&mut s)["denylist"].clone();
    assert_eq!(d["loaded"], false, "{d}");
    assert_eq!(d["level"], "untrusted");
    assert_eq!(d["warnings"], json!(["denylist_untrusted"]));
    assert_eq!(
        d["detail"],
        "No usable abuse denylist is loaded and the mode is block, so every tool call is refused. Ask the operator to set it up (README, \"Denylist setup\"), then start a new session."
    );
    let fin = s.finish();
    for want in [
        "set it up (README, \"Denylist setup\")",
        "denylist mode is block and no usable list is loaded",
    ] {
        assert!(fin.stderr.contains(want), "{want}: {}", fin.stderr);
    }

    let sub = dir.0.join("denylist");
    std::fs::create_dir(&sub).unwrap();
    for name in ["denylist.txt", "denylist.meta"] {
        std::fs::copy(list.0.join(name), sub.join(name)).unwrap();
    }
    let mut s = Mcp::start_with_env(&dir.0, None, &env);
    let d = status_of(&mut s)["denylist"].clone();
    assert_eq!(d["loaded"], true, "{d}");
    assert_eq!(d["level"], "fresh");
    assert_eq!(d["entries"], 1200);
    assert!(d.get("detail").is_none(), "{d}");
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "refused_denylist", "{r}");
    s.finish();
}

#[test]
fn every_result_after_the_denylist_step_carries_the_untrusted_warning() {
    let missing = TempDir::new("late-missing");
    let absent = missing.0.join("absent");
    let fresh = denylist_dir("late-fresh", &[], 1200, now_secs());
    // No proxy: a listed host ends at the Tor gate, after the denylist step.
    for (label, path, want) in [
        ("missing", &absent, Some(json!(["denylist_untrusted"]))),
        ("fresh", &fresh.0, None),
    ] {
        // The default mode: `block` refuses before these steps when there is no list.
        let dir = TempDir::with_policy(&format!("late-{label}"), &policy(&[A], ""));
        let mut s = Mcp::start_with_env(
            &dir.0,
            None,
            &[("ONION_DENYLIST_DIR", path.to_str().unwrap())],
        );
        // The Tor gate.
        let r = s.fetch(json!({ "url": url(A, "/") }));
        assert_eq!(first(&r)["status"], "tor_unavailable", "{label}: {r}");
        assert_eq!(first(&r).get("warnings").cloned(), want, "{label}: gate");
        // The outbound scanner, which runs before the Tor gate.
        let r = s.fetch(json!({ "url": format!("http://{A}/?k=AKIAIOSFODNN7EXAMPLE") }));
        assert_eq!(
            first(&r)["status"],
            "refused_outbound_secret",
            "{label}: {r}"
        );
        assert_eq!(first(&r).get("warnings").cloned(), want, "{label}: scanner");
        // Before the denylist step: no warning, trusted list or not.
        let r = s.fetch(json!({ "url": url(C, "/") }));
        assert_eq!(first(&r)["reason"], "host_not_allowed");
        assert!(first(&r).get("warnings").is_none(), "{label}");
        s.finish();
    }
}

#[test]
fn a_refused_redirect_hop_reserves_no_host_slot_and_is_audited_as_a_denylist_hit() {
    let script = || {
        routes(|host, _| {
            if host == A {
                http_redirect(302, &url(B, "/next"))
            } else {
                common::http_ok("text/html", "<p>arrived</p>")
            }
        })
    };
    let hosts_left = |s: &mut Mcp| status_of(s)["budget"]["new_hosts_left"].as_u64().unwrap();
    let fake = Fake::start(script());
    let deny = denylist_dir("slot-denied", &[B], 1200, now_secs());
    let (mut s, _dir) = server("slot-denied", &policy(&[A, B], BLOCK), fake.addr, &deny.0);
    let before = hosts_left(&mut s);
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "refused_denylist", "{r}");
    // Only A took a slot. The refused hop to B took none.
    assert_eq!(hosts_left(&mut s), before - 1);
    let fin = s.finish();
    let hit = audit_lines(&fin.stderr)
        .into_iter()
        .find(|l| l["status"] == "refused_denylist")
        .expect("audit line");
    assert_eq!(hit["kind"], "refusal");
    assert_eq!(hit["reason"], "denylist_hit");
    assert_eq!(hit["tool"], "onion_fetch");
    assert!(!fin.stderr.contains(".onion"));

    // Known-false: a followed hop takes its own slot.
    let fake2 = Fake::start(script());
    let ok = denylist_dir("slot-ok", &[C], 1200, now_secs());
    let (mut s, _dir) = server("slot-ok", &policy(&[A, B], BLOCK), fake2.addr, &ok.0);
    let before = hosts_left(&mut s);
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    assert_eq!(hosts_left(&mut s), before - 2);
    s.finish();
}

/// An engagement for the `onion_hunt` cases. Synthetic.
const ENGAGEMENT: &str = r#"id = "eng-block"
owner = "owner@example.com"
approver = "approver@example.com"
purpose = "breach_response"
basis = "Synthetic test engagement, ticket EXAMPLE-4"
starts = 2020-01-01T00:00:00Z
expires = 2090-01-01T00:00:00Z
modes = ["brand_exposure"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
domains = ["example.com"]
"#;

/// The refusal of a tool whose result is one JSON text block or a structured error.
fn refusal_of(resp: &Value) -> Value {
    let result = &resp["result"];
    if result["structuredContent"].is_object() {
        return result["structuredContent"].clone();
    }
    let text = result["content"][0]["text"].as_str().unwrap();
    serde_json::from_str(text).unwrap()
}

/// `block` is an explicit choice, so with no list to rely on it lets nothing through, listed
/// hosts included, in every policy mode and for every tool that reaches a host.
#[test]
fn block_mode_with_no_usable_list_refuses_every_tool() {
    let fake = Fake::start(html("<p>page</p>"));
    let missing = TempDir::new("all-missing");
    // Under 1000 entries, and it names A.
    let small = denylist_dir("all-small", &[A], 5, now_secs());
    let subject = common::subject_id(ENGAGEMENT, "org-main");
    let hunt = || json!({ "mode": "brand_exposure", "subject_id": subject });
    for (mode_name, mode) in [("strict", ""), ("open", OPEN), ("discover", DISCOVER)] {
        for (list_name, path) in [
            ("missing", missing.0.join("absent")),
            ("small", small.0.clone()),
        ] {
            let tag = format!("all-{mode_name}-{list_name}");
            let text = policy(&[A, B], &format!("{BLOCK}{mode}"));
            let dir = TempDir::with_policy(&tag, &text);
            std::fs::write(dir.0.join("engagement.toml"), ENGAGEMENT).unwrap();
            common::write_state_key(&dir.0);
            let mut s = Mcp::start_with_env(
                &dir.0,
                Some(fake.addr),
                &[("ONION_DENYLIST_DIR", path.to_str().unwrap())],
            );
            let budget = status_of(&mut s)["budget"].clone();
            let refused = |v: &Value, what: &str| {
                assert_eq!(v["status"], "refused_policy", "{tag} {what}: {v}");
                assert_eq!(v["reason"], "denylist_untrusted", "{tag} {what}: {v}");
                assert_eq!(v["next_step"], "ask_operator", "{tag} {what}: {v}");
                assert!(
                    v["detail"]
                        .as_str()
                        .unwrap()
                        .contains("README, \"Denylist setup\""),
                    "{tag} {what}: {v}"
                );
            };
            // onion_fetch: listed, unlisted and https.
            for u in [url(A, "/"), url(C, "/"), format!("https://{B}/")] {
                let r = s.fetch(json!({ "url": u }));
                refused(first(&r), "fetch");
            }
            // onion_verify: offline, and with the certificate look.
            for args in [
                json!({ "address": A }),
                json!({ "address": C }),
                json!({ "address": A, "checks": ["https_certificate"] }),
            ] {
                let r = s.call("onion_verify", args);
                assert_eq!(r["result"]["isError"], true, "{tag}: {r}");
                refused(&refusal_of(&r), "verify");
                assert!(!r.to_string().contains(".onion"), "{tag}: {r}");
            }
            // onion_hunt, with and without a declared subject.
            let r = s.call("onion_hunt", hunt());
            refused(&refusal_of(&r), "hunt");
            let mut declare = hunt();
            declare["declare"] = json!({
                "kind": "domain",
                "values": ["example.net"],
                "why": "user_asked",
            });
            let r = s.call("onion_hunt", declare);
            refused(&refusal_of(&r), "hunt declare");
            // onion_search refuses too. Strict mode has no search and says so first.
            let r = s.call("onion_search", json!({ "query": "example" }));
            let v = refusal_of(&r);
            assert_eq!(v["status"], "refused_policy", "{tag}: {r}");
            let want = if mode_name == "strict" {
                "search_off_in_strict"
            } else {
                "denylist_untrusted"
            };
            assert_eq!(v["reason"], want, "{tag}: {r}");

            assert_eq!(fake.handshakes().len(), 0, "{tag}: something was dialed");
            assert_eq!(status_of(&mut s)["budget"], budget, "{tag}: budget spent");
            let fin = s.finish();
            let lines = audit_lines(&fin.stderr);
            for tool in ["onion_fetch", "onion_verify", "onion_hunt"] {
                assert!(
                    lines.iter().any(|l| l["tool"] == tool
                        && l["reason"] == "denylist_untrusted"
                        && l["status"] == "refused_policy"),
                    "{tag}: no audit line for {tool}"
                );
            }
            assert!(
                !lines.iter().any(|l| l["kind"] == "subject_declared"),
                "{tag}: a refused call declared a subject"
            );
            assert!(!fin.stderr.contains(".onion"), "{tag}");
        }
    }

    // Known-false: with a list to rely on, `block` mode refuses none of these for the list.
    let fresh = denylist_dir("all-fresh", &[], 1200, now_secs());
    let dir = TempDir::with_policy("all-fresh", &policy(&[A, B], BLOCK));
    std::fs::write(dir.0.join("engagement.toml"), ENGAGEMENT).unwrap();
    common::write_state_key(&dir.0);
    let mut s = Mcp::start_with_env(
        &dir.0,
        Some(fake.addr),
        &[("ONION_DENYLIST_DIR", fresh.0.to_str().unwrap())],
    );
    let r = s.fetch(json!({ "url": url(A, "/") }));
    assert_eq!(first(&r)["status"], "fetched", "{r}");
    let r = s.call("onion_verify", json!({ "address": A }));
    assert_eq!(r["result"]["isError"], false, "{r}");
    let r = s.call("onion_hunt", hunt());
    // No catalog names a source here: the hunt runs and says it could not look.
    let v = refusal_of(&r);
    assert!(v["coverage"].is_object(), "{r}");
    assert_ne!(v["reason"], "denylist_untrusted", "{r}");
    s.finish();
}
