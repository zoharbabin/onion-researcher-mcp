#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The startup self-check over stdio, with the test twin of the binary
//! (`mcp-harness`: the real server code, injected facts) and with the real
//! binary. Control CTR-02. The real binary under real container controls is
//! tested in `tests/container/run.sh`.

mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use common::{A, BIN, Fake, HARNESS, Mcp, TempDir, Tripwire, html, policy};
use serde_json::{Value, json};

const NAME: &str = "onion-researcher-mcp";
const INITIALIZE: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"t","version":"0"}}}"#;

struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Starts `bin mcp` with these variables, sends `initialize`, closes stdin and
/// waits for the exit.
fn run(bin: &str, config: &std::path::Path, env: &[(&str, &str)]) -> Ran {
    let mut cmd = Command::new(bin);
    cmd.arg("mcp")
        .env("ONION_CONFIG_DIR", config)
        .env_remove("ONION_SOCKS_ADDR")
        .env_remove("HARNESS_BREAK")
        .env_remove("HARNESS_CANARY")
        .env_remove("HARNESS_SANDBOX")
        .envs(env.iter().copied())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // The write may fail when the server has already exited. That is the point.
    let _ = writeln!(stdin, "{INITIALIZE}");
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    Ran {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn failed_items(stderr: &str) -> Vec<&str> {
    let prefix = format!("{NAME}: self-check failed: ");
    stderr
        .lines()
        .filter_map(|l| l.strip_prefix(prefix.as_str()))
        .collect()
}

/// Feeds the server's stderr to `audit-verify`. Returns its exit code.
fn audit_verify(stderr: &str) -> (Option<i32>, String) {
    let mut child = Command::new(BIN)
        .args(["audit-verify", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stderr.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const ITEMS: [&str; 7] = [
    "non_root",
    "no_capabilities",
    "no_new_privileges",
    "seccomp_filter",
    "read_only_root",
    "no_default_route",
    "socks_greeting",
];

/// Known-false: removing any one control stops the start. The server exits 77,
/// names that item and no other, serves nothing on stdout, and leaves an audit
/// chain that verifies and ends.
#[test]
fn a_removed_control_stops_the_start_names_the_item_and_serves_nothing() {
    let dir = TempDir::new("selfcheck-break");
    for item in ITEMS {
        let r = run(HARNESS, &dir.0, &[("HARNESS_BREAK", item)]);
        assert_eq!(r.code, Some(77), "{item}: {}", r.stderr);
        assert!(
            r.stdout.is_empty(),
            "{item}: nothing may be served: {}",
            r.stdout
        );
        assert_eq!(failed_items(&r.stderr), vec![item], "{}", r.stderr);
        assert!(
            r.stderr.contains(&format!(
                "{NAME}: refusing to start: the startup self-check did not pass"
            )),
            "{item}: {}",
            r.stderr
        );
        assert!(
            !r.stderr.contains(": starting ("),
            "{item}: the start line must not appear: {}",
            r.stderr
        );
        // The trail holds the failure and still verifies from start to end.
        let (code, why) = audit_verify(&r.stderr);
        assert_eq!(code, Some(0), "{item}: {why}");
        let event: Value = r
            .stderr
            .lines()
            .filter(|l| l.starts_with("{\"seq\":"))
            .map(|l| serde_json::from_str::<Value>(l).unwrap())
            .find(|v| v["kind"] == "self_check")
            .unwrap_or_else(|| panic!("{item}: no self_check event: {}", r.stderr));
        assert_eq!(event["reason"], "startup");
        assert_eq!(event["checks"][item], "fail", "{item}");
        for other in ITEMS.iter().filter(|o| **o != item) {
            assert_eq!(event["checks"][*other], "pass", "{item} vs {other}");
        }
    }
}

#[test]
fn the_hardened_twin_starts_and_serves() {
    let dir = TempDir::new("selfcheck-ok");
    let mut s = Mcp::start(&dir.0, None);
    let status = s.call("onion_status", json!({}));
    let st = &status["result"]["structuredContent"];
    for e in st["self_check"].as_array().unwrap() {
        assert_eq!(e["state"], "pass", "{e}");
    }
    assert_eq!(st["self_check"].as_array().unwrap().len(), 9);
    assert_eq!(st["tor"]["state"], "ready");
    assert_eq!(st["tor"]["last_failure"], "none");
    assert!(st["tor"]["last_canary_ok_seconds_ago"].is_u64());
    let done = s.finish();
    assert_eq!(done.code, Some(0));
    assert!(!done.stderr.contains("self-check failed"));
}

/// The twin applies no sandbox and says so: `not_applied`, never `enforced`.
#[test]
fn the_twin_reports_that_no_sandbox_was_applied() {
    let dir = TempDir::new("selfcheck-sandbox-twin");
    let mut s = Mcp::start(&dir.0, None);
    let status = s.call("onion_status", json!({}));
    assert_eq!(
        status["result"]["structuredContent"]["sandbox"],
        json!({ "landlock": { "state": "not_applied", "kernel_abi": null, "required": false } })
    );
    assert_eq!(s.finish().code, Some(0));
}

/// The report the twin gives goes to `onion_status` as it is, with the `required` flag the option set.
/// Through the same `run_with` as the real binary, so a start that drops either value fails here.
#[test]
fn onion_status_shows_the_sandbox_state_the_abi_and_whether_it_was_required() {
    let dir = TempDir::new("selfcheck-sandbox-status");
    let cases = [
        // (twin report, option, state, abi)
        ("enforced", "1", "enforced", json!(3)),
        ("enforced", "0", "enforced", json!(3)),
        ("partial", "0", "partial", json!(3)),
        ("unavailable", "0", "unavailable", Value::Null),
        ("failed", "", "failed", Value::Null),
    ];
    for (twin, option, state, abi) in cases {
        let mut s = Mcp::start_with_env(
            &dir.0,
            None,
            &[("HARNESS_SANDBOX", twin), ("ONION_SANDBOX_REQUIRE", option)],
        );
        let status = s.call("onion_status", json!({}));
        assert_eq!(
            status["result"]["structuredContent"]["sandbox"],
            json!({ "landlock": { "state": state, "kernel_abi": abi, "required": option == "1" } }),
            "{twin} with {option:?}"
        );
        let done = s.finish();
        assert_eq!(done.code, Some(0), "{twin}: {}", done.stderr);
        assert!(
            done.stderr.contains(&format!("{NAME}: sandbox: landlock ")),
            "{}",
            done.stderr
        );
    }
}

/// Known-false: every state but `enforced` stops a start that requires the sandbox, and none stops
/// a start that does not. An unknown twin name is an error, so a typo cannot pass for a state.
#[test]
fn only_an_enforced_sandbox_lets_a_required_start_go_on() {
    let dir = TempDir::new("selfcheck-sandbox-matrix");
    for twin in ["partial", "unavailable", "failed"] {
        let r = run(
            HARNESS,
            &dir.0,
            &[("HARNESS_SANDBOX", twin), ("ONION_SANDBOX_REQUIRE", "1")],
        );
        assert_eq!(r.code, Some(77), "{twin}: {}", r.stderr);
        assert!(r.stdout.is_empty(), "{twin}");
        assert!(
            r.stderr.contains("the sandbox is required"),
            "{twin}: {}",
            r.stderr
        );
    }
    let r = run(
        HARNESS,
        &dir.0,
        &[
            ("HARNESS_SANDBOX", "enforced"),
            ("ONION_SANDBOX_REQUIRE", "1"),
        ],
    );
    assert_eq!(r.code, Some(0), "{}", r.stderr);
    assert!(!r.stderr.contains("the sandbox is required"));
    let r = run(HARNESS, &dir.0, &[("HARNESS_SANDBOX", "strong")]);
    assert_eq!(r.code, Some(64), "{}", r.stderr);
}

/// Known-false: with `ONION_SANDBOX_REQUIRE=1` a sandbox that is not enforced stops the start.
/// The server exits 77, serves nothing, says why with fixed text, and leaves a trail that verifies.
#[test]
fn a_required_sandbox_that_is_not_enforced_stops_the_start() {
    let dir = TempDir::new("selfcheck-sandbox-required");
    let r = run(HARNESS, &dir.0, &[("ONION_SANDBOX_REQUIRE", "1")]);
    assert_eq!(r.code, Some(77), "{}", r.stderr);
    assert!(r.stdout.is_empty(), "{}", r.stdout);
    assert!(
        r.stderr.contains(&format!(
            "{NAME}: refusing to start: the sandbox is required (ONION_SANDBOX_REQUIRE=1) and is not enforced"
        )),
        "{}",
        r.stderr
    );
    assert!(!r.stderr.contains(": starting ("), "{}", r.stderr);
    assert!(failed_items(&r.stderr).is_empty(), "{}", r.stderr);
    let (code, why) = audit_verify(&r.stderr);
    assert_eq!(code, Some(0), "{why}");
}

/// The option takes `0`, `1` or nothing. A typo is a settings error (78), never "off" and never "on".
#[test]
fn a_bad_sandbox_option_is_a_settings_error_and_zero_starts() {
    let dir = TempDir::new("selfcheck-sandbox-option");
    for bad in ["yes", "true", "2", "on", "01", " 1"] {
        let r = run(HARNESS, &dir.0, &[("ONION_SANDBOX_REQUIRE", bad)]);
        assert_eq!(r.code, Some(78), "{bad:?}: {}", r.stderr);
        assert!(r.stdout.is_empty(), "{bad:?}");
        assert!(
            r.stderr
                .contains("ONION_SANDBOX_REQUIRE must be 1, 0 or unset"),
            "{bad:?}: {}",
            r.stderr
        );
    }
    for ok in ["0", ""] {
        let r = run(HARNESS, &dir.0, &[("ONION_SANDBOX_REQUIRE", ok)]);
        assert_eq!(r.code, Some(0), "{ok:?}: {}", r.stderr);
    }
}

/// The real binary reads the real `/proc`. Outside a hardened container it
/// must refuse. A developer machine and a CI runner are such places.
#[test]
fn the_real_binary_refuses_outside_a_hardened_container() {
    let dir = TempDir::new("selfcheck-real");
    // A proxy that answers, so item 4 cannot be the reason.
    let fake = Fake::start(html("x"));
    let proxy = fake.addr.to_string();
    let r = run(BIN, &dir.0, &[("ONION_SOCKS_ADDR", proxy.as_str())]);
    assert_eq!(
        r.code,
        Some(77),
        "the real binary started outside a hardened container (is this test running in one?): {}",
        r.stderr
    );
    assert!(r.stdout.is_empty(), "{}", r.stdout);
    assert!(!failed_items(&r.stderr).is_empty(), "{}", r.stderr);
    assert!(!failed_items(&r.stderr).contains(&"socks_greeting"));
}

/// With the proxy address unset the real binary also refuses: no fallback, no
/// "start anyway and fail every fetch".
#[test]
fn the_real_binary_refuses_without_a_proxy_address() {
    let dir = TempDir::new("selfcheck-noproxy");
    let r = run(BIN, &dir.0, &[]);
    assert_eq!(r.code, Some(77), "{}", r.stderr);
    assert!(
        failed_items(&r.stderr).contains(&"socks_greeting"),
        "{}",
        r.stderr
    );
    assert!(r.stdout.is_empty());
}

#[test]
fn until_the_canary_passes_a_fetch_is_tor_bootstrapping_and_nothing_is_dialed() {
    let dir = TempDir::with_policy("selfcheck-pending", &policy(&[A], ""));
    let tripwire = Tripwire::new();
    let mut s = Mcp::start_with_env(
        &dir.0,
        Some(tripwire.addr),
        &[("HARNESS_CANARY", "pending")],
    );
    let r = s.fetch(json!({ "url": format!("http://{A}/") }));
    let e = &r["results"][0];
    assert_eq!(e["status"], "tor_bootstrapping");
    assert_eq!(e["reason"], "canary_pending");
    assert_eq!(e["retryable"], true);
    // The budget is untouched.
    assert_eq!(r["budget"]["requests_left"], 200);
    let st = s.call("onion_status", json!({}));
    let st = &st["result"]["structuredContent"];
    assert_eq!(st["tor"]["state"], "bootstrapping");
    assert_eq!(st["tor"]["last_canary_ok_seconds_ago"], Value::Null);
    let pending: Vec<&str> = st["self_check"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["state"] == "pending")
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(pending, ["tor_canary"]);
    s.finish();
    tripwire.assert_never_dialed("a fetch while the canary is pending");
}

#[test]
fn a_canary_that_keeps_failing_before_the_first_pass_stays_tor_bootstrapping() {
    let dir = TempDir::with_policy("selfcheck-unreachable", &policy(&[A], ""));
    let tripwire = Tripwire::new();
    let mut s = Mcp::start_with_env(
        &dir.0,
        Some(tripwire.addr),
        &[("HARNESS_CANARY", "unreachable")],
    );
    let r = s.fetch(json!({ "url": format!("http://{A}/") }));
    assert_eq!(r["results"][0]["status"], "tor_bootstrapping");
    let st = s.call("onion_status", json!({}));
    let st = &st["result"]["structuredContent"];
    assert_eq!(st["tor"]["state"], "bootstrapping");
    assert_eq!(st["tor"]["last_failure"], "unreachable");
    let canary = st["self_check"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == "tor_canary")
        .unwrap();
    assert_eq!(canary["state"], "fail");
    s.finish();
    tripwire.assert_never_dialed("a fetch while the canary fails");
}

#[test]
fn a_bad_harness_knob_is_an_error_not_a_pass() {
    let dir = TempDir::new("selfcheck-knob");
    let r = run(HARNESS, &dir.0, &[("HARNESS_BREAK", "tor_canary")]);
    assert_eq!(r.code, Some(64));
    assert!(r.stdout.is_empty());
}
