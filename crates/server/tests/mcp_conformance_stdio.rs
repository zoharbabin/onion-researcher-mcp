#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Protocol conformance of the stdio server, in both protocol eras: the `initialize` handshake
//! (up to `2025-11-25`) and the per-request `_meta` of `2026-07-28`.
//!
//! Each test names the rule it checks. No network is involved: every session runs the test twin
//! of the binary (`mcp-harness`) and every stdout line must be JSON-RPC.

mod common;

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;

use common::{
    A, Answer, Client, Fake, Mcp, TempDir, first, invalid_arguments, pattern_matches, policy,
    violation,
};
use onion_researcher_testkit::Script;
use serde_json::{Value, json};

const LEGACY: &str = "2025-11-25";
const MODERN: &str = "2026-07-28";

fn client(protocol: &'static str) -> Client {
    Client {
        protocol,
        answer: None,
        capabilities: None,
    }
}

/// A server with the default config (strict mode, no allowlist) and a client of `protocol`.
fn start(tag: &str, protocol: &'static str) -> (Mcp, TempDir) {
    let dir = TempDir::new(&format!("conf-{tag}"));
    let s = Mcp::start_as(&dir.0, None, &[], client(protocol));
    (s, dir)
}

/// The audit lines on stderr that are refusals, as `(tool, reason)`.
fn refusals(stderr: &str) -> Vec<(String, String)> {
    stderr
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["kind"] == "refusal")
        .map(|v| {
            (
                v["tool"].as_str().unwrap_or("none").to_owned(),
                v["reason"].as_str().unwrap_or("none").to_owned(),
            )
        })
        .collect()
}

// ------------------------------------------------------------------------------ G1

/// One call per tool whose arguments break the schema, each with a value that must never come
/// back.
fn bad_calls() -> [(&'static str, Value); 7] {
    [
        ("onion_status", json!({ "x": "SECRETVALUE-1" })),
        ("onion_fetch", json!({ "url": ["SECRETVALUE-1"] })),
        (
            "onion_verify",
            json!({ "address": { "k": "SECRETVALUE-1" } }),
        ),
        ("onion_search", json!({ "query": "x", "SECRETVALUE-1": 1 })),
        (
            "onion_hunt",
            json!({ "mode": "SECRETVALUE-1", "subject_id": "x" }),
        ),
        ("onion_report", json!({ "format": "SECRETVALUE-1" })),
        (
            "onion_monitor_findings",
            json!({ "engagement_id": "SECRETVALUE-1 ../" }),
        ),
    ]
}

/// MCP 2026-07-28, tools, error handling: input validation errors are tool execution errors
/// (`isError`), so the model can fix the call. The detail is fixed text and echoes no value.
#[test]
fn bad_arguments_are_a_typed_tool_error_in_both_eras_and_echo_nothing() {
    for era in [LEGACY, MODERN] {
        let (mut s, _d) = start("g1", era);
        for (tool, args) in bad_calls() {
            let resp = s.call(tool, args);
            let detail = invalid_arguments(&resp);
            assert!(!detail.is_empty(), "{era} {tool}");
            assert!(
                !resp.to_string().contains("SECRETVALUE"),
                "{era} {tool} echoed a value: {resp}"
            );
            if era == MODERN {
                assert_eq!(resp["result"]["resultType"], "complete", "{resp}");
            }
        }
        // An unknown tool stays a protocol error, with fixed text.
        let resp = s.call("SECRETVALUE-1", json!({}));
        assert_eq!(resp["error"]["code"], -32602, "{era}: {resp}");
        assert!(!resp.to_string().contains("SECRETVALUE"), "{resp}");
        // The server keeps working.
        assert_eq!(
            s.call("onion_status", json!({}))["result"]["isError"],
            false
        );
        s.finish();
    }
}

/// One audit line per call, with the reason `invalid_arguments` and no request text.
#[test]
fn every_bad_call_writes_one_audit_line_with_the_reason_invalid_arguments() {
    let (mut s, _d) = start("g1-audit", LEGACY);
    for (tool, args) in bad_calls() {
        let resp = s.call(tool, args);
        let _ = invalid_arguments(&resp);
    }
    let done = s.finish();
    assert_eq!(done.code, Some(0), "{}", done.stderr);
    let got = refusals(&done.stderr);
    let want: Vec<(String, String)> = [
        "onion_status",
        "onion_fetch",
        "onion_verify",
        "onion_search",
        "onion_hunt",
        "onion_report",
        "onion_monitor_findings",
    ]
    .iter()
    .map(|t| ((*t).to_owned(), "invalid_arguments".to_owned()))
    .collect();
    assert_eq!(got, want, "{}", done.stderr);
    assert!(!done.stderr.contains("SECRETVALUE"), "{}", done.stderr);
}

/// Results must conform to the output schema, so the status is in the schema of every tool that
/// has a status field.
#[test]
fn the_output_schemas_that_list_a_status_list_invalid_arguments() {
    let (mut s, _d) = start("g1-schema", MODERN);
    let tools = s.tools();
    let mut with_status = 0;
    for t in &tools {
        let schema = t["outputSchema"].to_string();
        let name = t["name"].as_str().unwrap();
        let lists = schema.contains("\"invalid_arguments\"");
        let has_status_enum = [
            "onion_fetch",
            "onion_search",
            "onion_hunt",
            "onion_monitor_findings",
        ]
        .contains(&name);
        assert_eq!(lists, has_status_enum, "{name}");
        with_status += usize::from(lists);
        // Every description tells the model what an argument error looks like.
        assert!(
            t["description"]
                .as_str()
                .unwrap()
                .contains("next_step fix_arguments"),
            "{name}"
        );
    }
    assert_eq!(with_status, 4);
    s.finish();
}

// ------------------------------------------------------------------------------ G3

/// A server whose allowlisted host `A` answers one body byte every 200 ms, so a fetch hangs
/// until its deadline unless something stops it.
fn stalled(tag: &str, protocol: &'static str) -> (Mcp, Fake, TempDir) {
    let fake = Fake::start(Script::SlowDrip {
        gap: Duration::from_millis(200),
    });
    let dir = TempDir::with_policy(&format!("conf-{tag}"), &policy(&[A], ""));
    let s = Mcp::start_as(&dir.0, Some(fake.addr), &[], client(protocol));
    (s, fake, dir)
}

fn budget(s: &mut Mcp) -> Value {
    s.call("onion_status", json!({}))["result"]["structuredContent"]["budget"].clone()
}

/// MCP 2026-07-28, cancellation: the server stops the work, frees what it holds and sends no
/// answer. Here: the connection to the proxy closes within a second, the call is charged one
/// request and one host (it reached the network) and no bytes, and the trail has one event for
/// it with the reason `cancelled`.
#[test]
fn a_cancelled_fetch_stops_closes_its_connection_and_is_charged_as_a_failed_call() {
    for era in [LEGACY, MODERN] {
        let (mut s, fake, _d) = stalled("g3", era);
        let before = budget(&mut s);
        let id = s.send_call("onion_fetch", json!({ "url": format!("http://{A}/") }));
        fake.wait_open(1, Duration::from_secs(10));
        s.cancel(id);
        fake.wait_open(0, Duration::from_secs(2));
        // No answer for a cancelled request, and the server still works.
        s.pump(Duration::from_millis(500));
        assert!(!s.answered(id), "{era}: an answer for a cancelled call");
        let after = budget(&mut s);
        assert_eq!(
            after["requests_left"].as_u64().unwrap(),
            before["requests_left"].as_u64().unwrap() - 1,
            "{era}"
        );
        assert_eq!(
            after["new_hosts_left"].as_u64().unwrap(),
            before["new_hosts_left"].as_u64().unwrap() - 1,
            "{era}"
        );
        assert_eq!(after["bytes_left"], before["bytes_left"], "{era}");
        let done = s.finish();
        assert_eq!(done.code, Some(0), "{era}: {}", done.stderr);
        let lines: Vec<Value> = done
            .stderr
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        let fetch_events: Vec<(&str, &str)> = lines
            .iter()
            .filter(|v| v["tool"] == "onion_fetch")
            .map(|v| {
                (
                    v["kind"].as_str().unwrap(),
                    v["reason"].as_str().unwrap_or(""),
                )
            })
            .collect();
        assert_eq!(fetch_events, [("refusal", "cancelled")], "{era}");
        assert!(
            done.stdout.iter().all(|l| {
                let v: Value = serde_json::from_str(l).unwrap();
                v["id"] != json!(id)
            }),
            "{era}: stdout holds a message for the cancelled id"
        );
        assert!(done.stderr.contains("\"kind\":\"session_end\""), "{era}");
    }
}

/// A cancel for a call that is over, or for an id that was never used, is ignored.
#[test]
fn a_cancel_for_a_finished_or_unknown_call_changes_nothing() {
    let (mut s, _d) = start("g3-late", MODERN);
    let id = s.send_call("onion_status", json!({}));
    let answer = s.wait_call(id);
    assert_eq!(answer["result"]["isError"], false);
    s.cancel(id);
    s.cancel(987_654);
    assert_eq!(
        s.call("onion_status", json!({}))["result"]["isError"],
        false
    );
    let done = s.finish();
    assert_eq!(done.code, Some(0), "{}", done.stderr);
    assert!(!done.stderr.contains("cancelled"), "{}", done.stderr);
    assert_eq!(done.stdout.len(), 2, "{:?}", done.stdout);
}

/// A person who rejects the call in the client cancels it while the question is open. The call
/// stops, nothing is dialed, and the host is asked about again by the next call.
#[test]
fn a_call_cancelled_while_a_person_is_asked_stops_and_the_next_call_asks_again() {
    let fake = Fake::start(Script::SlowDrip {
        gap: Duration::from_millis(200),
    });
    let dir = TempDir::with_policy(
        "conf-g3-ask",
        &policy(&[], "mode = \"discover\"\n[approval]\ntimeout_secs = 1\n"),
    );
    let mut s = Mcp::start_as(
        &dir.0,
        Some(fake.addr),
        &[],
        Client::elicits(|_| Answer::Silent),
    );
    let id = s.send_call("onion_fetch", json!({ "url": format!("http://{A}/") }));
    s.pump(Duration::from_millis(400));
    assert_eq!(s.prompts.len(), 1, "the question was not asked");
    s.cancel(id);
    s.pump(Duration::from_millis(1500));
    assert!(!s.answered(id));
    let r = s.fetch(json!({ "url": format!("http://{A}/") }));
    assert_eq!(first(&r)["status"], "approval_required", "{r}");
    assert_eq!(s.prompts.len(), 2, "the next call did not ask again");
    assert!(fake.hosts().is_empty(), "something was dialed");
    let done = s.finish();
    assert_eq!(done.code, Some(0), "{}", done.stderr);
    assert!(
        done.stderr
            .contains("\"tool\":\"onion_fetch\",\"mode\":\"discover\",\"reason\":\"cancelled\""),
        "{}",
        done.stderr
    );
}

// ------------------------------------------------------------------------------ G4

/// MCP 2026-07-28, resources: the set `resources/list` returns must not change as a side effect
/// of other requests (it is the three static documents). An evidence body is named by a `resource_link` block of the fetch result,
/// and still reads by its exact URI.
#[test]
fn an_evidence_fetch_adds_a_link_and_never_changes_the_resource_list() {
    for era in [LEGACY, MODERN] {
        let fake = Fake::start(common::html("<html><body>Plain page.</body></html>"));
        let extra = "[output]\nredaction = \"off\"\nallow_unredacted = true\n";
        let dir = TempDir::with_policy(&format!("conf-g4-{era}"), &policy(&[A], extra));
        let mut s = Mcp::start_as(&dir.0, Some(fake.addr), &[], client(era));
        let list =
            |s: &mut Mcp| s.request("resources/list", json!({}))["result"]["resources"].clone();
        assert_eq!(list(&mut s), common::static_resources(), "{era}");
        let raw = s.call(
            "onion_fetch",
            json!({ "url": format!("http://{A}/"), "evidence": true }),
        );
        let result = &raw["result"];
        let uri = result["structuredContent"]["results"][0]["evidence"]["resource"]["uri"]
            .as_str()
            .unwrap()
            .to_owned();
        let link = &result["content"][1];
        assert_eq!(link["type"], "resource_link", "{era}: {raw}");
        assert_eq!(link["uri"], json!(uri), "{era}");
        assert_eq!(link["mimeType"], "application/gzip", "{era}");
        // The list is the same before and after, and the link still reads.
        assert_eq!(list(&mut s), common::static_resources(), "{era}");
        let read = s.request("resources/read", json!({ "uri": uri }));
        assert!(
            read["result"]["contents"][0]["blob"].is_string(),
            "{era}: {read}"
        );
        assert_eq!(list(&mut s), common::static_resources(), "{era}");
        s.finish();
    }
}

/// The static resources, in both eras: the same three documents with their annotations, a read by
/// the exact URI, the `ttlMs` and `cacheScope` hints of the modern era on the list, and a fixed
/// error for any other URI that does not echo it. The error code of a missing resource is the one
/// of the era.
#[test]
fn the_static_resources_list_and_read_the_same_in_both_eras_and_an_unknown_uri_is_fixed() {
    for (era, missing) in [(LEGACY, -32002), (MODERN, -32602)] {
        let (mut s, _d) = start("m-static-res", era);
        let listed = s.request("resources/list", json!({}));
        let r = &listed["result"];
        assert_eq!(r["resources"], common::static_resources(), "{era}");
        if era == MODERN {
            assert_eq!(r["ttlMs"], 300_000, "{era}");
            assert_eq!(r["cacheScope"], "public", "{era}");
        }
        assert!(r.get("nextCursor").is_none(), "{era}");
        for res in r["resources"].as_array().unwrap() {
            assert_eq!(
                res["annotations"]["audience"],
                json!(["assistant"]),
                "{era}"
            );
            let read = s.request("resources/read", json!({ "uri": res["uri"] }));
            let c = &read["result"]["contents"][0];
            assert_eq!(c["mimeType"], "text/markdown", "{era}: {read}");
            assert!(c.get("blob").is_none(), "{era}: {read}");
            // No network text: no marker and no address in a static document.
            let text = c["text"].as_str().unwrap();
            assert!(
                !text.contains("<<<") && !text.contains("UNTRUSTED_CONTENT"),
                "{era}"
            );
        }
        for uri in ["onion://SECRET-URI-9", "onion://reasons/x", ""] {
            let read = s.request("resources/read", json!({ "uri": uri }));
            assert_eq!(read["error"]["code"], missing, "{era} {uri:?}: {read}");
            assert_eq!(read["error"]["message"], "no such resource", "{era}");
            assert!(!read.to_string().contains("SECRET-URI"), "{era}: {read}");
        }
        // The list did not change.
        assert_eq!(
            s.request("resources/list", json!({}))["result"]["resources"],
            common::static_resources(),
            "{era}"
        );
        s.finish();
    }
}

// ------------------------------------------------------------------------------ G5

/// The `_meta` of a `2026-07-28` request.
fn modern_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": MODERN,
        "io.modelcontextprotocol/clientCapabilities": {}
    })
}

/// Sends one request with exactly these params (plus the `_meta` of the era) and returns the
/// answer. `id` must not clash with the ids the harness uses.
fn send_params(s: &mut Mcp, era: &str, id: u64, method: &str, mut params: Value) -> Value {
    if era == MODERN
        && let Some(o) = params.as_object_mut()
    {
        o.insert("_meta".into(), modern_meta());
    }
    s.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
    s.wait_call(id)
}

/// JSON-RPC and MCP: a request for a method the server has, with params of the wrong shape, is
/// invalid params with a fixed message. A method the server does not have is method not found,
/// and the method name is never repeated (it has no length limit).
#[test]
fn a_malformed_request_of_a_known_method_is_invalid_params_with_a_fixed_message() {
    let secret = "SECRET-SHAPE-9";
    let cases: [(&str, Value, &str); 8] = [
        (
            "tools/call",
            json!({}),
            "a tool call takes a name and an arguments object",
        ),
        (
            "tools/call",
            json!({ "name": { "x": secret } }),
            "a tool call takes a name and an arguments object",
        ),
        (
            "tools/call",
            json!({ "name": "onion_status", "arguments": secret }),
            "a tool call takes a name and an arguments object",
        ),
        (
            "tools/call",
            json!({ "name": "onion_status", "inputResponses": secret }),
            "a tool call takes a name and an arguments object",
        ),
        ("resources/read", json!({}), "a read takes a uri"),
        (
            "resources/read",
            json!({ "uri": [secret] }),
            "a read takes a uri",
        ),
        (
            "prompts/get",
            json!({ "name": [secret] }),
            "a prompt takes a name and no arguments",
        ),
        (
            "prompts/get",
            json!({ "arguments": secret }),
            "a prompt takes a name and no arguments",
        ),
    ];
    for era in [LEGACY, MODERN] {
        let (mut s, _d) = start("g5", era);
        for (i, (method, params, message)) in cases.iter().enumerate() {
            let resp = send_params(&mut s, era, 9000 + i as u64, method, params.clone());
            assert_eq!(
                resp["error"]["code"], -32602,
                "{era} {method} {params}: {resp}"
            );
            assert_eq!(resp["error"]["message"], *message, "{era} {method}");
            assert!(!resp.to_string().contains(secret), "{era}: {resp}");
        }
        // An unknown method: method not found, and a long name is not echoed.
        let long = format!("x/{}{secret}", "a".repeat(100_000));
        for (i, method) in ["foo/bar", "completion/complete", long.as_str()]
            .iter()
            .enumerate()
        {
            let resp = send_params(&mut s, era, 9100 + i as u64, method, json!({}));
            assert_eq!(resp["error"]["code"], -32601, "{era}: {resp}");
            assert_eq!(resp["error"]["message"], "method not found", "{era}");
            assert!(
                resp.to_string().len() < 200,
                "{era}: {} bytes",
                resp.to_string().len()
            );
        }
        // The server still works.
        assert_eq!(
            s.call("onion_status", json!({}))["result"]["isError"],
            false
        );
        s.finish();
    }
}

/// `null` in an optional member of `tools/call` is read as left out. Some clients send it.
#[test]
fn a_null_optional_member_of_a_tool_call_is_read_as_left_out() {
    for era in [LEGACY, MODERN] {
        let (mut s, _d) = start("g5-null", era);
        for (i, member) in ["arguments", "inputResponses", "requestState"]
            .iter()
            .enumerate()
        {
            let params = json!({ "name": "onion_status", *member: null });
            let resp = send_params(&mut s, era, 9200 + i as u64, "tools/call", params);
            assert_eq!(resp["result"]["isError"], false, "{era} {member}: {resp}");
        }
        s.finish();
    }
}

// ------------------------------------------------------------------------------ G6

/// Runs `audit-verify` over the audit lines of `stderr`. Returns the exit code and its output.
fn audit_verify(stderr: &str) -> (i32, String) {
    let lines: String = stderr
        .lines()
        .filter(|l| l.starts_with("{\"seq\":"))
        .map(|l| format!("{l}\n"))
        .collect();
    let mut child = Command::new(common::BIN)
        .arg("audit-verify")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(lines.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// MCP stdio shutdown: a client that closes stdin ends the session. A session that held only
/// `server/discover`, a `ping` or lines that did not parse ends the same way as any other: exit
/// 0, one `session_end` line, and a trail that `audit-verify` calls intact and ended.
#[test]
fn a_session_with_no_call_ends_clean_with_a_session_end() {
    let bad_version = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list",
        "params": { "_meta": {
            "io.modelcontextprotocol/protocolVersion": "1900-01-01",
            "io.modelcontextprotocol/clientCapabilities": {}
        } }
    })
    .to_string();
    let cases: [(&str, Vec<String>); 5] = [
        ("discover", vec![]),
        ("ping", vec![]),
        (
            "malformed",
            vec!["{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":".to_owned()],
        ),
        ("bad_version", vec![bad_version]),
        ("nothing", vec![]),
    ];
    for (name, raw) in cases {
        let (mut s, _d) = start(&format!("g6-{name}"), MODERN);
        match name {
            "discover" => {
                let r = s.request("server/discover", json!({}));
                assert_eq!(r["result"]["resultType"], "complete", "{r}");
            }
            "ping" => {
                let _ = s.request("ping", json!({}));
            }
            _ => {}
        }
        for line in &raw {
            s.send_raw(line);
        }
        let done = s.finish();
        assert_eq!(done.code, Some(0), "{name}: {}", done.stderr);
        assert_eq!(
            done.stderr.matches("\"kind\":\"session_end\"").count(),
            1,
            "{name}: {}",
            done.stderr
        );
        assert!(
            !done.stderr.contains("connection closed"),
            "{name}: {}",
            done.stderr
        );
        let (code, out) = audit_verify(&done.stderr);
        assert_eq!(code, 0, "{name}: {out}");
    }
}

// ------------------------------------------------------------------------------ G2, N1

/// MCP `instructions` and `serverInfo`: both eras carry the same pinned text and the same name
/// block. `initialize` answers for the eras up to `2025-11-25` and `server/discover` for
/// `2026-07-28`.
#[test]
fn both_eras_carry_the_pinned_instructions_and_the_full_server_info() {
    use onion_researcher_mcp::instructions::{DESCRIPTION, MAX_BYTES, TEXT, TITLE};
    let (s, _d) = start("g2-legacy", LEGACY);
    let r = &s.init["result"];
    assert_eq!(r["instructions"], TEXT);
    assert_eq!(r["serverInfo"]["title"], TITLE);
    assert_eq!(r["serverInfo"]["description"], DESCRIPTION);
    assert_eq!(r["serverInfo"]["name"], "onion-researcher-mcp");
    s.finish();

    let (mut s, _d) = start("g2-modern", MODERN);
    let r = s.request("server/discover", json!({}));
    let r = &r["result"];
    assert_eq!(r["instructions"], TEXT);
    let info = &r["_meta"]["io.modelcontextprotocol/serverInfo"];
    assert_eq!(info["title"], TITLE);
    assert_eq!(info["description"], DESCRIPTION);
    assert_eq!(info["name"], "onion-researcher-mcp");
    assert!(TEXT.len() <= MAX_BYTES);
    s.finish();
}

/// Every tool has a short title, and the titles are fixed text.
#[test]
fn every_tool_has_a_title() {
    let (mut s, _d) = start("n1", MODERN);
    let want = [
        ("onion_status", "Server status"),
        ("onion_fetch", "Fetch one onion page"),
        ("onion_verify", "Verify an onion address"),
        ("onion_search", "Search for onion sites"),
        ("onion_hunt", "Run an exposure hunt"),
        ("onion_report", "Build a report"),
        ("onion_monitor_findings", "Read monitor findings"),
    ];
    let tools = s.tools();
    assert_eq!(tools.len(), want.len());
    for (t, (name, title)) in tools.iter().zip(want) {
        assert_eq!(t["name"], name);
        assert_eq!(t["title"], title, "{name}");
    }
    s.finish();
}

// ------------------------------------------------------------------------------ N2, N4, N9

/// The tool, prompt and resource lists are the same for everyone and change only with a new
/// build, so a client of `2026-07-28` may keep them for five minutes and share them. A client
/// of an older era gets no cache fields. `server/discover` stays at 0 and private.
#[test]
fn the_static_lists_carry_public_cache_hints_in_the_modern_era_only() {
    let (mut s, _d) = start("n2-modern", MODERN);
    for method in [
        "tools/list",
        "prompts/list",
        "resources/list",
        "resources/templates/list",
    ] {
        let r = s.request(method, json!({}));
        assert_eq!(r["result"]["ttlMs"], 300_000, "{method}");
        assert_eq!(r["result"]["cacheScope"], "public", "{method}");
        assert_eq!(r["result"]["resultType"], "complete", "{method}");
    }
    let r = s.request("server/discover", json!({}));
    assert_eq!(r["result"]["ttlMs"], 0);
    assert_eq!(r["result"]["cacheScope"], "private");
    s.finish();

    let (mut s, _d) = start("n2-legacy", LEGACY);
    for method in ["tools/list", "prompts/list", "resources/list"] {
        let r = s.request(method, json!({}));
        assert!(r["result"].get("ttlMs").is_none(), "{method}: {r}");
        assert!(r["result"].get("cacheScope").is_none(), "{method}: {r}");
    }
    s.finish();
}

/// No list has a second page. Any cursor, even an empty one, is -32602 with fixed text that
/// does not echo it.
#[test]
fn a_cursor_on_a_list_is_invalid_params_in_both_eras() {
    for (tag, protocol) in [("n4-modern", MODERN), ("n4-legacy", LEGACY)] {
        let (mut s, _d) = start(tag, protocol);
        for method in ["tools/list", "prompts/list", "resources/list"] {
            for cursor in ["", "abc", "AKIAEXAMPLEMARKER"] {
                let r = s.request(method, json!({ "cursor": cursor }));
                assert_eq!(r["error"]["code"], -32602, "{tag} {method} {r}");
                assert_eq!(r["error"]["message"], "unknown cursor", "{tag} {method}");
                assert!(!r.to_string().contains("AKIAEXAMPLEMARKER"), "{r}");
            }
            let r = s.request(method, json!({}));
            assert!(
                r["error"].is_null(),
                "{tag} {method}: no cursor still works"
            );
        }
        s.finish();
    }
}

/// An unknown resource is -32002 for clients of the 2025 eras and -32602 for `2026-07-28`
/// (the spec moved the code). The URI is not echoed.
#[test]
fn an_unknown_resource_has_the_code_of_the_era_and_does_not_echo_the_uri() {
    for (tag, protocol, code) in [("n9-modern", MODERN, -32602), ("n9-legacy", LEGACY, -32002)] {
        let (mut s, _d) = start(tag, protocol);
        let r = s.request(
            "resources/read",
            json!({"uri": "onion://evidence/AKIAEXAMPLEMARKER"}),
        );
        assert_eq!(r["error"]["code"], code, "{tag}: {r}");
        assert!(!r.to_string().contains("AKIAEXAMPLEMARKER"), "{r}");
        s.finish();
    }
}

// ------------------------------------------------------------------------------ matrix rows
// These rows already conformed. They stay here so a change that breaks one fails a test.

/// 2026-07-28, `server/discover`: the versions the server speaks, a complete result, and the
/// capabilities that match what it has (tools, prompts and resources, nothing that it lacks).
#[test]
fn discover_names_the_supported_versions_and_only_the_capabilities_it_has() {
    let (mut s, _d) = start("m-discover", MODERN);
    let r = s.request("server/discover", json!({}));
    let r = &r["result"];
    assert_eq!(r["resultType"], "complete");
    let versions: Vec<&str> = r["supportedVersions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        versions.contains(&MODERN) && versions.contains(&LEGACY),
        "{versions:?}"
    );
    let caps = r["capabilities"].as_object().unwrap();
    let mut names: Vec<&str> = caps.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["prompts", "resources", "tools"]);
    // Nothing is subscribable and no list changes: no listChanged, no subscribe.
    assert_eq!(r["capabilities"]["tools"], json!({}));
    assert_eq!(r["capabilities"]["resources"], json!({}));
    s.finish();
}

/// 2026-07-28, versioning: a version the server does not speak is -32022 with the list it does.
/// A request with no `_meta` is -32602 and says which fields are missing. Neither starts work.
#[test]
fn an_unsupported_version_is_32022_and_a_missing_meta_is_32602() {
    let (mut s, _d) = start("m-version", MODERN);
    s.send(&json!({
        "jsonrpc": "2.0", "id": 9300, "method": "tools/list",
        "params": { "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2099-01-01",
            "io.modelcontextprotocol/clientCapabilities": {}
        } }
    }));
    let r = s.wait_call(9300);
    assert_eq!(r["error"]["code"], -32022, "{r}");
    let supported = r["error"]["data"]["supported"].as_array().unwrap();
    assert!(supported.contains(&json!(MODERN)), "{r}");

    for (id, method, params) in [
        (9301, "tools/list", json!({})),
        (
            9302,
            "tools/call",
            json!({ "name": "onion_status", "arguments": {} }),
        ),
    ] {
        s.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        let r = s.wait_call(id);
        assert_eq!(r["error"]["code"], -32602, "{method}: {r}");
        assert!(
            r["error"]["message"]
                .as_str()
                .unwrap()
                .contains("io.modelcontextprotocol/protocolVersion"),
            "{r}"
        );
    }
    // None of the three started a call: no audit line names a tool.
    let fin = s.finish();
    assert!(!fin.stderr.contains("onion_status"), "{}", fin.stderr);
    assert_eq!(fin.code, Some(0));
}

/// 2026-07-28 results carry `resultType: complete`. A client of an older era never sees the field.
#[test]
fn result_type_is_complete_in_the_modern_era_and_absent_in_the_legacy_one() {
    for (era, want) in [(MODERN, Some("complete")), (LEGACY, None)] {
        let (mut s, _d) = start("m-result-type", era);
        let listed = s.request("prompts/list", json!({}));
        let prompt = listed["result"]["prompts"][0]["name"]
            .as_str()
            .unwrap()
            .to_owned();
        for (method, params) in [
            ("tools/list", json!({})),
            ("prompts/list", json!({})),
            ("resources/list", json!({})),
            (
                "tools/call",
                json!({ "name": "onion_status", "arguments": {} }),
            ),
            ("prompts/get", json!({ "name": prompt })),
        ] {
            let r = s.request(method, params);
            assert!(r["error"].is_null(), "{era} {method}: {r}");
            assert_eq!(r["result"]["resultType"].as_str(), want, "{era} {method}");
        }
        s.finish();
    }
}

/// Every tool says it only reads (it never writes to the world, and it is not idempotent
/// because each call writes an audit line). Only the tools that can reach the network have an
/// open world.
#[test]
fn the_tool_annotations_on_the_wire_match_what_each_tool_does() {
    let open = ["onion_fetch", "onion_verify", "onion_search", "onion_hunt"];
    for era in [LEGACY, MODERN] {
        let (mut s, _d) = start("m-annotations", era);
        for t in s.tools() {
            let name = t["name"].as_str().unwrap();
            let a = &t["annotations"];
            assert_eq!(a["readOnlyHint"], true, "{era} {name}");
            assert_eq!(a["destructiveHint"], false, "{era} {name}");
            assert_eq!(a["idempotentHint"], false, "{era} {name}");
            assert_eq!(a["openWorldHint"], open.contains(&name), "{era} {name}");
        }
        s.finish();
    }
}

/// Each `examples` entry of an input schema is valid against that schema, and the real handler
/// takes it: the answer is a typed refusal or a result, never `invalid_arguments`. A hand-made bad
/// example is rejected by the same checker, so the test can fail.
#[test]
fn every_input_example_is_valid_and_the_handler_takes_it() {
    for era in [LEGACY, MODERN] {
        let (mut s, _d) = start("m-examples", era);
        let mut seen = Vec::new();
        for t in s.tools() {
            let name = t["name"].as_str().unwrap().to_owned();
            let schema = &t["inputSchema"];
            let examples = schema["examples"].as_array().cloned().unwrap_or_default();
            for ex in examples {
                if let Some(m) = violation("", &ex, schema) {
                    panic!("{era} {name}: example {ex} breaks its own schema: {m}");
                }
                let r = s.call(&name, ex.clone());
                assert!(r["error"].is_null(), "{era} {name}: {r}");
                let text = r["result"]["content"][0]["text"].as_str().unwrap_or("");
                assert!(
                    !text.contains("invalid_arguments"),
                    "{era} {name}: the handler refused its own example {ex}: {r}"
                );
                seen.push(name.clone());
            }
            // Known-false: an unknown key breaks every schema that has examples.
            if !seen.is_empty() && seen.last() == Some(&name) {
                let mut bad = schema["examples"][0].clone();
                bad["not_a_field"] = json!(1);
                assert!(violation("", &bad, schema).is_some(), "{name}");
            }
        }
        assert_eq!(
            seen,
            ["onion_fetch", "onion_verify", "onion_search", "onion_hunt"],
            "{era}"
        );
        s.finish();
    }
}

/// The checker must reject what it is meant to reject, or the schema test proves nothing.
#[test]
fn the_schema_checker_rejects_known_false_values() {
    let schema = json!({
        "type": "object", "required": ["a"], "additionalProperties": false,
        "properties": {
            "a": { "type": "string", "enum": ["x", "y"] },
            "n": { "type": "integer", "minimum": 0, "maximum": 3 },
            "l": { "type": "array", "maxItems": 1, "items": { "type": "boolean" } },
            "o": { "oneOf": [{ "type": "string" }, { "type": "null" }] },
            "r": { "type": "string", "pattern": "^[a-z0-9_]{1,8}$" }
        }
    });
    assert_eq!(
        violation(
            "",
            &json!({ "a": "x", "n": 3, "l": [true], "o": null, "r": "base64_run" }),
            &schema
        )
        .as_deref(),
        Some("/r: \"base64_run\" does not match ^[a-z0-9_]{1,8}$"),
        "ten characters are over the pattern"
    );
    assert_eq!(
        violation(
            "",
            &json!({ "a": "x", "n": 3, "l": [true], "o": null, "r": "base64_r" }),
            &schema
        ),
        None
    );
    for bad in [
        json!({}),
        json!({ "a": "z" }),
        json!({ "a": 1 }),
        json!({ "a": "x", "extra": 1 }),
        json!({ "a": "x", "n": -1 }),
        json!({ "a": "x", "n": 4 }),
        json!({ "a": "x", "n": 1.5 }),
        json!({ "a": "x", "l": [true, false] }),
        json!({ "a": "x", "l": ["no"] }),
        json!({ "a": "x", "o": 5 }),
        json!({ "a": "x", "r": "Upper" }),
        json!({ "a": "x", "r": "" }),
        json!("text"),
    ] {
        assert!(violation("", &bad, &schema).is_some(), "{bad}");
    }
}

/// A local `$ref` is followed, and a ref that does not resolve, or points outside `$defs`, fails.
#[test]
fn the_schema_checker_follows_a_local_ref_and_rejects_a_bad_one() {
    let schema = json!({
        "type": "object", "additionalProperties": false,
        "$defs": { "seen": { "type": "object", "required": ["n"], "additionalProperties": false,
            "properties": { "n": { "type": "integer", "minimum": 0 }, "s": { "type": "string", "maxLength": 2 } } } },
        "properties": {
            "first": { "$ref": "#/$defs/seen" },
            "second": { "oneOf": [{ "$ref": "#/$defs/seen" }, { "type": "null" }] }
        }
    });
    assert_eq!(
        violation("", &json!({ "first": { "n": 1 }, "second": null }), &schema),
        None
    );
    for bad in [
        json!({ "first": {} }),
        json!({ "first": { "n": -1 } }),
        json!({ "first": { "n": 1, "x": 1 } }),
        json!({ "first": { "n": 1, "s": "abc" } }),
        json!({ "first": 1 }),
        json!({ "second": { "n": "no" } }),
    ] {
        assert!(violation("", &bad, &schema).is_some(), "{bad}");
    }
    for r in [
        "#/$defs/missing",
        "#/properties/first",
        "https://example.com/x.json",
        "#",
    ] {
        let broken = json!({ "type": "object", "properties": { "a": { "$ref": r } } });
        assert!(violation("", &json!({ "a": 1 }), &broken).is_some(), "{r}");
    }
}

/// 2026-07-28, tools: a result with `structuredContent` must fit the `outputSchema` of its tool.
/// Real calls (a fetch that works and one that is refused, a status, a verify, a report, a
/// search and a monitor read) are checked against the schema from `tools/list`, in both eras.
#[test]
fn structured_content_fits_the_output_schema_of_its_tool() {
    for era in [LEGACY, MODERN] {
        let fake = Fake::start(common::html(
            "<html><title>Page</title><body>Plain.</body></html>",
        ));
        let dir = TempDir::with_policy(&format!("conf-schema-{era}"), &policy(&[A], ""));
        let mut s = Mcp::start_as(&dir.0, Some(fake.addr), &[], client(era));
        let schemas: std::collections::HashMap<String, Value> = s
            .tools()
            .into_iter()
            .map(|t| {
                (
                    t["name"].as_str().unwrap().to_owned(),
                    t["outputSchema"].clone(),
                )
            })
            .collect();
        let other = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
        let calls = [
            ("onion_status", json!({})),
            ("onion_fetch", json!({ "url": format!("http://{A}/") })),
            (
                "onion_fetch",
                json!({ "url": format!("http://{A}/"), "extract": true, "output": "sealed" }),
            ),
            (
                "onion_fetch",
                json!({ "url": format!("http://{A}/"), "evidence": true, "second_fetch": true }),
            ),
            ("onion_fetch", json!({ "url": format!("http://{other}/") })),
            ("onion_verify", json!({ "address": A })),
            ("onion_verify", json!({ "address": "not-an-address.onion" })),
            (
                "onion_report",
                json!({ "source": "session", "format": "json" }),
            ),
            ("onion_search", json!({ "query": "example" })),
            ("onion_monitor_findings", json!({})),
        ];
        let mut checked = 0;
        for (tool, args) in calls {
            let r = s.call(tool, args.clone());
            let result = &r["result"];
            assert!(r["error"].is_null(), "{era} {tool}: {r}");
            let Some(structured) = result.get("structuredContent") else {
                // A result with no structured part must be an error result, never a silent gap.
                assert_eq!(result["isError"], true, "{era} {tool} {args}: {r}");
                continue;
            };
            if let Some(m) = violation("", structured, &schemas[tool]) {
                panic!("{era} {tool} {args}: {m}\n{structured}");
            }
            // The text block holds the same JSON as the structured part.
            let text: Value =
                serde_json::from_str(result["content"][0]["text"].as_str().unwrap_or("null"))
                    .unwrap_or(Value::Null);
            assert_eq!(
                &text, structured,
                "{era} {tool}: text and structuredContent differ"
            );
            checked += 1;
        }
        assert!(
            checked >= 7,
            "{era}: only {checked} results had structuredContent"
        );
        s.finish();
    }
}

// ------------------------------------------------------------------------------ -32022 echo

/// The schema of `UnsupportedProtocolVersionError` (2026-07-28) has `data.supported` and
/// `data.requested`, both required, so the field stays. The server cuts the echo of what the
/// client sent to 32 characters of digits and dashes, so a huge or hostile version string
/// cannot make a huge or hostile error.
#[test]
fn an_unsupported_version_error_echoes_at_most_32_digits_and_dashes() {
    let huge = "9".repeat(100_000);
    let hostile = "2099-01-01\u{7}<script>AKIAEXAMPLEMARKER</script>-77";
    let cases: [(&str, &str, &str); 4] = [
        ("huge", &huge, &"9".repeat(32)),
        ("hostile", hostile, "2099-01-01-77"),
        ("plain", "1900-01-01", "1900-01-01"),
        ("only letters", "abc", ""),
    ];
    // A fresh session (the first request opens it), and a session that began with `initialize`.
    for opening in [MODERN, LEGACY] {
        let (mut s, _d) = start("m-echo", opening);
        for (i, (name, sent, want)) in cases.iter().enumerate() {
            let id = 9400 + i as u64;
            s.send(&json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/list",
                "params": { "_meta": {
                    "io.modelcontextprotocol/protocolVersion": sent,
                    "io.modelcontextprotocol/clientCapabilities": {}
                } }
            }));
            let r = s.wait_call(id);
            assert_eq!(
                r["error"]["code"],
                -32022,
                "{opening} {name}: {}",
                r.to_string().len()
            );
            assert_eq!(r["error"]["data"]["requested"], *want, "{opening} {name}");
            assert!(
                r["error"]["data"]["supported"].is_array(),
                "{opening} {name}"
            );
            assert!(
                r.to_string().len() < 400,
                "{opening} {name}: {} bytes",
                r.to_string().len()
            );
            assert!(
                !r.to_string().contains("AKIAEXAMPLEMARKER"),
                "{opening} {name}"
            );
        }
        s.finish();
    }
}

// ------------------------------------------------------------------------------ cursor types, -32601

/// `cursor` is a string in the schema (`PaginatedRequestParams`), so a number, a boolean, a list,
/// an object and `null` are as invalid as a string no list ever issued. Every list method.
#[test]
fn a_cursor_that_is_not_a_string_is_invalid_params_on_every_list() {
    let methods = [
        "tools/list",
        "prompts/list",
        "resources/list",
        "resources/templates/list",
    ];
    for era in [LEGACY, MODERN] {
        let (mut s, _d) = start("m-cursor-type", era);
        let mut id = 9500;
        for method in methods {
            for cursor in [
                json!(5),
                json!(true),
                json!(["x"]),
                json!({"a": 1}),
                json!(null),
            ] {
                id += 1;
                let r = send_params(&mut s, era, id, method, json!({ "cursor": cursor }));
                assert_eq!(r["error"]["code"], -32602, "{era} {method} {cursor}: {r}");
                assert_eq!(
                    r["error"]["message"], "unknown cursor",
                    "{era} {method} {cursor}"
                );
            }
            id += 1;
            let r = send_params(&mut s, era, id, method, json!({}));
            assert!(r["error"].is_null(), "{era} {method}: {r}");
        }
        s.finish();
    }
}

/// A method the server does not have, even one that `rmcp` knows by name, is -32601 with one
/// fixed message. The name never comes back and there is no data.
#[test]
fn every_undeclared_method_is_32601_with_one_fixed_message() {
    for era in [LEGACY, MODERN] {
        let (mut s, _d) = start("m-undeclared", era);
        let mut id = 9600;
        for method in [
            "resources/subscribe",
            "resources/unsubscribe",
            "logging/setLevel",
            "completion/complete",
            "tasks/get",
            "tasks/list",
            "x/AKIAEXAMPLEMARKER",
        ] {
            id += 1;
            let r = send_params(
                &mut s,
                era,
                id,
                method,
                json!({ "uri": "onion://AKIAEXAMPLEMARKER", "level": "info" }),
            );
            assert_eq!(r["error"]["code"], -32601, "{era} {method}: {r}");
            assert_eq!(r["error"]["message"], "method not found", "{era} {method}");
            assert!(r["error"].get("data").is_none(), "{era} {method}: {r}");
            assert!(
                !r.to_string().contains("AKIAEXAMPLEMARKER"),
                "{era} {method}"
            );
        }
        s.finish();
    }
}

// ------------------------------------------------------------------------------ resource_link by era

/// A `resource_link` content block exists from `2025-06-18`. A session of `2025-03-26` or
/// `2024-11-05` gets the URI in the JSON field of the evidence record only, and the content has
/// the text block alone.
#[test]
fn a_resource_link_goes_only_to_sessions_of_2025_06_18_and_newer() {
    let rows = [
        ("2024-11-05", false),
        ("2025-03-26", false),
        ("2025-06-18", true),
        (LEGACY, true),
        (MODERN, true),
    ];
    for (era, linked) in rows {
        let fake = Fake::start(common::html("<html><body>Plain page.</body></html>"));
        let extra = "[output]\nredaction = \"off\"\nallow_unredacted = true\n";
        let dir = TempDir::with_policy(&format!("conf-link-{era}"), &policy(&[A], extra));
        let mut s = Mcp::start_as(&dir.0, Some(fake.addr), &[], client(era));
        let raw = s.call(
            "onion_fetch",
            json!({ "url": format!("http://{A}/"), "evidence": true }),
        );
        let result = &raw["result"];
        let uri = result["structuredContent"]["results"][0]["evidence"]["resource"]["uri"]
            .as_str()
            .unwrap_or_else(|| panic!("{era}: no uri in the record: {raw}"))
            .to_owned();
        let blocks = result["content"].as_array().unwrap();
        let links: Vec<&Value> = blocks
            .iter()
            .filter(|b| b["type"] == "resource_link")
            .collect();
        if linked {
            assert_eq!(links.len(), 1, "{era}: {raw}");
            assert_eq!(links[0]["uri"], json!(uri), "{era}");
        } else {
            assert!(links.is_empty(), "{era}: {raw}");
            assert_eq!(blocks.len(), 1, "{era}: {raw}");
        }
        // The body still reads by the URI in the record.
        let read = s.request("resources/read", json!({ "uri": uri }));
        assert!(
            read["result"]["contents"][0]["blob"].is_string(),
            "{era}: {read}"
        );
        s.finish();
    }
}

/// The client closes stdin while a call is still running. The server cancels the call, and the
/// trail has the `cancelled` event before `session_end`.
#[test]
fn a_call_still_running_at_stdin_close_is_cancelled_before_session_end() {
    let (mut s, fake, _d) = stalled("g3-eof", MODERN);
    s.send_call("onion_fetch", json!({ "url": format!("http://{A}/") }));
    fake.wait_open(1, Duration::from_secs(10));
    let done = s.finish();
    assert_eq!(done.code, Some(0), "{}", done.stderr);
    let kinds: Vec<(String, String)> = done
        .stderr
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter(|v| v["tool"] == "onion_fetch" || v["kind"] == "session_end")
        .map(|v| {
            (
                v["kind"].as_str().unwrap_or("").to_owned(),
                v["reason"].as_str().unwrap_or("").to_owned(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            ("refusal".to_owned(), "cancelled".to_owned()),
            ("session_end".to_owned(), String::new())
        ],
        "{}",
        done.stderr
    );
}

// ------------------------------------------------------------------------------ edge: duplicates, line cap

/// A line with the same key twice must mean one thing to the guard and to `rmcp`. The guard
/// writes the line again from the value it judged, so both orders of a repeated `cursor` are
/// refused, and so is a repeated `method` that hides a list request.
#[test]
fn a_repeated_key_cannot_hide_a_cursor_from_the_list_handlers() {
    let meta = serde_json::to_string(&modern_meta()).unwrap();
    // (id, the line without its id and `jsonrpc`, the exact error code and message). The last
    // value of a key wins. A cursor of any kind is refused. A modern `ping` does not exist.
    let unknown_cursor = (-32602, "unknown cursor");
    let lines = [
        (
            9701,
            r#""method":"tools/list","params":{"cursor":5,"cursor":"a","_meta":META}"#,
            unknown_cursor,
        ),
        (
            9702,
            r#""method":"tools/list","params":{"cursor":"a","cursor":5,"_meta":META}"#,
            unknown_cursor,
        ),
        (
            9703,
            r#""method":"prompts/list","params":{"cursor":null,"cursor":"a","_meta":META}"#,
            unknown_cursor,
        ),
        (
            9704,
            r#""method":"ping","method":"tools/list","params":{"cursor":5,"_meta":META}"#,
            unknown_cursor,
        ),
        (
            9705,
            r#""method":"tools/list","method":"ping","params":{"cursor":5,"_meta":META}"#,
            (-32601, "method not found"),
        ),
        (
            9706,
            r#""method":"tools/list","params":{"cursor":5,"_meta":META,"cursor":6}"#,
            unknown_cursor,
        ),
    ];
    let (mut s, _d) = start("m-dup", MODERN);
    for (id, body, (code, message)) in lines {
        let body = body.replace("META", &meta);
        s.send_raw(&format!(r#"{{"jsonrpc":"2.0","id":{id},{body}}}"#));
        let r = s.wait_call(id);
        assert_eq!(r["error"]["code"], code, "{id}: {r}");
        assert_eq!(r["error"]["message"], message, "{id}");
        assert!(r["result"].is_null(), "{id}: a result came back");
    }
    s.finish();
}

/// The fixed error texts apply to errors only. A page that says `-32601` and `method not found`
/// comes back in the tool result as it is.
#[test]
fn page_text_that_looks_like_an_error_is_not_rewritten() {
    let page = "<html><body>Server said: error -32601 method not found: resources/subscribe, \
                and Unsupported protocol version.</body></html>";
    for era in [LEGACY, MODERN] {
        let fake = Fake::start(common::html(page));
        let dir = TempDir::with_policy(&format!("conf-s2-{era}"), &policy(&[A], ""));
        let mut s = Mcp::start_as(&dir.0, Some(fake.addr), &[], client(era));
        let raw = s.call("onion_fetch", json!({ "url": format!("http://{A}/") }));
        assert!(raw["error"].is_null(), "{era}: {raw}");
        let body =
            common::framed_field(&raw["result"]["structuredContent"]["results"][0]["content"]);
        assert_eq!(
            body,
            "Server said: error -32601 method not found: resources/subscribe, and Unsupported protocol version.",
            "{era}"
        );
        let text = raw["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.contains("-32601 method not found: resources/subscribe"),
            "{era}"
        );
        s.finish();
    }
}

/// A line over the limit (256 KiB) is dropped without being read into memory. The client gets
/// `-32600` with the fixed text `Invalid request` when the id shows in the start of the line,
/// and the session goes on: the next line is answered and the trail ends clean.
#[test]
fn a_line_over_the_limit_is_refused_and_the_session_goes_on() {
    for (what, size) in [("2 MiB", 2 * 1024 * 1024), ("20 MiB", 20 * 1024 * 1024)] {
        let (mut s, _d) = start("m-cap", MODERN);
        let meta = serde_json::to_string(&modern_meta()).unwrap();
        let pad = "1,".repeat(size / 2);
        s.send_raw(&format!(
            r#"{{"jsonrpc":"2.0","id":9801,"method":"tools/list","params":{{"x":[{pad}1],"_meta":{meta}}}}}"#
        ));
        let r = s.wait_call(9801);
        assert_eq!(r["error"]["code"], -32600, "{what}: {r}");
        assert_eq!(r["error"]["message"], "Invalid request", "{what}");
        assert!(r.to_string().len() < 200, "{what}");
        // The next line is read from its start.
        let r = s.request("tools/list", json!({}));
        assert!(r["result"]["tools"].is_array(), "{what}: {r}");
        let done = s.finish();
        assert_eq!(done.code, Some(0), "{what}");
        assert!(done.stderr.contains("\"kind\":\"session_end\""), "{what}");
    }
}

/// The limit counts the whole line, its line end included, as it was received: a line of exactly
/// the limit is read, and one byte more is dropped. A `\r\n` end counts two bytes.
#[test]
fn a_line_of_exactly_the_limit_is_read_and_one_byte_more_is_not() {
    use onion_researcher_mcp::edge::MAX_LINE_BYTES;
    // The documented limit. A change to it must change this test and the docs.
    assert_eq!(MAX_LINE_BYTES, 256 * 1024);
    let meta = serde_json::to_string(&modern_meta()).unwrap();
    let (mut s, _d) = start("m-edge", MODERN);
    let mut id = 9900;
    for (end, end_len) in [("", 1usize), ("\r", 2usize)] {
        for (size, ok) in [(MAX_LINE_BYTES, true), (MAX_LINE_BYTES + 1, false)] {
            id += 1;
            let head = format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/list","params":{{"_meta":{meta},"x":""#
            );
            let tail = r#""}}"#;
            let pad = size - end_len - head.len() - tail.len();
            // `send_raw` adds the `\n`.
            s.send_raw(&format!("{head}{}{tail}{end}", "a".repeat(pad)));
            let r = s.wait_call(id);
            if ok {
                assert!(r["result"]["tools"].is_array(), "{end:?} {size}: {r}");
            } else {
                assert_eq!(r["error"]["code"], -32600, "{end:?} {size}: {r}");
            }
        }
    }
    s.finish();
}

/// The pattern matcher of the harness is small, so it is checked against known-true and
/// known-false cases of every shape the manifest uses.
#[test]
fn the_pattern_matcher_accepts_and_rejects_what_it_should() {
    for (p, v, want) in [
        ("^[a-z_]{1,40}$", "base64_run", false),
        ("^[a-z0-9_]{1,40}$", "base64_run", true),
        ("^[a-z0-9_]{1,40}$", "", false),
        ("^[a-z0-9_]{1,40}$", &"a".repeat(41), false),
        ("^[a-z0-9_]{1,40}$", &"a".repeat(40), true),
        ("^[0-9a-f]{16}$", "0123456789abcdef", true),
        ("^[0-9a-f]{16}$", "0123456789abcdeg", false),
        (
            "^https?://[a-z2-7]{3}\\.onion:[0-9]{1,5}/$",
            "http://abc.onion:80/",
            true,
        ),
        (
            "^https?://[a-z2-7]{3}\\.onion:[0-9]{1,5}/$",
            "https://abc.onion:80/",
            true,
        ),
        (
            "^https?://[a-z2-7]{3}\\.onion:[0-9]{1,5}/$",
            "ftp://abc.onion:80/",
            false,
        ),
        (
            "^https?://[a-z2-7]{3}\\.onion:[0-9]{1,5}/$",
            "http://abc.onion:/",
            false,
        ),
        ("^[a-z0-9][a-z0-9_-]*$", "a-b_c", true),
        ("^[a-z0-9][a-z0-9_-]*$", "-a", false),
        ("^evidence_[a-z_]{1,40}$", "evidence_x", true),
        ("^evidence_[a-z_]{1,40}$", "evidence_", false),
    ] {
        assert_eq!(pattern_matches(p, v), want, "{p} {v}");
    }
}
