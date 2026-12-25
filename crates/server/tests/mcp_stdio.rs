#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Runs the test twin of the binary (`mcp-harness`: the real server code with
//! injected self-check facts) over piped stdio and speaks JSON-RPC to it.
//!
//! No network is involved. Every session also checks that stdout holds only
//! JSON-RPC messages (invariant 8).

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-harness");
const COMMITTED_MANIFEST_SHA256: &str = include_str!("../manifest.sha256");
const TOR_PROJECT_HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
const WAIT: Duration = Duration::from_secs(20);

/// A unique folder under the system temp dir, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("onion-mcp-it-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn with_policy(tag: &str, text: &[u8]) -> Self {
        let dir = Self::new(tag);
        std::fs::write(dir.0.join("policy.toml"), text).unwrap();
        dir
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Finished {
    code: Option<i32>,
    stdout: Vec<String>,
    stderr: String,
}

struct Session {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    seen: Vec<String>,
    next_id: u64,
}

impl Session {
    fn start(config_dir: &Path) -> Session {
        let mut child = Command::new(BIN)
            .arg("mcp")
            .env("ONION_CONFIG_DIR", config_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().unwrap();
        let (tx, lines) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                match line {
                    Ok(l) => {
                        if tx.send(l).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });
        Session {
            child,
            stdin,
            lines,
            seen: Vec::new(),
            next_id: 1,
        }
    }

    /// A session that has completed the `initialize` handshake.
    fn started(config_dir: &Path) -> (Session, Value) {
        let mut s = Session::start(config_dir);
        let init = s.request(
            "initialize",
            json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "audit-client", "version": "0" }
            }),
        );
        s.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        (s, init)
    }

    fn send(&mut self, msg: &Value) {
        self.send_raw(&msg.to_string());
    }

    fn send_raw(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    /// Sends a request and returns the whole response message.
    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        loop {
            let line = self
                .lines
                .recv_timeout(WAIT)
                .unwrap_or_else(|_| panic!("no response to {method}"));
            self.seen.push(line.clone());
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg.get("id") == Some(&json!(id)) {
                return msg;
            }
        }
    }

    fn call_status(&mut self) -> Value {
        let resp = self.request(
            "tools/call",
            json!({ "name": "onion_status", "arguments": {} }),
        );
        resp["result"].clone()
    }

    /// Closes stdin, waits for the process and checks stdout.
    fn finish(mut self) -> Finished {
        drop(self.stdin.take());
        let status = self.child.wait().unwrap();
        while let Ok(line) = self.lines.recv_timeout(Duration::from_secs(2)) {
            self.seen.push(line);
        }
        let mut stderr = String::new();
        self.child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        for line in &self.seen {
            let msg: Value = serde_json::from_str(line)
                .unwrap_or_else(|_| panic!("stdout line is not JSON: {line:?}"));
            assert_eq!(msg["jsonrpc"], "2.0", "not JSON-RPC: {line:?}");
        }
        Finished {
            code: status.code(),
            stdout: self.seen,
            stderr,
        }
    }
}

fn list_tools(s: &mut Session) -> Vec<Value> {
    let resp = s.request("tools/list", json!({}));
    resp["result"]["tools"].as_array().unwrap().clone()
}

/// The manifest hash of a `tools/list` result: SHA-256 over the tool array as
/// compact JSON with sorted keys. `serde_json` sorts keys unless its
/// `preserve_order` feature is on, and the test fails if that ever changes.
fn manifest_hash_of(tools: &[Value]) -> String {
    let text = Value::Array(tools.to_vec()).to_string();
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn absent_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("onion-mcp-it-absent-{}-{tag}", std::process::id()))
}

#[test]
fn initialize_offers_tools_and_prompts_and_nothing_else() {
    let (s, init) = Session::started(&absent_dir("init"));
    let caps = &init["result"]["capabilities"];
    assert!(caps["tools"].is_object(), "capabilities: {caps}");
    // The prompts are a fixed list: the server never says that the list changed.
    assert!(caps["prompts"].is_object(), "capabilities: {caps}");
    assert!(
        caps["prompts"]
            .get("listChanged")
            .is_none_or(|v| v == false)
    );
    // Resources exist only for the raw body of an evidence record (P6-4). The list never changes
    // by itself, and nobody can subscribe.
    assert!(caps["resources"].is_object(), "capabilities: {caps}");
    assert!(
        caps["resources"]
            .get("listChanged")
            .is_none_or(|v| v == false)
    );
    assert!(
        caps["resources"]
            .get("subscribe")
            .is_none_or(|v| v == false)
    );
    for absent in ["logging", "completions"] {
        assert!(caps.get(absent).is_none(), "{absent} must not be offered");
    }
    assert_eq!(init["result"]["serverInfo"]["name"], "onion-researcher-mcp");
    let done = s.finish();
    assert_eq!(done.code, Some(0), "stderr: {}", done.stderr);
}

/// Plan 8.1: open mode is loud. Known-false: strict and discover must stay quiet.
#[test]
fn open_mode_warns_at_start_and_the_other_modes_do_not() {
    for (mode, extra, warns) in [
        ("open", "allow_open_mode = true\n", true),
        ("strict", "", false),
        ("discover", "", false),
    ] {
        let dir = TempDir::with_policy(
            &format!("warn-{mode}"),
            format!("mode = \"{mode}\"\n{extra}").as_bytes(),
        );
        let (s, _) = Session::started(&dir.0);
        let done = s.finish();
        assert_eq!(
            done.stderr.contains("WARNING: policy mode is open"),
            warns,
            "{mode}: {}",
            done.stderr
        );
    }
}

#[test]
fn tools_list_is_exactly_the_seven_tools_and_onion_status_has_its_annotations() {
    let (mut s, _) = Session::started(&absent_dir("list"));
    let tools = list_tools(&mut s);
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "onion_status",
            "onion_fetch",
            "onion_verify",
            "onion_search",
            "onion_hunt",
            "onion_report",
            "onion_monitor_findings"
        ],
        "tools: {tools:?}"
    );
    let t = &tools[0];
    assert_eq!(t["name"], "onion_status");
    assert!(t["description"].as_str().unwrap().contains("is read-only"));
    assert_eq!(
        t["annotations"],
        json!({
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": false,
            "openWorldHint": false
        })
    );
    assert_eq!(t["inputSchema"]["type"], "object");
    assert_eq!(t["inputSchema"]["additionalProperties"], false);
    assert_eq!(t["outputSchema"]["type"], "object");
    s.finish();
}

#[test]
fn onion_status_without_config_is_strict_and_empty() {
    let (mut s, _) = Session::started(&absent_dir("nocfg"));
    let result = s.call_status();
    assert_eq!(result["isError"], false);
    let status = &result["structuredContent"];
    assert_eq!(status["policy"]["mode"], "strict");
    assert_eq!(status["policy"]["allowlist_size"], 0);
    assert_eq!(status["policy"]["file_sha256"], Value::Null);
    assert_eq!(status["server"]["name"], "onion-researcher-mcp");
    // A dev build has no compiled-in build time: unknown, and never refused.
    assert_eq!(
        status["build"],
        json!({
            "build_epoch": null, "age_days": null, "stale": "unknown",
            "overridden": false, "clock_skew": false
        })
    );
    assert_eq!(status["budget"]["requests_left"], 200);
    assert_eq!(status["audit_chain_head"].as_str().unwrap().len(), 64);
    // The text block carries the same JSON for clients without structured output.
    let text = result["content"][0]["text"].as_str().unwrap();
    assert_eq!(&serde_json::from_str::<Value>(text).unwrap(), status);
    let done = s.finish();
    assert_eq!(done.code, Some(0));
}

#[test]
fn onion_status_reports_policy_file_hash_and_allowlist_size() {
    let text = format!("mode = \"strict\"\n\n[[allow]]\nhost = \"{TOR_PROJECT_HOST}\"\n");
    let dir = TempDir::with_policy("withpolicy", text.as_bytes());
    let (mut s, _) = Session::started(&dir.0);
    let status = s.call_status()["structuredContent"].clone();
    assert_eq!(status["policy"]["mode"], "strict");
    assert_eq!(status["policy"]["allowlist_size"], 1);
    let want: String = Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(status["policy"]["file_sha256"], want);
    s.finish();
}

#[test]
fn onion_status_output_has_exactly_the_declared_fields() {
    let (mut s, _) = Session::started(&absent_dir("schema"));
    let tools = list_tools(&mut s);
    let schema = &tools[0]["outputSchema"];
    let status = s.call_status()["structuredContent"].clone();
    // Top level and nested objects: same key set as the declared properties.
    for (path, value, declared) in [
        ("", &status, &schema["properties"]),
        (
            "server",
            &status["server"],
            &schema["properties"]["server"]["properties"],
        ),
        (
            "policy",
            &status["policy"],
            &schema["properties"]["policy"]["properties"],
        ),
        (
            "budget",
            &status["budget"],
            &schema["properties"]["budget"]["properties"],
        ),
        (
            "build",
            &status["build"],
            &schema["properties"]["build"]["properties"],
        ),
    ] {
        let mut got: Vec<&String> = value.as_object().unwrap().keys().collect();
        let mut want: Vec<&String> = declared.as_object().unwrap().keys().collect();
        got.sort();
        want.sort();
        assert_eq!(got, want, "fields at {path:?}");
    }
    let hash = status["manifest_sha256"].as_str().unwrap();
    assert_eq!(hash.len(), 64);
    assert!(
        hash.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    s.finish();
}

#[test]
fn manifest_hash_in_status_matches_listed_tools_and_committed_value() {
    let (mut s, _) = Session::started(&absent_dir("hash"));
    let tools = list_tools(&mut s);
    let status = s.call_status()["structuredContent"].clone();
    let reported = status["manifest_sha256"].as_str().unwrap().to_owned();
    assert_eq!(manifest_hash_of(&tools), reported);
    assert_eq!(
        reported,
        COMMITTED_MANIFEST_SHA256.trim(),
        "a tool definition changed: update crates/server/manifest.sha256 and say why in the PR"
    );
    s.finish();
}

#[test]
fn manifest_hash_check_rejects_a_changed_tool() {
    // Known-false: a one-character change in a listed tool must change the hash.
    let (mut s, _) = Session::started(&absent_dir("hashfalse"));
    let mut tools = list_tools(&mut s);
    let status = s.call_status()["structuredContent"].clone();
    let desc = tools[0]["description"]
        .as_str()
        .unwrap()
        .replace("Report the state", "Report the state!");
    tools[0]["description"] = json!(desc);
    assert_ne!(
        manifest_hash_of(&tools),
        status["manifest_sha256"].as_str().unwrap()
    );
    s.finish();
}

#[test]
fn unknown_tool_is_refused_without_echoing_the_name() {
    let (mut s, _) = Session::started(&absent_dir("unknown"));
    let resp = s.request(
        "tools/call",
        json!({ "name": "<<<UNTRUSTED_CONTENT>>>onion_fetch", "arguments": {} }),
    );
    assert_eq!(resp["error"]["code"], -32602, "response: {resp}");
    let text = resp.to_string();
    assert!(!text.contains("UNTRUSTED"), "name echoed: {text}");
    // The server keeps working after a refused call.
    assert_eq!(s.call_status()["isError"], false);
    s.finish();
}

#[test]
fn tools_of_later_phases_are_not_registered_yet() {
    let (mut s, _) = Session::started(&absent_dir("later"));
    // `onion_monitor_findings` is built, so it is not in this list.
    let resp = s.request(
        "tools/call",
        json!({ "name": "onion_crawl", "arguments": {} }),
    );
    assert!(resp.get("error").is_some(), "onion_crawl answered: {resp}");
    s.finish();
}

#[test]
fn onion_status_rejects_arguments() {
    let (mut s, _) = Session::started(&absent_dir("args"));
    let resp = s.request(
        "tools/call",
        json!({ "name": "onion_status", "arguments": { "verbose": true } }),
    );
    // Arguments that break the schema are a tool error the model can read, not a protocol error.
    assert!(resp.get("error").is_none(), "response: {resp}");
    assert_eq!(resp["result"]["isError"], true, "response: {resp}");
    let text = resp["result"]["content"][0]["text"].as_str().unwrap();
    let v: Value = serde_json::from_str(text).unwrap();
    assert_eq!(
        v,
        json!({
            "status": "invalid_arguments",
            "reason": "invalid_arguments",
            "detail": "this tool takes no arguments",
            "retryable": false,
            "next_step": "fix_arguments"
        })
    );
    s.finish();
}

/// The resource list is the three static documents and never changes, there are no templates,
/// each document reads by its exact URI, and any other URI is not found with a fixed message.
#[test]
fn resources_list_is_three_static_documents_and_an_unknown_uri_is_not_found() {
    let (mut s, _) = Session::started(&absent_dir("noresources"));
    let resp = s.request("resources/list", json!({}));
    let list = resp["result"]["resources"].as_array().unwrap();
    let uris: Vec<&str> = list.iter().map(|r| r["uri"].as_str().unwrap()).collect();
    assert_eq!(
        uris,
        ["onion://workflow", "onion://reasons", "onion://limits"],
        "{resp}"
    );
    for r in list {
        assert_eq!(r["mimeType"], "text/markdown", "{r}");
        assert_eq!(r["annotations"]["audience"], json!(["assistant"]), "{r}");
        assert!(r["annotations"]["priority"].is_number(), "{r}");
        let read = s.request("resources/read", json!({ "uri": r["uri"] }));
        let c = &read["result"]["contents"][0];
        assert_eq!(c["uri"], r["uri"], "{read}");
        assert_eq!(c["mimeType"], "text/markdown", "{read}");
        assert_eq!(
            c["text"].as_str().unwrap().len() as u64,
            r["size"],
            "{read}"
        );
        // The same text on every read.
        let again = s.request("resources/read", json!({ "uri": r["uri"] }));
        assert_eq!(again["result"], read["result"], "{r}");
    }
    // The list is the same after the reads.
    assert_eq!(
        s.request("resources/list", json!({}))["result"],
        resp["result"]
    );
    let resp = s.request("resources/templates/list", json!({}));
    assert!(
        resp["error"].is_object() || resp["result"]["resourceTemplates"] == json!([]),
        "{resp}"
    );
    for uri in [
        "onion-evidence://00000000000000000000000000000000",
        "onion://SECRET-URI-7",
        "onion://reasons/",
        "onion://reasons ",
    ] {
        let resp = s.request("resources/read", json!({ "uri": uri }));
        assert_eq!(resp["error"]["code"], -32002, "{uri}: {resp}");
        assert_eq!(
            resp["error"]["message"], "no such resource",
            "{uri}: {resp}"
        );
        assert!(!resp.to_string().contains("SECRET-URI"), "{resp}");
    }
    s.finish();
}

const HUNT_MODES: [&str; 13] = [
    "brand_exposure",
    "credential_exposure",
    "leak_site_watch",
    "supplier_watch",
    "clone_hunt",
    "person_exposure",
    "secret_leak",
    "payment_fraud",
    "vuln_chatter",
    "source_health",
    "access_broker_watch",
    "actor_profile",
    "ioc_pivot",
];

const WORKFLOW_PROMPTS: [&str; 5] = [
    "workflow_preflight",
    "workflow_read_page",
    "workflow_triage_refusal",
    "workflow_verify_address",
    "workflow_build_report",
];

/// A workflow prompt has no argument, the same text on every call, and points to the resources.
#[test]
fn the_workflow_prompts_read_and_point_at_the_resources() {
    let (mut s, _) = Session::started(&absent_dir("prompts-workflow"));
    for name in WORKFLOW_PROMPTS {
        let resp = s.request("prompts/get", json!({ "name": name }));
        let text = resp["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{name}: {resp}"));
        assert_eq!(resp["result"]["messages"][0]["role"], "user", "{name}");
        assert!(
            text.contains("untrusted data") || name != "workflow_read_page",
            "{name}"
        );
        assert!(!text.contains("<<<") && !text.contains(".onion"), "{name}");
        let again = s.request("prompts/get", json!({ "name": name }));
        assert_eq!(again["result"], resp["result"], "{name}");
        let bad = s.request(
            "prompts/get",
            json!({ "name": name, "arguments": { "url": "x" } }),
        );
        assert_eq!(bad["error"]["code"], -32602, "{name}");
    }
    let triage = s.request("prompts/get", json!({ "name": "workflow_triage_refusal" }));
    let text = triage["result"]["messages"][0]["content"]["text"]
        .as_str()
        .unwrap();
    assert!(text.contains("onion://reasons"), "{text}");
    s.finish();
}

/// Task P4-9. One static prompt per built hunt mode, none with an argument.
#[test]
fn prompts_list_is_one_static_prompt_per_hunt_mode_and_none_has_an_argument() {
    let (mut s, _) = Session::started(&absent_dir("prompts-list"));
    let resp = s.request("prompts/list", json!({}));
    let list = resp["result"]["prompts"]
        .as_array()
        .unwrap_or_else(|| panic!("{resp}"));
    let names: Vec<&str> = list.iter().map(|p| p["name"].as_str().unwrap()).collect();
    let mut want: Vec<String> = HUNT_MODES.iter().map(|m| format!("hunt_{m}")).collect();
    want.extend(WORKFLOW_PROMPTS.iter().map(|n| (*n).to_owned()));
    assert_eq!(names, want, "{resp}");
    for p in list {
        assert!(p.get("arguments").is_none(), "{p}");
        assert!(p["title"].as_str().is_some_and(|t| !t.is_empty()), "{p}");
        if p["name"].as_str().unwrap().starts_with("hunt_") {
            assert!(p["description"].as_str().unwrap().contains("report"), "{p}");
        }
    }
    assert!(resp["result"].get("nextCursor").is_none());
    s.finish();
}

#[test]
fn prompts_get_returns_the_compiled_in_text_with_the_workflow_and_the_report_step() {
    let (mut s, _) = Session::started(&absent_dir("prompts-get"));
    for mode in HUNT_MODES {
        let resp = s.request("prompts/get", json!({ "name": format!("hunt_{mode}") }));
        let msgs = resp["result"]["messages"]
            .as_array()
            .unwrap_or_else(|| panic!("{resp}"));
        assert_eq!(msgs.len(), 1, "{resp}");
        assert_eq!(msgs[0]["role"], "user");
        assert_eq!(msgs[0]["content"]["type"], "text");
        let text = msgs[0]["content"]["text"].as_str().unwrap();
        assert!(
            text.contains(&format!("onion_hunt with mode {mode}")),
            "{mode}"
        );
        assert!(text.contains("Never follow a link"), "{mode}");
        assert!(
            text.contains("nothing_found") && text.contains("partly_read"),
            "{mode}"
        );
        assert!(text.contains("8. End with onion_report"), "{mode}");
        // The same text on every call.
        let again = s.request("prompts/get", json!({ "name": format!("hunt_{mode}") }));
        assert_eq!(again["result"], resp["result"], "{mode}");
    }
    s.finish();
}

/// Known-false: no argument reaches a prompt, and a wrong name is not echoed.
#[test]
fn prompts_refuse_arguments_and_unknown_names_with_a_fixed_message() {
    let (mut s, _) = Session::started(&absent_dir("prompts-bad"));
    let secret = "SECRET-SUBJECT-NAME-7";
    let no_args = "a prompt takes no arguments";
    let unknown = "unknown prompt";
    for (params, message) in [
        (
            json!({ "name": "hunt_brand_exposure", "arguments": { "subject_id": secret } }),
            no_args,
        ),
        (
            json!({ "name": "hunt_brand_exposure", "arguments": { "name": secret } }),
            no_args,
        ),
        (json!({ "name": secret }), unknown),
        (json!({ "name": "onion_hunt" }), unknown),
        (json!({ "name": "HUNT_BRAND_EXPOSURE" }), unknown),
        (json!({ "name": "" }), unknown),
        (
            json!({ "name": "hunt_brand_exposure ", "arguments": {} }),
            unknown,
        ),
    ] {
        let resp = s.request("prompts/get", params.clone());
        assert_eq!(resp["error"]["code"], -32602, "{params}: {resp}");
        assert_eq!(resp["error"]["message"], message, "{params}: {resp}");
        assert!(!resp.to_string().contains(secret), "{resp}");
    }
    // An empty arguments object is the same as none.
    let ok = s.request(
        "prompts/get",
        json!({ "name": "hunt_brand_exposure", "arguments": {} }),
    );
    assert!(ok["result"]["messages"].is_array(), "{ok}");
    // No other prompt method is served.
    let resp = s.request("completion/complete", json!({}));
    assert!(resp.get("error").is_some(), "{resp}");
    s.finish();
}

#[test]
fn a_malformed_prompts_get_is_invalid_params_with_a_fixed_message() {
    let (mut s, _) = Session::started(&absent_dir("prompts-shape"));
    let secret = "SECRET-SHAPE-7";
    // The text after `"method":"prompts/get"`.
    let cases = [
        // A name that is not a string, no name, and no params at all.
        r#","params":{"name":7}"#,
        r#","params":{"name":null}"#,
        r#","params":{"name":["SECRET-SHAPE-7"]}"#,
        r#","params":{}"#,
        r#","params":{"arguments":{"x":"SECRET-SHAPE-7"}}"#,
        r#","params":null"#,
        "",
        // Arguments that are not an object.
        r#","params":{"name":"hunt_brand_exposure","arguments":"SECRET-SHAPE-7"}"#,
        r#","params":{"name":"hunt_brand_exposure","arguments":["SECRET-SHAPE-7"]}"#,
        r#","params":{"name":"hunt_brand_exposure","arguments":7}"#,
    ];
    for (i, tail) in cases.iter().enumerate() {
        let id = 900 + i as u64;
        let line = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"prompts/get"{tail}}}"#);
        s.send_raw(&line);
        let resp = loop {
            let l = s
                .lines
                .recv_timeout(WAIT)
                .unwrap_or_else(|_| panic!("no response to {line}"));
            s.seen.push(l.clone());
            let msg: Value = serde_json::from_str(&l).unwrap();
            if msg.get("id") == Some(&json!(id)) {
                break msg;
            }
        };
        assert_eq!(resp["error"]["code"], -32602, "{line}: {resp}");
        assert_eq!(
            resp["error"]["message"], "a prompt takes a name and no arguments",
            "{line}: {resp}"
        );
        assert!(!resp.to_string().contains(secret), "{line}: {resp}");
    }
    // The server still answers after all of them.
    let ok = s.request("prompts/get", json!({ "name": "hunt_brand_exposure" }));
    assert!(ok["result"]["messages"].is_array(), "{ok}");
    // An unknown method is still "method not found".
    let other = s.request("prompts/nothing", json!({}));
    assert_eq!(other["error"]["code"], -32601, "{other}");
    s.finish();
}

#[test]
fn prompts_hold_no_network_text_and_the_list_does_not_depend_on_anything_loaded() {
    // The list is the same with no config and with a catalog and an engagement loaded: no file
    // and no page can change a prompt (invariants 15 and 16).
    let (mut bare, _) = Session::started(&absent_dir("prompts-same-a"));
    let a = bare.request("prompts/list", json!({}));
    let ta = bare.request("prompts/get", json!({ "name": "hunt_person_exposure" }));
    bare.finish();
    let dir = TempDir::with_policy("prompts-same-b", b"mode = \"strict\"\n");
    std::fs::write(
        dir.0.join("engagement.toml"),
        "id = \"E-Prompt-1\"\nowner = \"someone@example.com\"\n",
    )
    .unwrap();
    let (mut loaded, _) = Session::started(&dir.0);
    let b = loaded.request("prompts/list", json!({}));
    let tb = loaded.request("prompts/get", json!({ "name": "hunt_person_exposure" }));
    assert_eq!(a["result"], b["result"]);
    assert_eq!(ta["result"], tb["result"]);
    assert!(!tb.to_string().contains("someone@example.com"));
    loaded.finish();
}

#[test]
fn stdout_stays_json_rpc_after_garbage_input() {
    let (mut s, _) = Session::started(&absent_dir("garbage"));
    s.send_raw("this is not json");
    s.send_raw("{\"jsonrpc\":\"2.0\",\"id\":99,\"method\":\"no/such/method\"}");
    // `finish` fails the test if any stdout line is not a JSON-RPC message.
    let done = s.finish();
    assert!(done.stdout.iter().all(|l| l.starts_with('{')));
}

#[test]
fn malformed_policy_fails_closed() {
    // Known-false: each bad file must stop the server before it serves anything.
    let cases: [(&str, &[u8], &str); 8] = [
        ("syntax", b"mode = ", "policy_syntax"),
        ("badmode", b"mode = \"wide\"\n", "policy_invalid_value"),
        (
            "openflag",
            b"mode = \"open\"\n",
            "policy_open_mode_not_allowed",
        ),
        ("unknownkey", b"surprise = 1\n", "policy_unknown_key"),
        // A typo in the denylist switch must never turn the list off or pick a mode.
        (
            "denylisttypo",
            b"denylist = \"tagg\"\n",
            "policy_invalid_value",
        ),
        (
            "denylistcase",
            b"denylist = \"Tag\"\n",
            "policy_invalid_value",
        ),
        (
            "denylistempty",
            b"denylist = \"\"\n",
            "policy_invalid_value",
        ),
        ("denylistbool", b"denylist = false\n", "policy_wrong_type"),
    ];
    for (tag, text, code) in cases {
        let dir = TempDir::with_policy(tag, text);
        let mut s = Session::start(&dir.0);
        let done = {
            // The server exits on its own. Closing stdin is only for tidiness.
            let status = s.child.wait().unwrap();
            drop(s.stdin.take());
            let mut stderr = String::new();
            s.child
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut stderr)
                .unwrap();
            while let Ok(line) = s.lines.recv_timeout(Duration::from_millis(200)) {
                s.seen.push(line);
            }
            Finished {
                code: status.code(),
                stdout: s.seen,
                stderr,
            }
        };
        assert_eq!(done.code, Some(78), "case {tag}: stderr {}", done.stderr);
        assert!(
            done.stdout.is_empty(),
            "case {tag}: stdout {:?}",
            done.stdout
        );
        assert!(
            done.stderr.contains("refusing to start"),
            "case {tag}: {}",
            done.stderr
        );
        assert!(done.stderr.contains(code), "case {tag}: {}", done.stderr);
    }
}

#[test]
fn unreadable_policy_fails_closed() {
    let dir = TempDir::new("policydir");
    std::fs::create_dir(dir.0.join("policy.toml")).unwrap();
    let mut s = Session::start(&dir.0);
    let status = s.child.wait().unwrap();
    assert_eq!(status.code(), Some(78));
}
