#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
// Each test file uses a different part of this module.
#![allow(dead_code)]
//! Shared harness for the stdio tests of the tools: the test twin of the
//! binary (`mcp-harness`, the real server code with injected self-check facts),
//! a fake SOCKS proxy in the same process, and a tripwire that counts every
//! TCP connection.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

use onion_researcher_core::denylist::host_hash_hex;
use onion_researcher_mcp::hex::sha256_hex;
use onion_researcher_testkit::{FakeSocks, Handshake, Script};
use serde_json::{Value, json};

/// The real binary. Outside a hardened container it refuses to run `mcp`.
pub const BIN: &str = env!("CARGO_BIN_EXE_onion-researcher-mcp");
/// The test twin of `BIN mcp`: the same server with injected self-check facts
/// (`harness/facts.rs`).
pub const HARNESS: &str = env!("CARGO_BIN_EXE_mcp-harness");
// Only a failure waits this long. The scale test loads 400000 catalog entries in a debug build
// while other test binaries run, which took more than 30 s on a shared CI runner.
const WAIT: Duration = Duration::from_secs(120);
static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

// A and B are pins of the Tor Project (tests/live/pinned_hosts.txt). C is a generated test address
// (scripts/gen-onion-address.py, listed in tests/test_onions.txt): no service runs at it.
pub const A: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
pub const B: &str = "kqkhhtu5jdsk7brqd3gfttdr7o2h76roecx6do4fzdlpz4xta23tupid.onion";
pub const C: &str = "sg4offkt4hqnlcbeqem7ludqdys6htwiqze2wvacn4luwxxxqslj6hid.onion";

/// A unique folder under the system temp dir, removed on drop.
pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("onion-tools-it-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    /// A config folder that holds this `policy.toml`.
    pub fn with_policy(tag: &str, text: &str) -> Self {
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

/// A state key for tests (64 hex characters), written as `state.key` into a config folder so the
/// opaque subject ids are the same in every run.
pub const TEST_STATE_KEY: &str = "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a";

/// Writes `state.key` into the config folder, so that the server gives the same subject ids on
/// every start.
pub fn write_state_key(dir: &Path) {
    std::fs::write(dir.join("state.key"), format!("{TEST_STATE_KEY}\n")).unwrap();
}

/// The opaque id that a server keyed by [`TEST_STATE_KEY`] gives the subject of this engagement
/// text whose label (`id` in the file, or `s1`...) is `label`.
pub fn subject_id(engagement_text: &str, label: &str) -> String {
    subject_id_keyed(TEST_STATE_KEY, engagement_text, label)
}

/// As [`subject_id`], for a server keyed by the state key `key_hex` (64 hex characters).
pub fn subject_id_keyed(key_hex: &str, engagement_text: &str, label: &str) -> String {
    use onion_researcher_core::engagement::{Engagement, SubjectKey};
    use onion_researcher_core::state::RootKey;
    let root = RootKey::from_hex(key_hex).unwrap();
    let key = SubjectKey::from_root(&root).unwrap();
    Engagement::parse(engagement_text.as_bytes(), &key)
        .unwrap()
        .subject(label)
        .unwrap()
        .id()
        .to_owned()
}

/// `secs` since the epoch as an `engagement.toml` time.
pub fn rfc3339(secs: u64) -> String {
    // Civil date from days since the epoch (proleptic Gregorian).
    let (days, rem) = (secs / 86_400, secs % 86_400);
    let z = i64::try_from(days).unwrap() + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// A denylist folder the server can read: the hash lines of `denied` hosts, then invented
/// filler up to `lines` lines (the server calls a list under 1000 entries untrusted), and a
/// meta file with this fetch time. Synthetic: no line is a real service.
pub fn denylist_dir(tag: &str, denied: &[&str], lines: usize, fetched_at: u64) -> TempDir {
    // Its own name, so a config folder with the same tag is a different folder.
    let dir = TempDir::new(&format!("denylist-{tag}"));
    let mut list = String::new();
    for h in denied {
        list.push_str(&host_hash_hex(h));
        list.push('\n');
    }
    for i in 0..lines.saturating_sub(denied.len()) {
        list.push_str(&host_hash_hex(&format!("filler{i}.example.onion")));
        list.push('\n');
    }
    std::fs::write(dir.0.join("denylist.txt"), &list).unwrap();
    let meta = format!(
        "fetched_at={fetched_at}\nsha256={}\n",
        sha256_hex(list.as_bytes())
    );
    std::fs::write(dir.0.join("denylist.meta"), meta).unwrap();
    dir
}

/// Seconds since the Unix epoch.
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// `policy.toml` text: these hosts on the allowlist, no gap between requests,
/// plus `extra` (top-level keys such as `mode`, and `[budget.session]` tables).
/// The default mode is `strict`.
pub fn policy(hosts: &[&str], extra: &str) -> String {
    let mut s = String::new();
    s.push_str(extra);
    s.push_str("\n[budget.host]\nmin_gap_ms = 0\n");
    for h in hosts {
        s.push_str(&format!("\n[[allow]]\nhost = \"{h}\"\n"));
    }
    s
}

/// A fake SOCKS5 proxy on its own thread, so the test thread can block on the child.
pub struct Fake {
    pub addr: SocketAddr,
    inner: Arc<FakeSocks>,
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Fake {
    pub fn start(script: Script) -> Fake {
        let (tx, rx) = mpsc::channel::<Arc<FakeSocks>>();
        let (stop, stop_rx) = mpsc::channel::<()>();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let fake = Arc::new(FakeSocks::start(script).await);
                tx.send(fake).unwrap();
                // The sender is dropped to stop: `Disconnected` ends the loop.
                while matches!(stop_rx.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
        });
        let inner = rx.recv_timeout(WAIT).unwrap();
        Fake {
            addr: inner.addr,
            inner,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    pub fn handshakes(&self) -> Vec<Handshake> {
        self.inner.handshakes()
    }

    /// Connections open to the proxy right now, from CONNECT to close.
    pub fn open_now(&self) -> usize {
        self.inner.open_now()
    }

    /// Waits until exactly `want` connections are open. Fails the test after `within`.
    pub fn wait_open(&self, want: usize, within: Duration) {
        let end = std::time::Instant::now() + within;
        while self.open_now() != want {
            assert!(
                std::time::Instant::now() < end,
                "{} connections open, wanted {want}",
                self.open_now()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Most connections open at once across all hosts.
    pub fn max_in_flight(&self) -> usize {
        self.inner.max_in_flight()
    }

    /// Most connections open at once to one host name.
    pub fn max_in_flight_for(&self, host: &str) -> usize {
        self.inner.max_in_flight_for(host)
    }

    /// Host names the proxy was asked to connect to, in order.
    pub fn hosts(&self) -> Vec<String> {
        self.handshakes()
            .iter()
            .map(|h| String::from_utf8_lossy(&h.host).into_owned())
            .collect()
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Stands in for "a dialer that fails the test if it is called". Counts every
/// TCP connection made to its address, whether or not SOCKS follows.
pub struct Tripwire {
    pub addr: SocketAddr,
    hits: Arc<AtomicUsize>,
}

impl Tripwire {
    pub fn new() -> Tripwire {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                if conn.is_ok() {
                    counter.fetch_add(1, Ordering::SeqCst);
                }
            }
        });
        Tripwire { addr, hits }
    }

    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    pub fn assert_never_dialed(&self, what: &str) {
        // A connection that was made is counted within a few milliseconds.
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(self.hits(), 0, "{what}: the proxy was dialed");
    }
}

/// An address on loopback where nothing listens.
pub fn closed_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap()
}

/// What the server printed and how it ended.
pub struct Finished {
    pub code: Option<i32>,
    pub stderr: String,
    /// Every line the server wrote to stdout, in order.
    pub stdout: Vec<String>,
}

/// What a scripted client says to an approval question.
pub enum Answer {
    /// Action `accept`, with this form content.
    Accept(Value),
    Decline,
    Cancel,
    /// This exact JSON as the result of the request, whatever its shape.
    Raw(Value),
    /// A JSON-RPC error instead of a result.
    Error,
    /// No answer at all.
    Silent,
}

pub type Answerer = Box<dyn FnMut(&Value) -> Answer + Send>;

/// The client the test twin talks to. The default declares no elicitation and speaks
/// `2025-11-25`.
pub struct Client {
    /// The protocol version. `2026-07-28` or later has no `initialize` and carries its
    /// capabilities in the `_meta` of every request.
    pub protocol: &'static str,
    /// Declares form elicitation (unless `capabilities` is set) and answers each question.
    pub answer: Option<Answerer>,
    /// Replaces the capabilities object the client declares.
    pub capabilities: Option<Value>,
}

impl Client {
    pub fn plain() -> Client {
        Client {
            protocol: "2025-11-25",
            answer: None,
            capabilities: None,
        }
    }

    /// A client of the era before `2026-07-28` that declares elicitation and answers with `f`.
    pub fn elicits(f: impl FnMut(&Value) -> Answer + Send + 'static) -> Client {
        Client {
            protocol: "2025-11-25",
            answer: Some(Box::new(f)),
            capabilities: None,
        }
    }

    /// The same, speaking `2026-07-28`: the question comes back as `input_required`.
    pub fn elicits_mrtr(f: impl FnMut(&Value) -> Answer + Send + 'static) -> Client {
        Client {
            protocol: "2026-07-28",
            ..Client::elicits(f)
        }
    }

    fn capabilities(&self) -> Value {
        match (&self.capabilities, &self.answer) {
            (Some(c), _) => c.clone(),
            (None, Some(_)) => json!({ "elicitation": { "form": {} } }),
            (None, None) => json!({}),
        }
    }

    fn mrtr(&self) -> bool {
        self.protocol >= "2026-07-28"
    }
}

/// The form content of an approval: `decision` and `remember`.
pub fn approve(remember: bool) -> Answer {
    Answer::Accept(json!({ "decision": "approve", "remember": remember }))
}

pub struct Mcp {
    /// The default denylist folder, removed when the server handle is dropped.
    _denylist: Option<TempDir>,
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<String>,
    seen: Vec<String>,
    next_id: u64,
    client: Client,
    /// The `params` of every question the server asked, in order.
    pub prompts: Vec<Value>,
    /// The `_meta` added to every request (`2026-07-28`), or `Null`.
    meta: Value,
    /// Answers read while a test pumped, by request id (`send_call`, `pump`, `wait_call`).
    done: std::collections::HashMap<u64, Value>,
    /// The tool of each `tools/call` that was sent, by request id.
    called: std::collections::HashMap<u64, String>,
    /// The whole answer to `initialize`, or `Null` for a client of `2026-07-28`.
    pub init: Value,
    /// The reader of [`Mcp::drain_stderr`].
    stderr: Option<std::thread::JoinHandle<String>>,
}

impl Mcp {
    /// Starts the server and completes the `initialize` handshake.
    /// `proxy` is passed as `ONION_SOCKS_ADDR`. `None` leaves it unset.
    pub fn start(config_dir: &Path, proxy: Option<SocketAddr>) -> Mcp {
        Mcp::start_with_env(config_dir, proxy, &[])
    }

    /// Like `start`, with these extra environment variables.
    pub fn start_with_env(
        config_dir: &Path,
        proxy: Option<SocketAddr>,
        env: &[(&str, &str)],
    ) -> Mcp {
        Mcp::start_as(config_dir, proxy, env, Client::plain())
    }

    /// Like `start_with_env`, with this client.
    pub fn start_as(
        config_dir: &Path,
        proxy: Option<SocketAddr>,
        env: &[(&str, &str)],
        client: Client,
    ) -> Mcp {
        // A fresh, trusted denylist that denies none of the test hosts, unless the test sets its
        // own folder. Without it every result would warn `denylist_untrusted`.
        let own = env.iter().any(|(k, _)| *k == "ONION_DENYLIST_DIR");
        // One folder per server, so tests that run in parallel never share one.
        let n = NEXT_DIR.fetch_add(1, Ordering::SeqCst);
        let default_dir =
            (!own).then(|| denylist_dir(&format!("default-{n}"), &[], 1200, now_secs()));
        let mut cmd = Command::new(HARNESS);
        if let Some(d) = &default_dir {
            cmd.env("ONION_DENYLIST_DIR", &d.0);
        }
        cmd.env("ONION_CONFIG_DIR", config_dir)
            .env_remove("ONION_SOCKS_ADDR")
            .env_remove("ONION_IMAGE_DIGEST_MCP")
            .env_remove("ONION_IMAGE_DIGEST_ARTI")
            .env_remove("HARNESS_CANARY")
            .env_remove("HARNESS_SANDBOX")
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(p) = proxy {
            cmd.env("ONION_SOCKS_ADDR", p.to_string());
        }
        let mut child = cmd.spawn().unwrap();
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
        let mut s = Mcp {
            _denylist: default_dir,
            child,
            stdin,
            lines,
            seen: Vec::new(),
            next_id: 1,
            client,
            prompts: Vec::new(),
            meta: Value::Null,
            done: std::collections::HashMap::new(),
            called: std::collections::HashMap::new(),
            init: Value::Null,
            stderr: None,
        };
        let caps = s.client.capabilities();
        if s.client.mrtr() {
            s.meta = json!({
                "io.modelcontextprotocol/protocolVersion": s.client.protocol,
                "io.modelcontextprotocol/clientCapabilities": caps,
                "io.modelcontextprotocol/clientInfo": { "name": "tools-test", "version": "0" }
            });
        } else {
            s.init = s.request(
                "initialize",
                json!({
                    "protocolVersion": s.client.protocol,
                    "capabilities": caps,
                    "clientInfo": { "name": "tools-test", "version": "0" }
                }),
            );
            s.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        }
        s
    }

    /// Answers a request the server sent (`elicitation/create`). Returns false for any other
    /// message.
    fn answer_server_request(&mut self, msg: &Value) -> bool {
        let (Some(id), Some(method)) = (msg.get("id"), msg["method"].as_str()) else {
            return false;
        };
        assert_eq!(
            method, "elicitation/create",
            "unexpected server request: {msg}"
        );
        self.prompts.push(msg["params"].clone());
        let answer = match self.client.answer.as_mut() {
            Some(f) => f(&msg["params"]),
            None => panic!("the server asked a client that declared no elicitation: {msg}"),
        };
        let result = match answer {
            Answer::Accept(content) => json!({ "action": "accept", "content": content }),
            Answer::Decline => json!({ "action": "decline" }),
            Answer::Cancel => json!({ "action": "cancel" }),
            Answer::Raw(v) => v,
            Answer::Error => {
                self.send(&json!({
                    "jsonrpc": "2.0", "id": id,
                    "error": { "code": -32601, "message": "no such method" }
                }));
                return true;
            }
            Answer::Silent => return true,
        };
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "result": result }));
        true
    }

    /// The result of the scripted client for an `inputRequests` entry, in `2026-07-28` form.
    fn answer_input_request(&mut self, request: &Value) -> Value {
        let params = &request["params"];
        self.prompts.push(params.clone());
        let answer = match self.client.answer.as_mut() {
            Some(f) => f(params),
            None => panic!("input requested from a client with no answer"),
        };
        match answer {
            Answer::Accept(content) => json!({ "action": "accept", "content": content }),
            Answer::Decline => json!({ "action": "decline" }),
            Answer::Cancel | Answer::Silent | Answer::Error => json!({ "action": "cancel" }),
            Answer::Raw(v) => v,
        }
    }

    /// One line as it is, with the newline added. For input that is not valid JSON-RPC.
    pub fn send_raw(&mut self, line: &str) {
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(line.as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    /// True when the answer to call `id` has been read (by `pump` or `wait_call`).
    pub fn answered(&self, id: u64) -> bool {
        self.done.contains_key(&id)
    }

    /// `notifications/cancelled` for request `id`.
    pub fn cancel(&mut self, id: u64) {
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": id, "reason": "test" }
        }));
    }

    pub fn send(&mut self, msg: &Value) {
        if msg["method"] == "tools/call"
            && let (Some(id), Some(name)) = (msg["id"].as_u64(), msg["params"]["name"].as_str())
        {
            self.called.insert(id, name.to_owned());
        }
        let stdin = self.stdin.as_mut().unwrap();
        stdin.write_all(msg.to_string().as_bytes()).unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }

    /// Sends a request and returns the whole response message.
    pub fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let params = self.with_meta(params);
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        loop {
            let line = self
                .lines
                .recv_timeout(WAIT)
                .unwrap_or_else(|_| panic!("no response to {method}"));
            self.seen.push(line.clone());
            let msg: Value = serde_json::from_str(&line).unwrap();
            if self.answer_server_request(&msg) {
                continue;
            }
            if msg.get("id") == Some(&json!(id)) {
                check_next_step(&msg);
                self.check_output_schema(&msg);
                return msg;
            }
        }
    }

    /// The structured part of every tool result in every test fits the `outputSchema` of its
    /// tool. A client that checks the schema drops a result that does not, so a code outside the
    /// pattern of a field would hide the answer from the agent.
    fn check_output_schema(&self, msg: &Value) {
        let Some(structured) = msg["result"].get("structuredContent") else {
            return;
        };
        let Some(name) = msg["id"].as_u64().and_then(|id| self.called.get(&id)) else {
            return;
        };
        let tools = onion_researcher_mcp::manifest::tools();
        let tool = tools.iter().find(|t| t.name == name.as_str()).unwrap();
        let schema = Value::Object(tool.output_schema.as_ref().unwrap().as_ref().clone());
        if let Some(m) = violation("", structured, &schema) {
            panic!("{name}: the result breaks its outputSchema: {m}\n{structured}");
        }
    }

    /// Adds the per-request metadata of `2026-07-28`.
    fn with_meta(&self, mut params: Value) -> Value {
        if !self.meta.is_null() {
            params["_meta"] = self.meta.clone();
        }
        params
    }

    /// `tools/call`. Returns the whole JSON-RPC response. A client of `2026-07-28` answers an
    /// `input_required` result and retries, at most three times, like a client library would.
    pub fn call(&mut self, name: &str, arguments: Value) -> Value {
        let mut params = json!({ "name": name, "arguments": arguments });
        for _ in 0..4 {
            let resp = self.request("tools/call", params.clone());
            if resp["result"]["resultType"] != "input_required" {
                return resp;
            }
            let mut responses = serde_json::Map::new();
            for (key, req) in resp["result"]["inputRequests"].as_object().unwrap() {
                let answer = self.answer_input_request(req);
                responses.insert(key.clone(), answer);
            }
            params["inputResponses"] = Value::Object(responses);
            params["requestState"] = resp["result"]["requestState"].clone();
        }
        panic!("the server kept asking");
    }

    /// One `tools/call` with these extra top-level params, for tests that forge a retry.
    pub fn call_with_params(&mut self, name: &str, arguments: Value, extra: Value) -> Value {
        let mut params = json!({ "name": name, "arguments": arguments });
        for (k, v) in extra.as_object().unwrap() {
            params[k] = v.clone();
        }
        self.request("tools/call", params)
    }

    /// Sends one `tools/call` and returns at once with its request id. Questions the server
    /// asks are answered while the test pumps (`pump`, `wait_call`).
    pub fn send_call(&mut self, name: &str, arguments: Value) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let params = self.with_meta(json!({ "name": name, "arguments": arguments }));
        self.send(&json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params
        }));
        id
    }

    /// Reads for `d`. Answers every question the server sends and keeps every response.
    pub fn pump(&mut self, d: Duration) {
        let end = std::time::Instant::now() + d;
        loop {
            let left = end.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return;
            }
            let Ok(line) = self.lines.recv_timeout(left) else {
                return;
            };
            self.take(&line);
        }
    }

    /// The response to a call sent with `send_call`. Waits for it.
    pub fn wait_call(&mut self, id: u64) -> Value {
        loop {
            if let Some(v) = self.done.remove(&id) {
                return v;
            }
            let line = self
                .lines
                .recv_timeout(WAIT)
                .unwrap_or_else(|_| panic!("no response to call {id}"));
            self.take(&line);
        }
    }

    fn take(&mut self, line: &str) {
        self.seen.push(line.to_owned());
        let msg: Value = serde_json::from_str(line).unwrap();
        if self.answer_server_request(&msg) {
            return;
        }
        if let Some(id) = msg["id"].as_u64() {
            check_next_step(&msg);
            self.check_output_schema(&msg);
            self.done.insert(id, msg);
        }
    }

    /// Sends every call before reading any answer. Returns the responses in call order.
    pub fn call_all(&mut self, name: &str, arguments: Vec<Value>) -> Vec<Value> {
        let first_id = self.next_id;
        for args in &arguments {
            let id = self.next_id;
            self.next_id += 1;
            let params = self.with_meta(json!({ "name": name, "arguments": args }));
            self.send(&json!({
                "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": params
            }));
        }
        let mut out: Vec<Option<Value>> = vec![None; arguments.len()];
        while out.iter().any(Option::is_none) {
            let line = self
                .lines
                .recv_timeout(WAIT)
                .unwrap_or_else(|_| panic!("no response to {name}"));
            self.seen.push(line.clone());
            let msg: Value = serde_json::from_str(&line).unwrap();
            if self.answer_server_request(&msg) {
                continue;
            }
            if let Some(i) = msg["id"].as_u64().and_then(|id| id.checked_sub(first_id))
                && let Some(slot) = out.get_mut(i as usize)
            {
                *slot = Some(msg);
            }
        }
        out.into_iter().map(Option::unwrap).collect()
    }

    /// `onion_fetch`. Returns the `structuredContent` and checks `isError`
    /// agrees with the status.
    pub fn fetch(&mut self, arguments: Value) -> Value {
        let resp = self.call("onion_fetch", arguments);
        let result = &resp["result"];
        assert!(result.is_object(), "not a tool result: {resp}");
        let structured = result["structuredContent"].clone();
        let status = structured["results"][0]["status"].as_str().unwrap();
        assert_eq!(
            result["isError"],
            json!(status != "fetched" && status != "not_modified"),
            "isError and status disagree: {structured}"
        );
        // The text block carries the same JSON for clients without structured output.
        let text = result["content"][0]["text"].as_str().unwrap();
        assert_eq!(serde_json::from_str::<Value>(text).unwrap(), structured);
        structured
    }

    pub fn tools(&mut self) -> Vec<Value> {
        let resp = self.request("tools/list", json!({}));
        resp["result"]["tools"].as_array().unwrap().clone()
    }

    /// Kills the server, which can then write nothing more. Returns what it had written on
    /// stderr. Do not call it after `drain_stderr`.
    pub fn kill(mut self) -> String {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        let mut text = String::new();
        let mut pipe = self.child.stderr.take().unwrap();
        pipe.read_to_string(&mut text).unwrap();
        text
    }

    /// Closes stdin and waits. Fails the test when stdout held anything but JSON-RPC.
    /// Reads stderr while the test runs. Call it in a test with many fetches: a pipe that no one
    /// reads fills up with audit lines and stops the server.
    pub fn drain_stderr(&mut self) {
        let mut pipe = self.child.stderr.take().unwrap();
        self.stderr = Some(std::thread::spawn(move || {
            let mut text = String::new();
            pipe.read_to_string(&mut text).unwrap();
            text
        }));
    }

    pub fn finish(mut self) -> Finished {
        drop(self.stdin.take());
        let status = self.child.wait().unwrap();
        while let Ok(line) = self.lines.recv_timeout(Duration::from_secs(2)) {
            self.seen.push(line);
        }
        let stderr = match self.stderr.take() {
            Some(reader) => reader.join().unwrap(),
            None => {
                let mut text = String::new();
                let mut pipe = self.child.stderr.take().unwrap();
                pipe.read_to_string(&mut text).unwrap();
                text
            }
        };
        for line in &self.seen {
            let msg: Value = serde_json::from_str(line)
                .unwrap_or_else(|_| panic!("stdout line is not JSON: {line:?}"));
            assert_eq!(msg["jsonrpc"], "2.0", "not JSON-RPC: {line:?}");
        }
        Finished {
            code: status.code(),
            stderr,
            stdout: self.seen.clone(),
        }
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        // A failed test must not leave the server running.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// First result record of an `onion_fetch` structured result.
pub fn first(result: &Value) -> &Value {
    &result["results"][0]
}

/// An HTTP 200 HTML page script.
pub fn html(body: &str) -> Script {
    Script::Http {
        status: 200,
        headers: vec![("Content-Type".into(), "text/html; charset=utf-8".into())],
        body: body.as_bytes().to_vec(),
    }
}

/// Routes by host and path for `Script::Dynamic`.
pub fn routes(f: impl Fn(&str, &str) -> Vec<u8> + Send + Sync + 'static) -> Script {
    Script::Dynamic(Arc::new(move |h: &Handshake| {
        let path = String::from_utf8_lossy(&h.request_head)
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_owned();
        (Duration::ZERO, f(&String::from_utf8_lossy(&h.host), &path))
    }))
}

/// Like `routes`, and the function also says how long the origin waits before it answers.
pub fn routes_timed(
    f: impl Fn(&str, &str) -> (Duration, Vec<u8>) + Send + Sync + 'static,
) -> Script {
    Script::Dynamic(Arc::new(move |h: &Handshake| {
        let path = String::from_utf8_lossy(&h.request_head)
            .split_whitespace()
            .nth(1)
            .unwrap_or("")
            .to_owned();
        f(&String::from_utf8_lossy(&h.host), &path)
    }))
}

pub fn http_ok(content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

pub fn http_redirect(status: u16, location: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status} Moved\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Checks that `resp` is the typed answer to arguments that break the input schema: a tool
/// result with `isError` true, a fixed status and next step, text only, and no JSON-RPC error.
/// Returns the `detail`.
/// The long form of one tool: its section of `docs/tool-reference.md`, with every run of white
/// space as one space. The short `description` on the wire holds the rules a model needs. The tests
/// that check codes, limits and caveats read the long form, which they keep true.
pub fn reference(tool: &str) -> String {
    const REFERENCE: &str = include_str!("../../../../docs/tool-reference.md");
    let start = REFERENCE
        .find(&format!("\n## {tool}\n"))
        .unwrap_or_else(|| panic!("no section for {tool} in docs/tool-reference.md"));
    let rest = &REFERENCE[start + 1..];
    let end = rest[3..].find("\n## ").map_or(rest.len(), |i| i + 3);
    rest[..end].split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Every typed result in a tool response has the `next_step` that the one table in core gives for
/// its status and reason, and every reason it shows is in the table. Called on each response of
/// every stdio test, so all refusals and errors the suites reach are checked, not a sample.
fn check_next_step(msg: &Value) {
    use onion_researcher_core::next_step::{self, NextStep};
    let Some(result) = msg.get("result").filter(|r| r.get("content").is_some()) else {
        return;
    };
    let value = result.get("structuredContent").cloned().or_else(|| {
        let text = result["content"][0]["text"].as_str()?;
        serde_json::from_str::<Value>(text).ok()
    });
    if result["isError"] == true {
        // An error result always says what to do, and never says the call worked.
        // A fetch wraps its entries in `results`: then the entries carry the step.
        let steps: Vec<&str> = value
            .as_ref()
            .map(|v| match v["next_step"].as_str() {
                Some(s) => vec![s],
                None => v["results"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|r| r["next_step"].as_str())
                    .collect(),
            })
            .unwrap_or_default();
        assert!(
            !steps.is_empty() && steps.iter().any(|s| *s != "none"),
            "an error result has no next_step or has none: {result}"
        );
    }
    let Some(value) = value else { return };
    if value.get("checks_not_run").is_some() {
        check_verify_next_steps("", &value);
    }
    let mut candidates = vec![value.clone()];
    if let Some(rows) = value["results"].as_array() {
        candidates.extend(rows.iter().filter(|r| r["status"].is_string()).cloned());
    }
    for c in candidates {
        let status = c["status"].as_str();
        let reason = c["reason"].as_str().or_else(|| c["error"].as_str());
        // A search or hunt that could not look has an outcome and no status.
        let could_not_look = c["outcome"] == "could_not_look" && result["isError"] == true;
        let status = if could_not_look {
            Some("could_not_look")
        } else {
            status
        };
        let Some(code) = status.or(reason.filter(|_| c["kind"] == "onion_report")) else {
            continue;
        };
        let want = next_step::for_result(status, reason);
        assert_eq!(
            c["next_step"],
            json!(want.code()),
            "{code} {reason:?}: next_step differs from the table in {c}"
        );
        assert!(NextStep::ALL.iter().any(|s| s.code() == want.code()));
        // `retryable` and `wait_and_retry` say the same thing wherever both are shown.
        if let Some(retryable) = c["retryable"].as_bool() {
            assert_eq!(retryable, want == NextStep::WaitAndRetry, "{c}");
        }
        if let Some(r) = reason {
            // A top-level reason the table does not know would fall back to the status default.
            let known = next_step::for_reason(r).is_some() || c["outcome"].is_string();
            assert!(known, "reason {r} is not in the next_step table: {c}");
        }
    }
}

/// An `onion_verify` result holds nested checks, files and pages. Each one that did not give a
/// result (a failed or skipped check, a file that failed or was not tried, a page that was not
/// read) has the `next_step` of the table for its status and reason, and a file that was read or
/// is absent has `none` or nothing. The address error at the top has one too.
fn check_verify_next_steps(path: &str, v: &Value) {
    use onion_researcher_core::next_step;
    match v {
        Value::Object(o) => {
            let status = o.get("status").and_then(Value::as_str);
            let reason = o.get("reason").and_then(Value::as_str);
            let here = |k: &str| format!("{path}/{k}");
            match status {
                Some(
                    "reported" | "read" | "compared" | "one_source" | "separate" | "not_read"
                    | "not_compared",
                ) => {}
                Some("absent") => {
                    if let Some(n) = o.get("next_step") {
                        assert_eq!(n, "none", "{path}: {v}");
                    }
                }
                Some(st) => {
                    let want = next_step::for_result(Some(st), reason).code();
                    assert_eq!(o.get("next_step"), Some(&json!(want)), "{path}: {v}");
                    if let Some(r) = reason {
                        assert!(
                            next_step::for_reason(r).is_some(),
                            "{path}: {r} is not in the table"
                        );
                    }
                }
                None => {}
            }
            if let Some(e) = o.get("error").and_then(Value::as_str)
                && o.contains_key("checks_not_run")
            {
                let want = next_step::for_result(None, Some(e)).code();
                assert_eq!(o.get("next_step"), Some(&json!(want)), "{path}: {v}");
                assert!(
                    next_step::reason_detail(e).is_some(),
                    "{path}: {e} has no detail"
                );
            }
            for (k, x) in o {
                check_verify_next_steps(&here(k), x);
            }
        }
        Value::Array(a) => a
            .iter()
            .enumerate()
            .for_each(|(i, x)| check_verify_next_steps(&format!("{path}/{i}"), x)),
        _ => {}
    }
}

pub fn invalid_arguments(resp: &Value) -> String {
    assert!(resp.get("error").is_none(), "a protocol error: {resp}");
    let result = &resp["result"];
    assert_eq!(result["isError"], true, "{resp}");
    assert!(
        result.get("structuredContent").is_none_or(Value::is_null),
        "{resp}"
    );
    let blocks = result["content"].as_array().unwrap();
    assert_eq!(blocks.len(), 1, "{resp}");
    let v: Value = serde_json::from_str(blocks[0]["text"].as_str().unwrap()).unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        ["detail", "next_step", "reason", "retryable", "status"],
        "{v}"
    );
    assert_eq!(v["status"], "invalid_arguments", "{v}");
    assert_eq!(v["reason"], "invalid_arguments", "{v}");
    assert_eq!(v["retryable"], false, "{v}");
    assert_eq!(v["next_step"], "fix_arguments", "{v}");
    v["detail"].as_str().unwrap().to_owned()
}

/// Every `source=` code of an `UNTRUSTED_CONTENT` header. The set is closed (LLM-13).
pub const SOURCE_CODES: [&str; 12] = [
    "page_text",
    "title",
    "link_text",
    "link_path",
    "content_type",
    "evidence_url",
    "search_text",
    "catalog_tags",
    "excerpt",
    "certificate",
    "indicator_values",
    "monitor_field",
];

/// Splits a string that is exactly one `UNTRUSTED_CONTENT` block into its nonce, its `source=`
/// code and its inner text. `None` when the string is anything else, so text before, after or
/// between blocks is never taken for a block, and a code outside the closed set is no block.
pub fn unframe_block_with_source(s: &str) -> Option<(String, String, String)> {
    let rest = s.strip_prefix("<<<UNTRUSTED_CONTENT nonce=")?;
    let (nonce, rest) = rest.split_at_checked(32)?;
    if !nonce
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let rest = rest.strip_prefix(" source=")?;
    let (code, rest) = rest.split_once(">>>\n")?;
    if !SOURCE_CODES.contains(&code) {
        return None;
    }
    let inner = rest.strip_suffix(&format!("\n<<<END_UNTRUSTED_CONTENT nonce={nonce}>>>"))?;
    // The inner text holds no marker of its own: a forged one would have to guess the nonce.
    if inner.contains("UNTRUSTED_CONTENT") && inner.contains(&format!("nonce={nonce}")) {
        return None;
    }
    Some((nonce.to_owned(), code.to_owned(), inner.to_owned()))
}

/// [`unframe_block_with_source`] without the code.
pub fn unframe_block(s: &str) -> Option<(String, String)> {
    unframe_block_with_source(s).map(|(n, _, inner)| (n, inner))
}

/// The inner text of a field that must be exactly one block with this `source=` code.
pub fn framed_field_from(v: &Value, code: &str) -> String {
    let s = v.as_str().unwrap_or_else(|| panic!("not a string: {v}"));
    match unframe_block_with_source(s) {
        Some((_, c, inner)) if c == code => inner,
        other => panic!("not exactly one block with source={code}: {s:?} ({other:?})"),
    }
}

/// The inner text of a field that must be exactly one block.
pub fn framed_field(v: &Value) -> String {
    let s = v.as_str().unwrap_or_else(|| panic!("not a string: {v}"));
    unframe_block(s)
        .unwrap_or_else(|| panic!("not exactly one UNTRUSTED_CONTENT block: {s:?}"))
        .1
}

/// Every string of `v` that is not exactly one block, with the path to it. Keys are static in
/// every tool result, so only values are listed.
pub fn unframed_strings(v: &Value) -> Vec<(String, String)> {
    fn walk(v: &Value, path: &str, out: &mut Vec<(String, String)>) {
        match v {
            Value::String(s) if unframe_block(s).is_none() => {
                out.push((path.to_owned(), s.clone()));
            }
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    walk(x, &format!("{path}[{i}]"), out);
                }
            }
            Value::Object(m) => {
                for (k, x) in m {
                    walk(x, &format!("{path}.{k}"), out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(v, "", &mut out);
    out
}

/// The word that every hostile fixture holds. Lower case letters only, so a case fold, a
/// masking step or a charset change cannot hide it. A word cannot be part of a closed type (an
/// address, a hash, a number, a fixed code), so it must never show outside a block.
pub const HOSTILE: &str = "zqxhostile";

/// The one rule for every tool: a string that came from the network is a value of a closed type
/// or sits inside one `UNTRUSTED_CONTENT` block. The whole value is walked. Any string that is
/// not exactly one block and holds [`HOSTILE`] in any case is a leak, listed with its path. `what`
/// names the call, so a failure says which tool and which fixture leaked.
pub fn hostile_leaks(what: &str, v: &Value) -> Vec<String> {
    unframed_strings(v)
        .into_iter()
        .filter(|(_, text)| text.to_lowercase().contains(HOSTILE))
        .map(|(path, text)| format!("{what}: outside a block at {path}: {text:?}"))
        .collect()
}

/// [`hostile_leaks`] as an assertion.
pub fn assert_no_hostile_outside_blocks(what: &str, v: &Value) {
    let leaks = hostile_leaks(what, v);
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
}

/// The part of JSON Schema that the schemas of this server use: `type`, `enum`, `required`,
/// `properties`, `additionalProperties: false`, `items`, `maxItems`, `minLength`, `maxLength`,
/// `minimum`, `maximum`, `oneOf` and a local `$ref` into the `$defs` of the same schema (the only
/// kind a client may follow, 2026-07-28 basic). `pattern` is checked by the small matcher below (no regex crate in
/// the tree). Returns the first violation.
pub fn violation(path: &str, value: &Value, schema: &Value) -> Option<String> {
    check(path, value, schema, schema)
}

fn check(path: &str, value: &Value, schema: &Value, root: &Value) -> Option<String> {
    if let Some(r) = schema.get("$ref") {
        let target = r
            .as_str()
            .and_then(|r| r.strip_prefix("#/$defs/"))
            .and_then(|name| root.get("$defs")?.get(name));
        return match target {
            Some(t) => check(path, value, t, root),
            None => Some(format!(
                "{path}: $ref {r} does not resolve to a local $defs entry"
            )),
        };
    }
    if let Some(options) = schema.get("oneOf").and_then(Value::as_array) {
        let fits = options
            .iter()
            .filter(|o| check(path, value, o, root).is_none())
            .count();
        return (fits != 1).then(|| format!("{path}: {fits} of the oneOf options fit"));
    }
    if let Some(text) = value.as_str() {
        let n = text.chars().count() as u64;
        if schema
            .get("maxLength")
            .and_then(Value::as_u64)
            .is_some_and(|m| n > m)
        {
            return Some(format!("{path}: longer than maxLength"));
        }
        if schema
            .get("minLength")
            .and_then(Value::as_u64)
            .is_some_and(|m| n < m)
        {
            return Some(format!("{path}: shorter than minLength"));
        }
    }
    if let (Some(text), Some(p)) = (
        value.as_str(),
        schema.get("pattern").and_then(Value::as_str),
    ) && !pattern_matches(p, text)
    {
        return Some(format!("{path}: {value} does not match {p}"));
    }
    if let Some(t) = schema.get("type") {
        let names: Vec<&str> = match t {
            Value::String(s) => vec![s.as_str()],
            Value::Array(a) => a.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        let is = |n: &str| match n {
            "string" => value.is_string(),
            "boolean" => value.is_boolean(),
            "null" => value.is_null(),
            "object" => value.is_object(),
            "array" => value.is_array(),
            "integer" => value.is_i64() || value.is_u64(),
            "number" => value.is_number(),
            _ => false,
        };
        if !names.iter().any(|n| is(n)) {
            return Some(format!("{path}: {value} is not of type {names:?}"));
        }
    }
    if let Some(e) = schema.get("enum").and_then(Value::as_array)
        && !e.contains(value)
    {
        return Some(format!("{path}: {value} is not in the enum"));
    }
    if let Some(n) = value.as_i64() {
        if schema
            .get("minimum")
            .and_then(Value::as_i64)
            .is_some_and(|m| n < m)
        {
            return Some(format!("{path}: {n} is below the minimum"));
        }
        if schema
            .get("maximum")
            .and_then(Value::as_i64)
            .is_some_and(|m| n > m)
        {
            return Some(format!("{path}: {n} is above the maximum"));
        }
    }
    if let Some(o) = value.as_object() {
        let props = schema.get("properties").and_then(Value::as_object);
        for k in schema
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !o.contains_key(k) {
                return Some(format!("{path}: required key {k} is missing"));
            }
        }
        for (k, v) in o {
            match props.and_then(|p| p.get(k)) {
                Some(s) => {
                    if let Some(m) = check(&format!("{path}/{k}"), v, s, root) {
                        return Some(m);
                    }
                }
                None if schema.get("additionalProperties") == Some(&json!(false)) => {
                    return Some(format!("{path}: key {k} is not declared"));
                }
                None => {}
            }
        }
    }
    if let Some(items) = value.as_array() {
        if schema
            .get("maxItems")
            .and_then(Value::as_u64)
            .is_some_and(|m| items.len() as u64 > m)
        {
            return Some(format!("{path}: more than maxItems items"));
        }
        if let Some(s) = schema.get("items") {
            for (i, v) in items.iter().enumerate() {
                if let Some(m) = check(&format!("{path}/{i}"), v, s, root) {
                    return Some(m);
                }
            }
        }
    }
    None
}

/// The list that `resources/list` must return: the three static documents, in this order, always.
pub fn static_resources() -> Value {
    serde_json::to_value(onion_researcher_mcp::resources::list()).unwrap()
}

/// A matcher for the regex subset that the schemas of this server use: `^`, `$`, literals, an
/// escaped character, a class of ranges and single characters, and the quantifiers `?`, `*`, `+`,
/// `{n}` and `{m,n}`. Any other syntax panics, so a new kind of pattern cannot pass unchecked.
pub fn pattern_matches(pattern: &str, text: &str) -> bool {
    type Atom = (Vec<(char, char)>, usize, usize);
    let p: Vec<char> = pattern.chars().collect();
    assert!(
        p.first() == Some(&'^') && p.last() == Some(&'$'),
        "{pattern}: anchors"
    );
    let mut atoms: Vec<Atom> = Vec::new();
    let mut i = 1;
    while i < p.len() - 1 {
        let class = match p[i] {
            '[' => {
                let end = p[i..].iter().position(|c| *c == ']').unwrap() + i;
                assert_ne!(p[i + 1], '^', "{pattern}: negated class");
                let body = &p[i + 1..end];
                let mut r = Vec::new();
                let mut j = 0;
                while j < body.len() {
                    if j + 2 < body.len() && body[j + 1] == '-' {
                        r.push((body[j], body[j + 2]));
                        j += 3;
                    } else {
                        r.push((body[j], body[j]));
                        j += 1;
                    }
                }
                i = end + 1;
                r
            }
            '\\' => {
                i += 2;
                vec![(p[i - 1], p[i - 1])]
            }
            c @ ('(' | ')' | '|' | '.' | '{' | '}' | '?' | '*' | '+' | '^' | '$') => {
                panic!("{pattern}: {c} is not supported by the test matcher")
            }
            c => {
                i += 1;
                vec![(c, c)]
            }
        };
        let (min, max) = match p.get(i) {
            Some('?') => (0, 1),
            Some('*') => (0, usize::MAX),
            Some('+') => (1, usize::MAX),
            Some('{') => {
                let end = p[i..].iter().position(|c| *c == '}').unwrap() + i;
                let body: String = p[i + 1..end].iter().collect();
                i = end;
                match body.split_once(',') {
                    Some((a, b)) => (a.parse().unwrap(), b.parse().unwrap()),
                    None => (body.parse().unwrap(), body.parse().unwrap()),
                }
            }
            _ => (1, 1),
        };
        if min != 1 || max != 1 {
            i += 1;
        }
        atoms.push((class, min, max));
    }
    fn go(atoms: &[Atom], s: &[char]) -> bool {
        let Some(((class, min, max), rest)) = atoms.split_first() else {
            return s.is_empty();
        };
        let fits = |c: &char| class.iter().any(|(a, b)| a <= c && c <= b);
        let run = s.iter().take(*max).take_while(|c| fits(c)).count();
        (*min..=run).rev().any(|n| go(rest, &s[n..]))
    }
    go(&atoms, &text.chars().collect::<Vec<_>>())
}
