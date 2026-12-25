//! MCP server over stdio. Plan section 17.
//!
//! stdout is the JSON-RPC channel. This module writes nothing else to it:
//! diagnostics go to stderr.

use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rmcp::model::{
    CacheScope, CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock,
    CustomRequest, CustomResult, ErrorCode, GetPromptRequestParams, GetPromptResponse,
    Implementation, JsonObject, ListPromptsResult, ListResourceTemplatesResult,
    ListResourcesResult, ListToolsResult, PaginatedRequestParams, ProtocolVersion,
    ReadResourceRequestParams, ReadResourceResponse, ReadResourceResult, ResourceContents,
    ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::{RequestContext, ServerInitializeError};
use rmcp::transport::async_rw::AsyncRwTransport;
use rmcp::{ErrorData as McpError, RoleServer, ServerHandler, ServiceExt};
use serde_json::{Value, json};

use crate::approvals::Channel;
use crate::audit::{AuditLog, Facts, system_clock};
use crate::build_info::{self, BuildAge};
use crate::catalogs::CatalogSet;
use crate::config::{self, Config};
use crate::denylist::{self, Snapshot};
use crate::edge::{BAD_TOOL_CALL, FixedErrors, LineGuard, MAX_LINE_BYTES};
use crate::engagement::{DeclaredView, EngagementState};
use crate::evidence::{self, EvidenceStore, Kit, SigningKey};
use crate::fetch_tool::{FetchTool, Reply};
use crate::hunt_tool::HuntTool;
use crate::instructions;
use crate::local_index::LocalIndex;
use crate::manifest;
use crate::mirror_groups::MirrorGroups;
use crate::monitor_tool::MonitorReader;
use crate::prompts;
use crate::report_tool::ReportTool;
use crate::resources;
use crate::sandbox;
use crate::search_tool::SearchTool;
use crate::selfcheck::{self, Health, Platform, Real, Timing};
use crate::session_scope::{SessionKeys, SessionState};
use crate::verify_tool;
use onion_researcher_core::audit::{ConfigBinding, Digest, Tool as AuditTool};
use onion_researcher_core::next_step;
use onion_researcher_core::policy::{Mode, Policy};
use onion_researcher_core::staleness::{Assessment, Level};
use onion_researcher_net::remote::Upstream;

/// Exit code for a config the server refuses to run with (sysexits EX_CONFIG).
const EXIT_CONFIG: u8 = 78;
/// Exit code when the startup self-check fails (sysexits EX_NOPERM).
pub const EXIT_SELF_CHECK: u8 = 77;
/// Audit reason written once at start when the mode is `open`.
const OPEN_MODE_REASON: &str = "open_mode_on";
/// Audit reason of a call that the client cancelled before it ended.
const REASON_CANCELLED: &str = "cancelled";

/// How long a client may keep the tool, prompt and resource lists. They are compile-time
/// literals, so they are the same for every caller and change only with a new build. Five
/// minutes is the example value of the MCP caching page.
const STATIC_LIST_TTL_MS: u64 = 300_000;

/// No list here has a second page, so no cursor is valid. The text is fixed and does not echo
/// the cursor (MCP 2026-07-28, pagination: an invalid cursor is -32602).
fn no_cursor(request: Option<&PaginatedRequestParams>) -> Result<(), McpError> {
    match request.and_then(|r| r.cursor.as_ref()) {
        Some(_) => Err(McpError::invalid_params("unknown cursor", None)),
        None => Ok(()),
    }
}
/// The first protocol version that has the `resource_link` content block.
const RESOURCE_LINK_SINCE: ProtocolVersion = ProtocolVersion::V_2025_06_18;

/// A session older than [`RESOURCE_LINK_SINCE`] does not know a `resource_link` block, so it gets
/// the text block only. The URI is in the JSON field of the evidence record for every session.
fn for_version(mut result: CallToolResult, version: Option<ProtocolVersion>) -> CallToolResult {
    if version.is_some_and(|v| v < RESOURCE_LINK_SINCE) {
        result.content.retain(|b| b.as_resource_link().is_none());
    }
    result
}

const SERVER_NAME: &str = env!("CARGO_PKG_NAME");
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Env vars the operator sets in the release compose file. A container cannot
/// read its own image digest, so these are operator-supplied values.
const IMAGE_DIGEST_MCP_ENV: &str = "ONION_IMAGE_DIGEST_MCP";
const IMAGE_DIGEST_ARTI_ENV: &str = "ONION_IMAGE_DIGEST_ARTI";

/// Starts the server on the real machine and returns when the client closes
/// the connection. This is the only way the shipped binary starts it.
pub fn run() -> ExitCode {
    run_with(Real)
}

/// Starts the server with `platform` as the source of the self-check facts.
/// Tests pass their own. The shipped binary passes [`Real`].
///
/// Order: config, proxy address, audit start event, then self-check items 1 to
/// 4 and 6. If any fails, one line per failed item goes to stderr, the audit
/// trail records the failure and ends, and no tool is served. Item 5 (the
/// canary) then runs in the background while the server serves.
pub fn run_with<P: Platform>(platform: P) -> ExitCode {
    let dir = config::config_dir(std::env::var_os(config::CONFIG_DIR_ENV));
    let config = match config::load(&dir) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{SERVER_NAME}: refusing to start: {e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let sandbox_required =
        match sandbox::parse_require(std::env::var_os(sandbox::REQUIRE_ENV).as_deref()) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("{SERVER_NAME}: refusing to start: {e}");
                return ExitCode::from(EXIT_CONFIG);
            }
        };
    let proxy = match config::upstream_from_env(
        std::env::var_os(config::SOCKS_ADDR_ENV),
        std::env::var_os(config::NET_SOCKET_ENV),
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{SERVER_NAME}: refusing to start: {e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let build_epoch = match build_info::parse_epoch(build_info::COMPILED_EPOCH) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("{SERVER_NAME}: refusing to start: {e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let digests = match (
        image_digest(IMAGE_DIGEST_MCP_ENV, std::env::var_os(IMAGE_DIGEST_MCP_ENV)),
        image_digest(
            IMAGE_DIGEST_ARTI_ENV,
            std::env::var_os(IMAGE_DIGEST_ARTI_ENV),
        ),
    ) {
        (Ok(mcp), Ok(arti)) => (mcp, arti),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("{SERVER_NAME}: refusing to start: {e}");
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    let audit = match AuditLog::from_os(system_clock(), Box::new(std::io::stderr())) {
        Ok(a) => Arc::new(a),
        Err(e) => {
            eprintln!("{SERVER_NAME}: {e}");
            return ExitCode::FAILURE;
        }
    };
    // A snapshot that is missing or broken does not stop the server. Calls warn and
    // `onion_status` says `untrusted`. The message holds a fixed code only.
    let denylist_path = denylist::dir(std::env::var_os(denylist::DIR_ENV), &dir);
    let denylist = match Snapshot::load(&denylist_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!(
                "{SERVER_NAME}: WARNING: no denylist snapshot loaded ({}), set it up (README, \"Denylist setup\")",
                e.code()
            );
            Snapshot::none()
        }
    }
    .with_mode(config.policy.denylist_mode());
    if denylist.tag_active() {
        eprintln!("{SERVER_NAME}: {}", denylist::TAG_MODE_NOTICE);
    }
    if denylist.blocks_all() {
        eprintln!("{SERVER_NAME}: WARNING: {}", denylist::BLOCK_NO_LIST_NOTICE);
    }
    if let Some(line) = denylist.startup_notice(audit.now_ms() / 1000) {
        eprintln!("{SERVER_NAME}: WARNING: {line}");
    }
    // Catalogs are optional data. A bad one is skipped and reported, never silent.
    let catalogs = CatalogSet::load(&dir, audit.now_ms() / 1000);
    for line in catalogs.startup_notices() {
        eprintln!("{SERVER_NAME}: WARNING: {line}");
    }
    // The engagement is optional data. Without it, hunts are refused and the other tools work.
    // The keys of the subject ids and of the note MACs are made once, so a subject that an agent
    // declares gets an id with the same key as the subjects of the file.
    let (engagement, keys) = EngagementState::load_session(&dir);
    let Some(keys) = keys else {
        eprintln!("{SERVER_NAME}: refusing to start: no random bytes for the session keys");
        return ExitCode::from(EXIT_CONFIG);
    };
    if let Some(line) = engagement.startup_notice() {
        eprintln!("{SERVER_NAME}: WARNING: {line}");
    }
    // A key file that exists and cannot be used stops the start: records must not look signed
    // when they are not. The line names the public key only.
    let signing_key = match evidence::load_at_start(&dir, std::env::var_os(evidence::KEY_FILE_ENV))
    {
        Ok(k) => k,
        Err(e) => {
            eprintln!("{SERVER_NAME}: refusing to start: {}", e.code());
            return ExitCode::from(EXIT_CONFIG);
        }
    };
    if let Some(k) = &signing_key {
        eprintln!(
            "{SERVER_NAME}: evidence records are signed (ed25519 public key {})",
            crate::hex::encode(k.public())
        );
    }
    let monitors = Arc::new(MonitorReader::from_env(&dir));
    let health = Arc::new(Health::new());
    let sandbox_scope = sandbox::Scope::for_mcp(
        &dir,
        monitors.state_dir(),
        monitors.key_file(),
        std::env::var_os(evidence::KEY_FILE_ENV)
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .as_deref(),
        &denylist_path,
    );
    let boot = Boot {
        signing_key,
        engagement: Arc::new(engagement),
        keys,
        config_dir: dir.clone(),
        monitors: Arc::clone(&monitors),
        catalogs: Arc::new(catalogs),
        denylist: Arc::new(denylist),
        audit: Arc::clone(&audit),
        build_epoch,
        image_mcp: digests.0,
        image_arti: digests.1,
        health: Arc::clone(&health),
    };
    let server = match OnionServer::new(&config, proxy, boot) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{SERVER_NAME}: {e}");
            return ExitCode::FAILURE;
        }
    };
    // The file system sandbox, before the runtime and so before any thread: every thread made
    // later inherits it. Everything the server reads at start is loaded above. What it reads
    // later is in the scope.
    // The status for item 1 is read first: the sandbox sets no-new-privileges itself.
    let (sandbox_report, status_before_sandbox) =
        selfcheck::apply_sandbox_after_snapshot(&platform, &sandbox_scope);
    health.set_sandbox(sandbox_report, sandbox_required);
    eprintln!("{SERVER_NAME}: sandbox: {}", sandbox_report.state.detail());
    if let Some(why) = sandbox::refusal(sandbox_report.state, sandbox_required) {
        eprintln!("{SERVER_NAME}: refusing to start: {why}");
        audit.end(config.policy.mode());
        return ExitCode::from(EXIT_SELF_CHECK);
    }
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{SERVER_NAME}: runtime: {}", e.kind());
            return ExitCode::FAILURE;
        }
    };
    // Items 1 to 4 and 6. The policy was parsed above, so item 6 holds.
    let mode = config.policy.mode();
    let startup = rt.block_on(selfcheck::run_startup_with(
        &platform,
        proxy,
        true,
        status_before_sandbox,
    ));
    health.set_startup(startup);
    audit.self_check(mode, health.results(), "startup");
    if !startup.startup_ok() {
        // Fixed text. The failed item's code is all a reader needs.
        for item in startup.failed() {
            eprintln!("{SERVER_NAME}: self-check failed: {}", item.code());
        }
        eprintln!("{SERVER_NAME}: refusing to start: the startup self-check did not pass");
        audit.end(mode);
        return ExitCode::from(EXIT_SELF_CHECK);
    }
    eprintln!(
        "{SERVER_NAME}: starting (policy mode {}, allowlist size {})",
        mode_name(mode),
        config.policy.allow().len()
    );
    if mode == Mode::Open {
        eprintln!(
            "{SERVER_NAME}: WARNING: policy mode is open. Any onion host can be fetched. The allowlist does not limit requests."
        );
    }
    for line in server.search_notices() {
        eprintln!("{SERVER_NAME}: WARNING: {line}");
    }

    let platform = Arc::new(platform);
    let result = rt.block_on(async {
        // Item 5. Dropped with the runtime when the client disconnects.
        tokio::spawn(selfcheck::canary_loop(
            platform,
            proxy,
            Arc::clone(&health),
            Arc::clone(&audit),
            mode,
            Timing::default(),
        ));
        let (stdin, stdout) = rmcp::transport::stdio();
        let transport = FixedErrors(
            AsyncRwTransport::new_server(LineGuard::new(stdin), stdout)
                .with_max_line_length(MAX_LINE_BYTES),
        );
        let running = match server.serve(transport).await {
            Ok(r) => r,
            // The client closed the connection before it sent a request that opens a session
            // (only `server/discover`, a `ping`, or lines that did not parse). That is a normal
            // end: the trail gets its `session_end` and the exit code is 0.
            Err(ServerInitializeError::ConnectionClosed(_)) => return Ok(()),
            Err(e) => return Err(start_error_code(&e)),
        };
        task_end(running.waiting().await)
    });
    // A blocked stdin read cannot be cancelled. Do not wait for it forever.
    rt.shutdown_timeout(Duration::from_secs(1));
    match result {
        Ok(()) => {
            // Clean shutdown: the client closed the connection.
            audit.end(config.policy.mode());
            ExitCode::SUCCESS
        }
        Err(code) => {
            eprintln!("{SERVER_NAME}: {code}");
            ExitCode::FAILURE
        }
    }
}

/// The stderr code of a session that did not start. The error text of the library is never
/// printed: it can hold bytes of the session.
fn start_error_code(e: &ServerInitializeError) -> &'static str {
    match e {
        ServerInitializeError::ExpectedInitializeRequest(_) => "session_start_unexpected_message",
        // Not printed: `run_with` takes it as a normal end.
        ServerInitializeError::ConnectionClosed(_) => "session_start_connection_closed",
        ServerInitializeError::UnexpectedInitializeResponse(_) => "session_start_bad_response",
        ServerInitializeError::InitializeFailed(_) => "session_start_initialize_failed",
        ServerInitializeError::TransportError { .. } => "session_start_transport_error",
        ServerInitializeError::Cancelled => "session_start_cancelled",
        // A variant of a newer library. The enum is non-exhaustive.
        _ => "session_start_failed",
    }
}

/// The end of the service task. The text of a join error can hold a panic message, so it is
/// not kept.
fn task_end<T>(ended: Result<T, tokio::task::JoinError>) -> Result<(), &'static str> {
    ended.map(drop).map_err(|_| "session_failed")
}

/// An image digest from the environment. Unset, empty or `unknown` is `None`.
/// Anything else must be `sha256:` and 64 lowercase hex characters, or the
/// start stops: a wrong value would put a wrong binding in the audit trail.
/// The message never carries the value.
fn image_digest(name: &str, value: Option<std::ffi::OsString>) -> Result<Option<Digest>, String> {
    let Some(raw) = value else {
        return Ok(None);
    };
    let text = raw
        .to_str()
        .ok_or_else(|| format!("{name} is not valid UTF-8"))?;
    if text.is_empty() || text == "unknown" {
        return Ok(None);
    }
    text.strip_prefix("sha256:")
        .and_then(Digest::from_hex)
        .map(Some)
        .ok_or_else(|| format!("{name} must be sha256:<64 lowercase hex> or unset"))
}

fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Strict => "strict",
        Mode::Discover => "discover",
        Mode::Open => "open",
    }
}

/// What the server needs besides the config. The audit log carries the clock.
pub struct Boot {
    pub audit: Arc<AuditLog>,
    /// Compiled-in build time in Unix seconds. `None` is a dev build.
    pub build_epoch: Option<u64>,
    /// Operator-supplied image digests. `None` is unset.
    pub image_mcp: Option<Digest>,
    pub image_arti: Option<Digest>,
    /// Self-check state. The server only reads it. The canary task writes it.
    pub health: Arc<Health>,
    /// The denylist snapshot, read at start.
    pub denylist: Arc<Snapshot>,
    /// The user catalogs, read at start.
    pub catalogs: Arc<CatalogSet>,
    /// `engagement.toml`, read at start.
    pub engagement: Arc<EngagementState>,
    /// The keys of the subject ids of `engagement` and of the note MACs of a declare.
    pub keys: SessionKeys,
    /// The config folder. `onion_report` reads `audit-trail.log` from it, read only.
    pub config_dir: std::path::PathBuf,
    /// The read side of the watcher state: `onion_monitor_findings` and the monitor part of
    /// `onion_status`. Read only.
    pub monitors: Arc<MonitorReader>,
    /// The key that signs evidence records, or `None` for unsigned records.
    pub signing_key: Option<SigningKey>,
}

/// The server. Policy, tools and limits are fixed when it is built. The audit
/// head, the budget and the build age change as the session runs.
pub struct OnionServer {
    tools: Vec<Tool>,
    policy: Policy,
    policy_sha256: Option<String>,
    manifest_sha256: String,
    fetch: FetchTool,
    /// The raw bodies of `evidence` fetches, offered as resources.
    evidence: Arc<EvidenceStore>,
    search: SearchTool,
    hunt: HuntTool,
    /// The subjects that an agent declared in this session, in memory only.
    session: Arc<SessionState>,
    /// The groups of signed mirrors that `onion_verify` proved. `onion_hunt` reads them.
    mirror_groups: Arc<MirrorGroups>,
    report: ReportTool,
    monitors: Arc<MonitorReader>,
    engagement: Arc<EngagementState>,
    catalogs: Arc<CatalogSet>,
    denylist: Arc<Snapshot>,
    audit: Arc<AuditLog>,
    health: Arc<Health>,
    build: BuildAge,
    /// The reason of the last staleness event, so a level is reported once.
    reported_stale: Mutex<Option<&'static str>>,
    /// Clock skew is audited once per run, not on every call.
    skew_reported: AtomicBool,
}

impl OnionServer {
    /// `proxy` is the Arti SOCKS address, or `None` when none is configured.
    /// Writes the start event, and a staleness event if the build is already old.
    pub fn new(config: &Config, proxy: Option<Upstream>, boot: Boot) -> Result<Self, String> {
        let tools = manifest::tools();
        let manifest_sha256 = manifest::hash(&tools);
        let build = BuildAge::new(
            boot.build_epoch,
            *config.policy.staleness(),
            boot.audit.clock(),
        );
        boot.audit.start(
            config.policy.mode(),
            ConfigBinding {
                policy: config.policy_sha256.as_deref().and_then(Digest::from_hex),
                manifest: Digest::from_hex(&manifest_sha256),
                image_mcp: boot.image_mcp,
                image_arti: boot.image_arti,
                build_epoch: boot.build_epoch,
                engagement: boot.engagement.file_hash(),
                monitors: boot.monitors.file_hash(),
                catalogs: boot.catalogs.binding_digest(),
            },
            Some(boot.denylist.fact(boot.audit.now_ms() / 1000)),
        );
        if boot.denylist.tag_active() {
            boot.audit
                .session_decision(config.policy.mode(), denylist::TAG_MODE_ON);
        }
        let evidence = Arc::new(EvidenceStore::default());
        let session = Arc::new(SessionState::new(boot.keys));
        let fetch = FetchTool::with_approvals(
            &config.policy,
            proxy,
            Arc::clone(&boot.health),
            Arc::clone(&boot.denylist),
            Arc::clone(&boot.catalogs),
            Arc::clone(&boot.audit),
        )?
        .with_engagement(Arc::clone(&boot.engagement), Arc::clone(&session))
        .with_evidence(Kit::new(
            boot.signing_key,
            Arc::clone(&evidence),
            boot.image_mcp,
            boot.image_arti,
        ));
        let search = SearchTool::new(
            &config.policy,
            proxy,
            Arc::clone(&boot.health),
            Arc::clone(&boot.denylist),
            Arc::clone(&boot.catalogs),
            fetch.budget_handle(),
        )?
        .with_approvals(fetch.approvals_handle())
        .with_engagement(Arc::clone(&boot.engagement), Arc::clone(&session))
        .with_index(Arc::new(LocalIndex::new(
            boot.monitors.state_dir().to_path_buf(),
            boot.monitors.key_file().to_path_buf(),
        )));
        let mirror_groups = Arc::new(MirrorGroups::default());
        let hunt = HuntTool::new(
            Arc::clone(&boot.engagement),
            Arc::clone(&boot.catalogs),
            Arc::clone(&boot.audit),
            Arc::clone(&session),
            config.policy.mode(),
            Arc::clone(&mirror_groups),
        );
        let report = ReportTool::new(
            Arc::clone(&boot.audit),
            Arc::clone(&boot.engagement),
            boot.config_dir,
        );
        // Open mode is the one mode where the allowlist does not limit requests. The trail says
        // so, with no address.
        if config.policy.mode() == Mode::Open {
            boot.audit
                .policy_fact(config.policy.mode(), OPEN_MODE_REASON);
        }
        // One event per engine, so the trail shows which engines could see queries. In strict
        // mode search does not run, so no engine is on.
        if config.policy.mode() != Mode::Strict {
            for id in search.engine_ids() {
                boot.audit.engine_enabled(config.policy.mode(), id);
            }
        }
        let server = OnionServer {
            tools,
            policy: config.policy.clone(),
            policy_sha256: config.policy_sha256.clone(),
            manifest_sha256,
            fetch,
            evidence,
            search,
            hunt,
            session,
            mirror_groups,
            report,
            monitors: boot.monitors,
            engagement: boot.engagement,
            catalogs: boot.catalogs,
            denylist: boot.denylist,
            audit: boot.audit,
            health: boot.health,
            build,
            reported_stale: Mutex::new(None),
            skew_reported: AtomicBool::new(false),
        };
        server.note_stale(&server.build.assess());
        Ok(server)
    }

    /// Stderr lines at start about search: each engine that is on, with its warning text, or a
    /// note that search is off. Fixed text from the engine table, never an address.
    pub fn search_notices(&self) -> Vec<String> {
        let ids = self.search.engine_warnings();
        if self.policy.mode() == Mode::Strict {
            // Only a file that names an engine gets the note: an engine that is on by default
            // is not something the operator wrote.
            if self.policy.search().engines.is_empty() {
                return Vec::new();
            }
            return vec![
                "search is off in strict mode: the search engines in policy.toml are not used"
                    .to_owned(),
            ];
        }
        ids.into_iter()
            .map(|(id, warning)| {
                format!(
                    "search engine {id} is on and sees every query sent to it. {}",
                    warning.unwrap_or("")
                )
                .trim_end()
                .to_owned()
            })
            .collect()
    }

    /// Writes a staleness event when the build entered a warn state that was
    /// not reported yet, and one event the first time the build time is seen to
    /// be later than the clock. Skew never refuses (the age counts as 0).
    fn note_stale(&self, assessed: &Assessment) {
        if assessed.clock_skew && !self.skew_reported.swap(true, Ordering::SeqCst) {
            self.audit
                .staleness(self.policy.mode(), build_info::REASON_CLOCK_SKEW);
        }
        let want = build_info::warn_reason(assessed);
        let mut last = self
            .reported_stale
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if *last != want {
            *last = want;
            if let Some(reason) = want {
                self.audit.staleness(self.policy.mode(), reason);
            }
        }
    }

    /// The declared subjects and the room of this session, for the status.
    fn declared_view(&self, now: u64) -> DeclaredView {
        match self.engagement.engagement() {
            Some(e) => DeclaredView {
                entries: self.session.status_entries(e),
                left: Some(self.session.declared_left(e, now)),
            },
            None => DeclaredView::default(),
        }
    }

    /// The `onion_status` result. Reads state, changes none.
    fn status_value(&self, assessed: &Assessment) -> Value {
        let left = self.fetch.budget_left();
        let now_ms = self.audit.now_ms();
        let tor = self.health.tor_view();
        let deny = self.denylist.view(now_ms / 1000);
        let mut status = json!({
            "server": { "name": SERVER_NAME, "version": SERVER_VERSION },
            "policy": {
                "mode": mode_name(self.policy.mode()),
                "allow_open_mode": self.policy.allow_open_mode(),
                "warnings": if self.policy.mode() == Mode::Open {
                    vec![OPEN_MODE_REASON]
                } else {
                    Vec::new()
                },
                "allowlist_size": self.policy.allow().len(),
                "file_sha256": self.policy_sha256,
            },
            "approval": self.fetch.approvals_handle().status_json(),
            "denylist": {
                "mode": self.denylist.mode().code(),
                "loaded": deny.loaded,
                "level": deny.level.as_str(),
                "entries": deny.entries,
                "fetched_at": deny.fetched_at,
                "age_days": deny.age_days,
                "sha256": deny.sha256.map(|d| d.to_hex()),
                "warnings": self.denylist.warning(now_ms / 1000).into_iter().collect::<Vec<_>>(),
            },
            "manifest_sha256": self.manifest_sha256,
            "audit_chain_head": self.audit.head().to_hex(),
            "budget": {
                "requests_left": left.requests,
                "new_hosts_left": left.new_hosts,
                "bytes_left": left.bytes,
                "searches_left": self.search.searches_left(),
            },
            "search": self.search.status_json(),
            "catalogs": self.catalogs.status_json(),
            "engagement": self.engagement.status_json_with(now_ms / 1000, &self.declared_view(now_ms / 1000)),
            "monitors": self.monitors.status_json(&self.engagement, now_ms / 1000),
            "build": build_info::status_json(self.build.epoch(), assessed),
            "sandbox": self.health.sandbox_json(),
            "tor": {
                "state": tor.state.code(),
                "last_canary_ok_seconds_ago": self.health.last_canary_ok_seconds_ago(now_ms),
                "last_failure": tor.last_failure.code(),
            },
            "self_check": self.health.results().iter().map(|(item, state)| json!({
                "id": item.code(),
                "item": item.plan_item(),
                "state": state.code(),
            })).collect::<Vec<_>>(),
        });
        if let Some(detail) = self.denylist.status_detail(now_ms / 1000) {
            status["denylist"]["detail"] = json!(detail);
        }
        status
    }

    /// Runs one tool call and writes its audit event. Order:
    ///
    /// 1. Unknown tool: refused.
    /// 2. Build age: a warn state is audited once. At the refuse limit every
    ///    tool except `onion_status` is refused, before it reads its arguments.
    /// 3. The tool. A call with bad arguments is audited as a refusal and answered with an
    ///    `invalid_arguments` error result.
    ///
    /// Every call writes exactly one event, and the event holds no request text.
    pub async fn dispatch(
        &self,
        name: &str,
        args: Option<&JsonObject>,
        channel: Channel,
    ) -> Result<CallToolResponse, McpError> {
        let mode = self.policy.mode();
        let Some(tool) = tool_of(name) else {
            self.audit.refused(None, mode, "unknown_tool");
            return Err(McpError::invalid_params("unknown tool", None));
        };
        let assessed = self.build.assess();
        self.note_stale(&assessed);
        if assessed.level == Level::Refuse && tool != AuditTool::Status {
            return Ok(CallToolResponse::Complete(match tool {
                AuditTool::Fetch => {
                    let (result, facts) = self.fetch.refuse_stale();
                    self.audit.call(tool, mode, facts);
                    result
                }
                AuditTool::Search => {
                    let (result, facts) = self.search.refuse_stale();
                    self.audit.call(tool, mode, facts);
                    result
                }
                AuditTool::Hunt => {
                    let (result, facts) = self.hunt.refuse_stale(self.fetch.budget_left());
                    self.audit.call(tool, mode, facts);
                    result
                }
                _ => {
                    self.audit
                        .refused(Some(tool), mode, build_info::STALE_REASON);
                    verify_tool::refuse_stale()
                }
            }));
        }
        // Whether this client can be asked to approve a host. A search says so in its rows.
        let can_ask = !matches!(channel, Channel::None);
        let outcome = match tool {
            AuditTool::Status => {
                if args.is_some_and(|a| !a.is_empty()) {
                    Err(McpError::invalid_params(
                        "this tool takes no arguments",
                        None,
                    ))
                } else {
                    // The event comes first, so the head in the result covers this call.
                    self.audit.call(tool, mode, Facts::default());
                    return Ok(CallToolResponse::Complete(
                        rmcp::model::CallToolResult::structured(self.status_value(&assessed)),
                    ));
                }
            }
            AuditTool::Fetch => {
                match self
                    .fetch
                    .call_with(args, self.audit.now_ms() / 1000, channel)
                    .await
                {
                    // The question goes to the client. The audit trail already holds the
                    // `approval_asked` line. The call ends on the retry.
                    Ok((Reply::Ask(question), _)) => {
                        return Ok(CallToolResponse::InputRequired(*question));
                    }
                    Ok((Reply::Done(result), facts)) => Ok((result, facts)),
                    Err(e) => Err(e),
                }
            }
            AuditTool::Verify => {
                verify_tool::call(
                    &self.policy,
                    &self.denylist,
                    &self.fetch,
                    &self.audit,
                    &self.mirror_groups,
                    mode,
                    args,
                    self.audit.now_ms() / 1000,
                )
                .await
            }
            AuditTool::Search => {
                self.search
                    .call_at(args, self.audit.now_ms() / 1000, can_ask)
                    .await
            }
            AuditTool::Report => self.report.call(args),
            AuditTool::MonitorFindings => self.monitors.call(
                &self.engagement,
                &self.denylist,
                args,
                self.audit.now_ms() / 1000,
            ),
            AuditTool::Hunt => self.hunt.call(&self.fetch, args).await,
        };
        match outcome {
            Ok((result, facts)) => {
                self.audit.call(tool, mode, facts);
                Ok(CallToolResponse::Complete(result))
            }
            // Arguments that break the schema are a tool execution error, so the model sees
            // it and can fix the call (MCP 2026-07-28, tools, error handling). The detail is
            // the fixed text of the rule that failed. No value the client sent is in it.
            Err(e) if e.code == ErrorCode::INVALID_PARAMS => {
                self.audit
                    .refused(Some(tool), mode, manifest::INVALID_ARGUMENTS);
                Ok(CallToolResponse::Complete(invalid_arguments(&e.message)))
            }
            Err(e) => {
                self.audit.refused(Some(tool), mode, "internal_error");
                Err(e)
            }
        }
    }
}

/// The audit tool of a tool name, or `None` when the name is not one of ours.
fn tool_of(name: &str) -> Option<AuditTool> {
    Some(match name {
        manifest::ONION_STATUS => AuditTool::Status,
        manifest::ONION_FETCH => AuditTool::Fetch,
        manifest::ONION_VERIFY => AuditTool::Verify,
        manifest::ONION_SEARCH => AuditTool::Search,
        manifest::ONION_HUNT => AuditTool::Hunt,
        manifest::ONION_REPORT => AuditTool::Report,
        manifest::ONION_MONITOR_FINDINGS => AuditTool::MonitorFindings,
        _ => return None,
    })
}

/// The error result for arguments that break the input schema. Text only: like the stale-build
/// refusals it has no structured part, because the tool schemas describe results of calls that
/// ran. No budget is used and nothing is dialed before this.
fn invalid_arguments(detail: &str) -> CallToolResult {
    let value = json!({
        "status": manifest::INVALID_ARGUMENTS,
        "reason": manifest::INVALID_ARGUMENTS,
        "detail": detail,
        "retryable": false,
        "next_step": next_step::for_result(Some(manifest::INVALID_ARGUMENTS), None).code(),
    });
    CallToolResult::error(vec![ContentBlock::text(value.to_string())])
}

impl ServerHandler for OnionServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(
            ServerCapabilities::builder()
                .enable_tools()
                .enable_prompts()
                .enable_resources()
                .build(),
        )
        .with_server_info(
            Implementation::new(SERVER_NAME, SERVER_VERSION)
                .with_title(instructions::TITLE)
                .with_description(instructions::DESCRIPTION),
        )
        .with_instructions(instructions::TEXT)
    }

    async fn list_tools(
        &self,
        request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, McpError> {
        no_cursor(request.as_ref())?;
        Ok(ListToolsResult::with_all_items(self.tools.clone())
            .with_ttl_ms(STATIC_LIST_TTL_MS)
            .with_cache_scope(CacheScope::Public))
    }

    async fn list_prompts(
        &self,
        request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListPromptsResult, McpError> {
        no_cursor(request.as_ref())?;
        Ok(ListPromptsResult::with_all_items(prompts::list())
            .with_ttl_ms(STATIC_LIST_TTL_MS)
            .with_cache_scope(CacheScope::Public))
    }

    /// The three static documents of [`resources`], always the same. A kept evidence body is
    /// named by the `resource_link` block of the fetch that made it and read by its exact URI,
    /// so the list never changes as a side effect of another request (MCP 2026-07-28, resources,
    /// capabilities).
    async fn list_resources(
        &self,
        request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourcesResult, McpError> {
        no_cursor(request.as_ref())?;
        Ok(ListResourcesResult::with_all_items(resources::list())
            .with_ttl_ms(STATIC_LIST_TTL_MS)
            .with_cache_scope(CacheScope::Public))
    }

    /// Always empty: every resource has one fixed URI, or an evidence id that is in no list.
    async fn list_resource_templates(
        &self,
        request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListResourceTemplatesResult, McpError> {
        no_cursor(request.as_ref())?;
        Ok(ListResourceTemplatesResult::with_all_items(Vec::new())
            .with_ttl_ms(STATIC_LIST_TTL_MS)
            .with_cache_scope(CacheScope::Public))
    }

    /// Only the exact URI of a static document or of a kept body reads. The answer to anything
    /// else is fixed text, and the URI of the request is never echoed.
    async fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<ReadResourceResponse, McpError> {
        if let Some(doc) = resources::read(&request.uri) {
            return Ok(ReadResourceResult::new(vec![doc]).into());
        }
        let Some((gz, host)) = self.evidence.read(&request.uri) else {
            self.audit.refused(
                Some(AuditTool::Fetch),
                self.policy.mode(),
                "evidence_resource_unknown",
            );
            return Err(McpError::resource_not_found("no such resource", None));
        };
        self.audit.evidence_read(
            self.policy.mode(),
            &host,
            u64::try_from(gz.len()).unwrap_or(u64::MAX),
        );
        Ok(ReadResourceResult::new(vec![
            ResourceContents::blob(evidence::base64(&gz), request.uri)
                .with_mime_type(evidence::MIME),
        ])
        .into())
    }

    /// A prompt has no argument and no state. The messages are fixed and nothing of the request
    /// is echoed back.
    async fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<GetPromptResponse, McpError> {
        if request.arguments.as_ref().is_some_and(|a| !a.is_empty()) {
            return Err(McpError::invalid_params(
                "a prompt takes no arguments",
                None,
            ));
        }
        prompts::get(&request.name)
            .map(GetPromptResponse::from)
            .ok_or_else(|| McpError::invalid_params("unknown prompt", None))
    }

    /// A request whose params do not fit its method lands here, and the default answer is "method
    /// not found" with the method name. For a method this server serves the method exists and the
    /// shape is wrong (no name, a name that is not a string, arguments that are not an object),
    /// so the answer is invalid params with a fixed message. Any other method is "method not
    /// found". Nothing of the request is echoed, not even the method name: it has no length limit.
    async fn on_custom_request(
        &self,
        request: CustomRequest,
        _context: RequestContext<RoleServer>,
    ) -> Result<CustomResult, McpError> {
        let message = match request.method.as_str() {
            "prompts/get" => "a prompt takes a name and no arguments",
            // `rmcp` answers this one before the handler. `edge::FixedErrors` words it.
            "tools/call" => BAD_TOOL_CALL,
            "resources/read" => "a read takes a uri",
            "tools/list"
            | "prompts/list"
            | "resources/list"
            | "resources/templates/list"
            | "server/discover" => "the parameters do not fit this method",
            _ => {
                return Err(McpError::new(
                    ErrorCode::METHOD_NOT_FOUND,
                    "method not found",
                    None,
                ));
            }
        };
        Err(McpError::invalid_params(message, None))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        self.tools.iter().find(|t| t.name == name).cloned()
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, McpError> {
        // Fixed messages only. Nothing from the request is echoed back. What the client sent
        // for an approval (`input_responses`, `request_state`) is read only by the approval
        // store, which treats it as untrusted.
        let channel = Channel::of(&context, request.input_responses, request.request_state);
        // `notifications/cancelled` cancels `context.ct`. Dropping the call stops it at its next
        // await, which closes its connection and gives its byte reservation back (see
        // `reservation`). The transport sends no answer for a cancelled request, and the trail
        // gets one event in place of the one the call would have written.
        let work = self.dispatch(&request.name, request.arguments.as_ref(), channel);
        let response = tokio::select! {
            biased;
            () = context.ct.cancelled() => {
                self.audit
                    .refused(tool_of(&request.name), self.policy.mode(), REASON_CANCELLED);
                return Err(McpError::internal_error("the request was cancelled", None));
            }
            result = work => result?,
        };
        Ok(match response {
            CallToolResponse::Complete(result) => {
                CallToolResponse::Complete(for_version(result, context.protocol_version()))
            }
            other => other,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::audit::testing::{SharedBuf, fixed_clock, log};
    use onion_researcher_core::audit::verify as verify_chain;
    use onion_researcher_core::selfcheck::{CanaryOutcome, Item, Results, State};

    const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
    const DAY_MS: u64 = 86_400_000;
    /// 2023-11-14. Any fixed time works. Ages are relative to it.
    const BUILD: u64 = 1_700_000_000;

    /// A health that says the canary passed, so a call reaches the checks after it.
    fn ready_health() -> Arc<Health> {
        let h = Health::new();
        h.record_canary(onion_researcher_core::selfcheck::CanaryOutcome::Pass, 0);
        Arc::new(h)
    }

    fn block<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(f)
    }

    struct Rig {
        server: OnionServer,
        buf: SharedBuf,
        now_ms: Arc<AtomicU64>,
    }

    impl Rig {
        /// A server with `extra` policy text, the allowlisted `HOST`, no proxy, a
        /// build time of `epoch` and a clock that reads `BUILD` plus `age_ms`.
        fn new(extra: &str, epoch: Option<u64>, age_ms: u64) -> Rig {
            Rig::with_health(extra, epoch, age_ms, ready_health())
        }

        /// Like `new`, with this self-check state.
        fn with_health(extra: &str, epoch: Option<u64>, age_ms: u64, health: Arc<Health>) -> Rig {
            let text = format!("{extra}\n[[allow]]\nhost = \"{HOST}\"\n");
            let config = Config {
                policy: Policy::from_toml(&text).unwrap(),
                policy_sha256: Some(crate::hex::sha256_hex(text.as_bytes())),
            };
            let buf = SharedBuf::default();
            let now_ms = Arc::new(AtomicU64::new(BUILD * 1000 + age_ms));
            let audit = Arc::new(log(&buf, fixed_clock(Arc::clone(&now_ms))));
            let server = OnionServer::new(
                &config,
                None,
                Boot {
                    audit,
                    build_epoch: epoch,
                    image_mcp: None,
                    image_arti: None,
                    health,
                    denylist: Arc::new(Snapshot::none()),
                    catalogs: Arc::new(CatalogSet::none()),
                    engagement: Arc::new(EngagementState::Absent),
                    keys: SessionKeys {
                        subject: onion_researcher_core::engagement::SubjectKey::stable([1; 32]),
                        note: onion_researcher_core::engagement::NoteKey::per_start([2; 32]),
                        seal: None,
                    },
                    config_dir: std::path::PathBuf::from("/nonexistent"),
                    monitors: Arc::new(MonitorReader::none()),
                    signing_key: None,
                },
            )
            .unwrap();
            Rig {
                server,
                buf,
                now_ms,
            }
        }

        fn set_age(&self, age_ms: u64) {
            self.now_ms.store(BUILD * 1000 + age_ms, Ordering::SeqCst);
        }

        fn call(&self, name: &str, args: Value) -> Result<Value, McpError> {
            let obj = args.as_object().cloned();
            block(self.server.dispatch(name, obj.as_ref(), Channel::None)).map(|r| match r {
                CallToolResponse::Complete(r) => serde_json::to_value(r).unwrap(),
                _ => panic!("a tool call that cannot be asked returned a question"),
            })
        }

        fn status(&self) -> Value {
            self.call("onion_status", json!({})).unwrap()["structuredContent"].clone()
        }

        /// The `detail` of an `invalid_arguments` result. Fails on anything else.
        fn invalid(&self, name: &str, args: Value) -> String {
            let r = self.call(name, args).unwrap();
            assert_eq!(r["isError"], json!(true), "{r}");
            assert!(r.get("structuredContent").is_none_or(Value::is_null), "{r}");
            let v: Value = serde_json::from_str(r["content"][0]["text"].as_str().unwrap()).unwrap();
            assert_eq!(v["status"], "invalid_arguments", "{v}");
            assert_eq!(v["reason"], "invalid_arguments", "{v}");
            assert_eq!(v["retryable"], false, "{v}");
            assert_eq!(v["next_step"], "fix_arguments", "{v}");
            v["detail"].as_str().unwrap().to_owned()
        }

        /// How a fetch of the allowlisted host ended: `status` and `reason`.
        fn fetch_outcome(&self) -> (String, String) {
            let r = self
                .call("onion_fetch", json!({ "url": format!("http://{HOST}/") }))
                .unwrap();
            let e = &r["structuredContent"]["results"][0];
            (
                e["status"].as_str().unwrap().to_owned(),
                e["reason"].as_str().unwrap().to_owned(),
            )
        }

        /// How a search ended: `reason`. In strict mode a fresh search is refused for its mode.
        fn search_reason(&self, args: Value) -> String {
            let r = self.call("onion_search", args).unwrap();
            let v = &r["structuredContent"];
            assert_eq!(v["status"], "refused_policy", "{v}");
            v["reason"].as_str().unwrap().to_owned()
        }

        fn verify_refused_as_stale(&self) -> bool {
            let r = self
                .call("onion_verify", json!({ "address": HOST }))
                .unwrap();
            let refused = r["isError"] == json!(true);
            if refused {
                let text = r["content"][0]["text"].as_str().unwrap();
                let v: Value = serde_json::from_str(text).unwrap();
                assert_eq!(v["status"], "refused_policy");
                assert_eq!(v["reason"], "build_stale");
                assert_eq!(v["detail"], build_info::STALE_DETAIL);
                assert!(r.get("structuredContent").is_none_or(Value::is_null));
            } else {
                assert_eq!(r["structuredContent"]["address"], HOST);
            }
            refused
        }

        fn kinds(&self) -> Vec<String> {
            self.buf
                .lines()
                .iter()
                .map(|l| {
                    let v: Value = serde_json::from_str(l).unwrap();
                    v["kind"].as_str().unwrap().to_owned()
                })
                .collect()
        }

        fn count(&self, kind: &str) -> usize {
            self.kinds().iter().filter(|k| *k == kind).count()
        }
    }

    // ------------------------------------------------------------ CTR-05

    /// Fixed times on both sides of each limit. Control CTR-05.
    #[test]
    fn staleness_limits_hold_on_both_sides_for_every_tool() {
        // (age in ms, allow_stale, level, refused)
        let table = [
            (0, false, "ok", false),
            (89 * DAY_MS, false, "ok", false),
            (90 * DAY_MS - 1, false, "ok", false),
            (90 * DAY_MS, false, "warn", false),
            (180 * DAY_MS - 1, false, "warn", false),
            (180 * DAY_MS, false, "refuse", true),
            (1000 * DAY_MS, false, "refuse", true),
            (180 * DAY_MS - 1, true, "warn", false),
            (180 * DAY_MS, true, "warn", false),
            (1000 * DAY_MS, true, "warn", false),
        ];
        for (age, allow, level, refused) in table {
            let extra = if allow {
                "[staleness]\nallow_stale = true\n"
            } else {
                ""
            };
            let rig = Rig::new(extra, Some(BUILD), age);
            let build = rig.status()["build"].clone();
            assert_eq!(build["stale"], level, "age {age} allow {allow}");
            assert_eq!(build["overridden"], allow && age >= 180 * DAY_MS);
            assert_eq!(build["age_days"], age / DAY_MS);
            assert_eq!(build["build_epoch"], BUILD);
            let (status, reason) = rig.fetch_outcome();
            if refused {
                assert_eq!(
                    (status.as_str(), reason.as_str()),
                    ("refused_policy", "build_stale")
                );
            } else {
                // Past the age check the call reaches the proxy check: no proxy is set.
                assert_eq!(
                    (status.as_str(), reason.as_str()),
                    ("tor_unavailable", "proxy_not_configured"),
                    "age {age} allow {allow}"
                );
            }
            assert_eq!(
                rig.verify_refused_as_stale(),
                refused,
                "age {age} allow {allow}"
            );
            // Strict mode, so a search that passes the age check stops at its mode.
            let want = if refused {
                "build_stale"
            } else {
                "search_off_in_strict"
            };
            assert_eq!(
                rig.search_reason(json!({ "query": "anything" })),
                want,
                "age {age} allow {allow}"
            );
        }
    }

    #[test]
    fn a_refused_call_counts_nothing_against_the_budget() {
        let rig = Rig::new("", Some(BUILD), 200 * DAY_MS);
        let before = rig.status()["budget"].clone();
        rig.fetch_outcome();
        rig.verify_refused_as_stale();
        rig.search_reason(json!({ "query": "anything" }));
        assert_eq!(rig.status()["budget"], before);
        assert_eq!(rig.status()["build"]["stale"], "refuse");
    }

    #[test]
    fn a_stale_refusal_does_not_read_the_arguments() {
        let rig = Rig::new("", Some(BUILD), 200 * DAY_MS);
        // Bad arguments would be a JSON-RPC error on a fresh build.
        let r = rig.call("onion_fetch", json!({ "SECRET": 1 })).unwrap();
        assert_eq!(
            r["structuredContent"]["results"][0]["reason"],
            "build_stale"
        );
        assert_eq!(rig.search_reason(json!({ "SECRET": 1 })), "build_stale");
        assert!(!rig.buf.text().contains("SECRET"));
    }

    // A hunt on a build that is too old is refused before its arguments are read. The result and
    // the audit line both carry the budget.
    #[test]
    fn a_stale_build_refuses_a_hunt_and_reports_the_budget() {
        let rig = Rig::new("", Some(BUILD), 200 * DAY_MS);
        let r = rig.call("onion_hunt", json!({ "SECRET": 1 })).unwrap();
        assert_eq!(r["isError"], json!(true), "{r}");
        let v = &r["structuredContent"];
        assert_eq!(v["status"], "refused_policy", "{v}");
        assert_eq!(v["reason"], "build_stale", "{v}");
        assert_eq!(v["detail"], build_info::STALE_DETAIL, "{v}");
        assert!(v["budget"]["requests_left"].is_number(), "{v}");
        let last: Value = serde_json::from_str(rig.buf.lines().last().unwrap()).unwrap();
        assert_eq!(last["tool"], "onion_hunt", "{last}");
        assert_eq!(last["reason"], "build_stale", "{last}");
        assert!(last["budget"]["requests"].is_number(), "{last}");
        assert!(!rig.buf.text().contains("SECRET"));
        // Known-false: a fresh build does not refuse for age. With no engagement file it refuses
        // for that reason instead.
        let fresh = Rig::new("", Some(BUILD), 0);
        let r = fresh
            .call(
                "onion_hunt",
                json!({ "mode": "brand_exposure", "subject_id": "org-main" }),
            )
            .unwrap();
        assert_eq!(r["structuredContent"]["reason"], "no_engagement", "{r}");
    }

    #[test]
    fn a_build_with_no_time_is_unknown_and_never_refused() {
        let rig = Rig::new("", None, 100_000 * DAY_MS);
        let build = rig.status()["build"].clone();
        assert_eq!(
            build,
            json!({
                "build_epoch": null, "age_days": null, "stale": "unknown",
                "overridden": false, "clock_skew": false
            })
        );
        assert_eq!(rig.fetch_outcome().1, "proxy_not_configured");
        assert!(!rig.verify_refused_as_stale());
        assert_eq!(rig.count("staleness"), 0);
    }

    #[test]
    fn a_build_time_in_the_future_is_clock_skew_and_never_refused() {
        let rig = Rig::new("", Some(BUILD + 400 * 86_400), 0);
        let build = rig.status()["build"].clone();
        assert_eq!(build["stale"], "ok");
        // The age is not known under skew. A 0 would read as "built today".
        assert_eq!(build["age_days"], Value::Null);
        assert_eq!(build["clock_skew"], true);
        assert_eq!(rig.fetch_outcome().1, "proxy_not_configured");
    }

    #[test]
    fn clock_skew_is_audited_once_per_run_and_never_refuses() {
        let rig = Rig::new("", Some(BUILD + 400 * 86_400), 0);
        assert_eq!(rig.kinds(), ["config_bound", "staleness"]);
        let line = rig.buf.lines()[1].clone();
        assert!(line.contains("\"reason\":\"clock_skew\""), "{line}");
        for _ in 0..3 {
            rig.status();
            rig.fetch_outcome();
        }
        assert_eq!(rig.count("staleness"), 1, "{:?}", rig.kinds());
        // Without skew there is no such event.
        let rig = Rig::new("", Some(BUILD), 5 * DAY_MS);
        rig.status();
        assert_eq!(rig.count("staleness"), 0);
        // Skew first seen on a later call (the clock steps back): one event then.
        rig.set_age(0);
        rig.now_ms
            .store((BUILD - 10 * 86_400) * 1000, Ordering::SeqCst);
        rig.status();
        rig.status();
        assert_eq!(rig.count("staleness"), 1);
        assert_eq!(rig.status()["build"]["stale"], "ok");
    }

    #[test]
    fn the_clock_is_read_on_every_call_not_only_at_start() {
        let rig = Rig::new("", Some(BUILD), 0);
        assert_eq!(rig.fetch_outcome().1, "proxy_not_configured");
        rig.set_age(181 * DAY_MS);
        assert_eq!(rig.fetch_outcome().1, "build_stale");
        assert!(rig.verify_refused_as_stale());
        // Each call is judged on the clock as it reads then.
        rig.set_age(10 * DAY_MS);
        assert_eq!(rig.fetch_outcome().1, "proxy_not_configured");
    }

    #[test]
    fn warn_is_audited_once_per_change() {
        let rig = Rig::new("", Some(BUILD), 95 * DAY_MS);
        // Already old at start: the event comes right after the start event.
        assert_eq!(rig.kinds(), ["config_bound", "staleness"]);
        rig.status();
        rig.fetch_outcome();
        assert_eq!(rig.count("staleness"), 1, "repeated: {:?}", rig.kinds());
        let line = rig.buf.lines()[1].clone();
        assert!(line.contains("\"reason\":\"build_stale_warn\""), "{line}");

        // Young at start, then the clock passes 90 days: one event at the first call after it.
        let rig = Rig::new("", Some(BUILD), 10 * DAY_MS);
        rig.status();
        assert_eq!(rig.count("staleness"), 0);
        rig.set_age(91 * DAY_MS);
        rig.status();
        rig.status();
        assert_eq!(rig.count("staleness"), 1);
    }

    #[test]
    fn an_overridden_refusal_is_audited_as_overridden() {
        let rig = Rig::new(
            "[staleness]\nallow_stale = true\n",
            Some(BUILD),
            300 * DAY_MS,
        );
        let line = rig.buf.lines()[1].clone();
        assert!(line.contains("\"kind\":\"staleness\""), "{line}");
        assert!(
            line.contains("\"reason\":\"build_stale_overridden\""),
            "{line}"
        );
    }

    #[test]
    fn a_stale_refusal_is_one_refusal_event_with_its_reason() {
        let rig = Rig::new("", Some(BUILD), 200 * DAY_MS);
        rig.fetch_outcome();
        rig.verify_refused_as_stale();
        let lines = rig.buf.lines();
        assert_eq!(rig.kinds(), ["config_bound", "refusal", "refusal"]);
        for (line, tool) in lines[1..].iter().zip(["onion_fetch", "onion_verify"]) {
            assert!(line.contains(&format!("\"tool\":\"{tool}\"")), "{line}");
            assert!(line.contains("\"reason\":\"build_stale\""), "{line}");
        }
    }

    // ------------------------------------------------------------- audit

    #[test]
    fn the_start_event_binds_policy_manifest_images_and_build_time() {
        let rig = Rig::new("", Some(BUILD), 0);
        let v: Value = serde_json::from_str(&rig.buf.lines()[0]).unwrap();
        assert_eq!(v["kind"], "config_bound");
        assert_eq!(v["mode"], "strict");
        let c = &v["config"];
        assert_eq!(c["manifest"], manifest::hash(&manifest::tools()));
        assert_eq!(c["policy"].as_str().unwrap().len(), 64);
        assert_eq!(c["image_mcp"], "unknown");
        assert_eq!(c["image_arti"], "unknown");
        assert_eq!(c["build_epoch"], BUILD);
        let rig = Rig::new("", None, 0);
        let v: Value = serde_json::from_str(&rig.buf.lines()[0]).unwrap();
        assert_eq!(v["config"]["build_epoch"], "unknown");
    }

    #[test]
    fn every_call_writes_exactly_one_event_and_the_chain_verifies() {
        let rig = Rig::new("", Some(BUILD), 0);
        rig.status();
        rig.call("onion_verify", json!({ "address": HOST }))
            .unwrap();
        rig.fetch_outcome();
        // Bad arguments are an error result and an unknown tool is a protocol error. Both are
        // refusals in the trail.
        rig.invalid("onion_fetch", json!({}));
        rig.invalid("onion_status", json!({ "x": 1 }));
        assert!(rig.call("onion_nope", json!({})).is_err());
        assert_eq!(
            rig.kinds(),
            [
                "config_bound",
                "tool_call",
                "tool_call",
                "tool_call",
                "refusal",
                "refusal",
                "refusal"
            ]
        );
        let lines = rig.buf.lines();
        assert!(lines[4].contains("\"reason\":\"invalid_arguments\""));
        assert!(lines[5].contains("\"reason\":\"invalid_arguments\""));
        assert!(lines[6].contains("\"reason\":\"unknown_tool\""));
        assert!(
            !lines[6].contains("\"tool\":"),
            "an unknown name is not logged"
        );
        assert!(!rig.buf.text().contains("onion_nope"));
        // The verify event carries a host hash and no address.
        assert!(lines[2].contains("\"host\":\""));
        assert!(!rig.buf.text().contains(".onion"));
        verify_chain(lines.iter().map(String::as_str)).unwrap();
    }

    #[test]
    fn the_fetch_event_has_status_reason_and_budget() {
        let rig = Rig::new("", Some(BUILD), 0);
        rig.fetch_outcome();
        let line = rig.buf.lines()[1].clone();
        let v: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["tool"], "onion_fetch");
        assert_eq!(v["mode"], "strict");
        assert_eq!(v["status"], "tor_unavailable");
        assert_eq!(v["reason"], "proxy_not_configured");
        assert_eq!(v["host"].as_str().unwrap().len(), 16);
        assert!(v["budget"]["requests"].as_u64().unwrap() > 0);
    }

    // ------------------------------------------------------------ status

    /// The keys of a value equal the declared properties, at every depth.
    fn assert_same_keys(path: &str, value: &Value, schema: &Value) {
        let (Some(obj), Some(props)) = (value.as_object(), schema["properties"].as_object()) else {
            return;
        };
        let mut got: Vec<&String> = obj.keys().collect();
        let mut want: Vec<&String> = props.keys().collect();
        got.sort();
        want.sort();
        assert_eq!(got, want, "keys at {path:?}");
        for (k, v) in obj {
            assert_same_keys(&format!("{path}/{k}"), v, &props[k]);
        }
    }

    #[test]
    fn status_output_has_exactly_the_declared_fields() {
        let rig = Rig::new("", Some(BUILD), 100 * DAY_MS);
        let schema =
            Value::Object((**manifest::tools()[0].output_schema.as_ref().unwrap()).clone());
        let status = rig.status();
        assert_same_keys("", &status, &schema);
        assert_eq!(status["build"]["stale"], "warn");
    }

    /// A health in the state after a start that passed items 1 to 4 and 6.
    fn started_health() -> Arc<Health> {
        let h = Health::new();
        let mut r = Results::pending();
        for item in Item::ALL {
            r.set(item, State::Pass);
        }
        h.set_startup(r);
        Arc::new(h)
    }

    #[test]
    fn status_reports_tor_and_every_self_check_item() {
        let h = started_health();
        h.record_canary(CanaryOutcome::Pass, BUILD * 1000);
        let rig = Rig::with_health("", Some(BUILD), 42_000, h);
        let status = rig.status();
        assert_eq!(
            status["tor"],
            json!({ "state": "ready", "last_canary_ok_seconds_ago": 42, "last_failure": "none" })
        );
        let list = status["self_check"].as_array().unwrap();
        let ids: Vec<&str> = list.iter().map(|e| e["id"].as_str().unwrap()).collect();
        let want: Vec<&str> = Item::ALL.iter().map(|i| i.code()).collect();
        assert_eq!(ids, want);
        for (entry, item) in list.iter().zip(Item::ALL) {
            assert_eq!(entry["item"], item.plan_item(), "{}", item.code());
            assert_eq!(entry["state"], "pass", "{}", item.code());
        }
    }

    #[test]
    fn status_reports_the_sandbox_state_the_kernel_abi_and_whether_it_was_required() {
        // Table: every state, with and without the option. `onion_status` repeats what the start
        // recorded and adds nothing.
        let cases = [
            (sandbox::State::Enforced, Some(3), true),
            (sandbox::State::Partial, Some(1), false),
            (sandbox::State::Unavailable, None, false),
            (sandbox::State::Failed, None, true),
            (sandbox::State::NotApplied, None, false),
        ];
        for (state, abi, required) in cases {
            let h = started_health();
            h.set_sandbox(
                sandbox::Report {
                    state,
                    kernel_abi: abi,
                },
                required,
            );
            let status = Rig::with_health("", Some(BUILD), 0, h).status();
            assert_eq!(
                status["sandbox"],
                json!({ "landlock": { "state": state.code(), "kernel_abi": abi, "required": required } }),
                "{state:?}"
            );
        }
    }

    #[test]
    fn status_shows_pending_failed_and_unavailable_states() {
        // Nothing has run: every item is pending and Tor is bootstrapping.
        let rig = Rig::with_health("", Some(BUILD), 0, Arc::new(Health::new()));
        let status = rig.status();
        assert_eq!(status["tor"]["state"], "bootstrapping");
        assert_eq!(status["tor"]["last_canary_ok_seconds_ago"], Value::Null);
        assert!(
            status["self_check"]
                .as_array()
                .unwrap()
                .iter()
                .all(|e| e["state"] == "pending")
        );
        // The canary failed before it ever passed: still bootstrapping, item failed.
        let h = started_health();
        h.record_canary(CanaryOutcome::ClockSkew, 1);
        let status = Rig::with_health("", Some(BUILD), 0, h).status();
        assert_eq!(status["tor"]["state"], "bootstrapping");
        assert_eq!(status["tor"]["last_failure"], "clock_skew");
        let canary = &status["self_check"][7];
        assert_eq!(
            (canary["id"].clone(), canary["state"].clone()),
            (json!("tor_canary"), json!("fail"))
        );
        // It passed once and then failed: unavailable.
        let h = started_health();
        h.record_canary(CanaryOutcome::Pass, 1);
        h.record_canary(CanaryOutcome::Unreachable, 2);
        let status = Rig::with_health("", Some(BUILD), 0, h).status();
        assert_eq!(status["tor"]["state"], "unavailable");
        assert_eq!(status["tor"]["last_failure"], "unreachable");
        // A failed startup item shows as failed.
        let h = Health::new();
        let mut r = Results::pending();
        r.set(Item::NoDefaultRoute, State::Fail);
        h.set_startup(r);
        let status = Rig::with_health("", Some(BUILD), 0, Arc::new(h)).status();
        let route = &status["self_check"][5];
        assert_eq!(
            (route["id"].clone(), route["state"].clone()),
            (json!("no_default_route"), json!("fail"))
        );
    }

    // ------------------------------------------------------------ canary gate

    /// A fetch of the allowlisted host: status, reason and whether anything was counted.
    fn gated_fetch(health: Arc<Health>) -> (String, String, Value) {
        let rig = Rig::with_health("", Some(BUILD), 0, health);
        let (status, reason) = rig.fetch_outcome();
        (status, reason, rig.status()["budget"].clone())
    }

    #[test]
    fn fetch_is_tor_bootstrapping_until_the_canary_has_passed() {
        let full = Rig::new("", Some(BUILD), 0).status()["budget"].clone();
        for first_outcome in [
            None,
            Some(CanaryOutcome::Unreachable),
            Some(CanaryOutcome::BadResponse),
            Some(CanaryOutcome::ClockSkew),
        ] {
            let h = started_health();
            if let Some(o) = first_outcome {
                h.record_canary(o, 1);
            }
            let (status, reason, budget) = gated_fetch(h);
            assert_eq!(
                (status.as_str(), reason.as_str()),
                ("tor_bootstrapping", "canary_pending"),
                "{first_outcome:?}"
            );
            // A call that cannot run costs nothing.
            assert_eq!(budget, full, "{first_outcome:?}");
        }
    }

    #[test]
    fn fetch_is_tor_unavailable_after_a_pass_and_a_later_failure() {
        let h = started_health();
        h.record_canary(CanaryOutcome::Pass, 1);
        h.record_canary(CanaryOutcome::Unreachable, 2);
        let (status, reason, _) = gated_fetch(h.clone());
        assert_eq!(
            (status.as_str(), reason.as_str()),
            ("tor_unavailable", "canary_failed")
        );
        // The next pass opens it again. With no proxy the call reaches the proxy check.
        h.record_canary(CanaryOutcome::Pass, 3);
        let (status, reason, _) = gated_fetch(h);
        assert_eq!(
            (status.as_str(), reason.as_str()),
            ("tor_unavailable", "proxy_not_configured")
        );
    }

    /// The `https_certificate` object of a call that asks for the check, and the budget after.
    fn https_check(rig: &Rig, address: &str) -> (Value, Value) {
        let r = rig
            .call(
                "onion_verify",
                json!({ "address": address, "checks": ["https_certificate"] }),
            )
            .unwrap();
        let v = r["structuredContent"].clone();
        // The offline answer is there whatever the check did, and a check with no report is
        // still listed as not run.
        assert!(v["address"] == address || v["address"].is_null());
        assert!(v["level"] == "unverified" || v["level"] == "invalid");
        (v, rig.status()["budget"].clone())
    }

    #[test]
    fn the_certificate_check_meets_the_gates_of_a_fetch_and_costs_nothing_when_refused() {
        let full = Rig::new("", Some(BUILD), 0).status()["budget"].clone();
        let failed = started_health();
        failed.record_canary(CanaryOutcome::Pass, 1);
        failed.record_canary(CanaryOutcome::Unreachable, 2);
        let cases = [
            (
                started_health(),
                HOST,
                "tor_bootstrapping",
                "canary_pending",
            ),
            (failed, HOST, "tor_unavailable", "canary_failed"),
            // Ready, with no proxy configured: the call reaches the proxy check.
            (
                ready_health(),
                HOST,
                "tor_unavailable",
                "proxy_not_configured",
            ),
            // Policy comes first: a host that is not listed never meets Tor's state.
            (
                started_health(),
                "kqkhhtu5jdsk7brqd3gfttdr7o2h76roecx6do4fzdlpz4xta23tupid.onion",
                "refused_policy",
                "host_not_allowed",
            ),
        ];
        for (health, host, status, reason) in cases {
            let rig = Rig::with_health("", Some(BUILD), 0, health);
            let (v, budget) = https_check(&rig, host);
            let c = &v["https_certificate"];
            assert_eq!(
                (c["status"].as_str(), c["reason"].as_str()),
                (Some(status), Some(reason)),
                "{c}"
            );
            assert!(c.get("trust").is_none() && c.get("certificates").is_none());
            assert!(
                v["checks_not_run"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("https_certificate"))
            );
            assert_eq!(budget, full, "{status}");
        }
    }

    #[test]
    fn the_certificate_check_needs_a_valid_address_and_a_known_name() {
        let rig = Rig::new("", Some(BUILD), 0);
        let (v, budget) = https_check(&rig, "not-an-address.onion");
        let c = &v["https_certificate"];
        assert_eq!(
            (
                c["status"].as_str(),
                c["reason"].as_str(),
                c["next_step"].as_str()
            ),
            (
                Some("not_run"),
                Some("invalid_address"),
                Some("fix_arguments")
            )
        );
        assert_eq!(budget, rig.status()["budget"]);
        // No check asked for: no object, and every network check is still listed.
        let r = rig
            .call("onion_verify", json!({ "address": HOST }))
            .unwrap();
        let v = &r["structuredContent"];
        assert!(v.get("https_certificate").is_none());
        assert_eq!(v["checks_not_run"].as_array().unwrap().len(), 4);
        for bad in [json!(["omg"]), json!("https_certificate"), json!([1])] {
            rig.invalid("onion_verify", json!({ "address": HOST, "checks": bad }));
        }
    }

    #[test]
    fn the_canary_gate_never_hides_a_policy_refusal_and_verify_is_not_gated() {
        let rig = Rig::with_health("", Some(BUILD), 0, started_health());
        // An address that is not on the allowlist is refused by policy, not by Tor's state.
        let other = "http://kqkhhtu5jdsk7brqd3gfttdr7o2h76roecx6do4fzdlpz4xta23tupid.onion/";
        let r = rig.call("onion_fetch", json!({ "url": other })).unwrap();
        assert_eq!(
            r["structuredContent"]["results"][0]["status"],
            "refused_policy"
        );
        // `onion_verify` is offline and works while Tor is bootstrapping.
        let r = rig
            .call("onion_verify", json!({ "address": HOST }))
            .unwrap();
        assert_eq!(r["structuredContent"]["address"], HOST);
    }

    #[test]
    fn status_head_is_the_chain_head_including_its_own_event() {
        let rig = Rig::new("", Some(BUILD), 0);
        let first = rig.status()["audit_chain_head"].clone();
        let lines = rig.buf.lines();
        let head = verify_chain(lines.iter().map(String::as_str)).unwrap();
        assert_eq!(first, head.to_hex());
        // A second call moves the head.
        let second = rig.status()["audit_chain_head"].clone();
        assert_ne!(first, second);
    }

    #[test]
    fn status_budget_starts_at_the_policy_limits_and_takes_no_arguments() {
        let rig = Rig::new("[budget.session]\nmax_requests = 7\n", Some(BUILD), 0);
        assert_eq!(rig.status()["budget"]["requests_left"], 7);
        assert_eq!(
            rig.invalid("onion_status", json!({ "verbose": true })),
            "this tool takes no arguments"
        );
        // An empty object is the same as no arguments.
        assert!(rig.call("onion_status", json!({})).is_ok());
    }

    // -------------------------------------------------- environment values

    #[test]
    fn image_digests_accept_only_the_release_form_or_unset() {
        let good = format!("sha256:{}", "ab".repeat(32));
        let name = "ONION_IMAGE_DIGEST_MCP";
        let os = |s: &str| Some(std::ffi::OsString::from(s));
        assert_eq!(image_digest(name, None), Ok(None));
        assert_eq!(image_digest(name, os("")), Ok(None));
        assert_eq!(image_digest(name, os("unknown")), Ok(None));
        assert_eq!(
            image_digest(name, os(&good)),
            Ok(Digest::from_hex(&"ab".repeat(32)))
        );
        // Known-false: each must stop the start, and the message must not echo the value.
        for bad in [
            "ab".repeat(32),
            format!("sha256:{}", "AB".repeat(32)),
            format!("sha256:{}", "ab".repeat(31)),
            format!("sha512:{}", "ab".repeat(32)),
            "sha256:".to_owned(),
            "latest".to_owned(),
            format!("{good} "),
        ] {
            let e = image_digest(name, os(&bad)).unwrap_err();
            assert!(
                e.contains(name) && !e.contains("latest") && !e.contains("abab"),
                "{e}"
            );
        }
    }
}

#[cfg(test)]
mod link_tests {
    use super::*;

    fn with_link() -> CallToolResult {
        let mut r = CallToolResult::success(vec![ContentBlock::text("t")]);
        r.content.extend(crate::evidence::resource_link(&json!({
            "resource": { "uri": "onion-evidence://0123456789abcdef0123456789abcdef", "bytes": 5 }
        })));
        r
    }

    /// The link is dropped for a session older than 2025-06-18 only. A session with no known
    /// version keeps it: that case does not happen (`initialize` and `_meta` both set a version),
    /// and a link that a client does not know is less harm than a body nobody can find.
    #[test]
    fn the_link_goes_only_to_known_versions_of_2025_06_18_and_newer() {
        let rows = [
            (Some(ProtocolVersion::V_2024_11_05), 1),
            (Some(ProtocolVersion::V_2025_03_26), 1),
            (Some(ProtocolVersion::V_2025_06_18), 2),
            (Some(ProtocolVersion::V_2025_11_25), 2),
            (Some(ProtocolVersion::V_2026_07_28), 2),
            (None, 2),
        ];
        for (version, blocks) in rows {
            let got = for_version(with_link(), version.clone());
            assert_eq!(got.content.len(), blocks, "{version:?}");
        }
    }
}

#[cfg(test)]
mod stderr_code_tests {
    use rmcp::model::{EmptyResult, ErrorData, ServerResult};
    use rmcp::transport::async_rw::AsyncRwTransport;

    use super::*;

    type Pipe = AsyncRwTransport<rmcp::RoleServer, tokio::io::Empty, tokio::io::Sink>;

    const GUIDE: &str = include_str!("../../../docs/reference/status-and-startup.md");

    #[test]
    fn each_start_error_has_its_own_fixed_code_and_the_guide_lists_it() {
        let io = std::io::Error::other("marker");
        let cases = [
            (
                ServerInitializeError::ExpectedInitializeRequest(None),
                "session_start_unexpected_message",
            ),
            (
                ServerInitializeError::UnexpectedInitializeResponse(ServerResult::EmptyResult(
                    EmptyResult {},
                )),
                "session_start_bad_response",
            ),
            (
                ServerInitializeError::InitializeFailed(ErrorData::internal_error("marker", None)),
                "session_start_initialize_failed",
            ),
            (
                ServerInitializeError::transport::<Pipe>(io, "marker"),
                "session_start_transport_error",
            ),
            (ServerInitializeError::Cancelled, "session_start_cancelled"),
        ];
        for (error, code) in cases {
            assert_eq!(start_error_code(&error), code);
            assert!(GUIDE.contains(&format!("`{code}`")), "{code} is not listed");
        }
        assert_eq!(
            start_error_code(&ServerInitializeError::ConnectionClosed("marker".into())),
            "session_start_connection_closed"
        );
        for code in ["session_start_failed", "session_failed"] {
            assert!(GUIDE.contains(&format!("`{code}`")), "{code} is not listed");
        }
    }

    #[test]
    fn a_task_that_fails_gives_a_fixed_code() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let failed = rt.block_on(async { tokio::spawn(async { panic!("marker") }).await });
        assert_eq!(task_end::<()>(failed), Err("session_failed"));
        // Known-false: a task that ends well is no error.
        let ended = rt.block_on(async { tokio::spawn(async {}).await });
        assert_eq!(task_end(ended), Ok(()));
    }
}
