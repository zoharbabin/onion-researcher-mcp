//! `onion_fetch`. Plan 7.2, 8.1, 9.3, 9.6 and 17.
//!
//! Order of a call, fixed:
//!
//! 1. Check the arguments (wrong shape is a JSON-RPC error with a fixed message).
//! 2. Parse the URL. Then `redact: "off"` needs `[output] allow_unredacted` in the policy
//!    (`refused_policy`, `redaction_off_not_permitted`).
//! 3. Policy decision, the scheme and port pairing, and the rule on query strings
//!    for hosts not on the allowlist. In `discover` mode an unlisted host passes this step and
//!    waits for step 6b.
//! 4. The denylist (`refused_denylist`, `denylist_hit`). After the policy decision, so a host
//!    the policy already refuses says nothing about the list.
//! 5. Outbound scanner on the URL and the query. Then the engagement check (plan 9.3, last
//!    row): the path and query string of the URL must hold no protected term of the engagement
//!    (`refused_outbound_secret`, reason `protected_term`, one code for every class of term, or
//!    `engagement_invalid` when `engagement.toml` is broken). The `query` argument is not read:
//!    the server only searches the page text with it and sends it nowhere. The check runs for a
//!    URL a caller gave, not for the URLs of a hunt or a check of `onion_verify`, which the
//!    server builds. Every redirect hop is checked the same way.
//! 6. Tor must be usable: the startup canary has passed and the last check did
//!    not fail (`tor_bootstrapping`, `tor_unavailable`). Then a proxy must be
//!    configured.
//!    Step 6b is approval (`discover` mode, unlisted host). A person is asked only now,
//!    after every check that needs no person, so a call that would be refused anyway never
//!    asks. A host a person approved earlier passes at once. A redirect hop never asks.
//! 7. Session budget. Bytes are reserved up front. Redirect hops reserve their host
//!    through the session's allow rule (policy, query rule, scanner and denylist), so a hop to a
//!    new host, or to a denied one, can be refused.
//! 8. `Session::fetch` (the only step that dials).
//! 9. `core::present_with` (sanitize, redact, sanitize, optional indicators), then the typed
//!    result. The body hash and the text hash are in every fetched result. With
//!    `if_changed_from` the new text hash is compared with the caller's hash after the fetch:
//!    the request carries no validator (plan 7.2). With `evidence`, a record of the fetch is
//!    built, signed when a key is set, and the raw body is kept as a compressed resource.
//! 10. `second_fetch` (with `evidence` only): a second request for the same URL on new circuits.
//!     It reserves its own request and bytes from the budget, so it costs a second request, and
//!     it is skipped (never refused as a whole) when the budget or the call time does not allow
//!     it. The record then says why.
//!
//! A call that stops at step 2 to 7 never opens a socket. Results carry a typed
//! status and a fixed detail text. Network text appears only in the framed
//! `content`, in the sanitized `title`, link `text` and `path` and `content_type` (each value is
//! its own block with the nonce of the call, see [`framed`]), in the checked values of `extract`,
//! and in the fields of the evidence record, and none of it in sealed mode.

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, InputRequiredResult, JsonObject};
use serde_json::{Map, Value, json};

use crate::approvals::{Approvals, Channel, Clearance, Grant};
use crate::audit::{AuditLog, Facts};
use crate::build_info::{STALE_DETAIL, STALE_REASON};
use crate::catalogs::CatalogSet;
use crate::denylist::Snapshot;
use crate::engagement::EngagementState;
use crate::evidence::{self, Kit};
use crate::extract_view;
use crate::hex::{random_hex, sha256, sha256_hex};
use crate::manifest::{DEFAULT_MAX_LENGTH, MAX_LINK_OFFSET, MAX_MAX_LENGTH, MAX_OFFSET};
use crate::reservation::Reservation;
use crate::selfcheck::{Gate, Health};
use crate::session_scope::SessionState;
use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::approval;
use onion_researcher_core::audit::{Digest, RedactionFact};
use onion_researcher_core::budget::{Left, Tracker};
use onion_researcher_core::change;
use onion_researcher_core::evidence::{self as core_evidence, Record, Second, Seen};
use onion_researcher_core::frame::{self, Source};
use onion_researcher_core::next_step;
use onion_researcher_core::outbound;
use onion_researcher_core::policy::{
    Decision, DenylistMode, Mode, Policy, Redaction as PolicyRedaction, Refusal,
};
use onion_researcher_core::present::{self, OutputMode};
use onion_researcher_core::redact::{self, Class, OffPermit};
use onion_researcher_core::sanitize;
use onion_researcher_core::status::Status;
use onion_researcher_core::url::{OnionUrl, UrlError};
use onion_researcher_net::client::{
    ConnectError, FetchError, Fetcher, Limits, Method, Outcome, Page,
};
use onion_researcher_net::isolation::IsolationBook;
use onion_researcher_net::limiter::{Blocked, Limiter, LimiterConfig};
use onion_researcher_net::remote::Upstream;
use onion_researcher_net::session::{
    AllowFn, Failure, MAX_ATTEMPTS, Report, Session, SessionConfig, Stop, proxy_unreachable,
};
use onion_researcher_net::socks::SocksError;
use onion_researcher_net::tls::Probe;

/// The `warnings` entry for a page whose text hit the sanitizer pass limit.
const WARN_SANITIZER_LIMIT: &str = "sanitizer_limit";
/// The `warnings` entry on a result when the policy level was applied because the call asked for a
/// weaker one.
const WARN_REDACT_FLOOR: &str = "redact_floor_applied";
/// Reason of a denylist refusal. Fixed text: it names no host.
const REASON_DENYLIST: &str = "denylist_hit";
/// Warning of a result about a host on the denylist, in `tag` mode.
pub const WARN_DENYLISTED: &str = "denylisted_host";
/// A listed host sat in the middle of a redirect chain. It was read on the way.
const WARN_DENYLISTED_HOP: &str = "denylisted_hop";
/// Reason when `discover` or `open` meets an unlisted host and no list can be relied on.
const REASON_DENYLIST_UNTRUSTED: &str = "denylist_untrusted";
/// Reason when `engagement.toml` is present and did not load, so the protected terms are unknown.
const HOLD_ENGAGEMENT_INVALID: &str = "engagement_invalid";
const REASON_REDACTION_OFF: &str = "redaction_off_not_permitted";
/// Links listed in one result. The rest are counted in `links_total` and reached with
/// `link_offset`.
const MAX_LINKS_SHOWN: usize = 100;
/// Longest `content_type` shown, in characters.
const MAX_CONTENT_TYPE_CHARS: usize = 64;
/// A second fetch starts only this early in a call, so two fetches of 60 seconds each stay inside
/// the 90 second limit of a tool call (plan 7.2).
const SECOND_FETCH_LATEST: Duration = Duration::from_secs(30);

pub struct FetchTool {
    policy: Policy,
    /// `None` when no proxy address is configured. Every fetch then ends in
    /// `tor_unavailable`, after the same checks, without a socket.
    session: Option<Session>,
    budget: Arc<Mutex<Tracker>>,
    /// The canary state. A call that passes the policy checks still ends in
    /// `tor_bootstrapping` or `tor_unavailable` when Tor is not usable.
    health: Arc<Health>,
    /// Canary passes already seen by a call. See `call`.
    canary_seen: AtomicU64,
    /// Judged before every request and every redirect hop. No list denies nothing.
    denylist: Arc<Snapshot>,
    /// Hosts a person approved in `discover` mode. Empty in the other modes.
    approvals: Arc<Approvals>,
    /// The signing key, the body store and the image digests for `evidence`.
    evidence: Kit,
    /// Line sketches of the texts this session fetched, for `if_changed_from`.
    memory: Mutex<change::Memory>,
    /// The engagement and the declared subjects, for the protected-term check. `None` protects
    /// nothing, like a missing file.
    engagement: Option<Protected>,
}

/// What the protected-term check reads: the engagement file, and the subjects that an agent
/// declared in this session (control ENG-04: a declared person name is protected too).
#[derive(Clone)]
struct Protected {
    engagement: Arc<EngagementState>,
    session: Arc<SessionState>,
}

/// What a call returns: the result, or (multi round-trip approval) the question for the client.
pub enum Reply {
    Done(CallToolResult),
    Ask(Box<InputRequiredResult>),
}

/// The text of one page a hunt fetched.
pub struct HuntPage {
    /// The whole text after the sanitizer, redaction and the sanitizer again. Untrusted.
    pub text: String,
    /// The page was cut by the size cap or the extractor. The text is incomplete.
    pub truncated: bool,
    /// SHA-256 of `text`.
    pub content: Digest,
    pub redaction: redact::RedactReport,
    /// The redaction level of this fetch, after the policy floor. A hunt that read the page
    /// before redaction redacts its excerpts at this level.
    pub level: redact::Level,
    /// Set when a redirect led to another host: the one that served the page. A parsed host,
    /// never text from the page.
    pub final_host: Option<String>,
    /// Only when the caller asked: the page text after the sanitizer and before redaction. It
    /// stays in memory, a credential hunt reads it, and only a masked address of it may leave.
    pub unredacted: Option<String>,
    /// What the links of the page hold that the text does not: the onion hosts they point to,
    /// and whether a link has a target the extractor drops (see [`present::LinkFacts`]).
    pub links: present::LinkFacts,
}

/// What a hunt asks of one fetch, and where the page goes.
#[derive(Default)]
struct Capture {
    /// Also keep the text before redaction.
    keep_unredacted: bool,
    page: Option<HuntPage>,
    spend: Option<Spend>,
    /// Keep the raw body, at most this many bytes plus one, and do none of the text work. A
    /// redirect is not followed: no hop is dialed. For the OMG files, whose signature covers the
    /// exact bytes.
    raw_limit: Option<usize>,
    raw: Option<RawPage>,
    /// The time the caller has left. The fetch gets no more than that, and no more than the
    /// deadline of one request.
    within: Option<Duration>,
}

/// The answer to a raw fetch: whatever page came back, before any text work.
pub struct RawPage {
    /// The HTTP status.
    pub status: u16,
    /// The body as read, at most the limit plus one byte. Untrusted.
    pub body: Vec<u8>,
    /// The transport cut the body at its own size cap.
    pub truncated: bool,
    /// The media type is not one this server reads, so there is no body.
    pub other_type: bool,
    /// The `charset` of the media type, lower case, as the transport read it.
    pub charset: Option<String>,
}

/// What [`FetchTool::fetch_raw`] returns.
pub struct RawFetch {
    /// The facts the audit line of this fetch uses.
    pub facts: Facts,
    /// Set when a page came back, with any status.
    pub page: Option<RawPage>,
    /// The denylist warning of this fetch, if any.
    pub warning: Option<&'static str>,
}

/// What [`FetchTool::fetch_for_hunt`] returns.
pub struct HuntFetch {
    /// The facts the audit line of this fetch uses: host, status, reason, bytes, budget.
    pub facts: Facts,
    /// Set only when the page was fetched with a 2xx status.
    pub page: Option<HuntPage>,
    /// Fixed warning codes of the result, such as `denylist_untrusted`.
    pub warnings: Vec<String>,
}

/// What one fetch of a hunt took from the session budget.
pub(crate) struct Spend {
    /// The host asked about.
    pub host: String,
    /// The hosts of the redirect hops that the rule let through.
    pub hops: Vec<String>,
    /// Dials beyond the first.
    pub extra_requests: u32,
    /// Body bytes.
    pub bytes: u64,
}

/// What [`FetchTool::look_at_certificates`] returns.
pub struct CertLook {
    /// What the server showed, or the status and fixed reason of a call that did not get there.
    pub probe: Result<Probe, (Status, &'static str)>,
    /// The denylist warning of this call, as every fetch result carries it.
    pub warning: Option<&'static str>,
    /// Dials of the look: 1 once the budget was charged, 0 when no dial was made. A look that a
    /// breaker or the deadline stopped before its dial has charged the budget 1 and says 0 here,
    /// as a fetch does. A look refused before the budget charged nothing and says 0.
    pub attempts: u32,
}

/// Bytes reserved for a certificate look: the largest chain this server reads, with room.
const CERT_RESERVE_BYTES: u64 = 128 * 1024;

/// How the policy sees the host of the first URL.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// On the allowlist.
    Listed,
    /// `discover` mode, not on the allowlist: a person has to approve it, or already did.
    Unlisted,
}

impl FetchTool {
    /// A tool with no denylist: nothing is denied, every result warns `denylist_untrusted` and
    /// `discover` and `open` refuse unlisted hosts.
    /// `proxy` is the literal Arti SOCKS address. It is the only address this
    /// tool can ever dial.
    pub fn new(
        policy: &Policy,
        proxy: Option<Upstream>,
        health: Arc<Health>,
    ) -> Result<Self, String> {
        Self::with_denylist(policy, proxy, health, Arc::new(Snapshot::none()))
    }

    /// Like [`FetchTool::new`], with this denylist snapshot.
    pub fn with_denylist(
        policy: &Policy,
        proxy: Option<Upstream>,
        health: Arc<Health>,
        denylist: Arc<Snapshot>,
    ) -> Result<Self, String> {
        let budget = Arc::new(Mutex::new(Tracker::new(policy.budget().session)));
        let approvals = Arc::new(Approvals::new(
            policy.mode(),
            Duration::from_secs(u64::from(policy.approval().timeout_secs)),
            Arc::clone(&budget),
            Arc::clone(&denylist),
            Arc::new(CatalogSet::none()),
            None,
        ));
        Self::assemble(policy, proxy, health, denylist, budget, approvals)
    }

    /// Like [`FetchTool::with_denylist`], with the catalogs and the audit log that the approval
    /// prompt and its audit lines use.
    pub fn with_approvals(
        policy: &Policy,
        proxy: Option<Upstream>,
        health: Arc<Health>,
        denylist: Arc<Snapshot>,
        catalogs: Arc<CatalogSet>,
        audit: Arc<AuditLog>,
    ) -> Result<Self, String> {
        let budget = Arc::new(Mutex::new(Tracker::new(policy.budget().session)));
        let approvals = Arc::new(Approvals::new(
            policy.mode(),
            Duration::from_secs(u64::from(policy.approval().timeout_secs)),
            Arc::clone(&budget),
            Arc::clone(&denylist),
            catalogs,
            Some(audit),
        ));
        Self::assemble(policy, proxy, health, denylist, budget, approvals)
    }

    fn assemble(
        policy: &Policy,
        proxy: Option<Upstream>,
        health: Arc<Health>,
        denylist: Arc<Snapshot>,
        budget: Arc<Mutex<Tracker>>,
        approvals: Arc<Approvals>,
    ) -> Result<Self, String> {
        let session = match proxy {
            None => None,
            Some(addr) => Some(build_session(policy, addr, &budget, &denylist, &approvals)?),
        };
        Ok(Self {
            policy: policy.clone(),
            session,
            budget,
            health,
            canary_seen: AtomicU64::new(0),
            denylist,
            approvals,
            evidence: Kit::default(),
            memory: Mutex::new(change::Memory::default()),
            engagement: None,
        })
    }

    /// This tool with the evidence kit of the server: its key, body store and image digests.
    pub fn with_evidence(mut self, kit: Kit) -> Self {
        self.evidence = kit;
        self
    }

    /// Checks every URL a caller gives, and every redirect hop, against the protected terms of
    /// this engagement (plan 9.3). Without this call nothing is protected.
    #[must_use]
    pub fn with_engagement(
        mut self,
        engagement: Arc<EngagementState>,
        session: Arc<SessionState>,
    ) -> Self {
        self.engagement = Some(Protected {
            engagement,
            session,
        });
        self
    }

    /// True when the operator listed `host` in `policy.toml`.
    pub fn is_listed(&self, host: &str) -> bool {
        self.policy.is_listed(host)
    }

    /// The deadline of one `onion_hunt` call (`[budget.hunt] deadline_secs`).
    pub fn hunt_deadline(&self) -> Duration {
        Duration::from_secs(u64::from(self.policy.budget().hunt.deadline_secs))
    }

    /// True when a person approved `host` for this session (`discover` mode).
    pub fn is_approved(&self, host: &str) -> bool {
        self.approvals.is_approved(host)
    }

    /// The approvals of this session, shared with the search tool.
    pub fn approvals_handle(&self) -> Arc<Approvals> {
        Arc::clone(&self.approvals)
    }

    /// [`FetchTool::call_at`] with the system clock.
    pub async fn call(
        &self,
        args: Option<&JsonObject>,
    ) -> Result<(CallToolResult, Facts), McpError> {
        let now_ms = crate::audit::system_clock()();
        self.call_at(args, now_ms / 1000).await
    }

    /// `now` is the clock in Unix seconds. It only dates the denylist for its age warning.
    /// With no channel to the client, a host that needs a person gets `approval_required`.
    pub async fn call_at(
        &self,
        args: Option<&JsonObject>,
        now: u64,
    ) -> Result<(CallToolResult, Facts), McpError> {
        match self.call_with(args, now, Channel::None).await? {
            (Reply::Done(r), facts) => Ok((r, facts)),
            (Reply::Ask(_), _) => Err(McpError::internal_error("no question can be asked", None)),
        }
    }

    /// Like [`FetchTool::call_at`]. `channel` says how the client can be asked to approve a
    /// host.
    pub async fn call_with(
        &self,
        args: Option<&JsonObject>,
        now: u64,
        channel: Channel,
    ) -> Result<(Reply, Facts), McpError> {
        let a = parse_args(args).map_err(|m| McpError::invalid_params(m, None))?;
        self.run(a, now, channel, None).await
    }

    /// One page for a hunt. The same checks, budgets and network path as `onion_fetch` (policy,
    /// denylist, outbound scanner, approvals already given, budget, redirect rule), with these
    /// differences: no person is asked about a host, a fetched page is not framed or paged, and
    /// its whole text (sanitized, redacted at `redact`, sanitized) is handed back in
    /// `HuntFetch::page` instead of the result. A hunt reads the root page of a source and
    /// follows no link.
    pub async fn fetch_for_hunt(
        &self,
        url: &str,
        now: u64,
        redact: PolicyRedaction,
        keep_unredacted: bool,
    ) -> Result<HuntFetch, McpError> {
        // No deadline of a hunt call: `watch` reads its sources with this, one at a time.
        self.fetch_for_hunt_spending(url, now, redact, keep_unredacted, None)
            .await
            .map(|(got, _)| got)
    }

    /// [`FetchTool::fetch_for_hunt`], with what the fetch took from the session budget: `None`
    /// when it stopped before the budget. `within` is the time the call has left. A fetch that
    /// it cuts ends with `timeout` and reason [`REASON_CALL_DEADLINE`].
    pub(crate) async fn fetch_for_hunt_spending(
        &self,
        url: &str,
        now: u64,
        redact: PolicyRedaction,
        keep_unredacted: bool,
        within: Option<Duration>,
    ) -> Result<(HuntFetch, Option<Spend>), McpError> {
        let a = Args {
            url: url.to_owned(),
            max_length: DEFAULT_MAX_LENGTH,
            offset: 0,
            link_offset: 0,
            query: None,
            new_circuit: false,
            mode: OutputMode::Sealed,
            extract: false,
            redact: Some(redact),
            evidence: false,
            second_fetch: false,
            if_changed_from: None,
        };
        let mut capture = Capture {
            keep_unredacted,
            within,
            ..Capture::default()
        };
        let (reply, facts) = self.run(a, now, Channel::None, Some(&mut capture)).await?;
        let Capture { page, spend, .. } = capture;
        let Reply::Done(result) = reply else {
            return Err(McpError::internal_error("no question can be asked", None));
        };
        let warnings = result
            .structured_content
            .as_ref()
            .and_then(|v| v["results"][0]["warnings"].as_array())
            .map(|w| {
                w.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let got = HuntFetch {
            facts,
            page,
            warnings,
        };
        Ok((got, spend))
    }

    /// One page as raw bytes, for a check that verifies a signature over them (the OMG files of
    /// `onion_verify`). The same checks, budgets and network path as `onion_fetch`, with these
    /// differences: no person is asked about a host, no redirect is followed (a redirect ends the
    /// fetch with reason `redirect_refused`, and its target is never dialed), and the body is
    /// handed back as read, not sanitized, because a signature covers the bytes. At most
    /// `limit + 1` bytes are kept, so the caller can see that the file is over its own cap.
    pub async fn fetch_raw(&self, url: &str, now: u64, limit: usize) -> Result<RawFetch, McpError> {
        let a = Args {
            url: url.to_owned(),
            max_length: DEFAULT_MAX_LENGTH,
            offset: 0,
            link_offset: 0,
            query: None,
            new_circuit: false,
            mode: OutputMode::Sealed,
            extract: false,
            // Not read: the page text is not made. `off` would need `allow_unredacted`.
            redact: Some(PolicyRedaction::Standard),
            evidence: false,
            second_fetch: false,
            if_changed_from: None,
        };
        let mut capture = Capture {
            raw_limit: Some(limit),
            ..Capture::default()
        };
        let (reply, facts) = self.run(a, now, Channel::None, Some(&mut capture)).await?;
        if !matches!(reply, Reply::Done(_)) {
            return Err(McpError::internal_error("no question can be asked", None));
        }
        let warning = self.denylist.warning(now);
        Ok(RawFetch {
            facts,
            page: capture.raw,
            warning,
        })
    }

    /// One look at the certificates of `host` on port 443, for the HTTPS check of `onion_verify`
    /// (plan 13.1). The same gates as a fetch of `https://<host>/`, in the same order: no list to
    /// rely on for an unlisted host, policy, denylist, Tor health, the proxy breaker, then the
    /// budget (one request, one host, a small byte reserve). A host a person has not approved is
    /// not asked about: this tool has no channel to ask. Nothing is sent after the handshake.
    pub async fn look_at_certificates(&self, host: &OnionAddress, now: u64) -> CertLook {
        let warning = self.denylist.warning(now);
        let fail = |status, reason| CertLook {
            probe: Err((status, reason)),
            warning,
            attempts: 0,
        };
        if refused_without_list(&self.policy, &self.denylist, host) {
            return fail(Status::RefusedPolicy, REASON_DENYLIST_UNTRUSTED);
        }
        let Ok(url) = OnionUrl::parse(&format!("https://{}/", host.host())) else {
            return fail(Status::RefusedPolicy, "invalid_url");
        };
        match check_url(&self.policy, &url) {
            Ok(Access::Listed) => {}
            Ok(Access::Unlisted) if self.approvals.is_approved(host.host()) => {}
            Ok(Access::Unlisted) => return fail(Status::ApprovalRequired, "approval_required"),
            Err(reason) => return fail(Status::RefusedPolicy, reason),
        }
        if self.denylist.enforce(host).is_err() {
            return fail(Status::RefusedDenylist, REASON_DENYLIST);
        }
        match self.health.gate() {
            Gate::Open => {}
            Gate::Bootstrapping => return fail(Status::TorBootstrapping, "canary_pending"),
            Gate::Unavailable => return fail(Status::TorUnavailable, "canary_failed"),
        }
        let Some(session) = &self.session else {
            return fail(Status::TorUnavailable, "proxy_not_configured");
        };
        let passes = self.health.canary_passes();
        if passes > self.canary_seen.fetch_max(passes, Ordering::SeqCst) {
            session.limiter().reset_global();
        }
        if session.limiter().global_is_open() {
            self.health.nudge_canary();
        }
        let reserved = self.budget().reserve(host.host(), CERT_RESERVE_BYTES);
        let reserved = match reserved {
            Ok(n) => n,
            Err(r) => return fail(Status::RefusedPolicy, r.code()),
        };
        let reservation = Reservation::new(&self.budget, reserved);
        let result = session.probe_certificates(host.host(), false).await;
        let seen: usize = result
            .as_ref()
            .map_or(0, |p| p.chain.iter().map(Vec::len).sum());
        reservation.settle(0, u64::try_from(seen).unwrap_or(u64::MAX));
        // The budget took one request for the look, and `reserve` is the only charge.
        let attempts = u32::from(!matches!(
            result,
            Err(Failure::Blocked(_) | Failure::Deadline)
        ));
        CertLook {
            probe: result.map_err(|f| failure_verdict(&f)),
            warning,
            attempts,
        }
    }

    async fn run(
        &self,
        a: Args,
        now: u64,
        channel: Channel,
        mut capture: Option<&mut Capture>,
    ) -> Result<(Reply, Facts), McpError> {
        let started = Instant::now();

        let url = match OnionUrl::parse(&a.url) {
            Ok(url) => url,
            Err(e) => return Ok(self.refuse_url(&a.url, e)),
        };
        // Until the scanner has passed, show only the origin.
        let origin = format!("{}://{}:{}/", url.scheme().as_str(), url.host(), url.port());
        let host = url.host().host();

        let (level, floor_applied) = match self.redaction_level(a.redact) {
            Ok(l) => l,
            Err(reason) => {
                return Ok(self.refusal(Some(host), Some(&origin), Status::RefusedPolicy, reason));
            }
        };
        // Before any approval or network call. See `refused_without_list`.
        if refused_without_list(&self.policy, &self.denylist, url.host()) {
            return Ok(self.refusal_with(
                Some(host),
                Some(&origin),
                Status::RefusedPolicy,
                REASON_DENYLIST_UNTRUSTED,
                self.denylist.warning(now),
            ));
        }
        let access = match check_url(&self.policy, &url) {
            Ok(access) => access,
            Err(reason) => {
                return Ok(self.refusal(Some(host), Some(&origin), Status::RefusedPolicy, reason));
            }
        };
        if !query_allowed(&self.policy, &url) {
            return Ok(self.refusal(
                Some(host),
                Some(&origin),
                Status::RefusedPolicy,
                "query_string_not_allowed",
            ));
        }
        // Every result from here on says when the list that judged it cannot be relied on.
        let deny_warning = self.denylist.warning(now);
        // Before any network call. The refusal names no host and carries no list data.
        if self.denylist.enforce(url.host()).is_err() {
            return Ok(self.refusal_with(
                Some(host),
                Some(&origin),
                Status::RefusedDenylist,
                REASON_DENYLIST,
                deny_warning,
            ));
        }
        let late = |status: Status, reason: &'static str| {
            self.refusal_core(
                Some(host),
                Some(&origin),
                status,
                reason,
                deny_warning,
                true,
            )
        };
        if let Err((status, reason)) = scan(&a) {
            return Ok(late(status, reason));
        }
        // A hunt and a check of `onion_verify` build their URLs from catalogs and fixed paths, so
        // the check is for the URL a caller gave. Before Tor, approvals and the budget: a held
        // URL asks no person, opens no socket and costs nothing.
        if capture.is_none() {
            let held = protected_hold(self.engagement.as_ref(), url.path_and_query());
            if let Some((status, reason)) = held {
                return Ok(late(status, reason));
            }
        }
        // After the checks above, so a policy refusal is never hidden by Tor's
        // state, and before the budget, so a call that cannot run costs nothing.
        match self.health.gate() {
            Gate::Open => {}
            Gate::Bootstrapping => {
                return Ok(late(Status::TorBootstrapping, "canary_pending"));
            }
            Gate::Unavailable => {
                return Ok(late(Status::TorUnavailable, "canary_failed"));
            }
        }
        let Some(session) = &self.session else {
            return Ok(late(Status::TorUnavailable, "proxy_not_configured"));
        };
        // The proxy breaker holds until a canary passes (plan 20). A pass seen
        // before the breaker tripped was counted by an earlier call, so it
        // cannot close it.
        let passes = self.health.canary_passes();
        if passes > self.canary_seen.fetch_max(passes, Ordering::SeqCst) {
            session.limiter().reset_global();
        }
        if session.limiter().global_is_open() {
            self.health.nudge_canary();
        }
        // Every check that needs no person has passed. A person is asked only now. The grant
        // of a one-call approval lives until this call ends, so a redirect inside it works.
        let grant = if access == Access::Unlisted {
            // A call the budget would refuse never asks: the check charges nothing, and the
            // reservation after the answer is the one that counts.
            let verdict = self.budget().check(host);
            if let Err(r) = verdict {
                return Ok(late(Status::RefusedPolicy, r.code()));
            }
            match self.approvals.clear(url.host(), channel, now).await {
                Clearance::Go(g) => Some(g),
                Clearance::Ask(q) => return Ok((Reply::Ask(q), Facts::default())),
                Clearance::Refused(status, reason) => {
                    return Ok(self.approval_refusal(
                        url.host(),
                        &origin,
                        status,
                        reason,
                        deny_warning,
                    ));
                }
            }
        } else {
            None
        };
        // Before the reservation, so no early return can leave one unsettled.
        let nonce = random_hex(16)
            .map_err(|_| McpError::internal_error("the random source is not available", None))?;
        // Take the lock in its own statement: `refusal` locks it again.
        let reserved = self.budget().reserve(host, response_cap());
        let reserved = match reserved {
            Ok(n) => n,
            Err(r) => {
                return Ok(late(Status::RefusedPolicy, r.code()));
            }
        };

        // Settles when the call is dropped too (a client that cancels it).
        let reservation = Reservation::new(&self.budget, reserved);
        // The one-call approval of this call, if any, goes into the rule for this call only.
        let raw = capture.as_ref().and_then(|c| c.raw_limit);
        let allow: AllowFn = if raw.is_some() {
            // A raw fetch follows no redirect: the signed files are read at the host asked about.
            Arc::new(|_: &OnionUrl| false)
        } else {
            hop_rule(
                &self.policy,
                &self.budget,
                &self.denylist,
                &self.approvals,
                self.engagement.clone(),
                grant.as_ref().and_then(Grant::once_host),
            )
        };
        // In `tag` mode the hosts of the chain that are listed are noted as the rule lets them
        // through, so a hop in the middle is tagged too.
        let hops = Hops::default();
        let allow = tag_hops(allow, &self.denylist, &hops);
        // Every host of a hop, for the `Spend` of a hunt.
        let reached = Hops::default();
        let allow = note_hops(allow, &reached);
        // A raw fetch (the checks of `onion_verify`) dials once: a failure is final, so a dead
        // address is dialed once and not three times. `onion_fetch` keeps its retries.
        let tries = if raw.is_some() { 1 } else { MAX_ATTEMPTS };
        let within = capture
            .as_ref()
            .and_then(|c| c.within)
            .unwrap_or(Duration::MAX);
        // Only a deadline that is shorter than that of the request can cut it.
        let shortened = within < session.deadline();
        let report = session
            .fetch_within(&url, Method::Get, a.new_circuit, &allow, tries, within)
            .await;

        let body_bytes = match &report.result {
            Ok(Outcome::Page(p)) => u64::try_from(p.body.len()).unwrap_or(u64::MAX),
            _ => 0,
        };
        // `attempts` counts every dial, redirect hops and retries included.
        let extra = u32::from(report.attempts.saturating_sub(1));
        // A failed call settles too: its reservation is given back. Bytes read by a
        // call that failed are not reported by `Report`, so they are not charged.
        reservation.settle(extra, body_bytes);
        if let Some(slot) = capture.as_mut() {
            slot.spend = Some(Spend {
                host: host.to_owned(),
                hops: reached
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone(),
                extra_requests: extra,
                bytes: body_bytes,
            });
        }

        // The hash of the text of the first page, for `evidence`. Set only for a fetched page.
        let mut first_text: Option<Digest> = None;
        // The result names the origin and a hash of the path and query. A path can be a copy of a
        // link the page offered, so it is never echoed. The caller has the path it sent.
        let mut entry = Entry::new(Some(host), Some(&origin));
        entry.set(
            "path_sha256",
            json!(sha256_hex(url.path_and_query().as_bytes())),
        );
        entry.tag_ok = true;
        if let Some(w) = deny_warning {
            entry.warn(w);
        }
        if floor_applied {
            entry.warn(WARN_REDACT_FLOOR);
        }
        entry.attempts = u32::from(report.attempts);
        entry.redirects = u32::from(report.redirects);
        if report.redirects > 0 {
            entry.set("redirects", json!(report.redirects));
            entry.set("final_host", json!(report.last_url.host().host()));
        }
        match &report.result {
            Err(f) => {
                // A refused redirect hop says why: the denylist, or no list to rely on, or the
                // plain policy. The hop was never dialed.
                let hop = match (f, &report.refused_hop) {
                    (Failure::Stopped(Stop::NotAllowed), Some(u)) => hop_refusal(
                        &self.policy,
                        &self.approvals,
                        &self.denylist,
                        self.engagement.as_ref(),
                        grant.as_ref().and_then(Grant::once_host).as_deref(),
                        u,
                    ),
                    _ => None,
                };
                let (status, reason) = if raw.is_some() && report.refused_hop.is_some() {
                    (Status::HttpError, "redirect_refused")
                } else if shortened && ran_out_of_time(f) {
                    (Status::Timeout, REASON_CALL_DEADLINE)
                } else {
                    hop.unwrap_or_else(|| failure_verdict(f))
                };
                entry.status(status, Some(reason));
            }
            Ok(Outcome::Redirect { .. }) => {
                // `Session::fetch` resolves redirects, so one is never returned.
                entry.status(Status::HttpError, Some("redirect_unresolved"));
            }
            Ok(Outcome::OtherType {
                status,
                media_type,
                content_length,
            }) => {
                if let Some(slot) = capture.as_mut().filter(|c| c.raw_limit.is_some()) {
                    // The status still tells a missing file from a file of a type that is not read.
                    slot.raw = Some(RawPage {
                        status: *status,
                        body: Vec::new(),
                        truncated: false,
                        other_type: true,
                        charset: None,
                    });
                }
                entry.status(Status::UnsupportedContent, Some("content_type"));
                entry.set("http_status", json!(status));
                if let Some(n) = content_length {
                    entry.set("bytes", json!(n));
                }
                if a.mode == OutputMode::Text {
                    entry.set(
                        "content_type",
                        framed(
                            &clean(media_type, MAX_CONTENT_TYPE_CHARS),
                            &nonce,
                            Source::ContentType,
                        )?,
                    );
                }
            }
            Ok(Outcome::Page(p)) if raw.is_some() => {
                entry.set("http_status", json!(p.status));
                entry.set("bytes", json!(p.body.len()));
                entry.set("body_sha256", json!(Digest::sha256(&p.body).to_hex()));
                if (200..300).contains(&p.status) {
                    entry.status(Status::Fetched, None);
                } else {
                    entry.status(Status::HttpError, Some("http_status"));
                }
                if let (Some(slot), Some(limit)) = (capture.as_mut(), raw) {
                    let keep = p.body.len().min(limit.saturating_add(1));
                    slot.raw = Some(RawPage {
                        status: p.status,
                        body: p.body[..keep].to_vec(),
                        truncated: p.truncated,
                        other_type: false,
                        charset: p.charset.clone(),
                    });
                }
            }
            Ok(Outcome::Page(p)) => {
                entry.set("http_status", json!(p.status));
                entry.set("bytes", json!(p.body.len()));
                entry.set("body_sha256", json!(Digest::sha256(&p.body).to_hex()));
                if a.mode == OutputMode::Text {
                    entry.set(
                        "content_type",
                        framed(
                            &clean(&p.media_type, MAX_CONTENT_TYPE_CHARS),
                            &nonce,
                            Source::ContentType,
                        )?,
                    );
                }
                if (200..300).contains(&p.status)
                    && let Some(slot) = capture.as_mut()
                {
                    let text = present::page_text(
                        &p.body,
                        p.charset.as_deref(),
                        Some(present::Redaction {
                            level,
                            keep_email_domains: &self.policy.output().keep_email_domains,
                        }),
                    );
                    entry.status(Status::Fetched, None);
                    if text.sanitize.limit_hit {
                        entry.warn(WARN_SANITIZER_LIMIT);
                    }
                    let sha = Digest::sha256(text.text.as_bytes());
                    entry.set("content_sha256", json!(sha.to_hex()));
                    entry.redaction = Some(RedactionFact {
                        level,
                        report: text.redaction,
                    });
                    let unredacted = slot
                        .keep_unredacted
                        .then(|| present::page_text(&p.body, p.charset.as_deref(), None).text);
                    slot.page = Some(HuntPage {
                        text: text.text,
                        truncated: text.truncated || p.truncated,
                        content: sha,
                        redaction: text.redaction,
                        level,
                        final_host: (report.redirects > 0)
                            .then(|| report.last_url.host().host().to_owned()),
                        unredacted,
                        links: text.links,
                    });
                } else if (200..300).contains(&p.status) {
                    let req = present::Request {
                        charset: p.charset.as_deref(),
                        offset: a.offset,
                        max_length: a.max_length,
                        query: a.query.as_deref(),
                        mode: a.mode,
                    };
                    // `allowed`: the host may be fetched on a default port (80 or 443).
                    let allowed = |h: &str| {
                        self.policy.decide(h, 80) == Decision::Allow
                            || self.policy.decide(h, 443) == Decision::Allow
                            || self.approvals.is_approved(h)
                    };
                    let opts = present::Options {
                        redaction: Some(present::Redaction {
                            level,
                            keep_email_domains: &self.policy.output().keep_email_domains,
                        }),
                        extract: a.extract,
                    };
                    let shown = present::present_with(
                        &p.body,
                        &req,
                        &report.last_url,
                        &nonce,
                        &allowed,
                        &opts,
                    )
                    .map_err(|_| McpError::internal_error("the page could not be shown", None))?;
                    // The caller's hash is compared with the hash of the new text here, after the
                    // fetch. The request never carried it.
                    let text_hash = Digest::from_hex(&shown.content_sha256);
                    let unchanged = a.if_changed_from.is_some() && a.if_changed_from == text_hash;
                    entry.status(
                        if unchanged {
                            Status::NotModified
                        } else {
                            Status::Fetched
                        },
                        None,
                    );
                    // The sanitizer gave up on some text and put a placeholder there.
                    if shown.sanitize.limit_hit {
                        entry.warn(WARN_SANITIZER_LIMIT);
                    }
                    entry.set("redaction", redaction_json(level, &shown.redaction));
                    entry.redaction = Some(RedactionFact {
                        level,
                        report: shown.redaction,
                    });
                    entry.set("truncated", json!(shown.truncated || p.truncated));
                    entry.set("total_length", json!(shown.total_length));
                    entry.set("content_sha256", json!(shown.content_sha256));
                    if let Some(old) = a.if_changed_from
                        && !unchanged
                    {
                        entry.set("change", self.change_json(&old, shown.sketch.as_ref()));
                    }
                    if let (Some(h), Some(sketch)) = (text_hash, shown.sketch.clone()) {
                        self.memory().put(h, sketch);
                    }
                    first_text = text_hash;
                    if !unchanged {
                        // The tag is closed codes. The text it describes is not withheld.
                        if let Some(tag) = &shown.injection {
                            entry.set(
                                "injection",
                                json!({
                                    "verdict": tag.verdict.name(),
                                    "signals": tag.signals,
                                }),
                            );
                        }
                        if let Some(ind) = &shown.indicators {
                            let view = extract_view::render(ind, a.mode, &nonce).map_err(|_| {
                                McpError::internal_error("the page could not be shown", None)
                            })?;
                            entry.set("extract", view);
                        }
                        entry.set("next_offset", json!(shown.next_offset));
                        // Only with a `query`. 0 says that nothing matched.
                        if let Some(n) = shown.passages {
                            entry.set("passages", json!(n));
                        }
                        if let Some(t) = &shown.title {
                            entry.set("title", block(t));
                        }
                        if let Some(c) = &shown.content {
                            entry.set("content", block(c));
                        }
                        entry.set("links_total", json!(shown.links.len()));
                        if shown.links_capped {
                            entry.set("links_total_capped", json!(true));
                        }
                        // Sealed mode shows host and allowed only, both fixed by the host, so a
                        // host is listed once. The window counts the listed records.
                        let mut hosts = HashSet::new();
                        let listed: Vec<_> = shown
                            .links
                            .iter()
                            .filter(|l| a.mode != OutputMode::Sealed || hosts.insert(&l.host))
                            .collect();
                        let (window, next) = link_window(listed.len(), a.link_offset);
                        entry.set("links_next_offset", json!(next));
                        let links: Vec<Value> = listed[window]
                            .iter()
                            .map(|l| {
                                let mut m = Map::new();
                                if let Some(t) = &l.text {
                                    m.insert("text".into(), block(t));
                                }
                                m.insert("host".into(), json!(l.host));
                                if let Some(p) = &l.path {
                                    m.insert("path".into(), block(p));
                                }
                                m.insert("allowed".into(), json!(l.allowed));
                                Value::Object(m)
                            })
                            .collect();
                        entry.set("links", Value::Array(links));
                    }
                } else {
                    entry.status(Status::HttpError, Some("http_status"));
                }
            }
        }
        if a.evidence
            && let (Ok(Outcome::Page(page)), Some(text)) = (&report.result, first_text)
        {
            let follow = Followup {
                a: &a,
                url: &url,
                report: &report,
                page,
                text,
                level,
                now,
                started,
                allow: &allow,
                host,
                nonce: &nonce,
            };
            self.attach_evidence(&mut entry, session, &follow).await?;
        }
        entry.set(
            "elapsed_ms",
            json!(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)),
        );
        entry.hops = hops.lock().unwrap_or_else(PoisonError::into_inner).clone();
        Ok(self.finish(entry))
    }

    fn memory(&self) -> MutexGuard<'_, change::Memory> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The `change` object: the hash the caller passed, and the line counts between that text
    /// and the new one. `summary` is `null` when this session never fetched the old text, or
    /// when either text has too many lines for a sketch.
    fn change_json(&self, old: &Digest, new: Option<&change::Sketch>) -> Value {
        let summary = match (self.memory().get(old), new) {
            (Some(o), Some(n)) => Some(change::Summary::between(o, n)),
            _ => None,
        };
        json!({
            "previous_sha256": old.to_hex(),
            "summary": summary.map(|s| json!({
                "lines_before": s.lines_before,
                "lines_after": s.lines_after,
                "lines_added": s.lines_added,
                "lines_removed": s.lines_removed,
            })),
        })
    }

    /// Adds `evidence` to the result of a fetched page: the second fetch when asked, the record,
    /// the signature and the body resource. In sealed output the record has no header and the
    /// body is not offered.
    async fn attach_evidence(
        &self,
        entry: &mut Entry,
        session: &Session,
        f: &Followup<'_>,
    ) -> Result<(), McpError> {
        let page = f.page;
        let second = if f.a.second_fetch {
            Some(self.second_fetch(session, f, entry).await)
        } else {
            None
        };
        let sealed = f.a.mode == OutputMode::Sealed;
        // The server picks these three headers, and the record is signed, so a value cannot be
        // framed in place. Only a fixed name or a fixed form goes in. Any other value is left
        // out, and `headers_dropped` says which one, with a fixed code.
        let mut dropped: Vec<&'static str> = Vec::new();
        let mut header = |name: &'static str, v: &str, shown: fn(&str) -> bool| {
            let c = clean(v, core_evidence::MAX_FIELD_CHARS);
            if sealed || c.is_empty() {
                return None;
            }
            if shown(&c) {
                Some(c)
            } else {
                dropped.push(name);
                None
            }
        };
        let content_type = header(
            "content_type",
            &page.media_type,
            core_evidence::media_type_shown,
        );
        let charset = page
            .charset
            .as_deref()
            .and_then(|v| header("charset", v, core_evidence::charset_shown));
        let date = page
            .date
            .as_deref()
            .and_then(|v| header("date", v, core_evidence::http_date_shown));
        let record = Record {
            url: f.url.to_string(),
            // The path and query of a redirect target are network text. The record keeps the
            // origin only, which is a validated address, and is signed.
            final_url: (f.report.redirects > 0).then(|| origin_of(&f.report.last_url)),
            fetched_at: f.now,
            content_type,
            charset,
            date,
            redaction: f.level.code().to_owned(),
            first: Seen {
                status: page.status,
                body_bytes: u64::try_from(page.body.len()).unwrap_or(u64::MAX),
                body_truncated: page.truncated,
                body_sha256: Digest::sha256(&page.body),
                text_sha256: f.text,
            },
            second,
            tool_version: crate::evidence::TOOL_VERSION.to_owned(),
            image_mcp: self.evidence.image_mcp,
            image_arti: self.evidence.image_arti,
        };
        let id = random_hex(16)
            .map_err(|_| McpError::internal_error("the random source is not available", None))?;
        // The raw body is not redacted and not sanitized, so it is offered only when the
        // effective level is `off`, which `allow_unredacted` already guards.
        let body = if sealed {
            Err(crate::evidence::OMIT_SEALED)
        } else if !matches!(f.level, redact::Level::Off(_)) {
            Err(crate::evidence::OMIT_REDACTION_ON)
        } else {
            Ok((id.as_str(), page.body.as_slice(), f.host))
        };
        let mut issued = self.evidence.issue(&record, body);
        // The record is signed over its URL, which holds the path the caller sent. The shown copy
        // is one block. `evidence-verify` reads the text inside it.
        if let Some(u) = issued.pointer_mut("/record/url") {
            *u = framed(&record.url, f.nonce, Source::EvidenceUrl)?;
        }
        if !dropped.is_empty()
            && let Some(o) = issued.as_object_mut()
        {
            o.insert("headers_dropped".into(), json!(dropped));
        }
        entry.set("evidence", issued);
        Ok(())
    }

    /// The second request of `second_fetch`. It takes its own place in the budget (a request and
    /// the body bytes), goes over fresh circuits and follows the same redirect rule. The text
    /// hash is taken the same way as for the first page. A second request that cannot run is a
    /// fixed code, and the first result stands.
    async fn second_fetch(&self, session: &Session, f: &Followup<'_>, entry: &mut Entry) -> Second {
        let skipped = |code: &str| Second::Skipped(code.to_owned());
        if f.started.elapsed() > SECOND_FETCH_LATEST {
            return skipped("call_deadline");
        }
        let reserved = self.budget().reserve(f.host, response_cap());
        let reserved = match reserved {
            Ok(n) => n,
            Err(r) => return skipped(r.code()),
        };
        let reservation = Reservation::new(&self.budget, reserved);
        let report = session.fetch_with(f.url, Method::Get, true, f.allow).await;
        let body_bytes = match &report.result {
            Ok(Outcome::Page(p)) => u64::try_from(p.body.len()).unwrap_or(u64::MAX),
            _ => 0,
        };
        let extra = u32::from(report.attempts.saturating_sub(1));
        reservation.settle(extra, body_bytes);
        // The dials of the second request are dials of this call, as the budget counts them.
        entry.attempts = entry.attempts.saturating_add(u32::from(report.attempts));
        entry.redirects = entry.redirects.saturating_add(u32::from(report.redirects));
        match &report.result {
            Ok(Outcome::Page(p)) if (200..300).contains(&p.status) => {
                let text = present::page_text(
                    &p.body,
                    p.charset.as_deref(),
                    Some(present::Redaction {
                        level: f.level,
                        keep_email_domains: &self.policy.output().keep_email_domains,
                    }),
                );
                Second::Done(Seen {
                    status: p.status,
                    body_bytes,
                    body_truncated: p.truncated,
                    body_sha256: Digest::sha256(&p.body),
                    text_sha256: Digest::sha256(text.text.as_bytes()),
                })
            }
            Ok(Outcome::Page(_)) => skipped("http_status"),
            Ok(_) => skipped("not_a_page"),
            Err(failure) => skipped(failure_verdict(failure).1),
        }
    }

    /// A refusal from the approval step. An `approval_required` result carries the entry that
    /// allows the host for good.
    fn approval_refusal(
        &self,
        host: &onion_researcher_core::address::OnionAddress,
        origin: &str,
        status: Status,
        reason: &'static str,
        warning: Option<&'static str>,
    ) -> (Reply, Facts) {
        let mut e = Entry::new(Some(host.host()), Some(origin));
        // After the denylist step, so a listed host is tagged here.
        e.tag_ok = true;
        e.status(status, Some(reason));
        if status == Status::ApprovalRequired {
            e.set("policy_entry", json!(approval::policy_entry(host)));
        }
        if let Some(w) = warning {
            e.warn(w);
        }
        self.finish(e)
    }

    /// The session counters, shared with the search tool so one budget covers both.
    pub fn budget_handle(&self) -> Arc<Mutex<Tracker>> {
        Arc::clone(&self.budget)
    }

    /// What is left of the session budget.
    pub fn budget_left(&self) -> Left {
        self.budget().left()
    }

    /// A copy of the session counters as they are now.
    pub fn budget_snapshot(&self) -> Tracker {
        self.budget().clone()
    }

    /// The result for a call that is refused because the build is too old. It
    /// stops before any check, counts nothing and opens no socket.
    pub fn refuse_stale(&self) -> (CallToolResult, Facts) {
        let mut e = Entry::new(None, None);
        e.status(Status::RefusedPolicy, Some(STALE_REASON));
        e.set("detail", json!(STALE_DETAIL));
        match self.finish(e) {
            (Reply::Done(r), facts) => (r, facts),
            (Reply::Ask(_), facts) => (CallToolResult::error(Vec::new()), facts),
        }
    }

    fn budget(&self) -> MutexGuard<'_, Tracker> {
        lock(&self.budget)
    }

    /// `invalid_url`, with the fault of the host in `detail` when there is one. Nothing of the
    /// URL is in the result.
    fn refuse_url(&self, url: &str, error: UrlError) -> (Reply, Facts) {
        let mut e = Entry::new(None, None);
        e.status(Status::RefusedPolicy, Some("invalid_url"));
        if let Some(d) = next_step::url_detail(url, error) {
            e.set("detail", json!(d));
        }
        self.finish(e)
    }

    fn refusal(
        &self,
        host: Option<&str>,
        url: Option<&str>,
        status: Status,
        reason: &'static str,
    ) -> (Reply, Facts) {
        self.refusal_with(host, url, status, reason, None)
    }

    /// A refusal that may carry a denylist warning.
    fn refusal_with(
        &self,
        host: Option<&str>,
        url: Option<&str>,
        status: Status,
        reason: &'static str,
        warning: Option<&'static str>,
    ) -> (Reply, Facts) {
        self.refusal_core(host, url, status, reason, warning, false)
    }

    /// `past_denylist` is true for a refusal that comes after the denylist step: only such a
    /// result may carry the tag. A host that policy refuses first is never tagged, so the list
    /// cannot be probed with hosts the operator did not allow (as in `block` mode).
    fn refusal_core(
        &self,
        host: Option<&str>,
        url: Option<&str>,
        status: Status,
        reason: &'static str,
        warning: Option<&'static str>,
        past_denylist: bool,
    ) -> (Reply, Facts) {
        let mut e = Entry::new(host, url);
        e.tag_ok = past_denylist;
        e.status(status, Some(reason));
        if let Some(w) = warning {
            e.warn(w);
        }
        self.finish(e)
    }

    /// The level for this call, and whether the policy level replaced a weaker request.
    ///
    /// `[output] redaction` is a floor. A call may ask for the same level or a stricter one. A
    /// weaker one gets the policy level and the warning `redact_floor_applied`, unless the policy
    /// sets `allow_unredacted`, which lifts the floor. `off` is never granted without that flag:
    /// the call is refused, not floored.
    fn redaction_level(
        &self,
        asked: Option<PolicyRedaction>,
    ) -> Result<(redact::Level, bool), &'static str> {
        let out = self.policy.output();
        let want = asked.unwrap_or(out.redaction);
        if want == PolicyRedaction::Off && !out.allow_unredacted {
            return Err(REASON_REDACTION_OFF);
        }
        let (chosen, floored) =
            if out.allow_unredacted || strictness(want) >= strictness(out.redaction) {
                (want, false)
            } else {
                (out.redaction, true)
            };
        let level = match chosen {
            PolicyRedaction::Strict => redact::Level::Strict,
            PolicyRedaction::Standard => redact::Level::Standard,
            PolicyRedaction::Off => OffPermit::from_policy(out.allow_unredacted)
                .map(redact::Level::Off)
                .ok_or(REASON_REDACTION_OFF)?,
        };
        Ok((level, floored))
    }

    /// The denylist mode of this tool.
    pub fn denylist_mode(&self) -> onion_researcher_core::policy::DenylistMode {
        self.denylist.mode()
    }

    /// True in `block` mode with no list to rely on: every tool call is refused.
    pub fn blocks_all(&self) -> bool {
        self.denylist.blocks_all()
    }

    /// True when `host` is on the abuse denylist and the mode is `tag`.
    pub fn is_denylisted(&self, host: &str) -> bool {
        self.is_tagged(host)
    }

    fn is_tagged(&self, host: &str) -> bool {
        OnionAddress::parse(host).is_ok_and(|a| self.denylist.tagged(&a))
    }

    fn finish(&self, mut entry: Entry) -> (Reply, Facts) {
        // In `tag` mode a listed host is not refused, so every result about it says so. The tag is
        // a static field and a static warning, never page text.
        let mut denylisted = Vec::new();
        if let Some(h) = entry
            .host
            .clone()
            .filter(|h| entry.tag_ok && self.is_tagged(h))
        {
            entry.set("denylisted", json!(true));
            entry.warn(WARN_DENYLISTED);
            denylisted.push(h);
        }
        let final_host = entry
            .map
            .get("final_host")
            .and_then(Value::as_str)
            .map(str::to_owned);
        if let Some(h) =
            final_host.filter(|h| entry.tag_ok && !denylisted.contains(h) && self.is_tagged(h))
        {
            entry.set("final_host_denylisted", json!(true));
            entry.warn(WARN_DENYLISTED);
            denylisted.push(h);
        }
        // A listed host in the middle of a chain. The first and the last are tagged above.
        let hops: Vec<String> = std::mem::take(&mut entry.hops)
            .into_iter()
            .filter(|h| entry.tag_ok && !denylisted.contains(h))
            .collect();
        if !hops.is_empty() {
            entry.set("denylisted_hops", json!(hops.len()));
            entry.warn(WARN_DENYLISTED_HOP);
            denylisted.extend(hops);
        }
        let ok = entry.ok;
        let left = self.budget().left();
        let facts = Facts {
            denylisted,
            host: entry.host,
            status: entry.status,
            reason: entry.reason,
            bytes: entry.map.get("bytes").and_then(Value::as_u64),
            attempts: Some(entry.attempts),
            redirects: Some(entry.redirects),
            content: entry
                .map
                .get("content_sha256")
                .and_then(Value::as_str)
                .and_then(Digest::from_hex),
            budget: Some(left),
            redaction: entry.redaction,
            search: None,
            hunt: None,
        };
        let value = json!({
            "results": [Value::Object(entry.map)],
            "budget": {
                "requests_left": left.requests,
                "new_hosts_left": left.new_hosts,
                "bytes_left": left.bytes,
            },
        });
        // A kept evidence body is named by a link. `resources/list` never shows it.
        let link = evidence::resource_link(&value["results"][0]["evidence"]);
        let mut result = if ok {
            CallToolResult::structured(value)
        } else {
            CallToolResult::structured_error(value)
        };
        result.content.extend(link);
        (Reply::Done(result), facts)
    }
}

/// The counters stay usable after a panic elsewhere.
fn lock(m: &Mutex<Tracker>) -> MutexGuard<'_, Tracker> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Most bytes one response can add to the budget: the client's size cap.
fn response_cap() -> u64 {
    u64::try_from(Limits::default().max_decompressed).unwrap_or(u64::MAX)
}

/// Policy for one URL. `decide` first. Then plan 7.2: `http` is for port 80 and
/// `https` for port 443. Any other pairing counts as another port, and the
/// allowlist entry must name it. Used for the first URL and for every redirect hop.
fn check_url(policy: &Policy, url: &OnionUrl) -> Result<Access, &'static str> {
    let host = url.host().host();
    let access = match policy.decide(host, url.port()) {
        Decision::Allow => Access::Listed,
        // `discover` mode, unlisted host, port 80 or 443. The caller asks a person, or finds
        // the approval already in the store.
        Decision::Refuse(Refusal::ApprovalRequired) => Access::Unlisted,
        Decision::Refuse(r) => return Err(r.code()),
    };
    if !url.has_default_port() && !port_is_named(policy, host, url.port()) {
        return Err(Refusal::PortNotAllowed.code());
    }
    Ok(access)
}

/// True when the host is an allowlist entry or one of its mirrors.
fn is_listed(policy: &Policy, host: &str) -> bool {
    policy
        .allow()
        .iter()
        .any(|e| e.host == host || e.mirrors.iter().any(|m| m == host))
}

/// A query string is only for listed hosts. Used for the first URL and for every redirect hop.
fn query_allowed(policy: &Policy, url: &OnionUrl) -> bool {
    !url.path_and_query().contains('?') || is_listed(policy, url.host().host())
}

/// True when the allowlist entry of `host` (or of the host it mirrors) lists `port`.
fn port_is_named(policy: &Policy, host: &str, port: u16) -> bool {
    policy
        .allow()
        .iter()
        .filter(|e| e.host == host || e.mirrors.iter().any(|m| m == host))
        .any(|e| e.ports.as_ref().is_some_and(|p| p.contains(&port)))
}

/// Counts per class. No text.
fn redaction_json(level: redact::Level, report: &redact::RedactReport) -> Value {
    let mut counts = Map::new();
    for class in Class::ALL {
        counts.insert(class.code().into(), json!(report.count(class)));
    }
    json!({ "level": level.code(), "total": report.total(), "counts": counts })
}

fn build_session(
    policy: &Policy,
    proxy: Upstream,
    budget: &Arc<Mutex<Tracker>>,
    denylist: &Arc<Snapshot>,
    approvals: &Arc<Approvals>,
) -> Result<Session, String> {
    let fetcher = Fetcher::for_upstream(proxy).map_err(|e| format!("tls setup failed: {e}"))?;
    let host = policy.budget().host;
    let limiter = Limiter::new(LimiterConfig::new(
        usize::try_from(host.max_concurrent).unwrap_or(1),
        Duration::from_millis(u64::from(host.min_gap_ms)),
    ));
    let book = IsolationBook::new(random_hex(16)?);
    // The default rule of the session. A call passes its own rule, with the engagement.
    let allow = hop_rule(policy, budget, denylist, approvals, None, None);
    Ok(Session::new(
        fetcher,
        limiter,
        book,
        allow,
        SessionConfig::default(),
    ))
}

/// The rule for redirect targets. Every target passes the same checks as the first URL (policy,
/// query rule, outbound scanner, denylist), and its host counts against `max_new_hosts`, all
/// before it is dialed. The reservation comes last, so a refused hop uses no slot.
///
/// `once` is the host of a one-call approval held by the call this rule is for. No other call
/// gets it.
fn hop_rule(
    policy: &Policy,
    budget: &Arc<Mutex<Tracker>>,
    denylist: &Arc<Snapshot>,
    approvals: &Arc<Approvals>,
    engagement: Option<Protected>,
    once: Option<String>,
) -> AllowFn {
    let rule = policy.clone();
    let tracker = Arc::clone(budget);
    let deny = Arc::clone(denylist);
    let approved = Arc::clone(approvals);
    Arc::new(move |u: &OnionUrl| {
        hop_refusal(
            &rule,
            &approved,
            &deny,
            engagement.as_ref(),
            once.as_deref(),
            u,
        )
        .is_none()
            && lock(&tracker).reserve_host(u.host().host()).is_ok()
    })
}

/// Listed hosts a call went through on the way, each once.
type Hops = Arc<Mutex<Vec<String>>>;

/// Notes each host the rule `inner` lets through, each once.
fn note_hops(inner: AllowFn, hops: &Hops) -> AllowFn {
    let seen = Arc::clone(hops);
    Arc::new(move |u: &OnionUrl| {
        let ok = inner(u);
        if ok {
            let mut v = seen.lock().unwrap_or_else(PoisonError::into_inner);
            if !v.iter().any(|h| h == u.host().host()) {
                v.push(u.host().host().to_owned());
            }
        }
        ok
    })
}

/// In `tag` mode, notes each listed host the rule `inner` lets through. In `block` mode the rule
/// is returned as it is: a listed host never gets through it.
fn tag_hops(inner: AllowFn, denylist: &Arc<Snapshot>, hops: &Hops) -> AllowFn {
    if denylist.mode() != DenylistMode::Tag {
        return inner;
    }
    let deny = Arc::clone(denylist);
    let seen = Arc::clone(hops);
    Arc::new(move |u: &OnionUrl| {
        let ok = inner(u);
        if ok && deny.tagged(u.host()) {
            let mut v = seen.lock().unwrap_or_else(PoisonError::into_inner);
            if !v.iter().any(|h| h == u.host().host()) {
                v.push(u.host().host().to_owned());
            }
        }
        ok
    })
}

/// How strict a level is. A higher number redacts more.
fn strictness(r: PolicyRedaction) -> u8 {
    match r {
        PolicyRedaction::Off => 0,
        PolicyRedaction::Standard => 1,
        PolicyRedaction::Strict => 2,
    }
}

/// True when `host` is not tried because the denylist is missing or too small to rely on. In
/// `block` mode that is every host. In `tag` mode it is a host the operator did not list, in
/// `discover` and `open`: there the list is the only guard, and strict mode only reaches listed
/// hosts.
fn refused_without_list(
    policy: &Policy,
    deny: &Snapshot,
    host: &onion_researcher_core::address::OnionAddress,
) -> bool {
    deny.blocks_all()
        || (policy.mode() != Mode::Strict && deny.untrusted() && !policy.is_listed(host.host()))
}

/// Why a redirect hop may not be dialed, or `None` when it may. The same checks as the first
/// URL, in a fixed order: no list to rely on, then policy, query rule and
/// outbound scanner, then the protected terms of the engagement, then the denylist. The caller
/// reserves the host slot after this, so a refused hop uses none.
fn hop_refusal(
    policy: &Policy,
    approvals: &Approvals,
    deny: &Snapshot,
    engagement: Option<&Protected>,
    once: Option<&str>,
    u: &OnionUrl,
) -> Option<(Status, &'static str)> {
    if refused_without_list(policy, deny, u.host()) {
        return Some((Status::RefusedPolicy, REASON_DENYLIST_UNTRUSTED));
    }
    // A hop never asks a person. An unlisted host passes only when a person approved it for the
    // session, or for the call this hop belongs to.
    let hop_ok = match check_url(policy, u) {
        Ok(Access::Listed) => true,
        Ok(Access::Unlisted) => {
            approvals.is_approved(u.host().host()) || once == Some(u.host().host())
        }
        Err(_) => false,
    };
    if !hop_ok || !query_allowed(policy, u) || outbound::scan_url(&u.to_string()).is_err() {
        return Some((Status::RefusedPolicy, "redirect_not_allowed"));
    }
    if let Some(held) = protected_hold(engagement, u.path_and_query()) {
        return Some(held);
    }
    if deny.enforce(u.host()).is_err() {
        return Some((Status::RefusedDenylist, REASON_DENYLIST));
    }
    None
}

/// Why a request may not carry this text, or `None` when it may (plan 9.3, last row). The text
/// is the path and query string of a URL: the host is an onion address and is not a term, and
/// the `query` argument is never sent. No engagement file protects nothing. A file that did not
/// load protects everything, because the terms are not known. The code is fixed, holds no term
/// and no URL, and is the same for every class of term.
fn protected_hold(protected: Option<&Protected>, text: &str) -> Option<(Status, &'static str)> {
    let status = Status::RefusedOutboundSecret;
    let protected = protected?;
    match protected.engagement.as_ref() {
        EngagementState::Absent => None,
        EngagementState::Invalid { .. } => Some((status, HOLD_ENGAGEMENT_INVALID)),
        EngagementState::Loaded(e) => protected
            .session
            .check_request_text(text, e)
            .err()
            .map(|r| (status, r.code())),
    }
}

/// One result record under construction.
struct Entry {
    map: Map<String, Value>,
    ok: bool,
    /// Host of the requested URL, for the audit trail only. Never in the result.
    host: Option<String>,
    status: Option<Status>,
    reason: Option<&'static str>,
    /// What redaction did, for the audit line.
    redaction: Option<RedactionFact>,
    /// The call got past the denylist step, so a listed host may carry the tag.
    tag_ok: bool,
    /// Listed hosts the redirect rule let through, in `tag` mode.
    hops: Vec<String>,
    /// Dials of the call and redirect hops followed, for the audit line. Both stay 0 for a call
    /// that was refused before any dial.
    attempts: u32,
    redirects: u32,
}

impl Entry {
    fn new(host: Option<&str>, url: Option<&str>) -> Self {
        let mut map = Map::new();
        map.insert("url".into(), json!(url));
        Entry {
            map,
            ok: false,
            host: host.map(str::to_owned),
            status: None,
            reason: None,
            redaction: None,
            tag_ok: false,
            hops: Vec::new(),
            attempts: 0,
            redirects: 0,
        }
    }

    fn set(&mut self, key: &str, value: Value) {
        self.map.insert(key.into(), value);
    }

    /// Adds a fixed warning code, once.
    fn warn(&mut self, code: &'static str) {
        let mut list = match self.map.remove("warnings") {
            Some(Value::Array(a)) => a,
            _ => Vec::new(),
        };
        if !list.iter().any(|w| w == code) {
            list.push(json!(code));
        }
        self.map.insert("warnings".into(), Value::Array(list));
    }

    fn status(&mut self, status: Status, reason: Option<&'static str>) {
        self.ok = matches!(status, Status::Fetched | Status::NotModified);
        self.status = Some(status);
        self.reason = reason;
        self.set("status", json!(status.code()));
        // A refusal the caller fixes says what to change. Any other keeps the text of its status.
        let detail = reason
            .and_then(next_step::reason_detail)
            .unwrap_or_else(|| status.detail());
        self.set("detail", json!(detail));
        self.set("retryable", json!(status.retryable()));
        self.set(
            "next_step",
            json!(next_step::for_status_reason(status, reason).code()),
        );
        match reason {
            Some(r) => self.set("reason", json!(r)),
            None => {
                self.map.remove("reason");
            }
        }
    }
}

/// What `attach_evidence` needs from the first fetch of a call.
struct Followup<'a> {
    a: &'a Args,
    url: &'a OnionUrl,
    report: &'a Report,
    page: &'a Page,
    /// SHA-256 of the sanitized and redacted text of the first page.
    text: Digest,
    level: redact::Level,
    now: u64,
    started: Instant,
    allow: &'a AllowFn,
    host: &'a str,
    /// The nonce of the call, for the blocks.
    nonce: &'a str,
}

struct Args {
    url: String,
    max_length: usize,
    offset: usize,
    /// Index of the first link of the window shown in `links`.
    link_offset: usize,
    query: Option<String>,
    new_circuit: bool,
    mode: OutputMode,
    extract: bool,
    /// `None`: the policy default.
    redact: Option<PolicyRedaction>,
    /// Add an evidence record (plan 13.5).
    evidence: bool,
    /// Fetch a second time on new circuits and compare. Needs `evidence`.
    second_fetch: bool,
    /// The `content_sha256` of an earlier result. The call answers `not_modified` when the new
    /// text has this hash.
    if_changed_from: Option<Digest>,
}

/// The part of `total` links that `link_offset` selects, and the `link_offset` of the next window
/// (`None` at the end). An offset past the end gives an empty window, not an error.
fn link_window(total: usize, link_offset: usize) -> (std::ops::Range<usize>, Option<usize>) {
    let start = link_offset.min(total);
    let end = link_offset.saturating_add(MAX_LINKS_SHOWN).min(total);
    (start..end, (end < total).then_some(end))
}

/// Fixed messages only. A message never holds a key, a value or any request text.
fn parse_args(args: Option<&JsonObject>) -> Result<Args, &'static str> {
    let args = args.ok_or("url is required")?;
    let mut out = Args {
        url: String::new(),
        max_length: DEFAULT_MAX_LENGTH,
        offset: 0,
        link_offset: 0,
        query: None,
        new_circuit: false,
        mode: OutputMode::Text,
        extract: false,
        redact: None,
        evidence: false,
        second_fetch: false,
        if_changed_from: None,
    };
    let mut have_url = false;
    for (key, v) in args {
        match key.as_str() {
            "url" => {
                out.url = v.as_str().ok_or("url must be a string")?.to_owned();
                have_url = true;
            }
            "max_length" => {
                out.max_length = v
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| (1..=MAX_MAX_LENGTH).contains(n))
                    .ok_or("max_length must be an integer from 1 to 100000")?;
            }
            "offset" => {
                out.offset = v
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| *n <= MAX_OFFSET)
                    .ok_or("offset must be an integer from 0 to 10000000")?;
            }
            "link_offset" => {
                out.link_offset = v
                    .as_u64()
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|n| *n <= MAX_LINK_OFFSET)
                    .ok_or("link_offset must be an integer from 0 to 100000")?;
            }
            "query" => out.query = Some(v.as_str().ok_or("query must be a string")?.to_owned()),
            "new_circuit" => {
                out.new_circuit = v.as_bool().ok_or("new_circuit must be a boolean")?
            }
            "output" => {
                out.mode = match v.as_str() {
                    Some("text") => OutputMode::Text,
                    Some("sealed") => OutputMode::Sealed,
                    _ => return Err("output must be \"text\" or \"sealed\""),
                };
            }
            "extract" => out.extract = v.as_bool().ok_or("extract must be a boolean")?,
            "evidence" => out.evidence = v.as_bool().ok_or("evidence must be a boolean")?,
            "second_fetch" => {
                out.second_fetch = v.as_bool().ok_or("second_fetch must be a boolean")?
            }
            "if_changed_from" => {
                out.if_changed_from = Some(
                    v.as_str()
                        .and_then(Digest::from_hex)
                        .ok_or("if_changed_from must be 64 lowercase hex characters")?,
                );
            }
            "redact" => {
                out.redact = Some(match v.as_str() {
                    Some("strict") => PolicyRedaction::Strict,
                    Some("standard") => PolicyRedaction::Standard,
                    Some("off") => PolicyRedaction::Off,
                    _ => return Err("redact must be \"strict\", \"standard\" or \"off\""),
                });
            }
            _ => return Err("unknown argument"),
        }
    }
    if !have_url {
        return Err("url is required");
    }
    if out.second_fetch && !out.evidence {
        return Err("second_fetch needs evidence");
    }
    Ok(out)
}

/// The outbound scanner on the URL as given and on the query.
fn scan(a: &Args) -> Result<(), (Status, &'static str)> {
    let verdict = |r: outbound::Refusal| match r {
        outbound::Refusal::QueryTooLong => (Status::RefusedPolicy, r.code()),
        _ => (Status::RefusedOutboundSecret, r.code()),
    };
    outbound::scan_url(&a.url).map_err(verdict)?;
    if let Some(q) = &a.query {
        outbound::scan_query(q).map_err(verdict)?;
        // The paging code has its own, byte-based limit. Stop here, not after the fetch.
        if q.len() > frame::MAX_QUERY_BYTES {
            return Err((Status::RefusedPolicy, "query_too_long"));
        }
    }
    Ok(())
}

/// `scheme://host[:port]/` of `url`: no path and no query.
fn origin_of(url: &OnionUrl) -> String {
    let full = url.to_string();
    let origin = full.strip_suffix(url.path_and_query()).unwrap_or(&full);
    format!("{origin}/")
}

/// Sanitizes a network string and cuts it to `max_chars`.
fn clean(s: &str, max_chars: usize) -> String {
    sanitize::sanitize(s, sha256)
        .text
        .chars()
        .take(max_chars)
        .collect()
}

/// A block as a JSON string. Network text reaches a result through a [`frame::Block`] or not at all.
pub(crate) fn block(b: &frame::Block) -> Value {
    Value::String(b.to_string())
}

/// Wraps a sanitized network string in the untrusted markers of this call. An empty string stays
/// empty: it holds no text. Every network string of a result sits inside such a block or inside
/// `content`, so the nonce, which the page cannot know, is the only thing that closes a block.
pub(crate) fn framed(text: &str, nonce: &str, source: Source) -> Result<Value, McpError> {
    match frame::frame_opt(text, nonce, source) {
        Ok(Some(b)) => Ok(block(&b)),
        Ok(None) => Ok(Value::String(String::new())),
        Err(_) => Err(McpError::internal_error(
            "the page could not be shown",
            None,
        )),
    }
}

/// Audit reason of a source that the deadline of the hunt call cut.
pub(crate) const REASON_CALL_DEADLINE: &str = "call_deadline";

/// True when the failure is the end of the time the request was given.
fn ran_out_of_time(f: &Failure) -> bool {
    matches!(
        f,
        Failure::Deadline
            | Failure::Net(
                ConnectError::Socks(SocksError::Deadline)
                    | ConnectError::Fetch(FetchError::Deadline)
            )
    )
}

/// The status and fixed reason code for a request that ended without a page.
pub(crate) fn failure_verdict(f: &Failure) -> (Status, &'static str) {
    match f {
        Failure::Blocked(Blocked::GlobalBreaker) => (Status::TorUnavailable, "proxy_breaker_open"),
        Failure::Blocked(Blocked::HostBreaker) => (Status::ServiceUnreachable, "host_breaker_open"),
        Failure::Deadline => (Status::Timeout, "deadline"),
        Failure::Stopped(s) => match s {
            Stop::Clearnet => (Status::RefusedPolicy, "redirect_clearnet"),
            Stop::NotAllowed => (Status::RefusedPolicy, "redirect_not_allowed"),
            Stop::TooManyRedirects => (Status::HttpError, "too_many_redirects"),
            Stop::Loop => (Status::HttpError, "redirect_loop"),
            Stop::BadLocation => (Status::HttpError, "redirect_bad_location"),
        },
        Failure::Net(e) => net_verdict(e),
    }
}

fn net_verdict(e: &ConnectError) -> (Status, &'static str) {
    if proxy_unreachable(e) {
        return (Status::TorUnavailable, "proxy_unreachable");
    }
    match e {
        ConnectError::Socks(SocksError::Deadline) => (Status::Timeout, "connect_deadline"),
        ConnectError::Socks(SocksError::Refused(code)) => {
            let status = match code {
                0xF0 | 0xF1 => Status::DescriptorNotFound,
                0xF7 => Status::Timeout,
                _ => Status::ServiceUnreachable,
            };
            (status, SocksError::refusal_label(*code))
        }
        ConnectError::Socks(SocksError::Protocol(_) | SocksError::AuthRejected) => {
            (Status::TorUnavailable, "proxy_protocol")
        }
        ConnectError::Socks(SocksError::Io(_)) => (Status::ServiceUnreachable, "proxy_io"),
        ConnectError::Socks(SocksError::BadArgument(_)) => {
            (Status::ServiceUnreachable, "bad_argument")
        }
        ConnectError::Tls(_) => (Status::ServiceUnreachable, "tls_failed"),
        ConnectError::Fetch(FetchError::Deadline) => (Status::Timeout, "deadline"),
        ConnectError::Fetch(FetchError::Http("timeout")) => (Status::Timeout, "read_timeout"),
        ConnectError::Fetch(FetchError::Http(_)) => (Status::HttpError, "malformed_response"),
        ConnectError::Fetch(FetchError::CompressionBomb) => (Status::TooLarge, "compression_ratio"),
        ConnectError::Fetch(FetchError::UnsupportedEncoding | FetchError::BadEncoding) => {
            (Status::UnsupportedContent, "content_encoding")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every reason a fetch can give is in the next_step table, so the table never falls back to
    /// the default of a status for a reason that nobody looked at.
    #[test]
    fn every_failure_reason_has_a_next_step_entry() {
        use onion_researcher_core::next_step;
        let mut verdicts = vec![
            failure_verdict(&Failure::Deadline),
            failure_verdict(&Failure::Blocked(Blocked::GlobalBreaker)),
            failure_verdict(&Failure::Blocked(Blocked::HostBreaker)),
        ];
        for stop in [
            Stop::Clearnet,
            Stop::NotAllowed,
            Stop::TooManyRedirects,
            Stop::Loop,
            Stop::BadLocation,
        ] {
            verdicts.push(failure_verdict(&Failure::Stopped(stop)));
        }
        for code in 0..=255u8 {
            verdicts.push(net_verdict(&ConnectError::Socks(SocksError::Refused(code))));
        }
        verdicts.extend([
            net_verdict(&ConnectError::Socks(SocksError::Deadline)),
            net_verdict(&ConnectError::Socks(SocksError::AuthRejected)),
            net_verdict(&ConnectError::Socks(SocksError::BadArgument("x"))),
            net_verdict(&ConnectError::Fetch(FetchError::Deadline)),
            net_verdict(&ConnectError::Fetch(FetchError::Http("timeout"))),
            net_verdict(&ConnectError::Fetch(FetchError::Http("other"))),
            net_verdict(&ConnectError::Fetch(FetchError::CompressionBomb)),
            net_verdict(&ConnectError::Fetch(FetchError::UnsupportedEncoding)),
            net_verdict(&ConnectError::Fetch(FetchError::BadEncoding)),
        ]);
        for (status, reason) in verdicts {
            assert!(
                next_step::for_reason(reason).is_some(),
                "no next_step for {reason} ({})",
                status.code()
            );
        }
    }

    /// Every warning code that the code can write fits the pattern of the schema, which has no
    /// list of them. A new `WARN_` constant that is not in this list fails the scan below.
    #[test]
    fn every_warning_code_fits_the_schema_pattern() {
        use crate::denylist::{WARN_CLOCK_SKEW, WARN_STALE, WARN_UNTRUSTED};
        let codes = [
            ("WARN_SANITIZER_LIMIT", WARN_SANITIZER_LIMIT),
            ("WARN_REDACT_FLOOR", WARN_REDACT_FLOOR),
            ("WARN_DENYLISTED", WARN_DENYLISTED),
            ("WARN_DENYLISTED_HOP", WARN_DENYLISTED_HOP),
            ("WARN_UNTRUSTED", WARN_UNTRUSTED),
            ("WARN_STALE", WARN_STALE),
            ("WARN_CLOCK_SKEW", WARN_CLOCK_SKEW),
        ];
        let tools = crate::manifest::tools();
        let fetch = tools.iter().find(|t| t.name == "onion_fetch").unwrap();
        let schema = serde_json::to_value(fetch.output_schema.as_ref().unwrap()).unwrap();
        let item = &schema["properties"]["results"]["items"]["properties"]["warnings"]["items"];
        // The test reads the shape from the pattern it checks: lower case and `_`, 1 to 40.
        assert_eq!(item["pattern"], "^[a-z_]{1,40}$");
        for (name, code) in codes {
            assert!(
                (1..=40).contains(&code.len())
                    && code.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                "{name} = {code:?} does not fit the pattern"
            );
        }
        // Every `const WARN_` of this file is in the list.
        let source = include_str!("fetch_tool.rs");
        let declared = |l: &&str| l.starts_with("const WARN_") || l.starts_with("pub const WARN_");
        for line in source.lines().filter(declared) {
            let name = line
                .split("const ")
                .nth(1)
                .and_then(|r| r.split(':').next())
                .unwrap();
            assert!(
                codes.iter().any(|(n, _)| *n == name),
                "{name} is not checked"
            );
        }
        // Known-false: a code outside the pattern is caught by the same check.
        assert!(
            "Denylisted-Host"
                .bytes()
                .any(|b| !(b.is_ascii_lowercase() || b == b'_'))
        );
    }

    #[test]
    fn a_new_entry_may_not_carry_the_denylist_tag_until_the_call_passed_the_policy_checks() {
        let e = Entry::new(Some("host.onion"), None);
        assert!(
            !e.tag_ok,
            "a refusal before the denylist step must show no tag"
        );
        assert!(e.hops.is_empty());
    }

    fn args(v: Value) -> JsonObject {
        match v {
            Value::Object(m) => m,
            _ => JsonObject::new(),
        }
    }

    fn parsed(v: Value) -> Result<Args, &'static str> {
        parse_args(Some(&args(v)))
    }

    #[test]
    fn defaults() {
        let a = parsed(json!({ "url": "http://x" })).unwrap();
        assert_eq!(a.max_length, DEFAULT_MAX_LENGTH);
        assert_eq!(a.offset, 0);
        assert_eq!(a.link_offset, 0);
        assert_eq!(a.query, None);
        assert!(!a.new_circuit);
        assert_eq!(a.mode, OutputMode::Text);
        assert!(!a.extract);
        assert_eq!(a.redact, None);
    }

    #[test]
    fn good_options_are_read() {
        let a = parsed(json!({
            "url": "http://x", "max_length": 1, "offset": 10_000_000,
            "query": "q", "new_circuit": true, "output": "sealed",
            "extract": true, "redact": "strict"
        }))
        .unwrap();
        assert!(a.extract);
        assert_eq!(a.redact, Some(PolicyRedaction::Strict));
        assert_eq!((a.max_length, a.offset), (1, 10_000_000));
        assert_eq!(a.query.as_deref(), Some("q"));
        assert!(a.new_circuit);
        assert_eq!(a.mode, OutputMode::Sealed);
    }

    /// The window of `links` for a `link_offset`: (total, offset) -> (start, end, next).
    #[test]
    fn the_link_window_starts_at_the_offset_and_ends_at_100_or_the_end() {
        let cases: [(usize, usize, usize, usize, Option<usize>); 14] = [
            (0, 0, 0, 0, None),
            (1, 0, 0, 1, None),
            (100, 0, 0, 100, None),
            (101, 0, 0, 100, Some(100)),
            (250, 0, 0, 100, Some(100)),
            (250, 100, 100, 200, Some(200)),
            (250, 200, 200, 250, None),
            (250, 150, 150, 250, None),
            (250, 249, 249, 250, None),
            (250, 250, 250, 250, None),
            (250, 10_000, 250, 250, None),
            (250, 99, 99, 199, Some(199)),
            (0, 100_000, 0, 0, None),
            (250, usize::MAX, 250, 250, None),
        ];
        for (total, offset, start, end, next) in cases {
            let (w, n) = link_window(total, offset);
            assert_eq!((w.start, w.end, n), (start, end, next), "{total} {offset}");
        }
    }

    #[test]
    fn link_offset_is_an_integer_from_0_to_the_extractor_cap() {
        assert_eq!(MAX_LINK_OFFSET, 100_000);
        for (v, want) in [(0, 0), (1, 1), (100, 100), (100_000, 100_000)] {
            let a = parsed(json!({ "url": "http://x", "link_offset": v })).unwrap();
            assert_eq!(a.link_offset, want);
        }
        for bad in [
            json!(-1),
            json!(100_001),
            json!(1.5),
            json!("5"),
            json!(null),
            json!(true),
            json!([1]),
        ] {
            assert_eq!(
                parsed(json!({ "url": "http://x", "link_offset": bad })).err(),
                Some("link_offset must be an integer from 0 to 100000"),
                "{bad}"
            );
        }
    }

    #[test]
    fn every_redact_value_is_read() {
        for (text, want) in [
            ("strict", PolicyRedaction::Strict),
            ("standard", PolicyRedaction::Standard),
            ("off", PolicyRedaction::Off),
        ] {
            let a = parsed(json!({ "url": "x", "redact": text })).unwrap();
            assert_eq!(a.redact, Some(want), "{text}");
        }
    }

    /// Known-false: a hash that is not 64 lowercase hex characters is refused, and the message
    /// does not repeat it.
    #[test]
    fn if_changed_from_takes_only_a_sha256_in_lowercase_hex() {
        let want = "if_changed_from must be 64 lowercase hex characters";
        let good = "ab".repeat(32);
        let a = parsed(json!({ "url": "x", "if_changed_from": good })).unwrap();
        assert_eq!(a.if_changed_from, Digest::from_hex(&good));
        let long = "ab".repeat(33);
        let bad = [
            json!(""),
            json!("ab"),
            json!(good.to_uppercase()),
            json!(&good[..63]),
            json!(long),
            json!(format!("{good}\n")),
            json!(format!(" {good}")),
            json!("g".repeat(64)),
            json!(5),
            json!(null),
            json!([good]),
        ];
        for v in bad {
            let err = parsed(json!({ "url": "x", "if_changed_from": v })).err();
            assert_eq!(err, Some(want), "{v}");
        }
    }

    #[test]
    fn evidence_options_parse() {
        let a = parsed(json!({ "url": "x", "evidence": true, "second_fetch": true })).unwrap();
        assert!(a.evidence && a.second_fetch);
        let a = parsed(json!({ "url": "x", "evidence": true })).unwrap();
        assert!(a.evidence && !a.second_fetch);
        let a = parsed(json!({ "url": "x" })).unwrap();
        assert!(!a.evidence && !a.second_fetch && a.if_changed_from.is_none());
    }

    /// Known-false inputs: each must be refused with a fixed message.
    #[test]
    fn bad_arguments_get_fixed_messages_without_echo() {
        let cases = [
            (None, "url is required"),
            (Some(json!({})), "url is required"),
            (Some(json!({ "max_length": 5 })), "url is required"),
            (Some(json!({ "url": 5 })), "url must be a string"),
            (Some(json!({ "url": ["a"] })), "url must be a string"),
            (
                Some(json!({ "url": "x", "max_length": 0 })),
                "max_length must be an integer from 1 to 100000",
            ),
            (
                Some(json!({ "url": "x", "max_length": 100_001 })),
                "max_length must be an integer from 1 to 100000",
            ),
            (
                Some(json!({ "url": "x", "max_length": -1 })),
                "max_length must be an integer from 1 to 100000",
            ),
            (
                Some(json!({ "url": "x", "max_length": 1.5 })),
                "max_length must be an integer from 1 to 100000",
            ),
            (
                Some(json!({ "url": "x", "max_length": "10" })),
                "max_length must be an integer from 1 to 100000",
            ),
            (
                Some(json!({ "url": "x", "offset": -1 })),
                "offset must be an integer from 0 to 10000000",
            ),
            (
                Some(json!({ "url": "x", "offset": 10_000_001 })),
                "offset must be an integer from 0 to 10000000",
            ),
            (
                Some(json!({ "url": "x", "query": 7 })),
                "query must be a string",
            ),
            (
                Some(json!({ "url": "x", "new_circuit": "yes" })),
                "new_circuit must be a boolean",
            ),
            (
                Some(json!({ "url": "x", "output": "html" })),
                "output must be \"text\" or \"sealed\"",
            ),
            (
                Some(json!({ "url": "x", "output": null })),
                "output must be \"text\" or \"sealed\"",
            ),
            (
                Some(json!({ "url": "x", "extract": "yes" })),
                "extract must be a boolean",
            ),
            (
                Some(json!({ "url": "x", "extract": null })),
                "extract must be a boolean",
            ),
            (
                Some(json!({ "url": "x", "redact": "Strict" })),
                "redact must be \"strict\", \"standard\" or \"off\"",
            ),
            (
                Some(json!({ "url": "x", "redact": true })),
                "redact must be \"strict\", \"standard\" or \"off\"",
            ),
            (
                Some(json!({ "url": "x", "redact": "" })),
                "redact must be \"strict\", \"standard\" or \"off\"",
            ),
            (
                Some(json!({ "url": "x", "SECRET-FIELD": 1 })),
                "unknown argument",
            ),
            (
                Some(json!({ "url": "x", "evidence": "yes" })),
                "evidence must be a boolean",
            ),
            (
                Some(json!({ "url": "x", "second_fetch": 1 })),
                "second_fetch must be a boolean",
            ),
            (
                Some(json!({ "url": "x", "second_fetch": true })),
                "second_fetch needs evidence",
            ),
            (
                Some(json!({ "url": "x", "second_fetch": true, "evidence": false })),
                "second_fetch needs evidence",
            ),
        ];
        for (input, want) in cases {
            let input = input.map(args);
            let err = parse_args(input.as_ref()).err();
            assert_eq!(err, Some(want), "input {input:?}");
            assert!(!want.contains("SECRET"));
        }
    }

    #[test]
    fn scan_maps_refusals_to_typed_statuses() {
        let a = |url: &str, query: Option<&str>| Args {
            url: url.to_owned(),
            max_length: 1,
            offset: 0,
            link_offset: 0,
            query: query.map(str::to_owned),
            new_circuit: false,
            mode: OutputMode::Text,
            extract: false,
            redact: None,
            evidence: false,
            second_fetch: false,
            if_changed_from: None,
        };
        let host = "http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
        assert_eq!(scan(&a(&format!("{host}/about"), Some("hello"))), Ok(()));
        let secret = format!("{host}/?k=AKIAIOSFODNN7EXAMPLE");
        assert_eq!(
            scan(&a(&secret, None)),
            Err((Status::RefusedOutboundSecret, "secret_format"))
        );
        assert_eq!(
            scan(&a(host, Some("AKIAIOSFODNN7EXAMPLE"))),
            Err((Status::RefusedOutboundSecret, "secret_format"))
        );
        let long = "a ".repeat(70);
        assert_eq!(
            scan(&a(host, Some(&long))),
            Err((Status::RefusedPolicy, "query_too_long"))
        );
        // 100 characters, 300 bytes: inside the scanner limit, over the paging limit.
        let wide = "\u{20ac}".repeat(100);
        assert_eq!(
            scan(&a(host, Some(&wide))),
            Err((Status::RefusedPolicy, "query_too_long"))
        );
    }

    /// A call deadline must never be read into a failure of the site, and the other way round.
    #[test]
    fn only_the_end_of_the_given_time_is_running_out_of_time() {
        for f in [
            Failure::Deadline,
            Failure::Net(ConnectError::Socks(SocksError::Deadline)),
            Failure::Net(ConnectError::Fetch(FetchError::Deadline)),
        ] {
            assert!(ran_out_of_time(&f), "{f:?}");
        }
        for f in [
            Failure::Blocked(Blocked::HostBreaker),
            Failure::Blocked(Blocked::GlobalBreaker),
            Failure::Stopped(Stop::Loop),
            // Tor's own time limit, and a read the site let time out.
            Failure::Net(ConnectError::Socks(SocksError::Refused(0xF7))),
            Failure::Net(ConnectError::Fetch(FetchError::Http("timeout"))),
        ] {
            assert!(!ran_out_of_time(&f), "{f:?}");
        }
    }

    #[test]
    fn reasons_are_fixed_codes() {
        let all = [
            failure_verdict(&Failure::Blocked(Blocked::GlobalBreaker)),
            failure_verdict(&Failure::Blocked(Blocked::HostBreaker)),
            failure_verdict(&Failure::Deadline),
            failure_verdict(&Failure::Stopped(Stop::Clearnet)),
            failure_verdict(&Failure::Stopped(Stop::NotAllowed)),
            failure_verdict(&Failure::Stopped(Stop::TooManyRedirects)),
            failure_verdict(&Failure::Stopped(Stop::Loop)),
            failure_verdict(&Failure::Stopped(Stop::BadLocation)),
            net_verdict(&ConnectError::Socks(SocksError::Refused(0xF0))),
            net_verdict(&ConnectError::Socks(SocksError::Refused(0xF7))),
            net_verdict(&ConnectError::Socks(SocksError::Refused(4))),
            net_verdict(&ConnectError::Socks(SocksError::AuthRejected)),
            net_verdict(&ConnectError::Socks(SocksError::Deadline)),
            net_verdict(&ConnectError::Fetch(FetchError::Http("timeout"))),
            net_verdict(&ConnectError::Fetch(FetchError::Http("http error"))),
            net_verdict(&ConnectError::Fetch(FetchError::CompressionBomb)),
            net_verdict(&ConnectError::Fetch(FetchError::BadEncoding)),
        ];
        for (_, reason) in all {
            assert!(
                !reason.is_empty() && reason.len() <= 40,
                "reason {reason:?}"
            );
            assert!(reason.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
        }
        assert_eq!(all[8].0, Status::DescriptorNotFound);
        assert_eq!(all[9].0, Status::Timeout);
        assert_eq!(all[10].0, Status::ServiceUnreachable);
        assert_eq!(all[11].0, Status::TorUnavailable);
    }

    #[test]
    fn refused_proxy_connection_is_tor_unavailable() {
        let e = ConnectError::Socks(SocksError::Io(std::io::Error::from(
            std::io::ErrorKind::ConnectionRefused,
        )));
        assert_eq!(
            net_verdict(&e),
            (Status::TorUnavailable, "proxy_unreachable")
        );
    }

    #[test]
    fn clean_cuts_and_sanitizes() {
        assert_eq!(clean("text/html", 64), "text/html");
        assert_eq!(clean(&"a".repeat(100), 10).len(), 10);
        assert!(!clean("a\u{202e}b\u{1b}[31m", 64).contains('\u{202e}'));
    }
}
