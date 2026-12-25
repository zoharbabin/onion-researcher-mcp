//! Startup self-check, I/O part. Plan section 18, "Startup self-check".
//!
//! `core::selfcheck` judges text. This module gets the text and the network
//! answers, through the [`Platform`] trait:
//!
//! - [`Real`] reads the real `/proc` files and talks to the real proxy. The
//!   `mcp` binary always uses it.
//! - Tests give the library a different [`Platform`], so the checks run off a
//!   container with injected facts. No environment variable or flag turns a
//!   check off: the only way to change what is checked is to call the library
//!   with another `Platform`, and the shipped binary does not.
//!
//! Items 1 to 4 and 6 run before the server serves anything. Item 5, the
//! canary, runs in the background ([`canary_loop`]). Until it has passed once,
//! `onion_fetch` answers `tor_bootstrapping`. After that, a failed canary makes
//! it answer `tor_unavailable` until the next one passes. There is no other
//! path to the network in either case.

use std::future::Future;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::audit::{AuditLog, Clock};
use crate::sandbox;
use onion_researcher_core::policy::Mode;
use onion_researcher_core::selfcheck::{
    self, CanaryOutcome, Item, Results, State, TorHealth, TorState, TorView,
};
use onion_researcher_net::client::{
    self, ConnectError, FetchError, Fetcher, Limits, Method, Outcome, Request1,
};
use onion_researcher_net::remote::{self, Upstream};
use onion_researcher_net::socks::{self, Isolation};

/// `www.torproject.org`, from the Tor Project's own list at
/// <https://onion.torproject.org/>. Listed there with the `http` scheme. It is
/// the only address the self-check ever asks Arti to reach.
pub const CANARY_HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
pub const CANARY_PORT: u16 = 80;
/// One canary attempt. A first circuit takes 9 to 17 s, a cold one up to a minute.
const CANARY_DEADLINE: Duration = Duration::from_secs(60);
/// The greeting only needs a local round trip.
const GREETING_DEADLINE: Duration = Duration::from_secs(5);
/// How long the real server waits for Arti to answer a greeting at start.
const GREETING_GRACE: Duration = Duration::from_secs(30);
/// Pause between greeting attempts inside the grace time.
const GREETING_RETRY: Duration = Duration::from_secs(1);
/// The canary page is about 25 KB. Reading more than this means it is not the page.
const CANARY_MAX_BYTES: usize = 256 * 1024;
/// Isolation credentials of the canary. Fixed, so it has its own circuit and
/// never shares one with a page a user asked for.
const CANARY_USER: &[u8] = b"onion-researcher-selfcheck";
const CANARY_PASSWORD: &[u8] = b"canary";

/// The files the self-check reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcFile {
    /// `/proc/self/status`
    Status,
    /// `/proc/self/mounts`
    Mounts,
    /// `/proc/net/route`
    Route,
}

impl ProcFile {
    pub const fn path(self) -> &'static str {
        match self {
            ProcFile::Status => "/proc/self/status",
            ProcFile::Mounts => "/proc/self/mounts",
            ProcFile::Route => "/proc/net/route",
        }
    }
}

/// Where the self-check gets its facts. Everything it reads or sends goes
/// through here.
pub trait Platform: Send + Sync + 'static {
    /// The text of one `/proc` file.
    fn read_proc(&self, file: ProcFile) -> io::Result<String>;

    /// The file system sandbox of `mcp` (task P7-2). The default applies nothing and says so, so
    /// a test platform never restricts the test process. [`Real`] applies Landlock.
    fn apply_sandbox(&self, _scope: &sandbox::Scope) -> sandbox::Report {
        sandbox::Report::not_applied()
    }

    /// Item 4. True when the SOCKS5 server at `proxy` answers a greeting.
    /// `None` means no proxy is configured.
    fn greet(&self, proxy: Option<Upstream>) -> impl Future<Output = bool> + Send;

    /// How long item 4 keeps asking before it fails. Arti may still be
    /// starting when `docker compose run` starts the server. Zero means one try.
    fn greeting_grace(&self) -> Duration {
        Duration::ZERO
    }

    /// Item 5. One attempt to reach the pinned canary. `clock` is the local
    /// clock in Unix milliseconds, for the `Date` comparison.
    fn canary(
        &self,
        proxy: Option<Upstream>,
        clock: Clock,
    ) -> impl Future<Output = CanaryOutcome> + Send;
}

/// The real thing: `/proc`, the proxy and the canary.
#[derive(Clone, Copy, Debug, Default)]
pub struct Real;

impl Platform for Real {
    fn read_proc(&self, file: ProcFile) -> io::Result<String> {
        std::fs::read_to_string(file.path())
    }

    fn greeting_grace(&self) -> Duration {
        GREETING_GRACE
    }

    fn apply_sandbox(&self, scope: &sandbox::Scope) -> sandbox::Report {
        sandbox::apply(scope)
    }

    async fn greet(&self, proxy: Option<Upstream>) -> bool {
        match proxy {
            Some(Upstream::Socks(addr)) => socks::greet(addr, GREETING_DEADLINE).await.is_ok(),
            // The `net` service sends the greeting to Arti. A running service with Arti down
            // answers false, so this item still fails closed.
            Some(Upstream::Net(socket)) => remote::greet(socket, GREETING_DEADLINE).await,
            None => false,
        }
    }

    async fn canary(&self, proxy: Option<Upstream>, clock: Clock) -> CanaryOutcome {
        let Some(proxy) = proxy else {
            return CanaryOutcome::Unreachable;
        };
        let Ok(iso) = Isolation::new(CANARY_USER, CANARY_PASSWORD) else {
            return CanaryOutcome::Unreachable;
        };
        let started = std::time::Instant::now();
        let limits = |started: std::time::Instant| Limits {
            deadline: CANARY_DEADLINE.saturating_sub(started.elapsed()),
            max_compressed: CANARY_MAX_BYTES,
            max_decompressed: CANARY_MAX_BYTES,
            ..Limits::default()
        };
        let req = Request1 {
            method: Method::Get,
            host: CANARY_HOST,
            port: CANARY_PORT,
            default_port: 80,
            path_and_query: "/",
        };
        let result = match proxy {
            Upstream::Socks(addr) => {
                let Ok(stream) =
                    socks::dial(addr, CANARY_HOST, CANARY_PORT, &iso, CANARY_DEADLINE).await
                else {
                    return CanaryOutcome::Unreachable;
                };
                client::fetch_over(stream, &req, limits(started)).await
            }
            // The `net` service dials. The same request, the same caps and the same answer.
            Upstream::Net(socket) => {
                match Fetcher::net(socket)
                    .fetch(&req, false, &iso, limits(started))
                    .await
                {
                    Ok(outcome) => Ok(outcome),
                    Err(ConnectError::Fetch(e)) => Err(e),
                    Err(_) => return CanaryOutcome::Unreachable,
                }
            }
        };
        match result {
            Ok(Outcome::Page(p)) => {
                selfcheck::canary_verdict(p.status, p.date.as_deref(), clock() / 1000)
            }
            Ok(_) => CanaryOutcome::BadResponse,
            Err(FetchError::Deadline | FetchError::Http(_)) => CanaryOutcome::Unreachable,
            Err(_) => CanaryOutcome::BadResponse,
        }
    }
}

/// The text of `/proc/self/status` as it was before the file system sandbox was applied.
///
/// The Landlock call sets `PR_SET_NO_NEW_PRIVS` itself. Read after it, item 1 would show
/// `NoNewPrivs: 1` whatever the container settings are, and a compose file without
/// `no-new-privileges` would not be refused. `mcp` takes it with [`apply_sandbox_after_snapshot`],
/// which fixes the order in one place.
#[derive(Debug)]
pub struct ProcessSnapshot(io::Result<String>);

impl ProcessSnapshot {
    /// Reads the status now. Use it only when no sandbox is applied by this process.
    pub fn read<P: Platform>(platform: &P) -> Self {
        Self(platform.read_proc(ProcFile::Status))
    }
}

/// Takes the [`ProcessSnapshot`], then applies the sandbox. The order is the point.
pub fn apply_sandbox_after_snapshot<P: Platform>(
    platform: &P,
    scope: &sandbox::Scope,
) -> (sandbox::Report, ProcessSnapshot) {
    let snapshot = ProcessSnapshot::read(platform);
    (platform.apply_sandbox(scope), snapshot)
}

/// Runs items 1 to 4 on the status of the process now. Use it only in a process that applies no
/// sandbox (`watch`). A caller that applies a sandbox before the check must not use it: the
/// sandbox sets no-new-privileges, so a late read cannot see a removed setting. `mcp` uses
/// [`apply_sandbox_after_snapshot`] and [`run_startup_with`]. A test fails if `watch.rs` names
/// `apply_sandbox`.
pub async fn run_startup<P: Platform>(
    platform: &P,
    proxy: Option<Upstream>,
    policy_parsed: bool,
) -> Results {
    run_startup_with(
        platform,
        proxy,
        policy_parsed,
        ProcessSnapshot::read(platform),
    )
    .await
}

/// Runs items 1 to 4. `policy_parsed` is item 6: the caller has already loaded
/// the policy, so it is true here. A file that cannot be read, or a proxy that
/// is not configured, is a failure of that item, never a pass. Item 1 judges `status`.
pub async fn run_startup_with<P: Platform>(
    platform: &P,
    proxy: Option<Upstream>,
    policy_parsed: bool,
    status: ProcessSnapshot,
) -> Results {
    let mut r = Results::pending();
    let state = |ok: bool| if ok { State::Pass } else { State::Fail };

    // Item 1.
    let process = status.0.map(|t| selfcheck::check_status(&t));
    for (item, ok) in [
        (Item::NonRoot, process.as_ref().is_ok_and(|p| p.non_root)),
        (
            Item::NoCapabilities,
            process.as_ref().is_ok_and(|p| p.no_capabilities),
        ),
        (
            Item::NoNewPrivileges,
            process.as_ref().is_ok_and(|p| p.no_new_privileges),
        ),
        (
            Item::SeccompFilter,
            process.as_ref().is_ok_and(|p| p.seccomp_filter),
        ),
    ] {
        r.set(item, state(ok));
    }
    // Item 2.
    r.set(
        Item::ReadOnlyRoot,
        state(
            platform
                .read_proc(ProcFile::Mounts)
                .is_ok_and(|t| selfcheck::root_is_read_only(&t)),
        ),
    );
    // Item 3.
    r.set(
        Item::NoDefaultRoute,
        state(
            platform
                .read_proc(ProcFile::Route)
                .is_ok_and(|t| selfcheck::no_default_route(&t)),
        ),
    );
    // Item 4.
    r.set(
        Item::SocksGreeting,
        state(greet_with_grace(platform, proxy).await),
    );
    // Item 6.
    r.set(Item::PolicyParses, state(policy_parsed));
    r
}

/// Item 4. Asks once, then again every second until the platform's grace time
/// is over. It still fails closed: no answer in time is a failure.
async fn greet_with_grace<P: Platform>(platform: &P, proxy: Option<Upstream>) -> bool {
    let started = std::time::Instant::now();
    loop {
        if platform.greet(proxy).await {
            return true;
        }
        if proxy.is_none() || started.elapsed() >= platform.greeting_grace() {
            return false;
        }
        tokio::time::sleep(GREETING_RETRY).await;
    }
}

/// What `onion_fetch` may do right now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gate {
    Open,
    /// The canary has not passed yet.
    Bootstrapping,
    /// The canary passed once and the last check failed.
    Unavailable,
}

struct Inner {
    startup: Results,
    tor: TorHealth,
    /// Canary passes so far. Only ever grows.
    passes: u64,
    /// What the file system sandbox reported at start, and whether it was required.
    sandbox: (sandbox::Report, bool),
}

/// The self-check state that changes during a run: the startup results and the
/// Tor health. Shared between the canary task, the fetch tool and `onion_status`.
pub struct Health {
    inner: Mutex<Inner>,
    /// A caller found the proxy breaker open. The canary loop looks again soon.
    nudge: tokio::sync::Notify,
}

impl Default for Health {
    fn default() -> Self {
        Self::new()
    }
}

impl Health {
    /// Nothing is known yet: every item is pending and Tor is bootstrapping.
    pub fn new() -> Self {
        Health {
            inner: Mutex::new(Inner {
                startup: Results::pending(),
                tor: TorHealth::new(),
                passes: 0,
                sandbox: (sandbox::Report::not_applied(), false),
            }),
            nudge: tokio::sync::Notify::new(),
        }
    }

    /// Asks the canary loop to check now instead of at its next scheduled time. Called when the
    /// proxy breaker is open: the canary is the only thing that closes it, and after a pass it
    /// waits `Timing::recheck` (10 minutes), so a proxy that came back would stay shut out that
    /// long. The loop keeps `Timing::nudge_gap` between two checks, so many callers are one check.
    pub fn nudge_canary(&self) {
        self.nudge.notify_one();
    }

    /// Completes when a caller asked for a check (`nudge_canary`), and uses the request up.
    pub async fn canary_nudged(&self) {
        self.nudge.notified().await;
    }

    /// Stores what the file system sandbox reported at start and whether it was required.
    pub fn set_sandbox(&self, report: sandbox::Report, required: bool) {
        self.lock().sandbox = (report, required);
    }

    /// The `sandbox` object of `onion_status`. Codes and numbers only.
    pub fn sandbox_json(&self) -> serde_json::Value {
        let (report, required) = self.lock().sandbox;
        serde_json::json!({
            "landlock": {
                "state": report.state.code(),
                "kernel_abi": report.kernel_abi,
                "required": required,
            }
        })
    }

    /// Stores the results of items 1 to 4 and 6.
    pub fn set_startup(&self, results: Results) {
        self.lock().startup = results;
    }

    /// The state of every item, with item 5 taken from the Tor health.
    pub fn results(&self) -> Results {
        let inner = self.lock();
        merged(&inner)
    }

    /// Records one canary attempt. Returns the new results when what a reader
    /// sees changed, so the caller can write one audit event for the change.
    pub fn record_canary(&self, outcome: CanaryOutcome, now_ms: u64) -> Option<Results> {
        let mut inner = self.lock();
        if outcome == CanaryOutcome::Pass {
            inner.passes = inner.passes.saturating_add(1);
        }
        inner.tor.record(outcome, now_ms).then(|| merged(&inner))
    }

    /// How many canary attempts have passed. A caller that sees this grow knows
    /// a canary passed since it last looked.
    pub fn canary_passes(&self) -> u64 {
        self.lock().passes
    }

    pub fn tor_view(&self) -> TorView {
        self.lock().tor.view()
    }

    /// Seconds since the last canary pass, or `None` if it never passed.
    pub fn last_canary_ok_seconds_ago(&self, now_ms: u64) -> Option<u64> {
        self.lock().tor.last_ok_seconds_ago(now_ms)
    }

    pub fn gate(&self) -> Gate {
        match self.lock().tor.view().state {
            TorState::Ready => Gate::Open,
            TorState::Bootstrapping => Gate::Bootstrapping,
            TorState::Unavailable => Gate::Unavailable,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn merged(inner: &Inner) -> Results {
    let mut r = inner.startup;
    r.set(Item::TorCanary, inner.tor.view().item);
    r
}

/// How the canary task waits between attempts.
#[derive(Clone, Copy, Debug)]
pub struct Timing {
    /// First wait after a failure. It doubles on every further failure.
    pub first_backoff: Duration,
    pub max_backoff: Duration,
    /// Wait between checks while the canary keeps passing.
    pub recheck: Duration,
    /// Least time between the end of one check and the start of the next when callers ask for
    /// one (`nudge_canary`). A planned wait that is shorter still wins.
    pub nudge_gap: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            first_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(60),
            recheck: Duration::from_secs(600),
            nudge_gap: Duration::from_secs(10),
        }
    }
}

/// Runs the canary until the task is dropped: at once, then with backoff after
/// a failure and every `recheck` after a pass. Every change of what a reader
/// sees (state or failure kind) writes one `self_check` audit event with a
/// fixed reason. It never calls anything but `platform.canary`.
pub async fn canary_loop<P: Platform>(
    platform: Arc<P>,
    proxy: Option<Upstream>,
    health: Arc<Health>,
    audit: Arc<AuditLog>,
    mode: Mode,
    timing: Timing,
) {
    let mut backoff = timing.first_backoff;
    loop {
        let outcome = platform.canary(proxy, audit.clock()).await;
        let finished = tokio::time::Instant::now();
        if let Some(results) = health.record_canary(outcome, audit.now_ms()) {
            audit.self_check(mode, results, reason_code(outcome));
        }
        // A call that asked for a check while this one ran is answered by it: a stored request
        // must not start another check at once.
        let _ = tokio::time::timeout(Duration::ZERO, health.canary_nudged()).await;
        let wait = if outcome == CanaryOutcome::Pass {
            backoff = timing.first_backoff;
            timing.recheck
        } else {
            let w = backoff;
            backoff = backoff.saturating_mul(2).min(timing.max_backoff);
            w
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            () = health.canary_nudged() => {
                // Look sooner, but never before `nudge_gap` after the last check ended, and never
                // later than the wait that was planned.
                tokio::time::sleep_until(finished + timing.nudge_gap.min(wait)).await;
            }
        }
    }
}

/// The audit reason for a canary change. Fixed text.
pub const fn reason_code(outcome: CanaryOutcome) -> &'static str {
    match outcome {
        CanaryOutcome::Pass => "canary_pass",
        CanaryOutcome::Unreachable => "canary_unreachable",
        CanaryOutcome::BadResponse => "canary_bad_response",
        CanaryOutcome::ClockSkew => "canary_clock_skew",
    }
}

#[cfg(test)]
mod timing_tests {
    use super::Timing;
    use std::time::Duration;

    /// Known-false: zero waits would make the canary a tight connect loop when Arti is down.
    #[test]
    fn the_default_timing_never_spins() {
        let t = Timing::default();
        assert!(t.first_backoff >= Duration::from_secs(1), "{t:?}");
        assert!(t.max_backoff >= t.first_backoff, "{t:?}");
        assert!(t.recheck >= Duration::from_secs(60), "{t:?}");
        assert!(t.nudge_gap >= Duration::from_secs(1), "{t:?}");
    }
}
