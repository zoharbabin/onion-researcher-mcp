//! Injected self-check facts for tests. Not part of the shipped binary.
//!
//! Included by `mcp_harness.rs` and by integration tests through
//! `#[path = "../harness/facts.rs"]`. The facts are fixed text written for this
//! repo. They say "this is a hardened container with Arti answering", which a
//! developer machine is not.

#![allow(dead_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use onion_researcher_core::selfcheck::CanaryOutcome;
use onion_researcher_mcp::audit::Clock;
use onion_researcher_mcp::sandbox;
use onion_researcher_mcp::selfcheck::{Platform, ProcFile};
use onion_researcher_net::remote::Upstream;

/// `/proc/self/status` of a hardened container: UID 65532, no capabilities,
/// `NoNewPrivs` 1, seccomp filter mode.
pub const STATUS: &str = "Name:\tonion-researcher-mcp\nState:\tS (sleeping)\n\
Uid:\t65532\t65532\t65532\t65532\nGid:\t65532\t65532\t65532\t65532\n\
CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n\
CapBnd:\t0000000000000000\nCapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n\
Seccomp_filters:\t1\n";

/// `/proc/self/mounts` with a read-only root.
pub const MOUNTS: &str = "overlay / overlay ro,relatime,lowerdir=/a:/b 0 0\n\
proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n\
tmpfs /tmp tmpfs rw,nosuid,nodev,noexec,relatime,size=65536k 0 0\n";

/// `/proc/net/route` with only the local subnet.
pub const ROUTE: &str = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eth0\t0000C70A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n";

/// What the injected canary does.
pub enum Canary {
    /// Every attempt ends like this.
    Always(CanaryOutcome),
    /// Attempts end in these outcomes in order. The last one repeats.
    Script(Vec<CanaryOutcome>),
    /// An attempt never ends: Tor stays bootstrapping, nothing is dialed.
    Never,
}

/// A [`Platform`] that answers from injected text and outcomes. It opens no
/// socket and reads no file.
pub struct Injected {
    pub status: String,
    pub mounts: String,
    pub route: String,
    pub greet: bool,
    pub canary: Canary,
    pub canary_calls: AtomicUsize,
    pub greet_calls: AtomicUsize,
    /// `Some` when a read fails, for the file it names.
    pub unreadable: Mutex<Option<ProcFile>>,
    /// What `apply_sandbox` reports. The twin restricts nothing.
    pub sandbox: sandbox::Report,
    /// Set by `apply_sandbox`. From then on `/proc/self/status` says `NoNewPrivs: 1`, as it does
    /// after the real Landlock call, whatever the container settings are. A start that reads the
    /// status after the sandbox cannot see a removed `no-new-privileges`.
    pub sandbox_applied: AtomicBool,
}

impl Injected {
    /// Every item holds and the canary passes at once.
    pub fn hardened() -> Self {
        Injected {
            status: STATUS.to_owned(),
            mounts: MOUNTS.to_owned(),
            route: ROUTE.to_owned(),
            greet: true,
            canary: Canary::Always(CanaryOutcome::Pass),
            canary_calls: AtomicUsize::new(0),
            greet_calls: AtomicUsize::new(0),
            unreadable: Mutex::new(None),
            sandbox: sandbox::Report::not_applied(),
            sandbox_applied: AtomicBool::new(false),
        }
    }
}

impl Injected {
    /// The hardened facts with the one that backs `item` made false, as the
    /// removal of that control would. `None` for an item that has no fact here
    /// (the canary, and the policy, which the caller loads itself).
    pub fn broken(item: &str) -> Option<Self> {
        let mut p = Self::hardened();
        match item {
            "non_root" => {
                p.status = STATUS.replace("Uid:\t65532\t65532\t65532\t65532", "Uid:\t0\t0\t0\t0");
            }
            // A non-root process with `cap_add`: CapEff stays 0, the bounding set grows.
            "no_capabilities" => {
                p.status = STATUS.replace("CapBnd:\t0000000000000000", "CapBnd:\t00000000a80425fb");
            }
            "no_new_privileges" => p.status = STATUS.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0"),
            "seccomp_filter" => p.status = STATUS.replace("Seccomp:\t2", "Seccomp:\t0"),
            "read_only_root" => p.mounts = MOUNTS.replace("ro,relatime", "rw,relatime"),
            "no_default_route" => {
                p.route =
                    format!("{ROUTE}eth1\t00000000\t0100C80A\t0003\t0\t0\t0\t00000000\t0\t0\t0\n");
            }
            "socks_greeting" => p.greet = false,
            _ => return None,
        }
        Some(p)
    }
}

impl Platform for Injected {
    fn apply_sandbox(&self, _scope: &sandbox::Scope) -> sandbox::Report {
        self.sandbox_applied.store(true, Ordering::SeqCst);
        self.sandbox
    }

    fn read_proc(&self, file: ProcFile) -> io::Result<String> {
        if *self.unreadable.lock().unwrap() == Some(file) {
            return Err(io::Error::from(io::ErrorKind::NotFound));
        }
        Ok(match file {
            ProcFile::Status if self.sandbox_applied.load(Ordering::SeqCst) => {
                self.status.replace("NoNewPrivs:\t0", "NoNewPrivs:\t1")
            }
            ProcFile::Status => self.status.clone(),
            ProcFile::Mounts => self.mounts.clone(),
            ProcFile::Route => self.route.clone(),
        })
    }

    async fn greet(&self, _proxy: Option<Upstream>) -> bool {
        self.greet_calls.fetch_add(1, Ordering::SeqCst);
        self.greet
    }

    async fn canary(&self, _proxy: Option<Upstream>, _clock: Clock) -> CanaryOutcome {
        let n = self.canary_calls.fetch_add(1, Ordering::SeqCst);
        match &self.canary {
            Canary::Always(o) => *o,
            Canary::Script(list) => list
                .get(n)
                .or_else(|| list.last())
                .copied()
                .unwrap_or(CanaryOutcome::Unreachable),
            Canary::Never => std::future::pending().await,
        }
    }
}
