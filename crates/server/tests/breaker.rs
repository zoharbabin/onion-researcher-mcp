#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The proxy breaker closes when the canary passes (plan section 20).
//!
//! `FetchTool` and the real `canary_loop` run in this process, against a fake
//! proxy that is stopped and brought back on the same address. No Tor traffic.

mod common;

use onion_researcher_net::remote::Upstream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{A, html, policy};
use onion_researcher_core::policy::{Mode, Policy};
use onion_researcher_core::selfcheck::CanaryOutcome;
use onion_researcher_mcp::audit::{AuditLog, Clock};
use onion_researcher_mcp::fetch_tool::FetchTool;
use onion_researcher_mcp::selfcheck::{Gate, Health, Platform, ProcFile, Timing, canary_loop};
use onion_researcher_testkit::FakeSocks;
use serde_json::{Map, json};

/// A canary that passes exactly when the proxy accepts a connection. While
/// `frozen` it waits, as a canary between two checks does.
struct Probe {
    frozen: AtomicBool,
}

impl Platform for Probe {
    fn read_proc(&self, _file: ProcFile) -> std::io::Result<String> {
        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
    }

    async fn greet(&self, _proxy: Option<Upstream>) -> bool {
        false
    }

    async fn canary(&self, proxy: Option<Upstream>, _clock: Clock) -> CanaryOutcome {
        while self.frozen.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let Some(Upstream::Socks(proxy)) = proxy else {
            return CanaryOutcome::Unreachable;
        };
        match tokio::net::TcpStream::connect(proxy).await {
            Ok(_) => CanaryOutcome::Pass,
            Err(_) => CanaryOutcome::Unreachable,
        }
    }
}

async fn wait_for(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("timed out waiting for {what}");
}

/// Status code and reason of one `onion_fetch` call.
async fn fetch(tool: &FetchTool) -> (&'static str, Option<&'static str>) {
    let args: Map<String, serde_json::Value> = match json!({ "url": format!("http://{A}/") }) {
        serde_json::Value::Object(m) => m,
        _ => Map::new(),
    };
    let (_, facts) = tool.call(Some(&args)).await.unwrap();
    (facts.status.unwrap().code(), facts.reason)
}

#[test]
fn a_proxy_that_comes_back_is_used_again_after_the_canary_passes() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let page = || html("<html><body><p>hello</p></body></html>");
        let proxy = FakeSocks::start(page()).await;
        let addr = proxy.addr;
        let probe = Arc::new(Probe {
            frozen: AtomicBool::new(false),
        });
        let health = Arc::new(Health::new());
        let audit = Arc::new(
            AuditLog::from_os(Arc::new(|| 1_700_000_000_000), Box::new(std::io::sink())).unwrap(),
        );
        let fast = Duration::from_millis(5);
        tokio::spawn(canary_loop(
            Arc::clone(&probe),
            Some(addr.into()),
            Arc::clone(&health),
            audit,
            Mode::Strict,
            Timing {
                first_backoff: fast,
                max_backoff: fast,
                recheck: fast,
                nudge_gap: fast,
            },
        ));
        let text = policy(&[A], "");
        let policy = Policy::from_toml(&text).unwrap();
        let tool = FetchTool::new(&policy, Some(addr.into()), Arc::clone(&health)).unwrap();

        wait_for("the first canary pass", || health.gate() == Gate::Open).await;
        assert_eq!(fetch(&tool).await, ("fetched", None));

        // Arti goes away. The canary is between two checks, so the first sign is the fetch.
        probe.frozen.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(proxy);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            fetch(&tool).await,
            ("tor_unavailable", Some("proxy_unreachable"))
        );
        let passes_at_trip = health.canary_passes();
        assert!(passes_at_trip > 0, "the canary passed before the trip");
        // Passes that happened before the trip do not close the breaker.
        for _ in 0..2 {
            assert_eq!(
                fetch(&tool).await,
                ("tor_unavailable", Some("proxy_breaker_open"))
            );
        }

        // Arti is back on the same address. No canary has passed since the trip.
        let _back = FakeSocks::start_at(addr, page()).await;
        assert_eq!(
            fetch(&tool).await,
            ("tor_unavailable", Some("proxy_breaker_open"))
        );

        // The canary passes: the next fetch goes through.
        probe.frozen.store(false, Ordering::SeqCst);
        wait_for("a canary pass after the trip", || {
            health.canary_passes() > passes_at_trip
        })
        .await;
        assert_eq!(fetch(&tool).await, ("fetched", None));
    });
}

/// Found in a live run: after a pass the canary waits 10 minutes, so a proxy that restarted
/// stayed shut out for that long. A call that meets the open breaker now asks for a check.
#[test]
fn a_call_that_meets_the_open_breaker_makes_the_canary_check_soon() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let proxy = FakeSocks::start(html("<html><body><p>hello</p></body></html>")).await;
        let addr = proxy.addr;
        let probe = Arc::new(Probe {
            frozen: AtomicBool::new(false),
        });
        let health = Arc::new(Health::new());
        let audit = Arc::new(
            AuditLog::from_os(Arc::new(|| 1_700_000_000_000), Box::new(std::io::sink())).unwrap(),
        );
        // The recheck is an hour: only a nudge can bring the next check forward.
        tokio::spawn(canary_loop(
            Arc::clone(&probe),
            Some(addr.into()),
            Arc::clone(&health),
            audit,
            Mode::Strict,
            Timing {
                first_backoff: Duration::from_millis(5),
                max_backoff: Duration::from_millis(5),
                recheck: Duration::from_secs(3600),
                nudge_gap: Duration::from_millis(20),
            },
        ));
        let text = policy(&[A], "");
        let policy = Policy::from_toml(&text).unwrap();
        let tool = FetchTool::new(&policy, Some(addr.into()), Arc::clone(&health)).unwrap();
        wait_for("the first canary pass", || health.gate() == Gate::Open).await;

        drop(proxy);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            fetch(&tool).await,
            ("tor_unavailable", Some("proxy_unreachable"))
        );
        let passes_at_trip = health.canary_passes();
        let _back = FakeSocks::start_at(addr, html("<html><body><p>hi</p></body></html>")).await;

        // The breaker is open and the canary sleeps. This call says so, and the canary looks.
        assert_eq!(
            fetch(&tool).await,
            ("tor_unavailable", Some("proxy_breaker_open"))
        );
        wait_for("a canary pass after the nudge", || {
            health.canary_passes() > passes_at_trip
        })
        .await;
        assert_eq!(fetch(&tool).await, ("fetched", None));
    });
}

// ---------------------------------------------------------------- the canary nudge, paused clock

use std::sync::Mutex;
use tokio::time::Instant;

/// A canary that passes after `takes` and records when each check started and ended.
struct Timed {
    takes: Duration,
    log: Mutex<Vec<(Instant, Instant)>>,
}

impl Platform for Timed {
    fn read_proc(&self, _file: ProcFile) -> std::io::Result<String> {
        Err(std::io::Error::from(std::io::ErrorKind::NotFound))
    }

    async fn greet(&self, _proxy: Option<Upstream>) -> bool {
        false
    }

    async fn canary(&self, _proxy: Option<Upstream>, _clock: Clock) -> CanaryOutcome {
        let start = Instant::now();
        tokio::time::sleep(self.takes).await;
        self.log.lock().unwrap().push((start, Instant::now()));
        CanaryOutcome::Pass
    }
}

fn paused_loop(takes: Duration) -> (tokio::runtime::Runtime, Arc<Timed>, Arc<Health>) {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let probe = Arc::new(Timed {
        takes,
        log: Mutex::new(Vec::new()),
    });
    let health = Arc::new(Health::new());
    let audit = Arc::new(
        AuditLog::from_os(Arc::new(|| 1_700_000_000_000), Box::new(std::io::sink())).unwrap(),
    );
    {
        let _guard = rt.enter();
        tokio::spawn(canary_loop(
            Arc::clone(&probe),
            None,
            Arc::clone(&health),
            audit,
            Mode::Strict,
            Timing {
                first_backoff: Duration::from_secs(2),
                max_backoff: Duration::from_secs(60),
                recheck: Duration::from_secs(3600),
                nudge_gap: Duration::from_secs(10),
            },
        ));
    }
    (rt, probe, health)
}

#[test]
fn a_nudge_waits_the_gap_after_the_last_check_ended() {
    let (rt, probe, health) = paused_loop(Duration::from_secs(5));
    rt.block_on(async {
        // The first check runs from 0 s to 5 s. A nudge at 7 s must not start one before 15 s.
        tokio::time::sleep(Duration::from_secs(7)).await;
        health.nudge_canary();
        tokio::time::sleep(Duration::from_secs(40)).await;
        let log = probe.log.lock().unwrap();
        assert_eq!(log.len(), 2, "one scheduled check and one for the nudge");
        let gap = log[1].0 - log[0].1;
        assert!(
            gap >= Duration::from_secs(10) && gap < Duration::from_millis(10_500),
            "the second check started {gap:?} after the first ended"
        );
    });
}

#[test]
fn a_nudge_that_came_during_a_check_does_not_start_another() {
    let (rt, probe, health) = paused_loop(Duration::from_secs(5));
    rt.block_on(async {
        // The request arrives at 1 s, while the first check runs. That check answers it.
        tokio::time::sleep(Duration::from_secs(1)).await;
        health.nudge_canary();
        tokio::time::sleep(Duration::from_secs(300)).await;
        assert_eq!(
            probe.log.lock().unwrap().len(),
            1,
            "a stored request started a check"
        );
        // A request after the check is answered, once the gap since its end has passed.
        health.nudge_canary();
        tokio::time::sleep(Duration::from_secs(6)).await;
        assert_eq!(probe.log.lock().unwrap().len(), 2);
    });
}
