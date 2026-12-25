#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The startup self-check through the library API, with injected facts and with
//! the real network code against a fake SOCKS proxy (loopback only).
//!
//! Control CTR-02. The same checks run on the real binary in the container
//! suite (`tests/container/run.sh`).

#[path = "../harness/facts.rs"]
mod facts;

use std::future::Future;
use std::io::Write;
use std::net::TcpListener;

use onion_researcher_net::remote::Upstream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use facts::{Canary, Injected};
use onion_researcher_core::audit::{AuditKey, SessionId};
use onion_researcher_core::policy::Mode;
use onion_researcher_core::selfcheck::{CanaryOutcome, Item, Results, State};
use onion_researcher_mcp::audit::{AuditLog, Clock};
use onion_researcher_mcp::sandbox;
use onion_researcher_mcp::selfcheck::{
    CANARY_HOST, CANARY_PORT, Gate, Health, Platform, ProcFile, Real, Timing,
    apply_sandbox_after_snapshot, canary_loop, run_startup, run_startup_with,
};
use onion_researcher_testkit::{FakeSocks, Script};
use serde_json::Value;

fn block<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(f)
}

fn addr() -> Option<Upstream> {
    Some(Upstream::Socks("127.0.0.1:9".parse().unwrap()))
}

fn failed(r: &Results) -> Vec<&'static str> {
    r.failed().into_iter().map(Item::code).collect()
}

// ------------------------------------------------------------ items 1 to 4 and 6

#[test]
fn a_hardened_machine_passes_every_startup_item() {
    let p = Injected::hardened();
    let r = block(run_startup(&p, addr(), true));
    assert!(r.startup_ok(), "{r:?}");
    assert!(r.failed().is_empty());
    // The canary is not decided at start.
    assert_eq!(r.get(Item::TorCanary), State::Pending);
    for item in Item::ALL.into_iter().filter(|i| *i != Item::TorCanary) {
        assert_eq!(r.get(item), State::Pass, "{}", item.code());
    }
}

/// Known-false: removing one control makes exactly that item fail and stops the start.
#[test]
fn each_removed_control_fails_exactly_its_item() {
    for item in [
        "non_root",
        "no_capabilities",
        "no_new_privileges",
        "seccomp_filter",
        "read_only_root",
        "no_default_route",
        "socks_greeting",
    ] {
        let p = Injected::broken(item).unwrap();
        let r = block(run_startup(&p, addr(), true));
        assert_eq!(failed(&r), vec![item], "{item}");
        assert!(!r.startup_ok(), "{item}");
    }
}

#[test]
fn a_policy_that_did_not_parse_fails_item_6_and_stops_the_start() {
    let r = block(run_startup(&Injected::hardened(), addr(), false));
    assert_eq!(failed(&r), vec!["policy_parses"]);
    assert!(!r.startup_ok());
}

/// Known-false: a file that cannot be read is a failure, never a pass.
#[test]
fn an_unreadable_proc_file_fails_closed() {
    let cases = [
        (
            ProcFile::Status,
            vec![
                "non_root",
                "no_capabilities",
                "no_new_privileges",
                "seccomp_filter",
            ],
        ),
        (ProcFile::Mounts, vec!["read_only_root"]),
        (ProcFile::Route, vec!["no_default_route"]),
    ];
    for (file, want) in cases {
        let p = Injected::hardened();
        *p.unreadable.lock().unwrap() = Some(file);
        let r = block(run_startup(&p, addr(), true));
        assert_eq!(failed(&r), want, "{file:?}");
    }
}

#[test]
fn several_removed_controls_are_all_reported() {
    let mut p = Injected::broken("non_root").unwrap();
    p.route = Injected::broken("no_default_route").unwrap().route;
    p.greet = false;
    let r = block(run_startup(&p, addr(), true));
    assert_eq!(
        failed(&r),
        vec!["non_root", "no_default_route", "socks_greeting"]
    );
}

// ------------------------------------------------------------ item 1, order against the sandbox

// `Injected` behaves like Landlock: after `apply_sandbox`, `/proc/self/status` says
// `NoNewPrivs: 1`, whatever it said before.

fn scope() -> sandbox::Scope {
    let p = std::path::Path::new("/nonexistent");
    sandbox::Scope::for_mcp(p, p, p, None, p)
}

/// A removed `no-new-privileges` is refused on the status from before the sandbox. The same facts
/// read after the sandbox hide the removal, so the test fails when `apply_sandbox_after_snapshot`
/// reads late.
#[test]
fn no_new_privileges_is_judged_on_the_status_from_before_the_sandbox() {
    // The snapshot path: refused.
    let p = Injected::broken("no_new_privileges").unwrap();
    let (_, before) = apply_sandbox_after_snapshot(&p, &scope());
    assert!(
        p.sandbox_applied.load(Ordering::SeqCst),
        "the sandbox was applied"
    );
    let r = block(run_startup_with(&p, addr(), true, before));
    assert_eq!(failed(&r), vec!["no_new_privileges"], "{r:?}");
    assert!(!r.startup_ok());
    // The late path, on the same facts: the removal is not seen. This is why the snapshot exists.
    let late = block(run_startup(&p, addr(), true));
    assert!(failed(&late).is_empty(), "{late:?}");
}

/// With the control set, the snapshot passes.
#[test]
fn a_set_no_new_privileges_passes_with_the_snapshot() {
    let p = Injected::hardened();
    let (_, before) = apply_sandbox_after_snapshot(&p, &scope());
    let r = block(run_startup_with(&p, addr(), true, before));
    assert!(r.startup_ok(), "{r:?}");
}

/// The other status items still come from the snapshot, and an unreadable status fails closed.
#[test]
fn the_snapshot_judges_every_status_item_and_fails_closed_without_a_status() {
    for item in ["non_root", "no_capabilities", "seccomp_filter"] {
        let p = Injected::broken(item).unwrap();
        let (_, before) = apply_sandbox_after_snapshot(&p, &scope());
        let r = block(run_startup_with(&p, addr(), true, before));
        assert_eq!(failed(&r), vec![item], "{item}");
    }
    let p = Injected::hardened();
    *p.unreadable.lock().unwrap() = Some(ProcFile::Status);
    let (_, before) = apply_sandbox_after_snapshot(&p, &scope());
    let r = block(run_startup_with(&p, addr(), true, before));
    assert_eq!(
        failed(&r),
        vec![
            "non_root",
            "no_capabilities",
            "no_new_privileges",
            "seccomp_filter"
        ]
    );
}

/// `watch` applies no sandbox and so reads the status late with `run_startup`. If it ever applies
/// one, it must use the snapshot path. This fails when `watch.rs` names `apply_sandbox`.
#[test]
fn watch_applies_no_sandbox() {
    let src =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/watch.rs")).unwrap();
    assert!(
        src.contains("selfcheck::run_startup("),
        "watch reads the status with run_startup"
    );
    assert!(
        !src.contains("apply_sandbox"),
        "watch applies a sandbox: it must use selfcheck::apply_sandbox_after_snapshot and run_startup_with"
    );
}

// ------------------------------------------------------------ item 4, grace time

/// A platform whose proxy starts answering after `up_after` greetings.
struct SlowProxy {
    inner: Injected,
    up_after: usize,
    grace: Duration,
}

impl Platform for SlowProxy {
    fn read_proc(&self, file: ProcFile) -> std::io::Result<String> {
        self.inner.read_proc(file)
    }
    fn greeting_grace(&self) -> Duration {
        self.grace
    }
    async fn greet(&self, _proxy: Option<Upstream>) -> bool {
        self.inner.greet_calls.fetch_add(1, Ordering::SeqCst) >= self.up_after
    }
    async fn canary(&self, proxy: Option<Upstream>, clock: Clock) -> CanaryOutcome {
        self.inner.canary(proxy, clock).await
    }
}

/// Arti may still be starting. A late answer inside the grace time passes.
/// Known-false: no grace time gives one try and fails, and a proxy that never
/// answers fails when the grace time is over.
#[test]
fn a_proxy_that_answers_late_passes_only_inside_the_grace_time() {
    let late = SlowProxy {
        inner: Injected::hardened(),
        up_after: 2,
        grace: Duration::from_secs(10),
    };
    let r = block(run_startup(&late, addr(), true));
    assert!(r.startup_ok(), "{r:?}");
    assert_eq!(late.inner.greet_calls.load(Ordering::SeqCst), 3);

    let no_grace = SlowProxy {
        inner: Injected::hardened(),
        up_after: 2,
        grace: Duration::ZERO,
    };
    let r = block(run_startup(&no_grace, addr(), true));
    assert_eq!(failed(&r), vec!["socks_greeting"]);
    assert_eq!(no_grace.inner.greet_calls.load(Ordering::SeqCst), 1);

    let never = SlowProxy {
        inner: Injected::hardened(),
        up_after: usize::MAX,
        grace: Duration::from_secs(2),
    };
    let r = block(run_startup(&never, addr(), true));
    assert_eq!(failed(&r), vec!["socks_greeting"]);
}

/// The shipped binary must give Arti time to start, and must not wait forever.
#[test]
fn the_real_platform_waits_a_bounded_time_for_arti() {
    let g = Real.greeting_grace();
    assert!(
        g >= Duration::from_secs(10) && g <= Duration::from_secs(120),
        "{g:?}"
    );
}

// ------------------------------------------------------------ item 4, real code

#[test]
fn the_real_greeting_passes_a_socks_proxy_and_fails_everything_else() {
    block(async {
        let fake = FakeSocks::start(Script::Reject(1)).await;
        assert!(
            Real.greet(Some(fake.addr.into())).await,
            "a SOCKS5 proxy answers"
        );
        // The greeting asks for no stream: nothing was recorded.
        assert!(fake.handshakes().is_empty());

        // No proxy configured.
        assert!(!Real.greet(None).await);

        // Nothing listens.
        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        assert!(!Real.greet(Some(closed.into())).await);

        // Something listens that is not SOCKS5.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http = l.local_addr().unwrap();
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            while let Ok((mut c, _)) = l.accept().await {
                let _ = c.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            }
        });
        assert!(!Real.greet(Some(http.into())).await);
    });
}

// ------------------------------------------------------------ item 5, real code

const NOW_SECS: u64 = 1_700_000_000;
const DATE_NOW: &str = "Tue, 14 Nov 2023 22:13:20 GMT";

fn clock_at(secs: u64) -> Clock {
    let ms = Arc::new(AtomicU64::new(secs * 1000));
    Arc::new(move || ms.load(Ordering::SeqCst))
}

fn canary_page(status: u16, date: Option<&str>) -> Script {
    let mut headers = vec![("Content-Type".to_owned(), "text/html".to_owned())];
    if let Some(d) = date {
        headers.push(("Date".to_owned(), d.to_owned()));
    }
    Script::Http {
        status,
        headers,
        body: b"<html>canary</html>".to_vec(),
    }
}

#[test]
fn the_real_canary_judges_status_and_date() {
    // (script, what the local clock reads, want)
    let cases = [
        (
            canary_page(200, Some(DATE_NOW)),
            NOW_SECS,
            CanaryOutcome::Pass,
        ),
        // Five minutes off passes, more than five does not, on both sides.
        (
            canary_page(200, Some(DATE_NOW)),
            NOW_SECS + 300,
            CanaryOutcome::Pass,
        ),
        (
            canary_page(200, Some(DATE_NOW)),
            NOW_SECS + 301,
            CanaryOutcome::ClockSkew,
        ),
        (
            canary_page(200, Some(DATE_NOW)),
            NOW_SECS - 301,
            CanaryOutcome::ClockSkew,
        ),
        (canary_page(200, None), NOW_SECS, CanaryOutcome::BadResponse),
        (
            canary_page(200, Some("yesterday")),
            NOW_SECS,
            CanaryOutcome::BadResponse,
        ),
        (
            canary_page(503, Some(DATE_NOW)),
            NOW_SECS,
            CanaryOutcome::BadResponse,
        ),
        (Script::Reject(0xF0), NOW_SECS, CanaryOutcome::Unreachable),
        (Script::Reject(4), NOW_SECS, CanaryOutcome::Unreachable),
    ];
    for (i, (script, now, want)) in cases.into_iter().enumerate() {
        let got = block(async {
            let fake = FakeSocks::start(script).await;
            let got = Real.canary(Some(fake.addr.into()), clock_at(now)).await;
            // The only address the canary ever asks the proxy for.
            for h in fake.handshakes() {
                assert_eq!(h.host, CANARY_HOST.as_bytes(), "case {i}");
                assert_eq!(h.port, CANARY_PORT, "case {i}");
                assert_eq!(h.atyp, 3, "a name, never an IP");
            }
            got
        });
        assert_eq!(got, want, "case {i}");
    }
}

#[test]
fn the_real_canary_without_a_proxy_or_with_a_closed_port_is_unreachable() {
    block(async {
        assert_eq!(
            Real.canary(None, clock_at(NOW_SECS)).await,
            CanaryOutcome::Unreachable
        );
        let closed = {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap()
        };
        assert_eq!(
            Real.canary(Some(closed.into()), clock_at(NOW_SECS)).await,
            CanaryOutcome::Unreachable
        );
    });
}

// ------------------------------------------------------------ the canary loop

/// A sink the test can read back.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn audit_log(sink: &Sink) -> Arc<AuditLog> {
    Arc::new(AuditLog::new(
        AuditKey::from_bytes([3; 32]),
        SessionId::from_bytes([4; 8]),
        clock_at(NOW_SECS),
        Box::new(sink.clone()),
    ))
}

/// The events the sink holds, as JSON.
fn events(sink: &Sink) -> Vec<Value> {
    String::from_utf8(sink.0.lock().unwrap().clone())
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn event_count(sink: &Sink) -> usize {
    sink.0
        .lock()
        .unwrap()
        .iter()
        .filter(|b| **b == b'\n')
        .count()
}

const FAST: Timing = Timing {
    first_backoff: Duration::from_millis(20),
    max_backoff: Duration::from_millis(80),
    recheck: Duration::from_millis(60),
    nudge_gap: Duration::from_millis(20),
};

/// Runs the loop on its own thread until `done` holds, then returns what it saw.
fn run_loop(
    platform: Arc<impl Platform>,
    health: &Arc<Health>,
    sink: &Sink,
    done: impl Fn() -> bool,
) {
    let audit = audit_log(sink);
    let h = Arc::clone(health);
    let handle = std::thread::spawn(move || {
        block(async move {
            canary_loop(platform, addr(), h, audit, Mode::Strict, FAST).await;
        });
    });
    let started = Instant::now();
    while !done() {
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the canary loop did not reach the expected state"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    // The loop never ends on its own. The thread is left to the process exit.
    drop(handle);
}

#[test]
fn the_canary_retries_with_backoff_and_never_stops_until_it_passes() {
    use CanaryOutcome::{Pass, Unreachable};
    let mut p = Injected::hardened();
    p.canary = Canary::Script(vec![Unreachable, Unreachable, Unreachable, Pass]);
    let p = Arc::new(p);
    let health = Arc::new(Health::new());
    let sink = Sink::default();
    // Until the first pass the gate says bootstrapping.
    // The gate opens inside `record_canary`, just before the audit line is written, so wait for
    // both lines.
    run_loop(Arc::clone(&p), &health, &sink, || {
        health.gate() == Gate::Open && event_count(&sink) >= 2
    });
    assert!(p.canary_calls.load(Ordering::SeqCst) >= 4);

    let ev = events(&sink);
    // One event for the first failure, none for the repeats (no change), one for the pass.
    let reasons: Vec<&str> = ev.iter().map(|e| e["reason"].as_str().unwrap()).collect();
    assert_eq!(&reasons[..2], ["canary_unreachable", "canary_pass"]);
    assert!(ev.iter().all(|e| e["kind"] == "self_check"));
    assert_eq!(ev[0]["checks"]["tor_canary"], "fail");
    assert_eq!(ev[1]["checks"]["tor_canary"], "pass");
}

#[test]
fn a_failure_after_a_pass_makes_tor_unavailable_and_it_recovers() {
    use CanaryOutcome::{Pass, Unreachable};
    let mut p = Injected::hardened();
    p.canary = Canary::Script(vec![Pass, Unreachable, Unreachable, Pass]);
    let p = Arc::new(p);
    let health = Arc::new(Health::new());
    let sink = Sink::default();
    let seen_unavailable = Arc::new(Mutex::new(false));
    let seen = Arc::clone(&seen_unavailable);
    let h = Arc::clone(&health);
    let probe = Arc::clone(&p);
    let sink_probe = sink.clone();
    run_loop(Arc::clone(&p), &health, &sink, move || {
        if h.gate() == Gate::Unavailable {
            *seen.lock().unwrap() = true;
        }
        // Done once it has gone through the failure and is open again.
        *seen.lock().unwrap()
            && h.gate() == Gate::Open
            && probe.canary_calls.load(Ordering::SeqCst) >= 4
            && event_count(&sink_probe) >= 3
    });
    let reasons: Vec<String> = events(&sink)
        .iter()
        .map(|e| e["reason"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        reasons,
        ["canary_pass", "canary_unreachable", "canary_pass"]
    );
}

#[test]
fn the_canary_waits_longer_after_each_failure_up_to_a_cap() {
    /// Records when each attempt starts.
    struct Timed(Mutex<Vec<Instant>>);
    impl Platform for Timed {
        fn read_proc(&self, _: ProcFile) -> std::io::Result<String> {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        }
        async fn greet(&self, _: Option<Upstream>) -> bool {
            false
        }
        async fn canary(&self, _: Option<Upstream>, _: Clock) -> CanaryOutcome {
            self.0.lock().unwrap().push(Instant::now());
            CanaryOutcome::Unreachable
        }
    }
    let p = Arc::new(Timed(Mutex::new(Vec::new())));
    let health = Arc::new(Health::new());
    let sink = Sink::default();
    let probe = Arc::clone(&p);
    run_loop(Arc::clone(&p), &health, &sink, move || {
        probe.0.lock().unwrap().len() >= 6
    });
    let t = p.0.lock().unwrap().clone();
    let gaps: Vec<Duration> = t.windows(2).map(|w| w[1] - w[0]).collect();
    // Waits are 20, 40, 80, 80, 80 ms. A gap is never shorter than its wait.
    let want = [20, 40, 80, 80, 80];
    for (g, w) in gaps.iter().zip(want) {
        assert!(*g >= Duration::from_millis(w), "gaps {gaps:?}");
    }
    // Still bootstrapping, and only one event for the whole run of equal failures.
    assert_eq!(health.gate(), Gate::Bootstrapping);
    assert_eq!(events(&sink).len(), 1);
}

#[test]
fn a_canary_that_never_answers_keeps_tor_bootstrapping_and_dials_nothing() {
    let mut p = Injected::hardened();
    p.canary = Canary::Never;
    let p = Arc::new(p);
    let health = Arc::new(Health::new());
    let sink = Sink::default();
    let probe = Arc::clone(&p);
    run_loop(Arc::clone(&p), &health, &sink, move || {
        probe.canary_calls.load(Ordering::SeqCst) >= 1
    });
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(health.gate(), Gate::Bootstrapping);
    assert_eq!(p.canary_calls.load(Ordering::SeqCst), 1);
    assert!(events(&sink).is_empty());
}

#[test]
fn health_tracks_startup_results_and_the_canary_separately() {
    let h = Health::new();
    let mut r = Results::pending();
    for item in Item::ALL {
        if item != Item::TorCanary {
            r.set(item, State::Pass);
        }
    }
    h.set_startup(r);
    assert_eq!(h.results().get(Item::TorCanary), State::Pending);
    assert_eq!(h.gate(), Gate::Bootstrapping);
    // The first record is a change, a repeat of it is not.
    assert!(h.record_canary(CanaryOutcome::Pass, 1_000).is_some());
    assert!(h.record_canary(CanaryOutcome::Pass, 2_000).is_none());
    assert_eq!(h.results().get(Item::TorCanary), State::Pass);
    assert_eq!(h.gate(), Gate::Open);
    assert_eq!(h.last_canary_ok_seconds_ago(5_000), Some(3));
}
