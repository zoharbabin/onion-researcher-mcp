//! Concurrency limits, request spacing and circuit breakers (plan §8.1, §20).
//!
//! | Limit | Value |
//! |---|---|
//! | Streams in flight, all hosts | 6 |
//! | Streams in flight, one host | 2 |
//! | Gap between request starts to one host | `min_gap` |
//! | Per-host breaker | opens after 3 failures, for 10 minutes |
//! | Global breaker | opens when the proxy cannot be reached, closes when the caller says the canary passed |

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

#[derive(Clone, Copy, Debug)]
pub struct LimiterConfig {
    pub max_streams: usize,
    pub max_per_host: usize,
    pub min_gap: Duration,
    pub breaker_failures: u32,
    pub breaker_open_for: Duration,
}

impl LimiterConfig {
    /// Plan values with the policy's per-host numbers.
    pub fn new(max_per_host: usize, min_gap: Duration) -> Self {
        Self {
            max_streams: 6,
            max_per_host: max_per_host.max(1),
            min_gap,
            breaker_failures: 3,
            breaker_open_for: Duration::from_secs(600),
        }
    }
}

/// Why a request was not allowed to start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Blocked {
    /// The proxy was unreachable. Nothing starts until the canary passes.
    GlobalBreaker,
    /// This host failed too often. Retry after the breaker closes.
    HostBreaker,
}

/// Held while a request runs. Dropping it frees both slots.
pub struct Permit {
    _global: OwnedSemaphorePermit,
    _host: OwnedSemaphorePermit,
}

struct Host {
    slots: Arc<Semaphore>,
    last_start: Mutex<Option<Instant>>,
    health: StdMutex<Health>,
}

#[derive(Default)]
struct Health {
    failures: u32,
    open_until: Option<Instant>,
}

pub struct Limiter {
    cfg: LimiterConfig,
    global: Arc<Semaphore>,
    global_open: AtomicBool,
    hosts: StdMutex<HashMap<String, Arc<Host>>>,
}

impl Limiter {
    pub fn new(cfg: LimiterConfig) -> Self {
        Self {
            cfg,
            global: Arc::new(Semaphore::new(cfg.max_streams)),
            global_open: AtomicBool::new(false),
            hosts: StdMutex::new(HashMap::new()),
        }
    }

    fn host(&self, name: &str) -> Arc<Host> {
        let Ok(mut map) = self.hosts.lock() else {
            // A poisoned map means a panic elsewhere. Use a private entry: no sharing, no crash.
            return Arc::new(self.new_host());
        };
        map.entry(name.to_owned())
            .or_insert_with(|| Arc::new(self.new_host()))
            .clone()
    }

    fn new_host(&self) -> Host {
        Host {
            slots: Arc::new(Semaphore::new(self.cfg.max_per_host)),
            last_start: Mutex::new(None),
            health: StdMutex::new(Health::default()),
        }
    }

    /// The proxy could not be reached. Hold everything.
    pub fn trip_global(&self) {
        self.global_open.store(true, Ordering::SeqCst);
    }

    /// The canary passed. Let requests start again.
    pub fn reset_global(&self) {
        self.global_open.store(false, Ordering::SeqCst);
    }

    pub fn global_is_open(&self) -> bool {
        self.global_open.load(Ordering::SeqCst)
    }

    /// Waits for a stream slot and the host's gap. Fails at once if a breaker is open.
    pub async fn acquire(&self, host: &str) -> Result<Permit, Blocked> {
        if self.global_is_open() {
            return Err(Blocked::GlobalBreaker);
        }
        let h = self.host(host);
        if let Ok(health) = h.health.lock()
            && health.open_until.is_some_and(|t| Instant::now() < t)
        {
            return Err(Blocked::HostBreaker);
        }
        // Host slot first, so a busy host cannot hold global slots while it waits.
        let host_permit = h
            .slots
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Blocked::GlobalBreaker)?;
        let global_permit = self
            .global
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Blocked::GlobalBreaker)?;
        // Serialize starts so the gap holds between any two requests to this host.
        let mut last = h.last_start.lock().await;
        if let Some(prev) = *last {
            let ready = prev + self.cfg.min_gap;
            if Instant::now() < ready {
                tokio::time::sleep_until(ready).await;
            }
        }
        *last = Some(Instant::now());
        Ok(Permit {
            _global: global_permit,
            _host: host_permit,
        })
    }

    pub fn record_success(&self, host: &str) {
        if let Ok(mut h) = self.host(host).health.lock() {
            *h = Health::default();
        }
    }

    /// One finished request failed for a reason that counts against the host.
    pub fn record_failure(&self, host: &str) {
        if let Ok(mut h) = self.host(host).health.lock() {
            h.failures = h.failures.saturating_add(1);
            if h.failures >= self.cfg.breaker_failures {
                h.open_until = Some(Instant::now() + self.cfg.breaker_open_for);
                h.failures = 0;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn cfg() -> LimiterConfig {
        LimiterConfig {
            max_streams: 6,
            max_per_host: 2,
            min_gap: Duration::from_millis(100),
            breaker_failures: 3,
            breaker_open_for: Duration::from_secs(600),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_third_request_to_one_host_waits_for_a_free_slot() {
        let l = Arc::new(Limiter::new(LimiterConfig {
            min_gap: Duration::ZERO,
            ..cfg()
        }));
        let p1 = l.acquire("h").await.unwrap();
        let _p2 = l.acquire("h").await.unwrap();
        let l2 = l.clone();
        let third = tokio::spawn(async move { l2.acquire("h").await.map(|_| ()) });
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!third.is_finished(), "third request must wait");
        drop(p1);
        assert!(third.await.unwrap().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn starts_to_one_host_keep_the_gap() {
        let l = Limiter::new(cfg());
        let t0 = Instant::now();
        let p1 = l.acquire("h").await.unwrap();
        let p2 = l.acquire("h").await.unwrap();
        assert!(
            t0.elapsed() >= Duration::from_millis(100),
            "{:?}",
            t0.elapsed()
        );
        let _p3 = {
            drop(p1);
            l.acquire("h").await.unwrap()
        };
        assert!(t0.elapsed() >= Duration::from_millis(200));
        drop(p2);
    }

    #[tokio::test(start_paused = true)]
    async fn other_hosts_do_not_wait_for_the_gap() {
        let l = Limiter::new(cfg());
        let t0 = Instant::now();
        let _a = l.acquire("a").await.unwrap();
        let _b = l.acquire("b").await.unwrap();
        assert!(t0.elapsed() < Duration::from_millis(100));
    }

    #[tokio::test(start_paused = true)]
    async fn seven_streams_over_seven_hosts_never_run_at_once() {
        let l = Arc::new(Limiter::new(LimiterConfig {
            min_gap: Duration::ZERO,
            ..cfg()
        }));
        let mut held = Vec::new();
        for i in 0..6 {
            held.push(l.acquire(&format!("h{i}")).await.unwrap());
        }
        let l2 = l.clone();
        let seventh = tokio::spawn(async move { l2.acquire("h6").await.map(|_| ()) });
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(
            !seventh.is_finished(),
            "7th stream must wait for a global slot"
        );
        held.pop();
        assert!(seventh.await.unwrap().is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn host_breaker_opens_after_three_failures_and_closes_after_ten_minutes() {
        let l = Limiter::new(LimiterConfig {
            min_gap: Duration::ZERO,
            ..cfg()
        });
        l.record_failure("h");
        l.record_failure("h");
        assert!(l.acquire("h").await.is_ok(), "two failures keep it closed");
        l.record_failure("h");
        assert_eq!(l.acquire("h").await.err(), Some(Blocked::HostBreaker));
        assert!(
            l.acquire("other").await.is_ok(),
            "other hosts are not affected"
        );
        tokio::time::sleep(Duration::from_secs(599)).await;
        assert_eq!(l.acquire("h").await.err(), Some(Blocked::HostBreaker));
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(l.acquire("h").await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn a_success_resets_the_failure_count() {
        let l = Limiter::new(LimiterConfig {
            min_gap: Duration::ZERO,
            ..cfg()
        });
        l.record_failure("h");
        l.record_failure("h");
        l.record_success("h");
        l.record_failure("h");
        l.record_failure("h");
        assert!(l.acquire("h").await.is_ok());
    }

    #[tokio::test(start_paused = true)]
    async fn global_breaker_blocks_every_host_until_reset() {
        let l = Limiter::new(cfg());
        l.trip_global();
        assert_eq!(l.acquire("a").await.err(), Some(Blocked::GlobalBreaker));
        assert_eq!(l.acquire("b").await.err(), Some(Blocked::GlobalBreaker));
        l.reset_global();
        assert!(l.acquire("a").await.is_ok());
    }
}
