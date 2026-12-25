//! One request, end to end: limits, isolation, retries, redirects (plan §7.2, §7.3, §8.1, §20).
//!
//! The caller supplies the allow rule (`allow`), so this crate decides no policy.
//! Every URL it dials, including redirect targets, passes through `allow` first.

use std::sync::Arc;
use std::time::Duration;

use onion_researcher_core::url::OnionUrl;
use tokio::time::Instant;

use crate::client::{ConnectError, FetchError, Fetcher, Limits, Method, Outcome, Request1};
use crate::isolation::IsolationBook;
use crate::limiter::{Blocked, Limiter};
use crate::socks::SocksError;

/// Redirects followed per request.
pub const MAX_REDIRECTS: u8 = 3;
/// Tries per request: the first plus two retries (plan §20).
pub const MAX_ATTEMPTS: u8 = 3;
/// URLs in one batch.
pub const MAX_BATCH: usize = 5;

/// Why redirect following stopped without a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The redirect points to a host that is not an onion service.
    Clearnet,
    /// The redirect points to an onion the allow rule refuses.
    NotAllowed,
    TooManyRedirects,
    Loop,
    /// No usable `Location`, or a form we do not resolve.
    BadLocation,
}

#[derive(Debug)]
pub enum Failure {
    Blocked(Blocked),
    Stopped(Stop),
    Net(ConnectError),
    /// The total deadline ran out between attempts, or the pause before the next attempt is as
    /// long as the time left.
    Deadline,
}

#[derive(Debug)]
pub struct Report {
    pub requested: OnionUrl,
    /// The last URL dialed. Differs from `requested` after redirects.
    pub last_url: OnionUrl,
    pub redirects: u8,
    pub attempts: u8,
    /// The redirect target the allow rule refused, when the result is `Stop::NotAllowed`. The
    /// caller can ask its own rule why. It was never dialed.
    pub refused_hop: Option<OnionUrl>,
    pub result: Result<Outcome, Failure>,
}

#[derive(Clone, Copy, Debug)]
pub struct SessionConfig {
    pub limits: Limits,
    pub retry_backoff: Duration,
}

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            retry_backoff: Duration::from_millis(500),
        }
    }
}

pub type AllowFn = Arc<dyn Fn(&OnionUrl) -> bool + Send + Sync>;

pub struct Session {
    fetcher: Fetcher,
    limiter: Limiter,
    book: IsolationBook,
    allow: AllowFn,
    cfg: SessionConfig,
}

impl Session {
    pub fn new(
        fetcher: Fetcher,
        limiter: Limiter,
        book: IsolationBook,
        allow: AllowFn,
        cfg: SessionConfig,
    ) -> Self {
        Self {
            fetcher,
            limiter,
            book,
            allow,
            cfg,
        }
    }

    pub fn limiter(&self) -> &Limiter {
        &self.limiter
    }

    pub fn isolation(&self) -> &IsolationBook {
        &self.book
    }

    /// Fetches `url`, following allowed redirects, inside one total deadline.
    /// `new_circuit` rotates the isolation token for the start host first.
    pub async fn fetch(&self, url: &OnionUrl, method: Method, new_circuit: bool) -> Report {
        self.fetch_with(url, method, new_circuit, &self.allow).await
    }

    /// Like [`Session::fetch`], with the allow rule for this call only. The caller uses it when a
    /// redirect target may depend on something that belongs to one call.
    pub async fn fetch_with(
        &self,
        url: &OnionUrl,
        method: Method,
        new_circuit: bool,
        allow: &AllowFn,
    ) -> Report {
        self.fetch_with_tries(url, method, new_circuit, allow, MAX_ATTEMPTS)
            .await
    }

    /// Like [`Session::fetch_with`], with at most `max_attempts` dials for each URL of the chain.
    /// With 1 a failure that would be retried is final: it still counts for the host breaker.
    pub async fn fetch_with_tries(
        &self,
        url: &OnionUrl,
        method: Method,
        new_circuit: bool,
        allow: &AllowFn,
        max_attempts: u8,
    ) -> Report {
        self.fetch_within(url, method, new_circuit, allow, max_attempts, Duration::MAX)
            .await
    }

    /// The total deadline of one fetch.
    pub fn deadline(&self) -> Duration {
        self.cfg.limits.deadline
    }

    /// Like [`Session::fetch_with_tries`], with `within` as the total deadline when it is the
    /// shorter one. A caller with a deadline of its own uses it, so the report still says how many
    /// dials were made. A dial that this cuts is no failure of the host for its breaker.
    pub async fn fetch_within(
        &self,
        url: &OnionUrl,
        method: Method,
        new_circuit: bool,
        allow: &AllowFn,
        max_attempts: u8,
        within: Duration,
    ) -> Report {
        let deadline = self.cfg.limits.deadline.min(within);
        let started = Instant::now();
        if new_circuit {
            self.book.rotate(url.host().host());
        }
        let mut report = Report {
            requested: url.clone(),
            last_url: url.clone(),
            redirects: 0,
            attempts: 0,
            refused_hop: None,
            result: Err(Failure::Deadline),
        };
        let mut visited = vec![canonical(url)];
        let mut current = url.clone();
        loop {
            let left = deadline.saturating_sub(started.elapsed());
            if left.is_zero() {
                report.result = Err(Failure::Deadline);
                return report;
            }
            report.last_url = current.clone();
            let (attempts, result) = self.fetch_one(&current, method, left, max_attempts).await;
            report.attempts = report.attempts.saturating_add(attempts);
            let outcome = match result {
                Ok(o) => o,
                Err(f) => {
                    report.result = Err(f);
                    return report;
                }
            };
            let Outcome::Redirect { status, location } = &outcome else {
                report.result = Ok(outcome);
                return report;
            };
            if !matches!(status, 301 | 302 | 303 | 307 | 308) {
                report.result = Err(Failure::Stopped(Stop::BadLocation));
                return report;
            }
            if report.redirects >= MAX_REDIRECTS {
                report.result = Err(Failure::Stopped(Stop::TooManyRedirects));
                return report;
            }
            let next = match resolve(&current, location.as_deref()) {
                Ok(n) => n,
                Err(stop) => {
                    report.result = Err(Failure::Stopped(stop));
                    return report;
                }
            };
            let key = canonical(&next);
            if visited.contains(&key) {
                report.result = Err(Failure::Stopped(Stop::Loop));
                return report;
            }
            if !allow(&next) {
                report.refused_hop = Some(next);
                report.result = Err(Failure::Stopped(Stop::NotAllowed));
                return report;
            }
            visited.push(key);
            report.redirects += 1;
            current = next;
        }
    }

    /// One look at the certificates of `host` on port 443 (see [`crate::tls::probe`]), inside the
    /// total deadline. The same limiter, breakers and circuits as a fetch, and one attempt: a
    /// failure is final. The caller has already applied its policy to the host.
    pub async fn probe_certificates(
        &self,
        host: &str,
        new_circuit: bool,
    ) -> Result<crate::tls::Probe, Failure> {
        let started = Instant::now();
        let deadline = self.cfg.limits.deadline;
        if new_circuit {
            self.book.rotate(host);
        }
        let permit = match tokio::time::timeout(deadline, self.limiter.acquire(host)).await {
            Ok(Ok(p)) => p,
            Ok(Err(b)) => return Err(Failure::Blocked(b)),
            Err(_) => return Err(Failure::Deadline),
        };
        let iso = self
            .book
            .token(host)
            .map_err(|e| Failure::Net(ConnectError::Socks(e)))?;
        // The wait for the limiter is part of the one deadline.
        let left = deadline.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(Failure::Deadline);
        }
        let res = self.fetcher.probe_certificates(host, &iso, left).await;
        drop(permit);
        match res {
            Ok(p) => {
                self.limiter.record_success(host);
                Ok(p)
            }
            Err(e) => {
                if proxy_unreachable(&e) {
                    self.limiter.trip_global();
                } else if site_down(&e) {
                    self.limiter.record_failure(host);
                }
                Err(Failure::Net(e))
            }
        }
    }

    /// Up to [`MAX_BATCH`] URLs at once. One failure never hides the others.
    /// The limiter keeps total and per-host concurrency inside its limits.
    pub async fn fetch_batch(self: &Arc<Self>, urls: Vec<OnionUrl>, method: Method) -> Vec<Report> {
        let mut set = tokio::task::JoinSet::new();
        for (i, u) in urls.into_iter().take(MAX_BATCH).enumerate() {
            let me = Arc::clone(self);
            set.spawn(async move { (i, me.fetch(&u, method, false).await) });
        }
        let mut done: Vec<(usize, Report)> = Vec::new();
        while let Some(joined) = set.join_next().await {
            if let Ok(pair) = joined {
                done.push(pair);
            }
        }
        done.sort_by_key(|(i, _)| *i);
        done.into_iter().map(|(_, r)| r).collect()
    }

    /// One URL, with retries. Returns the attempts used.
    async fn fetch_one(
        &self,
        url: &OnionUrl,
        method: Method,
        left: Duration,
        max_attempts: u8,
    ) -> (u8, Result<Outcome, Failure>) {
        let started = Instant::now();
        let host = url.host().host().to_owned();
        let mut attempts = 0u8;
        loop {
            let remaining = left.saturating_sub(started.elapsed());
            if remaining.is_zero() {
                return (attempts, Err(Failure::Deadline));
            }
            let permit = match tokio::time::timeout(remaining, self.limiter.acquire(&host)).await {
                Ok(Ok(p)) => p,
                Ok(Err(b)) => return (attempts, Err(Failure::Blocked(b))),
                Err(_) => return (attempts, Err(Failure::Deadline)),
            };
            attempts += 1;
            let req = Request1 {
                method,
                host: url.host().host(),
                port: url.port(),
                default_port: url.scheme().default_port(),
                path_and_query: url.path_and_query(),
            };
            let iso = match self.book.token(&host) {
                Ok(i) => i,
                Err(e) => return (attempts, Err(Failure::Net(ConnectError::Socks(e)))),
            };
            let limits = Limits {
                deadline: left.saturating_sub(started.elapsed()),
                ..self.cfg.limits
            };
            let res = self
                .fetcher
                .fetch(
                    &req,
                    url.scheme() == onion_researcher_core::url::Scheme::Https,
                    &iso,
                    limits,
                )
                .await;
            drop(permit);
            match res {
                Ok(o) => {
                    self.limiter.record_success(&host);
                    return (attempts, Ok(o));
                }
                Err(e) => {
                    if proxy_unreachable(&e) {
                        self.limiter.trip_global();
                        return (attempts, Err(Failure::Net(e)));
                    }
                    if !retryable(&e) {
                        // A permanent answer that says the site is down is one failure of the host.
                        if site_down(&e) {
                            self.limiter.record_failure(&host);
                        }
                        return (attempts, Err(Failure::Net(e)));
                    }
                    if attempts >= max_attempts {
                        self.limiter.record_failure(&host);
                        return (attempts, Err(Failure::Net(e)));
                    }
                    // The next try goes out on new circuits. Also when the deadline ends the call
                    // below: the next call to this host must not reuse the circuit that failed.
                    self.book.rotate(&host);
                    // A pause as long as the time left cannot be followed by a dial. End now with
                    // the real count: the caller's own timeout would drop this future at the
                    // deadline, and the report with it.
                    let pause = self.cfg.retry_backoff * u32::from(attempts);
                    if pause >= left.saturating_sub(started.elapsed()) {
                        return (attempts, Err(Failure::Deadline));
                    }
                    tokio::time::sleep(pause).await;
                }
            }
        }
    }
}

fn canonical(u: &OnionUrl) -> String {
    format!(
        "{}://{}:{}{}",
        u.scheme().as_str(),
        u.host().host(),
        u.port(),
        u.path_and_query()
    )
}

/// Resolves a `Location`. Absolute `http`/`https` URLs and absolute paths only.
fn resolve(base: &OnionUrl, location: Option<&str>) -> Result<OnionUrl, Stop> {
    let loc = location.ok_or(Stop::BadLocation)?;
    if loc.starts_with("//") {
        return Err(Stop::BadLocation);
    }
    if loc.starts_with('/') {
        let abs = format!(
            "{}://{}:{}{}",
            base.scheme().as_str(),
            base.host().host(),
            base.port(),
            loc
        );
        return OnionUrl::parse(&abs).map_err(|_| Stop::BadLocation);
    }
    let lower = loc.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(Stop::BadLocation);
    }
    match OnionUrl::parse(loc) {
        Ok(u) => Ok(u),
        // A well-formed URL whose host is not a valid onion is clearnet (or junk): never followed.
        Err(onion_researcher_core::url::UrlError::Host(_)) => Err(Stop::Clearnet),
        Err(_) => Err(Stop::BadLocation),
    }
}

/// The proxy itself could not be reached: Arti is down. Callers map this to a
/// typed "Tor unavailable" status. There is no fallback path.
pub fn proxy_unreachable(e: &ConnectError) -> bool {
    matches!(e, ConnectError::Socks(SocksError::Io(io)) if matches!(
        io.kind(),
        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::AddrNotAvailable | std::io::ErrorKind::TimedOut
            // The proxy container is gone from its network: the kernel finds no route to its address.
            | std::io::ErrorKind::HostUnreachable | std::io::ErrorKind::NetworkUnreachable
            // The `net` service has no socket (it is not running): no file at its path.
            | std::io::ErrorKind::NotFound
    ))
}

/// Failures that are not retried and still say the site is down. They count
/// toward the host breaker at once (plan §20). Retryable failures count when
/// the tries run out. Proxy-level and policy answers never count.
fn site_down(e: &ConnectError) -> bool {
    // connection refused by the site, descriptor not found, descriptor invalid
    matches!(e, ConnectError::Socks(SocksError::Refused(c)) if matches!(c, 5 | 0xF0 | 0xF1))
}

/// Failures worth another try on new circuits.
fn retryable(e: &ConnectError) -> bool {
    match e {
        // general failure, host unreachable, ttl expired, intro failed, rendezvous failed, intro timed out
        ConnectError::Socks(SocksError::Refused(c)) => matches!(c, 1 | 4 | 6 | 0xF2 | 0xF3 | 0xF7),
        ConnectError::Socks(SocksError::Io(_)) => true,
        ConnectError::Fetch(FetchError::Http(m)) => {
            *m == "connection closed early" || *m == "timeout"
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind;

    fn io(kind: ErrorKind) -> ConnectError {
        ConnectError::Socks(SocksError::Io(std::io::Error::from(kind)))
    }

    #[test]
    fn a_proxy_that_cannot_be_reached_is_unreachable_and_other_errors_are_not() {
        let table = [
            (io(ErrorKind::ConnectionRefused), true),
            (io(ErrorKind::ConnectionReset), true),
            (io(ErrorKind::TimedOut), true),
            // Found in a live run: Arti stopped, so its address left the bridge.
            (io(ErrorKind::HostUnreachable), true),
            (io(ErrorKind::NetworkUnreachable), true),
            // The socket of the `net` service is not there.
            (io(ErrorKind::NotFound), true),
            // Known-false cases: these say nothing about the proxy. A SOCKS reply of 3 (network
            // unreachable) or 4 (host unreachable) comes from a proxy that is up and talking. It is
            // about the target, so it must not open the proxy breaker.
            (ConnectError::Socks(SocksError::Refused(3)), false),
            (ConnectError::Socks(SocksError::Refused(4)), false),
            (ConnectError::Socks(SocksError::Refused(5)), false),
            (io(ErrorKind::UnexpectedEof), false),
            (io(ErrorKind::BrokenPipe), false),
            (io(ErrorKind::PermissionDenied), false),
            (ConnectError::Socks(SocksError::Deadline), false),
        ];
        for (e, want) in table {
            assert_eq!(proxy_unreachable(&e), want, "{e:?}");
        }
    }
}
