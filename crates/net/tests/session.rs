#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Redirects, isolation, retries, breakers and batches through the fake proxy.

use std::sync::Arc;
use std::time::Duration;

use onion_researcher_core::url::OnionUrl;
use onion_researcher_net::client::{ConnectError, Fetcher, Limits, Method, Outcome};
use onion_researcher_net::isolation::IsolationBook;
use onion_researcher_net::limiter::{Blocked, Limiter, LimiterConfig};
use onion_researcher_net::session::{AllowFn, Failure, Report, Session, SessionConfig, Stop};
use onion_researcher_net::socks::SocksError;
use onion_researcher_testkit::{FakeSocks, Handshake, Script};

// A and B are pins of the Tor Project (tests/live/pinned_hosts.txt). C is a generated test address
// (scripts/gen-onion-address.py, listed in tests/test_onions.txt): no service runs at it.
const A: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
const B: &str = "kqkhhtu5jdsk7brqd3gfttdr7o2h76roecx6do4fzdlpz4xta23tupid.onion";
const C: &str = "sg4offkt4hqnlcbeqem7ludqdys6htwiqze2wvacn4luwxxxqslj6hid.onion";

fn url(host: &str, path: &str) -> OnionUrl {
    OnionUrl::parse(&format!("http://{host}{path}")).unwrap()
}

fn allow_hosts(hosts: &'static [&'static str]) -> AllowFn {
    Arc::new(move |u: &OnionUrl| hosts.contains(&u.host().host()))
}

fn session_with(
    proxy: std::net::SocketAddr,
    allow: AllowFn,
    per_host: usize,
    gap_ms: u64,
) -> Arc<Session> {
    let cfg = SessionConfig {
        limits: Limits {
            deadline: Duration::from_secs(10),
            ..Limits::default()
        },
        retry_backoff: Duration::from_millis(5),
    };
    Arc::new(Session::new(
        Fetcher::new(proxy).unwrap(),
        Limiter::new(LimiterConfig::new(per_host, Duration::from_millis(gap_ms))),
        IsolationBook::new("0123456789abcdef0123456789abcdef".into()),
        allow,
        cfg,
    ))
}

fn session(fake: &FakeSocks, allow: AllowFn) -> Arc<Session> {
    session_with(fake.addr, allow, 2, 0)
}

fn ok(body: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).into_bytes()
}

fn redirect(status: u16, loc: &str) -> Vec<u8> {
    format!("HTTP/1.1 {status} Moved\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes()
}

fn path_of(h: &Handshake) -> String {
    String::from_utf8_lossy(&h.request_head)
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_owned()
}

fn routes(f: impl Fn(&str, &str) -> Vec<u8> + Send + Sync + 'static) -> Script {
    Script::Dynamic(Arc::new(move |h: &Handshake| {
        (
            Duration::ZERO,
            f(&String::from_utf8_lossy(&h.host), &path_of(h)),
        )
    }))
}

fn body(r: &Report) -> String {
    match &r.result {
        Ok(Outcome::Page(p)) => String::from_utf8(p.body.clone()).unwrap(),
        other => panic!("expected a page, got {other:?}"),
    }
}

fn stop(r: &Report) -> Stop {
    match &r.result {
        Err(Failure::Stopped(s)) => *s,
        other => panic!("expected a stop, got {other:?}"),
    }
}

#[tokio::test]
async fn redirect_on_the_same_host_is_followed() {
    let fake = FakeSocks::start(routes(|_, p| {
        if p == "/" {
            redirect(302, "/next")
        } else {
            ok("arrived")
        }
    }))
    .await;
    let r = session(&fake, allow_hosts(&[A]))
        .fetch(&url(A, "/"), Method::Get, false)
        .await;
    assert_eq!(body(&r), "arrived");
    assert_eq!((r.redirects, r.last_url.path_and_query()), (1, "/next"));
}

#[tokio::test]
async fn redirect_to_another_allowed_onion_is_followed() {
    let fake = FakeSocks::start(routes(move |h, _| {
        if h == A {
            redirect(301, &format!("http://{B}/x"))
        } else {
            ok("on b")
        }
    }))
    .await;
    let r = session(&fake, allow_hosts(&[A, B]))
        .fetch(&url(A, "/"), Method::Get, false)
        .await;
    assert_eq!(body(&r), "on b");
    assert_eq!(r.last_url.host().host(), B);
}

#[tokio::test]
async fn redirect_to_a_non_allowed_onion_stops_before_dialing_it() {
    let fake = FakeSocks::start(routes(move |_, _| redirect(302, &format!("http://{C}/")))).await;
    let r = session(&fake, allow_hosts(&[A]))
        .fetch(&url(A, "/"), Method::Get, false)
        .await;
    assert_eq!(stop(&r), Stop::NotAllowed);
    assert_eq!(
        fake.handshakes().len(),
        1,
        "the refused target must never be dialed"
    );
    // The caller can tell which hop was refused. A followed redirect and a plain fetch name none.
    assert_eq!(r.refused_hop.as_ref().map(|u| u.host().host()), Some(C));
}

#[tokio::test]
async fn only_a_refused_hop_is_named() {
    let fake = FakeSocks::start(routes(move |h, _| {
        if h == A {
            redirect(301, &format!("http://{B}/x"))
        } else {
            ok("on b")
        }
    }))
    .await;
    let r = session(&fake, allow_hosts(&[A, B]))
        .fetch(&url(A, "/"), Method::Get, false)
        .await;
    assert!(r.refused_hop.is_none());
}

#[tokio::test]
async fn redirect_to_clearnet_never_dials_it() {
    for loc in [
        "http://example.com/",
        "https://example.org/a",
        "http://127.0.0.1/",
        "http://localhost/",
    ] {
        let fake = FakeSocks::start(routes(move |_, _| redirect(302, loc))).await;
        let r = session(&fake, allow_hosts(&[A]))
            .fetch(&url(A, "/"), Method::Get, false)
            .await;
        assert_eq!(stop(&r), Stop::Clearnet, "{loc}");
        assert_eq!(fake.handshakes().len(), 1, "{loc}");
    }
}

#[tokio::test]
async fn odd_locations_are_not_followed() {
    for loc in [
        "//example.com/x",
        "ftp://example.com/",
        "next",
        "?q=1",
        "javascript:alert(1)",
        "http:///x",
    ] {
        let fake = FakeSocks::start(routes(move |_, _| redirect(302, loc))).await;
        let r = session(&fake, allow_hosts(&[A]))
            .fetch(&url(A, "/"), Method::Get, false)
            .await;
        assert_eq!(stop(&r), Stop::BadLocation, "{loc}");
        assert_eq!(fake.handshakes().len(), 1, "{loc}");
    }
    let fake = FakeSocks::start(Script::Raw(
        b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
    ))
    .await;
    let r = session(&fake, allow_hosts(&[A]))
        .fetch(&url(A, "/"), Method::Get, false)
        .await;
    assert_eq!(stop(&r), Stop::BadLocation, "no location header");
}

#[tokio::test]
async fn a_redirect_loop_stops() {
    let fake = FakeSocks::start(routes(|_, p| {
        redirect(302, if p == "/a" { "/b" } else { "/a" })
    }))
    .await;
    let r = session(&fake, allow_hosts(&[A]))
        .fetch(&url(A, "/a"), Method::Get, false)
        .await;
    assert_eq!(stop(&r), Stop::Loop);
}

#[tokio::test]
async fn at_most_three_redirects_are_followed() {
    // /0 -> /1 -> /2 -> /3 -> /4: the fourth redirect is refused.
    let fake = FakeSocks::start(routes(|_, p| {
        let n: u32 = p.trim_start_matches('/').parse().unwrap_or(0);
        redirect(302, &format!("/{}", n + 1))
    }))
    .await;
    let r = session(&fake, allow_hosts(&[A]))
        .fetch(&url(A, "/0"), Method::Get, false)
        .await;
    assert_eq!(stop(&r), Stop::TooManyRedirects);
    assert_eq!(r.redirects, 3);
    assert_eq!(fake.handshakes().len(), 4);
}

#[tokio::test]
async fn exactly_three_redirects_still_succeed() {
    let fake = FakeSocks::start(routes(|_, p| {
        let n: u32 = p.trim_start_matches('/').parse().unwrap_or(0);
        if n < 3 {
            redirect(302, &format!("/{}", n + 1))
        } else {
            ok("done")
        }
    }))
    .await;
    let r = session(&fake, allow_hosts(&[A]))
        .fetch(&url(A, "/0"), Method::Get, false)
        .await;
    assert_eq!(body(&r), "done");
    assert_eq!(r.redirects, 3);
}

fn username(h: &Handshake) -> String {
    String::from_utf8_lossy(&h.username).into_owned()
}

#[tokio::test]
async fn isolation_token_differs_by_host_and_is_reused_for_the_same_host() {
    let fake = FakeSocks::start(routes(|_, _| ok("x"))).await;
    let s = session(&fake, allow_hosts(&[A, B]));
    for u in [url(A, "/1"), url(A, "/2"), url(B, "/1")] {
        s.fetch(&u, Method::Get, false).await.result.unwrap();
    }
    let names: Vec<String> = fake.handshakes().iter().map(username).collect();
    assert_eq!(names[0], names[1], "same host reuses its token");
    assert_ne!(names[0], names[2], "another host gets another token");
    assert!(names[0].contains(A) && names[2].contains(B));
}

#[tokio::test]
async fn new_circuit_rotates_one_host_only() {
    let fake = FakeSocks::start(routes(|_, _| ok("x"))).await;
    let s = session(&fake, allow_hosts(&[A, B]));
    s.fetch(&url(A, "/"), Method::Get, false)
        .await
        .result
        .unwrap();
    s.fetch(&url(B, "/"), Method::Get, false)
        .await
        .result
        .unwrap();
    s.fetch(&url(A, "/"), Method::Get, true)
        .await
        .result
        .unwrap();
    s.fetch(&url(B, "/"), Method::Get, false)
        .await
        .result
        .unwrap();
    let n: Vec<String> = fake.handshakes().iter().map(username).collect();
    assert_ne!(n[0], n[2], "A rotated");
    assert_eq!(n[1], n[3], "B untouched");
}

#[tokio::test]
async fn two_sessions_never_share_tokens() {
    let fake = FakeSocks::start(routes(|_, _| ok("x"))).await;
    for nonce in ["a".repeat(32), "b".repeat(32)] {
        let s = Arc::new(Session::new(
            Fetcher::new(fake.addr).unwrap(),
            Limiter::new(LimiterConfig::new(2, Duration::ZERO)),
            IsolationBook::new(nonce),
            allow_hosts(&[A]),
            SessionConfig::default(),
        ));
        s.fetch(&url(A, "/"), Method::Get, false)
            .await
            .result
            .unwrap();
    }
    let n: Vec<String> = fake.handshakes().iter().map(username).collect();
    assert_ne!(n[0], n[1]);
}

#[tokio::test]
async fn retries_use_new_circuits_and_stop_after_three_tries() {
    let fake = FakeSocks::start(Script::Reject(0xF3)).await;
    let r = session(&fake, allow_hosts(&[A]))
        .fetch(&url(A, "/"), Method::Get, false)
        .await;
    assert!(matches!(
        r.result,
        Err(Failure::Net(ConnectError::Socks(SocksError::Refused(0xF3))))
    ));
    assert_eq!(r.attempts, 3);
    let n: Vec<String> = fake.handshakes().iter().map(username).collect();
    assert_eq!(n.len(), 3);
    assert!(
        n[0] != n[1] && n[1] != n[2],
        "each retry on a fresh circuit: {n:?}"
    );
}

#[tokio::test]
async fn a_flaky_site_succeeds_on_the_third_try() {
    let fake = FakeSocks::start(Script::Sequence(vec![
        Script::Reject(0xF2),
        Script::Reject(0xF7),
        Script::Http {
            status: 200,
            headers: vec![("Content-Type".into(), "text/plain".into())],
            body: b"finally".to_vec(),
        },
    ]))
    .await;
    let r = session(&fake, allow_hosts(&[A]))
        .fetch(&url(A, "/"), Method::Get, false)
        .await;
    assert_eq!(body(&r), "finally");
    assert_eq!(r.attempts, 3);
}

#[tokio::test]
async fn permanent_failures_are_not_retried() {
    for code in [0xF0u8, 0xF4, 0xF5, 0xF6, 2, 5, 7] {
        let fake = FakeSocks::start(Script::Reject(code)).await;
        let r = session(&fake, allow_hosts(&[A]))
            .fetch(&url(A, "/"), Method::Get, false)
            .await;
        assert!(r.result.is_err());
        assert_eq!(r.attempts, 1, "code {code:#x}");
    }
}

#[tokio::test]
async fn host_breaker_opens_after_three_failed_requests() {
    let fake = FakeSocks::start(Script::Reject(0xF3)).await;
    let s = session(&fake, allow_hosts(&[A, B]));
    for _ in 0..3 {
        s.fetch(&url(A, "/"), Method::Get, false).await;
    }
    let dialed = fake.handshakes().len();
    let r = s.fetch(&url(A, "/"), Method::Get, false).await;
    assert!(matches!(
        r.result,
        Err(Failure::Blocked(Blocked::HostBreaker))
    ));
    assert_eq!(
        fake.handshakes().len(),
        dialed,
        "an open breaker never dials"
    );
    // Another host still gets through to the proxy.
    s.fetch(&url(B, "/"), Method::Get, false).await;
    assert!(fake.handshakes().len() > dialed);
}

/// Calls to one host that answers every dial with `code`. Returns the dials the
/// proxy saw and how many calls the host breaker refused.
async fn eight_calls_with(code: u8) -> (usize, usize) {
    let fake = FakeSocks::start(Script::Reject(code)).await;
    let s = session(&fake, allow_hosts(&[A]));
    let mut blocked = 0;
    for _ in 0..8 {
        let r = s.fetch(&url(A, "/"), Method::Get, false).await;
        if matches!(r.result, Err(Failure::Blocked(Blocked::HostBreaker))) {
            blocked += 1;
        }
    }
    (fake.handshakes().len(), blocked)
}

#[tokio::test]
async fn permanent_site_down_answers_open_the_host_breaker_after_three() {
    // descriptor not found, connection refused, descriptor invalid
    for code in [0xF0u8, 5, 0xF1] {
        assert_eq!(eight_calls_with(code).await, (3, 5), "code {code:#x}");
    }
}

/// Known-false: these say nothing about the site being down, so they never open the breaker.
#[tokio::test]
async fn answers_that_are_not_about_the_site_never_open_the_host_breaker() {
    // not allowed, network unreachable, command and address type not supported,
    // client auth missing and wrong, invalid onion address
    for code in [2u8, 3, 7, 8, 0xF4, 0xF5, 0xF6] {
        assert_eq!(eight_calls_with(code).await, (8, 0), "code {code:#x}");
    }
}

/// A caller's shorter deadline cuts the dial with a deadline failure and the true dial count. That
/// says nothing about the site, so its breaker stays closed however often it happens.
#[tokio::test]
async fn a_dial_that_the_callers_deadline_cuts_never_opens_the_host_breaker() {
    let fake = FakeSocks::start(Script::Dynamic(Arc::new(|_| {
        (Duration::from_secs(30), ok("late"))
    })))
    .await;
    let s = session(&fake, allow_hosts(&[A]));
    let allow = allow_hosts(&[A]);
    for _ in 0..5 {
        let r = s
            .fetch_within(
                &url(A, "/"),
                Method::Get,
                false,
                &allow,
                3,
                Duration::from_secs(1),
            )
            .await;
        assert!(
            matches!(
                r.result,
                Err(Failure::Deadline
                    | Failure::Net(
                        ConnectError::Fetch(_) | ConnectError::Socks(SocksError::Deadline)
                    ))
            ),
            "{:?}",
            r.result
        );
        assert_eq!(r.attempts, 1);
    }
    assert_eq!(fake.handshakes().len(), 5);
    // Known-false: a site that is down within the time still counts.
    let down = FakeSocks::start(Script::Reject(0xF0)).await;
    let s = session(&down, allow_hosts(&[A]));
    for _ in 0..5 {
        s.fetch_within(
            &url(A, "/"),
            Method::Get,
            false,
            &allow,
            3,
            Duration::from_secs(5),
        )
        .await;
    }
    assert_eq!(down.handshakes().len(), 3);
}

#[tokio::test]
async fn unreachable_proxy_trips_the_global_breaker() {
    let dead = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let s = session_with(dead, allow_hosts(&[A, B]), 2, 0);
    let first = s.fetch(&url(A, "/"), Method::Get, false).await;
    assert!(matches!(first.result, Err(Failure::Net(_))));
    assert_eq!(first.attempts, 1, "no retry against a dead proxy");
    let second = s.fetch(&url(B, "/"), Method::Get, false).await;
    assert!(matches!(
        second.result,
        Err(Failure::Blocked(Blocked::GlobalBreaker))
    ));
    s.limiter().reset_global();
    let third = s.fetch(&url(B, "/"), Method::Get, false).await;
    assert!(
        matches!(third.result, Err(Failure::Net(_))),
        "the breaker closes only on reset"
    );
}

#[tokio::test]
async fn per_host_concurrency_and_gap_hold_in_a_batch() {
    let slow = Script::Dynamic(Arc::new(|_h: &Handshake| {
        (Duration::from_millis(250), ok("slow"))
    }));
    let fake = FakeSocks::start(slow).await;
    let s = session_with(fake.addr, allow_hosts(&[A]), 2, 120);
    let urls: Vec<OnionUrl> = (0..5).map(|i| url(A, &format!("/{i}"))).collect();
    let reports = s.fetch_batch(urls, Method::Get).await;
    assert_eq!(reports.len(), 5);
    assert!(reports.iter().all(|r| r.result.is_ok()));
    assert!(
        fake.max_in_flight_for(A) <= 2,
        "saw {}",
        fake.max_in_flight_for(A)
    );
    let mut at: Vec<u128> = fake.handshakes().iter().map(|h| h.at_ms).collect();
    at.sort_unstable();
    for w in at.windows(2) {
        assert!(w[1] - w[0] >= 100, "starts too close: {at:?}");
    }
}

#[tokio::test]
async fn one_failing_url_does_not_hide_the_others() {
    let fake = FakeSocks::start(routes(|h, _| {
        if h == B {
            b"garbage".to_vec()
        } else {
            ok("fine")
        }
    }))
    .await;
    let s = session(&fake, allow_hosts(&[A, B, C]));
    let urls = vec![url(A, "/"), url(B, "/"), url(C, "/")];
    let r = s.fetch_batch(urls, Method::Get).await;
    assert!(r[0].result.is_ok() && r[2].result.is_ok());
    assert!(r[1].result.is_err());
    assert_eq!(r[1].requested.host().host(), B, "results keep their order");
}

#[tokio::test]
async fn a_batch_is_capped_at_five() {
    let fake = FakeSocks::start(routes(|_, _| ok("x"))).await;
    let s = session(&fake, allow_hosts(&[A]));
    let urls: Vec<OnionUrl> = (0..9).map(|i| url(A, &format!("/{i}"))).collect();
    assert_eq!(s.fetch_batch(urls, Method::Get).await.len(), 5);
}

/// A session with this total deadline and backoff, on a fake proxy.
fn timed_session(fake: &FakeSocks, deadline: Duration, backoff_ms: u64) -> Session {
    let cfg = SessionConfig {
        limits: Limits {
            deadline,
            ..Limits::default()
        },
        retry_backoff: Duration::from_millis(backoff_ms),
    };
    Session::new(
        Fetcher::new(fake.addr).unwrap(),
        Limiter::new(LimiterConfig::new(2, Duration::ZERO)),
        IsolationBook::new("0123456789abcdef0123456789abcdef".into()),
        allow_hosts(&[A]),
        cfg,
    )
}

/// A dial that answers nothing after `delay_ms`: the client sees a connection that closed early,
/// which is retried.
fn silent_after(delay_ms: u64) -> Script {
    Script::Dynamic(Arc::new(move |_| {
        (Duration::from_millis(delay_ms), Vec::new())
    }))
}

// The three tests below run a fetch inside a timeout of the same length as the session deadline,
// as `onion_search` does. A pause that is slept up to or past the deadline makes that timeout win
// and drop the session, so they fail then. Each keeps a margin of at least 150 ms.

#[tokio::test]
async fn a_deadline_inside_a_retry_pause_ends_the_session_with_the_true_dial_count() {
    // Dial 1 fails at once, pause 500 ms. Dial 2 fails at about 500 ms. The second pause (1000 ms)
    // is longer than the 400 ms left: the session ends at about 500 ms, 400 ms before the timeout.
    let deadline = Duration::from_millis(900);
    let fake = FakeSocks::start(Script::Sequence(vec![
        Script::Reject(0xF3),
        Script::Reject(0xF3),
        Script::EndlessHead,
    ]))
    .await;
    let s = timed_session(&fake, deadline, 500);
    let r = tokio::time::timeout(deadline, s.fetch(&url(A, "/"), Method::Get, false))
        .await
        .expect("the outer timeout dropped the session inside the pause");
    assert!(matches!(r.result, Err(Failure::Deadline)), "{:?}", r.result);
    assert_eq!(r.attempts, 2);
    assert_eq!(fake.handshakes().len(), 2);
}

#[tokio::test]
async fn the_pause_guard_counts_the_time_the_dials_already_took() {
    // Dial 1 takes 650 ms, then fails. The pause (600 ms) is shorter than the whole deadline
    // (1000 ms) and longer than the 350 ms left. A guard that ignores the elapsed time sleeps to
    // 1250 ms and the timeout drops the session.
    let deadline = Duration::from_millis(1000);
    let fake = FakeSocks::start(Script::Sequence(vec![
        silent_after(650),
        Script::EndlessHead,
    ]))
    .await;
    let s = timed_session(&fake, deadline, 600);
    let r = tokio::time::timeout(deadline, s.fetch(&url(A, "/"), Method::Get, false))
        .await
        .expect("the guard ignored the time the dial took");
    assert!(matches!(r.result, Err(Failure::Deadline)), "{:?}", r.result);
    assert_eq!(r.attempts, 1);
    assert_eq!(fake.handshakes().len(), 1);
}

#[tokio::test]
async fn the_pause_guard_uses_the_time_left_after_a_redirect_hop() {
    // The first URL answers a redirect after 600 ms. The target fails at once. For the target
    // 400 ms of the 1000 ms are left. Its pause (600 ms) is longer than that, and shorter than
    // the whole deadline. A guard that uses the whole deadline sleeps to 1200 ms.
    let deadline = Duration::from_millis(1000);
    let hop = Script::Dynamic(Arc::new(|_| {
        (
            Duration::from_millis(600),
            redirect(302, &format!("http://{A}/next")),
        )
    }));
    let fake = FakeSocks::start(Script::Sequence(vec![hop, Script::Reject(0xF3)])).await;
    let s = timed_session(&fake, deadline, 600);
    let r = tokio::time::timeout(deadline, s.fetch(&url(A, "/start"), Method::Get, false))
        .await
        .expect("the guard used the whole deadline and not the time left");
    assert!(matches!(r.result, Err(Failure::Deadline)), "{:?}", r.result);
    assert_eq!(r.redirects, 1);
    assert_eq!(r.attempts, 2);
    assert_eq!(fake.handshakes().len(), 2);
}

#[tokio::test]
async fn a_deadline_at_the_pause_guard_still_rotates_the_circuits_of_the_host() {
    // The only failed dial is followed by a pause that does not fit. The next call to the host
    // must not reuse the circuit that failed.
    let fake = FakeSocks::start(Script::Reject(0xF3)).await;
    let s = timed_session(&fake, Duration::from_millis(300), 500);
    let before = format!("{:?}", s.isolation().token(A).unwrap());
    let r = s.fetch(&url(A, "/"), Method::Get, false).await;
    assert!(matches!(r.result, Err(Failure::Deadline)), "{:?}", r.result);
    assert_eq!(r.attempts, 1);
    let after = format!("{:?}", s.isolation().token(A).unwrap());
    assert_ne!(before, after, "the host kept the circuit that just failed");
}
