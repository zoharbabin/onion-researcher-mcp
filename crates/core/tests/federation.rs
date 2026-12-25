#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Federation with fake engines: plan, deadlines, circuit breaker, cleaning and merge.
//! Time is a number the test owns. Nothing here waits.

mod common;

use common::onion;
use onion_researcher_core::engine::{Engine, Hit, ParseStatus, ParsedResults, QueryError, VORMWEB};
use onion_researcher_core::federation::{
    Breaker, BreakerConfig, BreakerState, Config, Failure, Federation, MIN_FINGERPRINT_CHARS,
    Merged, Outcome, Plan, RRF_K, RRF_SCALE, Reply, canonical_key,
};
use onion_researcher_core::outbound::Refusal;
use onion_researcher_core::url::OnionUrl;

fn none(_: &Engine, _: &[u8]) -> ParsedResults {
    ParsedResults {
        hits: Vec::new(),
        status: ParseStatus::Empty,
        dropped: 0,
    }
}

macro_rules! fake {
    ($name:ident, $id:expr, $host:expr, $min:expr) => {
        static $name: Engine = Engine {
            id: $id,
            name: $id,
            onion_host: $host,
            default_enabled: true,
            warning: None,
            search_path: "/search",
            query_param: "q",
            min_word_letters: $min,
            max_query_chars: usize::MAX,
            max_query_words: usize::MAX,
            form: None,
            parse: none,
        };
    };
}

// Generated addresses (valid checksums, no real service).
fake!(
    A,
    "alpha",
    "k6rboileokdontvx2hoflhg55cl3ayltdrrypip3stumhtm3y2lzllid.onion",
    3
);
fake!(
    B,
    "bravo",
    "pjrglmwjsu7qorapdlfcr5btyvsyezr5gyua7ai7iriniuyflso7x3id.onion",
    3
);
fake!(
    C,
    "charlie",
    "cei3sezq4gaiuy54oj6bn5vtoqeipww7c6eoxovxz3b3t4fecaif75ad.onion",
    3
);
// Needs a word of 9 letters, so "linux" is refused for this one only.
fake!(
    D,
    "delta",
    "kkfkb37tvk6qhf5hlxprk75fysugp2xgig5bgxi73ojraqeg5efkbqqd.onion",
    9
);

const CFG: Config = Config {
    deadline_ms: 1000,
    breaker: BreakerConfig {
        failure_threshold: 3,
        open_ms: 10_000,
    },
    max_results: 50,
    per_host_cap: 3,
};

fn url(seed: u32, path: &str) -> String {
    format!("http://{}{path}", onion(seed))
}

fn hit(e: &Engine, seed: u32, path: &str, title: &str, snippet: &str, rank: usize) -> Hit {
    Hit::new(e, &url(seed, path), title, snippet, rank).unwrap()
}

/// Hits for `seeds` in order, ranks from 1, each with its own title.
fn hits(e: &Engine, seeds: &[u32]) -> Vec<Hit> {
    seeds
        .iter()
        .enumerate()
        .map(|(i, &s)| hit(e, s, "/", &format!("site {s}"), "", i + 1))
        .collect()
}

fn ok(e: &'static Engine, at: u64, h: Vec<Hit>) -> Reply {
    Reply {
        engine: e.id,
        at,
        result: Ok(ParsedResults {
            hits: h,
            status: ParseStatus::Ok,
            dropped: 0,
        }),
    }
}

fn status(e: &'static Engine, at: u64, s: ParseStatus) -> Reply {
    Reply {
        engine: e.id,
        at,
        result: Ok(ParsedResults {
            hits: Vec::new(),
            status: s,
            dropped: 0,
        }),
    }
}

fn fail(e: &'static Engine, at: u64, f: Failure) -> Reply {
    Reply {
        engine: e.id,
        at,
        result: Err(f),
    }
}

fn outcome(m: &Merged, id: &str) -> Outcome {
    m.coverage
        .engines
        .iter()
        .find(|e| e.engine == id)
        .unwrap()
        .outcome
}

fn urls(m: &Merged) -> Vec<String> {
    m.results
        .iter()
        .map(|r| r.link.fetch_url().to_string())
        .collect()
}

fn run(f: &mut Federation, engines: &[&'static Engine], now: u64, replies: &[Reply]) -> Merged {
    let plan = f.plan(engines, "linux", now).unwrap();
    f.finish(plan, replies)
}

// ---------------------------------------------------------------- plan

#[test]
fn plan_makes_one_call_per_engine_in_order_with_a_deadline() {
    let mut f = Federation::new(CFG);
    let plan = f.plan(&[&B, &A, &B, &C], "linux", 5000).unwrap();
    let ids: Vec<&str> = plan.calls.iter().map(|c| c.engine.id).collect();
    assert_eq!(
        ids,
        ["bravo", "alpha", "charlie"],
        "a repeated engine is planned once"
    );
    for c in &plan.calls {
        assert_eq!(c.deadline_at, 6000);
        assert!(c.request.to_string().ends_with("/search?q=linux"));
        assert_eq!(c.request.host().host(), c.engine.onion_host);
    }
    assert!(plan.skipped.is_empty());
}

#[test]
fn a_refused_query_fails_the_whole_plan_before_any_call() {
    let mut f = Federation::new(CFG);
    let e = f
        .plan(&[&A, &B], "AKIAIOSFODNN7EXAMPLE linux", 0)
        .unwrap_err();
    assert_eq!(e, QueryError::Refused(Refusal::SecretFormat));
    let e = f.plan(&[&A], &"x".repeat(121), 0).unwrap_err();
    assert_eq!(e, QueryError::Refused(Refusal::QueryTooLong));
    assert_eq!(
        f.plan(&[&A], "lin\u{0}ux", 0).unwrap_err(),
        QueryError::Control
    );
}

#[test]
fn an_engine_that_cannot_take_the_query_is_reported_and_the_others_still_run() {
    let mut f = Federation::new(CFG);
    let plan = f.plan(&[&A, &D], "linux", 0).unwrap();
    assert_eq!(plan.calls.len(), 1);
    assert_eq!(plan.skipped.len(), 1);
    assert_eq!(plan.skipped[0].engine, "delta");
    assert_eq!(plan.skipped[0].outcome, Outcome::Error);
    assert_eq!(
        f.breaker_state("delta"),
        BreakerState::Closed { failures: 0 }
    );
    let m = f.finish(plan, &[ok(&A, 10, hits(&A, &[1]))]);
    assert_eq!(outcome(&m, "delta"), Outcome::Error);
    assert_eq!(m.results.len(), 1);
}

#[test]
fn no_engines_means_could_not_look() {
    let mut f = Federation::new(CFG);
    let plan = f.plan(&[], "linux", 0).unwrap();
    let m = f.finish(plan, &[]);
    assert!(m.results.is_empty());
    assert!(m.coverage.could_not_look());
}

// ---------------------------------------------------------------- deadlines and failures

#[test]
fn a_slow_engine_times_out_and_does_not_block_the_rest() {
    let mut f = Federation::new(CFG);
    let m = run(
        &mut f,
        &[&A, &B],
        0,
        &[ok(&A, 400, hits(&A, &[1, 2])), ok(&B, 1001, hits(&B, &[3]))],
    );
    assert_eq!(outcome(&m, "alpha"), Outcome::Ok);
    assert_eq!(outcome(&m, "bravo"), Outcome::Timeout);
    assert_eq!(m.results.len(), 2, "late hits are dropped");
    // On the deadline is in time.
    let m = run(&mut f, &[&B], 0, &[ok(&B, 1000, hits(&B, &[3]))]);
    assert_eq!(outcome(&m, "bravo"), Outcome::Ok);
}

#[test]
fn a_missing_reply_is_a_timeout() {
    let mut f = Federation::new(CFG);
    let m = run(&mut f, &[&A, &B], 0, &[ok(&A, 5, hits(&A, &[1]))]);
    assert_eq!(outcome(&m, "bravo"), Outcome::Timeout);
    let b = m
        .coverage
        .engines
        .iter()
        .find(|e| e.engine == "bravo")
        .unwrap();
    assert_eq!(b.elapsed_ms, None);
}

#[test]
fn one_engine_down_the_others_answer() {
    let mut f = Federation::new(CFG);
    let m = run(
        &mut f,
        &[&A, &B, &C],
        0,
        &[
            ok(&A, 10, hits(&A, &[1])),
            fail(&B, 20, Failure::Error),
            status(&C, 30, ParseStatus::Empty),
        ],
    );
    assert_eq!(
        [
            outcome(&m, "alpha"),
            outcome(&m, "bravo"),
            outcome(&m, "charlie")
        ],
        [Outcome::Ok, Outcome::Error, Outcome::Empty]
    );
    assert_eq!(m.results.len(), 1);
    assert_eq!(m.coverage.looked(), 2);
    assert!(!m.coverage.could_not_look());
    let a = &m.coverage.engines[0];
    assert_eq!((a.hits, a.elapsed_ms), (1, Some(10)));
}

#[test]
fn all_down_is_could_not_look_and_all_empty_is_nothing_found() {
    let mut f = Federation::new(CFG);
    let m = run(
        &mut f,
        &[&A, &B, &C],
        0,
        &[
            fail(&A, 10, Failure::Timeout),
            fail(&B, 10, Failure::Error),
            status(&C, 10, ParseStatus::ParserDegraded),
        ],
    );
    assert!(m.results.is_empty());
    assert!(m.coverage.could_not_look(), "{:?}", m.coverage);

    let mut f = Federation::new(CFG);
    let m = run(
        &mut f,
        &[&A, &B],
        0,
        &[
            status(&A, 10, ParseStatus::Empty),
            status(&B, 10, ParseStatus::Filtered),
        ],
    );
    assert!(m.results.is_empty());
    assert!(!m.coverage.could_not_look());
}

#[test]
fn a_reply_for_an_engine_that_was_not_planned_is_ignored() {
    let mut f = Federation::new(CFG);
    let m = run(
        &mut f,
        &[&A],
        0,
        &[ok(&B, 1, hits(&B, &[9])), ok(&A, 1, hits(&A, &[1]))],
    );
    assert_eq!(m.results.len(), 1);
    assert_eq!(m.coverage.engines.len(), 1);
}

#[test]
fn outcome_codes_are_fixed() {
    let all = [
        (Outcome::Ok, "ok"),
        (Outcome::Empty, "empty"),
        (Outcome::Filtered, "filtered"),
        (Outcome::ParserDegraded, "parser_degraded"),
        (Outcome::Timeout, "timeout"),
        (Outcome::BreakerOpen, "breaker_open"),
        (Outcome::Error, "error"),
        (Outcome::Refused, "refused"),
    ];
    for (o, code) in all {
        assert_eq!(o.code(), code);
    }
    assert_eq!(
        Outcome::from(ParseStatus::ParserDegraded).code(),
        "parser_degraded"
    );
}

// ---------------------------------------------------------------- breaker

fn cfg() -> BreakerConfig {
    BreakerConfig {
        failure_threshold: 3,
        open_ms: 100,
    }
}

#[test]
fn breaker_state_machine_table() {
    let mut b = Breaker::new(cfg());
    assert_eq!(b.state(), BreakerState::Closed { failures: 0 });
    let t = b.admit(0).unwrap();
    b.record(t, true, 1);
    b.record(t, true, 2);
    assert_eq!(b.state(), BreakerState::Closed { failures: 2 });
    b.record(t, false, 3);
    assert_eq!(
        b.state(),
        BreakerState::Closed { failures: 0 },
        "a success resets the count"
    );
    for at in 4..7 {
        b.record(t, true, at);
    }
    assert_eq!(b.state(), BreakerState::Open { until: 106 });
    assert!(b.admit(50).is_none());
    assert!(b.admit(105).is_none());
    b.record(t, true, 110); // a late answer while open changes nothing
    assert_eq!(b.state(), BreakerState::Open { until: 106 });
    let probe = b
        .admit(106)
        .expect("the first call after the wait is the probe");
    assert_eq!(b.state(), BreakerState::HalfOpen { probe_at: 106 });
    assert!(b.admit(107).is_none(), "only one probe at a time");
    b.record(probe, true, 120);
    assert_eq!(
        b.state(),
        BreakerState::Open { until: 220 },
        "a failed probe opens it again"
    );
    let probe = b.admit(220).unwrap();
    b.record(probe, false, 230);
    assert_eq!(b.state(), BreakerState::Closed { failures: 0 });
}

/// A breaker that is open, made by three failures. Returns the ticket of a call that was admitted
/// while it was still closed and has not answered yet.
fn open_with_one_call_out(b: &mut Breaker) -> onion_researcher_core::federation::Ticket {
    let slow = b.admit(0).unwrap();
    for at in 1..=3 {
        let t = b.admit(at).unwrap();
        b.record(t, true, at);
    }
    assert_eq!(b.state(), BreakerState::Open { until: 103 });
    slow
}

#[test]
fn a_late_success_while_open_changes_nothing() {
    let mut b = Breaker::new(cfg());
    let slow = open_with_one_call_out(&mut b);
    b.record(slow, false, 50);
    assert_eq!(b.state(), BreakerState::Open { until: 103 });
    b.record(slow, true, 60);
    assert_eq!(b.state(), BreakerState::Open { until: 103 });
}

#[test]
fn a_late_success_cannot_close_a_half_open_breaker() {
    let mut b = Breaker::new(cfg());
    let slow = open_with_one_call_out(&mut b);
    let probe = b.admit(103).unwrap();
    b.record(slow, false, 104);
    assert_eq!(
        b.state(),
        BreakerState::HalfOpen { probe_at: 103 },
        "only the probe's own answer may close it"
    );
    // A late failure does not reopen it either.
    b.record(slow, true, 105);
    assert_eq!(b.state(), BreakerState::HalfOpen { probe_at: 103 });
    b.record(probe, false, 106);
    assert_eq!(b.state(), BreakerState::Closed { failures: 0 });
}

#[test]
fn an_old_probe_cannot_answer_for_a_newer_one() {
    let mut b = Breaker::new(cfg());
    open_with_one_call_out(&mut b);
    let first = b.admit(103).unwrap();
    let second = b.admit(203).expect("the first probe went unanswered");
    b.record(first, false, 204);
    assert_eq!(b.state(), BreakerState::HalfOpen { probe_at: 203 });
    b.record(second, false, 205);
    assert_eq!(b.state(), BreakerState::Closed { failures: 0 });
}

#[test]
fn a_zero_config_is_raised_and_the_probe_limit_holds() {
    let mut b = Breaker::new(BreakerConfig {
        failure_threshold: 0,
        open_ms: 0,
    });
    let t = b.admit(5).unwrap();
    b.record(t, true, 5);
    assert_eq!(
        b.state(),
        BreakerState::Open { until: 6 },
        "a threshold of 0 opens on the first failure, not never or always"
    );
    assert!(b.admit(5).is_none());
    assert!(b.admit(6).is_some(), "one probe once the wait is over");
    assert!(
        b.admit(6).is_none(),
        "a wait of 0 must not allow a second probe"
    );
    assert!(b.admit(6).is_none());

    // Through the federation, with a zero config.
    let mut f = Federation::new(Config {
        breaker: BreakerConfig {
            failure_threshold: 0,
            open_ms: 0,
        },
        ..CFG
    });
    run(&mut f, &[&A], 10, &[fail(&A, 11, Failure::Error)]);
    assert_eq!(f.breaker_state("alpha"), BreakerState::Open { until: 12 });
    let probe = f.plan(&[&A], "linux", 12).unwrap();
    assert_eq!(probe.calls.len(), 1);
    assert!(f.plan(&[&A], "linux", 12).unwrap().calls.is_empty());
}

#[test]
fn an_unanswered_probe_does_not_lock_the_engine_out() {
    let mut b = Breaker::new(cfg());
    for at in 0..3 {
        let t = b.admit(at).unwrap();
        b.record(t, true, at);
    }
    assert!(b.admit(102).is_some());
    assert!(b.admit(150).is_none());
    assert!(b.admit(202).is_some(), "a second probe after another wait");
    assert_eq!(b.state(), BreakerState::HalfOpen { probe_at: 202 });
}

#[test]
fn a_slow_plan_answering_late_cannot_close_the_breaker_through_the_federation() {
    let mut f = Federation::new(CFG);
    let slow = f.plan(&[&A], "linux", 0).unwrap();
    for i in 1..=3 {
        run(&mut f, &[&A], i, &[fail(&A, i, Failure::Error)]);
    }
    assert_eq!(
        f.breaker_state("alpha"),
        BreakerState::Open { until: 10_003 }
    );
    // Open: the late success is a result, but the breaker stays open.
    let m = f.finish(slow.clone(), &[ok(&A, 500, hits(&A, &[1]))]);
    assert_eq!(outcome(&m, "alpha"), Outcome::Ok);
    assert_eq!(
        f.breaker_state("alpha"),
        BreakerState::Open { until: 10_003 }
    );
    // Half open: same.
    let probe = f.plan(&[&A], "linux", 20_000).unwrap();
    f.finish(slow, &[ok(&A, 600, hits(&A, &[1]))]);
    assert_eq!(
        f.breaker_state("alpha"),
        BreakerState::HalfOpen { probe_at: 20_000 }
    );
    f.finish(probe, &[ok(&A, 20_010, hits(&A, &[1]))]);
    assert_eq!(
        f.breaker_state("alpha"),
        BreakerState::Closed { failures: 0 }
    );
}

#[test]
fn federation_opens_the_breaker_then_recovers_through_half_open() {
    let mut f = Federation::new(CFG);
    // Three failed searches in a row open it.
    for i in 0..3 {
        let m = run(
            &mut f,
            &[&A, &B],
            i * 10,
            &[
                ok(&B, i * 10 + 1, hits(&B, &[1])),
                fail(&A, i * 10 + 2, Failure::Timeout),
            ],
        );
        assert_eq!(outcome(&m, "alpha"), Outcome::Timeout);
    }
    assert_eq!(
        f.breaker_state("alpha"),
        BreakerState::Open { until: 22 + 10_000 }
    );
    assert_eq!(
        f.breaker_state("bravo"),
        BreakerState::Closed { failures: 0 }
    );

    // While open: skipped, not called, reported.
    let plan: Plan = f.plan(&[&A, &B], "linux", 5000).unwrap();
    assert_eq!(plan.calls.len(), 1);
    assert_eq!(plan.skipped[0].outcome, Outcome::BreakerOpen);
    let m = f.finish(plan, &[ok(&B, 5001, hits(&B, &[1]))]);
    assert_eq!(outcome(&m, "alpha"), Outcome::BreakerOpen);
    assert_eq!(outcome(&m, "bravo"), Outcome::Ok);

    // After the wait: one probe goes out. A second plan before it ends does not add another.
    let probe = f.plan(&[&A], "linux", 20_000).unwrap();
    assert_eq!(probe.calls.len(), 1);
    assert_eq!(
        f.breaker_state("alpha"),
        BreakerState::HalfOpen { probe_at: 20_000 }
    );
    let second = f.plan(&[&A], "linux", 20_001).unwrap();
    assert!(second.calls.is_empty());

    // A good probe closes it.
    let m = f.finish(probe, &[ok(&A, 20_100, hits(&A, &[2]))]);
    assert_eq!(outcome(&m, "alpha"), Outcome::Ok);
    assert_eq!(
        f.breaker_state("alpha"),
        BreakerState::Closed { failures: 0 }
    );
    assert_eq!(f.plan(&[&A], "linux", 20_200).unwrap().calls.len(), 1);
}

#[test]
fn a_failed_probe_opens_the_breaker_again() {
    let mut f = Federation::new(CFG);
    for i in 0..3 {
        run(&mut f, &[&A], i, &[fail(&A, i, Failure::Error)]);
    }
    let probe = f.plan(&[&A], "linux", 30_000).unwrap();
    assert_eq!(probe.calls.len(), 1);
    // No reply at all: the probe times out at its deadline.
    f.finish(probe, &[]);
    assert_eq!(
        f.breaker_state("alpha"),
        BreakerState::Open {
            until: 31_000 + 10_000
        }
    );
}

#[test]
fn parser_degraded_counts_as_a_failure_and_empty_and_filtered_do_not() {
    let mut f = Federation::new(CFG);
    for i in 0..2 {
        run(
            &mut f,
            &[&A, &B],
            i,
            &[
                status(&A, i, ParseStatus::ParserDegraded),
                status(&B, i, ParseStatus::Empty),
            ],
        );
    }
    run(&mut f, &[&B], 5, &[status(&B, 5, ParseStatus::Filtered)]);
    assert_eq!(
        f.breaker_state("alpha"),
        BreakerState::Closed { failures: 2 }
    );
    assert_eq!(
        f.breaker_state("bravo"),
        BreakerState::Closed { failures: 0 }
    );
    run(
        &mut f,
        &[&A],
        6,
        &[status(&A, 6, ParseStatus::ParserDegraded)],
    );
    assert!(matches!(
        f.breaker_state("alpha"),
        BreakerState::Open { .. }
    ));
}

#[test]
fn a_refused_query_moves_the_breaker_neither_way() {
    let mut f = Federation::new(CFG);
    let bad = ParseStatus::ParserDegraded;
    for i in 0..2 {
        run(&mut f, &[&A], i, &[status(&A, i, bad)]);
    }
    for i in 2..9 {
        let m = run(&mut f, &[&A], i, &[status(&A, i, ParseStatus::Refused)]);
        assert!(m.coverage.could_not_look());
    }
    // Not counted, and the failures before are not forgotten.
    assert_eq!(
        f.breaker_state("alpha"),
        BreakerState::Closed { failures: 2 }
    );
    run(&mut f, &[&A], 9, &[status(&A, 9, bad)]);
    assert!(matches!(
        f.breaker_state("alpha"),
        BreakerState::Open { .. }
    ));
    // A refused probe leaves the next call to be the probe.
    let later = 20_000;
    run(
        &mut f,
        &[&A],
        later,
        &[status(&A, later, ParseStatus::Refused)],
    );
    let next = f.plan(&[&A], "linux", later + 1).unwrap();
    assert_eq!(next.calls.len(), 1);
}

// ---------------------------------------------------------------- cleaning

#[test]
fn canonical_key_table() {
    let h = onion(1);
    let k = |s: &str| canonical_key(&OnionUrl::parse(s).unwrap());
    let base = k(&format!("http://{h}/page"));
    for same in [
        format!("http://{h}/page/"),
        format!("https://{h}/page"),
        format!("HTTP://{}/page", h.to_uppercase()),
        format!("http://{h}:80/page#frag"),
        format!("http://{h}/page/#frag"),
    ] {
        assert_eq!(k(&same), base, "{same}");
    }
    assert_eq!(k(&format!("http://{h}")), k(&format!("http://{h}/")));
    assert_eq!(
        k(&format!("http://{h}/a%2fb")),
        k(&format!("http://{h}/a%2Fb"))
    );
    for other in [
        format!("http://{h}/Page"),
        format!("http://{h}/page?x=1"),
        format!("http://{h}:8080/page"),
        format!("http://{}/page", onion(2)),
    ] {
        assert_ne!(k(&other), base, "{other}");
    }
}

#[test]
fn repeats_inside_one_engine_are_dropped_and_ranks_renumbered() {
    let mut f = Federation::new(CFG);
    let list = vec![
        hit(&A, 1, "/x", "one", "", 1),
        hit(&A, 1, "/x/", "one again", "", 2),
        hit(&A, 2, "/", "two", "", 3),
    ];
    let m = run(&mut f, &[&A], 0, &[ok(&A, 1, list)]);
    assert_eq!(m.results.len(), 2);
    assert_eq!(m.results[0].title.as_str(), "one");
    let a = &m.coverage.engines[0];
    assert_eq!((a.hits, a.dropped), (2, 1));
    // The second URL moved up to rank 2 for fusion.
    assert_eq!(m.results[1].score, RRF_SCALE / (RRF_K + 2));
}

#[test]
fn the_same_page_from_two_engines_is_one_result_with_a_fused_score() {
    let mut f = Federation::new(CFG);
    let m = run(
        &mut f,
        &[&A, &B],
        0,
        &[
            ok(&A, 1, hits(&A, &[1, 2, 3])),
            ok(&B, 1, hits(&B, &[2, 4])),
        ],
    );
    assert_eq!(m.results.len(), 4);
    // Seed 2 is rank 2 in alpha and rank 1 in bravo.
    let first = &m.results[0];
    assert_eq!(first.link.fetch_url().to_string(), url(2, "/"));
    assert_eq!(first.engines, ["alpha", "bravo"]);
    assert_eq!(
        first.score,
        RRF_SCALE / (RRF_K + 2) + RRF_SCALE / (RRF_K + 1)
    );
}

// ---------------------------------------------------------------- order

#[test]
fn ties_break_on_engine_count_then_best_rank_then_url_and_ignore_reply_order() {
    // Rank 1 in alpha and rank 1 in bravo: equal scores. Different URLs, so the key decides.
    let a = vec![hit(&A, 1, "/", "x", "", 1)];
    let b = vec![hit(&B, 2, "/", "y", "", 1)];
    let mut want = vec![url(1, "/"), url(2, "/")];
    want.sort_by_key(|u| canonical_key(&OnionUrl::parse(u).unwrap()));

    let mut f = Federation::new(CFG);
    let m1 = run(
        &mut f,
        &[&A, &B],
        0,
        &[ok(&A, 1, a.clone()), ok(&B, 1, b.clone())],
    );
    let mut f = Federation::new(CFG);
    let m2 = run(&mut f, &[&B, &A], 0, &[ok(&B, 1, b), ok(&A, 1, a)]);
    assert_eq!(urls(&m1), want);
    assert_eq!(urls(&m2), want);

    // Two engines at ranks 3 and 4 (sum) beat one engine at rank 1.
    let mut f = Federation::new(CFG);
    let m = run(
        &mut f,
        &[&A, &B],
        0,
        &[
            ok(&A, 1, hits(&A, &[10, 11, 5, 12])),
            ok(&B, 1, hits(&B, &[20, 21, 22, 5])),
        ],
    );
    assert_eq!(m.results[0].link.fetch_url().to_string(), url(5, "/"));
}

#[test]
fn fusion_uses_integer_scores() {
    assert_eq!(RRF_K, 60);
    let mut f = Federation::new(CFG);
    let m = run(&mut f, &[&A], 0, &[ok(&A, 1, hits(&A, &[1, 2, 3]))]);
    let scores: Vec<u64> = m.results.iter().map(|r| r.score).collect();
    assert_eq!(scores, [RRF_SCALE / 61, RRF_SCALE / 62, RRF_SCALE / 63]);
}

// ---------------------------------------------------------------- mirrors and caps

const TITLE: &str = "Synthetic Archive Mirror";
const SNIPPET: &str = "A synthetic page about mirrored software archives.";

#[test]
fn mirrors_are_grouped_and_listed_not_merged_away() {
    let mut f = Federation::new(CFG);
    let m = run(
        &mut f,
        &[&A, &B],
        0,
        &[
            ok(
                &A,
                1,
                vec![
                    hit(&A, 1, "/", TITLE, SNIPPET, 1),
                    hit(&A, 2, "/", "  synthetic ARCHIVE mirror ", SNIPPET, 2),
                    hit(
                        &A,
                        3,
                        "/",
                        "Another site",
                        "Unrelated text for this one entry.",
                        3,
                    ),
                ],
            ),
            ok(&B, 1, vec![hit(&B, 4, "/", TITLE, SNIPPET, 1)]),
        ],
    );
    assert_eq!(m.results.len(), 2);
    let top = &m.results[0];
    assert_eq!(top.mirrors.len(), 2, "{:?}", m.results);
    let mut listed: Vec<String> = top
        .mirrors
        .iter()
        .map(|l| l.fetch_url().to_string())
        .collect();
    listed.push(top.link.fetch_url().to_string());
    listed.sort();
    let mut want = vec![url(1, "/"), url(2, "/"), url(4, "/")];
    want.sort();
    assert_eq!(listed, want);
    assert_eq!(top.engines, ["alpha", "bravo"]);
    assert!(m.results[1].mirrors.is_empty());
    // The group takes the best score, not a sum.
    assert_eq!(top.score, RRF_SCALE / (RRF_K + 1));
}

#[test]
fn same_host_short_text_or_different_text_is_not_a_mirror() {
    assert!(TITLE.len() + SNIPPET.len() >= MIN_FINGERPRINT_CHARS);
    let mut f = Federation::new(CFG);
    let m = run(
        &mut f,
        &[&A],
        0,
        &[ok(
            &A,
            1,
            vec![
                // Same host, same text, different pages.
                hit(&A, 1, "/a", TITLE, SNIPPET, 1),
                hit(&A, 1, "/b", TITLE, SNIPPET, 2),
                // Short text on different hosts.
                hit(&A, 2, "/", "Index of /", "", 3),
                hit(&A, 3, "/", "Index of /", "", 4),
                // Same title, different snippet.
                hit(
                    &A,
                    4,
                    "/",
                    TITLE,
                    "Something else entirely, long enough.",
                    5,
                ),
            ],
        )],
    );
    assert_eq!(m.results.len(), 5);
    assert!(m.results.iter().all(|r| r.mirrors.is_empty()));
}

#[test]
fn per_host_cap_and_result_limit() {
    let list: Vec<Hit> = (0..5)
        .map(|i| hit(&A, 1, &format!("/p{i}"), &format!("page {i}"), "", i + 1))
        .chain([hit(&A, 2, "/", "other host", "", 6)])
        .collect();
    let mut f = Federation::new(CFG);
    let m = run(&mut f, &[&A], 0, &[ok(&A, 1, list.clone())]);
    assert_eq!(
        m.results.len(),
        4,
        "three from the first host, one from the second"
    );
    assert_eq!(m.capped, 2);

    let mut f = Federation::new(Config {
        max_results: 2,
        per_host_cap: 10,
        ..CFG
    });
    let m = run(&mut f, &[&A], 0, &[ok(&A, 1, list)]);
    assert_eq!(m.results.len(), 2);
    assert_eq!(m.capped, 4);
}

// ---------------------------------------------------------------- with the real adapter

#[test]
fn vormweb_fixture_goes_through_plan_and_finish() {
    let page = include_bytes!("../../../tests/fixtures/engines/vormweb/results.html");
    let mut f = Federation::new(CFG);
    let plan = f.plan(&[&VORMWEB], "open source", 0).unwrap();
    assert_eq!(plan.calls.len(), 1);
    assert!(
        plan.calls[0]
            .request
            .to_string()
            .ends_with("/en/search?q=open%20source")
    );
    let parsed = (plan.calls[0].engine.parse)(plan.calls[0].engine, page);
    let m = f.finish(
        plan,
        &[Reply {
            engine: "vormweb",
            at: 800,
            result: Ok(parsed),
        }],
    );
    assert_eq!(m.results.len(), 4);
    assert_eq!(outcome(&m, "vormweb"), Outcome::Ok);
    assert_eq!(m.coverage.engines[0].elapsed_ms, Some(800));

    // A changed layout is a coverage failure, not an empty answer.
    let plan = f.plan(&[&VORMWEB], "open source", 0).unwrap();
    let parsed = (VORMWEB.parse)(&VORMWEB, b"<html><body>new design</body></html>");
    let m = f.finish(
        plan,
        &[Reply {
            engine: "vormweb",
            at: 1,
            result: Ok(parsed),
        }],
    );
    assert_eq!(outcome(&m, "vormweb"), Outcome::ParserDegraded);
    assert!(m.coverage.could_not_look());
}

// ---------------------------------------------------------------- caps keep distinct hosts

#[test]
fn a_capped_primary_hands_over_to_a_mirror_on_another_host() {
    let cfg = Config {
        per_host_cap: 1,
        ..CFG
    };
    let list = vec![
        // Host 1 is at its cap after this one.
        hit(&A, 1, "/a", "unrelated", "", 1),
        // Same text on host 1 and host 2. The host 1 copy scores higher, so it is the primary.
        hit(&A, 1, "/b", TITLE, SNIPPET, 2),
        hit(&A, 2, "/b", TITLE, SNIPPET, 3),
    ];
    let mut f = Federation::new(cfg);
    let m = run(&mut f, &[&A], 0, &[ok(&A, 1, list)]);
    assert_eq!(
        m.results.len(),
        2,
        "host 2 must not vanish: {:?}",
        m.results
    );
    let second = &m.results[1];
    assert_eq!(second.link.host().host(), onion(2));
    assert_eq!(
        second
            .mirrors
            .iter()
            .map(|l| l.host().host().to_owned())
            .collect::<Vec<_>>(),
        [onion(1)],
        "the capped copy is listed as a mirror"
    );
    assert_eq!(second.engines, ["alpha"]);
    assert_eq!(m.capped, 0, "nothing was left out");

    // When every host of the group is at the cap, the group is dropped and counted.
    let list = vec![
        hit(&A, 1, "/a", "one", "", 1),
        hit(&A, 2, "/a", "two", "", 2),
        hit(&A, 1, "/b", TITLE, SNIPPET, 3),
        hit(&A, 2, "/b", TITLE, SNIPPET, 4),
    ];
    let mut f = Federation::new(cfg);
    let m = run(&mut f, &[&A], 0, &[ok(&A, 1, list)]);
    assert_eq!(m.results.len(), 2);
    assert_eq!(m.capped, 1);
}

// ---------------------------------------------------------------- what counts as a mirror

fn merged_with(hits: Vec<Hit>) -> Merged {
    let mut f = Federation::new(CFG);
    run(&mut f, &[&A], 0, &[ok(&A, 1, hits)])
}

#[test]
fn a_generic_title_alone_never_collapses_hosts() {
    let long_title = "Index of /pub/software/releases";
    assert!(long_title.len() >= MIN_FINGERPRINT_CHARS);
    for snippet in ["", "No description", "no description.", "  No Description "] {
        let m = merged_with(vec![
            hit(&A, 1, "/", long_title, snippet, 1),
            hit(&A, 2, "/", long_title, snippet, 2),
        ]);
        assert_eq!(m.results.len(), 2, "{snippet:?}");
        assert!(
            m.results.iter().all(|r| r.mirrors.is_empty()),
            "{snippet:?}"
        );
    }
}

#[test]
fn the_fingerprint_minimum_is_exactly_the_constant() {
    assert_eq!(MIN_FINGERPRINT_CHARS, 24);
    let text = |t: usize, s: usize| ("t".repeat(t), "s".repeat(s));
    // title + snippet = 24: collapses. 23: does not. Characters, not bytes.
    for (t, s, collapses) in [
        (12, 12, true),
        (11, 12, false),
        (1, 23, true),
        (1, 22, false),
        (23, 1, true),
    ] {
        let (title, snippet) = text(t, s);
        let m = merged_with(vec![
            hit(&A, 1, "/", &title, &snippet, 1),
            hit(&A, 2, "/", &title, &snippet, 2),
        ]);
        assert_eq!(m.results.len(), if collapses { 1 } else { 2 }, "{t}+{s}");
    }
    let (title, snippet) = ("\u{e9}".repeat(12), "\u{e9}".repeat(12));
    let m = merged_with(vec![
        hit(&A, 1, "/", &title, &snippet, 1),
        hit(&A, 2, "/", &title, &snippet, 2),
    ]);
    assert_eq!(m.results.len(), 1, "24 characters, 48 bytes");
}

// ---------------------------------------------------------------- Debug

#[test]
fn debug_output_holds_no_query_host_url_path_or_text() {
    let mut f = Federation::new(CFG);
    let plan = f.plan(&[&A, &B], "secretword linux", 0).unwrap();
    let list = vec![hit(
        &A,
        1,
        "/secretpath?k=secretquery",
        "secrettitle",
        "secretsnippet",
        1,
    )];
    let replies = vec![ok(&A, 5, list), fail(&B, 6, Failure::Error)];
    let m = f.finish(plan.clone(), &replies);
    let label = onion(1);
    let label = label.trim_end_matches(".onion");
    let mut shown = vec![
        format!("{plan:?}"),
        format!("{:?}", plan.calls[0]),
        format!("{replies:?}"),
        format!("{m:?}"),
        format!("{f:?}"),
        format!("{:?}", m.results[0].link),
    ];
    shown.push(format!("{A:?}"));
    for text in shown {
        for secret in [
            "secretword",
            "secretpath",
            "secretquery",
            "secrettitle",
            "secretsnippet",
            "q=linux",
            label,
            A.onion_host.trim_end_matches(".onion"),
            B.onion_host.trim_end_matches(".onion"),
        ] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        assert!(!text.contains(".onion"), "{text}");
    }
    assert!(format!("{plan:?}").contains("alpha"));
}

#[test]
fn a_probe_that_was_never_sent_does_not_shut_the_engine_out() {
    let mut f = Federation::new(CFG);
    for i in 0..3 {
        run(
            &mut f,
            &[&A],
            i * 10,
            &[fail(&A, i * 10 + 1, Failure::Timeout)],
        );
    }
    assert!(matches!(
        f.breaker_state("alpha"),
        BreakerState::Open { .. }
    ));

    // The wait is over, so the plan admits a probe. The caller then cannot send it.
    let mut plan = f.plan(&[&A], "linux", 20_000).unwrap();
    assert_eq!(plan.calls.len(), 1);
    assert_eq!(
        f.breaker_state("alpha"),
        BreakerState::HalfOpen { probe_at: 20_000 }
    );
    let call = plan.calls.remove(0);
    f.release(&call, 20_001);

    // Released: not half open, and the very next call is the probe. No 10 s wait.
    assert!(
        !matches!(f.breaker_state("alpha"), BreakerState::HalfOpen { .. }),
        "{:?}",
        f.breaker_state("alpha")
    );
    let next = f.plan(&[&A], "linux", 20_002).unwrap();
    assert_eq!(next.calls.len(), 1, "the engine is asked again at once");
    // A release of an old ticket changes nothing: this one is already answered.
    let m = f.finish(next, &[ok(&A, 20_010, hits(&A, &[1]))]);
    assert_eq!(outcome(&m, "alpha"), Outcome::Ok);
    f.release(&call, 20_020);
    assert_eq!(
        f.breaker_state("alpha"),
        BreakerState::Closed { failures: 0 }
    );
}

#[test]
fn releasing_a_closed_breaker_counts_nothing() {
    let mut b = Breaker::new(cfg());
    let t = b.admit(0).unwrap();
    for at in 1..10 {
        b.release(t, at);
    }
    assert_eq!(b.state(), BreakerState::Closed { failures: 0 });
}
