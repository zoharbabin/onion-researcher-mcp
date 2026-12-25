#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! A monitor run has a coverage report with the same rules as a hunt (control AUD-06, plan 11.3
//! and 12). The report the run returns (`monitor::run`) and the view of the stored run
//! (`monitor_view::findings`) are compared on random runs, and both are compared with a plain
//! oracle that is written from the rule and shares no code with either.
//!
//! Every address and value is made up. No network.

mod common;

use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::audit::{AuditKey, Digest};
use onion_researcher_core::coverage::{FailReason, HuntOutcome};
use onion_researcher_core::diff::RawItem;
use onion_researcher_core::engagement::{Engagement, HuntMode, Intent, SubjectKey};
use onion_researcher_core::grading::Id;
use onion_researcher_core::monitor::{Fetch, Monitor, Observation, State, run, source_hash};
use onion_researcher_core::monitor_view::{DEFAULT_RUNS, Query, Since, findings};
use onion_researcher_core::runlog::{Record, RunStart, updates};
use onion_researcher_core::state::{EngagementKeys, RootKey, Salt};
use onion_researcher_core::status::Status;

const NOW: u64 = 1_798_761_600 + 86_400;

fn id(s: &str) -> Id {
    Id::new(s).unwrap()
}

fn keys() -> EngagementKeys {
    EngagementKeys::derive(
        &RootKey::from_bytes([5; 32]),
        &Salt::from_bytes([6; 32]),
        &id("eng-1"),
    )
    .unwrap()
}

fn engagement() -> Engagement {
    Engagement::parse(
        br#"id = "eng-1"
owner = "ops@example.com"
approver = "lead@example.com"
purpose = "own_org_threat_intel"
basis = "Policy SEC-1, ticket EX-1"
starts = 2027-01-01T00:00:00Z
expires = 2027-04-01T00:00:00Z
modes = ["leak_site_watch"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
"#,
        &SubjectKey::stable([7; 32]),
    )
    .unwrap()
}

fn addr(n: u32) -> OnionAddress {
    OnionAddress::parse(&common::onion(n)).unwrap()
}

fn monitor(sources: &[u32]) -> Monitor {
    Monitor::new(
        id("mon-1"),
        id("eng-1"),
        HuntMode::LeakSiteWatch,
        Intent::LeakListing,
        id("org-main"),
        sources.iter().map(|n| addr(*n)).collect(),
    )
    .unwrap()
}

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// What one source gave, in the words of the rule and not of the code under test.
#[derive(Clone, Copy, Debug)]
enum Gave {
    /// Read, with this many parser warnings.
    Read(u32),
    /// Not read, for this reason.
    Failed(FailReason),
}

fn observe(n: u32, gave: Gave, round: u64) -> Observation {
    let fetch = match gave {
        Gave::Read(w) => Fetch::Page {
            content: Digest::sha256(format!("page {n} {round}").as_bytes()),
            // A fresh item every round, so the run has an event unless a test wants none.
            items: vec![RawItem {
                key: format!("key {round}").into_bytes(),
                fields: vec![(id("c1"), format!("value {round}").into_bytes())],
            }],
            parser_warnings: w,
            intentionally_empty: false,
        },
        Gave::Failed(r) => Fetch::Failed(r),
    };
    Observation {
        source: addr(n),
        fetch,
    }
}

/// A read page with the same items as the last run: no event.
fn quiet(n: u32, gave: Gave) -> Observation {
    let mut o = observe(n, gave, 0);
    if let Fetch::Page { content, .. } = &mut o.fetch {
        *content = Digest::sha256(format!("page {n} 0").as_bytes());
    }
    o
}

fn reason(r: u64) -> FailReason {
    match r {
        0 => FailReason::Status(Status::Timeout),
        1 => FailReason::Status(Status::ServiceUnreachable),
        2 => FailReason::ParserDegraded,
        3 => FailReason::BreakerOpen,
        _ => FailReason::Budget,
    }
}

/// The rule of plan 11.3, written out: "nothing found" needs every listed source read with no
/// parser warning. A run that read none could not look. Anything else that read some is partly
/// read. An event is a result, whatever else holds.
fn oracle(gave: &[Gave], events: usize) -> (HuntOutcome, bool) {
    let read = gave.iter().filter(|g| matches!(g, Gave::Read(_))).count();
    let warnings: u32 = gave
        .iter()
        .map(|g| if let Gave::Read(w) = g { *w } else { 0 })
        .sum();
    let whole = !gave.is_empty() && read == gave.len() && warnings == 0;
    let outcome = if events > 0 {
        HuntOutcome::Results
    } else if read == 0 {
        HuntOutcome::CouldNotLook
    } else if whole {
        HuntOutcome::NothingFound
    } else {
        HuntOutcome::PartlyRead
    };
    (outcome, whole)
}

fn query() -> Query<'static> {
    Query {
        monitor: None,
        since: Since::Beginning,
        max_runs: DEFAULT_RUNS,
        max_events: 500,
        events_offset: 0,
    }
}

#[test]
fn the_report_of_a_run_the_stored_view_and_the_rule_never_disagree() {
    let k = keys();
    let mut rng = Rng(0x0ddb_a11c_0ffe_e123);
    let mut seen = std::collections::HashSet::new();
    for round in 1..=600u64 {
        let n_sources = 1 + rng.below(4) as u32;
        let ids: Vec<u32> = (1..=n_sources).collect();
        let m = monitor(&ids);
        let quiet_run = rng.below(3) == 0;
        // The second run of a pair starts from the state of the first, so a quiet page is a
        // page with no change.
        let first_obs: Vec<Observation> = ids.iter().map(|n| quiet(*n, Gave::Read(0))).collect();
        let first = run(
            &engagement(),
            &m,
            &k,
            &AuditKey::from_bytes([1; 32]),
            &State::default(),
            &first_obs,
            NOW,
        )
        .unwrap();

        let gave: Vec<Gave> = ids
            .iter()
            .map(|_| match rng.below(6) {
                0 => Gave::Failed(reason(rng.below(5))),
                1 => Gave::Read(1 + rng.below(3) as u32),
                _ => Gave::Read(0),
            })
            .collect();
        let obs: Vec<Observation> = ids
            .iter()
            .zip(&gave)
            .map(|(n, g)| {
                if quiet_run {
                    quiet(*n, *g)
                } else {
                    observe(*n, *g, round)
                }
            })
            .collect();
        let at = NOW + 3600;
        let out = run(
            &engagement(),
            &m,
            &k,
            &AuditKey::from_bytes([1; 32]),
            &first.state,
            &obs,
            at,
        )
        .unwrap();
        let ups = updates(&first.state, &out, &m, &k, at);
        let mut records = vec![Record::RunStart(RunStart {
            monitor: id("mon-1"),
            at,
            skipped: 0,
            hosts: m.sources().iter().map(|a| source_hash(&k, a)).collect(),
        })];
        records.extend(ups.into_iter().map(Record::SourceUpdate));

        let found = findings(&records, &query());
        assert_eq!(found.runs.len(), 1);
        assert_eq!(found.unattributed, 0);
        let v = &found.runs[0];
        let c = &out.coverage;

        // The run and its stored view count the same sources.
        assert_eq!(v.tried, c.tried(), "round {round} {gave:?}");
        assert_eq!(v.answered, c.answered(), "round {round} {gave:?}");
        assert_eq!(v.failed, c.failed(), "round {round} {gave:?}");
        assert_eq!(v.not_recorded, 0);
        assert_eq!(
            v.parser_warnings as usize,
            c.parser_warnings(),
            "round {round}"
        );
        assert_eq!(v.complete, c.is_whole(), "round {round} {gave:?}");

        // The run's outcome is the hunt rule, and the view says the same.
        let events = out.events.len();
        let (want, whole) = oracle(&gave, events);
        // A failed source may still make an event (a source that goes down), so the oracle's
        // event count is the run's own, and the rest of the rule is checked against it.
        assert_eq!(
            c.outcome(events),
            want,
            "round {round} {gave:?} events {events}"
        );
        assert_eq!(v.outcome, want, "round {round} {gave:?} events {events}");
        assert_eq!(v.complete, whole, "round {round} {gave:?}");
        assert_eq!(v.events_total, events);

        // Never `nothing_found` while a source was not read or was read with a warning.
        if v.outcome == HuntOutcome::NothingFound {
            assert!(gave.iter().all(|g| matches!(g, Gave::Read(0))), "{gave:?}");
        }
        seen.insert((want.code(), gave.iter().all(|g| matches!(g, Gave::Read(0)))));
    }
    // The random runs reached every outcome, and nothing_found only with every source read.
    for outcome in HuntOutcome::ALL {
        assert!(
            seen.iter().any(|(o, _)| *o == outcome.code()),
            "{} was never produced",
            outcome.code()
        );
    }
    assert!(seen.contains(&("nothing_found", true)));
    assert!(!seen.contains(&("nothing_found", false)));
}

#[test]
fn a_run_that_stopped_before_its_last_source_is_never_nothing_found_or_complete() {
    let k = keys();
    let m = monitor(&[1, 2, 3]);
    let obs: Vec<Observation> = [1, 2, 3].iter().map(|n| quiet(*n, Gave::Read(0))).collect();
    let first = run(
        &engagement(),
        &m,
        &k,
        &AuditKey::from_bytes([1; 32]),
        &State::default(),
        &obs,
        NOW,
    )
    .unwrap();
    let second = run(
        &engagement(),
        &m,
        &k,
        &AuditKey::from_bytes([1; 32]),
        &first.state,
        &obs,
        NOW + 3600,
    )
    .unwrap();
    let ups = updates(&first.state, &second, &m, &k, NOW + 3600);
    assert_eq!(ups.len(), 3);
    // Every source read and nothing changed: the one state in which nothing_found is allowed.
    let mk = |kept: usize| {
        let mut r = vec![Record::RunStart(RunStart {
            monitor: id("mon-1"),
            at: NOW + 3600,
            skipped: 0,
            hosts: m.sources().iter().map(|a| source_hash(&k, a)).collect(),
        })];
        r.extend(ups.iter().take(kept).cloned().map(Record::SourceUpdate));
        r
    };
    let whole = &findings(&mk(3), &query()).runs[0];
    assert_eq!(whole.outcome, HuntOutcome::NothingFound);
    assert!(whole.complete);
    // Known-false: the same run with fewer stored sources.
    for kept in [2, 1] {
        let v = &findings(&mk(kept), &query()).runs[0];
        assert_eq!(v.not_recorded, 3 - kept);
        assert!(!v.complete);
        assert_eq!(v.outcome, HuntOutcome::PartlyRead, "{kept} stored");
    }
    let none = &findings(&mk(0), &query()).runs[0];
    assert_eq!(none.outcome, HuntOutcome::CouldNotLook);
    assert!(!none.complete);
}
