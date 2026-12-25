#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The scheduler: jitter, gaps, daily budget, no catch-up and scope (plan 12, task P5-5).
//!
//! Every address and name here is made up. No network and no real clock: time is a number.

mod common;

use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::engagement::{Engagement, HuntMode, Intent, Refusal, SubjectKey};
use onion_researcher_core::grading::Id;
use onion_researcher_core::monitor::{Monitor, RunError};
use onion_researcher_core::schedule::{
    Action, DailyBudget, Entry, MAX_DAILY_BUDGET, MAX_INTERVAL_SECS, MAX_JITTER_PERCENT,
    MIN_HOST_GAP_SECS, MIN_INTERVAL_SECS, MIN_JITTER_PERCENT, MIN_RUN_GAP_SECS, Plan, RunRecord,
    Schedule, ScheduleError, WINDOW_SECS, Wait, due, next_run_at,
};
use onion_researcher_core::state::{EngagementKeys, RootKey, Salt};

const STARTS: u64 = 1_798_761_600; // 2027-01-01T00:00:00Z
const NOW: u64 = STARTS + 86_400;

fn toml(expires: &str) -> String {
    format!(
        r#"id = "eng-1"
owner = "ops@example.com"
approver = "lead@example.com"
purpose = "own_org_threat_intel"
basis = "Policy SEC-1, ticket EX-1"
starts = 2027-01-01T00:00:00Z
expires = {expires}
modes = ["leak_site_watch", "person_exposure"]

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp"]
domains = ["example.com"]

[[subject]]
id = "person-1"
kind = "person"
names = ["Jane Example"]
emails = ["jane.example@example.com"]
person_basis = "consent"
"#
    )
}

fn engagement() -> Engagement {
    Engagement::parse(
        toml("2099-01-01T00:00:00Z").as_bytes(),
        &SubjectKey::stable([7; 32]),
    )
    .unwrap()
}

fn id(s: &str) -> Id {
    Id::new(s).unwrap()
}

fn keys_for(engagement: &str, seed: u8) -> EngagementKeys {
    let bytes = |s: u8| {
        let mut b = [0u8; 32];
        for (i, x) in b.iter_mut().enumerate() {
            *x = u8::try_from(i).unwrap().wrapping_mul(7).wrapping_add(s);
        }
        b
    };
    EngagementKeys::derive(
        &RootKey::from_bytes(bytes(seed)),
        &Salt::from_bytes(bytes(seed.wrapping_add(1))),
        &id(engagement),
    )
    .unwrap()
}

fn keys() -> EngagementKeys {
    keys_for("eng-1", 1)
}

fn src(n: u32) -> OnionAddress {
    OnionAddress::parse(&common::onion(n)).unwrap()
}

fn mon(name: &str, sources: &[u32]) -> Monitor {
    Monitor::new(
        id(name),
        id("eng-1"),
        HuntMode::LeakSiteWatch,
        Intent::LeakListing,
        id("org-main"),
        sources.iter().map(|n| src(*n)).collect(),
    )
    .unwrap()
}

/// One hour, 20 percent jitter, 10 minute run gap, 2 minute host gap.
fn sched() -> Schedule {
    Schedule::new(3600, 20, 600, 120).unwrap()
}

fn budget(n: u32) -> DailyBudget {
    DailyBudget::new(n).unwrap()
}

fn plan_for<'a>(plans: &'a [Plan], name: &str) -> &'a Action {
    &plans
        .iter()
        .find(|p| p.monitor.as_str() == name)
        .unwrap()
        .action
}

fn one(
    now: u64,
    m: &Monitor,
    s: Schedule,
    hist: &[RunRecord],
    seed: u64,
    b: DailyBudget,
) -> Action {
    let e = engagement();
    let entries = [Entry {
        monitor: m,
        schedule: s,
    }];
    let plans = due(now, &e, &keys(), &entries, b, hist, seed);
    assert_eq!(plans.len(), 1);
    plans[0].action
}

// ---------------------------------------------------------------- limits

#[test]
fn schedule_and_budget_refuse_every_value_outside_the_limits() {
    // (name, interval, jitter, run gap, host gap, want)
    #[rustfmt::skip]
    let cases = [
        ("good", 3600, 20, 600, 120, Ok(())),
        ("interval at the floor", MIN_INTERVAL_SECS, 20, MIN_RUN_GAP_SECS, 60, Ok(())),
        ("interval at the ceiling", MAX_INTERVAL_SECS, 20, 600, 120, Ok(())),
        ("interval under the floor", MIN_INTERVAL_SECS - 1, 20, 300, 120, Err(ScheduleError::Interval)),
        ("interval over the ceiling", MAX_INTERVAL_SECS + 1, 20, 600, 120, Err(ScheduleError::Interval)),
        ("no jitter is a fingerprint", 3600, 0, 600, 120, Err(ScheduleError::Jitter)),
        ("jitter under the floor", 3600, MIN_JITTER_PERCENT - 1, 600, 120, Err(ScheduleError::Jitter)),
        ("jitter at the floor", 3600, MIN_JITTER_PERCENT, 600, 120, Ok(())),
        ("jitter at the ceiling", 3600, MAX_JITTER_PERCENT, 600, 120, Ok(())),
        ("jitter over the ceiling", 3600, MAX_JITTER_PERCENT + 1, 600, 120, Err(ScheduleError::Jitter)),
        ("run gap under the floor", 3600, 20, MIN_RUN_GAP_SECS - 1, 120, Err(ScheduleError::RunGap)),
        ("run gap equal to the interval", 3600, 20, 3600, 120, Ok(())),
        ("run gap over the interval", 3600, 20, 3601, 120, Err(ScheduleError::RunGap)),
        ("host gap under the floor", 3600, 20, 600, MIN_HOST_GAP_SECS - 1, Err(ScheduleError::HostGap)),
        ("host gap at the floor", 3600, 20, 600, MIN_HOST_GAP_SECS, Ok(())),
    ];
    for (name, interval, jitter, run_gap, host_gap, want) in cases {
        let got = Schedule::new(interval, jitter, run_gap, host_gap).map(|_| ());
        assert_eq!(got, want, "{name}");
    }
    assert_eq!(DailyBudget::new(0).unwrap_err(), ScheduleError::Budget);
    assert_eq!(DailyBudget::new(1).unwrap().requests(), 1);
    assert_eq!(
        DailyBudget::new(MAX_DAILY_BUDGET).unwrap().requests(),
        MAX_DAILY_BUDGET
    );
    assert_eq!(
        DailyBudget::new(MAX_DAILY_BUDGET + 1).unwrap_err(),
        ScheduleError::Budget
    );
    let codes = [
        ScheduleError::Interval,
        ScheduleError::Jitter,
        ScheduleError::RunGap,
        ScheduleError::HostGap,
        ScheduleError::Budget,
    ]
    .map(ScheduleError::code);
    assert_eq!(
        codes,
        [
            "bad_interval",
            "bad_jitter",
            "bad_run_gap",
            "bad_host_gap",
            "bad_budget"
        ]
    );
}

#[test]
fn a_schedule_reports_what_it_was_given() {
    let s = Schedule::new(3600, 20, 600, 120).unwrap();
    assert_eq!(
        (s.interval_secs(), s.run_gap_secs(), s.host_gap_secs()),
        (3600, 600, 120)
    );
}

#[test]
fn jitter_is_the_percent_of_the_interval() {
    assert_eq!(sched().jitter_secs(), 720);
    assert_eq!(
        Schedule::new(MAX_INTERVAL_SECS, 50, 600, 60)
            .unwrap()
            .jitter_secs(),
        1_296_000
    );
}

// ---------------------------------------------------------------- timing

#[test]
fn a_monitor_that_never_ran_is_due_now_and_one_that_just_ran_waits() {
    let m = mon("mon-1", &[1]);
    assert_eq!(
        one(NOW, &m, sched(), &[], 7, budget(100)),
        Action::RunNow { skipped: 0 }
    );
    let hist = [RunRecord::new(&m, &keys(), NOW)];
    match one(NOW + 1, &m, sched(), &hist, 7, budget(100)) {
        Action::Wait { until, why } => {
            assert_eq!(why, Wait::Interval);
            assert!(until > NOW + 1);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_next_run_stays_inside_the_jitter_band_and_moves_with_the_seed() {
    let m = mon("mon-1", &[1]);
    let s = sched();
    let hist = [RunRecord::new(&m, &keys(), NOW)];
    let entry = Entry {
        monitor: &m,
        schedule: s,
    };
    let mut seen = std::collections::BTreeSet::new();
    for seed in 0..400u64 {
        let t = next_run_at(&entry, &keys(), &hist, seed);
        let lo = NOW + s.interval_secs() - s.jitter_secs();
        let hi = NOW + s.interval_secs() + s.jitter_secs();
        assert!((lo..=hi).contains(&t.at), "seed {seed}: {}", t.at);
        assert_eq!(t.why, Wait::Interval);
        seen.insert(t.at);
    }
    assert!(
        seen.len() > 100,
        "the seed must move the time: {}",
        seen.len()
    );
    assert!(seen.iter().any(|t| *t < NOW + 3600), "some shift is early");
    assert!(seen.iter().any(|t| *t > NOW + 3600), "some shift is late");
    // The same inputs give the same time, and another engagement key gives another one.
    let again = next_run_at(&entry, &keys(), &hist, 5);
    assert_eq!(again, next_run_at(&entry, &keys(), &hist, 5));
    let other_key = keys_for("eng-1", 9);
    let other = next_run_at(
        &entry,
        &other_key,
        &[RunRecord::new(&m, &other_key, NOW)],
        5,
    );
    assert_ne!(again.at, other.at);
}

#[test]
fn the_jitter_reaches_both_ends_of_its_band_and_a_tie_is_not_a_gap() {
    // Interval 900 s, jitter 10 percent: the next run is 810 to 990 s after the last. With 4000
    // seeds both ends are hit, so a band that is too narrow or too wide shows.
    let s = Schedule::new(900, 10, 900, 60).unwrap();
    assert_eq!(s.jitter_secs(), 90);
    let m = mon("mon-1", &[1]);
    let hist = [RunRecord::new(&m, &keys(), NOW)];
    let entry = Entry {
        monitor: &m,
        schedule: s,
    };
    let (mut lo, mut hi) = (u64::MAX, 0);
    let mut tie = None;
    for seed in 0..4000u64 {
        let t = next_run_at(&entry, &keys(), &hist, seed);
        // The run gap is 900 s, so the band is cut at its lower side.
        lo = lo.min(t.at);
        hi = hi.max(t.at);
        if t.at == NOW + 900 && t.why == Wait::Interval {
            tie = Some(t);
        }
        if t.why == Wait::RunGap {
            assert_eq!(t.at, NOW + 900, "seed {seed}");
        }
    }
    assert_eq!((lo, hi), (NOW + 900, NOW + 990));
    assert!(tie.is_some(), "a plan equal to the gap is the interval's");

    // The same with no run gap in the way: the whole band 810 to 990.
    let s = Schedule::new(900, 10, 300, 60).unwrap();
    let entry = Entry {
        monitor: &m,
        schedule: s,
    };
    let times: Vec<u64> = (0..4000u64)
        .map(|seed| next_run_at(&entry, &keys(), &hist, seed).at)
        .collect();
    assert_eq!(
        (times.iter().min().copied(), times.iter().max().copied()),
        (Some(NOW + 810), Some(NOW + 990))
    );
}

#[test]
fn a_host_gap_that_ends_when_the_interval_ends_is_the_intervals() {
    let m = mon("mon-1", &[1]);
    let other = mon("mon-2", &[1]);
    let s = sched();
    let entry = Entry {
        monitor: &m,
        schedule: s,
    };
    let own = [RunRecord::new(&m, &keys(), NOW)];
    let t = next_run_at(&entry, &keys(), &own, 4);
    assert_eq!(t.why, Wait::Interval);
    // Another monitor used the host so that its gap ends exactly at `t.at`.
    let mut both = own.to_vec();
    both.push(RunRecord::new(&other, &keys(), t.at - s.host_gap_secs()));
    assert_eq!(next_run_at(&entry, &keys(), &both, 4), t);
    // One second later it is the host gap that holds.
    both[1] = RunRecord::new(&other, &keys(), t.at - s.host_gap_secs() + 1);
    let later = next_run_at(&entry, &keys(), &both, 4);
    assert_eq!((later.at, later.why), (t.at + 1, Wait::HostGap));
}

#[test]
fn the_time_is_stable_between_calls_and_what_wait_says_is_what_next_run_at_says() {
    let m = mon("mon-1", &[1]);
    let s = sched();
    let hist = [RunRecord::new(&m, &keys(), NOW)];
    let entry = Entry {
        monitor: &m,
        schedule: s,
    };
    let t = next_run_at(&entry, &keys(), &hist, 3);
    for later in [NOW + 1, NOW + 100, t.at - 1] {
        assert_eq!(
            one(later, &m, s, &hist, 3, budget(100)),
            Action::Wait {
                until: t.at,
                why: t.why
            }
        );
    }
    assert_eq!(
        one(t.at, &m, s, &hist, 3, budget(100)),
        Action::RunNow { skipped: 0 }
    );
}

#[test]
fn the_run_gap_wins_over_an_early_jitter() {
    // Interval 900 s with 50 percent jitter can plan a run 450 s after the last one.
    // The run gap is 800 s, so no seed may plan a run earlier than that.
    let s = Schedule::new(900, 50, 800, 60).unwrap();
    let m = mon("mon-1", &[1]);
    let hist = [RunRecord::new(&m, &keys(), NOW)];
    let entry = Entry {
        monitor: &m,
        schedule: s,
    };
    let mut gap_won = 0;
    for seed in 0..300u64 {
        let t = next_run_at(&entry, &keys(), &hist, seed);
        assert!(t.at >= NOW + 800, "seed {seed}");
        if t.why == Wait::RunGap {
            gap_won += 1;
            assert_eq!(t.at, NOW + 800);
        }
    }
    assert!(gap_won > 10, "the gap must bind for some seeds: {gap_won}");
}

#[test]
fn two_monitors_on_one_host_do_not_run_together_and_the_order_is_fixed() {
    let a = mon("mon-a", &[1, 2]);
    let b = mon("mon-b", &[2, 3]);
    let c = mon("mon-c", &[4]);
    let s = sched();
    let e = engagement();
    let entries = [
        Entry {
            monitor: &b,
            schedule: s,
        },
        Entry {
            monitor: &c,
            schedule: s,
        },
        Entry {
            monitor: &a,
            schedule: s,
        },
    ];
    let plans = due(NOW, &e, &keys(), &entries, budget(100), &[], 1);
    let order: Vec<&str> = plans.iter().map(|p| p.monitor.as_str()).collect();
    assert_eq!(order, ["mon-a", "mon-b", "mon-c"]);
    assert_eq!(plans[0].action, Action::RunNow { skipped: 0 });
    assert_eq!(
        plans[1].action,
        Action::Wait {
            until: NOW + 120,
            why: Wait::HostGap
        }
    );
    assert_eq!(plans[2].action, Action::RunNow { skipped: 0 });
    // The input order does not change the answer.
    let reversed = [entries[2], entries[1], entries[0]];
    assert_eq!(plans, due(NOW, &e, &keys(), &reversed, budget(100), &[], 1));
    // A host that no run used stays free: mon-c's host is not touched by the other two.
    let hist = [RunRecord::new(&a, &keys(), NOW)];
    assert_eq!(
        one(NOW + 1, &c, s, &hist, 1, budget(100)),
        Action::RunNow { skipped: 0 }
    );
    assert_eq!(
        one(NOW + 60, &b, s, &hist, 1, budget(100)),
        Action::Wait {
            until: NOW + 120,
            why: Wait::HostGap
        }
    );
    assert_eq!(
        one(NOW + 120, &b, s, &hist, 1, budget(100)),
        Action::RunNow { skipped: 0 }
    );
}

// ---------------------------------------------------------------- budget

#[test]
fn the_budget_is_a_rolling_day_and_names_when_it_has_room() {
    let m = mon("mon-1", &[1, 2]);
    let s = Schedule::new(900, 10, 300, 60).unwrap();
    let mk = |at| RunRecord::new(&m, &keys(), at);
    // Budget 6, three runs of 2 requests inside the window: full.
    let t0 = NOW;
    let hist = [mk(t0), mk(t0 + 1_000), mk(t0 + 2_000)];
    let now = t0 + 5_000;
    assert_eq!(
        one(now, &m, s, &hist, 1, budget(6)),
        Action::OverBudget {
            retry_at: Some(t0 + WINDOW_SECS)
        }
    );
    // One more request of room: the run fits.
    assert!(matches!(
        one(now, &m, s, &hist, 1, budget(8)),
        Action::RunNow { .. }
    ));
    // At the retry time the oldest run has left the window and the run fits. One second earlier
    // it has not.
    let hist = [mk(t0), mk(t0 + 1_000), mk(t0 + 2_000)];
    assert!(matches!(
        one(t0 + WINDOW_SECS - 1, &m, s, &hist, 1, budget(6)),
        Action::OverBudget { .. }
    ));
    assert!(matches!(
        one(t0 + WINDOW_SECS, &m, s, &hist, 1, budget(6)),
        Action::RunNow { .. }
    ));
    // One request per run: the oldest run alone makes room for one more.
    let one_src = mon("mon-2", &[3]);
    let r1 = |at| RunRecord::new(&one_src, &keys(), at);
    let hist1 = [r1(t0), r1(t0 + 1_000)];
    assert_eq!(
        one(t0 + 5_000, &one_src, s, &hist1, 1, budget(2)),
        Action::OverBudget {
            retry_at: Some(t0 + WINDOW_SECS)
        }
    );
    // The budget of another size says another time: a budget of 4 needs two runs to leave.
    assert_eq!(
        one(now, &m, s, &hist, 1, budget(4)),
        Action::OverBudget {
            retry_at: Some(t0 + 1_000 + WINDOW_SECS)
        }
    );
}

#[test]
fn a_monitor_that_needs_more_than_the_whole_budget_can_never_run() {
    let m = mon("mon-1", &[1, 2, 3]);
    assert_eq!(
        one(NOW, &m, sched(), &[], 1, budget(2)),
        Action::OverBudget { retry_at: None }
    );
    assert_eq!(
        one(NOW, &m, sched(), &[], 1, budget(3)),
        Action::RunNow { skipped: 0 }
    );
}

#[test]
fn a_run_that_starts_in_this_call_counts_against_the_budget_of_the_next_monitor() {
    let a = mon("mon-a", &[1, 2]);
    let b = mon("mon-b", &[3, 4]);
    let s = sched();
    let entries = [
        Entry {
            monitor: &a,
            schedule: s,
        },
        Entry {
            monitor: &b,
            schedule: s,
        },
    ];
    let plans = due(NOW, &engagement(), &keys(), &entries, budget(3), &[], 1);
    assert_eq!(plans[0].action, Action::RunNow { skipped: 0 });
    assert_eq!(
        plans[1].action,
        Action::OverBudget {
            retry_at: Some(NOW + WINDOW_SECS)
        }
    );
}

// ---------------------------------------------------------------- downtime

#[test]
fn after_downtime_a_monitor_runs_once_and_the_missed_runs_are_counted_not_replayed() {
    let m = mon("mon-1", &[1]);
    let s = sched();
    let mut hist = vec![RunRecord::new(&m, &keys(), NOW)];
    // 40 intervals of downtime.
    let back = NOW + 40 * 3600;
    let a = one(back, &m, s, &hist, 11, budget(1000));
    let Action::RunNow { skipped } = a else {
        panic!("{a:?}")
    };
    assert!((37..=39).contains(&skipped), "skipped {skipped}");
    hist.push(RunRecord::new(&m, &keys(), back));
    // No second run, however often it is asked, until a gap and an interval have passed.
    for dt in [0, 1, 60, 600, 1800, 2879] {
        assert!(
            matches!(
                one(back + dt, &m, s, &hist, 11, budget(1000)),
                Action::Wait { .. }
            ),
            "dt {dt}"
        );
    }
    // The following run is a normal one: nothing is skipped.
    let t = next_run_at(
        &Entry {
            monitor: &m,
            schedule: s,
        },
        &keys(),
        &hist,
        11,
    );
    assert!(t.at >= back + 2880);
    assert_eq!(
        one(t.at, &m, s, &hist, 11, budget(1000)),
        Action::RunNow { skipped: 0 }
    );
}

#[test]
fn a_run_late_by_less_than_one_interval_skips_nothing() {
    let m = mon("mon-1", &[1]);
    let s = sched();
    let hist = [RunRecord::new(&m, &keys(), NOW)];
    let entry = Entry {
        monitor: &m,
        schedule: s,
    };
    let t = next_run_at(&entry, &keys(), &hist, 2).at;
    assert_eq!(
        one(t + 3599, &m, s, &hist, 2, budget(10)),
        Action::RunNow { skipped: 0 }
    );
    assert_eq!(
        one(t + 3600, &m, s, &hist, 2, budget(10)),
        Action::RunNow { skipped: 1 }
    );
    assert_eq!(
        one(t + 7200 + 5, &m, s, &hist, 2, budget(10)),
        Action::RunNow { skipped: 2 }
    );
}

// ---------------------------------------------------------------- scope

#[test]
fn a_monitor_outside_its_scope_is_refused_whatever_the_timing_says() {
    let s = sched();
    let m = mon("mon-1", &[1]);
    let b = budget(100);
    let e = engagement();
    let one_in = |e: &Engagement, now: u64, m: &Monitor, k: &EngagementKeys| {
        let entries = [Entry {
            monitor: m,
            schedule: s,
        }];
        due(now, e, k, &entries, b, &[], 1).remove(0).action
    };
    // Not started and expired.
    assert_eq!(
        one_in(&e, STARTS - 1, &m, &keys()),
        Action::Refused(RunError::Refused(Refusal::NotStarted))
    );
    let short = Engagement::parse(
        toml("2027-02-01T00:00:00Z").as_bytes(),
        &SubjectKey::stable([7; 32]),
    )
    .unwrap();
    assert_eq!(
        one_in(&short, NOW, &m, &keys()),
        Action::RunNow { skipped: 0 }
    );
    let expires = 1_801_440_000; // 2027-02-01T00:00:00Z
    assert_eq!(
        one_in(&short, expires - 1, &m, &keys()),
        Action::RunNow { skipped: 0 }
    );
    assert_eq!(
        one_in(&short, expires, &m, &keys()),
        Action::Refused(RunError::Refused(Refusal::Expired))
    );
    // A fixed limit: home address of a subject.
    let limit = Monitor::new(
        id("mon-x"),
        id("eng-1"),
        HuntMode::LeakSiteWatch,
        Intent::HomeAddress,
        id("org-main"),
        vec![src(1)],
    )
    .unwrap();
    assert!(matches!(
        one_in(&e, NOW, &limit, &keys()),
        Action::Refused(RunError::Refused(Refusal::FixedLimit(_)))
    ));
    // A mode the engagement does not list, and a subject it does not have.
    let no_mode = Monitor::new(
        id("mon-x"),
        id("eng-1"),
        HuntMode::VulnChatter,
        Intent::ExploitChatter,
        id("org-main"),
        vec![src(1)],
    )
    .unwrap();
    assert_eq!(
        one_in(&e, NOW, &no_mode, &keys()),
        Action::Refused(RunError::Refused(Refusal::ModeNotAllowed))
    );
    let no_subject = Monitor::new(
        id("mon-x"),
        id("eng-1"),
        HuntMode::LeakSiteWatch,
        Intent::LeakListing,
        id("nobody"),
        vec![src(1)],
    )
    .unwrap();
    assert_eq!(
        one_in(&e, NOW, &no_subject, &keys()),
        Action::Refused(RunError::Refused(Refusal::UnknownSubject))
    );
    // A monitor never runs `person_exposure`: nobody is there to ask, so it cannot start unattended.
    let person = Monitor::new(
        id("mon-p"),
        id("eng-1"),
        HuntMode::PersonExposure,
        Intent::PersonWithOrganization,
        id("person-1"),
        vec![src(1)],
    )
    .unwrap();
    assert_eq!(
        one_in(&e, NOW, &person, &keys()),
        Action::Refused(RunError::NeedsApproval)
    );
    // Another engagement, in the monitor and in the keys.
    let other = Monitor::new(
        id("mon-o"),
        id("eng-2"),
        HuntMode::LeakSiteWatch,
        Intent::LeakListing,
        id("org-main"),
        vec![src(1)],
    )
    .unwrap();
    assert_eq!(
        one_in(&e, NOW, &other, &keys()),
        Action::Refused(RunError::WrongEngagement)
    );
    assert_eq!(
        one_in(&e, NOW, &m, &keys_for("eng-2", 1)),
        Action::Refused(RunError::WrongEngagement)
    );
    // A refused monitor never counts as started for the others, and has a stable code.
    assert_eq!(
        Action::Refused(RunError::NeedsApproval).code(),
        "needs_approval"
    );
    assert_eq!(Action::RunNow { skipped: 0 }.code(), "run_now");
    assert_eq!(Action::OverBudget { retry_at: None }.code(), "over_budget");
    assert_eq!(
        Action::Wait {
            until: 0,
            why: Wait::HostGap
        }
        .code(),
        "wait"
    );
    assert_eq!(
        [Wait::Interval, Wait::RunGap, Wait::HostGap].map(Wait::code),
        ["interval", "run_gap", "host_gap"]
    );
}

#[test]
fn a_refused_monitor_does_not_hold_back_another_one_on_the_same_host() {
    let a = Monitor::new(
        id("mon-a"),
        id("eng-1"),
        HuntMode::LeakSiteWatch,
        Intent::HomeAddress,
        id("org-main"),
        vec![src(1)],
    )
    .unwrap();
    let b = mon("mon-b", &[1]);
    let s = sched();
    let entries = [
        Entry {
            monitor: &a,
            schedule: s,
        },
        Entry {
            monitor: &b,
            schedule: s,
        },
    ];
    let plans = due(NOW, &engagement(), &keys(), &entries, budget(10), &[], 1);
    assert!(matches!(plan_for(&plans, "mon-a"), Action::Refused(_)));
    assert_eq!(plan_for(&plans, "mon-b"), &Action::RunNow { skipped: 0 });
}

#[test]
fn history_holds_hashes_and_numbers_and_no_host_text() {
    let m = mon("mon-1", &[1, 2]);
    let r = RunRecord::new(&m, &keys(), NOW);
    let shown = format!("{r:?}");
    for n in [1, 2] {
        let host = common::onion(n);
        assert!(!shown.contains(&host[..12]), "{shown}");
    }
    assert_eq!(
        (r.requests(), r.at(), r.monitor().as_str()),
        (2, NOW, "mon-1")
    );
}

// ---------------------------------------------------------------- property

/// SplitMix64: a small seeded generator, so a failing run can be replayed from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi - lo + 1)
    }
}

struct Case {
    mon: Monitor,
    sched: Schedule,
    hosts: Vec<u32>,
}

#[derive(Default)]
struct Seen {
    run_now: usize,
    skipped: usize,
    over_budget: usize,
    host_gap: usize,
    run_gap: usize,
    interval: usize,
}

/// One long simulated run. The caller of `due` is a loop that applies every `RunNow`.
/// Returns what it saw so the test can tell that it was not an empty check.
fn simulate(seed: u64, seen: &mut Seen) {
    let mut rng = Rng(seed);
    let e = engagement();
    let k = keys();
    let n_mon = rng.range(2, 5);
    let cases: Vec<Case> = (0..n_mon)
        .map(|i| {
            let interval = [900, 3600, 6 * 3600, 86_400][rng.below(4) as usize];
            let jitter = [10u8, 25, 50][rng.below(3) as usize];
            let run_gap = rng.range(MIN_RUN_GAP_SECS, interval);
            let host_gap = [60, 600, 3600][rng.below(3) as usize];
            // A pool of 6 hosts, so monitors share hosts.
            let mut hosts: Vec<u32> = Vec::new();
            for _ in 0..rng.range(1, 4) {
                let h = u32::try_from(rng.below(6)).unwrap();
                if !hosts.contains(&h) {
                    hosts.push(h);
                }
            }
            Case {
                mon: mon(&format!("mon-{i}"), &hosts),
                sched: Schedule::new(interval, jitter, run_gap, host_gap).unwrap(),
                hosts,
            }
        })
        .collect();
    let cap = u32::try_from(rng.range(3, 40)).unwrap();
    let b = budget(cap);
    let entries: Vec<Entry<'_>> = cases
        .iter()
        .map(|c| Entry {
            monitor: &c.mon,
            schedule: c.sched,
        })
        .collect();
    let sched_of = |name: &str| cases.iter().find(|c| c.mon.id().as_str() == name).unwrap();

    let mut now = NOW;
    // `all` is everything that ran. The caller passes only what the module doc asks it to keep:
    // the last day and the latest run of each monitor.
    let mut all: Vec<RunRecord> = Vec::new();
    for _ in 0..500 {
        let r = rng.below(100);
        now += if r < 70 {
            rng.range(1, 2_400)
        } else if r < 95 {
            rng.range(2_400, 4 * 86_400 / 8)
        } else {
            // Downtime: from a day to 40 days.
            rng.range(86_400, 40 * 86_400)
        };
        let mut history: Vec<RunRecord> = all
            .iter()
            .filter(|r| {
                r.at() + WINDOW_SECS > now
                    || all
                        .iter()
                        .filter(|o| o.monitor() == r.monitor())
                        .all(|o| o.at() <= r.at())
            })
            .cloned()
            .collect();
        let plans = due(now, &e, &k, &entries, b, &history, seed);
        assert_eq!(plans.len(), entries.len(), "seed {seed}");
        for (i, p) in plans.iter().enumerate() {
            assert!(
                plans[..i].iter().all(|q| q.monitor != p.monitor),
                "seed {seed}: one answer per monitor"
            );
            match p.action {
                Action::RunNow { skipped } => {
                    seen.run_now += 1;
                    seen.skipped += usize::from(skipped > 0);
                    let c = sched_of(p.monitor.as_str());
                    let rec = RunRecord::new(&c.mon, &k, now);

                    // Spacing of one monitor: the interval less the jitter, and the run gap.
                    let min_space = (c.sched.interval_secs() - c.sched.jitter_secs())
                        .max(c.sched.run_gap_secs());
                    if let Some(prev) = all
                        .iter()
                        .filter(|h| h.monitor() == &p.monitor)
                        .map(RunRecord::at)
                        .max()
                    {
                        assert!(
                            now - prev >= min_space,
                            "seed {seed}: {} ran {} s after its last run, floor {min_space}",
                            p.monitor.as_str(),
                            now - prev
                        );
                    }
                    // Spacing on one host, across monitors: no run touches a host that a
                    // run of another monitor (or its own) used less than the host gap ago.
                    for other in &all {
                        let theirs = &sched_of(other.monitor().as_str()).hosts;
                        if c.hosts.iter().any(|h| theirs.contains(h)) {
                            assert!(
                                now - other.at() >= c.sched.host_gap_secs(),
                                "seed {seed}: host reused after {} s",
                                now - other.at()
                            );
                        }
                    }
                    history.push(rec.clone());
                    all.push(rec);

                    // The rolling budget, counted over every request, including this run.
                    let used: u64 = all
                        .iter()
                        .filter(|h| h.at() + WINDOW_SECS > now)
                        .map(RunRecord::requests)
                        .sum();
                    assert!(
                        used <= u64::from(cap),
                        "seed {seed}: {used} requests in a day, budget {cap}"
                    );
                }
                Action::OverBudget { .. } => seen.over_budget += 1,
                Action::Wait { why, .. } => match why {
                    Wait::HostGap => seen.host_gap += 1,
                    Wait::RunGap => seen.run_gap += 1,
                    Wait::Interval => seen.interval += 1,
                },
                Action::Refused(r) => panic!("seed {seed}: refused {r:?}"),
            }
        }
        // A second call at once, with the runs applied, starts nothing new: a burst after
        // downtime would show here.
        let again = due(now, &e, &k, &entries, b, &history, seed);
        assert!(
            again
                .iter()
                .all(|p| !matches!(p.action, Action::RunNow { .. })),
            "seed {seed}: a second call at the same time started a run"
        );
    }
}

#[test]
fn property_no_seed_breaks_a_gap_the_budget_or_the_downtime_rule() {
    let mut seen = Seen::default();
    for seed in 0..24u64 {
        simulate(seed, &mut seen);
    }
    // The run must have used every branch, or the invariants proved nothing.
    assert!(seen.run_now > 3_000, "run_now {}", seen.run_now);
    assert!(seen.skipped > 1_000, "skipped {}", seen.skipped);
    assert!(seen.over_budget > 1_000, "over_budget {}", seen.over_budget);
    assert!(seen.host_gap > 1_000, "host_gap {}", seen.host_gap);
    assert!(seen.run_gap > 100, "run_gap {}", seen.run_gap);
    assert!(seen.interval > 3_000, "interval {}", seen.interval);
}

#[test]
fn property_the_answer_depends_on_the_inputs_only() {
    // The same inputs give the same plans, and the order of the entries and of the history
    // changes nothing.
    let a = mon("mon-a", &[1, 2]);
    let b = mon("mon-b", &[2, 3]);
    let c = mon("mon-c", &[5]);
    let s = sched();
    let e = engagement();
    let k = keys();
    let mut rng = Rng(99);
    for round in 0..200u64 {
        let mut hist: Vec<RunRecord> = Vec::new();
        for m in [&a, &b, &c] {
            if rng.below(3) > 0 {
                hist.push(RunRecord::new(m, &k, NOW - rng.range(0, 10_000)));
            }
        }
        let now = NOW + rng.range(0, 20_000);
        let entries = [
            Entry {
                monitor: &a,
                schedule: s,
            },
            Entry {
                monitor: &b,
                schedule: s,
            },
            Entry {
                monitor: &c,
                schedule: s,
            },
        ];
        let first = due(now, &e, &k, &entries, budget(5), &hist, round);
        assert_eq!(first, due(now, &e, &k, &entries, budget(5), &hist, round));
        let swapped = [entries[2], entries[0], entries[1]];
        hist.reverse();
        assert_eq!(
            first,
            due(now, &e, &k, &swapped, budget(5), &hist, round),
            "round {round}"
        );
    }
}
