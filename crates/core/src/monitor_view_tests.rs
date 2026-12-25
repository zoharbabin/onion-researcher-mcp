use super::*;
use crate::diff::{Change, Item};

fn id(s: &str) -> Id {
    Id::new(s).unwrap()
}

fn host(n: u8) -> Hash {
    [n; 16]
}

fn start(monitor: &str, at: u64, hosts: &[u8]) -> Record {
    Record::RunStart(RunStart {
        monitor: id(monitor),
        at,
        skipped: 0,
        hosts: hosts.iter().map(|n| host(*n)).collect(),
    })
}

fn new_item(n: u8) -> Event {
    Event::Item {
        source: host(1),
        change: Change::New(Item {
            key: [n; 16],
            digest: [n.wrapping_add(1); 16],
            fields: vec![(id("c1"), [n.wrapping_add(2); 16])],
        }),
    }
}

/// An update for source `n`. `read` is `Some(warnings)` when the run read the page.
fn update(monitor: &str, at: u64, n: u8, read: Option<u32>, events: Vec<Event>) -> Record {
    Record::SourceUpdate(SourceUpdate {
        monitor: id(monitor),
        at,
        source: host(n),
        failures: u32::from(read.is_none()),
        down: false,
        degraded: false,
        read,
        content: None,
        events,
    })
}

fn q(monitor: Option<&Id>, since: Since) -> Query<'_> {
    Query {
        monitor,
        since,
        max_runs: DEFAULT_RUNS,
        max_events: DEFAULT_EVENTS,
        events_offset: 0,
    }
}

/// Two monitors, three runs: run 1 and 3 of `m-a`, run 2 of `m-b`.
fn log() -> Vec<Record> {
    vec![
        start("m-a", 100, &[1, 2]),
        update("m-a", 101, 1, Some(0), vec![new_item(1)]),
        update("m-a", 102, 2, Some(0), vec![]),
        start("m-b", 200, &[3]),
        update("m-b", 201, 3, Some(0), vec![]),
        start("m-a", 300, &[1, 2]),
        update("m-a", 301, 1, Some(0), vec![]),
        update("m-a", 302, 2, None, vec![]),
    ]
}

#[test]
fn runs_are_numbered_in_log_order_and_updates_join_their_monitor() {
    let f = findings(&log(), &q(None, Since::Beginning));
    let got: Vec<(u64, &str, u64, usize)> = f
        .runs
        .iter()
        .map(|r| (r.number, r.monitor.as_str(), r.at, r.events_total))
        .collect();
    assert_eq!(
        got,
        [(1, "m-a", 100, 1), (2, "m-b", 200, 0), (3, "m-a", 300, 0)]
    );
    assert_eq!(
        (f.runs_in_log, f.runs_matching, f.more, f.unattributed),
        (3, 3, false, 0)
    );
    assert_eq!(f.next_since, 3);
}

#[test]
fn a_monitor_filter_keeps_the_numbers_of_the_log() {
    let m = id("m-a");
    let f = findings(&log(), &q(Some(&m), Since::Beginning));
    let numbers: Vec<u64> = f.runs.iter().map(|r| r.number).collect();
    assert_eq!(numbers, [1, 3]);
    assert_eq!(f.runs_in_log, 3);
    let none = id("m-zzz");
    let f = findings(&log(), &q(Some(&none), Since::Beginning));
    assert!(f.runs.is_empty() && f.runs_matching == 0 && !f.more);
}

#[test]
fn since_is_a_run_number_or_a_time_and_is_exclusive() {
    let by_run = |n| {
        findings(&log(), &q(None, Since::Run(n)))
            .runs
            .iter()
            .map(|r| r.number)
            .collect::<Vec<_>>()
    };
    assert_eq!(by_run(0), [1, 2, 3]);
    assert_eq!(by_run(1), [2, 3]);
    assert_eq!(by_run(3), Vec::<u64>::new());
    assert_eq!(by_run(99), Vec::<u64>::new());
    let by_time = |t| {
        findings(&log(), &q(None, Since::At(t)))
            .runs
            .iter()
            .map(|r| r.number)
            .collect::<Vec<_>>()
    };
    assert_eq!(by_time(99), [1, 2, 3]);
    assert_eq!(
        by_time(100),
        [2, 3],
        "a run that started at `since` is not new"
    );
    assert_eq!(by_time(299), [3]);
    assert_eq!(by_time(300), Vec::<u64>::new());
}

#[test]
fn next_since_with_no_run_keeps_the_old_cursor() {
    let f = findings(&log(), &q(None, Since::Run(3)));
    assert_eq!(f.next_since, 3);
    let f = findings(&log(), &q(None, Since::Run(99)));
    assert_eq!(f.next_since, 99, "a cursor never goes backwards");
    let f = findings(&[], &q(None, Since::Beginning));
    assert_eq!((f.next_since, f.runs_in_log), (0, 0));
}

#[test]
fn coverage_follows_the_hunt_rule() {
    let f = findings(&log(), &q(None, Since::Beginning));
    let by = |n: u64| f.runs.iter().find(|r| r.number == n).unwrap();
    // Run 1: an event, both sources read.
    assert_eq!(by(1).outcome, HuntOutcome::Results);
    assert!(by(1).complete);
    // Run 2: one source, read, no event.
    assert_eq!(by(2).outcome, HuntOutcome::NothingFound);
    assert!(by(2).complete);
    // Run 3: one source read and one failed, no event.
    let r = by(3);
    assert_eq!(r.outcome, HuntOutcome::PartlyRead);
    assert!(!r.complete);
    assert_eq!(
        (r.tried, r.answered, r.failed, r.not_recorded),
        (2, 1, 1, 0)
    );
}

#[test]
fn no_source_read_is_could_not_look_and_never_nothing_found() {
    let l = vec![
        start("m-a", 100, &[1, 2]),
        update("m-a", 101, 1, None, vec![]),
        update("m-a", 102, 2, None, vec![]),
    ];
    let r = &findings(&l, &q(None, Since::Beginning)).runs[0];
    assert_eq!(r.outcome, HuntOutcome::CouldNotLook);
    assert!(!r.complete);
}

#[test]
fn a_run_that_stopped_has_sources_that_are_not_recorded() {
    // The start record and one update: the run stopped, or is still going.
    let l = vec![
        start("m-a", 100, &[1, 2, 3]),
        update("m-a", 101, 1, Some(0), vec![]),
    ];
    let r = &findings(&l, &q(None, Since::Beginning)).runs[0];
    assert_eq!(
        (r.tried, r.answered, r.failed, r.not_recorded),
        (3, 1, 0, 2)
    );
    assert_eq!(r.outcome, HuntOutcome::PartlyRead);
    assert!(!r.complete);
    assert!(
        r.sources[1..]
            .iter()
            .all(|s| !s.recorded && s.read.is_none())
    );
    // Only a start record: nothing was read at all.
    let r = &findings(&l[..1], &q(None, Since::Beginning)).runs[0];
    assert_eq!(r.outcome, HuntOutcome::CouldNotLook);
}

#[test]
fn a_parser_warning_means_the_run_is_not_complete() {
    let l = vec![
        start("m-a", 100, &[1]),
        update("m-a", 101, 1, Some(2), vec![]),
    ];
    let r = &findings(&l, &q(None, Since::Beginning)).runs[0];
    assert_eq!(r.parser_warnings, 2);
    assert_eq!(r.outcome, HuntOutcome::PartlyRead);
    assert!(!r.complete);
}

#[test]
fn a_run_with_no_sources_is_never_complete_and_never_nothing_found() {
    let l = vec![start("m-a", 100, &[])];
    let r = &findings(&l, &q(None, Since::Beginning)).runs[0];
    assert_eq!((r.tried, r.answered), (0, 0));
    assert!(!r.complete);
    assert_eq!(r.outcome, HuntOutcome::CouldNotLook);
}

#[test]
fn an_event_gives_results_even_when_the_run_is_not_complete() {
    let l = vec![
        start("m-a", 100, &[1, 2]),
        update("m-a", 101, 1, Some(0), vec![new_item(1)]),
    ];
    let r = &findings(&l, &q(None, Since::Beginning)).runs[0];
    assert_eq!(r.outcome, HuntOutcome::Results);
    assert!(!r.complete);
}

#[test]
fn records_from_before_the_read_field_never_claim_a_read() {
    // `read: None` is what an old record decodes to.
    let l = vec![start("m-a", 100, &[1]), update("m-a", 101, 1, None, vec![])];
    let r = &findings(&l, &q(None, Since::Beginning)).runs[0];
    assert_eq!(r.answered, 0);
    assert!(!r.complete);
}

#[test]
fn updates_that_fit_no_run_are_counted_and_not_shown() {
    let l = vec![
        // No run of this monitor yet.
        update("m-a", 50, 1, Some(0), vec![new_item(9)]),
        start("m-a", 100, &[1]),
        // A source the run does not list.
        update("m-a", 101, 7, Some(0), vec![new_item(8)]),
        update("m-a", 102, 1, Some(0), vec![]),
        // A second update for the same source of the run.
        update("m-a", 103, 1, Some(0), vec![new_item(7)]),
        // An update of a monitor with no run at all.
        update("m-z", 104, 1, Some(0), vec![new_item(6)]),
    ];
    let f = findings(&l, &q(None, Since::Beginning));
    assert_eq!(f.unattributed, 4);
    assert_eq!(f.runs.len(), 1);
    assert_eq!(
        f.runs[0].events_total, 0,
        "an unattributed event is not shown"
    );
    assert!(f.runs[0].complete);
}

#[test]
fn an_update_goes_to_the_latest_run_of_its_monitor() {
    let l = vec![
        start("m-a", 100, &[1]),
        start("m-a", 200, &[1]),
        update("m-a", 201, 1, Some(0), vec![]),
    ];
    let f = findings(&l, &q(None, Since::Beginning));
    assert!(!f.runs[0].sources[0].recorded);
    assert!(f.runs[1].sources[0].recorded);
}

fn many_events_log(runs: u8, per_run: u8) -> Vec<Record> {
    let mut l = Vec::new();
    for r in 0..runs {
        l.push(start("m-a", 100 + u64::from(r), &[1]));
        let events = (0..per_run).map(new_item).collect();
        l.push(update("m-a", 100 + u64::from(r), 1, Some(0), events));
    }
    l
}

#[test]
fn the_caps_are_clamped_to_the_hard_limits() {
    let l = many_events_log(60, 1);
    let ask = |max_runs, max_events| {
        findings(
            &l,
            &Query {
                monitor: None,
                since: Since::Beginning,
                max_runs,
                max_events,
                events_offset: 0,
            },
        )
    };
    assert_eq!(ask(usize::MAX, usize::MAX).runs.len(), MAX_RUNS);
    assert_eq!(ask(0, 0).runs.len(), 1, "0 runs is read as 1");
    assert_eq!(ask(0, 0).runs[0].events_total, 1);
    let f = ask(usize::MAX, usize::MAX);
    assert!(f.more);
    assert_eq!(f.runs_matching, 60);
    // 600 events of 12 runs of 50 each: the event cap, not the run cap, stops the list.
    let l = many_events_log(12, 50);
    let f = findings(
        &l,
        &Query {
            monitor: None,
            since: Since::Beginning,
            max_runs: usize::MAX,
            max_events: usize::MAX,
            events_offset: 0,
        },
    );
    assert_eq!(f.runs.len(), MAX_EVENTS / 50);
    let shown: usize = f.runs.iter().map(|r| r.sources[0].events.len()).sum();
    assert_eq!(shown, MAX_EVENTS);
    assert!(f.more && f.runs.iter().all(|r| !r.events_cut));
}

#[test]
fn the_first_run_is_cut_when_it_alone_is_over_the_event_cap() {
    let l = many_events_log(2, 200);
    let f = findings(
        &l,
        &Query {
            monitor: None,
            since: Since::Beginning,
            max_runs: 10,
            max_events: 120,
            events_offset: 0,
        },
    );
    assert_eq!(f.runs.len(), 1, "the second run does not fit");
    let r = &f.runs[0];
    assert!(r.events_cut);
    assert_eq!(r.events_total, 200);
    assert_eq!(r.sources[0].events.len(), 120);
    assert_eq!(r.sources[0].events_total, 200);
    assert!(f.more);
    assert_eq!(
        f.next_since, 0,
        "the cut run is read again, from the offset"
    );
    assert_eq!(f.next_events_offset, Some(120));
}

#[test]
fn paging_with_next_since_shows_every_run_once() {
    let l = many_events_log(23, 3);
    let mut seen = Vec::new();
    let mut since = 0;
    for _ in 0..30 {
        let f = findings(
            &l,
            &Query {
                monitor: None,
                since: Since::Run(since),
                max_runs: 5,
                max_events: 100,
                events_offset: 0,
            },
        );
        seen.extend(f.runs.iter().map(|r| r.number));
        since = f.next_since;
        if !f.more {
            break;
        }
    }
    assert_eq!(seen, (1..=23).collect::<Vec<u64>>());
}

fn timing(m: &str, interval: u64, jitter: u64) -> Timing {
    Timing {
        monitor: id(m),
        interval_secs: interval,
        jitter_secs: jitter,
    }
}

#[test]
fn the_deadline_is_the_last_run_plus_interval_jitter_and_grace() {
    let t = [timing("m-a", 3_600, 720)];
    let l = [start("m-a", 10_000, &[1])];
    // Grace is half an interval: 1800.
    let due = 10_000 + 3_600 + 720 + 1_800;
    let h = &health(&t, &l, 0, due)[0];
    assert_eq!(
        (h.due_by, h.last_run_at, h.overdue_secs),
        (due, Some(10_000), None)
    );
    assert_eq!(health(&t, &l, 0, due + 1)[0].overdue_secs, Some(1));
    assert_eq!(health(&t, &l, 0, due + 5_000)[0].overdue_secs, Some(5_000));
    assert_eq!(
        health(&t, &l, 0, 0)[0].overdue_secs,
        None,
        "a clock that went back"
    );
}

#[test]
fn the_grace_has_a_floor() {
    assert_eq!(grace_secs(900), MIN_GRACE_SECS);
    assert_eq!(grace_secs(1_800), 900);
    assert_eq!(grace_secs(1_802), 901);
    assert_eq!(grace_secs(86_400), 43_200);
}

#[test]
fn a_monitor_that_never_ran_counts_from_the_baseline() {
    let t = [timing("m-a", 900, 90)];
    let due = 5_000 + 900 + 90 + MIN_GRACE_SECS;
    let h = &health(&t, &[], 5_000, due + 10)[0];
    assert_eq!(
        (h.last_run_at, h.due_by, h.overdue_secs),
        (None, due, Some(10))
    );
    assert_eq!(health(&t, &[], 5_000, due)[0].overdue_secs, None);
}

#[test]
fn health_reads_the_latest_run_of_each_monitor_only() {
    let t = [timing("m-a", 900, 90), timing("m-b", 900, 90)];
    let l = [
        start("m-a", 9_000, &[1]),
        start("m-a", 1_000, &[1]),
        start("m-b", 50_000, &[2]),
        update("m-a", 99_999, 1, Some(0), vec![]),
    ];
    let h = health(&t, &l, 0, 51_000);
    assert_eq!(
        h[0].last_run_at,
        Some(9_000),
        "the greatest start time, not the last record"
    );
    assert!(h[0].overdue_secs.is_some());
    assert_eq!(h[1].last_run_at, Some(50_000));
    assert!(h[1].overdue_secs.is_none());
    assert_eq!(h.len(), 2);
}

#[test]
fn a_huge_interval_does_not_overflow() {
    let t = [timing("m-a", u64::MAX, u64::MAX)];
    let h = &health(&t, &[start("m-a", u64::MAX, &[1])], 0, u64::MAX)[0];
    assert_eq!(h.due_by, u64::MAX);
    assert_eq!(h.overdue_secs, None);
}

#[test]
fn hex_is_lower_case_and_fixed_width() {
    let h = [0, 1, 0xab, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10];
    assert_eq!(hex(&h), format!("0001abff{}10", "00".repeat(11)));
}

/// The `n` of `new_item(n)` for every event shown in a run, in order.
fn shown(r: &RunView) -> Vec<u8> {
    r.sources
        .iter()
        .flat_map(|s| s.events.iter())
        .filter_map(|e| match e {
            Event::Item {
                change: Change::New(i),
                ..
            } => Some(i.key[0]),
            _ => None,
        })
        .collect()
}

fn ask(l: &[Record], since: Since, max_events: usize, events_offset: usize) -> Findings {
    findings(
        l,
        &Query {
            monitor: None,
            since,
            max_runs: 10,
            max_events,
            events_offset,
        },
    )
}

#[test]
fn a_call_with_no_run_returns_the_latest_run_number_of_the_log() {
    let m = id("m-zzz");
    assert_eq!(findings(&log(), &q(None, Since::At(1000))).next_since, 3);
    assert_eq!(
        findings(&log(), &q(Some(&m), Since::Beginning)).next_since,
        3
    );
    assert_eq!(findings(&log(), &q(Some(&m), Since::Run(1))).next_since, 3);
    assert_eq!(findings(&log(), &q(None, Since::Run(7))).next_since, 7);
    assert_eq!(findings(&[], &q(None, Since::At(5))).next_since, 0);
    // The cursor then asks for what comes after.
    let mut l = log();
    l.push(start("m-a", 400, &[1]));
    let f = findings(&l, &q(None, Since::Run(3)));
    assert_eq!(f.runs.iter().map(|r| r.number).collect::<Vec<_>>(), [4]);
}

#[test]
fn a_cut_first_run_is_recovered_with_the_offset_and_every_event_is_seen_once() {
    // One run, two sources: 3 events then 4 events, read 2 at a time.
    let l = vec![
        start("m-a", 100, &[1, 2]),
        update("m-a", 101, 1, Some(0), (0..3).map(new_item).collect()),
        update("m-a", 102, 2, Some(0), (3..7).map(new_item).collect()),
        start("m-a", 200, &[1]),
        update("m-a", 201, 1, Some(0), vec![new_item(9)]),
    ];
    let (mut seen, mut since, mut offset) = (Vec::new(), 0, 0);
    for _ in 0..10 {
        let f = ask(&l, Since::Run(since), 2, offset);
        let r = &f.runs[0];
        if r.number == 1 {
            seen.extend(shown(r));
        }
        assert_eq!(r.events_skipped, offset);
        match f.next_events_offset {
            Some(o) => {
                assert!(r.events_cut && f.more);
                assert_eq!(f.next_since, 0, "the cut run is read again");
                assert_eq!(f.runs.len(), 1, "a cut run ends the call");
                assert_eq!(o, offset + 2);
                offset = o;
            }
            None => {
                assert!(!r.events_cut);
                assert_eq!(f.next_since, f.runs.last().unwrap().number);
                break;
            }
        }
        since = f.next_since;
    }
    assert_eq!(seen, [0, 1, 2, 3, 4, 5, 6]);
}

#[test]
fn the_offset_belongs_to_the_first_run_only() {
    let l = many_events_log(3, 3);
    let f = ask(&l, Since::Beginning, 100, 1);
    assert_eq!(shown(&f.runs[0]), [1, 2]);
    assert_eq!(f.runs[0].events_skipped, 1);
    assert_eq!(shown(&f.runs[1]), [0, 1, 2]);
    assert_eq!(f.runs[1].events_skipped, 0);
    assert!(f.next_events_offset.is_none() && !f.more);
    // The totals do not change with the offset.
    assert_eq!(f.runs[0].events_total, 3);
}

#[test]
fn an_offset_past_the_last_event_shows_no_events_and_is_not_a_cut() {
    let l = many_events_log(2, 3);
    for offset in [3, 4, 1000, usize::MAX] {
        let f = ask(&l, Since::Beginning, 100, offset);
        let r = &f.runs[0];
        assert!(shown(r).is_empty(), "{offset}");
        assert!(!r.events_cut && f.next_events_offset.is_none(), "{offset}");
        assert_eq!(r.events_total, 3);
        assert_eq!(f.runs.len(), 2, "only the first run takes the offset");
    }
}

#[test]
fn an_exact_fit_is_not_a_cut() {
    let l = many_events_log(1, 4);
    let f = ask(&l, Since::Beginning, 4, 0);
    assert!(!f.runs[0].events_cut && f.next_events_offset.is_none() && !f.more);
    let f = ask(&l, Since::Beginning, 3, 1);
    assert_eq!(shown(&f.runs[0]), [1, 2, 3]);
    assert!(!f.runs[0].events_cut && f.next_events_offset.is_none());
    let f = ask(&l, Since::Beginning, 2, 1);
    assert!(f.runs[0].events_cut);
    assert_eq!(f.next_events_offset, Some(3));
    assert!(f.more, "a single cut run is more to read");
    assert_eq!(f.runs_matching, 1);
}

#[test]
fn a_cut_first_run_stops_the_call_even_when_a_later_run_has_no_events() {
    let mut l = many_events_log(1, 5);
    l.push(start("m-a", 300, &[1]));
    let f = ask(&l, Since::Beginning, 2, 0);
    assert_eq!(f.runs.len(), 1);
    assert!(f.runs[0].events_cut && f.more);
}
