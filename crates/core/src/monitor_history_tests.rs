use super::*;
use crate::diff::Item;
use crate::monitor::Event;
use crate::runlog::{RunStart, SourceUpdate};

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

fn item(n: u8) -> Item {
    Item {
        key: [n; 16],
        digest: [n.wrapping_add(1); 16],
        fields: vec![(id("c1"), [n.wrapping_add(2); 16])],
    }
}

fn ev_new(n: u8) -> Event {
    Event::Item {
        source: host(1),
        change: Change::New(item(n)),
    }
}

fn ev_changed(n: u8) -> Event {
    Event::Item {
        source: host(1),
        change: Change::Changed {
            item: item(n),
            fields: vec![id("c1")],
        },
    }
}

fn ev_removed(n: u8) -> Event {
    Event::Item {
        source: host(1),
        change: Change::Removed([n; 16]),
    }
}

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

fn at(run: u64, at: u64) -> At {
    At { run, at }
}

fn counts(n: u64, c: u64, r: u64) -> Counts {
    Counts {
        item_new: n,
        item_changed: c,
        item_removed: r,
        ..Counts::default()
    }
}

/// Source 1 of `m-a`: read in run 1 (3 new), read in run 2 (no event), not read in run 3 (down),
/// read in run 4 (up, one changed, one removed). Source 2: listed in every run, never read.
fn log() -> Vec<Record> {
    vec![
        start("m-a", 100, &[1, 2]),
        update(
            "m-a",
            100,
            1,
            Some(0),
            vec![ev_new(1), ev_new(2), ev_new(3)],
        ),
        update("m-a", 100, 2, None, vec![]),
        start("m-a", 200, &[1, 2]),
        update("m-a", 200, 1, Some(0), vec![]),
        update("m-a", 200, 2, None, vec![]),
        start("m-a", 300, &[1, 2]),
        update(
            "m-a",
            300,
            1,
            None,
            vec![Event::SourceDown { source: host(1) }],
        ),
        update("m-a", 300, 2, None, vec![]),
        start("m-a", 400, &[1, 2]),
        update(
            "m-a",
            400,
            1,
            Some(2),
            vec![
                Event::SourceUp { source: host(1) },
                ev_changed(1),
                ev_removed(2),
            ],
        ),
        update("m-a", 400, 2, None, vec![]),
    ]
}

fn one<'a>(h: &'a History, monitor: &str, n: u8) -> &'a SourceHistory {
    h.sources
        .iter()
        .find(|s| s.monitor.as_str() == monitor && s.source == host(n))
        .unwrap()
}

#[test]
fn first_and_last_seen_are_the_runs_that_read_the_page() {
    let h = source_history(&log(), None, 10);
    assert_eq!((h.sources.len(), h.sources_total), (2, 2));
    let s = one(&h, "m-a", 1);
    assert_eq!((s.runs_listed, s.runs_read), (4, 3));
    assert_eq!(s.first_seen, Some(at(1, 100)));
    // Run 3 listed the source and did not read it, so the last read is run 4.
    assert_eq!(s.last_seen, Some(at(4, 400)));
    // A source that never answered was listed in every run and was never seen.
    let never = one(&h, "m-a", 2);
    assert_eq!((never.runs_listed, never.runs_read), (4, 0));
    assert_eq!((never.first_seen, never.last_seen), (None, None));
    assert_eq!(never.totals, Counts::default());
    assert!(never.entries.is_empty());
}

#[test]
fn the_history_lists_the_runs_with_events_and_counts_each_kind() {
    let h = source_history(&log(), None, 10);
    let s = one(&h, "m-a", 1);
    assert_eq!(s.entries_total, 3);
    assert_eq!(
        s.entries,
        vec![
            Entry {
                at: at(1, 100),
                counts: counts(3, 0, 0)
            },
            Entry {
                at: at(3, 300),
                counts: Counts {
                    source_down: 1,
                    ..Counts::default()
                }
            },
            Entry {
                at: at(4, 400),
                counts: Counts {
                    item_changed: 1,
                    item_removed: 1,
                    source_up: 1,
                    ..Counts::default()
                }
            },
        ]
    );
    assert_eq!(s.totals.total(), 7);
    assert_eq!(
        s.totals,
        Counts {
            item_new: 3,
            item_changed: 1,
            item_removed: 1,
            source_down: 1,
            source_up: 1,
            parser_degraded: 0,
        }
    );
}

#[test]
fn only_the_newest_entries_are_kept_and_the_totals_still_count_all() {
    let l = log();
    for (keep, shown) in [
        (0usize, 0usize),
        (1, 1),
        (2, 2),
        (3, 3),
        (10, 3),
        (1_000, 3),
    ] {
        let h = source_history(&l, None, keep);
        let s = one(&h, "m-a", 1);
        assert_eq!(s.entries.len(), shown, "keep {keep}");
        assert_eq!(s.entries_total, 3, "keep {keep}");
        assert_eq!(s.totals.total(), 7, "keep {keep}");
        // The newest are kept, in ascending order.
        let runs: Vec<u64> = s.entries.iter().map(|e| e.at.run).collect();
        assert_eq!(runs, [1, 3, 4][3 - shown..], "keep {keep}");
        // First and last seen do not depend on the entries asked for.
        assert_eq!(s.first_seen, Some(at(1, 100)));
        assert_eq!(s.last_seen, Some(at(4, 400)));
    }
}

#[test]
fn a_huge_history_is_cut_to_the_hard_cap_and_counted_in_full() {
    let mut l = Vec::new();
    let runs = 5_000u64;
    for n in 0..runs {
        l.push(start("m-a", 1_000 + n, &[1]));
        l.push(update(
            "m-a",
            1_000 + n,
            1,
            Some(0),
            vec![ev_new(1), ev_removed(1)],
        ));
    }
    let h = source_history(&l, None, usize::MAX);
    let s = one(&h, "m-a", 1);
    assert_eq!(s.entries.len(), MAX_ENTRIES);
    assert_eq!(s.entries_total, runs);
    assert_eq!(s.totals, counts(runs, 0, runs));
    assert_eq!(s.runs_listed, runs);
    assert_eq!(s.first_seen, Some(at(1, 1_000)));
    assert_eq!(s.last_seen, Some(at(runs, 999 + runs)));
    // The newest ten, oldest first.
    let first = runs - MAX_ENTRIES as u64 + 1;
    let got: Vec<u64> = s.entries.iter().map(|e| e.at.run).collect();
    assert_eq!(got, (first..=runs).collect::<Vec<_>>());
}

#[test]
fn a_monitor_filter_keeps_the_others_out_and_run_numbers_stay() {
    let mut l = log();
    l.push(start("m-b", 500, &[1, 3]));
    l.push(update("m-b", 500, 1, Some(0), vec![ev_new(9)]));
    l.push(update("m-b", 500, 3, Some(0), vec![]));
    let all = source_history(&l, None, 10);
    // The host of source 1 is in both monitors: two entries, never one merged.
    assert_eq!(all.sources_total, 4);
    assert_eq!(one(&all, "m-a", 1).totals.total(), 7);
    assert_eq!(one(&all, "m-b", 1).totals.total(), 1);
    let only_b = source_history(&l, Some(&id("m-b")), 10);
    assert_eq!(only_b.sources_total, 2);
    assert!(only_b.sources.iter().all(|s| s.monitor.as_str() == "m-b"));
    // The run is run 5 of the log, whatever the filter.
    assert_eq!(one(&only_b, "m-b", 1).first_seen, Some(at(5, 500)));
    let none = source_history(&l, Some(&id("m-zzz")), 10);
    assert_eq!((none.sources_total, none.sources.len()), (0, 0));
}

#[test]
fn sources_are_listed_in_log_order_and_cut_at_the_cap_with_the_rest_counted() {
    let mut l = Vec::new();
    // Three monitors of 20 hosts each. The hosts of each monitor are different.
    for (m, base) in [("m-a", 0u8), ("m-b", 20), ("m-c", 40)] {
        let hosts: Vec<u8> = (base..base + 20).collect();
        l.push(start(m, 10, &hosts));
        for n in &hosts {
            l.push(update(m, 10, *n, Some(0), vec![]));
        }
    }
    let h = source_history(&l, None, 10);
    assert_eq!(h.sources_total, 60);
    assert_eq!(h.sources.len(), MAX_SOURCES);
    let order: Vec<(&str, u8)> = h
        .sources
        .iter()
        .map(|s| (s.monitor.as_str(), s.source[0]))
        .collect();
    let want: Vec<(&str, u8)> = (0u8..50)
        .map(|n| (["m-a", "m-b", "m-c"][usize::from(n / 20)], n))
        .collect();
    assert_eq!(order, want);
}

#[test]
fn an_empty_log_and_a_log_of_other_records_give_nothing() {
    let h = source_history(&[], None, 10);
    assert_eq!((h.sources_total, h.sources.len()), (0, 0));
    // An update with no run of its monitor is not a source.
    let l = vec![update("m-a", 5, 1, Some(0), vec![ev_new(1)])];
    assert_eq!(source_history(&l, None, 10).sources_total, 0);
    // A run that lists nothing has no source.
    let l = vec![start("m-a", 5, &[])];
    assert_eq!(source_history(&l, None, 10).sources_total, 0);
}

#[test]
fn damage_in_the_log_never_counts_twice() {
    // A start that lists one hash twice is one source in one run.
    let l = vec![
        start("m-a", 10, &[1, 1]),
        update("m-a", 10, 1, Some(0), vec![ev_new(1)]),
    ];
    let h = source_history(&l, None, 10);
    let s = one(&h, "m-a", 1);
    assert_eq!((h.sources_total, s.runs_listed, s.runs_read), (1, 1, 1));
    // A second update for one source of a run is not counted (the view counts it as unattributed).
    let l = vec![
        start("m-a", 10, &[1]),
        update("m-a", 10, 1, Some(0), vec![ev_new(1)]),
        update("m-a", 10, 1, Some(0), vec![ev_new(2), ev_new(3)]),
    ];
    let h = source_history(&l, None, 10);
    assert_eq!(one(&h, "m-a", 1).totals.item_new, 1);
    // An update for a source the run does not list is not counted either.
    let l = vec![
        start("m-a", 10, &[1]),
        update("m-a", 10, 7, Some(0), vec![ev_new(1)]),
    ];
    let h = source_history(&l, None, 10);
    assert_eq!(h.sources_total, 1);
    assert_eq!(one(&h, "m-a", 1).runs_read, 0);
}

#[test]
fn an_update_goes_to_the_latest_run_of_its_monitor_like_the_run_view() {
    // Run 2 of m-a has started, and the update that follows belongs to it, not to run 1.
    let l = vec![
        start("m-a", 10, &[1]),
        start("m-a", 20, &[1]),
        update("m-a", 20, 1, Some(0), vec![ev_new(1)]),
    ];
    let h = source_history(&l, None, 10);
    let s = one(&h, "m-a", 1);
    assert_eq!((s.runs_listed, s.runs_read), (2, 1));
    assert_eq!(s.first_seen, Some(at(2, 20)));
    assert_eq!(s.entries[0].at, at(2, 20));
}

#[test]
fn counters_do_not_wrap() {
    let mut c = Counts {
        item_new: u64::MAX,
        ..Counts::default()
    };
    c.add(&ev_new(1));
    assert_eq!(c.item_new, u64::MAX);
    assert_eq!(c.total(), u64::MAX);
    let big = Counts {
        item_new: u64::MAX,
        item_changed: 5,
        ..Counts::default()
    };
    assert_eq!(big.total(), u64::MAX);
    let sum = add_counts(big, big);
    assert_eq!((sum.item_new, sum.item_changed), (u64::MAX, 10));
}

/// A small generator: a fixed seed, no clock.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

#[test]
fn random_logs_keep_the_rules_of_the_view() {
    let mut rng = Rng(0x5eed_1234_abcd_0001);
    for round in 0..300 {
        let mut l = Vec::new();
        let mut t = 100;
        let n_runs = 1 + rng.below(25);
        let n_hosts = 1 + rng.below(4) as u8;
        let hosts: Vec<u8> = (1..=n_hosts).collect();
        let mut events_total = 0u64;
        let mut reads = vec![0u64; usize::from(n_hosts)];
        for _ in 0..n_runs {
            t += 1 + rng.below(50);
            l.push(start("m-a", t, &hosts));
            for h in &hosts {
                // Sometimes the run stopped before this source.
                if rng.below(8) == 0 {
                    continue;
                }
                let read = (rng.below(3) != 0).then_some(rng.below(3) as u32);
                let events: Vec<Event> = (0..rng.below(4)).map(|i| ev_new(i as u8)).collect();
                events_total += events.len() as u64;
                if read.is_some() {
                    reads[usize::from(*h) - 1] += 1;
                }
                l.push(update("m-a", t, *h, read, events));
            }
        }
        let keep = rng.below(14) as usize;
        let h = source_history(&l, None, keep);
        assert_eq!(h.sources_total, usize::from(n_hosts), "round {round}");
        let mut sum = 0;
        for s in &h.sources {
            assert_eq!(s.runs_listed, n_runs, "round {round}");
            assert_eq!(
                s.runs_read,
                reads[usize::from(s.source[0]) - 1],
                "round {round}"
            );
            assert_eq!(s.first_seen.is_some(), s.runs_read > 0);
            assert_eq!(s.last_seen.is_some(), s.runs_read > 0);
            if let (Some(a), Some(b)) = (s.first_seen, s.last_seen) {
                assert!(a.run <= b.run && a.at <= b.at, "round {round}");
            }
            assert!(s.entries.len() <= keep.min(MAX_ENTRIES), "round {round}");
            assert!(s.entries.windows(2).all(|w| w[0].at.run < w[1].at.run));
            assert!(s.entries.iter().all(|e| e.counts.total() > 0));
            assert!(s.entries_total >= s.entries.len() as u64);
            assert_eq!(s.entries_total == 0, s.totals.total() == 0);
            sum += s.totals.total();
        }
        // Every event of the log is in exactly one total.
        assert_eq!(sum, events_total, "round {round}");
    }
}

#[test]
fn the_bounds_are_the_ones_the_docs_and_the_manifest_state() {
    assert_eq!((MAX_SOURCES, MAX_ENTRIES), (50, 10));
}

#[test]
fn every_kind_of_event_is_counted_in_its_own_slot_and_in_the_total() {
    type Make = fn() -> Event;
    type Slot = fn(&Counts) -> u64;
    let kinds: [(Make, Slot); 6] = [
        (|| ev_new(1), |c| c.item_new),
        (|| ev_changed(1), |c| c.item_changed),
        (|| ev_removed(1), |c| c.item_removed),
        (|| Event::SourceDown { source: host(1) }, |c| c.source_down),
        (|| Event::SourceUp { source: host(1) }, |c| c.source_up),
        (
            || Event::ParserDegraded { source: host(1) },
            |c| c.parser_degraded,
        ),
    ];
    for (i, (make, slot)) in kinds.iter().enumerate() {
        // Two runs with one event of this kind each: every entry shows it once, the totals twice.
        let l = vec![
            start("m-a", 10, &[1]),
            update("m-a", 10, 1, Some(0), vec![make()]),
            start("m-a", 20, &[1]),
            update("m-a", 20, 1, Some(0), vec![make()]),
        ];
        let h = source_history(&l, None, 10);
        let s = one(&h, "m-a", 1);
        assert_eq!(s.entries.len(), 2, "kind {i}");
        for e in &s.entries {
            assert_eq!((slot(&e.counts), e.counts.total()), (1, 1), "kind {i}");
        }
        assert_eq!((slot(&s.totals), s.totals.total()), (2, 2), "kind {i}");
    }
}
