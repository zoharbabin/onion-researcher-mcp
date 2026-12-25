#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! One monitor run: scope, per-source effects, coverage and determinism (plan 12, task P5-2).
//!
//! Every address, name and value here is made up. No network.

mod common;

use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::audit::{AuditKey, Digest};
use onion_researcher_core::coverage::FailReason;
use onion_researcher_core::diff::{Change, MAX_ITEMS, RawItem};
use onion_researcher_core::engagement::{Engagement, HuntMode, Intent, Refusal, SubjectKey};
use onion_researcher_core::grading::Id;
use onion_researcher_core::monitor::{
    DOWN_AFTER, Event, Fetch, Monitor, MonitorError, Observation, Outcome, RunError, State,
    counts_toward_down, run,
};
use onion_researcher_core::search::Verdict;
use onion_researcher_core::state::{EngagementKeys, RootKey, Salt};
use onion_researcher_core::status::Status;

const STARTS: u64 = 1_798_761_600; // 2027-01-01T00:00:00Z
const EXPIRES: u64 = 1_806_537_600; // 2027-04-01T00:00:00Z
const NOW: u64 = STARTS + 86_400;

fn toml(modes: &str) -> String {
    format!(
        r#"id = "eng-1"
owner = "ops@example.com"
approver = "lead@example.com"
purpose = "own_org_threat_intel"
basis = "Policy SEC-1, ticket EX-1"
starts = 2027-01-01T00:00:00Z
expires = 2027-04-01T00:00:00Z
modes = [{modes}]
redaction = "strict"
tlp = "red"
retention_days = 30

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
        toml(r#""leak_site_watch", "person_exposure""#).as_bytes(),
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
            *x = u8::try_from(i).unwrap().wrapping_mul(13).wrapping_add(s);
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

fn src(n: u32) -> OnionAddress {
    OnionAddress::parse(&common::onion(n)).unwrap()
}

fn monitor(sources: &[u32]) -> Monitor {
    Monitor::new(
        id("mon-1"),
        id("eng-1"),
        HuntMode::LeakSiteWatch,
        Intent::LeakListing,
        id("org-main"),
        sources.iter().map(|n| src(*n)).collect(),
    )
    .unwrap()
}

fn item(key: &str, title: &str) -> RawItem {
    RawItem {
        key: key.as_bytes().to_vec(),
        fields: vec![(id("title"), title.as_bytes().to_vec())],
    }
}

fn page(n: u32, content: &str, items: Vec<RawItem>) -> Observation {
    Observation {
        source: src(n),
        fetch: Fetch::Page {
            content: Digest::sha256(content.as_bytes()),
            items,
            parser_warnings: 0,
            intentionally_empty: false,
        },
    }
}

/// A page that is meant to have no items now.
fn emptied(n: u32, content: &str) -> Observation {
    let mut o = page(n, content, vec![]);
    if let Fetch::Page {
        intentionally_empty,
        ..
    } = &mut o.fetch
    {
        *intentionally_empty = true;
    }
    o
}

fn failed(n: u32, reason: FailReason) -> Observation {
    Observation {
        source: src(n),
        fetch: Fetch::Failed(reason),
    }
}

fn timeout() -> FailReason {
    FailReason::Status(Status::Timeout)
}

fn go(mon: &Monitor, prev: &State, obs: &[Observation]) -> Result<Outcome, RunError> {
    run(
        &engagement(),
        mon,
        &keys_for("eng-1", 1),
        &AuditKey::from_bytes([9; 32]),
        prev,
        obs,
        NOW,
    )
}

fn ok(mon: &Monitor, prev: &State, obs: &[Observation]) -> Outcome {
    go(mon, prev, obs).unwrap()
}

fn codes(o: &Outcome) -> Vec<&'static str> {
    o.events.iter().map(Event::code).collect()
}

#[test]
fn a_planted_item_is_found_once() {
    let m = monitor(&[1]);
    let first = ok(
        &m,
        &State::default(),
        &[page(1, "v1", vec![item("a", "x")])],
    );
    assert_eq!(codes(&first), ["item_new"]);
    // The same page again: skipped by its content hash.
    let again = ok(&m, &first.state, &[page(1, "v1", vec![item("a", "x")])]);
    assert!(again.events.is_empty());
    assert_eq!(again.state, first.state);
    // Another page text with the same items: a page change, no item change.
    let reworded = ok(&m, &again.state, &[page(1, "v2", vec![item("a", "x")])]);
    assert!(reworded.events.is_empty());
    assert_ne!(reworded.state, again.state);
}

#[test]
fn a_removed_item_and_a_changed_item_are_reported() {
    let m = monitor(&[1]);
    let first = ok(
        &m,
        &State::default(),
        &[page(
            1,
            "v1",
            vec![item("a", "x"), item("b", "y"), item("c", "z")],
        )],
    );
    let second = ok(
        &m,
        &first.state,
        &[page(1, "v2", vec![item("a", "x"), item("b", "y2")])],
    );
    let mut got = codes(&second);
    got.sort_unstable();
    assert_eq!(got, ["item_changed", "item_removed"]);
    let Some(Event::Item {
        change: Change::Changed { fields, .. },
        ..
    }) = second.events.iter().find(|e| e.code() == "item_changed")
    else {
        panic!("no changed item");
    };
    assert_eq!(fields, &[id("title")]);
}

#[test]
fn a_broken_source_is_reported_after_two_failures_and_recovers_once() {
    let m = monitor(&[1]);
    let base = ok(
        &m,
        &State::default(),
        &[page(1, "v1", vec![item("a", "x")])],
    );
    let one = ok(&m, &base.state, &[failed(1, timeout())]);
    assert!(one.events.is_empty(), "one failure is not an event");
    assert_eq!(one.coverage.failed(), 1);
    assert_eq!(one.coverage.verdict(0), Verdict::CouldNotLook);
    let two = ok(&m, &one.state, &[failed(1, timeout())]);
    assert_eq!(codes(&two), ["source_down"]);
    assert_eq!(DOWN_AFTER, 2);
    let three = ok(&m, &two.state, &[failed(1, timeout())]);
    assert!(three.events.is_empty(), "down is reported once");
    // The old page survived the failures, so the same page back is not "new".
    let back = ok(&m, &three.state, &[page(1, "v1", vec![item("a", "x")])]);
    assert_eq!(codes(&back), ["source_up"]);
    // Recovery clears the flag: two new failures report the source down again.
    let again = ok(&m, &back.state, &[failed(1, timeout())]);
    assert!(again.events.is_empty());
    let down_again = ok(&m, &again.state, &[failed(1, timeout())]);
    assert_eq!(codes(&down_again), ["source_down"]);
    assert_eq!(back.coverage.verdict(0), Verdict::NothingFound);
}

#[test]
fn a_failure_that_the_next_run_clears_makes_no_event() {
    let m = monitor(&[1]);
    let base = ok(
        &m,
        &State::default(),
        &[page(1, "v1", vec![item("a", "x")])],
    );
    let flap = ok(&m, &base.state, &[failed(1, timeout())]);
    let back = ok(&m, &flap.state, &[page(1, "v1", vec![item("a", "x")])]);
    assert!(back.events.is_empty());
    // And the count restarts: one more failure is still not down.
    let again = ok(&m, &back.state, &[failed(1, timeout())]);
    assert!(again.events.is_empty());
}

#[test]
fn a_failed_fetch_never_reports_items_as_removed() {
    let m = monitor(&[1]);
    let base = ok(
        &m,
        &State::default(),
        &[page(1, "v1", vec![item("a", "x")])],
    );
    for reason in [
        timeout(),
        FailReason::Status(Status::ServiceUnreachable),
        FailReason::BreakerOpen,
        FailReason::Budget,
        FailReason::ParserDegraded,
    ] {
        let o = ok(&m, &base.state, &[failed(1, reason)]);
        assert!(!codes(&o).contains(&"item_removed"), "{reason:?}");
        assert_eq!(o.state.sources()[0].page, base.state.sources()[0].page);
    }
}

#[test]
fn a_degraded_parse_is_reported_once_and_clears_when_a_page_reads() {
    let m = monitor(&[1]);
    let base = ok(
        &m,
        &State::default(),
        &[page(1, "v1", vec![item("a", "x")])],
    );
    let d1 = ok(&m, &base.state, &[failed(1, FailReason::ParserDegraded)]);
    assert_eq!(codes(&d1), ["parser_degraded"]);
    assert_eq!(d1.coverage.failed(), 1);
    let d2 = ok(&m, &d1.state, &[failed(1, FailReason::ParserDegraded)]);
    assert!(d2.events.is_empty(), "reported once");
    // Not a network failure: it never makes the source "down".
    assert!(!d2.state.sources()[0].down);
    let read = ok(&m, &d2.state, &[page(1, "v1", vec![item("a", "x")])]);
    assert!(read.events.is_empty());
    let d3 = ok(&m, &read.state, &[failed(1, FailReason::ParserDegraded)]);
    assert_eq!(
        codes(&d3),
        ["parser_degraded"],
        "raised again after a good read"
    );
}

#[test]
fn a_page_that_cannot_be_built_counts_as_a_degraded_parse() {
    let m = monitor(&[1]);
    let many: Vec<RawItem> = (0..=MAX_ITEMS)
        .map(|i| item(&format!("k{i}"), "t"))
        .collect();
    let o = ok(&m, &State::default(), &[page(1, "v1", many)]);
    assert_eq!(codes(&o), ["parser_degraded"]);
    assert_eq!(o.coverage.failed(), 1);
    assert!(o.state.sources()[0].page.is_none());
}

#[test]
fn coverage_lists_every_listed_source_and_a_missing_observation_is_refused() {
    let m = monitor(&[1, 2, 3]);
    let o = ok(
        &m,
        &State::default(),
        &[
            page(1, "a", vec![]),
            failed(2, timeout()),
            failed(3, FailReason::Budget),
        ],
    );
    assert_eq!(
        (
            o.coverage.tried(),
            o.coverage.answered(),
            o.coverage.failed()
        ),
        (3, 1, 2)
    );
    assert_eq!(o.state.sources().len(), 3);
    // A run that was given only some of the sources would claim "all read" for a part.
    for obs in [
        vec![],
        vec![page(1, "a", vec![])],
        vec![page(1, "a", vec![]), page(3, "a", vec![])],
        vec![failed(2, timeout()), failed(3, timeout())],
    ] {
        let e = go(&m, &State::default(), &obs).unwrap_err();
        assert_eq!(
            e,
            RunError::MissingObservation,
            "{} observations",
            obs.len()
        );
        assert_eq!(e.code(), "missing_observation");
    }
    // The order of the checks: an unlisted source is named as such, not as a missing one.
    let e = go(&m, &State::default(), &[page(9, "a", vec![])]).unwrap_err();
    assert_eq!(e, RunError::UnlistedSource);
}

#[test]
fn the_run_is_refused_outside_the_engagement_scope() {
    let m = monitor(&[1]);
    let obs = [page(1, "v1", vec![item("a", "x")])];
    let run_at = |eng: &Engagement, mon: &Monitor, keys: &EngagementKeys, now| {
        run(
            eng,
            mon,
            keys,
            &AuditKey::from_bytes([9; 32]),
            &State::default(),
            &obs,
            now,
        )
    };
    let (eng, keys) = (engagement(), keys_for("eng-1", 1));
    assert!(run_at(&eng, &m, &keys, NOW).is_ok());
    assert_eq!(
        run_at(&eng, &m, &keys, STARTS - 1).unwrap_err(),
        RunError::Refused(Refusal::NotStarted)
    );
    assert_eq!(
        run_at(&eng, &m, &keys, EXPIRES).unwrap_err(),
        RunError::Refused(Refusal::Expired)
    );
    // The engagement does not list the mode.
    let narrow = Engagement::parse(
        toml(r#""brand_exposure""#).as_bytes(),
        &SubjectKey::stable([7; 32]),
    )
    .unwrap();
    assert_eq!(
        run_at(&narrow, &m, &keys, NOW).unwrap_err(),
        RunError::Refused(Refusal::ModeNotAllowed)
    );
    // Unknown subject.
    let other_subject = Monitor::new(
        id("mon-1"),
        id("eng-1"),
        HuntMode::LeakSiteWatch,
        Intent::LeakListing,
        id("nobody"),
        vec![src(1)],
    )
    .unwrap();
    assert_eq!(
        run_at(&eng, &other_subject, &keys, NOW).unwrap_err(),
        RunError::Refused(Refusal::UnknownSubject)
    );
    // An intent the mode does not run.
    let bad_intent = Monitor::new(
        id("mon-1"),
        id("eng-1"),
        HuntMode::LeakSiteWatch,
        Intent::Mentions,
        id("org-main"),
        vec![src(1)],
    )
    .unwrap();
    assert_eq!(
        run_at(&eng, &bad_intent, &keys, NOW).unwrap_err(),
        RunError::Refused(Refusal::IntentNotAllowed)
    );
    // A fixed limit.
    let limit = Monitor::new(
        id("mon-1"),
        id("eng-1"),
        HuntMode::LeakSiteWatch,
        Intent::HomeAddress,
        id("org-main"),
        vec![src(1)],
    )
    .unwrap();
    assert!(matches!(
        run_at(&eng, &limit, &keys, NOW).unwrap_err(),
        RunError::Refused(Refusal::FixedLimit(_))
    ));
    // Another engagement's monitor, or another engagement's keys.
    let wrong_monitor = Monitor::new(
        id("mon-1"),
        id("eng-2"),
        HuntMode::LeakSiteWatch,
        Intent::LeakListing,
        id("org-main"),
        vec![src(1)],
    )
    .unwrap();
    assert_eq!(
        run_at(&eng, &wrong_monitor, &keys, NOW).unwrap_err(),
        RunError::WrongEngagement
    );
    assert_eq!(
        run_at(&eng, &m, &keys_for("eng-2", 1), NOW).unwrap_err(),
        RunError::WrongEngagement
    );
    // A monitor and keys of eng-2 against the eng-1 file: only the monitor check can see it.
    assert_eq!(
        run_at(&eng, &wrong_monitor, &keys_for("eng-2", 1), NOW).unwrap_err(),
        RunError::WrongEngagement
    );
}

#[test]
fn a_monitor_that_needs_a_person_per_run_cannot_run_unattended() {
    let person = Monitor::new(
        id("mon-p"),
        id("eng-1"),
        HuntMode::PersonExposure,
        Intent::PersonWithOrganization,
        id("person-1"),
        vec![src(1)],
    )
    .unwrap();
    let e = go(&person, &State::default(), &[page(1, "v1", vec![])]).unwrap_err();
    assert_eq!(e, RunError::NeedsApproval);
}

#[test]
fn an_unlisted_or_repeated_source_stops_the_run_before_any_state_change() {
    let m = monitor(&[1, 2]);
    let e = go(
        &m,
        &State::default(),
        &[page(1, "a", vec![]), page(9, "a", vec![])],
    )
    .unwrap_err();
    assert_eq!(e, RunError::UnlistedSource);
    let e = go(
        &m,
        &State::default(),
        &[page(1, "a", vec![]), failed(1, timeout())],
    )
    .unwrap_err();
    assert_eq!(e, RunError::DuplicateObservation);
}

#[test]
fn a_source_the_monitor_no_longer_lists_stays_in_the_state_untouched() {
    let both = monitor(&[1, 2]);
    let first = ok(
        &both,
        &State::default(),
        &[
            page(1, "a", vec![item("a", "x")]),
            page(2, "b", vec![item("b", "y")]),
        ],
    );
    let only_one = monitor(&[1]);
    let second = ok(&only_one, &first.state, &[emptied(1, "a2")]);
    assert_eq!(second.state.sources().len(), 2);
    assert_eq!(codes(&second), ["item_removed"]);
    let kept: Vec<_> = second
        .state
        .sources()
        .iter()
        .filter(|s| first.state.sources().contains(s))
        .collect();
    assert_eq!(kept.len(), 1);
}

#[test]
fn definitions_need_one_to_twenty_distinct_sources() {
    let mk = |n: Vec<OnionAddress>| {
        Monitor::new(
            id("m"),
            id("eng-1"),
            HuntMode::LeakSiteWatch,
            Intent::LeakListing,
            id("org-main"),
            n,
        )
    };
    assert_eq!(mk(vec![]).unwrap_err(), MonitorError::NoSources);
    assert_eq!(
        mk(vec![src(1), src(1)]).unwrap_err(),
        MonitorError::DuplicateSource
    );
    assert_eq!(
        mk((0..21).map(src).collect()).unwrap_err(),
        MonitorError::TooManySources
    );
    assert!(mk((0..20).map(src).collect()).is_ok());
}

#[test]
fn the_same_input_in_any_order_gives_the_same_outcome_and_state_holds_no_text() {
    let m = monitor(&[1, 2, 3]);
    let items = || vec![item("a", "secret-title"), item("b", "y"), item("c", "z")];
    let obs = [
        page(1, "a", items()),
        page(2, "b", items()),
        failed(3, timeout()),
    ];
    let forward = ok(&m, &State::default(), &obs);
    let mut rev_obs = vec![obs[2].clone(), obs[1].clone(), obs[0].clone()];
    rev_obs[1].fetch = match &rev_obs[1].fetch {
        Fetch::Page {
            content,
            items,
            parser_warnings,
            intentionally_empty,
        } => Fetch::Page {
            content: *content,
            items: items.iter().rev().cloned().collect(),
            parser_warnings: *parser_warnings,
            intentionally_empty: *intentionally_empty,
        },
        other => other.clone(),
    };
    assert_eq!(ok(&m, &State::default(), &rev_obs), forward);
    // Keyed by the engagement: another engagement's keys give other hashes.
    let other = run(
        &engagement(),
        &m,
        &keys_for("eng-1", 2),
        &AuditKey::from_bytes([9; 32]),
        &State::default(),
        &obs,
        NOW,
    )
    .unwrap();
    assert_ne!(other.state, forward.state);
    let shown = format!("{:?}", forward.state);
    for text in ["secret-title", ".onion", "example"] {
        assert!(!shown.contains(text), "{text}");
    }
    // Events come sorted by source hash.
    let hashes: Vec<[u8; 16]> = forward.events.iter().map(|e| *e.source()).collect();
    assert!(hashes.windows(2).all(|w| w[0] <= w[1]));
}

#[test]
fn parser_warnings_of_a_read_page_reach_the_coverage_report() {
    let m = monitor(&[1]);
    let warned = Observation {
        source: src(1),
        fetch: Fetch::Page {
            content: Digest::sha256(b"a"),
            items: vec![],
            parser_warnings: 3,
            intentionally_empty: false,
        },
    };
    let o = ok(&m, &State::default(), &[warned]);
    assert_eq!(o.coverage.parser_warnings(), 3);
    assert_eq!(o.coverage.answered(), 1);
}

#[test]
fn the_state_stays_sorted_whichever_source_the_run_touches() {
    let m = monitor(&[1, 2]);
    let first = ok(
        &m,
        &State::default(),
        &[page(1, "a", vec![]), page(2, "b", vec![])],
    );
    // The monitor lists only the touched source, so the other one stays in the state as it was.
    for touched in [1u32, 2] {
        let only = monitor(&[touched]);
        let o = ok(
            &only,
            &first.state,
            &[page(touched, "c", vec![item("k", "v")])],
        );
        let hashes: Vec<[u8; 16]> = o.state.sources().iter().map(|s| s.source).collect();
        assert_eq!(hashes.len(), 2);
        assert!(hashes.windows(2).all(|w| w[0] < w[1]), "touched {touched}");
    }
}

#[test]
fn an_empty_parse_after_known_items_is_a_degraded_parse_and_not_a_removal_of_everything() {
    let m = monitor(&[1]);
    let base = ok(
        &m,
        &State::default(),
        &[page(1, "v1", vec![item("a", "x"), item("b", "y")])],
    );
    // The page was fetched and parsed to nothing, with warnings: the parser lost the layout.
    let broken = Observation {
        source: src(1),
        fetch: Fetch::Page {
            content: Digest::sha256(b"v2"),
            items: vec![],
            parser_warnings: 4,
            intentionally_empty: false,
        },
    };
    let o = ok(&m, &base.state, std::slice::from_ref(&broken));
    assert_eq!(codes(&o), ["parser_degraded"]);
    assert_eq!(o.coverage.failed(), 1);
    assert_eq!(o.coverage.answered(), 0);
    assert_eq!(o.coverage.verdict(0), Verdict::CouldNotLook);
    assert_eq!(o.state.sources()[0].page, base.state.sources()[0].page);
    assert!(o.state.sources()[0].degraded);
    // Raised once, and the old page still stands.
    let again = ok(&m, &o.state, std::slice::from_ref(&broken));
    assert!(again.events.is_empty());
    assert_eq!(again.state.sources()[0].page, base.state.sources()[0].page);
    // A page that is meant to be empty is a read, and now the items are gone.
    let gone = ok(&m, &again.state, &[emptied(1, "v3")]);
    assert_eq!(codes(&gone), ["item_removed", "item_removed"]);
    assert_eq!(gone.coverage.answered(), 1);
    assert!(!gone.state.sources()[0].degraded);
    // Empty after empty, and empty as the first page, are reads.
    let still = ok(&m, &gone.state, &[page(1, "v4", vec![])]);
    assert!(still.events.is_empty());
    assert_eq!(still.coverage.answered(), 1);
    let first = ok(&m, &State::default(), &[page(1, "v1", vec![])]);
    assert_eq!(first.coverage.answered(), 1);
    assert!(first.state.sources()[0].page.is_some());
}

#[test]
fn only_failures_about_the_remote_site_count_toward_source_down() {
    let m = monitor(&[1]);
    let base = ok(
        &m,
        &State::default(),
        &[page(1, "v1", vec![item("a", "x")])],
    );
    let remote = [
        Status::Timeout,
        Status::ServiceUnreachable,
        Status::DescriptorNotFound,
        Status::HttpError,
        Status::BotWall,
        Status::LoginWall,
        Status::QueueOrPowPage,
        Status::UnsupportedContent,
        Status::TooLarge,
    ];
    let local = [
        Status::RefusedPolicy,
        Status::RefusedScope,
        Status::RefusedDenylist,
        Status::RefusedOutboundSecret,
        Status::TorBootstrapping,
        Status::TorUnavailable,
        Status::ApprovalRequired,
    ];
    // `Fetched` and `NotModified` are not failures. Every other status is in one list.
    assert_eq!(remote.len() + local.len() + 2, Status::ALL.len());
    for status in remote {
        let reason = FailReason::Status(status);
        assert!(counts_toward_down(reason), "{status:?}");
        let one = ok(&m, &base.state, &[failed(1, reason)]);
        let two = ok(&m, &one.state, &[failed(1, reason)]);
        assert_eq!(codes(&two), ["source_down"], "{status:?}");
    }
    let mut local_reasons: Vec<FailReason> = local.iter().map(|s| FailReason::Status(*s)).collect();
    local_reasons.extend([FailReason::Budget, FailReason::BreakerOpen]);
    for reason in local_reasons {
        assert!(!counts_toward_down(reason), "{reason:?}");
        let mut state = base.state.clone();
        for _ in 0..(DOWN_AFTER + 3) {
            let o = ok(&m, &state, &[failed(1, reason)]);
            assert!(o.events.is_empty(), "{reason:?}");
            // Not asked, not read: the report says so, and the state does not move.
            assert_eq!(o.coverage.failed(), 1, "{reason:?}");
            assert_eq!(o.coverage.verdict(0), Verdict::CouldNotLook);
            assert_eq!(o.state, base.state, "{reason:?}");
            state = o.state;
        }
    }
    // A local failure between two remote ones neither adds to the count nor clears it.
    let one = ok(&m, &base.state, &[failed(1, timeout())]);
    let between = ok(&m, &one.state, &[failed(1, FailReason::Budget)]);
    assert_eq!(between.state, one.state);
    let two = ok(&m, &between.state, &[failed(1, timeout())]);
    assert_eq!(codes(&two), ["source_down"]);
}

#[test]
fn the_same_content_hash_with_other_items_is_a_degraded_parse_that_keeps_the_old_page() {
    let m = monitor(&[1]);
    let base = ok(
        &m,
        &State::default(),
        &[page(1, "v1", vec![item("a", "x")])],
    );
    // The same text parsed to other items (a parser change, or a bug).
    for items in [vec![item("z", "x")], vec![item("a", "changed")]] {
        let o = ok(&m, &base.state, &[page(1, "v1", items)]);
        assert_eq!(codes(&o), ["parser_degraded"]);
        assert_eq!(o.coverage.failed(), 1);
        assert_eq!(o.state.sources()[0].page, base.state.sources()[0].page);
    }
    // The same text and items is still a skip.
    let same = ok(&m, &base.state, &[page(1, "v1", vec![item("a", "x")])]);
    assert!(same.events.is_empty());
    assert_eq!(same.coverage.answered(), 1);
}

#[test]
fn a_page_with_a_repeated_or_empty_key_is_a_degraded_parse_and_hides_nothing() {
    let m = monitor(&[1]);
    let base = ok(
        &m,
        &State::default(),
        &[page(1, "v1", vec![item("a", "x"), item("b", "y")])],
    );
    let empty_key = RawItem {
        key: Vec::new(),
        fields: vec![],
    };
    for items in [
        vec![item("a", "x"), item("a", "other"), item("b", "y")],
        vec![item("a", "x"), empty_key],
    ] {
        let o = ok(&m, &base.state, &[page(1, "v2", items)]);
        assert_eq!(codes(&o), ["parser_degraded"]);
        assert_eq!(o.state.sources()[0].page, base.state.sources()[0].page);
    }
}

#[test]
fn a_down_source_stays_down_while_its_pages_do_not_parse() {
    let m = monitor(&[1]);
    let base = ok(
        &m,
        &State::default(),
        &[page(1, "v1", vec![item("a", "x")])],
    );
    let one = ok(&m, &base.state, &[failed(1, timeout())]);
    let down = ok(&m, &one.state, &[failed(1, timeout())]);
    assert_eq!(codes(&down), ["source_down"]);
    // A page comes back but is too big to build: still down, and now degraded as well.
    let many: Vec<RawItem> = (0..=MAX_ITEMS)
        .map(|i| item(&format!("k{i}"), "t"))
        .collect();
    let big = ok(&m, &down.state, &[page(1, "v2", many)]);
    assert_eq!(codes(&big), ["parser_degraded"]);
    assert!(big.state.sources()[0].down);
    // The first page that reads brings it up.
    let back = ok(&m, &big.state, &[page(1, "v1", vec![item("a", "x")])]);
    assert_eq!(codes(&back), ["source_up"]);
    assert!(!back.state.sources()[0].down);
}

#[test]
fn every_item_event_carries_the_hash_of_its_own_source() {
    let m = monitor(&[1, 2, 3]);
    let o = ok(
        &m,
        &State::default(),
        &[
            page(1, "p1", vec![item("one-a", "x"), item("one-b", "x")]),
            page(2, "p2", vec![item("two-a", "x")]),
            page(3, "p3", vec![item("three-a", "x"), item("three-b", "x")]),
        ],
    );
    let sources = o.state.sources();
    assert_eq!(sources.len(), 3);
    assert!(sources.windows(2).all(|w| w[0].source != w[1].source));
    assert_eq!(o.events.len(), 5);
    for e in &o.events {
        let Event::Item { source, change } = e else {
            panic!("not an item event");
        };
        let owner = sources.iter().find(|s| s.source == *source).unwrap();
        let page = owner.page.as_ref().unwrap();
        assert!(page.items.iter().any(|i| i.key == change.key()));
        // The item is on no other source's page.
        for other in sources.iter().filter(|s| s.source != *source) {
            let theirs = other.page.as_ref().unwrap();
            assert!(!theirs.items.iter().any(|i| i.key == change.key()));
        }
    }
    // Each source got as many events as it has items.
    for s in sources {
        let n = o.events.iter().filter(|e| e.source() == &s.source).count();
        assert_eq!(n, s.page.as_ref().unwrap().items.len());
    }
}

#[test]
fn a_monitor_that_names_a_term_like_label_is_in_scope_and_runs() {
    // The label of the subject holds its term, so a hunt cannot use it. The monitors file is the
    // operator's, so the monitor can.
    let text = toml(r#""leak_site_watch", "person_exposure""#)
        .replace(r#"id = "org-main""#, r#"id = "example-corp-main""#);
    let eng = Engagement::parse(text.as_bytes(), &SubjectKey::stable([7; 32])).unwrap();
    assert_eq!(eng.id_warnings(), ["subject_label_like_term"]);
    assert!(
        eng.subject("example-corp-main").is_none(),
        "no name for a hunt"
    );
    let by = |reference: &str| {
        Monitor::new(
            id("mon-1"),
            id("eng-1"),
            HuntMode::LeakSiteWatch,
            Intent::LeakListing,
            id(reference),
            vec![src(1)],
        )
        .unwrap()
    };
    let opaque = eng
        .operator_subject("example-corp-main")
        .unwrap()
        .id()
        .to_owned();
    // The operator names it by the label, by the opaque id or by neither (an unknown subject).
    for reference in ["example-corp-main", opaque.as_str()] {
        let m = by(reference);
        assert_eq!(m.check_scope(&eng, NOW), Ok(()), "{reference}");
        let o = run(
            &eng,
            &m,
            &keys_for("eng-1", 1),
            &AuditKey::from_bytes([9; 32]),
            &State::default(),
            &[page(1, "v1", vec![item("a", "x")])],
            NOW,
        );
        assert!(o.is_ok(), "{reference}: {o:?}");
    }
    assert_eq!(
        by("nobody").check_scope(&eng, NOW),
        Err(RunError::Refused(Refusal::UnknownSubject))
    );
    // A prefix, a near miss and another letter case of a real reference name no subject.
    for bad in [
        "example",
        "example-corp-mai",
        "example-corp-main2",
        "example_corp_main",
    ] {
        assert_eq!(
            by(bad).check_scope(&eng, NOW),
            Err(RunError::Refused(Refusal::UnknownSubject)),
            "{bad}"
        );
    }
}
