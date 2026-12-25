//! Tests for the audit fixes: ids with the word `onion`, the anchor, the cap of hunts and lists,
//! and the cases that mutation testing showed no test held.

use super::*;
use crate::grading::claims::CheckKind;
use crate::selfcheck::{Item, Results, State};

fn start() -> Event {
    Event {
        mode: Some(Mode::Strict),
        ..Event::new(1_000, SESSION, Kind::ConfigBound)
    }
}

fn end(t: u64) -> Event {
    Event {
        mode: Some(Mode::Strict),
        ..Event::new(t, SESSION, Kind::SessionEnd)
    }
}

fn nothing_found() -> HuntResultFact {
    HuntResultFact {
        outcome: Reason::new("nothing_found"),
        sources_tried: 0,
        sources_answered: 0,
        sources_not_tried: 0,
        pages_incomplete: 0,
        findings: 0,
        findings_listed: 0,
        pages_flagged: 0,
        regions_withheld: 0,
        complete: true,
        warnings: CodeList::new([]),
    }
}

fn hunt_call(t: u64, run: u32) -> Event {
    Event {
        tool: Some(Tool::Hunt),
        mode: Some(Mode::Strict),
        hunt: Some(hunt_fact(run, Some(nothing_found()))),
        ..Event::new(t, SESSION, Kind::ToolCall)
    }
}

fn md_of(events: &[Event]) -> (Report, String) {
    let (lines, head) = lines_of(events);
    let r = report_of(&lines, Some(head));
    let md = r.to_markdown();
    (r, md)
}

// ---------------------------------------------------------------------------------------------
// Ids

#[test]
fn a_hunt_with_the_word_onion_in_its_ids_is_intact_and_listed() {
    let events: Vec<Event> = session_events()
        .into_iter()
        .map(|mut e| {
            if let Some(mut h) = e.hunt {
                h.engagement = Label::new("onion-watch-2027").unwrap();
                h.subject = Label::new("own-onion").unwrap();
                e.hunt = Some(h);
            }
            e
        })
        .collect();
    let (r, md) = md_of(&events);
    assert_eq!(r.integrity.trust, Trust::Intact, "{:?}", r.integrity);
    assert_eq!(r.hunts_total, 2);
    assert_eq!(r.hunts[0].subject, "own-onion");
    assert_eq!(r.hunts[0].engagement, "onion-watch-2027");
    assert!(
        md.contains("`onion-watch-2027`") && md.contains("`own-onion`"),
        "{md}"
    );
    assert!(r.to_json().contains("\"subject_id\":\"own-onion\""));
}

#[test]
fn an_id_that_is_a_real_address_shape_is_still_unreadable() {
    let run50 = "a".repeat(50);
    for bad in [run50.as_str(), "x.onion", "x.ONION"] {
        let lines = forged(&[(
            "\"subject\":\"org-main\"",
            &format!("\"subject\":\"{bad}\""),
        )]);
        let r = report_of(&lines, None);
        assert!(problems_of(&r).contains(&"unreadable_lines"), "{bad}");
        assert!(!all_output(&r).contains(bad), "{bad}");
    }
    // One character short of the run is a plain id.
    let run49 = "a".repeat(49);
    let lines = forged(&[(
        "\"subject\":\"org-main\"",
        &format!("\"subject\":\"{run49}\""),
    )]);
    assert!(!problems_of(&report_of(&lines, None)).contains(&"unreadable_lines"));
}

// ---------------------------------------------------------------------------------------------
// Anchor

/// Flips one character of the last line (`session_end`) to another one the reader accepts.
fn flip(line: &str, at: usize) -> String {
    let mut b = line.as_bytes().to_vec();
    b[at] = if b[at] == b'1' { b'2' } else { b'1' };
    String::from_utf8(b).unwrap()
}

#[test]
fn no_head_to_compare_is_intact_unanchored_and_never_intact() {
    let (lines, head) = lines_of(&session_events());
    let last = lines.len() - 1;
    // Seven places in the session_end line: four digits of the time, three of the session.
    let t_at = lines[last].find("\"t\":").unwrap() + 4;
    let s_at = lines[last].find("\"session\":\"").unwrap() + 11;
    let places = [
        t_at + 2,
        t_at + 5,
        t_at + 8,
        t_at + 11,
        s_at,
        s_at + 7,
        s_at + 15,
    ];
    let mut variants = vec![lines.clone()];
    for at in places {
        let mut l = lines.clone();
        l[last] = flip(&l[last], at);
        assert_ne!(l[last], lines[last], "place {at}");
        variants.push(l);
    }
    for (n, l) in variants.iter().enumerate() {
        // Without a head line, the lines agree with each other and nothing more is known.
        let r = report_of(l, None);
        assert_eq!(r.integrity.trust, Trust::IntactUnanchored, "variant {n}");
        assert_eq!(r.integrity.anchor, Anchor::None, "variant {n}");
        assert!(r.integrity.problems.is_empty(), "variant {n}");
        // With the head line of the original, a changed last line is caught.
        let r = report_of(l, Some(head));
        if n == 0 {
            assert_eq!(r.integrity.trust, Trust::Intact);
        } else {
            assert_eq!(r.integrity.trust, Trust::Damaged, "variant {n}");
            assert_eq!(problems_of(&r), ["head_line_mismatch"], "variant {n}");
        }
    }
}

#[test]
fn a_session_with_the_live_head_and_a_file_with_a_head_line_are_anchored() {
    let (lines, head) = lines_of(&session_events());
    let r = report_of(&lines, Some(head));
    assert_eq!(
        (r.integrity.trust, r.integrity.anchor),
        (Trust::Intact, Anchor::HeadLine)
    );
    let mut events = session_events();
    events.pop();
    let (lines, head) = lines_of(&events);
    let mut inp = input(Origin::Session, &lines, None);
    inp.expected_head = Some(head);
    let r = build(&inp);
    assert_eq!(
        (r.integrity.trust, r.integrity.anchor),
        (Trust::Intact, Anchor::LiveHead)
    );
}

#[test]
fn the_trust_and_anchor_come_first_and_an_unanchored_report_says_so_in_both_forms() {
    let (lines, head) = lines_of(&session_events());
    let anchored = report_of(&lines, Some(head));
    let md = anchored.to_markdown();
    let top: Vec<&str> = md.lines().take(3).collect();
    assert_eq!(top[0], "trust: intact");
    assert_eq!(top[1], "anchor: head_line");
    assert!(!md.contains("not anchored"), "{md}");
    assert!(anchored.to_json().starts_with(
        "{\"kind\":\"onion_report\",\"trust\":\"intact\",\"anchor\":\"head_line\",\"banner\":null,"
    ));

    let loose = report_of(&lines, None);
    let md = loose.to_markdown();
    let top: Vec<&str> = md.lines().take(3).collect();
    assert_eq!(top[0], "trust: intact_unanchored");
    assert_eq!(top[1], "anchor: none");
    assert_eq!(
        top[2],
        "not anchored: edits to the last line cannot be detected"
    );
    let json = loose.to_json();
    assert!(
        json.starts_with(
            "{\"kind\":\"onion_report\",\"trust\":\"intact_unanchored\",\"anchor\":\"none\",\"banner\":\"not anchored: edits to the last line cannot be detected\","
        ),
        "{json}"
    );
    // A damaged or incomplete report with no head compared says it too.
    let cut = &lines[..lines.len() - 1];
    let md = report_of(cut, None).to_markdown();
    assert!(
        md.starts_with("trust: incomplete\nanchor: none\nnot anchored"),
        "{md}"
    );
}

// ---------------------------------------------------------------------------------------------
// Caps

#[test]
fn the_newest_hunts_are_listed_and_the_oldest_are_counted() {
    let mut events = vec![start()];
    for run in 1..=21u32 {
        events.push(hunt_call(1_000 + u64::from(run), run));
    }
    events.push(end(5_000));
    let (r, md) = md_of(&events);
    assert_eq!(r.hunts_total, 21);
    assert_eq!(r.hunts.len(), MAX_HUNTS_LISTED);
    assert_eq!(r.hunts_not_listed, 1);
    assert_eq!(r.hunts.first().map(|h| h.run), Some(2));
    assert_eq!(r.hunts.last().map(|h| h.run), Some(21));
    assert!(md.contains("Older hunts not listed: 1."), "{md}");
    assert!(!md.contains("### Hunt 1:"), "{md}");
    assert!(md.contains("### Hunt 21:"), "{md}");
    // Exactly at the cap nothing is left out and no note is made.
    let mut events = vec![start()];
    for run in 1..=20u32 {
        events.push(hunt_call(1_000 + u64::from(run), run));
    }
    events.push(end(5_000));
    let (r, md) = md_of(&events);
    assert_eq!((r.hunts.len(), r.hunts_not_listed), (20, 0));
    assert!(!md.contains("Older hunts"), "{md}");
}

#[test]
fn the_newest_hunt_is_the_last_in_the_trail_whatever_its_run_number_or_session() {
    let mut events = vec![start()];
    // The run numbers go down, and the last hunt is from another session.
    for (i, run) in (1..=20u32).rev().enumerate() {
        events.push(hunt_call(1_000 + i as u64, run + 100));
    }
    events.push(Event {
        session: OTHER_SESSION,
        ..hunt_call(2_000, 1)
    });
    let (lines, _) = lines_of(&events);
    let r = report_of(&lines, None);
    assert_eq!(r.hunts_total, 21);
    let newest = r.hunts.last().unwrap();
    assert_eq!(
        (newest.session.as_str(), newest.run),
        ("2222222222222222", 1)
    );
    // The oldest is the first hunt of the trail: run 120.
    assert!(r.hunts.iter().all(|h| h.run != 120));
}

#[test]
fn a_hunt_with_one_source_or_one_finding_over_the_cap_says_so() {
    for (what, sources, findings) in [
        ("sources", MAX_SOURCES_LISTED + 1, 0),
        ("findings", 0, MAX_FINDINGS_LISTED + 1),
    ] {
        let mut events = vec![start()];
        for n in 0..sources {
            events.push(Event {
                tool: Some(Tool::Hunt),
                host: Some(HostHash::new(&KEY, &format!("s{n}"))),
                hunt: Some(hunt_fact(1, None)),
                source: Some(source_fact(true)),
                ..Event::new(2_000 + n as u64, SESSION, Kind::HuntSource)
            });
        }
        for n in 0..findings {
            events.push(Event {
                tool: Some(Tool::Hunt),
                host: Some(host(1)),
                hunt: Some(hunt_fact(1, None)),
                finding: Some(finding_fact(u8::try_from(n).unwrap())),
                ..Event::new(2_000 + n as u64, SESSION, Kind::HuntFinding)
            });
        }
        events.push(end(9_000));
        let (r, md) = md_of(&events);
        let h = &r.hunts[0];
        assert_eq!(
            (h.sources_not_listed, h.findings_not_listed),
            (sources.min(1), findings.min(1)),
            "{what}"
        );
        assert!(
            md.contains(&format!("Cap: 30 {what} are listed. Not listed: 1.")),
            "{what}: {md}"
        );
        let key = format!("\"{what}_not_listed\":1");
        assert!(r.to_json().contains(&key), "{what}");
    }
    // At the cap exactly there is no note.
    let mut events = vec![start()];
    for n in 0..MAX_SOURCES_LISTED {
        events.push(Event {
            tool: Some(Tool::Hunt),
            host: Some(HostHash::new(&KEY, &format!("s{n}"))),
            hunt: Some(hunt_fact(1, None)),
            source: Some(source_fact(true)),
            ..Event::new(2_000 + n as u64, SESSION, Kind::HuntSource)
        });
    }
    let (_, md) = md_of(&events);
    assert!(!md.contains("Cap:"), "{md}");
}

#[test]
fn a_list_that_a_cap_cuts_says_how_many_it_left_out() {
    let mut events = vec![start()];
    // 52 sessions in all, 51 engines on, and 51 subjects of one engagement.
    for n in 0..51u8 {
        events.push(Event {
            session: SessionId::from_bytes([n + 100; 8]),
            ..Event::new(2_000 + u64::from(n), SESSION, Kind::BreakerChange)
        });
        let engine: &'static str = Box::leak(format!("engine_{n}").into_boxed_str());
        events.push(Event {
            reason: Some(Reason::new(engine)),
            ..Event::new(3_000 + u64::from(n), SESSION, Kind::EngineEnabled)
        });
        let mut h = hunt_fact(u32::from(n) + 1, Some(nothing_found()));
        h.subject = Label::new(&format!("subject-{n}")).unwrap();
        events.push(Event {
            tool: Some(Tool::Hunt),
            hunt: Some(h),
            ..Event::new(4_000 + u64::from(n), SESSION, Kind::ToolCall)
        });
    }
    let (r, md) = md_of(&events);
    assert_eq!(r.sessions_total, 52);
    assert_eq!(r.sessions.len(), 50);
    assert!(md.contains("| Sessions in the trail | 52 |"), "{md}");
    assert_eq!(r.engagements[0].subjects.len(), 50);
    assert_eq!(r.engagements[0].subjects_not_listed, 1);
    assert!(
        md.contains(
            "Cap: 50 subjects are listed for the engagement `Eng.2027-001`. Not listed: 1."
        ),
        "{md}"
    );
    assert_eq!(r.policy.engines_enabled.len(), 50);
    assert_eq!(r.policy.engines_not_listed, 1);
    assert!(
        md.contains("Cap: 50 search engines are listed. Not listed: 1."),
        "{md}"
    );
    let json = r.to_json();
    for key in [
        "\"sessions\":52",
        "\"subjects_not_listed\":1",
        "\"engines_not_listed\":1",
    ] {
        assert!(json.contains(key), "{key}");
    }
    // 50 of each is not over the cap.
    let events: Vec<Event> = events
        .into_iter()
        .filter(|e| e.time_ms % 1000 != 50)
        .collect();
    let (r, md) = md_of(&events);
    assert_eq!(
        (
            r.engagements[0].subjects_not_listed,
            r.policy.engines_not_listed
        ),
        (0, 0)
    );
    assert!(
        !md.contains("subjects are listed") && !md.contains("search engines are listed"),
        "{md}"
    );
}

// ---------------------------------------------------------------------------------------------
// What the report adds up

#[test]
fn severities_are_counted_in_the_order_info_low_medium_high() {
    let mut events = vec![start()];
    let mut seed = 0u8;
    for (severity, n) in [("info", 1), ("low", 2), ("medium", 3), ("high", 4)] {
        for _ in 0..n {
            seed += 1;
            events.push(Event {
                tool: Some(Tool::Hunt),
                host: Some(host(1)),
                hunt: Some(hunt_fact(1, None)),
                finding: Some(FindingFact {
                    severity: Reason::new(severity),
                    ..finding_fact(seed)
                }),
                ..Event::new(2_000 + u64::from(seed), SESSION, Kind::HuntFinding)
            });
        }
    }
    let (r, md) = md_of(&events);
    assert_eq!(r.severities, [1, 2, 3, 4]);
    assert_eq!(r.findings_total, 10);
    assert!(
        md.contains("| By severity (info, low, medium, high) | 1 / 2 / 3 / 4 |"),
        "{md}"
    );
    assert!(
        r.to_json()
            .contains("\"severities\":{\"info\":1,\"low\":2,\"medium\":3,\"high\":4}")
    );
}

#[test]
fn the_budget_is_the_one_of_the_last_line_that_carries_one() {
    let mut events = vec![start()];
    let with = |t: u64, requests: u32, run: u32| Event {
        tool: Some(Tool::Status),
        budget: Some(Left {
            requests,
            new_hosts: 3,
            bytes: 7_000,
        }),
        hunt: (run > 0).then(|| hunt_fact(run, None)),
        ..Event::new(t, SESSION, Kind::ToolCall)
    };
    events.push(with(2_000, 9, 1));
    events.push(with(3_000, 6, 1));
    // A later line with no budget does not clear it, and it does not belong to the hunt.
    events.push(Event {
        tool: Some(Tool::Status),
        ..Event::new(4_000, SESSION, Kind::ToolCall)
    });
    events.push(end(5_000));
    let (r, md) = md_of(&events);
    assert_eq!(r.budget.unwrap().requests, 6);
    assert_eq!(r.hunts[0].budget.unwrap().requests, 6);
    assert!(
        md.contains(
            "Budget left at the last line that shows it: requests 6 / new hosts 3 / bytes 7000."
        ),
        "{md}"
    );
    assert!(
        md.contains("| Budget left after the hunt | requests 6 / new hosts 3 / bytes 7000 |"),
        "{md}"
    );
    assert!(
        r.to_json()
            .contains("\"budget\":{\"requests_left\":6,\"new_hosts_left\":3,\"bytes_left\":7000}")
    );
}

#[test]
fn the_latest_state_of_each_self_check_item_wins() {
    let mut first = Results::pending();
    first.set(Item::NonRoot, State::Fail);
    first.set(Item::ReadOnlyRoot, State::Pass);
    let mut second = first;
    second.set(Item::NonRoot, State::Pass);
    second.set(Item::ReadOnlyRoot, State::Fail);
    let events = vec![
        start(),
        Event {
            checks: Some(first),
            ..Event::new(2_000, SESSION, Kind::SelfCheck)
        },
        Event {
            checks: Some(second),
            ..Event::new(3_000, SESSION, Kind::SelfCheck)
        },
        end(4_000),
    ];
    let (r, md) = md_of(&events);
    let state = |item: Item| {
        r.self_check
            .iter()
            .find(|(i, _)| *i == item.code())
            .map(|(_, s)| *s)
    };
    assert_eq!(state(Item::NonRoot), Some("pass"));
    assert_eq!(state(Item::ReadOnlyRoot), Some("fail"));
    assert!(
        md.contains(&format!("| `{}` | `pass` |", Item::NonRoot.code())),
        "{md}"
    );
    assert!(
        md.contains(&format!("| `{}` | `fail` |", Item::ReadOnlyRoot.code())),
        "{md}"
    );
}

#[test]
fn the_markdown_lists_the_checks_that_ran_and_the_ones_that_did_not() {
    let (lines, head) = lines_of(&session_events());
    let md = report_of(&lines, Some(head)).to_markdown();
    let row = md
        .lines()
        .find(|l| l.starts_with("| `abababababababababababababababab` |"))
        .unwrap_or_else(|| panic!("{md}"));
    let cells: Vec<&str> = row.split(" | ").collect();
    let not_run: Vec<String> = CheckKind::ALL
        .iter()
        .map(|k| k.code())
        .filter(|c| *c != "subject_match")
        .map(|c| format!("`{c}`"))
        .collect();
    assert_eq!(cells[6], "`subject_match`", "{row}");
    assert_eq!(cells[7], not_run.join(" "), "{row}");
}

// ---------------------------------------------------------------------------------------------
// The reader

#[test]
fn a_line_of_8192_bytes_is_read_and_one_of_8193_is_not() {
    let base = lines_of(&[start()]).0.remove(0);
    let pad_to = |n: usize| {
        // `,"pad":""` is 10 bytes, and the base ends with `}`.
        let body = &base[..base.len() - 1];
        let fill = n - body.len() - ",\"pad\":\"\"}".len();
        format!("{body},\"pad\":\"{}\"}}", "x".repeat(fill))
    };
    assert_eq!(pad_to(MAX_LINE_BYTES).len(), MAX_LINE_BYTES);
    assert!(read_line(&pad_to(MAX_LINE_BYTES)).is_some());
    assert!(read_line(&pad_to(MAX_LINE_BYTES + 1)).is_none());
}

#[test]
fn a_code_is_lower_case_letters_digits_and_underscores_of_one_to_forty() {
    let ok40 = "a".repeat(40);
    for good in ["timeout", "a", "a_1", ok40.as_str()] {
        let lines = forged(&[(
            "\"failure\":\"timeout\"",
            &format!("\"failure\":\"{good}\""),
        )]);
        assert!(
            !problems_of(&report_of(&lines, None)).contains(&"unreadable_lines"),
            "{good}"
        );
    }
    for bad in ["", "Timeout", "timeOut", "time-out", "time out", "time.out"] {
        let lines = forged(&[("\"failure\":\"timeout\"", &format!("\"failure\":\"{bad}\""))]);
        assert!(
            problems_of(&report_of(&lines, None)).contains(&"unreadable_lines"),
            "{bad:?}"
        );
    }
}

#[test]
fn safe_keeps_a_small_alphabet_and_replaces_the_rest() {
    assert_eq!(render::safe("aZ09.:_+-"), "aZ09.:_+-");
    for (from, to) in [
        ("`", "_"),
        ("[", "_"),
        ("]", "_"),
        ("(", "_"),
        (")", "_"),
        ("|", "_"),
        ("<", "_"),
        (">", "_"),
        ("\"", "_"),
        ("'", "_"),
        (" ", "_"),
        ("\n", "_"),
        ("\u{e9}", "_"),
        ("a`b|c[d](e)", "a_b_c_d__e_"),
    ] {
        assert_eq!(render::safe(from), to, "{from:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// The sanitizer pass

#[test]
fn both_forms_pass_the_sanitizer_and_it_changes_nothing_in_them() {
    let (lines, head) = lines_of(&session_events());
    let r = report_of(&lines, Some(head));
    let before = render::SEALED.with(std::cell::Cell::get);
    let md = r.to_markdown();
    let after_md = render::SEALED.with(std::cell::Cell::get);
    let json = r.to_json();
    let after_json = render::SEALED.with(std::cell::Cell::get);
    assert_eq!(after_md, before + 1, "Markdown is sealed once");
    assert_eq!(after_json, after_md + 1, "JSON is sealed once");
    // The 64-hex chain head stays: the pass has no blob stage.
    assert!(md.contains(&head.to_hex()) && json.contains(&head.to_hex()));
    for text in [&md, &json] {
        assert_eq!(&sanitize::sanitize_without_blobs(text).text, text);
    }
    // Hostile lines make no difference to what is left for the pass.
    let lines = forged(&[(
        "\"reason\":\"mode_not_allowed\"",
        "\"reason\":\"<script>[x](http://h.test/p)\"",
    )]);
    let r = report_of(&lines, None);
    for text in [r.to_markdown(), r.to_json()] {
        assert_eq!(sanitize::sanitize_without_blobs(&text).text, text);
    }
}

#[test]
fn the_seal_removes_what_the_sanitizer_removes() {
    let hostile = "<b>x</b> [a](http://h.test/p) \u{202e}y\u{1b}[31m";
    let sealed = render::seal(hostile);
    assert_ne!(sealed, hostile);
    for gone in ["<b>", "http://", "\u{202e}", "\u{1b}"] {
        assert!(!sealed.contains(gone), "{gone:?} in {sealed:?}");
    }
}
