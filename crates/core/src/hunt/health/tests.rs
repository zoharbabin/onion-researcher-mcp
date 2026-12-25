#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

/// 2026-12-09, one hour in.
const NOW: u64 = 20_796 * 86_400 + 3_600;

fn codes(hits: &[Hit]) -> Vec<&'static str> {
    hits.iter().map(|h| h.code).collect()
}

/// A mixed hex string of 40 characters, built here so no real key sits in the repo.
fn fp(seed: u8) -> String {
    (0..40u8)
        .map(|i| {
            let n = (i.wrapping_mul(7).wrapping_add(seed)) % 16;
            char::from_digit(u32::from(n), 16)
                .unwrap()
                .to_ascii_uppercase()
        })
        .collect()
}

#[test]
fn day_numbers_are_calendar_days_since_the_epoch() {
    let table = [
        (2026, 12, 9, Some(20_796)),
        (2026, 9, 10, Some(20_706)),
        (2024, 2, 29, Some(19_782)),
        (2000, 1, 1, Some(10_957)),
        // Known false: no such day, or outside the years that are read.
        (2023, 2, 29, None),
        (2100, 2, 29, None),
        (2026, 4, 31, None),
        (2026, 13, 1, None),
        (2026, 0, 1, None),
        (2026, 12, 0, None),
        (1999, 12, 31, None),
        (2101, 1, 1, None),
    ];
    for (y, m, d, want) in table {
        assert_eq!(day_number(y, m, d), want, "{y}-{m}-{d}");
    }
}

#[test]
fn dates_are_read_in_iso_and_english_forms() {
    let table = [
        ("2026-12-09", vec![20_796]),
        ("2026/12/09", vec![20_796]),
        ("on 2026-12-09.", vec![20_796]),
        ("9 December 2026", vec![20_796]),
        ("9th of December 2026", vec![20_796]),
        ("December 9, 2026", vec![20_796]),
        ("Dec 9 2026", vec![20_796]),
        ("Sept 9 2026", vec![20_705]),
        ("9 Sept. 2026", vec![20_705]),
        ("DEC 9 2026", vec![20_796]),
        ("2026-09-10 and 2026-12-09", vec![20_706, 20_796]),
    ];
    for (text, want) in table {
        let mut got = dates(text);
        got.sort_unstable();
        assert_eq!(got, want, "{text}");
    }
}

#[test]
fn text_that_is_not_a_date_gives_none() {
    for text in [
        "2026-13-09",
        "2026-02-30",
        "12026-12-09",
        "2026-12-091",
        "2026-12/09",
        "1999-12-09",
        "Dec 2026",
        "December 9 26",
        "9 Decembre 2026",
        "9 December 20266",
        "123 Dec 2026",
        "9 December",
        "version 2026.12.09",
        "",
    ] {
        assert!(dates(text).is_empty(), "{text}");
    }
}

#[test]
fn a_seizure_banner_is_found_by_whole_phrase_and_graded() {
    let table = [
        (
            "This hidden service has been SEIZED. Contact us.",
            Some(Confidence::High),
        ),
        ("Seizure Notice", Some(Confidence::High)),
        (
            "The market was seized by law enforcement last week.",
            Some(Confidence::Low),
        ),
        // Known false.
        ("This site has not been seized.", None),
        ("seizure notices are sent by mail", None),
        ("the seizures of last year", None),
        ("this hidden service has been", None),
        ("nothing to see", None),
    ];
    for (text, want) in table {
        let hits = check(text, Some(NOW), &[]);
        assert_eq!(hits.first().map(|h| h.confidence), want, "{text}");
        if want.is_some() {
            assert_eq!(codes(&hits), [SEIZURE_BANNER], "{text}");
        } else {
            assert!(hits.is_empty(), "{text}: {hits:?}");
        }
    }
}

#[test]
fn a_canary_is_judged_by_its_newest_date_and_the_fixed_limit() {
    let table = [
        ("Warrant canary. Signed 2026-12-09.", None),
        ("Warrant canary. Signed 2026-09-10.", None),
        ("Warrant canary. Signed 2026-09-09.", Some(CANARY_STALE)),
        ("Warrant canary dated 1 January 2026.", Some(CANARY_STALE)),
        ("Warrant canary, no date.", Some(CANARY_UNDATED)),
        // A date in the future is not a fresh canary. One day is allowed for a time zone.
        ("Warrant canary. Signed 2026-12-10.", None),
        ("Warrant canary. Signed 2026-12-11.", Some(CANARY_UNDATED)),
        // The newest date counts.
        ("Warrant canary. 2025-01-01. Updated 2026-12-01.", None),
        ("canary statement: 2026-12-01 and 2020-01-01", None),
        // Known false: no canary name, so no hit, whatever the dates are.
        ("Signed 2020-01-01.", None),
        ("We like canaries. 2020-01-01", None),
        ("a warrant for the canary", None),
    ];
    for (text, want) in table {
        let hits = check(text, Some(NOW), &[]);
        assert_eq!(codes(&hits), want.into_iter().collect::<Vec<_>>(), "{text}");
    }
}

#[test]
fn a_date_far_from_the_canary_name_does_not_count() {
    // The reach is 400 bytes, written as a number here so that a change of it is seen.
    let gap = |n: usize| format!("Warrant canary.{}Signed 2026-12-09.", " ".repeat(n));
    assert_eq!(CANARY_REACH, 400);
    assert_eq!(codes(&check(&gap(450), Some(NOW), &[])), [CANARY_UNDATED]);
    assert!(check(&gap(360), Some(NOW), &[]).is_empty());
}

#[test]
fn without_a_clock_the_age_is_not_judged() {
    assert!(check("Warrant canary. 2020-01-01", None, &[]).is_empty());
    assert_eq!(
        codes(&check("Warrant canary.", None, &[])),
        [CANARY_UNDATED]
    );
}

#[test]
fn the_canary_hit_points_at_the_name() {
    let text = "Intro text. Warrant canary. 2020-01-01";
    let hit = &check(text, Some(NOW), &[])[0];
    assert_eq!(text.get(hit.span.clone()), Some("Warrant canary"));
}

#[test]
fn a_key_that_is_not_listed_is_found_and_a_listed_one_is_not() {
    let (a, b) = (fp(1), fp(9));
    assert_ne!(a, b);
    let pins = vec![a.clone()];
    let page_with = |k: &str| format!("Our PGP fingerprint: {k}");
    let table = [
        (page_with(&b), vec![KEY_NOT_LISTED]),
        (page_with(&a), vec![]),
        (page_with(&a.to_ascii_lowercase()), vec![]),
        // The page shows a listed key and another one: not flagged.
        (
            format!("PGP fingerprint {a} and PGP fingerprint {b}"),
            vec![],
        ),
        // Known false: no fingerprint word, so a 40 hex string may be a hash and is not read.
        (format!("checksum {b}"), vec![]),
        (String::from("no key here"), vec![]),
    ];
    for (text, want) in table {
        assert_eq!(codes(&check(&text, Some(NOW), &pins)), want, "{text}");
    }
    // With nothing listed there is nothing to compare with.
    assert!(check(&page_with(&b), Some(NOW), &[]).is_empty());
}

#[test]
fn a_grouped_fingerprint_is_compared_as_the_same_key() {
    let a = fp(3);
    let grouped: Vec<&str> = (0..10).map(|i| &a[i * 4..i * 4 + 4]).collect();
    let page = format!("PGP {}", grouped.join(" "));
    assert!(check(&page, Some(NOW), std::slice::from_ref(&a)).is_empty());
    assert_eq!(codes(&check(&page, Some(NOW), &[fp(4)])), [KEY_NOT_LISTED]);
}

#[test]
fn the_key_hit_span_stays_on_char_boundaries_and_is_bounded() {
    let text = format!("Ünï PGP fingerprint {}", fp(5));
    let hits = check(&text, Some(NOW), &[fp(6)]);
    assert_eq!(hits.len(), 1);
    let span = hits[0].span.clone();
    assert!(span.len() <= 40);
    assert!(text.get(span).is_some());
}

#[test]
fn listed_fingerprints_are_normalized_or_refused() {
    let a = fp(2);
    let spaced: String = a
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ");
    let table = [
        (a.clone(), Some(a.clone())),
        (a.to_ascii_lowercase(), Some(a.clone())),
        (format!("0x{a}"), Some(a.clone())),
        (spaced, Some(a.clone())),
        // Known false.
        (a[..39].to_owned(), None),
        (format!("{a}0"), None),
        (format!("{}G", &a[..39]), None),
        (String::new(), None),
        (String::from("Project Falcon"), None),
    ];
    for (listed, want) in table {
        assert_eq!(normalize_fingerprint(&listed), want, "{listed}");
    }
}

#[test]
fn the_codes_round_trip_through_their_index() {
    for code in CODES {
        assert_eq!(code_of(code_index(code)), Some(code));
    }
    assert_eq!(code_of(4), None);
}

#[test]
fn the_checks_are_deterministic_and_in_page_order() {
    let text = format!(
        "Warrant canary 2020-01-01. This site has been seized. PGP fingerprint {}",
        fp(7)
    );
    let a = check(&text, Some(NOW), &[fp(8)]);
    assert_eq!(a, check(&text, Some(NOW), &[fp(8)]));
    assert_eq!(codes(&a), [CANARY_STALE, SEIZURE_BANNER, KEY_NOT_LISTED]);
    assert!(a.windows(2).all(|w| w[0].span.start <= w[1].span.start));
}

/// White space of any kind, a hyphen or an underscore between the words of a phrase is one
/// space. The span covers the page text, not the folded text.
#[test]
fn a_phrase_is_found_across_white_space_hyphens_and_underscores() {
    let table = [
        (
            "This hidden service has\nbeen seized.",
            Some(Confidence::High),
        ),
        ("This  site\thas   been seized", Some(Confidence::High)),
        (
            "this\r\nwebsite\r\n has been seized",
            Some(Confidence::High),
        ),
        ("this-domain-has-been-seized", Some(Confidence::High)),
        ("this_site_has_been_seized", Some(Confidence::High)),
        ("SEIZURE\u{a0}NOTICE", Some(Confidence::High)),
        ("seized\nby law\n enforcement", Some(Confidence::Low)),
        ("taken down  by law enforcement", Some(Confidence::Low)),
        // Known false: a word between the words, and a part of a word.
        ("this site has not been seized", None),
        ("this site hasbeen seized", None),
        ("seizurenotice", None),
        ("this sites has been seized", None),
    ];
    for (text, want) in table {
        let hits = check(text, Some(NOW), &[]);
        let got = hits.iter().find(|h| h.code == SEIZURE_BANNER);
        assert_eq!(got.map(|h| h.confidence), want, "{text:?}");
    }
    // The span is in the page text: it starts at the first letter and ends at the last.
    let text = "intro\n\nThis site has\n\n  been   seized.\n";
    let hit = &check(text, Some(NOW), &[])[0];
    assert_eq!(
        text.get(hit.span.clone()),
        Some("This site has\n\n  been   seized")
    );
}

#[test]
fn a_canary_is_found_under_its_hyphen_underscore_and_line_break_names() {
    for name in [
        "warrant canary",
        "Warrant-Canary",
        "warrant_canary",
        "warrant\ncanary",
        "WARRANT  CANARY",
        "canary-statement",
        "canary_message",
    ] {
        let old = format!("{name}: 2020-01-01");
        assert_eq!(
            codes(&check(&old, Some(NOW), &[])),
            [CANARY_STALE],
            "{name}"
        );
        let fresh = format!("{name}: 2026-12-01");
        assert!(check(&fresh, Some(NOW), &[]).is_empty(), "{name}");
        assert_eq!(
            codes(&check(&format!("{name}."), Some(NOW), &[])),
            [CANARY_UNDATED],
            "{name}"
        );
    }
    // Known false: a name that is not one.
    for text in [
        "warrantcanary 2020-01-01",
        "the warrant-less canary",
        "canary-cage",
    ] {
        assert!(check(text, Some(NOW), &[]).is_empty(), "{text}");
    }
}

#[test]
fn every_canary_name_of_a_page_counts_not_the_first_few() {
    // Seven mentions: the first six hold an old date, the last one a fresh date.
    let mut text = String::new();
    for _ in 0..6 {
        text.push_str("Warrant canary 2020-01-01.");
        text.push_str(&" ".repeat(CANARY_REACH * 3));
    }
    text.push_str("Warrant canary 2026-12-01.");
    assert!(check(&text, Some(NOW), &[]).is_empty());
    // The same page without the fresh one is stale.
    let stale = text.replace("2026-12-01", "2020-02-02");
    assert_eq!(codes(&check(&stale, Some(NOW), &[])), [CANARY_STALE]);
}
