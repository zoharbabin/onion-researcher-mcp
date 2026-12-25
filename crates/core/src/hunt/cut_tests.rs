//! What a window may show of a number or a planted token (plan 11, 15; controls HNT-01, HNT-02).
//! Every value is synthetic and built at run time.

use super::modes_tests::{ctx, engagement, key, pay_plan, secret_plan};
use super::*;
use crate::redact::luhn_ok;

/// A small deterministic generator, so a failure repeats.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap()
    }
}

/// A number of `len` digits with the given prefix and random digits, that passes the check or
/// fails it.
fn number(prefix: &str, len: usize, rng: &mut Rng, valid: bool) -> String {
    let mut d: Vec<u8> = prefix.bytes().collect();
    while d.len() < len - 1 {
        d.push(b'0' + u8::try_from(rng.next() % 10).unwrap());
    }
    d.push(b'0');
    for check in b'0'..=b'9' {
        *d.last_mut().unwrap() = check;
        if luhn_ok(&d) == valid {
            break;
        }
    }
    String::from_utf8(d).unwrap()
}

/// The ways a page writes a number: plain, with a joiner between groups of 4, in full-width
/// digits, as numeric entities and with a named entity as the joiner.
fn written(n: &str, form: usize) -> String {
    let groups = |sep: &str| {
        n.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(sep)
    };
    match form % 13 {
        0 => n.to_owned(),
        1 => groups(" "),
        2 => groups("-"),
        3 => groups("."),
        4 => groups("\n"),
        5 => groups("\t"),
        6 => groups("  "),
        7 => groups("/"),
        8 => groups(", "),
        9 => n
            .chars()
            .map(|c| char::from_u32(0xFF10 + c.to_digit(10).unwrap()).unwrap())
            .collect(),
        10 => n.chars().map(|c| format!("&#{};", u32::from(c))).collect(),
        11 => groups("&nbsp;"),
        _ => groups("\u{a0}"),
    }
}

/// The ASCII digits of `text`, in order.
fn digits_of(text: &str) -> String {
    text.chars().filter(char::is_ascii_digit).collect()
}

/// The digits that a masked excerpt may show of `number`: none past the prefix. Checks every
/// run of 5 digits of the number after the prefix. A run that also stands in `allowed` (the
/// prefix, repeated, as the masks put it) is skipped.
fn assert_no_tail(excerpt: &str, number: &str, prefix_len: usize, allowed: &str) {
    let shown = digits_of(excerpt);
    let tail = number.get(prefix_len..).unwrap();
    for i in 0..tail.len().saturating_sub(4) {
        let gram = &tail[i..i + 5];
        assert!(
            allowed.contains(gram) || !shown.contains(gram),
            "{gram} of {number} is in {excerpt:?}"
        );
    }
}

const ALLOWED: &str = "411111411111411111411111";

// ----------------------------------------------------------------- the blocker: cut numbers

/// An owned number that the window of another hit cuts at its start, at its end, or at both
/// ends, owned or not, with the second hit at every distance.
#[test]
fn a_window_that_cuts_a_number_never_shows_its_tail() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(7);
    let mut checked = 0;
    for gap in 60..=200 {
        for (first_owned, second_owned) in [(true, true), (false, true), (true, false)] {
            for form in [0usize, 1, 2, 4, 9, 10] {
                let prefix = |owned| if owned { "411111" } else { "522222" };
                let a = number(prefix(first_owned), 16, &mut rng, true);
                let b = number(prefix(second_owned), 16, &mut rng, true);
                let page = format!(
                    "{}{}{}",
                    written(&a, form),
                    " ".repeat(gap),
                    written(&b, form)
                );
                // The same page, the other way round, and with text on both sides.
                let flipped = format!(
                    "{}{}{}",
                    written(&b, form),
                    " ".repeat(gap),
                    written(&a, form)
                );
                for text in [page, flipped] {
                    let an = plan.analyze(&text).unwrap();
                    for m in &an.matches {
                        for (n, owned) in [(&a, first_owned), (&b, second_owned)] {
                            if owned {
                                assert_no_tail(&m.excerpt, n, 6, ALLOWED);
                            } else {
                                assert_no_tail(&m.excerpt, n, 0, ALLOWED);
                            }
                        }
                        checked += 1;
                    }
                }
            }
        }
    }
    assert!(checked > 1500, "{checked}");
}

/// Many generated pages with owned and unowned numbers, valid and not, written in every form, at
/// random distances: no excerpt holds more than the prefix of a number that is owned, and none
/// holds a digit of a card that is not owned.
#[test]
fn no_excerpt_ever_holds_more_than_the_prefix_of_any_number() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(2027);
    let (mut matches, mut pages) = (0, 0);
    for _ in 0..3000 {
        let mut text = String::new();
        let mut owned: Vec<String> = Vec::new();
        let mut cards: Vec<String> = Vec::new();
        // At least one owned valid number, so that the page has a hit.
        let count = 2 + rng.next() % 4;
        for i in 0..count {
            let kind = if i == 0 { 0 } else { rng.next() % 4 };
            let len = 13 + rng.next() % 7;
            let n = match kind {
                0 => number("411111", len, &mut rng, true),
                1 => number("411111", len, &mut rng, false),
                2 => number("522222", len, &mut rng, true),
                _ => number("522222", len, &mut rng, false),
            };
            let form = rng.next();
            text.push_str(&" ".repeat(rng.next() % 220));
            text.push_str(["sold ", "dump: ", "", "cc "][rng.next() % 4]);
            match kind {
                0 | 1 => owned.push(n.clone()),
                2 => cards.push(n.clone()),
                // A number that is no card and not owned stays as it is: not part of the check.
                _ => {
                    text.push_str("order none");
                    continue;
                }
            }
            text.push_str(&written(&n, form));
        }
        text.push_str(&" ".repeat(rng.next() % 150));
        let a = plan.analyze(&text).unwrap();
        pages += 1;
        for m in &a.matches {
            matches += 1;
            for n in &owned {
                assert_no_tail(&m.excerpt, n, 6, ALLOWED);
            }
            for n in &cards {
                assert_no_tail(&m.excerpt, n, 0, ALLOWED);
            }
        }
    }
    assert_eq!(pages, 3000);
    assert!(matches > 3000, "{matches}");
}

#[test]
fn a_window_in_a_very_long_run_of_digits_is_withheld() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(5);
    let n = number("411111", 16, &mut rng, true);
    // A hit, and past it a run of digits that no window can show whole.
    let page = format!("{n} {}", "7".repeat(2000));
    let a = plan.analyze(&page).unwrap();
    for m in &a.matches {
        assert!(!m.excerpt.contains("77777"), "{}", m.excerpt);
    }
}

// ----------------------------------------------------------------- one rule for every form

#[test]
fn a_number_is_a_finding_in_every_form_a_page_writes_it_in() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(11);
    for form in 0..13 {
        let n = number("411111", 16, &mut rng, true);
        let page = format!("sold: {} end", written(&n, form));
        for level in [Level::Standard, Level::Strict] {
            let a = plan.read(&page, &ctx(level)).unwrap();
            assert_eq!(a.matches.len(), 1, "form {form} {level:?}: {page:?}");
            assert_eq!(a.matches[0].confidence, Confidence::High, "form {form}");
            assert_eq!(
                a.matches[0].excerpt, "sold: 411111[card masked] end",
                "form {form} {level:?}"
            );
        }
    }
}

// Known false: the same forms of a number that fails the check or does not start with the prefix.
#[test]
fn the_forms_of_a_number_that_is_no_card_give_no_finding() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(13);
    for form in 0..13 {
        for n in [
            number("411111", 16, &mut rng, false),
            number("522222", 16, &mut rng, true),
            number("411111", 12, &mut rng, true),
        ] {
            let page = format!("sold: {} end", written(&n, form));
            let a = plan.analyze(&page).unwrap();
            assert!(a.matches.is_empty(), "form {form}: {page:?}");
        }
    }
}

#[test]
fn an_unowned_card_joined_to_an_owned_number_comes_out_masked_whole() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(17);
    for sep in [" ", "  ", "\n", "-", "/", " , "] {
        let (other, mine) = (
            number("522222", 16, &mut rng, true),
            number("411111", 16, &mut rng, true),
        );
        for level in [Level::Standard, Level::Strict] {
            let a = plan
                .read(&format!("x {other}{sep}{mine} y"), &ctx(level))
                .unwrap();
            let text = &a.matches[0].excerpt;
            assert_eq!(
                *text,
                format!("x [card masked]{sep}411111[card masked] y"),
                "{sep:?} {level:?}"
            );
            // Not as the redactor keeps a card: the first 6 and the last 4.
            assert!(!text.contains('*'), "{text}");
        }
    }
}

// ------------------------------------------------------------------ planted tokens

/// A planted token that is on the page as an exact match, and the forms of it that the matcher
/// does not find, in the window of the match.
#[test]
fn every_near_copy_of_a_token_is_hidden_next_to_an_exact_match() {
    let k = key(3);
    let plan = secret_plan(std::slice::from_ref(&k));
    let wide: String = k
        .chars()
        .map(|c| char::from_u32(u32::from(c) + 0xFEE0).unwrap())
        .collect();
    let cut = |sep: &str| format!("{}{sep}{}", &k[..8], &k[8..]);
    let copies = [
        ("full-width", wide),
        ("dash inside", cut("-")),
        ("space inside", cut(" ")),
        ("line break inside", cut("\n")),
        ("dots inside", cut(".")),
        ("two separators", cut(" - ")),
        ("lower case", k.to_ascii_lowercase()),
        (
            "mixed case",
            format!("{}{}", &k[..6], k[6..].to_ascii_lowercase()),
        ),
        (
            "look-alike letter",
            k.replacen('A', "\u{0410}", 1).replacen('K', "\u{041a}", 1),
        ),
        ("in a longer word", format!("x{k}y")),
    ];
    for (name, copy) in copies {
        let page = format!("first {k} then {copy} end");
        let a = plan.analyze(&page).unwrap();
        assert_eq!(a.matches.len(), 1, "{name}");
        let text = &a.matches[0].excerpt;
        assert!(!plan.holds_secret(text), "{name}: {text:?}");
        assert!(text.contains(TERM_MARKER), "{name}: {text:?}");
        for part in 0..k.len() - 3 {
            let piece = &k[part..part + 4];
            assert!(
                !text
                    .to_ascii_lowercase()
                    .contains(&piece.to_ascii_lowercase()),
                "{name}: {piece} in {text:?}"
            );
        }
    }
}

#[test]
fn a_copy_with_accents_in_another_form_is_hidden() {
    // An accented value (the engagement holds the precomposed form) and the same letters
    // written as a base letter and a combining mark.
    let value = "Zéphyr-Tango-4471".to_owned();
    let plan = secret_plan(std::slice::from_ref(&value));
    let nfd = "Ze\u{301}phyr-Tango-4471";
    let a = plan
        .analyze(&format!("one {value} two {nfd} three"))
        .unwrap();
    assert_eq!(a.matches.len(), 1);
    assert_eq!(a.matches[0].excerpt, "one [term] two [term] three");
}

/// A copy that the window cuts in two, at either edge, at every distance.
#[test]
fn a_copy_cut_by_the_window_edge_leaves_no_piece_of_four_characters() {
    let k = key(5);
    let plan = secret_plan(std::slice::from_ref(&k));
    let lower = k.to_ascii_lowercase();
    let mut checked = 0;
    for gap in 100..=170 {
        for copy in [&lower, &k] {
            for page in [
                // The copy first: the window of the match cuts it at its start.
                format!("{copy}{}{k}", " ".repeat(gap)),
                // The copy last: the window cuts it at its end.
                format!("{k}{}{copy}", " ".repeat(gap)),
                // A dash inside, cut at the edge.
                format!("{}-{}{}{k}", &copy[..8], &copy[8..], " ".repeat(gap)),
            ] {
                let a = plan.analyze(&page).unwrap();
                for m in &a.matches {
                    // The cut piece is replaced, not the whole window withheld.
                    assert_ne!(m.excerpt, PERSON_WITHHELD, "gap {gap}");
                    assert!(!m.excerpt_withheld, "gap {gap}");
                    for part in 0..k.len() - 3 {
                        let piece = &k[part..part + 4];
                        assert!(
                            !m.excerpt
                                .to_ascii_lowercase()
                                .contains(&piece.to_ascii_lowercase()),
                            "{piece} in {:?} (gap {gap})",
                            m.excerpt
                        );
                    }
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 400, "{checked}");
}

// Known false: a piece of 3 characters at the edge, a near miss and ordinary text stay.
#[test]
fn ordinary_text_next_to_a_token_stays() {
    let k = key(5);
    let plan = secret_plan(std::slice::from_ref(&k));
    let tail3 = &k[k.len() - 3..];
    let page = format!(
        "{tail3} plain words around {k} and more plain words {}",
        &k[..3]
    );
    let a = plan.analyze(&page).unwrap();
    let text = &a.matches[0].excerpt;
    assert_eq!(
        *text,
        format!(
            "{tail3} plain words around [term] and more plain words {}",
            &k[..3]
        )
    );
    // A near miss in the same window is not hidden.
    let mut changed = k.clone().into_bytes();
    *changed.last_mut().unwrap() = if k.ends_with('Z') { b'Y' } else { b'Z' };
    let changed = String::from_utf8(changed).unwrap();
    let a = plan.analyze(&format!("{k} near {changed}")).unwrap();
    // The redactor reads it as a key of its own kind: it is not a term, and it is not shown.
    assert_eq!(a.matches[0].excerpt, "[term] near [redacted:secret]");
    assert!(!a.matches[0].excerpt.contains(&changed));
}

#[test]
fn the_last_check_of_a_secret_excerpt_sees_every_form_of_a_token() {
    let k = key(7);
    let plan = secret_plan(std::slice::from_ref(&k));
    let wide: String = k
        .chars()
        .map(|c| char::from_u32(u32::from(c) + 0xFEE0).unwrap())
        .collect();
    let table = [
        (format!("x {k} y"), true),
        (format!("x {} y", k.to_ascii_lowercase()), true),
        (
            format!("x {}{} y", &k[..6], k[6..].to_ascii_lowercase()),
            true,
        ),
        (format!("x {wide} y"), true),
        (format!("x {}-{} y", &k[..8], &k[8..]), true),
        // A piece at the edge counts at the edge only.
        (k[k.len() - 4..].to_owned() + " y", true),
        (format!("x {}", &k[..4]), true),
        // Known false: a cut value in the middle, the marker, other text, an empty text.
        (format!("x {} y", &k[..k.len() - 1]), false),
        (format!("{} x", &k[k.len() - 3..]), false),
        (String::from("x [term] y"), false),
        (String::from("[term]"), false),
        (String::new(), false),
    ];
    for (text, want) in table {
        assert_eq!(plan.holds_secret(&text), want, "{text:?}");
    }
}

// ------------------------------------------------------------------- values the page hides

#[test]
fn a_value_the_sanitizer_would_replace_is_refused() {
    let hex64 = "ab12".repeat(16);
    let slug = format!("a1-{}", "b2".repeat(58));
    let letters = "q".repeat(64);
    let table = [
        ("64 hex", hex64.clone(), Some(PlanError::TermNotMatchable)),
        (
            "120 slug",
            format!("{hex64}{}", "z9".repeat(28)),
            Some(PlanError::TermNotMatchable),
        ),
        ("mixed with dashes", slug, Some(PlanError::TermNotMatchable)),
        // Known false: under 64 characters, or 64 letters with no digit.
        ("63 hex", "ab12".repeat(15) + "ab1", None),
        ("64 letters", letters, None),
        ("a key", key(1), None),
    ];
    for (name, value, want) in table {
        let e = engagement(std::slice::from_ref(&value), &["411111"]);
        let got = Plan::new(HuntMode::SecretLeak, &e, e.subject("token-1").unwrap()).err();
        assert_eq!(got, want, "{name}");
    }
}

// ----------------------------------------------------------- the fail-closed pass of the mode

/// Every maximal run of characters with a numeric value in `text`.
fn numeric_runs(text: &str) -> Vec<String> {
    let mut runs = Vec::new();
    let mut run = String::new();
    for c in text.chars() {
        if c.is_numeric() {
            run.push(c);
        } else if !run.is_empty() {
            runs.push(std::mem::take(&mut run));
        }
    }
    if !run.is_empty() {
        runs.push(run);
    }
    runs
}

/// The excerpt holds no digit of a number: every run of digits in it is the owned prefix.
fn assert_only_the_prefix(excerpt: &str, at: &str) {
    for run in numeric_runs(excerpt) {
        assert_eq!(run, "411111", "{at}: {excerpt:?}");
    }
}

/// `n` in groups of 4 with `joiner` between.
fn grouped_with(n: &str, joiner: &str) -> String {
    n.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(joiner)
}

/// The test of the audit that found the first fix too narrow: for every character of the Basic
/// Multilingual Plane that is not a letter or a digit, an owned card and a card that is not owned,
/// written in groups of 4 with that character (once, twice, and with a space on each side) as
/// the joiner, give an excerpt with no digit but the owned prefix. The joiner list of the reader
/// does not matter.
#[test]
fn no_joiner_character_shows_a_digit_past_the_prefix() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(99);
    let owned = number("411111", 16, &mut rng, true);
    let other = number("522222", 16, &mut rng, true);
    let second = number("411111", 16, &mut rng, true);
    let (mut joiners, mut hits) = (0, 0);
    for code in 0x20u32..=0xFFFF {
        let Some(c) = char::from_u32(code) else {
            continue;
        };
        if c.is_alphanumeric() {
            continue;
        }
        joiners += 1;
        for joiner in [c.to_string(), format!("{c}{c}"), format!(" {c} ")] {
            let pages = [
                format!("BIN: 411111 and {} was sold", grouped_with(&other, &joiner)),
                format!("sold {owned} and {}", grouped_with(&other, &joiner)),
                format!("sold {owned} and {}", grouped_with(&second, &joiner)),
                format!("sold {} and {owned}", grouped_with(&second, &joiner)),
            ];
            for page in &pages {
                for level in [Level::Standard, Level::Strict] {
                    let a = plan.read(page, &ctx(level)).unwrap();
                    for m in &a.matches {
                        assert_only_the_prefix(
                            &m.excerpt,
                            &format!("U+{code:04X} {joiner:?} {level:?}"),
                        );
                        hits += 1;
                    }
                }
            }
        }
    }
    assert!(joiners > 10_000, "{joiners}");
    assert!(hits > 100_000, "{hits}");
}

/// The same for the joiners that a page writes as an entity.
#[test]
fn no_entity_joiner_shows_a_digit_past_the_prefix() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(98);
    let owned = number("411111", 16, &mut rng, true);
    let other = number("522222", 16, &mut rng, true);
    for entity in [
        "&amp;amp;",
        "&amp;",
        "&colon;",
        "&vert;",
        "&NewLine;",
        "&Tab;",
        "&nbsp;",
        "&#45;",
        "&#x2010;",
        "&ndash;",
        "&bull;",
        "&middot;",
        "&sol;",
        "&period;",
        "&comma;",
        "&lowbar;",
        "&hyphen;",
        "&dash;",
        "&#8209;",
        "&#58;",
        "&bogus;",
        "&",
        "&#",
        "&#;",
    ] {
        for form in [grouped_with(&other, entity), grouped_with(&owned, entity)] {
            let a = plan
                .analyze(&format!("BIN: 411111 and {form} sold {owned}"))
                .unwrap();
            assert!(!a.matches.is_empty(), "{entity}");
            for m in &a.matches {
                assert_only_the_prefix(&m.excerpt, entity);
            }
        }
    }
}

/// The repro of finding F1: a card in groups joined by U+2010 shows in full when the reader of
/// the joiners does not know it.
#[test]
fn a_card_joined_by_a_hyphen_character_the_reader_does_not_know_shows_no_digit() {
    let plan = pay_plan(&["411111"]);
    let page = "BIN: 411111 and 5222\u{2010}2353\u{2010}7975\u{2010}6276 was sold";
    let a = plan.analyze(page).unwrap();
    assert_eq!(a.matches.len(), 1);
    assert_eq!(
        a.matches[0].excerpt,
        "BIN: 411111 and ####\u{2010}####\u{2010}####\u{2010}#### was sold"
    );
    // An owned card the same way, 10 digits past the prefix.
    let mut rng = Rng(3);
    let n = number("411111", 16, &mut rng, true);
    let page = format!("BIN: 411111 sold {}", grouped_with(&n, "\u{2011}"));
    let a = plan.analyze(&page).unwrap();
    assert_eq!(a.matches.len(), 1);
    assert_eq!(
        a.matches[0].excerpt,
        "BIN: 411111 sold ####\u{2011}####\u{2011}####\u{2011}####"
    );
}

/// The repro of finding F2: an owned card cut in two halves by four or more joiners shows the
/// second half.
#[test]
fn an_owned_card_split_in_two_halves_by_four_joiners_shows_no_second_half() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(4);
    let n = number("411111", 16, &mut rng, true);
    for joiners in 1..=6 {
        for j in [".", "-", " ", "\u{b7}", "|", "*", "\u{2010}", "&amp;amp;"] {
            let page = format!(
                "BIN: 411111 sold {}{}{} ok",
                &n[..8],
                j.repeat(joiners),
                &n[8..]
            );
            let a = plan.analyze(&page).unwrap();
            assert!(!a.matches.is_empty(), "{joiners} {j}");
            for m in &a.matches {
                assert_only_the_prefix(&m.excerpt, &format!("{joiners} x {j:?}"));
            }
        }
    }
    // The exact text for the four dots of the audit.
    let page = format!("BIN: 411111 sold {}....{} ok", &n[..8], &n[8..]);
    let a = plan.analyze(&page).unwrap();
    assert_eq!(
        a.matches[0].excerpt,
        "BIN: 411111 sold 411111[card masked]....######## ok"
    );
}

/// Numbers of 13 to 30 digits, owned and not, valid and not, plain and in groups of 4, 5 and 7.
#[test]
fn numbers_of_thirteen_to_thirty_digits_show_no_digit_past_the_prefix() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(21);
    let hit = number("411111", 16, &mut rng, true);
    let mut checked = 0;
    for len in 13..=30 {
        for prefix in ["411111", "522222", "999999"] {
            for valid in [true, false] {
                let n = number(prefix, len, &mut rng, valid);
                for form in 0..13 {
                    for text in [
                        format!("sold {hit} and {}", written(&n, form)),
                        format!("sold {} and {hit}", written(&n, form)),
                    ] {
                        let a = plan.analyze(&text).unwrap();
                        for m in &a.matches {
                            assert_only_the_prefix(&m.excerpt, &format!("{len} {prefix} {form}"));
                            checked += 1;
                        }
                    }
                }
                for size in [5, 6, 7] {
                    let spaced = n
                        .as_bytes()
                        .chunks(size)
                        .map(|c| std::str::from_utf8(c).unwrap())
                        .collect::<Vec<_>>()
                        .join(" ");
                    let a = plan.analyze(&format!("sold {hit} and {spaced}")).unwrap();
                    for m in &a.matches {
                        assert_only_the_prefix(&m.excerpt, &format!("{len} groups of {size}"));
                        checked += 1;
                    }
                }
            }
        }
    }
    assert!(checked > 3000, "{checked}");
}

/// Numbers cut at the front, at the back and at both edges of the window, at every offset from
/// 0 to 600.
#[test]
fn a_number_cut_at_any_offset_by_either_edge_shows_no_digit_past_the_prefix() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(31);
    let hit = number("411111", 16, &mut rng, true);
    let other = number("522222", 20, &mut rng, false);
    let owned = number("411111", 24, &mut rng, true);
    let mut checked = 0;
    for gap in 0..=600usize {
        let pad = " ".repeat(gap);
        for n in [&other, &owned] {
            for form in [0usize, 1, 2, 4, 9] {
                let w = written(n, form);
                for text in [
                    format!("{w}{pad}{hit}"),
                    format!("{hit}{pad}{w}"),
                    format!("{w}{pad}{hit}{pad}{w}"),
                ] {
                    let a = plan.analyze(&text).unwrap();
                    for m in &a.matches {
                        assert_only_the_prefix(&m.excerpt, &format!("gap {gap} form {form}"));
                        checked += 1;
                    }
                }
            }
        }
    }
    assert!(checked > 6000, "{checked}");
}

/// The window ends inside a very long run of digits: it cannot be grown, so it is withheld.
/// This pins both limits of `whole_regions`: the one at the end of the loop and the one after it.
#[test]
fn a_window_cut_inside_a_five_kilobyte_run_of_digits_is_refused() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(51);
    let hit = number("411111", 16, &mut rng, true);
    let run = "7".repeat(5000);
    for text in [
        format!("{hit} {run}"),
        format!("{run} {hit}"),
        format!("{hit} {run} x"),
        format!("{hit} {}", "7 ".repeat(2500)),
        format!("{hit} {}", "7-".repeat(2500)),
    ] {
        let a = plan.analyze(&text).unwrap();
        assert!(!a.matches.is_empty());
        for m in &a.matches {
            assert!(m.excerpt_withheld, "{:?}", m.excerpt);
            assert_eq!(m.excerpt, PERSON_WITHHELD);
        }
    }
    // Known false: a run that fits in the growth limit is grown and shown (as `#`).
    let run = "7".repeat(300);
    let a = plan.analyze(&format!("{hit} {run}")).unwrap();
    assert!(!a.matches[0].excerpt_withheld);
}

/// A character with a numeric value in any script is shown as `#`.
#[test]
fn every_numeric_character_of_the_standard_library_is_sealed() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(61);
    let hit = number("411111", 16, &mut rng, true);
    let mut all = String::new();
    let mut count = 0;
    for code in 0u32..=0x2FFFF {
        if let Some(c) = char::from_u32(code)
            && c.is_numeric()
            && !c.is_ascii()
        {
            all.push(c);
            all.push(' ');
            count += 1;
            // Few at a time, so that the window shows them.
            if count % 40 == 0 {
                let a = plan.analyze(&format!("{hit} {all}")).unwrap();
                for m in &a.matches {
                    assert_only_the_prefix(&m.excerpt, &format!("{count}"));
                }
                all.clear();
            }
        }
    }
    assert!(count > 1000, "{count}");
}

/// Numeric entities that stay in the text after folding are not output as digits.
#[test]
fn a_numeric_entity_that_is_left_in_the_text_is_sealed() {
    let plan = pay_plan(&["411111"]);
    for text in [
        "BIN: 411111 and &amp;amp;#52;&amp;amp;#49; here",
        "BIN: 411111 and &amp;amp;amp;#x34;&#x; &#xZZ; here",
        "BIN: 411111 and &#999999999; here",
    ] {
        let a = plan.analyze(text).unwrap();
        for m in &a.matches {
            assert_only_the_prefix(&m.excerpt, text);
            assert!(!m.excerpt.contains("&#4"), "{}", m.excerpt);
        }
    }
    // Known false: text that only looks like an entity is not rewritten.
    let a = plan.analyze("BIN: 411111 and R&D #nine; here").unwrap();
    assert_eq!(a.matches[0].excerpt, "BIN: 411111 and R&D #nine; here");
}

/// Digits that the mode does not read as a number are still not shown: Thai, Bengali,
/// mathematical bold, circled, and a number of 20 or more digits.
#[test]
fn digits_of_every_script_and_numbers_of_twenty_digits_are_sealed() {
    let plan = pay_plan(&["411111"]);
    let thai = "\u{e51}\u{e52}\u{e53}\u{e54}";
    let bengali = "\u{9e7}\u{9e8}\u{9e9}\u{9ea}";
    let bold = "\u{1d7ce}\u{1d7cf}\u{1d7d0}\u{1d7d1}";
    let circled = "\u{2460}\u{2461}\u{2462}";
    let a = plan
        .analyze(&format!(
            "BIN: 411111 and {thai} {bengali} {bold} {circled} 12345678901234567890 end"
        ))
        .unwrap();
    assert_eq!(
        a.matches[0].excerpt,
        "BIN: 411111 and #### #### #### ### #################### end"
    );
}

/// No code path may return page text of the mode but [`payment::excerpt`]. The functions that
/// cut and grow a window are private to the module, and the caller names nothing else that
/// returns text. This reads the source, as the rules of the tools do.
#[test]
fn only_one_function_lets_payment_text_leave_the_module() {
    let payment = include_str!("payment.rs");
    let body = payment.split("#[cfg(test)]\nmod tests;").next().unwrap();
    let mut public: Vec<&str> = body
        .lines()
        .filter_map(|l| l.strip_prefix("pub fn "))
        .filter_map(|l| l.split(['(', '<']).next())
        .collect();
    public.sort_unstable();
    // `new` is `Prefixes::new`. `scan_capped` returns spans, not text. `fold` is the text that
    // is read, and `excerpt` is the way out.
    assert_eq!(public, ["excerpt", "fold", "scan_capped"]);
    for private in ["fn mask(", "fn whole_regions(", "fn seal("] {
        assert!(body.contains(private), "{private}");
        assert!(!body.contains(&format!("pub {private}")), "{private}");
    }
    // The caller: strip the tests and the comments, then list what it uses of the module.
    let caller = include_str!("mod.rs");
    let code = caller.split("#[cfg(test)]\nmod ").next().unwrap();
    let mut used: Vec<String> = Vec::new();
    for line in code.lines() {
        if line.trim_start().starts_with("//") {
            continue;
        }
        let mut rest = line;
        while let Some(i) = rest.find("payment::") {
            let name: String = rest[i + 9..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if !used.contains(&name) {
                used.push(name);
            }
            rest = &rest[i + 9..];
        }
    }
    used.sort_unstable();
    assert_eq!(used, ["Prefixes", "excerpt", "fold", "scan_capped"]);
}

// ------------------------------------------------------- tokens: full case folding and digits

/// A token with an exact match on the page and the near copy of it next to it. The copy must
/// not show, and no piece of 4 characters of the folded token must show either.
fn assert_copy_hidden(token: &str, copy: &str, name: &str) {
    let plan = secret_plan(&[token.to_owned()]);
    let page = format!("first {token} then {copy} end");
    let a = plan.analyze(&page).unwrap();
    assert_eq!(a.matches.len(), 1, "{name}");
    // A modifier apostrophe (U+02BC) that stands before a hit is punctuation to the folding,
    // not a letter of the token, so it may stay.
    let shown = a.matches[0].excerpt.replace('\u{2bc}', "");
    assert_eq!(
        shown, "first [term] then [term] end",
        "{name}: {:?}",
        a.matches[0].excerpt
    );
}

#[test]
fn a_near_copy_in_full_case_folding_is_hidden() {
    // A Greek final sigma and a capital sigma are one letter once the case is folded in full.
    assert_copy_hidden(
        "\u{3a9}mega-\u{3c2}-\u{3c3}igma-99",
        "\u{3a9}MEGA-\u{3a3}-\u{3a3}IGMA-99",
        "sigma",
    );
    assert_copy_hidden(
        "OMEGA-\u{3a3}-\u{3a3}IGMA-99x",
        "omega-\u{3c2}-\u{3c3}igma-99x",
        "sigma, other way",
    );
    assert_copy_hidden(
        "OMEGA-\u{3c3}\u{3c3}-STRING1",
        "omega-\u{3a3}\u{3c2}-string1",
        "sigma pair",
    );
    // `ŉ` is a letter that has no single capital: its capital is two characters.
    assert_copy_hidden(
        "\u{2bc}nstring-42xy",
        "\u{149}STRING-42XY",
        "n with a leading apostrophe",
    );
    assert_copy_hidden(
        "\u{149}string-42xy",
        "\u{2bc}NSTRING-42XY",
        "same, other way",
    );
    // `ß` and `ss`, the long s, the Kelvin sign, a dotted capital I.
    assert_copy_hidden("Stra\u{df}e-key-7788", "STRASSE-KEY-7788", "sharp s");
    assert_copy_hidden(
        "STRASSE-KEY-7788",
        "Stra\u{df}e-key-7788",
        "sharp s, other way",
    );
    assert_copy_hidden("kelvin-token-1", "\u{212a}ELVIN-TOKEN-1", "kelvin sign");
    assert_copy_hidden("fast-token-123", "FA\u{17f}T-TOKEN-123", "long s");
    assert_copy_hidden(
        "island-token-99",
        "\u{130}SLAND-TOKEN-99",
        "dotted capital i",
    );
    // Known false: a different letter is not a copy.
    let plan = secret_plan(&["omega-sigma-token1".to_owned()]);
    let a = plan
        .analyze("first omega-sigma-token1 then omega-sigmb-token1 end")
        .unwrap();
    assert!(a.matches[0].excerpt.contains("omega-sigmb-token1"));
}

#[test]
fn a_near_copy_with_digits_of_another_script_is_hidden() {
    for zero in super::scrub::DIGIT_ZEROS {
        let digit = |d: u32| char::from_u32(zero + d).unwrap();
        // The digits of the token, written in this script.
        let copy: String = "2749"
            .chars()
            .map(|c| digit(c.to_digit(10).unwrap()))
            .collect();
        assert_copy_hidden(
            "Key-Value-2749",
            &format!("Key-Value-{copy}"),
            &format!("U+{zero:04X}"),
        );
        // A token that holds the digits in this script, and a copy in ASCII.
        assert_copy_hidden(&format!("Key-Value-{copy}"), "KEY-VALUE-2749", "reverse");
        // Known false: other digits.
        let plan = secret_plan(&["Key-Value-2749".to_owned()]);
        let other: String = "2748"
            .chars()
            .map(|c| digit(c.to_digit(10).unwrap()))
            .collect();
        let a = plan
            .analyze(&format!("first Key-Value-2749 then Key-Value-{other} end"))
            .unwrap();
        assert!(
            a.matches[0].excerpt.contains(&format!("Key-Value-{other}")),
            "U+{zero:04X}: {}",
            a.matches[0].excerpt
        );
    }
}

/// The blocks of digits in the table are ten numeric characters each and do not overlap.
#[test]
fn the_digit_table_lists_whole_blocks_of_ten_numeric_characters() {
    let mut zeros = super::scrub::DIGIT_ZEROS.to_vec();
    zeros.sort_unstable();
    for pair in zeros.windows(2) {
        assert!(pair[0] + 10 <= pair[1], "{pair:?}");
    }
    for zero in zeros {
        for d in 0..10 {
            let c = char::from_u32(zero + d).unwrap();
            assert!(c.is_numeric(), "U+{:04X}", zero + d);
        }
    }
}

/// What the near-copy pass does not find. These forms are shown next to a match, and
/// `docs/limits.md` says so. If one of them starts to be hidden, the document must change too.
#[test]
fn the_variants_that_are_not_found_stay_shown_and_are_listed_in_the_limits() {
    let k = key(3);
    let plan = secret_plan(std::slice::from_ref(&k));
    let reversed: String = k.chars().rev().collect();
    let leet: String = k
        .chars()
        .map(|c| match c {
            'A' => '4',
            'E' => '3',
            'I' => '1',
            'O' => '0',
            c => c,
        })
        .collect();
    let hex: String = k.bytes().map(|b| format!("{b:02x}")).collect();
    let url: String = k.bytes().map(|b| format!("%{b:02X}")).collect();
    let b64 = {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in k.as_bytes().chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, b)| n | (u32::from(*b) << (16 - 8 * i)));
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    };
    let forms = [
        ("reversed", reversed),
        ("leet", leet),
        ("hex", hex),
        ("url-encoded", url),
        ("base64", b64),
        ("translated", "\u{1f511}\u{1f511}\u{1f511}".to_owned()),
    ];
    for (name, form) in forms {
        let a = plan.analyze(&format!("first {k} then {form} end")).unwrap();
        assert!(
            a.matches[0].excerpt.contains(&form),
            "{name} is hidden now: {}",
            a.matches[0].excerpt
        );
    }
    let limits = include_str!("../../../../docs/limits.md");
    for word in ["reversed", "leet", "base64", "hex", "URL", "translated"] {
        assert!(limits.contains(word), "{word} is not in docs/limits.md");
    }
}

/// Every block of ten numeric characters that the standard library knows is either in the digit
/// table or listed here as a block of numbers that are not decimal digits (subscripts, circled
/// numbers, Ethiopic and Khmer numerals and so on). A newer Unicode version that adds a script
/// of digits fails this test, and the table must be extended.
#[test]
fn every_block_of_decimal_digits_the_standard_library_knows_is_in_the_table() {
    const NOT_DECIMAL: [u32; 13] = [
        0x1369, 0x17F0, 0x2080, 0x2460, 0x2776, 0x3220, 0x3280, 0x10F1D, 0x11052, 0x111E1, 0x1D2C0,
        0x1D2E0, 0xA6E6,
    ];
    let numeric = |x: u32| char::from_u32(x).is_some_and(char::is_numeric);
    let mut seen = 0;
    let mut c = 0x660u32;
    while c < 0x11_0000 {
        if numeric(c) && !numeric(c - 1) {
            let mut end = c;
            while numeric(end) {
                end += 1;
            }
            if (end - c).is_multiple_of(10) {
                let in_table = super::scrub::DIGIT_ZEROS.contains(&c);
                let listed = NOT_DECIMAL.contains(&c);
                assert!(
                    in_table != listed,
                    "U+{c:04X}: in table {in_table}, listed {listed}"
                );
                seen += 1;
            }
            c = end;
        } else {
            c += 1;
        }
    }
    assert!(seen >= 60, "{seen}");
}

/// Digits that stand for 3 in scripts of several blocks, written as characters here and not read
/// from the table, so a block that leaves the table fails.
#[test]
fn digits_of_scripts_named_here_are_hidden_as_the_digit_three() {
    let threes = [
        '\u{663}',
        '\u{6f3}',
        '\u{7c3}',
        '\u{969}',
        '\u{9e9}',
        '\u{a69}',
        '\u{ae9}',
        '\u{b69}',
        '\u{be9}',
        '\u{c69}',
        '\u{ce9}',
        '\u{d69}',
        '\u{e53}',
        '\u{ed3}',
        '\u{f23}',
        '\u{1043}',
        '\u{1093}',
        '\u{17e3}',
        '\u{1813}',
        '\u{1949}',
        '\u{19d3}',
        '\u{1a83}',
        '\u{1a93}',
        '\u{1b53}',
        '\u{1bb3}',
        '\u{1c43}',
        '\u{1c53}',
        '\u{a623}',
        '\u{a8d3}',
        '\u{a903}',
        '\u{ff13}',
        '\u{1d7d1}',
        '\u{1d7db}',
        '\u{1d7e5}',
        '\u{1d7ef}',
        '\u{1d7f9}',
    ];
    for three in threes {
        let copy = format!("Key-Value-{three}{three}{three}{three}");
        assert_copy_hidden("Key-Value-3333", &copy, "digit");
    }
}

// ------------------------------------------- look-alike letters, both cases (a regression test)

/// Every entry of the look-alike table of the matcher: a Cyrillic, Greek or other letter and the
/// Latin letter it stands for.
fn look_alikes() -> Vec<(char, char)> {
    (0x80u32..=0x2200)
        .filter_map(char::from_u32)
        .filter_map(|c| crate::matcher::homoglyph(c).map(|h| (c, h)))
        .collect()
}

/// `token` with the letters at the given places swapped for look-alikes of the same Latin letter.
fn with_look_alikes(token: &str, swaps: &[(usize, char)]) -> String {
    token
        .chars()
        .enumerate()
        .map(|(i, c)| swaps.iter().find(|(at, _)| *at == i).map_or(c, |(_, l)| *l))
        .collect()
}

fn assert_look_alike_hidden(plan: &Plan, token: &str, copy: &str, at: &str) {
    let page = format!("first {token} then {copy} end");
    let a = plan.analyze(&page).unwrap();
    assert_eq!(a.matches.len(), 1, "{at}");
    assert_eq!(
        a.matches[0].excerpt, "first [term] then [term] end",
        "{at}: {copy:?}"
    );
}

/// The class that the full case folding of the second audit round broke: a capital look-alike
/// (`В` for `B`) must be mapped before the case is folded. For every entry of the table, in a
/// token of upper case letters, of lower case letters and of both, one letter is swapped for the
/// look-alike and the copy next to the exact match is hidden.
#[test]
fn a_near_copy_with_one_look_alike_letter_of_any_case_is_hidden() {
    let table = look_alikes();
    // The table has Cyrillic, Greek and a few other letters, in both cases.
    assert!(table.len() >= 60, "{}", table.len());
    assert!(table.iter().any(|(c, _)| c.is_uppercase()));
    assert!(table.iter().any(|(c, _)| c.is_lowercase()));
    let tokens = [
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        "abcdefghijklmnopqrstuvwxyz0123456789",
        "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
        "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",
        "AKIAKQJMQQAPGIOESICU",
    ];
    let mut cases = 0;
    for token in tokens {
        let plan = secret_plan(&[token.to_owned()]);
        for &(c, h) in &table {
            for (i, t) in token.chars().enumerate() {
                if t.to_ascii_lowercase() == h {
                    let copy = with_look_alikes(token, &[(i, c)]);
                    assert_look_alike_hidden(
                        &plan,
                        token,
                        &copy,
                        &format!("{token} U+{:04X}", c as u32),
                    );
                    cases += 1;
                }
            }
        }
    }
    assert!(cases >= 250, "{cases}");
}

/// The repro of the audit: Cyrillic capitals in an AWS-style key.
#[test]
fn a_key_written_with_cyrillic_capitals_is_hidden() {
    let token = "AKIAKQJMQQAPGIOESICU";
    let plan = secret_plan(&[token.to_owned()]);
    assert_look_alike_hidden(
        &plan,
        token,
        "\u{410}\u{41A}\u{406}\u{410}\u{41A}QJ\u{41C}QQ\u{410}\u{420}G\u{406}\u{41E}\u{415}S\u{406}\u{421}U",
        "audit repro",
    );
}

/// The table is short. Cyrillic `\u{4C0}` is in it, but as `l`, not as `I`, and Cyrillic `\u{4AE}`
/// is not in it at all. A copy that swaps them for `I` and `Y` is not folded, so it shows. The docs
/// say so. If the table grows to cover them, this test fails and the docs must change with it.
#[test]
fn a_copy_with_letters_outside_the_look_alike_table_shows() {
    let token = "KEYILLYIDX";
    let plan = secret_plan(&[token.to_owned()]);
    let known = "KEYI\u{4C0}\u{4C0}YIDX";
    assert_look_alike_hidden(&plan, token, known, "palochka for l is in the table");
    for copy in [
        "KEY\u{4C0}LLYIDX",
        "KEYILL\u{4AE}IDX",
        "KEY\u{4C0}LL\u{4AE}IDX",
    ] {
        let page = format!("first {token} then {copy} end");
        let a = plan.analyze(&page).unwrap();
        assert_eq!(a.matches.len(), 1, "{copy:?}");
        assert_eq!(
            a.matches[0].excerpt,
            format!("first [term] then {copy} end"),
            "{copy:?}"
        );
    }
}

/// The token fuzz of the audit: random copies of random tokens with several letters swapped for
/// look-alikes of either case. Each swap uses an entry of the table.
#[test]
fn random_copies_with_look_alikes_of_both_cases_are_hidden() {
    let table = look_alikes();
    let mut rng = Rng(2024);
    let mut cases = 0;
    for round in 0..40 {
        let token: String = (0..24)
            .map(|_| {
                let n = rng.next() % 36;
                let c = if n < 26 {
                    char::from(b'a' + u8::try_from(n).unwrap())
                } else {
                    char::from(b'0' + u8::try_from(n - 26).unwrap())
                };
                if rng.next().is_multiple_of(2) {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
        let plan = secret_plan(std::slice::from_ref(&token));
        for _ in 0..1500 {
            let mut swaps: Vec<(usize, char)> = Vec::new();
            for (i, t) in token.chars().enumerate() {
                if rng.next().is_multiple_of(3) {
                    let options: Vec<char> = table
                        .iter()
                        .filter(|(_, h)| *h == t.to_ascii_lowercase())
                        .map(|(c, _)| *c)
                        .collect();
                    if !options.is_empty() {
                        swaps.push((i, options[rng.next() % options.len()]));
                    }
                }
            }
            let copy = with_look_alikes(&token, &swaps);
            assert_look_alike_hidden(&plan, &token, &copy, &format!("round {round} {swaps:?}"));
            cases += 1;
        }
    }
    assert!(cases >= 60_000, "{cases}");
}

// ------------------------------------------------------------- numerals that are letters

/// The numeral characters of Unicode 15.1 that `char::is_numeric` does not accept (category
/// `Lo`), written out here and not read from the table of `payment`: the Chinese numerals, the
/// financial forms, the compatibility forms and the two turned digits.
const NUMERAL_CHARS: &str = "↊↋㐅㒃㠪㭍一七万三两九二五亖京亿什仟仨伍佰俩倆億兆兩八六十千卄卅卌叁参參叄四壱壹幺廾廿弌弍弎弐拐拾捌柒洞漆玖百皕秭肆萬貮貳贰鈎钩阡陆陌陸零參拾兩零六陸什𠀁𠁤𠃢𠄡𠤪𠦃𠦌𠦜𠫪𠫽𠬙𢎐𢦘𣬛𦉭廾";

#[test]
fn a_card_written_in_chinese_numerals_shows_no_numeral() {
    let plan = pay_plan(&["411111"]);
    let mut rng = Rng(5);
    let hit = number("411111", 16, &mut rng, true);
    let pages = [
        "sold \u{56db}\u{4e00}\u{4e00}\u{4e00} \u{4e00}\u{4e00}\u{4e8c}\u{516d} \u{56db}\u{4e94}\u{516b}\u{4e8c} \u{4e8c}\u{4e00}\u{4e00}\u{516d}".to_owned(),
        "sold \u{8086}\u{58f9}\u{58f9}\u{58f9} \u{58f9}\u{58f9}\u{8cb3}\u{9678} \u{8086}\u{4f0d}\u{634c}\u{8cb3} \u{8cb3}\u{58f9}\u{58f9}\u{9678}".to_owned(),
        "\u{96f6}\u{3007}\u{4e00}\u{4e8c}\u{4e09}\u{56db}\u{4e94}\u{516d}\u{4e03}\u{516b}\u{4e5d}\u{5341}\u{767e}\u{5343}\u{4e07}\u{842c}\u{5104}".to_owned(),
        "turned \u{218a}\u{218b}".to_owned(),
        NUMERAL_CHARS.to_owned(),
    ];
    for page in pages {
        for text in [format!("{hit} {page}"), format!("{page} {hit}")] {
            let a = plan.analyze(&text).unwrap();
            assert!(!a.matches.is_empty());
            for m in &a.matches {
                assert_only_the_prefix(&m.excerpt, &page);
                for c in NUMERAL_CHARS.chars() {
                    assert!(!m.excerpt.contains(c), "{c} in {:?}", m.excerpt);
                }
            }
        }
    }
}

/// The table of `payment` holds each numeral of the list above, and nothing else is `Lo` with a
/// number as its value there.
#[test]
fn the_numeral_table_holds_every_numeral_letter_of_the_list() {
    let table = super::payment::NUMERAL_LETTERS;
    assert_eq!(table.len(), NUMERAL_CHARS.chars().count());
    for c in NUMERAL_CHARS.chars() {
        assert!(table.contains(&c), "U+{:04X}", c as u32);
    }
    assert!(table.windows(2).all(|w| w[0] < w[1]), "the table is sorted");
}

/// The characters that are not numeric but that NFKC turns into text with a number in it (Kangxi
/// radicals, the month, hour and day squares, unit squares with an exponent), written out here
/// and not read from the table of `payment`. Built from Unicode 15.1 with Python's
/// `unicodedata.normalize("NFKC", c)`.
const NFKC_CHARS: &str = concat!(
    "⼀⼆⼋⼗⼳⼶㋀㋁㋂㋃㋄㋅㋆㋇㋈㋉㋊㋋㍘㍙㍚㍛㍜㍝㍞㍟㍠㍡㍢㍣㍤㍥㍦㍧㍨㍩㍪㍫㍬㍭㍮㍯㍰㍸㍹㎟㎠㎡㎢㎣㎤㎥㎦㎨㎯㏠㏡㏢㏣㏤㏥㏦㏧㏨㏩㏪㏫㏬㏭㏮㏯㏰㏱㏲㏳㏴㏵㏶㏷㏸㏹㏺㏻㏼㏽㏾",
    "\u{fa05}",
    "🈔🈩🈪🉁🉂"
);

#[test]
fn a_page_with_numerals_that_normalize_to_a_number_shows_none_of_them() {
    let plan = pay_plan(&["411111"]);
    let hit = number("411111", 16, &mut Rng(9), true);
    // The month, hour and day signs next to a card, and every character of the list together.
    let pages = [
        "exp \u{32c0} \u{32c1} \u{3358} \u{3359} \u{33e0} \u{33e1} \u{2f00} \u{2f06} \u{33a1}"
            .to_owned(),
        NFKC_CHARS.to_owned(),
    ];
    for page in pages {
        for text in [format!("{hit} {page}"), format!("{page} {hit}")] {
            let a = plan.analyze(&text).unwrap();
            assert!(!a.matches.is_empty());
            for m in &a.matches {
                assert_only_the_prefix(&m.excerpt, &page);
                for c in NFKC_CHARS.chars() {
                    assert!(
                        !m.excerpt.contains(c),
                        "U+{:04X} in {:?}",
                        c as u32,
                        m.excerpt
                    );
                }
            }
        }
    }
}

/// The table holds each character of the list, is sorted, and has no entry that is numeric for
/// `char::is_numeric` or that is in the other table (an entry there would be dead weight).
#[test]
fn the_nfkc_table_holds_every_character_of_the_list_and_no_other() {
    let table = super::payment::NFKC_NUMERALS;
    assert_eq!(table.len(), NFKC_CHARS.chars().count());
    for c in NFKC_CHARS.chars() {
        assert!(table.contains(&c), "U+{:04X}", c as u32);
    }
    assert!(table.windows(2).all(|w| w[0] < w[1]), "the table is sorted");
    for c in table {
        assert!(!c.is_numeric(), "U+{:04X} is numeric already", c as u32);
        assert!(
            !super::payment::NUMERAL_LETTERS.contains(&c),
            "U+{:04X}",
            c as u32
        );
    }
}

// -------------------------------------------- the keep rules of `seal`, through the pipeline

/// What `seal` keeps, seen from `Plan::read`: the owned prefix (6 and 8 digits, both owned) in
/// front of the marker, and a bare prefix after the word `bin`. Nothing else.
#[test]
fn the_owned_prefix_is_the_only_digit_that_stays_for_prefixes_of_six_and_eight_digits() {
    let plan = pay_plan(&["411111", "51234567"]);
    let card6 = number("411111", 16, &mut Rng(1), true);
    let card8 = number("51234567", 16, &mut Rng(2), true);
    let other = number("522222", 16, &mut Rng(3), true);
    let table = [
        // Prefix in front of the marker, 6 and 8 digits, any joiner.
        (format!("sold {card6} ok"), "sold 411111[card masked] ok"),
        (format!("sold {card8} ok"), "sold 51234567[card masked] ok"),
        (
            format!("sold {} ok", grouped_with(&card6, " ")),
            "sold 411111[card masked] ok",
        ),
        (
            format!("sold {} ok", grouped_with(&card8, "-")),
            "sold 51234567[card masked] ok",
        ),
        // A bare prefix after the word `bin`, 6 and 8 digits.
        ("BIN: 411111 end".to_owned(), "BIN: 411111 end"),
        ("bin 51234567 end".to_owned(), "bin 51234567 end"),
        // A prefix with no word `bin`, or a prefix that is only the start of a longer run.
        (
            "order 411111 here and BIN: 411111".to_owned(),
            "order ###### here and BIN: 411111",
        ),
        (
            "BIN: 411111 and 4111119 end".to_owned(),
            "BIN: 411111 and 411111[card masked] end",
        ),
        // Another card, and the digits around the owned one.
        (
            format!("{other} then {card6} on 12/29"),
            "[card masked] then 411111[card masked] on ##/##",
        ),
    ];
    for (page, want) in table {
        let a = plan.read(&page, &ctx(Level::Standard)).unwrap();
        assert!(!a.matches.is_empty(), "{page}");
        assert!(
            a.matches.iter().any(|m| m.excerpt == want),
            "{page:?}: {:?}",
            a.matches.iter().map(|m| &m.excerpt).collect::<Vec<_>>()
        );
    }
}

// -------------------------------------------- look-alike letters: one letter in every case

/// The single character that `c` becomes in upper or lower case, when it is one.
fn one_char<I: Iterator<Item = char>>(mut it: I) -> Option<char> {
    let first = it.next()?;
    it.next().is_none().then_some(first)
}

/// Every form in which a page may write the letter of the table entry `(c, latin)`: the character,
/// its two cases, the Latin letter and its capital, and every other entry of the table for the
/// same Latin letter, in both cases.
fn forms_of(table: &[(char, char)], c: char, latin: char) -> Vec<char> {
    let mut forms = vec![c, latin, latin.to_ascii_uppercase()];
    for (other, l) in table {
        if *l == latin {
            forms.push(*other);
        }
    }
    let mut more = Vec::new();
    for f in &forms {
        more.extend(one_char(f.to_uppercase()));
        more.extend(one_char(f.to_lowercase()));
    }
    forms.extend(more);
    forms.sort_unstable();
    forms.dedup();
    forms
}

/// Property over the whole table: a mapped letter, its upper case form, its lower case form and
/// its Latin letter fold to the same text, and no entry has a case form of more than one
/// character (which the property could not name).
#[test]
fn every_look_alike_folds_the_same_in_every_case() {
    let table = look_alikes();
    assert!(table.len() >= 60, "{}", table.len());
    for (c, latin) in table {
        let key = |ch: char| super::scrub::fold_full(&ch.to_string()).0;
        let upper = one_char(c.to_uppercase()).unwrap_or_else(|| panic!("U+{:04X}", c as u32));
        let lower = one_char(c.to_lowercase()).unwrap_or_else(|| panic!("U+{:04X}", c as u32));
        assert_eq!(key(c), key(upper), "U+{:04X} and its capital", c as u32);
        assert_eq!(key(c), key(lower), "U+{:04X} and its small form", c as u32);
        assert_eq!(key(c), key(latin), "U+{:04X} and {latin}", c as u32);
        assert_eq!(
            key(c),
            key(latin.to_ascii_uppercase()),
            "U+{:04X}",
            c as u32
        );
    }
    // No entry of the table lies outside the range that the classes are built from.
    for code in 0x2201u32..=0x10_FFFF {
        if let Some(c) = char::from_u32(code) {
            assert!(crate::matcher::homoglyph(c).is_none(), "U+{code:04X}");
        }
    }
}

/// For every entry of the table, a token that holds the letter in any of its forms and a copy next
/// to the exact match that writes the letter in any other form is hidden. This is the test that
/// the first fix of the look-alike regression lacked: it only swapped Latin letters.
#[test]
fn a_token_with_a_look_alike_letter_is_hidden_in_every_case_combination() {
    let table = look_alikes();
    let mut cases = 0;
    for &(c, latin) in &table {
        let forms = forms_of(&table, c, latin);
        for &in_token in &forms {
            let token = format!("Ab{in_token}Cd-12{in_token}Xy");
            let plan = secret_plan(std::slice::from_ref(&token));
            for &on_page in &forms {
                let copy = format!("Ab{on_page}Cd-12{on_page}Xy");
                let at = format!(
                    "U+{:04X} token U+{:04X} page U+{:04X}",
                    c as u32, in_token as u32, on_page as u32
                );
                assert_look_alike_hidden(&plan, &token, &copy, &at);
                cases += 1;
            }
        }
    }
    assert!(cases >= 2_000, "{cases}");
}

/// The token fuzz again, with Greek and Cyrillic letters in the token and a page that writes each
/// letter in a random form: the same case, the other case, the Latin letter, another look-alike.
#[test]
fn random_tokens_with_non_latin_letters_are_hidden_in_every_written_form() {
    let table = look_alikes();
    let mut rng = Rng(77);
    let mut cases = 0;
    for round in 0..60 {
        // A token of 20 places. Each is a table letter (any case) or an ASCII letter or digit.
        let token_letters: Vec<char> = (0..20)
            .map(|_| {
                if !rng.next().is_multiple_of(3) {
                    let (c, latin) = table[rng.next() % table.len()];
                    let forms = forms_of(&table, c, latin);
                    forms[rng.next() % forms.len()]
                } else {
                    char::from(b'a' + u8::try_from(rng.next() % 26).unwrap())
                }
            })
            .collect();
        let token: String = token_letters.iter().collect();
        let plan = secret_plan(std::slice::from_ref(&token));
        for _ in 0..1000 {
            let copy: String = token_letters
                .iter()
                .map(|&t| {
                    let entry = table
                        .iter()
                        .find(|(c, _)| *c == t)
                        .map(|&(c, l)| (c, l))
                        .or_else(|| {
                            table
                                .iter()
                                .find(|(c, l)| {
                                    one_char(c.to_lowercase()) == Some(t)
                                        || one_char(c.to_uppercase()) == Some(t)
                                        || *l == t.to_ascii_lowercase()
                                })
                                .map(|&(c, l)| (c, l))
                        });
                    match entry {
                        Some((c, l)) if rng.next().is_multiple_of(2) => {
                            let forms = forms_of(&table, c, l);
                            forms[rng.next() % forms.len()]
                        }
                        _ => t,
                    }
                })
                .collect();
            assert_look_alike_hidden(&plan, &token, &copy, &format!("round {round}"));
            cases += 1;
        }
    }
    assert!(cases >= 60_000, "{cases}");
}

/// The repro of the audit of round 4: a Greek token and its small-letter copy.
#[test]
fn a_greek_token_and_its_copy_in_the_other_case_are_hidden() {
    for (token, copy) in [
        ("ΜΕΓΑΣ-Token-ΑΒΓ12", "μεγας-token-αβγ12"),
        ("μεγας-token-αβγ12", "ΜΕΓΑΣ-Token-ΑΒΓ12"),
        ("ΤΥΝΕ-Заказ-ВМНТ99", "τυνε-заказ-вмнт99"),
        ("тест-ВМНТ-Token1", "ТЕСТ-вмнт-TOKEN1"),
    ] {
        let plan = secret_plan(&[token.to_owned()]);
        assert_look_alike_hidden(&plan, token, copy, token);
    }
}
