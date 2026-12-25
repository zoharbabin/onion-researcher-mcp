use super::*;
use crate::test_time::assert_linear;

/// A number of `len` digits that starts with `prefix`, filled with a fixed pattern, with the check
/// digit that makes it pass the Luhn check. Built at run time: no card number is a literal.
fn card(prefix: &str, len: usize) -> String {
    let mut d: Vec<u8> = prefix.bytes().collect();
    while d.len() < len - 1 {
        d.push(b'0' + u8::try_from((d.len() * 7 + 3) % 10).unwrap());
    }
    for check in b'0'..=b'9' {
        let mut full = d.clone();
        full.push(check);
        if luhn_ok(&full) {
            return String::from_utf8(full).unwrap();
        }
    }
    unreachable!("one check digit always fits")
}

/// The same number with its last digit changed, so it fails the Luhn check.
fn broken(number: &str) -> String {
    let mut b = number.as_bytes().to_vec();
    let last = b.last_mut().unwrap();
    *last = if *last == b'9' { b'0' } else { *last + 1 };
    String::from_utf8(b).unwrap()
}

fn grouped(number: &str, sep: char) -> String {
    number
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(&sep.to_string())
}

fn prefixes(list: &[&str]) -> Prefixes {
    Prefixes::new(list.iter().copied()).unwrap()
}

#[test]
fn prefixes_are_six_to_eight_digits_longest_first() {
    let p = Prefixes::new(
        [
            "411111",
            "41111111",
            "41111",
            "4111111111",
            "41111a",
            "411111",
        ]
        .into_iter(),
    )
    .unwrap();
    assert_eq!(p.0.len(), 2);
    assert_eq!(p.owned("4111111199999999"), Some("41111111"));
    assert_eq!(p.owned("4111119999999999"), Some("411111"));
    assert_eq!(p.owned("5111119999999999"), None);
    for bad in [
        vec![],
        vec!["12345"],
        vec!["123456789"],
        vec!["12 3456"],
        vec![""],
    ] {
        assert!(Prefixes::new(bad.into_iter()).is_none());
    }
}

#[test]
fn a_full_number_with_an_owned_prefix_is_a_match_in_every_written_form() {
    let p = prefixes(&["411111"]);
    let n = card("411111", 16);
    for text in [
        format!("order paid with {n} today"),
        format!("card {}", grouped(&n, ' ')),
        format!("card {}", grouped(&n, '-')),
        format!("card {}", grouped(&n, '.')),
        n.clone(),
    ] {
        let hits = scan(&text, &p);
        assert_eq!(hits.len(), 1, "{text}");
        assert!(hits[0].full_length);
    }
    // 13 and 19 digits are the ends of the range.
    for len in [13, 19] {
        assert_eq!(scan(&card("411111", len), &p).len(), 1, "{len}");
    }
}

// Known-false: each of these starts with an owned prefix and must not be a finding.
#[test]
fn numbers_that_are_not_cards_are_no_match() {
    let p = prefixes(&["411111"]);
    let n = card("411111", 16);
    let cases = [
        // The Luhn check fails: an order number that starts with the prefix.
        ("fails the check", broken(&n)),
        ("12 digits", card("411111", 12)),
        ("20 digits", card("411111", 20)),
        ("a letter before", format!("x{n}")),
        ("a letter after", format!("{n}x")),
        ("an underscore before", format!("id_{n}")),
        ("another prefix", card("422222", 16)),
        ("prefix in the middle", card("9411111", 16)),
    ];
    for (name, text) in cases {
        assert!(scan(&text, &p).is_empty(), "{name}: {text}");
    }
}

#[test]
fn a_bare_prefix_counts_only_after_the_word_bin() {
    let p = prefixes(&["411111"]);
    for (text, hit) in [
        ("BIN: 411111 visa classic", true),
        ("bin 411111", true),
        ("Bins #411111 us", true),
        ("bin=411111.", true),
        ("code 411111 here", false),
        ("binary 411111", false),
        ("bin 4111112", false),
        ("bin 41111", false),
        ("bin 411111x", false),
        ("bin 422222", false),
    ] {
        let hits = scan(text, &p);
        assert_eq!(hits.len(), usize::from(hit), "{text}");
        assert!(hits.iter().all(|h| !h.full_length));
    }
}

#[test]
fn the_longest_owned_prefix_decides_and_one_run_is_one_match() {
    let p = prefixes(&["411111", "41111111"]);
    let n = card("41111111", 16);
    assert_eq!(scan(&n, &p).len(), 1);
}

#[test]
fn mask_cuts_a_number_to_its_prefix_whatever_the_check_says() {
    let p = prefixes(&["411111"]);
    let n = card("411111", 16);
    let rest = &n[6..];
    for text in [
        format!("a {n} b"),
        format!("a {} b", grouped(&n, ' ')),
        format!("a {} b", grouped(&n, '-')),
        format!("a {} b", broken(&n)),
        // A cut at the window edge leaves a partial number.
        format!("a {}", &n[..10]),
        format!("{} b", grouped(&n, ' ')),
        // 20 digits: not a card, still cut.
        format!("a {} b", card("411111", 20)),
    ] {
        let out = mask(&text, &p).unwrap();
        assert!(out.contains("411111[card masked]"), "{out}");
        assert!(!out.contains(rest), "{out}");
        assert!(!out.contains(&n[6..10]), "{out}");
    }
}

#[test]
fn mask_hides_other_cards_and_leaves_plain_numbers() {
    let p = prefixes(&["411111"]);
    let other = card("522222", 16);
    let out = mask(&format!("x {other} y 2027 z 12345678"), &p).unwrap();
    assert_eq!(out, "x [card masked] y 2027 z 12345678");
    // A long number that is not a card stays.
    let plain = format!("ticket {}", broken(&other));
    assert_eq!(mask(&plain, &p).unwrap(), plain);
}

#[test]
fn a_bare_prefix_is_not_masked() {
    let p = prefixes(&["411111"]);
    assert_eq!(mask("BIN: 411111 here", &p).unwrap(), "BIN: 411111 here");
}

#[test]
fn a_number_inside_a_word_is_still_cut_to_the_prefix() {
    let p = prefixes(&["411111"]);
    let n = card("411111", 16);
    let out = mask(&format!("id{n}x"), &p).unwrap();
    assert_eq!(out, "id411111[card masked]x");
}

#[test]
fn runs_are_bounded_on_a_page_of_digits() {
    let p = prefixes(&["411111"]);
    let big = "4".repeat(100_000);
    assert!(scan(&big, &p).is_empty());
    assert!(mask(&big, &p).is_some());
}

/// The measured corpus of `docs/measurements.md`: generated numbers, never real ones. 2 prefixes, 7
/// lengths, 5 ways of writing and 20 fillers, half of them with a failed check.
#[test]
fn generated_numbers_are_found_and_cut() {
    let p = prefixes(&["411111", "51234567"]);
    let (mut valid, mut found, mut leaks, mut total) = (0, 0, 0, 0);
    // A number of 17 to 19 digits written in groups can match on its first 16 digits.
    let (mut invalid_found, mut invalid_found_long_grouped) = (0, 0);
    for prefix in ["411111", "51234567"] {
        for len in 13..=19 {
            for style in 0..5 {
                for filler in 0..20 {
                    let ok = filler % 2 == 0;
                    let mut d: Vec<u8> = prefix.bytes().collect();
                    while d.len() < len - 1 {
                        d.push(b'0' + u8::try_from((d.len() * 3 + filler) % 10).unwrap());
                    }
                    d.push(b'0');
                    for check in b'0'..=b'9' {
                        *d.last_mut().unwrap() = check;
                        if luhn_ok(&d) == ok {
                            break;
                        }
                    }
                    let n = String::from_utf8(d).unwrap();
                    let written = match style {
                        0 => n.clone(),
                        1 => grouped(&n, ' '),
                        2 => grouped(&n, '-'),
                        3 => grouped(&n, '.'),
                        _ => grouped(&n, '_'),
                    };
                    let text = format!("sold: {written} end");
                    let hits = scan(&text, &p).len();
                    total += 1;
                    if ok {
                        valid += 1;
                        found += usize::from(hits == 1);
                    } else if len > 16 && style > 0 {
                        invalid_found_long_grouped += hits;
                    } else {
                        invalid_found += hits;
                    }
                    let out = mask(&text, &p).unwrap();
                    leaks += usize::from(out.contains(&n[prefix.len() + 1..]));
                }
            }
        }
    }
    assert_eq!(total, 1400);
    assert_eq!(found, valid, "numbers that pass the check");
    assert_eq!(invalid_found, 0, "numbers that fail the check");
    assert_eq!(
        invalid_found_long_grouped, 24,
        "the number that docs/measurements.md gives"
    );
    assert_eq!(leaks, 0, "a masked excerpt held digits past the prefix");
}

// ------------------------------------------------------------------------------------ fold

#[test]
fn fold_reads_the_forms_a_page_writes_a_number_in() {
    let wide = "４１１１　１１１１";
    let table = [
        (wide, "4111 1111"),
        ("&#52;&#49;&#49;&#49;", "4111"),
        ("&#x34;&#X31;", "41"),
        ("4111&nbsp;1111", "4111 1111"),
        ("4111&#160;1111", "4111 1111"),
        ("4111&thinsp;1111&sol;22", "4111 1111/22"),
        // Entities that stand for other entities are read twice, and no more.
        ("&amp;#52;", "4"),
        ("&amp;amp;#52;", "&#52;"),
        ("٤١١١ ۴۱ ४१", "4111 41 41"),
        ("41\u{200b}11\u{ad}11\u{feff}", "411111"),
        ("41\u{2003}11", "41 11"),
        ("plain text 4111", "plain text 4111"),
        // Known false: broken or unknown entities stay as they are.
        ("&#52", "&#52"),
        ("&#x;", "&#x;"),
        ("&#xZZ;", "&#xZZ;"),
        ("&bogus;", "&bogus;"),
        ("&#99999999;", "&#99999999;"),
        ("&#0;", "&#0;"),
        ("&;", "&;"),
        ("a & b", "a & b"),
    ];
    for (text, want) in table {
        assert_eq!(fold(text), want, "{text}");
    }
}

#[test]
fn a_number_is_found_in_every_written_form_of_one_rule() {
    let p = prefixes(&["411111"]);
    let n = card("411111", 16);
    let g = |sep: &str| {
        n.as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(sep)
    };
    let wide: String = n
        .chars()
        .map(|c| char::from_u32(0xFF10 + c.to_digit(10).unwrap()).unwrap())
        .collect();
    let entities: String = n.chars().map(|c| format!("&#{};", u32::from(c))).collect();
    let forms = [
        g("\n"),
        g("\t"),
        g("  "),
        g("   "),
        g("\u{a0}"),
        g("&nbsp;"),
        g("/"),
        g(","),
        g(", "),
        g(";"),
        g(" - "),
        g("\r\n"),
        wide,
        entities,
        g("\u{3000}"),
    ];
    for form in forms {
        let text = format!("paid {form} ok");
        let folded = fold(&text);
        assert_eq!(scan(&folded, &p).len(), 1, "{text:?}");
        let out = mask(&folded, &p).unwrap();
        assert_eq!(out, "paid 411111[card masked] ok", "{text:?}");
    }
}

// Known false: not joined by a rule of the module, so not one number.
#[test]
fn a_number_is_not_read_across_four_joiners_or_letters() {
    let p = prefixes(&["411111"]);
    let n = card("411111", 16);
    let groups: Vec<&str> = n
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    for sep in ["    ", " x ", " ,,,, ", "\n\n\n\n"] {
        let text = fold(&groups.join(sep));
        assert!(scan(&text, &p).is_empty(), "{sep:?}");
    }
}

#[test]
fn an_unowned_card_joined_to_an_owned_number_is_masked_whole() {
    let p = prefixes(&["411111"]);
    let (other, mine) = (card("522222", 16), card("411111", 16));
    for sep in [" ", "  ", "\n", "-", "/"] {
        let text = format!("x {other}{sep}{mine} y");
        assert_eq!(
            mask(&text, &p).unwrap(),
            "x [card masked]".to_owned() + sep + "411111[card masked] y",
            "{sep:?}"
        );
    }
    // The same pair the other way round, and an unowned card with a trailing code.
    let text = format!("x {mine} {other} y");
    assert_eq!(mask(&text, &p).unwrap(), "x 411111[card masked] y");
    let text = format!("x {} 123 y", grouped(&other, ' '));
    assert_eq!(mask(&text, &p).unwrap(), "x [card masked] 123 y");
}

// --------------------------------------------------------------------------- window growth

#[test]
fn a_window_is_grown_until_no_number_is_cut_by_an_edge() {
    let n = card("411111", 16);
    let text = format!("aaa {n} bbb");
    let at = text.find(&n).unwrap();
    // Cuts inside the number: front, back, both.
    for (s, e, want) in [
        (at + 5, at + 20, (at, at + 20)),
        (at - 3, at + 7, (at - 3, at + 16)),
        (at + 4, at + 9, (at, at + 16)),
        // The edge is next to the number or far from it: nothing to grow.
        (at, at + 16, (at, at + 16)),
        (0, at - 1, (0, at - 1)),
    ] {
        let got = whole_regions(&text, s..e).unwrap();
        assert_eq!((got.start, got.end), want, "{s}..{e}");
    }
    // A grouped number, cut in a joiner.
    let g = grouped(&n, ' ');
    let text = format!("aaa {g} bbb");
    let at = text.find(&g).unwrap();
    for cut in [at + 4, at + 5, at + 9, at + 10] {
        let front = whole_regions(&text, cut..text.len()).unwrap();
        assert_eq!(front.start, at, "front {cut}");
        let back = whole_regions(&text, 0..cut).unwrap();
        assert_eq!(back.end, at + g.len(), "back {cut}");
    }
}

// Known false: an edge between a letter and a number cuts nothing.
#[test]
fn a_window_edge_next_to_a_letter_is_not_grown() {
    let text = "abc 4111111111111111 def";
    assert_eq!(whole_regions(text, 4..24).unwrap(), 4..20 + 4);
    assert_eq!(whole_regions("x4111 1111y", 1..6).unwrap(), 1..10);
    assert_eq!(whole_regions("word word", 2..6).unwrap(), 2..6);
}

#[test]
fn a_window_in_a_very_long_run_is_refused_not_cut() {
    let long = "7".repeat(MAX_GROW_BYTES * 3);
    let text = format!("a {long} b");
    assert_eq!(whole_regions(&text, 300..320), None);
    assert_eq!(whole_regions(&text, 2..300), None);
    // Far from the front of the run: only the limit at the front stops the growth.
    assert_eq!(
        whole_regions(&text, MAX_GROW_BYTES * 2 + 100..MAX_GROW_BYTES * 2 + 120),
        None
    );
    assert!(whole_regions(&text, 0..1).is_some());
}

// --------------------------------------------------------------------------------- cost

/// The Luhn sum that grows with the digits agrees with the plain check on every prefix.
#[test]
fn the_running_luhn_check_agrees_with_the_plain_one() {
    let mut seed = 12345u64;
    let mut next = || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as u32
    };
    for _ in 0..2000 {
        let len = 1 + next() as usize % 25;
        let digits: Vec<u8> = (0..len).map(|_| b'0' + (next() % 10) as u8).collect();
        let mut l = Luhn::new();
        for (i, &d) in digits.iter().enumerate() {
            l.push(d);
            assert_eq!(l.ok(), luhn_ok(&digits[..=i]), "{digits:?} {i}");
        }
    }
}

/// The old scan, kept here as the reference: every stretch of whole groups, the Luhn check on
/// the whole digit string each time.
fn reference_scan(text: &str, p: &Prefixes) -> Vec<Range<usize>> {
    let mut out = Vec::new();
    for run in runs(text) {
        let n = run.groups.len();
        let mut k = 0;
        while k < n {
            let mut found = None;
            for m in k + 1..=n {
                let digits: String = run.groups[k..m].iter().map(|g| &text[g.clone()]).collect();
                let alone = (k > 0 || run.left_ok) && (m < n || run.right_ok);
                if alone
                    && CARD_DIGITS.contains(&digits.len())
                    && p.owned(&digits).is_some()
                    && luhn_ok(digits.as_bytes())
                {
                    found = Some(m);
                    break;
                }
            }
            match found {
                Some(m) => {
                    out.push(run.groups[k].start..run.groups[m - 1].end);
                    k = m;
                }
                None => k += 1,
            }
        }
    }
    out
}

#[test]
fn the_scan_gives_what_the_plain_scan_gives() {
    let p = prefixes(&["411111", "51234567"]);
    let mut seed = 99u64;
    let mut next = || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as usize
    };
    let seps = [" ", "-", ".", "\n", "  ", "/", ", ", "x"];
    let mut found = 0;
    for _ in 0..600 {
        let mut text = String::new();
        for _ in 0..1 + next() % 6 {
            let prefix = ["411111", "51234567", "222222", "9"][next() % 4];
            let len = 13 + next() % 8;
            let mut n = card(prefix, len.min(19));
            if next() % 3 == 0 {
                n = broken(&n);
            }
            let sep = seps[next() % seps.len()];
            let step = 1 + next() % 5;
            let pieces: Vec<&str> = n
                .as_bytes()
                .chunks(step)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect();
            text.push_str(&pieces.join(sep));
            text.push_str(seps[next() % seps.len()]);
        }
        let got: Vec<Range<usize>> = scan(&text, &p)
            .into_iter()
            .filter(|h| h.full_length)
            .map(|h| h.span)
            .collect();
        assert_eq!(got, reference_scan(&text, &p), "{text:?}");
        found += got.len();
    }
    assert!(found > 100, "{found}");
}

#[test]
fn a_page_gives_at_most_the_hit_cap_and_says_it_stopped() {
    let p = prefixes(&["411111"]);
    let n = card("411111", 16);
    let page = format!("{n} ").repeat(MAX_HITS_PER_PAGE * 3);
    let (hits, complete) = scan_capped(&page, &p);
    assert_eq!(hits.len(), MAX_HITS_PER_PAGE);
    assert!(!complete);
    let few = format!("{n} ").repeat(MAX_HITS_PER_PAGE - 1);
    let (hits, complete) = scan_capped(&few, &p);
    assert_eq!(hits.len(), MAX_HITS_PER_PAGE - 1);
    assert!(complete);
}

/// The cap holds for the bare prefixes after the word `bin` too, with and without full numbers.
#[test]
fn bare_prefixes_after_bin_are_capped_too() {
    let p = prefixes(&["411111"]);
    let page = "bin: 411111 ".repeat(MAX_HITS_PER_PAGE * 3);
    let (hits, complete) = scan_capped(&page, &p);
    assert_eq!(hits.len(), MAX_HITS_PER_PAGE);
    assert!(!complete);
    let few = "bin: 411111 ".repeat(MAX_HITS_PER_PAGE - 1);
    let (hits, complete) = scan_capped(&few, &p);
    assert_eq!(hits.len(), MAX_HITS_PER_PAGE - 1);
    assert!(complete);
}

/// 2 MiB of single digits and joiners cost a fixed amount per digit: eight times the page costs
/// about eight times as much. The old scan grew with the cube of a run.
#[test]
fn a_two_mib_page_of_digits_is_read_in_bounded_time() {
    let p = prefixes(&["411111"]);
    let n = card("411111", 16);
    let pages = |size: usize| {
        [
            "1 ".repeat(size / 2),
            "1-".repeat(size / 2),
            "1\n".repeat(size / 2),
            "11 1 ".repeat(size / 5),
            "4111 ".repeat(size / 5),
            "7".repeat(size),
            format!("{n} ").repeat(size / 17),
            "&#52; ".repeat(size / 6),
        ]
    };
    let read = |pages: &[String]| {
        for page in pages {
            let page = fold(page);
            let _ = scan_capped(&page, &p);
            let _ = mask(&page, &p);
            let _ = whole_regions(&page, 1000..1280);
        }
    };
    let size = 2 * 1024 * 1024;
    let (small, large) = (pages(size / 8), pages(size));
    assert_linear(
        "pages of digits",
        std::time::Duration::from_secs(1),
        || read(&small),
        || read(&large),
    );
}

// ------------------------------------------------------------------------------ fail closed

/// The case of finding F4: a number of 17 to 19 digits that is not owned, in groups, where a
/// shorter stretch of whole groups passes the check by chance. The cut alone then leaves the
/// digits after that stretch. [`excerpt`] shows none of them. The test generates numbers until it
/// has seen 20 such cases, so it proves that it ran.
#[test]
fn an_unowned_number_that_passes_the_check_by_chance_in_a_stretch_shows_no_digit() {
    let p = prefixes(&["411111"]);
    let hit = card("411111", 16);
    let mut seed = 4242u64;
    let mut next = move || {
        seed = seed
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(seed >> 33).unwrap()
    };
    let (mut chance, mut tried) = (0, 0);
    while chance < 20 && tried < 400_000 {
        tried += 1;
        let len = 17 + next() % 3;
        let mut n = String::from("522222");
        while n.len() < len {
            n.push(char::from(b'0' + u8::try_from(next() % 10).unwrap()));
        }
        let mut groups: Vec<&str> = Vec::new();
        let mut at = 0;
        while at < n.len() {
            let size = (1 + next() % 7).min(n.len() - at);
            groups.push(n.get(at..at + size).unwrap());
            at += size;
        }
        let text = format!("sold {hit} and {}", groups.join(["  ", " "][next() % 2]));
        let shown = excerpt(&text, 0..text.len(), &p, Level::Standard).unwrap();
        for run in numeric_runs(&shown) {
            assert_eq!(run, "411111", "{shown:?}");
        }
        // Did the cut alone, with no fail-closed pass, leave a number of the page?
        let cut = mask(&text, &p).unwrap();
        if numeric_runs(&cut).iter().any(|r| r != "411111") {
            chance += 1;
        }
    }
    assert!(
        chance >= 20,
        "only {chance} chance cases in {tried} numbers"
    );
}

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

#[test]
fn seal_keeps_an_owned_prefix_before_the_marker_and_a_bare_prefix_after_bin() {
    let p = prefixes(&["411111", "51234567"]);
    let table = [
        // Kept: the prefix `mask` leaves, and the bare prefix after the word.
        ("sold 411111[card masked] ok", "sold 411111[card masked] ok"),
        ("sold 51234567[card masked]", "sold 51234567[card masked]"),
        ("BIN: 411111 and 51234567", "BIN: 411111 and ########"),
        ("bin 51234567 ok", "bin 51234567 ok"),
        // Sealed: every other digit, wherever it stands.
        ("exp 12/29 id 7", "exp ##/## id #"),
        ("411111 alone", "###### alone"),
        ("order 411111 here", "order ###### here"),
        ("4111 411111[card masked]", "#### 411111[card masked]"),
        // A run that only starts like the prefix is not the prefix.
        ("sold 4111111[card masked]", "sold #######[card masked]"),
        ("sold 1411111[card masked]", "sold #######[card masked]"),
        (
            "sold 411111\u{e51}[card masked]",
            "sold #######[card masked]",
        ),
        (
            "sold 411111[card masked] 411111[card masked]",
            "sold 411111[card masked] 411111[card masked]",
        ),
        ("BIN: 4111111 x", "BIN: ####### x"),
        ("BIN: 411111x", "BIN: ######x"),
        // A numeral right before the run: the run is not a bare prefix.
        (
            "sold \u{e51}411111[card masked]",
            "sold #######[card masked]",
        ),
        (
            "sold \u{ff11}411111[card masked]",
            "sold #######[card masked]",
        ),
        // A whole number that reaches `seal` is never kept.
        ("sold 4111111111111111 ok", "sold ################ ok"),
        ("sold 4111 1111 1111 1111 ok", "sold #### #### #### #### ok"),
        // Entities: the letter after `&#` is optional and case free, the name is at most 8
        // characters, and the semicolon is not needed to seal the digits.
        ("&#X; &#x;", "&#X; &#x;"),
        ("&#123456789;", "&##########;"),
        ("&#52 b", "&### b"),
        // Numerals that are letters to Unicode (category `Lo`), and the turned digits.
        ("\u{56db}\u{4e00}\u{4e00}\u{4e00} x", "#### x"),
        (
            "\u{8086}\u{58f9}\u{8cb3}\u{53c1} \u{96f6}\u{3007}\u{842c}",
            "#### ###",
        ),
        ("\u{218a}\u{218b}", "##"),
        (
            "sold \u{4e00}411111[card masked]",
            "sold #######[card masked]",
        ),
        // Entities and other scripts.
        ("a &#52; b &#x34; c &#X3a9; d", "a # b # c # d"),
        ("\u{e51}\u{9e7}\u{1d7ce}\u{2460}\u{bd}\u{2167}", "######"),
        ("&bogus; &#; &#x; &# 4", "&bogus; &#; &#x; &# #"),
        ("", ""),
    ];
    for (text, want) in table {
        assert_eq!(seal(text, &p), want, "{text:?}");
    }
}

#[test]
fn the_excerpt_is_redacted_at_the_level_of_the_call() {
    let p = prefixes(&["411111"]);
    let text = "BIN: 411111 password: hunter22 and a@example.com";
    let standard = excerpt(text, 0..text.len(), &p, Level::Standard).unwrap();
    let strict = excerpt(text, 0..text.len(), &p, Level::Strict).unwrap();
    for shown in [&standard, &strict] {
        assert!(!shown.contains("hunter22"), "{shown}");
        assert!(shown.starts_with("BIN: 411111 "), "{shown}");
    }
    assert_ne!(standard, strict, "{standard} / {strict}");
}
