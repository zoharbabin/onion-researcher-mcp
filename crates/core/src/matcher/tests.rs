use super::*;
use Confidence::{High, Low, Medium};
use Matcher::{Exact, Fuzzy, Normalized, WordBoundary as Wb};
use Reason::*;

fn set(terms: &[(u32, Kind, &str)]) -> TermSet {
    let v: Vec<Term> = terms
        .iter()
        .map(|&(id, kind, text)| Term {
            id: TermId(id),
            kind,
            text: text.to_owned(),
        })
        .collect();
    TermSet::compile(&v).unwrap()
}

fn one(kind: Kind, term: &str) -> TermSet {
    set(&[(1, kind, term)])
}

fn has(m: &Match, r: Reason) -> bool {
    m.reasons.contains(&r)
}

/// What a case expects: no match, or one match with this matcher, confidence and reasons.
type Want<'a> = Option<(Matcher, Confidence, &'a [Reason])>;

/// One term, one page, exactly one match or none.
fn check(kind: Kind, term: &str, page: &str, want: Want, shows: Option<&str>) {
    let s = one(kind, term);
    let f = s.scan(page).unwrap();
    match want {
        None => assert!(
            f.matches.is_empty(),
            "{kind:?} {term:?} in {page:?} gave {:?}",
            f.matches
        ),
        Some((matcher, conf, reasons)) => {
            assert_eq!(
                f.matches.len(),
                1,
                "{kind:?} {term:?} in {page:?}: {:?}",
                f.matches
            );
            let m = &f.matches[0];
            assert_eq!(m.matcher, matcher, "{kind:?} {term:?} in {page:?}: {m:?}");
            assert_eq!(m.confidence, conf, "{kind:?} {term:?} in {page:?}: {m:?}");
            for r in reasons {
                assert!(
                    has(m, *r),
                    "{kind:?} {term:?} in {page:?}: want {r:?}, got {m:?}"
                );
            }
            if let Some(text) = shows {
                assert_eq!(&page[m.span.clone()], text, "{page:?}");
            }
            assert_eq!(m.term, TermId(1));
            assert_eq!(m.kind, kind);
        }
    }
}

#[test]
fn brand_ladder() {
    let t = "Zephyrix";
    let cases: &[(&str, Want)] = &[
        (
            "We use Zephyrix daily.",
            Some((Exact, High, &[ExactCase, Reason::WordBoundary])),
        ),
        (
            "zephyrix",
            Some((Wb, Medium, &[CaseInsensitive, Reason::WordBoundary])),
        ),
        ("ZEPHYRIX", Some((Wb, Medium, &[CaseInsensitive]))),
        ("Zéphyrix", Some((Normalized, Medium, &[DiacriticFold]))),
        (
            "Ze\u{301}phyrix",
            Some((Normalized, Medium, &[DiacriticFold])),
        ),
        (
            "Ｚｅｐｈｙｒｉｘ",
            Some((Normalized, Medium, &[CompatFold])),
        ),
        ("Zephуrix", Some((Normalized, Medium, &[HomoglyphFold]))),
        (
            "Zephyrx",
            Some((Fuzzy, Low, &[EditDistance1, Reason::WordBoundary])),
        ),
        ("Zephyriix", Some((Fuzzy, Low, &[EditDistance1]))),
        ("Zephyrik", Some((Fuzzy, Low, &[EditDistance1]))),
        // Known false: two edits on an 8 letter term, other words, glued text with 2 edits.
        ("Zepyrx", None),
        ("Zephyrxxx", None),
        ("Typhoon", None),
        ("Zephyr", None),
        ("", None),
    ];
    for (page, want) in cases {
        check(Kind::Brand, t, page, *want, None);
    }
}

#[test]
fn long_brand_has_two_edits() {
    let t = "Northwindco";
    check(
        Kind::Organization,
        t,
        "Northwindco",
        Some((Exact, High, &[])),
        None,
    );
    check(
        Kind::Organization,
        t,
        "Northwndco",
        Some((Fuzzy, Low, &[EditDistance1])),
        None,
    );
    check(
        Kind::Organization,
        t,
        "Nortwndco",
        Some((Fuzzy, Low, &[EditDistance2])),
        None,
    );
    // Three edits.
    check(Kind::Organization, t, "Nortwndc", None, None);
    // A swap is two edits, so it fits here and not in an 8 letter term.
    check(
        Kind::Organization,
        t,
        "Northwidnco",
        Some((Fuzzy, Low, &[EditDistance2])),
        None,
    );
    check(Kind::Brand, "Zephyrix", "Zephyirx", None, None);
}

#[test]
fn boundary_cases_on_a_short_term() {
    // 4 letters: no fuzzy, so only the boundary rule decides.
    let t = "Orca";
    let ok: &[(&str, Matcher, Confidence)] = &[
        ("Orca", Exact, Medium),
        ("an Orca.", Exact, Medium),
        ("(Orca)", Exact, Medium),
        ("Orca's", Exact, Medium),
        ("Orca\u{2019}s tank", Exact, Medium),
        ("orca", Wb, Low),
        ("ORCA", Wb, Low),
    ];
    for &(page, m, c) in ok {
        check(Kind::Brand, t, page, Some((m, c, &[ShortTerm])), None);
    }
    for page in [
        "Orcas",
        "xOrca",
        "Orca2",
        "Orca-based",
        "Orca'x",
        "Orca'sx",
        "Orca's2",
        "sea-Orca",
        "O'Orca",
        "Orca_x",
        "Orcaology",
        "forca",
        "Orc a",
        "Orc",
    ] {
        check(Kind::Brand, t, page, None, None);
    }
}

#[test]
fn unsegmented_scripts_match_next_to_other_letters() {
    check(
        Kind::Brand,
        "苹果科技",
        "我用苹果科技手机",
        Some((Exact, Medium, &[ShortTerm])),
        Some("苹果科技"),
    );
    check(
        Kind::Brand,
        "Zephyrix",
        "Zephyrix公司",
        Some((Exact, High, &[])),
        None,
    );
}

#[test]
fn multi_word_terms_fold_white_space() {
    let t = "Northwind Traders";
    check(
        Kind::Organization,
        t,
        "at Northwind Traders Ltd",
        Some((Exact, High, &[])),
        None,
    );
    check(
        Kind::Organization,
        t,
        "Northwind  Traders",
        Some((Normalized, Medium, &[WhitespaceFold])),
        Some("Northwind  Traders"),
    );
    check(
        Kind::Organization,
        t,
        "Northwind\nTraders",
        Some((Normalized, Medium, &[WhitespaceFold])),
        None,
    );
    check(
        Kind::Organization,
        t,
        "Northwind\u{A0}Traders",
        Some((Normalized, Medium, &[WhitespaceFold])),
        None,
    );
    check(
        Kind::Organization,
        t,
        "northwind traders",
        Some((Wb, Medium, &[])),
        None,
    );
    // Known false: one word, other order, glued.
    check(Kind::Organization, t, "Northwind", None, None);
    check(Kind::Organization, t, "Traders Northwind", None, None);
    check(Kind::Organization, t, "NorthwindTraders", None, None);
}

#[test]
fn homoglyph_rules() {
    // Mixed script: medium.
    check(
        Kind::Brand,
        "Zephyrix",
        "Zephуrix",
        Some((Normalized, Medium, &[HomoglyphFold])),
        None,
    );
    // Every letter from the table: low, with the reason.
    check(
        Kind::Brand,
        "Cop",
        "сор",
        Some((
            Normalized,
            Low,
            &[HomoglyphFold, SingleScriptHomoglyph, ShortTerm],
        )),
        Some("сор"),
    );
    // Not short, so only the all-homoglyph rule can make it low.
    check(
        Kind::Brand,
        "Capex",
        "\u{441}\u{430}\u{440}\u{435}\u{445}",
        Some((Normalized, Low, &[HomoglyphFold, SingleScriptHomoglyph])),
        None,
    );
    check(
        Kind::Brand,
        "Capex",
        "C\u{430}pex",
        Some((Normalized, Medium, &[HomoglyphFold])),
        None,
    );
    // A domain look-alike is another domain.
    check(Kind::Domain, "example.com", "exаmple.com", None, None);
    // Digit and letter look-alikes are not folded and are not within the bound of a short term.
    check(Kind::Brand, "Orca", "0rca", None, None);
    // A handle is exact.
    check(Kind::Handle, "darkfox77", "dаrkfox77", None, None);
    // An IOC is exact.
    check(
        Kind::Ioc,
        "198.51.100.23",
        "198.51.100.23",
        Some((Exact, High, &[])),
        None,
    );
}

#[test]
fn domain_rule() {
    let t = "example.com";
    let ok: &[(&str, Matcher, Confidence, &[Reason], &str)] = &[
        ("example.com", Exact, High, &[], "example.com"),
        (
            "see mail.example.com now",
            Exact,
            High,
            &[DomainSuffixMatch],
            "example.com",
        ),
        (
            "a.b.example.com",
            Exact,
            High,
            &[DomainSuffixMatch],
            "example.com",
        ),
        (
            "www.example.com",
            Exact,
            High,
            &[DomainSuffixMatch],
            "example.com",
        ),
        (
            "write user@example.com",
            Exact,
            High,
            &[EmailAddress],
            "example.com",
        ),
        (
            "https://example.com/path",
            Exact,
            High,
            &[InsideUrl],
            "example.com",
        ),
        (
            "https://example.com:8443/",
            Exact,
            High,
            &[InsideUrl],
            "example.com",
        ),
        ("visit example.com.", Exact, High, &[], "example.com"),
        ("(example.com)", Exact, High, &[], "example.com"),
        ("example.com, and", Exact, High, &[], "example.com"),
        ("EXAMPLE.COM", Wb, High, &[CaseInsensitive], "EXAMPLE.COM"),
        ("Example.Com", Wb, High, &[], "Example.Com"),
        (
            "ｅｘａｍｐｌｅ．ｃｏｍ",
            Normalized,
            Medium,
            &[CompatFold],
            "ｅｘａｍｐｌｅ．ｃｏｍ",
        ),
        (
            "example。com",
            Normalized,
            Medium,
            &[CompatFold],
            "example。com",
        ),
        ("...example.com", Exact, High, &[], "example.com"),
    ];
    for &(page, m, c, reasons, shows) in ok {
        check(Kind::Domain, t, page, Some((m, c, reasons)), Some(shows));
    }
    // A different registrable owner, or not the domain at all.
    let no = [
        "notexample.com",
        "my-example.com",
        "my_example.com",
        "sub.notexample.com",
        "example.community",
        "example.comx",
        "example.com.evil.net",
        "mail.example.com.evil.net",
        "example.com-evil.net",
        "example.com_x",
        "example.com@evil.net",
        "http://example.com@evil.net/",
        "http://evil.net/?u=example.com.evil.net",
        "example.org",
        "example com",
        "example.co",
        "xn--example.com",
        "examp1e.com",
        "exаmple.com",
        "éxample.com",
    ];
    for page in no {
        check(Kind::Domain, t, page, None, None);
    }
}

#[test]
fn multi_label_suffix_domain() {
    check(
        Kind::Domain,
        "example.co.uk",
        "mail.example.co.uk",
        Some((Exact, High, &[DomainSuffixMatch])),
        None,
    );
    check(Kind::Domain, "example.co.uk", "example.co.ukx", None, None);
    check(Kind::Domain, "example.co.uk", "example.co", None, None);
}

#[test]
fn email_domain_rule() {
    let t = "example.com";
    let ok: &[(&str, Reason, &str)] = &[
        ("mail bob@example.com please", EmailAtDomain, "example.com"),
        ("bob@mail.example.com", DomainSuffixMatch, "example.com"),
        ("bob@a.b.example.com", DomainSuffixMatch, "example.com"),
        ("<bob@example.com>", EmailAtDomain, "example.com"),
        ("bob@example.com.", EmailAtDomain, "example.com"),
    ];
    for &(page, r, shows) in ok {
        check(
            Kind::EmailDomain,
            t,
            page,
            Some((Exact, High, &[r])),
            Some(shows),
        );
    }
    check(
        Kind::EmailDomain,
        "@example.com",
        "bob@example.com",
        Some((Exact, High, &[])),
        None,
    );
    let no = [
        "example.com",
        "https://example.com/",
        "www.example.com",
        "bob@notexample.com",
        "bob@my-example.com",
        "bob@example.com.evil.net",
        "bob@example.community",
        "bob@evil.net example.com",
        "bob@.example.com",
        "@ example.com",
        "bob@example.org",
        "bob@exаmple.com",
        "example.com@evil.net",
    ];
    for page in no {
        // The last two have `@` but not in front of the domain.
        let f = one(Kind::EmailDomain, t).scan(page).unwrap();
        assert!(f.matches.is_empty(), "{page:?} gave {:?}", f.matches);
    }
}

#[test]
fn honeytoken_is_exact_bytes_only() {
    let t = "HT-4f9a2c71d0b3";
    check(
        Kind::Honeytoken,
        t,
        "key=HT-4f9a2c71d0b3;",
        Some((Exact, High, &[HoneytokenExact])),
        Some(t),
    );
    // No boundary rule: the token is unique.
    check(
        Kind::Honeytoken,
        t,
        "xxHT-4f9a2c71d0b3yy",
        Some((Exact, High, &[])),
        Some(t),
    );
    for page in [
        "ht-4f9a2c71d0b3",
        "HT-4F9A2C71D0B3",
        "HT-4f9a2c71d0b",
        "HT\u{2011}4f9a2c71d0b3",
        "ＨＴ-4f9a2c71d0b3",
        "HT-4f9a2c71d0b 3",
        "HT-4f9а2c71d0b3",
    ] {
        check(Kind::Honeytoken, t, page, None, None);
    }
}

#[test]
fn person_name_variants() {
    let t = "Ravi Okonkwo";
    let ok: &[(&str, Matcher, Confidence, &[Reason])] = &[
        ("Ravi Okonkwo", Exact, High, &[ExactCase]),
        ("ravi okonkwo", Wb, Medium, &[CaseInsensitive]),
        ("Okonkwo, Ravi", Normalized, Medium, &[NameOrderSwapped]),
        ("Okonkwo,Ravi", Normalized, Medium, &[NameOrderSwapped]),
        ("Okonkwo Ravi", Normalized, Medium, &[NameOrderSwapped]),
        ("OKONKWO, RAVI", Normalized, Medium, &[NameOrderSwapped]),
        ("R. Okonkwo", Normalized, Low, &[Initials]),
        ("R Okonkwo", Normalized, Low, &[Initials]),
        ("Okonkwo, R.", Normalized, Low, &[Initials]),
        ("Okonkwo R", Normalized, Low, &[Initials]),
        ("Ravi  Okonkwo", Normalized, Medium, &[WhitespaceFold]),
        ("Ravi\nOkonkwo", Normalized, Medium, &[WhitespaceFold]),
        ("Rávi Okonkwo", Normalized, Medium, &[DiacriticFold]),
    ];
    for &(page, m, c, reasons) in ok {
        check(Kind::PersonName, t, page, Some((m, c, reasons)), Some(page));
    }
    // Known false: one part, other people, glued, fuzzy is off.
    let no = [
        "Ravi",
        "Okonkwo",
        "Ravi Smith",
        "Smith Okonkwo",
        "Ravin Okonkwo",
        "Ravi Okonkwoo",
        "Ravi Okonkw",
        "Okonkwo Ravine",
        "xRavi Okonkwo",
        "Ravi, Okonkwo",
        "Mr Ravi and Okonkwo",
        "Ravi. Okonkwo",
        "Q. Okonkwo",
        "R. Okonkwoo",
        "Okonkwo, Rav",
    ];
    for page in no {
        check(Kind::PersonName, t, page, None, None);
    }
}

#[test]
fn person_with_a_middle_name() {
    let t = "Ravi Kumar Okonkwo";
    check(
        Kind::PersonName,
        t,
        "Ravi Okonkwo",
        Some((Normalized, Medium, &[MiddleNameOmitted])),
        None,
    );
    check(
        Kind::PersonName,
        t,
        "Ravi K. Okonkwo",
        Some((Normalized, Medium, &[MiddleInitial])),
        None,
    );
    check(
        Kind::PersonName,
        t,
        "Ravi K Okonkwo",
        Some((Normalized, Medium, &[MiddleInitial])),
        None,
    );
    check(
        Kind::PersonName,
        t,
        "Okonkwo, Ravi Kumar",
        Some((Normalized, Medium, &[NameOrderSwapped])),
        None,
    );
    check(
        Kind::PersonName,
        t,
        "Ravi Kumar Okonkwo",
        Some((Exact, High, &[])),
        None,
    );
    check(Kind::PersonName, t, "Ravi Q. Okonkwo", None, None);
    check(Kind::PersonName, t, "Kumar Okonkwo", None, None);
}

#[test]
fn person_written_family_first() {
    check(
        Kind::PersonName,
        "Okonkwo, Ravi",
        "Okonkwo, Ravi",
        Some((Exact, High, &[])),
        None,
    );
    check(
        Kind::PersonName,
        "Okonkwo, Ravi",
        "Ravi Okonkwo",
        Some((Normalized, Medium, &[NameOrderSwapped])),
        None,
    );
}

#[test]
fn person_terms_that_are_too_thin_are_refused() {
    for bad in [
        "Ravi",
        "R. Okonkwo",
        "Okonkwo",
        "Ravi O.",
        "R O",
        "  ",
        "a, b, c",
    ] {
        let err = TermSet::compile(&[Term {
            id: TermId(9),
            kind: Kind::PersonName,
            text: bad.to_owned(),
        }])
        .unwrap_err();
        assert!(
            matches!(err, Error::InvalidTerm { id: TermId(9), .. }),
            "{bad:?}"
        );
    }
}

#[test]
fn handle_is_exact_with_a_token_boundary() {
    let t = "darkfox77";
    for page in [
        "darkfox77",
        "by darkfox77:",
        "@darkfox77",
        "(darkfox77)",
        "darkfox77.",
        "darkfox77, hi",
        "u/darkfox77",
    ] {
        check(Kind::Handle, t, page, Some((Exact, High, &[])), Some(t));
    }
    for page in [
        "DarkFox77",
        "darkfox",
        "darkfox77_",
        "darkfox77-2",
        "x-darkfox77",
        "xdarkfox77",
        "darkfox777",
        "darkfox77.net",
        "my.darkfox77",
        "darkfox 77",
    ] {
        check(Kind::Handle, t, page, None, None);
    }
}

#[test]
fn cve_rule() {
    let t = "CVE-2024-12345";
    check(
        Kind::Cve,
        t,
        "fixes CVE-2024-12345.",
        Some((Exact, High, &[])),
        Some(t),
    );
    check(
        Kind::Cve,
        t,
        "cve-2024-12345",
        Some((Wb, High, &[CaseInsensitive])),
        None,
    );
    check(
        Kind::Cve,
        "cve-2024-12345",
        "CVE-2024-12345",
        Some((Exact, High, &[])),
        None,
    );
    check(
        Kind::Cve,
        t,
        "CVE\u{2011}2024\u{2011}12345",
        Some((Normalized, Medium, &[CompatFold])),
        None,
    );
    for page in [
        "CVE-2024-123456",
        "CVE-2024-1234",
        "XCVE-2024-12345",
        "CVE-2023-12345",
        "CVE 2024 12345",
        "CVE-2024-12345x",
        "CVE-2024-12345_1",
    ] {
        check(Kind::Cve, t, page, None, None);
    }
    for bad in [
        "CVE-24-1",
        "CVE-2024-12345678",
        "FOO-2024-12345",
        "CVE-2024-123",
        "CVE-2024-12345-1",
    ] {
        assert!(
            matches!(
                TermSet::compile(&[Term {
                    id: TermId(1),
                    kind: Kind::Cve,
                    text: bad.into()
                }]),
                Err(Error::InvalidTerm {
                    why: Invalid::NotACve,
                    ..
                })
            ),
            "{bad}"
        );
    }
}

#[test]
fn ioc_rule() {
    let ip = "198.51.100.23";
    for page in [
        "198.51.100.23",
        "from 198.51.100.23:443",
        "198.51.100.23.",
        "ip=198.51.100.23,",
        "[198.51.100.23]",
    ] {
        check(Kind::Ioc, ip, page, Some((Exact, High, &[])), Some(ip));
    }
    for page in [
        "198.51.100.230",
        "1198.51.100.23",
        "198.51.100.23.4",
        "198.51.100.2",
        "198.51.100.23-1",
        "v198.51.100.23",
        "198.51.100,23",
    ] {
        check(Kind::Ioc, ip, page, None, None);
    }
    let h = "5d41402abc4b2a76b9719d911017c592";
    check(
        Kind::Ioc,
        h,
        "md5: 5D41402ABC4B2A76B9719D911017C592",
        Some((Wb, High, &[CaseInsensitive])),
        None,
    );
    check(Kind::Ioc, h, "5d41402abc4b2a76b9719d911017c59", None, None);
    check(
        Kind::Ioc,
        h,
        "5d41402abc4b2a76b9719d911017c5921",
        None,
        None,
    );
    check(
        Kind::Ioc,
        h,
        "sha1-5d41402abc4b2a76b9719d911017c592",
        None,
        None,
    );
    // No folding for an IOC.
    check(
        Kind::Ioc,
        h,
        "５d41402abc4b2a76b9719d911017c592",
        None,
        None,
    );
}

#[test]
fn context_reasons() {
    let t = "Zephyrix";
    // Name kind in a URL: one level down. The span is the same.
    check(
        Kind::Brand,
        t,
        "https://x.example/Zephyrix",
        Some((Exact, Medium, &[InsideUrl])),
        None,
    );
    check(
        Kind::Brand,
        t,
        "see www.Zephyrix.example",
        Some((Exact, Medium, &[InsideUrl])),
        None,
    );
    check(
        Kind::Brand,
        t,
        "http://zephyrix.example/",
        Some((Wb, Low, &[InsideUrl])),
        None,
    );
    // A markdown link text is not inside the URL.
    let s = one(Kind::Brand, t);
    let f = s.scan("[Zephyrix](https://x.example)").unwrap();
    assert_eq!(f.matches.len(), 1);
    assert!(!has(&f.matches[0], InsideUrl));
    assert_eq!(f.matches[0].confidence, High);
    // Code: information only.
    let fenced = "intro\n```\nuse Zephyrix here\n```\nafter Zephyrix\n";
    let f = s.scan(fenced).unwrap();
    assert_eq!(f.matches.len(), 2);
    assert!(has(&f.matches[0], InCodeBlock));
    assert!(!has(&f.matches[1], InCodeBlock));
    assert_eq!(f.matches[0].confidence, High);
    let f = s.scan("run `Zephyrix --help` or `Zephyrix`").unwrap();
    assert!(!has(&f.matches[0], InCodeBlock));
    assert!(has(&f.matches[1], InCodeBlock));
    let f = s.scan("~~~\nZephyrix\n").unwrap();
    assert!(has(&f.matches[0], InCodeBlock));
    // A domain in a URL is not lowered.
    check(
        Kind::Domain,
        "example.com",
        "https://example.com/",
        Some((Exact, High, &[InsideUrl])),
        None,
    );
}

#[test]
fn spans_cover_combining_marks_and_stay_on_boundaries() {
    let s = one(Kind::Brand, "Zephyrix");
    let page = "a Ze\u{301}phyrix\u{301} b";
    let f = s.scan(page).unwrap();
    assert_eq!(f.matches.len(), 1);
    let m = &f.matches[0];
    assert_eq!(&page[m.span.clone()], "Ze\u{301}phyrix\u{301}");
    assert!(page.is_char_boundary(m.excerpt.start) && page.is_char_boundary(m.excerpt.end));
}

#[test]
fn excerpt_is_bounded_and_holds_the_span() {
    let s = one(Kind::Brand, "Zephyrix");
    let filler = "é".repeat(400);
    let page = format!("{filler} Zephyrix {filler}");
    let f = s.scan(&page).unwrap();
    let m = &f.matches[0];
    assert!(m.excerpt.len() <= EXCERPT_BYTES);
    assert!(m.excerpt.start <= m.span.start && m.span.end <= m.excerpt.end);
    assert!(page.is_char_boundary(m.excerpt.start) && page.is_char_boundary(m.excerpt.end));
    // At the edges of the page.
    let f = s.scan("Zephyrix").unwrap();
    assert_eq!(f.matches[0].excerpt, 0..8);
    // A span longer than the window: the window starts at the span.
    let long = format!("Zephyrix{}Zephyrix", " ".repeat(2));
    let t = one(Kind::Organization, &long);
    let page = format!("a Zephyrix{}Zephyrix b", " ".repeat(1000));
    let f = t.scan(&page).unwrap();
    assert_eq!(f.matches.len(), 1);
    assert_eq!(f.matches[0].excerpt.len(), EXCERPT_BYTES);
    assert_eq!(f.matches[0].excerpt.start, f.matches[0].span.start);
}

#[test]
fn overlap_of_one_term_keeps_the_best_and_two_terms_both_stay() {
    // The fuzzy word `Zephyrix公` is longer than the exact span. The stronger matcher wins.
    check(
        Kind::Brand,
        "Zephyrix",
        "Zephyrix\u{516c}",
        Some((Exact, High, &[])),
        Some("Zephyrix"),
    );
    let s = set(&[
        (1, Kind::Brand, "Zephyrix"),
        (2, Kind::Organization, "Zephyrix Labs"),
    ]);
    let f = s.scan("Zephyrix Labs").unwrap();
    assert_eq!(f.matches.len(), 2);
    assert_eq!(f.matches[0].term, TermId(1));
    assert_eq!(f.matches[1].term, TermId(2));
    // Exact and fuzzy hit the same word. Only the exact one stays.
    let f = one(Kind::Brand, "Zephyrix").scan("Zephyrix").unwrap();
    assert_eq!(f.matches.len(), 1);
    assert_eq!(f.matches[0].matcher, Exact);
    // Two terms with the same text are two matches.
    let s = set(&[(1, Kind::Brand, "Zephyrix"), (2, Kind::Product, "zephyrix")]);
    assert_eq!(s.scan("Zephyrix").unwrap().matches.len(), 2);
}

#[test]
fn results_are_sorted_and_repeatable_and_pages_do_not_share_state() {
    let s = set(&[
        (7, Kind::Brand, "Zephyrix"),
        (3, Kind::Domain, "example.com"),
        (5, Kind::Brand, "Orca"),
    ]);
    let a = "Orca at example.com and Zephyrix, Orca again";
    let b = "nothing here";
    let fa = s.scan(a).unwrap();
    let starts: Vec<usize> = fa.matches.iter().map(|m| m.span.start).collect();
    assert!(starts.windows(2).all(|w| w[0] <= w[1]));
    assert_eq!(fa.matches.len(), 4);
    let fb = s.scan(b).unwrap();
    assert!(fb.matches.is_empty());
    assert_eq!(s.scan(a).unwrap(), fa);
    assert_eq!(s.scan(b).unwrap(), fb);
    // A page scanned after another gives the same answer as alone.
    let t = set(&[
        (7, Kind::Brand, "Zephyrix"),
        (3, Kind::Domain, "example.com"),
        (5, Kind::Brand, "Orca"),
    ]);
    assert_eq!(t.scan(b).unwrap(), fb);
}

#[test]
fn caps_and_typed_errors() {
    let many: Vec<Term> = (0..=MAX_TERMS as u32)
        .map(|i| Term {
            id: TermId(i),
            kind: Kind::Brand,
            text: format!("brandname{i}"),
        })
        .collect();
    assert_eq!(
        TermSet::compile(&many).unwrap_err(),
        Error::TooManyTerms {
            given: MAX_TERMS + 1
        }
    );
    assert!(TermSet::compile(&many[..MAX_TERMS]).is_ok());
    let dup = [
        Term {
            id: TermId(1),
            kind: Kind::Brand,
            text: "Zephyrix".into(),
        },
        Term {
            id: TermId(1),
            kind: Kind::Brand,
            text: "Orca".into(),
        },
    ];
    assert_eq!(
        TermSet::compile(&dup).unwrap_err(),
        Error::DuplicateId(TermId(1))
    );

    let s = one(Kind::Brand, "Zephyrix");
    let big = "a".repeat(MAX_PAGE_BYTES + 1);
    assert_eq!(
        s.scan(&big).unwrap_err(),
        Error::PageTooLarge {
            bytes: MAX_PAGE_BYTES + 1
        }
    );
    assert!(s.scan(&big[..MAX_PAGE_BYTES]).is_ok());

    // Too many matches: the first ones, flagged.
    let page = "Zephyrix ".repeat(1000);
    let f = s.scan(&page).unwrap();
    assert_eq!(f.matches.len(), MAX_MATCHES);
    assert!(f.truncated);
    assert_eq!(f.matches[0].span, 0..8);
    let f = s.scan(&"Zephyrix ".repeat(MAX_MATCHES)).unwrap();
    assert_eq!(f.matches.len(), MAX_MATCHES);
    assert!(!f.truncated);
}

#[test]
fn bad_terms_are_refused_by_kind() {
    let bad: &[(Kind, &str, Invalid)] = &[
        (Kind::Brand, "", Invalid::Empty),
        (Kind::Brand, "   ", Invalid::Empty),
        (Kind::Brand, "ab", Invalid::TooShort),
        (Kind::Brand, "ａｂ", Invalid::TooShort),
        (Kind::Handle, "ab", Invalid::TooShort),
        (Kind::Honeytoken, "short", Invalid::TooShort),
        (Kind::Honeytoken, "has space inside", Invalid::Whitespace),
        (Kind::Ioc, "abc", Invalid::TooShort),
        (Kind::Ioc, "a b c d e f", Invalid::Whitespace),
        (Kind::Domain, "example", Invalid::NotADomain),
        (Kind::Domain, "a.", Invalid::NotADomain),
        (Kind::Domain, ".example.com", Invalid::NotADomain),
        (Kind::Domain, "exa mple.com", Invalid::NotADomain),
        (Kind::Domain, "example.com/path", Invalid::NotADomain),
        (Kind::Domain, "-a.example.com", Invalid::NotADomain),
        (Kind::Domain, "@example.com", Invalid::NotADomain),
        (Kind::Domain, "bücher.de", Invalid::NotADomain),
        (Kind::Domain, "exаmple.com", Invalid::NotADomain),
        (Kind::EmailDomain, "user@example.com", Invalid::NotADomain),
        (Kind::EmailDomain, "com", Invalid::NotADomain),
        (
            Kind::Brand,
            &"x".repeat(MAX_TERM_BYTES + 1),
            Invalid::TooLong,
        ),
    ];
    for &(kind, text, why) in bad {
        let r = TermSet::compile(&[Term {
            id: TermId(4),
            kind,
            text: text.into(),
        }]);
        assert_eq!(
            r.unwrap_err(),
            Error::InvalidTerm { id: TermId(4), why },
            "{kind:?} {text:?}"
        );
    }
    // Good ones that look odd.
    for (kind, text) in [
        (Kind::Domain, "Example.COM."),
        (Kind::Domain, "a-b.example.com"),
        (Kind::EmailDomain, "@Example.com"),
        (Kind::Brand, "  Zephyrix  "),
        (Kind::Ioc, "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"),
    ] {
        assert!(
            TermSet::compile(&[Term {
                id: TermId(1),
                kind,
                text: text.into()
            }])
            .is_ok(),
            "{text}"
        );
    }
}

#[test]
fn nothing_prints_the_term_text() {
    let secret = "Zephyrix-secret-name";
    let t = Term {
        id: TermId(1),
        kind: Kind::Brand,
        text: secret.into(),
    };
    assert!(!format!("{t:?}").contains("Zephyrix"));
    let s = TermSet::compile(&[t]).unwrap();
    assert!(!format!("{s:?}").contains("Zephyrix"));
    let f = s.scan("see Zephyrix-secret-name now").unwrap();
    assert_eq!(f.matches.len(), 1);
    assert!(!format!("{f:?}").contains("Zephyrix"));
    for e in [
        Error::InvalidTerm {
            id: TermId(1),
            why: Invalid::TooShort,
        },
        Error::DuplicateId(TermId(1)),
    ] {
        assert!(!e.to_string().contains("Zephyrix"));
    }
}

#[test]
fn codes_are_unique_and_machine_readable() {
    let mut seen = HashSet::new();
    for k in Kind::ALL {
        assert!(seen.insert(k.code()));
    }
    for m in Matcher::ALL {
        assert!(seen.insert(m.code()));
    }
    for c in [Low, Medium, High] {
        assert!(seen.insert(c.code()));
    }
    let all = [
        ExactCase,
        CaseInsensitive,
        Reason::WordBoundary,
        DiacriticFold,
        CompatFold,
        HomoglyphFold,
        WhitespaceFold,
        TermFormDiffers,
        SingleScriptHomoglyph,
        EditDistance1,
        EditDistance2,
        DomainSuffixMatch,
        EmailAddress,
        EmailAtDomain,
        NameOrderSwapped,
        Initials,
        MiddleInitial,
        MiddleNameOmitted,
        ShortTerm,
        HoneytokenExact,
        InsideUrl,
        InCodeBlock,
    ];
    let mut codes = HashSet::new();
    for r in all {
        let c = r.code();
        assert!(
            c.bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit()),
            "{c}"
        );
        assert!(codes.insert(c), "{c}");
    }
    assert!(Matcher::Exact < Matcher::Fuzzy && Low < High);
}

#[test]
fn term_form_differs_when_the_term_itself_needs_the_fold() {
    // The term has a mark and the page does not.
    check(
        Kind::Brand,
        "Zéphyrix",
        "Zephyrix",
        Some((Normalized, Medium, &[TermFormDiffers])),
        None,
    );
    check(
        Kind::Brand,
        "Zéphyrix",
        "Zéphyrix",
        Some((Exact, High, &[])),
        None,
    );
}

// ------------------------------------------------------------------ audit round

#[test]
fn a_hyphen_or_apostrophe_between_letters_glues_a_name() {
    let t = "John Smith";
    for page in [
        "John Smith-Jones",
        "Mary-John Smith",
        "Smith-John Smith",
        "John Smith-Brown",
        "John Smith'x",
        "O'John Smith",
    ] {
        check(Kind::PersonName, t, page, None, None);
    }
    check(
        Kind::PersonName,
        "Jane Smith",
        "Mary-Jane Smith",
        None,
        None,
    );
    check(
        Kind::PersonName,
        "Jane Smith",
        "Jane Smith-Brown",
        None,
        None,
    );
    check(Kind::Brand, "Zephyrix", "Zephyrix-Labs", None, None);
    check(
        Kind::Organization,
        "Northwind Traders",
        "Northwind Traders-Ltd",
        None,
        None,
    );
    // A hyphen not between two letters, and a possessive, do not glue.
    check(
        Kind::PersonName,
        t,
        "John Smith - the owner",
        Some((Exact, High, &[])),
        None,
    );
    check(
        Kind::PersonName,
        t,
        "John Smith's car",
        Some((Exact, High, &[])),
        None,
    );
    check(
        Kind::PersonName,
        t,
        "John Smith\u{2019}s car",
        Some((Exact, High, &[])),
        None,
    );
    check(
        Kind::PersonName,
        t,
        "John Smith-",
        Some((Exact, High, &[])),
        None,
    );
    check(
        Kind::PersonName,
        t,
        "(John Smith)",
        Some((Exact, High, &[])),
        None,
    );
    // Initials and `Last, First` still work.
    check(
        Kind::PersonName,
        t,
        "Smith, John",
        Some((Normalized, Medium, &[NameOrderSwapped])),
        None,
    );
    check(
        Kind::PersonName,
        t,
        "J. Smith",
        Some((Normalized, Low, &[Initials])),
        None,
    );
}

#[test]
fn a_longer_name_that_holds_the_term_is_low() {
    let t = "Jane Smith";
    for page in [
        "we met Mary Jane Smith today",
        "we met Jane Smith Brown today",
        "we met Anna Marie Jane Smith today",
        "we met Jane Smith Brown.",
        "we met Jane Smith Brown-Jones",
        "we met Jane Smith Brown. Then left",
    ] {
        check(
            Kind::PersonName,
            t,
            page,
            Some((Exact, Low, &[AdjacentNamePart])),
            None,
        );
    }
    // A capital that sentence position explains, a title, lower case words, a newline and a
    // sentence end do not count.
    for page in [
        "Yesterday Jane Smith left",
        "It rained. Yesterday Jane Smith left",
        "It rained\nYesterday Jane Smith left",
        "Is it? Yesterday Jane Smith left",
        "He said: Yesterday Jane Smith left",
        "The Jane Smith report",
        "we met Dr Jane Smith today",
        "we met Mrs Jane Smith today",
        "we met a Jane Smith today",
        "we met Jane Smith yesterday",
        "we met\nJane Smith\nBrown wrote",
        "we met Jane Smith.\nBrown wrote",
        "we met Jane Smith. Brown wrote",
        "we met JANE Jane Smith today",
        "we met Jane Smith, Brown said",
    ] {
        check(Kind::PersonName, t, page, Some((Exact, High, &[])), None);
    }
    // Only a person name is demoted, not a brand.
    check(
        Kind::Brand,
        "Zephyrix",
        "we use Zephyrix Labs daily",
        Some((Exact, High, &[])),
        None,
    );
}

#[test]
fn a_handle_in_an_address_is_not_a_handle() {
    let t = "darkfox77";
    check(
        Kind::Handle,
        t,
        "mail darkfox77@example.test now",
        None,
        None,
    );
    check(Kind::Handle, t, "a.b+darkfox77@example.test", None, None);
    check(
        Kind::Handle,
        t,
        "ping @darkfox77 now",
        Some((Exact, High, &[])),
        None,
    );
    check(
        Kind::Handle,
        t,
        "darkfox77 @ home",
        Some((Exact, High, &[])),
        None,
    );
    // In a URL path it is a mention at a lower level.
    check(
        Kind::Handle,
        t,
        "see https://forum.example.test/u/darkfox77",
        Some((Exact, Medium, &[InsideUrl])),
        None,
    );
}

#[test]
fn user_information_is_not_the_host() {
    // Built at run time so secret scanners do not read the test input as a credential.
    let colon = ':';
    for page in [
        format!("http://example.com{colon}80@evil.net/"),
        format!("http://example.com{colon}pw@evil.net/"),
        format!("http://example.com{colon}p%40ss@evil.net"),
        format!("ftp://example.com{colon}@evil.net/x"),
    ] {
        check(Kind::Domain, "example.com", &page, None, None);
        check(Kind::EmailDomain, "example.com", &page, None, None);
    }
    for page in [
        "http://example.com:8080/x@y",
        "example.com: mail bob@evil.net",
        "http://example.com:80/",
        "example.com:443?u=a@b",
    ] {
        check(
            Kind::Domain,
            "example.com",
            page,
            Some((Exact, High, &[])),
            None,
        );
    }
}

#[test]
fn domains_match_next_to_scripts_without_spaces_and_in_percent_encoding() {
    for page in [
        "請訪問example.com網站",
        "example.com是",
        "访问 example.com。欢迎",
        "访问example.com。欢迎",
        "我的网站：example.com，欢迎",
    ] {
        check(
            Kind::Domain,
            "example.com",
            page,
            Some((Exact, High, &[])),
            Some("example.com"),
        );
    }
    check(
        Kind::EmailDomain,
        "example.org",
        "邮件bob@example.org联系",
        Some((Exact, High, &[EmailAtDomain])),
        Some("example.org"),
    );
    // Percent-encoded separators.
    check(
        Kind::Domain,
        "example.com",
        "https://evil.test/r?u=https%3A%2F%2Fexample.com%2F",
        Some((Exact, Medium, &[PercentEncoded, InsideUrl])),
        Some("example.com"),
    );
    check(
        Kind::Domain,
        "example.com",
        "https://evil.test/r?u=https%3a%2f%2fexample.com",
        Some((Exact, Medium, &[PercentEncoded])),
        None,
    );
    check(
        Kind::EmailDomain,
        "example.com",
        "mailto:bob%40example.com",
        Some((Exact, High, &[PercentEncoded, EmailAtDomain])),
        None,
    );
    // Not separators: other escapes and plain letters.
    for page in [
        "xx%2Enotexample.com",
        "https://evil.test/?u=a%41example.com",
        "https%3A%2F%2Fnotexample.com",
        "a%2Fexample.com.evil.net",
    ] {
        check(Kind::Domain, "example.com", page, None, None);
    }
    check(
        Kind::EmailDomain,
        "example.com",
        "a%2Fexample.com",
        None,
        None,
    );
}

#[test]
fn domain_cve_and_ioc_in_a_query_string_are_one_level_down() {
    check(
        Kind::Domain,
        "example.com",
        "https://evil.test/?u=example.com",
        Some((Exact, Medium, &[InsideUrl])),
        None,
    );
    check(
        Kind::Domain,
        "example.com",
        "https://evil.test/#example.com",
        Some((Exact, Medium, &[InsideUrl])),
        None,
    );
    check(
        Kind::Cve,
        "CVE-2024-12345",
        "https://x.test/s?q=CVE-2024-12345",
        Some((Exact, Medium, &[InsideUrl])),
        None,
    );
    check(
        Kind::Ioc,
        "198.51.100.23",
        "https://x.test/s?ip=198.51.100.23",
        Some((Exact, Medium, &[InsideUrl])),
        None,
    );
    // The host or the path of a URL is information only.
    check(
        Kind::Domain,
        "example.com",
        "https://example.com/p?x=1",
        Some((Exact, High, &[InsideUrl])),
        None,
    );
    check(
        Kind::Cve,
        "CVE-2024-12345",
        "https://x.test/CVE-2024-12345",
        Some((Exact, High, &[InsideUrl])),
        None,
    );
    // A honeytoken is never lowered.
    check(
        Kind::Honeytoken,
        "HT-4f9a2c71d0b3",
        "https://x.test/?t=HT-4f9a2c71d0b3",
        Some((Exact, High, &[])),
        None,
    );
}

#[test]
fn a_wallet_in_other_case_is_medium() {
    let w = "1Kq7mVx2NpR9sTb4WcY8zDfGhJ3LaUe5Zt";
    check(
        Kind::Ioc,
        w,
        &format!("pay {w} now"),
        Some((Exact, High, &[])),
        None,
    );
    check(
        Kind::Ioc,
        w,
        &format!("pay {} now", w.to_lowercase()),
        Some((Wb, Medium, &[CaseInsensitive, CaseDiffers])),
        None,
    );
    // A hash has one case, so its other case is the same value.
    let h = "5d41402abc4b2a76b9719d911017c592";
    let f = one(Kind::Ioc, h).scan(&h.to_uppercase()).unwrap();
    assert_eq!(f.matches.len(), 1);
    assert_eq!(f.matches[0].confidence, High);
    assert!(!has(&f.matches[0], CaseDiffers));
}

#[test]
fn the_match_list_is_sorted_by_span_then_the_callers_id() {
    // The caller's ids are not in input order.
    let s = set(&[
        (9, Kind::Brand, "Zephyrix"),
        (3, Kind::Product, "Zephyrix"),
        (5, Kind::Brand, "Orca"),
        (1, Kind::Domain, "example.com"),
    ]);
    let f = s.scan("example.com Orca Zephyrix").unwrap();
    let got: Vec<(usize, u32)> = f.matches.iter().map(|m| (m.span.start, m.term.0)).collect();
    assert_eq!(got, vec![(0, 1), (12, 5), (17, 3), (17, 9)]);
    // Terms with the same kind and text share patterns and still give one match per id.
    let s = set(&[
        (30, Kind::Domain, "example.com"),
        (10, Kind::Domain, "Example.com"),
        (20, Kind::Domain, "example.com"),
    ]);
    let f = s.scan("a example.com b").unwrap();
    let ids: Vec<u32> = f.matches.iter().map(|m| m.term.0).collect();
    assert_eq!(ids, vec![10, 20, 30]);
    // The same text under two kinds is two entries: each match keeps its own kind.
    let s = set(&[(9, Kind::Brand, "Zephyrix"), (3, Kind::Product, "Zephyrix")]);
    let f = s.scan("a Zephyrix b").unwrap();
    let kinds: Vec<(u32, Kind)> = f.matches.iter().map(|m| (m.term.0, m.kind)).collect();
    assert_eq!(kinds, vec![(3, Kind::Product), (9, Kind::Brand)]);
    assert!(f.matches.iter().all(|m| m.span == f.matches[0].span));
}

fn honey_set() -> TermSet {
    set(&[
        (1, Kind::Brand, "Zephyrix"),
        (2, Kind::Honeytoken, "HT-4f9a2c71d0b3"),
        (3, Kind::Domain, "example.com"),
    ])
}

#[test]
fn over_the_cap_the_weak_matches_go_first_and_a_honeytoken_stays() {
    let s = honey_set();
    let page = format!("{} HT-4f9a2c71d0b3", "Zephyrix ".repeat(600));
    let f = s.scan(&page).unwrap();
    assert!(f.truncated && !f.is_complete());
    assert_eq!(f.matches.len(), MAX_MATCHES);
    assert!(f.matches.iter().any(|m| m.kind == Kind::Honeytoken));
    // Page order is kept.
    assert!(
        f.matches
            .windows(2)
            .all(|w| w[0].span.start <= w[1].span.start)
    );

    // Fuzzy and low matches leave before high ones, whatever their place on the page.
    let page = format!("{}{}", "Zephyrx ".repeat(400), "Zephyrix ".repeat(300));
    let f = s.scan(&page).unwrap();
    assert!(f.truncated);
    assert_eq!(f.matches.len(), MAX_MATCHES);
    assert_eq!(f.matches.iter().filter(|m| m.matcher == Exact).count(), 300);
    assert_eq!(f.matches.iter().filter(|m| m.matcher == Fuzzy).count(), 200);

    // Two passes that each stay under their own cap: only the merge goes over, and it sets the flag.
    let page = format!(
        "{}{}",
        "Zephyrix ".repeat(300),
        "HT-4f9a2c71d0b3 ".repeat(300)
    );
    let f = s.scan(&page).unwrap();
    assert!(f.truncated);
    assert_eq!(f.matches.len(), MAX_MATCHES);
    assert_eq!(
        f.matches
            .iter()
            .filter(|m| m.kind == Kind::Honeytoken)
            .count(),
        300
    );
}

#[test]
fn a_honeytoken_flood_stops_its_own_pass_and_says_so() {
    let s = honey_set();
    let f = s.scan(&"HT-4f9a2c71d0b3 ".repeat(RAW_CAP + 1000)).unwrap();
    assert!(f.truncated);
    assert_eq!(f.matches.len(), MAX_MATCHES);
    assert!(f.matches.iter().all(|m| m.kind == Kind::Honeytoken));
    let f = s.scan("HT-4f9a2c71d0b3").unwrap();
    assert!(f.is_complete());
    assert_eq!(f.matches.len(), 1);
}

#[test]
fn overlap_removal_happens_before_the_cap() {
    // Several variants of one person overlap on a mention. 450 mentions are 450 matches.
    let s = set(&[(1, Kind::PersonName, "Ravi Kumar Okonkwo")]);
    let f = s.scan(&"Ravi Kumar Okonkwo, ".repeat(450)).unwrap();
    assert_eq!(f.matches.len(), 450);
    assert!(f.is_complete());
}

#[test]
fn fuzzy_incomplete_is_set_when_the_fuzzy_pass_is_cut() {
    let s = one(Kind::Brand, "Zephyrix");
    let f = s.scan(&"Zephyrx ".repeat(RAW_CAP + 100)).unwrap();
    assert!(f.fuzzy_incomplete);
    assert!(!f.is_complete());
    let f = s.scan(&"Zephyrx ".repeat(100)).unwrap();
    assert!(!f.fuzzy_incomplete);
    assert!(f.is_complete());
    assert_eq!(f.matches.len(), 100);
}

#[test]
fn caps_have_their_published_values() {
    assert_eq!(MAX_CANDIDATES, 4_000_000);
    assert_eq!(fuzzy::WORK_CAP, 20_000_000);
    assert_eq!(RAW_CAP, 2000);
    assert_eq!(URL_WINDOW, 2048);
    assert_eq!(MAX_TRAILING_MARKS, 8);
    assert_eq!(
        (MAX_TERMS, MAX_MATCHES, MAX_PAGE_BYTES, EXCERPT_BYTES),
        (1000, 500, 2 << 20, 280)
    );
}

#[test]
fn the_url_window_is_2048_bytes() {
    let s = one(Kind::Brand, "Zephyrix");
    let near = format!("https://{}/Zephyrix", "a".repeat(1000));
    let f = s.scan(&near).unwrap();
    assert!(has(&f.matches[0], InsideUrl));
    // The scheme is further back than the window: the token is not read as a URL.
    let far = format!("https://{}/Zephyrix", "a".repeat(3000));
    let f = s.scan(&far).unwrap();
    assert!(!has(&f.matches[0], InsideUrl));
    // The window holds the last 2048 bytes before the span. `://` starts 5 bytes into the token.
    for (n, want) in [(2044, true), (2045, false)] {
        let page = format!("https://{}/Zephyrix", "a".repeat(n));
        let f = s.scan(&page).unwrap();
        assert_eq!(has(&f.matches[0], InsideUrl), want, "{n}");
    }
}

#[test]
fn the_excerpt_is_centred_on_the_span() {
    let s = one(Kind::Brand, "Orca");
    let page = format!("{}Orca{}", "x ".repeat(500), " y".repeat(500));
    let f = s.scan(&page).unwrap();
    let m = &f.matches[0];
    // 4 bytes of span, (280 - 4) / 2 = 138 on each side.
    assert_eq!(m.span.start - m.excerpt.start, 138);
    assert_eq!(m.excerpt.end - m.span.end, 138);
    // An odd span length: (280 - 5) / 2 = 137 on each side.
    let s = one(Kind::Brand, "Orcas");
    let page = format!("{}Orcas{}", "x ".repeat(500), " y".repeat(500));
    let m = &s.scan(&page).unwrap().matches[0];
    assert_eq!(m.span.start - m.excerpt.start, 137);
    assert_eq!(m.excerpt.end - m.span.end, 137);
}

#[test]
fn a_page_of_combining_marks_does_not_make_a_huge_span() {
    let s = one(Kind::Brand, "Zephyrix");
    let page = format!("a Zephyrix{} b", "\u{301}".repeat(900_000));
    let t = std::time::Instant::now();
    let f = s.scan(&page).unwrap();
    assert!(t.elapsed().as_secs() < 20);
    assert_eq!(f.matches.len(), 1);
    let m = &f.matches[0];
    // 8 bytes of letters and 8 marks of 2 bytes.
    assert_eq!(m.span.len(), 8 + MAX_TRAILING_MARKS * 2);
    assert!(m.excerpt.len() <= EXCERPT_BYTES);
    // Up to 8 marks are part of the span.
    let page = "Zephyrix\u{301}\u{302}";
    let m = &s.scan(page).unwrap().matches[0];
    assert_eq!(&page[m.span.clone()], page);
}

#[test]
fn a_long_label_walk_is_bounded() {
    let page = format!("bob@{}.example.com", "a".repeat(254));
    check(Kind::EmailDomain, "example.com", &page, None, None);
}

#[test]
fn two_letter_words_are_not_name_parts() {
    for page in ["we met Jane Smith Ng today", "we met Li Jane Smith today"] {
        check(
            Kind::PersonName,
            "Jane Smith",
            page,
            Some((Exact, High, &[])),
            None,
        );
    }
}

#[test]
fn a_percent_colon_is_a_separator() {
    check(
        Kind::Domain,
        "example.com",
        "https://evil.test/r?u=ftp%3Aexample.com",
        Some((Exact, Medium, &[PercentEncoded])),
        Some("example.com"),
    );
}

#[test]
fn over_the_cap_the_lower_level_goes_first_within_one_matcher() {
    let s = one(Kind::Brand, "Zephyrix");
    // Exact in a URL is medium, plain exact is high: same matcher, other level.
    let page = format!(
        "{}{}",
        "https://a.test/Zephyrix ".repeat(400),
        "Zephyrix ".repeat(300)
    );
    let f = s.scan(&page).unwrap();
    assert!(f.truncated);
    assert_eq!(f.matches.len(), MAX_MATCHES);
    assert_eq!(
        f.matches.iter().filter(|m| m.confidence == High).count(),
        300
    );
    assert!(f.matches.iter().all(|m| m.matcher == Exact));
}

#[test]
fn over_the_cap_the_stronger_matcher_goes_first_at_one_level() {
    let s = one(Kind::Brand, "Zephyrix");
    // A lower case brand is word_boundary and medium. Exact in a URL is exact and medium.
    let page = format!(
        "{}{}",
        "zephyrix ".repeat(400),
        "https://a.test/Zephyrix ".repeat(300)
    );
    let f = s.scan(&page).unwrap();
    assert!(f.truncated);
    assert_eq!(f.matches.len(), MAX_MATCHES);
    assert!(f.matches.iter().all(|m| m.confidence == Medium));
    assert_eq!(f.matches.iter().filter(|m| m.matcher == Exact).count(), 300);
}

#[test]
fn a_fuzzy_scan_cut_by_its_work_cap_is_not_complete() {
    // Distinct words that share 3-grams with every term and are too far from all of them.
    let terms: Vec<(u32, Kind, String)> = (0..100)
        .map(|i| (i, Kind::Brand, format!("aaaaaaaaab{i:02}")))
        .collect();
    let refs: Vec<(u32, Kind, &str)> = terms.iter().map(|(i, k, s)| (*i, *k, s.as_str())).collect();
    let s = set(&refs);
    let mut page = String::new();
    for i in 0..80_000u32 {
        let l: String = (0..4)
            .map(|k| (b'b' + ((i / 26u32.pow(k)) % 25) as u8) as char)
            .collect();
        page.push_str(&format!("aaaaaaaz{l} "));
    }
    let f = s.scan(&page).unwrap();
    assert!(f.matches.is_empty());
    assert!(f.fuzzy_incomplete);
    assert!(!f.truncated);
    assert!(!f.is_complete());
}
