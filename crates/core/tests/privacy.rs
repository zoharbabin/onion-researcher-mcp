#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! The query privacy ladder: classes, reach, term cuts and typed queries (plan 10.5, task P5-8).
//!
//! Every name and value here is made up. High-entropy values are built at run time. No network.

use onion_researcher_core::engagement::{
    Engagement, HuntMode, Intent, Subject, SubjectKey, SubjectKind, may_send_remote,
};
use onion_researcher_core::outbound;
use onion_researcher_core::privacy::{
    Class, Destination, Held, Outcome, QueryRefusal, Request, check_query, check_request_text,
    class_of, plan_terms, reach,
};

const TOKEN: &str = "falcon-zebra-code";

fn toml(flag: bool, extra: &str) -> String {
    format!(
        r#"id = "eng-1"
owner = "ops@example.com"
approver = "lead@example.com"
purpose = "own_org_threat_intel"
basis = "Policy SEC-1, ticket EX-1"
starts = 2027-01-01T00:00:00Z
expires = 2027-04-01T00:00:00Z
modes = ["brand_exposure", "person_exposure", "secret_leak", "source_health", "ioc_pivot"]
allow_remote_sensitive_terms = {flag}

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp", "Widget Holdings"]
domains = ["example.com"]

[[subject]]
id = "org-two"
kind = "organization"
names = ["Falcon Zebra Code Holdings"]

[[subject]]
id = "tok-1"
kind = "honeytoken"
values = ["{TOKEN}"]

[[subject]]
id = "person-1"
kind = "person"
names = ["Jane Example"]
emails = ["jane.example@example.com"]
person_basis = "consent"
{extra}"#
    )
}

fn eng(flag: bool) -> Engagement {
    Engagement::parse(toml(flag, "").as_bytes(), &SubjectKey::stable([7; 32])).unwrap()
}

fn sub<'a>(e: &'a Engagement, id: &str) -> &'a Subject {
    e.subject(id).unwrap()
}

fn req<'a>(e: &'a Engagement, mode: HuntMode, intent: Intent, id: &str) -> Request<'a> {
    Request {
        engagement: e,
        mode,
        intent,
        subject: sub(e, id),
    }
}

fn first_intent(mode: HuntMode) -> Intent {
    mode.allowed_intents()[0]
}

/// The rule of plan 10.5, written out again so a change in the code shows up here.
fn oracle(mode: HuntMode, kind: SubjectKind, flag: bool) -> Destination {
    if mode == HuntMode::SecretLeak {
        return Destination::Local;
    }
    match kind {
        SubjectKind::Person | SubjectKind::Honeytoken if flag => Destination::Remote,
        SubjectKind::Person | SubjectKind::Honeytoken => Destination::Catalog,
        _ => Destination::Remote,
    }
}

// ---------------------------------------------------------------- reach

#[test]
fn the_reach_table_is_pinned() {
    use Destination::{Catalog, Local, Remote};
    use HuntMode as M;
    use SubjectKind as K;
    // (mode, kind, flag, want)
    #[rustfmt::skip]
    let cases = [
        (M::BrandExposure,  K::Organization, false, Remote),
        (M::BrandExposure,  K::Organization, true,  Remote),
        (M::IocPivot,       K::Indicator,    false, Remote),
        (M::PersonExposure, K::Person,       false, Catalog),
        (M::PersonExposure, K::Person,       true,  Remote),
        (M::SecretLeak,     K::Honeytoken,   false, Local),
        (M::SecretLeak,     K::Honeytoken,   true,  Local),
        (M::SourceHealth,   K::Honeytoken,   false, Catalog),
        (M::SourceHealth,   K::Honeytoken,   true,  Remote),
        (M::SourceHealth,   K::Organization, false, Remote),
    ];
    for (mode, kind, flag, want) in cases {
        let e = eng(flag);
        let got = reach(mode, first_intent(mode), kind, &e);
        assert_eq!(got, Some(want), "{mode:?} {kind:?} flag {flag}");
    }
}

#[test]
fn reach_agrees_with_the_engagement_rule_for_every_mode_kind_and_flag() {
    for flag in [false, true] {
        let e = eng(flag);
        for mode in HuntMode::ALL {
            for kind in SubjectKind::ALL {
                let r = reach(mode, first_intent(mode), kind, &e);
                assert_eq!(
                    r == Some(Destination::Remote),
                    may_send_remote(mode, kind, &e),
                    "{mode:?} {kind:?} flag {flag}"
                );
                assert_eq!(
                    r,
                    Some(oracle(mode, kind, flag)),
                    "{mode:?} {kind:?} flag {flag}"
                );
            }
        }
    }
}

#[test]
fn the_more_sensitive_the_class_the_shorter_the_reach() {
    let mut rows = Vec::new();
    for flag in [false, true] {
        let e = eng(flag);
        for mode in HuntMode::ALL {
            for kind in SubjectKind::ALL {
                let r = reach(mode, first_intent(mode), kind, &e).unwrap();
                rows.push((class_of(mode, kind), r, flag));
            }
        }
    }
    for a in &rows {
        for b in &rows {
            // The flag is part of the engagement, so compare rows of one engagement.
            if a.2 == b.2 && a.0 >= b.0 {
                assert!(a.1 <= b.1, "{a:?} {b:?}");
            }
        }
    }
    // Every class and every destination is used, so the loop above is not empty.
    for class in [Class::Open, Class::Sensitive, Class::Secret] {
        assert!(rows.iter().any(|r| r.0 == class));
    }
    for d in Destination::ALL {
        assert!(rows.iter().any(|r| r.1 == d));
    }
    assert!(Class::Open < Class::Sensitive && Class::Sensitive < Class::Secret);
    assert!(
        Destination::Local < Destination::Catalog && Destination::Catalog < Destination::Remote
    );
}

#[test]
fn a_fixed_limit_intent_has_no_reach_and_every_term_is_held() {
    let e = eng(true);
    let limits: Vec<Intent> = Intent::ALL
        .into_iter()
        .filter(|i| i.fixed_limit().is_some())
        .collect();
    assert!(limits.len() >= 8);
    for intent in limits {
        for kind in SubjectKind::ALL {
            assert_eq!(reach(HuntMode::BrandExposure, intent, kind, &e), None);
        }
        for to in Destination::ALL {
            let p = plan_terms(&req(&e, HuntMode::BrandExposure, intent, "org-main"), to);
            assert!(p.send.is_empty(), "{intent:?} {to:?}");
            assert_eq!(p.outcome(), Outcome::Nothing);
            assert!(p.held.iter().all(|h| *h == Held::FixedLimit));
            assert_eq!(p.held.len(), 3);
        }
    }
}

// ---------------------------------------------------------------- term cuts

#[test]
fn a_person_stays_below_remote_unless_the_engagement_says_so() {
    let m = HuntMode::PersonExposure;
    let i = Intent::PersonWithOrganization;
    let e = eng(false);
    let r = req(&e, m, i, "person-1");
    let remote = plan_terms(&r, Destination::Remote);
    assert!(remote.send.is_empty());
    assert_eq!(remote.outcome(), Outcome::Nothing);
    assert_eq!(remote.held, [Held::TooSensitive, Held::TooSensitive]);
    for to in [Destination::Local, Destination::Catalog] {
        let p = plan_terms(&r, to);
        assert_eq!((p.send.len(), p.outcome()), (2, Outcome::All), "{to:?}");
    }
    // With the flag the person goes to a remote engine.
    let e = eng(true);
    let p = plan_terms(&req(&e, m, i, "person-1"), Destination::Remote);
    assert_eq!(p.outcome(), Outcome::All);
}

#[test]
fn a_secret_leak_term_stays_local_whatever_the_engagement_says() {
    for flag in [false, true] {
        let e = eng(flag);
        let r = req(&e, HuntMode::SecretLeak, Intent::LocalTermMatch, "tok-1");
        assert_eq!(plan_terms(&r, Destination::Local).outcome(), Outcome::All);
        for to in [Destination::Catalog, Destination::Remote] {
            let p = plan_terms(&r, to);
            assert_eq!(p.outcome(), Outcome::Nothing, "flag {flag} {to:?}");
            assert_eq!(p.held, [Held::TooSensitive]);
        }
    }
}

#[test]
fn an_open_term_goes_everywhere_when_it_looks_harmless() {
    let e = eng(false);
    let r = req(&e, HuntMode::BrandExposure, Intent::Mentions, "org-main");
    for to in Destination::ALL {
        let p = plan_terms(&r, to);
        assert_eq!((p.send.len(), p.outcome()), (3, Outcome::All), "{to:?}");
    }
}

#[test]
fn the_scanner_holds_back_a_term_that_looks_like_a_secret_and_only_for_remote() {
    // 64 hex digits, built at run time. It is a valid sha256 indicator.
    let digest = "0123456789abcdef".repeat(4);
    let extra = format!(
        "\n[[subject]]\nid = \"ind-1\"\nkind = \"indicator\"\nvalues = [\"{digest}\", \"CVE-2099-0001\"]\n"
    );
    let e =
        Engagement::parse(toml(false, &extra).as_bytes(), &SubjectKey::stable([7; 32])).unwrap();
    let r = req(&e, HuntMode::IocPivot, Intent::IndicatorPivot, "ind-1");
    let remote = plan_terms(&r, Destination::Remote);
    assert_eq!(remote.outcome(), Outcome::Reduced);
    assert_eq!(remote.held, [Held::Scanner(outbound::Refusal::HexRun)]);
    assert_eq!(remote.send.len(), 1);
    for to in [Destination::Local, Destination::Catalog] {
        assert_eq!(plan_terms(&r, to).outcome(), Outcome::All, "{to:?}");
    }
}

#[test]
fn a_term_that_holds_a_nearer_term_is_held_back_and_its_own_subject_is_not_blocked() {
    let e = eng(false);
    // `org-two` holds the honeytoken words. The honeytoken stays local, so this name may not
    // go to a catalog or to a remote engine.
    let r = req(&e, HuntMode::BrandExposure, Intent::Mentions, "org-two");
    assert_eq!(plan_terms(&r, Destination::Local).outcome(), Outcome::All);
    for to in [Destination::Catalog, Destination::Remote] {
        let p = plan_terms(&r, to);
        assert_eq!(p.held, [Held::ContainsProtected], "{to:?}");
        assert_eq!(p.outcome(), Outcome::Nothing);
    }
    // The honeytoken under `source_health` with the flag may go remote by the engagement
    // rule. It must not be held back because of its own words.
    let e = eng(true);
    let r = req(
        &e,
        HuntMode::SourceHealth,
        Intent::SourceHealthChecks,
        "tok-1",
    );
    assert_eq!(plan_terms(&r, Destination::Remote).outcome(), Outcome::All);
}

// ---------------------------------------------------------------- the matcher floor

/// A typed query is read with the hunt matcher as well as the word reader, so a spelling that a
/// hunt would find on a page is also held in a query.
#[test]
fn a_query_is_held_for_every_spelling_the_hunt_matcher_finds_and_for_no_longer_word() {
    let e = eng(false);
    let person = Err(QueryRefusal::ProtectedTerm(Class::Sensitive));
    let secret = Err(QueryRefusal::ProtectedTerm(Class::Secret));
    let none: Result<(), QueryRefusal> = Ok(());
    // (name, query, want). The terms are "Jane Example", her email address and "falcon-zebra-code".
    #[rustfmt::skip]
    let cases = [
        // A person name.
        ("plain", "jane example archive", person),
        ("upper case", "JANE EXAMPLE archive", person),
        ("fullwidth letters", "\u{ff4a}\u{ff41}\u{ff4e}\u{ff45} \u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45} archive", person),
        ("accent on a letter", "jan\u{e9} example archive", person),
        ("accent as a combining mark", "jane example\u{301} archive", person),
        ("zero width space inside", "jane exam\u{200b}ple archive", person),
        ("zero width joiner inside", "ja\u{200d}ne example archive", person),
        ("soft hyphen inside", "jane exam\u{ad}ple archive", person),
        ("byte order mark inside", "jane\u{feff} example archive", person),
        ("cyrillic a for a", "j\u{430}ne example archive", person),
        ("cyrillic e and a", "jane \u{435}x\u{430}mple archive", person),
        ("last name first", "example jane archive", person),
        ("last, first", "example, jane archive", person),
        ("first initial", "j. example archive", person),
        ("last, initial", "example, j. archive", person),
        ("tab and double space", "jane \t  example archive", person),
        ("the email", "who is jane.example@example.com", person),
        ("the email in capitals", "JANE.EXAMPLE@EXAMPLE.COM", person),
        // A honeytoken.
        ("token plain", "falcon-zebra-code", secret),
        ("token in capitals", "FALCON-ZEBRA-CODE", secret),
        ("token fullwidth", "\u{ff46}\u{ff41}\u{ff4c}\u{ff43}\u{ff4f}\u{ff4e}-\u{ff5a}\u{ff45}\u{ff42}\u{ff52}\u{ff41}-\u{ff43}\u{ff4f}\u{ff44}\u{ff45}", secret),
        ("token with a zero width space", "falcon-ze\u{200b}bra-code", secret),
        ("token with a soft hyphen", "falcon-ze\u{ad}bra-code", secret),
        ("token with a cyrillic o", "falc\u{43e}n-zebra-code", secret),
        ("token with spaces for hyphens", "falcon zebra code", secret),
        ("token glued to letters", "xfalcon-zebra-codex", secret),
        ("token and a longer one", "falcon-zebra-code-2", secret),
        // Not held.
        ("a longer last word", "jane examples archive", none),
        ("a longer first word", "ajane example archive", none),
        ("the words run together", "janeexample archive", none),
        ("a middle initial the term does not have", "jane m. example archive", none),
        ("one word of the name", "jane archive", none),
        ("the surname alone", "example archive", none),
        ("a surname twice", "example example", none),
        ("another first name", "john example archive", none),
        ("a different initial letter pair", "q. other archive", none),
        ("half the token", "falcon-zebra archive", none),
        ("the token cut short", "falcon-zebra-cod", none),
        ("an open term", "example corp archive", none),
        ("a domain of the engagement", "example.com", none),
    ];
    for (name, q, want) in cases {
        assert_eq!(check_query(q, Destination::Remote, &e), want, "{name}");
    }
}

#[test]
fn the_matcher_floor_never_holds_less_than_the_word_reader() {
    // Every query the word reader held before still holds, over a spread of separators.
    let e = eng(false);
    for sep in [" ", "  ", "-", "_", ".", ",", "/", "|", "\t", "\u{a0}"] {
        let q = format!("see jane{sep}example now");
        assert_eq!(
            check_query(&q, Destination::Remote, &e),
            Err(QueryRefusal::ProtectedTerm(Class::Sensitive)),
            "separator {sep:?}"
        );
    }
    // An invisible mark as the only separator between two words is a gap, not a join. The
    // sanitizer deletes these marks, so the raw text has to be read as well.
    for cp in [
        0x00ad, 0x034f, 0x115f, 0x1160, 0x180e, 0x200b, 0x200c, 0x200d, 0x2060, 0x2062, 0x206a,
        0x3164, 0xfeff, 0xffa0, 0xfe00, 0xfe0f, 0x180b, 0x17b4, 0xe0020, 0xe0100,
    ] {
        let sep = char::from_u32(cp).unwrap();
        let q = format!("see jane{sep}example now");
        assert_eq!(
            check_query(&q, Destination::Remote, &e),
            Err(QueryRefusal::ProtectedTerm(Class::Sensitive)),
            "invisible separator U+{cp:04X}"
        );
        // Inside a word it joins the word back, so the term is still found.
        let q = format!("see ja{sep}ne example now");
        assert_eq!(
            check_query(&q, Destination::Remote, &e),
            Err(QueryRefusal::ProtectedTerm(Class::Sensitive)),
            "invisible mark inside a word U+{cp:04X}"
        );
    }
    // A text that the matcher cannot scan is a hold, not a pass: here a text over its page cap,
    // asked for a destination where the honeytoken is the nearer term.
    let big = format!("{} hello", "x ".repeat(2 * 1024 * 1024 / 2 + 8));
    assert_eq!(
        check_query(&big, Destination::Catalog, &e),
        Err(QueryRefusal::ProtectedTerm(Class::Secret))
    );
    // With nothing nearer than the destination, the text is not scanned at all.
    assert_eq!(check_query(&big, Destination::Local, &e), Ok(()));
}

#[test]
fn the_documented_over_holds_and_gaps_are_what_the_code_does() {
    let extra = r#"
[[subject]]
id = "person-2"
kind = "person"
names = ["Aurora"]
person_basis = "consent"
"#;
    let e = Engagement::parse(toml(false, extra).as_bytes(), &SubjectKey::stable([7; 32])).unwrap();
    let held = Err(QueryRefusal::ProtectedTerm(Class::Sensitive));
    // A single-word term of 6 to 9 letters also matches one edit away.
    assert_eq!(
        check_query("auroras archive", Destination::Remote, &e),
        held
    );
    // Two edits away is not held.
    assert_eq!(
        check_query("aurorass archive", Destination::Remote, &e),
        Ok(())
    );
    // A honeytoken has no word boundary.
    assert_eq!(
        check_query(&format!("{TOKEN}0"), Destination::Remote, &e),
        Err(QueryRefusal::ProtectedTerm(Class::Secret))
    );
    // Initials with a mark used both ways are held (the joiner reading sees `j example`).
    assert_eq!(
        check_query("j.\u{200b}exa\u{200b}mple", Destination::Remote, &e),
        held
    );
    // With a mark both as separator and inside a word, folds are not read.
    assert_eq!(
        check_query(
            "\u{ff4a}\u{ff41}\u{ff4e}\u{ff45}\u{200b}\u{ff45}\u{ff58}\u{ff41}\u{200b}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}",
            Destination::Remote,
            &e
        ),
        Ok(())
    );
    // With a mark in the text there is no word boundary.
    assert_eq!(
        check_query("xjane\u{200b}example", Destination::Remote, &e),
        held
    );
    // Still not held: real white space inside a word, a single word of a name, leet speak, a
    // look-alike letter outside the short table.
    for q in [
        "ja ne example",
        "jane archive",
        "example archive",
        "j4ne 3xample",
        "\u{237}ane example",
    ] {
        assert_eq!(check_query(q, Destination::Remote, &e), Ok(()), "{q:?}");
    }
    // A percent-encoded query is not decoded.
    assert_eq!(
        check_query("jane%20example", Destination::Remote, &e),
        Ok(())
    );
}

/// Invisible characters that the sanitizer deletes, one per class it knows.
const HIDDEN: [u32; 14] = [
    0x200b, 0x200c, 0x200d, 0x00ad, 0x2060, 0xfeff, 0x034f, 0x180e, 0x115f, 0x3164, 0xfe00, 0xfe0f,
    0xe0020, 0xe0100,
];

#[test]
fn an_invisible_mark_cannot_hide_a_term_whether_it_separates_splits_or_both() {
    let e = eng(false);
    let sensitive = Err(QueryRefusal::ProtectedTerm(Class::Sensitive));
    let secret = Err(QueryRefusal::ProtectedTerm(Class::Secret));
    for cp in HIDDEN {
        let c = char::from_u32(cp).unwrap();
        // (what it shows, query, want)
        let held = [
            (
                "separator only",
                format!("see jane{c}example now"),
                &sensitive,
            ),
            (
                "in a word only",
                format!("see ja{c}ne example now"),
                &sensitive,
            ),
            ("both", format!("see jane{c}exa{c}mple now"), &sensitive),
            (
                "swapped order",
                format!("see example{c}jane now"),
                &sensitive,
            ),
            (
                "swapped and split",
                format!("see exa{c}mple{c}ja{c}ne now"),
                &sensitive,
            ),
            (
                "the mark first and last",
                format!("{c}jane{c}example{c}"),
                &sensitive,
            ),
            (
                "token separator only",
                format!("falcon{c}zebra{c}code"),
                &secret,
            ),
            ("token both", format!("fal{c}con{c}zebra{c}code"), &secret),
            // The folds of the matcher still work with a mark in the text. Each case needs one
            // reading: the marks deleted, or the marks as spaces.
            (
                "fullwidth, separator",
                format!(
                    "\u{ff4a}\u{ff41}\u{ff4e}\u{ff45}{c}\u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}"
                ),
                &sensitive,
            ),
            (
                "fullwidth, in a word",
                format!("\u{ff4a}\u{ff41}{c}\u{ff4e}\u{ff45} example"),
                &sensitive,
            ),
            (
                "last first, in a word",
                format!("exam{c}ple, jane"),
                &sensitive,
            ),
        ];
        for (what, q, want) in held {
            assert_eq!(
                &check_query(&q, Destination::Remote, &e),
                want,
                "{what}: U+{cp:04X} in {q:?}"
            );
        }
        // Benign queries that hold a mark stay free.
        for q in [
            format!("janet{c}examples"),
            format!("janet{c}example"),
            format!("jane{c}"),
            format!("{c}example{c}"),
            format!("an example{c}of{c}the jane"),
            format!("example{c}corp{c}archive"),
            format!("fal{c}con{c}zebra"),
        ] {
            assert_eq!(
                check_query(&q, Destination::Remote, &e),
                Ok(()),
                "benign U+{cp:04X} in {q:?}"
            );
        }
    }
}

#[test]
fn a_visible_joiner_cannot_hide_a_name_in_swapped_or_folded_order() {
    let extra = r#"
[[subject]]
id = "person-2"
kind = "person"
names = ["Jose Garcia"]
person_basis = "consent"
"#;
    let e = Engagement::parse(toml(false, extra).as_bytes(), &SubjectKey::stable([7; 32])).unwrap();
    let held = Err(QueryRefusal::ProtectedTerm(Class::Sensitive));
    for q in [
        "example|jane",
        "example/jane",
        "example_jane",
        "example-jane",
        "example.jane",
        "example+jane",
        "garcia|jose",
        "garcia/jose",
        "jose-garcia",
        "jose.garcia",
        "garcia-jose",
        "j.example",
        "j-example",
        "j.garcia",
        "\u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}-\u{ff4a}\u{ff41}\u{ff4e}\u{ff45}",
        "Garc\u{ed}a|Jos\u{e9}",
        "see example|jane now",
    ] {
        assert_eq!(check_query(q, Destination::Remote, &e), held, "{q:?}");
    }
    // A hyphen or a dot between words of a text that holds no name stays free.
    for q in [
        "jane-austen novels",
        "project.management",
        "falcon-9 launch",
        "e-commerce",
        "example.com",
        "example-corp.com",
        "jose-mourinho",
        "garcia|lorca",
        "janet-example",
        "jane-examples",
        "j.smith",
        "an-example-of-jane",
    ] {
        assert_eq!(check_query(q, Destination::Remote, &e), Ok(()), "{q:?}");
    }
}

#[test]
fn the_raw_and_the_sanitized_word_reader_each_hold_what_the_other_cannot() {
    let e = eng(false);
    let secret = Err(QueryRefusal::ProtectedTerm(Class::Secret));
    // Only the sanitized text has the term: a tag split it, and the sanitizer drops the tag.
    for q in [
        "see fal<b>con zebra code now",
        "falcon<i> zebra code",
        "falcon zebra<b> code",
    ] {
        assert_eq!(check_query(q, Destination::Remote, &e), secret, "{q:?}");
    }
    // Only the raw text has the term: it sits inside something the sanitizer drops.
    for q in [
        "<falcon zebra code>",
        "<!-- falcon zebra code -->",
        "x <falcon-zebra-code> y",
    ] {
        assert_eq!(check_query(q, Destination::Remote, &e), secret, "{q:?}");
    }
    // Neither reading finds a term that a tag sits between with no gap, or half of one.
    for q in ["falcon<b>zebra<b>code", "falcon zebra", "<falcon zebra>"] {
        assert_eq!(check_query(q, Destination::Remote, &e), Ok(()), "{q:?}");
    }
}

// ---------------------------------------------------------------- typed queries

#[test]
fn a_typed_query_with_a_protected_term_is_refused_for_a_farther_destination_only() {
    use Destination::{Catalog, Local, Remote};
    let no = eng(false);
    let yes = eng(true);
    // (name, query, to, flag, want)
    #[rustfmt::skip]
    let cases = [
        ("person at remote", "jane example leak", Remote, false, Err(QueryRefusal::ProtectedTerm(Class::Sensitive))),
        ("person at remote with the flag", "jane example leak", Remote, true, Ok(())),
        ("person at catalog", "jane example leak", Catalog, false, Ok(())),
        ("person at local", "jane example leak", Local, false, Ok(())),
        ("person email", "x jane.example@example.com x", Remote, false, Err(QueryRefusal::ProtectedTerm(Class::Sensitive))),
        ("capitals and spaces", "JANE    Example", Remote, false, Err(QueryRefusal::ProtectedTerm(Class::Sensitive))),
        ("punctuation between words", "jane_example!", Remote, false, Err(QueryRefusal::ProtectedTerm(Class::Sensitive))),
        ("honeytoken at remote", "see falcon zebra code", Remote, false, Err(QueryRefusal::ProtectedTerm(Class::Secret))),
        ("honeytoken at remote with the flag", "see falcon zebra code", Remote, true, Err(QueryRefusal::ProtectedTerm(Class::Secret))),
        ("honeytoken at catalog", "falcon-zebra-code", Catalog, true, Err(QueryRefusal::ProtectedTerm(Class::Secret))),
        ("honeytoken at local", "falcon-zebra-code", Local, true, Ok(())),
        ("an open term", "example corp", Remote, false, Ok(())),
        ("a word inside a longer word", "janet examples", Remote, false, Ok(())),
        ("a longer last word", "jane examples", Remote, false, Ok(())),
        ("a longer first word", "ajane example", Remote, false, Ok(())),
        ("a surname alone is not found", "example", Remote, false, Ok(())),
        ("scanner first", "ghp_abcdefghijklmnopqrstuvwxyz0123456789", Remote, false, Err(QueryRefusal::Scanner(outbound::Refusal::SecretFormat))),
    ];
    for (name, q, to, flag, want) in cases {
        let e = if flag { &yes } else { &no };
        assert_eq!(check_query(q, to, e), want, "{name}");
    }
    // The highest class is the one reported.
    assert_eq!(
        check_query("jane example falcon zebra code", Destination::Remote, &no),
        Err(QueryRefusal::ProtectedTerm(Class::Secret))
    );
    // A long query is the scanner's refusal and not a privacy one.
    let long = "word ".repeat(40);
    assert_eq!(
        check_query(&long, Destination::Remote, &no),
        Err(QueryRefusal::Scanner(outbound::Refusal::QueryTooLong))
    );
}

// ---------------------------------------------------------------- logs

#[test]
fn what_is_described_and_what_is_refused_never_holds_a_term() {
    let secret_bits = [
        "jane example",
        "jane.example",
        "example.com",
        "example corp",
        "widget holdings",
        TOKEN,
        "falcon",
        "zebra",
    ];
    let combos = [
        (HuntMode::BrandExposure, Intent::Mentions, "org-main"),
        (HuntMode::BrandExposure, Intent::Mentions, "org-two"),
        (
            HuntMode::PersonExposure,
            Intent::PersonWithOrganization,
            "person-1",
        ),
        (HuntMode::PersonExposure, Intent::HomeAddress, "person-1"),
        (HuntMode::SecretLeak, Intent::LocalTermMatch, "tok-1"),
        (HuntMode::SourceHealth, Intent::SourceHealthChecks, "tok-1"),
    ];
    let mut seen = 0;
    for flag in [false, true] {
        let e = eng(flag);
        for (mode, intent, id) in combos {
            for to in Destination::ALL {
                let line = plan_terms(&req(&e, mode, intent, id), to).describe();
                let lower = line.to_lowercase();
                for bit in secret_bits {
                    assert!(!lower.contains(bit), "{line}");
                }
                assert!(line.starts_with('{') && line.ends_with('}'));
                // The line names the subject by its opaque id and never by its label.
                let opaque = e.subject(id).unwrap().id();
                assert!(
                    line.contains(&format!("\"subject\":\"{opaque}\"")),
                    "{line}"
                );
                assert!(!line.contains(id), "{line}");
                seen += 1;
            }
        }
    }
    assert_eq!(seen, 36);
    let line = plan_terms(
        &req(
            &eng(false),
            HuntMode::PersonExposure,
            Intent::PersonWithOrganization,
            "person-1",
        ),
        Destination::Remote,
    )
    .describe();
    // The subject is the opaque id of the file, not its label.
    let pid = eng(false).subject("person-1").unwrap().id().to_owned();
    assert_eq!(
        line,
        format!(
            r#"{{"mode":"person_exposure","subject":"{pid}","kind":"person","class":"sensitive","reach":"catalog","to":"remote","outcome":"nothing","sent":0,"held":2,"held_reasons":["too_sensitive"]}}"#
        )
    );
    let line = plan_terms(
        &req(
            &eng(false),
            HuntMode::PersonExposure,
            Intent::HomeAddress,
            "person-1",
        ),
        Destination::Catalog,
    )
    .describe();
    assert!(line.contains(r#""reach":"never""#), "{line}");
    let codes = [
        QueryRefusal::ProtectedTerm(Class::Sensitive),
        QueryRefusal::ProtectedTerm(Class::Secret),
        QueryRefusal::Scanner(outbound::Refusal::HexRun),
    ]
    .map(QueryRefusal::code);
    assert_eq!(codes, ["protected_term", "protected_term", "hex_run"]);
    assert_eq!(
        [
            Held::TooSensitive,
            Held::FixedLimit,
            Held::ContainsProtected,
            Held::Scanner(outbound::Refusal::HexRun)
        ]
        .map(Held::code),
        [
            "too_sensitive",
            "fixed_limit",
            "contains_protected",
            "hex_run"
        ]
    );
    assert_eq!(
        [Outcome::All, Outcome::Reduced, Outcome::Nothing].map(Outcome::code),
        ["all", "reduced", "nothing"]
    );
    assert_eq!(
        Destination::ALL.map(Destination::code),
        ["local", "catalog", "remote"]
    );
    assert_eq!(
        [Class::Open, Class::Sensitive, Class::Secret].map(Class::code),
        ["open", "sensitive", "secret"]
    );
}

// ---------------------------------------------------------------- property

/// SplitMix64, so a failing case can be replayed from its seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % n as u64).unwrap()
    }
}

#[test]
fn property_no_term_reaches_a_destination_beyond_its_class() {
    let engs = [eng(false), eng(true)];
    let ids = ["org-main", "org-two", "tok-1", "person-1"];
    let mut rng = Rng(7);
    let (mut sent, mut held) = (0, 0);
    for _ in 0..3000 {
        let flag = rng.below(2) == 1;
        let e = &engs[usize::from(flag)];
        let mode = HuntMode::ALL[rng.below(HuntMode::ALL.len())];
        let intents = mode.allowed_intents();
        let intent = intents[rng.below(intents.len())];
        let id = ids[rng.below(ids.len())];
        let kind = sub(e, id).kind();
        let to = Destination::ALL[rng.below(3)];
        let plan = plan_terms(&req(e, mode, intent, id), to);
        let max = oracle(mode, kind, flag);
        assert_eq!(plan.send.len() + plan.held.len(), sub(e, id).terms().len());
        if to > max {
            assert!(
                plan.send.is_empty(),
                "{mode:?} {kind:?} flag {flag} to {to:?}"
            );
        }
        // The class is never lower than the oracle says: a Sensitive or Secret term is never
        // sent past its reach.
        if !plan.send.is_empty() {
            assert!(to <= max);
            assert!(
                class_of(mode, kind)
                    <= if max == Destination::Remote {
                        Class::Sensitive
                    } else {
                        Class::Secret
                    }
            );
        }
        sent += plan.send.len();
        held += plan.held.len();
    }
    assert!(sent > 1_000 && held > 1_000, "sent {sent} held {held}");
}

fn tokens(text: &str) -> Vec<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect()
}

fn has_run(hay: &[String], needle: &[String]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn property_a_typed_query_is_refused_exactly_when_it_holds_a_term_that_must_stay_nearer() {
    let words = [
        "jane", "example", "com", "falcon", "zebra", "code", "corp", "widget", "holdings", "hello",
        "report", "leak", "x",
    ];
    // (term, farthest destination for the flag false and for the flag true)
    let protected: [(&str, Destination, Destination); 5] = [
        ("jane example", Destination::Catalog, Destination::Remote),
        // The hunt matcher reads `Last First` (and `Last, First`) as the same name.
        ("example jane", Destination::Catalog, Destination::Remote),
        (
            "jane example example com",
            Destination::Catalog,
            Destination::Remote,
        ),
        (TOKEN, Destination::Local, Destination::Local),
        ("falcon zebra code", Destination::Local, Destination::Local),
    ];
    let engs = [eng(false), eng(true)];
    let mut rng = Rng(11);
    let (mut refused, mut accepted) = (0, 0);
    for _ in 0..4000 {
        let n = 1 + rng.below(7);
        let mut q: Vec<&str> = (0..n).map(|_| words[rng.below(words.len())]).collect();
        if rng.below(2) == 0 {
            // Half of the queries carry a whole protected phrase somewhere.
            let phrase = protected[rng.below(protected.len())].0;
            q.insert(rng.below(q.len() + 1), phrase);
        }
        let q = q.join(if rng.below(2) == 0 { " " } else { ", " });
        let flag = rng.below(2) == 1;
        let to = Destination::ALL[rng.below(3)];
        let hay = tokens(&q);
        let want_refused = protected.iter().any(|(t, off, on)| {
            let reach = if flag { *on } else { *off };
            reach < to && has_run(&hay, &tokens(t))
        });
        let got = check_query(&q, to, &engs[usize::from(flag)]);
        assert_eq!(
            got.is_err(),
            want_refused,
            "query {q:?} to {to:?} flag {flag}: {got:?}"
        );
        if want_refused {
            refused += 1;
        } else {
            accepted += 1;
        }
    }
    assert!(refused > 300 && accepted > 300, "{refused} {accepted}");
}

// ---------------------------------------------------------------- the text of a request to a site

#[test]
fn the_path_and_query_of_a_url_are_held_for_a_protected_term_in_every_spelling() {
    let off = eng(false);
    let on = eng(true);
    let person = Err(QueryRefusal::ProtectedTerm(Class::Sensitive));
    let secret = Err(QueryRefusal::ProtectedTerm(Class::Secret));
    // One hyphen, encoded once more with each layer (`%2D`, `%252D`, ...).
    let twice = "/u/jane%252Dexample";
    let thrice = "/u/jane%25252Dexample";
    let four_times = "/u/jane%2525252Dexample";
    // (name, text, flag, want). Known-true first, then known-false.
    #[rustfmt::skip]
    let cases = [
        ("hyphen in a path", "/people/jane-example", false, person),
        ("underscore", "/people/jane_example/profile.html", false, person),
        ("dot", "/people/jane.example", false, person),
        ("slash", "/jane/example/", false, person),
        ("plus in a query", "/search?q=jane+example", false, person),
        ("encoded space in a query", "/search?q=Jane%20Example", false, person),
        ("encoded space, lower case hex", "/search?q=jane%20example&p=2", false, person),
        ("an encoded letter", "/u/%6Aane-example", false, person),
        ("an encoded hyphen", "/u/jane%2Dexample", false, person),
        ("encoded twice", twice, false, person),
        ("encoded three times", thrice, false, person),
        ("an encoded zero width space inside a word", "/u/ja%E2%80%8Bne-example", false, person),
        ("an encoded zero width space as separator", "/u/jane%E2%80%8Bexample", false, person),
        ("an encoded accent", "/u/jan%C3%A9-example", false, person),
        ("last name first", "/example-jane", false, person),
        ("last, first", "/u?name=example,jane", false, person),
        ("an initial", "/u/j.example", false, person),
        ("in capitals", "/PEOPLE/JANE-EXAMPLE", false, person),
        ("the email", "/contact/jane.example@example.com", false, person),
        ("the email, encoded", "/c?mail=jane.example%40example.com", false, person),
        ("a honeytoken", "/files/falcon-zebra-code.txt", false, secret),
        ("a honeytoken with the flag on", "/files/falcon-zebra-code.txt", true, secret),
        ("a honeytoken in capitals", "/FALCON-ZEBRA-CODE/", false, secret),
        ("a honeytoken in a query value", "/x?token=falcon-zebra-code-2", false, secret),
        ("a honeytoken, encoded spaces", "/x?t=falcon%20zebra%20code", false, secret),
        ("the highest class is reported", "/jane-example/falcon-zebra-code", false, secret),
        // Not held.
        ("the root", "/", false, Ok(())),
        ("nothing", "", false, Ok(())),
        ("a page", "/index.html", false, Ok(())),
        ("a thread", "/forum/thread-12345.html?page=2&sort=new", false, Ok(())),
        ("hyphens, dots and underscores", "/a-b-c/d.e.f/g_h_i?x=1&y=2", false, Ok(())),
        ("a version and a file", "/v2.1.0/release-notes/IMG_0001.jpg", false, Ok(())),
        ("a date path", "/archive/2027/01/22/some-long-article-title-about-nothing.html", false, Ok(())),
        ("a tilde", "/%7Euser/page", false, Ok(())),
        ("a bad escape", "/x%zz/100%/done", false, Ok(())),
        ("an escaped slash", "/a%20b/c%2Fd", false, Ok(())),
        ("the first name alone", "/people/jane", false, Ok(())),
        ("the surname alone", "/people/example", false, Ok(())),
        ("a longer last word", "/people/jane-examples", false, Ok(())),
        ("a longer first word", "/people/ajane-example", false, Ok(())),
        ("the words run together", "/people/janeexample", false, Ok(())),
        ("a middle initial", "/people/jane/m/example", false, Ok(())),
        ("another first name", "/people/john-example", false, Ok(())),
        ("an open term", "/example-corp/news", false, Ok(())),
        ("a domain of the engagement", "/example.com/page", false, Ok(())),
        ("an organization", "/widget-holdings", false, Ok(())),
        ("half the token", "/falcon-zebra", false, Ok(())),
        ("the token cut short", "/falcon-zebra-cod", false, Ok(())),
        ("a person, flag on", "/people/jane-example", true, Ok(())),
        ("a person, flag on, encoded", "/search?q=Jane%20Example", true, Ok(())),
        // A known gap, written down in docs/limits.md: four layers of encoding are not read.
        ("encoded four times", four_times, false, Ok(())),
    ];
    for (name, text, flag, want) in cases {
        let e = if flag { &on } else { &off };
        assert_eq!(check_request_text(text, e), want, "{name}");
    }
}

#[test]
fn a_long_path_is_not_a_reason_to_hold_and_the_scanner_is_not_run() {
    let e = eng(false);
    // Over 400 characters of ordinary words. The query rules (length, entropy) do not apply.
    let path = format!("/{}", "news-about-the-weather-today/".repeat(14));
    assert!(path.len() > 400);
    assert_eq!(check_request_text(&path, &e), Ok(()));
    // A secret is the scanner's business, and this function does not refuse it.
    assert_eq!(
        check_request_text("/x?k=ghp_abcdefghijklmnopqrstuvwxyz0123456789", &e),
        Ok(())
    );
    // A term at the very end of a long path is still found.
    let long_hit = format!("{path}jane-example");
    assert_eq!(
        check_request_text(&long_hit, &e),
        Err(QueryRefusal::ProtectedTerm(Class::Sensitive))
    );
}

#[test]
fn the_text_of_a_request_reads_like_a_search_query_when_nothing_is_encoded() {
    // The two entry points share one reader, so they agree on text with no escape.
    let e = eng(false);
    for q in [
        "jane example archive",
        "JANE EXAMPLE archive",
        "jan\u{e9} example archive",
        "jane exam\u{200b}ple archive",
        "example, jane archive",
        "j. example archive",
        "falcon-zebra-code",
        "falcon zebra code",
        "jane examples",
        "example archive",
        "half falcon-zebra",
    ] {
        assert_eq!(
            check_request_text(q, &e),
            check_query(q, Destination::Remote, &e),
            "{q:?}"
        );
    }
}

#[test]
fn property_a_url_text_is_held_exactly_when_its_decoded_words_hold_a_protected_term() {
    let words = [
        "jane", "example", "com", "falcon", "zebra", "code", "corp", "widget", "holdings", "hello",
        "report", "leak", "x",
    ];
    // (phrase, still held when the engagement allows sensitive terms)
    let protected: [(&str, bool); 5] = [
        ("jane example", false),
        ("example jane", false),
        ("jane example example com", false),
        (TOKEN, true),
        ("falcon zebra code", true),
    ];
    let joiners = [
        "-", "_", ".", "/", "+", "%20", "%2D", "%2E", "%2F", "%5F", "%252D",
    ];
    let engs = [eng(false), eng(true)];
    let mut rng = Rng(23);
    let (mut held, mut free) = (0, 0);
    for _ in 0..4000 {
        let n = 1 + rng.below(7);
        let mut w: Vec<&str> = (0..n).map(|_| words[rng.below(words.len())]).collect();
        if rng.below(2) == 0 {
            let phrase = protected[rng.below(protected.len())].0;
            let at = rng.below(w.len() + 1);
            for (i, part) in phrase.split(' ').enumerate() {
                w.insert(at + i, part);
            }
        }
        let mut text = String::from("/");
        for (i, word) in w.iter().enumerate() {
            if i > 0 {
                text.push_str(joiners[rng.below(joiners.len())]);
            }
            text.push_str(word);
        }
        let flag = rng.below(2) == 1;
        let hay = tokens(&decode_generated(&text));
        let want = protected
            .iter()
            .any(|(t, stays)| (!flag || *stays) && has_run(&hay, &tokens(t)));
        let got = check_request_text(&text, &engs[usize::from(flag)]);
        assert_eq!(got.is_err(), want, "text {text:?} flag {flag}: {got:?}");
        if want {
            held += 1;
        } else {
            free += 1;
        }
    }
    assert!(held > 300 && free > 300, "{held} {free}");
}

/// Decodes the escapes that the generator above makes.
fn decode_generated(text: &str) -> String {
    let mut s = text.to_owned();
    for (from, to) in [
        ("%252D", "-"),
        ("%20", " "),
        ("%2D", "-"),
        ("%2E", "."),
        ("%2F", "/"),
        ("%5F", "_"),
    ] {
        s = s.replace(from, to);
    }
    s
}

#[test]
fn a_refusal_of_a_request_text_names_no_class_and_never_a_term() {
    let e = eng(false);
    for text in ["/people/jane-example", "/files/falcon-zebra-code.txt"] {
        let code = check_request_text(text, &e).unwrap_err().code();
        assert_eq!(code, "protected_term");
        for bit in ["jane", "example", "falcon", "zebra"] {
            assert!(!code.contains(bit), "{code}");
        }
    }
}

#[test]
fn the_url_over_holds_and_gaps_in_the_limits_are_what_the_code_does() {
    let extra = r#"
[[subject]]
id = "tok-2"
kind = "honeytoken"
values = ["falconwatch"]
"#;
    let e = Engagement::parse(toml(false, extra).as_bytes(), &SubjectKey::stable([7; 32])).unwrap();
    let person = Err(QueryRefusal::ProtectedTerm(Class::Sensitive));
    let secret = Err(QueryRefusal::ProtectedTerm(Class::Secret));
    // A fuzzy single-word honeytoken of 10 to 11 letters allows two edits, so a near word in a
    // path is held.
    assert_eq!(check_request_text("/falconwatcher", &e), secret);
    assert_eq!(check_request_text("/falconwatch", &e), secret);
    // Three edits away is not held. The exact value is held inside a longer word (no boundary).
    assert_eq!(check_request_text("/falconwxxcz", &e), Ok(()));
    // The initials form of a name holds, also deeper in a path.
    assert_eq!(check_request_text("/i/j.example", &e), person);
    // A braille blank inside a word is not read as a separator, as in the query ladder.
    let braille = "/people/ja\u{2800}ne-example";
    assert_eq!(check_request_text(braille, &e), Ok(()));
    assert_eq!(
        check_query(braille, Destination::Remote, &e),
        Ok(()),
        "the query ladder reads it the same way"
    );
}

/// Owner decision D2 (2026-12-12): a held term has one code for every class, so a reply never
/// says whether the term was a person or a secret. The class still decides what is held.
#[test]
fn every_class_of_held_term_has_the_same_code() {
    for class in [Class::Open, Class::Sensitive, Class::Secret] {
        assert_eq!(
            QueryRefusal::ProtectedTerm(class).code(),
            "protected_term",
            "{class:?}"
        );
    }
    let e = eng(false);
    // A person and a honeytoken, for a query and for the text of a request: the same code.
    for (name, held) in [
        (
            "query, person",
            check_query("jane example x", Destination::Remote, &e),
        ),
        (
            "query, secret",
            check_query("see falcon zebra code", Destination::Remote, &e),
        ),
        ("request, person", check_request_text("/u/jane-example", &e)),
        (
            "request, secret",
            check_request_text("/u/falcon-zebra-code", &e),
        ),
    ] {
        let code = held.expect_err(name).code();
        assert_eq!(code, "protected_term", "{name}");
    }
    // Known false: a clean text gives no code at all, and a scanner refusal keeps its own.
    assert_eq!(
        check_query("synthetic archive", Destination::Remote, &e),
        Ok(())
    );
    assert_eq!(check_request_text("/u/archive", &e), Ok(()));
    assert_eq!(
        QueryRefusal::Scanner(outbound::Refusal::HexRun).code(),
        "hex_run"
    );
    // The class still decides what is held: with the flag, a person passes and a secret does not.
    let on = eng(true);
    assert_eq!(
        check_query("jane example x", Destination::Remote, &on),
        Ok(())
    );
    assert_eq!(
        check_query("see falcon zebra code", Destination::Remote, &on).map_err(QueryRefusal::code),
        Err("protected_term")
    );
}
