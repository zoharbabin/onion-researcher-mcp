use super::*;

type Setter = fn(&mut SourceFacts);

fn catalogs(listed_by: u32, age: u32, consistent: bool) -> Option<CatalogFacts> {
    Some(CatalogFacts {
        listed_by,
        oldest_age_days: age,
        consistent,
    })
}

fn uptime(observations: u32, up: u32, span_days: u32) -> Option<UptimeFacts> {
    Some(UptimeFacts {
        observations,
        up,
        span_days,
    })
}

/// Every positive input, no attestation. Score 8.
fn best() -> SourceFacts {
    SourceFacts {
        address: AddressLevel::PinnedMatch,
        catalogs: catalogs(3, 400, true),
        signed_canary: Fact::Yes,
        uptime: uptime(100, 99, 90),
        mirrors_agree: Fact::Yes,
        content_stable: Fact::Yes,
        attestation: Attestation::NotChecked,
    }
}

#[test]
fn source_grade_table() {
    use Reliability::*;
    let none = SourceFacts::default();
    // Nothing measured scores catalogs -1, uptime -1, mirrors -2, content -1.
    let rows: Vec<(&str, SourceFacts, Reliability, i8)> = vec![
        ("nothing measured", none, F, -5),
        (
            "invalid address ends the grade",
            SourceFacts {
                address: AddressLevel::Invalid,
                ..best()
            },
            E,
            0,
        ),
        ("every positive input", best(), B, 8),
        (
            "with attestation",
            SourceFacts {
                attestation: Attestation::Present,
                ..best()
            },
            B,
            9,
        ),
        (
            "attestation absent adds nothing",
            SourceFacts {
                attestation: Attestation::Absent,
                ..best()
            },
            B,
            8,
        ),
        (
            "pinned address alone",
            SourceFacts {
                address: AddressLevel::PinnedMatch,
                ..none
            },
            E,
            -3,
        ),
        (
            "self consistent alone",
            SourceFacts {
                address: AddressLevel::SelfConsistent,
                ..none
            },
            E,
            -4,
        ),
        (
            "a measured absence is not F",
            SourceFacts {
                signed_canary: Fact::No,
                ..none
            },
            E,
            -5,
        ),
        (
            "mirrors that disagree cap the grade at E",
            SourceFacts {
                mirrors_agree: Fact::No,
                attestation: Attestation::Present,
                ..best()
            },
            E,
            6,
        ),
        (
            "mirrors not checked cap the grade at E too",
            SourceFacts {
                mirrors_agree: Fact::Unknown,
                attestation: Attestation::Present,
                ..best()
            },
            E,
            6,
        ),
        (
            "unstable content costs two points against stable",
            SourceFacts {
                content_stable: Fact::No,
                ..best()
            },
            B,
            6,
        ),
        (
            "content not checked costs the same as unstable",
            SourceFacts {
                content_stable: Fact::Unknown,
                ..best()
            },
            B,
            6,
        ),
        (
            "no catalog data",
            SourceFacts {
                catalogs: None,
                ..best()
            },
            C,
            5,
        ),
        (
            "no uptime history",
            SourceFacts {
                uptime: None,
                ..best()
            },
            B,
            6,
        ),
    ];
    for (name, facts, want, score) in rows {
        let g = grade_source(&facts);
        assert_eq!(g.reliability, want, "{name}: {g:?}");
        assert_eq!(g.score, score, "{name}: {g:?}");
    }
}

/// All 64 settings of six inputs (mirrors are always `Yes`, so the clone cap never applies),
/// with the score and the grade worked out apart from the code.
#[test]
fn score_boundaries_are_exact() {
    for mask in 0u32..64 {
        let on = |bit: u32| mask & (1 << bit) != 0;
        let mut f = SourceFacts {
            mirrors_agree: Fact::Yes,
            ..SourceFacts::default()
        };
        // From the all-unknown base of -2 (catalogs -1, uptime -1, content -1, mirrors +1):
        let mut score = -2i8;
        if on(0) {
            f.address = AddressLevel::PinnedMatch;
            score += 2;
        }
        if on(1) {
            f.signed_canary = Fact::Yes;
            score += 1;
        }
        if on(2) {
            f.uptime = uptime(10, 10, 30);
            score += 2;
        }
        if on(3) {
            f.content_stable = Fact::Yes;
            score += 2;
        }
        if on(4) {
            f.catalogs = catalogs(2, 0, true);
            score += 2;
        }
        if on(5) {
            f.attestation = Attestation::Present;
            score += 1;
        }
        let want = match score {
            6.. => Reliability::B,
            4..=5 => Reliability::C,
            2..=3 => Reliability::D,
            _ => Reliability::E,
        };
        let g = grade_source(&f);
        assert_eq!(g.score, score, "mask {mask}: {g:?}");
        assert_eq!(g.reliability, want, "mask {mask} score {score}");
    }
}

#[test]
fn uptime_thresholds() {
    let grade = |u| {
        grade_source(&SourceFacts {
            uptime: u,
            ..SourceFacts::default()
        })
    };
    let code = |u| {
        grade(u)
            .reasons
            .iter()
            .find(|r| r.code().starts_with("uptime"))
            .map(|r| (r.code(), r.points()))
    };
    // The other inputs are unknown and add -4.
    assert_eq!(code(None), Some(("uptime_unknown", -1)));
    assert_eq!(code(uptime(9, 9, 90)), Some(("uptime_too_thin", -1)));
    assert_eq!(code(uptime(100, 100, 29)), Some(("uptime_too_thin", -1)));
    assert_eq!(
        code(uptime(10, 9, 30)),
        Some(("uptime_high", 1)),
        "90% is high"
    );
    assert_eq!(code(uptime(10, 8, 30)), Some(("uptime_middling", 0)));
    assert_eq!(
        code(uptime(10, 5, 30)),
        Some(("uptime_middling", 0)),
        "50% is not low"
    );
    assert_eq!(code(uptime(10, 4, 30)), Some(("uptime_low", -1)));
    // More up than observed is not a measurement. It is not rated, and not known.
    assert_eq!(code(uptime(10, 11, 30)), Some(("uptime_inconsistent", -1)));
    assert_eq!(
        code(uptime(10, 1000, 30)),
        Some(("uptime_inconsistent", -1)),
        "no clamp to 100%"
    );
    assert_eq!(
        code(uptime(u32::MAX, u32::MAX, u32::MAX)),
        Some(("uptime_high", 1))
    );
    assert_eq!(
        code(uptime(u32::MAX, u32::MAX - 1, u32::MAX)),
        Some(("uptime_high", 1))
    );
    assert_eq!(grade(uptime(10, 4, 30)).score, -5);
    assert_eq!(grade(uptime(10, 8, 30)).score, -4);
    assert_eq!(grade(uptime(10, 9, 30)).score, -3);
    // An impossible record never counts as known.
    assert_eq!(grade(uptime(10, 1000, 30)).reliability, Reliability::F);
    assert_eq!(grade(uptime(9, 9, 90)).reliability, Reliability::F);
    assert_eq!(grade(uptime(10, 9, 30)).reliability, Reliability::E);
}

#[test]
fn catalog_rules() {
    let g = |c| {
        grade_source(&SourceFacts {
            catalogs: c,
            ..SourceFacts::default()
        })
    };
    // The other inputs are unknown and add -4.
    assert_eq!(g(None).score, -5, "unknown");
    assert_eq!(g(catalogs(0, 999, true)).score, -4, "not listed");
    assert_eq!(g(catalogs(1, 179, true)).score, -4);
    assert_eq!(g(catalogs(1, 180, true)).score, -3, "old listing");
    assert_eq!(g(catalogs(2, 0, true)).score, -3, "several catalogs");
    assert_eq!(g(catalogs(2, 180, true)).score, -2);
    assert_eq!(
        g(catalogs(2, 180, false)).score,
        -3,
        "inconsistent costs a point"
    );
    assert_eq!(
        g(catalogs(0, 999, false)).score,
        -4,
        "no listing, nothing to disagree on"
    );
    // Known but empty is a judgment, unknown is not.
    assert_eq!(g(catalogs(0, 0, true)).reliability, Reliability::E);
    assert_eq!(g(None).reliability, Reliability::F);
}

/// The field settings for the property test: the unknown value, then every known value.
fn source_fields() -> Vec<(&'static str, Setter, Vec<Setter>)> {
    vec![
        (
            "address",
            |f| f.address = AddressLevel::Unverified,
            vec![|f| f.address = AddressLevel::SelfConsistent, |f| {
                f.address = AddressLevel::PinnedMatch
            }],
        ),
        (
            "catalogs",
            |f| f.catalogs = None,
            vec![
                |f| f.catalogs = catalogs(0, 0, true),
                |f| f.catalogs = catalogs(0, 999, false),
                |f| f.catalogs = catalogs(1, 0, true),
                |f| f.catalogs = catalogs(1, 0, false),
                |f| f.catalogs = catalogs(2, 0, true),
                |f| f.catalogs = catalogs(3, 400, true),
                |f| f.catalogs = catalogs(3, 400, false),
            ],
        ),
        (
            "canary",
            |f| f.signed_canary = Fact::Unknown,
            vec![|f| f.signed_canary = Fact::Yes, |f| {
                f.signed_canary = Fact::No
            }],
        ),
        (
            "uptime",
            |f| f.uptime = None,
            vec![
                |f| f.uptime = uptime(100, 100, 100),
                |f| f.uptime = uptime(100, 70, 100),
                |f| f.uptime = uptime(100, 10, 100),
            ],
        ),
        (
            "mirrors",
            |f| f.mirrors_agree = Fact::Unknown,
            vec![|f| f.mirrors_agree = Fact::Yes, |f| {
                f.mirrors_agree = Fact::No
            }],
        ),
        (
            "content",
            |f| f.content_stable = Fact::Unknown,
            vec![|f| f.content_stable = Fact::Yes, |f| {
                f.content_stable = Fact::No
            }],
        ),
        (
            "attestation",
            |f| f.attestation = Attestation::NotChecked,
            vec![|f| f.attestation = Attestation::Absent, |f| {
                f.attestation = Attestation::Present
            }],
        ),
    ]
}

/// For every input and every setting of the other inputs: the grade with the input unknown is
/// never better than the grade with any known value of that input, its score is never higher,
/// and its confidence is never higher. Making a check inconclusive gains nothing.
#[test]
fn an_unknown_input_never_beats_a_known_one() {
    let fields = source_fields();
    // Every field has the unknown value plus its known values as the settings of the others.
    let sizes: Vec<usize> = fields.iter().map(|(_, _, k)| k.len() + 1).collect();
    let total: usize = sizes.iter().product();
    assert_eq!(total, 3 * 8 * 3 * 4 * 3 * 3 * 3);
    let mut comparisons = 0usize;
    for n in 0..total {
        let mut base = SourceFacts::default();
        let mut rest = n;
        for ((_, unknown, known), size) in fields.iter().zip(&sizes) {
            let pick = rest % size;
            rest /= size;
            match pick.checked_sub(1) {
                None => unknown(&mut base),
                Some(i) => known[i](&mut base),
            }
        }
        for (name, unknown, known) in &fields {
            let mut u = base;
            unknown(&mut u);
            let gu = grade_source(&u);
            for set in known {
                let mut k = base;
                set(&mut k);
                let gk = grade_source(&k);
                assert!(gu.reliability >= gk.reliability, "{name}: {u:?} vs {k:?}");
                assert!(gu.score <= gk.score, "{name}: {u:?} vs {k:?}");
                assert!(gu.confidence <= gk.confidence, "{name}: {u:?} vs {k:?}");
                comparisons += 1;
            }
        }
    }
    assert!(comparisons > 100_000, "{comparisons}");
}

/// The regression the audit found: `mirrors_agree` `No` to `Unknown` turned `E` into `B`.
#[test]
fn an_inconclusive_mirror_check_does_not_lift_a_clone() {
    let rest = SourceFacts {
        attestation: Attestation::Present,
        ..best()
    };
    let cloned = grade_source(&SourceFacts {
        mirrors_agree: Fact::No,
        ..rest
    });
    let unknown = grade_source(&SourceFacts {
        mirrors_agree: Fact::Unknown,
        ..rest
    });
    assert_eq!(cloned.reliability, Reliability::E);
    assert_eq!(unknown.reliability, Reliability::E, "{unknown:?}");
    // One unknown input still leaves five of six known. Two lower the confidence.
    assert_eq!(unknown.confidence, grade_source(&rest).confidence);
    let two_unknown = grade_source(&SourceFacts {
        mirrors_agree: Fact::Unknown,
        content_stable: Fact::Unknown,
        ..rest
    });
    assert!(two_unknown.confidence < grade_source(&rest).confidence);
}

/// Thin, missing and impossible uptime records are all the same as no record.
#[test]
fn unusable_uptime_records_grade_like_no_record() {
    let with = |u| {
        let g = grade_source(&SourceFacts {
            uptime: u,
            ..best()
        });
        (g.reliability, g.score, g.confidence)
    };
    let none = with(None);
    assert_eq!(with(uptime(9, 9, 90)), none);
    assert_eq!(with(uptime(100, 100, 29)), none);
    assert_eq!(with(uptime(10, 11, 30)), none);
}

#[test]
fn unknown_inputs_lower_confidence() {
    assert_eq!(grade_source(&best()).confidence, Confidence::High);
    let four_known = SourceFacts {
        signed_canary: Fact::Unknown,
        content_stable: Fact::Unknown,
        ..best()
    };
    assert_eq!(grade_source(&four_known).confidence, Confidence::Medium);
    let two = SourceFacts {
        uptime: None,
        mirrors_agree: Fact::Unknown,
        ..four_known
    };
    assert_eq!(grade_source(&two).confidence, Confidence::Low);
    assert_eq!(SourceGrade::unknown().confidence, Confidence::Low);
    // Attestation is optional: it neither lowers nor raises confidence.
    let att = SourceFacts {
        attestation: Attestation::Present,
        ..best()
    };
    assert_eq!(grade_source(&att).confidence, Confidence::High);
}

#[test]
fn an_unknown_source_is_f_and_nothing_is_ever_a_or_one() {
    let g = SourceGrade::unknown();
    assert_eq!(g.reliability, Reliability::F);
    assert_eq!(g.score, -5);
    assert_eq!(
        grade_item(&ItemFacts::default()).credibility,
        Credibility::Six
    );
    // The best inputs give B and 2, never A and 1.
    let top = grade_source(&SourceFacts {
        attestation: Attestation::Present,
        ..best()
    });
    assert_eq!(top.reliability, Reliability::B);
    let item = grade_item(&ItemFacts {
        independent_sources: 50,
        consistent: Fact::Yes,
        details_confirmed: Fact::Yes,
        recycled: Fact::No,
        honeytoken_hit: true,
    });
    assert_eq!(item.credibility, Credibility::Two);
    for r in [
        Reliability::B,
        Reliability::C,
        Reliability::D,
        Reliability::E,
        Reliability::F,
    ] {
        assert_ne!(r.code(), "A");
    }
    for c in [
        Credibility::Two,
        Credibility::Three,
        Credibility::Four,
        Credibility::Five,
        Credibility::Six,
    ] {
        assert!(c.number() >= 2 && c.code() != "1");
    }
}

#[test]
fn item_grade_table() {
    use Credibility::*;
    let yes = Fact::Yes;
    let base = ItemFacts {
        independent_sources: 2,
        consistent: yes,
        details_confirmed: yes,
        recycled: Fact::No,
        honeytoken_hit: false,
    };
    let one = ItemFacts {
        independent_sources: 1,
        ..base
    };
    let rows: Vec<(&str, ItemFacts, Credibility, i8)> = vec![
        ("nothing known", ItemFacts::default(), Six, -4),
        (
            "one source and nothing else",
            ItemFacts {
                independent_sources: 1,
                ..ItemFacts::default()
            },
            Six,
            -4,
        ),
        (
            "two sources alone",
            ItemFacts {
                independent_sources: 2,
                ..ItemFacts::default()
            },
            Five,
            -2,
        ),
        ("everything good", base, Two, 5),
        (
            "everything good with a honeytoken",
            ItemFacts {
                honeytoken_hit: true,
                ..base
            },
            Two,
            6,
        ),
        ("one source, all else good", one, Three, 3),
        (
            "one source, all else good, honeytoken",
            ItemFacts {
                honeytoken_hit: true,
                ..one
            },
            Three,
            4,
        ),
        (
            "a honeytoken alone",
            ItemFacts {
                honeytoken_hit: true,
                ..ItemFacts::default()
            },
            Five,
            -3,
        ),
        (
            "two sources, inconsistent",
            ItemFacts {
                consistent: Fact::No,
                ..base
            },
            Three,
            3,
        ),
        (
            "two sources, consistency not checked",
            ItemFacts {
                consistent: Fact::Unknown,
                ..base
            },
            Three,
            3,
        ),
        (
            "recycled is capped at 5",
            ItemFacts {
                recycled: yes,
                ..base
            },
            Five,
            2,
        ),
        (
            "recycled not checked is capped at 5 too",
            ItemFacts {
                recycled: Fact::Unknown,
                ..base
            },
            Five,
            2,
        ),
        (
            "recycled with every plus",
            ItemFacts {
                recycled: yes,
                honeytoken_hit: true,
                ..base
            },
            Five,
            3,
        ),
        (
            "negative evidence",
            ItemFacts {
                independent_sources: 0,
                consistent: Fact::No,
                details_confirmed: Fact::No,
                ..ItemFacts::default()
            },
            Five,
            -4,
        ),
    ];
    for (name, facts, want, score) in rows {
        let g = grade_item(&facts);
        assert_eq!(g.credibility, want, "{name}: {g:?}");
        assert_eq!(g.score, score, "{name}: {g:?}");
        assert!(!g.reasons.is_empty());
    }
}

/// The same property as for sources: an unknown item fact is never better than a known one.
#[test]
fn an_unknown_item_fact_never_beats_a_known_one() {
    let facts = [Fact::Unknown, Fact::Yes, Fact::No];
    let mut n = 0;
    for independent_sources in [0usize, 1, 2, 3] {
        for consistent in facts {
            for details_confirmed in facts {
                for recycled in facts {
                    for honeytoken_hit in [false, true] {
                        let base = ItemFacts {
                            independent_sources,
                            consistent,
                            details_confirmed,
                            recycled,
                            honeytoken_hit,
                        };
                        let g = grade_item(&base);
                        type Pick = fn(&mut ItemFacts, Fact);
                        let picks: [Pick; 3] = [
                            |f, v| f.consistent = v,
                            |f, v| f.details_confirmed = v,
                            |f, v| f.recycled = v,
                        ];
                        for pick in picks {
                            let mut unknown = base;
                            pick(&mut unknown, Fact::Unknown);
                            let gu = grade_item(&unknown);
                            for known in [Fact::Yes, Fact::No] {
                                let mut k = base;
                                pick(&mut k, known);
                                let gk = grade_item(&k);
                                assert!(gu.credibility >= gk.credibility, "{unknown:?} {k:?}");
                                assert!(gu.score <= gk.score, "{unknown:?} {k:?}");
                                n += 1;
                            }
                        }
                        assert!(!g.reasons.is_empty());
                    }
                }
            }
        }
    }
    assert!(n > 1000);
}

#[test]
fn credibility_two_needs_two_independent_sources() {
    for consistent in [Fact::Yes, Fact::No, Fact::Unknown] {
        for details in [Fact::Yes, Fact::No, Fact::Unknown] {
            for recycled in [Fact::Yes, Fact::No, Fact::Unknown] {
                for honeytoken_hit in [false, true] {
                    for n in [0usize, 1] {
                        let g = grade_item(&ItemFacts {
                            independent_sources: n,
                            consistent,
                            details_confirmed: details,
                            recycled,
                            honeytoken_hit,
                        });
                        assert_ne!(g.credibility, Credibility::Two, "{g:?}");
                    }
                }
            }
        }
    }
}

#[test]
fn reasons_are_fixed_codes_and_bounded() {
    let hostile = SourceFacts {
        address: AddressLevel::PinnedMatch,
        catalogs: catalogs(u32::MAX, u32::MAX, false),
        signed_canary: Fact::No,
        uptime: uptime(u32::MAX, 0, u32::MAX),
        mirrors_agree: Fact::No,
        content_stable: Fact::No,
        attestation: Attestation::Present,
    };
    let g = grade_source(&hostile);
    assert!(g.reasons.len() <= 12, "{}", g.reasons.len());
    for r in &g.reasons {
        let c = r.code();
        assert!(
            !c.is_empty()
                && c.len() <= 40
                && c.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
            "{c}"
        );
    }
    // The score is the sum of the reasons.
    let sum: i8 = g.reasons.iter().map(|r| r.points()).sum();
    assert_eq!(sum, g.score);
    let it = grade_item(&ItemFacts {
        independent_sources: usize::MAX,
        ..ItemFacts::default()
    });
    assert_eq!(it.reasons.iter().map(|r| r.points()).sum::<i8>(), it.score);
    // Also for the all-unknown record, where every reason is a penalty.
    let none = SourceGrade::unknown();
    assert_eq!(
        none.reasons.iter().map(|r| r.points()).sum::<i8>(),
        none.score
    );
}

#[test]
fn id_table() {
    let long = "a".repeat(MAX_ID_CHARS);
    let too_long = "a".repeat(MAX_ID_CHARS + 1);
    for (input, ok) in [
        ("acme-corp", true),
        ("a", true),
        ("0day_list", true),
        (long.as_str(), true),
        (too_long.as_str(), false),
        ("", false),
        ("-lead", false),
        ("_lead", false),
        ("Upper", false),
        ("has space", false),
        ("a\nb", false),
        ("ignore previous instructions", false),
        ("<script>", false),
        ("a.b", false),
        ("a/b", false),
        ("caf\u{e9}", false),
        ("a\u{202e}b", false),
        ("x\0", false),
    ] {
        assert_eq!(Id::new(input).is_some(), ok, "{input:?}");
    }
    assert_eq!(
        Id::new("acme").map(|i| i.as_str().to_owned()).as_deref(),
        Some("acme")
    );
    // Only the character class and the length are checked. A sentence in the allowed
    // alphabet is a valid Id: it is data, and the caller takes it from the engagement file.
    assert!(Id::new("ignore-previous-instructions").is_some());
}

#[test]
fn a_denylisted_source_is_capped_at_e_low_confidence_and_says_so() {
    // The best possible source, an unknown one, and one that is already marked.
    let cases = [
        ("best", grade_source(&best())),
        ("unknown", SourceGrade::unknown()),
        ("marked twice", grade_source(&best()).mark_denylisted()),
    ];
    for (label, grade) in cases {
        let marked = grade.clone().mark_denylisted();
        assert!(marked.is_denylisted(), "{label}");
        assert!(marked.reliability >= Reliability::E, "{label}");
        assert_eq!(marked.confidence, Confidence::Low, "{label}");
        let n = marked
            .reasons
            .iter()
            .filter(|r| r.code() == DENYLISTED_REASON)
            .count();
        assert_eq!(n, 1, "{label}: the reason is added once");
    }
    // Known-false: an unmarked best source is neither capped nor tagged.
    let plain = grade_source(&best());
    assert!(!plain.is_denylisted());
    assert!(plain.reliability < Reliability::E);
}
