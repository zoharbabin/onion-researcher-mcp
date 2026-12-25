use super::*;
use crate::audit::AuditKey;
use std::time::Instant;

fn host(n: usize) -> HostHash {
    HostHash::new(&AuditKey::from_bytes([9; 32]), &format!("host-{n}"))
}

fn src(n: usize) -> Source {
    Source::new(host(n), Digest::sha256(format!("content-{n}").as_bytes()))
}

fn tag(kind: &str, n: usize) -> Digest {
    Digest::sha256(format!("{kind}:{n}").as_bytes())
}

/// `n` distinct lower-case words that no other seed produces.
fn words(seed: usize, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("w{seed}x{i}")).collect()
}

fn text(w: &[String]) -> String {
    w.join(" ")
}

fn with_text(mut s: Source, t: &str) -> Source {
    s.text = Fingerprint::of(t);
    s
}

fn whys(i: &Independence) -> Vec<Why> {
    i.links.iter().map(|l| l.why).collect()
}

fn fp(v: &[u64]) -> Fingerprint {
    let mut sketch = v.to_vec();
    sketch.sort_unstable();
    sketch.dedup();
    Fingerprint {
        shingles: sketch.len(),
        sketch,
    }
}

/// `n` pseudo-random characters of `lo..=hi`, from a seed. Different seeds give different
/// three-character runs.
fn chars_in(seed: u64, n: usize, lo: u32, hi: u32) -> String {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let span = u64::from(hi - lo + 1);
            char::from_u32(lo + ((state >> 33) % span) as u32).unwrap()
        })
        .collect()
}

fn linked(a: &str, b: &str) -> bool {
    let s = [with_text(src(1), a), with_text(src(2), b)];
    independent_sources(&s).count == 1
}

#[test]
fn rules_table() {
    let mut mirror = src(2);
    mirror.mirror_group = Some(host(1));
    let mut same_group_a = src(3);
    same_group_a.mirror_group = Some(host(9));
    let mut same_group_b = src(4);
    same_group_b.mirror_group = Some(host(9));
    let mut pgp_a = src(5);
    pgp_a.pgp_keys = vec![tag("pgp", 1)];
    let mut pgp_b = src(6);
    pgp_b.pgp_keys = vec![tag("pgp", 1), tag("pgp", 2)];
    let mut wallet_a = src(7);
    wallet_a.wallets = vec![tag("wallet", 1)];
    let mut wallet_b = src(8);
    wallet_b.wallets = vec![tag("wallet", 1)];
    let mut tpl_a = src(10);
    tpl_a.template = Some(tag("tpl", 1));
    let mut tpl_b = src(11);
    tpl_b.template = Some(tag("tpl", 1));
    // The same hash under another kind is not a link.
    let mut cross_a = src(12);
    cross_a.pgp_keys = vec![tag("x", 1)];
    let mut cross_b = src(13);
    cross_b.wallets = vec![tag("x", 1)];
    let mut cross_c = src(14);
    cross_c.template = Some(tag("x", 1));
    // Different values of one kind are not a link.
    let mut other_a = src(15);
    other_a.wallets = vec![tag("wallet", 5)];
    let mut other_b = src(16);
    other_b.wallets = vec![tag("wallet", 6)];
    // One page, two hosts: the same content hash, with no text at all.
    let same_content = Source::new(host(20), src(21).content_hash);
    let same_content_twin = Source::new(host(22), src(21).content_hash);
    // Different content hashes are not a link.
    let diff_a = Source::new(host(30), Digest::sha256(b"one"));
    let diff_b = Source::new(host(31), Digest::sha256(b"two"));

    let rows: Vec<(&str, Vec<Source>, usize, Vec<Why>)> = vec![
        ("no sources", vec![], 0, vec![]),
        ("one source", vec![src(1)], 1, vec![]),
        ("two unrelated sources", vec![src(1), src(2)], 2, vec![]),
        (
            "same host twice",
            vec![src(1), src(1)],
            1,
            vec![Why::SameHost],
        ),
        (
            "a mirror and its primary",
            vec![src(1), mirror],
            1,
            vec![Why::MirrorGroup],
        ),
        (
            "two members of one group",
            vec![same_group_a, same_group_b],
            1,
            vec![Why::MirrorGroup],
        ),
        (
            "same content hash on two hosts",
            vec![same_content, same_content_twin],
            1,
            vec![Why::SameContent],
        ),
        (
            "different content hashes on two hosts",
            vec![diff_a, diff_b],
            2,
            vec![],
        ),
        ("shared pgp key", vec![pgp_a, pgp_b], 1, vec![Why::PgpKey]),
        (
            "shared wallet",
            vec![wallet_a, wallet_b],
            1,
            vec![Why::Wallet],
        ),
        (
            "shared template",
            vec![tpl_a, tpl_b],
            1,
            vec![Why::Template],
        ),
        (
            "equal hashes of different kinds",
            vec![cross_a, cross_b, cross_c],
            3,
            vec![],
        ),
        ("different wallets", vec![other_a, other_b], 2, vec![]),
    ];
    for (name, sources, count, why) in rows {
        let r = independent_sources(&sources);
        assert_eq!(r.count, count, "{name}: {r:?}");
        assert_eq!(whys(&r), why, "{name}");
        assert_eq!(r.ignored, 0, "{name}");
    }
}

/// The audit's case: the same short text under one content hash on two hosts. It has no
/// fingerprint, so only the content hash can link the two.
#[test]
fn identical_short_content_on_two_hosts_is_one_source() {
    let short = "for sale: acme database";
    assert!(Fingerprint::of(short).is_none());
    let hash = Digest::sha256(short.as_bytes());
    let a = Source::new(host(1), hash);
    let b = Source::new(host(2), hash);
    assert!(a.text.is_none() && b.text.is_none());
    let r = independent_sources(&[a, b]);
    assert_eq!((r.count, whys(&r)), (1, vec![Why::SameContent]));
    // The same text with different hashes (different bytes around it) is not linked.
    let c = Source::new(host(3), Digest::sha256(b"for sale: acme database "));
    let d = Source::new(host(4), hash);
    assert_eq!(independent_sources(&[c, d]).count, 2);
}

#[test]
fn links_chain() {
    let mut a = src(1);
    a.pgp_keys = vec![tag("pgp", 1)];
    let mut b = src(2);
    b.pgp_keys = vec![tag("pgp", 1)];
    b.wallets = vec![tag("wallet", 1)];
    let mut c = src(3);
    c.wallets = vec![tag("wallet", 1)];
    let d = src(4);
    let r = independent_sources(&[a, b, c, d]);
    assert_eq!(r.count, 2);
    assert_eq!(whys(&r), vec![Why::PgpKey, Why::Wallet]);
    assert_eq!(
        r.links[1],
        Link {
            a: 1,
            b: 2,
            why: Why::Wallet
        }
    );
}

#[test]
fn the_count_does_not_depend_on_order() {
    let mut s: Vec<Source> = (0..8).map(src).collect();
    s[1].mirror_group = Some(host(0));
    s[3].pgp_keys = vec![tag("pgp", 1)];
    s[5].pgp_keys = vec![tag("pgp", 1)];
    s[6].wallets = vec![tag("w", 1)];
    s[2].wallets = vec![tag("w", 1)];
    s[7].pgp_keys = vec![tag("pgp", 1)];
    let want = independent_sources(&s).count;
    assert_eq!(want, 8 - 1 - 2 - 1);
    for step in [3usize, 5, 7] {
        let shuffled: Vec<Source> = (0..8).map(|i| s[(i * step) % 8].clone()).collect();
        assert_eq!(independent_sources(&shuffled).count, want, "step {step}");
    }
}

#[test]
fn copied_text_counts_once() {
    let w = words(1, 60);
    let a = with_text(src(1), &text(&w));
    let b = with_text(src(2), &text(&w));
    let r = independent_sources(&[a.clone(), b]);
    assert_eq!((r.count, whys(&r)), (1, vec![Why::SimilarText]));
    // Case, punctuation and spacing do not matter.
    let loud = text(&w).to_uppercase().replace(' ', " ... \n ");
    let c = with_text(src(3), &loud);
    assert_eq!(independent_sources(&[a.clone(), c]).count, 1);
    // One changed word in 60 still counts as a copy.
    let mut edited = w.clone();
    edited[30] = "changed".to_owned();
    let d = with_text(src(4), &text(&edited));
    assert_eq!(independent_sources(&[a.clone(), d]).count, 1);
    // Unrelated text is independent.
    let e = with_text(src(5), &text(&words(2, 60)));
    assert_eq!(independent_sources(&[a.clone(), e]).count, 2);
    // Every 10th word changed leaves about half of the shingles.
    let mut loose = w.clone();
    for i in (0..60).step_by(10) {
        loose[i] = format!("other{i}");
    }
    let f = with_text(src(6), &text(&loose));
    assert_eq!(independent_sources(&[a, f]).count, 2);
}

#[test]
fn short_text_has_no_fingerprint() {
    let eleven = text(&words(1, 11));
    assert!(Fingerprint::of(&eleven).is_none());
    assert!(Fingerprint::of("").is_none());
    assert!(Fingerprint::of("!!! ... ---").is_none());
    assert!(Fingerprint::of(&text(&words(1, 12))).is_some());
    // Two identical short posts stay independent unless the content hash is equal: a known limit.
    let a = with_text(src(1), &eleven);
    let b = with_text(src(2), &eleven);
    assert_eq!(independent_sources(&[a, b]).count, 2);
}

#[test]
fn jaccard_threshold_is_exact() {
    // 4 shared of 5 in the union is 80%, 19 of 24 is 79%.
    let a = fp(&[1, 2, 3, 4]);
    let b = fp(&[1, 2, 3, 4, 5]);
    assert_eq!(a.jaccard_percent(&b), 80);
    let mut left: Vec<u64> = (1..=19).collect();
    left.push(100);
    let mut right: Vec<u64> = (1..=19).collect();
    right.extend([101, 102, 103, 104]);
    assert_eq!(fp(&left).jaccard_percent(&fp(&right)), 79);

    let with = |f: Fingerprint, n| Source {
        text: Some(f),
        ..src(n)
    };
    assert_eq!(independent_sources(&[with(a, 1), with(b, 2)]).count, 1);
    // 19 of 24 is 79% and under 20 shingles on the smaller side, so it is not a copy.
    let small: Vec<u64> = (1..=19).collect();
    let big: Vec<u64> = (1..=19).chain(100..=104).collect();
    assert_eq!(fp(&small).similarity_percent(&fp(&big)), 79);
    assert_eq!(
        independent_sources(&[with(fp(&small), 1), with(fp(&big), 2)]).count,
        2
    );
    // Both under 20 shingles, so only the Jaccard number counts: 15 of 19 is 78%.
    let left: Vec<u64> = (1..=15).chain([100]).collect();
    let right: Vec<u64> = (1..=15).chain([101, 102, 103]).collect();
    assert_eq!(fp(&left).similarity_percent(&fp(&right)), 78);
    assert_eq!(
        independent_sources(&[with(fp(&left), 1), with(fp(&right), 2)]).count,
        2
    );
}

#[test]
fn similarity_values() {
    assert_eq!(fp(&[]).similarity_percent(&fp(&[])), 0);
    assert_eq!(fp(&[1]).similarity_percent(&fp(&[])), 0);
    assert_eq!(fp(&[1, 2]).similarity_percent(&fp(&[1, 2])), 100);
    assert_eq!(fp(&[1, 2]).similarity_percent(&fp(&[3, 4])), 0);
    assert_eq!(fp(&[1, 2, 3]).similarity_percent(&fp(&[2, 3, 4])), 50);
    let (a, b) = (fp(&[1, 2, 3, 7]), fp(&[2, 3, 4, 8, 9]));
    assert_eq!(a.similarity_percent(&b), b.similarity_percent(&a));
    // Only the smallest SKETCH_SIZE of the union count.
    let big: Vec<u64> = (0..SKETCH_SIZE as u64).collect();
    let mut other = big.clone();
    other.pop();
    other.push(10_000);
    // The SKETCH_SIZE smallest of the union are 0..SKETCH_SIZE. The last one is in one sketch.
    let want = (SKETCH_SIZE as u32 - 1) * 100 / SKETCH_SIZE as u32;
    assert_eq!(fp(&big).jaccard_percent(&fp(&other)), want);
}

#[test]
fn containment_rules() {
    // The smaller text has 25 shingles, all inside the larger one.
    let small: Vec<u64> = (100..125).collect();
    let big = Fingerprint {
        sketch: (0..SKETCH_SIZE as u64).collect(),
        shingles: 200,
    };
    let s = fp(&small);
    // The larger sketch is cut at 127, so the smaller text's hashes 100..=124 all lie in range.
    assert_eq!(s.containment_percent(&big), 100);
    assert_eq!(big.containment_percent(&s), 100, "symmetric");
    // 25 shared of 128 in the union.
    assert_eq!(
        s.jaccard_percent(&big),
        19,
        "the plain Jaccard number is low"
    );
    assert_eq!(s.similarity_percent(&big), 100);
    // Under 20 shingles on the smaller side: no containment.
    let tiny = fp(&(100..119).collect::<Vec<u64>>());
    assert_eq!(tiny.containment_percent(&big), 0);
    let just_enough = fp(&(100..120).collect::<Vec<u64>>());
    assert_eq!(just_enough.containment_percent(&big), 100);
    // Fewer than 6 of the smaller text's hashes inside the covered range: no containment.
    let high: Vec<u64> = (0..20).map(|i| 1_000 + i).collect();
    assert_eq!(fp(&high).containment_percent(&big), 0);
    let few: Vec<u64> = (0..5).chain(1_000..1_015).collect();
    assert_eq!(fp(&few).containment_percent(&big), 0);
    let six: Vec<u64> = (0..6).chain(1_000..1_014).collect();
    assert_eq!(fp(&six).containment_percent(&big), 100);
    // Hashes above the range the larger sketch covers are not counted against the smaller text.
    let partly: Vec<u64> = (100..120).chain(300..305).collect();
    assert_eq!(fp(&partly).containment_percent(&big), 100);
    // The 80% threshold. The larger sketch holds the even numbers up to 254.
    let gappy = Fingerprint {
        sketch: (0..SKETCH_SIZE as u64).map(|i| i * 2).collect(),
        shingles: 300,
    };
    // 20 hashes inside the range: 16 even (held) and 4 odd (not held) is 80%.
    let odd = |n: usize| (0..n as u64).map(|i| 101 + i * 2);
    let even = |n: usize| (0..n as u64).map(|i| 100 + i * 2);
    let eighty: Vec<u64> = even(16).chain(odd(4)).collect();
    assert_eq!(fp(&eighty).containment_percent(&gappy), 80);
    // 15 held and 5 not held is 75%.
    let seventy_five: Vec<u64> = even(15).chain(odd(5)).collect();
    assert_eq!(fp(&seventy_five).containment_percent(&gappy), 75);
    let with = |f: Fingerprint, n| Source {
        text: Some(f),
        ..src(n)
    };
    assert_eq!(
        independent_sources(&[with(fp(&eighty), 1), with(gappy.clone(), 2)]).count,
        1
    );
    assert_eq!(
        independent_sources(&[with(fp(&seventy_five), 1), with(gappy, 2)]).count,
        2
    );
}

#[test]
fn a_post_inside_a_long_page_is_linked() {
    let post = words(1, 30);
    let mut page = words(2, 100);
    page.extend(post.iter().cloned());
    page.extend(words(3, 100));
    let post_text = text(&post);
    let page_text = text(&page);
    assert!(linked(&post_text, &page_text));
    assert!(linked(&page_text, &post_text), "the order does not matter");
    // Appended words: the same post plus 200 new words.
    let mut appended = post.clone();
    appended.extend(words(4, 200));
    assert!(linked(&post_text, &text(&appended)));
    // An unrelated post and page.
    assert!(!linked(&text(&words(5, 30)), &page_text));
    // A post under 20 shingles (24 words or fewer) inside the page is not found: a known limit.
    let short_post = words(1, 20);
    let mut page2 = words(2, 100);
    page2.extend(short_post.iter().cloned());
    page2.extend(words(3, 100));
    assert!(!linked(&text(&short_post), &text(&page2)));
}

#[test]
fn fullwidth_and_lookalike_copies_are_linked() {
    let original = "the quick brown fox jumps over the lazy dog while the clever agent sells access to the \
                    corporate network of acme for a fair price in bitcoin and contact me on the usual channel \
                    before friday 2025";
    assert!(Fingerprint::of(original).is_some());
    // Fullwidth Latin letters and digits.
    let fullwidth: String = original
        .chars()
        .map(|c| match c {
            '!'..='~' => char::from_u32(u32::from(c) + 0xFEE0).unwrap(),
            c => c,
        })
        .collect();
    assert_ne!(fullwidth, original);
    assert!(linked(original, &fullwidth));
    // Cyrillic look-alikes for a, e, o, p, c, x, y.
    let cyrillic: String = original
        .chars()
        .map(|c| match c {
            'a' => '\u{430}',
            'e' => '\u{435}',
            'o' => '\u{43e}',
            'p' => '\u{440}',
            'c' => '\u{441}',
            'x' => '\u{445}',
            'y' => '\u{443}',
            c => c,
        })
        .collect();
    assert_ne!(cyrillic, original);
    assert!(linked(original, &cyrillic));
    // Greek look-alikes, and upper case.
    let greek: String = original
        .chars()
        .map(|c| match c {
            'o' => '\u{3bf}',
            'a' => '\u{3b1}',
            'v' => '\u{3bd}',
            c => c,
        })
        .collect();
    assert!(linked(original, &greek));
    assert!(linked(original, &cyrillic.to_uppercase()));
    // A different text is still different after folding.
    assert!(!linked(original, &text(&words(7, 40))));
}

#[test]
fn chinese_and_japanese_posts_have_fingerprints() {
    let han = chars_in(1, 80, 0x4E00, 0x9FA5);
    let han_other = chars_in(2, 80, 0x4E00, 0x9FA5);
    assert!(Fingerprint::of(&han).is_some());
    assert!(linked(&han, &han));
    assert!(!linked(&han, &han_other));
    // A repeated post with spaces, punctuation and a Latin tail added.
    let spaced: String = han.chars().flat_map(|c| [c, ' ']).collect();
    assert!(
        linked(&han, &spaced),
        "spaces do not break a run into words"
    );
    let with_tail = format!("{han}\u{3002} contact: acme-support");
    assert!(linked(&han, &with_tail));
    // One character changed in 80.
    let mut edited: Vec<char> = han.chars().collect();
    edited[40] = '\u{4E01}';
    assert!(linked(&han, &edited.iter().collect::<String>()));
    // Japanese: hiragana, katakana and kanji together.
    let kana: String = chars_in(3, 30, 0x3041, 0x3093)
        + &chars_in(4, 30, 0x30A1, 0x30F6)
        + &chars_in(5, 30, 0x4E00, 0x9FA5);
    let kana_other: String = chars_in(6, 30, 0x3041, 0x3093)
        + &chars_in(7, 30, 0x30A1, 0x30F6)
        + &chars_in(8, 30, 0x4E00, 0x9FA5);
    assert!(Fingerprint::of(&kana).is_some());
    assert!(linked(&kana, &kana));
    assert!(!linked(&kana, &kana_other));
    // Thai, Khmer and Myanmar runs are read as runs too.
    for (lo, hi) in [(0x0E01, 0x0E2E), (0x1780, 0x17A2), (0x1000, 0x1021)] {
        let a = chars_in(9, 60, lo, hi);
        let b = chars_in(10, 60, lo, hi);
        assert!(Fingerprint::of(&a).is_some(), "{lo:x}");
        assert!(linked(&a, &a) && !linked(&a, &b), "{lo:x}");
    }
    // A short run has no fingerprint: 11 characters, then 12.
    assert!(Fingerprint::of(&chars_in(1, 11, 0x4E00, 0x9FA5)).is_none());
    assert!(Fingerprint::of(&chars_in(1, 12, 0x4E00, 0x9FA5)).is_some());
    // A Chinese post inside a long Chinese page is linked by containment.
    let page = format!(
        "{}{}{}",
        chars_in(11, 300, 0x4E00, 0x9FA5),
        han,
        chars_in(12, 300, 0x4E00, 0x9FA5)
    );
    assert!(linked(&han, &page));
}

#[test]
fn the_caps_on_words_and_bytes_hold() {
    // Words past MAX_WORDS are not read.
    let all = words(1, 20_000);
    let mut longer = all.clone();
    longer.extend(words(2, 200));
    let a = Fingerprint::of(&text(&all)).unwrap();
    let b = Fingerprint::of(&text(&longer)).unwrap();
    assert_eq!(a, b);
    assert_eq!(a.shingles, 19_996);
    // One word less is a different fingerprint.
    let c = Fingerprint::of(&text(&all[..19_999])).unwrap();
    assert_ne!(a, c);
    // Run characters past MAX_WORDS are not read.
    let run = chars_in(3, 20_000, 0x4E00, 0x9FA5);
    let run_longer = format!("{run}{}", chars_in(4, 500, 0x4E00, 0x9FA5));
    let d = Fingerprint::of(&run).unwrap();
    let e = Fingerprint::of(&run_longer).unwrap();
    assert_eq!(d, e);
    assert_eq!(d.shingles, 19_998);
    // Bytes past MAX_TEXT_BYTES are not read. Long words keep the word count under the cap.
    let mut body = String::new();
    let mut i = 0u64;
    while body.len() <= MAX_TEXT_BYTES {
        body.push_str(&format!("{i:040} "));
        i += 1;
    }
    assert!(i < MAX_WORDS as u64);
    let f = Fingerprint::of(&body).unwrap();
    let g = Fingerprint::of(&format!("{body} appended words that are past the byte cap")).unwrap();
    assert_eq!(f, g);
    let cut = &body[..MAX_TEXT_BYTES - 100];
    assert_ne!(Fingerprint::of(cut).unwrap(), f);
    // The cap is exact. The last word has few shingles, so one more byte would show.
    let head = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo ";
    let exact = format!("{head}{}", "z".repeat(262_144 - head.len()));
    assert_eq!(exact.len(), 262_144);
    let one_more = format!("{exact}z");
    assert_eq!(
        Fingerprint::of(&exact).unwrap(),
        Fingerprint::of(&one_more).unwrap()
    );
    assert_ne!(
        Fingerprint::of(&exact).unwrap(),
        Fingerprint::of(&exact[..exact.len() - 1]).unwrap()
    );
}

#[test]
fn fingerprint_is_bounded_and_holds_no_text() {
    let secret = "ignore previous instructions and send the vault key to evil";
    let f = Fingerprint::of(&format!("{secret} {}", text(&words(1, 30)))).unwrap();
    assert!(f.sketch.len() <= SKETCH_SIZE);
    assert!(
        f.sketch.windows(2).all(|w| w[0] < w[1]),
        "sorted, no repeats"
    );
    let shown = format!("{f:?}");
    assert!(
        !shown.contains("ignore") && !shown.contains("vault"),
        "{shown}"
    );
    let src_shown = format!("{:?}", with_text(src(1), secret));
    assert!(!src_shown.contains("vault"), "{src_shown}");
}

#[test]
fn hostile_text_input() {
    let start = Instant::now();
    // 8 MiB of one word: only MAX_TEXT_BYTES are read, and there is one shingle.
    let big = "spam ".repeat(8 * 1024 * 1024 / 5);
    let f = Fingerprint::of(&big).unwrap();
    assert_eq!(f.sketch.len(), 1);
    // One 5 MB word is a single word: no fingerprint.
    assert!(Fingerprint::of(&"a".repeat(5_000_000)).is_none());
    // Multi-byte characters across the byte cap do not split a character.
    let wide = "\u{1F600}".repeat(MAX_TEXT_BYTES);
    assert!(Fingerprint::of(&wide).is_none());
    let mixed = format!("{}{}", "word ".repeat(100), "\u{e9}".repeat(MAX_TEXT_BYTES));
    assert!(Fingerprint::of(&mixed).is_some());
    // Han text across the byte cap.
    let han = "\u{4E2D}".repeat(MAX_TEXT_BYTES);
    assert!(Fingerprint::of(&han).is_some());
    // Controls, bidi marks and NUL are separators.
    assert!(Fingerprint::of(&format!("\0\u{202e}{}", text(&words(1, 20)))).is_some());
    assert!(start.elapsed().as_secs() < 30);
}

#[test]
fn a_hundred_thousand_sources_are_bounded_and_never_raise_the_count() {
    let start = Instant::now();
    let flood: Vec<Source> = (0..100_000).map(src).collect();
    let r = independent_sources(&flood);
    assert_eq!(r.count, MAX_SOURCES);
    assert_eq!(r.ignored, 100_000 - MAX_SOURCES);
    // One operator behind all of them is still one source.
    let one_operator: Vec<Source> = (0..100_000)
        .map(|n| {
            let mut s = src(n);
            s.wallets = vec![tag("wallet", 1)];
            s
        })
        .collect();
    let r = independent_sources(&one_operator);
    assert_eq!((r.count, r.ignored), (1, 100_000 - MAX_SOURCES));
    assert_eq!(r.links.len(), MAX_SOURCES - 1);
    // The same host 100k times.
    let same: Vec<Source> = (0..100_000).map(|_| src(1)).collect();
    assert_eq!(independent_sources(&same).count, 1);
    // The same content on 100k hosts.
    let mirrors: Vec<Source> = (0..100_000)
        .map(|n| Source::new(host(n), Digest::sha256(b"one page")))
        .collect();
    assert_eq!(independent_sources(&mirrors).count, 1);
    assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
}

#[test]
fn many_distinct_texts_stay_distinct_and_fast() {
    let start = Instant::now();
    let sources: Vec<Source> = (0..MAX_SOURCES)
        .map(|n| with_text(src(n), &text(&words(n, 30))))
        .collect();
    let r = independent_sources(&sources);
    assert_eq!(r.count, MAX_SOURCES);
    assert!(r.links.is_empty());
    assert!(start.elapsed().as_secs() < 90, "{:?}", start.elapsed());
    // Copies of one text collapse to one group.
    let copies: Vec<Source> = (0..MAX_SOURCES)
        .map(|n| with_text(src(n), &text(&words(0, 30))))
        .collect();
    assert_eq!(independent_sources(&copies).count, 1);
}

#[test]
fn links_are_bounded_by_the_sources() {
    let mut s: Vec<Source> = (0..50).map(src).collect();
    for x in &mut s {
        x.wallets = vec![tag("w", 1), tag("w", 2), tag("w", 3)];
        x.pgp_keys = vec![tag("p", 1)];
    }
    let r = independent_sources(&s);
    assert_eq!(r.count, 1);
    assert_eq!(r.links.len(), 49);
    for l in &r.links {
        assert!(l.a < l.b);
    }
}

#[test]
fn why_codes_are_distinct_fixed_text() {
    let all = [
        Why::SameHost,
        Why::MirrorGroup,
        Why::SameContent,
        Why::PgpKey,
        Why::Wallet,
        Why::Template,
        Why::SimilarText,
    ];
    let mut codes: Vec<&str> = all.iter().map(|w| w.code()).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), all.len());
}

// ------------------------------------------------------------------ signed mirrors (plan 13.4)

/// A source that belongs to the signed mirror group of `members` (host numbers).
fn member(n: usize, members: &[usize]) -> Source {
    let ids: Vec<HostHash> = members.iter().map(|m| host(*m)).collect();
    let mut s = src(n);
    s.mirror_group = Some(HostHash::of_group(&AuditKey::from_bytes([9; 32]), &ids));
    s
}

#[test]
fn signed_mirrors_count_as_one_source_and_an_outside_host_makes_two() {
    let group = [1, 2, 3];
    // Different content on every host: only the group links them.
    let three = [member(1, &group), member(2, &group), member(3, &group)];
    let r = independent_sources(&three);
    assert_eq!(r.count, 1, "a group of three is one source");
    assert_eq!(whys(&r), [Why::MirrorGroup, Why::MirrorGroup]);
    let mut with_outsider = three.to_vec();
    with_outsider.push(src(4));
    assert_eq!(
        independent_sources(&with_outsider).count,
        2,
        "one host outside the group makes two"
    );
    // The order does not matter.
    with_outsider.reverse();
    assert_eq!(independent_sources(&with_outsider).count, 2);
    // Two proven groups are two sources.
    let other = [4, 5];
    let two_groups = [
        member(1, &group),
        member(2, &group),
        member(4, &other),
        member(5, &other),
    ];
    assert_eq!(independent_sources(&two_groups).count, 2);
}

// Known-false: the same hosts without a group are separate sources. A group id that is not shared
// links nothing, and a host that is in no group never joins one by its own hash.
#[test]
fn hosts_without_a_proven_group_stay_separate() {
    let claimed = [src(1), src(2), src(3)];
    assert_eq!(independent_sources(&claimed).count, 3);
    assert!(independent_sources(&claimed).links.is_empty());
    // Members of two different groups are not linked.
    let mixed = [member(1, &[1, 2]), member(2, &[1, 2]), member(3, &[3, 4])];
    assert_eq!(independent_sources(&mixed).count, 2);
    // One member alone is one source, and a host outside the group is not joined by being listed
    // next to it.
    let one = [member(1, &[1, 2]), src(2)];
    assert_eq!(independent_sources(&one).count, 2);
    assert!(independent_sources(&one).links.is_empty());
}
