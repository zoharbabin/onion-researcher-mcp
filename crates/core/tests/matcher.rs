#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Matcher tests that cross the whole module (plan 11, task P4-2).
//!
//! 1. A labeled corpus from a seeded generator: 3000 documents with planted true mentions of every
//!    term kind in covered and uncovered forms, and decoys: look-alikes of other owners, common
//!    words that equal a brand, glued and truncated values. The test prints precision and recall
//!    per matcher and per kind and asserts a threshold for each. The same table is published in
//!    `docs/measurements.md`.
//! 2. Adversarial inputs of 5 MB, fed as pages of at most 2 MiB. Each must finish in bounded time.
//!
//! Every value is synthetic: names are built from syllables, domains sit under reserved names,
//! addresses are in the documentation ranges, hashes and tokens are random. No real person,
//! organization, address or leaked value is in the repo.

use onion_researcher_core::matcher::{
    Confidence, Error, Kind, MAX_MATCHES, MAX_PAGE_BYTES, MAX_TERMS, Match, Matcher, Term, TermId,
    TermSet,
};
use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

// ---------------------------------------------------------------- generator

struct Rng(std::cell::Cell<u64>);

impl Rng {
    fn new(seed: u64) -> Rng {
        Rng(std::cell::Cell::new(seed))
    }
    fn next(&self) -> u64 {
        // splitmix64
        self.0.set(self.0.get().wrapping_add(0x9E37_79B9_7F4A_7C15));
        let mut z = self.0.get();
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn range(&self, lo: usize, hi: usize) -> usize {
        lo + self.below(hi - lo + 1)
    }
    fn pick<'a, T>(&self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }
    fn chars(&self, alphabet: &str, n: usize) -> String {
        let a: Vec<char> = alphabet.chars().collect();
        (0..n).map(|_| a[self.below(a.len())]).collect()
    }
    /// Picks a key by weight.
    fn weighted<'a>(&self, xs: &[(&'a str, usize)]) -> &'a str {
        let total: usize = xs.iter().map(|x| x.1).sum();
        let mut n = self.below(total);
        for (k, w) in xs {
            if n < *w {
                return k;
            }
            n -= w;
        }
        xs[0].0
    }
}

const SYL: &[&str] = &[
    "ka", "vo", "ri", "zen", "thal", "mor", "pex", "lu", "dor", "quin", "sar", "bel", "tov", "nex",
    "yar", "fim", "gro", "hul", "jas", "wen", "tru", "ond", "ske", "pli", "mar", "dex", "ul", "ix",
];
/// Benign filler. None of these is a term.
const FILLER: &[&str] = &[
    "river", "engine", "letter", "orchard", "journal", "station", "village", "machine", "archive",
    "signal", "bakery", "library", "festival", "workshop", "terminal", "backup", "schedule",
    "invoice", "network", "receipt", "package", "morning", "evening", "weather",
];
const PLACES: &[&str] = &[
    "Lisbon", "Oslo", "Kyoto", "Nairobi", "Lima", "Prague", "Hanoi", "Riga",
];
/// Common words that are also brand names, 6 or more letters, with different real words that are
/// one edit away. The fuzzy matcher cannot tell them from a typo.
const COMMON_LONG: &[(&str, &[&str])] = &[
    ("Ticket", &["pocket", "rocket", "socket"]),
    ("Garden", &["warden", "harden"]),
    ("Window", &["widow", "willow"]),
    ("Bridge", &["bridle"]),
    ("Season", &["reason"]),
    ("Harbor", &["harbors", "arbor"]),
    ("Lantern", &["lanterns"]),
    ("Meadow", &["meadows"]),
    ("Market", &["marker", "marked"]),
    ("Candle", &["handle", "cradle"]),
];
/// Common words that are also brand names, under 6 letters: no fuzzy.
const COMMON_SHORT: &[&str] = &[
    "Lamp", "Bolt", "Reef", "Fern", "Dune", "Brook", "Cedar", "Maple", "Stone", "Amber", "Coral",
    "Ember", "Flint", "Grove", "Heron", "Ivory", "Kite", "Lark", "Moss", "Pearl",
];
const ORG_SUFFIX: &[&str] = &[
    "Traders", "Labs", "Group", "Holdings", "Systems", "Partners",
];
const TLDS: &[&str] = &["example", "test", "invalid", "example.com", "example.org"];
const LOCALS: &[&str] = &["info", "hr", "sales", "admin", "j.doe", "support", "ops"];
const CYR: &[(char, char)] = &[
    ('a', '\u{430}'),
    ('e', '\u{435}'),
    ('o', '\u{43E}'),
    ('p', '\u{440}'),
    ('c', '\u{441}'),
    ('x', '\u{445}'),
    ('y', '\u{443}'),
    ('i', '\u{456}'),
];
const ACCENT: &[(char, char)] = &[
    ('a', 'á'),
    ('e', 'é'),
    ('i', 'í'),
    ('o', 'ó'),
    ('u', 'ú'),
    ('c', 'ç'),
    ('n', 'ñ'),
];

fn pseudo(r: &Rng, min: usize, max: usize) -> String {
    loop {
        let mut s = String::new();
        while s.len() < min {
            s.push_str(r.pick(SYL));
        }
        if s.len() <= max {
            return s;
        }
    }
}

fn cap(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

fn lev(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut cur = vec![i + 1];
        for (j, cb) in b.iter().enumerate() {
            cur.push(
                (prev[j] + usize::from(ca != cb))
                    .min(prev[j + 1] + 1)
                    .min(cur[j] + 1),
            );
        }
        prev = cur;
    }
    prev[b.len()]
}

fn bound(len: usize) -> usize {
    match len {
        0..=5 => 0,
        6..=9 => 1,
        _ => 2,
    }
}

/// Applies `n` random edits (insert, delete, substitute) and returns a word at distance exactly `n`.
fn typo(r: &Rng, word: &str, n: usize) -> String {
    loop {
        let mut w: Vec<char> = word.chars().collect();
        for _ in 0..n {
            let p = r.below(w.len());
            match r.below(3) {
                0 => {
                    w[p] = r
                        .chars("abcdefghijklmnopqrstuvwxyz", 1)
                        .chars()
                        .next()
                        .unwrap()
                }
                1 => {
                    w.remove(p);
                }
                _ => w.insert(
                    p,
                    r.chars("abcdefghijklmnopqrstuvwxyz", 1)
                        .chars()
                        .next()
                        .unwrap(),
                ),
            }
        }
        let s: String = w.into_iter().collect();
        if lev(&s.to_lowercase(), &word.to_lowercase()) == n {
            return s;
        }
    }
}

fn fullwidth(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_graphic() {
                char::from_u32(c as u32 + 0xFEE0).unwrap()
            } else {
                c
            }
        })
        .collect()
}

fn homoglyph(s: &str) -> Option<String> {
    let (i, (_, to)) = s.char_indices().find_map(|(i, c)| {
        CYR.iter()
            .find(|(l, _)| *l == c.to_ascii_lowercase())
            .map(|x| (i, *x))
    })?;
    let mut out = s.to_owned();
    out.replace_range(i..i + 1, &to.to_string());
    Some(out)
}

fn accent(s: &str) -> Option<String> {
    let (i, (_, to)) = s
        .char_indices()
        .find_map(|(i, c)| ACCENT.iter().find(|(l, _)| *l == c).map(|x| (i, *x)))?;
    let mut out = s.to_owned();
    out.replace_range(i..i + 1, &to.to_string());
    Some(out)
}

/// What the generator knows about a span of the page.
#[derive(Clone)]
struct Item {
    start: usize,
    end: usize,
    /// `Some(term)` for a true mention of that term.
    term: Option<u32>,
    /// The form planted, or the decoy group.
    group: &'static str,
    /// The matcher the planted form is meant for.
    want: Option<Matcher>,
    /// The module docs claim this form.
    covered: bool,
}

struct Doc {
    text: String,
    items: Vec<Item>,
}

impl Doc {
    fn sep(&mut self, r: &Rng) {
        if !self.text.is_empty() {
            self.text.push_str(r.pick(&["\n", " ", ". ", "\n\n"]));
        }
    }

    fn sentence(&mut self, r: &Rng) {
        self.sep(r);
        let (a, b, p) = (r.pick(FILLER), r.pick(FILLER), r.pick(PLACES));
        let n = r.range(2, 900);
        let s = match r.below(4) {
            0 => format!("The {a} near {p} opened on Tuesday and sold {n} items."),
            1 => format!("We ordered the {a} and the {b} for the {p} office."),
            2 => format!("Report {n}: the {a} was late again in {p}."),
            _ => format!("Notes on the {a}, the {b} and {n} other things."),
        };
        self.text.push_str(&s);
    }

    /// Adds `before target after` and records the target span.
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        r: &Rng,
        before: &str,
        target: &str,
        after: &str,
        term: Option<u32>,
        group: &'static str,
        want: Option<Matcher>,
        covered: bool,
    ) {
        self.sep(r);
        self.text.push_str(before);
        let start = self.text.len();
        self.text.push_str(target);
        let end = self.text.len();
        self.text.push_str(after);
        self.items.push(Item {
            start,
            end,
            term,
            group,
            want,
            covered,
        });
    }
}

struct Univ {
    terms: Vec<Term>,
    /// Every pseudo word used in a term, lower case.
    words: HashSet<String>,
    pseudo_brand: Vec<u32>,
    product: Vec<u32>,
    org: Vec<u32>,
    common_long: Vec<u32>,
    common_short: Vec<u32>,
    domain: Vec<u32>,
    email_domain: Vec<u32>,
    honey: Vec<u32>,
    person: Vec<u32>,
    handle: Vec<u32>,
    cve: Vec<u32>,
    ioc: Vec<u32>,
}

/// A pseudo word that no term holds and that is not near a fuzzy term.
fn fresh(r: &Rng, u: &mut Univ, lo: usize, hi: usize) -> String {
    loop {
        let w = pseudo(r, lo, hi);
        if !u.words.contains(&w) && !near_a_term(u, &w) {
            u.words.insert(w.clone());
            return w;
        }
    }
}

fn build_universe(r: &Rng) -> Univ {
    let mut u = Univ {
        terms: Vec::new(),
        words: HashSet::new(),
        pseudo_brand: vec![],
        product: vec![],
        org: vec![],
        common_long: vec![],
        common_short: vec![],
        domain: vec![],
        email_domain: vec![],
        honey: vec![],
        person: vec![],
        handle: vec![],
        cve: vec![],
        ioc: vec![],
    };
    let mut single: Vec<String> = Vec::new();
    let push = |u: &mut Univ, kind: Kind, text: String| -> u32 {
        let id = u.terms.len() as u32;
        u.terms.push(Term {
            id: TermId(id),
            kind,
            text,
        });
        id
    };
    for &(w, _) in COMMON_LONG {
        single.push(w.to_lowercase());
        u.words.insert(w.to_lowercase());
        let id = push(&mut u, Kind::Brand, w.to_owned());
        u.common_long.push(id);
    }
    for w in COMMON_SHORT {
        u.words.insert(w.to_lowercase());
        let id = push(&mut u, Kind::Brand, (*w).to_owned());
        u.common_short.push(id);
    }
    let fresh_single = |r: &Rng, u: &mut Univ, single: &mut Vec<String>, lo: usize, hi: usize| loop {
        let w = pseudo(r, lo, hi);
        // Terms are far from each other, so a hit on another term is not a typo of this one.
        if !u.words.contains(&w)
            && single
                .iter()
                .all(|x| lev(x, &w) > bound(x.len()) + bound(w.len()))
        {
            single.push(w.clone());
            u.words.insert(w.clone());
            return cap(&w);
        }
    };
    for _ in 0..110 {
        let t = fresh_single(r, &mut u, &mut single, 6, 14);
        let id = push(&mut u, Kind::Brand, t);
        u.pseudo_brand.push(id);
    }
    for _ in 0..40 {
        let t = fresh_single(r, &mut u, &mut single, 6, 12);
        let id = push(&mut u, Kind::Product, t);
        u.product.push(id);
    }
    for _ in 0..60 {
        let t = format!("{} {}", cap(&fresh(r, &mut u, 5, 9)), r.pick(ORG_SUFFIX));
        let id = push(&mut u, Kind::Organization, t);
        u.org.push(id);
    }
    for i in 0..80 {
        let t = format!("{}.{}", fresh(r, &mut u, 5, 11), r.pick(TLDS));
        let id = push(&mut u, Kind::Domain, t);
        u.domain.push(id);
        if i < 40 {
            let t = format!("{}.{}", fresh(r, &mut u, 5, 11), r.pick(TLDS));
            let id = push(&mut u, Kind::EmailDomain, t);
            u.email_domain.push(id);
        }
    }
    for _ in 0..60 {
        let t = match r.below(2) {
            0 => format!("HT-{}", r.chars("0123456789abcdef", 12)),
            _ => format!(
                "canary_{}",
                r.chars("abcdefghijklmnopqrstuvwxyz0123456789", 16)
            ),
        };
        let id = push(&mut u, Kind::Honeytoken, t);
        u.honey.push(id);
    }
    for _ in 0..80 {
        let first = cap(&fresh(r, &mut u, 5, 8));
        let last = cap(&fresh(r, &mut u, 5, 9));
        let t = if r.below(5) == 0 {
            format!("{first} {} {last}", cap(&fresh(r, &mut u, 4, 6)))
        } else {
            format!("{first} {last}")
        };
        let id = push(&mut u, Kind::PersonName, t);
        u.person.push(id);
    }
    for _ in 0..60 {
        let t = match r.below(3) {
            0 => format!("{}{}", fresh(r, &mut u, 5, 8), r.chars("0123456789", 2)),
            1 => format!("{}_{}", fresh(r, &mut u, 3, 5), fresh(r, &mut u, 3, 6)),
            _ => format!("{}x{}", fresh(r, &mut u, 4, 6), r.chars("0123456789", 3)),
        };
        let id = push(&mut u, Kind::Handle, t);
        u.handle.push(id);
    }
    for _ in 0..60 {
        let t = format!(
            "CVE-{}-{}",
            r.range(2018, 2025),
            r.chars("0123456789", r.range(4, 5))
        );
        let id = push(&mut u, Kind::Cve, t);
        u.cve.push(id);
    }
    for i in 0..60 {
        let t = match i % 3 {
            0 => format!(
                "{}.{}",
                r.pick(&["192.0.2", "198.51.100", "203.0.113"]),
                r.range(1, 254)
            ),
            1 => r.chars("0123456789abcdef", 32),
            _ => format!(
                "1{}",
                r.chars(
                    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz",
                    29
                )
            ),
        };
        // Duplicates would make two ids for one value.
        if u.terms.iter().any(|x| x.kind == Kind::Ioc && x.text == t) {
            continue;
        }
        let id = push(&mut u, Kind::Ioc, t);
        u.ioc.push(id);
    }
    u
}

fn text(u: &Univ, id: u32) -> &str {
    &u.terms[id as usize].text
}

const CTX: &[(&str, &str)] = &[
    ("", " announced a new release."),
    ("The ", " team said so."),
    ("per ", ""),
    ("(", ")"),
    ("\"", "\" was quoted."),
    ("by ", ", again"),
    ("", ""),
];

fn ctx(r: &Rng) -> (&'static str, &'static str) {
    *r.pick(CTX)
}

fn gen_brand_like(r: &Rng, u: &Univ, d: &mut Doc, id: u32) {
    let t = text(u, id).to_owned();
    let b = bound(t.chars().count());
    let (pre, post) = ctx(r);
    let form = r.weighted(&[
        ("exact", 28),
        ("lower", 11),
        ("upper", 6),
        ("diacritic", 8),
        ("fullwidth", 4),
        ("homoglyph", 8),
        ("typo", 14),
        ("plural", 3),
        ("as_domain", 4),
        ("glued", 5),
        ("split", 3),
        ("leet", 3),
        ("typo_over", 3),
        ("typo_swap", 3),
    ]);
    let id = Some(id);
    let (s, want, covered): (String, Option<Matcher>, bool) = match form {
        "exact" => (t, Some(Matcher::Exact), true),
        "lower" => (t.to_lowercase(), Some(Matcher::WordBoundary), true),
        "upper" => (t.to_uppercase(), Some(Matcher::WordBoundary), true),
        "diacritic" => match accent(&t.to_lowercase()).map(|a| cap(&a)) {
            Some(a) => (a, Some(Matcher::Normalized), true),
            None => (t, Some(Matcher::Exact), true),
        },
        "fullwidth" => (fullwidth(&t), Some(Matcher::Normalized), true),
        "homoglyph" => match homoglyph(&t) {
            Some(h) => (h, Some(Matcher::Normalized), true),
            None => (t, Some(Matcher::Exact), true),
        },
        "typo" => (
            typo(r, &t, r.range(1, b.max(1))),
            Some(Matcher::Fuzzy),
            b > 0,
        ),
        "plural" => (format!("{t}s"), Some(Matcher::Fuzzy), b > 0),
        "as_domain" => {
            d.add(
                r,
                "see ",
                &format!("{}.example", t.to_lowercase()),
                " for details",
                id,
                "as_domain",
                Some(Matcher::WordBoundary),
                true,
            );
            return;
        }
        "glued" => (
            format!("{t}{}", r.pick(&["Corp", "Group", "Online"])),
            None,
            false,
        ),
        "split" => {
            let k = t.len() / 2;
            (format!("{} {}", &t[..k], &t[k..]), None, false)
        }
        "leet" => (
            t.replace(['a', 'A'], "4").replace(['e', 'E'], "3"),
            None,
            false,
        ),
        "typo_over" => (typo(r, &t, b + 1), None, false),
        _ => {
            // Two letters swapped: 2 edits.
            let mut c: Vec<char> = t.chars().collect();
            let p = r.below(c.len() - 1);
            c.swap(p, p + 1);
            let s: String = c.into_iter().collect();
            if lev(&s, &t) == 2 {
                (s, if b >= 2 { Some(Matcher::Fuzzy) } else { None }, b >= 2)
            } else {
                (t, Some(Matcher::Exact), true)
            }
        }
    };
    // `typo_over` and `leet` can land back inside the bound or on the word. Their truth is
    // still "a mention", so they stay planted with `covered: false`.
    d.add(r, pre, &s, post, id, intern(form), want, covered);
}

/// The group names are `&'static`. Looks one up from a fixed list.
fn intern(s: &str) -> &'static str {
    const NAMES: &[&str] = &[
        "exact",
        "lower",
        "upper",
        "diacritic",
        "fullwidth",
        "homoglyph",
        "typo",
        "plural",
        "as_domain",
        "glued",
        "split",
        "leet",
        "typo_over",
        "typo_swap",
    ];
    NAMES.iter().find(|n| **n == s).copied().unwrap_or("other")
}

/// True if a fuzzy term of the set is within its bound of the word.
fn near_a_term(u: &Univ, w: &str) -> bool {
    let w = w.to_lowercase();
    u.terms.iter().any(|x| {
        matches!(x.kind, Kind::Brand | Kind::Product)
            && lev(&x.text.to_lowercase(), &w) <= bound(x.text.chars().count())
    })
}

/// A pseudo word that is in no term and not near a fuzzy term.
fn fresh_decoy(r: &Rng, u: &Univ, lo: usize, hi: usize) -> String {
    loop {
        let w = pseudo(r, lo, hi);
        if !u.words.contains(&w) && !near_a_term(u, &w) {
            return w;
        }
    }
}

fn gen_brand_decoy(r: &Rng, u: &Univ, d: &mut Doc, id: u32) {
    let t = text(u, id).to_owned();
    let (pre, post) = ctx(r);
    match r.weighted(&[("other_name", 60), ("prefix", 40)]) {
        "other_name" => {
            let w = loop {
                let w = cap(&pseudo(r, 6, 12));
                if !near_a_term(u, &w) && !u.words.contains(&w.to_lowercase()) {
                    break w;
                }
            };
            d.add(r, pre, &w, post, None, "other_name", None, false);
        }
        _ => {
            let k = t.chars().count().div_ceil(2);
            let w: String = t.chars().take(k.max(3)).collect();
            d.add(r, pre, &w, post, None, "partial_name", None, false);
        }
    }
}

fn gen_common_long(r: &Rng, u: &Univ, d: &mut Doc) {
    let i = r.below(COMMON_LONG.len());
    let id = u.common_long[i];
    let (w, near) = COMMON_LONG[i];
    match r.weighted(&[("planted", 30), ("lower", 30), ("cap", 15), ("near", 25)]) {
        "planted" => {
            let (pre, post) = ctx(r);
            let form = r.weighted(&[("exact", 70), ("upper", 30)]);
            if form == "exact" {
                d.add(
                    r,
                    pre,
                    w,
                    post,
                    Some(id),
                    "exact",
                    Some(Matcher::Exact),
                    true,
                );
            } else {
                d.add(
                    r,
                    pre,
                    &w.to_uppercase(),
                    post,
                    Some(id),
                    "upper",
                    Some(Matcher::WordBoundary),
                    true,
                );
            }
        }
        "lower" => d.add(
            r,
            "the ",
            &w.to_lowercase(),
            " was quiet that day",
            None,
            "common_word_lower",
            None,
            false,
        ),
        "cap" => d.add(
            r,
            "",
            w,
            " tools are sold here",
            None,
            "common_word_cap",
            None,
            false,
        ),
        _ => d.add(
            r,
            "a ",
            r.pick(near),
            " nearby",
            None,
            "near_real_word",
            None,
            false,
        ),
    }
}

fn gen_common_short(r: &Rng, u: &Univ, d: &mut Doc) {
    let i = r.below(COMMON_SHORT.len());
    let id = u.common_short[i];
    let w = COMMON_SHORT[i];
    match r.weighted(&[
        ("planted", 35),
        ("upper", 5),
        ("lower", 30),
        ("cap", 20),
        ("glued", 10),
    ]) {
        "planted" => {
            let (pre, post) = ctx(r);
            d.add(
                r,
                pre,
                w,
                post,
                Some(id),
                "exact",
                Some(Matcher::Exact),
                true,
            )
        }
        "upper" => d.add(
            r,
            "by ",
            &w.to_uppercase(),
            " Inc",
            Some(id),
            "upper",
            Some(Matcher::WordBoundary),
            true,
        ),
        "lower" => d.add(
            r,
            "the ",
            &w.to_lowercase(),
            " is old",
            None,
            "common_word_lower",
            None,
            false,
        ),
        "cap" => d.add(
            r,
            "",
            w,
            " tools are sold here",
            None,
            "common_word_cap",
            None,
            false,
        ),
        _ => d.add(
            r,
            "two ",
            &format!("{w}s"),
            " here",
            None,
            "glued_plural",
            None,
            false,
        ),
    }
}

fn gen_org(r: &Rng, u: &Univ, d: &mut Doc, id: u32) {
    let t = text(u, id).to_owned();
    let first = t.split(' ').next().unwrap().to_owned();
    let suffix = t.split(' ').nth(1).unwrap().to_owned();
    let (pre, post) = ctx(r);
    let id = Some(id);
    match r.weighted(&[
        ("exact", 35),
        ("lower", 10),
        ("diacritic", 8),
        ("spacefold", 12),
        ("first_word", 6),
        ("typo_first", 4),
        ("other_org", 12),
        ("split_words", 8),
    ]) {
        "exact" => d.add(r, pre, &t, post, id, "exact", Some(Matcher::Exact), true),
        "lower" => d.add(
            r,
            pre,
            &t.to_lowercase(),
            post,
            id,
            "lower",
            Some(Matcher::WordBoundary),
            true,
        ),
        "diacritic" => match accent(&t.to_lowercase()).map(|a| cap(&a)) {
            Some(a) => d.add(
                r,
                pre,
                &a,
                post,
                id,
                "diacritic",
                Some(Matcher::Normalized),
                true,
            ),
            None => d.add(r, pre, &t, post, id, "exact", Some(Matcher::Exact), true),
        },
        "spacefold" => {
            let gap = r.pick(&["  ", "\n", "\u{A0}", "   "]);
            d.add(
                r,
                pre,
                &format!("{first}{gap}{suffix}"),
                post,
                id,
                "spacefold",
                Some(Matcher::Normalized),
                true,
            )
        }
        "first_word" => d.add(r, pre, &first, post, id, "first_word", None, false),
        "typo_first" => {
            let w = typo(r, &first, 1);
            d.add(
                r,
                pre,
                &format!("{w} {suffix}"),
                post,
                id,
                "typo_first",
                None,
                false,
            )
        }
        "other_org" => {
            let w = cap(&fresh_decoy(r, u, 7, 10));
            d.add(
                r,
                pre,
                &format!("{w} {suffix}"),
                post,
                None,
                "other_org",
                None,
                false,
            )
        }
        _ => d.add(
            r,
            pre,
            &format!("{first} and {suffix}"),
            post,
            None,
            "split_words",
            None,
            false,
        ),
    }
}

fn gen_domain(r: &Rng, u: &Univ, d: &mut Doc, id: u32) {
    let t = text(u, id).to_owned();
    let some = Some(id);
    let sub = r.pick(&["mail", "www", "a.b", "vpn"]);
    match r.weighted(&[
        ("bare", 18),
        ("sub", 16),
        ("email", 10),
        ("url", 18),
        ("upper", 6),
        ("fullwidth", 4),
        ("punct", 5),
        ("port", 4),
        ("glued_left", 9),
        ("dash_left", 5),
        ("evil_right", 9),
        ("at_right", 4),
        ("plural_tld", 4),
        ("homoglyph", 5),
        ("other_tld", 4),
        ("label_typo", 4),
        ("foreign_query", 4),
        ("foreign_encoded", 4),
    ]) {
        "foreign_query" => d.add(
            r,
            "open ",
            &format!("https://{}.example/r?u={t}", fresh_decoy(r, u, 5, 8)),
            " now",
            None,
            "domain_in_foreign_query",
            None,
            false,
        ),
        "foreign_encoded" => d.add(
            r,
            "open ",
            &format!(
                "https://{}.example/r?u=https%3A%2F%2F{t}%2F",
                fresh_decoy(r, u, 5, 8)
            ),
            " now",
            None,
            "domain_in_foreign_query",
            None,
            false,
        ),
        "bare" => d.add(
            r,
            "visit ",
            &t,
            " today",
            some,
            "bare",
            Some(Matcher::Exact),
            true,
        ),
        "sub" => d.add(
            r,
            "see ",
            &format!("{sub}.{t}"),
            " now",
            some,
            "subdomain",
            Some(Matcher::Exact),
            true,
        ),
        "email" => d.add(
            r,
            "write ",
            &format!("{}@{t}", r.pick(LOCALS)),
            " please",
            some,
            "email",
            Some(Matcher::Exact),
            true,
        ),
        "url" => d.add(
            r,
            "open https://",
            &t,
            "/path?x=1 now",
            some,
            "url",
            Some(Matcher::Exact),
            true,
        ),
        "upper" => d.add(
            r,
            "see ",
            &t.to_uppercase(),
            " now",
            some,
            "upper",
            Some(Matcher::WordBoundary),
            true,
        ),
        "fullwidth" => d.add(
            r,
            "see ",
            &fullwidth(&t),
            " now",
            some,
            "fullwidth",
            Some(Matcher::Normalized),
            true,
        ),
        "punct" => d.add(
            r,
            "go to ",
            &t,
            ".",
            some,
            "punct",
            Some(Matcher::Exact),
            true,
        ),
        "port" => d.add(
            r,
            "http://",
            &t,
            ":8080/",
            some,
            "port",
            Some(Matcher::Exact),
            true,
        ),
        "glued_left" => d.add(r, "see not", &t, " now", None, "glued_left", None, false),
        "dash_left" => d.add(r, "see my-", &t, " now", None, "dash_left", None, false),
        "evil_right" => d.add(
            r,
            "see ",
            &format!("{t}.evil.test"),
            " now",
            None,
            "evil_right",
            None,
            false,
        ),
        "at_right" => d.add(
            r,
            "see ",
            &format!("{t}@evil.test"),
            " now",
            None,
            "at_right",
            None,
            false,
        ),
        "plural_tld" => d.add(
            r,
            "see ",
            &format!("{t}s"),
            " now",
            None,
            "tld_longer",
            None,
            false,
        ),
        "homoglyph" => match homoglyph(&t) {
            Some(h) => d.add(r, "see ", &h, " now", None, "domain_homoglyph", None, false),
            None => d.add(
                r,
                "see ",
                &t,
                " now",
                some,
                "bare",
                Some(Matcher::Exact),
                true,
            ),
        },
        "other_tld" => {
            let mut s = t.clone();
            s.pop();
            s.push('q');
            d.add(r, "see ", &s, " now", None, "other_tld", None, false)
        }
        _ => {
            let (a, b) = t.split_at(3);
            d.add(
                r,
                "see ",
                &format!("{a}z{b}"),
                " now",
                None,
                "label_typo",
                None,
                false,
            )
        }
    }
}

fn gen_email_domain(r: &Rng, u: &Univ, d: &mut Doc, id: u32) {
    let t = text(u, id).to_owned();
    let some = Some(id);
    let local = r.pick(LOCALS);
    match r.weighted(&[
        ("addr", 38),
        ("sub_addr", 24),
        ("angle", 10),
        ("bare", 14),
        ("url", 10),
        ("www", 5),
        ("not_left", 8),
        ("evil_right", 8),
        ("local_part", 4),
    ]) {
        "addr" => d.add(
            r,
            "mail ",
            &format!("{local}@{t}"),
            " please",
            some,
            "addr",
            Some(Matcher::Exact),
            true,
        ),
        "sub_addr" => d.add(
            r,
            "mail ",
            &format!("{local}@mail.{t}"),
            " please",
            some,
            "sub_addr",
            Some(Matcher::Exact),
            true,
        ),
        "angle" => d.add(
            r,
            "from <",
            &format!("{local}@{t}"),
            ">",
            some,
            "angle",
            Some(Matcher::Exact),
            true,
        ),
        "bare" => d.add(r, "visit ", &t, " today", None, "bare_domain", None, false),
        "url" => d.add(
            r,
            "open https://",
            &t,
            "/x now",
            None,
            "url_domain",
            None,
            false,
        ),
        "www" => d.add(r, "see www.", &t, " now", None, "www_domain", None, false),
        "not_left" => d.add(
            r,
            "mail ",
            &format!("{local}@not{t}"),
            " please",
            None,
            "glued_left",
            None,
            false,
        ),
        "evil_right" => d.add(
            r,
            "mail ",
            &format!("{local}@{t}.evil.test"),
            " please",
            None,
            "evil_right",
            None,
            false,
        ),
        _ => d.add(
            r,
            "mail ",
            &format!("{t}@evil.test"),
            " please",
            None,
            "domain_as_local_part",
            None,
            false,
        ),
    }
}

fn gen_honey(r: &Rng, u: &Univ, d: &mut Doc, id: u32) {
    let t = text(u, id).to_owned();
    let some = Some(id);
    match r.weighted(&[
        ("sentence", 25),
        ("json", 20),
        ("param", 15),
        ("glued", 12),
        ("lower", 6),
        ("upper", 6),
        ("truncated", 8),
        ("changed", 8),
        ("spaced", 4),
    ]) {
        "sentence" => d.add(
            r,
            "found ",
            &t,
            " in the dump",
            some,
            "sentence",
            Some(Matcher::Exact),
            true,
        ),
        "json" => d.add(
            r,
            "{\"k\":\"",
            &t,
            "\"}",
            some,
            "json",
            Some(Matcher::Exact),
            true,
        ),
        "param" => d.add(
            r,
            "https://x.test/?t=",
            &t,
            "&a=1",
            some,
            "param",
            Some(Matcher::Exact),
            true,
        ),
        "glued" => d.add(
            r,
            "id",
            &t,
            "end",
            some,
            "glued",
            Some(Matcher::Exact),
            true,
        ),
        "lower" => {
            let l = t.to_lowercase();
            if l == t {
                d.add(
                    r,
                    "found ",
                    &t,
                    " in the dump",
                    some,
                    "sentence",
                    Some(Matcher::Exact),
                    true,
                )
            } else {
                d.add(
                    r,
                    "found ",
                    &l,
                    " in the dump",
                    None,
                    "case_changed",
                    None,
                    false,
                )
            }
        }
        "upper" => {
            let l = t.to_uppercase();
            if l == t {
                d.add(
                    r,
                    "found ",
                    &t,
                    " in the dump",
                    some,
                    "sentence",
                    Some(Matcher::Exact),
                    true,
                )
            } else {
                d.add(
                    r,
                    "found ",
                    &l,
                    " in the dump",
                    None,
                    "case_changed",
                    None,
                    false,
                )
            }
        }
        "truncated" => d.add(
            r,
            "found ",
            &t[..t.len() - 1],
            " in the dump",
            None,
            "truncated",
            None,
            false,
        ),
        "changed" => {
            let mut s = t.clone();
            let last = s.pop().unwrap();
            s.push(if last == 'q' { 'z' } else { 'q' });
            d.add(
                r,
                "found ",
                &s,
                " in the dump",
                None,
                "one_char_changed",
                None,
                false,
            )
        }
        _ => {
            let k = t.len() / 2;
            d.add(
                r,
                "found ",
                &format!("{} {}", &t[..k], &t[k..]),
                " in the dump",
                None,
                "spaced",
                None,
                false,
            )
        }
    }
}

fn gen_person(r: &Rng, u: &Univ, d: &mut Doc, id: u32) {
    let t = text(u, id).to_owned();
    let parts: Vec<&str> = t.split(' ').collect();
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    let has_mid = parts.len() == 3;
    let some = Some(id);
    let (pre, post) = ctx(r);
    let other_first = cap(&fresh_decoy(r, u, 5, 8));
    match r.weighted(&[
        ("exact", 28),
        ("lower", 8),
        ("swapped", 6),
        ("comma", 14),
        ("comma_nospace", 4),
        ("initials", 8),
        ("double_space", 5),
        ("diacritic", 5),
        ("no_middle", 6),
        ("nickname", 4),
        ("middle_inserted", 5),
        ("first_only", 12),
        ("last_only", 12),
        ("other_first", 8),
        ("other_last", 8),
        ("glued_last", 4),
        ("separated", 5),
        ("hyphen_after", 5),
        ("hyphen_before", 4),
        ("longer_after", 5),
        ("longer_before", 5),
        ("longer_sentence_start", 4),
    ]) {
        "hyphen_after" => d.add(
            r,
            pre,
            &format!("{first} {last}-{}", cap(&fresh_decoy(r, u, 6, 9))),
            post,
            None,
            "hyphenated_surname",
            None,
            false,
        ),
        "hyphen_before" => d.add(
            r,
            pre,
            &format!("{}-{first} {last}", cap(&fresh_decoy(r, u, 5, 8))),
            post,
            None,
            "hyphenated_first_name",
            None,
            false,
        ),
        "longer_after" => d.add(
            r,
            pre,
            &format!("{first} {last} {}", cap(&fresh_decoy(r, u, 6, 9))),
            post,
            None,
            "longer_name_after",
            None,
            false,
        ),
        "longer_before" => d.add(
            r,
            "we met ",
            &format!("{} {first} {last}", cap(&fresh_decoy(r, u, 5, 8))),
            " today",
            None,
            "longer_name_before",
            None,
            false,
        ),
        "longer_sentence_start" => d.add(
            r,
            ". ",
            &format!("{} {first} {last}", cap(&fresh_decoy(r, u, 5, 8))),
            " left",
            None,
            "longer_name_sentence_start",
            None,
            false,
        ),
        "exact" => d.add(r, pre, &t, post, some, "exact", Some(Matcher::Exact), true),
        "lower" => d.add(
            r,
            pre,
            &t.to_lowercase(),
            post,
            some,
            "lower",
            Some(Matcher::WordBoundary),
            true,
        ),
        "swapped" => d.add(
            r,
            pre,
            &format!("{last} {first}"),
            post,
            some,
            "swapped",
            Some(Matcher::Normalized),
            true,
        ),
        "comma" => d.add(
            r,
            pre,
            &format!("{last}, {first}"),
            post,
            some,
            "comma",
            Some(Matcher::Normalized),
            true,
        ),
        "comma_nospace" => d.add(
            r,
            pre,
            &format!("{last},{first}"),
            post,
            some,
            "comma_nospace",
            Some(Matcher::Normalized),
            true,
        ),
        "initials" => {
            let i = first.chars().next().unwrap();
            let s = r
                .pick(&[
                    format!("{i}. {last}"),
                    format!("{last}, {i}."),
                    format!("{i} {last}"),
                ])
                .clone();
            d.add(
                r,
                pre,
                &s,
                post,
                some,
                "initials",
                Some(Matcher::Normalized),
                true,
            )
        }
        "double_space" => d.add(
            r,
            pre,
            &t.replacen(' ', "  ", 1),
            post,
            some,
            "double_space",
            Some(Matcher::Normalized),
            true,
        ),
        "diacritic" => match accent(&t.to_lowercase()).map(|a| cap(&a)) {
            Some(a) if !has_mid => d.add(
                r,
                pre,
                &a,
                post,
                some,
                "diacritic",
                Some(Matcher::Normalized),
                true,
            ),
            _ => d.add(r, pre, &t, post, some, "exact", Some(Matcher::Exact), true),
        },
        "no_middle" => {
            if has_mid {
                d.add(
                    r,
                    pre,
                    &format!("{first} {last}"),
                    post,
                    some,
                    "no_middle",
                    Some(Matcher::Normalized),
                    true,
                )
            } else {
                d.add(r, pre, &t, post, some, "exact", Some(Matcher::Exact), true)
            }
        }
        "nickname" => d.add(
            r,
            pre,
            &format!("{} {last}", &first[..3]),
            post,
            some,
            "nickname",
            None,
            false,
        ),
        "middle_inserted" => {
            if has_mid {
                d.add(r, pre, &t, post, some, "exact", Some(Matcher::Exact), true)
            } else {
                d.add(
                    r,
                    pre,
                    &format!("{first} Q. {last}"),
                    post,
                    some,
                    "middle_inserted",
                    None,
                    false,
                )
            }
        }
        "first_only" => d.add(r, pre, first, post, None, "first_only", None, false),
        "last_only" => d.add(r, pre, last, post, None, "last_only", None, false),
        "other_first" => d.add(
            r,
            pre,
            &format!("{other_first} {last}"),
            post,
            None,
            "other_first",
            None,
            false,
        ),
        "other_last" => d.add(
            r,
            pre,
            &format!("{first} {}", cap(&fresh_decoy(r, u, 6, 9))),
            post,
            None,
            "other_last",
            None,
            false,
        ),
        "glued_last" => d.add(
            r,
            pre,
            &format!("{first} {last}s"),
            post,
            None,
            "glued_last",
            None,
            false,
        ),
        _ => d.add(
            r,
            pre,
            &format!("{last} and {first}"),
            post,
            None,
            "separated",
            None,
            false,
        ),
    }
}

fn gen_handle(r: &Rng, u: &Univ, d: &mut Doc, id: u32) {
    let t = text(u, id).to_owned();
    let some = Some(id);
    match r.weighted(&[
        ("at", 22),
        ("by", 22),
        ("user", 14),
        ("paren", 8),
        ("trailing", 5),
        ("case_change", 6),
        ("glued_suffix", 8),
        ("glued_prefix", 6),
        ("dash", 4),
        ("domain", 4),
        ("longer", 6),
        ("in_email", 6),
        ("in_url_path", 5),
    ]) {
        "in_email" => d.add(
            r,
            "mail ",
            &format!("{t}@{}.example", fresh_decoy(r, u, 5, 8)),
            " now",
            None,
            "handle_in_email_local",
            None,
            false,
        ),
        "in_url_path" => d.add(
            r,
            "see ",
            &format!("https://{}.example/u/{t}", fresh_decoy(r, u, 5, 8)),
            " now",
            None,
            "handle_in_url_path",
            None,
            false,
        ),
        "at" => d.add(
            r,
            "ping ",
            &format!("@{t}"),
            " now",
            some,
            "at",
            Some(Matcher::Exact),
            true,
        ),
        "by" => d.add(
            r,
            "posted by ",
            &t,
            ": hello",
            some,
            "by",
            Some(Matcher::Exact),
            true,
        ),
        "user" => d.add(
            r,
            "user ",
            &t,
            " replied",
            some,
            "user",
            Some(Matcher::Exact),
            true,
        ),
        "paren" => d.add(r, "(", &t, ")", some, "paren", Some(Matcher::Exact), true),
        "trailing" => d.add(
            r,
            "thanks ",
            &t,
            ".",
            some,
            "trailing",
            Some(Matcher::Exact),
            true,
        ),
        "case_change" => d.add(
            r,
            "user ",
            &cap(&t),
            " replied",
            some,
            "case_change",
            None,
            false,
        ),
        "glued_suffix" => d.add(
            r,
            "user ",
            &format!("{t}_2"),
            " replied",
            None,
            "glued_suffix",
            None,
            false,
        ),
        "glued_prefix" => d.add(
            r,
            "user ",
            &format!("x{t}"),
            " replied",
            None,
            "glued_prefix",
            None,
            false,
        ),
        "dash" => d.add(
            r,
            "user ",
            &format!("{t}-2"),
            " replied",
            None,
            "dash",
            None,
            false,
        ),
        "domain" => d.add(
            r,
            "see ",
            &format!("{t}.net"),
            " now",
            None,
            "handle_domain",
            None,
            false,
        ),
        _ => d.add(
            r,
            "user ",
            &format!("{t}99"),
            " replied",
            None,
            "longer_handle",
            None,
            false,
        ),
    }
}

fn gen_cve(r: &Rng, u: &Univ, d: &mut Doc, id: u32) {
    let t = text(u, id).to_owned();
    let some = Some(id);
    match r.weighted(&[
        ("exact", 38),
        ("lower", 10),
        ("dash", 6),
        ("url", 8),
        ("longer", 10),
        ("shorter", 10),
        ("other_year", 6),
        ("glued", 4),
        ("tail", 4),
    ]) {
        "exact" => d.add(
            r,
            "fixes ",
            &t,
            " in 2.4",
            some,
            "exact",
            Some(Matcher::Exact),
            true,
        ),
        "lower" => d.add(
            r,
            "fixes ",
            &t.to_lowercase(),
            " in 2.4",
            some,
            "lower",
            Some(Matcher::WordBoundary),
            true,
        ),
        "dash" => d.add(
            r,
            "fixes ",
            &t.replace('-', "\u{2011}"),
            " in 2.4",
            some,
            "nonascii_dash",
            Some(Matcher::Normalized),
            true,
        ),
        "url" => d.add(
            r,
            "see https://x.test/",
            &t,
            "/info",
            some,
            "url",
            Some(Matcher::Exact),
            true,
        ),
        "longer" => d.add(
            r,
            "fixes ",
            &format!("{t}7"),
            " in 2.4",
            None,
            "longer_number",
            None,
            false,
        ),
        "shorter" => d.add(
            r,
            "fixes ",
            &t[..t.len() - 1],
            " in 2.4",
            None,
            "shorter_number",
            None,
            false,
        ),
        "other_year" => d.add(
            r,
            "fixes ",
            &t.replace("-20", "-19"),
            " in 2.4",
            None,
            "other_year",
            None,
            false,
        ),
        "glued" => d.add(r, "fixes x", &t, " in 2.4", None, "glued", None, false),
        _ => d.add(
            r,
            "fixes ",
            &format!("{t}_1"),
            " in 2.4",
            None,
            "glued_tail",
            None,
            false,
        ),
    }
}

fn gen_ioc(r: &Rng, u: &Univ, d: &mut Doc, id: u32) {
    let t = text(u, id).to_owned();
    let is_ip = t.contains('.');
    let is_hash = t.len() == 32 && !is_ip;
    let some = Some(id);
    match r.weighted(&[
        ("exact", 40),
        ("upper", 10),
        ("port", 8),
        ("longer", 8),
        ("extra_part", 6),
        ("prefix", 5),
        ("truncated", 8),
        ("extended", 6),
        ("case_changed", 3),
    ]) {
        "exact" => d.add(
            r,
            "seen ",
            &t,
            " in logs",
            some,
            "exact",
            Some(Matcher::Exact),
            true,
        ),
        "upper" if is_hash => d.add(
            r,
            "md5 ",
            &t.to_uppercase(),
            " in logs",
            some,
            "upper",
            Some(Matcher::WordBoundary),
            true,
        ),
        "port" if is_ip => d.add(
            r,
            "seen ",
            &format!("{t}:443"),
            " in logs",
            some,
            "port",
            Some(Matcher::Exact),
            true,
        ),
        "longer" if is_ip => d.add(
            r,
            "seen ",
            &format!("{t}0"),
            " in logs",
            None,
            "longer_number",
            None,
            false,
        ),
        "extra_part" if is_ip => d.add(
            r,
            "seen ",
            &format!("{t}.9"),
            " in logs",
            None,
            "extra_part",
            None,
            false,
        ),
        "prefix" if is_ip => d.add(
            r,
            "seen ",
            &format!("1{t}"),
            " in logs",
            None,
            "glued_prefix",
            None,
            false,
        ),
        "truncated" if !is_ip => d.add(
            r,
            "seen ",
            &t[..t.len() - 1],
            " in logs",
            None,
            "truncated",
            None,
            false,
        ),
        "extended" if !is_ip => d.add(
            r,
            "seen ",
            &format!("{t}1"),
            " in logs",
            None,
            "extended",
            None,
            false,
        ),
        "case_changed" if !is_ip && !is_hash => d.add(
            r,
            "seen ",
            &t.to_lowercase(),
            " in logs",
            None,
            "wallet_case_changed",
            None,
            false,
        ),
        _ => d.add(
            r,
            "seen ",
            &t,
            " in logs",
            some,
            "exact",
            Some(Matcher::Exact),
            true,
        ),
    }
}

fn gen_doc(r: &Rng, u: &Univ) -> Doc {
    let mut d = Doc {
        text: String::new(),
        items: Vec::new(),
    };
    d.sentence(r);
    for _ in 0..r.range(3, 8) {
        match r.weighted(&[
            ("brand", 14),
            ("product", 5),
            ("org", 8),
            ("common_long", 8),
            ("common_short", 7),
            ("domain", 12),
            ("email_domain", 6),
            ("honey", 7),
            ("person", 12),
            ("handle", 7),
            ("cve", 7),
            ("ioc", 7),
            ("filler", 8),
        ]) {
            "brand" => {
                let id = *r.pick(&u.pseudo_brand);
                if r.below(4) == 0 {
                    gen_brand_decoy(r, u, &mut d, id)
                } else {
                    gen_brand_like(r, u, &mut d, id)
                }
            }
            "product" => {
                let id = *r.pick(&u.product);
                if r.below(4) == 0 {
                    gen_brand_decoy(r, u, &mut d, id)
                } else {
                    gen_brand_like(r, u, &mut d, id)
                }
            }
            "org" => gen_org(r, u, &mut d, *r.pick(&u.org)),
            "common_long" => gen_common_long(r, u, &mut d),
            "common_short" => gen_common_short(r, u, &mut d),
            "domain" => gen_domain(r, u, &mut d, *r.pick(&u.domain)),
            "email_domain" => gen_email_domain(r, u, &mut d, *r.pick(&u.email_domain)),
            "honey" => gen_honey(r, u, &mut d, *r.pick(&u.honey)),
            "person" => gen_person(r, u, &mut d, *r.pick(&u.person)),
            "handle" => gen_handle(r, u, &mut d, *r.pick(&u.handle)),
            "cve" => gen_cve(r, u, &mut d, *r.pick(&u.cve)),
            "ioc" => gen_ioc(r, u, &mut d, *r.pick(&u.ioc)),
            _ => d.sentence(r),
        }
        if r.below(3) == 0 {
            d.sentence(r);
        }
    }
    d
}

// ---------------------------------------------------------------- evaluation

#[derive(Default, Clone, Copy)]
struct Prec {
    matches: usize,
    tp: usize,
    med: usize,
    med_tp: usize,
    high: usize,
    high_tp: usize,
}

impl Prec {
    fn add(&mut self, conf: Confidence, tp: bool) {
        self.matches += 1;
        self.tp += usize::from(tp);
        if conf >= Confidence::Medium {
            self.med += 1;
            self.med_tp += usize::from(tp);
        }
        if conf == Confidence::High {
            self.high += 1;
            self.high_tp += usize::from(tp);
        }
    }
}

#[derive(Default, Clone, Copy)]
struct Recall {
    planted: usize,
    found: usize,
    /// Found with the matcher the form is meant for.
    label_ok: usize,
    covered: usize,
    covered_found: usize,
}

#[derive(Default)]
struct Tally {
    by_matcher: [Prec; 4],
    by_kind: BTreeMap<&'static str, Prec>,
    recall_by_matcher: [Recall; 4],
    recall_by_kind: BTreeMap<&'static str, Recall>,
    /// Per group: items, matched at any level, at medium or high, at high.
    decoys: BTreeMap<&'static str, [usize; 4]>,
    /// A match outside any planted or decoy span.
    stray: usize,
    docs: usize,
}

fn midx(m: Matcher) -> usize {
    Matcher::ALL.iter().position(|&x| x == m).unwrap()
}

fn overlaps(m: &Match, i: &Item) -> bool {
    m.span.start < i.end && i.start < m.span.end
}

fn evaluate(set: &TermSet, u: &Univ, docs: usize, seed: u64) -> Tally {
    let r = Rng::new(seed);
    let mut t = Tally::default();
    for _ in 0..docs {
        let d = gen_doc(&r, u);
        let found = set.scan(&d.text).unwrap();
        assert!(!found.truncated);
        t.docs += 1;
        for m in &found.matches {
            let tp = d
                .items
                .iter()
                .any(|i| i.term == Some(m.term.0) && overlaps(m, i));
            t.by_matcher[midx(m.matcher)].add(m.confidence, tp);
            t.by_kind
                .entry(m.kind.code())
                .or_default()
                .add(m.confidence, tp);
            if !tp {
                match d.items.iter().find(|i| i.term.is_none() && overlaps(m, i)) {
                    Some(i) => {
                        if std::env::var("MATCHER_DEBUG").is_ok() {
                            eprintln!(
                                "DECOY {} {:?} {:?} {:?} in {:?}",
                                i.group,
                                m.matcher,
                                m.confidence,
                                &d.text[m.span.clone()],
                                &d.text[m.excerpt.clone()]
                            );
                        }
                        let c = t.decoys.entry(i.group).or_default();
                        c[1] += 1;
                        c[2] += usize::from(m.confidence >= Confidence::Medium);
                        c[3] += usize::from(m.confidence == Confidence::High);
                    }
                    None => {
                        t.stray += 1;
                        if std::env::var("MATCHER_DEBUG").is_ok() {
                            eprintln!(
                                "STRAY {:?} term {:?} matched {:?} in {:?}",
                                m,
                                u.terms[m.term.0 as usize].text,
                                &d.text[m.span.clone()],
                                &d.text[m.excerpt.clone()]
                            );
                        }
                    }
                }
            }
        }
        for i in &d.items {
            let kind = match i.term {
                Some(id) => u.terms[id as usize].kind.code(),
                None => {
                    t.decoys.entry(i.group).or_default()[0] += 1;
                    continue;
                }
            };
            let hit: Option<&Match> = found
                .matches
                .iter()
                .find(|m| Some(m.term.0) == i.term && overlaps(m, i));
            let update = |c: &mut Recall| {
                c.planted += 1;
                c.found += usize::from(hit.is_some());
                c.label_ok += usize::from(hit.is_some_and(|m| Some(m.matcher) == i.want));
                if i.covered {
                    c.covered += 1;
                    c.covered_found += usize::from(hit.is_some());
                }
            };
            update(t.recall_by_kind.entry(kind).or_default());
            if let Some(w) = i.want {
                update(&mut t.recall_by_matcher[midx(w)]);
            }
            if std::env::var("MATCHER_DEBUG").is_ok() && i.covered && hit.is_none() {
                eprintln!("MISS {} {}: {:?}", kind, i.group, &d.text[i.start..i.end]);
            }
        }
    }
    t
}

// ---------------------------------------------------------------- report

fn pct(n: usize, d: usize) -> f64 {
    if d == 0 {
        100.0
    } else {
        100.0 * n as f64 / d as f64
    }
}

fn print_tables(t: &Tally) {
    eprintln!("\nmatcher corpus: {} documents", t.docs);
    eprintln!("\nper matcher");
    eprintln!(
        "| matcher | matches | precision % | matches, medium or high | precision % | planted for it | found % | found by it % |"
    );
    eprintln!("|---|---|---|---|---|---|---|---|");
    for m in Matcher::ALL {
        let p = t.by_matcher[midx(m)];
        let r = t.recall_by_matcher[midx(m)];
        eprintln!(
            "| {} | {} | {:.1} | {} | {:.1} | {} | {:.1} | {:.1} |",
            m.code(),
            p.matches,
            pct(p.tp, p.matches),
            p.med,
            pct(p.med_tp, p.med),
            r.planted,
            pct(r.found, r.planted),
            pct(r.label_ok, r.planted)
        );
    }
    eprintln!("\nper kind");
    eprintln!(
        "| kind | planted | recall % | in covered forms | recall % covered | matches | precision % | precision % medium+ | precision % high |"
    );
    eprintln!("|---|---|---|---|---|---|---|---|---|");
    for k in Kind::ALL {
        let p = t.by_kind.get(k.code()).copied().unwrap_or_default();
        let r = t.recall_by_kind.get(k.code()).copied().unwrap_or_default();
        eprintln!(
            "| {} | {} | {:.1} | {} | {:.1} | {} | {:.1} | {:.1} | {:.1} |",
            k.code(),
            r.planted,
            pct(r.found, r.planted),
            r.covered,
            pct(r.covered_found, r.covered),
            p.matches,
            pct(p.tp, p.matches),
            pct(p.med_tp, p.med),
            pct(p.high_tp, p.high)
        );
    }
    eprintln!("\ndecoys: text that names something else");
    eprintln!("| group | items | matched | % | at medium or high | % | at high | % |");
    eprintln!("|---|---|---|---|---|---|---|---|");
    for (g, [n, f, m, h]) in &t.decoys {
        eprintln!(
            "| {g} | {n} | {f} | {:.1} | {m} | {:.1} | {h} | {:.1} |",
            pct(*f, *n),
            pct(*m, *n),
            pct(*h, *n)
        );
    }
    eprintln!(
        "\nmatches outside every planted and decoy span: {}",
        t.stray
    );
}

const DOCS: usize = 3000;
const SEED: u64 = 0x0A10_5EED_2026_1209;

fn corpus() -> (TermSet, Univ) {
    let u = build_universe(&Rng::new(SEED ^ 0x7E57));
    let set = TermSet::compile(&u.terms).unwrap();
    (set, u)
}

/// Lower bounds from the measured values with a margin. A regression fails the test.
/// (matcher, min precision %, min precision % at medium or high, min found-by-it %)
const MATCHER_LIMITS: &[(Matcher, f64, f64, f64)] = &[
    (Matcher::Exact, 88.0, 89.0, 99.0),
    // Lower case uses of a brand that is also a common word cost precision here.
    (Matcher::WordBoundary, 55.0, 58.0, 99.0),
    // A longer name at the start of a sentence cannot be told from a name with a middle name
    // left out.
    (Matcher::Normalized, 96.0, 97.0, 99.0),
    // A real word one edit from a brand cannot be told from a typo of it.
    (Matcher::Fuzzy, 50.0, 0.0, 99.0),
];

/// (kind, min precision %, min recall % on covered forms, min recall % on all forms)
const KIND_LIMITS: &[(Kind, f64, f64, f64)] = &[
    (Kind::Organization, 98.0, 99.0, 80.0),
    (Kind::Brand, 55.0, 99.0, 85.0),
    (Kind::Product, 97.0, 99.0, 80.0),
    // A domain in the query string of another host's link stays at medium.
    (Kind::Domain, 89.0, 99.0, 99.0),
    (Kind::EmailDomain, 99.0, 99.0, 99.0),
    (Kind::Honeytoken, 99.0, 99.0, 99.0),
    (Kind::PersonName, 83.0, 99.0, 88.0),
    // A handle in a profile URL stays at medium.
    (Kind::Handle, 92.0, 99.0, 87.0),
    (Kind::Cve, 99.0, 99.0, 99.0),
    (Kind::Ioc, 97.0, 99.0, 99.0),
];

/// Decoy groups that are false matches by design: the module cannot tell them from a mention.
/// (group, max % matched at any level, at medium or high, at high). Other groups: 1, 1, 1.
const BY_DESIGN: &[(&str, f64, f64, f64)] = &[
    // The brand is a common word, written as the common word.
    ("common_word_cap", 100.0, 100.0, 100.0),
    ("common_word_lower", 100.0, 100.0, 100.0),
    // A different real word one edit from a brand. Fuzzy is never above low.
    ("near_real_word", 90.0, 0.0, 0.0),
    // A wallet in other case is a different value, but looks like a mention.
    ("wallet_case_changed", 100.0, 100.0, 0.0),
    // A handle in a profile URL and a domain in another host's link are mentions that carry
    // little weight. They stay at medium.
    ("handle_in_url_path", 100.0, 100.0, 0.0),
    ("domain_in_foreign_query", 100.0, 100.0, 0.0),
    // A longer name that holds the term is low, except at the start of a sentence, where a
    // capital does not show that a word belongs to a name.
    ("longer_name_after", 100.0, 0.0, 0.0),
    ("longer_name_before", 100.0, 0.0, 0.0),
    ("longer_name_sentence_start", 100.0, 100.0, 100.0),
];

#[test]
fn labeled_corpus_precision_and_recall() {
    let (set, u) = corpus();
    let t = evaluate(&set, &u, DOCS, SEED);
    print_tables(&t);
    for k in Kind::ALL {
        let r = t.recall_by_kind.get(k.code()).copied().unwrap_or_default();
        assert!(r.planted >= 150, "{} planted {}", k.code(), r.planted);
    }
    for m in Matcher::ALL {
        assert!(t.recall_by_matcher[midx(m)].planted >= 150, "{}", m.code());
    }
    for &(m, min_p, min_pm, min_label) in MATCHER_LIMITS {
        let p = t.by_matcher[midx(m)];
        let r = t.recall_by_matcher[midx(m)];
        assert!(
            pct(p.tp, p.matches) >= min_p,
            "{} precision {:.1}",
            m.code(),
            pct(p.tp, p.matches)
        );
        assert!(
            pct(p.med_tp, p.med) >= min_pm,
            "{} precision at medium {:.1}",
            m.code(),
            pct(p.med_tp, p.med)
        );
        assert!(
            pct(r.label_ok, r.planted) >= min_label,
            "{} found by it {:.1}",
            m.code(),
            pct(r.label_ok, r.planted)
        );
    }
    // Fuzzy is never above low.
    assert_eq!(t.by_matcher[midx(Matcher::Fuzzy)].med, 0);
    for &(k, min_p, min_cov, min_all) in KIND_LIMITS {
        let p = t.by_kind.get(k.code()).copied().unwrap_or_default();
        let r = t.recall_by_kind.get(k.code()).copied().unwrap_or_default();
        assert!(
            pct(p.tp, p.matches) >= min_p,
            "{} precision {:.1}",
            k.code(),
            pct(p.tp, p.matches)
        );
        assert!(
            pct(r.covered_found, r.covered) >= min_cov,
            "{} covered recall {:.1}",
            k.code(),
            pct(r.covered_found, r.covered)
        );
        assert!(
            pct(r.found, r.planted) >= min_all,
            "{} recall {:.1}",
            k.code(),
            pct(r.found, r.planted)
        );
    }
    // Every other decoy group is a hard wall: at most 1% false matches at any level.
    for (g, [n, f, m, h]) in &t.decoys {
        let design = BY_DESIGN.iter().find(|x| x.0 == *g);
        let (lf, lm, lh) = design.map_or((1.0, 1.0, 1.0), |x| (x.1, x.2, x.3));
        assert!(
            *n >= if design.is_some() { 5 } else { 15 },
            "decoy group {g} has only {n} items"
        );
        assert!(pct(*f, *n) <= lf, "decoy group {g}: {f} of {n} matched");
        assert!(pct(*m, *n) <= lm, "decoy group {g}: {m} of {n} at medium+");
        assert!(pct(*h, *n) <= lh, "decoy group {g}: {h} of {n} at high");
    }
    assert!(t.stray <= 20, "stray matches {}", t.stray);
}

#[test]
fn corpus_and_results_are_deterministic() {
    let (set, u) = corpus();
    let a = evaluate(&set, &u, 100, SEED);
    let b = evaluate(&set, &u, 100, SEED);
    for m in Matcher::ALL {
        assert_eq!(a.by_matcher[midx(m)].matches, b.by_matcher[midx(m)].matches);
        assert_eq!(a.by_matcher[midx(m)].tp, b.by_matcher[midx(m)].tp);
    }
    let r1 = Rng::new(SEED);
    let r2 = Rng::new(SEED);
    assert_eq!(gen_doc(&r1, &u).text, gen_doc(&r2, &u).text);
    // A set built twice from the same terms answers the same.
    let set2 = TermSet::compile(&u.terms).unwrap();
    let r = Rng::new(SEED ^ 5);
    for _ in 0..50 {
        let d = gen_doc(&r, &u);
        assert_eq!(set.scan(&d.text).unwrap(), set2.scan(&d.text).unwrap());
    }
}

/// Each page is read alone: the answer for a page is the same after any other page.
#[test]
fn a_page_does_not_depend_on_the_pages_before_it() {
    let (set, u) = corpus();
    let r = Rng::new(SEED ^ 9);
    let docs: Vec<Doc> = (0..40).map(|_| gen_doc(&r, &u)).collect();
    let alone: Vec<_> = docs.iter().map(|d| set.scan(&d.text).unwrap()).collect();
    for (i, d) in docs.iter().enumerate().rev() {
        // Scan a hostile page in between.
        let _ = set.scan(&"Zephyrix ".repeat(2000)).unwrap();
        assert_eq!(set.scan(&d.text).unwrap(), alone[i]);
    }
}

#[test]
fn every_planted_item_lies_inside_its_page_and_on_char_boundaries() {
    let (set, u) = corpus();
    let r = Rng::new(SEED ^ 11);
    for _ in 0..300 {
        let d = gen_doc(&r, &u);
        for m in set.scan(&d.text).unwrap().matches {
            assert!(m.span.start < m.span.end && m.span.end <= d.text.len());
            assert!(d.text.is_char_boundary(m.span.start) && d.text.is_char_boundary(m.span.end));
            assert!(
                d.text.is_char_boundary(m.excerpt.start) && d.text.is_char_boundary(m.excerpt.end)
            );
            assert!(m.excerpt.start <= m.span.start && m.span.end <= m.excerpt.end.max(m.span.end));
            assert!(m.excerpt.len() <= 280);
            assert!(!m.reasons.is_empty());
        }
    }
}

// ---------------------------------------------------------------- cost

const FIVE_MB: usize = 5 * 1024 * 1024;

fn repeat_to(unit: &str, bytes: usize) -> String {
    let mut s = unit.repeat(bytes / unit.len() + 1);
    let mut cut = bytes;
    while !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
}

/// The terms of the corpus plus terms that make the automaton and the fuzzy index work hard.
fn hostile_set() -> TermSet {
    let (_, u) = corpus();
    let mut terms = u.terms.clone();
    let mut add = |kind: Kind, text: String| {
        let id = terms.len() as u32;
        terms.push(Term {
            id: TermId(id),
            kind,
            text,
        });
    };
    // Patterns that are suffixes of each other: a run of `a` hits every one of them at once.
    for n in 3..=40 {
        add(Kind::Brand, "a".repeat(n));
    }
    add(Kind::Brand, "Zephyrix".into());
    add(Kind::Organization, "Quinvexal Systems".into());
    add(Kind::Domain, "example.com".into());
    add(Kind::EmailDomain, "example.net".into());
    add(Kind::Honeytoken, "HT-4f9a2c71d0b3".into());
    add(Kind::PersonName, "Ravi Okonkwo".into());
    add(Kind::Handle, "darkfox77".into());
    add(Kind::Cve, "CVE-2024-12345".into());
    add(Kind::Ioc, "198.51.100.23".into());
    TermSet::compile(&terms).unwrap()
}

/// Scans `text` as pages of at most 2 MiB. The whole text is refused as one page.
fn scan_pages(set: &TermSet, text: &str) -> (usize, bool, bool) {
    assert!(matches!(set.scan(text), Err(Error::PageTooLarge { .. })));
    let (mut matches, mut truncated, mut fuzzy) = (0, false, false);
    let mut start = 0;
    while start < text.len() {
        let mut end = (start + MAX_PAGE_BYTES).min(text.len());
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        let f = set.scan(&text[start..end]).unwrap();
        assert!(f.matches.len() <= MAX_MATCHES);
        matches += f.matches.len();
        truncated |= f.truncated;
        fuzzy |= f.fuzzy_incomplete;
        start = end;
    }
    (matches, truncated, fuzzy)
}

fn time_inputs(set: &TermSet, inputs: &[(&str, String)]) {
    // A quadratic regression costs minutes at this size, so a loose bound still catches it.
    // Shared CI runners with parallel test threads are 3x slower than a quiet machine.
    let secs_limit = 30.0;
    let mut worst = (0.0f64, "");
    for (name, text) in inputs {
        assert!(text.len() >= FIVE_MB - 4, "{name} is {} bytes", text.len());
        let t = Instant::now();
        let (matches, truncated, fuzzy) = scan_pages(set, text);
        let secs = t.elapsed().as_secs_f64();
        eprintln!(
            "cost {name:<30} {secs:6.2} s, {matches} matches, truncated {truncated}, fuzzy incomplete {fuzzy}"
        );
        if secs > worst.0 {
            worst = (secs, name);
        }
        assert!(secs < secs_limit, "{name} took {secs:.1} s");
    }
    eprintln!("slowest input: {} at {:.2} s", worst.1, worst.0);
}

#[test]
fn five_megabyte_adversarial_inputs_finish_in_bounded_time() {
    let set = hostile_set();
    let (_, u) = corpus();
    let org_first = text(&u, u.org[0]).split(' ').next().unwrap().to_owned();
    let org_last = text(&u, u.org[0]).split(' ').nth(1).unwrap().to_owned();
    let brand = text(&u, u.pseudo_brand[0]).to_owned();
    // Words built from the 3-grams of the brands: every word passes the first prefilter.
    let r = Rng::new(7);
    let grams: Vec<String> = u
        .pseudo_brand
        .iter()
        .flat_map(|&id| {
            let c: Vec<char> = text(&u, id).to_lowercase().chars().collect();
            c.windows(3)
                .map(|w| w.iter().collect::<String>())
                .collect::<Vec<_>>()
        })
        .collect();
    let soup: String = (0..FIVE_MB / 8)
        .map(|_| format!("{}{}{} ", r.pick(&grams), r.pick(&grams), r.pick(&grams)))
        .collect();
    let pool: Vec<char> = "abcdeéöñ日本語العربيةрусский ЖИЗНЬ0123 .,-_@:/"
        .chars()
        .collect();
    // Distinct words of the one letter that every `a` term has in its 3-grams.
    let mut a_soup = String::new();
    while a_soup.len() < FIVE_MB {
        a_soup.push_str(&"a".repeat(r.range(6, 20)));
        a_soup.push_str(&r.chars("bcdefghijklmnopqrstuvwxyz0123456789", 2));
        a_soup.push(' ');
    }
    let mut unicode_mix = String::new();
    while unicode_mix.len() < FIVE_MB {
        unicode_mix.push(*r.pick(&pool));
    }
    let inputs: Vec<(&str, String)> = vec![
        ("exact flood", repeat_to("Zephyrix ", FIVE_MB)),
        (
            "near-match flood",
            repeat_to("Zephyrx Zephyrixx Zephyrik ", FIVE_MB),
        ),
        (
            "brand near-match flood",
            repeat_to(&format!("{} {}x ", &brand[1..], brand), FIVE_MB),
        ),
        ("one long word", repeat_to("a", FIVE_MB)),
        ("long letter word", repeat_to("abcdefghij", FIVE_MB)),
        (
            "100 letter words",
            repeat_to(&format!("{} ", "abcdefghij".repeat(10)), FIVE_MB),
        ),
        ("homoglyph flood", repeat_to("аеорсхуі ", FIVE_MB)),
        ("mixed homoglyph brand", repeat_to("Zephуrix ", FIVE_MB)),
        ("combining marks", repeat_to("e\u{301}", FIVE_MB)),
        (
            "marks on every letter",
            repeat_to("Z\u{301}e\u{302}p\u{303}h\u{304} ", FIVE_MB),
        ),
        ("white space", repeat_to(" ", FIVE_MB)),
        ("odd white space", repeat_to("\u{A0}\t\n\u{3000}", FIVE_MB)),
        (
            "name with a 1000 space gap",
            repeat_to(
                &format!("{org_first}{}{org_last} ", " ".repeat(1000)),
                FIVE_MB,
            ),
        ),
        (
            "label walk",
            repeat_to(&format!("{}example.net ", "a.".repeat(100)), FIVE_MB),
        ),
        (
            "domain chain",
            repeat_to("example.com.example.com.", FIVE_MB),
        ),
        (
            "emails of the domain",
            repeat_to("bob@example.net, ", FIVE_MB),
        ),
        (
            "honeytoken near miss",
            repeat_to("HT-4f9a2c71d0b HT-4f9a2c71d0b3", FIVE_MB),
        ),
        ("ip chain", repeat_to("198.51.100.23.", FIVE_MB)),
        ("digits", repeat_to("1", FIVE_MB)),
        ("fenced blocks", repeat_to("```\nZephyrix\n```\n", FIVE_MB)),
        (
            "urls",
            repeat_to("https://example.com/Zephyrix?x=1 ", FIVE_MB),
        ),
        ("3-gram word soup", soup),
        ("a-family word soup", a_soup),
        ("unicode mix", unicode_mix),
        // 1M combining marks after a term: the span takes at most 8 of them.
        (
            "million marks after a term",
            repeat_to(
                &format!("Zephyrix{} ", "\u{301}".repeat(1_000_000)),
                FIVE_MB,
            ),
        ),
        (
            "capitalised name words",
            repeat_to("Ravi Okonkwo Ravi Okonkwo Ravi ", FIVE_MB),
        ),
        (
            "user information walk",
            repeat_to(&format!("example.com:{} ", "a".repeat(250)), FIVE_MB),
        ),
        (
            "percent encoded hosts",
            repeat_to(
                "?u=https%3A%2F%2Fexample.com%2F&v=bob%40example.net ",
                FIVE_MB,
            ),
        ),
    ];
    assert_eq!(inputs.len(), 28);
    time_inputs(&set, &inputs);
}

/// 1000 terms with the same text must cost one pattern, not 1000.
#[test]
fn a_thousand_duplicate_terms_cost_as_one() {
    let terms: Vec<Term> = (0..MAX_TERMS as u32)
        .map(|i| Term {
            id: TermId(i),
            kind: Kind::Domain,
            text: "example.com".into(),
        })
        .collect();
    let set = TermSet::compile(&terms).unwrap();
    let f = set.scan("see example.com now").unwrap();
    // One match per term id, all on one span, in id order.
    assert_eq!(f.matches.len(), MAX_TERMS.min(MAX_MATCHES));
    assert!(f.truncated);
    assert!(
        f.matches
            .iter()
            .enumerate()
            .all(|(i, m)| m.term.0 == i as u32)
    );
    let inputs: Vec<(&str, String)> = vec![
        (
            "254 letter labels",
            repeat_to(&format!("{}.example.com ", "a".repeat(254)), FIVE_MB),
        ),
        ("domain mentions", repeat_to("example.com ", FIVE_MB)),
        ("email domain chain", repeat_to("a@example.com.", FIVE_MB)),
    ];
    time_inputs(&set, &inputs);
}

#[test]
fn floods_report_that_they_were_cut_short() {
    let set = hostile_set();
    let f = set.scan(&repeat_to("Zephyrix ", 1 << 20)).unwrap();
    assert_eq!(f.matches.len(), MAX_MATCHES);
    assert!(f.truncated);
    // Patterns that are suffixes of each other make one hit per pattern per byte: the candidate
    // cap stops the scan.
    let f = set.scan(&repeat_to("a", 1 << 21)).unwrap();
    assert!(f.truncated);
    // An ordinary page is complete.
    let f = set.scan("Zephyrix and example.com").unwrap();
    assert!(!f.truncated && !f.fuzzy_incomplete);
    assert_eq!(f.matches.len(), 2);
}
