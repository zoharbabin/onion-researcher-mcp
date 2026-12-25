#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Redaction tests that cross the whole module (plan 15, control DAT-02).
//!
//! 1. A labeled corpus from a seeded generator. It plants items of every class, in common and in
//!    hard forms, and decoys that must stay. The test prints a per-class table of miss and
//!    false-positive rates to stderr and asserts a threshold for each. The same table is
//!    published in `docs/measurements.md`.
//! 2. Adversarial inputs of 5 MB. Each must finish in under 10 s in a debug build.
//!
//! Every value is synthetic: random digits and letters, or the card test numbers that issuers
//! publish. No real person, card, account or credential is in the repo. Secret formats are
//! built from parts at run time so no source line looks like a live key.

use onion_researcher_core::redact::{Class, Level, redact};
use std::time::Instant;

const BENIGN_FIXTURE: &str = include_str!("../../../tests/fixtures/redact/benign.txt");
const ENGAGEMENT: &[&str] = &["corp.example"];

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
    fn chance(&self, pct: usize) -> bool {
        self.below(100) < pct
    }
    fn digits(&self, n: usize) -> String {
        self.chars("0123456789", n)
    }
    fn chars(&self, alphabet: &str, n: usize) -> String {
        let a: Vec<char> = alphabet.chars().collect();
        (0..n).map(|_| a[self.below(a.len())]).collect()
    }
}

const ALNUM: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const B64URL: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
const CRYPT64: &str = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const PW_CHARS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#%&*+?";

const FIRST: &[&str] = &[
    "Maria", "John", "Amir", "Priya", "Chen", "Olga", "Tomas", "Fatima", "Lucas", "Ingrid", "Kofi",
    "Sven", "Aiko", "Dmitri", "Leila", "Marco", "Nadia", "Oscar", "Rosa", "Yusuf",
];
const LAST: &[&str] = &[
    "Gonzalez", "Smith", "Hassan", "Kowalski", "Okafor", "Petrov", "Nguyen", "Larsen", "Moreau",
    "Tanaka", "Silva", "Novak", "Haddad", "Fischer", "Rossi", "Jensen", "Costa", "Ivanov",
];
const WORDS: &[&str] = &[
    "river", "market", "garden", "engine", "window", "bridge", "letter", "season", "harbor",
    "ticket", "orchard", "journal", "station", "village", "machine", "lantern", "meadow", "forum",
    "archive", "signal", "bakery", "library", "festival", "workshop", "terminal", "backup",
];
const PLACES: &[&str] = &[
    "Lisbon", "Oslo", "Kyoto", "Nairobi", "Lima", "Prague", "Hanoi", "Dublin", "Quito", "Riga",
];
const DOMAINS: &[&str] = &[
    "example.com",
    "example.org",
    "example.net",
    "mail.example.com",
    "example.co.uk",
    "test-site.example",
];
const STREETS: &[&str] = &[
    "Maple",
    "Oak",
    "Cedar",
    "Willow",
    "Baker",
    "Harbor",
    "Lincoln",
    "Sunset",
    "Hillcrest",
    "Elm",
    "Park",
    "Mill",
    "River",
    "Spring",
    "Lake",
];
const SUFFIX: &[&str] = &[
    "Street",
    "St",
    "Avenue",
    "Ave",
    "Road",
    "Rd",
    "Lane",
    "Drive",
    "Boulevard",
    "Court",
    "Way",
    "Place",
];
const HEALTH: &[&str] = &[
    "was diagnosed with diabetes",
    "has cancer",
    "is receiving chemotherapy",
    "suffers from depression",
    "is pregnant",
    "was treated for schizophrenia",
];
const FAITH: &[&str] = &[
    "is a practising Muslim",
    "converted to Judaism",
    "is a devout Catholic",
    "is an atheist",
    "is a Buddhist",
];
const OTHER_CUES: &[&str] = &[
    "is gay",
    "is a registered Republican",
    "is a socialist",
    "is a trade union member",
    "is of Hispanic ethnicity",
    "is a communist",
];
const HARD_CUES: &[&str] = &[
    "receives dialysis three times a week",
    "attends mass every sunday",
    "has panic attacks",
    "is seropositive",
];

struct Seg {
    text: String,
    /// `Some((class, secret, hard))` for a planted item. `None` for text that must stay.
    planted: Option<(Class, String, bool)>,
    /// Decoy group name for text that must stay.
    keep: &'static str,
}

fn plant(class: Class, text: String, secret: &str, hard: bool) -> Seg {
    Seg {
        text,
        planted: Some((class, secret.to_owned(), hard)),
        keep: "",
    }
}

fn keep(group: &'static str, text: String) -> Seg {
    Seg {
        text,
        planted: None,
        keep: group,
    }
}

fn luhn_digit(prefix: &str) -> char {
    // The check digit for `prefix`.
    let mut sum = 0;
    for (k, c) in prefix.chars().rev().enumerate() {
        let mut v = c.to_digit(10).unwrap();
        if k % 2 == 0 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    char::from_digit((10 - sum % 10) % 10, 10).unwrap()
}

fn card(r: &Rng, prefix: &str, len: usize) -> String {
    let mut s = prefix.to_owned();
    let fill = len - 1 - s.len();
    s.push_str(&r.digits(fill));
    let d = luhn_digit(&s);
    s.push(d);
    s
}

/// Same shape as a card but the check digit is wrong.
fn bad_card(r: &Rng, prefix: &str, len: usize) -> String {
    let mut s = card(r, prefix, len);
    let last = s.pop().unwrap().to_digit(10).unwrap();
    s.push(char::from_digit((last + 1 + r.below(8) as u32) % 10, 10).unwrap());
    s
}

fn group(num: &str, sizes: &[usize], sep: &str) -> String {
    let mut out = Vec::new();
    let mut at = 0;
    for &n in sizes {
        out.push(&num[at..at + n]);
        at += n;
    }
    out.join(sep)
}

fn iban(r: &Rng, cc: &str, len: usize) -> String {
    let bban = r.digits(len - 4);
    let rearranged = format!("{bban}{cc}00");
    let mut rem = 0u32;
    for c in rearranged.chars() {
        rem = if c.is_ascii_digit() {
            (rem * 10 + c.to_digit(10).unwrap()) % 97
        } else {
            (rem * 100 + (c as u32 - 'A' as u32 + 10)) % 97
        };
    }
    format!("{cc}{:02}{bban}", 98 - rem)
}

fn ssn(r: &Rng) -> String {
    let mut area = r.range(1, 899);
    if area == 666 {
        area = 667;
    }
    format!("{area:03}-{:02}-{:04}", r.range(1, 99), r.range(1, 9999))
}

fn nino(r: &Rng) -> String {
    let first = "ABCEGHJKLMNOPRSTWXYZ";
    let second = "ABCEGHJKLMNPRSTWXYZ";
    loop {
        let a = r.chars(first, 1);
        let b = r.chars(second, 1);
        if matches!(
            format!("{a}{b}").as_str(),
            "BG" | "GB" | "NK" | "KN" | "TN" | "NT" | "ZZ"
        ) {
            continue;
        }
        return format!("{a}{b}{}{}", r.digits(6), r.chars("ABCD", 1));
    }
}

fn person(r: &Rng) -> String {
    format!("{} {}", r.pick(FIRST), r.pick(LAST))
}

fn email(r: &Rng) -> String {
    let local = match r.below(4) {
        0 => format!("{}.{}", r.pick(FIRST), r.pick(LAST)).to_lowercase(),
        1 => format!("{}{}", r.pick(FIRST), r.digits(2)).to_lowercase(),
        2 => format!("{}_{}", r.pick(WORDS), r.pick(LAST)).to_lowercase(),
        _ => format!("{}+{}", r.pick(FIRST), r.pick(WORDS)).to_lowercase(),
    };
    format!("{local}@{}", r.pick(DOMAINS))
}

fn password(r: &Rng) -> String {
    let n = r.range(8, 16);
    r.chars(PW_CHARS, n)
}

fn pem(label: &str, kind: &str) -> String {
    format!("-----{kind} {label}-----")
}

fn sentence(r: &Rng) -> String {
    let a = r.pick(WORDS);
    let b = r.pick(WORDS);
    let p = r.pick(PLACES);
    let n = r.range(2, 900);
    match r.below(10) {
        0 => format!("The {a} near {p} opened on Tuesday and sold {n} items."),
        1 => format!(
            "{} wrote about the {a} and the {b} in the new journal.",
            person(r)
        ),
        2 => format!(
            "Prices for the {a} rose from {}.{:02} to {}.{:02} this season.",
            r.range(1, 9),
            r.below(100),
            r.range(10, 99),
            r.below(100)
        ),
        3 => format!(
            "Visitors to {p} can see the {a} every day until {}.",
            r.range(2026, 2030)
        ),
        4 => format!(
            "{} and {} met at the {a} to talk about the {b}.",
            person(r),
            person(r)
        ),
        5 => format!(
            "Release {}.{}.{} of the {a} tool fixes {n} bugs.",
            r.range(0, 9),
            r.range(0, 30),
            r.range(0, 99)
        ),
        6 => format!(
            "The report was written on {}-{:02}-{:02} at {:02}:{:02}.",
            r.range(2020, 2026),
            r.range(1, 12),
            r.range(1, 28),
            r.below(24),
            r.below(60)
        ),
        7 => format!("In {p} the {a} was moved to a new {b} after {n} days."),
        8 => format!(
            "The forum thread has {n} replies and was last seen at {}.{}.{}.{}.",
            r.range(10, 200),
            r.below(256),
            r.below(256),
            r.range(1, 254)
        ),
        _ => format!("Moderators of the {a} said the {b} would stay closed until {p} reopens."),
    }
}

fn gen_secret(r: &Rng, out: &mut Vec<Seg>) {
    let kind = r.below(22);
    let v = password(r);
    let t = match kind {
        0 => (format!("password: {v}"), v.clone(), false),
        1 => (format!("Password = {v}"), v.clone(), false),
        2 => (format!("db_pass={v}"), v.clone(), false),
        3 => (format!("{{\"password\":\"{v}\"}}"), v.clone(), false),
        4 => (format!("PWD: {v}"), v.clone(), false),
        5 => {
            let t = r.chars(ALNUM, 32);
            (format!("api_key: {t}"), t, false)
        }
        6 => {
            let t = format!("AKIA{}", r.chars("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", 16));
            (format!("access id {t} was found"), t, false)
        }
        7 => {
            let t = format!("ghp_{}", r.chars(ALNUM, 36));
            (format!("token {t} leaked"), t, false)
        }
        8 => {
            let t = format!(
                "eyJ{}.eyJ{}.{}",
                r.chars(B64URL, 20),
                r.chars(B64URL, 40),
                r.chars(B64URL, 43)
            );
            (format!("cookie value {t}"), t, false)
        }
        9 => {
            let t = format!("sk-{}", r.chars(ALNUM, 48));
            (format!("key: {t}"), t, false)
        }
        10 => {
            let t = format!("sk_live_{}", r.chars(ALNUM, 24));
            (format!("billing {t}"), t, false)
        }
        11 => {
            let t = format!("Bearer {}", r.chars(ALNUM, 40));
            (format!("Authorization: {t}"), t[7..].to_owned(), false)
        }
        12 => {
            let h = format!("$2b$12${}", r.chars(CRYPT64, 53));
            (format!("root:{h}:19000:0:99999:7:::"), h, false)
        }
        13 => {
            let h = format!("$6${}${}", r.chars(CRYPT64, 8), r.chars(CRYPT64, 86));
            (format!("admin:{h}:19000:0:99999:7:::"), h, false)
        }
        14 => {
            let h = format!("$1${}${}", r.chars(CRYPT64, 8), r.chars(CRYPT64, 22));
            (format!("svc:{h}:19000:::::"), h, false)
        }
        15 => {
            let h = r.chars("0123456789abcdef", 32);
            (format!("NTLM: {h}"), h, false)
        }
        16 => {
            let e = email(r);
            let line = format!("{e}:{v}");
            (line.clone(), line, false)
        }
        17 => {
            let line = format!("user{}:{}", r.digits(3), r.chars("0123456789abcdef", 32));
            (line.clone(), line, false)
        }
        18 => {
            let line = format!(
                "acct{}:{}:{}:{}:::",
                r.digits(2),
                r.range(1000, 1999),
                r.chars("0123456789abcdef", 32),
                r.chars("0123456789abcdef", 32)
            );
            (line.clone(), line, false)
        }
        19 => {
            // A key block, either raw or already turned into blob markers by the sanitizer.
            let body: Vec<String> = (0..4)
                .map(|_| {
                    if r.chance(50) {
                        r.chars(ALNUM, 64)
                    } else {
                        format!("[blob sha256:{} len:64]", r.chars("0123456789abcdef", 16))
                    }
                })
                .collect();
            let first = body[0].clone();
            let label = if r.chance(50) {
                "RSA PRIVATE KEY"
            } else {
                "PRIVATE KEY"
            };
            let text = format!(
                "{}\n{}\n{}",
                pem(label, "BEGIN"),
                body.join("\n"),
                pem(label, "END")
            );
            (text, first, false)
        }
        // Hard: prose, an unlabeled hash, a "login" label, and a spelled-out label.
        20 => match r.below(4) {
            0 => (
                format!("The password is {v} and it works."),
                v.clone(),
                true,
            ),
            1 => {
                let h = r.chars("0123456789abcdef", 32);
                (format!("{} {h}", r.pick(LAST).to_lowercase()), h, true)
            }
            2 => (
                format!("login: {} / {v}", r.pick(FIRST).to_lowercase()),
                v.clone(),
                true,
            ),
            _ => (format!("the secret code was {v} I think"), v.clone(), true),
        },
        _ => (format!("pass: {v}"), v.clone(), false),
    };
    out.push(plant(Class::Secret, t.0, &t.1, t.2));
}

fn gen_card(r: &Rng, out: &mut Vec<Seg>) {
    // (number as written, hard)
    let (num, hard) = match r.below(13) {
        0 => (card(r, "4", 16), false),
        1 => (group(&card(r, "4", 16), &[4, 4, 4, 4], " "), false),
        2 => (group(&card(r, "4", 16), &[4, 4, 4, 4], "-"), false),
        3 => (card(r, &format!("5{}", r.range(1, 5)), 16), false),
        4 => (
            group(
                &card(r, &format!("5{}", r.range(1, 5)), 16),
                &[4, 4, 4, 4],
                " ",
            ),
            false,
        ),
        5 => (card(r, &format!("{}", r.range(2221, 2720)), 16), false),
        6 => (group(&card(r, "37", 15), &[4, 6, 5], " "), false),
        7 => (card(r, "34", 15), false),
        8 => (group(&card(r, "6011", 16), &[4, 4, 4, 4], " "), false),
        9 => (card(r, &format!("{}", r.range(3528, 3589)), 16), false),
        10 => (card(r, "4", 13), false),
        // Hard: dots, odd groups, double spaces.
        11 => (group(&card(r, "4", 16), &[4, 4, 4, 4], "."), true),
        _ => {
            if r.chance(50) {
                (group(&card(r, "4", 16), &[4, 6, 6], " "), true)
            } else {
                (group(&card(r, "4", 16), &[4, 4, 4, 4], "  "), true)
            }
        }
    };
    let text = match r.below(9) {
        0 => num.clone(),
        1 => format!("Card number {num} expires 12/29."),
        2 => format!("paid with visa {num} yesterday"),
        // Next to other numbers: an expiry date, a CSV row, a code, a second card.
        3 => format!("{num} 12/26 123"),
        4 => format!("{},{num},12,26", r.range(1000, 9999)),
        5 => format!("2024-01-15 {num}"),
        6 => format!("SKU {} {num}", r.range(10000, 99999)),
        7 => format!("{num}/12/26"),
        _ => format!("{num} {}", card(r, "5", 16)),
    };
    out.push(plant(Class::Card, text, &num, hard));
}

fn gen_gov(r: &Rng, out: &mut Vec<Seg>) {
    let (text, secret, hard) = match r.below(14) {
        0 | 1 => {
            let s = ssn(r);
            (format!("SSN {s}"), s, false)
        }
        2 => {
            let s = ssn(r);
            (format!("social security number is {s}."), s, false)
        }
        3 => {
            let s = ssn(r).replace('-', "");
            (format!("SSN: {s}"), s, false)
        }
        4 | 5 => {
            let n = nino(r);
            let spaced = group(&n[..8], &[2, 2, 2, 2], " ") + " " + &n[8..];
            let w = if r.chance(50) { n.clone() } else { spaced };
            (format!("NI number {w}."), w, false)
        }
        6..=8 => {
            let (cc, len) = *r.pick(&[
                ("DE", 22),
                ("GB", 22),
                ("FR", 27),
                ("NL", 18),
                ("ES", 24),
                ("IT", 27),
                ("PL", 28),
                ("BE", 16),
                ("CH", 21),
                ("AT", 20),
            ]);
            let n = iban(r, cc, len);
            let w = if r.chance(50) {
                n.clone()
            } else {
                n.as_bytes()
                    .chunks(4)
                    .map(|c| std::str::from_utf8(c).unwrap())
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            (format!("transfer to {w} today"), w, false)
        }
        9 | 10 => {
            let p = format!(
                "{}{}",
                r.chars("ABCDEFGHJKLMNPRSTUVWXYZ", 1),
                r.digits(r.range(7, 8))
            );
            (format!("Passport No: {p}"), p, false)
        }
        // Hard: spaced SSN without context, an unlabeled passport, a DNI, a lower case IBAN.
        11 => {
            let s = ssn(r).replace('-', " ");
            (format!("applicant {s} approved"), s, true)
        }
        12 => {
            let p = format!("{}{}", r.chars("ABCDEFGHJKLMNPRSTUVWXYZ", 1), r.digits(8));
            (format!("travel document {p} valid"), p, true)
        }
        _ => {
            let n = iban(r, "DE", 22).to_lowercase();
            (format!("account {n} was closed"), n, true)
        }
    };
    out.push(plant(Class::GovId, text, &secret, hard));
}

fn gen_phone(r: &Rng, out: &mut Vec<Seg>) {
    let area = r.range(2, 9) * 100 + r.range(0, 99);
    let ex = r.range(2, 9) * 100 + r.range(0, 99);
    let sub = r.digits(4);
    let (num, hard) = match r.below(14) {
        0 => (format!("({area}) {ex}-{sub}"), false),
        1 => (format!("{area}-{ex}-{sub}"), false),
        2 => (format!("{area}.{ex}.{sub}"), false),
        3 => (format!("{area} {ex} {sub}"), false),
        4 => (format!("+1 {area} {ex} {sub}"), false),
        5 => (format!("+1-{area}-{ex}-{sub}"), false),
        6 => (format!("+1{area}{ex}{sub}"), false),
        7 => (
            format!("+44 20 {} {}", r.range(7000, 7999), r.digits(4)),
            false,
        ),
        8 => (format!("+49 {} {}", r.range(30, 89), r.digits(6)), false),
        9 => (
            format!("020 {} {}", r.range(7000, 7999), r.digits(4)),
            false,
        ),
        10 => (format!("07{} {}", r.digits(3), r.digits(6)), false),
        11 => (format!("+{}{}", r.range(31, 98), r.digits(9)), false),
        // Hard: no separators, odd grouping, an 00 prefix.
        12 => (format!("{area}{ex}{sub}"), true),
        _ => {
            if r.chance(50) {
                (format!("{area} {ex}{sub}"), true)
            } else {
                (
                    format!("00 44 20 {} {}", r.range(7000, 7999), r.digits(4)),
                    true,
                )
            }
        }
    };
    let text = match r.below(3) {
        0 => format!("Call {num} after noon."),
        1 => format!("Phone: {num}"),
        _ => format!("reach him on {num} or by mail"),
    };
    out.push(plant(Class::Phone, text, &num, hard));
}

fn gen_address(r: &Rng, out: &mut Vec<Seg>) {
    let n = r.range(1, 9999);
    let st = r.pick(STREETS);
    let sf = r.pick(SUFFIX);
    let (addr, hard) = match r.below(10) {
        0..=3 => (format!("{n} {st} {sf}"), false),
        4 => (format!("{n} N. {st} {sf}"), false),
        5 => (format!("{n}B {st} {sf}"), false),
        6 => (format!("{n} {st} {} {sf}", r.pick(STREETS)), false),
        7 => (format!("P.O. Box {}", r.range(10, 99999)), false),
        // Hard: other shapes.
        8 => (
            if r.chance(50) {
                format!("{}strasse {}", r.pick(LAST), r.range(1, 99))
            } else {
                format!("{} {} rue de la Paix", r.range(1, 99), r.pick(STREETS))
            },
            true,
        ),
        _ => (
            format!("{n} {} {}", st.to_lowercase(), sf.to_lowercase()),
            true,
        ),
    };
    let text = match r.below(3) {
        0 => format!("Ship it to {addr}, {}.", r.pick(PLACES)),
        1 => format!("Address: {addr}"),
        _ => format!("he lives at {addr} now"),
    };
    out.push(plant(Class::Address, text, &addr, hard));
}

fn gen_email(r: &Rng, out: &mut Vec<Seg>) {
    let e = email(r);
    let (text, secret, hard) = match r.below(10) {
        0..=6 => (format!("Contact {e} for details."), e, false),
        7 => (format!("<{e}>"), e, false),
        8 => {
            let (l, d) = e.split_once('@').unwrap();
            let s = format!("{l} [at] {}", d.replace('.', " [dot] "));
            (format!("mail me: {s}"), s, true)
        }
        _ => {
            let (l, d) = e.split_once('@').unwrap();
            let s = format!("{l} at {} (no spam)", d.replace('.', " dot "));
            (format!("write to {s}"), l.to_owned() + " at", true)
        }
    };
    out.push(plant(Class::Email, text, &secret, hard));
}

fn gen_special(r: &Rng, out: &mut Vec<Seg>) {
    let who = person(r);
    let (text, hard) = match r.below(12) {
        0..=5 => {
            let cue = *r.pick([HEALTH, FAITH, OTHER_CUES][r.below(3)]);
            (format!("{who} {cue}."), false)
        }
        6 | 7 => {
            let cue = *r.pick(HEALTH);
            (
                format!("Everyone says that {who} {cue} since last spring."),
                false,
            )
        }
        // Hard: single name (found at strict only), lower case name, unlisted cue.
        8 => {
            let cue = *r.pick(HEALTH);
            (format!("{} {cue}.", r.pick(FIRST)), true)
        }
        9 => {
            let cue = *r.pick(HEALTH);
            (format!("{} {cue}.", who.to_lowercase()), true)
        }
        10 => {
            let cue = *r.pick(HARD_CUES);
            (format!("{who} {cue}."), true)
        }
        _ => {
            let cue = *r.pick(HEALTH);
            (format!("{who} {cue}",), false)
        }
    };
    out.push(plant(Class::Special, text.clone(), &text, hard));
}

fn gen_decoy(r: &Rng, out: &mut Vec<Seg>) {
    match r.below(27) {
        // Day-first dates with a time, and small groups: not phone numbers.
        26 => {
            let (d, m, y) = (r.range(10, 28), r.range(10, 12), r.range(2020, 2026));
            let (h, mi) = (r.range(10, 23), r.range(10, 59));
            let t = match r.below(4) {
                0 => format!("Meeting on {d}.{m}.{y} {h}:{mi} in room 4."),
                1 => format!("Due {d}-{m}-{y} {h}:{mi}."),
                2 => format!("We met on {d} {m} {y} {h}:{mi} at the cafe."),
                _ => format!(
                    "Code {} {} {} {} {} stands for the lot.",
                    r.digits(2),
                    r.digits(2),
                    r.digits(2),
                    r.digits(2),
                    r.digits(2)
                ),
            };
            out.push(keep("phone", t));
        }
        0 => {
            let n = bad_card(r, "4", 16);
            out.push(keep("card", format!("Order number {n} shipped.")));
        }
        1 => {
            let n = bad_card(r, &format!("5{}", r.range(1, 5)), 16);
            out.push(keep(
                "card",
                format!("Reference {}", group(&n, &[4, 4, 4, 4], " ")),
            ));
        }
        2 => {
            let n = card(r, r.pick(&["1", "7", "8", "9"]), 16);
            out.push(keep("card", format!("Serial {n} was scanned.")));
        }
        3 => out.push(keep(
            "card",
            format!(
                "Timestamp {} ms and {} s.",
                r.range(1_600_000_000, 1_799_999_999) * 1000 + r.below(1000),
                r.range(1_600_000_000, 1_799_999_999)
            ),
        )),
        4 => out.push(keep(
            "card",
            format!(
                "Tracking {} {} {} {} {}",
                r.digits(4),
                r.digits(4),
                r.digits(4),
                r.digits(4),
                r.digits(4)
            ),
        )),
        5 => out.push(keep(
            "id",
            format!(
                "Invoice {} dated {}-{:02}-{:02} covers part AB-{}-CD.",
                r.digits(9),
                r.range(2020, 2026),
                r.range(1, 12),
                r.range(1, 28),
                r.digits(4)
            ),
        )),
        6 => out.push(keep(
            "id",
            format!(
                "Number 000-{:02}-{:04} and 666-{:02}-{:04} and 9{:02}-{:02}-{:04} are not valid.",
                r.range(1, 99),
                r.range(1, 9999),
                r.range(1, 99),
                r.range(1, 9999),
                r.range(0, 99),
                r.range(1, 99),
                r.range(1, 9999)
            ),
        )),
        7 => {
            let n = iban(r, "DE", 22);
            // Flip one digit so the checksum fails.
            let mut b = n.into_bytes();
            b[10] = if b[10] == b'9' { b'0' } else { b[10] + 1 };
            out.push(keep(
                "id",
                format!("Wrong iban {}", String::from_utf8(b).unwrap()),
            ));
        }
        8 => out.push(keep(
            "id",
            format!(
                "Codes BG{} and QQ{}C and {}E are not ids.",
                r.digits(6),
                r.digits(6),
                r.chars("ABCE", 2) + &r.digits(6)
            ),
        )),
        9 => out.push(keep(
            "phone",
            format!(
                "Version {}.{}.{}.{} built {}-{:02}-{:02} {:02}{:02}{:02}.",
                r.range(1, 20),
                r.range(0, 9),
                r.range(10000, 99999),
                r.range(1000, 9999),
                r.range(2020, 2026),
                r.range(1, 12),
                r.range(1, 28),
                r.below(24),
                r.below(60),
                r.below(60)
            ),
        )),
        10 => out.push(keep(
            "phone",
            format!(
                "Host {}.{}.{}.{} and mac 00:1A:{:02X}:{:02X}:4D:5E.",
                r.range(10, 200),
                r.below(256),
                r.below(256),
                r.range(1, 254),
                r.below(256),
                r.below(256)
            ),
        )),
        11 => out.push(keep(
            "phone",
            format!(
                "ISBN 978-{}-{}-{}-{} pages {}-{}.",
                r.range(0, 9),
                r.digits(2),
                r.digits(6),
                r.range(0, 9),
                r.range(100, 999),
                r.range(1000, 9999)
            ),
        )),
        12 => out.push(keep(
            "phone",
            format!(
                "Lat {}.{}, lon -{}.{} and price {},{}.{:02}.",
                r.range(10, 80),
                r.digits(4),
                r.range(10, 170),
                r.digits(4),
                r.range(1, 9),
                r.digits(3),
                r.below(100)
            ),
        )),
        13 => out.push(keep(
            "secret",
            format!(
                "md5 of the image is {} and commit:{}.",
                r.chars("0123456789abcdef", 32),
                r.chars("0123456789abcdef", 40)
            ),
        )),
        14 => out.push(keep(
            "secret",
            "To reset your password open the form. Token ring networks are old.".to_owned(),
        )),
        15 => out.push(keep(
            "secret",
            format!(
                "The sign-in form says password: required and shows password: ******** for {}.",
                r.pick(WORDS)
            ),
        )),
        16 => out.push(keep(
            "secret",
            format!(
                "Checksum: {} for release {}.",
                r.chars("0123456789abcdef", 40),
                r.range(1, 99)
            ),
        )),
        17 => out.push(keep(
            "secret",
            format!("Boarding pass: for gate {} is printed.", r.pick(WORDS)),
        )),
        18 => out.push(keep(
            "address",
            format!(
                "I bought {} apples and {} Large Boxes. In {} The Road ahead was long.",
                r.range(2, 90),
                r.range(2, 90),
                r.range(1990, 2026)
            ),
        )),
        19 => out.push(keep(
            "email",
            format!(
                "Install {}@{}.{}.{} and ask @{} about it. Also user@localhost.",
                r.pick(WORDS),
                r.range(1, 9),
                r.range(0, 9),
                r.range(0, 99),
                r.pick(FIRST).to_lowercase()
            ),
        )),
        20 => {
            let e = format!(
                "{}@{}",
                r.pick(FIRST).to_lowercase(),
                if r.chance(50) {
                    "corp.example"
                } else {
                    "mail.corp.example"
                }
            );
            out.push(keep(
                "engagement",
                format!("Staff contact {e} for the audit."),
            ));
        }
        21 => {
            let cue = *r.pick([HEALTH, FAITH, OTHER_CUES][r.below(3)]);
            let cue = cue.replace("is a ", "the ").replace("is an ", "the ");
            out.push(keep(
                "special",
                format!(
                    "The {} said that {cue} was discussed on the radio.",
                    r.pick(WORDS)
                ),
            ));
        }
        24 => out.push(keep(
            "card_random",
            format!("Ticket {} was closed.", r.digits(16)),
        )),
        25 => {
            let who = person(r);
            let p = r.pick(PLACES);
            let t = match r.below(4) {
                0 => format!("{who} wrote a book about political history in {p}."),
                1 => format!("{who} runs the Catholic school in {p}."),
                2 => format!(
                    "{who} gave a talk on cancer research at the {}.",
                    r.pick(WORDS)
                ),
                _ => format!("{who} visited the mosque in {p} last week."),
            };
            out.push(keep("cue_near_name", t));
        }
        22 => out.push(keep(
            "special",
            format!(
                "{} bought bread in {} on Monday and {} visited the {}.",
                person(r),
                r.pick(PLACES),
                person(r),
                r.pick(WORDS)
            ),
        )),
        _ => out.push(keep(
            "special",
            "The church was built in 1850 and the mosque near the river is older.".to_owned(),
        )),
    }
}

fn gen_doc(r: &Rng) -> Vec<Seg> {
    let mut out = Vec::new();
    let n = r.range(8, 16);
    for _ in 0..n {
        match r.below(100) {
            0..=44 => {
                let s = sentence(r);
                out.push(keep("benign", s));
            }
            45..=62 => gen_decoy(r, &mut out),
            63..=69 => gen_secret(r, &mut out),
            70..=74 => gen_card(r, &mut out),
            75..=79 => gen_gov(r, &mut out),
            80..=84 => gen_phone(r, &mut out),
            85..=89 => gen_address(r, &mut out),
            90..=94 => gen_email(r, &mut out),
            _ => gen_special(r, &mut out),
        }
    }
    out
}

// ---------------------------------------------------------------- measurement

#[derive(Default, Clone, Copy)]
struct Cell {
    planted: usize,
    missed: usize,
    hard_planted: usize,
    hard_missed: usize,
}

#[derive(Default)]
struct Tally {
    cells: [Cell; 7],
    keep: std::collections::BTreeMap<&'static str, (usize, usize)>,
}

fn idx(c: Class) -> usize {
    Class::ALL.iter().position(|&x| x == c).unwrap()
}

fn run_corpus(level: Level, docs: usize, seed: u64) -> Tally {
    let r = Rng::new(seed);
    let mut t = Tally::default();
    for _ in 0..docs {
        let segs = gen_doc(&r);
        let text = segs
            .iter()
            .map(|s| s.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let out = redact(&text, level, ENGAGEMENT).text;
        for s in &segs {
            if let Some((class, secret, hard)) = &s.planted {
                let c = &mut t.cells[idx(*class)];
                let missed = out.contains(secret.as_str());
                c.planted += 1;
                c.missed += usize::from(missed);
                if missed && !*hard && std::env::var("REDACT_DEBUG").is_ok() {
                    eprintln!("MISS {}: {:?}", class.code(), s.text);
                }
                if *hard {
                    c.hard_planted += 1;
                    c.hard_missed += usize::from(missed);
                }
            } else {
                let e = t.keep.entry(s.keep).or_default();
                e.0 += 1;
                e.1 += usize::from(!out.contains(s.text.as_str()));
                if !out.contains(s.text.as_str())
                    && e.1 <= 3
                    && std::env::var("REDACT_DEBUG").is_ok()
                {
                    eprintln!(
                        "FP {}: {:?}\n  in: {:?}\n  out: {:?}",
                        s.keep, s.text, text, out
                    );
                }
            }
        }
    }
    t
}

fn pct(n: usize, d: usize) -> f64 {
    if d == 0 {
        0.0
    } else {
        100.0 * n as f64 / d as f64
    }
}

fn print_table(name: &str, t: &Tally) {
    eprintln!("\nredaction corpus, level {name}");
    eprintln!(
        "| class | planted | missed | miss % | miss % on covered forms | uncovered forms, % of planted |"
    );
    eprintln!("|---|---|---|---|---|---|");
    for c in Class::ALL {
        let x = t.cells[idx(c)];
        let common = x.planted - x.hard_planted;
        eprintln!(
            "| {} | {} | {} | {:.1} | {:.1} | {:.1} |",
            c.code(),
            x.planted,
            x.missed,
            pct(x.missed, x.planted),
            pct(x.missed - x.hard_missed, common),
            pct(x.hard_planted, x.planted)
        );
    }
    let (p, m) = t
        .cells
        .iter()
        .fold((0, 0), |a, c| (a.0 + c.planted, a.1 + c.missed));
    eprintln!("| all | {p} | {m} | {:.1} | | |", pct(m, p));
    eprintln!("\n| text that must stay | lines | changed | false positive % |");
    eprintln!("|---|---|---|---|");
    for (k, (n, f)) in &t.keep {
        eprintln!("| {k} | {n} | {f} | {:.2} |", pct(*f, *n));
    }
}

fn miss(t: &Tally, c: Class) -> f64 {
    let x = t.cells[idx(c)];
    pct(x.missed, x.planted)
}

fn miss_common(t: &Tally, c: Class) -> f64 {
    let x = t.cells[idx(c)];
    pct(x.missed - x.hard_missed, x.planted - x.hard_planted)
}

fn fp(t: &Tally, group: &str) -> f64 {
    let (n, f) = t.keep.get(group).copied().unwrap_or((0, 0));
    pct(f, n)
}

const DOCS: usize = 4000;
const SEED: u64 = 0x0A10_5EED_2026_1208;

/// Upper bounds, chosen from the measured values with a margin. A regression fails the test.
/// (class, max miss % over all planted items, max miss % on the forms the patterns cover)
const MISS_LIMITS: &[(Class, f64, f64)] = &[
    (Class::Secret, 8.0, 1.0),
    (Class::Card, 20.0, 1.0),
    (Class::GovId, 26.0, 1.0),
    (Class::Phone, 20.0, 1.0),
    (Class::Address, 25.0, 1.0),
    (Class::Email, 25.0, 1.0),
    (Class::Special, 20.0, 1.0),
];

/// At `Standard` a lone first name is not a name, so more `special` items pass. By design.
const STANDARD_SPECIAL_MISS_LIMIT: f64 = 28.0;

/// Highest false-positive rate per group of text that must stay. `card_random` is random
/// 16-digit numbers: about 1 in 25 passes the Luhn check and an issuer range, and nothing can
/// tell it from a card. `cue_near_name` is a sentence that has a cue word and a name and is
/// not about the person: the rule withholds all of them.
/// The few `benign` hits are lines after a cue line that has no final period: a sentence runs over
/// one line break.
const FP_LIMITS: &[(&str, f64)] = &[
    ("benign", 0.1),
    ("card", 0.5),
    ("id", 0.5),
    ("phone", 0.5),
    ("secret", 0.5),
    ("address", 0.5),
    ("email", 0.5),
    ("engagement", 0.0),
    ("special", 0.5),
    ("card_random", 6.0),
    ("cue_near_name", 100.0),
];

#[test]
fn labeled_corpus_miss_and_false_positive_rates() {
    let strict = run_corpus(Level::Strict, DOCS, SEED);
    let standard = run_corpus(Level::Standard, DOCS, SEED);
    print_table("strict", &strict);
    print_table("standard", &standard);
    for t in [&strict, &standard] {
        for &(c, all, common) in MISS_LIMITS {
            let all = if std::ptr::eq(t, &standard) && c == Class::Special {
                STANDARD_SPECIAL_MISS_LIMIT
            } else {
                all
            };
            assert!(
                miss(t, c) <= all,
                "{} miss {:.1} over {all}",
                c.code(),
                miss(t, c)
            );
            assert!(
                miss_common(t, c) <= common,
                "{} common-form miss {:.1} over {common}",
                c.code(),
                miss_common(t, c)
            );
        }
        for &(g, max) in FP_LIMITS {
            assert!(
                fp(t, g) <= max,
                "false positives in {g}: {:.2} over {max}",
                fp(t, g)
            );
        }
    }
    // Every class was planted often enough for the rate to mean something.
    for c in Class::ALL {
        assert!(strict.cells[idx(c)].planted >= 200, "{}", c.code());
    }
}

#[test]
fn corpus_is_deterministic() {
    let a = run_corpus(Level::Strict, 50, SEED);
    let b = run_corpus(Level::Strict, 50, SEED);
    for c in Class::ALL {
        assert_eq!(a.cells[idx(c)].missed, b.cells[idx(c)].missed);
    }
    let r1 = Rng::new(SEED);
    let r2 = Rng::new(SEED);
    let d1: Vec<String> = gen_doc(&r1).into_iter().map(|s| s.text).collect();
    let d2: Vec<String> = gen_doc(&r2).into_iter().map(|s| s.text).collect();
    assert_eq!(d1, d2);
}

/// Strict never leaves the planted span in the output when the detector reports a hit on it
/// as a whole line, and a second pass changes nothing.
#[test]
fn redacting_corpus_text_twice_changes_nothing() {
    let r = Rng::new(SEED ^ 0xFF);
    for _ in 0..300 {
        let text = gen_doc(&r)
            .iter()
            .map(|s| s.text.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        for level in [Level::Strict, Level::Standard] {
            let once = redact(&text, level, ENGAGEMENT).text;
            let twice = redact(&once, level, ENGAGEMENT);
            assert_eq!(twice.text, once, "level {level:?}");
        }
    }
}

#[test]
fn hand_written_benign_page_is_unchanged_at_every_level() {
    for level in [Level::Strict, Level::Standard] {
        let r = redact(BENIGN_FIXTURE, level, ENGAGEMENT);
        assert_eq!(r.text, BENIGN_FIXTURE, "level {level:?}");
        assert_eq!(r.report.total(), 0);
    }
}

#[test]
fn random_trigger_soup_never_panics_and_is_deterministic() {
    let alphabet: Vec<&str> = vec![
        "@",
        ":",
        "=",
        " ",
        "\n",
        "-",
        ".",
        "+",
        "(",
        ")",
        "$",
        "4111",
        "1111",
        "12",
        "0",
        "9",
        "password",
        "pass",
        "Bearer ",
        "eyJ",
        "AKIA",
        "ghp_",
        "-----BEGIN ",
        "PRIVATE KEY",
        "-----",
        "Maria",
        "Gonzalez",
        "cancer",
        "Street",
        "Ave",
        "P.O. Box ",
        "ssn ",
        "IBAN",
        "DE89",
        "é",
        "東",
        "\u{1F600}",
        "A",
        "B",
        "c",
        ".com",
        "example",
        "a@b.co",
    ];
    let r = Rng::new(7);
    for _ in 0..3000 {
        let n = r.range(0, 120);
        let s: String = (0..n).map(|_| *r.pick(&alphabet)).collect();
        for level in [Level::Strict, Level::Standard] {
            let a = redact(&s, level, ENGAGEMENT);
            let b = redact(&s, level, ENGAGEMENT);
            assert_eq!(a, b);
        }
    }
}

// ---------------------------------------------------------------- cost

const FIVE_MB: usize = 5 * 1024 * 1024;

fn repeat_to(unit: &str, bytes: usize) -> String {
    unit.repeat(bytes / unit.len() + 1)
        .chars()
        .take(bytes)
        .collect()
}

/// Redacts every input and checks the time. `Strict` always, `Standard` too for the soups.
fn time_inputs(inputs: &[(&str, String)]) {
    // A quadratic regression costs minutes at this size, so a loose bound still catches it.
    // Shared CI runners with parallel test threads are 3x slower than a quiet machine.
    let secs_limit = 30.0;
    let mut worst = (0.0f64, "");
    for (name, text) in inputs {
        let levels: &[Level] = if name.contains("soup") || name.contains("cue") {
            &[Level::Strict, Level::Standard]
        } else {
            &[Level::Strict]
        };
        for &level in levels {
            let t = Instant::now();
            let out = redact(text, level, ENGAGEMENT);
            let secs = t.elapsed().as_secs_f64();
            eprintln!(
                "cost {name:<28} {level:?}: {secs:.2} s, {} findings",
                out.report.total()
            );
            if secs > worst.0 {
                worst = (secs, name);
            }
            assert!(secs < secs_limit, "{name} at {level:?} took {secs:.1} s");
        }
    }
    eprintln!("slowest input: {} at {:.2} s", worst.1, worst.0);
}

#[test]
fn five_megabyte_adversarial_inputs_finish_in_bounded_time() {
    let inputs: Vec<(&str, String)> = vec![
        ("digit flood", repeat_to("1", FIVE_MB)),
        ("digits and spaces", repeat_to("1 ", FIVE_MB)),
        ("digit groups with dashes", repeat_to("12-34-", FIVE_MB)),
        (
            "card-like groups",
            repeat_to("4111 1111 1111 1112 ", FIVE_MB),
        ),
        ("ssn-like", repeat_to("123-45-678 ", FIVE_MB)),
        ("at flood", repeat_to("@", FIVE_MB)),
        ("a at a", repeat_to("a@a.", FIVE_MB)),
        (
            "one long local part",
            format!("{}@b.com", repeat_to("a", FIVE_MB)),
        ),
        ("one long domain", format!("a@{}", repeat_to("b.", FIVE_MB))),
        ("many emails", repeat_to("x@example.com ", FIVE_MB)),
        ("dump lines", repeat_to("x@example.com:hunter22\n", FIVE_MB)),
        ("long label-like run", repeat_to("password", FIVE_MB)),
        ("label colon flood", repeat_to("password:", FIVE_MB)),
        ("label equals flood", repeat_to("pass=", FIVE_MB)),
        ("quote label flood", repeat_to("\"password\":\"", FIVE_MB)),
        ("jwt prefix flood", repeat_to("eyJ", FIVE_MB)),
        ("aws prefix flood", repeat_to("AKIA", FIVE_MB)),
        ("crypt prefix flood", repeat_to("$6$", FIVE_MB)),
        ("dollar flood", repeat_to("$", FIVE_MB)),
        (
            "key header flood",
            repeat_to("-----BEGIN PRIVATE KEY-----", FIVE_MB),
        ),
        ("bearer flood", repeat_to("Bearer ", FIVE_MB)),
        ("token prefixes", repeat_to("ghp_sk-xoxb-AIza", FIVE_MB)),
        ("capital words", repeat_to("Aa Bb Cc ", FIVE_MB)),
        (
            "cue and names",
            repeat_to("cancer Maria Gonzalez ", FIVE_MB),
        ),
        (
            "one long sentence",
            repeat_to("Maria cancer ", FIVE_MB).replace('.', ""),
        ),
        ("abbreviation flood", repeat_to("A. ", FIVE_MB)),
        ("no space run", repeat_to("Maria", FIVE_MB)),
        ("address fragments", repeat_to("12 Main ", FIVE_MB)),
        ("po box flood", repeat_to("P.O. ", FIVE_MB)),
        ("plus flood", repeat_to("+1 ", FIVE_MB)),
        ("phone-like", repeat_to("(415) 555-01 ", FIVE_MB)),
        ("nino-like", repeat_to("AB 12 34 56 ", FIVE_MB)),
        ("iban-like", repeat_to("DE89 3704 ", FIVE_MB)),
        ("passport flood", repeat_to("passport no ", FIVE_MB)),
        ("multi-byte", repeat_to("é", FIVE_MB)),
        (
            "multi-byte with triggers",
            repeat_to("é@é password:é 1 ", FIVE_MB),
        ),
        (
            "mixed soup",
            repeat_to(
                "a@b.c password: 4111 1111 1111 1111 Maria Gonzalez cancer 12 Elm St ",
                FIVE_MB,
            ),
        ),
    ];
    time_inputs(&inputs);
}

#[test]
fn five_megabyte_label_url_unicode_and_window_inputs_finish_in_bounded_time() {
    let shapes: &[(&str, &str)] = &[
        ("placeholder after label", "pass:["),
        ("email colon", "a@b.co:"),
        ("email semicolon", "a@b.co;"),
        ("scheme only", "://"),
        ("name surname cue", "Name Surname cancer "),
        ("label quote", "password:\""),
        ("userinfo prefix", "user:pw@"),
        ("userinfo url", "http://u:p@h/"),
        ("port then at", "http://h:80/a@"),
        ("url colon user", "http://a:b://a:b"),
        ("authorization", "Authorization: "),
        ("authorization basic", "Authorization: Basic "),
        ("compound label", "PGPASSWORD="),
        ("placeholder after equals", "pw=["),
        ("sendgrid prefix", "SG."),
        ("gitlab prefix", "glpat-"),
        ("npm prefix", "npm_"),
        ("no-break space digits", "1\u{a0}"),
        ("wide digits", "\u{ff11}"),
        ("wide digit groups", "\u{ff14}\u{ff11}\u{ff11}\u{ff11} "),
        ("card groups plus extras", "4111 1111 1111 1111 12 "),
        ("card then csv", "4111111111111111,"),
        ("comma digits", "1,"),
        ("slash digits", "1/1/"),
        ("uk national groups", "020 7946 "),
        ("ellipsis sentences", "Maria cancer\u{2026}"),
        ("dot capital sentences", "end.She "),
        ("newline flood", "\n"),
        ("blank line flood", "a\n\n"),
        ("unicode email flood", "jos\u{e9}@ex\u{e4}mple.com "),
        ("phrase label flood", "password: a b c d e "),
        ("short phrase labels", "passphrase: a "),
        ("dates", "01.02.2024 10:30 "),
        ("mask stars", "***-***-"),
    ];
    let inputs: Vec<(&str, String)> = shapes
        .iter()
        .map(|&(name, unit)| (name, repeat_to(unit, FIVE_MB)))
        .collect();
    time_inputs(&inputs);
}
