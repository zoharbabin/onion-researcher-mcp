//! Secret shapes glued to preceding letters. A distinctive prefix counts when letters, digits or
//! `_` stand before it. A prefix that is a plain word, or the end of one, keeps its boundary
//! because code and prose hold it. Secret formats are built from parts so no source line looks
//! like a live key.

use super::*;
use crate::test_time::assert_linear;
use std::time::Duration;

const NO_DOMAINS: &[&str] = &[];
const MARK: &str = "[redacted:secret]";

fn standard(s: &str) -> String {
    redact(s, Level::Standard, NO_DOMAINS).text
}

fn strict(s: &str) -> String {
    redact(s, Level::Strict, NO_DOMAINS).text
}

/// Both levels give `want`, and a second pass changes nothing.
fn both_are(input: &str, want: &str) {
    for (level, out) in [("standard", standard(input)), ("strict", strict(input))] {
        assert_eq!(out, want, "{level}: {input:?}");
        assert_eq!(strict(&out), out, "{level}: not idempotent for {input:?}");
        assert_eq!(standard(&out), out, "{level}: not idempotent for {input:?}");
    }
}

/// Both levels leave the text as it is.
fn both_stay(input: &str) {
    assert_eq!(standard(input), input, "standard: {input:?}");
    assert_eq!(strict(input), input, "strict: {input:?}");
}

fn aws() -> String {
    ["AKIA", "IOSFODNN7EXAMPLE"].concat()
}

const BODY: &str = "abcdefghijklmnopqrstuvwxyz0123456789ABCD";

/// Prefixes that are distinctive: they count after letters, digits and `_`.
fn distinctive() -> Vec<(&'static str, String)> {
    vec![
        ("aws AKIA", aws()),
        ("aws ASIA", ["ASIA", "IOSFODNN7EXAMPLE"].concat()),
        ("aws AROA", ["AROA", "IOSFODNN7EXAMPLE"].concat()),
        ("google", ["AIza", BODY].concat()),
        (
            "jwt",
            ["eyJ", "hbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl"].concat(),
        ),
        ("gitlab", ["glpat-", "abcdefghij0123456789"].concat()),
        ("github", ["ghp_", BODY].concat()),
        ("github oauth", ["gho_", BODY].concat()),
        ("slack", ["xoxb-", "1234567890-abcdef"].concat()),
        (
            "sendgrid",
            [
                "SG.",
                "abcdefghijklmnopqrstuv",
                ".",
                "abcdefghijklmnopqrstuvwxyz0123456789abcdefg",
            ]
            .concat(),
        ),
    ]
}

/// Prefixes that are plain words or word endings: they keep the boundary.
fn plain_words() -> Vec<(&'static str, String)> {
    vec![
        (
            "github fine grained",
            ["github_pat_", "abcdefghijklmnopqrstuv0123"].concat(),
        ),
        ("npm", ["npm_", BODY].concat()),
        ("stripe live", ["sk_live_", "abcdefghijklmnop0123"].concat()),
        ("stripe test", ["sk_test_", "abcdefghijklmnop0123"].concat()),
        (
            "stripe restricted",
            ["rk_live_", "abcdefghijklmnop0123"].concat(),
        ),
        (
            "stripe restricted test",
            ["rk_test_", "abcdefghijklmnop0123"].concat(),
        ),
        ("openai style", ["sk-", "abcdefghijklmnopqrstuvwx"].concat()),
    ]
}

#[test]
fn a_distinctive_prefix_counts_after_letters_digits_and_underscore() {
    for (name, secret) in distinctive() {
        for pre in [
            "", "abc", "ABC", "9", "_", "abc_", "x-", "x ", "key=", "\u{e9}",
        ] {
            let input = format!("{pre}{secret}");
            both_are(&input, &format!("{pre}{MARK}"));
            // The same key with text after it, so the span ends where the key ends.
            both_are(
                &format!("{pre}{secret} and more"),
                &format!("{pre}{MARK} and more"),
            );
            assert!(!standard(&input).contains(&secret), "{name}: {pre:?}");
        }
    }
}

#[test]
fn a_plain_word_prefix_counts_at_a_word_start_and_not_inside_a_word() {
    for (name, secret) in plain_words() {
        for pre in ["", " ", "=", "\"", "(", ".", "x ", "key: "] {
            both_are(&format!("{pre}{secret}"), &format!("{pre}{MARK}"));
            assert!(!standard(&format!("{pre}{secret}")).contains(&secret));
        }
        for pre in ["abc", "ABC", "9", "_", "abc_", "use_"] {
            both_stay(&format!("{pre}{secret}"));
            assert!(
                standard(&format!("{pre}{secret}")).contains(&secret),
                "{name}: {pre:?}"
            );
        }
    }
}

#[test]
fn code_and_prose_that_hold_a_plain_word_prefix_stay() {
    for s in [
        "fn test_github_pat_redaction_should_hide_value",
        "use_github_pat_for_authentication_in_workflows",
        "network_test_ConnectionTimeoutHandlerImplementation",
        "task_live_abcdefghijklmnopqrstuvwxyz",
        "artwork_live_abcdefghijklmnopqrstuvwxyz",
        "the pnpm_storedirectoryconfigurationsettingvalue_x",
        "framework_test_authenticationmiddleware_enabled",
        "disk_test_abcdefghijklmnopqrstuvwxyz",
        "risk-assessment-framework-for-small-teams",
        "task-management-dashboard-overview-page",
        "disk-usage-statistics-report-for-march",
        "the pallbearer responsibilities were shared",
        "a standardbearer organizationalcommitments",
        "flagbearer 0123456789abcdefgh",
        "token_bearer abcdefghijklmnopqrst",
    ] {
        both_stay(s);
    }
}

#[test]
fn a_google_key_glued_to_letters_needs_a_digit_in_its_body() {
    let letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHI";
    assert_eq!(letters.len(), 35);
    // A long identifier that holds the prefix is no key.
    both_stay("NormalizeAIzationLayerConfigurationHandlerFactoryImplementation");
    both_stay(&format!("xAIza{letters}"));
    // The same shape at a word start is read, as before, and so is a glued key with a digit.
    both_are(&format!("AIza{letters}"), MARK);
    both_are(&format!("(AIza{letters})"), &format!("({MARK})"));
    both_are(&format!("xAIza{letters}7"), &format!("x{MARK}"));
    both_are(&format!("x_AIza{}9", &letters[1..]), &format!("x_{MARK}"));
}

#[test]
fn a_private_key_header_and_a_password_hash_count_after_letters() {
    let pem = [
        "-----BEGIN ",
        "PRIVATE KEY-----\nQUJD\n-----END ",
        "PRIVATE KEY-----",
    ]
    .concat();
    let bcrypt = [
        "$2b$12$",
        "abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234",
    ]
    .concat();
    for pre in ["abc", "9", "_"] {
        both_are(&format!("{pre}{pem}"), &format!("{pre}{MARK}"));
        both_are(&format!("{pre}{bcrypt}"), &format!("{pre}{MARK}"));
    }
}

#[test]
fn a_bearer_credential_counts_at_a_word_start() {
    let token = "abcdefghijklmnop0123";
    for pre in ["", " ", "\"", ": "] {
        assert_eq!(
            standard(&format!("{pre}Bearer {token}")),
            format!("{pre}Bearer {MARK}"),
            "{pre:?}"
        );
        assert_eq!(
            strict(&format!("{pre}Bearer {token}")),
            format!("{pre}{MARK}"),
            "{pre:?}"
        );
    }
    for pre in ["x", "9", "_", "x_"] {
        both_stay(&format!("{pre}Bearer {token}"));
    }
}

#[test]
fn shapes_that_are_not_keys_stay_when_glued() {
    for s in [
        // Too short for the shape.
        "abcAKIAIOSFODNN7EXAMPL",
        "abcAIzaabcdefghij",
        "abcghp_abcdefghij0123",
        "abcxoxb-123",
        "abcSG.abcdefghijklmnopqrstuv.abc",
        "abceyJ.abc.def",
        "abceyJhbGciOiJIUzI1NiJ9 without dots",
        // A prefix with another letter case or spelling.
        "abcakiaiosfodnn7example",
        "abcAKIBIOSFODNN7EXAMPLE",
        "abcGhp_abcdefghijklmnopqrstuvwxyz0123456789",
        // A card is a plain digit run: inside a longer token it is not read.
        "ref4111111111111111",
        "4111111111111111x",
    ] {
        both_stay(s);
    }
}

#[test]
fn an_aws_key_id_is_masked_whatever_follows_it() {
    let id = aws();
    for post in [
        "and",
        "X",
        "9",
        "_",
        "wJalrXUtnFEMI/K7MDENG",
        "ABCDEFGHIJKLMNOP",
    ] {
        both_are(&format!("{id}{post}"), &format!("{MARK}{post}"));
        both_are(&format!("abc{id}{post}"), &format!("abc{MARK}{post}"));
    }
    // An id one capital short is no id.
    both_stay("AKIAIOSFODNN7EXAMPL");
}

#[test]
fn a_key_after_a_failed_run_is_still_found() {
    let aws = aws();
    // A JWT scan that fails reads a run of base64url characters. A key glued inside it counts.
    both_are(
        &format!("eyJabcdefghijklmnop{aws} tail"),
        &format!("eyJabcdefghijklmnop{MARK} tail"),
    );
    both_are(
        &format!("eyJabcdefghijklmnop.abc.{aws} tail"),
        &format!("eyJabcdefghijklmnop.abc.{MARK} tail"),
    );
    // The same for a SendGrid prefix with no second part.
    both_are(
        &format!("SG.abcdefghijklmnopqrstuvwx{aws} tail"),
        &format!("SG.abcdefghijklmnopqrstuvwx{MARK} tail"),
    );
    // A second JWT after a failed first one is read.
    let jwt = ["eyJ", "hbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl"].concat();
    both_are(&format!("eyJabc. {jwt}"), &format!("eyJabc. {MARK}"));
    both_are(&format!("eyJabc.{jwt}"), &format!("eyJabc.{MARK}"));
}

#[test]
fn a_key_after_a_dollar_prefix_that_is_no_hash_is_still_found() {
    let aws = aws();
    let ghp = ["ghp_", BODY].concat();
    let bcrypt = [
        "$2b$12$",
        "abcdefghijklmnopqrstuuabcdefghijklmnopqrstuvwxyz01234",
    ]
    .concat();
    for (input, want) in [
        (format!("${aws}"), format!("${MARK}")),
        (format!("$5${aws}"), format!("$5${MARK}")),
        (format!("cost $5${aws}"), format!("cost $5${MARK}")),
        (format!("a$b$c{aws}"), format!("a$b$c{MARK}")),
        (format!("$x$a/{ghp}"), format!("$x$a/{MARK}")),
        (format!("$6$salt${aws}"), format!("$6$salt${MARK}")),
        (format!("$a$b,{aws}"), format!("$a$b,{MARK}")),
        // A real hash behind a prefix that is no hash is read too.
        (format!("$x${bcrypt}"), format!("$x${MARK}")),
        (format!("$5${bcrypt} end"), format!("$5${MARK} end")),
    ] {
        both_are(&input, &want);
    }
}

fn time_flood(name: &str, flood: &str) {
    let eighth = flood.get(..flood.len() / 8).unwrap_or_default();
    let mut len = 0;
    assert_linear(
        name,
        Duration::from_millis(500),
        || {
            standard(eighth);
        },
        || len = standard(flood).len(),
    );
    assert!(len <= flood.len(), "{name}");
}

#[test]
fn a_flood_of_failed_jwt_prefixes_is_read_in_linear_time() {
    // One run of base64url characters with an `eyJ` every three bytes and no dot. Each `eyJ`
    // would read the rest of the run again without the dead end that the first failure sets.
    let flood = "eyJ".repeat(30_000);
    let start = std::time::Instant::now();
    let out = standard(&flood);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(out, flood);
    let out = standard(&format!("{flood}{}", aws()));
    assert!(
        out.ends_with(MARK),
        "the key at the end of the run is found"
    );
}

#[test]
fn a_flood_of_key_prefixes_glued_to_each_other_is_read_in_linear_time() {
    // Each prefix is glued to the one before it, so each one starts a scan. The scan of the
    // capitals after a prefix stops at 16 bytes, whatever the run is.
    for unit in ["AKIA", "ASIA0", "AKIA9", "AKIAA"] {
        time_flood(unit, &unit.repeat(20_000));
    }
}

#[test]
fn a_flood_of_dollar_prefixes_is_read_in_linear_time() {
    // About 1 MB each. A scan that fails resumes at the next byte, so each `$` must cost a
    // bounded amount: a known id stops at the seventh `$`, and an unknown id stops at once.
    for unit in [
        "$5",
        "$5$",
        "$6$a$",
        "$a$",
        "$2b$12$",
        "$y$j9T$",
        "$1$",
        "$apr1$",
        "$argon2id$",
        "$5$5$a",
        "$$",
        "$5$a$5$a$5$a$",
    ] {
        let flood = unit.repeat(1_000_000 / unit.len());
        time_flood(unit, &flood);
        // A key after the flood is found.
        let out = standard(&format!("{flood}{}", aws()));
        assert!(out.ends_with(MARK), "{unit}");
    }
}

/// 16 capitals and digits for the body of a key id, with a digit.
const BODY16_DIGIT: &str = "Q2Z3R4T5Y6U7I8O9";
const BODY16_LETTERS: &str = "QWERTYUIOPASDFGH";

#[test]
fn ordinary_word_prefixes_need_a_digit_and_a_clean_end_when_glued() {
    for (input, want) in [
        // A key id at a word start, followed by no letter or digit.
        (format!("ASIA{BODY16_DIGIT}"), MARK.to_owned()),
        (format!("ACCA{BODY16_LETTERS}"), MARK.to_owned()),
        (format!("id: AGPA{BODY16_LETTERS}."), format!("id: {MARK}.")),
        // Glued before, ends clean, a digit in the body.
        (format!("xASIA{BODY16_DIGIT}"), format!("x{MARK}")),
        (format!("xACCA{BODY16_DIGIT} end"), format!("x{MARK} end")),
        // At a word start and followed by a secret key: `ASIA` only, with a digit.
        (
            format!("ASIA{BODY16_DIGIT}wJalrXUtn"),
            format!("{MARK}wJalrXUtn"),
        ),
        // The other prefixes are masked in every case.
        (format!("xxAKIA{BODY16_LETTERS}yy"), format!("xx{MARK}yy")),
        (format!("xxAROA{BODY16_LETTERS}yy"), format!("xx{MARK}yy")),
    ] {
        both_are(&input, &want);
    }
    for s in [
        // Words and report names that start with a prefix.
        "ASIAPACIFICMARKETREPORT",
        "AGPAREPORT20241231ABCD",
        "TOTALACCA2024REVENUEFIGURESX9",
        // Glued before and no digit in the body (ASIA, ACCA, AGPA, AIDA).
        "xASIAQWERTYUIOPASDFGH",
        "xACCAQWERTYUIOPASDFGH",
        "xAGPAQWERTYUIOPASDFGH",
        "xAIDAQWERTYUIOPASDFGH",
        // Glued before and followed by a letter or digit.
        "xACCAQ2Z3R4T5Y6U7I8O9Z",
        "xASIAQ2Z3R4T5Y6U7I8O9Z",
        // At a word start and followed by a letter or digit: only `ASIA` with a digit counts.
        "ACCAQ2Z3R4T5Y6U7I8O9Z",
        "AGPAQ2Z3R4T5Y6U7I8O9Z",
        "AIDAQ2Z3R4T5Y6U7I8O9Z",
        "ASIAQWERTYUIOPASDFGHZ",
    ] {
        both_stay(s);
    }
}

/// A small generator, so the test needs no crate and gives the same digests on every run.
struct Xorshift(u64);

impl Xorshift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn hex(&mut self, n: usize) -> String {
        (0..n)
            .map(|_| char::from(b"0123456789ABCDEF"[(self.next() % 16) as usize]))
            .collect()
    }
}

#[test]
fn an_uppercase_hex_digest_is_never_read_as_a_key_id() {
    let mut rng = Xorshift(0x9E37_79B9_7F4A_7C15);
    // 10 000 random digests of each common length. Chance gives a few `ACCA` with 16 hex digits
    // behind it. The forced ones below put `ACCA` where it ends the run, the worst case.
    for len in [32, 40, 64] {
        for _ in 0..10_000 {
            let digest = rng.hex(len);
            assert_eq!(standard(&digest), digest, "{digest}");
        }
    }
    for (head, tail) in [(12, 16), (20, 16), (44, 16)] {
        let digest = format!("{}ACCA{}", rng.hex(head), rng.hex(tail));
        both_stay(&digest);
        both_stay(&format!("sha: {digest} end"));
        both_stay(&format!("{digest}{}", rng.hex(12)));
    }
    // A hex run of 31 is no digest: the id at its end is read (32 stays, see above).
    let short = format!("{}ACCA{}", rng.hex(11), rng.hex(16));
    assert_eq!(short.len(), 31);
    assert_ne!(standard(&short), short);
    // A run with one letter that is not a hex digit is no digest.
    let near = format!("G{}ACCA{}", "0123456789ABCDEF0123", "0123456789ABCDEF");
    assert_ne!(standard(&near), near);
}

#[test]
fn a_glued_google_key_needs_a_body_of_35_characters() {
    // 34 characters, with a digit: one short.
    let short = "abcdefghij0123456789ABCDEFGHIJKLMN";
    assert_eq!(short.len(), 34);
    for s in [
        format!("xAIza{short}"),
        format!("AIza{short}"),
        format!("xAIza{}", &short[..20]),
        format!("(AIza{})", &short[..25]),
    ] {
        both_stay(&s);
    }
    both_are(&format!("xAIza{short}Z"), &format!("x{MARK}"));
}

fn time_tokens(name: &str, flood: &str) {
    let eighth = flood.get(..flood.len() / 8).unwrap_or_default();
    let run = |text: &str| detect_tokens(text, &mut Vec::new());
    assert_linear(
        name,
        Duration::from_millis(500),
        || run(eighth),
        || run(flood),
    );
}

#[test]
fn a_flood_of_every_glued_prefix_is_read_in_linear_time() {
    let mb = 1_000_000;
    let letters52 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
    let mut units: Vec<String> = Vec::new();
    // A Google prefix with no digit in its body, in every form of glue, and with short bodies.
    for pre in ["", "x", "a", "9", "_", "-", "A", "AIza"] {
        for body in [
            letters52,
            &letters52[..34],
            &letters52[..20],
            &letters52[..8],
        ] {
            units.push(format!("{pre}AIza{body}"));
        }
    }
    // The other glued prefixes, alone and with a body that fails.
    for p in [
        "AKIA",
        "ASIA",
        "ACCA",
        "AGPA",
        "AKIAQWERTYUIOPASDFGH",
        "ASIAQ2Z3R4T5Y6U7I8O9",
        "ACCA0123456789ABCDEF",
        "ghp_",
        "gho_",
        "xoxb-",
        "glpat-",
        "SG.",
        "SG.abcdefghijklmnopqrstuvwxyz.",
        "eyJ",
        "eyJabcdefghijklmnop.",
        "eyJabcdefghijklmnop.abcdef.",
    ] {
        for pre in ["x", "9", "_"] {
            units.push(format!("{pre}{p}abc"));
        }
    }
    for unit in units {
        time_tokens(&unit, &unit.repeat(mb / unit.len()));
    }
    // The whole redactor on the Google flood, once.
    let flood = format!("xAIza{letters52}").repeat(mb / (5 + letters52.len()));
    let start = std::time::Instant::now();
    assert_eq!(standard(&flood), flood);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
}
