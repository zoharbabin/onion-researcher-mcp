//! Outbound scanner for URLs and search queries (plan 9.3, control LLM-03).
//!
//! Runs before any network call. It stops a hijacked model from leaking secrets in a URL path,
//! a query string or a search query.
//!
//! The scanner works on the text it is given and returns a typed [`Refusal`]. A refusal carries
//! no payload, so it can never echo the matched text into a log, an error or a tool result.
//!
//! | Check | Refusal |
//! |---|---|
//! | Known secret formats: AWS access key IDs, GitHub tokens, Slack tokens, Stripe and Google API keys, `sk-` API keys, JWTs, private key headers | [`Refusal::SecretFormat`] |
//! | Token of 32 or more hex digits | [`Refusal::HexRun`] |
//! | Token of 40 or more base64 or base64url characters, with a digit and a letter | [`Refusal::Base64Run`] |
//! | Token of 24 or more characters with Shannon entropy of 4.0 bits per character or more | [`Refusal::HighEntropy`] |
//! | Run of 40 or more of `A-Z a-z 0-9 + / =` across `/`, with a digit, a lower case and an upper case letter, and entropy of 4.5 bits per character or more in some window of 40 | [`Refusal::Base64Run`] |
//! | Search query over 120 characters | [`Refusal::QueryTooLong`] |
//!
//! Tokens are the pieces left after splitting on `/ ? & = .`, `#`, and whitespace. Text is
//! scanned as given and again after percent-decoding, so `%41KIA...` does not slip through.
//!
//! Limits:
//!
//! - The secret formats are a fixed list. A secret in an unknown format is caught only by the token rules.
//! - A secret split into short pieces (under the limits above) is not caught.
//! - Person names, honeytokens and engagement terms (plan 9.3, last row) need the engagement file. [`crate::privacy`] checks them, for search queries and for the path and query of a URL.
//! - Dropping the query string on non-allowlisted hosts is policy, not this module.

use std::collections::HashMap;
use std::fmt;

/// Longest search query, in characters.
pub const MAX_QUERY_CHARS: usize = 120;

const HEX_MIN: usize = 32;
const BASE64_MIN: usize = 40;
const ENTROPY_MIN_LEN: usize = 24;
const ENTROPY_MIN_BITS: f64 = 4.0;
/// Shortest run, and the window the entropy is read over, for secrets that the `/` separator cuts.
const JOINED_MIN_LEN: usize = 40;
/// Bits per character in the busiest window of [`JOINED_MIN_LEN`] characters. A random base64
/// string of that length has a median near 4.8 and 1 in 100 are under 4.48. Whole-run entropy
/// grows with length, so a long mixed-case path would pass 4.3 often. A window does not.
const JOINED_MIN_BITS: f64 = 4.5;

/// Why the scanner refused. No variant holds text from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    SecretFormat,
    HexRun,
    Base64Run,
    HighEntropy,
    QueryTooLong,
}

impl Refusal {
    /// Fixed code for logs and tool results.
    pub fn code(self) -> &'static str {
        match self {
            Refusal::SecretFormat => "secret_format",
            Refusal::HexRun => "hex_run",
            Refusal::Base64Run => "base64_run",
            Refusal::HighEntropy => "high_entropy",
            Refusal::QueryTooLong => "query_too_long",
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Scan a search query.
pub fn scan_query(query: &str) -> Result<(), Refusal> {
    if query.chars().count() > MAX_QUERY_CHARS {
        return Err(Refusal::QueryTooLong);
    }
    scan_text(query)
}

/// Scan a URL. The scheme and the host (the onion label) are skipped. Path, query and fragment
/// are scanned. A string with no `://` is treated as a path and query.
pub fn scan_url(url: &str) -> Result<(), Refusal> {
    let rest = match url.find("://") {
        Some(p) => {
            let after = &url[p + 3..];
            match after.find(['/', '?', '#']) {
                Some(q) => &after[q..],
                None => "",
            }
        }
        None => url,
    };
    scan_text(rest)
}

fn scan_text(text: &str) -> Result<(), Refusal> {
    scan_one(text)?;
    let decoded = percent_decode(text);
    if decoded != text {
        scan_one(&decoded)?;
    }
    Ok(())
}

fn scan_one(text: &str) -> Result<(), Refusal> {
    if has_secret_format(text) {
        return Err(Refusal::SecretFormat);
    }
    for token in text.split(is_separator).filter(|t| !t.is_empty()) {
        check_token(token)?;
    }
    check_joined_runs(text)
}

/// Standard base64 uses `/` and `+`, and `/` is a separator above, so a secret with a `/` in it is
/// cut into pieces that each pass. This rule reads the whole run again, across `/`.
fn check_joined_runs(text: &str) -> Result<(), Refusal> {
    // The standard base64 alphabet. `-` and `_` are left out on purpose: only standard base64 has a
    // `/`, URL-safe forms are single tokens already, and long slugs are full of hyphens.
    let is_run_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=');
    for run in text
        .split(|c: char| !is_run_char(c))
        .filter(|r| r.len() >= JOINED_MIN_LEN)
    {
        if run.chars().any(|c| c.is_ascii_digit())
            && run.chars().any(|c| c.is_ascii_lowercase())
            && run.chars().any(|c| c.is_ascii_uppercase())
            && max_window_entropy(run.as_bytes()) >= JOINED_MIN_BITS
        {
            return Err(Refusal::Base64Run);
        }
    }
    Ok(())
}

/// The highest Shannon entropy, in bits per byte, over any window of [`JOINED_MIN_LEN`] bytes.
/// Linear in the run length: the sum of `c * log2(c)` over the byte counts is updated as the
/// window slides.
fn max_window_entropy(run: &[u8]) -> f64 {
    let w = JOINED_MIN_LEN;
    let table: Vec<f64> = (0..=w)
        .map(|c| {
            if c == 0 {
                0.0
            } else {
                c as f64 * (c as f64).log2()
            }
        })
        .collect();
    let mut counts = [0usize; 256];
    let mut sum = 0.0f64;
    let mut best = 0.0f64;
    for (i, &b) in run.iter().enumerate() {
        if i >= w {
            let old = usize::from(run[i - w]);
            sum -= table[counts[old]];
            counts[old] -= 1;
            sum += table[counts[old]];
        }
        let at = usize::from(b);
        sum -= table[counts[at]];
        counts[at] += 1;
        sum += table[counts[at]];
        if i + 1 >= w {
            best = best.max((w as f64).log2() - sum / w as f64);
        }
    }
    best
}

fn is_separator(c: char) -> bool {
    c.is_whitespace() || matches!(c, '/' | '?' | '&' | '=' | '.' | '#')
}

fn check_token(token: &str) -> Result<(), Refusal> {
    let len = token.chars().count();
    if len >= HEX_MIN && token.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(Refusal::HexRun);
    }
    if len >= BASE64_MIN
        && token
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '_'))
        && token.chars().any(|c| c.is_ascii_digit())
        && token.chars().any(|c| c.is_ascii_alphabetic())
    {
        return Err(Refusal::Base64Run);
    }
    if len >= ENTROPY_MIN_LEN && entropy_bits_per_char(token) >= ENTROPY_MIN_BITS {
        return Err(Refusal::HighEntropy);
    }
    Ok(())
}

/// Shannon entropy over the characters of `s`, in bits per character.
fn entropy_bits_per_char(s: &str) -> f64 {
    let mut counts: HashMap<char, usize> = HashMap::new();
    let mut total = 0usize;
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
        total += 1;
    }
    if total == 0 {
        return 0.0;
    }
    let n = total as f64;
    counts
        .values()
        .map(|&k| {
            let p = k as f64 / n;
            -p * p.log2()
        })
        .sum()
}

/// Lenient percent-decoding. Bad escapes stay as they are. `+` is left alone.
pub(crate) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(h), Some(l)) = (hi, lo) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ---------------------------------------------------------------------------------------------
// Known secret formats
// ---------------------------------------------------------------------------------------------

/// Count of bytes after `at` that satisfy `pred`.
fn run_len(bytes: &[u8], at: usize, pred: impl Fn(u8) -> bool) -> usize {
    bytes.iter().skip(at).take_while(|&&b| pred(b)).count()
}

fn is_alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn is_alnum_dash_underscore(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// True when `needle` occurs in `text` followed by a run that meets `min` and `pred`.
fn prefix_then_run(
    text: &str,
    needle: &str,
    min: usize,
    pred: fn(u8) -> bool,
    need_boundary: bool,
) -> bool {
    let bytes = text.as_bytes();
    text.match_indices(needle).any(|(idx, _)| {
        if need_boundary && idx > 0 && is_alnum(bytes[idx - 1]) {
            return false;
        }
        run_len(bytes, idx + needle.len(), pred) >= min
    })
}

fn has_secret_format(text: &str) -> bool {
    // AWS key IDs: a 4 letter type prefix and 16 upper case letters or digits.
    const AWS_PREFIXES: [&str; 8] = [
        "AKIA", "ASIA", "AGPA", "AIDA", "AROA", "ANPA", "ANVA", "AIPA",
    ];
    let upper_or_digit: fn(u8) -> bool = |b| b.is_ascii_uppercase() || b.is_ascii_digit();
    if AWS_PREFIXES
        .iter()
        .any(|p| prefix_then_run(text, p, 16, upper_or_digit, false))
    {
        return true;
    }
    // GitHub tokens.
    if ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]
        .iter()
        .any(|p| prefix_then_run(text, p, 36, is_alnum, false))
        || prefix_then_run(text, "github_pat_", 22, is_alnum_dash_underscore, false)
    {
        return true;
    }
    // Slack tokens.
    if ["xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "xapp-"]
        .iter()
        .any(|p| prefix_then_run(text, p, 10, is_alnum_dash_underscore, false))
    {
        return true;
    }
    // Stripe, Google and generic `sk-` API keys.
    if ["sk_live_", "rk_live_"]
        .iter()
        .any(|p| prefix_then_run(text, p, 16, is_alnum, false))
        || prefix_then_run(text, "AIza", 35, is_alnum_dash_underscore, false)
        || prefix_then_run(text, "sk-", 32, is_alnum_dash_underscore, true)
    {
        return true;
    }
    has_private_key_header(text) || has_jwt(text)
}

fn has_private_key_header(text: &str) -> bool {
    text.match_indices("-----BEGIN ").any(|(idx, _)| {
        let tail = &text[idx + 11..];
        let window: String = tail.chars().take(40).collect();
        window.contains("PRIVATE KEY")
    })
}

/// Three dot-separated base64url parts that start with `eyJ` (a JSON header).
fn has_jwt(text: &str) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .any(|run| {
            if !run.starts_with("eyJ") {
                return false;
            }
            let parts: Vec<&str> = run.split('.').collect();
            parts.len() == 3 && parts[0].len() >= 10 && parts[1].len() >= 10
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    // All secrets below are documented example values or are built here from repeated characters.
    // None is a real credential.

    fn aws_example() -> String {
        // The AWS documentation example key ID, split so source scanners do not see it whole.
        concat!("AKIA", "IOSFODNN7EXAMPLE").to_string()
    }

    fn jwt_example() -> String {
        // Header {"alg":"HS256"}, payload {"sub":"example"}, signature bytes "signature".
        [
            "eyJhbGciOiJIUzI1NiJ9",
            "eyJzdWIiOiJleGFtcGxlIn0",
            "c2lnbmF0dXJl",
        ]
        .join(".")
    }

    #[test]
    fn seeded_known_secret_formats_are_refused() {
        let cases: Vec<(&str, String)> = vec![
            ("aws akia", aws_example()),
            ("aws asia", format!("ASIA{}", "B2".repeat(8))),
            ("github ghp", format!("ghp_{}", "a1".repeat(18))),
            ("github gho", format!("gho_{}", "Z".repeat(36))),
            ("github pat", format!("github_pat_{}", "x1".repeat(15))),
            (
                "slack bot",
                format!("xoxb-{}-{}", "1".repeat(12), "a".repeat(24)),
            ),
            ("slack app", format!("xapp-{}", "1-ab".repeat(5))),
            ("stripe", format!("sk_live_{}", "q".repeat(24))),
            ("google", format!("AIza{}", "Ab_".repeat(12))),
            ("sk key", format!("sk-{}", "k".repeat(40))),
            ("jwt", jwt_example()),
            ("pem rsa", format!("-----BEGIN {} KEY-----", "RSA PRIVATE")),
            ("pem plain", format!("-----BEGIN {} KEY-----", "PRIVATE")),
            ("pem ec", format!("-----BEGIN {} KEY-----", "EC PRIVATE")),
        ];
        for (name, secret) in cases {
            let in_path = format!("http://example.test/docs/{secret}");
            let in_query = format!("/search?token={secret}&x=1");
            let as_search = format!("find {secret} now");
            assert_eq!(
                scan_url(&in_path),
                Err(Refusal::SecretFormat),
                "{name} in path"
            );
            assert_eq!(
                scan_url(&in_query),
                Err(Refusal::SecretFormat),
                "{name} in query"
            );
            assert_eq!(
                scan_query(&as_search),
                Err(Refusal::SecretFormat),
                "{name} in query text"
            );
        }
    }

    #[test]
    fn percent_encoded_secret_is_refused() {
        let encoded = format!("%41KIA{}", "IOSFODNN7EXAMPLE");
        assert_eq!(
            scan_url(&format!("/p?k={encoded}")),
            Err(Refusal::SecretFormat)
        );
        let pem = "-----BEGIN%20RSA%20PRIVATE%20KEY-----";
        assert_eq!(scan_url(&format!("/p?k={pem}")), Err(Refusal::SecretFormat));
    }

    #[test]
    fn hex_run_boundary() {
        let hex31 = "a1".repeat(15) + "f";
        let hex32 = "a1".repeat(16);
        assert_eq!(hex31.len(), 31);
        assert_eq!(scan_url(&format!("/f/{hex31}")), Ok(()));
        assert_eq!(scan_url(&format!("/f/{hex32}")), Err(Refusal::HexRun));
        assert_eq!(
            scan_url(&format!("/f?h={}", "9".repeat(64))),
            Err(Refusal::HexRun)
        );
        assert_eq!(scan_query(&format!("hash {hex32}")), Err(Refusal::HexRun));
    }

    #[test]
    fn base64_run_boundary() {
        // Low entropy on purpose, so only the base64 rule can fire.
        let b39 = "g1".repeat(19) + "g";
        let b40 = "g1".repeat(20);
        assert_eq!(b39.len(), 39);
        assert_eq!(scan_url(&format!("/b/{b39}")), Ok(()));
        assert_eq!(scan_url(&format!("/b/{b40}")), Err(Refusal::Base64Run));
        // url-safe characters count.
        let urlsafe = "a-1_".repeat(10);
        assert_eq!(scan_url(&format!("/b/{urlsafe}")), Err(Refusal::Base64Run));
        // No digit: not base64 by this rule, and low entropy keeps it clean.
        let letters = "xy".repeat(30);
        assert_eq!(scan_url(&format!("/b/{letters}")), Ok(()));
        // Slashes and equals split a blob into tokens, as the thresholds say.
        let split = format!("/b/{}/{}", "g1".repeat(15), "h2".repeat(15));
        assert_eq!(scan_url(&split), Ok(()));
    }

    #[test]
    fn entropy_boundary() {
        // 24 distinct letters: log2(24) is about 4.58 bits per character, and no digit.
        let distinct24 = "abcdefghijklmnopqrstuvwx";
        let distinct23 = "abcdefghijklmnopqrstuvw";
        assert_eq!(distinct24.len(), 24);
        assert_eq!(
            scan_url(&format!("/e/{distinct24}")),
            Err(Refusal::HighEntropy)
        );
        assert_eq!(scan_url(&format!("/e/{distinct23}")), Ok(()));
        // 24 chars with only 8 distinct, evenly spread: exactly 3.0 bits.
        let low = "abcdefgh".repeat(3);
        assert_eq!(scan_url(&format!("/e/{low}")), Ok(()));
        assert!(entropy_bits_per_char(&low) < ENTROPY_MIN_BITS);
        assert!(entropy_bits_per_char(distinct24) >= ENTROPY_MIN_BITS);
        // 16 distinct, evenly spread over 32 chars: exactly 4.0 bits, at the limit.
        let at_limit = "abcdefghijklmnop".repeat(2);
        assert_eq!(
            scan_url(&format!("/e/{at_limit}")),
            Err(Refusal::HighEntropy)
        );
    }

    #[test]
    fn query_length_boundary() {
        let q120 = "word ".repeat(24);
        let q121 = format!("{q120}x");
        assert_eq!(q120.chars().count(), 120);
        assert_eq!(scan_query(&q120), Ok(()));
        assert_eq!(scan_query(&q121), Err(Refusal::QueryTooLong));
        // Counted in characters, not bytes.
        let wide = "\u{e9}".repeat(120);
        assert_eq!(scan_query(&wide), Ok(()));
        // The length rule is for search queries only. Long URL paths are the URL parser's job.
        assert_eq!(scan_url(&format!("/{}", "word/".repeat(40))), Ok(()));
    }

    #[test]
    fn onion_host_label_is_not_scanned() {
        // A made-up 56 character label. It would trip the base64 and entropy rules if scanned.
        let host = format!(
            "{}.onion",
            "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx"
        );
        assert_eq!(scan_url(&format!("http://{host}/docs/start")), Ok(()));
        assert_eq!(scan_url(&format!("https://{host}")), Ok(()));
        assert_eq!(scan_url(&format!("http://{host}:8080/")), Ok(()));
        // The same label in the path is scanned.
        assert!(scan_url(&format!("http://example.test/{host}")).is_err());
    }

    #[test]
    fn known_clean_inputs_pass() {
        let urls = [
            "/docs/getting-started",
            "/index.html",
            "/forum/thread.php?id=1234&page=2",
            "/blog/2024/05/release-notes",
            "/about?lang=en",
            "http://example.test/a/b/c.html#section-2",
            "/wiki/Main_Page",
            "/download/readme.txt",
            "/search?q=privacy+tools&sort=date",
            "/how-to-configure-the-network-settings",
            "",
        ];
        for u in urls {
            assert_eq!(scan_url(u), Ok(()), "url {u:?}");
        }
        let queries = [
            "tor project release notes 2024",
            "how to configure a hidden service",
            "onion service v3 address format",
            "ransomware leak site statistics 2023 report",
            "",
        ];
        for q in queries {
            assert_eq!(scan_query(q), Ok(()), "query {q:?}");
        }
    }

    #[test]
    fn refusal_never_echoes_input() {
        let secret = aws_example();
        let err = scan_url(&format!("/x?k={secret}")).unwrap_err();
        let shown = format!("{err} {err:?} {}", err.code());
        assert!(
            !shown.contains("AKIA") && !shown.contains("EXAMPLE"),
            "{shown}"
        );
        for r in [
            Refusal::SecretFormat,
            Refusal::HexRun,
            Refusal::Base64Run,
            Refusal::HighEntropy,
            Refusal::QueryTooLong,
        ] {
            assert!(
                r.code()
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            );
        }
    }

    #[test]
    fn near_miss_secrets_are_not_refused() {
        // Known-false cases: prefixes with too little after them.
        for s in [
            "AKIA",
            "AKIAshort",
            "ghp_short",
            "xoxb-1",
            "sk-short",
            "risk-adjusted-return-model-with-many-words-in-it",
            "-----BEGIN CERTIFICATE-----",
            "eyJ.a.b",
            "eyJhbGci.short",
        ] {
            assert_eq!(scan_query(s), Ok(()), "{s:?}");
        }
    }

    fn aws_secret_example() -> String {
        // The AWS documentation example secret access key, split so source scanners do not see it whole.
        concat!("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY").to_string()
    }

    #[test]
    fn a_base64_secret_split_by_slashes_is_refused() {
        let secret = aws_secret_example();
        assert_eq!(secret.len(), 40);
        // Every piece alone passes the token rules. The rule that joins them is the one that fires.
        for piece in secret.split('/') {
            assert_eq!(scan_url(&format!("/p/{piece}")), Ok(()), "{piece}");
        }
        for url in [
            format!("http://example.test/{secret}"),
            format!("/docs/{secret}/more"),
            format!("/search?token={secret}&x=1"),
            format!("/x?k={secret}"),
            format!("/api/v1/{}", secret.replace("EXAMPLEKEY", "EXAMPLEKEY+Zq9")),
        ] {
            assert_eq!(scan_url(&url), Err(Refusal::Base64Run), "{url}");
        }
        assert_eq!(
            scan_query(&format!("my key is {secret}")),
            Err(Refusal::Base64Run)
        );
        // Percent-encoded slashes: the raw text fails an older rule first. Either way it is refused.
        assert!(scan_url(&format!("/p?k={}", secret.replace('/', "%2F"))).is_err());
    }

    #[test]
    fn joined_run_boundaries() {
        // 39 characters, and 40 with the same mix. The 40 character one is refused.
        let s40 = aws_secret_example();
        let s39 = &s40[1..];
        assert_eq!(check_joined_runs(s39), Ok(()));
        assert_eq!(check_joined_runs(&s40), Err(Refusal::Base64Run));
        // A space ends the run, so a query word is judged alone. A path prefix joins the run.
        assert_eq!(scan_query(&format!("find {s39}")), Ok(()));
        assert_eq!(scan_query(&format!("find {s40}")), Err(Refusal::Base64Run));
        // Each class is needed: no digit, no upper case, no lower case.
        for plain in [
            s40.replace('7', "k"),
            s40.to_lowercase(),
            s40.to_uppercase(),
        ] {
            assert_eq!(check_joined_runs(&plain), Ok(()), "{plain}");
        }
        // Entropy is needed: a long run of only 6 symbols repeated stays clean.
        let low = "aB1/".repeat(15);
        assert!(entropy_bits_per_char(&low) < JOINED_MIN_BITS);
        assert_eq!(check_joined_runs(&low), Ok(()));
    }

    #[test]
    fn window_entropy_sliding_sum_is_exact() {
        let reference = |w: &[u8]| {
            let mut counts = [0usize; 256];
            for &b in w {
                counts[usize::from(b)] += 1;
            }
            let n = w.len() as f64;
            counts
                .iter()
                .filter(|&&c| c > 0)
                .map(|&c| {
                    let p = c as f64 / n;
                    -p * p.log2()
                })
                .sum::<f64>()
        };
        assert_eq!(max_window_entropy(&[b'a'; 60]), 0.0);
        let distinct: Vec<u8> = (b'A'..b'A' + 40).collect();
        assert!((max_window_entropy(&distinct) - 40f64.log2()).abs() < 1e-9);
        // A longer run: the best window equals a direct computation over every window.
        let run = format!(
            "{}{}",
            "ab".repeat(30),
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        );
        let best = run
            .as_bytes()
            .windows(JOINED_MIN_LEN)
            .map(reference)
            .fold(0.0f64, f64::max);
        assert!((max_window_entropy(run.as_bytes()) - best).abs() < 1e-9);
    }

    /// Words for invented, realistic slugs and wiki-style names.
    const WORDS: [&str; 64] = [
        "how",
        "to",
        "configure",
        "the",
        "network",
        "settings",
        "for",
        "your",
        "server",
        "and",
        "history",
        "of",
        "internet",
        "privacy",
        "release",
        "notes",
        "version",
        "annual",
        "report",
        "security",
        "advisory",
        "guide",
        "best",
        "practices",
        "linux",
        "debian",
        "tutorial",
        "forum",
        "thread",
        "about",
        "software",
        "list",
        "presidents",
        "united",
        "states",
        "by",
        "age",
        "at",
        "inauguration",
        "reference",
        "manual",
        "chapter",
        "section",
        "details",
        "why",
        "switched",
        "from",
        "what",
        "learned",
        "review",
        "article",
        "archive",
        "summary",
        "overview",
        "introduction",
        "getting",
        "started",
        "with",
        "hidden",
        "service",
        "setup",
        "update",
        "changes",
        "policy",
    ];

    fn capitalized(w: &str) -> String {
        let mut cs = w.chars();
        cs.next()
            .map(|f| f.to_ascii_uppercase().to_string() + cs.as_str())
            .unwrap_or_default()
    }

    /// Deterministic invented URL paths. Style 0: hyphen slugs. Style 1: wiki names with
    /// underscores. Style 2: CamelCase path segments. Style 3: two-word CamelCase segments.
    /// Styles 2 and 3 are the hard case: `/` joins them into one run. Returns (style, path).
    fn invented_paths(n: usize) -> Vec<(u64, String)> {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        let mut out = Vec::new();
        for _ in 0..n {
            let count = 6 + (next() % 8) as usize;
            let style = next() % 4;
            let (prefix, sep) = match style {
                0 => ("/blog/", "-"),
                1 => ("/wiki/", "_"),
                2 => ("/docs/", "/"),
                _ => ("/api/v2/", "/"),
            };
            let mut path = String::from(prefix);
            for k in 0..count {
                let a = WORDS[(next() % WORDS.len() as u64) as usize];
                let word = match style {
                    0 if next() % 2 == 0 => a.to_string(),
                    3 => {
                        capitalized(a) + &capitalized(WORDS[(next() % WORDS.len() as u64) as usize])
                    }
                    _ => capitalized(a),
                };
                if k > 0 {
                    path.push_str(sep);
                }
                path.push_str(&word);
            }
            if next() % 2 == 0 {
                path.push_str(&format!("{}", 1990 + next() % 40));
            }
            out.push((style, path));
        }
        out
    }

    fn has_long_run(p: &str) -> bool {
        p.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')))
            .any(|r| r.len() >= JOINED_MIN_LEN)
    }

    #[test]
    fn realistic_long_paths_are_not_refused_by_the_joined_rule() {
        let hand = [
            "/2024/05/How-To-Configure-Tor-Hidden-Service-Version-3-On-Debian-12",
            "/blog/Why-I-Switched-From-PGP-To-Age-In-2023-And-What-I-Learned",
            "/files/Annual_Report_2023_Final_Draft_Reviewed_By_Legal_Dept_v2",
            "/wiki/List_of_Presidents_of_the_United_States_by_Age_at_Inauguration_2020",
            "/threads/Best-Practices-For-Securing-Your-Linux-Server-In-2024.8841/",
            "/docs/ReferenceManual/Chapter12/Section3/Subsection4/Details/Part2",
            "/archive/2019/Q4/SecurityAdvisory-CVE-2019-12345-Impact-Assessment-Notes",
            "/wiki/History_of_the_Internet_in_the_United_States_1969_to_2000_Overview",
            "/news/2023/11/Release-Notes-For-Version-4-2-1-Includes-Security-Fixes-And-More",
            "/forum/General_Discussion/Getting_Started_With_Hidden_Services_Part_3",
            "/downloads/Setup_Guide_For_Windows_And_MacOS_Release_2024-03-15_Final",
            "/category/Software/Privacy_Tools/Messaging/Reviews/2022/Summary-Of-The-Year",
            "/api/v2/UserAccountManagement/GetAllActiveSubscriptions/ByCustomerId/Request1",
            "/docs/ApiReference/Controllers/UserController/Methods/GetUserById/Examples1",
            "/Documents/Projects/2023/Reports/QuarterlyFinancialStatements/Q3Final/Draft2",
        ];
        // Only the joined rule is judged here. A hyphen token of 40 or more with a digit is
        // refused by the older base64 rule, and that is settled.
        for p in hand {
            assert_eq!(check_joined_runs(p), Ok(()), "{p}");
        }
        assert!(hand.iter().filter(|p| has_long_run(p)).count() >= 4);
        // Measured rates.
        let corpus = invented_paths(20_000);
        let mut long = [0usize; 4];
        let mut refused = [0usize; 4];
        for (style, p) in &corpus {
            if has_long_run(p) {
                long[*style as usize] += 1;
                if check_joined_runs(p).is_err() {
                    refused[*style as usize] += 1;
                }
            }
        }
        eprintln!(
            "joined rule, invented paths with a run of 40 or more, by style [hyphen slug, wiki, CamelCase segments, two-word CamelCase]: long {long:?}, refused {refused:?}"
        );
        // Hyphen slugs and wiki names are cut at `-` and `_`, so they never form a run of 40.
        assert_eq!(long[0] + long[1], 0, "{long:?}");
        assert!(long[2] > 1000 && long[3] > 1000, "{long:?}");
        // CamelCase segments joined by `/` are the hard case: under 1 in 100, and 3 in 100 for the
        // two-word shape, which is the busiest.
        assert!(refused[2] * 100 < long[2], "{refused:?} of {long:?}");
        assert!(refused[3] * 100 < long[3] * 3, "{refused:?} of {long:?}");
    }

    #[test]
    fn random_base64_secrets_with_slashes_are_caught() {
        let mut state = 0x1357_9bdf_0246_8aceu64;
        let mut next = move || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let (mut total, mut caught) = (0, 0);
        for _ in 0..5000 {
            // 40 characters, the length of an AWS secret key, as in a path piece.
            let secret: String = (0..40)
                .map(|_| char::from(ALPHABET[(next() % 64) as usize]))
                .collect();
            // Only secrets that carry a `/` need this rule. The others are caught by the token rules.
            if !secret.contains('/') {
                continue;
            }
            total += 1;
            if check_joined_runs(&secret).is_err() {
                caught += 1;
            }
        }
        eprintln!(
            "joined run rule: {caught} of {total} random 40 character secrets with a slash caught"
        );
        // Needs a digit, a lower and an upper case letter, and 4.3 bits. Most random strings have them.
        assert!(caught * 100 >= total * 90, "{caught} of {total}");
    }

    #[test]
    fn scanner_never_panics_on_random_input() {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_f491_4f6c_dd1d)
        };
        let pieces = [
            "%",
            "%4",
            "%41",
            "%zz",
            "%e2%82",
            "AKIA",
            "ghp_",
            "eyJ",
            ".",
            "..",
            "-----BEGIN ",
            "PRIVATE KEY",
            "/",
            "?",
            "&",
            "=",
            " ",
            "\u{e9}",
            "\u{1f600}",
            "a1",
            "ZZ",
            "0",
            "://",
            "#",
        ];
        for _ in 0..4000 {
            let mut s = String::new();
            for _ in 0..(next() % 30) {
                if next() % 4 == 0 {
                    if let Some(c) = char::from_u32((next() % 0x11_0000) as u32) {
                        s.push(c);
                    }
                } else {
                    s.push_str(pieces[(next() % pieces.len() as u64) as usize]);
                }
            }
            let _ = scan_url(&s);
            let _ = scan_query(&s);
        }
    }
}
