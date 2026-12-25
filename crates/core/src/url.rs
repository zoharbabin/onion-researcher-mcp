//! Request URL parsing for onion targets (plan 7.2).
//!
//! Accepted shape: `http|https://<v3 onion host>[:port][/path][?query][#fragment]`,
//! at most 512 bytes. The parser is hand written and strict.
//!
//! Rules:
//!
//! - Scheme is `http` or `https`, any case. The default ports are 80 and 443.
//!   Any other port is kept in the parsed value. This module does not judge it.
//!   The policy layer allows it only when the allowlist entry names it.
//! - The input must be ASCII with no control characters, whitespace or
//!   backslashes anywhere, fragment included. Send other bytes percent-encoded.
//! - Credentials (`@` in the authority) are refused. An `@` in the path is fine.
//! - A fragment is dropped. It never leaves the process, so it is not an error.
//!   The limit applies to the input as given, fragment included.
//! - A path that is empty becomes `/`. A `%` must be followed by two hex digits.
//! - The host follows the `address` rules: case folds to lower, one trailing dot
//!   is dropped.
//! - The canonical form (`Display`) omits a default port and fits the limit too.

use core::fmt;

use crate::address::{AddressError, OnionAddress};

/// Longest accepted URL, in bytes.
pub const MAX_URL_BYTES: usize = 512;

/// Why a URL was refused. Carries no input text, so it is safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlError {
    /// Empty input.
    Empty,
    /// More than 512 bytes, as given or in canonical form.
    TooLong,
    /// A byte of 0x80 or more.
    NonAscii,
    /// A control character, space, tab, newline, DEL or backslash.
    ForbiddenCharacter,
    /// No `scheme:` in front.
    MissingScheme,
    /// A scheme other than `http` or `https`.
    BadScheme,
    /// The scheme is not followed by `//`.
    MissingAuthority,
    /// `@` in the authority.
    Credentials,
    /// No host between `//` and the next `/`, `?`, `#` or `:`.
    EmptyHost,
    /// The port is empty, not decimal, has a leading zero, is 0, or above 65535.
    BadPort,
    /// A `%` not followed by two hex digits.
    BadPercentEncoding,
    /// The host is not a valid v3 onion host.
    Host(AddressError),
}

impl fmt::Display for UrlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("empty URL"),
            Self::TooLong => f.write_str("URL is longer than 512 bytes"),
            Self::NonAscii => f.write_str("URL is not ASCII"),
            Self::ForbiddenCharacter => {
                f.write_str("URL has a control character, whitespace or backslash")
            }
            Self::MissingScheme => f.write_str("URL has no scheme"),
            Self::BadScheme => f.write_str("URL scheme is not http or https"),
            Self::MissingAuthority => f.write_str("URL scheme is not followed by //"),
            Self::Credentials => f.write_str("URL has credentials"),
            Self::EmptyHost => f.write_str("URL has no host"),
            Self::BadPort => f.write_str("URL port is not valid"),
            Self::BadPercentEncoding => f.write_str("URL has a bad percent escape"),
            Self::Host(e) => write!(f, "URL host: {e}"),
        }
    }
}

impl core::error::Error for UrlError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Host(e) => Some(e),
            _ => None,
        }
    }
}

impl From<AddressError> for UrlError {
    fn from(e: AddressError) -> Self {
        Self::Host(e)
    }
}

/// The two schemes a request may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
        }
    }

    /// 80 for `http`, 443 for `https`.
    pub fn default_port(self) -> u16 {
        match self {
            Self::Http => 80,
            Self::Https => 443,
        }
    }
}

/// A parsed request URL. Fields are read only, so every value is valid.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OnionUrl {
    scheme: Scheme,
    host: OnionAddress,
    port: u16,
    path_and_query: String,
}

impl OnionUrl {
    /// Parse and validate a URL. See the module docs for the rules.
    pub fn parse(input: &str) -> Result<Self, UrlError> {
        if input.is_empty() {
            return Err(UrlError::Empty);
        }
        if input.len() > MAX_URL_BYTES {
            return Err(UrlError::TooLong);
        }
        if !input.is_ascii() {
            return Err(UrlError::NonAscii);
        }
        if input
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
        {
            return Err(UrlError::ForbiddenCharacter);
        }

        let (scheme, rest) = split_scheme(input)?;
        let rest = rest.strip_prefix("//").ok_or(UrlError::MissingAuthority)?;
        // The fragment never leaves the process. Drop it.
        let rest = rest.split_once('#').map_or(rest, |(before, _)| before);
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);

        if authority.contains('@') {
            return Err(UrlError::Credentials);
        }
        let (host_text, port_text) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if host_text.is_empty() {
            return Err(UrlError::EmptyHost);
        }
        let host = OnionAddress::parse(host_text)?;
        let port = match port_text {
            Some(p) => parse_port(p)?,
            None => scheme.default_port(),
        };

        check_percent_escapes(tail)?;
        let path_and_query = if tail.starts_with('/') {
            tail.to_owned()
        } else {
            format!("/{tail}")
        };

        let url = Self {
            scheme,
            host,
            port,
            path_and_query,
        };
        if url.to_string().len() > MAX_URL_BYTES {
            return Err(UrlError::TooLong);
        }
        Ok(url)
    }

    pub fn scheme(&self) -> Scheme {
        self.scheme
    }

    pub fn host(&self) -> &OnionAddress {
        &self.host
    }

    /// The port to dial. The scheme default when the input had none.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// True when the port is 80 for `http` or 443 for `https`.
    /// `http://<host>:443/` is not default: the policy layer must see it.
    pub fn has_default_port(&self) -> bool {
        self.port == self.scheme.default_port()
    }

    /// Path then optional `?query`. Always starts with `/`. No fragment.
    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }

    /// The URL that `reference` names, with this URL as the base (RFC 3986 section 5.2), then
    /// parsed by [`OnionUrl::parse`] like any other URL. A reference with no scheme and no `//`
    /// stays on the scheme, host and port of the base, and `..` stops at the root.
    pub fn resolve(&self, reference: &str) -> Result<Self, UrlError> {
        // Before any `..` removes a segment: a browser reads `\` as `/`, so a segment that holds
        // one can name another host.
        if !reference.is_ascii()
            || reference
                .bytes()
                .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
        {
            return Err(UrlError::ForbiddenCharacter);
        }
        if !matches!(split_scheme(reference), Err(UrlError::MissingScheme)) {
            return Self::parse(reference);
        }
        if reference.starts_with("//") {
            return Self::parse(&format!("{}:{reference}", self.scheme.as_str()));
        }
        let reference = reference.split_once('#').map_or(reference, |(r, _)| r);
        let (path, query) = split_query(reference);
        let (base_path, base_query) = split_query(&self.path_and_query);
        let (path, query) = if path.is_empty() {
            (base_path.to_owned(), query.or(base_query))
        } else if path.starts_with('/') {
            (remove_dot_segments(path), query)
        } else {
            // The base path starts with `/`, so it has a last `/` to merge at.
            let dir = base_path.rsplit_once('/').map_or("", |(dir, _)| dir);
            (remove_dot_segments(&format!("{dir}/{path}")), query)
        };
        let mark = if query.is_some() { "?" } else { "" };
        Self::parse(&format!(
            "{}://{}:{}{path}{mark}{}",
            self.scheme.as_str(),
            self.host,
            self.port,
            query.unwrap_or("")
        ))
    }
}

fn split_query(text: &str) -> (&str, Option<&str>) {
    match text.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (text, None),
    }
}

/// RFC 3986 section 5.2.4 for a path that starts with `/`. `.` and `..` segments are removed,
/// and `..` at the root stays at the root.
fn remove_dot_segments(path: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let mut segments = path.split('/').skip(1).peekable();
    while let Some(segment) = segments.next() {
        match segment {
            "." | ".." => {
                if segment == ".." {
                    kept.pop();
                }
                // A dot segment at the end names a directory, so the `/` stays.
                if segments.peek().is_none() {
                    kept.push("");
                }
            }
            _ => kept.push(segment),
        }
    }
    format!("/{}", kept.join("/"))
}

/// Canonical form: lower case scheme and host, no default port, no fragment.
impl fmt::Display for OnionUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}://{}", self.scheme.as_str(), self.host)?;
        if !self.has_default_port() {
            write!(f, ":{}", self.port)?;
        }
        f.write_str(&self.path_and_query)
    }
}

fn split_scheme(input: &str) -> Result<(Scheme, &str), UrlError> {
    let (name, rest) = input.split_once(':').ok_or(UrlError::MissingScheme)?;
    // Only a real scheme name counts as one. `/x` or `[::1]:80` do not.
    let is_name = name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !is_name {
        return Err(UrlError::MissingScheme);
    }
    if name.eq_ignore_ascii_case("http") {
        Ok((Scheme::Http, rest))
    } else if name.eq_ignore_ascii_case("https") {
        Ok((Scheme::Https, rest))
    } else {
        Err(UrlError::BadScheme)
    }
}

/// Digits only, no leading zero, 1 to 65535.
fn parse_port(text: &str) -> Result<u16, UrlError> {
    if text.is_empty()
        || text.len() > 5
        || text.starts_with('0')
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(UrlError::BadPort);
    }
    text.parse::<u16>().map_err(|_| UrlError::BadPort)
}

fn check_percent_escapes(text: &str) -> Result<(), UrlError> {
    let bytes = text.as_bytes();
    for (i, _) in bytes.iter().enumerate().filter(|(_, b)| **b == b'%') {
        let ok = bytes
            .get(i + 1..i + 3)
            .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit));
        if !ok {
            return Err(UrlError::BadPercentEncoding);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

    fn ok(input: &str) -> OnionUrl {
        match OnionUrl::parse(input) {
            Ok(u) => u,
            Err(e) => panic!("{input:?} refused: {e:?}"),
        }
    }

    fn err(input: &str) -> UrlError {
        match OnionUrl::parse(input) {
            Ok(u) => panic!("{input:?} accepted as {u}"),
            Err(e) => e,
        }
    }

    /// The examples of RFC 3986 sections 5.4.1 and 5.4.2, with an onion host as `a`.
    #[test]
    fn resolves_the_examples_of_rfc_3986() {
        let base = ok(&format!("http://{HOST}/b/c/d;p?q"));
        for (reference, want) in [
            ("g", "/b/c/g"),
            ("./g", "/b/c/g"),
            ("g/", "/b/c/g/"),
            ("/g", "/g"),
            ("?y", "/b/c/d;p?y"),
            ("g?y", "/b/c/g?y"),
            ("#s", "/b/c/d;p?q"),
            ("g#s", "/b/c/g"),
            ("g?y#s", "/b/c/g?y"),
            (";x", "/b/c/;x"),
            ("g;x", "/b/c/g;x"),
            ("g;x?y#s", "/b/c/g;x?y"),
            ("", "/b/c/d;p?q"),
            (".", "/b/c/"),
            ("./", "/b/c/"),
            ("..", "/b/"),
            ("../", "/b/"),
            ("../g", "/b/g"),
            ("../..", "/"),
            ("../../", "/"),
            ("../../g", "/g"),
            ("../../../g", "/g"),
            ("../../../../g", "/g"),
            ("/./g", "/g"),
            ("/../g", "/g"),
            ("g.", "/b/c/g."),
            (".g", "/b/c/.g"),
            ("g..", "/b/c/g.."),
            ("..g", "/b/c/..g"),
            ("./../g", "/b/g"),
            ("./g/.", "/b/c/g/"),
            ("g/./h", "/b/c/g/h"),
            ("g/../h", "/b/c/h"),
            ("g;x=1/./y", "/b/c/g;x=1/y"),
            ("g;x=1/../y", "/b/c/y"),
            ("g?y/./x", "/b/c/g?y/./x"),
            ("g?y/../x", "/b/c/g?y/../x"),
            ("g#s/./x", "/b/c/g"),
            ("g#s/../x", "/b/c/g"),
        ] {
            let got = base.resolve(reference).unwrap();
            assert_eq!(got.path_and_query(), want, "{reference:?}");
            assert_eq!((got.host(), got.port()), (base.host(), 80), "{reference:?}");
        }
        // A reference with its own authority or scheme is read as such, never as a path.
        let other = ok(&format!("http://{HOST}:8080/x"));
        assert_eq!(base.resolve(&format!("//{HOST}:8080/x")).unwrap(), other);
        assert_eq!(
            base.resolve(&format!("http://{HOST}:8080/x")).unwrap(),
            other
        );
    }

    #[test]
    fn resolving_never_leaves_the_base_origin_and_refuses_what_parse_refuses() {
        let base = ok(&format!("https://{HOST}:8443/dir/page"));
        // Text that looks like another host stays in the path.
        for reference in [
            "../../..//evil.example/x",
            "/..//evil.example/x",
            "./@evil.example/",
            "..%2f..%2f@evil.example",
            "?next=//evil.example/",
        ] {
            let got = base.resolve(reference).unwrap();
            assert_eq!(
                (got.scheme(), got.host(), got.port()),
                (Scheme::Https, base.host(), 8443),
                "{reference:?}"
            );
        }
        for reference in [
            "a b".to_owned(),
            "a\\b".to_owned(),
            // Refused before a `..` could remove the segment that holds it.
            "/\\evil.example/..".to_owned(),
            "\\/evil.example/../..".to_owned(),
            "g/\u{1}/..".to_owned(),
            "a b/..".to_owned(),
            "caf\u{e9}".to_owned(),
            "bad%zz".to_owned(),
            "x".repeat(MAX_URL_BYTES),
            "mailto:a@example.com".to_owned(),
            "javascript:alert(1)".to_owned(),
            "//evil.example/x".to_owned(),
            "http:g".to_owned(),
        ] {
            assert!(base.resolve(&reference).is_err(), "{reference:?}");
        }
    }

    #[test]
    fn plain_urls() {
        let u = ok(&format!("http://{HOST}/"));
        assert_eq!(u.scheme(), Scheme::Http);
        assert_eq!(u.host().host(), HOST);
        assert_eq!(u.port(), 80);
        assert!(u.has_default_port());
        assert_eq!(u.path_and_query(), "/");

        let u = ok(&format!("https://{HOST}/a/b.html?x=1&y=2"));
        assert_eq!(u.scheme(), Scheme::Https);
        assert_eq!(u.port(), 443);
        assert!(u.has_default_port());
        assert_eq!(u.path_and_query(), "/a/b.html?x=1&y=2");
        assert_eq!(u.to_string(), format!("https://{HOST}/a/b.html?x=1&y=2"));
    }

    #[test]
    fn empty_path_becomes_slash() {
        for (input, want) in [
            (format!("http://{HOST}"), "/"),
            (format!("http://{HOST}?q=1"), "/?q=1"),
            (format!("http://{HOST}#top"), "/"),
            (format!("http://{HOST}:8080"), "/"),
        ] {
            assert_eq!(ok(&input).path_and_query(), want, "{input}");
        }
    }

    #[test]
    fn scheme_and_host_case_fold() {
        let u = ok(&format!("HTTP://{}/Path", HOST.to_ascii_uppercase()));
        assert_eq!(u.to_string(), format!("http://{HOST}/Path"));
        let u = ok(&format!("HtTpS://{HOST}"));
        assert_eq!(u.scheme(), Scheme::Https);
    }

    #[test]
    fn trailing_dot_host_is_normalized() {
        let u = ok(&format!("http://{HOST}./x"));
        assert_eq!(u.host().host(), HOST);
        assert!(matches!(
            err(&format!("http://{HOST}../x")),
            UrlError::Host(AddressError::TrailingDot)
        ));
    }

    #[test]
    fn ports() {
        let u = ok(&format!("http://{HOST}:80/"));
        assert!(u.has_default_port());
        assert_eq!(u.to_string(), format!("http://{HOST}/"));
        let u = ok(&format!("https://{HOST}:443/"));
        assert!(u.has_default_port());
        assert_eq!(u.to_string(), format!("https://{HOST}/"));

        for (input, port) in [
            (format!("http://{HOST}:8080/x"), 8080),
            (format!("http://{HOST}:443/x"), 443),
            (format!("https://{HOST}:80/x"), 80),
            (format!("http://{HOST}:1"), 1),
            (format!("http://{HOST}:65535/"), 65535),
        ] {
            let u = ok(&input);
            assert_eq!(u.port(), port, "{input}");
            assert!(!u.has_default_port(), "{input}");
            assert!(u.to_string().contains(&format!(":{port}")), "{input}");
        }
    }

    #[test]
    fn bad_ports() {
        for p in [
            "", "0", "00", "080", "65536", "99999", "100000", "-1", "+80", "8o", "80:90", " 80",
            "0x50", "٨٠",
        ] {
            let got = OnionUrl::parse(&format!("http://{HOST}:{p}/"));
            assert!(
                matches!(
                    got,
                    Err(UrlError::BadPort | UrlError::NonAscii | UrlError::ForbiddenCharacter)
                ),
                "port {p:?}: {got:?}"
            );
        }
        assert_eq!(err(&format!("http://{HOST}:/")), UrlError::BadPort);
        assert_eq!(err(&format!("http://{HOST}:65536/")), UrlError::BadPort);
    }

    #[test]
    fn odd_schemes() {
        for (input, want) in [
            (format!("ftp://{HOST}/"), UrlError::BadScheme),
            (format!("file://{HOST}/"), UrlError::BadScheme),
            (format!("gopher://{HOST}/"), UrlError::BadScheme),
            (format!("ws://{HOST}/"), UrlError::BadScheme),
            (format!("javascript:alert(1)//{HOST}"), UrlError::BadScheme),
            (format!("data:text/html,{HOST}"), UrlError::BadScheme),
            (format!("httpx://{HOST}/"), UrlError::BadScheme),
            (format!("http+x://{HOST}/"), UrlError::BadScheme),
            (format!("{HOST}/path"), UrlError::MissingScheme),
            (format!("//{HOST}/path"), UrlError::MissingScheme),
            (format!("/{HOST}"), UrlError::MissingScheme),
            (format!("{HOST}:80/path"), UrlError::MissingScheme),
            (format!("://{HOST}/"), UrlError::MissingScheme),
            (format!("1http://{HOST}/"), UrlError::MissingScheme),
            (format!("http:{HOST}"), UrlError::MissingAuthority),
            (format!("http:/{HOST}"), UrlError::MissingAuthority),
            (format!("http:///{HOST}"), UrlError::EmptyHost),
            (format!("http:\\\\{HOST}"), UrlError::ForbiddenCharacter),
            ("http".to_owned(), UrlError::MissingScheme),
            ("http:".to_owned(), UrlError::MissingAuthority),
        ] {
            assert_eq!(err(&input), want, "{input}");
        }
    }

    #[test]
    fn empty_host() {
        for input in [
            "http://",
            "http:///",
            "http://:80/",
            "http://?q",
            "http://#f",
        ] {
            assert_eq!(err(input), UrlError::EmptyHost, "{input}");
        }
        assert_eq!(err(""), UrlError::Empty);
    }

    #[test]
    fn credentials_are_refused() {
        for input in [
            format!("http://user@{HOST}/"),
            format!("http://user:pw@{HOST}/"),
            format!("http://:@{HOST}/"),
            format!("http://@{HOST}/"),
            format!("http://{HOST}@{HOST}/"),
            format!("http://{HOST}:80@{HOST}/"),
            format!("http://{HOST}@evil.example/"),
            format!("http://{HOST}:pw@{HOST}:80/"),
        ] {
            assert_eq!(err(&input), UrlError::Credentials, "{input}");
        }
        // An `@` after the authority is plain path or query text.
        assert_eq!(
            ok(&format!("http://{HOST}/@user")).path_and_query(),
            "/@user"
        );
        assert_eq!(
            ok(&format!("http://{HOST}/?a=b@c")).path_and_query(),
            "/?a=b@c"
        );
    }

    #[test]
    fn host_errors_come_from_the_address_rules() {
        let label = &HOST[..56];
        for (input, want) in [
            ("http://example.com/".to_owned(), AddressError::NotOnion),
            ("http://127.0.0.1/".to_owned(), AddressError::NotOnion),
            (
                "http://expyuzz4wqqyqhjn.onion/".to_owned(),
                AddressError::V2,
            ),
            (
                format!("http://{label}.onion.example.com/"),
                AddressError::NotOnion,
            ),
            (format!("http://www.{HOST}/"), AddressError::Subdomain),
            (
                format!("http://{label}%2eonion/"),
                AddressError::PercentEncoded,
            ),
            ("http://[::1]/".to_owned(), AddressError::InvalidCharacter),
            (
                "http://[::1]:80/".to_owned(),
                AddressError::InvalidCharacter,
            ),
            (
                format!("http://{}.onion/", &label[1..]),
                AddressError::BadLength,
            ),
            (format!("http://xn--a.{HOST}/"), AddressError::Idn),
            ("http://caf\u{e9}.onion/".to_owned(), AddressError::NonAscii),
        ] {
            let got = OnionUrl::parse(&input);
            if want == AddressError::NonAscii {
                assert_eq!(got, Err(UrlError::NonAscii), "{input}");
            } else {
                assert_eq!(got, Err(UrlError::Host(want)), "{input}");
            }
        }
    }

    #[test]
    fn bad_checksum_is_refused() {
        // Char 51 holds the last key bit and the first 4 checksum bits.
        let mut label = HOST.as_bytes()[..56].to_vec();
        label[51] = if label[51] == b'a' { b'b' } else { b'a' };
        let bad = String::from_utf8(label).unwrap_or_default();
        assert_eq!(
            err(&format!("http://{bad}.onion/")),
            UrlError::Host(AddressError::BadChecksum)
        );
    }

    #[test]
    fn fragments_are_dropped() {
        for (input, want) in [
            (format!("http://{HOST}/a#frag"), "/a"),
            (format!("http://{HOST}/a?x=1#frag"), "/a?x=1"),
            (format!("http://{HOST}/#"), "/"),
            (format!("http://{HOST}/a#b#c"), "/a"),
            (format!("http://{HOST}/a#frag?q"), "/a"),
            (format!("http://{HOST}/a#%zz"), "/a"),
        ] {
            let u = ok(&input);
            assert_eq!(u.path_and_query(), want, "{input}");
            assert!(!u.to_string().contains('#'), "{input}");
        }
        // The fragment is still checked for forbidden bytes and counts toward the limit.
        assert_eq!(
            err(&format!("http://{HOST}/a#fr ag")),
            UrlError::ForbiddenCharacter
        );
        assert_eq!(err(&format!("http://{HOST}/a#\u{e9}")), UrlError::NonAscii);
        let pad = "f".repeat(MAX_URL_BYTES);
        assert_eq!(err(&format!("http://{HOST}/#{pad}")), UrlError::TooLong);
    }

    #[test]
    fn control_characters_whitespace_and_backslashes() {
        for bad in [
            " ", "\t", "\n", "\r", "\0", "\x07", "\x1b", "\x7f", "\\", "\r\n", "\u{b}", "\u{c}",
        ] {
            for input in [
                format!("{bad}http://{HOST}/"),
                format!("http://{HOST}/{bad}"),
                format!("http://{HOST}/a{bad}b"),
                format!("http://{bad}{HOST}/"),
                format!("http://{HOST}{bad}/"),
                format!("http://{HOST}/?q={bad}"),
                format!("http://{HOST}/#{bad}"),
                format!("http://{HOST}:80{bad}/"),
                format!("http{bad}://{HOST}/"),
                format!("http://{HOST}/{bad}"),
            ] {
                assert_eq!(err(&input), UrlError::ForbiddenCharacter, "{input:?}");
            }
        }
        // A trailing space or newline is not trimmed.
        assert_eq!(
            err(&format!("http://{HOST}/ ")),
            UrlError::ForbiddenCharacter
        );
        assert_eq!(
            err(&format!("http://{HOST}\\@evil.example/")),
            UrlError::ForbiddenCharacter
        );
    }

    #[test]
    fn non_ascii() {
        for input in [
            format!("http://{HOST}/caf\u{e9}"),
            format!("http://{HOST}/?q=\u{1f9c5}"),
            format!("http://{HOST}\u{2024}/"),
            format!("\u{ff48}ttp://{HOST}/"),
        ] {
            assert_eq!(err(&input), UrlError::NonAscii, "{input}");
        }
    }

    #[test]
    fn percent_escapes_in_path_and_query() {
        assert_eq!(
            ok(&format!("http://{HOST}/a%20b%2F?q=%e2%9c%93")).path_and_query(),
            "/a%20b%2F?q=%e2%9c%93"
        );
        for input in [
            format!("http://{HOST}/%"),
            format!("http://{HOST}/%2"),
            format!("http://{HOST}/%zz"),
            format!("http://{HOST}/?q=%g0"),
            format!("http://{HOST}/a%%20"),
        ] {
            assert_eq!(err(&input), UrlError::BadPercentEncoding, "{input}");
        }
    }

    #[test]
    fn length_limit() {
        let prefix = format!("http://{HOST}/");
        let fill = |total: usize| format!("{prefix}{}", "a".repeat(total - prefix.len()));
        assert_eq!(ok(&fill(512)).to_string().len(), 512);
        assert_eq!(err(&fill(513)), UrlError::TooLong);
        assert_eq!(err(&fill(10_000)), UrlError::TooLong);
        // Too long is reported before any other problem, so a huge input is cheap.
        assert_eq!(
            err(&format!("ftp://{}", "a".repeat(600))),
            UrlError::TooLong
        );
    }

    #[test]
    fn canonical_form_fits_the_limit() {
        // `http://<host>?x` grows by one byte when `/` is added.
        let base = format!("http://{HOST}?");
        let input = format!("{base}{}", "q".repeat(512 - base.len()));
        assert_eq!(input.len(), 512);
        assert_eq!(err(&input), UrlError::TooLong);
        let shorter = format!("{base}{}", "q".repeat(511 - base.len()));
        assert_eq!(ok(&shorter).to_string().len(), 512);
    }

    #[test]
    fn canonical_form_parses_to_itself() {
        for input in [
            format!("HTTP://{HOST}.:80?x#y"),
            format!("https://{HOST}:8443/p/q?r=s"),
            format!("http://{HOST}"),
        ] {
            let u = ok(&input);
            assert_eq!(ok(&u.to_string()), u, "{input}");
        }
    }

    // ---- never panics ----

    /// xorshift64. Small, seeded, no crate.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    const POOL: &[&str] = &[
        "http",
        "https",
        "ftp",
        "://",
        ":",
        "/",
        "//",
        "?",
        "#",
        "@",
        "%",
        "%2e",
        "%zz",
        "\\",
        " ",
        "\t",
        "\n",
        "\0",
        "[",
        "]",
        "80",
        "443",
        "65536",
        "0",
        ".",
        "..",
        "-",
        "a",
        "7",
        "A",
        ".onion",
        "xn--",
        "\u{e9}",
        "\u{200b}",
        "\u{1f9c5}",
        "x",
        "=",
        "&",
    ];

    fn random_input(rng: &mut Rng) -> String {
        let mut s = String::new();
        for _ in 0..rng.below(60) {
            s.push_str(POOL[rng.below(POOL.len())]);
        }
        s
    }

    fn mutate(rng: &mut Rng, base: &str) -> String {
        let mut chars: Vec<char> = base.chars().collect();
        for _ in 0..=rng.below(4) {
            let piece = POOL[rng.below(POOL.len())];
            let at = rng.below(chars.len() + 1);
            match rng.below(4) {
                0 if !chars.is_empty() => {
                    chars.remove(at.min(chars.len() - 1));
                }
                1 => {
                    for (i, c) in piece.chars().enumerate() {
                        chars.insert((at + i).min(chars.len()), c);
                    }
                }
                2 if !chars.is_empty() => {
                    let i = at.min(chars.len() - 1);
                    chars[i] = piece.chars().next().unwrap_or('a');
                }
                _ => chars.truncate(at),
            }
        }
        chars.into_iter().collect()
    }

    #[test]
    fn parse_never_panics() {
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let bases = [
            format!("http://{HOST}/"),
            format!("https://{HOST}:8443/a/b?c=d#e"),
            format!("http://{HOST}"),
        ];
        let mut accepted = 0usize;
        for i in 0..6000 {
            let input = if i % 3 == 0 {
                random_input(&mut rng)
            } else {
                mutate(&mut rng, &bases[i % bases.len()])
            };
            if let Ok(u) = OnionUrl::parse(&input) {
                accepted += 1;
                // An accepted value is canonical, short enough and parses to itself.
                let canonical = u.to_string();
                assert!(canonical.len() <= MAX_URL_BYTES, "{input:?}");
                assert_eq!(OnionUrl::parse(&canonical), Ok(u), "{input:?}");
            }
        }
        assert!(accepted > 0, "generator never produced a valid URL");
        for len in [0usize, 1, 511, 512, 513, 100_000] {
            let _ = OnionUrl::parse(&"a".repeat(len));
            let _ = OnionUrl::parse(&format!("http://{}", ":".repeat(len)));
            let _ = OnionUrl::parse(&format!("http://{HOST}/{}", "%".repeat(len)));
        }
    }
}
