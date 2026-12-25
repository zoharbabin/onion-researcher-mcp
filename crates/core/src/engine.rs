//! Search engine adapters (plan 10.1, tasks P3-2 and P3-3).
//!
//! An [`Engine`] is data plus one pure parser: result page bytes in, [`ParsedResults`] out. This
//! module never opens a connection. It builds the request URL, and the caller fetches it.
//!
//! An engine with a [`SearchForm`] takes two requests: the caller fetches the form page, reads the
//! hidden field with [`SearchForm::read`] and adds it to the search URL with [`FormField::add_to`].
//!
//! | Rule | Where |
//! |---|---|
//! | The query passes the outbound scanner, has no control characters, and has a word with enough letters for the engine, all before a URL exists | [`Engine::request`] |
//! | A hit URL is a direct `OnionUrl`. A link back to the engine, or one that carries another URL, is a wrapper and is refused | [`Hit::new`] |
//! | Title, snippet and the path and query of a link are network text. They are stored as [`NetworkText`], which is built only through the sanitizer | [`NetworkText::new`], [`Link::display_path`] |
//! | The raw `OnionUrl` of a link is reachable only through [`Link::fetch_url`], for a later explicit fetch. Nothing follows it on its own (invariant 17) | [`Link`] |
//! | Debug output of an engine, a hit or a link holds no host, URL, path or text (invariant 20) | the `Debug` impls |
//! | A page with no result markup and no empty-result marker is `ParserDegraded`, never an empty list | the adapter |
//! | Work is linear in the page. At most [`MAX_PAGE_BYTES`] are read, at most [`MAX_HITS`] hits are kept | the adapter |
//!
//! Limits, by design:
//!
//! - Ads and sponsored links are not dropped. No catalog engine marks them in a way we have verified.
//! - A hit that points at the engine's own host is refused as a wrapper, even if it is a real page.

use sha2::{Digest as _, Sha256};

use crate::address::{AddressError, OnionAddress};
use crate::extract;
use crate::outbound::{self, Refusal};
use crate::sanitize;
use crate::url::{MAX_URL_BYTES, OnionUrl, UrlError};

mod ahmia;
mod vormweb;

pub use ahmia::AHMIA;
pub use vormweb::VORMWEB;

/// Most hits an adapter returns for one page.
pub const MAX_HITS: usize = 50;
/// Most result blocks an adapter looks at. Blocks past it are not read.
pub const MAX_BLOCKS: usize = 4 * MAX_HITS;
/// Most bytes of a result page an adapter reads.
pub const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;
/// Longest title, in characters, after sanitizing.
pub const MAX_TITLE_CHARS: usize = 200;
/// Longest snippet, in characters, after sanitizing (plan 10.1).
pub const MAX_SNIPPET_CHARS: usize = 200;
/// Characters of a raw field read before sanitizing. Bounds the sanitizer's work per hit.
const RAW_FIELD_CHARS: usize = 1024;

/// Every engine this build knows.
pub static CATALOG: &[&Engine] = &[&AHMIA, &VORMWEB];

/// The engines that are on: on by default, or named by `opted_in`.
pub fn enabled(
    catalog: &[&'static Engine],
    opted_in: impl Fn(&str) -> bool,
) -> Vec<&'static Engine> {
    catalog
        .iter()
        .copied()
        .filter(|e| e.default_enabled || opted_in(e.id))
        .collect()
}

/// A parser: the engine it belongs to, then the page bytes.
pub type ParseFn = fn(&Engine, &[u8]) -> ParsedResults;

/// One search engine.
pub struct Engine {
    /// Stable lower case id. Matches an id in `policy.toml` `[search] engines`.
    pub id: &'static str,
    pub name: &'static str,
    /// The v3 host, from the operator's own page. See [`Engine::address`].
    pub onion_host: &'static str,
    /// Only engines with a filter we trust are on by default.
    pub default_enabled: bool,
    /// Shown when the user turns the engine on.
    pub warning: Option<&'static str>,
    /// Path of the search page, for example `/en/search`.
    pub search_path: &'static str,
    /// Name of the query parameter.
    pub query_param: &'static str,
    /// The engine needs a word with at least this many letters.
    pub min_word_letters: usize,
    /// Longest query the engine takes, in characters.
    pub max_query_chars: usize,
    /// Most words the engine takes. A `+` also separates words.
    pub max_query_words: usize,
    /// Set when a search must carry a hidden field of the engine's search form.
    pub form: Option<SearchForm>,
    pub parse: ParseFn,
}

impl core::fmt::Debug for Engine {
    /// The id only. The host is an onion address, which no log line may hold.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Engine")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The page that holds an engine's search form, and the reader of its hidden field.
pub struct SearchForm {
    /// Path of the page, for example `/`.
    pub path: &'static str,
    /// `None` when the page does not hold the form as the adapter knows it.
    pub read: fn(&[u8]) -> Option<FormField>,
}

/// Longest name or value of a form field.
const MAX_FIELD_BYTES: usize = 32;
/// Longest `&name=value` a form field adds to a search URL.
const MAX_FIELD_SUFFIX_BYTES: usize = 2 * MAX_FIELD_BYTES + 2;

/// The hidden field of a search form. It is network text that goes into a request URL, so it is
/// built only from 1 to 32 lower case ASCII letters and digits, which need no encoding.
#[derive(Clone, PartialEq, Eq)]
pub struct FormField {
    name: String,
    value: String,
}

impl FormField {
    /// `query_param` is the name of the query parameter, which the field must not replace.
    pub fn new(name: &str, value: &str, query_param: &str) -> Option<Self> {
        let plain = |s: &str| {
            (1..=MAX_FIELD_BYTES).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        };
        (plain(name) && plain(value) && name != query_param).then(|| Self {
            name: name.to_owned(),
            value: value.to_owned(),
        })
    }

    /// `search` (from [`Engine::request`]) with the field added.
    pub fn add_to(&self, search: &OnionUrl) -> Result<OnionUrl, UrlError> {
        OnionUrl::parse(&format!("{search}&{}={}", self.name, self.value))
    }
}

impl core::fmt::Debug for FormField {
    /// Nothing from the page.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("FormField").finish_non_exhaustive()
    }
}

/// Why no request was built. Carries no query text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryError {
    /// The outbound scanner refused the query.
    Refused(Refusal),
    /// A control character in the query.
    Control,
    /// No word with enough letters for this engine.
    TooShort,
    /// More characters or words than this engine takes, or no room left in the URL for the
    /// field of its search form.
    TooLong,
    /// The URL is over the limit once encoded, or not valid.
    Url(UrlError),
}

impl Engine {
    /// The engine's host as a validated address.
    pub fn address(&self) -> Result<OnionAddress, AddressError> {
        OnionAddress::parse(self.onion_host)
    }

    /// The `GET` URL for `query`. Pure: nothing is sent.
    pub fn request(&self, query: &str) -> Result<OnionUrl, QueryError> {
        let q = query.trim();
        outbound::scan_query(q).map_err(QueryError::Refused)?;
        if q.chars().any(char::is_control) {
            return Err(QueryError::Control);
        }
        let has_word = q
            .split_whitespace()
            .any(|w| w.chars().filter(|c| c.is_alphabetic()).count() >= self.min_word_letters);
        if !has_word {
            return Err(QueryError::TooShort);
        }
        let words = q
            .split(|c: char| c == '+' || c.is_whitespace())
            .filter(|w| !w.is_empty())
            .count();
        if q.chars().count() > self.max_query_chars || words > self.max_query_words {
            return Err(QueryError::TooLong);
        }
        let url = format!(
            "http://{}{}?{}={}",
            self.onion_host,
            self.search_path,
            self.query_param,
            percent_encode(q)
        );
        // The field of a search form is added after this, so room for the longest one is kept:
        // a query that passes here always fits.
        if self.form.is_some() && url.len() + MAX_FIELD_SUFFIX_BYTES > MAX_URL_BYTES {
            return Err(QueryError::TooLong);
        }
        OnionUrl::parse(&url).map_err(QueryError::Url)
    }

    /// The `GET` URL of the page with the search form, when the engine needs it.
    pub fn form_request(&self) -> Option<Result<OnionUrl, UrlError>> {
        self.form
            .as_ref()
            .map(|f| OnionUrl::parse(&format!("http://{}{}", self.onion_host, f.path)))
    }
}

/// Everything except `A-Z a-z 0-9 - . _ ~` becomes `%XX` over the UTF-8 bytes.
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Results
// ---------------------------------------------------------------------------------------------

/// Text that came from the network. It is built only through the sanitizer, and it is a fixed
/// point of it: `sanitize(text) == text`.
#[derive(Clone, PartialEq, Eq)]
pub struct NetworkText {
    text: String,
    mixed_script: bool,
}

/// Rounds of sanitize, collapse and cut before [`NetworkText::new`] gives up.
const SETTLE_ROUNDS: usize = 8;

impl NetworkText {
    /// Reads at most 1024 characters of `raw`, then repeats collapse white space, sanitize and cut
    /// at `max_chars` until the text no longer changes. Input that does not settle gives
    /// [`sanitize::LIMIT_PLACEHOLDER`].
    pub fn new(raw: &str, max_chars: usize) -> Self {
        let mut text = collapse(&raw.chars().take(RAW_FIELD_CHARS).collect::<String>());
        for _ in 0..SETTLE_ROUNDS {
            let clean = sanitize::sanitize(&text, sha256);
            let next: String = collapse(&clean.text).chars().take(max_chars).collect();
            let next = next.trim_end().to_owned();
            if clean.text == text && next == text {
                return Self {
                    text,
                    mixed_script: clean.report.mixed_script(),
                };
            }
            text = next;
        }
        Self {
            text: sanitize::LIMIT_PLACEHOLDER
                .chars()
                .take(max_chars)
                .collect(),
            mixed_script: false,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The sanitizer found a word that mixes confusable scripts.
    pub fn mixed_script(&self) -> bool {
        self.mixed_script
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }
}

impl core::fmt::Debug for NetworkText {
    /// The length only. The text came from the network and may name a host or a term.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "NetworkText({} chars)", self.text.chars().count())
    }
}

/// White space runs become one ASCII space. The ends are trimmed.
fn collapse(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Why a link was not taken as a hit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HitError {
    /// Not a valid onion URL: clearnet, `javascript:`, relative, bad checksum, v2, too long.
    Url(UrlError),
    /// A link to the engine itself, or one that carries another URL.
    Wrapper,
}

/// A link to a hit. The host is a checked address. The path and query came from the network, so
/// they are shown only as sanitized text.
#[derive(Clone, PartialEq, Eq)]
pub struct Link {
    url: OnionUrl,
    display_path: NetworkText,
}

impl Link {
    pub(crate) fn new(url: OnionUrl) -> Self {
        let display_path = NetworkText::new(url.path_and_query(), MAX_URL_BYTES);
        Self { url, display_path }
    }

    /// The v3 host. Its checksum was verified, so it holds nothing else.
    pub fn host(&self) -> &OnionAddress {
        self.url.host()
    }

    /// Path and query, sanitized. The only string form of them. Not usable as a URL.
    pub fn display_path(&self) -> &NetworkText {
        &self.display_path
    }

    /// The raw URL, for a later fetch that a caller decides on explicitly. Never follow it
    /// automatically (invariant 17), and never print it: its path and query are not sanitized.
    pub fn fetch_url(&self) -> &OnionUrl {
        &self.url
    }
}

impl core::fmt::Debug for Link {
    /// Nothing from the URL (invariant 20).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Link").finish_non_exhaustive()
    }
}

/// One search result. Fields are read only, so every `Hit` passed [`Hit::new`].
#[derive(Clone, PartialEq, Eq)]
pub struct Hit {
    link: Link,
    title: NetworkText,
    snippet: NetworkText,
    engine: &'static str,
    rank: usize,
}

impl core::fmt::Debug for Hit {
    /// The engine and the rank only (invariant 20).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Hit")
            .field("engine", &self.engine)
            .field("rank", &self.rank)
            .finish_non_exhaustive()
    }
}

impl Hit {
    /// `href` is the link as found. `rank` starts at 1.
    pub fn new(
        engine: &Engine,
        href: &str,
        title: &str,
        snippet: &str,
        rank: usize,
    ) -> Result<Self, HitError> {
        let url = OnionUrl::parse(href.trim()).map_err(HitError::Url)?;
        if is_wrapper(engine, &url) {
            return Err(HitError::Wrapper);
        }
        Ok(Self {
            link: Link::new(url),
            title: NetworkText::new(title, MAX_TITLE_CHARS),
            snippet: NetworkText::new(snippet, MAX_SNIPPET_CHARS),
            engine: engine.id,
            rank,
        })
    }

    pub fn link(&self) -> &Link {
        &self.link
    }

    pub fn title(&self) -> &NetworkText {
        &self.title
    }

    pub fn snippet(&self) -> &NetworkText {
        &self.snippet
    }

    pub fn engine(&self) -> &'static str {
        self.engine
    }

    /// Position in the engine's list, from 1.
    pub fn rank(&self) -> usize {
        self.rank
    }

    pub(crate) fn with_rank(mut self, rank: usize) -> Self {
        self.rank = rank;
        self
    }
}

/// A redirect or tracking link: it points at the engine, or its path or query holds a URL.
fn is_wrapper(engine: &Engine, url: &OnionUrl) -> bool {
    if url.host().host() == engine.onion_host {
        return true;
    }
    let rest = url.path_and_query().to_ascii_lowercase();
    rest.contains("://") || rest.contains("%3a%2f") || rest.contains(".onion")
}

/// What the adapter made of the page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseStatus {
    /// At least one hit.
    Ok,
    /// The page says there are no results.
    Empty,
    /// The page lists results, and none was a valid direct onion link.
    Filtered,
    /// The page does not look like a result page. Not the same as no results.
    ParserDegraded,
    /// The engine will not run this query and says so with a page of its own. Nothing was
    /// searched, and it is no fault of the engine.
    Refused,
}

impl ParseStatus {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Empty => "empty",
            Self::Filtered => "filtered",
            Self::ParserDegraded => "parser_degraded",
            Self::Refused => "refused",
        }
    }
}

/// The parser's answer for one page. `status` is `Ok` exactly when `hits` is not empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedResults {
    pub hits: Vec<Hit>,
    pub status: ParseStatus,
    /// Result blocks that gave no hit.
    pub dropped: usize,
}

/// Text collected for one field is cut here, in bytes, before the sanitizer sees it.
const RAW_FIELD_BYTES: usize = 4 * RAW_FIELD_CHARS;

/// Appends `s` to `buf` until `buf` is [`RAW_FIELD_BYTES`] long.
pub(crate) fn push_capped(buf: &mut String, s: &str) {
    for c in s.chars() {
        if buf.len() >= RAW_FIELD_BYTES {
            return;
        }
        buf.push(c);
    }
}

/// Decodes at most [`MAX_PAGE_BYTES`] of a page.
pub(crate) fn page_text(body: &[u8]) -> String {
    extract::decode(&body[..body.len().min(MAX_PAGE_BYTES)], None).0
}
