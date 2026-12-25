//! From a fetched body to what a model may see (plan §7.4, §9.1, §9.4, §9.6, §15).
//!
//! One path, in a fixed order: extract text and links, sanitize every network-derived string,
//! redact (when asked), sanitize again, page, frame with the caller's nonce. Nothing from the
//! network reaches the result without passing the sanitizer, and page text only leaves inside
//! the untrusted markers.
//!
//! Redaction and indicator extraction need long hex and base64 runs (a SHA-256, a Monero
//! address, a key block), which the sanitizer's blob stage hashes away. So when either is on, the
//! first pass is [`sanitize::sanitize_without_blobs`], then [`redact::redact`] (the text
//! indicators are read from), and the full [`sanitize::sanitize`] runs last on what leaves.
//! Paging, and so the `query` match, works on the redacted text: a query cannot probe for a value
//! that redaction removed. `content_sha256` is the hash of that text.
//!
//! In text mode the whole text, the title, the link texts and the link paths are also scanned for
//! injection ([`InjectionTag`], control LLM-14).
//! The scan only tags: the text is shown as it is, inside its block. Sealed mode has no scan,
//! because it shows no text.

use sha2::{Digest as _, Sha256};

use crate::change::Sketch;
use crate::extract;
use crate::frame::{self, Block, FrameError, PageRequest, Source};
use crate::indicators::{self, Indicators};
use crate::injection::{self, Verdict};
use crate::redact::{self, Level, RedactReport};
use crate::sanitize::{self, SanitizeReport};
use crate::url::{OnionUrl, UrlError};

/// `text` returns the framed page text. `sealed` returns typed fields only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputMode {
    Text,
    Sealed,
}

#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub charset: Option<&'a str>,
    pub offset: usize,
    pub max_length: usize,
    pub query: Option<&'a str>,
    pub mode: OutputMode,
}

/// Redaction settings for one call.
#[derive(Clone, Copy, Debug)]
pub struct Redaction<'a> {
    pub level: Level,
    /// Email domains that stay as they are (and their subdomains).
    pub keep_email_domains: &'a [String],
}

/// What to do besides sanitizing. The default does neither.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options<'a> {
    /// `None` leaves the text unredacted. The server always passes `Some`.
    pub redaction: Option<Redaction<'a>>,
    /// Extract indicators from the text (after redaction, before the blob stage).
    pub extract: bool,
}

/// Longest link path shown, in characters.
pub const MAX_LINK_PATH_CHARS: usize = 200;

/// Most bytes that resolving may add to the link paths of one page, over what its `href`s wrote.
/// A short `href` under a long base path grows many times, and every path is held and cleaned.
/// Links past it are not listed, and `links_capped` is set.
pub const MAX_LINK_GROWTH_BYTES: usize = 2 * 1024 * 1024;

/// A link to an onion service, as a typed record. The host is a validated address and `allowed`
/// is a flag. The text and the path are network text, so they are blocks and nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkView {
    /// Left out (`None`) in sealed mode, and when the link has no text.
    pub text: Option<Block>,
    pub host: String,
    /// Left out (`None`) in sealed mode, and when the path is empty.
    pub path: Option<Block>,
    pub allowed: bool,
}

/// The injection scan of a page as a tag: the verdict and the signal codes. It holds no page
/// text, and the text it describes is not changed or withheld.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjectionTag {
    pub verdict: Verdict,
    /// Distinct signal labels, sorted (`override`, `role_marker:spaced`), then
    /// [`SCAN_LIMIT`] when the scan did not reach the end of the page.
    pub signals: Vec<String>,
}

/// The signal code of a scan that stopped before the end of the page (the byte limit, the
/// signal cap) or left something unread (a decode budget used up, text still encoded past the depth
/// limit). A `clean` verdict with this code says nothing about the text from that place on.
pub const SCAN_LIMIT: &str = "scan_limit";

impl InjectionTag {
    /// Scans `text`, the sanitized and redacted page text, and `extra`: the title, the link texts
    /// and the link paths that the result shows (one per line).
    fn of(text: &str, extra: &str) -> Self {
        let joined;
        let all = if extra.is_empty() {
            text
        } else {
            joined = format!("{text}\n{extra}");
            joined.as_str()
        };
        let scan = injection::scan(all);
        let mut signals = scan.names();
        if scan.truncated_from.is_some() {
            signals.push(SCAN_LIMIT.to_owned());
        }
        InjectionTag {
            verdict: scan.verdict,
            signals,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Presented {
    /// One block. `None` in sealed mode or when the page has no title.
    pub title: Option<Block>,
    /// Framed and sanitized page text. `None` in sealed mode.
    pub content: Option<Block>,
    pub links: Vec<LinkView>,
    /// The extractor kept only the first `extract::MAX_LINKS` anchors, or the resolved paths
    /// passed [`MAX_LINK_GROWTH_BYTES`], so `links` is not all of them.
    pub links_capped: bool,
    pub truncated: bool,
    pub next_offset: Option<usize>,
    pub total_length: usize,
    /// Passages in `content`. `None` without a `query` and in sealed mode.
    pub passages: Option<usize>,
    /// SHA-256 of the full sanitized (and redacted) text, 64 lowercase hex characters.
    pub content_sha256: String,
    /// The line fingerprints of the same text, for `if_changed_from`. `None` for a text of more
    /// than `change::MAX_LINES` lines.
    pub sketch: Option<Sketch>,
    pub sanitize: SanitizeReport,
    /// Counts per class over the text, and the title, link text and link paths that are shown.
    pub redaction: RedactReport,
    /// `Some` when `Options::extract` was set. The values are not yet checked for output.
    pub indicators: Option<Indicators>,
    /// The scan of the whole text of the page (not only the part shown), the title, the link texts
    /// and the link paths. `None` in sealed mode.
    pub injection: Option<InjectionTag>,
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Builds the model-facing view of `body`, sanitized and not redacted. `base` is the URL of the
/// page that was read (after redirects), used to resolve relative links. `allowed` says whether a link host is on the allowlist.
pub fn present(
    body: &[u8],
    req: &Request<'_>,
    base: &OnionUrl,
    nonce: &str,
    allowed: &dyn Fn(&str) -> bool,
) -> Result<Presented, FrameError> {
    present_with(body, req, base, nonce, allowed, &Options::default())
}

/// [`present`] with redaction and indicator extraction.
pub fn present_with(
    body: &[u8],
    req: &Request<'_>,
    base: &OnionUrl,
    nonce: &str,
    allowed: &dyn Fn(&str) -> bool,
    opts: &Options<'_>,
) -> Result<Presented, FrameError> {
    if !frame::is_valid_nonce(nonce) {
        return Err(FrameError::InvalidNonce);
    }
    let extracted = extract::extract(body, req.charset);
    let mut cleaner = Cleaner::new(opts);
    // What the injection scan reads besides the text: every string the result shows as a block.
    let mut extra = String::new();
    let mut note = |s: &str| {
        if !s.is_empty() {
            extra.push_str(s);
            extra.push('\n');
        }
    };

    let (text, pre_blob) = cleaner.run(&extracted.text, opts.extract);
    let sealed = req.mode == OutputMode::Sealed;
    // Cleaned in sealed mode too, so the counts of the report do not depend on the mode.
    let title = match extracted.title.as_deref().map(|t| cleaner.run(t, false).0) {
        Some(t) if !sealed => {
            note(&t);
            frame::frame_opt(&t, nonce, Source::Title)?
        }
        _ => None,
    };

    let link_base = link_base(base, extracted.base.as_ref());
    let mut links = Vec::new();
    let mut growth_left = MAX_LINK_GROWTH_BYTES;
    let mut links_capped = extracted.links_capped;
    for l in &extracted.links {
        let Some(target) = l.target.as_deref() else {
            continue;
        };
        let Some((host, path)) = link_target(target, link_base.as_ref()) else {
            continue;
        };
        let Some(left) = growth_left.checked_sub(path.len().saturating_sub(target.len())) else {
            links_capped = true;
            continue;
        };
        growth_left = left;
        let allowed = allowed(&host);
        let (text, path) = if sealed {
            (None, None)
        } else {
            let path: String = cleaner
                .run(&path, false)
                .0
                .chars()
                .take(MAX_LINK_PATH_CHARS)
                .collect();
            let link_text = cleaner.run(&l.text, false).0;
            note(&link_text);
            note(&path);
            (
                frame::frame_opt(&link_text, nonce, Source::LinkText)?,
                frame::frame_opt(&path, nonce, Source::LinkPath)?,
            )
        };
        links.push(LinkView {
            text,
            host,
            path,
            allowed,
        });
    }

    let page = frame::page(
        &text,
        &PageRequest {
            offset: req.offset,
            max_length: req.max_length,
            query: req.query,
        },
    )?;
    let content = if sealed {
        None
    } else {
        Some(frame::frame(&page.text, nonce, Source::PageText)?)
    };
    let indicators = pre_blob.map(|t| indicators::extract_indicators(&t));
    let injection = (!sealed).then(|| InjectionTag::of(&text, &extra));
    Ok(Presented {
        title,
        content,
        links,
        links_capped,
        truncated: extracted.truncated || page.next_offset.is_some(),
        next_offset: page.next_offset,
        total_length: page.total_length,
        // A sealed result has no `content`, so it has no passages to count.
        passages: page.passages.filter(|_| !sealed),
        content_sha256: hex(&sha256(text.as_bytes())),
        sketch: Sketch::of(&text),
        sanitize: cleaner.report,
        redaction: cleaner.redaction,
        indicators,
        injection,
    })
}

/// A page reduced to the text a hunt matches on.
#[derive(Clone, Debug)]
pub struct PageText {
    /// The whole page text, after the sanitizer, redaction and the sanitizer again. No frame, no
    /// paging. A hunt reads it and never returns it as a whole.
    pub text: String,
    /// The extractor cut the page (nesting, link count or text size). The text is incomplete.
    pub truncated: bool,
    pub sanitize: SanitizeReport,
    pub redaction: RedactReport,
    /// What the links of the page hold, which the text does not.
    pub links: LinkFacts,
}

/// Most bytes of link targets that a hunt reads apart from the text. A page with more is counted
/// as having a target that was not read.
const MAX_TARGET_BYTES: usize = 256 * 1024;

/// What the links of a page say that its text does not. The extractor keeps the text of a link
/// and drops most targets, so a hunt that reads the text alone cannot see an address in an
/// `href`, an `action`, a `src` or a meta refresh.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkFacts {
    /// The targets the extractor kept, from every tag that holds a URL: an absolute link to an
    /// onion host (any spelling the extractor reads: `//host`, user info, `&colon;`) and every
    /// relative link, which may carry an address in its query. Untrusted page text. A hunt reads
    /// them for indicators and never shows one.
    pub targets: Vec<String>,
    /// A link has a target the hunt did not read: an absolute link that is not an onion link
    /// (`mailto:`, a clearnet URL, `javascript:`, `data:`, a redirector), a target over the length
    /// cap, or more targets than [`MAX_TARGET_BYTES`]. A value can hide in it, so a page with one
    /// is not read in full.
    pub unread: bool,
}

impl LinkFacts {
    fn of(extracted: &extract::Extracted) -> LinkFacts {
        let mut targets = std::collections::BTreeSet::new();
        let mut bytes = 0usize;
        let mut unread = false;
        for l in extracted.links.iter().chain(&extracted.refs) {
            match &l.target {
                Some(t) => {
                    if targets.contains(t) {
                        continue;
                    }
                    bytes += t.len();
                    if bytes > MAX_TARGET_BYTES {
                        unread = true;
                    } else {
                        targets.insert(t.clone());
                    }
                }
                None => unread = true,
            }
        }
        LinkFacts {
            targets: targets.into_iter().collect(),
            unread,
        }
    }
}

/// The text of `body` in the same order as [`present_with`]: extract, sanitize, redact (when
/// asked), sanitize. Used by hunts, which match on this text and cut excerpts from it, so a match
/// can never show a value that redaction removed.
pub fn page_text(body: &[u8], charset: Option<&str>, redaction: Option<Redaction<'_>>) -> PageText {
    let extracted = extract::extract(body, charset);
    let mut cleaner = Cleaner::new(&Options {
        redaction,
        extract: false,
    });
    let (text, _) = cleaner.run(&extracted.text, false);
    PageText {
        text,
        truncated: extracted.truncated,
        sanitize: cleaner.report,
        redaction: cleaner.redaction,
        links: LinkFacts::of(&extracted),
    }
}

/// What the mirror check reads from one page: the validated indicators and the injection scan of
/// the text. The text itself is dropped here.
#[derive(Clone, Debug)]
pub struct PageSignals {
    /// From the text before redaction and before the blob stage, so a full email and a Monero
    /// address are seen. They stay in memory. A caller shows only typed values, and masks emails.
    pub indicators: Indicators,
    /// The extractor cut the page (nesting, link count or text size). The indicators are partial.
    pub truncated: bool,
    pub scan: crate::injection::Scan,
}

/// The signals of `body`: extract, sanitize without the blob stage, then read the indicators and
/// scan for injection. No redaction runs, because a comparison of emails needs the whole value
/// (a masked `j***@example.com` equals many addresses). Nothing here leaves the process but what
/// the caller chooses to show.
pub fn page_signals(body: &[u8], charset: Option<&str>) -> PageSignals {
    let extracted = extract::extract(body, charset);
    let cleaned = sanitize::sanitize_without_blobs(&extracted.text);
    PageSignals {
        indicators: indicators::extract_indicators(&cleaned.text),
        truncated: extracted.truncated,
        scan: crate::injection::scan(&cleaned.text),
    }
}

/// Runs the string chain and keeps the two reports.
struct Cleaner<'a> {
    redaction_opt: Option<Redaction<'a>>,
    report: SanitizeReport,
    redaction: RedactReport,
}

impl<'a> Cleaner<'a> {
    fn new(opts: &Options<'a>) -> Self {
        let mut redaction = RedactReport::default();
        redaction.off = matches!(
            opts.redaction,
            Some(Redaction {
                level: Level::Off(_),
                ..
            })
        );
        Cleaner {
            redaction_opt: opts.redaction,
            report: SanitizeReport::default(),
            redaction,
        }
    }

    /// The final text and, with `want_pre_blob`, the redacted text before the blob stage
    /// (what indicators are read from).
    fn run(&mut self, s: &str, want_pre_blob: bool) -> (String, Option<String>) {
        let active = self
            .redaction_opt
            .filter(|r| !matches!(r.level, Level::Off(_)));
        if active.is_none() && !want_pre_blob {
            let out = sanitize::sanitize(s, sha256);
            merge(&mut self.report, &out.report);
            return (out.text, None);
        }
        let first = sanitize::sanitize_without_blobs(s);
        merge(&mut self.report, &first.report);
        let mid = match active {
            Some(r) => {
                let red = redact::redact(&first.text, r.level, r.keep_email_domains);
                self.redaction.merge(&red.report);
                red.text
            }
            None => first.text,
        };
        // The last pass finds blobs, not markup. Its script count repeats the first pass.
        let last = sanitize::sanitize(&mid, sha256);
        let mut rep = last.report;
        rep.mixed_script_words = 0;
        merge(&mut self.report, &rep);
        (last.text, want_pre_blob.then_some(mid))
    }
}

/// What the relative links of a page resolve against (RFC 3986 section 5.1): the URL of the page
/// that was read, or its `<base href>` when that stays on the host and port of the page. `None`
/// when the base names another place: a browser would take the relative links there, so none of
/// them is listed.
fn link_base(page: &OnionUrl, base: Option<&extract::Base>) -> Option<OnionUrl> {
    match base {
        None => Some(page.clone()),
        Some(extract::Base::Elsewhere) => None,
        Some(extract::Base::At(href)) => (!holds_reference(href))
            .then(|| page.resolve(href).ok())
            .flatten()
            .filter(|u| u.host() == page.host() && u.port() == page.port()),
    }
}

/// Host and path of a link, or `None` when it is not an onion link we can name. An absolute onion
/// URL is read as written. A relative reference is resolved against `base`, so it stays on that
/// host. A `//host` link is not listed.
fn link_target(target: &str, base: Option<&OnionUrl>) -> Option<(String, String)> {
    let u = match OnionUrl::parse(target) {
        Ok(u) => u,
        Err(UrlError::MissingScheme) if !target.starts_with("//") && !holds_reference(target) => {
            base?.resolve(target).ok()?
        }
        Err(_) => return None,
    };
    Some((u.host().host().to_owned(), u.path_and_query().to_owned()))
}

/// True when the part before the query still holds a `&name;`: a reference that the extractor
/// does not decode. A browser may read another address there, so such a URL is not resolved.
fn holds_reference(href: &str) -> bool {
    let end = href.find(['?', '#']).unwrap_or(href.len());
    href[..end].split('&').skip(1).any(|after| {
        after.split_once(';').is_some_and(|(name, _)| {
            name.starts_with(|c: char| c.is_ascii_alphabetic())
                && name.bytes().all(|b| b.is_ascii_alphanumeric())
        })
    })
}

fn merge(into: &mut SanitizeReport, from: &SanitizeReport) {
    into.control_chars += from.control_chars;
    into.bidi_chars += from.bidi_chars;
    into.zero_width_chars += from.zero_width_chars;
    into.tag_chars += from.tag_chars;
    into.invisible_chars += from.invisible_chars;
    into.escape_sequences += from.escape_sequences;
    into.html_tags += from.html_tags;
    into.markdown_links += from.markdown_links;
    into.markdown_images += from.markdown_images;
    into.markdown_definitions += from.markdown_definitions;
    into.urls_defanged += from.urls_defanged;
    into.onion_urls_removed += from.onion_urls_removed;
    into.blobs_replaced += from.blobs_replaced;
    into.mixed_script_words += from.mixed_script_words;
    into.limit_hit |= from.limit_hit;
}
