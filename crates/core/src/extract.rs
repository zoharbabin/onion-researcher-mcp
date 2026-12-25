//! HTML to plain text and a link list (plan 7.4, steps 1, 2 and 4).
//!
//! Input is bytes the caller already capped, plus the charset the server
//! declared. Output is text that is ready for the output sanitizer (plan 9.4).
//! This module does not sanitize. Every string it returns came from the network.
//!
//! Why a hand-written scanner (`scan.rs`) and no tree or HTML crate: text
//! extraction needs tag, comment and raw-text rules, not a DOM. An open-element
//! stack is enough, and it lets this module bound depth, work and memory itself.
//! The `html5ever` tokenizer was tried first and dropped: it checks each new
//! attribute against all earlier ones, so one tag with many attributes costs
//! quadratic time (about 1 s for 80 000 attributes in a release build). A 5 MB
//! body can hold ten times that.
//!
//! Choices that differ from a browser, all in the direction of showing less:
//!
//! - An element with `hidden`, or with `aria-hidden` other than `false`, hides
//!   its whole subtree. If its end tag never comes, the rest of the page is hidden.
//! - A browser ignores some end tags, for example one that would close across a `template`, and
//!   reopens some elements, for example `b`. When a tag closes a hiding element that a browser may
//!   still have open, the content stays hidden until that element gets its own end tag, or to the
//!   end of the page. A hidden table section also ends where the next section of its table starts.
//! - Besides `script`, `style`, `noscript`, `template` and `svg`, the unrendered
//!   raw-text elements `iframe`, `noembed` and `noframes` are dropped.
//! - An end tag that a browser may have used up already closes nothing hidden: the tag of a
//!   table part, a second `table`, `select` or `button`, an end tag of another heading level and
//!   an implied end past a hidden element all can close an element that stays on this stack.
//! - A `hidden` `body` or `html` start tag hides the whole page, also the text before it.
//! - A table part on a page with no `table`, `template`, `svg` or `math` before it is no element,
//!   as in a browser.
//! - Inside `svg` and `math`, a start tag that does not end them closes nothing, and a `hidden`
//!   void element holds what follows. When raw text there has a tag that a browser may read as
//!   markup, and that can hide what follows, extraction stops and `truncated` is set.
//! - `/>` ends an element only on `svg`, `math` and the elements inside them, as in a browser. On
//!   other non-void elements it is ignored. When it is not sure that a browser still reads a tag as
//!   SVG or MathML, it is ignored too.
//! - Past [`MAX_DEPTH`] open elements, extraction stops and `truncated` is set.
//!   Skipping the deeper tags instead would let an end tag close the wrong element.
//! - Text is cut at [`MAX_TEXT_BYTES`], or at [`MAX_TEXT_GROWTH`] times the input, whichever is
//!   smaller, and `truncated` is set. List indent stops at [`MAX_LIST_INDENT`] levels. Without
//!   these, nested lists make 250 bytes of indent for each 5 byte item.

pub(crate) mod scan;

use std::mem;

use scan::{Handler, Href, Tag};

/// Most open elements the stack holds. Real pages stay far below this.
pub const MAX_DEPTH: usize = 256;
/// Most anchors kept, onion or not. Later ones are dropped, and `truncated` and `links_capped` are
/// set. A page is at most 5 MiB after decompression (`net` `Limits`) and holds at most about 68000
/// anchors that name an onion host, so the cap cuts only a page that is mostly other anchors.
/// Extract and present of such a page full of onion anchors took about 0.13 s in a release build.
pub const MAX_LINKS: usize = 100_000;
/// Most URLs of the other tags (`img`, `script`, `form` and the like) kept in `refs`.
pub const MAX_REFS: usize = 2000;
/// Longest link text, in characters.
pub const MAX_LINK_TEXT_CHARS: usize = 200;
/// Longest `href` value looked at, in bytes. A longer one gives a link with no target.
pub const MAX_HREF_BYTES: usize = 2048;
/// Longest title, in characters.
pub const MAX_TITLE_CHARS: usize = 300;

/// Most bytes of page text produced, whatever the input size. Past it, extraction
/// stops and `truncated` is set.
pub const MAX_TEXT_BYTES: usize = 4 * 1024 * 1024;
/// Page text may grow to this many times the input size, plus [`TEXT_SLACK_BYTES`].
/// Markers (list dashes and indents, heading hashes, blank lines) add a few bytes per
/// element. A larger growth means markup made to amplify.
pub const MAX_TEXT_GROWTH: usize = 8;
/// Added to the growth limit so a tiny page is not cut.
const TEXT_SLACK_BYTES: usize = 4096;
/// Deepest list indent written, in levels of two spaces. Deeper items align with this one.
pub const MAX_LIST_INDENT: usize = 6;

/// Bytes of raw link or title text kept before collapsing whitespace.
const RAW_TEXT_CAP: usize = 2048;

/// Character set used to decode the body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Charset {
    /// UTF-8, invalid bytes become U+FFFD. Also the fallback for unknown labels.
    Utf8,
    /// windows-1252. The labels `iso-8859-1` and `latin1` map here, as in the WHATWG
    /// Encoding Standard. Bytes with no mapping become U+FFFD.
    Windows1252,
    /// ASCII. Bytes of 0x80 and above become U+FFFD.
    Ascii,
    /// UTF-16, little endian. Chosen by a byte order mark, by the label `utf-16` or
    /// `utf-16le`, or by the NUL pattern of an unlabeled body. Unpaired surrogates and an
    /// odd last byte become U+FFFD.
    Utf16Le,
    /// UTF-16, big endian. Chosen by a byte order mark, by the label `utf-16be`, or by the
    /// NUL pattern of an unlabeled body.
    Utf16Be,
}

/// One link found in the page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    /// Visible link text, whitespace collapsed, cut at [`MAX_LINK_TEXT_CHARS`].
    pub text: String,
    /// The `href` as found, minus tabs, newlines and edge spaces. `None` for an
    /// absolute link to anything but an onion host (clearnet, `mailto:`,
    /// `javascript:`), so a raw clearnet URL never leaves this module. Relative
    /// links are kept. The caller resolves them against the page URL.
    pub target: Option<String>,
    /// Syntactic hint: an `http` or `https` URL whose host ends in `.onion`.
    /// Not a validation. The URL and address modules decide.
    pub is_onion: bool,
}

/// The `<base href>` of a page. A browser resolves the relative links of the page against it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Base {
    /// A relative reference or an onion URL, as found (see [`Link::target`]). Empty names the
    /// page itself.
    At(String),
    /// Anything else (clearnet, another scheme, over [`MAX_HREF_BYTES`]). The text is dropped.
    Elsewhere,
}

/// Result of [`extract`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extracted {
    /// First `<title>` outside hidden content, whitespace collapsed.
    pub title: Option<String>,
    /// Page text with headings (`#`), list items (`-`, `1.`) and line breaks.
    pub text: String,
    pub links: Vec<Link>,
    /// The URLs of the tags that are not `a`: `area`, `link`, `base`, `iframe`, `form`, `img`,
    /// `script`, a `meta` refresh and the like. Same rules as `links`, with no text. They are not
    /// shown as links: a reader of the text never sees them, and a hunt reads them apart.
    pub refs: Vec<Link>,
    /// The first `<base href>` that a browser uses, hidden or not. Not one in a `template`, in
    /// `noscript` (read as text, as with scripting on), or right after `<svg>` or `<math>`, where
    /// it is not an HTML element. One deeper inside those two is used.
    pub base: Option<Base>,
    /// The charset the body was decoded with. It can differ from the label: see [`decode`].
    pub charset: Charset,
    /// Output is incomplete: nesting passed [`MAX_DEPTH`], links passed [`MAX_LINKS`], the text
    /// passed [`MAX_TEXT_BYTES`] or [`MAX_TEXT_GROWTH`] times the input, or it is not clear what a
    /// browser shows from some point on.
    pub truncated: bool,
    /// More anchors than [`MAX_LINKS`] were read. `links` holds the first [`MAX_LINKS`] (of every
    /// anchor, also the ones that are not onion links). `truncated` is set too.
    pub links_capped: bool,
}

/// Decodes bytes with a declared charset label. An unknown or missing label
/// means UTF-8 with lossy replacement. A leading UTF-8 byte order mark is dropped.
///
/// Two things override the label, because a page controls both its label and its bytes:
///
/// - A UTF-16 byte order mark (FF FE or FE FF) picks that UTF-16 form, as in the WHATWG
///   Encoding Standard.
/// - A body with NUL in more than one byte of ten is read as UTF-16 when the NULs sit
///   on one byte parity (ASCII text in UTF-16 does). Otherwise the NULs are dropped
///   before anything else reads the bytes. Left in, they split tag names, so `<script>`
///   written as `<\0s\0c\0r...` would be shown as text instead of dropped.
pub fn decode(body: &[u8], label: Option<&str>) -> (String, Charset) {
    let (mut charset, mut body) = match body {
        [0xff, 0xfe, rest @ ..] => (Charset::Utf16Le, rest),
        [0xfe, 0xff, rest @ ..] => (Charset::Utf16Be, rest),
        _ => (label.map_or(Charset::Utf8, charset_from_label), body),
    };
    let stripped: Vec<u8>;
    if !matches!(charset, Charset::Utf16Le | Charset::Utf16Be) {
        match nul_pattern(body) {
            NulPattern::Few => {}
            NulPattern::OddBytes => charset = Charset::Utf16Le,
            NulPattern::EvenBytes => charset = Charset::Utf16Be,
            NulPattern::Scattered => {
                stripped = body.iter().copied().filter(|&b| b != 0).collect();
                body = &stripped;
            }
        }
    }
    let text = match charset {
        Charset::Utf8 => {
            let s = String::from_utf8_lossy(body);
            s.strip_prefix('\u{feff}').unwrap_or(&s).to_owned()
        }
        Charset::Windows1252 => body.iter().map(|&b| windows_1252(b)).collect(),
        Charset::Ascii => body
            .iter()
            .map(|&b| if b < 0x80 { char::from(b) } else { '\u{fffd}' })
            .collect(),
        Charset::Utf16Le => decode_utf16(body, u16::from_le_bytes),
        Charset::Utf16Be => decode_utf16(body, u16::from_be_bytes),
    };
    (text, charset)
}

fn decode_utf16(body: &[u8], unit: fn([u8; 2]) -> u16) -> String {
    let (pairs, _) = body.as_chunks::<2>();
    let units = pairs.iter().map(|&p| unit(p));
    let mut text: String = char::decode_utf16(units)
        .map(|r| r.unwrap_or('\u{fffd}'))
        .collect();
    if !body.len().is_multiple_of(2) {
        text.push('\u{fffd}');
    }
    text
}

/// Where the NUL bytes of a body sit.
#[derive(PartialEq, Eq)]
enum NulPattern {
    /// One byte in ten or less.
    Few,
    /// Mostly at odd offsets: ASCII in UTF-16 little endian.
    OddBytes,
    /// Mostly at even offsets: ASCII in UTF-16 big endian.
    EvenBytes,
    /// Many, with no pattern. Binary or hostile.
    Scattered,
}

fn nul_pattern(body: &[u8]) -> NulPattern {
    let (mut even, mut odd) = (0usize, 0usize);
    for (i, &b) in body.iter().enumerate() {
        if b == 0 {
            if i % 2 == 0 {
                even += 1;
            } else {
                odd += 1;
            }
        }
    }
    let nuls = even + odd;
    if nuls * 10 <= body.len() {
        NulPattern::Few
    } else if odd * 5 >= nuls * 4 {
        NulPattern::OddBytes
    } else if even * 5 >= nuls * 4 {
        NulPattern::EvenBytes
    } else {
        NulPattern::Scattered
    }
}

fn charset_from_label(label: &str) -> Charset {
    let l = label.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
    match l.as_str() {
        "windows-1252" | "cp1252" | "x-cp1252" | "iso-8859-1" | "iso8859-1" | "iso_8859-1"
        | "latin1" | "latin-1" | "l1" => Charset::Windows1252,
        "us-ascii" | "ascii" | "ansi_x3.4-1968" | "iso646-us" => Charset::Ascii,
        "utf-16" | "utf-16le" => Charset::Utf16Le,
        "utf-16be" => Charset::Utf16Be,
        _ => Charset::Utf8,
    }
}

fn windows_1252(b: u8) -> char {
    const HIGH: [u32; 32] = [
        0x20AC, 0xFFFD, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160,
        0x2039, 0x0152, 0xFFFD, 0x017D, 0xFFFD, 0xFFFD, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022,
        0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0xFFFD, 0x017E, 0x0178,
    ];
    match b {
        0x80..=0x9F => char::from_u32(HIGH[usize::from(b - 0x80)]).unwrap_or('\u{fffd}'),
        _ => char::from(b),
    }
}

/// Decodes `body` and extracts text and links. Never panics, whatever the bytes.
pub fn extract(body: &[u8], charset: Option<&str>) -> Extracted {
    let (html, charset) = decode(body, charset);
    let mut builder = Builder {
        out_cap: MAX_TEXT_BYTES.min(
            html.len()
                .saturating_mul(MAX_TEXT_GROWTH)
                .saturating_add(TEXT_SLACK_BYTES),
        ),
        ..Builder::default()
    };
    scan::scan(&html, &mut builder);
    builder.finish(charset)
}

// ---------------------------------------------------------------- builder

/// Pending whitespace between two pieces of text. Ordered by strength.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
enum Gap {
    #[default]
    None,
    Space,
    Line,
    Blank,
}

struct Frame {
    name: String,
    hides: bool,
    pre: bool,
    is_link: bool,
    is_title: bool,
    /// A browser reads a child start tag of this element as SVG or MathML, if it agrees with us
    /// on the stack: see [`Builder::doubt`].
    foreign: bool,
    /// The same, when in doubt: a browser may read a child as SVG or MathML.
    maybe_foreign: bool,
    /// The element itself is SVG or MathML.
    in_svg_or_math: bool,
    /// An HTML tag inside it made a browser close it already.
    broken_out: bool,
    /// A browser may have closed it already, so its end tag may close nothing that hides. For a
    /// `form`, a `</form>` came since it opened.
    ended: bool,
    /// The [`name_bit`]s of this element and of all under it on the stack.
    below: u16,
    /// Items seen so far, for `ul` and `ol`.
    items: u32,
}

/// An element that left [`Builder::stack`] and that a browser may still have open.
struct Kept {
    name: String,
    hides: bool,
    /// The stack length when it left. Frames at this index and above are inside it.
    depth: usize,
    /// A `form` that no `</form>` closes any more.
    ended: bool,
}

/// What closes elements: an end tag, or a start tag that implies one.
#[derive(Clone, Copy)]
enum By<'a> {
    End(&'a str),
    Start(&'a str),
}

struct OpenLink {
    raw_text: String,
    target: Option<String>,
    is_onion: bool,
}

#[derive(Default)]
struct Builder {
    out: String,
    gap: Gap,
    /// List marker or heading marker, written before the next text.
    prefix: String,
    stack: Vec<Frame>,
    /// Outermost first, so `depth` never goes down. It only hides: nothing else reads the page
    /// through it. Empty when nothing is hidden.
    kept: Vec<Kept>,
    /// The stack of a browser can differ from the lowest this many frames, so their `foreign`
    /// does not count.
    doubt: usize,
    /// An `svg` or `math` start tag was read.
    saw_foreign: bool,
    /// A `table` or `template` start tag was read.
    saw_table: bool,
    /// A `form` start tag came and no `</form>` since, so a browser ignores the next one.
    form_open: bool,
    /// The scanner passed markup that a browser may read another way after such a tag. From there
    /// to the end of the page, no element inside `svg` or `math` ends at `/>`.
    lost: bool,
    /// Open frames that hide their content.
    hidden: usize,
    pre: usize,
    title: Option<String>,
    title_raw: String,
    in_title: bool,
    link: Option<OpenLink>,
    links: Vec<Link>,
    refs: Vec<Link>,
    base: Option<Base>,
    /// The last tag opened an `svg` or `math` element and no other tag came since.
    in_foreign_root: bool,
    truncated: bool,
    links_capped: bool,
    stopped: bool,
    /// Output size at which extraction stops. See [`MAX_TEXT_BYTES`].
    out_cap: usize,
}

impl Builder {
    fn finish(mut self, charset: Charset) -> Extracted {
        // Close a link left open at end of input.
        self.close_link();
        let title = self.title.take().or_else(|| {
            let t = collapse(&self.title_raw, MAX_TITLE_CHARS);
            (!t.is_empty()).then_some(t)
        });
        Extracted {
            title,
            text: self.out.trim_end().to_owned(),
            links: self.links,
            refs: self.refs,
            base: self.base,
            charset,
            truncated: self.truncated,
            links_capped: self.links_capped,
        }
    }

    // ------------------------------------------------------------ output

    fn flush_gap(&mut self) {
        let gap = mem::take(&mut self.gap);
        if !self.out.is_empty() {
            match gap {
                Gap::None => {}
                Gap::Space => {
                    if self.prefix.is_empty() && !self.out.ends_with(char::is_whitespace) {
                        self.out.push(' ');
                    }
                }
                Gap::Line => {
                    if !self.out.ends_with('\n') {
                        self.out.push('\n');
                    }
                }
                Gap::Blank => {
                    let have = self.out.chars().rev().take_while(|&c| c == '\n').count();
                    for _ in have..2 {
                        self.out.push('\n');
                    }
                }
            }
        }
        if !self.prefix.is_empty() {
            let p = mem::take(&mut self.prefix);
            self.out.push_str(&p);
        }
    }

    fn emit(&mut self, c: char) {
        // Room for a pending prefix, a gap of up to two bytes and this character.
        if self.out.len() + self.prefix.len() + 8 > self.out_cap {
            self.stopped = true;
            self.truncated = true;
            return;
        }
        if self.gap != Gap::None || !self.prefix.is_empty() {
            self.flush_gap();
        }
        self.out.push(c);
    }

    fn want(&mut self, gap: Gap) {
        if gap > self.gap {
            self.gap = gap;
        }
    }

    fn add_text(&mut self, s: &str) {
        if self.stopped || self.hides() {
            return;
        }
        if self.in_title {
            push_capped(&mut self.title_raw, s);
            return;
        }
        if let Some(link) = self.link.as_mut() {
            push_capped(&mut link.raw_text, s);
        }
        for c in s.chars() {
            if c == '\0' {
                continue;
            }
            if self.pre == 0 && c.is_whitespace() {
                self.want(Gap::Space);
            } else {
                self.emit(c);
                if self.stopped {
                    return;
                }
            }
        }
    }

    // ------------------------------------------------------------ tags

    /// True when the element ends at its start tag.
    fn start_tag(&mut self, tag: &Tag) -> bool {
        let name: &str = &tag.name;
        if self.stopped {
            return false;
        }
        let hidden = tag.hidden || tag.aria_hidden == Some(true);
        let foreign = self.maybe_foreign();
        self.saw_table |= matches!(name, "table" | "template");
        // After a `col` in a `template`, a browser ignores most start tags, `svg` and `math` too.
        if name == "col" && self.stack.iter().any(|f| f.name == "template") {
            self.lost = true;
        }
        // A plain `font` is one of their elements, if it is sure that a browser still reads them.
        let breaks = breaks_out(name) && (name != "font" || tag.styled_font || !self.in_foreign());
        // Before `break_out`, which would forget that an open `template` can be one of SVG.
        if matches!(name, "body" | "html") && hidden && !(foreign && name == "html") {
            self.hide_what_was_read();
        }
        if breaks {
            self.break_out();
        }
        // In SVG and MathML a table part is one of their elements.
        if breaks || (is_table_part(name) && !self.in_foreign()) {
            self.doubt = self.stack.len();
        }
        if !foreign || breaks {
            self.close_unseen(name);
        }
        if matches!(name, "a" | "nobr") && !foreign {
            // A browser closes an open one first.
            self.release(name);
        }
        // A new table section closes the one before it. In SVG and MathML the tag is no section.
        if is_table_section(name) && !hidden && !self.stack.iter().any(|f| f.in_svg_or_math) {
            self.release_sections();
        }
        let visible = !self.hides();
        // A browser uses a `base` under a hidden element too. A `template` is inert. A `base`
        // right inside `svg` or `math` is an element of that language, not a `base`.
        if name != "base" {
            self.in_foreign_root = matches!(name, "svg" | "math") && !tag.self_closing;
        } else if self.base.is_none()
            && !self.in_foreign_root
            && !self.stack.iter().any(|f| f.name == "template")
            && !self.kept.iter().any(|k| k.name == "template")
        {
            self.note_base(&tag.href);
        }
        if visible {
            self.note_refs(tag);
        }

        // In SVG and MathML a void name is an element like any other, so it can hide what follows.
        if is_void(name) && !(hidden && foreign && !breaks) {
            if visible {
                match name {
                    "br" => {
                        let g = if self.gap >= Gap::Line {
                            Gap::Blank
                        } else {
                            Gap::Line
                        };
                        self.want(g);
                    }
                    "hr" => self.want(Gap::Blank),
                    _ => {}
                }
            }
            return false;
        }

        // `svg` or `math`, or an element inside one. A browser ends it here on `/>`.
        let root = matches!(name, "svg" | "math");
        self.saw_foreign |= root;
        if tag.self_closing && (root || self.in_foreign()) {
            return true;
        }

        if !foreign || breaks {
            self.close_implied(name);
        }

        let mut hide = hides_by_name(name);
        // Only the first title is the page title. Later ones are not rendered.
        let first_title = name == "title" && self.title.is_none() && !self.in_title;
        if name == "title" && !first_title {
            hide = true;
        }
        hide |= hidden;

        if self.stack.len() + self.kept.len() >= MAX_DEPTH {
            self.stopped = true;
            self.truncated = true;
            return false;
        }

        let mut is_link = false;
        if visible && !hide {
            let gap = self.gap_for(name);
            self.want(gap);
            match name {
                "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                    let level = name
                        .as_bytes()
                        .get(1)
                        .map_or(1, |d| usize::from(d.saturating_sub(b'0')));
                    self.prefix.push_str(&"#".repeat(level));
                    self.prefix.push(' ');
                }
                "li" => self.list_item_prefix(),
                "td" | "th" => {
                    if !self.out.is_empty() && self.gap < Gap::Line && !self.out.ends_with('\n') {
                        self.prefix.push_str(" | ");
                        self.gap = Gap::None;
                    }
                }
                "a" => {
                    let found = match &tag.href {
                        Href::Missing => None,
                        Href::TooLong => Some(Some((None, false))),
                        Href::Text(h) => Some(classify_href(h)),
                    };
                    if let Some(class) = found {
                        // A new link ends an open one, as in HTML.
                        self.close_link();
                        if let Some((target, is_onion)) = class {
                            self.link = Some(OpenLink {
                                raw_text: String::new(),
                                target,
                                is_onion,
                            });
                            is_link = true;
                        }
                    }
                }
                _ => {}
            }
        }

        // With no table anywhere a browser drops the tag, so it is no element here either.
        if self.drops(name) {
            return false;
        }
        if name == "form" && !foreign {
            self.form_open = true;
        }

        let is_title = first_title && visible && !hide;
        let pre = matches!(name, "pre" | "xmp" | "plaintext" | "textarea");
        if hide {
            self.hidden += 1;
        }
        if pre {
            self.pre += 1;
        }
        if is_title {
            self.in_title = true;
        }
        let in_svg_or_math = root || self.in_foreign();
        let foreign = in_svg_or_math && !is_integration_point(name);
        let maybe_foreign = (root || self.maybe_foreign()) && !breaks && !self.holds_html(name);
        self.stack.push(Frame {
            name: tag.name.clone(),
            hides: hide,
            pre,
            is_link,
            is_title,
            foreign,
            maybe_foreign,
            in_svg_or_math,
            broken_out: false,
            ended: false,
            below: name_bit(name) | self.stack.last().map_or(0, |f| f.below),
            items: 0,
        });
        false
    }

    fn end_tag(&mut self, name: &str) {
        if self.stopped {
            return;
        }
        self.in_foreign_root = false;
        if matches!(name, "p" | "br") {
            self.break_out();
        }
        if is_heading(name) {
            self.end_other_heading(name);
        }
        // The end tag of a kept element goes to it, and a browser closes nothing else.
        let used = self.release(name);
        // A browser ignores a second `</form>`, so it closes no `form` that one came for.
        let spent = |f: &Frame| name == "form" && f.ended && f.hides;
        let found = self.stack.iter().rposition(|f| f.name == name && !spent(f));
        let Some(idx) = found else {
            // A browser can still act on it (`</p>`, `</br>`, `</h2>` on an `h1`) or have an
            // element of this name open, and leave `svg` or `math`.
            self.doubt = self.stack.len();
            // The end tag of a dropped table part still ends its line.
            if self.drops(name) && !self.hides() {
                self.want(block_gap(name));
            }
            self.note_form_end(name);
            return;
        };
        // A browser closed this one at a breakout tag, so the end tag may go to one further out.
        if self.stack.get(idx).is_some_and(|f| f.broken_out)
            && let Some(outer) = self
                .stack
                .iter_mut()
                .take(idx)
                .rfind(|f| f.name == name && !f.broken_out)
        {
            outer.ended = true;
        }
        self.pop_to(idx, By::End(name), used);
        self.note_form_end(name);
        if !self.hides() {
            let gap = self.gap_for(name);
            self.want(gap);
        }
    }

    /// After a `</form>` a browser has no current `form`: no later `</form>` closes an open one.
    fn note_form_end(&mut self, name: &str) {
        if name != "form" || self.is_open("template") {
            return;
        }
        self.form_open = false;
        if self.is_open("form") {
            for f in self.stack.iter_mut().filter(|f| f.name == "form") {
                f.ended = true;
            }
        }
        for k in self.kept.iter_mut().filter(|k| k.name == "form") {
            k.ended = true;
        }
    }

    /// The end tag of any heading level closes the innermost heading in a browser.
    fn end_other_heading(&mut self, end: &str) {
        if !self.is_open(end) {
            return;
        }
        let innermost = self
            .stack
            .iter()
            .enumerate()
            .rfind(|(_, f)| is_heading(&f.name) || is_scope(&f.name));
        if let Some((i, f)) = innermost
            && is_heading(&f.name)
            && f.name != end
        {
            self.mark_ended(i);
        }
    }

    fn is_ended(&self, at: usize) -> bool {
        self.stack.get(at).is_some_and(|f| f.ended)
    }

    /// A browser may have closed the element at `from` and all inside it.
    fn mark_ended(&mut self, from: usize) {
        for f in self.stack.iter_mut().skip(from) {
            f.ended = true;
        }
    }

    /// True when an element that shares the [`name_bit`] of `name` is on the stack. Only for the
    /// names that have one. It spares the walk down a deep stack.
    fn is_open(&self, name: &str) -> bool {
        self.stack
            .last()
            .is_some_and(|f| f.below & name_bit(name) != 0)
    }

    /// Index of the innermost open `name`, with no element that `stop` accepts inside it.
    fn nearest(&self, name: &str, stop: fn(&str) -> bool) -> Option<usize> {
        if !self.is_open(name) {
            return None;
        }
        let at = self
            .stack
            .iter()
            .rposition(|f| f.name == name || stop(&f.name))?;
        self.stack.get(at).filter(|f| f.name == name).map(|_| at)
    }

    /// The innermost open table, if a browser reads a tag here as in it and not as in a cell.
    fn table_mode(&self) -> Option<usize> {
        self.nearest("table", |n| {
            matches!(n, "td" | "th" | "caption" | "template")
        })
    }

    /// Marks what a browser closes at this start tag and [`Builder::close_implied`] leaves open.
    fn close_unseen(&mut self, name: &str) {
        let from = match name {
            // A second one closes the first.
            "table" => self.table_mode(),
            "button" => self.nearest("button", is_scope),
            "select" | "input" | "textarea" | "keygen" => {
                self.nearest("select", |n| n == "template")
            }
            // These close an open `p`, and `close_implied` does not see them do it.
            "center" | "dd" | "dialog" | "dir" | "dt" | "hr" | "li" | "listing" | "plaintext"
            | "search" | "summary" | "xmp" => self
                .nearest("p", |n| is_scope(n) || n == "button")
                .filter(|&p| !self.is_ended(p)),
            // A new part of a table closes what is open in it.
            n if is_table_part(n) => self.nearest("table", |n| n == "template").map(|t| t + 1),
            _ => None,
        };
        let Some(from) = from else { return };
        let stays = |open: &str| match name {
            "tr" => is_table_section(open),
            "td" | "th" => is_table_section(open) || open == "tr",
            _ => false,
        };
        for f in self.stack.iter_mut().skip(from) {
            if !stays(&f.name) {
                f.ended = true;
            }
        }
    }

    /// A browser adds the attributes of a late `body` or `html` tag to the element it has, so the
    /// text before the tag is hidden too. The title stays.
    fn hide_what_was_read(&mut self) {
        // Not from inside an HTML `template`, which is inert.
        if self
            .stack
            .iter()
            .any(|f| f.name == "template" && !f.in_svg_or_math && !f.maybe_foreign)
        {
            return;
        }
        self.out.clear();
        self.prefix.clear();
        self.gap = Gap::None;
        self.link = None;
        self.links.clear();
        self.refs.clear();
    }

    /// Gap around a block. A list inside a list item stays tight.
    fn gap_for(&self, name: &str) -> Gap {
        let nested = matches!(name, "ul" | "ol")
            && self.stack.iter().any(|f| matches!(&*f.name, "ul" | "ol"));
        if nested { Gap::Line } else { block_gap(name) }
    }

    /// Closes the element at `idx` and all inside it. With `keep_all`, a browser closes none.
    fn pop_to(&mut self, idx: usize, by: By, keep_all: bool) {
        // A browser does not always close the elements in between, so its stack can differ.
        let unsure = self.stack.len() > idx + 1;
        if self.hides() {
            let from = if keep_all {
                idx
            } else {
                self.kept_from(by, idx)
            };
            self.keep(by, idx, from);
        }
        while self.stack.len() > idx {
            self.pop();
        }
        if unsure {
            self.doubt = self.stack.len();
        }
        self.forget_if_all_shown();
    }

    /// True when text here is not rendered.
    fn hides(&self) -> bool {
        self.hidden > 0 || self.kept.iter().any(|k| k.hides)
    }

    /// True when a browser may have closed the element at `idx` before its end tag came: a tag
    /// implied its end, or an HTML element inside it, with no integration point between, left SVG
    /// or MathML.
    fn closed_before(&self, idx: usize) -> bool {
        let Some((target, above)) = self.stack.get(idx..).and_then(<[Frame]>::split_first) else {
            return false;
        };
        target.ended
            || (target.in_svg_or_math
                && !is_integration_point(&target.name)
                && above
                    .iter()
                    .take_while(|f| !is_integration_point(&f.name))
                    .any(|f| !f.in_svg_or_math))
    }

    /// Lowest index, `idx` or above, from which a browser may keep the elements open when `by`
    /// closes the one at `idx`. The stack length when it closes all of them.
    fn kept_from(&self, by: By, idx: usize) -> usize {
        let from = self.kept_by_rules(by, idx);
        // Its end tag then closes nothing inside it. This only ever keeps more.
        if matches!(by, By::End(_)) && self.closed_before(idx) {
            from.min(idx + 1)
        } else {
            from
        }
    }

    fn kept_by_rules(&self, by: By, idx: usize) -> usize {
        let len = self.stack.len();
        let Some(inside) = self.stack.get(idx..) else {
            return len;
        };
        let Some((target, above)) = inside.split_first() else {
            return len;
        };
        let kept_above = || self.kept.iter().filter(|k| k.depth > idx);
        // A browser ignores a second `head`, `body` or `html` tag, so they are in no one's way.
        let names_above = || {
            above
                .iter()
                .map(|f| &*f.name)
                .chain(kept_above().map(|k| &*k.name))
                .filter(|n| !matches!(*n, "head" | "body" | "html"))
                .filter(|n| !self.ignores(n))
        };
        match by {
            // A browser closes neither before the end of the page.
            By::End("body" | "html") => return idx,
            // A browser closed `target` at the tag that broke out of it. What came later is open.
            By::End(_) if target.broken_out => return idx + 1,
            // Some browsers drop most tags inside a `select`, so they drop this one.
            By::End(end)
                if !matches!(end, "option" | "optgroup" | "template")
                    && names_above().next().is_some()
                    && self.stack.iter().take(idx).any(|f| f.name == "select") =>
            {
                return idx;
            }
            // In SVG and MathML an end tag closes every element up to its own.
            By::End(_) if inside.iter().all(|f| f.in_svg_or_math) && kept_above().count() == 0 => {
                return len;
            }
            // A browser dropped the tag that opened `target`, so it was never open.
            By::End(end) | By::Start(end) if self.ignores(end) => return idx + 1,
            // A browser closed this part of a table when a later one started.
            By::End(end)
                if above
                    .iter()
                    .take_while(|f| f.name != "table")
                    .any(|f| replaces(&f.name, end)) =>
            {
                return idx;
            }
            // A browser ignores a `form` inside a `form`, and one right in a table closes no `p`.
            By::Start("form")
                if self.form_open
                    || self.table_mode().is_some()
                    || self.stack.iter().any(|f| f.name == "form") =>
            {
                return idx;
            }
            // A heading ends a heading that is the current element, and no other.
            By::Start(start)
                if is_heading(start)
                    && is_heading(&target.name)
                    && names_above().any(|n| !is_formatting(n)) =>
            {
                return idx;
            }
            // An `option` never ends an `optgroup`, and an `optgroup` does only in a `select`.
            By::Start(start @ ("option" | "optgroup"))
                if target.name == "optgroup"
                    && (start == "option" || !self.stack.iter().any(|f| f.name == "select")) =>
            {
                return idx;
            }
            // A row does not end its table section.
            By::Start("tr") if is_table_section(&target.name) => {
                return idx;
            }
            // HTML rules match HTML elements only, so they pass over `target`.
            By::End(_)
                if target.in_svg_or_math
                    && is_integration_point(&target.name)
                    && above.iter().any(|f| !f.in_svg_or_math) =>
            {
                return idx;
            }
            _ => {}
        }
        if names_above().any(|n| blocks(by, n)) {
            return idx;
        }
        let formatting = match by {
            By::End(end) => is_formatting(end),
            By::Start(start) => start == "a",
        };
        // A browser can leave the special elements inside `target` open: it moves them out of a
        // formatting element, and it closed a `p` already when it opened them.
        if !formatting && target.name != "p" {
            return len;
        }
        let specials = || above.iter().filter(|f| is_special(&f.name));
        // After eight moves it gives up, and the formatting element stays around what follows.
        if (formatting && target.hides && specials().count() >= 8)
            || kept_above().any(|k| is_special(&k.name))
        {
            return idx;
        }
        above
            .iter()
            .position(|f| is_special(&f.name))
            .map_or(len, |i| idx + 1 + i)
    }

    /// A tag that is no element here either: a table part, with no `table`, `template`, `svg` or
    /// `math` on the page so far.
    fn drops(&self, name: &str) -> bool {
        is_table_part(name) && !self.saw_table && !self.saw_foreign
    }

    /// With no table and no `template`, a browser ignores the tags of table parts.
    fn ignores(&self, name: &str) -> bool {
        let holds = |n: &str| matches!(n, "table" | "template");
        is_table_part(name)
            && !self.stack.iter().any(|f| holds(&f.name))
            && !self.kept.iter().any(|k| holds(&k.name))
    }

    /// Records the elements of `idx..` that a browser may keep open: those from `from` on, a
    /// `body` or `html`, and a formatting element inside the target, which a browser reopens.
    fn keep(&mut self, by: By, idx: usize, from: usize) {
        // A browser closes nothing at a tag that it ignores, or at the end tag of an element that it
        // closed already.
        let closed_nothing = match by {
            By::End(end) => {
                self.ignores(end)
                    || self.stack.get(idx).is_some_and(|f| f.broken_out)
                    || self.closed_before(idx)
            }
            By::Start(start) => self.ignores(start),
        };
        // Closing a cell, a `template` and the like ends the reopening for what is inside.
        // A browser ends it only for what is inside the innermost marker, also one that closes
        // with no end tag of its own.
        let ends = !closed_nothing
            && self
                .stack
                .iter()
                .take(from)
                .skip(idx)
                .any(|f| closes_marker(by, &f.name) && !self.ignores(&f.name));
        let marker = ends.then(|| self.innermost_marker(idx)).flatten();
        if let Some(m) = marker {
            self.kept
                .retain(|k| k.depth <= m || !is_formatting(&k.name));
        }
        // What a browser closes takes the elements kept inside it along. A row or a cell never
        // closes a table section.
        let row = matches!(
            by,
            By::End("tr" | "td" | "th") | By::Start("tr" | "td" | "th")
        );
        if from == self.stack.len() && !closed_nothing {
            self.kept.retain(|k| {
                k.depth <= idx
                    || is_formatting(&k.name)
                    || matches!(&*k.name, "body" | "html")
                    || (row && is_table_section(&k.name))
            });
        }
        let kept: Vec<Kept> = self
            .stack
            .iter()
            .enumerate()
            .skip(idx)
            .filter(|(_, f)| f.in_svg_or_math || !self.ignores(&f.name))
            .filter(|&(i, f)| {
                (i >= from && !f.broken_out)
                    || matches!(&*f.name, "body" | "html")
                    || (i > idx
                        && is_formatting(&f.name)
                        && !f.in_svg_or_math
                        && marker.is_none_or(|m| m > i))
            })
            .map(|(_, f)| Kept {
                name: f.name.clone(),
                hides: f.hides,
                depth: idx,
                ended: matches!(by, By::End("form")),
            })
            .collect();
        // Elements kept before from inside these go after them.
        let at = self.kept.partition_point(|k| k.depth <= idx);
        self.kept.splice(at..at, kept);
    }

    /// The innermost marker at `idx` or above. A cell replaces an earlier one and does not nest in
    /// it, unless a `table` lies between.
    fn innermost_marker(&self, idx: usize) -> Option<usize> {
        let mut found = None;
        let mut cell_fits = true;
        for (i, f) in self.stack.iter().enumerate().skip(idx) {
            let cell = matches!(&*f.name, "caption" | "td" | "th");
            cell_fits |= f.name == "table";
            if is_marker(&f.name) && !self.ignores(&f.name) && (!cell || cell_fits) {
                found = Some(i);
                cell_fits &= !cell;
            }
        }
        found
    }

    /// Closes the kept element that this end tag is for, if a browser would reach it.
    fn release(&mut self, end: &str) -> bool {
        if matches!(end, "body" | "html") {
            return false;
        }
        let Some(at) = self.kept.iter().rposition(|k| k.name == end) else {
            return false;
        };
        if self.ignores(end) || (end == "form" && self.kept.get(at).is_some_and(|k| k.ended)) {
            return false;
        }
        let by = By::End(end);
        let depth = self.kept.get(at).map_or(0, |k| k.depth);
        // A newer element of this name takes the end tag, and a barrier stops it.
        let newer = self.stack.iter().skip(depth).map(|f| &*f.name);
        let inside = self.kept.iter().skip(at + 1).map(|k| &*k.name);
        if newer.clone().any(|n| n == end) || newer.chain(inside).any(|n| blocks(by, n)) {
            return false;
        }
        if is_formatting(end) || end == "form" {
            // Only this one leaves. What is inside stays open.
            self.kept.remove(at);
        } else {
            self.close_kept(at, matches!(end, "tr" | "td" | "th"));
        }
        self.forget_if_all_shown();
        true
    }

    /// Closes the kept table sections of the innermost open table, if it is clear that a browser
    /// reads a table there.
    fn release_sections(&mut self) {
        let Some(table) = self.stack.iter().rposition(|f| f.name == "table") else {
            return;
        };
        let unclear = |n: &str| matches!(n, "template" | "select" | "svg" | "math");
        if self.stack.iter().skip(table).any(|f| unclear(&f.name))
            || self
                .kept
                .iter()
                .any(|k| k.name == "table" || unclear(&k.name))
        {
            return;
        }
        let first = self
            .kept
            .iter()
            .position(|k| k.depth > table && is_table_section(&k.name));
        if let Some(at) = first {
            self.close_kept(at, false);
            self.forget_if_all_shown();
        }
    }

    /// Drops the kept element at `at` and those listed after it. A browser reopens formatting
    /// elements, `body` and `html` stay open, and a row or a cell does not close a table section.
    fn close_kept(&mut self, at: usize, row: bool) {
        let tail = self.kept.split_off(at);
        self.kept.extend(tail.into_iter().skip(1).filter(|k| {
            is_formatting(&k.name)
                || matches!(&*k.name, "body" | "html")
                || (row && is_table_section(&k.name))
        }));
    }

    /// With nothing hidden, the kept elements have nothing to protect.
    fn forget_if_all_shown(&mut self) {
        if !self.hides() {
            self.kept.clear();
        }
    }

    /// A browser closes the open SVG and MathML elements here, up to an integration point.
    fn break_out(&mut self) {
        for f in self.stack.iter_mut().rev().take_while(|f| f.foreign) {
            f.broken_out = true;
        }
        for f in self.stack.iter_mut().rev().take_while(|f| f.maybe_foreign) {
            f.maybe_foreign = false;
        }
    }

    /// True when a browser may read a start tag here as SVG or MathML.
    fn maybe_foreign(&self) -> bool {
        self.stack
            .last()
            .is_some_and(|f| f.maybe_foreign && !f.broken_out)
    }

    /// True when a browser surely reads HTML inside an element of this name opened here. The
    /// names of SVG mean nothing in MathML, and `annotation-xml` holds HTML only with some
    /// attributes.
    fn holds_html(&self, name: &str) -> bool {
        matches!(name, "mi" | "mo" | "mn" | "ms" | "mtext")
            || (matches!(name, "foreignobject" | "desc" | "title")
                && self
                    .stack
                    .iter()
                    .rfind(|f| matches!(&*f.name, "svg" | "math"))
                    .is_some_and(|f| f.name == "svg"))
    }

    /// Stops when raw text holds markup that a browser may read in SVG or MathML, and that can
    /// leave something hidden open. A tag there ends `svg` and `math`.
    fn check_raw_markup(&mut self, content: &str) {
        // The raw-text element is on top. Under an HTML parent, as inside `foreignObject` or
        // `mtext`, a browser reads it as HTML too, so its content is only text.
        let under_html = self
            .stack
            .iter()
            .rev()
            .nth(1)
            .is_some_and(|f| !f.maybe_foreign || f.broken_out);
        if !self.saw_foreign || under_html {
            return;
        }
        let root = |f: &Frame| matches!(&*f.name, "svg" | "math") && !f.broken_out;
        let Some(root) = self.stack.iter().position(root) else {
            return;
        };
        let outer =
            self.stack.iter().take(root).any(|f| f.hides) || self.kept.iter().any(|k| k.hides);
        let raw = self.stack.last().map_or("", |f| &*f.name);
        // These show their text, and a browser may read a tag in it as an element of MathML.
        let shown = matches!(raw, "textarea" | "xmp" | "plaintext");
        // An SVG `title` holds HTML: its tags end nothing, and one can still hide what follows.
        let html = raw == "title" && self.stack.get(root).is_some_and(|f| f.name == "svg");
        let mut broke = html;
        let (mut stays, mut hides, mut hides_any, mut hides_page) = (false, false, false, false);
        scan::tags_in(content, |tag, end| {
            let name: &str = &tag.name;
            let breaking = !html
                && if end {
                    matches!(name, "p" | "br")
                } else {
                    breaks_out(name) && (name != "font" || tag.styled_font)
                };
            broke |= breaking;
            if end {
                return;
            }
            // An element that stays open and stops the end tag of what is around `svg` or `math`.
            stays |= breaking && is_special(name) && !is_void(name);
            let hidden = tag.hidden || tag.aria_hidden == Some(true);
            // Other raw-text names end where this text ends, so they hide nothing after it.
            let hiding = hidden || name == "template";
            hides_any |= hiding;
            hides |= broke && hiding;
            hides_page |= broke && hidden && matches!(name, "body" | "html");
        });
        if hides_page {
            self.hide_what_was_read();
        }
        if hides || (outer && stays) || (shown && hides_any) {
            self.stopped = true;
            self.truncated = true;
        }
    }

    /// True when a browser surely reads a start tag here as SVG or MathML.
    fn in_foreign(&self) -> bool {
        !self.lost && self.stack.len() > self.doubt && self.stack.last().is_some_and(|f| f.foreign)
    }

    fn pop(&mut self) {
        let Some(f) = self.stack.pop() else { return };
        self.doubt = self.doubt.min(self.stack.len());
        for k in &mut self.kept {
            k.depth = k.depth.min(self.stack.len());
        }
        if f.hides {
            self.hidden = self.hidden.saturating_sub(1);
        }
        if f.pre {
            self.pre = self.pre.saturating_sub(1);
        }
        if f.is_link {
            self.close_link();
        }
        if f.is_title {
            self.in_title = false;
            let t = collapse(&self.title_raw, MAX_TITLE_CHARS);
            self.title = Some(t);
        }
    }

    /// Closes elements that a new start tag ends by the HTML rules for
    /// `p`, `li`, `dt`, `dd`, `td`, `th`, `tr`, `option` and headings. Without
    /// this, pages that omit end tags would hit [`MAX_DEPTH`].
    fn close_implied(&mut self, name: &str) {
        let (targets, barriers): (&[&str], &[&str]) = match name {
            "a" => (&["a"], P_BARRIERS),
            "li" => (&["li"], &["ul", "ol", "table", "template", "svg"]),
            "dt" | "dd" => (&["dt", "dd"], &["dl", "table", "template", "svg"]),
            "td" | "th" => (&["td", "th"], &["tr", "table", "template", "svg"]),
            "tr" | "thead" | "tbody" | "tfoot" => (
                &["tr", "td", "th", "thead", "tbody", "tfoot"],
                &["table", "template", "svg"],
            ),
            "option" | "optgroup" => (&["option", "optgroup"], &["select", "template", "svg"]),
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                // A heading directly inside a heading ends it, as in HTML.
                if self.stack.last().is_some_and(|f| is_heading(&f.name)) {
                    self.pop_to(self.stack.len() - 1, By::Start(name), false);
                }
                (&["p"], P_BARRIERS)
            }
            n if closes_p(n) => (&["p"], P_BARRIERS),
            _ => return,
        };
        if !targets.iter().any(|t| self.is_open(t)) {
            return;
        }
        let mut found = None;
        // A hidden element is in the way.
        let mut shielded = false;
        for (i, f) in self.stack.iter().enumerate().rev() {
            let n: &str = &f.name;
            if targets.contains(&n) {
                found = Some(i);
                break;
            }
            shielded |= f.hides;
            // A browser is past an `svg` that a tag broke out of.
            let barrier = barriers.contains(&n) && !(n == "svg" && f.broken_out);
            if barrier || (shielded && blocks(By::Start(name), n)) {
                break;
            }
        }
        let Some(i) = found else { return };
        // Never pop through a hidden element: that could show hidden text. A browser may close the
        // target all the same, so remember that.
        if !shielded {
            self.pop_to(i, By::Start(name), false);
        } else if !self.is_ended(i) {
            // What opened after an earlier mark is not inside the target in a browser.
            self.mark_ended(i);
        }
    }

    fn list_item_prefix(&mut self) {
        let mut depth = 0usize;
        let mut marker = None;
        for f in self.stack.iter_mut().rev() {
            let n: &str = &f.name;
            if n == "ul" || n == "ol" {
                depth += 1;
                if marker.is_none() {
                    f.items = f.items.saturating_add(1);
                    marker = Some(if n == "ol" {
                        format!("{}. ", f.items)
                    } else {
                        "- ".to_owned()
                    });
                }
            }
        }
        // Deep nesting is capped so the indent of one item stays small.
        let indent = depth.saturating_sub(1).min(MAX_LIST_INDENT);
        self.prefix.push_str(&"  ".repeat(indent));
        self.prefix.push_str(marker.as_deref().unwrap_or("- "));
    }

    /// Keeps the URLs of a tag that is not `a`. A hunt cannot see them in the text.
    fn note_refs(&mut self, tag: &Tag) {
        if tag.name == "a" {
            return;
        }
        let meta = match &tag.content {
            Href::Text(c) if tag.name == "meta" => refresh_url(c).map(|u| Href::Text(u.to_owned())),
            _ => None,
        };
        for h in [&tag.href, &tag.src] {
            self.note_ref(h);
        }
        if let Some(h) = &meta {
            self.note_ref(h);
        }
    }

    fn note_base(&mut self, href: &Href) {
        self.base = match href {
            Href::Missing => None,
            Href::TooLong => Some(Base::Elsewhere),
            Href::Text(h) => Some(match classify_href(h) {
                None => Base::At(String::new()),
                Some((Some(target), _)) => Base::At(target),
                Some((None, _)) => Base::Elsewhere,
            }),
        };
    }

    fn note_ref(&mut self, href: &Href) {
        let class = match href {
            Href::Missing => return,
            Href::TooLong => Some((None, false)),
            Href::Text(h) => classify_href(h),
        };
        let Some((target, is_onion)) = class else {
            return;
        };
        if self.refs.len() >= MAX_REFS {
            self.truncated = true;
            return;
        }
        self.refs.push(Link {
            text: String::new(),
            target,
            is_onion,
        });
    }

    fn close_link(&mut self) {
        let Some(open) = self.link.take() else { return };
        if self.links.len() >= MAX_LINKS {
            self.truncated = true;
            self.links_capped = true;
            return;
        }
        self.links.push(Link {
            text: collapse(&open.raw_text, MAX_LINK_TEXT_CHARS),
            target: open.target,
            is_onion: open.is_onion,
        });
    }
}

impl Handler for Builder {
    fn start(&mut self, tag: &Tag) -> bool {
        self.start_tag(tag)
    }

    fn markup_in_raw_text(&mut self, content: &str) {
        self.lost |= self.saw_foreign;
        self.check_raw_markup(content);
    }

    fn end(&mut self, name: &str) {
        self.end_tag(name);
    }

    fn text(&mut self, text: &str) {
        self.add_text(text);
    }

    fn stopped(&self) -> bool {
        self.stopped
    }
}

/// True when an open element `name` inside the target of `by` makes a browser leave the target,
/// or `name` itself, open. The HTML rules for "in scope" and for the "special" elements.
fn blocks(by: By, name: &str) -> bool {
    match by {
        // It closes everything.
        By::End("template") => false,
        By::End(end) if is_table_part(end) || end == "table" => {
            matches!(name, "table" | "template")
        }
        // The `form` alone leaves the stack. What is inside stays in it.
        By::End("form") => !has_implied_end(name),
        By::End("li") => is_scope(name) || matches!(name, "ol" | "ul"),
        By::End("p") => is_scope(name) || name == "button",
        // A heading end tag closes the nearest heading, whatever its level.
        By::End(end) if is_heading(end) => is_scope(name) || is_heading(name),
        By::End(end) if is_scoped_end(end) || is_formatting(end) => is_scope(name),
        By::End(_) => is_special(name),
        By::Start("li" | "dd" | "dt") => {
            is_special(name) && !matches!(name, "address" | "div" | "p")
        }
        // They end the current element only.
        By::Start("option" | "optgroup") => true,
        By::Start("a") => is_scope(name),
        By::Start(start) if is_table_part(start) => matches!(name, "table" | "template"),
        By::Start(_) => is_scope(name) || name == "button",
    }
}

/// The elements that an end tag does not look past ("has an element in scope").
fn is_scope(name: &str) -> bool {
    is_marker(name) || matches!(name, "table" | "select") || is_integration_point(name)
}

/// The elements after which a browser stops reopening formatting elements.
fn is_marker(name: &str) -> bool {
    matches!(
        name,
        "applet" | "caption" | "marquee" | "object" | "td" | "template" | "th"
    )
}

/// True when closing the marker `name` by `by` ends the reopening of what was opened inside it.
fn closes_marker(by: By, name: &str) -> bool {
    let cell = matches!(name, "caption" | "td" | "th");
    match by {
        By::End(end) => {
            is_marker(name) && (end == name || cell && (end == "table" || is_table_part(end)))
        }
        By::Start(start) => cell && is_table_part(start),
    }
}

/// The elements a browser reopens when another tag closed them.
fn is_formatting(name: &str) -> bool {
    matches!(
        name,
        "a" | "b"
            | "big"
            | "code"
            | "em"
            | "font"
            | "i"
            | "nobr"
            | "s"
            | "small"
            | "strike"
            | "strong"
            | "tt"
            | "u"
    )
}

/// The end tags that close their element past any other, up to a scope boundary.
fn is_scoped_end(name: &str) -> bool {
    is_heading(name)
        || matches!(
            name,
            "address"
                | "applet"
                | "article"
                | "aside"
                | "blockquote"
                | "button"
                | "center"
                | "dd"
                | "details"
                | "dialog"
                | "dir"
                | "div"
                | "dl"
                | "dt"
                | "fieldset"
                | "figcaption"
                | "figure"
                | "footer"
                | "header"
                | "hgroup"
                | "listing"
                | "main"
                | "marquee"
                | "menu"
                | "nav"
                | "object"
                | "ol"
                | "pre"
                | "search"
                | "section"
                | "select"
                | "summary"
                | "ul"
        )
}

/// The "special" elements of the HTML standard that can be open, except `head`, `body` and `html`.
fn is_special(name: &str) -> bool {
    is_scope(name)
        || (is_scoped_end(name) && !matches!(name, "dialog"))
        || is_table_part(name)
        || matches!(
            name,
            "form"
                | "frameset"
                | "iframe"
                | "li"
                | "noembed"
                | "noframes"
                | "noscript"
                | "p"
                | "plaintext"
                | "script"
                | "style"
                | "textarea"
                | "title"
                | "xmp"
        )
}

/// An element whose end tag a browser writes itself.
fn has_implied_end(name: &str) -> bool {
    matches!(
        name,
        "dd" | "dt" | "li" | "optgroup" | "option" | "p" | "rb" | "rp" | "rt" | "rtc"
    )
}

const P_BARRIERS: &[&str] = &[
    "table", "td", "th", "caption", "button", "object", "template", "svg", "marquee", "applet",
];

fn closes_p(name: &str) -> bool {
    matches!(
        name,
        "address"
            | "article"
            | "aside"
            | "blockquote"
            | "details"
            | "div"
            | "dl"
            | "fieldset"
            | "figcaption"
            | "figure"
            | "footer"
            | "form"
            | "header"
            | "hgroup"
            | "hr"
            | "main"
            | "menu"
            | "nav"
            | "ol"
            | "p"
            | "pre"
            | "section"
            | "table"
            | "ul"
    )
}

/// A start tag that ends `svg` and `math` in a browser. `font` does so only with some attributes,
/// and is counted always.
fn breaks_out(name: &str) -> bool {
    is_heading(name)
        || matches!(
            name,
            "b" | "big"
                | "blockquote"
                | "body"
                | "br"
                | "center"
                | "code"
                | "dd"
                | "div"
                | "dl"
                | "dt"
                | "em"
                | "embed"
                | "font"
                | "head"
                | "hr"
                | "i"
                | "img"
                | "li"
                | "listing"
                | "menu"
                | "meta"
                | "nobr"
                | "ol"
                | "p"
                | "pre"
                | "ruby"
                | "s"
                | "small"
                | "span"
                | "strong"
                | "strike"
                | "sub"
                | "sup"
                | "table"
                | "tt"
                | "u"
                | "ul"
                | "var"
        )
}

/// A start tag of a table part. In a table, a browser can close `svg` and `math` for it.
fn is_table_section(name: &str) -> bool {
    matches!(name, "tbody" | "thead" | "tfoot")
}

/// True when a start tag of `new` closes an open `old` in a table.
fn replaces(new: &str, old: &str) -> bool {
    match new {
        "tr" => matches!(old, "tr" | "td" | "th"),
        _ => is_table_section(new) && (is_table_section(old) || matches!(old, "tr" | "td" | "th")),
    }
}

fn is_table_part(name: &str) -> bool {
    matches!(
        name,
        "caption" | "col" | "colgroup" | "tbody" | "thead" | "tfoot" | "tr" | "td" | "th"
    )
}

/// An element of SVG or MathML whose children a browser reads as HTML.
fn is_integration_point(name: &str) -> bool {
    matches!(
        name,
        "foreignobject" | "desc" | "title" | "mi" | "mo" | "mn" | "ms" | "mtext" | "annotation-xml"
    )
}

/// One bit for each group of names that some rule looks for down the stack.
fn name_bit(name: &str) -> u16 {
    match name {
        "a" => 1,
        "li" => 1 << 1,
        "dt" | "dd" => 1 << 2,
        "td" | "th" => 1 << 3,
        "tr" | "thead" | "tbody" | "tfoot" => 1 << 4,
        "option" | "optgroup" => 1 << 5,
        "p" => 1 << 6,
        "table" => 1 << 7,
        "button" => 1 << 8,
        "select" => 1 << 9,
        "form" => 1 << 10,
        "template" => 1 << 11,
        _ if is_heading(name) => 1 << 12,
        _ => 0,
    }
}

fn is_heading(name: &str) -> bool {
    matches!(name, "h1" | "h2" | "h3" | "h4" | "h5" | "h6")
}

fn is_void(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "basefont"
            | "bgsound"
            | "br"
            | "col"
            | "embed"
            | "frame"
            | "hr"
            | "img"
            | "input"
            | "keygen"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

fn hides_by_name(name: &str) -> bool {
    matches!(
        name,
        "script" | "style" | "noscript" | "template" | "svg" | "iframe" | "noembed" | "noframes"
    )
}

fn block_gap(name: &str) -> Gap {
    match name {
        "p" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "ul" | "ol" | "dl" | "table"
        | "blockquote" | "pre" | "figure" | "xmp" => Gap::Blank,
        "div" | "section" | "article" | "header" | "footer" | "nav" | "main" | "aside" | "li"
        | "dt" | "dd" | "tr" | "details" | "summary" | "fieldset" | "address" | "figcaption"
        | "caption" | "center" | "hgroup" | "menu" | "dir" | "legend" | "form" | "thead"
        | "tbody" | "tfoot" | "option" | "optgroup" => Gap::Line,
        _ => Gap::None,
    }
}

// ---------------------------------------------------------------- helpers

fn push_capped(dst: &mut String, s: &str) {
    if dst.len() >= RAW_TEXT_CAP {
        return;
    }
    dst.push_str(s);
}

/// Collapses whitespace runs to one space and cuts at `max_chars` characters.
fn collapse(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for word in raw.split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        if out.chars().count() >= max_chars {
            break;
        }
    }
    out.chars().filter(|&c| c != '\0').take(max_chars).collect()
}

/// The URL of a `meta` refresh: the text after `url=` (any case), with edge quotes and spaces cut.
fn refresh_url(content: &str) -> Option<&str> {
    let lower = content.to_ascii_lowercase();
    let at = lower.find("url=")? + 4;
    let url = content
        .get(at..)?
        .trim_matches(|c: char| c <= ' ' || c == '\'' || c == '"');
    (!url.is_empty()).then_some(url)
}

/// Returns `None` when the link should not be listed (empty `href`). Otherwise
/// the target to report and the onion hint. See [`Link`].
fn classify_href(href: &str) -> Option<(Option<String>, bool)> {
    if href.len() > MAX_HREF_BYTES {
        return Some((None, false));
    }
    let cleaned: String = href
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let s = cleaned.trim_matches(|c: char| c <= ' ');
    if s.is_empty() {
        return None;
    }
    let authority = if let Some(rest) = strip_http_scheme(s) {
        Some(rest.trim_start_matches(['/', '\\']))
    } else if s.starts_with("//") || s.starts_with("\\\\") {
        Some(s.trim_start_matches(['/', '\\']))
    } else if has_scheme(s) {
        return Some((None, false));
    } else {
        // Relative reference. It resolves against the page's own host.
        return Some((Some(s.to_owned()), false));
    };
    let onion = authority.is_some_and(host_is_onion);
    Some((onion.then(|| s.to_owned()), onion))
}

/// Text after `http:` or `https:` (any case), or `None`.
fn strip_http_scheme(s: &str) -> Option<&str> {
    let (scheme, rest) = s.split_once(':')?;
    (scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")).then_some(rest)
}

fn has_scheme(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// `authority_and_rest` starts at the authority. Takes the host after any
/// `userinfo@`, so `foo.onion@example.com` is not an onion host.
fn host_is_onion(authority_and_rest: &str) -> bool {
    let end = authority_and_rest
        .find(['/', '\\', '?', '#'])
        .unwrap_or(authority_and_rest.len());
    let authority = &authority_and_rest[..end];
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let host = hostport.split(':').next().unwrap_or(hostport);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host.strip_suffix(".onion")
        .is_some_and(|label| !label.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_of(html: &str) -> String {
        extract(html.as_bytes(), None).text
    }

    #[test]
    fn decode_table() {
        let cases: [(&[u8], Option<&str>, &str, Charset); 10] = [
            (b"abc", None, "abc", Charset::Utf8),
            (
                "h\u{e9}".as_bytes(),
                Some("UTF-8"),
                "h\u{e9}",
                Charset::Utf8,
            ),
            (
                &[0x68, 0xE9],
                Some("iso-8859-1"),
                "h\u{e9}",
                Charset::Windows1252,
            ),
            (
                &[0x93, 0x80],
                Some("windows-1252"),
                "\u{201c}\u{20ac}",
                Charset::Windows1252,
            ),
            (&[0x81], Some("latin1"), "\u{fffd}", Charset::Windows1252),
            (&[0x68, 0xE9], Some("us-ascii"), "h\u{fffd}", Charset::Ascii),
            (&[0x68, 0xFF], None, "h\u{fffd}", Charset::Utf8),
            (b"x", Some("klingon-9"), "x", Charset::Utf8),
            (b"x", Some(" \"UTF8\" "), "x", Charset::Utf8),
            (b"\xEF\xBB\xBFx", None, "x", Charset::Utf8),
        ];
        for (bytes, label, want, cs) in cases {
            assert_eq!(decode(bytes, label), (want.to_owned(), cs), "{label:?}");
        }
    }

    #[test]
    fn extracts_headings_lists_and_paragraphs() {
        let t = text_of(
            "<h1>Title</h1><p>One  two\n three</p><ul><li>a<li>b</ul>\
             <ol><li>x</li><li>y<ul><li>z</li></ul></li></ol>",
        );
        assert_eq!(
            t,
            "# Title\n\nOne two three\n\n- a\n- b\n\n1. x\n2. y\n  - z"
        );
    }

    #[test]
    fn preformatted_text_keeps_spacing() {
        assert_eq!(text_of("<pre>a  b\n c</pre>"), "a  b\n c");
    }

    #[test]
    fn table_cells_are_separated() {
        assert_eq!(
            text_of("<table><tr><td>a<td>b<tr><td>c<td>d</table>"),
            "a | b\nc | d"
        );
    }

    #[test]
    fn drops_unrendered_elements_and_comments() {
        let t = text_of(
            "a<script>evil()</script><style>p{}</style><noscript>ns</noscript>\
             <template>tpl</template><svg><text>svgtext</text></svg><!-- c -->\
             <iframe>fb</iframe>b",
        );
        assert_eq!(t, "ab");
    }

    #[test]
    fn hidden_and_aria_hidden_subtrees_are_dropped() {
        let t = text_of(
            "<div hidden>H<span>deep</span></div>\
             <p aria-hidden=true>A</p><p aria-hidden=false>shown</p>after",
        );
        assert_eq!(t, "shown\n\nafter");
    }

    #[test]
    fn unclosed_hidden_element_hides_the_rest() {
        assert_eq!(text_of("a<div hidden>b<p>c"), "a");
    }

    #[test]
    fn implied_end_tags_keep_depth_flat() {
        let html = "<li>x".repeat(10_000);
        let e = extract(html.as_bytes(), None);
        assert!(!e.truncated);
        assert_eq!(e.text.lines().count(), 10_000);
    }

    #[test]
    fn depth_past_the_cap_truncates_and_stops() {
        let html = format!("{}secret", "<div>".repeat(MAX_DEPTH + 10));
        let e = extract(html.as_bytes(), None);
        assert!(e.truncated);
        assert_eq!(e.text, "");
    }

    #[test]
    fn title_is_taken_once_and_not_in_body() {
        let e = extract(b"<title> A\n B </title><p>x</p><title>second</title>", None);
        assert_eq!(e.title.as_deref(), Some("A B"));
        assert_eq!(e.text, "x");
    }

    #[test]
    fn links_table() {
        let onion = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";
        let html = format!(
            "<a href='http://{onion}/x'>One</a>\
             <a href='HTTPS://{onion}:8080'>Two</a>\
             <a href='//{onion}/'>Three</a>\
             <a href='/about'> Four\n x </a>\
             <a href='http://example.com/'>Five</a>\
             <a href='http://{onion}@example.com/'>Six</a>\
             <a href='http://x.{onion}.example.com/'>Seven</a>\
             <a href='mailto:jane@example.com'>Eight</a>\
             <a href='javascript:alert(1)'>Nine</a>\
             <a href=''>Ten</a><a>NoHref</a>\
             <a href='ht\ttp://{onion}/'>Eleven</a>\
             <a href='http:\\\\{onion}\\p'>Twelve</a>"
        );
        let e = extract(html.as_bytes(), None);
        let got: Vec<(&str, Option<&str>, bool)> = e
            .links
            .iter()
            .map(|l| (l.text.as_str(), l.target.as_deref(), l.is_onion))
            .collect();
        let want: Vec<(&str, Option<&str>, bool)> = vec![
            (
                "One",
                Some("http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/x"),
                true,
            ),
            (
                "Two",
                Some("HTTPS://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion:8080"),
                true,
            ),
            (
                "Three",
                Some("//2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/"),
                true,
            ),
            ("Four x", Some("/about"), false),
            ("Five", None, false),
            ("Six", None, false),
            ("Seven", None, false),
            ("Eight", None, false),
            ("Nine", None, false),
            (
                "Eleven",
                Some("http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/"),
                true,
            ),
            (
                "Twelve",
                Some("http:\\\\2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion\\p"),
                true,
            ),
        ];
        assert_eq!(got, want);
    }

    #[test]
    fn a_new_link_closes_the_open_one() {
        let html = "<a href=/1>one<a href=/2>two".repeat(1000);
        let e = extract(html.as_bytes(), None);
        assert!(!e.truncated);
        assert_eq!(e.links.len(), 2000);
        assert_eq!(e.links[0].text, "one");
        assert_eq!(e.links[1].text, "two");
    }

    #[test]
    fn links_in_hidden_content_are_dropped() {
        let e = extract(
            b"<div hidden><a href='/x'>X</a></div><a href='/y'>Y</a>",
            None,
        );
        assert_eq!(e.links.len(), 1);
        assert_eq!(e.links[0].text, "Y");
    }

    #[test]
    fn link_count_is_capped() {
        let html = "<a href='/x'>x</a>".repeat(MAX_LINKS + 5);
        let e = extract(html.as_bytes(), None);
        assert_eq!(e.links.len(), MAX_LINKS);
        assert!(e.truncated && e.links_capped);
        // Known-false: exactly the cap is not a cut.
        let html = "<a href='/x'>x</a>".repeat(MAX_LINKS);
        let e = extract(html.as_bytes(), None);
        assert!(!e.links_capped && !e.truncated);
    }

    /// The cap of the other URLs (`refs`) cuts the page too, but it is not the cap of `links`.
    #[test]
    fn the_refs_cap_sets_truncated_and_not_links_capped() {
        let html = format!(
            "{}<a href='/a'>a</a><a href='/b'>b</a><a href='/c'>c</a>",
            "<img src='/x'>".repeat(MAX_REFS + 1)
        );
        let e = extract(html.as_bytes(), None);
        assert_eq!((e.refs.len(), e.links.len()), (MAX_REFS, 3));
        assert!(e.truncated && !e.links_capped);
    }

    #[test]
    fn oversized_href_gives_no_target() {
        let html = format!("<a href='/{}'>x</a>", "a".repeat(MAX_HREF_BYTES));
        let e = extract(html.as_bytes(), None);
        assert_eq!(e.links.len(), 1);
        assert_eq!(e.links[0].target, None);
    }

    #[test]
    fn tags_other_than_a_give_refs_and_never_links() {
        let onion = "366ltqvokspi6itp5a65mh6k5fcisx3hxniw43elg6dyoeylbsresuqd.onion";
        type Ref = (Option<String>, bool);
        let table: [(String, Vec<Ref>); 12] = [
            (
                format!("<area href='http://{onion}/'>"),
                vec![(Some(format!("http://{onion}/")), true)],
            ),
            (
                format!("<form action='//{onion}/p'></form>"),
                vec![(Some(format!("//{onion}/p")), true)],
            ),
            (
                format!("<iframe src='http://{onion}/'></iframe>"),
                vec![(Some(format!("http://{onion}/")), true)],
            ),
            (
                format!("<meta http-equiv=refresh content='5; URL=\"http://{onion}/\"'>"),
                vec![(Some(format!("http://{onion}/")), true)],
            ),
            (
                format!("<link rel=x href='http://{onion}/'><img src='/a.png'>"),
                vec![
                    (Some(format!("http://{onion}/")), true),
                    (Some("/a.png".to_owned()), false),
                ],
            ),
            (
                "<input formaction='/go'><video poster='/p.jpg'></video>".to_owned(),
                vec![
                    (Some("/go".to_owned()), false),
                    (Some("/p.jpg".to_owned()), false),
                ],
            ),
            // A clearnet target keeps no text, as in a link.
            (
                "<script src='https://c.example/x.js'></script>".to_owned(),
                vec![(None, false)],
            ),
            // Known false: no URL, an empty URL, a meta with no url, a hidden parent.
            ("<img alt='x'><meta charset='utf-8'>".to_owned(), vec![]),
            ("<img src=''>".to_owned(), vec![]),
            ("<meta name=viewport content='width=1'>".to_owned(), vec![]),
            (
                format!("<div hidden><area href='http://{onion}/'></div>"),
                vec![],
            ),
            (format!("<a href='http://{onion}/'>x</a>"), vec![]),
        ];
        for (html, want) in table {
            let e = extract(html.as_bytes(), None);
            let got: Vec<Ref> = e
                .refs
                .iter()
                .map(|l| (l.target.clone(), l.is_onion))
                .collect();
            assert_eq!(got, want, "{html}");
            assert!(e.refs.iter().all(|l| l.text.is_empty()), "{html}");
            // The anchors list is the one of `a` only.
            assert_eq!(
                e.links.len(),
                usize::from(html.starts_with("<a ")),
                "{html}"
            );
        }
    }

    /// `/>` ends an element of SVG or MathML at once, so the page after it is read.
    #[test]
    fn the_page_after_a_self_closed_foreign_element_is_read() {
        let paths = "<path/>".repeat(MAX_DEPTH + 10);
        let many = format!("<svg>{paths}</svg>");
        let roots = "<math/>".repeat(MAX_DEPTH + 10);
        for gone in [
            "<svg/>",
            "<svg />",
            "<SVG/>",
            "<svg class=\"x\"/>",
            "<svg class='x' hidden />",
            "<math/>",
            "<math display=block />",
            &roots,
            &many,
            "<svg><path/><g/><svg/></svg>",
            "<svg><style/></svg>",
            "<svg><script /></svg>",
            "<svg><title/></svg>",
            "<svg><title>Icon</title><foreignObject/><desc/></svg>",
        ] {
            let e = extract(
                format!("<a href='/a'>1</a>{gone}<a href='/b'>2</a>").as_bytes(),
                None,
            );
            let got: Vec<_> = e.links.iter().filter_map(|l| l.target.as_deref()).collect();
            assert_eq!(got, ["/a", "/b"], "{gone}");
            assert_eq!(e.text, "12", "{gone}");
            assert!(!e.truncated, "{gone}");
            assert_eq!(e.title, None, "{gone}");
        }
        for (html, want) in [
            ("<math><template/>a</math>b", "ab"),
            ("<math><mi hidden/>a</math>b", "ab"),
            ("<math><noscript />a</math>b", "ab"),
            ("<math><mi/><mrow/><style/>a</math>b", "ab"),
            ("<svg/><title>t</title>a", "a"),
        ] {
            assert_eq!(text_of(html), want, "{html}");
        }
    }

    /// Known false: where `/>` does not end the element in a browser, the content stays hidden.
    #[test]
    fn a_slash_that_a_browser_ignores_ends_nothing() {
        for html in [
            // HTML elements.
            "<template/>x",
            "<noscript/>x",
            "<script/>x",
            "<style/>x",
            "<iframe/>x",
            "<div hidden/>x",
            // Not self-closing syntax.
            "<svg / >x",
            "<svg a=/>x",
            // HTML again inside `svg` or `math`.
            "<svg><foreignObject><template/>x",
            "<math><mi><template/>x",
            "<math><mtext><script/>x",
            "<math><annotation-xml encoding=text/html><div hidden/>x",
            // These tags end `svg` and `math`, as do these end tags.
            "<math><p></p><template/>x",
            "<math><div></div><script/>x",
            "<math><br><noscript/>x",
            "<math></p><template/>x",
            "<math></br><template/>x",
            "<math><p><math></math></p><template/>x",
            // A tag that the scanner did not see can have ended them.
            "<math><style><p></style><template/>x",
            // The stack of a browser can differ after these.
            "<h1><math></h2><template/>x",
            "<math><mtext><td></mtext><template/>x",
            "<svg><foreignObject><div></foreignObject><script/>y=\"</svg>x\"</script>",
            "<math><a><mtext><a></a><script/>x",
            "<math></li><template/>x",
            "<math><foreignObject></p></foreignObject><template/>x",
            "<math><desc></br></desc><template/>x",
            "<svg><annotation-xml></p></annotation-xml><script/>y</svg>x",
            "<math><mi><math><div></div></math></mi><template/>x",
        ] {
            assert_eq!(text_of(html), "", "{html}");
        }
        // A breakout element of its own is HTML, so its `/>` ends nothing.
        assert_eq!(text_of("<div hidden><math><div/></div>x"), "");
        assert_eq!(text_of("<svg><div/></div></svg>x"), "x");
    }

    /// Known false: the scanner can read these pages another way than a browser does, so `/>`
    /// ends nothing inside `svg` or `math` and the marked text stays hidden.
    #[test]
    fn markup_a_browser_reads_another_way_keeps_content_hidden() {
        const CDATA: &str = "<math><![CDATA[><math>]]></math>";
        for head in [
            format!("{CDATA}<template/>"),
            format!("{CDATA}<script/>"),
            format!("{CDATA}<x hidden/>"),
            "<math><style><!--</style><math><math>--></math><template/>".to_owned(),
            "<math><title><y a=\"</title><math><math>\"></math><template/>".to_owned(),
            "<table><tr><td><math><mtext><caption></caption></mtext><template/>".to_owned(),
            "<table><tr><td><math><mtext><col></mtext><noscript/>".to_owned(),
            "<div><math><mi></div></mi><style><!--</style><math><math>--></math><template/>"
                .to_owned(),
        ] {
            let e = extract(format!("{head}w1q<a href='/w1q'>w1q</a>").as_bytes(), None);
            assert!(!e.text.contains("w1q"), "{head}: {}", e.text);
            assert!(e.links.is_empty(), "{head}: {:?}", e.links);
        }
        let html = "<template><col><math><template/></template><a href=/w1q>w1q</a></template>";
        let e = extract(html.as_bytes(), None);
        assert_eq!(e.text, "", "{html}");
        assert!(e.links.is_empty(), "{html}: {:?}", e.links);
        for tag in [
            "caption", "col", "colgroup", "tbody", "thead", "tfoot", "tr", "td", "th",
        ] {
            let html = format!("<math><mtext><{tag}></{tag}></mtext><template/>w1q");
            assert!(!text_of(&html).contains("w1q"), "{html}");
        }
    }

    /// Known false: a browser does not render `w1q` in any of these, so it is not page text.
    #[test]
    fn a_tag_that_a_browser_keeps_open_keeps_its_content_hidden() {
        for head in [
            // An end tag does not close across a `template`.
            "<svg><foreignObject><template/></foreignObject></svg>",
            "<svg><foreignObject><template></foreignObject></svg>",
            "<math><mi><template></mi></math>",
            "<div><template></div>",
            "<table><template></table>",
            "<ul><li><template></li></ul>",
            "<div hidden><template></div></template>",
            "<div><template></div><template></template>",
            // Nor past an element that stops it.
            "<span hidden><div></span>",
            "<x-a><ul hidden></x-a>",
            "<math><mi><div hidden></math>",
            "<div hidden><object></div>",
            "<math><mi hidden><x-a></mi>",
            "<span><span hidden><div></span></div>",
            // `body`, `html` and `form`.
            "<body hidden></body>",
            "<html hidden></html>",
            "<body><div hidden></body></html>",
            "<div><body hidden></div>",
            "<form hidden><div></form>",
            // A browser reopens these.
            "<p><b hidden></p>",
            "<div><i aria-hidden=true></div><p>",
            "<b><div hidden></b>",
            "<b><i hidden><div></b>",
            // A start tag that does not end the hidden element.
            "<ul><li hidden><blockquote><li>",
            "<dl><dd hidden><section><dt>",
            "<p hidden><math><mi><div>",
            "<p hidden><math><section>",
            "<option hidden><div><option>",
            "<optgroup hidden><option>",
            "<optgroup hidden><optgroup>",
            "<form><p hidden><form>",
            "<table><tbody hidden><tr><td>",
            "<table><thead hidden><tr><th>",
            "<div hidden><tbody><div><tbody></div>",
            "<h2 hidden><dt><ol><dd></dd><h2>",
            "<h2><section hidden><h1></h2>",
            "<h1 hidden><p><dd><h1></h1><h2>",
            "<select><x-a><option hidden></x-a>",
            "<svg><p><span hidden></svg>",
            // A tag that a browser drops closes nothing.
            "<td><span hidden><div></span><td>",
            "<div><caption><span hidden><div></span></caption>",
            "<svg><div></div><span hidden><div></span></svg>",
            "<math><object><br><p><b hidden></p></object>",
            // A new table section does not end one across a table, and in `svg` it is no section.
            "<table><tbody hidden><tr><td><table><tbody><tr><td>",
            "<table><tbody hidden><tr><td><svg><tbody></tbody></svg>",
            // A row does not close the section around it, and a part that a later one replaced is
            // closed already.
            "<table><tr><td><tfoot hidden><tr></tr><tr><th>",
            "<table><tfoot><th><tbody hidden><td></tfoot>",
            "<table><thead hidden><tr><td><table></td><tbody>",
        ] {
            let e = extract(format!("{head}w1q<a href='/w1q'>w1q</a>").as_bytes(), None);
            assert!(!e.text.contains("w1q"), "{head}: {}", e.text);
            assert!(e.links.is_empty(), "{head}: {:?}", e.links);
        }
    }

    /// Known false, one group for each way this module can lose track of what a browser closed.
    #[test]
    fn what_a_browser_still_hides_stays_hidden() {
        for head in [
            // A heading end tag of another level.
            "<h2></h1><section hidden></h2>",
            // A second `button`, `table` or `select` closes the first.
            "<button><ul><button hidden></ul>",
            "<table hidden><table></table><desc hidden></table>",
            "<select><select hidden></select><p hidden></select>",
            "<select><input><p hidden></select>",
            // An end tag that a browser ignores inside a table.
            "<table><tfoot><caption hidden></tfoot>",
            "<table><ul><tbody hidden></ul><td>",
            "<table><object><b hidden><thead></object>",
            // Start tags in SVG and MathML close nothing, and void names can hold text.
            "<math><td hidden><td>",
            "<math><li hidden><option><option>",
            "<math><keygen hidden>",
            "<math><desc><td hidden><td>",
            "<math><annotation-xml><td hidden><td>",
            "<math><br><math><input aria-hidden=true>",
            "<math><tr><span hidden></math>",
            "<td hidden><svg><font></td>",
            "<g hidden><svg><g hidden></br></g><svg></g>",
            // A `form` that no `</form>` closes any more, and one in a table.
            "<form hidden><object><form></form></object></form>",
            "<form hidden><object></form></object></form>",
            "<table><p hidden><form>",
            "<div><form></div><p hidden><form>",
            // These close a `p`, so its end tag closes nothing around them.
            "<p><dialog hidden></p>",
            "<p><hr><x-a hidden></p>",
            "<p><li></li><x-a hidden></p>",
            "<p><center></center><x-a hidden></p>",
            // A stray end tag in `math` or `svg` does not make its tags HTML ones.
            "<math></b><path><keygen hidden>",
            "<svg></style><tfoot><span hidden></svg>",
            "<svg></input><option><span hidden></svg>",
            // An end tag that may close nothing still stops where it did before.
            "<p><dialog><option hidden><blockquote></option>",
            // All that an implied end or a heading end tag closes.
            "<li><div hidden><li><blockquote hidden></div>",
            "<h2><section></h3><dialog hidden></section>",
            // A broken out `svg` is in no tag's way.
            "<dt><svg><dd hidden></dt>",
            // A plain `font` can leave `math` only when it is not sure that it is in there.
            "<math></svg><font><span hidden></math>",
            // The reopening ends at the innermost marker only.
            "<template><b hidden><object></template>",
            "<td><b hidden><object></td>",
            // A table part with no table is no element.
            "<b hidden><p><tr hidden><h1 hidden></b></p>",
            "<a><tfoot hidden><svg></tfoot><a>",
            // An implied end past a hidden element.
            "<dt hidden><rt hidden><dd><h2 hidden></dt>",
        ] {
            let e = extract(
                format!("<!doctype html>{head}w1q<a href='/w1q'>w1q</a>").as_bytes(),
                None,
            );
            assert!(!e.text.contains("w1q"), "{head}: {}", e.text);
            assert!(e.links.is_empty(), "{head}: {:?}", e.links);
        }
    }

    /// Raw text in SVG and MathML is markup to a browser. When a tag in it ends them and leaves
    /// something hidden open, what a browser shows next is not known, so extraction stops.
    #[test]
    fn raw_text_that_may_be_markup_stops_extraction() {
        for head in [
            "<svg hidden><script hidden><hr><x-a hidden></script></svg>",
            "<svg><style><p hidden></style></svg>",
            "<math><plaintext><div aria-hidden=true>",
            "<span hidden><math><style><div></style></span>",
            "<math><textarea><marquee hidden></textarea>",
            "<svg><title><p hidden></title></svg>",
            // Not a holder of HTML here, or `svg` again inside one.
            "<math><desc><style><p hidden></style>",
            "<svg><foreignObject><svg><style><p hidden></style></svg></foreignObject></svg>",
        ] {
            let e = extract(
                format!("<a href='/a'>a</a>{head}w1q<a href='/w1q'>w1q</a>").as_bytes(),
                None,
            );
            assert!(e.truncated, "{head}");
            assert_eq!(e.text, "a", "{head}");
            assert_eq!(e.links.len(), 1, "{head}");
        }
        // A hidden `body` in such text hides the whole page.
        for head in [
            "<math><script><body hidden>",
            "<svg><template><br><html hidden>",
        ] {
            let e = extract(format!("w1q {head}w2q").as_bytes(), None);
            assert_eq!(e.text, "", "{head}");
        }
        // Known false: comments, CDATA, tags that stay inside, and HTML are read on.
        for head in [
            "<svg><style><!-- <p hidden> --></style></svg>",
            "<svg><style><![CDATA[ a{content:'<p hidden>'} ]]></style></svg>",
            "<svg><script><![CDATA[ if (a<b) x('<div>') ]]></script></svg>",
            "<svg><style>.a{fill:red}</style><title><b>Icon</b></title></svg>",
            "<svg><title>a<br/>b <span>c</span></title></svg>",
            "<span aria-hidden=true><svg><style><b></style></svg></span>",
            "<svg><title>a < b</title></svg>",
            // HTML again under a holder of HTML, so this is real raw text.
            "<svg><foreignObject><div><script>e.innerHTML='<div hidden></div>'</script></div></foreignObject></svg>",
            "<svg><desc><style><p hidden></style></desc></svg>",
            "<math><mtext><textarea><p hidden></textarea></mtext></math>",
            "<svg><foreignObject><svg><foreignObject><script>x('<p hidden>')</script></foreignObject></svg></foreignObject></svg>",
            "<svg></svg><script>x('<p hidden>')</script>",
            "<style><p hidden></style><svg></svg>",
        ] {
            let e = extract(format!("{head}w1q").as_bytes(), None);
            assert!(!e.truncated, "{head}");
            assert!(e.text.ends_with("w1q"), "{head}: {:?}", e.text);
        }
    }

    /// A browser hides the whole page, also what came before the tag. The title stays.
    #[test]
    fn a_late_hidden_body_or_html_tag_hides_the_page() {
        for tag in [
            "<body hidden>",
            "<body aria-hidden=true>",
            "<html hidden>",
            "<svg><body hidden>",
        ] {
            let html = format!(
                "<title>t</title><p>w1q <a href='/w1q'>w1q</a><img src='/w1q'>{tag}w2q<a href='/w2q'>x</a>"
            );
            let e = extract(html.as_bytes(), None);
            assert_eq!(e.text, "", "{tag}");
            assert!(e.links.is_empty() && e.refs.is_empty(), "{tag}");
            assert_eq!(e.title.as_deref(), Some("t"), "{tag}");
        }
        // Known false: no `hidden`, inside a `template`, or an `html` of SVG.
        for tag in [
            "<body class=x>",
            "<template><body hidden></template>",
            "<svg><html hidden></svg>",
        ] {
            assert!(text_of(&format!("w1q {tag}")).contains("w1q"), "{tag}");
        }
    }

    /// The pages close to the cases above that a browser shows.
    #[test]
    fn the_rules_for_hidden_content_leave_common_pages_readable() {
        for head in [
            "<h2 hidden>x</h2>",
            "<h1><span hidden>x</span></h2>",
            "<form hidden><input></form>",
            "<form hidden></form><form hidden></form>",
            "<form><p hidden>x</p></form>",
            "<button hidden>x</button><button>",
            "<select><option hidden>x</option></select><select>",
            "<table hidden><tr><td>x</td></tr></table><table><tr><td>",
            "<table><tr><td><table hidden></table></td><td>",
            "<table><caption hidden>x</caption><thead><tr><th>",
            "<table><tr hidden><td>x</td></tr><tr><td>",
            "<ul><li><span hidden>x</span><li>",
            "<dl><dt hidden>x<dd>",
            "<p><span hidden>x</span><div></div></p>",
            "<p hidden>x<dialog></dialog></p>",
            "<p><span hidden>x</span><hr></p>",
            "<p><center hidden><li hidden></li></center>",
            "<p><center hidden><p hidden></p></center>",
            "<p><center hidden><dd hidden></dd></center>",
            "<tr hidden>",
            "<td hidden></td>",
            "<math><mi>x</mi><mrow><mo>+</mo></mrow></math>",
            "<math><mtext><input hidden></mtext></math>",
            "<math><keygen hidden/></math>",
            "<svg><input hidden></svg>",
            "<svg><foreignObject><input hidden></foreignObject></svg>",
            "<svg><font><option><option></font></svg>",
        ] {
            let text = text_of(&format!("{head}w1q"));
            assert!(text.contains("w1q"), "{head}: {text:?}");
        }
        // A stray table part still ends its line.
        assert_eq!(text_of("<tr>a</tr>b"), "a\nb");
    }

    /// Where a browser does close the hidden element, the page after it is read.
    #[test]
    fn the_page_after_a_closed_hidden_element_is_read() {
        for head in [
            "<span hidden><div></div></span>",
            "<div hidden><p><span></div>",
            "<p hidden><div>",
            "<p hidden><dd></p>",
            "<ul><li hidden><li>",
            "<ul><li hidden><p></ul>",
            "<h1 hidden><h2>",
            "<form hidden><p></form>",
            "<p><a hidden></p><a href=/x>",
            "<select><option hidden></option></select>",
            "<select hidden><option></select>",
            "<select><script></script>",
            "<svg aria-hidden=true><g><path></svg>",
            "<svg><div></svg>",
            "<div><tr hidden></tr></div>",
            "<table><tbody hidden><tr><td></td></tr></tbody><tbody><tr><td>",
            // A new table section ends the ones before it.
            "<table><thead hidden><tr><th>a</th></tr><tbody><tr><td>",
            "<table><tbody hidden><tr><td>a</td></tr><tbody><tr><td>",
            "<table><thead hidden><tr><td>a<tfoot hidden><tr><td>b<thead><tr><td>",
            "<table><tbody hidden><tr><td>a<tfoot><tr><td>",
            // A kept element ends at its own end tag, or with what holds it.
            "<div><template></div></template>",
            "<span hidden><div></span></div></span>",
            "<p><b hidden></p></b>",
            "<section><div><span hidden><p></span></div>",
            // A cell ends the reopening of what was opened in it.
            "<table><tr><td><p><i aria-hidden=true></p></td></tr></table>",
            "<table><td><i aria-hidden=true><td></table>",
        ] {
            let text = text_of(&format!("{head}w1q"));
            assert!(text.contains("w1q"), "{head}: {text:?}");
        }
    }

    /// The kept elements count toward the depth cap.
    #[test]
    fn kept_elements_are_bounded() {
        let html = "<p><i aria-hidden=true></p>".repeat(MAX_DEPTH + 10);
        let e = extract(format!("{html}w1q").as_bytes(), None);
        assert!(e.truncated);
        assert_eq!(e.text, "");
    }
}
