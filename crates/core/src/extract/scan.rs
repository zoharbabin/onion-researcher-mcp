//! A small HTML scanner for `extract`: tags, attributes, comments, raw-text
//! elements and character references. No tree, no recursion.
//!
//! It follows the WHATWG tokenizer rules for the parts that decide what text a
//! reader sees: tag and attribute syntax, quoting, comments (including the
//! abrupt closes), and raw-text elements (including script escapes). It is
//! written by hand because every step here must be linear in the input and keep
//! no per-attribute state. A tokenizer that checks each new attribute against
//! all earlier ones is quadratic in the attribute count of a single tag.
//!
//! Not supported, on purpose: named character references beyond the table
//! below, and named references without the closing `;`. They stay as typed.

use std::borrow::Cow;

/// Longest `href` value looked at, in bytes. See `extract::MAX_HREF_BYTES`.
const HREF_CAP: usize = super::MAX_HREF_BYTES;
/// Longest tag name kept, in bytes.
const NAME_CAP: usize = 64;
/// Longest `aria-hidden` value decoded.
const ARIA_CAP: usize = 64;
/// Longest `id` or `class` value kept. A longer value is kept as `None`.
const IDENT_CAP: usize = 256;

/// The `href` of a tag.
pub(crate) enum Href {
    Missing,
    /// Longer than the cap before decoding. Never copied.
    TooLong,
    Text(String),
}

/// A start tag, reduced to what extraction uses.
pub(crate) struct Tag {
    /// Lowercase ASCII, cut at 64 bytes.
    pub name: String,
    /// The tag ends with `/>`. A browser reads that only in SVG and MathML: see [`Handler::start`].
    pub self_closing: bool,
    /// A `hidden` attribute is present.
    pub hidden: bool,
    /// A `font` tag with `color`, `face` or `size`. Only such a `font` ends `svg` and `math`.
    pub styled_font: bool,
    /// First `aria-hidden`: `Some(true)` unless its value is `false`.
    pub aria_hidden: Option<bool>,
    /// First `href`.
    pub href: Href,
    /// First of `src`, `action`, `formaction`, `data` and `poster`: the other attributes that
    /// hold a URL.
    pub src: Href,
    /// First `content` of a `meta` tag. A refresh keeps its URL here.
    pub content: Href,
    /// First `id`, kept only when [`Handler::IDENTIFIERS`] is set and the value fits the cap.
    pub id: Option<String>,
    /// First `class`, same rules as `id`.
    pub class: Option<String>,
    /// First `type`, `name` and `value` of an `input` tag, same rules as `id`.
    pub input_type: Option<String>,
    pub input_name: Option<String>,
    pub input_value: Option<String>,
    /// An `id` attribute was seen, even one too long to keep. The first one wins, as in HTML.
    id_seen: bool,
    /// Same for `class`.
    class_seen: bool,
    /// Same for `type`, `name` and `value`.
    input_seen: [bool; 3],
}

/// Receives what the scanner finds.
pub(crate) trait Handler {
    /// Keep `id` and `class` on tags, and `type`, `name` and `value` on `input` tags. Off by default: text extraction never reads them.
    const IDENTIFIERS: bool = false;
    /// A start tag. True when the element ends right here (`/>` in SVG or MathML), so it has no
    /// content and a raw-text name does not change how the next bytes are read.
    fn start(&mut self, tag: &Tag) -> bool;
    /// The content of a raw-text element holds a `<` (`content` is all of it), or a `<![CDATA[`
    /// starts (`content` is empty). A browser can read both another way in SVG and MathML: tags
    /// in the first, text in the second.
    fn markup_in_raw_text(&mut self, _content: &str) {}
    /// An end tag, or the end of a raw-text element.
    fn end(&mut self, name: &str);
    /// Text with character references decoded. May contain U+0000.
    fn text(&mut self, text: &str);
    /// True when the handler wants no more input.
    fn stopped(&self) -> bool;
}

/// What an element's content is, when it is not markup.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Raw {
    /// `script`. Has its own escape rules.
    Script,
    /// Not shown to a reader: `style`, `noscript`, `iframe`, `noembed`, `noframes`.
    Hidden,
    /// Shown as typed: `xmp`.
    Shown,
    /// Shown, with character references: `title`, `textarea`.
    Rcdata,
    /// Everything to the end of the input is text: `plaintext`.
    Plaintext,
}

fn raw_kind(name: &str) -> Option<Raw> {
    Some(match name {
        "script" => Raw::Script,
        "style" | "noscript" | "iframe" | "noembed" | "noframes" => Raw::Hidden,
        "xmp" => Raw::Shown,
        "title" | "textarea" => Raw::Rcdata,
        "plaintext" => Raw::Plaintext,
        _ => return None,
    })
}

fn is_ws(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0c | b'\r' | b' ')
}

/// Scans `html` once from start to end.
pub(crate) fn scan<H: Handler>(html: &str, h: &mut H) {
    let b = html.as_bytes();
    let mut i = 0;
    while i < b.len() && !h.stopped() {
        match b[i..].iter().position(|&c| c == b'<') {
            None => {
                emit(&html[i..], h);
                return;
            }
            Some(off) => {
                if off > 0 {
                    emit(&html[i..i + off], h);
                }
                i += off;
            }
        }
        i = tag_open(html, i, h);
    }
}

fn emit<H: Handler>(raw: &str, h: &mut H) {
    h.text(&decode_entities(raw));
}

/// Handles the `<` at `i`. Returns the next position, always greater than `i`.
fn tag_open<H: Handler>(html: &str, i: usize, h: &mut H) -> usize {
    let b = html.as_bytes();
    match b.get(i + 1) {
        Some(b'!') => {
            if b[i + 2..].starts_with(b"--") {
                comment_end(b, i + 4)
            } else {
                if b[i + 2..].starts_with(b"[CDATA[") {
                    h.markup_in_raw_text("");
                }
                skip_past_gt(b, i + 2)
            }
        }
        Some(b'?') => skip_past_gt(b, i + 2),
        Some(b'/') => match b.get(i + 2) {
            Some(c) if c.is_ascii_alphabetic() => {
                let Some((tag, next)) = parse_tag(html, i + 2, false, false) else {
                    return b.len();
                };
                h.end(&tag.name);
                next
            }
            Some(b'>') => i + 3,
            Some(_) => skip_past_gt(b, i + 2),
            None => b.len(),
        },
        Some(c) if c.is_ascii_alphabetic() => {
            let Some((tag, next)) = parse_tag(html, i + 1, true, H::IDENTIFIERS) else {
                return b.len();
            };
            if h.start(&tag) {
                return next;
            }
            match raw_kind(&tag.name) {
                Some(kind) => raw_content(html, next, &tag.name, kind, h),
                None => next,
            }
        }
        _ => {
            h.text("<");
            i + 1
        }
    }
}

/// Reads the content of a raw-text element and its end tag. Returns the position after.
fn raw_content<H: Handler>(html: &str, from: usize, name: &str, kind: Raw, h: &mut H) -> usize {
    let b = html.as_bytes();
    if kind == Raw::Plaintext {
        if html[from..].contains('<') {
            h.markup_in_raw_text(&html[from..]);
        }
        h.text(&html[from..]);
        return b.len();
    }
    let found = if kind == Raw::Script {
        script_end(b, from)
    } else {
        find_end_tag(b, from, name)
    };
    let content = &html[from..found.unwrap_or(b.len())];
    if content.contains('<') {
        h.markup_in_raw_text(content);
    }
    show(content, kind, h);
    let Some(end_at) = found else {
        // No end tag: the content runs to the end of the input.
        return b.len();
    };
    match parse_tag(html, end_at + 2, false, false) {
        Some((_, next)) => {
            h.end(name);
            next
        }
        None => b.len(),
    }
}

fn show<H: Handler>(content: &str, kind: Raw, h: &mut H) {
    match kind {
        Raw::Rcdata => emit(content, h),
        Raw::Shown => h.text(content),
        Raw::Script | Raw::Hidden | Raw::Plaintext => {}
    }
}

/// Position of `</name` followed by whitespace, `/` or `>`, ignoring case.
fn find_end_tag(b: &[u8], from: usize, name: &str) -> Option<usize> {
    let mut i = from;
    while let Some(off) = find_byte_pair(b, i, b'<', b'/') {
        let at = i + off;
        if tag_name_at(b, at + 2, name) {
            return Some(at);
        }
        i = at + 1;
    }
    None
}

/// True if `b[at..]` is `name` (ignoring case) followed by a tag delimiter.
fn tag_name_at(b: &[u8], at: usize, name: &str) -> bool {
    let n = name.len();
    let Some(cand) = b.get(at..at + n) else {
        return false;
    };
    cand.eq_ignore_ascii_case(name.as_bytes())
        && b.get(at + n)
            .is_none_or(|&c| is_ws(c) || c == b'/' || c == b'>')
}

fn find_byte_pair(b: &[u8], from: usize, x: u8, y: u8) -> Option<usize> {
    b.get(from..)?
        .windows(2)
        .position(|w| w[0] == x && w[1] == y)
}

/// End of the `script` content, with the escape rules of the HTML spec:
/// `<!--` starts an escaped part where `<script` opens a nested one, and only an
/// end tag outside the nested one closes the element.
fn script_end(b: &[u8], from: usize) -> Option<usize> {
    #[derive(Clone, Copy, PartialEq)]
    enum S {
        Plain,
        Escaped,
        Double,
    }
    let mut state = S::Plain;
    let mut i = from;
    while i < b.len() {
        match b[i] {
            b'<' => {
                if b[i..].starts_with(b"<!--") {
                    if state == S::Plain {
                        state = S::Escaped;
                    }
                    // Step over `<!` only, so `<!-->` closes the escape at once.
                    i += 2;
                    continue;
                }
                if b[i..].starts_with(b"</") && tag_name_at(b, i + 2, "script") {
                    if state == S::Double {
                        state = S::Escaped;
                    } else {
                        return Some(i);
                    }
                } else if state == S::Escaped && tag_name_at(b, i + 1, "script") {
                    state = S::Double;
                }
            }
            b'-' if state != S::Plain && b[i..].starts_with(b"-->") => {
                state = S::Plain;
                i += 2;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Calls `f` with each start and end tag in `content`, read as markup: the name, the tag, and
/// whether it is an end tag. Comments and `<![CDATA[` sections are stepped over. Linear.
pub(crate) fn tags_in(content: &str, mut f: impl FnMut(&Tag, bool)) {
    let b = content.as_bytes();
    let mut i = 0;
    while let Some(off) = b.get(i..).and_then(|s| s.iter().position(|&c| c == b'<')) {
        let at = i + off;
        let rest = &b[at..];
        i = if rest.starts_with(b"<!--") {
            comment_end(b, at + 4)
        } else if let Some(data) = rest.strip_prefix(b"<![CDATA[") {
            data.windows(3)
                .position(|w| w == b"]]>")
                .map_or(b.len(), |n| at + 9 + n + 3)
        } else {
            let end = rest.get(1) == Some(&b'/');
            let name_at = at + 1 + usize::from(end);
            if b.get(name_at).is_some_and(u8::is_ascii_alphabetic) {
                let Some((tag, next)) = parse_tag(content, name_at, !end, false) else {
                    return;
                };
                f(&tag, end);
                next
            } else {
                at + 1
            }
        };
    }
}

/// Position after the next `>` at or after `from`, or the end of input.
fn skip_past_gt(b: &[u8], from: usize) -> usize {
    match b
        .get(from..)
        .and_then(|s| s.iter().position(|&c| c == b'>'))
    {
        Some(off) => from + off + 1,
        None => b.len(),
    }
}

/// Position after a comment whose text starts at `from`. Handles `<!-->`,
/// `<!--->`, `-->` and `--!>`. An unterminated comment runs to the end.
fn comment_end(b: &[u8], from: usize) -> usize {
    if b.get(from..).is_some_and(|s| s.starts_with(b">")) {
        return from + 1;
    }
    if b.get(from..).is_some_and(|s| s.starts_with(b"->")) {
        return from + 2;
    }
    let mut j = from;
    while let Some(off) = find_byte_pair(b, j, b'-', b'-') {
        let at = j + off;
        match (b.get(at + 2), b.get(at + 3)) {
            (Some(b'>'), _) => return at + 3,
            (Some(b'!'), Some(b'>')) => return at + 4,
            _ => j = at + 1,
        }
    }
    b.len()
}

/// Parses a tag whose name starts at `i`. Returns the tag and the position after
/// `>`, or `None` when the input ends inside the tag (the tag is then dropped,
/// as in HTML). With `record` false, attributes are skipped, not read.
fn parse_tag(html: &str, mut i: usize, record: bool, ids: bool) -> Option<(Tag, usize)> {
    let b = html.as_bytes();
    let n = b.len();
    let name_start = i;
    while i < n && !is_ws(b[i]) && b[i] != b'/' && b[i] != b'>' {
        i += 1;
    }
    let mut tag = Tag {
        name: html[name_start..i]
            .chars()
            .take(NAME_CAP)
            .map(|c| c.to_ascii_lowercase())
            .collect(),
        self_closing: false,
        hidden: false,
        styled_font: false,
        aria_hidden: None,
        href: Href::Missing,
        src: Href::Missing,
        content: Href::Missing,
        id: None,
        class: None,
        input_type: None,
        input_name: None,
        input_value: None,
        id_seen: false,
        class_seen: false,
        input_seen: [false; 3],
    };
    loop {
        // True when the last thing before the next byte is a `/` of its own, not of a value.
        let mut slash = false;
        while i < n && (is_ws(b[i]) || b[i] == b'/') {
            slash = b[i] == b'/';
            i += 1;
        }
        if i >= n {
            return None;
        }
        if b[i] == b'>' {
            tag.self_closing = slash;
            return Some((tag, i + 1));
        }
        // Attribute name. A leading `=` is part of the name, as in HTML.
        let name_at = i;
        if b[i] == b'=' {
            i += 1;
        }
        while i < n && !is_ws(b[i]) && b[i] != b'/' && b[i] != b'>' && b[i] != b'=' {
            i += 1;
        }
        let attr = &html[name_at..i];
        let mut j = i;
        while j < n && is_ws(b[j]) {
            j += 1;
        }
        if j < n && b[j] == b'=' {
            j += 1;
            while j < n && is_ws(b[j]) {
                j += 1;
            }
            if j >= n {
                return None;
            }
            let (vs, ve, next) = match b[j] {
                q @ (b'"' | b'\'') => {
                    let close = b[j + 1..].iter().position(|&c| c == q)?;
                    (j + 1, j + 1 + close, j + 2 + close)
                }
                // `a=>`: empty value, the tag ends at the `>`.
                b'>' => (j, j, j),
                _ => {
                    let mut k = j;
                    while k < n && !is_ws(b[k]) && b[k] != b'>' {
                        k += 1;
                    }
                    (j, k, k)
                }
            };
            if record {
                note(&mut tag, attr, &html[vs..ve], ids);
            }
            i = next;
        } else {
            if record {
                note(&mut tag, attr, "", ids);
            }
            i = j;
        }
    }
}

/// Keeps the attributes extraction needs. Nothing else is stored or compared
/// against earlier attributes.
fn note(tag: &mut Tag, name: &str, value: &str, ids: bool) {
    if name.eq_ignore_ascii_case("hidden") {
        tag.hidden = true;
    } else if name.eq_ignore_ascii_case("aria-hidden") {
        if tag.aria_hidden.is_none() {
            let off = value.len() > ARIA_CAP
                || !decode_entities(value).trim().eq_ignore_ascii_case("false");
            tag.aria_hidden = Some(off);
        }
    } else if name.eq_ignore_ascii_case("href") && matches!(tag.href, Href::Missing) {
        tag.href = href_of(value);
    } else if ["src", "action", "formaction", "data", "poster"]
        .iter()
        .any(|n| name.eq_ignore_ascii_case(n))
        && matches!(tag.src, Href::Missing)
    {
        tag.src = href_of(value);
    } else if name.eq_ignore_ascii_case("content")
        && tag.name == "meta"
        && matches!(tag.content, Href::Missing)
    {
        tag.content = href_of(value);
    } else if tag.name == "font"
        && ["color", "face", "size"]
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n))
    {
        tag.styled_font = true;
    } else if ids && name.eq_ignore_ascii_case("id") && !tag.id_seen {
        tag.id_seen = true;
        tag.id = (value.len() <= IDENT_CAP).then(|| value.to_owned());
    } else if ids && name.eq_ignore_ascii_case("class") && !tag.class_seen {
        tag.class_seen = true;
        tag.class = (value.len() <= IDENT_CAP).then(|| value.to_owned());
    } else if ids && tag.name == "input" {
        let [kind, field, content] = &mut tag.input_seen;
        for (attr, seen, slot) in [
            ("type", kind, &mut tag.input_type),
            ("name", field, &mut tag.input_name),
            ("value", content, &mut tag.input_value),
        ] {
            if name.eq_ignore_ascii_case(attr) && !*seen {
                *seen = true;
                *slot = (value.len() <= IDENT_CAP).then(|| value.to_owned());
            }
        }
    }
}

/// An attribute value that holds a URL, decoded, or `TooLong` when it is over the cap.
fn href_of(value: &str) -> Href {
    if value.len() > HREF_CAP * 4 {
        Href::TooLong
    } else {
        Href::Text(decode_with(value, URL_NAMED).into_owned())
    }
}

// ---------------------------------------------------------------- references

/// Named references understood besides the Latin-1 block below.
const NAMED: &[(&str, char)] = &[
    ("amp", '&'),
    ("lt", '<'),
    ("gt", '>'),
    ("quot", '"'),
    ("apos", '\''),
    ("hellip", '\u{2026}'),
    ("mdash", '\u{2014}'),
    ("ndash", '\u{2013}'),
    ("lsquo", '\u{2018}'),
    ("rsquo", '\u{2019}'),
    ("ldquo", '\u{201c}'),
    ("rdquo", '\u{201d}'),
    ("bull", '\u{2022}'),
    ("euro", '\u{20ac}'),
    ("trade", '\u{2122}'),
    ("larr", '\u{2190}'),
    ("rarr", '\u{2192}'),
];

/// Names that change how a URL reads. A browser decodes them, so a URL attribute does too. Page
/// text does not: its hash and what a monitor diffs stay as they were.
const URL_NAMED: &[(&str, char)] = &[
    ("colon", ':'),
    ("sol", '/'),
    ("bsol", '\\'),
    ("period", '.'),
    ("Tab", '\t'),
    ("NewLine", '\n'),
];

/// HTML 4 names for U+00A0 to U+00FF, in code point order.
const LATIN1: [&str; 96] = [
    "nbsp", "iexcl", "cent", "pound", "curren", "yen", "brvbar", "sect", "uml", "copy", "ordf",
    "laquo", "not", "shy", "reg", "macr", "deg", "plusmn", "sup2", "sup3", "acute", "micro",
    "para", "middot", "cedil", "sup1", "ordm", "raquo", "frac14", "frac12", "frac34", "iquest",
    "Agrave", "Aacute", "Acirc", "Atilde", "Auml", "Aring", "AElig", "Ccedil", "Egrave", "Eacute",
    "Ecirc", "Euml", "Igrave", "Iacute", "Icirc", "Iuml", "ETH", "Ntilde", "Ograve", "Oacute",
    "Ocirc", "Otilde", "Ouml", "times", "Oslash", "Ugrave", "Uacute", "Ucirc", "Uuml", "Yacute",
    "THORN", "szlig", "agrave", "aacute", "acirc", "atilde", "auml", "aring", "aelig", "ccedil",
    "egrave", "eacute", "ecirc", "euml", "igrave", "iacute", "icirc", "iuml", "eth", "ntilde",
    "ograve", "oacute", "ocirc", "otilde", "ouml", "divide", "oslash", "ugrave", "uacute", "ucirc",
    "uuml", "yacute", "thorn", "yuml",
];

fn named(name: &str) -> Option<char> {
    if let Some(&(_, c)) = NAMED.iter().find(|&&(n, _)| n == name) {
        return Some(c);
    }
    let idx = LATIN1.iter().position(|&n| n == name)?;
    char::from_u32(0xA0 + u32::try_from(idx).ok()?)
}

/// Numeric reference to a character, with the HTML replacements: NUL, surrogates
/// and out-of-range values give U+FFFD, and 0x80 to 0x9F read as windows-1252.
fn numeric(cp: u32) -> char {
    match cp {
        0x80..=0x9F => super::windows_1252(u8::try_from(cp).unwrap_or(0)),
        0 | 0xD800..=0xDFFF => '\u{fffd}',
        _ => char::from_u32(cp).unwrap_or('\u{fffd}'),
    }
}

/// Replaces `&#65;`, `&#x41;` and the named references above. Anything else,
/// including an unknown name or a name without `;`, stays as typed.
pub(crate) fn decode_entities(s: &str) -> Cow<'_, str> {
    decode_with(s, &[])
}

/// [`decode_entities`], which also knows the names in `more`.
fn decode_with<'a>(s: &'a str, more: &[(&str, char)]) -> Cow<'a, str> {
    if !s.contains('&') {
        return Cow::Borrowed(s);
    }
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        let Some(off) = b[i..].iter().position(|&c| c == b'&') else {
            out.push_str(&s[i..]);
            break;
        };
        out.push_str(&s[i..i + off]);
        i += off;
        match reference(&s[i..], more) {
            Some((c, used)) => {
                out.push(c);
                i += used;
            }
            None => {
                out.push('&');
                i += 1;
            }
        }
    }
    Cow::Owned(out)
}

/// Reads one reference at the start of `s` (which begins with `&`).
fn reference(s: &str, more: &[(&str, char)]) -> Option<(char, usize)> {
    let b = s.as_bytes();
    if b.get(1) == Some(&b'#') {
        let (radix, start) = match b.get(2) {
            Some(b'x' | b'X') => (16, 3),
            _ => (10, 2),
        };
        let mut cp: u32 = 0;
        let mut k = start;
        while let Some(d) = b.get(k).and_then(|&c| char::from(c).to_digit(radix)) {
            // Saturates past the Unicode range, so the value stays valid arithmetic.
            cp = cp.saturating_mul(radix).saturating_add(d).min(0x11_0000);
            k += 1;
        }
        if k == start {
            return None;
        }
        if b.get(k) == Some(&b';') {
            k += 1;
        }
        return Some((numeric(cp), k));
    }
    let end = b[1..].iter().position(|c| !c.is_ascii_alphanumeric())? + 1;
    if end == 1 || end > 12 || b.get(end) != Some(&b';') {
        return None;
    }
    let name = &s[1..end];
    let extra = more.iter().find(|&&(n, _)| n == name).map(|&(_, c)| c);
    extra.or_else(|| named(name)).map(|c| (c, end + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Records events as strings: `<name hidden aria=.. href=..`, `</name>`, `"text"`.
    #[derive(Default)]
    struct Rec(Vec<String>);

    impl Handler for Rec {
        fn start(&mut self, tag: &Tag) -> bool {
            let href = match &tag.href {
                Href::Missing => String::new(),
                Href::TooLong => " href=TOOLONG".to_owned(),
                Href::Text(h) => format!(" href={h}"),
            };
            let hidden = if tag.hidden { " hidden" } else { "" };
            let aria = tag
                .aria_hidden
                .map_or(String::new(), |a| format!(" aria={a}"));
            self.0.push(format!("<{}{hidden}{aria}{href}", tag.name));
            false
        }
        fn end(&mut self, name: &str) {
            self.0.push(format!("</{name}>"));
        }
        fn text(&mut self, text: &str) {
            // Adjacent text events are joined, so splits do not matter.
            if let Some(last) = self.0.last_mut()
                && last.starts_with('"')
            {
                last.pop();
                last.push_str(text);
                last.push('"');
                return;
            }
            self.0.push(format!("\"{text}\""));
        }
        fn stopped(&self) -> bool {
            false
        }
    }

    fn events(html: &str) -> Vec<String> {
        let mut r = Rec::default();
        scan(html, &mut r);
        r.0
    }

    #[test]
    fn tags_and_attributes_table() {
        let cases: [(&str, &[&str]); 16] = [
            ("<p>a</p>", &["<p", "\"a\"", "</p>"]),
            ("<P CLASS=x>", &["<p"]),
            ("<a href=x>", &["<a href=x"]),
            ("<a HREF='x y'>", &["<a href=x y"]),
            ("<a href=\"x>y\">t", &["<a href=x>y", "\"t\""]),
            ("<a href=x href=y>", &["<a href=x"]),
            ("<a href=>t", &["<a href=", "\"t\""]),
            ("<a href>t", &["<a href=", "\"t\""]),
            ("<a href=&#106;s&amp;&lt;>", &["<a href=js&<"]),
            ("<div hidden>", &["<div hidden"]),
            ("<div title=\"hidden\">", &["<div"]),
            ("<div a=\"1\"hidden>", &["<div hidden"]),
            ("<div aria-hidden=FALSE>", &["<div aria=false"]),
            (
                "<div aria-hidden=true aria-hidden=false>",
                &["<div aria=true"],
            ),
            ("<div/hidden>", &["<div hidden"]),
            ("<div =hidden>", &["<div"]),
        ];
        for (html, want) in cases {
            assert_eq!(events(html), want, "{html}");
        }
    }

    #[test]
    fn literal_angle_brackets_and_bogus_markup() {
        let cases: [(&str, &[&str]); 8] = [
            ("a < b", &["\"a < b\""]),
            ("a<3", &["\"a<3\""]),
            ("<>x", &["\"<>x\""]),
            ("</>x", &["\"x\""]),
            ("</ x>y", &["\"y\""]),
            ("<?xml a?>y", &["\"y\""]),
            ("<!DOCTYPE html>y", &["\"y\""]),
            ("<![CDATA[ x ]]>y", &["\"y\""]),
        ];
        for (html, want) in cases {
            assert_eq!(events(html), want, "{html}");
        }
    }

    #[test]
    fn eof_inside_a_tag_drops_the_tag() {
        for html in [
            "a<div",
            "a<div x",
            "a<div x=",
            "a<div x='y",
            "a<div x=\"y",
            "a</div",
        ] {
            let ev = events(html);
            assert_eq!(ev, ["\"a\""], "{html}");
        }
    }

    #[test]
    fn comment_table() {
        let cases = [
            ("a<!-- x -->b", "ab"),
            ("a<!-->b", "ab"),
            ("a<!--->b", "ab"),
            ("a<!-- x --!>b", "ab"),
            ("a<!-- <!-- x --> y -->b", "a y -->b"),
            ("a<!-- x -- y --->b", "ab"),
            ("a<!-- never closed", "a"),
            ("a<!-- x --", "a"),
            ("a<!-- <p>x</p> -->b", "ab"),
        ];
        for (html, want) in cases {
            let text: String = events(html)
                .iter()
                .filter_map(|e| e.strip_prefix('"').and_then(|e| e.strip_suffix('"')))
                .collect();
            assert_eq!(text, want, "{html}");
            assert!(!events(html).iter().any(|e| e.starts_with('<')), "{html}");
        }
    }

    #[test]
    fn raw_text_elements() {
        // Script content is never markup. Only an end tag closes it.
        assert_eq!(
            events("<script>if (a<b) x('</div>');</script>z"),
            ["<script", "</script>", "\"z\""]
        );
        assert_eq!(
            events("<STYLE>p{}</Style >z"),
            ["<style", "</style>", "\"z\""]
        );
        // Not an end tag: no delimiter after the name.
        assert_eq!(events("<style>a</styles>b"), ["<style"]);
        // Unterminated: runs to the end, the element stays open.
        assert_eq!(events("<script>x<p>y"), ["<script"]);
        // Shown raw-text elements.
        assert_eq!(
            events("<title>a &amp; <b>c</title>"),
            ["<title", "\"a & <b>c\"", "</title>"]
        );
        assert_eq!(
            events("<xmp>a &amp; <b></xmp>"),
            ["<xmp", "\"a &amp; <b>\"", "</xmp>"]
        );
        assert_eq!(
            events("<plaintext><p>x</plaintext>"),
            ["<plaintext", "\"<p>x</plaintext>\""]
        );
        // End tag with attributes and a `>` in a quoted value.
        assert_eq!(
            events("<style>a</style x='>'>b"),
            ["<style", "</style>", "\"b\""]
        );
    }

    #[test]
    fn script_escape_rules_match_the_spec() {
        // A `</script>` inside `<!-- <script> ... -->` does not close the element.
        let html = "<script><!-- <script> x </script> LEAK </script>ok";
        assert_eq!(events(html), ["<script", "</script>", "\"ok\""]);
        // Without the nested start, the first end tag closes it.
        let html = "<script><!-- x </script>ok";
        assert_eq!(events(html), ["<script", "</script>", "\"ok\""]);
        // `-->` leaves the escape, so a later `<script` does not nest.
        let html = "<script><!-- x --> <script> </script>ok";
        assert_eq!(events(html), ["<script", "</script>", "\"ok\""]);
        // `<!-->` ends the escape at once.
        let html = "<script><!--> <script> </script>ok";
        assert_eq!(events(html), ["<script", "</script>", "\"ok\""]);
    }

    #[test]
    fn character_references_table() {
        let cases = [
            ("a&amp;b", "a&b"),
            ("&lt;script&gt;", "<script>"),
            ("&#65;&#x41;&#X41;", "AAA"),
            ("&#65", "A"),
            ("&#0;", "\u{fffd}"),
            ("&#xD800;", "\u{fffd}"),
            ("&#x110000;", "\u{fffd}"),
            ("&#99999999999999999999;", "\u{fffd}"),
            ("&#150;", "\u{2013}"),
            ("&copy;&eacute;&yuml;&nbsp;", "\u{a9}\u{e9}\u{ff}\u{a0}"),
            ("&hellip;&euro;", "\u{2026}\u{20ac}"),
            // Left as typed.
            ("&amp", "&amp"),
            ("&bogus;", "&bogus;"),
            ("&;", "&;"),
            ("&#;", "&#;"),
            ("&#x;", "&#x;"),
            ("AT&T", "AT&T"),
            ("a & b", "a & b"),
            ("&", "&"),
            ("&&amp;", "&&"),
            ("&aaaaaaaaaaaaaaaaaaaaaaaa;", "&aaaaaaaaaaaaaaaaaaaaaaaa;"),
        ];
        for (input, want) in cases {
            assert_eq!(decode_entities(input), want, "{input}");
        }
    }

    #[test]
    fn huge_attribute_counts_are_linear_and_keep_the_attributes_that_count() {
        let mut attrs = String::new();
        for i in 0..200_000 {
            attrs.push_str(&format!(" a{i}"));
        }
        let ev = events(&format!("<div{attrs} hidden href=/x>t"));
        assert_eq!(ev, ["<div hidden href=/x", "\"t\""]);
    }

    #[test]
    fn oversized_values_are_not_copied() {
        let big = "x".repeat(HREF_CAP * 4 + 1);
        assert_eq!(events(&format!("<a href='{big}'>")), ["<a href=TOOLONG"]);
        let ev = events(&format!("<a aria-hidden='{big}'>"));
        assert_eq!(ev, ["<a aria=true"]);
    }

    /// Records `id` and `class` of each start tag.
    struct Ids<const ON: bool>(Vec<(Option<String>, Option<String>)>);

    impl<const ON: bool> Handler for Ids<ON> {
        const IDENTIFIERS: bool = ON;
        fn start(&mut self, tag: &Tag) -> bool {
            self.0.push((tag.id.clone(), tag.class.clone()));
            false
        }
        fn end(&mut self, _: &str) {}
        fn text(&mut self, _: &str) {}
        fn stopped(&self) -> bool {
            false
        }
    }

    #[test]
    fn id_and_class_are_kept_only_when_asked_and_only_the_first_of_each() {
        let html = "<a ID=u class='x y' id=late class=late>";
        let mut on = Ids::<true>(Vec::new());
        scan(html, &mut on);
        assert_eq!(on.0, [(Some("u".to_owned()), Some("x y".to_owned()))]);
        let mut off = Ids::<false>(Vec::new());
        scan(html, &mut off);
        assert_eq!(off.0, [(None, None)]);

        let big = "x".repeat(IDENT_CAP + 1);
        let mut on = Ids::<true>(Vec::new());
        scan(&format!("<a id='{big}' class='{big}'>"), &mut on);
        assert_eq!(on.0, [(None, None)], "an oversized value is not copied");

        // The first attribute wins even when it is too long to keep.
        for (first, second) in [("id", "id"), ("class", "class")] {
            let mut on = Ids::<true>(Vec::new());
            scan(&format!("<a {first}='{big}' {second}='late'>"), &mut on);
            assert_eq!(on.0, [(None, None)], "later {second} must not win");
        }
    }
}
