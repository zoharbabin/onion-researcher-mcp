//! The Tor Project onion list: `<li id="name"> ... <a href="http://<host>.onion/"> ... </li>`.
//!
//! A tolerant tag scanner, not an HTML parser. It reads two things: the `id` attribute of an
//! `<li>` start tag (the name of the item) and the `href` attribute of each `<a>` inside the item
//! (a row). An item ends at the next `<li>`, or at `</li>`, `</ul>` or `</ol>`. It reads nothing
//! else: not text, not other attributes, not comments, and not the content of `<script>` and
//! `<style>`. An `<li>` or `<a>` inside a comment or a script is not a tag. Every search moves
//! forward only, so the cost is linear.

use super::{Candidate, Collector, ImportError, MAX_FIELD_BYTES, Reason, StatusHint};

pub(super) fn parse(text: &str, col: &mut Collector) -> Result<(), ImportError> {
    // ASCII lower casing keeps every byte offset, so offsets index both strings.
    let lower = text.to_ascii_lowercase();
    let lb = lower.as_bytes();
    // `Some(name)` inside an item.
    let mut item: Option<Option<&str>> = None;
    let mut pos = 0;
    while let Some(rel) = lb[pos..].iter().position(|&b| b == b'<') {
        let lt = pos + rel;
        let rest = &lower[lt..];
        if let Some(body) = rest.strip_prefix("<!--") {
            match body.find("-->") {
                Some(e) => pos = lt + 4 + e + 3,
                None => break,
            }
            continue;
        }
        if let Some(raw_text_tag) = ["script", "style"]
            .into_iter()
            .find(|t| is_start_tag(lb, lt, t))
        {
            // Skip the content, up to the matching end tag. That tag is read as a normal tag.
            let close = format!("</{raw_text_tag}");
            match lower[lt + 1..].find(&close) {
                Some(e) => pos = lt + 1 + e,
                None => break,
            }
            continue;
        }
        let next = lb.get(lt + 1).copied().unwrap_or(0);
        if !(next.is_ascii_alphabetic() || matches!(next, b'/' | b'!' | b'?')) {
            pos = lt + 1;
            continue;
        }
        let Some(end) = tag_end(lb, lt + 1) else {
            break;
        };
        pos = end + 1;
        if next == b'/' {
            if ["li", "ul", "ol"]
                .into_iter()
                .any(|t| is_end_tag(lb, lt, t))
            {
                item = None;
            }
        } else if is_start_tag(lb, lt, "li") {
            let name = attribute(&text[lt + 3..end], "id").filter(|v| v.len() <= MAX_FIELD_BYTES);
            item = Some(name);
        } else if let Some(name) = item
            && is_start_tag(lb, lt, "a")
            && let Some(href) = attribute(&text[lt + 2..end], "href")
        {
            if href.len() > MAX_FIELD_BYTES {
                col.reject(Reason::FieldTooLong);
                continue;
            }
            col.row(Candidate {
                target: href,
                name,
                status: StatusHint::Unknown,
                tag: None,
            })?;
        }
    }
    Ok(())
}

fn boundary(b: Option<&u8>) -> bool {
    b.is_none_or(|b| b.is_ascii_whitespace() || matches!(b, b'>' | b'/'))
}

/// `<name` followed by a space, `>`, `/` or the end. `lb` is lower case.
fn is_start_tag(lb: &[u8], lt: usize, name: &str) -> bool {
    let n = name.len();
    lb[lt..].starts_with(b"<")
        && lb[lt + 1..].starts_with(name.as_bytes())
        && boundary(lb.get(lt + 1 + n))
}

/// `</name` followed by a space, `>`, `/` or the end.
fn is_end_tag(lb: &[u8], lt: usize, name: &str) -> bool {
    let n = name.len();
    lb[lt..].starts_with(b"</")
        && lb[lt + 2..].starts_with(name.as_bytes())
        && boundary(lb.get(lt + 2 + n))
}

/// Offset of the `>` that ends the tag whose name starts at `from`. A `>` inside a quoted
/// attribute value (a quote right after `=`) does not end the tag. `None` when there is none.
fn tag_end(b: &[u8], from: usize) -> Option<usize> {
    let mut i = from;
    let mut after_equals = false;
    while i < b.len() {
        match b[i] {
            b'>' => return Some(i),
            q @ (b'"' | b'\'') if after_equals => {
                i += 1;
                while i < b.len() && b[i] != q {
                    i += 1;
                }
                after_equals = false;
            }
            b'=' => after_equals = true,
            c if c.is_ascii_whitespace() => {}
            _ => after_equals = false,
        }
        i += 1;
    }
    None
}

/// The value of attribute `key` in the text of a start tag, or `None`.
fn attribute<'a>(attrs: &'a str, key: &str) -> Option<&'a str> {
    let b = attrs.as_bytes();
    let mut i = 0;
    while i < b.len() {
        while i < b.len() && (b[i].is_ascii_whitespace() || b[i] == b'/') {
            i += 1;
        }
        let name_start = i;
        while i < b.len() && !b[i].is_ascii_whitespace() && !matches!(b[i], b'=' | b'/') {
            i += 1;
        }
        let name = &attrs[name_start..i];
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = None;
        if b.get(i) == Some(&b'=') {
            i += 1;
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            let start;
            match b.get(i) {
                Some(&q) if q == b'"' || q == b'\'' => {
                    i += 1;
                    start = i;
                    while i < b.len() && b[i] != q {
                        i += 1;
                    }
                    value = Some(&attrs[start..i]);
                    i = (i + 1).min(b.len());
                }
                _ => {
                    start = i;
                    while i < b.len() && !b[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    value = Some(&attrs[start..i]);
                }
            }
        }
        if name.eq_ignore_ascii_case(key) {
            return value;
        }
    }
    None
}
