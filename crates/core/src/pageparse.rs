//! Page parsers of the watcher (plan 12, task P5-2).
//!
//! A parser is a pure function from the sanitized text of one page to the items that a monitor
//! diffs. It never sees HTML, a link target or a byte of the raw body: it reads what
//! `core::present` leaves after the sanitizer and redaction. The three parsers here are generic
//! and need no real site. A parser for one site is a later, separate piece of code.
//!
//! # What the text looks like
//!
//! The extractor writes list items as `- text` or `N. text` (indented for nesting), headings as
//! `# text`, and table cells of one row on one line, joined by ` | `. The sanitizer has removed
//! markup, link targets and onion addresses, so an item is its visible text only.
//!
//! # Parsers
//!
//! | [`ParserKind`] | An item is | Key | Fields |
//! |---|---|---|---|
//! | `line_list` | each non-blank line that is not a heading | the line, white space collapsed | `l` |
//! | `list_of_links` | each list item line (`- `, `* ` or `N. `). Other lines are ignored. | the item text, marker cut | `t` |
//! | `table_rows` | each line with at least one ` \| ` | the first cell | `c1` to `c8`, one per cell, in order |
//!
//! `table_rows` keeps the first cell as the key and also as `c1`. A change in any other cell is a
//! `Changed` item that names the cell. A row with more than 8 cells is cut at 8 and counts as one
//! warning. The key is what makes an item the same item next time, so a counter in the key
//! (`views: 12`) turns every refresh into a removed item and a new one. Pick `table_rows` and put
//! the stable part first when the site allows it. Line and item parsers cannot tell a counter
//! from a name.
//!
//! One key twice on one page is allowed. The second gets the key with a zero byte and `2`, the
//! third a `3`, and so on, in page order. That keeps both items in the diff, and a repeated line
//! such as `next page` is not an error. If the order of equal keys changes, the diff shows a
//! change on the later ones. That is the right answer for a page that moved.
//!
//! # Degraded parse
//!
//! A parse that cannot be trusted returns an [`Err`], and the monitor reports `parser_degraded`
//! and keeps its old page:
//!
//! | Case | Error |
//! |---|---|
//! | the text is longer than [`MAX_TEXT_BYTES`] | [`ParseError::TooLarge`] |
//! | more than [`MAX_ITEMS`] items | [`ParseError::TooManyItems`] (a cut list would report the rest as removed) |
//!
//! A parse that went through but skipped something returns [`Parsed::warnings`]: a row with more
//! than 8 cells, a key or a cell cut at [`MAX_CELL_BYTES`], a table row with another cell count
//! than the first row of the page. Warnings go into the coverage report. They do not stop the
//! run. An empty result is not an error here: the monitor decides what an empty page means.
//!
//! Every function is total on any `&str`: no panic, no allocation beyond a few times the input,
//! and time linear in the input.

use crate::diff::{MAX_FIELDS, MAX_ITEMS, RawItem};
use crate::grading::Id;

/// Longest page text a parser reads. The extractor writes at most 4 MiB.
pub const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;
/// Longest key or field value kept, in bytes. A longer value is cut at a character boundary.
pub const MAX_CELL_BYTES: usize = 512;

/// The parsers a source may name in `monitors.toml`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParserKind {
    LineList,
    ListOfLinks,
    TableRows,
}

impl ParserKind {
    pub const ALL: [ParserKind; 3] = [
        ParserKind::LineList,
        ParserKind::ListOfLinks,
        ParserKind::TableRows,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            ParserKind::LineList => "line_list",
            ParserKind::ListOfLinks => "list_of_links",
            ParserKind::TableRows => "table_rows",
        }
    }

    pub fn from_code(s: &str) -> Option<ParserKind> {
        ParserKind::ALL.into_iter().find(|k| k.code() == s)
    }
}

/// Why a page could not be turned into items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    TooLarge,
    TooManyItems,
}

impl ParseError {
    pub const fn code(self) -> &'static str {
        match self {
            ParseError::TooLarge => "parse_too_large",
            ParseError::TooManyItems => "parse_too_many_items",
        }
    }
}

/// What a parser read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub items: Vec<RawItem>,
    /// Parts the parser skipped or cut. Goes into the coverage report.
    pub warnings: u32,
}

/// Reads `text` with `kind`. See the module docs.
pub fn parse(kind: ParserKind, text: &str) -> Result<Parsed, ParseError> {
    if text.len() > MAX_TEXT_BYTES {
        return Err(ParseError::TooLarge);
    }
    // The repeat counter of an equal key starts with a zero byte. A zero byte in the text would
    // let a real key look like a counter, so it becomes U+FFFD first. The sanitizer removes
    // control characters before a page gets here, so this only guards a direct call.
    let clean: std::borrow::Cow<'_, str> = if text.contains('\0') {
        std::borrow::Cow::Owned(text.replace('\0', "\u{fffd}"))
    } else {
        std::borrow::Cow::Borrowed(text)
    };
    let text = clean.as_ref();
    let mut out = Collector::default();
    match kind {
        ParserKind::LineList => line_list(text, &mut out)?,
        ParserKind::ListOfLinks => list_of_links(text, &mut out)?,
        ParserKind::TableRows => table_rows(text, &mut out)?,
    }
    Ok(out.finish())
}

/// Items in page order, with the repeat counter for equal keys.
#[derive(Default)]
struct Collector {
    items: Vec<RawItem>,
    // Key to the number of times it was seen. Linear scan over a sorted list would be
    // quadratic, so a map keyed by the cut key is used.
    seen: std::collections::HashMap<Vec<u8>, u32>,
    warnings: u32,
}

impl Collector {
    /// `fields` are `(name, value)`. The names are literals of this module. A name that
    /// `Id::new` refused would drop its field, and a test pins that none does.
    fn push(&mut self, key: &str, fields: Vec<(&'static str, String)>) -> Result<(), ParseError> {
        if self.items.len() >= MAX_ITEMS {
            return Err(ParseError::TooManyItems);
        }
        let mut k = key.as_bytes().to_vec();
        let n = self.seen.entry(k.clone()).or_insert(0);
        *n = n.saturating_add(1);
        if *n > 1 {
            k.push(0);
            k.extend_from_slice(n.to_string().as_bytes());
        }
        self.items.push(RawItem {
            key: k,
            fields: fields
                .into_iter()
                .filter_map(|(name, value)| Id::new(name).map(|id| (id, value.into_bytes())))
                .collect(),
        });
        Ok(())
    }

    fn warn(&mut self) {
        self.warnings = self.warnings.saturating_add(1);
    }

    fn finish(self) -> Parsed {
        Parsed {
            items: self.items,
            warnings: self.warnings,
        }
    }
}

/// Collapses runs of white space to one space and trims the ends. A cut value ends at a
/// character boundary. The `bool` is true when the value was cut.
fn tidy(s: &str) -> (String, bool) {
    let mut out = String::with_capacity(s.len().min(MAX_CELL_BYTES));
    let mut cut = false;
    for word in s.split_whitespace() {
        let extra = usize::from(!out.is_empty());
        if out.len() + extra + word.len() > MAX_CELL_BYTES {
            let room = MAX_CELL_BYTES.saturating_sub(out.len() + extra);
            let end = floor_boundary(word, room);
            if end > 0 {
                if extra == 1 {
                    out.push(' ');
                }
                out.push_str(&word[..end]);
            }
            cut = true;
            break;
        }
        if extra == 1 {
            out.push(' ');
        }
        out.push_str(word);
    }
    (out, cut)
}

/// The largest index at most `max` that is a character boundary of `s`.
fn floor_boundary(s: &str, max: usize) -> usize {
    let mut i = max.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn is_heading(line: &str) -> bool {
    let t = line.trim_start();
    let hashes = t.bytes().take_while(|b| *b == b'#').count();
    hashes > 0 && hashes <= 6 && t.as_bytes().get(hashes).is_some_and(|b| *b == b' ')
}

/// The text of a list item line, or `None` when the line is not one. A marker is `-` or `*`
/// then a space, or digits then `.` then a space. Indent is allowed.
fn list_item(line: &str) -> Option<&str> {
    let t = line.trim_start();
    if let Some(rest) = t.strip_prefix("- ").or_else(|| t.strip_prefix("* ")) {
        return Some(rest);
    }
    let digits = t.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0 && digits <= 9 {
        return t.get(digits..)?.strip_prefix(". ");
    }
    None
}

fn line_list(text: &str, out: &mut Collector) -> Result<(), ParseError> {
    for line in text.lines() {
        if line.trim().is_empty() || is_heading(line) {
            continue;
        }
        let (value, cut) = tidy(line);
        if value.is_empty() {
            continue;
        }
        if cut {
            out.warn();
        }
        out.push(&value, vec![("l", value.clone())])?;
    }
    Ok(())
}

fn list_of_links(text: &str, out: &mut Collector) -> Result<(), ParseError> {
    for line in text.lines() {
        let Some(rest) = list_item(line) else {
            continue;
        };
        let (value, cut) = tidy(rest);
        if value.is_empty() {
            continue;
        }
        if cut {
            out.warn();
        }
        out.push(&value, vec![("t", value.clone())])?;
    }
    Ok(())
}

/// Names of the cell fields, in order.
const CELLS: [&str; MAX_FIELDS] = ["c1", "c2", "c3", "c4", "c5", "c6", "c7", "c8"];

fn table_rows(text: &str, out: &mut Collector) -> Result<(), ParseError> {
    // The cell count of the first row. A row with another count is a warning: the layout may
    // have shifted, and the columns in the diff would be wrong.
    let mut width: Option<usize> = None;
    for line in text.lines() {
        if !line.contains(" | ") {
            continue;
        }
        let cells: Vec<&str> = line.split(" | ").collect();
        let first = cells.first().map_or("", |c| c.trim());
        let (key, key_cut) = tidy(first);
        if key.is_empty() {
            continue;
        }
        match width {
            None => width = Some(cells.len()),
            Some(w) if w != cells.len() => out.warn(),
            Some(_) => {}
        }
        let mut warn = key_cut || cells.len() > MAX_FIELDS;
        let mut fields = Vec::with_capacity(cells.len().min(MAX_FIELDS));
        for (name, cell) in CELLS.iter().zip(&cells) {
            let (value, cut) = tidy(cell);
            warn |= cut;
            fields.push((*name, value));
        }
        if warn {
            out.warn();
        }
        out.push(&key, fields)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
