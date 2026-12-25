//! deepdarkCTI-style Markdown tables. See the parent module for the rules.

use super::{Candidate, Collector, ImportError, MAX_COLUMNS, MAX_FIELD_BYTES, Reason, StatusHint};

const NAME_HEADERS: [&str; 4] = ["name", "group", "title", "site"];
const LINK_HEADERS: [&str; 5] = ["link", "url", "onion", "address", "host"];
const STATUS_HEADER: &str = "status";

/// Which columns a table reads. Every other column is never looked at.
struct Columns {
    /// `None` when no header is a name word: the table gives no names.
    name: Option<usize>,
    link: usize,
    status: Option<usize>,
}

impl Columns {
    fn from_header(line: &str) -> Self {
        let mut cells = Vec::new();
        split_cells(line, &mut cells);
        let find = |words: &[&str]| {
            cells.iter().position(|c| {
                let h = c.trim().trim_matches('*').trim().to_ascii_lowercase();
                words.contains(&h.as_str())
            })
        };
        let name = find(&NAME_HEADERS);
        Self {
            name,
            link: find(&LINK_HEADERS).or(name).unwrap_or(0),
            status: find(&[STATUS_HEADER]),
        }
    }
}

pub(super) fn parse(text: &str, col: &mut Collector) -> Result<(), ImportError> {
    let mut columns: Option<Columns> = None;
    let mut cells = Vec::new();
    for raw in text.split('\n') {
        let line = raw.trim();
        if !line.starts_with('|') {
            columns = None;
            continue;
        }
        let Some(c) = &columns else {
            let header = Columns::from_header(line);
            col.report.no_recognised_header += usize::from(header.name.is_none());
            columns = Some(header);
            continue;
        };
        if is_separator(line) {
            continue;
        }
        split_cells(line, &mut cells);
        row(&cells, c, col)?;
    }
    Ok(())
}

fn row(cells: &[&str], c: &Columns, col: &mut Collector) -> Result<(), ImportError> {
    let get = |i: usize| cells.get(i).map(|s| s.trim());
    let name_cell = c.name.and_then(get);
    let link_cell = get(c.link);
    let status_cell = c.status.and_then(get);
    if [name_cell, link_cell, status_cell]
        .into_iter()
        .flatten()
        .any(|s| s.len() > MAX_FIELD_BYTES)
    {
        col.reject(Reason::FieldTooLong);
        return Ok(());
    }

    let from_name = name_cell.map(parse_cell);
    let (name, target) = if c.name.is_none() {
        // No name column: the link text is not a name either.
        (None, link_cell.map(parse_cell).and_then(|p| p.target))
    } else if c.name == Some(c.link) {
        match from_name {
            Some(p) => (p.name, p.target),
            None => (None, None),
        }
    } else {
        let from_link = link_cell.map(parse_cell).and_then(|p| p.target);
        match from_name {
            Some(p) => (p.name, from_link.or(p.target)),
            None => (None, from_link),
        }
    };
    let Some(target) = target else {
        col.reject(Reason::NoAddress);
        return Ok(());
    };
    let unescaped;
    let name = match name {
        Some(n) if n.contains("\\|") => {
            unescaped = n.replace("\\|", "|");
            Some(unescaped.as_str())
        }
        other => other,
    };
    col.row(Candidate {
        target,
        name,
        status: status_cell.map_or(StatusHint::Unknown, StatusHint::from_cell),
        tag: None,
    })
}

struct Cell<'a> {
    name: Option<&'a str>,
    target: Option<&'a str>,
}

/// `[NAME](url)`, or a bare URL or `host.onion` with optional text around it.
fn parse_cell(cell: &str) -> Cell<'_> {
    if let Some(close) = cell.find("](") {
        let name = cell[..close].rfind('[').map(|open| &cell[open + 1..close]);
        let dest = &cell[close + 2..];
        let dest = dest.find(')').map_or(dest, |end| &dest[..end]);
        let target = dest.split_whitespace().next();
        return Cell { name, target };
    }
    let target = cell.split_whitespace().find(|t| looks_like_target(t));
    // Text around a bare URL is usually a label such as "mirror", not a name.
    let name = if target.is_some() { None } else { Some(cell) };
    Cell { name, target }
}

fn looks_like_target(token: &str) -> bool {
    let t = token.trim_matches(|c: char| {
        matches!(
            c,
            '<' | '>' | '(' | ')' | '[' | ']' | '"' | '\'' | ',' | ';'
        )
    });
    t.contains("://") || t.to_ascii_lowercase().contains(".onion")
}

/// Cells of a row. A leading `|` is dropped, an empty last cell (after the closing `|`) is
/// dropped, and `\|` does not split. At most [`MAX_COLUMNS`] cells.
fn split_cells<'a>(line: &'a str, out: &mut Vec<&'a str>) {
    out.clear();
    let inner = line.strip_prefix('|').unwrap_or(line);
    let b = inner.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'|' => {
                out.push(&inner[start..i]);
                if out.len() >= MAX_COLUMNS {
                    return;
                }
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }
    let last = inner.get(start..).unwrap_or("");
    if !last.trim().is_empty() {
        out.push(last);
    }
}

fn is_separator(line: &str) -> bool {
    line.contains('-')
        && line
            .bytes()
            .all(|b| matches!(b, b'|' | b'-' | b':' | b' ' | b'\t'))
}
