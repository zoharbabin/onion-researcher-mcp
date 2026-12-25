//! `master.csv`-style CSV: a small bounded reader and the row mapping. See the parent module.
//!
//! Reader rules: `,` separates fields, `\n` or `\r\n` ends a record. A field that starts with `"`
//! runs to the closing quote, `""` is one quote, and commas and line breaks inside are text.
//! Text after a closing quote, up to the next comma, is kept as it is. A quote inside an
//! unquoted field is text. An unterminated quote runs to the end of the input and marks that
//! record malformed, which refuses the whole import. A field over [`MAX_FIELD_BYTES`] is not kept, and only the first
//! [`MAX_COLUMNS`] fields of a record are kept.

use super::{Candidate, Collector, ImportError, MAX_COLUMNS, MAX_FIELD_BYTES, Reason, StatusHint};

enum Field {
    Text(String),
    /// The field was longer than [`MAX_FIELD_BYTES`]. Its text was not kept.
    Long,
}

#[derive(Default)]
struct Record {
    fields: Vec<Field>,
    malformed: bool,
}

impl Record {
    fn is_blank(&self) -> bool {
        matches!(self.fields.as_slice(), [Field::Text(t)] if t.trim().is_empty())
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    /// Read the next record into `rec`. False at the end of the input.
    fn next(&mut self, rec: &mut Record) -> bool {
        if self.pos >= self.bytes.len() {
            return false;
        }
        rec.fields.clear();
        rec.malformed = false;
        loop {
            let keep = rec.fields.len() < MAX_COLUMNS;
            let mut buf: Vec<u8> = Vec::new();
            let mut long = false;
            let mut push = |b: u8| {
                if !keep {
                    return;
                }
                if buf.len() < MAX_FIELD_BYTES {
                    buf.push(b);
                } else {
                    long = true;
                }
            };
            if self.bytes.get(self.pos) == Some(&b'"') {
                self.pos += 1;
                loop {
                    match self.bytes.get(self.pos) {
                        None => {
                            rec.malformed = true;
                            break;
                        }
                        Some(b'"') if self.bytes.get(self.pos + 1) == Some(&b'"') => {
                            push(b'"');
                            self.pos += 2;
                        }
                        Some(b'"') => {
                            self.pos += 1;
                            break;
                        }
                        Some(&b) => {
                            push(b);
                            self.pos += 1;
                        }
                    }
                }
            }
            while let Some(&b) = self.bytes.get(self.pos) {
                if b == b','
                    || b == b'\n'
                    || (b == b'\r' && self.bytes.get(self.pos + 1) == Some(&b'\n'))
                {
                    break;
                }
                push(b);
                self.pos += 1;
            }
            if keep {
                // Cuts were made at ASCII bytes only, so a field that was not cut is valid UTF-8.
                let field = match String::from_utf8(buf) {
                    Ok(s) if !long => Field::Text(s),
                    _ => Field::Long,
                };
                rec.fields.push(field);
            }
            match self.bytes.get(self.pos) {
                Some(b',') => self.pos += 1,
                Some(b'\r') => {
                    self.pos += 2;
                    return true;
                }
                Some(_) => {
                    self.pos += 1;
                    return true;
                }
                None => return true,
            }
        }
    }
}

struct Columns {
    url: usize,
    site_name: Option<usize>,
    onion_name: Option<usize>,
    category: Option<usize>,
}

impl Columns {
    fn from_header(rec: &Record) -> Option<Self> {
        let find = |name: &str| {
            rec.fields.iter().position(
                |f| matches!(f, Field::Text(t) if t.trim().trim_start_matches('\u{feff}').eq_ignore_ascii_case(name)),
            )
        };
        Some(Self {
            url: find("onion_url")?,
            site_name: find("site_name"),
            onion_name: find("onion_name"),
            category: find("category"),
        })
    }
}

enum Cell<'a> {
    Missing,
    Long,
    Text(&'a str),
}

fn cell(rec: &Record, index: Option<usize>) -> Cell<'_> {
    match index.and_then(|i| rec.fields.get(i)) {
        None => Cell::Missing,
        Some(Field::Long) => Cell::Long,
        Some(Field::Text(t)) => Cell::Text(t.trim()),
    }
}

pub(super) fn parse(text: &str, col: &mut Collector) -> Result<(), ImportError> {
    let mut reader = Reader::new(text);
    let mut rec = Record::default();
    let columns = loop {
        if !reader.next(&mut rec) {
            return Err(ImportError::BadHeader);
        }
        if !rec.is_blank() {
            if rec.malformed {
                return Err(ImportError::MalformedCsv);
            }
            break Columns::from_header(&rec).ok_or(ImportError::BadHeader)?;
        }
    };
    while reader.next(&mut rec) {
        if rec.is_blank() {
            continue;
        }
        if rec.malformed {
            return Err(ImportError::MalformedCsv);
        }
        let target = match cell(&rec, Some(columns.url)) {
            Cell::Text(t) => t,
            Cell::Long => {
                col.reject(Reason::FieldTooLong);
                continue;
            }
            Cell::Missing => {
                col.reject(Reason::NoAddress);
                continue;
            }
        };
        let name = match (
            cell(&rec, columns.site_name),
            cell(&rec, columns.onion_name),
        ) {
            (Cell::Long, _) => {
                col.reject(Reason::FieldTooLong);
                continue;
            }
            (Cell::Text(t), _) if !t.is_empty() => Some(t),
            (_, Cell::Long) => {
                col.reject(Reason::FieldTooLong);
                continue;
            }
            (_, Cell::Text(t)) => Some(t),
            _ => None,
        };
        let tag = match cell(&rec, columns.category) {
            Cell::Text(t) if !t.is_empty() => Some(t),
            _ => None,
        };
        col.row(Candidate {
            target,
            name,
            status: StatusHint::Unknown,
            tag,
        })?;
    }
    Ok(())
}
