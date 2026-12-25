//! Saved form of an [`Index`] (task P5-7b). A strict binary format with a SHA-256 trailer.
//!
//! | Part | Bytes |
//! |---|---|
//! | Magic and version | `ONIX`, then `1` |
//! | Hosts | count (`u32`), then each as length (`u8`) and text |
//! | Documents | count (`u32`), then each as key (`u64`), host number (`u32`), day (`u32`) |
//! | Words | count (`u32`), then each in ascending order as length (`u8`), text, count (`u32`), that many document numbers (`u32`, ascending), that many use counts (`u8`) |
//! | Trailer | SHA-256 of all bytes before it |
//!
//! Integers are big endian. The same adds in the same order give the same bytes.
//!
//! The reader trusts nothing. Every count is checked against the caps and against the bytes that
//! are left before anything is allocated, and every field is checked again as if it came from a
//! hostile file: words, hosts, order, uniqueness, numbers in range. The trailer is not a
//! signature. It catches a cut or a damaged file. The state store seals the bytes (task P5-7b),
//! and a rollback to an older whole file is not seen here.

use std::collections::HashMap;

use sha2::{Digest as _, Sha256};

use super::{
    DocRow, Index, Limits, MAX_DOCS, MAX_SITES, MAX_TERM_BYTES, MIN_TERM_BYTES, Postings, Tok,
    tokenize,
};
use crate::address::OnionAddress;

const MAGIC: &[u8; 4] = b"ONIX";
const VERSION: u8 = 1;
const TRAILER: usize = 32;
/// Least bytes of one entry, for the check of a count against the bytes that are left: a host is
/// a length byte and 62 bytes, a word is a length byte, 2 letters, a count, one pair.
const SITE_MIN: usize = 63;
const TERM_MIN: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    /// Wrong shape, a cut, or a field that breaks a rule.
    Malformed,
    BadVersion,
    /// The trailer does not match the bytes.
    Checksum,
    /// A count is over the caps given to the reader.
    OverLimit,
}

impl LoadError {
    pub const fn code(self) -> &'static str {
        match self {
            LoadError::Malformed => "index_load_malformed",
            LoadError::BadVersion => "index_load_bad_version",
            LoadError::Checksum => "index_load_checksum",
            LoadError::OverLimit => "index_load_over_limit",
        }
    }
}

impl Index {
    /// The saved form. Words go out in ascending order, so the bytes do not depend on the hash
    /// map.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(64 + self.docs.len() * 16 + self.postings * 5);
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&(self.sites.len() as u32).to_be_bytes());
        for host in &self.sites {
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
        out.extend_from_slice(&(self.docs.len() as u32).to_be_bytes());
        for d in &self.docs {
            out.extend_from_slice(&d.key.to_be_bytes());
            out.extend_from_slice(&d.site.to_be_bytes());
            out.extend_from_slice(&d.day.to_be_bytes());
        }
        let mut terms: Vec<(&str, &Postings)> = self.terms.iter().map(|(t, p)| (&**t, p)).collect();
        terms.sort_unstable_by_key(|(t, _)| *t);
        out.extend_from_slice(&(terms.len() as u32).to_be_bytes());
        for (term, p) in terms {
            out.push(term.len() as u8);
            out.extend_from_slice(term.as_bytes());
            out.extend_from_slice(&(p.docs.len() as u32).to_be_bytes());
            for d in &p.docs {
                out.extend_from_slice(&d.to_be_bytes());
            }
            out.extend_from_slice(&p.tf);
        }
        let sum = Sha256::digest(&out);
        out.extend_from_slice(&sum);
        out
    }

    /// Reads a saved index. `limits` can only lower the hard caps.
    pub fn from_bytes(bytes: &[u8], limits: Limits) -> Result<Index, LoadError> {
        let limits = limits.lowered();
        let split = bytes
            .len()
            .checked_sub(TRAILER)
            .ok_or(LoadError::Malformed)?;
        let (body, trailer) = bytes.split_at(split);
        let mut r = Reader { b: body };
        if r.take(4)? != MAGIC {
            return Err(LoadError::Malformed);
        }
        if r.u8()? != VERSION {
            return Err(LoadError::BadVersion);
        }
        if Sha256::digest(body).as_slice() != trailer {
            return Err(LoadError::Checksum);
        }

        let mut ix = Index::with_limits(limits);
        let n_sites = r.count(SITE_MIN, MAX_SITES)?;
        for _ in 0..n_sites {
            let len = usize::from(r.u8()?);
            let text = std::str::from_utf8(r.take(len)?).map_err(|_| LoadError::Malformed)?;
            let host = OnionAddress::parse(text).map_err(|_| LoadError::Malformed)?;
            // Only the canonical form, and each host once, or two numbers would mean one site.
            if host.host() != text || ix.site_ids.contains_key(text) {
                return Err(LoadError::Malformed);
            }
            ix.site_ids.insert(text.to_owned(), ix.sites.len() as u32);
            ix.sites.push(text.to_owned());
        }
        let n_docs = r.count(16, limits.docs.min(MAX_DOCS))?;
        for _ in 0..n_docs {
            let row = DocRow {
                key: r.u64()?,
                site: r.u32()?,
                day: r.u32()?,
            };
            if row.site as usize >= ix.sites.len() || !ix.keys.insert(row.key) {
                return Err(LoadError::Malformed);
            }
            ix.docs.push(row);
        }
        let n_terms = r.count(TERM_MIN, limits.terms)?;
        let mut prev: Option<&str> = None;
        let mut terms: HashMap<Box<str>, Postings> = HashMap::with_capacity(n_terms);
        for _ in 0..n_terms {
            let len = usize::from(r.u8()?);
            if !(MIN_TERM_BYTES..=MAX_TERM_BYTES).contains(&len) {
                return Err(LoadError::Malformed);
            }
            let term = std::str::from_utf8(r.take(len)?).map_err(|_| LoadError::Malformed)?;
            if !is_word(term) || prev.is_some_and(|p| p >= term) {
                return Err(LoadError::Malformed);
            }
            prev = Some(term);
            let n = r.count(5, usize::MAX)?;
            if n == 0 {
                return Err(LoadError::Malformed);
            }
            ix.postings = ix.postings.checked_add(n).ok_or(LoadError::OverLimit)?;
            if ix.postings > limits.postings {
                return Err(LoadError::OverLimit);
            }
            let mut docs = Vec::with_capacity(n);
            for _ in 0..n {
                let d = r.u32()?;
                if d as usize >= n_docs || docs.last().is_some_and(|&l| l >= d) {
                    return Err(LoadError::Malformed);
                }
                docs.push(d);
            }
            let tf = r.take(n)?.to_vec();
            if tf.contains(&0) {
                return Err(LoadError::Malformed);
            }
            terms.insert(term.into(), Postings { docs, tf });
        }
        if !r.b.is_empty() {
            return Err(LoadError::Malformed);
        }
        ix.terms = terms;
        Ok(ix)
    }
}

/// True when the tokenizer reads `t` as one word and gives `t` back. A file cannot hold a word
/// that no query could reach.
fn is_word(t: &str) -> bool {
    let (mut count, mut same) = (0, true);
    tokenize(t, |tok| {
        count += 1;
        same &= matches!(tok, Tok::Term(w) if w == t);
        true
    });
    count == 1 && same
}

struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], LoadError> {
        let (head, rest) = self.b.split_at_checked(n).ok_or(LoadError::Malformed)?;
        self.b = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, LoadError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, LoadError> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| LoadError::Malformed)?;
        Ok(u32::from_be_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, LoadError> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| LoadError::Malformed)?;
        Ok(u64::from_be_bytes(b))
    }

    /// A count that is at most `cap`, and small enough that `n` entries of at least `min` bytes
    /// fit in what is left. A hostile count then never makes a big allocation.
    fn count(&mut self, min: usize, cap: usize) -> Result<usize, LoadError> {
        let n = self.u32()? as usize;
        if n > cap {
            return Err(LoadError::OverLimit);
        }
        if n.checked_mul(min).is_none_or(|need| need > self.b.len()) {
            return Err(LoadError::Malformed);
        }
        Ok(n)
    }
}

#[cfg(test)]
#[path = "codec_tests.rs"]
mod tests;
