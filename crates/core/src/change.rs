//! Change detection for `onion_fetch` (plan 13.5, task P6-4). Pure code.
//!
//! The caller passes the `content_sha256` of an earlier result in `if_changed_from`. The server
//! fetches the page as always and compares the new hash with that one. It sends no validator and
//! no conditional header (plan 7.2): the site never learns that the caller holds an older copy.
//!
//! A diff summary needs the old text, and the caller passes only a hash. So the server keeps a
//! [`Sketch`] of the text of each fetch in memory for the session: one 8-byte fingerprint per
//! line, never the text. Two sketches give the line counts that [`Summary`] reports. A hash the
//! session never saw has no sketch, and the result says so.
//!
//! The summary counts lines. It does not say which lines changed, so it holds no page text.

use crate::audit::Digest;

/// Most lines a sketch holds. A longer text has no sketch.
pub const MAX_LINES: usize = 20_000;

/// Fingerprints of the lines of one text, in sorted order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sketch {
    lines: Vec<u64>,
}

impl Sketch {
    /// The sketch of `text`, or `None` when it has more than [`MAX_LINES`] lines. A line is the
    /// text between line feeds, with trailing white space cut, and blank lines do not count.
    pub fn of(text: &str) -> Option<Sketch> {
        let mut lines = Vec::new();
        for line in text.lines().map(str::trim_end).filter(|l| !l.is_empty()) {
            if lines.len() == MAX_LINES {
                return None;
            }
            let d = Digest::sha256(line.as_bytes());
            let mut head = [0u8; 8];
            head.copy_from_slice(&d.as_bytes()[..8]);
            lines.push(u64::from_be_bytes(head));
        }
        lines.sort_unstable();
        Some(Sketch { lines })
    }

    /// Non-blank lines in the text.
    pub fn len(&self) -> usize {
        self.lines.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lines.is_empty()
    }
}

/// What changed between two sketches, in lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    pub lines_before: usize,
    pub lines_after: usize,
    /// Lines of the new text that the old text does not have (a repeated line counts per copy).
    pub lines_added: usize,
    /// Lines of the old text that the new text does not have.
    pub lines_removed: usize,
}

impl Summary {
    pub fn between(old: &Sketch, new: &Sketch) -> Summary {
        let (mut i, mut j, mut same) = (0, 0, 0);
        while i < old.lines.len() && j < new.lines.len() {
            match old.lines[i].cmp(&new.lines[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    same += 1;
                    i += 1;
                    j += 1;
                }
            }
        }
        Summary {
            lines_before: old.lines.len(),
            lines_after: new.lines.len(),
            lines_added: new.lines.len() - same,
            lines_removed: old.lines.len() - same,
        }
    }
}

/// The sketches of the last fetches of a session, newest last. The server owns the lock.
#[derive(Debug, Default)]
pub struct Memory {
    items: Vec<(Digest, Sketch)>,
}

/// Texts one [`Memory`] keeps.
pub const MEMORY_ITEMS: usize = 16;

impl Memory {
    /// Keeps `sketch` under the hash of its text. The oldest one goes when the memory is full. A
    /// hash that is already there moves to the newest place.
    pub fn put(&mut self, hash: Digest, sketch: Sketch) {
        self.items.retain(|(h, _)| *h != hash);
        if self.items.len() == MEMORY_ITEMS {
            self.items.remove(0);
        }
        self.items.push((hash, sketch));
    }

    pub fn get(&self, hash: &Digest) -> Option<&Sketch> {
        self.items.iter().find(|(h, _)| h == hash).map(|(_, s)| s)
    }
}

#[cfg(test)]
mod tests;
