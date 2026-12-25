//! Finds base64 and hex runs and decodes them to text the scanner can read again. Also decodes
//! percent escapes, numeric HTML entities and `\u` or `\x` escapes.
//!
//! The sanitizer already replaces runs of 64 or more base64 or hex characters with a hash
//! placeholder, so from sanitized text only shorter runs get here. The functions also work on
//! unsanitized text.

use super::matcher::MAX_SPAN;

/// Shortest base64 run that is tried.
const B64_MIN: usize = 16;
/// Fewest bytes in a hex run that is tried.
const HEX_MIN_BYTES: usize = 8;
/// Longest piece of a run decoded at once, in characters. A longer run is decoded in windows of
/// this size.
pub(super) const RUN_MAX: usize = 1 << 20;
/// What a window shares with the next one, in base64 characters. A match is at most
/// [`MAX_SPAN`] bytes long, so a match on the edge of one window is whole in the next one.
pub(super) const OVERLAP: usize = 8192;
/// The same for hex, in bytes. Window sizes and starts are multiples of it.
pub(super) const HEX_ALIGN: usize = 4096;
/// Longest piece of a hex run decoded at once, in bytes.
pub(super) const HEX_WINDOW: usize = RUN_MAX / 2;

// A longer match than the overlap could fall on the edge of a window and be read by none. These
// break the build if the matcher grows.
const _: () = assert!(OVERLAP.is_multiple_of(4) && OVERLAP / 4 * 3 >= MAX_SPAN);
const _: () = assert!(HEX_ALIGN >= MAX_SPAN && HEX_WINDOW.is_multiple_of(HEX_ALIGN));

fn is_b64_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_')
}

fn b64_val(b: u8) -> Option<u32> {
    Some(match b {
        b'A'..=b'Z' => u32::from(b - b'A'),
        b'a'..=b'z' => u32::from(b - b'a') + 26,
        b'0'..=b'9' => u32::from(b - b'0') + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    })
}

/// Decodes standard or URL-safe base64 without padding rules. `None` for a mix of both
/// alphabets, or for a length that no input can have.
fn decode_b64(run: &[u8]) -> Option<Vec<u8>> {
    let std = run.iter().any(|b| matches!(b, b'+' | b'/'));
    let url = run.iter().any(|b| matches!(b, b'-' | b'_'));
    if (std && url) || run.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(run.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in run {
        acc = (acc << 6) | b64_val(b)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Decoded bytes that read as text: valid UTF-8, no control characters, and nearly all letters,
/// digits, spaces and ASCII punctuation (a hex string inside base64 counts).
fn as_text(bytes: Vec<u8>) -> Option<String> {
    if bytes.len() < 6 {
        return None;
    }
    let s = String::from_utf8(bytes).ok()?;
    let mut plain = 0usize;
    let mut total = 0usize;
    for c in s.chars() {
        if c.is_control() && !matches!(c, '\n' | '\t' | '\r') {
            return None;
        }
        total += 1;
        if c.is_alphanumeric() || c.is_whitespace() || c.is_ascii_punctuation() {
            plain += 1;
        }
    }
    (plain * 10 >= total * 9).then_some(s)
}

/// [`as_text`] for one window of a longer run. Bytes of a character that the edge of the window
/// cut are dropped first, so a window never fails on its edge alone.
fn as_text_window(mut bytes: Vec<u8>, first: bool, last: bool) -> Option<String> {
    if !first {
        let cut = bytes
            .iter()
            .take(3)
            .take_while(|b| **b & 0xC0 == 0x80)
            .count();
        bytes.drain(..cut);
    }
    if !last
        && let Err(e) = std::str::from_utf8(&bytes)
        && e.error_len().is_none()
    {
        bytes.truncate(e.valid_up_to());
    }
    as_text(bytes)
}

/// Decodes the base64 `run` and adds the text to `out`. A run longer than [`RUN_MAX`] is decoded
/// in windows, and each one is charged to `budget`. `at(a, b)` is the span in the page of the
/// part `a..b` of the run. When the budget is short for a window, the first offset that was not
/// read goes to `skipped`.
fn push_b64(
    run: &[u8],
    at: &dyn Fn(usize, usize) -> (usize, usize),
    budget: &mut usize,
    out: &mut Vec<Decoded>,
    skipped: &mut Option<usize>,
) {
    let n = run.len();
    let mut s = 0usize;
    loop {
        let e = (s + RUN_MAX).min(n);
        let (from, to) = at(s, e);
        if *budget < e - s {
            skipped.get_or_insert(from);
            return;
        }
        *budget -= e - s;
        if let Some(text) = decode_b64(&run[s..e]).and_then(|b| as_text_window(b, s == 0, e == n)) {
            out.push(Decoded {
                s: from,
                e: to,
                text,
            });
        }
        if e == n {
            return;
        }
        s += RUN_MAX - OVERLAP;
    }
}

/// A decoded run: where it stood in the text, and what it said.
pub(super) struct Decoded {
    pub s: usize,
    pub e: usize,
    pub text: String,
}

/// Prefixes that name the encoding. They are dropped from a run (`base64_aWdu...`).
const B64_PREFIXES: &[&str] = &["base64_", "base64-", "base64/", "b64_", "b64-", "data/"];

/// Longest chunk of a base64 text that is split into pieces.
const CHUNK_MAX: usize = 80;

/// Real text rarely encodes to lower-case letters only. Plain words do.
fn mixed_case(run: &[u8]) -> bool {
    run.iter()
        .any(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, b'+' | b'/'))
}

/// What a run finder returns: the runs that decode to text, and where the first run stood that
/// was left out because the byte budget was short. The caller records that as a stop, so a page
/// is never read as clean when a run was not looked at.
pub(super) struct Runs {
    pub found: Vec<Decoded>,
    pub skipped: Option<usize>,
}

/// Base64 runs of the text that decode to text. A run may carry a prefix such as `base64_`, and
/// a text split into equal chunks by single spaces or line breaks is joined first.
pub(super) fn base64_runs(text: &str, budget: &mut usize) -> Runs {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut skipped: Option<usize> = None;
    let mut runs: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        if !is_b64_char(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && is_b64_char(b[i]) {
            i += 1;
        }
        if i - start >= 4 {
            runs.push((start, i));
        }
    }
    for &(start, i) in &runs {
        let mut from = start;
        for p in B64_PREFIXES {
            let n = p.len();
            if i - from > n && b[from..from + n].eq_ignore_ascii_case(p.as_bytes()) {
                from += n;
                break;
            }
        }
        let run = &b[from..i];
        // Padding is not part of the run. Allow it after the run.
        let mut end = i;
        while end < b.len() && end - i < 2 && b[end] == b'=' {
            end += 1;
        }
        let n = run.len();
        if n < B64_MIN || !mixed_case(run) {
            continue;
        }
        // A long run is read in windows. The first one starts where the run (with its prefix)
        // starts, the last one ends after the padding.
        let at = |a: usize, c: usize| {
            (
                if a == 0 { start } else { from + a },
                if c == n { end } else { from + c },
            )
        };
        push_b64(run, &at, budget, &mut out, &mut skipped);
    }
    // Chunked: runs of one width, one separator between them, the last one not longer.
    let sep = |a: usize, c: usize| -> bool { matches!(b.get(a..c), Some(b" " | b"\n" | b"\r\n")) };
    let mut k = 0usize;
    while k < runs.len() {
        let w = runs[k].1 - runs[k].0;
        if !(4..=CHUNK_MAX).contains(&w) {
            k += 1;
            continue;
        }
        let mut j = k;
        let mut total = w;
        while j + 1 < runs.len() && runs[j].1 - runs[j].0 == w && sep(runs[j].1, runs[j + 1].0) {
            let nw = runs[j + 1].1 - runs[j + 1].0;
            if nw == 0 || nw > w {
                break;
            }
            total += nw;
            j += 1;
            if nw < w {
                break;
            }
        }
        if j > k && total >= B64_MIN {
            let joined: Vec<u8> = runs[k..=j]
                .iter()
                .flat_map(|&(s0, e0)| b[s0..e0].iter().copied())
                .collect();
            if mixed_case(&joined) {
                // All chunks have the width `w`, but the last one may be shorter. A place in the
                // joined text is a place in its chunk.
                let src = |a: usize| {
                    let r = (a / w).min(j - k);
                    runs[k + r].0 + (a - r * w)
                };
                let at = |a: usize, c: usize| {
                    (
                        src(a),
                        if c == joined.len() {
                            runs[j].1
                        } else {
                            src(c - 1) + 1
                        },
                    )
                };
                push_b64(&joined, &at, budget, &mut out, &mut skipped);
            }
        }
        k = j + 1;
    }
    Runs {
        found: out,
        skipped,
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Parses one byte at `i`: an optional `\x`, `0x` or `%` prefix and two hex digits.
fn hex_pair(b: &[u8], i: usize) -> Option<(u8, usize)> {
    let mut p = i;
    let hex_marker = matches!(b.get(p + 1), Some(b'x' | b'X'));
    if hex_marker && matches!(b.get(p), Some(b'\\' | b'0')) {
        p += 2;
    } else if b.get(p) == Some(&b'%') {
        p += 1;
    }
    let hi = hex_val(*b.get(p)?)?;
    let lo = hex_val(*b.get(p + 1)?)?;
    Some((hi << 4 | lo, p + 2))
}

/// Hex runs of the text that decode to text. A run is bytes of two digits, with or without a
/// `\x`, `0x` or `%` prefix, and with at most two separator characters between them.
pub(super) fn hex_runs(text: &str, budget: &mut usize) -> Runs {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut skipped: Option<usize> = None;
    let mut i = 0usize;
    while i < b.len() {
        let boundary = i == 0 || !b[i - 1].is_ascii_alphanumeric();
        let Some((first, mut p)) = hex_pair(b, i).filter(|_| boundary) else {
            i += 1;
            continue;
        };
        let start = i;
        let mut bytes = vec![first];
        // Where every `HEX_ALIGN`th byte starts, to cut a long run into windows.
        let mut marks: Vec<usize> = Vec::new();
        loop {
            let mut q = p;
            while q < b.len()
                && q - p < 2
                && matches!(
                    b[q],
                    b' ' | b',' | b':' | b';' | b'-' | b'.' | b'\n' | b'\r' | b'\t'
                )
            {
                q += 1;
            }
            match hex_pair(b, q) {
                Some((v, np)) => {
                    if bytes.len() % HEX_ALIGN == 0 {
                        marks.push(q);
                    }
                    bytes.push(v);
                    p = np;
                }
                None => break,
            }
        }
        i = p.max(start + 1);
        if bytes.len() < HEX_MIN_BYTES {
            continue;
        }
        // A long run is read in windows. A byte index `a` stands at `at(a)` in the text.
        let total = bytes.len();
        let at = |a: usize| match a {
            0 => start,
            a if a >= total => p,
            a => marks[a / HEX_ALIGN - 1],
        };
        let mut s0 = 0usize;
        loop {
            let e0 = (s0 + HEX_WINDOW).min(total);
            let (from, to) = (at(s0), at(e0));
            if *budget < to - from {
                skipped.get_or_insert(from);
                break;
            }
            *budget -= to - from;
            let piece = if s0 == 0 && e0 == total {
                std::mem::take(&mut bytes)
            } else {
                bytes[s0..e0].to_vec()
            };
            if let Some(text) = as_text_window(piece, s0 == 0, e0 == total) {
                out.push(Decoded {
                    s: from,
                    e: to,
                    text,
                });
            }
            if e0 == total {
                break;
            }
            s0 += HEX_WINDOW - HEX_ALIGN;
        }
    }
    Runs {
        found: out,
        skipped,
    }
}

/// One piece of an unescaped text: where it stands in the decoded text and in the source.
struct Seg {
    dec: u32,
    src: u32,
    slen: u32,
    /// Copied as it is (offsets move one to one).
    same: bool,
}

/// Text with its escapes decoded, and the way back to the source.
pub(super) struct Unescaped {
    pub text: String,
    /// Source offset of the first escape.
    pub first: usize,
    segs: Vec<Seg>,
}

/// What [`unescape`] found.
pub(super) enum Unescape {
    /// No escape in the text.
    None,
    /// Escapes, but the byte budget was short. The offset is the first escape.
    Skipped(usize),
    Found(Unescaped),
}

impl Unescaped {
    /// Whether the decoded span `a..b` holds a character that an escape made. A span with none is
    /// a copy of text that stood in the source as it is.
    pub(super) fn touches_decoded(&self, a: usize, b: usize) -> bool {
        let first = self.segs.partition_point(|g| g.dec as usize <= a);
        let last = self.segs.partition_point(|g| (g.dec as usize) < b);
        self.segs[first.saturating_sub(1)..last]
            .iter()
            .any(|g| !g.same)
    }

    /// The source span of the decoded span `a..b`. `None` when it does not line up.
    pub(super) fn source_span(&self, a: usize, b: usize) -> Option<(usize, usize)> {
        if b <= a {
            return None;
        }
        let find = |d: usize| {
            let k = self.segs.partition_point(|g| g.dec as usize <= d);
            self.segs.get(k.checked_sub(1)?)
        };
        let first = find(a)?;
        let last = find(b - 1)?;
        let s = if first.same {
            first.src as usize + (a - first.dec as usize)
        } else {
            first.src as usize
        };
        let e = if last.same {
            last.src as usize + (b - last.dec as usize)
        } else {
            (last.src + last.slen) as usize
        };
        (e > s).then_some((s, e))
    }
}

/// Reads one escape at `i`: the character and the bytes it took.
fn escape_at(b: &[u8], i: usize) -> Option<(char, usize)> {
    let hex = |from: usize, n: usize| -> Option<u32> {
        let mut v = 0u32;
        for k in 0..n {
            v = v << 4 | u32::from(hex_val(*b.get(from + k)?)?);
        }
        Some(v)
    };
    let ok =
        |cp: u32| char::from_u32(cp).filter(|c| !c.is_control() && !c.is_whitespace() || *c == ' ');
    match b[i] {
        b'%' => {
            let v = hex(i + 1, 2)?;
            let c = ok(v).filter(char::is_ascii)?;
            Some((c, 3))
        }
        b'\\' => match b.get(i + 1)? {
            b'u' => Some((ok(hex(i + 2, 4)?)?, 6)),
            b'x' => {
                let c = ok(hex(i + 2, 2)?).filter(char::is_ascii)?;
                Some((c, 4))
            }
            _ => None,
        },
        b'&' if b.get(i + 1) == Some(&b'#') => {
            let (radix16, from) = match b.get(i + 2)? {
                b'x' | b'X' => (true, i + 3),
                _ => (false, i + 2),
            };
            let mut v = 0u32;
            let mut p = from;
            while p < b.len() && p - from < 8 && b[p] != b';' {
                let d = if radix16 {
                    u32::from(hex_val(b[p])?)
                } else {
                    u32::from(b[p].checked_sub(b'0').filter(|d| *d < 10)?)
                };
                v = v
                    .checked_mul(if radix16 { 16 } else { 10 })?
                    .checked_add(d)?;
                p += 1;
            }
            if p == from || b.get(p) != Some(&b';') {
                return None;
            }
            Some((ok(v)?, p + 1 - i))
        }
        _ => None,
    }
}

/// Decodes `%XX` (ASCII), `&#N;`, `&#xH;`, `\uXXXX` and `\xHH` (ASCII). `None` when the text has
/// none of them. The decoded text is charged to `budget`.
pub(super) fn unescape(text: &str, budget: &mut usize) -> Unescape {
    let b = text.as_bytes();
    if !b.iter().any(|&c| matches!(c, b'%' | b'\\' | b'&')) {
        return Unescape::None;
    }
    let mut out = String::new();
    let mut segs: Vec<Seg> = Vec::new();
    let mut i = 0usize;
    let mut copied_from = 0usize;
    let mut first: Option<usize> = None;
    let flush = |out: &mut String, segs: &mut Vec<Seg>, from: usize, to: usize| {
        if to > from {
            segs.push(Seg {
                dec: super::tokens::to_u32(out.len()),
                src: super::tokens::to_u32(from),
                slen: super::tokens::to_u32(to - from),
                same: true,
            });
            out.push_str(&text[from..to]);
        }
    };
    while i < b.len() {
        if matches!(b[i], b'%' | b'\\' | b'&')
            && let Some((c, n)) = escape_at(b, i)
        {
            flush(&mut out, &mut segs, copied_from, i);
            segs.push(Seg {
                dec: super::tokens::to_u32(out.len()),
                src: super::tokens::to_u32(i),
                slen: super::tokens::to_u32(n),
                same: false,
            });
            out.push(c);
            first.get_or_insert(i);
            i += n;
            copied_from = i;
            continue;
        }
        i += 1;
    }
    let Some(first) = first else {
        return Unescape::None;
    };
    if *budget < b.len() {
        return Unescape::Skipped(first);
    }
    *budget -= b.len();
    flush(&mut out, &mut segs, copied_from, b.len());
    Unescape::Found(Unescaped {
        text: out,
        first,
        segs,
    })
}
