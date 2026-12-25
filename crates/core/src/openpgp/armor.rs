//! ASCII armor (RFC 9580 section 6): header lines, armor headers, base64 and the tail line.
//!
//! The CRC-24 footer is not checked: section 6.1 says an implementation MUST NOT reject an object
//! for it. It protects nothing here. The signature does.

use super::{Error, MAX_BLOCKS};

/// The most armor header lines (`Version: ...`, `Comment: ...`) one block may have.
const MAX_HEADER_LINES: usize = 16;
/// The longest line of an armor block, in bytes. Lines of base64 are 76 characters or less.
pub(super) const MAX_LINE_BYTES: usize = 1024;

/// `-----BEGIN PGP <label>-----` as one whole line, ignoring white space at the end.
pub(super) fn is_begin(line: &str, label: &str) -> bool {
    line.trim_end()
        .strip_prefix("-----BEGIN PGP ")
        .and_then(|r| r.strip_suffix("-----"))
        == Some(label)
}

pub(super) fn is_end(line: &str, label: &str) -> bool {
    line.trim_end()
        .strip_prefix("-----END PGP ")
        .and_then(|r| r.strip_suffix("-----"))
        == Some(label)
}

/// A line that starts an armor block of any type.
pub(super) fn is_any_begin(line: &str) -> bool {
    let l = line.trim_end();
    l.starts_with("-----BEGIN PGP ") && l.ends_with("-----")
}

/// The lines of `text`, split on LF. A CR before the LF is removed.
pub(super) fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split('\n').map(|l| l.strip_suffix('\r').unwrap_or(l))
}

/// What a scan for the blocks of one type found.
#[derive(Debug)]
pub(super) struct Blocks {
    /// One entry per block of the wanted type, in order. A damaged block is an `Err`.
    pub found: Vec<Result<Vec<u8>, Error>>,
    /// Blocks of other types (private keys, messages), skipped.
    pub other: usize,
    /// More blocks of the wanted type than [`MAX_BLOCKS`].
    pub truncated: bool,
}

/// Every armored block `PGP <label>` of `text`. Lines outside blocks are skipped: a key file may
/// carry a note, and nothing outside a block is ever used.
pub(super) fn blocks(text: &str, label: &str) -> Blocks {
    let mut out = Blocks {
        found: Vec::new(),
        other: 0,
        truncated: false,
    };
    let mut current: Option<Vec<&str>> = None;
    for line in lines(text) {
        match &mut current {
            None => {
                if is_begin(line, label) {
                    current = Some(Vec::new());
                } else if is_any_begin(line) {
                    out.other += 1;
                }
            }
            Some(body) => {
                if is_end(line, label) {
                    let decoded = decode_body(body);
                    if out.found.len() >= MAX_BLOCKS {
                        out.truncated = true;
                    } else {
                        out.found.push(decoded);
                    }
                    current = None;
                } else if is_any_begin(line) {
                    // A new block starts before the old one ended: the old one is damaged.
                    if out.found.len() < MAX_BLOCKS {
                        out.found.push(Err(Error::ArmorBad));
                    } else {
                        out.truncated = true;
                    }
                    current = if is_begin(line, label) {
                        Some(Vec::new())
                    } else {
                        out.other += 1;
                        None
                    };
                } else {
                    body.push(line);
                }
            }
        }
    }
    if current.is_some() {
        // The block never ended: a cut file.
        if out.found.len() < MAX_BLOCKS {
            out.found.push(Err(Error::ArmorBad));
        } else {
            out.truncated = true;
        }
    }
    out
}

/// The bytes of one block body: the lines between the header line and the tail line.
/// Armor headers, then an empty line, then base64, then an optional `=XXXX` footer.
pub(super) fn decode_body(body: &[&str]) -> Result<Vec<u8>, Error> {
    let blank = body
        .iter()
        .position(|l| l.trim().is_empty())
        .ok_or(Error::ArmorBad)?;
    let (headers, data) = body.split_at(blank);
    if headers.len() > MAX_HEADER_LINES
        || headers
            .iter()
            .any(|h| !h.contains(':') || h.len() > MAX_LINE_BYTES)
    {
        return Err(Error::ArmorBad);
    }
    let mut b64 = String::new();
    let mut footer: Option<&str> = None;
    let mut footer_seen = false;
    for line in data {
        let l = line.trim();
        if l.len() > MAX_LINE_BYTES {
            return Err(Error::ArmorBad);
        }
        if footer_seen {
            // Nothing but empty lines after the CRC footer.
            if !l.is_empty() {
                return Err(Error::ArmorBad);
            }
        } else if l.starts_with('=') && l.len() == 5 {
            footer_seen = true;
            footer = Some(&l[1..]);
        } else {
            b64.push_str(l);
        }
    }
    let data = decode_base64(&b64).ok_or(Error::ArmorBad)?;
    // 6.1: the checksum line, when there is one, must match. gpg refuses a block that does not.
    if let Some(f) = footer {
        let want = decode_base64(f).ok_or(Error::ArmorBad)?;
        let got = crc24(&data).to_be_bytes();
        if want.as_slice() != &got[1..] {
            return Err(Error::ArmorBad);
        }
    }
    Ok(data)
}

/// The CRC-24 of RFC 9580 section 6.1.
fn crc24(data: &[u8]) -> u32 {
    let mut crc: u32 = 0x00B7_04CE;
    for byte in data {
        crc ^= u32::from(*byte) << 16;
        for _ in 0..8 {
            crc <<= 1;
            if crc & 0x0100_0000 != 0 {
                crc ^= 0x0186_4CFB;
            }
        }
    }
    crc & 0x00FF_FFFF
}

/// Standard base64 (RFC 4648 section 4). White space is ignored by the caller. Padding is
/// optional, but when present it must close the data, and a final group of one character is
/// refused.
fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let s = s.trim_end_matches('=');
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 4 * 3 + 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).ok()?);
            acc &= (1 << bits) - 1;
        }
    }
    // The unused bits of the last character are zero in canonical base64.
    (acc == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_known_answers_and_known_false() {
        // (input, expected)
        let table: [(&str, Option<&[u8]>); 14] = [
            ("", Some(b"")),
            ("Zg==", Some(b"f")),
            ("Zg", Some(b"f")),
            ("Zm8=", Some(b"fo")),
            ("Zm9v", Some(b"foo")),
            ("Zm9vYg==", Some(b"foob")),
            ("Zm9vYmFy", Some(b"foobar")),
            ("Z", None),
            ("Zm9v!", None),
            ("Zm9 v", None),
            ("Zh==", None),
            ("Zm9vY", None),
            // A last group of one character has no whole byte, even when its bits are zero.
            ("A", None),
            ("Zm9vA", None),
        ];
        for (input, want) in table {
            assert_eq!(decode_base64(input).as_deref(), want, "{input}");
        }
    }

    #[test]
    fn begin_and_end_lines_are_exact() {
        for (line, ok) in [
            ("-----BEGIN PGP PUBLIC KEY BLOCK-----", true),
            ("-----BEGIN PGP PUBLIC KEY BLOCK-----  ", true),
            (" -----BEGIN PGP PUBLIC KEY BLOCK-----", false),
            ("-----BEGIN PGP PUBLIC KEY BLOCK----- x", false),
            ("-----BEGIN PGP PRIVATE KEY BLOCK-----", false),
            ("----BEGIN PGP PUBLIC KEY BLOCK-----", false),
        ] {
            assert_eq!(is_begin(line, "PUBLIC KEY BLOCK"), ok, "{line}");
        }
    }

    #[test]
    fn a_block_needs_a_blank_line_and_closed_headers() {
        let good = ["Version: x", "", "Zm9v", "=T8JV"];
        assert_eq!(decode_body(&good).unwrap(), b"foo");
        for body in [
            vec!["Zm9v"],
            vec!["no colon here", "", "Zm9v"],
            vec!["", "Zm9v", "=T8JV", "more"],
            vec!["", "Zm9v!"],
            // A checksum that does not match, and one that is not base64.
            vec!["", "Zm9v", "=T8JW"],
            vec!["", "Zm9v", "=T8J!"],
        ] {
            assert_eq!(decode_body(&body), Err(Error::ArmorBad), "{body:?}");
        }
    }

    #[test]
    fn blocks_skip_notes_count_other_types_and_flag_cut_files() {
        let text = "a note\n-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nZm9v\n-----END PGP PRIVATE KEY BLOCK-----\n\
                    -----BEGIN PGP PUBLIC KEY BLOCK-----\n\nZm9v\n-----END PGP PUBLIC KEY BLOCK-----\n\
                    -----BEGIN PGP PUBLIC KEY BLOCK-----\n\nZm9v\n";
        let b = blocks(text, "PUBLIC KEY BLOCK");
        assert_eq!(b.other, 1);
        assert_eq!(b.found.len(), 2);
        assert_eq!(b.found[0].as_deref(), Ok(&b"foo"[..]));
        assert_eq!(b.found[1], Err(Error::ArmorBad));
        // A block that starts inside another one damages the first.
        let nested = "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nZm9v\n-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nZm9v\n-----END PGP PUBLIC KEY BLOCK-----\n";
        let n = blocks(nested, "PUBLIC KEY BLOCK");
        assert_eq!(n.found.len(), 2);
        assert_eq!(n.found[0], Err(Error::ArmorBad));
        assert!(n.found[1].is_ok());
    }
}
