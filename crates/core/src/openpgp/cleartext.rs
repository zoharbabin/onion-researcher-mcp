//! The Cleartext Signature Framework (RFC 9580 section 7), read strictly.
//!
//! ```text
//! -----BEGIN PGP SIGNED MESSAGE-----
//! Hash: SHA256            <- the only header allowed, and optional
//!                         <- empty line
//! dash-escaped text
//! -----BEGIN PGP SIGNATURE-----
//! ...armor...
//! -----END PGP SIGNATURE-----
//! ```
//!
//! The text that was signed is rebuilt here, and this module hands back only that text. The
//! hash covers the text with CRLF line endings, without the line ending before the signature
//! block, with trailing spaces and tabs removed from every line, and with dash escapes
//! reversed. A reader that shows the file as it came would show other text than the signature
//! covers (the `Hash:` lines, trailing white space, anything before or after the message), so
//! the rest is refused or dropped.

use super::armor::{self, MAX_LINE_BYTES};
use super::packet::{self, TAG_SIGNATURE};
use super::{Error, MAX_INPUT_BYTES};

const HEADER: &str = "-----BEGIN PGP SIGNED MESSAGE-----";
/// Lines of signed text read. A cleartext message of a mirror list or a canary is far smaller.
const MAX_TEXT_LINES: usize = 4096;

/// A message split into its parts. Not yet verified.
#[derive(Debug)]
pub(super) struct Message {
    /// The signed text with LF line endings.
    pub text: String,
    /// The same text with CRLF line endings: the bytes the hash covers.
    pub canonical: Vec<u8>,
    /// The body of the one signature packet.
    pub signature: Vec<u8>,
    /// The names in the `Hash:` header. Empty when there is no header.
    pub hashes: Vec<String>,
}

pub(super) fn split(input: &str) -> Result<Message, Error> {
    if input.len() > MAX_INPUT_BYTES {
        return Err(Error::TooLarge);
    }
    let mut lines = armor::lines(input);
    // Only white space may stand before the header: any other text could be shown as if signed.
    let header = lines
        .by_ref()
        .find(|l| !l.trim().is_empty())
        .ok_or(Error::ArmorMissing)?;
    if header.trim_end() != HEADER {
        return Err(if armor::is_begin(header, "SIGNED MESSAGE") {
            Error::ArmorMissing
        } else {
            Error::UnsignedPrefix
        });
    }
    // Armor headers: only a well formed `Hash:` line (6.2.2.3, 7.1), up to the empty line.
    let mut hashes: Vec<String> = Vec::new();
    loop {
        let line = lines.next().ok_or(Error::Truncated)?;
        if line.trim().is_empty() {
            break;
        }
        if !well_formed_hash_header(line) {
            return Err(Error::BadHeader);
        }
        if let Some(list) = line.trim_end().strip_prefix("Hash: ") {
            hashes.extend(list.split(',').map(str::to_owned));
        }
    }
    // The text, up to the signature block.
    let mut text_lines: Vec<String> = Vec::new();
    loop {
        let line = lines.next().ok_or(Error::Truncated)?;
        if line.len() > MAX_LINE_BYTES * 4 {
            return Err(Error::TooLarge);
        }
        if armor::is_begin(line, "SIGNATURE") {
            break;
        }
        // 7.2: a line that starts with `-` must be escaped as `- `. A bare one is either a
        // second armor line or damage, and both are refused.
        let body = match line.strip_prefix('-') {
            None => line,
            Some(rest) => rest.strip_prefix(' ').ok_or(Error::BadEscape)?,
        };
        if text_lines.len() >= MAX_TEXT_LINES {
            return Err(Error::TooLarge);
        }
        text_lines.push(canonical_line(body)?);
    }
    // The signature block.
    let mut block: Vec<&str> = Vec::new();
    loop {
        let line = lines.next().ok_or(Error::Truncated)?;
        if armor::is_end(line, "SIGNATURE") {
            break;
        }
        if armor::is_any_begin(line) || block.len() > 256 {
            return Err(Error::ArmorBad);
        }
        block.push(line);
    }
    if lines.any(|l| !l.trim().is_empty()) {
        return Err(Error::TrailingData);
    }
    let data = armor::decode_body(&block)?;
    let packets = packet::packets(&data)?;
    let mut sigs = packets.iter();
    let first = sigs.next().ok_or(Error::NoSignature)?;
    if first.tag != TAG_SIGNATURE {
        return Err(Error::UnexpectedPacket);
    }
    if sigs.next().is_some() {
        return Err(Error::MultipleSignatures);
    }
    Ok(Message {
        text: text_lines.join("\n"),
        canonical: text_lines.join("\r\n").into_bytes(),
        signature: first.body.to_vec(),
        hashes,
    })
}

/// One line of signed text without its line ending: trailing spaces and tabs removed (7.1). A
/// control character other than tab refuses the text. A bare CR cannot be told from a line end
/// by every reader, so it is refused too.
fn canonical_line(line: &str) -> Result<String, Error> {
    if line.chars().any(|c| c.is_control() && c != '\t') {
        return Err(Error::BadText);
    }
    Ok(line.trim_end_matches([' ', '\t']).to_owned())
}

/// `Hash: ` and a comma separated list of names of letters and digits (6.2.2.3).
fn well_formed_hash_header(line: &str) -> bool {
    let Some(list) = line.trim_end().strip_prefix("Hash: ") else {
        return false;
    };
    !list.is_empty()
        && list.split(',').all(|name| {
            !name.is_empty()
                && name.len() <= 16
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
