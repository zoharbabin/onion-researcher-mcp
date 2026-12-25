//! Checks that the targets apply to the output of the code under test. Each one is a promise from
//! the module docs (`core::sanitize`, plan 9.4), written again here in a different way: from the
//! character classes of the documented table and of Unicode, not from the sanitizer's own code.

/// Why `s` is not safe to hand to a model, or `None` when it is. This is the contract of
/// `core::sanitize` as an outside reader sees it: no control character other than `\n` and `\t`,
/// no bidi or invisible format character, no tag character, no private use or noncharacter, no
/// markdown link opener.
pub fn sanitized_problem(s: &str) -> Option<&'static str> {
    if let Some(why) = invisible_problem(s) {
        return Some(why);
    }
    if s.contains("](") {
        return Some("markdown link opener");
    }
    if s.contains("![") {
        return Some("markdown image opener");
    }
    None
}

/// The character classes of [`sanitized_problem`] only. The list is the table of the sanitizer
/// module docs (controls, bidi, zero-width and invisible format characters, tags, variation
/// selectors, private use, noncharacters) written out from Unicode: the
/// `Default_Ignorable_Code_Point` property for the assigned and tag blocks, category Cf, and the
/// private use and noncharacter ranges. A character the sanitizer should strip but keeps shows up
/// here. U+FE0F is the one exception: the docs keep it after a non-ASCII character.
pub fn invisible_problem(s: &str) -> Option<&'static str> {
    let mut prev: Option<char> = None;
    for c in s.chars() {
        let u = u32::from(c);
        let found = match u {
            0x0A | 0x09 => None,
            0x00..=0x1F | 0x7F..=0x9F => Some("control character"),
            0x2028 | 0x2029 => Some("line separator"),
            // Default_Ignorable_Code_Point: soft hyphen, combining grapheme joiner, Arabic letter
            // mark, Hangul fillers, Khmer vowels, Mongolian selectors and vowel separator,
            // zero-width and bidi marks, word joiner and invisible operators, Hangul filler,
            // variation selectors, BOM, halfwidth Hangul filler.
            0x00AD | 0x034F | 0x061C | 0x115F | 0x1160 | 0x17B4 | 0x17B5 | 0x180B..=0x180F
            | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0E
            | 0xFEFF | 0xFFA0 => Some("default ignorable character"),
            // The emoji selector is kept only after a non-ASCII character.
            0xFE0F if prev.is_none_or(|p| p.is_ascii()) => Some("emoji selector after ASCII"),
            // Tag characters and the variation selector supplement.
            0xE0000..=0xE007F | 0xE0100..=0xE01EF => Some("tag or variation selector"),
            // Other Cf: Arabic and Syriac format marks, interlinear annotation, object
            // replacement, Brahmi, Kaithi, Egyptian hieroglyph and Bassa Vah format controls,
            // musical symbol format controls.
            0x0600..=0x0605 | 0x06DD | 0x070F | 0x0890 | 0x0891 | 0x08E2 | 0xFFF9..=0xFFFC
            | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A => {
                Some("format character")
            }
            0xE000..=0xF8FF | 0xF0000..=0x10FFFF => Some("private use"),
            0xFDD0..=0xFDEF => Some("noncharacter"),
            _ if u & 0xFFFE == 0xFFFE => Some("noncharacter"),
            _ => None,
        };
        if found.is_some() {
            return found;
        }
        prev = Some(c);
    }
    None
}

/// The text has no byte that a terminal would read as an escape.
pub fn has_no_escape(s: &str) -> bool {
    !s.contains('\u{1b}')
}

/// The text inside the frame of `present`: between the two marker lines. The header must carry
/// the `source=` code of the field.
pub fn unframe<'a>(
    framed: &'a str,
    nonce: &str,
    source: onion_researcher_core::frame::Source,
) -> Option<&'a str> {
    let open = format!(
        "<<<UNTRUSTED_CONTENT nonce={nonce} source={}>>>\n",
        source.code()
    );
    let close = format!("\n<<<END_UNTRUSTED_CONTENT nonce={nonce}>>>");
    framed.strip_prefix(&open)?.strip_suffix(&close)
}
