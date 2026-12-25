//! Text folding for the normalized matcher.
//!
//! One pass over a page gives the folded text, and for every folded byte the offset of the
//! original character and the set of folds that were applied. The folds are a small local table.
//! They are not full Unicode NFKC and not the full Unicode confusables list.
//!
//! | Flag | What it covers |
//! |---|---|
//! | [`DIACRITIC`] | Latin letters with marks to the base letter (`é` to `e`, `ß` to `ss`, `ø` to `o`), and combining marks `U+0300` to `U+036F` and a few other mark blocks, which are dropped |
//! | [`COMPAT`] | Fullwidth ASCII, mathematical and circled letters and digits, Latin ligatures (`ﬁ`), small roman numerals, dash and apostrophe variants, ideographic full stop |
//! | [`HOMOGLYPH`] | A short table of Cyrillic and Greek letters that look like a Latin letter (`а` to `a`, `о` to `o`, `ѕ` to `s`) |
//! | [`SPACE`] | A white space character that is not a plain space, or a run of more than one |
//!
//! Case is always folded and is not a flag. Digit and letter look-alikes (`0` for `o`, `rn` for
//! `m`) are not folded.

pub(super) const DIACRITIC: u8 = 1;
pub(super) const COMPAT: u8 = 2;
pub(super) const HOMOGLYPH: u8 = 4;
pub(super) const SPACE: u8 = 8;

/// Folded text with a map back to the original.
pub(super) struct Folded {
    pub text: String,
    /// For each folded byte, the byte offset of the original character it came from.
    pub orig: Vec<u32>,
    /// For each folded byte, the folds applied to produce it.
    pub flags: Vec<u8>,
}

impl Folded {
    fn push(&mut self, s: &str, orig: usize, flag: u8) {
        self.text.push_str(s);
        // Pages are capped far below 4 GiB by the caller.
        let o = u32::try_from(orig).unwrap_or(u32::MAX);
        for _ in 0..s.len() {
            self.orig.push(o);
            self.flags.push(flag);
        }
    }

    fn mark_last(&mut self, flag: u8) {
        if let Some(f) = self.flags.last_mut() {
            *f |= flag;
        }
    }

    /// The folds applied anywhere in the folded byte range.
    pub(super) fn flags_in(&self, start: usize, end: usize) -> u8 {
        self.flags[start..end].iter().fold(0, |a, &f| a | f)
    }
}

/// True for a combining mark that the fold drops.
pub(super) fn is_combining(c: char) -> bool {
    matches!(
        c as u32,
        0x300..=0x36F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F
    )
}

pub(super) fn fold(s: &str) -> Folded {
    let mut out = Folded {
        text: String::with_capacity(s.len()),
        orig: Vec::with_capacity(s.len()),
        flags: Vec::with_capacity(s.len()),
    };
    let mut prev_space = false;
    let mut buf = [0u8; 4];
    for (i, c) in s.char_indices() {
        if let Some(h) = homoglyph(c) {
            out.push(h.encode_utf8(&mut buf), i, HOMOGLYPH);
            prev_space = false;
            continue;
        }
        if is_combining(c) {
            out.mark_last(DIACRITIC);
            continue;
        }
        if c.is_whitespace() {
            if prev_space {
                out.mark_last(SPACE);
            } else {
                out.push(" ", i, if c == ' ' { 0 } else { SPACE });
            }
            prev_space = true;
            continue;
        }
        prev_space = false;
        let (c, mut flag) = match compat(c) {
            Some(x) => (x, COMPAT),
            None => (c, 0),
        };
        for lc in c.to_lowercase() {
            if is_combining(lc) {
                // `İ` lowers to `i` and a combining dot.
                out.mark_last(DIACRITIC);
                continue;
            }
            if let Some((s, f)) = latin(lc) {
                out.push(s, i, flag | f);
            } else {
                out.push(lc.encode_utf8(&mut buf), i, flag);
            }
            flag = 0;
        }
    }
    out
}

/// A letter with a mark or a ligature, from the lower case table.
fn latin(c: char) -> Option<(&'static str, u8)> {
    if (c as u32) < 0xC0 {
        return None;
    }
    let i = LATIN.binary_search_by(|(k, _)| k.cmp(&c)).ok()?;
    let flag = if ('\u{FB00}'..='\u{FB06}').contains(&c) {
        COMPAT
    } else {
        DIACRITIC
    };
    Some((LATIN[i].1, flag))
}

/// Characters that NFKC maps to something simple, plus dash and apostrophe variants.
fn compat(c: char) -> Option<char> {
    let u = c as u32;
    let to = |base: char, off: u32| char::from_u32(base as u32 + off);
    match u {
        0xFF01..=0xFF5E => char::from_u32(u - 0xFEE0),
        0x1D400..=0x1D6A3 => {
            let i = (u - 0x1D400) % 52;
            if i < 26 { to('A', i) } else { to('a', i - 26) }
        }
        0x1D7CE..=0x1D7FF => to('0', (u - 0x1D7CE) % 10),
        0x24B6..=0x24CF => to('A', u - 0x24B6),
        0x24D0..=0x24E9 => to('a', u - 0x24D0),
        0x2160 => Some('I'),
        0x2164 => Some('V'),
        0x2169 => Some('X'),
        0x216C => Some('L'),
        0x216D => Some('C'),
        0x216E => Some('D'),
        0x216F => Some('M'),
        0x2170 => Some('i'),
        0x2174 => Some('v'),
        0x2179 => Some('x'),
        0x217C => Some('l'),
        0x217D => Some('c'),
        0x217E => Some('d'),
        0x217F => Some('m'),
        0x2010..=0x2015 | 0x2212 | 0xFE58 | 0xFE63 => Some('-'),
        0x2018 | 0x2019 | 0x201B | 0x02BC | 0x2032 => Some('\''),
        0x3002 | 0x2024 | 0xFE52 => Some('.'),
        _ => None,
    }
}

/// Cyrillic and Greek letters that look like a Latin letter, both cases, mapped to lower case Latin.
pub(super) fn homoglyph(c: char) -> Option<char> {
    Some(match c {
        // Cyrillic, upper case
        '\u{410}' => 'a',
        '\u{412}' => 'b',
        '\u{415}' => 'e',
        '\u{41A}' => 'k',
        '\u{41C}' => 'm',
        '\u{41D}' => 'h',
        '\u{41E}' => 'o',
        '\u{420}' => 'p',
        '\u{421}' => 'c',
        '\u{422}' => 't',
        '\u{423}' => 'y',
        '\u{425}' => 'x',
        '\u{406}' => 'i',
        '\u{408}' => 'j',
        '\u{405}' => 's',
        '\u{4C0}' => 'l',
        // Cyrillic, lower case
        '\u{430}' => 'a',
        '\u{435}' => 'e',
        '\u{43A}' => 'k',
        '\u{43E}' => 'o',
        '\u{440}' => 'p',
        '\u{441}' => 'c',
        '\u{443}' => 'y',
        '\u{445}' => 'x',
        '\u{456}' => 'i',
        '\u{458}' => 'j',
        '\u{455}' => 's',
        '\u{4CF}' => 'l',
        '\u{501}' => 'd',
        '\u{51B}' => 'q',
        '\u{51D}' => 'w',
        '\u{4BB}' => 'h',
        // Greek, upper case
        '\u{391}' => 'a',
        '\u{392}' => 'b',
        '\u{395}' => 'e',
        '\u{396}' => 'z',
        '\u{397}' => 'h',
        '\u{399}' => 'i',
        '\u{39A}' => 'k',
        '\u{39C}' => 'm',
        '\u{39D}' => 'n',
        '\u{39F}' => 'o',
        '\u{3A1}' => 'p',
        '\u{3A4}' => 't',
        '\u{3A5}' => 'y',
        '\u{3A7}' => 'x',
        // Greek, lower case
        '\u{3B1}' => 'a',
        '\u{3B9}' => 'i',
        '\u{3BA}' => 'k',
        '\u{3BD}' => 'v',
        '\u{3BF}' => 'o',
        '\u{3C1}' => 'p',
        '\u{3C5}' => 'u',
        '\u{3C7}' => 'x',
        '\u{3F2}' => 'c',
        '\u{3F3}' => 'j',
        '\u{3F9}' => 'c',
        // Latin look-alikes outside ASCII
        '\u{251}' => 'a',
        '\u{261}' => 'g',
        '\u{2113}' => 'l',
        _ => return None,
    })
}

/// Lower case Latin letters with marks, ligatures and a few special letters, sorted by code
/// point. Built from the Unicode decomposition of Latin Supplement, Extended A and B, Extended
/// Additional and the Latin ligature block. Not a full Unicode table.
#[rustfmt::skip]
const LATIN: &[(char, &str)] = &[
    ('\u{DF}', "ss"), ('\u{E0}', "a"), ('\u{E1}', "a"), ('\u{E2}', "a"), ('\u{E3}', "a"),
    ('\u{E4}', "a"), ('\u{E5}', "a"), ('\u{E6}', "ae"), ('\u{E7}', "c"), ('\u{E8}', "e"),
    ('\u{E9}', "e"), ('\u{EA}', "e"), ('\u{EB}', "e"), ('\u{EC}', "i"), ('\u{ED}', "i"),
    ('\u{EE}', "i"), ('\u{EF}', "i"), ('\u{F0}', "d"), ('\u{F1}', "n"), ('\u{F2}', "o"),
    ('\u{F3}', "o"), ('\u{F4}', "o"), ('\u{F5}', "o"), ('\u{F6}', "o"), ('\u{F8}', "o"),
    ('\u{F9}', "u"), ('\u{FA}', "u"), ('\u{FB}', "u"), ('\u{FC}', "u"), ('\u{FD}', "y"),
    ('\u{FE}', "th"), ('\u{FF}', "y"), ('\u{101}', "a"), ('\u{103}', "a"), ('\u{105}', "a"),
    ('\u{107}', "c"), ('\u{109}', "c"), ('\u{10B}', "c"), ('\u{10D}', "c"), ('\u{10F}', "d"),
    ('\u{111}', "d"), ('\u{113}', "e"), ('\u{115}', "e"), ('\u{117}', "e"), ('\u{119}', "e"),
    ('\u{11B}', "e"), ('\u{11D}', "g"), ('\u{11F}', "g"), ('\u{121}', "g"), ('\u{123}', "g"),
    ('\u{125}', "h"), ('\u{127}', "h"), ('\u{129}', "i"), ('\u{12B}', "i"), ('\u{12D}', "i"),
    ('\u{12F}', "i"), ('\u{131}', "i"), ('\u{133}', "ij"), ('\u{135}', "j"), ('\u{137}', "k"),
    ('\u{138}', "k"), ('\u{13A}', "l"), ('\u{13C}', "l"), ('\u{13E}', "l"), ('\u{142}', "l"),
    ('\u{144}', "n"), ('\u{146}', "n"), ('\u{148}', "n"), ('\u{14B}', "n"), ('\u{14D}', "o"),
    ('\u{14F}', "o"), ('\u{151}', "o"), ('\u{153}', "oe"), ('\u{155}', "r"), ('\u{157}', "r"),
    ('\u{159}', "r"), ('\u{15B}', "s"), ('\u{15D}', "s"), ('\u{15F}', "s"), ('\u{161}', "s"),
    ('\u{163}', "t"), ('\u{165}', "t"), ('\u{167}', "t"), ('\u{169}', "u"), ('\u{16B}', "u"),
    ('\u{16D}', "u"), ('\u{16F}', "u"), ('\u{171}', "u"), ('\u{173}', "u"), ('\u{175}', "w"),
    ('\u{177}', "y"), ('\u{17A}', "z"), ('\u{17C}', "z"), ('\u{17E}', "z"), ('\u{17F}', "s"),
    ('\u{1A1}', "o"), ('\u{1B0}', "u"), ('\u{1C6}', "dz"), ('\u{1C9}', "lj"), ('\u{1CC}', "nj"),
    ('\u{1CE}', "a"), ('\u{1D0}', "i"), ('\u{1D2}', "o"), ('\u{1D4}', "u"), ('\u{1D6}', "u"),
    ('\u{1D8}', "u"), ('\u{1DA}', "u"), ('\u{1DC}', "u"), ('\u{1DF}', "a"), ('\u{1E1}', "a"),
    ('\u{1E7}', "g"), ('\u{1E9}', "k"), ('\u{1EB}', "o"), ('\u{1ED}', "o"), ('\u{1F0}', "j"),
    ('\u{1F3}', "dz"), ('\u{1F5}', "g"), ('\u{1F9}', "n"), ('\u{1FB}', "a"), ('\u{201}', "a"),
    ('\u{203}', "a"), ('\u{205}', "e"), ('\u{207}', "e"), ('\u{209}', "i"), ('\u{20B}', "i"),
    ('\u{20D}', "o"), ('\u{20F}', "o"), ('\u{211}', "r"), ('\u{213}', "r"), ('\u{215}', "u"),
    ('\u{217}', "u"), ('\u{219}', "s"), ('\u{21B}', "t"), ('\u{21F}', "h"), ('\u{227}', "a"),
    ('\u{229}', "e"), ('\u{22B}', "o"), ('\u{22D}', "o"), ('\u{22F}', "o"), ('\u{231}', "o"),
    ('\u{233}', "y"), ('\u{1E01}', "a"), ('\u{1E03}', "b"), ('\u{1E05}', "b"),
    ('\u{1E07}', "b"), ('\u{1E09}', "c"), ('\u{1E0B}', "d"), ('\u{1E0D}', "d"),
    ('\u{1E0F}', "d"), ('\u{1E11}', "d"), ('\u{1E13}', "d"), ('\u{1E15}', "e"),
    ('\u{1E17}', "e"), ('\u{1E19}', "e"), ('\u{1E1B}', "e"), ('\u{1E1D}', "e"),
    ('\u{1E1F}', "f"), ('\u{1E21}', "g"), ('\u{1E23}', "h"), ('\u{1E25}', "h"),
    ('\u{1E27}', "h"), ('\u{1E29}', "h"), ('\u{1E2B}', "h"), ('\u{1E2D}', "i"),
    ('\u{1E2F}', "i"), ('\u{1E31}', "k"), ('\u{1E33}', "k"), ('\u{1E35}', "k"),
    ('\u{1E37}', "l"), ('\u{1E39}', "l"), ('\u{1E3B}', "l"), ('\u{1E3D}', "l"),
    ('\u{1E3F}', "m"), ('\u{1E41}', "m"), ('\u{1E43}', "m"), ('\u{1E45}', "n"),
    ('\u{1E47}', "n"), ('\u{1E49}', "n"), ('\u{1E4B}', "n"), ('\u{1E4D}', "o"),
    ('\u{1E4F}', "o"), ('\u{1E51}', "o"), ('\u{1E53}', "o"), ('\u{1E55}', "p"),
    ('\u{1E57}', "p"), ('\u{1E59}', "r"), ('\u{1E5B}', "r"), ('\u{1E5D}', "r"),
    ('\u{1E5F}', "r"), ('\u{1E61}', "s"), ('\u{1E63}', "s"), ('\u{1E65}', "s"),
    ('\u{1E67}', "s"), ('\u{1E69}', "s"), ('\u{1E6B}', "t"), ('\u{1E6D}', "t"),
    ('\u{1E6F}', "t"), ('\u{1E71}', "t"), ('\u{1E73}', "u"), ('\u{1E75}', "u"),
    ('\u{1E77}', "u"), ('\u{1E79}', "u"), ('\u{1E7B}', "u"), ('\u{1E7D}', "v"),
    ('\u{1E7F}', "v"), ('\u{1E81}', "w"), ('\u{1E83}', "w"), ('\u{1E85}', "w"),
    ('\u{1E87}', "w"), ('\u{1E89}', "w"), ('\u{1E8B}', "x"), ('\u{1E8D}', "x"),
    ('\u{1E8F}', "y"), ('\u{1E91}', "z"), ('\u{1E93}', "z"), ('\u{1E95}', "z"),
    ('\u{1E96}', "h"), ('\u{1E97}', "t"), ('\u{1E98}', "w"), ('\u{1E99}', "y"),
    ('\u{1E9B}', "s"), ('\u{1EA1}', "a"), ('\u{1EA3}', "a"), ('\u{1EA5}', "a"),
    ('\u{1EA7}', "a"), ('\u{1EA9}', "a"), ('\u{1EAB}', "a"), ('\u{1EAD}', "a"),
    ('\u{1EAF}', "a"), ('\u{1EB1}', "a"), ('\u{1EB3}', "a"), ('\u{1EB5}', "a"),
    ('\u{1EB7}', "a"), ('\u{1EB9}', "e"), ('\u{1EBB}', "e"), ('\u{1EBD}', "e"),
    ('\u{1EBF}', "e"), ('\u{1EC1}', "e"), ('\u{1EC3}', "e"), ('\u{1EC5}', "e"),
    ('\u{1EC7}', "e"), ('\u{1EC9}', "i"), ('\u{1ECB}', "i"), ('\u{1ECD}', "o"),
    ('\u{1ECF}', "o"), ('\u{1ED1}', "o"), ('\u{1ED3}', "o"), ('\u{1ED5}', "o"),
    ('\u{1ED7}', "o"), ('\u{1ED9}', "o"), ('\u{1EDB}', "o"), ('\u{1EDD}', "o"),
    ('\u{1EDF}', "o"), ('\u{1EE1}', "o"), ('\u{1EE3}', "o"), ('\u{1EE5}', "u"),
    ('\u{1EE7}', "u"), ('\u{1EE9}', "u"), ('\u{1EEB}', "u"), ('\u{1EED}', "u"),
    ('\u{1EEF}', "u"), ('\u{1EF1}', "u"), ('\u{1EF3}', "y"), ('\u{1EF5}', "y"),
    ('\u{1EF7}', "y"), ('\u{1EF9}', "y"), ('\u{FB00}', "ff"), ('\u{FB01}', "fi"),
    ('\u{FB02}', "fl"), ('\u{FB03}', "ffi"), ('\u{FB04}', "ffl"), ('\u{FB05}', "st"),
    ('\u{FB06}', "st"),
];

#[cfg(test)]
mod tests {
    use super::*;

    fn f(s: &str) -> String {
        fold(s).text
    }

    #[test]
    fn table_is_sorted_and_ascii() {
        for w in LATIN.windows(2) {
            assert!(w[0].0 < w[1].0, "{:?}", w);
        }
        for (_, s) in LATIN {
            assert!(s.is_ascii() && !s.is_empty());
        }
    }

    #[test]
    fn fold_table() {
        let cases: &[(&str, &str, u8)] = &[
            ("Acme", "acme", 0),
            ("CAFÉ", "cafe", DIACRITIC),
            ("cafe\u{301}", "cafe", DIACRITIC),
            ("Straße", "strasse", DIACRITIC),
            ("Søren Ångström", "soren angstrom", DIACRITIC),
            ("Đorđe", "dorde", DIACRITIC),
            ("Nguyễn", "nguyen", DIACRITIC),
            ("\u{FB01}nance", "finance", COMPAT),
            ("ＡＣＭＥ", "acme", COMPAT),
            ("ｅｘａｍｐｌｅ．ｃｏｍ", "example.com", COMPAT),
            ("\u{1D400}\u{1D41A}", "aa", COMPAT),
            ("\u{24B6}cme", "acme", COMPAT),
            ("\u{217C}ock", "lock", COMPAT),
            ("CVE\u{2011}2024\u{2212}1", "cve-2024-1", COMPAT),
            ("O\u{2019}Brien", "o'brien", COMPAT),
            ("аррlе", "apple", HOMOGLYPH),
            ("Ѕhop", "shop", HOMOGLYPH),
            ("Αpple", "apple", HOMOGLYPH),
            ("a  b", "a b", SPACE),
            ("a\u{A0}b", "a b", SPACE),
            ("a\nb", "a b", SPACE),
            ("a b", "a b", 0),
            ("北京", "北京", 0),
            ("İstanbul", "istanbul", DIACRITIC),
        ];
        for &(input, want, flags) in cases {
            let got = fold(input);
            assert_eq!(got.text, want, "{input:?}");
            assert_eq!(got.flags_in(0, got.text.len()), flags, "{input:?}");
        }
    }

    #[test]
    fn digits_and_letters_are_not_folded_into_each_other() {
        assert_eq!(f("0range rn 1"), "0range rn 1");
    }

    #[test]
    fn map_points_back_to_the_original_character() {
        let page = "x Café y";
        let g = fold(page);
        assert_eq!(g.text, "x cafe y");
        let at = g.text.find("cafe").unwrap();
        // `é` starts at byte 5 of the page and is the fourth letter.
        assert_eq!(g.orig[at], 2);
        assert_eq!(g.orig[at + 3] as usize, 5);
        assert_eq!(g.orig.len(), g.text.len());
        assert_eq!(g.flags.len(), g.text.len());
    }

    #[test]
    fn folded_text_is_valid_and_map_is_monotonic_on_random_input() {
        // A fixed set of mixed scripts. The output must never panic and the map never goes back.
        let page = "Ｓtraße ΑΒС ａ\u{301}b \u{FB03} 𝐀𝐁 ⓐⓑ \u{2160}\u{2161} \u{200}x";
        let g = fold(page);
        assert!(g.orig.windows(2).all(|w| w[0] <= w[1]));
        assert!(page.is_char_boundary(*g.orig.last().unwrap() as usize));
    }

    #[test]
    fn known_false_nothing_else_is_folded() {
        // Different letters stay different.
        assert_ne!(f("acme"), f("acne"));
        assert_ne!(f("rn"), f("m"));
        assert_ne!(f("o"), f("0"));
        assert_ne!(f("l"), f("1"));
        // Arabic and Hebrew marks are kept.
        assert_eq!(f("مَ"), "مَ");
    }
}
