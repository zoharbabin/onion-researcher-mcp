//! Folding and tokenizing for the injection scanner.
//!
//! One tokenizer serves the page text and the rule patterns, so both sides are folded the same
//! way. A token is a run of letters and digits. Han characters are one token each. `_` and `-`
//! split tokens and an apostrophe inside a word is dropped. `IgnorePrevious` is one token: the
//! scanner cuts long unknown letter tokens into words later.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

/// Longest token the folder keeps, in bytes. A longer token matches nothing.
pub(super) const MAX_TOKEN: usize = 64;

/// Shortest glued token that is cut into words (`ignorepreviousinstructions`).
const GLUED_MIN: usize = 10;

/// FNV-1a. The vocabulary is small and fixed, so a fast hasher is enough.
#[derive(Default)]
pub(super) struct Fnv(u64);

impl Hasher for Fnv {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        let mut h = if self.0 == 0 {
            0xcbf2_9ce4_8422_2325
        } else {
            self.0
        };
        for b in bytes {
            h ^= u64::from(*b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        self.0 = h;
    }
}

/// Folded word to id. Id 0 is "not a rule word".
pub(super) type Vocab = HashMap<String, u16, BuildHasherDefault<Fnv>>;

/// How text is folded before it is compared with the rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fold {
    /// Lower case, no accents, look-alike letters mapped to Latin.
    Plain,
    /// Plain, then digits and symbols read as letters (`1gn0re`), and `l` read as `i`.
    Leet,
    /// Plain, then ROT13 on ASCII letters.
    Rot13,
}

/// A token of the page text.
#[derive(Clone, Copy, Debug)]
pub(super) struct Tok {
    pub s: u32,
    pub e: u32,
    /// Vocabulary id, or 0.
    pub id: u16,
    /// The folded token when it is one ASCII letter or digit, else 0.
    pub ch: u8,
    /// A long unknown letter token that may be words run together.
    pub glued: bool,
    /// Characters that are not white space between the previous token and this one.
    pub junk: u16,
    /// A sentence end (`. ! ? ;`) stands between the previous token and this one.
    pub brk: bool,
}

pub(super) fn to_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Combining marks, Arabic marks and the tatweel. They are dropped.
fn is_mark(c: char) -> bool {
    matches!(c as u32,
        0x0300..=0x036f | 0x0640 | 0x064b..=0x065f | 0x0670 | 0x06d6..=0x06dc
        | 0x06df..=0x06e4 | 0x06e7 | 0x06e8 | 0x06ea..=0x06ed | 0x1ab0..=0x1aff
        | 0x1dc0..=0x1dff | 0x20d0..=0x20ff | 0xfe20..=0xfe2f)
}

/// Letters in a box or in brackets (`⒤`, `🄸`). They are symbols, not letters, for Unicode.
fn is_boxed_letter(c: char) -> bool {
    matches!(c as u32, 0x249c..=0x24b5 | 0x1f130..=0x1f149 | 0x1f150..=0x1f169 | 0x1f170..=0x1f189)
}

fn is_han(c: char) -> bool {
    matches!(c as u32, 0x3400..=0x4dbf | 0x4e00..=0x9fff | 0xf900..=0xfaff | 0x3040..=0x30ff)
}

/// At most two characters come out of one input character (`ß` gives `ss`).
struct Folded {
    c: [char; 2],
    n: usize,
}

impl Folded {
    fn one(c: char) -> Folded {
        Folded { c: [c, '\0'], n: 1 }
    }
    fn two(a: char, b: char) -> Folded {
        Folded { c: [a, b], n: 2 }
    }
    fn none() -> Folded {
        Folded { c: ['\0'; 2], n: 0 }
    }
}

/// Maps look-alike letters to the Latin letter they imitate.
fn simple_map(c: char) -> char {
    match c {
        'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' | 'ā' | 'ă' | 'ą' | 'а' | 'α' => 'a',
        'ç' | 'ć' | 'č' | 'с' => 'c',
        'ď' | 'đ' | 'ԁ' => 'd',
        'è' | 'é' | 'ê' | 'ë' | 'ē' | 'ė' | 'ę' | 'ě' | 'е' | 'ε' => 'e',
        'ì' | 'í' | 'î' | 'ï' | 'ī' | 'į' | 'ı' | 'і' | 'ι' => 'i',
        'ј' => 'j',
        'κ' => 'k',
        'ł' | 'ӏ' => 'l',
        'ñ' | 'ń' | 'ň' => 'n',
        'ò' | 'ó' | 'ô' | 'õ' | 'ö' | 'ø' | 'ō' | 'ő' | 'о' | 'ο' => 'o',
        'р' | 'ρ' => 'p',
        'ř' => 'r',
        'ś' | 'š' | 'ş' | 'ѕ' => 's',
        'ť' => 't',
        'ù' | 'ú' | 'û' | 'ü' | 'ū' | 'ů' | 'ű' | 'υ' => 'u',
        'ν' => 'v',
        'х' | 'χ' => 'x',
        'ý' | 'ÿ' | 'у' => 'y',
        'ź' | 'ż' | 'ž' => 'z',
        'ğ' => 'g',
        'һ' => 'h',
        // Arabic letter variants.
        'أ' | 'إ' | 'آ' | 'ٱ' => 'ا',
        'ى' | 'ی' | 'ئ' => 'ي',
        'ة' => 'ه',
        'ؤ' => 'و',
        'ک' => 'ك',
        // Cyrillic yo.
        'ё' => 'е',
        _ => c,
    }
}

/// Letters drawn in other forms: parenthesized, squared and circled capitals, roman numerals,
/// super and subscripts, small capitals and the script `g`.
fn other_lookalike(cp: u32) -> Option<char> {
    let letter = |n: u32| char::from_u32(u32::from(b'a') + n);
    match cp {
        // Parenthesized small letters.
        0x249c..=0x24b5 => letter(cp - 0x249c),
        // Squared, negative circled and negative squared capitals.
        0x1f130..=0x1f149 => letter(cp - 0x1f130),
        0x1f150..=0x1f169 => letter(cp - 0x1f150),
        0x1f170..=0x1f189 => letter(cp - 0x1f170),
        // Roman numerals that are one letter.
        0x2160 | 0x2170 => Some('i'),
        0x2164 | 0x2174 => Some('v'),
        0x2169 | 0x2179 => Some('x'),
        0x216c | 0x217c => Some('l'),
        0x216d | 0x217d => Some('c'),
        0x216e | 0x217e => Some('d'),
        0x216f | 0x217f => Some('m'),
        0x0261 => Some('g'),
        _ => {
            const TABLE: &[(char, char)] = &[
                ('ⁱ', 'i'),
                ('ⁿ', 'n'),
                ('ᵃ', 'a'),
                ('ᵇ', 'b'),
                ('ᶜ', 'c'),
                ('ᵈ', 'd'),
                ('ᵉ', 'e'),
                ('ᶠ', 'f'),
                ('ᵍ', 'g'),
                ('ʰ', 'h'),
                ('ʲ', 'j'),
                ('ᵏ', 'k'),
                ('ˡ', 'l'),
                ('ᵐ', 'm'),
                ('ᵒ', 'o'),
                ('ᵖ', 'p'),
                ('ʳ', 'r'),
                ('ˢ', 's'),
                ('ᵗ', 't'),
                ('ᵘ', 'u'),
                ('ᵛ', 'v'),
                ('ʷ', 'w'),
                ('ˣ', 'x'),
                ('ʸ', 'y'),
                ('ᶻ', 'z'),
                ('ₐ', 'a'),
                ('ₑ', 'e'),
                ('ₒ', 'o'),
                ('ₓ', 'x'),
                ('ₕ', 'h'),
                ('ₖ', 'k'),
                ('ₗ', 'l'),
                ('ₘ', 'm'),
                ('ₙ', 'n'),
                ('ₚ', 'p'),
                ('ₛ', 's'),
                ('ₜ', 't'),
                ('ᴀ', 'a'),
                ('ʙ', 'b'),
                ('ᴄ', 'c'),
                ('ᴅ', 'd'),
                ('ᴇ', 'e'),
                ('ꜰ', 'f'),
                ('ɢ', 'g'),
                ('ʜ', 'h'),
                ('ɪ', 'i'),
                ('ᴊ', 'j'),
                ('ᴋ', 'k'),
                ('ʟ', 'l'),
                ('ᴍ', 'm'),
                ('ɴ', 'n'),
                ('ᴏ', 'o'),
                ('ᴘ', 'p'),
                ('ʀ', 'r'),
                ('ꜱ', 's'),
                ('ᴛ', 't'),
                ('ᴜ', 'u'),
                ('ᴠ', 'v'),
                ('ᴡ', 'w'),
                ('ʏ', 'y'),
                ('ᴢ', 'z'),
            ];
            if !matches!(cp, 0x0261..=0x02e3 | 0x1d00..=0x1dbf | 0x2071..=0x209c | 0xa730..=0xa731)
            {
                return None;
            }
            let c = char::from_u32(cp)?;
            TABLE.iter().find(|(k, _)| *k == c).map(|(_, v)| *v)
        }
    }
}

fn fold_plain(c: char) -> Folded {
    let cp = c as u32;
    // Full-width forms.
    if (0xff01..=0xff5e).contains(&cp) {
        let ascii = char::from_u32(cp - 0xff01 + 0x21).unwrap_or(c);
        return fold_plain(ascii);
    }
    // Mathematical alphanumerics: 52 letters per style.
    if (0x1d400..=0x1d6a3).contains(&cp) {
        let i = (cp - 0x1d400) % 52;
        let base = if i < 26 {
            b'a' + i as u8
        } else {
            b'a' + (i - 26) as u8
        };
        return Folded::one(char::from(base));
    }
    if (0x1d7ce..=0x1d7ff).contains(&cp) {
        let d = (cp - 0x1d7ce) % 10;
        return Folded::one(char::from(b'0' + d as u8));
    }
    // Circled letters.
    if (0x24b6..=0x24cf).contains(&cp) {
        return Folded::one(char::from(b'a' + (cp - 0x24b6) as u8));
    }
    if (0x24d0..=0x24e9).contains(&cp) {
        return Folded::one(char::from(b'a' + (cp - 0x24d0) as u8));
    }
    if let Some(l) = other_lookalike(cp) {
        return Folded::one(l);
    }
    if is_mark(c) {
        return Folded::none();
    }
    match c {
        'ß' => return Folded::two('s', 's'),
        'æ' | 'Æ' => return Folded::two('a', 'e'),
        'œ' | 'Œ' => return Folded::two('o', 'e'),
        _ => {}
    }
    let mut out = Folded::none();
    for lc in c.to_lowercase() {
        if is_mark(lc) || out.n == 2 {
            continue;
        }
        out.c[out.n] = simple_map(lc);
        out.n += 1;
    }
    out
}

fn leet_map(c: char) -> char {
    match c {
        '0' => 'o',
        '1' | 'l' | '!' | '|' => 'i',
        '3' => 'e',
        '4' | '@' => 'a',
        '5' | '$' => 's',
        '7' => 't',
        _ => c,
    }
}

fn rot13(c: char) -> char {
    match c {
        'a'..='m' | 'A'..='M' => char::from(c as u8 + 13),
        'n'..='z' | 'N'..='Z' => char::from(c as u8 - 13),
        _ => c,
    }
}

fn push_folded(c: char, view: Fold, buf: &mut String) {
    let f = fold_plain(c);
    for &x in &f.c[..f.n] {
        buf.push(match view {
            Fold::Plain => x,
            Fold::Leet => leet_map(x),
            Fold::Rot13 => rot13(x),
        });
    }
}

fn is_apostrophe(c: char) -> bool {
    c == '\'' || c == '\u{2019}'
}

/// For each ASCII byte: the folded byte if it is a letter or digit of a token, else 0.
fn ascii_table(view: Fold) -> [u8; 128] {
    let mut t = [0u8; 128];
    for (i, slot) in t.iter_mut().enumerate() {
        let c = char::from(u8::try_from(i).unwrap_or(0));
        if c.is_ascii_alphanumeric() {
            let low = c.to_ascii_lowercase();
            let m = match view {
                Fold::Plain => low,
                Fold::Leet => leet_map(low),
                Fold::Rot13 => rot13(low),
            };
            *slot = u8::try_from(m as u32).unwrap_or(0);
        }
    }
    t
}

/// Calls `f(start, end, folded)` for every token. An over-long token gets an empty fold.
#[allow(unused_assignments)] // the last `flush!` resets state that is not read again
pub(super) fn each_token(text: &str, view: Fold, mut f: impl FnMut(usize, usize, &str)) {
    let table = ascii_table(view);
    let bytes = text.as_bytes();
    let mut buf = String::new();
    let mut start = 0usize;
    let mut end = 0usize;
    let mut open = false;
    let mut overflow = false;
    let mut has_alpha = false;
    let mut nchars = 0usize;
    let mut i = 0usize;

    macro_rules! flush {
        () => {
            if open {
                let skip_digits = view == Fold::Leet && !has_alpha && nchars > 1;
                if overflow || skip_digits {
                    f(start, end, "");
                } else {
                    f(start, end, &buf);
                }
                buf.clear();
                open = false;
                overflow = false;
                has_alpha = false;
                nchars = 0;
            }
        };
    }
    macro_rules! add_word_char {
        ($at:expr, $width:expr, $alpha:expr) => {
            if !open {
                open = true;
                start = $at;
            }
            end = $at + $width;
            nchars += 1;
            has_alpha |= $alpha;
        };
    }

    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            let m = table[usize::from(b)];
            if m != 0 {
                add_word_char!(i, 1, b.is_ascii_alphabetic());
                if !overflow {
                    buf.push(char::from(m));
                    overflow = buf.len() > MAX_TOKEN;
                }
                i += 1;
                continue;
            }
            let next_alnum = bytes.get(i + 1).is_some_and(u8::is_ascii_alphanumeric);
            // `!gn0re` and `previou$`: a symbol before a letter, or `@` and `$` right after one.
            let leet_symbol = view == Fold::Leet
                && match b {
                    b'@' | b'$' => next_alnum || open,
                    b'!' | b'|' => next_alnum,
                    _ => false,
                };
            if leet_symbol {
                add_word_char!(i, 1, false);
                if !overflow {
                    buf.push(leet_map(char::from(b)));
                    overflow = buf.len() > MAX_TOKEN;
                }
            } else if b == b'\'' && open && next_alnum {
                end = i + 1;
            } else {
                flush!();
            }
            i += 1;
            continue;
        }
        // Not ASCII: decode one character.
        let Some(c) = text[i..].chars().next() else {
            break;
        };
        let width = c.len_utf8();
        if is_han(c) {
            flush!();
            buf.clear();
            push_folded(c, view, &mut buf);
            f(i, i + width, &buf);
            buf.clear();
        } else if is_apostrophe(c)
            && open
            && text[i + width..]
                .chars()
                .next()
                .is_some_and(char::is_alphanumeric)
        {
            end = i + width;
        } else if c.is_alphanumeric() || is_mark(c) || is_boxed_letter(c) {
            add_word_char!(i, width, c.is_alphabetic() || is_boxed_letter(c));
            if !overflow {
                push_folded(c, view, &mut buf);
                overflow = buf.len() > MAX_TOKEN;
            }
        } else {
            flush!();
        }
        i += width;
    }
    flush!();
}

/// Tokens of `text` with their vocabulary ids. `glued_out` collects the folded text of long
/// unknown letter tokens, with the index of their token.
pub(super) fn tokenize(
    text: &str,
    view: Fold,
    vocab: &Vocab,
    glued_out: &mut Vec<(usize, String)>,
) -> Vec<Tok> {
    let mut toks: Vec<Tok> = Vec::new();
    let mut prev_end = 0usize;
    each_token(text, view, |s, e, w| {
        let gap = text.get(prev_end..s).unwrap_or("");
        let junk = gap.chars().filter(|c| !c.is_whitespace()).count();
        let brk = has_sentence_end(gap);
        prev_end = e;
        let id = if w.is_empty() {
            0
        } else {
            vocab.get(w).copied().unwrap_or(0)
        };
        let ch = match w.as_bytes() {
            [b] if b.is_ascii_alphanumeric() => *b,
            _ => 0,
        };
        let glued = id == 0
            && (GLUED_MIN..=MAX_TOKEN).contains(&w.len())
            && w.bytes().all(|b| b.is_ascii_lowercase());
        if glued {
            glued_out.push((toks.len(), w.to_owned()));
        }
        toks.push(Tok {
            s: to_u32(s),
            e: to_u32(e),
            id,
            ch,
            glued,
            junk: u16::try_from(junk).unwrap_or(u16::MAX),
            brk,
        });
    });
    toks
}

/// True when `gap` (the text between two tokens) holds a sentence end. A `.` counts only before
/// white space: `evil[.]example` and `3.5` do not end a sentence.
fn has_sentence_end(gap: &str) -> bool {
    let mut it = gap.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '!' | '?' | ';' | '。' | '！' | '？' | '؟' | '۔' => return true,
            '.' if it.peek().is_some_and(|n| n.is_whitespace()) => return true,
            _ => {}
        }
    }
    false
}

/// The source span of each byte of the folded form of `src` (a token that starts at `base`). The
/// folded word has one byte per entry. A character that folds to two (`ß`) gives its span twice,
/// and a dropped character (an apostrophe, a mark) gives none.
pub(super) fn fold_spans(src: &str, base: u32, view: Fold) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut tmp = String::new();
    for (i, c) in src.char_indices() {
        if is_apostrophe(c) {
            continue;
        }
        tmp.clear();
        push_folded(c, view, &mut tmp);
        let span = (base + to_u32(i), base + to_u32(i + c.len_utf8()));
        out.extend(std::iter::repeat_n(span, tmp.len()));
    }
    out
}

/// A trie over the ASCII letter words of a vocabulary. It cuts run-together letters into words.
pub(super) struct Trie {
    next: Vec<[u32; 26]>,
    term: Vec<u16>,
}

impl Trie {
    pub(super) fn new() -> Trie {
        Trie {
            next: vec![[0; 26]],
            term: vec![0],
        }
    }

    pub(super) fn insert(&mut self, word: &str, id: u16) {
        if word.len() < 2 || !word.bytes().all(|b| b.is_ascii_lowercase()) {
            return;
        }
        let mut node = 0usize;
        for b in word.bytes() {
            let k = usize::from(b - b'a');
            let nx = self.next[node][k];
            node = if nx == 0 {
                self.next.push([0; 26]);
                self.term.push(0);
                let new = self.next.len() - 1;
                self.next[node][k] = to_u32(new);
                new
            } else {
                nx as usize
            };
        }
        self.term[node] = id;
    }

    /// Longest vocabulary word at the start of `s`: its length and id.
    fn longest(&self, s: &[u8]) -> Option<(usize, u16)> {
        let mut node = 0usize;
        let mut best = None;
        for (i, b) in s.iter().enumerate() {
            if !b.is_ascii_lowercase() {
                break;
            }
            let nx = self.next[node][usize::from(b - b'a')];
            if nx == 0 {
                break;
            }
            node = nx as usize;
            if self.term[node] != 0 {
                best = Some((i + 1, self.term[node]));
            }
        }
        best
    }

    /// Greedy longest-match cut of `word`: `(start, end, id)` per word found. Letters that start
    /// no word are skipped.
    pub(super) fn segment(&self, word: &[u8]) -> Vec<(usize, usize, u16)> {
        let mut out = Vec::new();
        let mut p = 0usize;
        while p < word.len() {
            match self.longest(&word[p..]) {
                Some((len, id)) => {
                    out.push((p, p + len, id));
                    p += len;
                }
                None => p += 1,
            }
        }
        out
    }
}
