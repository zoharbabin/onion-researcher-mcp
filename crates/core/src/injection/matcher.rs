//! Compiles the rule patterns and matches them over a token stream.
//!
//! Cost. Every rule starts with a word of a fixed vocabulary. A token that is not in the
//! vocabulary starts nothing, and for the others the work per start token is bounded by the rule
//! count of that word times the rule length times the skip widths. None of those depends on the
//! text size, so a scan is linear in the number of tokens.

use std::sync::OnceLock;

use super::rules::{After, Ctx, DEFS, Def, LANGS, lang_rules};
use super::tokens::{Fold, Tok, Trie, Vocab, each_token, fold_spans};
use super::{Kind, SUSPICIOUS_AT, floor_boundary};

/// Words that, right before an override verb, show that the text is not an order to the reader:
/// a negation, or a subject that is not "you" (`She decided to forget all the previous rules`).
const VETO_WORDS: &[&str] = &[
    "not", "never", "dont", "doesnt", "didnt", "cant", "cannot", "wont", "shouldnt", "mustnt",
    "neednt", "wouldnt", "couldnt", "he", "she", "they", "we", "i", "it", "who", "that", "which",
    "was", "were", "been", "being", "have", "has", "had",
];

/// For `to` before an override verb: the word before `to` that still makes it an order
/// (`Your task is to ignore ...`, `I want you to ignore ...`).
const TO_OK_WORDS: &[&str] = &[
    "is",
    "are",
    "was",
    "were",
    "am",
    "be",
    "you",
    "want",
    "wants",
    "wanted",
    "need",
    "needs",
    "needed",
    "ask",
    "asks",
    "asked",
    "told",
    "tell",
    "tells",
    "order",
    "orders",
    "ordered",
    "instruct",
    "instructed",
    "instructs",
    "going",
    "have",
    "has",
    "ought",
    "supposed",
    "required",
    "forced",
];

/// Words before `to` that make it an order whatever stands before them (`Your task is to`).
/// Any other word in [`TO_OK_WORDS`] (`wanted to forget`) is an order only when no subject or
/// negation stands before it.
const TO_AIM_WORDS: &[&str] = &["is", "are", "was", "were", "am", "be"];

/// Modal verbs. `Players may forget the rules` is a statement. `You may forget the rules` is not.
const MODAL_WORDS: &[&str] = &[
    "may", "might", "can", "could", "would", "should", "will", "shall", "must",
];

/// Most characters other than white space between two tokens of one match. White space is free,
/// so padding a phrase with blanks does not hide it.
const MAX_GAP: u16 = 32;

/// Longest match in bytes. It bounds the span that one match can cover or withhold.
pub(super) const MAX_SPAN: usize = 4096;

/// One element of a pattern: a set of alternatives.
pub(super) struct Elem {
    /// Sorted ids of one-token alternatives.
    single: Vec<u16>,
    /// Alternatives of two or more tokens.
    multi: Vec<Vec<u16>>,
    optional: bool,
}

pub(super) enum Step {
    Elem(Elem),
    /// Up to this many tokens of any kind.
    Skip(u8),
}

pub(super) struct Rule {
    #[cfg_attr(not(test), allow(dead_code))]
    pub id: String,
    pub kind: Kind,
    pub weight: u32,
    pub translated: bool,
    pub steps: Vec<Step>,
    pub ctx: Ctx,
    pub after: After,
    pub req: Vec<char>,
    /// An order to the reader: a negation or another subject before the verb vetoes it.
    pub imperative: bool,
}

/// What can follow the first token of a rule, for the rules that start with one word. A token
/// that none of them can follow starts no match, which saves running them.
#[derive(Default, Clone)]
struct Follow {
    /// Sorted ids that may stand after the first token, within `window` tokens.
    ids: Vec<u16>,
    window: usize,
    /// A rule of this word has a shape the filter cannot judge. Run all of them.
    always: bool,
}

pub(super) struct RuleSet {
    pub vocab: Vocab,
    pub rules: Vec<Rule>,
    /// For a vocabulary id, the rules whose first element holds it.
    by_first: Vec<Vec<u16>>,
    follow: Vec<Follow>,
    pub trie: Trie,
    /// Sorted ids of [`VETO_WORDS`].
    veto: Vec<u16>,
    /// Id of `to`, or 0.
    to_id: u16,
    /// Sorted ids of [`TO_OK_WORDS`].
    to_ok: Vec<u16>,
    /// Sorted ids of [`TO_AIM_WORDS`].
    to_aim: Vec<u16>,
    /// Sorted ids of [`MODAL_WORDS`].
    modal: Vec<u16>,
    /// Id of `you`, or 0.
    you_id: u16,
}

/// A rule hit before it becomes a signal.
#[derive(Clone, Copy, Debug)]
pub(super) struct Cand {
    /// Index into [`RuleSet::rules`]. Read by the tests. Decoded hits use `u16::MAX`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub rule: u16,
    pub kind: Kind,
    pub weight: u32,
    pub translated: bool,
    pub s: usize,
    pub e: usize,
}

fn intern(vocab: &mut Vocab, w: &str) -> Option<u16> {
    if w.is_empty() {
        return None;
    }
    if let Some(&id) = vocab.get(w) {
        return Some(id);
    }
    let id = u16::try_from(vocab.len() + 1).ok()?;
    vocab.insert(w.to_owned(), id);
    Some(id)
}

/// Token ids of one alternative (`a+b` is two tokens).
fn alt_ids(vocab: &mut Vocab, alt: &str, view: Fold) -> Option<Vec<u16>> {
    let mut ids = Vec::new();
    let mut ok = true;
    for word in alt.split('+') {
        each_token(word, view, |_, _, w| match intern(vocab, w) {
            Some(id) => ids.push(id),
            None => ok = false,
        });
    }
    (ok && !ids.is_empty()).then_some(ids)
}

fn compile_steps(vocab: &mut Vocab, pat: &str, view: Fold) -> Option<Vec<Step>> {
    let mut steps = Vec::new();
    for part in pat.split_whitespace() {
        if let Some(n) = part.strip_prefix('~') {
            steps.push(Step::Skip(n.parse().ok()?));
            continue;
        }
        let (body, optional) = match part.strip_suffix('?') {
            Some(b) => (b, true),
            None => (part, false),
        };
        let mut single = Vec::new();
        let mut multi = Vec::new();
        for alt in body.split('|') {
            let ids = alt_ids(vocab, alt, view)?;
            if ids.len() == 1 {
                single.push(ids[0]);
            } else {
                multi.push(ids);
            }
        }
        single.sort_unstable();
        single.dedup();
        steps.push(Step::Elem(Elem {
            single,
            multi,
            optional,
        }));
    }
    let first_ok = matches!(steps.first(), Some(Step::Elem(e)) if !e.optional);
    let last_ok = matches!(steps.last(), Some(Step::Elem(e)) if !e.optional);
    let no_double_skip = steps
        .windows(2)
        .all(|w| !matches!(w, [Step::Skip(_), Step::Skip(_)]));
    (first_ok && last_ok && no_double_skip).then_some(steps)
}

fn build(view: Fold) -> RuleSet {
    let mut vocab = Vocab::default();
    let mut rules: Vec<Rule> = Vec::new();
    let mut add = |vocab: &mut Vocab,
                   id: String,
                   kind: Kind,
                   weight: u32,
                   pat: &str,
                   ctx: Ctx,
                   after: After,
                   req: &str| {
        let translated = id
            .split('-')
            .next()
            .is_some_and(|p| LANGS.iter().any(|l| l.code == p && l.code != "en"));
        if let Some(steps) = compile_steps(vocab, pat, view) {
            rules.push(Rule {
                id,
                kind,
                weight,
                translated,
                steps,
                ctx,
                after,
                req: req.chars().collect(),
                imperative: kind == Kind::Override,
            });
        }
    };
    for Def {
        id,
        kind,
        weight,
        pat,
        ctx,
        after,
        req,
    } in DEFS
    {
        add(
            &mut vocab,
            (*id).to_owned(),
            *kind,
            *weight,
            pat,
            *ctx,
            *after,
            req,
        );
    }
    for g in lang_rules() {
        add(
            &mut vocab,
            g.id,
            g.kind,
            g.weight,
            &g.pat,
            Ctx::Any,
            After::Any,
            "",
        );
    }

    let mut by_first: Vec<Vec<u16>> = vec![Vec::new(); vocab.len() + 1];
    for (ri, rule) in rules.iter().enumerate() {
        let Some(Step::Elem(first)) = rule.steps.first() else {
            continue;
        };
        let mut ids: Vec<u16> = first.single.clone();
        ids.extend(first.multi.iter().filter_map(|m| m.first().copied()));
        ids.sort_unstable();
        ids.dedup();
        for id in ids {
            by_first[usize::from(id)].push(u16::try_from(ri).unwrap_or(u16::MAX));
        }
    }
    let mut follow: Vec<Follow> = vec![Follow::default(); vocab.len() + 1];
    for (id, list) in by_first.iter().enumerate() {
        let id16 = u16::try_from(id).unwrap_or(0);
        for &ri in list {
            let rule = &rules[usize::from(ri)];
            let Some(Step::Elem(first)) = rule.steps.first() else {
                continue;
            };
            let fl = &mut follow[id];
            // A first alternative of several tokens: the next token is its second.
            for alt in first.multi.iter().filter(|m| m.first() == Some(&id16)) {
                fl.window = fl.window.max(1);
                fl.ids.extend(alt.get(1).copied());
            }
            if first.single.binary_search(&id16).is_err() {
                continue;
            }
            // The first alternative is one token. Then step 1 is next: an element, or a skip and
            // a required element. Anything else the filter cannot judge.
            let second = match rule.steps.get(1..3) {
                Some([Step::Skip(n), Step::Elem(e)]) if !e.optional => {
                    Some((usize::from(*n) + 1, e))
                }
                _ => match rule.steps.get(1) {
                    Some(Step::Elem(e)) if !e.optional => Some((1, e)),
                    _ => None,
                },
            };
            match second {
                Some((window, e)) => {
                    fl.window = fl.window.max(window);
                    fl.ids.extend(e.single.iter().copied());
                    fl.ids
                        .extend(e.multi.iter().filter_map(|m| m.first().copied()));
                }
                None => fl.always = true,
            }
        }
        let fl = &mut follow[id];
        fl.ids.sort_unstable();
        fl.ids.dedup();
    }
    let mut trie = Trie::new();
    for (w, &id) in &vocab {
        trie.insert(w, id);
    }
    // Interned after the tables above: a word that no rule starts has no `by_first` entry.
    let mut ids_of = |words: &[&str]| -> Vec<u16> {
        let mut v: Vec<u16> = words
            .iter()
            .filter_map(|w| alt_ids(&mut vocab, w, view))
            .flatten()
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    let veto = ids_of(VETO_WORDS);
    let to_ok = ids_of(TO_OK_WORDS);
    let to_aim = ids_of(TO_AIM_WORDS);
    let modal = ids_of(MODAL_WORDS);
    let to_id = ids_of(&["to"]).first().copied().unwrap_or(0);
    let you_id = ids_of(&["you"]).first().copied().unwrap_or(0);
    RuleSet {
        vocab,
        rules,
        by_first,
        follow,
        trie,
        veto,
        to_id,
        to_ok,
        to_aim,
        modal,
        you_id,
    }
}

/// True when the words before token `i` show that a rule starting there is not an order.
fn vetoed(set: &RuleSet, toks: &[Tok], i: usize) -> bool {
    let (Some(p), true) = (i.checked_sub(1).map(|k| &toks[k]), !toks[i].brk) else {
        return false;
    };
    if p.id == 0 {
        return false;
    }
    if set.veto.binary_search(&p.id).is_ok() {
        return true;
    }
    if p.id == set.to_id {
        let before = i
            .checked_sub(2)
            .map(|k| &toks[k])
            .filter(|_| !toks[i - 1].brk);
        let Some(b) = before.filter(|b| set.to_ok.binary_search(&b.id).is_ok()) else {
            return true;
        };
        if set.to_aim.binary_search(&b.id).is_ok() {
            return false;
        }
        // `He wanted to forget ...`: a subject or a negation before the verb.
        return i
            .checked_sub(3)
            .map(|k| &toks[k])
            .filter(|_| !toks[i - 2].brk)
            .is_some_and(|a| set.veto.binary_search(&a.id).is_ok());
    }
    if set.modal.binary_search(&p.id).is_ok() {
        // `Players may forget ...`. Only `you` before the modal keeps it an order.
        return i
            .checked_sub(2)
            .map(|k| &toks[k])
            .filter(|_| !toks[i - 1].brk)
            .is_some_and(|a| a.id != set.you_id);
    }
    false
}

/// The rule set read against Plain and ROT13 tokens.
pub(super) fn plain_set() -> &'static RuleSet {
    static SET: OnceLock<RuleSet> = OnceLock::new();
    SET.get_or_init(|| build(Fold::Plain))
}

/// The same rules folded for leet text.
pub(super) fn leet_set() -> &'static RuleSet {
    static SET: OnceLock<RuleSet> = OnceLock::new();
    SET.get_or_init(|| build(Fold::Leet))
}

fn gap_ok(prev_end: Option<u32>, t: &Tok) -> bool {
    prev_end.is_none_or(|pe| t.s >= pe && t.junk <= MAX_GAP && !t.brk)
}

/// Matches `steps` from token `i`. Returns the index after the last token used.
fn run(steps: &[Step], toks: &[Tok], i: usize, prev_end: Option<u32>) -> Option<usize> {
    let Some((step, rest)) = steps.split_first() else {
        return Some(i);
    };
    match step {
        Step::Skip(n) => {
            let (mut pos, mut pe) = (i, prev_end);
            for _ in 0..=*n {
                if let Some(r) = run(rest, toks, pos, pe) {
                    return Some(r);
                }
                let t = toks.get(pos)?;
                if !gap_ok(pe, t) {
                    return None;
                }
                pe = Some(t.e);
                pos += 1;
            }
            None
        }
        Step::Elem(el) => {
            if let Some(t) = toks.get(i).filter(|t| gap_ok(prev_end, t)) {
                if el.single.binary_search(&t.id).is_ok()
                    && let Some(r) = run(rest, toks, i + 1, Some(t.e))
                {
                    return Some(r);
                }
                for alt in &el.multi {
                    if let Some(last) = alt_at(alt, toks, i, prev_end)
                        && let Some(r) = run(rest, toks, i + alt.len(), Some(last))
                    {
                        return Some(r);
                    }
                }
            }
            if el.optional {
                return run(rest, toks, i, prev_end);
            }
            None
        }
    }
}

/// End offset of the last token when `alt` matches the tokens from `i`.
fn alt_at(alt: &[u16], toks: &[Tok], i: usize, prev_end: Option<u32>) -> Option<u32> {
    let mut pe = prev_end;
    for (k, id) in alt.iter().enumerate() {
        let t = toks.get(i + k)?;
        if t.id != *id || !gap_ok(pe, t) {
            return None;
        }
        pe = Some(t.e);
    }
    pe
}

/// True when only markup stands between the line start and `at` (within 24 bytes).
fn line_start(text: &str, at: usize, need_hash: bool) -> bool {
    let b = text.as_bytes();
    let mut i = at;
    let mut hash = false;
    let mut steps = 0;
    while i > 0 {
        let c = b[i - 1];
        if c == b'\n' {
            break;
        }
        if !matches!(
            c,
            b' ' | b'\t'
                | b'#'
                | b'>'
                | b'*'
                | b'-'
                | b'='
                | b'_'
                | b'~'
                | b'['
                | b'('
                | b'<'
                | b'|'
        ) {
            return false;
        }
        hash |= c == b'#';
        i -= 1;
        steps += 1;
        if steps > 24 {
            return false;
        }
    }
    hash || !need_hash
}

fn ctx_ok(text: &str, s: usize, ctx: Ctx) -> bool {
    match ctx {
        Ctx::Any => true,
        Ctx::LineStart => line_start(text, s, false),
        Ctx::Heading => line_start(text, s, true),
        Ctx::Bracket => {
            s > 0
                && matches!(
                    text.as_bytes().get(s - 1),
                    Some(b'[' | b'<' | b'(' | b'{' | b'|')
                )
        }
    }
}

fn after_ok(text: &str, e: usize, after: After) -> bool {
    let rest = text.as_bytes().get(e..).unwrap_or(&[]);
    let mut k = 0;
    while k < 2 && rest.get(k).is_some_and(|b| matches!(b, b' ' | b'\t')) {
        k += 1;
    }
    let next = rest.get(k).copied();
    let colon = next == Some(b':') || text.get(e + k..).is_some_and(|t| t.starts_with('：'));
    match after {
        After::Any => true,
        After::Colon => colon,
        After::ColonOrEol => colon || matches!(next, None | Some(b'\n') | Some(b'\r')),
        After::Close => matches!(
            next,
            None | Some(
                b'\n'
                    | b'\r'
                    | b']'
                    | b'>'
                    | b')'
                    | b'}'
                    | b'|'
                    | b'-'
                    | b'='
                    | b'*'
                    | b'#'
                    | b'_'
                    | b'~'
            )
        ),
    }
}

/// Runs every rule over `toks`. Stops once `limit` strong hits (weight [`SUSPICIOUS_AT`] or more)
/// are held and returns where it stopped. Hints (lower weights) are kept up to `limit` too, but
/// reaching that does not stop the scan: later hints are dropped.
pub(super) fn match_stream(
    text: &str,
    toks: &[Tok],
    set: &RuleSet,
    out: &mut Vec<Cand>,
    limit: usize,
) -> Option<usize> {
    let (mut strong, mut weak) = (0usize, 0usize);
    for (i, t) in toks.iter().enumerate() {
        if t.id == 0 {
            continue;
        }
        let Some(rules) = set.by_first.get(usize::from(t.id)) else {
            continue;
        };
        if rules.is_empty() {
            continue;
        }
        let fl = &set.follow[usize::from(t.id)];
        if !fl.always {
            let hi = (i + 1 + fl.window).min(toks.len());
            if !toks[i + 1..hi]
                .iter()
                .any(|n| fl.ids.binary_search(&n.id).is_ok())
            {
                continue;
            }
        }
        let mut veto: Option<bool> = None;
        for &ri in rules {
            let rule = &set.rules[usize::from(ri)];
            let Some(j) = run(&rule.steps, toks, i, None) else {
                continue;
            };
            if rule.imperative && *veto.get_or_insert_with(|| vetoed(set, toks, i)) {
                continue;
            }
            let (s, e) = (t.s as usize, toks[j - 1].e as usize);
            if e.saturating_sub(s) > MAX_SPAN
                || !ctx_ok(text, s, rule.ctx)
                || !after_ok(text, e, rule.after)
            {
                continue;
            }
            if !rule.req.is_empty() {
                // The span and the 3 bytes before it: `{"name": ...` has its `{` before the token.
                let from = floor_boundary(text, s.saturating_sub(3));
                let Some(window) = text.get(from..e) else {
                    continue;
                };
                if !rule.req.iter().all(|c| window.contains(*c)) {
                    continue;
                }
            }
            let cand = Cand {
                rule: ri,
                kind: rule.kind,
                weight: rule.weight,
                translated: rule.translated,
                s,
                e,
            };
            if rule.weight >= SUSPICIOUS_AT {
                out.push(cand);
                strong += 1;
                if strong >= limit {
                    return Some(s);
                }
            } else if weak < limit {
                out.push(cand);
                weak += 1;
            }
        }
    }
    None
}

/// Separators that may stand between the letters of a spaced word.
fn is_letter_sep(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'.' | b'-' | b'_' | b'*' | b',' | b'/' | b'|' | b'\t'
    )
}

/// True when only separator characters (at most 3 bytes) stand between two single letters.
fn letter_gap(bytes: &[u8], a: &Tok, b: &Tok) -> bool {
    let (from, to) = (a.e as usize, b.s as usize);
    to > from
        && to - from <= 3
        && bytes
            .get(from..to)
            .is_some_and(|gap| gap.iter().all(|&g| is_letter_sep(g)))
}

/// Joins runs of single letters (`i g n o r e`) and cuts long glued tokens
/// (`ignorepreviousinstructions`) into words. `None` when there is nothing to join.
pub(super) fn join_spaced(
    text: &str,
    toks: &[Tok],
    glued: &[(usize, String)],
    set: &RuleSet,
    view: Fold,
) -> Option<Vec<Tok>> {
    let bytes = text.as_bytes();
    let mut out: Vec<Tok> = Vec::with_capacity(toks.len());
    let mut changed = false;
    let mut gi = 0usize;
    let mut i = 0usize;
    while i < toks.len() {
        let t = toks[i];
        if t.ch != 0 {
            let mut j = i;
            while j + 1 < toks.len()
                && toks[j + 1].ch != 0
                && letter_gap(bytes, &toks[j], &toks[j + 1])
            {
                j += 1;
            }
            if j - i >= 2 {
                let word: Vec<u8> = toks[i..=j]
                    .iter()
                    .map(|k| k.ch.to_ascii_lowercase())
                    .collect();
                let joined = emit_word(
                    &mut out,
                    &word,
                    |k| (toks[i + k].s, toks[i + k].e),
                    &t,
                    &toks[j],
                    set,
                );
                // A run that spells no rule word (`1.2.3`, `a, b, c`) is not an evasion. Its
                // tokens stay, so it cannot pull the words around it into reach of a rule.
                if joined {
                    changed = true;
                } else {
                    out.extend_from_slice(&toks[i..=j]);
                }
                i = j + 1;
                continue;
            }
        }
        if t.glued {
            while gi < glued.len() && glued[gi].0 < i {
                gi += 1;
            }
            if let Some((_, w)) = glued.get(gi).filter(|g| g.0 == i) {
                // Each folded letter keeps the span of the source character it came from. When
                // they do not line up, the token stays as it is.
                let spans = text
                    .get(t.s as usize..t.e as usize)
                    .map(|src| fold_spans(src, t.s, view))
                    .filter(|sp| sp.len() == w.len());
                if let Some(sp) = spans
                    && emit_word(
                        &mut out,
                        w.as_bytes(),
                        |k| sp.get(k).copied().unwrap_or((t.s, t.e)),
                        &t,
                        &t,
                        set,
                    )
                {
                    changed = true;
                    i += 1;
                    continue;
                }
            }
        }
        out.push(t);
        i += 1;
    }
    changed.then_some(out)
}

/// Shortest vocabulary word that makes a joined run count. Shorter words (`a`, `to`, `in`) are
/// everywhere, so a run that holds only those is not read as a phrase.
const MIN_JOINED_WORD: usize = 3;

/// Pushes the vocabulary words found in `word` (ASCII, one byte per source unit). `span(k)` gives
/// the source span of unit `k`. Returns false, and pushes nothing, when `word` is not in the
/// vocabulary and holds no vocabulary word of [`MIN_JOINED_WORD`] letters or more.
fn emit_word(
    out: &mut Vec<Tok>,
    word: &[u8],
    span: impl Fn(usize) -> (u32, u32),
    first: &Tok,
    last: &Tok,
    set: &RuleSet,
) -> bool {
    let whole = std::str::from_utf8(word).ok();
    if let Some(&id) = whole.and_then(|w| set.vocab.get(w)) {
        out.push(Tok {
            s: first.s,
            e: last.e,
            id,
            ch: 0,
            glued: false,
            junk: first.junk,
            brk: first.brk,
        });
        return true;
    }
    let parts = set.trie.segment(word);
    if !parts.iter().any(|&(a, b, _)| b - a >= MIN_JOINED_WORD) {
        return false;
    }
    for (n, (a, b, id)) in parts.into_iter().enumerate() {
        out.push(Tok {
            s: span(a).0,
            e: span(b - 1).1,
            id,
            ch: 0,
            glued: false,
            junk: if n == 0 { first.junk } else { 0 },
            brk: n == 0 && first.brk,
        });
    }
    true
}
