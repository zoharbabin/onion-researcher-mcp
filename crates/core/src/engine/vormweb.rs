//! VormWeb adapter (task P3-3). Opt-in, off by default.
//!
//! Request: `GET /en/search?q=<percent-encoded>`. The engine needs a word with 3 letters.
//!
//! Markup, as read from the operator's clearnet search page (`vormweb.de`). A live run over Tor on
//! 2026-12-21 read the onion site with no `ParserDegraded` (four fixed queries only). The parser
//! is tolerant of what it knows and degrades on the rest.
//!
//! ```text
//! <div class="query-box">
//!   <p>... <b>Verified|Warning|Risky</b></p>
//!   <a id="urllink" href="http://<host>.onion/">TITLE</a>
//!   <form>...</form> <form>...</form>
//!   <br><br><li><i>SNIPPET</i></li><p>http://<host>.onion/</p><hr>
//! </div>
//! ```
//!
//! | Page | Result |
//! |---|---|
//! | One or more `div.query-box`, at least one with a valid direct onion link | `Ok` |
//! | A `<p>` outside any block whose whole text is `No search results found.`, and no `div.query-box` | `Empty` |
//! | Blocks with an `a#urllink`, but no link passed [`Hit::new`] | `Filtered` |
//! | Anything else: no blocks and no empty marker, or a block with no `a#urllink` and no hits | `ParserDegraded` |
//!
//! Choices:
//!
//! - The title is the text of `a#urllink`. The snippet is the text of the first `li > i` after it.
//!   The placeholder `No description` is dropped.
//! - The badge (`Verified`, `Warning`, `Risky`) is not read. It is the operator's claim, not ours.
//! - Text in `hidden` markup is not treated specially. The engine writes this markup, not the
//!   sites it lists, and the sanitizer strips tags from titles and snippets anyway.
//! - The empty marker counts only as the full text of one `<p>` with no tag inside it. The page
//!   echoes the query in its title, its input and its count line, so a substring match would turn a
//!   layout change plus a query like `no search results found` into a silent empty answer.
//! - Text and tags the listed site controls (the title anchor and the snippet `<i>`) must not
//!   start, close or fake a block: a `div.query-box` inside them is only a nested `div`, a `</div>`
//!   inside them closes nothing, and an `a#urllink` is taken only before the snippet starts.
//!   VormWeb's escaping has not been checked. A snippet that closes its own `<i>` and `<li>` first
//!   (raw HTML, if the engine does not escape) can still forge a block. Nothing in the markup tells
//!   it apart from the engine's own.
//! - A page that says `Input too short` is `ParserDegraded`: the query rule in [`Engine::request`]
//!   should have stopped it, so something is out of step.

use crate::engine::{
    Engine, Hit, MAX_BLOCKS, MAX_HITS, ParseStatus, ParsedResults, page_text, push_capped,
};
use crate::extract::scan::{Handler, Href, Tag, scan};

/// The onion address is from the operator's mirrors page (`vormweb.de/navigation/mirrors/`).
pub static VORMWEB: Engine = Engine {
    id: "vormweb",
    name: "VormWeb",
    onion_host: "volkancfgpi4c7ghph6id2t7vcntenuly66qjt6oedwtjmyj4tkk5oqd.onion",
    default_enabled: false,
    warning: Some(
        "VormWeb filters some listings and not others. Results can include scams, malware and \
         harmful sites next to useful ones. The operator sees every query you send.",
    ),
    search_path: "/en/search",
    query_param: "q",
    min_word_letters: 3,
    max_query_chars: usize::MAX,
    max_query_words: usize::MAX,
    form: None,
    parse,
};

const EMPTY_MARKER: &str = "no search results found.";
/// The empty marker is a short paragraph. Only this many bytes of a paragraph are kept.
const MARKER_MAX_BYTES: usize = 64;

fn parse(engine: &Engine, body: &[u8]) -> ParsedResults {
    let html = page_text(body);
    let mut page = Page {
        engine,
        hits: Vec::new(),
        block: None,
        blocks: 0,
        rejected: 0,
        no_link: 0,
        paragraph: None,
        empty_marker: false,
        stopped: false,
    };
    scan(&html, &mut page);
    page.finish()
}

/// What is collected for the `div.query-box` that is open.
#[derive(Default)]
struct Block {
    /// Nested `div`s inside the block.
    depth: u32,
    href: Option<String>,
    title: String,
    snippet: String,
    in_title: bool,
    in_li: bool,
    /// An `li` has started. An `a#urllink` after it is not the engine's link.
    li_seen: bool,
    in_i: bool,
    snippet_done: bool,
}

impl Block {
    /// Inside text the listed site controls.
    fn in_site_text(&self) -> bool {
        self.in_title || self.in_i
    }
}

struct Page<'a> {
    engine: &'a Engine,
    hits: Vec<Hit>,
    block: Option<Block>,
    blocks: usize,
    /// Blocks whose link failed [`Hit::new`].
    rejected: usize,
    /// Blocks with no `a#urllink` that has an `href`.
    no_link: usize,
    /// Text of the `<p>` that is open outside a block, while it holds no tag.
    paragraph: Option<String>,
    empty_marker: bool,
    stopped: bool,
}

impl Page<'_> {
    fn close_block(&mut self) {
        let Some(b) = self.block.take() else { return };
        if self.hits.len() >= MAX_HITS {
            self.stopped = true;
            return;
        }
        let Some(href) = b.href else {
            self.no_link += 1;
            return;
        };
        let snippet = if b.snippet.trim().eq_ignore_ascii_case("no description") {
            ""
        } else {
            &b.snippet
        };
        match Hit::new(self.engine, &href, &b.title, snippet, self.hits.len() + 1) {
            Ok(hit) => self.hits.push(hit),
            Err(_) => self.rejected += 1,
        }
        if self.hits.len() >= MAX_HITS {
            self.stopped = true;
        }
    }

    fn finish(mut self) -> ParsedResults {
        self.close_block();
        let dropped = self.rejected + self.no_link;
        let status = if !self.hits.is_empty() {
            ParseStatus::Ok
        } else if self.blocks == 0 && self.empty_marker {
            ParseStatus::Empty
        } else if self.blocks > 0 && self.rejected > 0 && self.no_link == 0 {
            ParseStatus::Filtered
        } else {
            ParseStatus::ParserDegraded
        };
        ParsedResults {
            hits: self.hits,
            status,
            dropped,
        }
    }

    fn start_tag(&mut self, tag: &Tag) {
        if tag.name == "div" && has_class(tag, "query-box") {
            if let Some(b) = self.block.as_mut().filter(|b| b.in_site_text()) {
                b.depth = b.depth.saturating_add(1);
                return;
            }
            self.close_block();
            if self.stopped {
                return;
            }
            if self.blocks >= MAX_BLOCKS {
                self.stopped = true;
                return;
            }
            self.blocks += 1;
            self.block = Some(Block::default());
            self.paragraph = None;
            return;
        }
        let Some(b) = self.block.as_mut() else {
            // Outside a block only a `<p>` can start the empty marker. Any other tag spoils it.
            self.paragraph = (tag.name == "p").then(String::new);
            return;
        };
        match tag.name.as_str() {
            "div" => b.depth = b.depth.saturating_add(1),
            "a" if tag.id.as_deref() == Some("urllink") && b.href.is_none() && !b.li_seen => {
                match &tag.href {
                    Href::Text(h) => b.href = Some(h.clone()),
                    // Too long to be a valid URL. Keep the block, fail the link.
                    Href::TooLong => b.href = Some(String::new()),
                    Href::Missing => return,
                }
                b.in_title = true;
            }
            "li" => {
                b.in_li = true;
                b.li_seen = true;
            }
            "i" if b.in_li && !b.snippet_done => b.in_i = true,
            _ => {}
        }
    }
}

fn has_class(tag: &Tag, class: &str) -> bool {
    tag.class
        .as_deref()
        .is_some_and(|c| c.split_ascii_whitespace().any(|t| t == class))
}

impl Handler for Page<'_> {
    const IDENTIFIERS: bool = true;

    fn start(&mut self, tag: &Tag) -> bool {
        self.start_tag(tag);
        // `/>` changes nothing this adapter reads.
        false
    }

    fn end(&mut self, name: &str) {
        let Some(b) = self.block.as_mut() else {
            if let Some(text) = self.paragraph.take()
                && name == "p"
                && text.trim().eq_ignore_ascii_case(EMPTY_MARKER)
            {
                self.empty_marker = true;
            }
            return;
        };
        match name {
            "a" => b.in_title = false,
            "i" if b.in_i => {
                b.in_i = false;
                b.snippet_done = true;
            }
            "li" => b.in_li = false,
            // A `</div>` in text the site controls closes only a `div` that text opened.
            "div" if b.in_site_text() => b.depth = b.depth.saturating_sub(1),
            "div" if b.depth == 0 => self.close_block(),
            "div" => b.depth -= 1,
            _ => {}
        }
    }

    fn text(&mut self, text: &str) {
        match self.block.as_mut() {
            Some(b) if b.in_title => push_capped(&mut b.title, text),
            Some(b) if b.in_i => push_capped(&mut b.snippet, text),
            Some(_) => {}
            None => {
                if let Some(p) = self.paragraph.as_mut() {
                    for c in text.chars() {
                        if p.len() >= MARKER_MAX_BYTES {
                            break;
                        }
                        p.push(c);
                    }
                }
            }
        }
    }

    fn stopped(&self) -> bool {
        self.stopped
    }
}
