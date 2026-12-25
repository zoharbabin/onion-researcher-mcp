//! Ahmia adapter (task P3-2). On by default (owner decision, `plans/DECISIONS.md`, 2026-12-24).
//!
//! A search is two requests:
//!
//! 1. `GET /`, the page with the search form. The form holds one hidden field whose name and value
//!    change over time. Without it the engine answers a redirect to `/`.
//! 2. `GET /search/?q=<percent-encoded>&<name>=<value>`.
//!
//! No cookie, script, login or CAPTCHA is needed. The engine takes at most 100 characters and 10
//! words.
//!
//! Markup, as read from the engine's source (`github.com/ahmia/ahmia-site`) and from the onion
//! site on 2026-12-24:
//!
//! ```text
//! <form ... action="/search/" method="get">
//!   <input name="q" ...> <input type="hidden" name="<field>" value="<token>">
//! </form>
//!
//! <ol class="searchResults">
//!   <li class="result">
//!     <h4><a href="/search/redirect?search_term=<query>&redirect_url=http://<host>.onion/">TITLE</a></h4>
//!     <p>SNIPPET</p>
//!     <cite><host>.onion</cite> ...
//!   </li>
//! </ol>
//! ```
//!
//! | Page | Result |
//! |---|---|
//! | One or more `li.result`, at least one with a valid direct onion link | `Ok` |
//! | A `p` with `id="noResults"`, no `li.result` and no `id="totalResults"` | `Empty` |
//! | No `id="totalResults"`, and every `li.result` has a title link to a clearnet `https` address: the help page the engine shows for a query it will not run | `Refused` |
//! | Anything else: a page of another shape, a result page from which no link passed | `ParserDegraded` |
//!
//! Choices:
//!
//! - The adapter never gives `Filtered`. Every real result of this engine is an onion link, so a
//!   page with results and no accepted link means the adapter no longer reads it. `nothing found`
//!   comes only from the no-results paragraph: the engine shows it for zero matches, so a match
//!   count with no result is a changed layout too.
//! - The hit URL is what follows `redirect_url=` in the title link. The engine's redirect page is
//!   never requested (invariant 17). A link that holds `redirect_url=` more than once is refused,
//!   so neither the echoed query nor a listed address can put a second target in it.
//! - The snippet is the first `p` of a result. The placeholder `No description provided` is
//!   dropped.
//! - The engine escapes titles and snippets. Markup in them still cannot start a result: a
//!   `li.result` inside them is ignored.

use crate::engine::{
    Engine, FormField, Hit, MAX_BLOCKS, MAX_HITS, ParseStatus, ParsedResults, SearchForm,
    page_text, push_capped,
};
use crate::extract::scan::{Handler, Href, Tag, scan};

const QUERY_PARAM: &str = "q";
const SEARCH_PATH: &str = "/search/";

/// The onion address is from the engine's source repository (the home page template) and was
/// checked against two more clearnet sources (`plans/STATUS.md`, "P3-1 engine vetting").
pub static AHMIA: Engine = Engine {
    id: "ahmia",
    name: "Ahmia",
    onion_host: "juhanurmihxlp77nkq76byazcldy2hlmovfu2epvl5ankdibsot4csyd.onion",
    default_enabled: true,
    warning: Some(
        "The operator of Ahmia sees every query you send. Ahmia filters abuse material and \
         sexual searches, and results can still include scams and harmful sites.",
    ),
    search_path: SEARCH_PATH,
    query_param: QUERY_PARAM,
    min_word_letters: 0,
    max_query_chars: 100,
    max_query_words: 10,
    form: Some(SearchForm {
        path: "/",
        read: read_form,
    }),
    parse,
};

const REDIRECT_PREFIX: &str = "/search/redirect?";
const TARGET_PARAM: &str = "redirect_url=";
const NO_DESCRIPTION: &str = "no description provided";

fn has_class(tag: &Tag, class: &str) -> bool {
    tag.class
        .as_deref()
        .is_some_and(|c| c.split_ascii_whitespace().any(|t| t == class))
}

// ---------------------------------------------------------------- the form

/// The one hidden field of the form that posts to the search path. None or two give `None`: the
/// form is not the one this adapter knows.
fn read_form(body: &[u8]) -> Option<FormField> {
    let html = page_text(body);
    let mut form = Form::default();
    scan(&html, &mut form);
    if form.fields != 1 {
        return None;
    }
    form.field
}

#[derive(Default)]
struct Form {
    inside: bool,
    done: bool,
    /// Hidden inputs of the search form.
    fields: usize,
    field: Option<FormField>,
}

impl Handler for Form {
    const IDENTIFIERS: bool = true;

    fn start(&mut self, tag: &Tag) -> bool {
        if tag.name == "form" {
            self.inside = matches!(&tag.src, Href::Text(a) if a == SEARCH_PATH);
        } else if self.inside
            && tag.name == "input"
            && tag
                .input_type
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case("hidden"))
        {
            self.fields += 1;
            self.field = tag
                .input_name
                .as_deref()
                .zip(tag.input_value.as_deref())
                .and_then(|(n, v)| FormField::new(n, v, QUERY_PARAM));
        }
        false
    }

    fn end(&mut self, name: &str) {
        // Only the first search form counts.
        if name == "form" && self.inside {
            self.done = true;
        }
    }

    fn text(&mut self, _: &str) {}

    fn stopped(&self) -> bool {
        self.done
    }
}

// ---------------------------------------------------------------- the results

fn parse(engine: &Engine, body: &[u8]) -> ParsedResults {
    let html = page_text(body);
    let mut page = Page {
        engine,
        hits: Vec::new(),
        block: None,
        blocks: 0,
        rejected: 0,
        no_link: 0,
        empty_marker: false,
        total_marker: false,
        help_links: 0,
        stopped: false,
    };
    scan(&html, &mut page);
    page.finish()
}

/// What is collected for the `li.result` that is open.
#[derive(Default)]
struct Block {
    /// Nested `li`s inside the block.
    depth: u32,
    in_heading: bool,
    href: Option<String>,
    title: String,
    snippet: String,
    in_title: bool,
    in_snippet: bool,
    snippet_done: bool,
}

impl Block {
    /// Inside text the listed site controls.
    fn in_site_text(&self) -> bool {
        self.in_title || self.in_snippet
    }
}

struct Page<'a> {
    engine: &'a Engine,
    hits: Vec<Hit>,
    block: Option<Block>,
    blocks: usize,
    /// Blocks whose title link gave no hit.
    rejected: usize,
    /// Blocks with no title link.
    no_link: usize,
    empty_marker: bool,
    /// The count of matches, which a result page has and the help page does not.
    total_marker: bool,
    /// Rejected blocks whose target is a clearnet `https` address, as on the help page.
    help_links: usize,
    stopped: bool,
}

/// The target of the engine's redirect link.
fn target(href: &str) -> Option<&str> {
    let params = href.strip_prefix(REDIRECT_PREFIX)?;
    let (_, url) = params.split_once(TARGET_PARAM)?;
    (!url.contains(TARGET_PARAM)).then_some(url)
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
        let snippet = if b.snippet.trim().eq_ignore_ascii_case(NO_DESCRIPTION) {
            ""
        } else {
            &b.snippet
        };
        let url = target(&href);
        let hit = url.and_then(|url| {
            Hit::new(self.engine, url, &b.title, snippet, self.hits.len() + 1).ok()
        });
        match hit {
            Some(hit) => self.hits.push(hit),
            None => {
                self.rejected += 1;
                if url.is_some_and(|u| u.starts_with("https://")) {
                    self.help_links += 1;
                }
            }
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
        } else if self.blocks == 0 && self.empty_marker && !self.total_marker {
            ParseStatus::Empty
        } else if self.blocks > 0 && self.help_links == self.blocks && !self.total_marker {
            ParseStatus::Refused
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
        if tag.name == "li" && has_class(tag, "result") {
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
            return;
        }
        let Some(b) = self.block.as_mut() else {
            if tag.name == "p" && tag.id.as_deref() == Some("noResults") {
                self.empty_marker = true;
            }
            if tag.id.as_deref() == Some("totalResults") {
                self.total_marker = true;
            }
            return;
        };
        match tag.name.as_str() {
            "li" => b.depth = b.depth.saturating_add(1),
            "h4" if !b.in_site_text() => b.in_heading = true,
            "a" if b.in_heading && b.href.is_none() => {
                match &tag.href {
                    Href::Text(h) => b.href = Some(h.clone()),
                    // Too long to be a valid URL. Keep the block, fail the link.
                    Href::TooLong => b.href = Some(String::new()),
                    Href::Missing => return,
                }
                b.in_title = true;
            }
            "p" if !b.in_title && !b.snippet_done => b.in_snippet = true,
            _ => {}
        }
    }
}

impl Handler for Page<'_> {
    const IDENTIFIERS: bool = true;

    fn start(&mut self, tag: &Tag) -> bool {
        self.start_tag(tag);
        // `/>` changes nothing this adapter reads.
        false
    }

    fn end(&mut self, name: &str) {
        let Some(b) = self.block.as_mut() else { return };
        match name {
            "a" => b.in_title = false,
            "h4" => b.in_heading = false,
            "p" if b.in_snippet => {
                b.in_snippet = false;
                b.snippet_done = true;
            }
            // A `</li>` in text the site controls closes only an `li` that text opened.
            "li" if b.in_site_text() => b.depth = b.depth.saturating_sub(1),
            "li" if b.depth == 0 => self.close_block(),
            "li" => b.depth -= 1,
            _ => {}
        }
    }

    fn text(&mut self, text: &str) {
        match self.block.as_mut() {
            Some(b) if b.in_title => push_capped(&mut b.title, text),
            Some(b) if b.in_snippet => push_capped(&mut b.snippet, text),
            _ => {}
        }
    }

    fn stopped(&self) -> bool {
        self.stopped
    }
}
