//! Federated search: fan-out plan, circuit breaker, cleaning and merge (plan 10.1, task P3-4).
//!
//! Pure and deterministic. There is no clock and no I/O: callers pass time in as [`Millis`] and
//! carry out the requests themselves.
//!
//! ```text
//! plan(engines, query, now)  -> Plan { calls, skipped }
//!   caller fetches each call, parses with Engine::parse
//! finish(plan, replies)      -> Merged { results, coverage, capped }
//! ```
//!
//! | Step | Rule |
//! |---|---|
//! | Plan | One call per engine, in input order, each with its own request and deadline. A repeated engine id is planned once. An engine whose breaker is open is skipped. |
//! | Deadline | A reply that arrives after its call's deadline, or never, is a timeout. Its hits are dropped. |
//! | Breaker | Closed until [`BreakerConfig::failure_threshold`] failures in a row, then open for [`BreakerConfig::open_ms`], then half open: one probe. A good probe closes it, a bad one opens it again. Timeout, error and `parser_degraded` count as failures. `refused` (the engine will not run this query) counts neither way. Each admitted call carries a [`Ticket`]. An answer with a ticket from an earlier state is ignored, so a late success cannot close a breaker that is waiting for its probe. A threshold or wait of 0 is raised to 1. |
//! | Clean | Per engine, a hit whose canonical URL repeats is dropped, and at most [`MAX_HITS`] are kept. Ranks are renumbered from 1. Non-onion and bad-checksum links never reach here: [`Hit`] cannot hold them. |
//! | Merge | Reciprocal rank fusion over engines, then mirror collapse, then the per-host cap. |
//!
//! Reciprocal rank fusion (Cormack, Clarke and Buettcher, SIGIR 2009): a URL scores the sum over
//! engines of `1 / (K + rank)`, with `K =` [`RRF_K`]. Scores are integers (`RRF_SCALE / (K + rank)`),
//! so the order does not depend on float rounding.
//!
//! Order: score, then more engines, then better best rank, then canonical URL. All fixed.
//!
//! Canonical URL ([`canonical_key`]): host, a port only if it is not the scheme default, the path
//! without a trailing `/`, and the query. The scheme is ignored. Escape hex digits are upper case.
//!
//! Mirror collapse: two results on different hosts with the same title and snippet (case and
//! white space folded) are one result. The snippet must be real (not empty, not `No description`),
//! and title and snippet together must have at least [`MIN_FINGERPRINT_CHARS`] characters. A bare
//! title never collapses. The higher scored one is shown. The others are listed as `mirrors`, and
//! their engines are added. The group takes the best score of its members, not the sum, so mirror
//! spam gains nothing.
//!
//! Per-host cap: it applies to the shown result of a group. When that host is at the cap, the first
//! mirror (by canonical URL) on a host that is not at the cap is shown instead, and the capped one
//! becomes a mirror. A host is dropped only when every host of its group is at the cap.
//!
//! Network text: a [`Link`] shows its path and query only as sanitized text. The raw URL is behind
//! [`Link::fetch_url`] and is never followed here. `Debug` of a plan, a call, a hit and a result
//! holds no host, URL, path, query or text (invariant 20).
//!
//! Limits, by design: the fingerprint is exact text. A mirror with a changed title is not found.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::engine::{
    Engine, Hit, Link, MAX_HITS, NetworkText, ParseStatus, ParsedResults, QueryError,
};
use crate::url::OnionUrl;

/// Milliseconds on a clock the caller owns.
pub type Millis = u64;

/// The constant of reciprocal rank fusion. 60 is the value from the paper.
pub const RRF_K: u64 = 60;
/// Fixed point scale of a score.
pub const RRF_SCALE: u64 = 1_000_000_000;
/// Title and snippet together must have this many characters to count as a fingerprint. The
/// snippet must also be real.
pub const MIN_FINGERPRINT_CHARS: usize = 24;

// ---------------------------------------------------------------------------------------------
// Outcomes and coverage
// ---------------------------------------------------------------------------------------------

/// What happened to one engine in one search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Empty,
    Filtered,
    ParserDegraded,
    /// The engine will not run this query. Not read, and not a failure.
    Refused,
    Timeout,
    /// Not asked: the breaker was open.
    BreakerOpen,
    /// The engine failed, or could not be asked (the query is not valid for it).
    Error,
}

impl Outcome {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Empty => "empty",
            Self::Filtered => "filtered",
            Self::ParserDegraded => "parser_degraded",
            Self::Refused => "refused",
            Self::Timeout => "timeout",
            Self::BreakerOpen => "breaker_open",
            Self::Error => "error",
        }
    }

    /// The engine answered and we could read the answer. "Nothing found" is only true then.
    pub const fn looked(self) -> bool {
        matches!(self, Self::Ok | Self::Empty | Self::Filtered)
    }

    /// Counts against the breaker.
    const fn is_failure(self) -> bool {
        matches!(self, Self::Timeout | Self::Error | Self::ParserDegraded)
    }
}

impl From<ParseStatus> for Outcome {
    fn from(s: ParseStatus) -> Self {
        match s {
            ParseStatus::Ok => Self::Ok,
            ParseStatus::Empty => Self::Empty,
            ParseStatus::Filtered => Self::Filtered,
            ParseStatus::ParserDegraded => Self::ParserDegraded,
            ParseStatus::Refused => Self::Refused,
        }
    }
}

/// One engine's record in the coverage report (plan 11.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineReport {
    pub engine: &'static str,
    pub outcome: Outcome,
    /// Hits kept from this engine after cleaning.
    pub hits: usize,
    /// Blocks the parser dropped, plus duplicates and hits past the cap.
    pub dropped: usize,
    /// Time from the plan to the reply. `None` when there was no call or no reply.
    pub elapsed_ms: Option<Millis>,
}

/// Which engines were asked and what came back.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Coverage {
    /// In plan order: asked engines first, then skipped ones.
    pub engines: Vec<EngineReport>,
}

impl Coverage {
    /// Engines that answered and were read.
    pub fn looked(&self) -> usize {
        self.engines.iter().filter(|e| e.outcome.looked()).count()
    }

    /// True when no engine could be read. An empty result list then means "could not look".
    pub fn could_not_look(&self) -> bool {
        self.looked() == 0
    }
}

// ---------------------------------------------------------------------------------------------
// Circuit breaker
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BreakerConfig {
    /// Failures in a row that open the breaker. 0 is raised to 1.
    pub failure_threshold: u32,
    /// How long it stays open. Also how long a half open probe may stay unanswered. 0 is raised
    /// to 1, so two probes can never go out in the same millisecond.
    pub open_ms: Millis,
}

impl Default for BreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: 3,
            open_ms: 120_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakerState {
    Closed {
        failures: u32,
    },
    /// No calls until `until`.
    Open {
        until: Millis,
    },
    /// One probe went out at `probe_at`. No other call until it is answered.
    HalfOpen {
        probe_at: Millis,
    },
}

/// Proof that a call was admitted, and in which state. Only an answer whose ticket is from the
/// current state moves the breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ticket {
    era: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Breaker {
    cfg: BreakerConfig,
    state: BreakerState,
    /// Counts state changes. A ticket from another era is stale.
    era: u64,
}

impl Breaker {
    pub fn new(cfg: BreakerConfig) -> Self {
        Self {
            cfg: BreakerConfig {
                failure_threshold: cfg.failure_threshold.max(1),
                open_ms: cfg.open_ms.max(1),
            },
            state: BreakerState::Closed { failures: 0 },
            era: 0,
        }
    }

    pub fn state(&self) -> BreakerState {
        self.state
    }

    /// May a call go out now? Moves an expired `Open` to `HalfOpen`: the caller's call is the probe.
    pub fn admit(&mut self, now: Millis) -> Option<Ticket> {
        match self.state {
            BreakerState::Closed { .. } => {}
            BreakerState::Open { until } if now >= until => {
                self.change(BreakerState::HalfOpen { probe_at: now });
            }
            BreakerState::Open { .. } => return None,
            // A probe nobody answered must not shut the engine out for good.
            BreakerState::HalfOpen { probe_at }
                if now.saturating_sub(probe_at) >= self.cfg.open_ms =>
            {
                self.change(BreakerState::HalfOpen { probe_at: now });
            }
            BreakerState::HalfOpen { .. } => return None,
        }
        Some(Ticket { era: self.era })
    }

    /// A call that was admitted and says nothing about the engine: it was never sent (the budget
    /// refused it), or the engine refused the query. It is neither a success nor a failure. A half
    /// open probe that ends this way goes back to open and already expired, so the next call is
    /// the probe: the engine is not shut out until `open_ms` has passed.
    pub fn release(&mut self, ticket: Ticket, now: Millis) {
        if ticket.era != self.era {
            return;
        }
        if matches!(self.state, BreakerState::HalfOpen { .. }) {
            self.change(BreakerState::Open { until: now });
        }
    }

    /// Records how a call ended, at time `now`. An answer with a stale ticket changes nothing.
    pub fn record(&mut self, ticket: Ticket, failed: bool, now: Millis) {
        if ticket.era != self.era {
            return;
        }
        match (self.state, failed) {
            (BreakerState::Closed { .. }, false) => {
                self.state = BreakerState::Closed { failures: 0 };
            }
            (BreakerState::Closed { failures }, true) => {
                let failures = failures.saturating_add(1);
                if failures >= self.cfg.failure_threshold {
                    self.open(now);
                } else {
                    self.state = BreakerState::Closed { failures };
                }
            }
            (BreakerState::HalfOpen { .. }, false) => {
                self.change(BreakerState::Closed { failures: 0 });
            }
            (BreakerState::HalfOpen { .. }, true) => self.open(now),
            (BreakerState::Open { .. }, _) => {}
        }
    }

    fn open(&mut self, now: Millis) {
        self.change(BreakerState::Open {
            until: now.saturating_add(self.cfg.open_ms),
        });
    }

    fn change(&mut self, to: BreakerState) {
        self.state = to;
        self.era += 1;
    }
}

// ---------------------------------------------------------------------------------------------
// Plan and finish
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    /// Time one engine has, from the plan.
    pub deadline_ms: Millis,
    pub breaker: BreakerConfig,
    pub max_results: usize,
    /// Most results from one host. Mirrors are not counted against it.
    pub per_host_cap: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            deadline_ms: 45_000,
            breaker: BreakerConfig::default(),
            max_results: 50,
            per_host_cap: 3,
        }
    }
}

/// One request to make.
#[derive(Clone)]
pub struct Call {
    pub engine: &'static Engine,
    /// Holds the user's query. Not shown by `Debug`.
    pub request: OnionUrl,
    pub deadline_at: Millis,
    ticket: Ticket,
}

impl core::fmt::Debug for Call {
    /// The engine id and the deadline. Not the host or the query (invariant 20).
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Call")
            .field("engine", &self.engine.id)
            .field("deadline_at", &self.deadline_at)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct Plan {
    started_at: Millis,
    pub calls: Vec<Call>,
    /// Engines not asked, with the reason.
    pub skipped: Vec<EngineReport>,
}

impl core::fmt::Debug for Plan {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Plan")
            .field("started_at", &self.started_at)
            .field("calls", &self.calls)
            .field("skipped", &self.skipped)
            .finish()
    }
}

/// Why a call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    Timeout,
    Error,
}

/// The caller's result for one call.
#[derive(Debug, Clone)]
pub struct Reply {
    pub engine: &'static str,
    /// When the reply arrived.
    pub at: Millis,
    pub result: Result<ParsedResults, Failure>,
}

/// One merged result. `title` and `snippet` are sanitized text from the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedResult {
    pub link: Link,
    pub title: NetworkText,
    pub snippet: NetworkText,
    /// Engines that returned it or a mirror of it, sorted.
    pub engines: Vec<&'static str>,
    pub score: u64,
    /// Same title and snippet on other hosts, sorted by canonical URL.
    pub mirrors: Vec<Link>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    pub results: Vec<MergedResult>,
    pub coverage: Coverage,
    /// Results left out by the per-host cap or the result limit.
    pub capped: usize,
}

/// Keeps one breaker per engine between searches.
#[derive(Debug, Clone)]
pub struct Federation {
    cfg: Config,
    breakers: BTreeMap<&'static str, Breaker>,
}

impl Federation {
    pub fn new(cfg: Config) -> Self {
        Self {
            cfg,
            breakers: BTreeMap::new(),
        }
    }

    pub fn breaker_state(&self, engine: &str) -> BreakerState {
        self.breakers
            .get(engine)
            .map_or(BreakerState::Closed { failures: 0 }, Breaker::state)
    }

    fn breaker(&mut self, engine: &'static str) -> &mut Breaker {
        let cfg = self.cfg.breaker;
        self.breakers
            .entry(engine)
            .or_insert_with(|| Breaker::new(cfg))
    }

    /// Plans one call per usable engine. Fails as a whole when the query itself is refused.
    pub fn plan(
        &mut self,
        engines: &[&'static Engine],
        query: &str,
        now: Millis,
    ) -> Result<Plan, QueryError> {
        let mut plan = Plan {
            started_at: now,
            calls: Vec::new(),
            skipped: Vec::new(),
        };
        let mut seen = BTreeSet::new();
        for &engine in engines {
            if !seen.insert(engine.id) {
                continue;
            }
            let request = match engine.request(query) {
                Ok(r) => r,
                Err(e @ (QueryError::Refused(_) | QueryError::Control)) => return Err(e),
                Err(_) => {
                    plan.skipped
                        .push(report(engine.id, Outcome::Error, 0, 0, None));
                    continue;
                }
            };
            if let Some(ticket) = self.breaker(engine.id).admit(now) {
                plan.calls.push(Call {
                    engine,
                    request,
                    deadline_at: now.saturating_add(self.cfg.deadline_ms),
                    ticket,
                });
            } else {
                plan.skipped
                    .push(report(engine.id, Outcome::BreakerOpen, 0, 0, None));
            }
        }
        Ok(plan)
    }

    /// Gives back a call from [`Federation::plan`] that was never sent. See [`Breaker::release`].
    /// Remove the call from the plan too, before the plan goes to [`Federation::finish`].
    pub fn release(&mut self, call: &Call, now: Millis) {
        self.breaker(call.engine.id).release(call.ticket, now);
    }

    /// Judges every call, updates the breakers and merges the hits.
    pub fn finish(&mut self, plan: Plan, replies: &[Reply]) -> Merged {
        let mut coverage = Coverage::default();
        let mut per_engine: Vec<Vec<Hit>> = Vec::new();
        for call in &plan.calls {
            let id = call.engine.id;
            let reply = replies.iter().find(|r| r.engine == id);
            let at = reply.map_or(call.deadline_at, |r| r.at);
            let (outcome, parsed) = match reply {
                None => (Outcome::Timeout, None),
                Some(r) if r.at > call.deadline_at => (Outcome::Timeout, None),
                Some(r) => match &r.result {
                    Err(Failure::Timeout) => (Outcome::Timeout, None),
                    Err(Failure::Error) => (Outcome::Error, None),
                    Ok(p) => (Outcome::from(p.status), Some(p)),
                },
            };
            if outcome == Outcome::Refused {
                self.breaker(id).release(call.ticket, at);
            } else {
                self.breaker(id)
                    .record(call.ticket, outcome.is_failure(), at);
            }

            let (hits, dropped) = match parsed.filter(|_| outcome == Outcome::Ok) {
                Some(p) => clean(&p.hits, p.dropped),
                None => (Vec::new(), parsed.map_or(0, |p| p.dropped)),
            };
            let elapsed = reply.map(|r| r.at.saturating_sub(plan.started_at));
            coverage
                .engines
                .push(report(id, outcome, hits.len(), dropped, elapsed));
            per_engine.push(hits);
        }
        coverage.engines.extend(plan.skipped);
        let (results, capped) = merge(&per_engine, &self.cfg);
        Merged {
            results,
            coverage,
            capped,
        }
    }
}

fn report(
    engine: &'static str,
    outcome: Outcome,
    hits: usize,
    dropped: usize,
    elapsed_ms: Option<Millis>,
) -> EngineReport {
    EngineReport {
        engine,
        outcome,
        hits,
        dropped,
        elapsed_ms,
    }
}

// ---------------------------------------------------------------------------------------------
// Cleaning and merging
// ---------------------------------------------------------------------------------------------

/// Drops repeats, keeps at most [`MAX_HITS`], renumbers ranks. Returns the hits and the drop count.
fn clean(hits: &[Hit], parser_dropped: usize) -> (Vec<Hit>, usize) {
    let mut seen = BTreeSet::new();
    let mut out: Vec<Hit> = Vec::new();
    let mut dropped = parser_dropped;
    for h in hits {
        if out.len() >= MAX_HITS || !seen.insert(canonical_key(h.link().fetch_url())) {
            dropped += 1;
            continue;
        }
        out.push(h.clone().with_rank(out.len() + 1));
    }
    (out, dropped)
}

/// The key two URLs share when they name the same page. See the module docs.
pub fn canonical_key(url: &OnionUrl) -> String {
    let (path, query) = match url.path_and_query().split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (url.path_and_query(), None),
    };
    let mut key = url.host().host().to_owned();
    if !url.has_default_port() {
        key.push(':');
        key.push_str(&url.port().to_string());
    }
    key.push_str(&upper_escapes(path.trim_end_matches('/')));
    if let Some(q) = query {
        key.push('?');
        key.push_str(&upper_escapes(q));
    }
    key
}

fn upper_escapes(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        out.push(char::from(b[i]));
        if b[i] == b'%' {
            // OnionUrl guarantees two hex digits follow.
            for d in b.iter().skip(i + 1).take(2) {
                out.push(char::from(d.to_ascii_uppercase()));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    out
}

struct Entry {
    key: String,
    link: Link,
    title: NetworkText,
    snippet: NetworkText,
    engines: BTreeSet<&'static str>,
    score: u64,
    best_rank: usize,
    /// Results with the same fingerprint on other hosts. Only a group's first entry has any.
    mirrors: Vec<Entry>,
}

fn merge(per_engine: &[Vec<Hit>], cfg: &Config) -> (Vec<MergedResult>, usize) {
    // Fusion. Engines are visited in plan order, so a tie on rank keeps the first engine's text.
    let mut by_key: BTreeMap<String, Entry> = BTreeMap::new();
    for hits in per_engine {
        for h in hits {
            let key = canonical_key(h.link().fetch_url());
            let term = RRF_SCALE / (RRF_K + h.rank() as u64);
            let e = by_key.entry(key.clone()).or_insert_with(|| Entry {
                key,
                link: h.link().clone(),
                title: h.title().clone(),
                snippet: h.snippet().clone(),
                engines: BTreeSet::new(),
                score: 0,
                best_rank: usize::MAX,
                mirrors: Vec::new(),
            });
            e.score += term;
            e.engines.insert(h.engine());
            if h.rank() < e.best_rank {
                e.best_rank = h.rank();
                e.link = h.link().clone();
                e.title = h.title().clone();
                e.snippet = h.snippet().clone();
            }
        }
    }
    let mut entries: Vec<Entry> = by_key.into_values().collect();
    entries.sort_by(order);

    // Mirror collapse. The first entry of a fingerprint is the primary.
    let mut groups: Vec<Entry> = Vec::new();
    let mut primary_of: HashMap<String, usize> = HashMap::new();
    for e in entries {
        let Some(fp) = fingerprint(&e) else {
            groups.push(e);
            continue;
        };
        match primary_of.get(&fp) {
            Some(&i) if groups[i].link.host() != e.link.host() => {
                groups[i].engines.extend(e.engines.iter().copied());
                groups[i].mirrors.push(e);
            }
            Some(_) => groups.push(e),
            None => {
                primary_of.insert(fp, groups.len());
                groups.push(e);
            }
        }
    }

    // Per-host cap, then the result limit. A capped primary hands over to a mirror on a host that
    // still has room, so a distinct host is not lost to the collapse.
    let mut per_host: HashMap<String, usize> = HashMap::new();
    let mut results = Vec::new();
    let mut capped = 0;
    for mut g in groups {
        let (score, engines) = (g.score, std::mem::take(&mut g.engines));
        let mut members = std::mem::take(&mut g.mirrors);
        members.sort_by(|a, b| a.key.cmp(&b.key));
        members.insert(0, g);
        let room =
            |m: &Entry| per_host.get(m.link.host().host()).copied().unwrap_or(0) < cfg.per_host_cap;
        let pick = members.iter().position(room);
        let (Some(i), true) = (pick, results.len() < cfg.max_results) else {
            capped += 1;
            continue;
        };
        let shown = members.remove(i);
        *per_host
            .entry(shown.link.host().host().to_owned())
            .or_insert(0) += 1;
        results.push(MergedResult {
            link: shown.link,
            title: shown.title,
            snippet: shown.snippet,
            engines: engines.into_iter().collect(),
            score,
            mirrors: members.into_iter().map(|m| m.link).collect(),
        });
    }
    (results, capped)
}

/// Score, then more engines, then better best rank, then canonical URL.
fn order(a: &Entry, b: &Entry) -> std::cmp::Ordering {
    b.score
        .cmp(&a.score)
        .then(b.engines.len().cmp(&a.engines.len()))
        .then(a.best_rank.cmp(&b.best_rank))
        .then(a.key.cmp(&b.key))
}

/// Case and white space folded title and snippet. `None` when the snippet is empty or a
/// placeholder, or when there is too little text.
fn fingerprint(e: &Entry) -> Option<String> {
    let snippet = e.snippet.as_str();
    let placeholder = snippet
        .trim_end_matches('.')
        .eq_ignore_ascii_case("no description");
    if snippet.is_empty() || placeholder {
        return None;
    }
    let chars = e.title.as_str().chars().count() + snippet.chars().count();
    (chars >= MIN_FINGERPRINT_CHARS).then(|| {
        format!(
            "{}\n{}",
            e.title.as_str().to_lowercase(),
            snippet.to_lowercase()
        )
    })
}

#[cfg(test)]
mod tests {
    //! Order tests that need scores to be equal. `clean` renumbers ranks from 1 and so cannot make
    //! them equal, but `merge` takes any rank, so these call it directly.

    use super::*;

    fn no_hits(_: &Engine, _: &[u8]) -> ParsedResults {
        ParsedResults {
            hits: Vec::new(),
            status: ParseStatus::Empty,
            dropped: 0,
        }
    }

    macro_rules! engine {
        ($name:ident, $id:expr) => {
            static $name: Engine = Engine {
                id: $id,
                name: $id,
                onion_host: "pjrglmwjsu7qorapdlfcr5btyvsyezr5gyua7ai7iriniuyflso7x3id.onion",
                default_enabled: true,
                warning: None,
                search_path: "/s",
                query_param: "q",
                min_word_letters: 1,
                max_query_chars: usize::MAX,
                max_query_words: usize::MAX,
                form: None,
                parse: no_hits,
            };
        };
    }
    engine!(E1, "e1");
    engine!(E2, "e2");

    /// Two valid generated hosts, in the order of their canonical keys.
    fn hosts() -> (&'static str, &'static str) {
        let a = "kkfkb37tvk6qhf5hlxprk75fysugp2xgig5bgxi73ojraqeg5efkbqqd.onion";
        let b = "l2vrj5uvk3kptzwhvtsidrcdmfixn2prlyspekycustdjdi6maqmreid.onion";
        if a < b { (a, b) } else { (b, a) }
    }

    fn hit(e: &Engine, host: &str, rank: usize) -> Hit {
        Hit::new(e, &format!("http://{host}/"), "t", "", rank).unwrap()
    }

    fn first_host(per_engine: &[Vec<Hit>]) -> String {
        let (results, _) = merge(per_engine, &Config::default());
        results[0].link.host().host().to_owned()
    }

    #[test]
    fn more_engines_win_an_equal_score() {
        // rank 0 once and rank 60 twice both give 1e9/60 and 2 * (1e9/120), which are equal.
        assert_eq!(RRF_SCALE / RRF_K, 2 * (RRF_SCALE / (RRF_K + 60)));
        let (low, high) = hosts();
        // The URL with the lower key is on one engine, the other is on two. Keys alone would put
        // `low` first.
        let per_engine = [
            vec![hit(&E1, low, 0), hit(&E1, high, 60)],
            vec![hit(&E2, high, 60)],
        ];
        let (results, _) = merge(&per_engine, &Config::default());
        assert_eq!(results[0].score, results[1].score);
        assert_eq!(results[0].link.host().host(), high);
        assert_eq!(first_host(&per_engine), high);
    }

    #[test]
    fn a_better_best_rank_wins_an_equal_score_and_an_equal_engine_count() {
        // Neighbouring ranks far out share one integer term.
        let r = (0..200_000_usize)
            .find(|&r| RRF_SCALE / (RRF_K + r as u64) == RRF_SCALE / (RRF_K + r as u64 + 1))
            .unwrap();
        let (low, high) = hosts();
        // `high` has the better rank, `low` the better key.
        let per_engine = [vec![hit(&E1, high, r), hit(&E1, low, r + 1)]];
        let (results, _) = merge(&per_engine, &Config::default());
        assert_eq!(results[0].score, results[1].score);
        assert_eq!(results[0].link.host().host(), high);
    }

    #[test]
    fn the_canonical_url_is_the_last_tie_break() {
        let (low, high) = hosts();
        let per_engine = [vec![hit(&E1, high, 1)], vec![hit(&E2, low, 1)]];
        assert_eq!(first_host(&per_engine), low);
    }
}
