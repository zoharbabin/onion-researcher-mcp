//! The coverage report of a hunt (plan 11.3, task P4-6).
//!
//! "Nothing found" and "could not look" are never the same output. [`HuntCoverage`] records every
//! source a hunt tried, and the counts come from that list, so they cannot disagree with it.
//! Engines are the [`federation::Coverage`] of the search that fed the hunt.
//!
//! | Part | Local or remote | Counts as answered when |
//! |---|---|---|
//! | [`SourceKind::Catalog`], [`SourceKind::Index`] | local | the source was read |
//! | [`SourceKind::Site`] | remote | the page was fetched and read |
//! | an engine | remote | its outcome is `ok`, `empty` or `filtered` (`Outcome::looked`) |
//!
//! A source that failed has a typed [`FailReason`]. A page that was fetched and then not read
//! (`parser_degraded`) is a failure, not an answer. [`Status::Fetched`] is never a failure: it is
//! recorded as an answer.
//!
//! # Verdict
//!
//! [`HuntCoverage::verdict`] is the rule of [`search::verdict`] over these counts. With no
//! finding:
//!
//! | Remote parts tried | Remote parts answered | Local parts answered | Verdict |
//! |---|---|---|---|
//! | 0 | | 0 | `could_not_look` |
//! | 0 | | 1 or more | `nothing_found` |
//! | 1 or more | 0 | any | `could_not_look` |
//! | 1 or more | 1 or more | any | `nothing_found` |
//!
//! A local source that was read does not turn a failed remote part into "nothing found".
//! [`HuntCoverage::remote_state`] says how much of the remote part was read, so a
//! `nothing_found` after one failed source shows as `partly_read`.
//!
//! # Outcome of a hunt
//!
//! A hunt answers with [`HuntOutcome`], which has one value more than the verdict:
//! `partly_read`. A hunt reads a list of sources and "nothing found" is a claim about all of them.
//! With no finding:
//!
//! | Sources | Outcome |
//! |---|---|
//! | none was read | `could_not_look` |
//! | every listed source was tried, read, and read in full | `nothing_found` |
//! | some were read, and some failed, were cut, or were not tried ([`HuntCoverage::set_not_tried`]) | `partly_read` |
//!
//! A source that was never tried (cut by the source cap, or left out because the engagement ended
//! during the run) counts as asked and not read, so [`HuntCoverage::remote_state`] is never
//! `all_read` while [`HuntCoverage::not_tried`] is above 0. A page that was read and then cut
//! also keeps `remote_state` below `all_read`.
//!
//! The JSON ([`HuntCoverage::to_json`]) always carries the outcome, the counts, every failure with
//! its reason, and every engine with its outcome. The empty outcomes therefore never give the
//! same text.

use crate::audit::HostHash;
use crate::federation::{self, Outcome};
use crate::json::{self, Obj};
use crate::search::{self, RemoteState, Sources, Verdict};
use crate::status::Status;

/// What a hunt read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceKind {
    Catalog,
    Index,
    Site,
}

impl SourceKind {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Catalog => "catalog",
            Self::Index => "index",
            Self::Site => "site",
        }
    }

    const fn is_local(self) -> bool {
        matches!(self, Self::Catalog | Self::Index)
    }
}

/// Why a source did not answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailReason {
    /// The request ended with this status. `Status::Fetched` is not a failure.
    Status(Status),
    /// The page came back and the parser could not read it.
    ParserDegraded,
    /// The breaker of the source was open, so it was not asked.
    BreakerOpen,
    /// A budget stopped the request.
    Budget,
}

impl FailReason {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Status(s) => s.code(),
            Self::ParserDegraded => "parser_degraded",
            Self::BreakerOpen => "breaker_open",
            Self::Budget => "budget_exhausted",
        }
    }
}

/// The result for one source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceOutcome {
    /// Read. `parser_warnings` counts parts the parser skipped.
    Answered {
        parser_warnings: u32,
    },
    Failed(FailReason),
}

impl SourceOutcome {
    /// A failure with `Status::Fetched` is an answer.
    const fn normalized(self) -> Self {
        match self {
            Self::Failed(FailReason::Status(Status::Fetched)) => {
                Self::Answered { parser_warnings: 0 }
            }
            other => other,
        }
    }

    const fn answered(self) -> bool {
        matches!(self, Self::Answered { .. })
    }
}

/// One source in the report. The host is a keyed hash, never a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceReport {
    pub kind: SourceKind,
    pub host: Option<HostHash>,
    pub outcome: SourceOutcome,
}

/// What a hunt says when it ends. See the module docs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HuntOutcome {
    Results,
    NothingFound,
    PartlyRead,
    CouldNotLook,
}

impl HuntOutcome {
    pub const ALL: [HuntOutcome; 4] = [
        Self::Results,
        Self::NothingFound,
        Self::PartlyRead,
        Self::CouldNotLook,
    ];

    /// Fixed code, safe to log and to show.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Results => "results",
            Self::NothingFound => "nothing_found",
            Self::PartlyRead => "partly_read",
            Self::CouldNotLook => "could_not_look",
        }
    }
}

/// Everything a hunt tried. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HuntCoverage {
    sources: Vec<SourceReport>,
    engines: federation::Coverage,
    /// Sources the hunt listed and never tried.
    not_tried: usize,
}

impl HuntCoverage {
    pub fn new(engines: federation::Coverage) -> Self {
        Self {
            sources: Vec::new(),
            engines,
            not_tried: 0,
        }
    }

    /// Sources that were listed and not tried: cut by the cap, or left out when the run stopped.
    pub fn set_not_tried(&mut self, n: usize) {
        self.not_tried = n;
    }

    pub fn not_tried(&self) -> usize {
        self.not_tried
    }

    /// True when every listed source was tried, read, and read in full, and at least one was
    /// listed. The only state in which an empty result may say `nothing_found`.
    pub fn is_whole(&self) -> bool {
        self.answered() > 0
            && self.failed() == 0
            && self.not_tried == 0
            && self.parser_warnings() == 0
    }

    /// Records one source. Call it once for every source the hunt tried.
    pub fn record(&mut self, kind: SourceKind, host: Option<HostHash>, outcome: SourceOutcome) {
        self.sources.push(SourceReport {
            kind,
            host,
            outcome: outcome.normalized(),
        });
    }

    pub fn sources(&self) -> &[SourceReport] {
        &self.sources
    }

    pub fn engines(&self) -> &federation::Coverage {
        &self.engines
    }

    /// Sources and engines the hunt tried, including those it skipped.
    pub fn tried(&self) -> usize {
        self.sources.len() + self.engines.engines.len()
    }

    pub fn answered(&self) -> usize {
        self.sources.iter().filter(|s| s.outcome.answered()).count() + self.engines.looked()
    }

    pub fn failed(&self) -> usize {
        self.tried() - self.answered()
    }

    /// Parts the parsers skipped on answered sources, and engines whose parser degraded.
    pub fn parser_warnings(&self) -> usize {
        let from_sources: usize = self
            .sources
            .iter()
            .map(|s| match s.outcome {
                SourceOutcome::Answered { parser_warnings } => parser_warnings as usize,
                SourceOutcome::Failed(_) => 0,
            })
            .sum();
        let degraded = self
            .engines
            .engines
            .iter()
            .filter(|e| e.outcome == Outcome::ParserDegraded)
            .count();
        from_sources + degraded
    }

    fn counts(&self) -> Sources {
        let local = |s: &&SourceReport| s.kind.is_local();
        let remote = |s: &&SourceReport| !s.kind.is_local();
        let answered = |s: &&SourceReport| s.outcome.answered();
        Sources {
            catalogs_read: self.sources.iter().filter(local).filter(answered).count(),
            remote_asked: self.sources.iter().filter(remote).count()
                + self.engines.engines.len()
                + self.not_tried,
            remote_read: self.sources.iter().filter(remote).filter(answered).count()
                + self.engines.looked(),
        }
    }

    /// How much of the remote part was read. A source that was read and cut keeps it below
    /// `all_read`.
    pub fn remote_state(&self) -> RemoteState {
        match self.counts().remote_state() {
            RemoteState::AllRead if self.parser_warnings() > 0 => RemoteState::PartlyRead,
            other => other,
        }
    }

    /// The answer of the search rule for `findings` findings. A hunt uses [`Self::outcome`].
    pub fn verdict(&self, findings: usize) -> Verdict {
        search::verdict(findings, self.counts())
    }

    /// The answer of the hunt for `findings` findings. See the module docs.
    pub fn outcome(&self, findings: usize) -> HuntOutcome {
        match self.verdict(findings) {
            Verdict::Results => HuntOutcome::Results,
            Verdict::CouldNotLook => HuntOutcome::CouldNotLook,
            Verdict::NothingFound if self.is_whole() => HuntOutcome::NothingFound,
            Verdict::NothingFound => HuntOutcome::PartlyRead,
        }
    }

    /// One line of JSON. See the module docs.
    pub fn to_json(&self, findings: usize) -> String {
        let mut s = String::with_capacity(512);
        let mut o = Obj::new(&mut s);
        json::push_string(o.key("verdict"), self.outcome(findings).code());
        o.key("findings").push_str(&findings.to_string());
        json::push_string(o.key("remote"), self.remote_state().code());
        let mut c = Obj::new(o.key("sources"));
        c.key("tried").push_str(&self.tried().to_string());
        c.key("answered").push_str(&self.answered().to_string());
        c.key("failed").push_str(&self.failed().to_string());
        c.key("not_tried").push_str(&self.not_tried.to_string());
        let list = c.key("failures");
        list.push('[');
        let failures = self.sources.iter().filter_map(|s| match s.outcome {
            SourceOutcome::Failed(r) => Some((s, r)),
            SourceOutcome::Answered { .. } => None,
        });
        for (i, (src, reason)) in failures.enumerate() {
            if i > 0 {
                list.push(',');
            }
            let mut f = Obj::new(list);
            json::push_string(f.key("kind"), src.kind.code());
            match src.host {
                Some(h) => json::push_string(f.key("host"), &h.to_hex()),
                None => f.key("host").push_str("null"),
            }
            json::push_string(f.key("reason"), reason.code());
            f.end();
        }
        list.push(']');
        c.end();
        let list = o.key("engines");
        list.push('[');
        for (i, e) in self.engines.engines.iter().enumerate() {
            if i > 0 {
                list.push(',');
            }
            let mut x = Obj::new(list);
            json::push_string(x.key("engine"), e.engine);
            json::push_string(x.key("outcome"), e.outcome.code());
            x.key("hits").push_str(&e.hits.to_string());
            x.end();
        }
        list.push(']');
        o.key("parser_warnings")
            .push_str(&self.parser_warnings().to_string());
        o.end();
        s
    }
}

#[cfg(test)]
mod tests;
