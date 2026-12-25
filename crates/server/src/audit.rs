//! The audit trail sink. Plan section 14.
//!
//! Writes the hash-chained lines of `core::audit` to a sink, which is stderr in
//! production. stdout is the MCP channel and never carries an audit line.
//!
//! Every audit line is exactly the JSON text that is hashed, and it starts with
//! [`LINE_PREFIX`]. Nothing else the server writes starts that way, so a reader
//! can tell audit lines from diagnostics without guessing. At a clean shutdown
//! the server writes one more plain line with the final chain head
//! ([`head_line`]). The verifier uses it to catch a change to the last line.
//!
//! What can reach a line: enums, integers, fixed-width hashes and fixed reason
//! codes. A host appears only as a keyed hash. The key is 32 bytes from
//! `/dev/urandom`, held in memory for the life of the process and never
//! written anywhere. Hashes therefore match only inside one run (invariant 20).
//!
//! A write error on the sink is ignored: the server has nowhere else to report
//! it, and the chain on the next line would show the gap.
//!
//! The log also keeps the first [`MAX_KEPT_LINES`] lines in memory, so `onion_report` can build a
//! report of this session without a file (invariant 10: the server writes nothing to disk). The
//! copy is the same text as the sink gets. Lines past the cap are counted, not kept.

use std::io::Write;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use onion_researcher_core::audit::{
    AuditKey, Chain, ConfigBinding, DeclaredFact, DenylistFact, Digest, Event, FindingFact,
    HostHash, HuntFact, Kind, Reason, RedactionFact, Sealed, SearchFact, SessionId, SourceFact,
    Tool,
};
use onion_researcher_core::budget::Left;
use onion_researcher_core::policy::Mode;
use onion_researcher_core::selfcheck::Results;
use onion_researcher_core::status::Status;

use crate::hex::random_array;

/// Most lines the log keeps in memory for a report. About 6 MiB at the usual line length.
pub const MAX_KEPT_LINES: usize = 10_000;

/// Every audit line starts with this text.
pub const LINE_PREFIX: &str = "{\"seq\":";

const HEAD_LINE_LABEL: &str = ": audit chain head ";

/// Unix time in milliseconds. Production reads the system clock. Tests pass a fixed one.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The system clock. A clock before 1970 reads as 0.
pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
    })
}

/// The plain line written after `session_end`: `<server name>: audit chain head <64 hex>`.
pub fn head_line(head: &Digest) -> String {
    format!(
        "{}{HEAD_LINE_LABEL}{}",
        env!("CARGO_PKG_NAME"),
        head.to_hex()
    )
}

/// Reads a line written by [`head_line`]. `Some(None)` is a line that has the
/// label but no valid digest. `None` is any other line.
pub fn parse_head_line(line: &str) -> Option<Option<Digest>> {
    let rest = line.strip_prefix(env!("CARGO_PKG_NAME"))?;
    let hex = rest.strip_prefix(HEAD_LINE_LABEL)?;
    Some(Digest::from_hex(hex))
}

/// What a finished call tells the audit trail. Built by the tool, so the trail
/// holds only values the tool chose, never request or page text.
#[derive(Debug, Default)]
pub struct Facts {
    /// Normalized host of the requested URL. Only its keyed hash is written.
    pub host: Option<String>,
    pub status: Option<Status>,
    pub reason: Option<&'static str>,
    pub bytes: Option<u64>,
    /// Dials of a fetch: retries, redirect hops and the `second_fetch` request included. Equal to
    /// the budget charge, except for a call that a breaker stopped before its first dial (the
    /// budget charged 1, this is 0; so is a fetch whose wait for the limiter hit the deadline before
    /// the first dial). 0 for a call refused before any dial. Set by `onion_fetch`,
    /// `onion_search` (the engine requests) and `onion_verify` (its own certificate look, not the
    /// file reads that write their own lines). `None` for a tool that never dials.
    pub attempts: Option<u32>,
    /// Redirect hops of a fetch that were followed. Set by `onion_fetch` only.
    pub redirects: Option<u32>,
    pub content: Option<Digest>,
    pub budget: Option<Left>,
    /// Counts per class and the level. No text.
    pub redaction: Option<RedactionFact>,
    /// What a search did: verdict, counts and one outcome code per engine. No text.
    pub search: Option<SearchFact>,
    /// The engagement, mode and subject of a hunt, and its result on the hunt's own line.
    pub hunt: Option<HuntFact>,
    /// Hosts of this call that are on the abuse denylist while the mode is `tag`. Each one gets a
    /// `denylist_tagged` event before the line of the call. Only keyed hashes are written.
    pub denylisted: Vec<String>,
}

struct Inner {
    chain: Chain,
    sink: Box<dyn Write + Send>,
    /// The first lines of the chain, from the start.
    kept: Vec<String>,
    not_kept: u64,
}

/// The lines of this session kept in memory, with the head of the whole chain.
#[derive(Debug)]
pub struct Trail {
    /// The first lines, from the start event. Each one verifies in order.
    pub lines: Vec<String>,
    /// Lines written after the cap and not kept.
    pub not_kept: u64,
    /// The head after the last line written, kept or not.
    pub head: Digest,
}

pub struct AuditLog {
    key: AuditKey,
    session: SessionId,
    clock: Clock,
    inner: Mutex<Inner>,
}

impl AuditLog {
    /// A log with a fresh key and session label from `/dev/urandom`.
    pub fn from_os(clock: Clock, sink: Box<dyn Write + Send>) -> Result<Self, String> {
        let key = random_array::<32>()?;
        let session = random_array::<8>()?;
        Ok(Self::new(
            AuditKey::from_bytes(key),
            SessionId::from_bytes(session),
            clock,
            sink,
        ))
    }

    pub fn new(
        key: AuditKey,
        session: SessionId,
        clock: Clock,
        sink: Box<dyn Write + Send>,
    ) -> Self {
        AuditLog {
            key,
            session,
            clock,
            inner: Mutex::new(Inner {
                chain: Chain::new(),
                sink,
                kept: Vec::new(),
                not_kept: 0,
            }),
        }
    }

    /// The clock, so the build age is judged against the same time as the events.
    pub fn clock(&self) -> Clock {
        Arc::clone(&self.clock)
    }

    /// Now, in Unix milliseconds.
    pub fn now_ms(&self) -> u64 {
        (self.clock)()
    }

    /// The hash of the last line written, or the genesis value for an empty log.
    pub fn head(&self) -> Digest {
        self.lock().chain.head()
    }

    /// The lines kept so far, and the head of the chain. Taken under the lock, so the lines and
    /// the head agree.
    pub fn trail(&self) -> Trail {
        let inner = self.lock();
        Trail {
            lines: inner.kept.clone(),
            not_kept: inner.not_kept,
            head: inner.chain.head(),
        }
    }

    /// Appends one event. `fill` sets its fields. The line is written while the
    /// lock is held, so the order in the sink is the order in the chain.
    pub fn record(&self, kind: Kind, fill: impl FnOnce(&mut Event)) {
        self.record_sealed(kind, fill, |_, _| None);
    }

    /// [`AuditLog::record`] with the `sealed` field of a `subject_declared` line. `seal` gets the
    /// session label and the sequence number of the line, read under the lock, so the number is
    /// the real position of the line in the chain.
    fn record_sealed(
        &self,
        kind: Kind,
        fill: impl FnOnce(&mut Event),
        seal: impl FnOnce(&str, u64) -> Option<Sealed>,
    ) {
        let mut event = Event::new(self.now_ms(), self.session, kind);
        fill(&mut event);
        let mut inner = self.lock();
        let sealed = seal(&self.session.to_hex(), inner.chain.next_seq());
        let line = inner.chain.append_sealed(&event, sealed.as_ref());
        // The sink is flushed per line: a crash must not lose the tail.
        let _ = writeln!(inner.sink, "{line}").and_then(|()| inner.sink.flush());
        if inner.kept.len() < MAX_KEPT_LINES {
            inner.kept.push(line);
        } else {
            inner.not_kept = inner.not_kept.saturating_add(1);
        }
    }

    pub fn config_bound(&self, mode: Mode, config: ConfigBinding) {
        self.start(mode, config, None);
    }

    /// The start event: the config bindings and the denylist snapshot.
    pub fn start(&self, mode: Mode, config: ConfigBinding, denylist: Option<DenylistFact>) {
        self.record(Kind::ConfigBound, |e| {
            e.mode = Some(mode);
            e.config = Some(config);
            e.denylist = denylist;
        });
    }

    /// One event for one finished call. A refusal gets kind `refusal`, anything
    /// else `tool_call`.
    pub fn call(&self, tool: Tool, mode: Mode, facts: Facts) {
        let kind = match facts.status {
            Some(
                Status::RefusedPolicy
                | Status::RefusedDenylist
                | Status::RefusedOutboundSecret
                | Status::RefusedScope
                | Status::ApprovalRequired,
            ) => Kind::Refusal,
            _ => Kind::ToolCall,
        };
        self.finish_call(kind, tool, mode, facts);
    }

    /// A call that was refused before it ran: bad arguments, an unknown tool,
    /// a stale build. `tool` is `None` when the name is not one of ours.
    pub fn refused(&self, tool: Option<Tool>, mode: Mode, reason: &'static str) {
        self.record(Kind::Refusal, |e| {
            e.tool = tool;
            e.mode = Some(mode);
            e.reason = Some(Reason::new(reason));
        });
    }

    fn finish_call(&self, kind: Kind, tool: Tool, mode: Mode, facts: Facts) {
        for h in &facts.denylisted {
            self.denylist_tagged(tool, mode, h);
        }
        let host = facts.host.as_deref().map(|h| HostHash::new(&self.key, h));
        self.record(kind, |e| {
            e.tool = Some(tool);
            e.mode = Some(mode);
            e.host = host;
            e.status = facts.status;
            e.reason = facts.reason.map(Reason::new);
            e.bytes = facts.bytes;
            e.attempts = facts.attempts;
            e.redirects = facts.redirects;
            e.content = facts.content;
            e.budget = facts.budget;
            e.redaction = facts.redaction;
            e.search = facts.search;
            e.hunt = facts.hunt;
        });
    }

    /// The keyed hash of `host`, as the audit lines of this run write it. A hunt puts the same
    /// hash on its findings and its coverage report, so a reader can match them to the lines.
    pub fn host_hash(&self, host: &str) -> HostHash {
        HostHash::new(&self.key, host)
    }

    /// The id of a group of signed mirrors: a keyed hash of the member hashes, under the same key
    /// as [`AuditLog::host_hash`]. It is never the hash of a host.
    pub fn mirror_group_id(&self, members: &[HostHash]) -> HostHash {
        HostHash::of_group(&self.key, members)
    }

    /// How one source of a hunt ended, with its grade. `host` is the keyed hash of the source.
    pub fn hunt_source(&self, mode: Mode, host: HostHash, hunt: HuntFact, source: SourceFact) {
        self.record(Kind::HuntSource, |e| {
            e.tool = Some(Tool::Hunt);
            e.mode = Some(mode);
            e.host = Some(host);
            e.hunt = Some(hunt);
            e.source = Some(source);
        });
    }

    /// An agent declared a subject (control ENG-07). Written when the subject is made, before the
    /// first hunt line of it. Ids, codes, a depth and the note MAC prefix: no value, no note text.
    /// The one more field is `sealed` (P8-11): `seal` gets the session label and the sequence
    /// number of the line and gives the encrypted copy of the values, or the code that says there
    /// is none. It is the only place a value is written, and only encrypted.
    pub fn subject_declared(
        &self,
        mode: Mode,
        fact: DeclaredFact,
        seal: impl FnOnce(&str, u64) -> Sealed,
    ) {
        self.record_sealed(
            Kind::SubjectDeclared,
            |e| {
                e.tool = Some(Tool::Hunt);
                e.mode = Some(mode);
                e.declared = Some(fact);
            },
            |session, seq| Some(seal(session, seq)),
        );
    }

    /// One finding of a hunt. `host` is the keyed hash of the host that served the page.
    pub fn hunt_finding(&self, mode: Mode, host: HostHash, hunt: HuntFact, finding: FindingFact) {
        self.record(Kind::HuntFinding, |e| {
            e.tool = Some(Tool::Hunt);
            e.mode = Some(mode);
            e.host = Some(host);
            e.hunt = Some(hunt);
            e.finding = Some(finding);
        });
    }

    /// A decision of the whole session, not about one host, such as the denylist mode at start.
    /// `reason` is a fixed code.
    pub fn session_decision(&self, mode: Mode, reason: &'static str) {
        self.record(Kind::PolicyDecision, |e| {
            e.mode = Some(mode);
            e.reason = Some(Reason::new(reason));
        });
    }

    /// A decision about the data of one engagement. Only the keyed hash of `id` is written.
    pub fn engagement_decision(&self, mode: Mode, id: &str, reason: &'static str) {
        let hash = HostHash::of_engagement(&self.key, id);
        self.record(Kind::PolicyDecision, |e| {
            e.mode = Some(mode);
            e.engagement_id = Some(hash);
            e.reason = Some(Reason::new(reason));
        });
    }

    /// A call touched a host that is on the abuse denylist, and the mode is `tag`, so it was not
    /// refused. Written before the line of the call. Only the keyed hash of `host` is written.
    pub fn denylist_tagged(&self, tool: Tool, mode: Mode, host: &str) {
        self.policy_decision(tool, mode, host, crate::denylist::TAGGED);
    }

    /// A policy decision about a host: an approval asked, granted or declined. Only the keyed
    /// hash of `host` is written. `reason` is a fixed code.
    pub fn policy_decision(&self, tool: Tool, mode: Mode, host: &str, reason: &'static str) {
        let hash = HostHash::new(&self.key, host);
        self.record(Kind::PolicyDecision, |e| {
            e.tool = Some(tool);
            e.mode = Some(mode);
            e.host = Some(hash);
            e.reason = Some(Reason::new(reason));
        });
    }

    /// A body of an evidence record was read through `resources/read`: raw bytes left the
    /// server. Only the keyed hash of `host`, the compressed size and a fixed code are written,
    /// never the URI. Nothing is charged to the budget.
    pub fn evidence_read(&self, mode: Mode, host: &str, bytes: u64) {
        let hash = HostHash::new(&self.key, host);
        self.record(Kind::PolicyDecision, |e| {
            e.tool = Some(Tool::Fetch);
            e.mode = Some(mode);
            e.host = Some(hash);
            e.reason = Some(Reason::new("evidence_body_read"));
            e.bytes = Some(bytes);
        });
    }

    /// A policy fact with no host, such as `open` mode being on. `reason` is a fixed code.
    pub fn policy_fact(&self, mode: Mode, reason: &'static str) {
        self.record(Kind::PolicyDecision, |e| {
            e.mode = Some(mode);
            e.reason = Some(Reason::new(reason));
        });
    }

    /// The build age crossed a limit. `reason` is a fixed code.
    pub fn staleness(&self, mode: Mode, reason: &'static str) {
        self.record(Kind::Staleness, |e| {
            e.mode = Some(mode);
            e.reason = Some(Reason::new(reason));
        });
    }

    /// A remote search engine is on. `engine` is its fixed id. Written once per engine at start,
    /// and only in a mode where search runs.
    pub fn engine_enabled(&self, mode: Mode, engine: &'static str) {
        self.record(Kind::EngineEnabled, |e| {
            e.mode = Some(mode);
            e.reason = Some(Reason::new(engine));
        });
    }

    /// The self-check at start, or a change of the Tor canary. `results` holds
    /// the state of every item and `reason` is a fixed code.
    pub fn self_check(&self, mode: Mode, results: Results, reason: &'static str) {
        self.record(Kind::SelfCheck, |e| {
            e.mode = Some(mode);
            e.reason = Some(Reason::new(reason));
            e.checks = Some(results);
        });
    }

    /// Clean shutdown: `session_end`, then the plain head line.
    pub fn end(&self, mode: Mode) {
        self.record(Kind::SessionEnd, |e| e.mode = Some(mode));
        let mut inner = self.lock();
        let line = head_line(&inner.chain.head());
        let _ = writeln!(inner.sink, "{line}").and_then(|()| inner.sink.flush());
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;

    /// A sink the test can read back.
    #[derive(Clone, Default)]
    pub struct SharedBuf(pub Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl SharedBuf {
        pub fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
                .into_owned()
        }

        pub fn lines(&self) -> Vec<String> {
            self.text().lines().map(str::to_owned).collect()
        }
    }

    /// A clock that returns what `at` holds.
    pub fn fixed_clock(ms: Arc<std::sync::atomic::AtomicU64>) -> Clock {
        Arc::new(move || ms.load(std::sync::atomic::Ordering::SeqCst))
    }

    pub fn log(buf: &SharedBuf, clock: Clock) -> AuditLog {
        AuditLog::new(
            AuditKey::from_bytes([9; 32]),
            SessionId::from_bytes([1; 8]),
            clock,
            Box::new(buf.clone()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{SharedBuf, fixed_clock, log};
    use super::*;
    use onion_researcher_core::audit::verify;
    use std::sync::atomic::AtomicU64;

    fn new_log() -> (AuditLog, SharedBuf) {
        let buf = SharedBuf::default();
        let l = log(&buf, fixed_clock(Arc::new(AtomicU64::new(5_000))));
        (l, buf)
    }

    #[test]
    fn lines_start_with_the_prefix_and_verify_to_the_head() {
        let (l, buf) = new_log();
        l.config_bound(Mode::Strict, ConfigBinding::default());
        l.call(
            Tool::Fetch,
            Mode::Strict,
            Facts {
                host: Some("x.onion".into()),
                status: Some(Status::Fetched),
                bytes: Some(10),
                ..Facts::default()
            },
        );
        l.end(Mode::Strict);
        let lines = buf.lines();
        assert_eq!(lines.len(), 4);
        for line in &lines[..3] {
            assert!(line.starts_with(LINE_PREFIX), "{line}");
        }
        assert!(!lines[3].starts_with(LINE_PREFIX));
        let head = verify(lines[..3].iter().map(String::as_str)).unwrap();
        assert_eq!(parse_head_line(&lines[3]), Some(Some(head)));
        assert_eq!(l.head(), head);
    }

    #[test]
    fn a_refused_status_is_a_refusal_event_and_the_rest_are_tool_calls() {
        let (l, buf) = new_log();
        for status in [
            Status::Fetched,
            Status::RefusedPolicy,
            Status::RefusedOutboundSecret,
            Status::Timeout,
            Status::TorUnavailable,
            Status::RefusedDenylist,
            Status::ApprovalRequired,
        ] {
            l.call(
                Tool::Fetch,
                Mode::Strict,
                Facts {
                    status: Some(status),
                    ..Facts::default()
                },
            );
        }
        let kinds: Vec<bool> = buf
            .lines()
            .iter()
            .map(|l| l.contains("\"kind\":\"refusal\""))
            .collect();
        assert_eq!(kinds, [false, true, true, false, false, true, true]);
    }

    #[test]
    fn the_memory_keeps_the_first_lines_and_counts_the_rest_against_the_whole_chain() {
        let (l, buf) = new_log();
        l.config_bound(Mode::Strict, ConfigBinding::default());
        let extra = 25;
        for _ in 0..(MAX_KEPT_LINES + extra - 1) {
            l.refused(Some(Tool::Fetch), Mode::Strict, "bad_arguments");
        }
        let t = l.trail();
        assert_eq!(t.lines.len(), MAX_KEPT_LINES);
        assert_eq!(t.not_kept, extra as u64);
        // The kept lines are the first lines of the sink, and the head is that of the whole chain.
        assert_eq!(t.lines[..], buf.lines()[..MAX_KEPT_LINES]);
        assert_eq!(t.head, l.head());
        assert!(verify(buf.lines().iter().map(String::as_str)).is_ok());
        let prefix =
            onion_researcher_core::audit::verify_prefix(t.lines.iter().map(String::as_str));
        assert!(prefix.error.is_none());
        assert_ne!(prefix.head, t.head, "the kept lines stop before the head");
    }

    #[test]
    fn the_host_appears_only_as_a_keyed_hash() {
        let host = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
        let (l, buf) = new_log();
        l.call(
            Tool::Fetch,
            Mode::Strict,
            Facts {
                host: Some(host.into()),
                status: Some(Status::Fetched),
                ..Facts::default()
            },
        );
        let text = buf.text();
        assert!(!text.contains(".onion") && !text.contains("abcdefgh"));
        let want = HostHash::new(&AuditKey::from_bytes([9; 32]), host);
        let other_key = HostHash::new(&AuditKey::from_bytes([8; 32]), host);
        assert_ne!(want, other_key);
        // Only the 16-hex hash of the right key is in the line.
        let mut probe = Event::new(5_000, SessionId::from_bytes([1; 8]), Kind::ToolCall);
        probe.host = Some(want);
        let line = Chain::new().append(&probe);
        let hash = line.split("\"host\":\"").nth(1).unwrap().get(..16).unwrap();
        assert!(text.contains(hash));
    }

    #[test]
    fn a_policy_decision_holds_the_keyed_host_hash_and_a_code_only() {
        let host = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion";
        let (l, buf) = new_log();
        l.policy_decision(Tool::Fetch, Mode::Discover, host, "approval_asked");
        l.policy_fact(Mode::Open, "open_mode_on");
        let lines = buf.lines();
        assert!(
            lines[0].contains("\"kind\":\"policy_decision\""),
            "{}",
            lines[0]
        );
        assert!(lines[0].contains("\"tool\":\"onion_fetch\""));
        assert!(lines[0].contains("\"mode\":\"discover\""));
        assert!(lines[0].contains("\"reason\":\"approval_asked\""));
        assert!(lines[0].contains("\"host\":\""));
        assert!(!buf.text().contains(".onion") && !buf.text().contains("abcdefgh"));
        assert!(lines[1].contains("\"reason\":\"open_mode_on\"") && !lines[1].contains("\"host\""));
    }

    #[test]
    fn an_evidence_read_holds_the_keyed_hash_of_its_host_the_exact_reason_and_the_bytes() {
        let hosts = [
            "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion",
            "zyxwvutsrqponmlkjihgfedcba765432zyxwvutsrqponmlkjihgfedc.onion",
        ];
        let (l, buf) = new_log();
        l.evidence_read(Mode::Strict, hosts[0], 1234);
        l.evidence_read(Mode::Strict, hosts[1], 5);
        let text = buf.text();
        assert!(!text.contains(".onion") && !text.contains("abcdefgh"));
        let key = AuditKey::from_bytes([9; 32]);
        let mut seen = Vec::new();
        for ((line, host), bytes) in buf.lines().iter().zip(hosts).zip([1234u64, 5]) {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["kind"], "policy_decision");
            assert_eq!(v["tool"], "onion_fetch");
            assert_eq!(v["mode"], "strict");
            assert_eq!(v["reason"], "evidence_body_read");
            assert_eq!(v["bytes"], bytes);
            // The hash of the right key and the right host, written as the other lines write it.
            let mut probe = Event::new(5_000, SessionId::from_bytes([1; 8]), Kind::ToolCall);
            probe.host = Some(HostHash::new(&key, host));
            let want: serde_json::Value =
                serde_json::from_str(&Chain::new().append(&probe)).unwrap();
            assert_eq!(v["host"], want["host"], "{host}");
            assert_eq!(v["host"].as_str().unwrap().len(), 16);
            seen.push(v["host"].clone());
        }
        assert_ne!(seen[0], seen[1], "the hash follows the host");
    }

    #[test]
    fn an_invalid_reason_code_cannot_break_out_of_its_string() {
        let (l, buf) = new_log();
        l.refused(Some(Tool::Fetch), Mode::Strict, "bad\",\"x\":\"y");
        let text = buf.text();
        assert!(text.contains("\"reason\":\"invalid_reason\""), "{text}");
    }

    #[test]
    fn head_line_round_trips_and_rejects_other_text() {
        let d = Digest::sha256(b"x");
        assert_eq!(parse_head_line(&head_line(&d)), Some(Some(d)));
        assert_eq!(
            parse_head_line(&format!("{}: audit chain head zz", env!("CARGO_PKG_NAME"))),
            Some(None)
        );
        for other in [
            "",
            "audit chain head",
            "other: audit chain head x",
            "{\"seq\":0}",
        ] {
            assert_eq!(parse_head_line(other), None, "{other:?}");
        }
    }

    /// The `sealed` field is written by the closure, with the session label and the sequence
    /// number that the line gets under the lock (P8-11).
    #[test]
    fn subject_declared_gets_the_sealed_field_with_the_position_of_its_line() {
        use onion_researcher_core::audit::{Label, Sealed};
        let (l, buf) = new_log();
        l.config_bound(Mode::Strict, ConfigBinding::default());
        let fact = DeclaredFact {
            subject: Label::new("s-0a1b2c3d4e").unwrap(),
            parent: Label::new("org-main").unwrap(),
            kind: Reason::new("organization"),
            depth: 1,
            values: 1,
            why: Reason::new("same_entity"),
            finding_ref: Reason::new("none"),
            note_mac: None,
        };
        let seen = std::cell::RefCell::new(None);
        l.subject_declared(Mode::Strict, fact, |session, seq| {
            *seen.borrow_mut() = Some((session.to_owned(), seq));
            Sealed::copy("00ff".to_owned()).unwrap()
        });
        l.subject_declared(Mode::Strict, fact, |_, _| Sealed::TooLarge);
        l.subject_declared(Mode::Strict, fact, |_, _| Sealed::None);
        let lines = buf.lines();
        assert!(lines[1].ends_with("\"sealed\":\"00ff\"}}"), "{}", lines[1]);
        assert!(lines[2].ends_with("\"sealed\":\"sealed_too_large\"}}"));
        assert!(lines[3].ends_with("\"sealed\":\"sealed_none\"}}"));
        let (session, seq) = seen.take().unwrap();
        assert_eq!(seq, 1);
        assert!(lines[1].contains(&format!("\"session\":\"{session}\"")));
        assert!(verify(lines.iter().map(String::as_str)).is_ok());
    }
}
