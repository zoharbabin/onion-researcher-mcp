//! Access policy: parse `policy.toml` from a string and decide per request.
//!
//! Plan section 8.1. The caller reads the file and passes the text. This module
//! does no I/O. It has no denylist, no approval store and no session counters.
//! Those are other layers. `decide` only answers "may this host and port be
//! tried under this policy".
//!
//! Parse errors carry a stable `code` and a field path. They never carry file
//! text, except a key name that is short and made of safe characters.

use std::collections::BTreeMap;
use std::fmt;

use toml::de::{DeTable, DeValue};
use toml::{Table, Value};

use crate::openpgp::Fingerprint;

/// Ports any permitted host may use when its entry names no ports.
const DEFAULT_PORTS: [u16; 2] = [80, 443];

// Sanity caps. A value above one is a typo or a wrong unit, not a real limit.
const MAX_REQUESTS_CAP: u64 = 100_000;
const MAX_NEW_HOSTS_CAP: u64 = 10_000;
const MAX_BYTES_CAP: u64 = 10_000_000_000;
const MAX_SEARCH_QUERIES_CAP: u64 = 10_000;
const MAX_APPROVAL_PROMPTS_CAP: u64 = 1_000;
const APPROVAL_TIMEOUT_MIN_SECS: u64 = 1;
const APPROVAL_TIMEOUT_MAX_SECS: u64 = 600;
const MAX_CONCURRENT_CAP: u64 = 8;
const MIN_GAP_MS_CAP: u64 = 600_000;
/// The least a hunt call may be given. Under this, a source over Tor has no fair time.
const HUNT_DEADLINE_MIN_SECS: u64 = 30;
const HUNT_DEADLINE_MAX_SECS: u64 = 3_600;
const STALE_DAYS_CAP: u64 = 3650;
const LABEL_MAX_BYTES: usize = 80;
const KEEP_DOMAINS_CAP: usize = 100;
const SEARCH_DEADLINE_MIN_MS: u64 = 1_000;
const SEARCH_DEADLINE_MAX_MS: u64 = 120_000;
const BREAKER_FAILURES_CAP: u64 = 10;
const BREAKER_OPEN_SECS_CAP: u64 = 3_600;
const ENGINE_LIST_CAP: usize = 16;
const ENGINE_ID_MAX_BYTES: usize = 32;
/// Most pinned fingerprints for one allowlist entry.
const MAX_PINS: usize = 8;

/// How far the server may reach. Plan section 8.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Allowlisted hosts only. The default.
    Strict,
    /// Allowlisted hosts, plus hosts a human approves one by one.
    Discover,
    /// Any host. Needs `allow_open_mode = true` in the file.
    Open,
}

/// One allowlist entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllowEntry {
    /// Lowercase 56-character label plus `.onion`. Shape only. The `address`
    /// module checks the version byte and checksum.
    pub host: String,
    /// Operator note. Never sent to a model.
    pub label: Option<String>,
    /// `None` means 80 and 443. `Some` is the exact set of ports allowed for
    /// this host and its mirrors, defaults included only if listed.
    pub ports: Option<Vec<u16>>,
    /// Other addresses of the same site. They share this entry's ports.
    pub mirrors: Vec<String>,
    /// Full fingerprints of the OpenPGP keys the operator pinned for this site. The OMG check
    /// of `onion_verify` compares the signing key with them. Empty: nothing is pinned. A pin is
    /// the operator's own record, written from a source other than the site, and no tool
    /// writes one.
    pub pgp_fingerprints: Vec<Fingerprint>,
}

/// Per-session limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionBudget {
    pub max_requests: u32,
    pub max_new_hosts: u32,
    pub max_bytes: u64,
    pub max_search_queries: u32,
    /// Approval prompts one session may show (`discover` mode). 0 means none: an unlisted host
    /// is then refused with `budget_approvals`.
    pub max_approval_prompts: u32,
}

/// Per-host limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostBudget {
    pub max_concurrent: u32,
    pub min_gap_ms: u32,
}

/// Limits of one `onion_hunt` call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HuntBudget {
    /// The call returns at about this many seconds, with the sources it read.
    pub deadline_secs: u32,
}

/// All budgets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    pub session: SessionBudget,
    pub host: HostBudget,
    pub hunt: HuntBudget,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            session: SessionBudget {
                max_requests: 200,
                max_new_hosts: 100,
                max_bytes: 50_000_000,
                max_search_queries: 50,
                max_approval_prompts: 10,
            },
            host: HostBudget {
                max_concurrent: 2,
                min_gap_ms: 2000,
            },
            hunt: HuntBudget { deadline_secs: 90 },
        }
    }
}

/// Search settings (plan 8.1, 10.1). Search is off in `strict` mode whatever these say.
///
/// Some engines are on by default (`core::engine`), and `disabled` turns them off. `engines` names
/// the other remote engines the operator opted in to. Each one needs its id in `acknowledged`, so
/// the engine warning is not skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Search {
    /// Engine ids, in the order the operator wrote them. Each is in the engine catalog and
    /// appears once.
    pub engines: Vec<String>,
    /// Ids of the engines whose warning the operator has read. A subset of `engines`, and every
    /// engine is in it, or the file does not load.
    pub acknowledged: Vec<String>,
    /// Ids of engines that are on by default and must not be asked. None is also in `engines`.
    pub disabled: Vec<String>,
    /// Time one engine has for one search.
    pub deadline_ms: u64,
    /// Failures in a row that open an engine's breaker.
    pub breaker_failures: u32,
    /// Seconds an open breaker stays open.
    pub breaker_open_secs: u32,
}

impl Default for Search {
    fn default() -> Self {
        Self {
            engines: Vec::new(),
            acknowledged: Vec::new(),
            disabled: Vec::new(),
            deadline_ms: 45_000,
            breaker_failures: 3,
            breaker_open_secs: 120,
        }
    }
}

/// Approval settings (`discover` mode, plan 8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Approval {
    /// Seconds the server waits for a human to answer one approval prompt. After that the call
    /// ends in `approval_required` and the prompt is dropped.
    pub timeout_secs: u32,
}

impl Default for Approval {
    fn default() -> Self {
        Self { timeout_secs: 120 }
    }
}

/// Redaction level for tool output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Redaction {
    Standard,
    Strict,
    /// Needs `allow_unredacted = true`.
    Off,
}

/// Output settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// The level a call gets when it names none.
    pub redaction: Redaction,
    /// A call may ask for `off`.
    pub allow_unredacted: bool,
    /// Emails at these domains (and their subdomains) are not redacted. Lower case.
    pub keep_email_domains: Vec<String>,
}

impl Default for Output {
    fn default() -> Self {
        Self {
            redaction: Redaction::Standard,
            allow_unredacted: false,
            keep_email_domains: Vec::new(),
        }
    }
}

/// Build-age limits (decision O-4). The check itself is another task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Staleness {
    pub warn_days: u32,
    pub refuse_days: u32,
    pub allow_stale: bool,
}

impl Default for Staleness {
    fn default() -> Self {
        Self {
            warn_days: 90,
            refuse_days: 180,
            allow_stale: false,
        }
    }
}

/// What the server does with a host that is on the abuse denylist (owner decisions, 2026-12-12 and
/// 2026-12-19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DenylistMode {
    /// Refuse the host before any connection (`refused_denylist`). An explicit operator choice.
    Block,
    /// Load the host through the normal gates and tag every result about it as on the abuse
    /// denylist. The default.
    #[default]
    Tag,
}

impl DenylistMode {
    pub const fn code(self) -> &'static str {
        match self {
            DenylistMode::Block => "block",
            DenylistMode::Tag => "tag",
        }
    }
}

/// Why a request is refused. `code` is stable and safe to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The host is not on the allowlist and the mode does not admit it.
    HostNotAllowed,
    /// `discover` mode: a human must approve this host first.
    ApprovalRequired,
    /// The port is not allowed for this host.
    PortNotAllowed,
}

impl Refusal {
    pub fn code(self) -> &'static str {
        match self {
            Refusal::HostNotAllowed => "host_not_allowed",
            Refusal::ApprovalRequired => "approval_required",
            Refusal::PortNotAllowed => "port_not_allowed",
        }
    }
}

/// Result of `Policy::decide`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Refuse(Refusal),
}

/// A parsed, validated policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    mode: Mode,
    allow_open_mode: bool,
    denylist: DenylistMode,
    allow: Vec<AllowEntry>,
    // Host or mirror address to index in `allow`.
    index: BTreeMap<String, usize>,
    budget: Budget,
    search: Search,
    approval: Approval,
    output: Output,
    staleness: Staleness,
}

/// No file means this policy: `strict`, empty allowlist, default budgets.
impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: Mode::Strict,
            allow_open_mode: false,
            denylist: DenylistMode::Tag,
            allow: Vec::new(),
            index: BTreeMap::new(),
            budget: Budget::default(),
            search: Search::default(),
            approval: Approval::default(),
            output: Output::default(),
            staleness: Staleness::default(),
        }
    }
}

impl Policy {
    /// Parse and validate the text of `policy.toml`. Empty text gives the default.
    pub fn from_toml(text: &str) -> Result<Policy, PolicyError> {
        Self::parse(text).map_err(|e| e.without_key_name(text))
    }

    fn parse(text: &str) -> Result<Policy, PolicyError> {
        let mut root: Table = text
            .parse()
            .map_err(|e: toml::de::Error| PolicyError::Syntax {
                line: e.span().and_then(|s| line_of(text, s.start)),
            })?;
        let mut policy = Policy::default();

        if let Some(v) = root.remove("mode") {
            policy.mode = match as_str(v, "mode")?.as_str() {
                "strict" => Mode::Strict,
                "discover" => Mode::Discover,
                "open" => Mode::Open,
                _ => {
                    return Err(PolicyError::InvalidValue {
                        path: "mode".into(),
                    });
                }
            };
        }
        if let Some(v) = root.remove("allow_open_mode") {
            policy.allow_open_mode = as_bool(v, "allow_open_mode")?;
        }
        if policy.mode == Mode::Open && !policy.allow_open_mode {
            return Err(PolicyError::OpenModeNotAllowed);
        }
        // Anything but the two words is an error. A typo must never turn the list off.
        if let Some(v) = root.remove("denylist") {
            policy.denylist = match as_str(v, "denylist")?.as_str() {
                "block" => DenylistMode::Block,
                "tag" => DenylistMode::Tag,
                _ => {
                    return Err(PolicyError::InvalidValue {
                        path: "denylist".into(),
                    });
                }
            };
        }
        if let Some(v) = root.remove("allow") {
            policy.load_allow(v)?;
        }
        if let Some(v) = root.remove("budget") {
            policy.budget = parse_budget(as_table(v, "budget")?)?;
        }
        if let Some(v) = root.remove("search") {
            policy.search = parse_search(as_table(v, "search")?)?;
        }
        if let Some(v) = root.remove("approval") {
            policy.approval = parse_approval(as_table(v, "approval")?)?;
        }
        if let Some(v) = root.remove("output") {
            policy.output = parse_output(as_table(v, "output")?)?;
        }
        if let Some(v) = root.remove("staleness") {
            policy.staleness = parse_staleness(as_table(v, "staleness")?)?;
        }
        no_unknown_keys(&root, "")?;
        Ok(policy)
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// True when `host` is an allowlist entry or one of its mirrors. The match is exact, as in
    /// [`Policy::decide`]. The server uses it to tell a host the operator chose from one a mode
    /// let through.
    pub fn is_listed(&self, host: &str) -> bool {
        self.index.contains_key(host)
    }

    /// The OpenPGP fingerprints the operator pinned for the entry that lists `host`, as host or
    /// as mirror. Empty for an unlisted host and for an entry with no pin.
    pub fn pins_for(&self, host: &str) -> &[Fingerprint] {
        self.index
            .get(host)
            .and_then(|i| self.allow.get(*i))
            .map_or(&[], |e| e.pgp_fingerprints.as_slice())
    }

    /// `tag` (the default) or `block`: what the server does with a host on the abuse denylist.
    pub fn denylist_mode(&self) -> DenylistMode {
        self.denylist
    }

    /// True when the operator set `allow_open_mode`. The server warns at startup.
    pub fn allow_open_mode(&self) -> bool {
        self.allow_open_mode
    }

    pub fn allow(&self) -> &[AllowEntry] {
        &self.allow
    }

    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    pub fn search(&self) -> &Search {
        &self.search
    }

    pub fn approval(&self) -> &Approval {
        &self.approval
    }

    pub fn output(&self) -> &Output {
        &self.output
    }

    pub fn staleness(&self) -> &Staleness {
        &self.staleness
    }

    /// May `host` be tried on `port`? `host` must already be normalized by the
    /// `address` module. The match is exact, so an unnormalized host counts as
    /// unknown and is refused.
    ///
    /// | Host | strict | discover | open |
    /// |---|---|---|---|
    /// | allowlisted or mirror, port permitted | allow | allow | allow |
    /// | allowlisted or mirror, port not permitted | port | port | port |
    /// | unknown, port 80 or 443 | host | approval | allow |
    /// | unknown, any other port | host | port | port |
    ///
    /// Plan 8.1 says nothing on ports for unknown hosts. The stricter reading
    /// applies: no list entry means only 80 and 443, in every mode. In
    /// `discover`, a request that would still fail on its port is not offered
    /// for approval.
    pub fn decide(&self, host: &str, port: u16) -> Decision {
        match self.index.get(host).and_then(|i| self.allow.get(*i)) {
            Some(entry) => {
                let ok = match &entry.ports {
                    Some(list) => list.contains(&port),
                    None => DEFAULT_PORTS.contains(&port),
                };
                if ok {
                    Decision::Allow
                } else {
                    Decision::Refuse(Refusal::PortNotAllowed)
                }
            }
            None => match self.mode {
                Mode::Strict => Decision::Refuse(Refusal::HostNotAllowed),
                _ if !DEFAULT_PORTS.contains(&port) => Decision::Refuse(Refusal::PortNotAllowed),
                Mode::Discover => Decision::Refuse(Refusal::ApprovalRequired),
                Mode::Open => Decision::Allow,
            },
        }
    }

    fn load_allow(&mut self, v: Value) -> Result<(), PolicyError> {
        let Value::Array(items) = v else {
            return Err(PolicyError::WrongType {
                path: "allow".into(),
            });
        };
        for (i, item) in items.into_iter().enumerate() {
            let path = format!("allow[{i}]");
            let mut t = as_table(item, &path)?;
            let host_path = format!("{path}.host");
            let host = match t.remove("host") {
                Some(v) => as_str(v, &host_path)?,
                None => return Err(PolicyError::MissingKey { path: host_path }),
            };
            check_host(&host, &host_path)?;
            self.add_to_index(&host, i, &host_path)?;

            let label = match t.remove("label") {
                Some(v) => {
                    let p = format!("{path}.label");
                    let s = as_str(v, &p)?;
                    if s.len() > LABEL_MAX_BYTES || s.chars().any(char::is_control) {
                        return Err(PolicyError::InvalidValue { path: p });
                    }
                    Some(s)
                }
                None => None,
            };
            let ports = match t.remove("ports") {
                Some(v) => Some(parse_ports(v, &format!("{path}.ports"))?),
                None => None,
            };
            let mut mirrors = Vec::new();
            if let Some(v) = t.remove("mirrors") {
                let p = format!("{path}.mirrors");
                let Value::Array(list) = v else {
                    return Err(PolicyError::WrongType { path: p });
                };
                for (j, m) in list.into_iter().enumerate() {
                    let mp = format!("{p}[{j}]");
                    let m = as_str(m, &mp)?;
                    check_host(&m, &mp)?;
                    self.add_to_index(&m, i, &mp)?;
                    mirrors.push(m);
                }
            }
            let mut pgp_fingerprints = Vec::new();
            if let Some(v) = t.remove("pgp_fingerprints") {
                let p = format!("{path}.pgp_fingerprints");
                let Value::Array(list) = v else {
                    return Err(PolicyError::WrongType { path: p });
                };
                if list.len() > MAX_PINS {
                    return Err(PolicyError::OutOfRange { path: p });
                }
                for (j, f) in list.into_iter().enumerate() {
                    let fp_path = format!("{p}[{j}]");
                    let text = as_str(f, &fp_path)?;
                    let Some(fp) = Fingerprint::parse_loose(&text) else {
                        return Err(PolicyError::InvalidValue { path: fp_path });
                    };
                    if pgp_fingerprints.contains(&fp) {
                        return Err(PolicyError::InvalidValue { path: fp_path });
                    }
                    pgp_fingerprints.push(fp);
                }
            }
            no_unknown_keys(&t, &path)?;
            self.allow.push(AllowEntry {
                host,
                label,
                ports,
                mirrors,
                pgp_fingerprints,
            });
        }
        Ok(())
    }

    // A host may appear once in the whole file, as a host or as a mirror.
    // Two entries claiming one address would make the port rule ambiguous.
    fn add_to_index(&mut self, host: &str, entry: usize, path: &str) -> Result<(), PolicyError> {
        if self.index.insert(host.to_owned(), entry).is_some() {
            return Err(PolicyError::DuplicateHost { path: path.into() });
        }
        Ok(())
    }
}

/// Why a policy file was rejected. Each variant has a stable `code`.
///
/// `path` is a field path such as `budget.session.max_bytes` or
/// `allow[1].host`. It is built from fixed names, indexes, and at most a short
/// safe key name. It never holds a value from the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// Not valid TOML. `line` is 1-based when known.
    Syntax {
        line: Option<usize>,
    },
    /// The path ends in `?`: the key name is file text. `line` is where the key stands.
    UnknownKey {
        path: String,
        line: Option<usize>,
    },
    MissingKey {
        path: String,
    },
    WrongType {
        path: String,
    },
    /// A number outside its allowed range, including negative and zero where
    /// those are not meaningful.
    OutOfRange {
        path: String,
    },
    /// A string or combination that is not allowed (bad mode, label, redaction
    /// level, day limits in the wrong order).
    InvalidValue {
        path: String,
    },
    /// Not a lowercase 56-character `.onion` address.
    BadHost {
        path: String,
    },
    /// The address already appears as a host or mirror.
    DuplicateHost {
        path: String,
    },
    /// `mode = "open"` without `allow_open_mode = true`.
    OpenModeNotAllowed,
    /// `redaction = "off"` without `allow_unredacted = true`.
    UnredactedNotAllowed,
}

impl PolicyError {
    pub fn code(&self) -> &'static str {
        match self {
            PolicyError::Syntax { .. } => "policy_syntax",
            PolicyError::UnknownKey { .. } => "policy_unknown_key",
            PolicyError::MissingKey { .. } => "policy_missing_key",
            PolicyError::WrongType { .. } => "policy_wrong_type",
            PolicyError::OutOfRange { .. } => "policy_out_of_range",
            PolicyError::InvalidValue { .. } => "policy_invalid_value",
            PolicyError::BadHost { .. } => "policy_bad_host",
            PolicyError::DuplicateHost { .. } => "policy_duplicate_host",
            PolicyError::OpenModeNotAllowed => "policy_open_mode_not_allowed",
            PolicyError::UnredactedNotAllowed => "policy_unredacted_not_allowed",
        }
    }

    /// The field path, when the error has one.
    pub fn path(&self) -> Option<&str> {
        match self {
            PolicyError::UnknownKey { path, .. }
            | PolicyError::MissingKey { path }
            | PolicyError::WrongType { path }
            | PolicyError::OutOfRange { path }
            | PolicyError::InvalidValue { path }
            | PolicyError::BadHost { path }
            | PolicyError::DuplicateHost { path } => Some(path),
            PolicyError::Syntax { .. }
            | PolicyError::OpenModeNotAllowed
            | PolicyError::UnredactedNotAllowed => None,
        }
    }
}

impl PolicyError {
    /// An unknown key is named by its table and its line, never by its name.
    fn without_key_name(self, text: &str) -> PolicyError {
        let PolicyError::UnknownKey { path, .. } = self else {
            return self;
        };
        let (table, key) = path.split_once('\0').unwrap_or_default();
        let line = DeTable::parse(text)
            .ok()
            .and_then(|root| key_start(root.get_ref(), "", &join(table, key)))
            .and_then(|at| line_of(text, at));
        PolicyError::UnknownKey {
            path: join(table, "?"),
            line,
        }
    }
}

impl fmt::Display for PolicyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())?;
        match self {
            PolicyError::Syntax { line: Some(n) } => write!(f, " at line {n}"),
            _ => {
                if let Some(p) = self.path() {
                    write!(f, " at {p}")?;
                }
                match self {
                    PolicyError::UnknownKey { line: Some(n), .. } => write!(f, " line {n}"),
                    _ => Ok(()),
                }
            }
        }
    }
}

impl std::error::Error for PolicyError {}

fn line_of(text: &str, offset: usize) -> Option<usize> {
    let head = text.as_bytes().get(..offset)?;
    Some(head.iter().filter(|b| **b == b'\n').count() + 1)
}

fn join(parent: &str, key: &str) -> String {
    if parent.is_empty() {
        key.to_owned()
    } else {
        format!("{parent}.{key}")
    }
}

// Error on any key left in a table after every known key was removed. The path is the table,
// a NUL and the key name until [`PolicyError::without_key_name`], which every parse passes.
// A table path holds known keys and indexes only, so it has no NUL.
fn no_unknown_keys(t: &Table, path: &str) -> Result<(), PolicyError> {
    match t.keys().next() {
        None => Ok(()),
        Some(k) => Err(PolicyError::UnknownKey {
            path: format!("{path}\0{k}"),
            line: None,
        }),
    }
}

/// Where the key at `want` (such as `allow[0].typo`) starts, below a table at `prefix`.
fn key_start(table: &DeTable<'_>, prefix: &str, want: &str) -> Option<usize> {
    table.iter().find_map(|(key, value)| {
        let path = join(prefix, key.get_ref());
        if path == want {
            return Some(key.span().start);
        }
        match value.get_ref() {
            DeValue::Table(t) => key_start(t, &path, want),
            DeValue::Array(a) => a.iter().enumerate().find_map(|(i, v)| match v.get_ref() {
                DeValue::Table(t) => key_start(t, &format!("{path}[{i}]"), want),
                _ => None,
            }),
            _ => None,
        }
    })
}

fn as_table(v: Value, path: &str) -> Result<Table, PolicyError> {
    match v {
        Value::Table(t) => Ok(t),
        _ => Err(PolicyError::WrongType { path: path.into() }),
    }
}

fn as_str(v: Value, path: &str) -> Result<String, PolicyError> {
    match v {
        Value::String(s) => Ok(s),
        _ => Err(PolicyError::WrongType { path: path.into() }),
    }
}

fn as_bool(v: Value, path: &str) -> Result<bool, PolicyError> {
    match v {
        Value::Boolean(b) => Ok(b),
        _ => Err(PolicyError::WrongType { path: path.into() }),
    }
}

// Integer in `min..=max`. Negative values fail the range check.
fn as_int_in(v: Value, path: &str, min: u64, max: u64) -> Result<u64, PolicyError> {
    let Value::Integer(n) = v else {
        return Err(PolicyError::WrongType { path: path.into() });
    };
    match u64::try_from(n) {
        Ok(n) if (min..=max).contains(&n) => Ok(n),
        _ => Err(PolicyError::OutOfRange { path: path.into() }),
    }
}

// The caps are far below u32::MAX, so the conversion cannot fail.
// Map failure to OutOfRange rather than unwrap.
fn as_u32_in(v: Value, path: &str, min: u64, max: u64) -> Result<u32, PolicyError> {
    u32::try_from(as_int_in(v, path, min, max)?)
        .map_err(|_| PolicyError::OutOfRange { path: path.into() })
}

fn check_host(host: &str, path: &str) -> Result<(), PolicyError> {
    let ok = host.strip_suffix(".onion").is_some_and(|label| {
        label.len() == 56
            && label
                .bytes()
                .all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'))
    });
    if ok {
        Ok(())
    } else {
        Err(PolicyError::BadHost { path: path.into() })
    }
}

fn parse_ports(v: Value, path: &str) -> Result<Vec<u16>, PolicyError> {
    let Value::Array(items) = v else {
        return Err(PolicyError::WrongType { path: path.into() });
    };
    // An empty list could mean "none" or "defaults". Do not guess.
    if items.is_empty() {
        return Err(PolicyError::InvalidValue { path: path.into() });
    }
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.into_iter().enumerate() {
        let p = format!("{path}[{i}]");
        let n = as_int_in(item, &p, 1, u64::from(u16::MAX))?;
        out.push(u16::try_from(n).map_err(|_| PolicyError::OutOfRange { path: p })?);
    }
    Ok(out)
}

fn parse_budget(mut t: Table) -> Result<Budget, PolicyError> {
    let mut b = Budget::default();
    if let Some(v) = t.remove("session") {
        let mut s = as_table(v, "budget.session")?;
        let p = "budget.session";
        if let Some(v) = s.remove("max_requests") {
            b.session.max_requests = as_u32_in(v, &join(p, "max_requests"), 1, MAX_REQUESTS_CAP)?;
        }
        if let Some(v) = s.remove("max_new_hosts") {
            b.session.max_new_hosts =
                as_u32_in(v, &join(p, "max_new_hosts"), 0, MAX_NEW_HOSTS_CAP)?;
        }
        if let Some(v) = s.remove("max_bytes") {
            b.session.max_bytes = as_int_in(v, &join(p, "max_bytes"), 1, MAX_BYTES_CAP)?;
        }
        if let Some(v) = s.remove("max_search_queries") {
            b.session.max_search_queries =
                as_u32_in(v, &join(p, "max_search_queries"), 0, MAX_SEARCH_QUERIES_CAP)?;
        }
        if let Some(v) = s.remove("max_approval_prompts") {
            b.session.max_approval_prompts = as_u32_in(
                v,
                &join(p, "max_approval_prompts"),
                0,
                MAX_APPROVAL_PROMPTS_CAP,
            )?;
        }
        no_unknown_keys(&s, p)?;
    }
    if let Some(v) = t.remove("host") {
        let mut h = as_table(v, "budget.host")?;
        let p = "budget.host";
        if let Some(v) = h.remove("max_concurrent") {
            b.host.max_concurrent =
                as_u32_in(v, &join(p, "max_concurrent"), 1, MAX_CONCURRENT_CAP)?;
        }
        if let Some(v) = h.remove("min_gap_ms") {
            b.host.min_gap_ms = as_u32_in(v, &join(p, "min_gap_ms"), 0, MIN_GAP_MS_CAP)?;
        }
        no_unknown_keys(&h, p)?;
    }
    if let Some(v) = t.remove("hunt") {
        let mut h = as_table(v, "budget.hunt")?;
        let p = "budget.hunt";
        if let Some(v) = h.remove("deadline_secs") {
            b.hunt.deadline_secs = as_u32_in(
                v,
                &join(p, "deadline_secs"),
                HUNT_DEADLINE_MIN_SECS,
                HUNT_DEADLINE_MAX_SECS,
            )?;
        }
        no_unknown_keys(&h, p)?;
    }
    no_unknown_keys(&t, "budget")?;
    Ok(b)
}

fn parse_approval(mut t: Table) -> Result<Approval, PolicyError> {
    let mut a = Approval::default();
    if let Some(v) = t.remove("timeout_secs") {
        a.timeout_secs = as_u32_in(
            v,
            "approval.timeout_secs",
            APPROVAL_TIMEOUT_MIN_SECS,
            APPROVAL_TIMEOUT_MAX_SECS,
        )?;
    }
    no_unknown_keys(&t, "approval")?;
    Ok(a)
}

fn parse_search(mut t: Table) -> Result<Search, PolicyError> {
    let mut out = Search::default();
    if let Some(v) = t.remove("engines") {
        out.engines = parse_engine_ids(v, "search.engines")?;
        for (i, id) in out.engines.iter().enumerate() {
            if !crate::engine::CATALOG.iter().any(|e| e.id == id) {
                return Err(PolicyError::InvalidValue {
                    path: format!("search.engines[{i}]"),
                });
            }
        }
    }
    if let Some(v) = t.remove("acknowledged") {
        out.acknowledged = parse_engine_ids(v, "search.acknowledged")?;
        for (i, id) in out.acknowledged.iter().enumerate() {
            if !out.engines.contains(id) {
                return Err(PolicyError::InvalidValue {
                    path: format!("search.acknowledged[{i}]"),
                });
            }
        }
    }
    // An engine the operator did not acknowledge is not turned on.
    for (i, id) in out.engines.iter().enumerate() {
        if !out.acknowledged.contains(id) {
            return Err(PolicyError::InvalidValue {
                path: format!("search.engines[{i}]"),
            });
        }
    }
    if let Some(v) = t.remove("disabled") {
        out.disabled = parse_engine_ids(v, "search.disabled")?;
        for (i, id) in out.disabled.iter().enumerate() {
            let known = crate::engine::CATALOG.iter().any(|e| e.id == id);
            if !known || out.engines.contains(id) {
                return Err(PolicyError::InvalidValue {
                    path: format!("search.disabled[{i}]"),
                });
            }
        }
    }
    if let Some(v) = t.remove("deadline_ms") {
        out.deadline_ms = as_int_in(
            v,
            "search.deadline_ms",
            SEARCH_DEADLINE_MIN_MS,
            SEARCH_DEADLINE_MAX_MS,
        )?;
    }
    if let Some(v) = t.remove("breaker_failures") {
        out.breaker_failures = as_u32_in(v, "search.breaker_failures", 1, BREAKER_FAILURES_CAP)?;
    }
    if let Some(v) = t.remove("breaker_open_secs") {
        out.breaker_open_secs = as_u32_in(v, "search.breaker_open_secs", 1, BREAKER_OPEN_SECS_CAP)?;
    }
    no_unknown_keys(&t, "search")?;
    Ok(out)
}

/// A list of engine ids: lower case letters and digits, each id once.
fn parse_engine_ids(v: Value, path: &str) -> Result<Vec<String>, PolicyError> {
    let Value::Array(list) = v else {
        return Err(PolicyError::WrongType { path: path.into() });
    };
    if list.len() > ENGINE_LIST_CAP {
        return Err(PolicyError::InvalidValue { path: path.into() });
    }
    let mut out: Vec<String> = Vec::new();
    for (i, item) in list.into_iter().enumerate() {
        let p = format!("{path}[{i}]");
        let id = as_str(item, &p)?;
        let plain = !id.is_empty()
            && id.len() <= ENGINE_ID_MAX_BYTES
            && id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        if !plain || out.contains(&id) {
            return Err(PolicyError::InvalidValue { path: p });
        }
        out.push(id);
    }
    Ok(out)
}

fn parse_output(mut t: Table) -> Result<Output, PolicyError> {
    let mut o = Output::default();
    if let Some(v) = t.remove("redaction") {
        o.redaction = match as_str(v, "output.redaction")?.as_str() {
            "standard" => Redaction::Standard,
            "strict" => Redaction::Strict,
            "off" => Redaction::Off,
            _ => {
                return Err(PolicyError::InvalidValue {
                    path: "output.redaction".into(),
                });
            }
        };
    }
    if let Some(v) = t.remove("allow_unredacted") {
        o.allow_unredacted = as_bool(v, "output.allow_unredacted")?;
    }
    if let Some(v) = t.remove("keep_email_domains") {
        let p = "output.keep_email_domains";
        let Value::Array(list) = v else {
            return Err(PolicyError::WrongType { path: p.into() });
        };
        if list.len() > KEEP_DOMAINS_CAP {
            return Err(PolicyError::InvalidValue { path: p.into() });
        }
        for (i, d) in list.into_iter().enumerate() {
            let ip = format!("{p}[{i}]");
            let d = as_str(d, &ip)?;
            if !is_domain(&d) {
                return Err(PolicyError::InvalidValue { path: ip });
            }
            o.keep_email_domains.push(d);
        }
    }
    no_unknown_keys(&t, "output")?;
    if o.redaction == Redaction::Off && !o.allow_unredacted {
        return Err(PolicyError::UnredactedNotAllowed);
    }
    Ok(o)
}

/// Lower case ASCII labels of letters, digits and inner hyphens, at least two labels, at most
/// 253 bytes. No `@`, no leading or trailing dot, no wildcard: the redactor already counts
/// subdomains. An exact shape keeps a typo from keeping every email (`*`, `.`, `com`).
fn is_domain(d: &str) -> bool {
    d.len() <= 253
        && d.split('.').count() >= 2
        && d.split('.').all(|l| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn parse_staleness(mut t: Table) -> Result<Staleness, PolicyError> {
    let mut s = Staleness::default();
    if let Some(v) = t.remove("warn_days") {
        s.warn_days = as_u32_in(v, "staleness.warn_days", 1, STALE_DAYS_CAP)?;
    }
    if let Some(v) = t.remove("refuse_days") {
        s.refuse_days = as_u32_in(v, "staleness.refuse_days", 1, STALE_DAYS_CAP)?;
    }
    if let Some(v) = t.remove("allow_stale") {
        s.allow_stale = as_bool(v, "staleness.allow_stale")?;
    }
    no_unknown_keys(&t, "staleness")?;
    if s.warn_days > s.refuse_days {
        return Err(PolicyError::InvalidValue {
            path: "staleness.warn_days".into(),
        });
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic addresses: right shape, no checksum. This module checks shape only.
    fn host(c: char) -> String {
        format!("{}.onion", c.to_string().repeat(56))
    }

    fn parse(text: &str) -> Policy {
        Policy::from_toml(text).unwrap()
    }

    fn code_of(text: &str) -> (&'static str, Option<String>) {
        let e = Policy::from_toml(text).unwrap_err();
        (e.code(), e.path().map(str::to_owned))
    }

    /// Owner decisions, 2026-12-12 and 2026-12-19: the default is `tag`, and only the exact words
    /// `tag` and `block` are accepted. Anything else stops the start, so a typo never turns the
    /// list off.
    #[test]
    fn the_denylist_mode_defaults_to_tag_and_a_bad_value_is_an_error() {
        // (name, text, mode)
        for (name, text, want) in [
            ("no file", "", DenylistMode::Tag),
            ("other keys only", "mode = \"strict\"", DenylistMode::Tag),
            ("block", "denylist = \"block\"", DenylistMode::Block),
            ("tag", "denylist = \"tag\"", DenylistMode::Tag),
        ] {
            assert_eq!(parse(text).denylist_mode(), want, "{name}");
        }
        assert_eq!(Policy::default().denylist_mode(), DenylistMode::Tag);
        assert_eq!(DenylistMode::default(), DenylistMode::Tag);
        assert_eq!(DenylistMode::Block.code(), "block");
        assert_eq!(DenylistMode::Tag.code(), "tag");
        // Known false: each of these must fail and must not read as `tag` or as `block`.
        for (name, text, code) in [
            ("a typo", "denylist = \"tagg\"", "policy_invalid_value"),
            ("capital", "denylist = \"Tag\"", "policy_invalid_value"),
            ("off", "denylist = \"off\"", "policy_invalid_value"),
            ("empty", "denylist = \"\"", "policy_invalid_value"),
            ("a space", "denylist = \"tag \"", "policy_invalid_value"),
            ("true", "denylist = true", "policy_wrong_type"),
            ("a number", "denylist = 1", "policy_wrong_type"),
            ("a table", "[denylist]\nmode = \"tag\"", "policy_wrong_type"),
            (
                "a misspelt key",
                "denylistt = \"tag\"",
                "policy_unknown_key",
            ),
        ] {
            assert_eq!(code_of(text).0, code, "{name}");
        }
        assert_eq!(
            code_of("denylist = \"tagg\"").1.as_deref(),
            Some("denylist")
        );
    }

    #[test]
    fn default_policy_is_strict_with_empty_allowlist() {
        for p in [Policy::default(), parse("")] {
            assert_eq!(p.mode(), Mode::Strict);
            assert!(p.allow().is_empty());
            assert!(!p.allow_open_mode());
            assert_eq!(*p.budget(), Budget::default());
            for port in [80, 443, 8080] {
                assert_eq!(
                    p.decide(&host('a'), port),
                    Decision::Refuse(Refusal::HostNotAllowed)
                );
            }
        }
    }

    #[test]
    fn example_policy_file_parses() {
        let p = parse(include_str!("../../../examples/policy.example.toml"));
        assert_eq!(p.mode(), Mode::Strict);
        assert_eq!(p.allow().len(), 1);
        assert_eq!(p.allow()[0].ports, Some(vec![80]));
        assert_eq!(*p.budget(), Budget::default());
        assert_eq!(*p.search(), Search::default());
        assert_eq!(*p.output(), Output::default());
        assert_eq!(*p.approval(), Approval::default());
        assert_eq!(*p.staleness(), Staleness::default());
    }

    #[test]
    #[rustfmt::skip]
    fn decide_matrix_mode_by_host_by_port() {
        let listed = host('a');
        let mirror = host('b');
        let unknown = host('c');
        let tpl = |mode: &str| {
            format!(
                "mode = \"{mode}\"\nallow_open_mode = true\n\
                 [[allow]]\nhost = \"{listed}\"\nports = [80, 8080]\nmirrors = [\"{mirror}\"]\n\
                 [[allow]]\nhost = \"{d}\"\n",
                d = host('d')
            )
        };
        use Decision::{Allow, Refuse};
        use Refusal::{ApprovalRequired, HostNotAllowed, PortNotAllowed};
        let np = Refuse(PortNotAllowed);
        // (host, port, strict, discover, open)
        let rows: Vec<(String, u16, Decision, Decision, Decision)> = vec![
            // Allowlisted, ports = [80, 8080]: 80 and 8080 listed, 443 not.
            (listed.clone(), 80, Allow, Allow, Allow),
            (listed.clone(), 8080, Allow, Allow, Allow),
            (listed.clone(), 443, np, np, np),
            (listed.clone(), 9999, np, np, np),
            // Mirror shares the entry's ports.
            (mirror.clone(), 80, Allow, Allow, Allow),
            (mirror.clone(), 8080, Allow, Allow, Allow),
            (mirror.clone(), 443, np, np, np),
            // Allowlisted with no ports key: 80 and 443 only.
            (host('d'), 80, Allow, Allow, Allow),
            (host('d'), 443, Allow, Allow, Allow),
            (host('d'), 8080, np, np, np),
            // Unknown host.
            (unknown.clone(), 80, Refuse(HostNotAllowed), Refuse(ApprovalRequired), Allow),
            (unknown.clone(), 443, Refuse(HostNotAllowed), Refuse(ApprovalRequired), Allow),
            (unknown.clone(), 8080, Refuse(HostNotAllowed), np, np),
            (unknown.clone(), 0, Refuse(HostNotAllowed), np, np),
        ];
        let strict = parse(&tpl("strict"));
        let discover = parse(&tpl("discover"));
        let open = parse(&tpl("open"));
        for (h, port, s, d, o) in rows {
            assert_eq!(strict.decide(&h, port), s, "strict {port}");
            assert_eq!(discover.decide(&h, port), d, "discover {port}");
            assert_eq!(open.decide(&h, port), o, "open {port}");
        }
    }

    #[test]
    fn decide_is_exact_match_only() {
        let p = parse(&format!("[[allow]]\nhost = \"{}\"\n", host('a')));
        assert_eq!(p.decide(&host('a'), 80), Decision::Allow);
        for bad in [
            host('a').to_uppercase(),
            format!("{}.", host('a')),
            format!("x.{}", host('a')),
            host('a').replace(".onion", ""),
            String::new(),
        ] {
            assert_eq!(
                p.decide(&bad, 80),
                Decision::Refuse(Refusal::HostNotAllowed)
            );
        }
    }

    #[test]
    fn is_listed_is_exact_and_includes_mirrors() {
        let p = parse(&format!(
            "[[allow]]\nhost = \"{}\"\nmirrors = [\"{}\"]\n",
            host('a'),
            host('b')
        ));
        assert!(p.is_listed(&host('a')));
        assert!(p.is_listed(&host('b')));
        // Known-false: any other form, and a host that is not listed.
        for bad in [
            host('c'),
            host('a').to_uppercase(),
            format!("{}.", host('a')),
            String::new(),
        ] {
            assert!(!p.is_listed(&bad), "{bad}");
        }
        assert!(!parse("mode = \"strict\"").is_listed(&host('a')));
    }

    #[test]
    fn pinned_fingerprints_are_read_in_the_forms_gpg_prints_and_belong_to_the_whole_entry() {
        let (a, b, c) = (host('a'), host('b'), host('c'));
        let plain = "AB".repeat(20);
        let p = parse(&format!(
            "[[allow]]\nhost = \"{a}\"\nmirrors = [\"{b}\"]\n\
             pgp_fingerprints = [\"{plain}\", \"0x{low}\", \"{spaced}\", \"{colons}\"]\n\
             [[allow]]\nhost = \"{c}\"\n",
            low = "cd".repeat(20),
            spaced = (0..10).map(|_| "EF01").collect::<Vec<_>>().join(" "),
            colons = (0..20).map(|_| "12").collect::<Vec<_>>().join(":"),
        ));
        let want: Vec<String> = [
            "AB".repeat(20),
            "CD".repeat(20),
            "EF01".repeat(10),
            "12".repeat(20),
        ]
        .to_vec();
        let got: Vec<String> = p.allow()[0]
            .pgp_fingerprints
            .iter()
            .map(Fingerprint::to_hex)
            .collect();
        assert_eq!(got, want);
        // The pins of an entry are the pins of its mirrors. An entry with none, and a host that is
        // not listed, have none.
        assert_eq!(p.pins_for(&a), p.pins_for(&b));
        assert_eq!(p.pins_for(&a).len(), 4);
        assert!(p.pins_for(&c).is_empty());
        assert!(p.pins_for(&host('z')).is_empty());
        assert!(p.pins_for("").is_empty());
        assert!(Policy::default().pins_for(&a).is_empty());
    }

    #[test]
    fn open_mode_needs_explicit_flag() {
        assert_eq!(code_of("mode = \"open\"").0, "policy_open_mode_not_allowed");
        assert_eq!(
            code_of("mode = \"open\"\nallow_open_mode = false").0,
            "policy_open_mode_not_allowed"
        );
        let p = parse("mode = \"open\"\nallow_open_mode = true");
        assert_eq!(p.mode(), Mode::Open);
        assert!(p.allow_open_mode());
        // The flag alone does not change the mode.
        assert_eq!(parse("allow_open_mode = true").mode(), Mode::Strict);
    }

    #[test]
    fn a_hunt_has_90_seconds_unless_the_operator_says_otherwise() {
        for text in ["", "[budget.session]\nmax_requests = 5", "[budget.hunt]"] {
            assert_eq!(parse(text).budget().hunt.deadline_secs, 90, "{text}");
        }
        for secs in [30, 90, 3600] {
            let p = parse(&format!("[budget.hunt]\ndeadline_secs = {secs}"));
            assert_eq!(p.budget().hunt.deadline_secs, secs);
        }
    }

    #[test]
    fn parse_accepts_full_valid_file() {
        let p = parse(&format!(
            "mode = \"discover\"\n\
             [[allow]]\nhost = \"{}\"\nlabel = \"site\"\nports = [443, 8443]\nmirrors = [\"{}\"]\n\
             [budget.session]\nmax_requests = 5\nmax_new_hosts = 0\nmax_bytes = 1_000\nmax_search_queries = 0\nmax_approval_prompts = 0\n\
             [budget.host]\nmax_concurrent = 1\nmin_gap_ms = 0\n\
             [budget.hunt]\ndeadline_secs = 30\n\
             [search]\nengines = [\"vormweb\"]\nacknowledged = [\"vormweb\"]\ndeadline_ms = 1_000\nbreaker_failures = 1\nbreaker_open_secs = 1\n\
             [output]\nredaction = \"off\"\nallow_unredacted = true\nkeep_email_domains = [\"corp.example\", \"a-b.test\"]\n\
             [approval]\ntimeout_secs = 7\n\
             [staleness]\nwarn_days = 10\nrefuse_days = 10\nallow_stale = true\n",
            host('a'),
            host('b')
        ));
        assert_eq!(p.mode(), Mode::Discover);
        assert_eq!(p.allow()[0].label.as_deref(), Some("site"));
        assert_eq!(p.allow()[0].ports, Some(vec![443, 8443]));
        assert_eq!(p.budget().session.max_requests, 5);
        assert_eq!(p.budget().session.max_new_hosts, 0);
        assert_eq!(p.budget().session.max_approval_prompts, 0);
        assert_eq!(p.approval().timeout_secs, 7);
        assert_eq!(p.budget().host.max_concurrent, 1);
        assert_eq!(p.budget().hunt.deadline_secs, 30);
        assert_eq!(p.search().engines, ["vormweb"]);
        assert_eq!(p.search().acknowledged, ["vormweb"]);
        assert_eq!(p.search().deadline_ms, 1_000);
        assert_eq!(p.search().breaker_failures, 1);
        assert_eq!(p.search().breaker_open_secs, 1);
        assert_eq!(p.output().redaction, Redaction::Off);
        assert_eq!(p.output().keep_email_domains, ["corp.example", "a-b.test"]);
        assert!(p.staleness().allow_stale);
    }

    #[test]
    #[rustfmt::skip]
    fn parse_rejects_known_false_inputs() {
        let a = host('a');
        let b = host('b');
        let long = format!("{}.onion", "a".repeat(57));
        let short = format!("{}.onion", "a".repeat(55));
        let al = |extra: &str| format!("[[allow]]\nhost = \"{a}\"\n{extra}");
        let h0 = Some("allow[0].host");
        // (name, text, expected code, expected path)
        let cases: Vec<(&str, String, &str, Option<&str>)> = vec![
            ("malformed toml", "mode = ".into(), "policy_syntax", None),
            ("unclosed table", "[budget".into(), "policy_syntax", None),
            ("duplicate toml key", "mode = \"strict\"\nmode = \"strict\"".into(), "policy_syntax", None),
            ("not toml at all", "\u{0}\u{1}garbage".into(), "policy_syntax", None),
            ("mode wrong type", "mode = 1".into(), "policy_wrong_type", Some("mode")),
            ("bad mode", "mode = \"Strict\"".into(), "policy_invalid_value", Some("mode")),
            ("empty mode", "mode = \"\"".into(), "policy_invalid_value", Some("mode")),
            ("flag wrong type", "allow_open_mode = \"yes\"".into(), "policy_wrong_type", Some("allow_open_mode")),
            ("unknown top key", "bogus = 1".into(), "policy_unknown_key", Some("?")),
            ("unknown allow key", al("extra = 1"), "policy_unknown_key", Some("allow[0].?")),
            ("unknown budget table", "[budget.run]\nx = 1".into(), "policy_unknown_key", Some("budget.?")),
            ("unknown session key", "[budget.session]\nmax_cats = 1".into(), "policy_unknown_key", Some("budget.session.?")),
            ("old engines table", "[engines]\nahmia = true".into(), "policy_unknown_key", Some("?")),
            ("unknown search key", "[search]\nx = 1".into(), "policy_unknown_key", Some("search.?")),
            ("unknown engine id", "[search]\nengines = [\"bing\"]\nacknowledged = [\"bing\"]".into(), "policy_invalid_value", Some("search.engines[0]")),
            ("engine without acknowledgement", "[search]\nengines = [\"vormweb\"]".into(), "policy_invalid_value", Some("search.engines[0]")),
            ("acknowledgement for another engine", "[search]\nengines = [\"vormweb\"]\nacknowledged = [\"torch\"]".into(), "policy_invalid_value", Some("search.acknowledged[0]")),
            ("acknowledgement without engine", "[search]\nacknowledged = [\"vormweb\"]".into(), "policy_invalid_value", Some("search.acknowledged[0]")),
            ("disabled engine unknown", "[search]\ndisabled = [\"bing\"]".into(), "policy_invalid_value", Some("search.disabled[0]")),
            ("engine both on and disabled", "[search]\nengines = [\"vormweb\"]\nacknowledged = [\"vormweb\"]\ndisabled = [\"vormweb\"]".into(), "policy_invalid_value", Some("search.disabled[0]")),
            ("disabled not a list", "[search]\ndisabled = \"ahmia\"".into(), "policy_wrong_type", Some("search.disabled")),
            ("engine listed twice", "[search]\nengines = [\"vormweb\", \"vormweb\"]\nacknowledged = [\"vormweb\"]".into(), "policy_invalid_value", Some("search.engines[1]")),
            ("engine id upper case", "[search]\nengines = [\"VormWeb\"]".into(), "policy_invalid_value", Some("search.engines[0]")),
            ("engine id not text", "[search]\nengines = [1]".into(), "policy_wrong_type", Some("search.engines[0]")),
            ("engines not a list", "[search]\nengines = \"vormweb\"".into(), "policy_wrong_type", Some("search.engines")),
            ("deadline too short", "[search]\ndeadline_ms = 999".into(), "policy_out_of_range", Some("search.deadline_ms")),
            ("deadline too long", "[search]\ndeadline_ms = 120001".into(), "policy_out_of_range", Some("search.deadline_ms")),
            ("breaker failures zero", "[search]\nbreaker_failures = 0".into(), "policy_out_of_range", Some("search.breaker_failures")),
            ("breaker failures absurd", "[search]\nbreaker_failures = 11".into(), "policy_out_of_range", Some("search.breaker_failures")),
            ("breaker secs zero", "[search]\nbreaker_open_secs = 0".into(), "policy_out_of_range", Some("search.breaker_open_secs")),
            ("breaker secs absurd", "[search]\nbreaker_open_secs = 3601".into(), "policy_out_of_range", Some("search.breaker_open_secs")),
            ("search not a table", "search = 1".into(), "policy_wrong_type", Some("search")),
            ("unknown output key", "[output]\nx = 1".into(), "policy_unknown_key", Some("output.?")),
            ("unknown staleness key", "[staleness]\nx = 1".into(), "policy_unknown_key", Some("staleness.?")),
            ("allow not array", "allow = 1".into(), "policy_wrong_type", Some("allow")),
            ("allow entry not table", "allow = [1]".into(), "policy_wrong_type", Some("allow[0]")),
            ("budget not table", "budget = 5".into(), "policy_wrong_type", Some("budget")),
            ("missing host", "[[allow]]\nlabel = \"x\"".into(), "policy_missing_key", h0),
            ("host wrong type", "[[allow]]\nhost = 5".into(), "policy_wrong_type", h0),
            ("host 57 chars", format!("[[allow]]\nhost = \"{long}\""), "policy_bad_host", h0),
            ("host 55 chars", format!("[[allow]]\nhost = \"{short}\""), "policy_bad_host", h0),
            ("host uppercase", format!("[[allow]]\nhost = \"{}\"", a.to_uppercase()), "policy_bad_host", h0),
            ("host no suffix", format!("[[allow]]\nhost = \"{}\"", "a".repeat(56)), "policy_bad_host", h0),
            ("host with scheme", format!("[[allow]]\nhost = \"http://{a}\""), "policy_bad_host", h0),
            ("host with path", format!("[[allow]]\nhost = \"{a}/x\""), "policy_bad_host", h0),
            ("host with port", format!("[[allow]]\nhost = \"{a}:80\""), "policy_bad_host", h0),
            ("host bad base32 char", format!("[[allow]]\nhost = \"{}1.onion\"", "a".repeat(55)), "policy_bad_host", h0),
            ("host trailing dot", format!("[[allow]]\nhost = \"{a}.\""), "policy_bad_host", h0),
            ("mirror bad", al("mirrors = [\"nope\"]"), "policy_bad_host", Some("allow[0].mirrors[0]")),
            ("mirror wrong type", al("mirrors = [1]"), "policy_wrong_type", Some("allow[0].mirrors[0]")),
            ("mirrors not array", al(&format!("mirrors = \"{b}\"")), "policy_wrong_type", Some("allow[0].mirrors")),
            ("duplicate host", format!("{}{}", al(""), al("")), "policy_duplicate_host", Some("allow[1].host")),
            ("mirror equals own host", al(&format!("mirrors = [\"{a}\"]")), "policy_duplicate_host", Some("allow[0].mirrors[0]")),
            ("mirror repeated", al(&format!("mirrors = [\"{b}\", \"{b}\"]")), "policy_duplicate_host", Some("allow[0].mirrors[1]")),
            ("mirror is another host", format!("{}[[allow]]\nhost = \"{b}\"\nmirrors = [\"{a}\"]", al("")), "policy_duplicate_host", Some("allow[1].mirrors[0]")),
            ("port 0", al("ports = [0]"), "policy_out_of_range", Some("allow[0].ports[0]")),
            ("port negative", al("ports = [-1]"), "policy_out_of_range", Some("allow[0].ports[0]")),
            ("port 65536", al("ports = [80, 65536]"), "policy_out_of_range", Some("allow[0].ports[1]")),
            ("port string", al("ports = [\"80\"]"), "policy_wrong_type", Some("allow[0].ports[0]")),
            ("port float", al("ports = [80.5]"), "policy_wrong_type", Some("allow[0].ports[0]")),
            ("ports not array", al("ports = 80"), "policy_wrong_type", Some("allow[0].ports")),
            ("ports empty", al("ports = []"), "policy_invalid_value", Some("allow[0].ports")),
            ("pin not an array", al("pgp_fingerprints = \"AB\""), "policy_wrong_type", Some("allow[0].pgp_fingerprints")),
            ("pin not text", al("pgp_fingerprints = [1]"), "policy_wrong_type", Some("allow[0].pgp_fingerprints[0]")),
            ("pin too short", al(&format!("pgp_fingerprints = [\"{}\"]", "AB".repeat(19))), "policy_invalid_value", Some("allow[0].pgp_fingerprints[0]")),
            ("pin too long", al(&format!("pgp_fingerprints = [\"{}\"]", "AB".repeat(21))), "policy_invalid_value", Some("allow[0].pgp_fingerprints[0]")),
            ("pin not hex", al(&format!("pgp_fingerprints = [\"{}\"]", "GH".repeat(20))), "policy_invalid_value", Some("allow[0].pgp_fingerprints[0]")),
            ("pin is a key id", al("pgp_fingerprints = [\"E4708332447D83B9\"]"), "policy_invalid_value", Some("allow[0].pgp_fingerprints[0]")),
            ("pin empty", al("pgp_fingerprints = [\"\"]"), "policy_invalid_value", Some("allow[0].pgp_fingerprints[0]")),
            ("pin twice", al(&format!("pgp_fingerprints = [\"{0}\", \"{0}\"]", "AB".repeat(20))), "policy_invalid_value", Some("allow[0].pgp_fingerprints[1]")),
            ("pin twice in two forms", al(&format!("pgp_fingerprints = [\"{}\", \"{}\"]", "AB".repeat(20), "ab".repeat(20))), "policy_invalid_value", Some("allow[0].pgp_fingerprints[1]")),
            ("too many pins", al(&format!("pgp_fingerprints = [{}]", (0..9).map(|i| format!("\"{}\"", format!("{i:02}").repeat(20))).collect::<Vec<_>>().join(", "))), "policy_out_of_range", Some("allow[0].pgp_fingerprints")),
            ("label too long", al(&format!("label = \"{}\"", "x".repeat(81))), "policy_invalid_value", Some("allow[0].label")),
            ("label control char", al("label = \"a\\nb\""), "policy_invalid_value", Some("allow[0].label")),
            ("label wrong type", al("label = 1"), "policy_wrong_type", Some("allow[0].label")),
            ("requests negative", "[budget.session]\nmax_requests = -1".into(), "policy_out_of_range", Some("budget.session.max_requests")),
            ("requests zero", "[budget.session]\nmax_requests = 0".into(), "policy_out_of_range", Some("budget.session.max_requests")),
            ("requests absurd", "[budget.session]\nmax_requests = 100001".into(), "policy_out_of_range", Some("budget.session.max_requests")),
            ("requests i64 max", "[budget.session]\nmax_requests = 9223372036854775807".into(), "policy_out_of_range", Some("budget.session.max_requests")),
            ("requests string", "[budget.session]\nmax_requests = \"200\"".into(), "policy_wrong_type", Some("budget.session.max_requests")),
            ("requests float", "[budget.session]\nmax_requests = 1.5".into(), "policy_wrong_type", Some("budget.session.max_requests")),
            ("requests bool", "[budget.session]\nmax_requests = true".into(), "policy_wrong_type", Some("budget.session.max_requests")),
            ("new hosts negative", "[budget.session]\nmax_new_hosts = -5".into(), "policy_out_of_range", Some("budget.session.max_new_hosts")),
            ("new hosts absurd", "[budget.session]\nmax_new_hosts = 10001".into(), "policy_out_of_range", Some("budget.session.max_new_hosts")),
            ("bytes zero", "[budget.session]\nmax_bytes = 0".into(), "policy_out_of_range", Some("budget.session.max_bytes")),
            ("bytes negative", "[budget.session]\nmax_bytes = -1".into(), "policy_out_of_range", Some("budget.session.max_bytes")),
            ("bytes absurd", "[budget.session]\nmax_bytes = 10_000_000_001".into(), "policy_out_of_range", Some("budget.session.max_bytes")),
            ("queries negative", "[budget.session]\nmax_search_queries = -1".into(), "policy_out_of_range", Some("budget.session.max_search_queries")),
            ("queries absurd", "[budget.session]\nmax_search_queries = 10001".into(), "policy_out_of_range", Some("budget.session.max_search_queries")),
            ("prompts negative", "[budget.session]\nmax_approval_prompts = -1".into(), "policy_out_of_range", Some("budget.session.max_approval_prompts")),
            ("prompts absurd", "[budget.session]\nmax_approval_prompts = 1001".into(), "policy_out_of_range", Some("budget.session.max_approval_prompts")),
            ("approval timeout zero", "[approval]\ntimeout_secs = 0".into(), "policy_out_of_range", Some("approval.timeout_secs")),
            ("approval timeout absurd", "[approval]\ntimeout_secs = 601".into(), "policy_out_of_range", Some("approval.timeout_secs")),
            ("approval timeout text", "[approval]\ntimeout_secs = \"120\"".into(), "policy_wrong_type", Some("approval.timeout_secs")),
            ("approval unknown key", "[approval]\nauto = true".into(), "policy_unknown_key", Some("approval.?")),
            ("approval not a table", "approval = 5".into(), "policy_wrong_type", Some("approval")),
            ("concurrent zero", "[budget.host]\nmax_concurrent = 0".into(), "policy_out_of_range", Some("budget.host.max_concurrent")),
            ("concurrent absurd", "[budget.host]\nmax_concurrent = 9".into(), "policy_out_of_range", Some("budget.host.max_concurrent")),
            ("gap negative", "[budget.host]\nmin_gap_ms = -1".into(), "policy_out_of_range", Some("budget.host.min_gap_ms")),
            ("gap absurd", "[budget.host]\nmin_gap_ms = 600001".into(), "policy_out_of_range", Some("budget.host.min_gap_ms")),
            ("hunt deadline too short", "[budget.hunt]\ndeadline_secs = 29".into(), "policy_out_of_range", Some("budget.hunt.deadline_secs")),
            ("hunt deadline zero", "[budget.hunt]\ndeadline_secs = 0".into(), "policy_out_of_range", Some("budget.hunt.deadline_secs")),
            ("hunt deadline too long", "[budget.hunt]\ndeadline_secs = 3601".into(), "policy_out_of_range", Some("budget.hunt.deadline_secs")),
            ("hunt deadline text", "[budget.hunt]\ndeadline_secs = \"90\"".into(), "policy_wrong_type", Some("budget.hunt.deadline_secs")),
            ("hunt unknown key", "[budget.hunt]\ntimeout_secs = 90".into(), "policy_unknown_key", Some("budget.hunt.?")),
            ("redaction bad", "[output]\nredaction = \"loose\"".into(), "policy_invalid_value", Some("output.redaction")),
            ("redaction off no flag", "[output]\nredaction = \"off\"".into(), "policy_unredacted_not_allowed", None),
            ("keep domains not a list", "[output]\nkeep_email_domains = \"corp.example\"".into(), "policy_wrong_type", Some("output.keep_email_domains")),
            ("keep domain not text", "[output]\nkeep_email_domains = [1]".into(), "policy_wrong_type", Some("output.keep_email_domains[0]")),
            ("keep domain empty", "[output]\nkeep_email_domains = [\"\"]".into(), "policy_invalid_value", Some("output.keep_email_domains[0]")),
            ("keep domain one label", "[output]\nkeep_email_domains = [\"com\"]".into(), "policy_invalid_value", Some("output.keep_email_domains[0]")),
            ("keep domain wildcard", "[output]\nkeep_email_domains = [\"*.example.com\"]".into(), "policy_invalid_value", Some("output.keep_email_domains[0]")),
            ("keep domain with at", "[output]\nkeep_email_domains = [\"@corp.example\"]".into(), "policy_invalid_value", Some("output.keep_email_domains[0]")),
            ("keep domain upper case", "[output]\nkeep_email_domains = [\"Corp.example\"]".into(), "policy_invalid_value", Some("output.keep_email_domains[0]")),
            ("keep domain dot at end", "[output]\nkeep_email_domains = [\"corp.example.\"]".into(), "policy_invalid_value", Some("output.keep_email_domains[0]")),
            ("keep domain empty label", "[output]\nkeep_email_domains = [\"a..example\"]".into(), "policy_invalid_value", Some("output.keep_email_domains[0]")),
            ("keep domain hyphen edge", "[output]\nkeep_email_domains = [\"-a.example\"]".into(), "policy_invalid_value", Some("output.keep_email_domains[0]")),
            ("keep domain non ascii", "[output]\nkeep_email_domains = [\"b\u{fc}cher.example\"]".into(), "policy_invalid_value", Some("output.keep_email_domains[0]")),
            ("keep domain label too long", format!("[output]\nkeep_email_domains = [\"{}.example\"]", "a".repeat(64)), "policy_invalid_value", Some("output.keep_email_domains[0]")),
            ("keep domains over the cap", format!("[output]\nkeep_email_domains = [{}]", vec!["\"a.example\""; 101].join(",")), "policy_invalid_value", Some("output.keep_email_domains")),
            ("unredacted flag wrong type", "[output]\nallow_unredacted = 1".into(), "policy_wrong_type", Some("output.allow_unredacted")),
            ("warn after refuse", "[staleness]\nwarn_days = 200\nrefuse_days = 100".into(), "policy_invalid_value", Some("staleness.warn_days")),
            ("warn zero", "[staleness]\nwarn_days = 0".into(), "policy_out_of_range", Some("staleness.warn_days")),
            ("refuse negative", "[staleness]\nrefuse_days = -1".into(), "policy_out_of_range", Some("staleness.refuse_days")),
            ("refuse absurd", "[staleness]\nrefuse_days = 3651".into(), "policy_out_of_range", Some("staleness.refuse_days")),
        ];
        for (name, text, code, path) in cases {
            let (got_code, got_path) = code_of(&text);
            assert_eq!(got_code, code, "{name}");
            assert_eq!(got_path.as_deref(), path, "{name}");
        }
    }

    #[test]
    fn errors_do_not_echo_file_text() {
        let secret = "hunter2-secret-value";
        let long_key = "k".repeat(65);
        let texts = [
            format!("mode = \"{secret}\""),
            format!("\"{secret} with space\" = 1"),
            format!("{long_key} = 1"),
            format!("{secret} = 1"),
            format!("[output]\n{secret} = 1"),
            format!("[[allow]]\nhost = \"{secret}\""),
            format!(
                "[[allow]]\nhost = \"{}\"\nlabel = 5\n{secret} = 1",
                host('a')
            ),
            format!("mode = {secret}"),
            format!("[budget.session]\nmax_requests = \"{secret}\""),
        ];
        for text in texts {
            let e = Policy::from_toml(&text).unwrap_err();
            let shown = format!("{e} {e:?}");
            assert!(!shown.contains(secret), "{shown}");
            assert!(!shown.contains(&long_key), "{shown}");
        }
    }

    #[test]
    fn an_unknown_key_is_named_by_its_table_and_line() {
        let a = host('a');
        let cases = [
            ("typo = 1".to_owned(), "?", 1),
            ("mode = \"strict\"\n\ntypo = 1".to_owned(), "?", 3),
            ("\"a.b typo\" = 1".to_owned(), "?", 1),
            ("[output]\ntypo = 1".to_owned(), "output.?", 2),
            (
                "[budget.session]\n\n\"ty.po\" = 1".to_owned(),
                "budget.session.?",
                3,
            ),
            (
                format!("[[allow]]\nhost = \"{a}\"\ntypo = 1"),
                "allow[0].?",
                3,
            ),
        ];
        for (text, path, line) in cases {
            let e = Policy::from_toml(&text).unwrap_err();
            assert_eq!(
                e.to_string(),
                format!("policy_unknown_key at {path} line {line}"),
                "{text}"
            );
            assert!(!format!("{e:?}").contains("typo"), "{e:?}");
        }
    }

    #[test]
    fn syntax_error_reports_line_only() {
        let e = Policy::from_toml("mode = \"strict\"\n\nmode = ").unwrap_err();
        assert_eq!(e, PolicyError::Syntax { line: Some(3) });
        assert_eq!(e.to_string(), "policy_syntax at line 3");
    }
}
