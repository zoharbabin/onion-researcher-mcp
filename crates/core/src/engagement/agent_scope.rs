//! `[agent_scope]`: what an agent may declare in a session (control ENG-06, design (b) of
//! `plans/AGENT_DECLARED_SCOPE.md`).
//!
//! The table is optional. Without it every default below applies, which is permissive on
//! purpose (owner decision of 2026-12-16): the operator narrows it, not the other way round.
//! Unknown keys, wrong types and values outside their range stop the load, as everywhere else
//! in the file.
//!
//! | Key | Default | Allowed |
//! |---|---|---|
//! | `enabled` | `true` | bool |
//! | `kinds` | the seven [`SubjectKind::DECLARABLE`] kinds | a non-empty subset of them, each once |
//! | `modes` | the `modes` of the engagement | a non-empty subset of them, each once |
//! | `max_depth` | 3 | 1 to 5 |
//! | `max_subjects` | 25 | 1 to 200 |
//! | `max_per_24h` | 25 | 1 to 200 |
//!
//! `own_onion` and `honeytoken` are not declarable in any setting, so a `kinds` list that names
//! one is an error. An empty `kinds` or `modes` list is an error too: `enabled = false` is the
//! way to turn declares off.

use toml::de::DeValue;

use super::{EngagementError, ErrorKind, Fields, HuntMode, Item, Src, SubjectKind, join};

/// Default and largest value of `max_depth`.
pub const DEFAULT_MAX_DEPTH: u8 = 3;
pub const MAX_DEPTH_LIMIT: u8 = 5;
/// Default and largest value of `max_subjects`.
pub const DEFAULT_MAX_SUBJECTS: u32 = 25;
pub const MAX_SUBJECTS_LIMIT: u32 = 200;
/// Default and largest value of `max_per_24h`.
pub const DEFAULT_MAX_PER_24H: u32 = 25;
pub const MAX_PER_24H_LIMIT: u32 = 200;

/// The limits of agent declares for one engagement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentScope {
    enabled: bool,
    kinds: Vec<SubjectKind>,
    modes: Vec<HuntMode>,
    max_depth: u8,
    max_subjects: u32,
    max_per_24h: u32,
}

impl AgentScope {
    /// The scope of a file with no `[agent_scope]` table. `engagement_modes` are the modes of
    /// the engagement.
    fn permissive(engagement_modes: &[HuntMode]) -> AgentScope {
        AgentScope {
            enabled: true,
            kinds: SubjectKind::DECLARABLE.to_vec(),
            modes: engagement_modes.to_vec(),
            max_depth: DEFAULT_MAX_DEPTH,
            max_subjects: DEFAULT_MAX_SUBJECTS,
            max_per_24h: DEFAULT_MAX_PER_24H,
        }
    }

    /// False gives back the old model: no declare is accepted.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// The kinds an agent may declare, in the order of [`SubjectKind::ALL`].
    pub fn kinds(&self) -> &[SubjectKind] {
        &self.kinds
    }

    /// The modes a declared subject may run, in the order of [`HuntMode::ALL`]. A subset of the
    /// engagement modes.
    pub fn modes(&self) -> &[HuntMode] {
        &self.modes
    }

    /// Most hops from an operator subject (depth 0).
    pub fn max_depth(&self) -> u8 {
        self.max_depth
    }

    /// Most declared subjects in one session.
    pub fn max_subjects(&self) -> u32 {
        self.max_subjects
    }

    /// Most new declared subjects in any rolling 24 hours of this process.
    pub fn max_per_24h(&self) -> u32 {
        self.max_per_24h
    }

    pub fn allows_kind(&self, kind: SubjectKind) -> bool {
        self.kinds.contains(&kind)
    }

    pub fn allows_mode(&self, mode: HuntMode) -> bool {
        self.modes.contains(&mode)
    }
}

impl Src<'_> {
    /// The `[agent_scope]` table, or the permissive defaults when `item` is `None`.
    pub(super) fn agent_scope(
        &self,
        item: Option<&Item<'_>>,
        engagement_modes: &[HuntMode],
    ) -> Result<AgentScope, EngagementError> {
        let mut scope = AgentScope::permissive(engagement_modes);
        let Some(item) = item else {
            return Ok(scope);
        };
        let DeValue::Table(table) = item.get_ref() else {
            return Err(self.err_at(ErrorKind::WrongType, "agent_scope", item));
        };
        let mut f = Fields::new(table, "agent_scope");
        if let Some(it) = f.take("enabled") {
            scope.enabled = self.bool_of(it, &join("agent_scope", "enabled"))?;
        }
        if let Some(it) = f.take("kinds") {
            scope.kinds = self.scope_kinds(it)?;
        }
        if let Some(it) = f.take("modes") {
            scope.modes = self.scope_modes(it, engagement_modes)?;
        }
        if let Some(it) = f.take("max_depth") {
            let n = self.int_in(
                it,
                &join("agent_scope", "max_depth"),
                1,
                i64::from(MAX_DEPTH_LIMIT),
            )?;
            scope.max_depth = u8::try_from(n)
                .map_err(|_| self.err_at(ErrorKind::OutOfRange, "agent_scope.max_depth", it))?;
        }
        if let Some(it) = f.take("max_subjects") {
            scope.max_subjects = self.scope_count(it, "max_subjects", MAX_SUBJECTS_LIMIT)?;
        }
        if let Some(it) = f.take("max_per_24h") {
            scope.max_per_24h = self.scope_count(it, "max_per_24h", MAX_PER_24H_LIMIT)?;
        }
        f.finish(self)?;
        Ok(scope)
    }

    fn scope_count(&self, item: &Item<'_>, key: &str, max: u32) -> Result<u32, EngagementError> {
        let path = join("agent_scope", key);
        let n = self.int_in(item, &path, 1, i64::from(max))?;
        u32::try_from(n).map_err(|_| self.err_at(ErrorKind::OutOfRange, &path, item))
    }

    fn scope_kinds(&self, item: &Item<'_>) -> Result<Vec<SubjectKind>, EngagementError> {
        let base = "agent_scope.kinds";
        let list = self.list(item, base, SubjectKind::DECLARABLE.len())?;
        if list.is_empty() {
            return Err(self.err_at(ErrorKind::InvalidValue, base, item));
        }
        let mut seen: Vec<SubjectKind> = Vec::with_capacity(list.len());
        for (i, k) in list.iter().enumerate() {
            let path = format!("{base}[{i}]");
            let kind = SubjectKind::from_code(self.str_of(k, &path)?)
                .filter(|k| k.is_declarable())
                .ok_or_else(|| self.err_at(ErrorKind::InvalidValue, &path, k))?;
            if seen.contains(&kind) {
                return Err(self.err_at(ErrorKind::DuplicateKind, &path, k));
            }
            seen.push(kind);
        }
        Ok(SubjectKind::DECLARABLE
            .into_iter()
            .filter(|k| seen.contains(k))
            .collect())
    }

    fn scope_modes(
        &self,
        item: &Item<'_>,
        engagement_modes: &[HuntMode],
    ) -> Result<Vec<HuntMode>, EngagementError> {
        let base = "agent_scope.modes";
        let list = self.list(item, base, HuntMode::ALL.len())?;
        if list.is_empty() {
            return Err(self.err_at(ErrorKind::InvalidValue, base, item));
        }
        let mut seen: Vec<HuntMode> = Vec::with_capacity(list.len());
        for (i, m) in list.iter().enumerate() {
            let path = format!("{base}[{i}]");
            let mode = HuntMode::from_code(self.str_of(m, &path)?)
                .filter(|m| engagement_modes.contains(m))
                .ok_or_else(|| self.err_at(ErrorKind::InvalidValue, &path, m))?;
            if seen.contains(&mode) {
                return Err(self.err_at(ErrorKind::DuplicateMode, &path, m));
            }
            seen.push(mode);
        }
        Ok(HuntMode::ALL
            .into_iter()
            .filter(|m| seen.contains(m))
            .collect())
    }
}

/// Why the agent declares a subject. A closed set: the agent picks a code, never writes a
/// reason. The code is the agent's own claim and a report says so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeclareWhy {
    SameEntity,
    RelatedEntity,
    PersonLinked,
    IndicatorSeen,
    UserAsked,
    Other,
}

impl DeclareWhy {
    pub const ALL: [DeclareWhy; 6] = [
        DeclareWhy::SameEntity,
        DeclareWhy::RelatedEntity,
        DeclareWhy::PersonLinked,
        DeclareWhy::IndicatorSeen,
        DeclareWhy::UserAsked,
        DeclareWhy::Other,
    ];

    pub fn code(self) -> &'static str {
        match self {
            DeclareWhy::SameEntity => "same_entity",
            DeclareWhy::RelatedEntity => "related_entity",
            DeclareWhy::PersonLinked => "person_linked",
            DeclareWhy::IndicatorSeen => "indicator_seen",
            DeclareWhy::UserAsked => "user_asked",
            DeclareWhy::Other => "other",
        }
    }

    /// Exact match on [`DeclareWhy::code`]. Anything else is `None`.
    pub fn from_code(s: &str) -> Option<DeclareWhy> {
        DeclareWhy::ALL.into_iter().find(|w| w.code() == s)
    }
}
