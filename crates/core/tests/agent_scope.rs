#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
//! Agent-declared scope, the core model (control ENG-06 and the sanitize and length-cap part of
//! LLM-11, task P8-2, `plans/AGENT_DECLARED_SCOPE.md` (b) and (d)).
//!
//! Every name, address and credential here is made up or a documented example value. Secret
//! shaped values are put together at run time so a source scanner does not see them whole.

use onion_researcher_core::engagement::{
    AgentScope, DeclareRefusal, DeclareRequest, DeclareWhy, Engagement, ErrorKind, FixedLimit,
    HuntMode, Intent, Origin, PersonBasis, Refusal, SessionScope, SubjectKey, SubjectKind,
};

const STARTS: u64 = 1_798_761_600; // 2027-01-01T00:00:00Z
const EXPIRES: u64 = 1_806_537_600; // 2027-04-01T00:00:00Z
const NOW: u64 = STARTS + 1000;
const DAY: u64 = 86_400;
const ONION: &str = "366ltqvokspi6itp5a65mh6k5fcisx3hxniw43elg6dyoeylbsresuqd.onion";
/// An onion service of the Tor Project (a v3 address with a high-entropy label).
const TP_ONION: &str = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion";

const ALL_MODES: &str = r#"["brand_exposure", "credential_exposure", "leak_site_watch", "supplier_watch", "person_exposure", "secret_leak", "clone_hunt", "vuln_chatter", "access_broker_watch", "actor_profile", "ioc_pivot", "payment_fraud", "own_onion_audit", "source_health"]"#;

fn file(modes: &str, scope: &str) -> String {
    format!(
        r#"id = "eng-1"
owner = "ops@example.com"
approver = "lead@example.com"
purpose = "own_org_threat_intel"
basis = "Policy SEC-1, ticket EX-1"
starts = 2027-01-01T00:00:00Z
expires = 2027-04-01T00:00:00Z
modes = {modes}

[[subject]]
id = "org-main"
kind = "organization"
names = ["Example Corp", "ExampleCorp"]
domains = ["example.com"]

[[subject]]
id = "brand-1"
kind = "brand"
names = ["ExampleWidget"]

[[subject]]
id = "supplier-1"
kind = "supplier"
names = ["Acme Example Ltd"]

[[subject]]
id = "onion-1"
kind = "own_onion"
onions = ["{ONION}"]

[[subject]]
id = "ind-1"
kind = "indicator"
values = ["CVE-2099-0001"]

[[subject]]
id = "tok-1"
kind = "honeytoken"
values = ["EXAMPLE-HONEYTOKEN-0000"]

[[subject]]
id = "person-1"
kind = "person"
names = ["Jane Example"]
emails = ["Jane.Example@example.com"]
person_basis = "consent"
{scope}
"#
    )
}

fn key() -> SubjectKey {
    SubjectKey::stable([7; 32])
}

fn parse(text: &str) -> Result<Engagement, onion_researcher_core::engagement::EngagementError> {
    Engagement::parse(text.as_bytes(), &key())
}

fn kind_and_path(text: &str) -> (ErrorKind, String) {
    let e = parse(text).expect_err("must be refused");
    (e.kind(), e.path().to_owned())
}

/// A session: the engagement, the key and the set of declared subjects.
struct Rig {
    e: Engagement,
    set: SessionScope,
}

/// What a declare gave back, owned.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Got {
    id: String,
    origin: Origin,
    created: bool,
}

impl Rig {
    fn new(scope: &str) -> Rig {
        Rig::with_modes(ALL_MODES, scope)
    }

    fn with_modes(modes: &str, scope: &str) -> Rig {
        Rig {
            e: parse(&file(modes, scope)).unwrap(),
            set: SessionScope::new(),
        }
    }

    /// The opaque id of an operator subject, by its label.
    fn op(&self, label: &str) -> String {
        self.e.operator_subject(label).unwrap().id().to_owned()
    }

    /// One declare. A refusal must leave the set as it was.
    fn try_declare(&mut self, r: &Req) -> Result<Got, DeclareRefusal> {
        let parent = r.parent.clone().unwrap_or_else(|| self.op("org-main"));
        let intent = r.intent.unwrap_or_else(|| r.mode.allowed_intents()[0]);
        let values: Vec<&str> = r.values.iter().map(String::as_str).collect();
        let before = self.set.len();
        let left = self.set.declared_left(&self.e, r.now);
        let req = DeclareRequest {
            now: r.now,
            mode: r.mode,
            intent,
            parent: &parent,
            kind: r.kind,
            why: r.why,
            values: &values,
        };
        let out = self.set.declare(&self.e, &key(), &req).map(|p| Got {
            id: p.subject.id().to_owned(),
            origin: p.origin,
            created: p.created,
        });
        match &out {
            Err(_) => {
                assert_eq!(self.set.len(), before, "a refusal added a subject");
                assert_eq!(self.set.declared_left(&self.e, r.now), left);
            }
            Ok(g) => assert_eq!(self.set.len(), before + usize::from(g.created)),
        }
        out
    }

    fn ok(&mut self, r: &Req) -> Got {
        self.try_declare(r).unwrap()
    }

    fn authorize(&self, now: u64, mode: HuntMode, id: &str) -> Result<(), Refusal> {
        self.set
            .authorize(&self.e, now, mode, id, mode.allowed_intents()[0])
            .map(|_| ())
    }
}

#[derive(Clone)]
struct Req {
    now: u64,
    parent: Option<String>,
    kind: SubjectKind,
    mode: HuntMode,
    intent: Option<Intent>,
    why: DeclareWhy,
    values: Vec<String>,
}

impl Req {
    fn new(kind: SubjectKind, mode: HuntMode, values: &[&str]) -> Req {
        Req {
            now: NOW,
            parent: None,
            kind,
            mode,
            intent: None,
            why: DeclareWhy::SameEntity,
            values: values.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn org(values: &[&str]) -> Req {
        Req::new(SubjectKind::Organization, HuntMode::BrandExposure, values)
    }

    fn person(values: &[&str]) -> Req {
        Req::new(SubjectKind::Person, HuntMode::PersonExposure, values)
    }

    fn indicator(values: &[&str]) -> Req {
        Req::new(SubjectKind::Indicator, HuntMode::IocPivot, values)
    }

    fn parent(mut self, id: &str) -> Req {
        self.parent = Some(id.to_owned());
        self
    }

    fn at(mut self, now: u64) -> Req {
        self.now = now;
        self
    }

    fn why(mut self, why: DeclareWhy) -> Req {
        self.why = why;
        self
    }

    fn intent(mut self, intent: Intent) -> Req {
        self.intent = Some(intent);
        self
    }
}

fn refusal(code: DeclareRefusal) -> Result<Got, DeclareRefusal> {
    Err(code)
}

fn is_opaque(id: &str) -> bool {
    id.len() == 12
        && id.starts_with("s-")
        && id[2..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

// ------------------------------------------------------------------ [agent_scope] parsing

#[test]
fn agent_scope_defaults_and_ranges() {
    // No table: the permissive defaults of design (b).
    let e = parse(&file(ALL_MODES, "")).unwrap();
    let s = e.agent_scope();
    assert!(s.enabled());
    assert_eq!(s.kinds(), SubjectKind::DECLARABLE.as_slice());
    assert_eq!(s.kinds().len(), 7);
    assert!(!s.kinds().contains(&SubjectKind::OwnOnion));
    assert!(!s.kinds().contains(&SubjectKind::Honeytoken));
    assert_eq!(s.modes(), e.modes());
    assert_eq!(s.max_depth(), 3);
    assert_eq!(s.max_subjects(), 25);
    assert_eq!(s.max_per_24h(), 25);

    // An empty table is the same as no table.
    let empty = parse(&file(ALL_MODES, "[agent_scope]")).unwrap();
    assert_eq!(empty.agent_scope(), s);

    // The default modes follow the modes of the engagement.
    let few = parse(&file(r#"["brand_exposure", "supplier_watch"]"#, "")).unwrap();
    assert_eq!(
        few.agent_scope().modes(),
        &[HuntMode::BrandExposure, HuntMode::SupplierWatch]
    );

    // Every key at its lowest and highest allowed value.
    let low = parse(&file(
        ALL_MODES,
        "[agent_scope]\nenabled = false\nmax_depth = 1\nmax_subjects = 1\nmax_per_24h = 1",
    ))
    .unwrap();
    let l = low.agent_scope();
    assert!(!l.enabled());
    assert_eq!(
        (l.max_depth(), l.max_subjects(), l.max_per_24h()),
        (1, 1, 1)
    );
    let high = parse(&file(
        ALL_MODES,
        "[agent_scope]\nmax_depth = 5\nmax_subjects = 200\nmax_per_24h = 200",
    ))
    .unwrap();
    let h = high.agent_scope();
    assert_eq!(
        (h.max_depth(), h.max_subjects(), h.max_per_24h()),
        (5, 200, 200)
    );

    // Kinds and modes come back in the order of the enums, whatever the file order.
    let set = parse(&file(
        ALL_MODES,
        r#"[agent_scope]
kinds = ["person", "domain", "organization"]
modes = ["supplier_watch", "brand_exposure"]"#,
    ))
    .unwrap();
    assert_eq!(
        set.agent_scope().kinds(),
        &[
            SubjectKind::Organization,
            SubjectKind::Domain,
            SubjectKind::Person
        ]
    );
    assert_eq!(
        set.agent_scope().modes(),
        &[HuntMode::BrandExposure, HuntMode::SupplierWatch]
    );
    assert!(set.agent_scope().allows_kind(SubjectKind::Person));
    assert!(!set.agent_scope().allows_kind(SubjectKind::Brand));
    assert!(set.agent_scope().allows_mode(HuntMode::SupplierWatch));
    assert!(!set.agent_scope().allows_mode(HuntMode::IocPivot));

    // A key outside its range, a wrong type, an unknown key or a bad list stops the load.
    let cases: [(&str, &str, ErrorKind, &str); 35] = [
        (
            "depth 0",
            "max_depth = 0",
            ErrorKind::OutOfRange,
            "agent_scope.max_depth",
        ),
        (
            "depth 6",
            "max_depth = 6",
            ErrorKind::OutOfRange,
            "agent_scope.max_depth",
        ),
        (
            "depth negative",
            "max_depth = -1",
            ErrorKind::OutOfRange,
            "agent_scope.max_depth",
        ),
        (
            "depth huge",
            "max_depth = 9999999999999",
            ErrorKind::OutOfRange,
            "agent_scope.max_depth",
        ),
        (
            "subjects 0",
            "max_subjects = 0",
            ErrorKind::OutOfRange,
            "agent_scope.max_subjects",
        ),
        (
            "subjects 201",
            "max_subjects = 201",
            ErrorKind::OutOfRange,
            "agent_scope.max_subjects",
        ),
        (
            "subjects negative",
            "max_subjects = -5",
            ErrorKind::OutOfRange,
            "agent_scope.max_subjects",
        ),
        (
            "per day 0",
            "max_per_24h = 0",
            ErrorKind::OutOfRange,
            "agent_scope.max_per_24h",
        ),
        (
            "per day 201",
            "max_per_24h = 201",
            ErrorKind::OutOfRange,
            "agent_scope.max_per_24h",
        ),
        (
            "depth is a string",
            "max_depth = \"3\"",
            ErrorKind::WrongType,
            "agent_scope.max_depth",
        ),
        (
            "depth is a float",
            "max_depth = 2.5",
            ErrorKind::WrongType,
            "agent_scope.max_depth",
        ),
        (
            "subjects is a bool",
            "max_subjects = true",
            ErrorKind::WrongType,
            "agent_scope.max_subjects",
        ),
        (
            "enabled is a string",
            "enabled = \"yes\"",
            ErrorKind::WrongType,
            "agent_scope.enabled",
        ),
        (
            "enabled is a number",
            "enabled = 1",
            ErrorKind::WrongType,
            "agent_scope.enabled",
        ),
        (
            "kinds is a string",
            "kinds = \"person\"",
            ErrorKind::WrongType,
            "agent_scope.kinds",
        ),
        (
            "modes is a number",
            "modes = 3",
            ErrorKind::WrongType,
            "agent_scope.modes",
        ),
        (
            "unknown key",
            "max_depht = 3",
            ErrorKind::UnknownKey,
            "agent_scope.?",
        ),
        (
            "a key of the file in the table",
            "tlp = \"red\"",
            ErrorKind::UnknownKey,
            "agent_scope.?",
        ),
        (
            "kinds empty",
            "kinds = []",
            ErrorKind::InvalidValue,
            "agent_scope.kinds",
        ),
        (
            "kinds names own_onion",
            "kinds = [\"own_onion\"]",
            ErrorKind::InvalidValue,
            "agent_scope.kinds[0]",
        ),
        (
            "kinds names honeytoken",
            "kinds = [\"organization\", \"honeytoken\"]",
            ErrorKind::InvalidValue,
            "agent_scope.kinds[1]",
        ),
        (
            "kinds names an unknown kind",
            "kinds = [\"company\"]",
            ErrorKind::InvalidValue,
            "agent_scope.kinds[0]",
        ),
        (
            "kinds item is a number",
            "kinds = [1]",
            ErrorKind::WrongType,
            "agent_scope.kinds[0]",
        ),
        (
            "kinds names one twice",
            "kinds = [\"person\", \"person\"]",
            ErrorKind::DuplicateKind,
            "agent_scope.kinds[1]",
        ),
        (
            "kinds is longer than the kinds there are",
            "kinds = [\"organization\", \"domain\", \"brand\", \"product\", \"supplier\", \"indicator\", \"person\", \"person\"]",
            ErrorKind::TooMany,
            "agent_scope.kinds",
        ),
        (
            "modes empty",
            "modes = []",
            ErrorKind::InvalidValue,
            "agent_scope.modes",
        ),
        (
            "modes names an unknown mode",
            "modes = [\"nope\"]",
            ErrorKind::InvalidValue,
            "agent_scope.modes[0]",
        ),
        (
            "modes names one twice",
            "modes = [\"brand_exposure\", \"brand_exposure\"]",
            ErrorKind::DuplicateMode,
            "agent_scope.modes[1]",
        ),
        (
            "modes is longer than the modes there are",
            "modes = [\"brand_exposure\", \"credential_exposure\", \"leak_site_watch\", \"supplier_watch\", \"person_exposure\", \"secret_leak\", \"clone_hunt\", \"vuln_chatter\", \"access_broker_watch\", \"actor_profile\", \"ioc_pivot\", \"payment_fraud\", \"own_onion_audit\", \"source_health\", \"brand_exposure\"]",
            ErrorKind::TooMany,
            "agent_scope.modes",
        ),
        (
            "the first key is fine and the second is not",
            "enabled = true\nmax_depth = 0",
            ErrorKind::OutOfRange,
            "agent_scope.max_depth",
        ),
        (
            "kinds with a bad item after a good one",
            "kinds = [\"person\", \"x\"]",
            ErrorKind::InvalidValue,
            "agent_scope.kinds[1]",
        ),
        (
            "depth in hex out of range",
            "max_depth = 0x10",
            ErrorKind::OutOfRange,
            "agent_scope.max_depth",
        ),
        (
            "per day hex out of range",
            "max_per_24h = 0xFF",
            ErrorKind::OutOfRange,
            "agent_scope.max_per_24h",
        ),
        (
            "subjects hex out of range",
            "max_subjects = 0xC9",
            ErrorKind::OutOfRange,
            "agent_scope.max_subjects",
        ),
        (
            "a table in the table",
            "[agent_scope.limits]\nx = 1",
            ErrorKind::UnknownKey,
            "agent_scope.?",
        ),
    ];
    for (name, body, kind, path) in cases {
        let text = file(ALL_MODES, &format!("[agent_scope]\n{body}"));
        assert_eq!(kind_and_path(&text), (kind, path.to_owned()), "{name}");
    }

    // The table itself must be a table.
    assert_eq!(
        kind_and_path(&file(ALL_MODES, "").replacen("modes = ", "agent_scope = 3\nmodes = ", 1)),
        (ErrorKind::WrongType, "agent_scope".to_owned())
    );
    assert_eq!(
        kind_and_path(&file(ALL_MODES, "[[agent_scope]]\nenabled = true")),
        (ErrorKind::WrongType, "agent_scope".to_owned())
    );

    // `modes` is a subset of the engagement modes: a mode the engagement lacks is refused.
    let text = file(
        r#"["brand_exposure", "supplier_watch"]"#,
        "[agent_scope]\nmodes = [\"brand_exposure\", \"ioc_pivot\"]",
    );
    assert_eq!(
        kind_and_path(&text),
        (ErrorKind::InvalidValue, "agent_scope.modes[1]".to_owned())
    );
}

#[test]
fn an_agent_scope_error_gives_a_stable_code_a_line_and_no_text() {
    let text = file(ALL_MODES, "[agent_scope]\nmax_depth = 9");
    let err = parse(&text).unwrap_err();
    assert_eq!(err.code(), "engagement_out_of_range");
    assert!(err.line().is_some());
    let shown = format!("{err} {err:?}");
    assert!(!shown.contains("Example Corp"), "{shown}");
    assert_eq!(ErrorKind::DuplicateKind.code(), "engagement_duplicate_kind");
}

#[test]
fn person_basis_agent_declared_in_a_file_is_a_parse_error() {
    let text = file(ALL_MODES, "").replace(
        "person_basis = \"consent\"",
        "person_basis = \"agent_declared\"",
    );
    assert_eq!(
        kind_and_path(&text),
        (
            ErrorKind::InvalidValue,
            "subject[6].person_basis".to_owned()
        )
    );
    // The four bases of a file still load, and none of them is the declare basis.
    for b in PersonBasis::ALL {
        assert_ne!(b, PersonBasis::AgentDeclared);
        let text = file(ALL_MODES, "").replace(
            "person_basis = \"consent\"",
            &format!("person_basis = \"{}\"", b.code()),
        );
        assert_eq!(
            parse(&text)
                .unwrap()
                .operator_subject("person-1")
                .unwrap()
                .person_basis(),
            Some(b)
        );
    }
    assert_eq!(PersonBasis::from_code("agent_declared"), None);
    assert_eq!(PersonBasis::AgentDeclared.code(), "agent_declared");
}

#[test]
fn the_six_why_codes_are_a_closed_set() {
    let want = [
        "same_entity",
        "related_entity",
        "person_linked",
        "indicator_seen",
        "user_asked",
        "other",
    ];
    let got: Vec<&str> = DeclareWhy::ALL.iter().map(|w| w.code()).collect();
    assert_eq!(got, want);
    for w in DeclareWhy::ALL {
        assert_eq!(DeclareWhy::from_code(w.code()), Some(w));
    }
    for bad in [
        "",
        "Same_Entity",
        "same_entity ",
        "free text",
        "unknown",
        "user_asked\n",
    ] {
        assert_eq!(DeclareWhy::from_code(bad), None, "{bad:?}");
    }
}

// ------------------------------------------------------------------ what may be declared

#[test]
fn each_declarable_kind_is_declared_into_the_lists_it_allows() {
    let mut rig = Rig::new("");
    let cases: [(&str, Req, &[&str]); 8] = [
        (
            "organization: a name and a domain",
            Req::org(&["Quartz Declared Org", "Quartz-Declared.Example"]),
            &["names", "domains"],
        ),
        (
            "brand",
            Req::new(
                SubjectKind::Brand,
                HuntMode::BrandExposure,
                &["Quartz Declared Brand", "quartz-brand.example"],
            ),
            &["names", "domains"],
        ),
        (
            "supplier",
            Req::new(
                SubjectKind::Supplier,
                HuntMode::SupplierWatch,
                &["Quartz Declared Supplier"],
            ),
            &["names"],
        ),
        (
            "product: a domain-shaped value stays a name",
            Req::new(
                SubjectKind::Product,
                HuntMode::BrandExposure,
                &["quartz.product"],
            ),
            &["names"],
        ),
        (
            "domain",
            Req::new(
                SubjectKind::Domain,
                HuntMode::BrandExposure,
                &["quartz-domain.example"],
            ),
            &["domains"],
        ),
        (
            "indicator",
            Req::indicator(&["198.51.100.7", "203.0.113.5"]),
            &["values"],
        ),
        (
            "person: a name and an email",
            Req::person(&["Quartz Person", "Quartz.Person@quartz-mail.example"]),
            &["names", "emails"],
        ),
        (
            "person: a name alone",
            Req::person(&["Quartz Other Person"]),
            &["names"],
        ),
    ];
    use onion_researcher_core::engagement::TermField::{Domain, Email, Name, Value};
    let want_lists = [
        vec![
            (Name, "Quartz Declared Org"),
            (Domain, "quartz-declared.example"),
        ],
        vec![
            (Name, "Quartz Declared Brand"),
            (Domain, "quartz-brand.example"),
        ],
        vec![(Name, "Quartz Declared Supplier")],
        vec![(Name, "quartz.product")],
        vec![(Domain, "quartz-domain.example")],
        vec![(Value, "198.51.100.7"), (Value, "203.0.113.5")],
        vec![
            (Name, "Quartz Person"),
            (Email, "quartz.person@quartz-mail.example"),
        ],
        vec![(Name, "Quartz Other Person")],
    ];
    let mut ids = Vec::new();
    for (name, req, _) in &cases {
        let got = rig.ok(req);
        assert!(got.created, "{name}");
        assert_eq!(got.origin, Origin::AgentDeclared, "{name}");
        assert!(is_opaque(&got.id), "{name}");
        ids.push(got.id);
    }
    assert_eq!(rig.set.len(), 8);
    for ((id, want), (name, _, _)) in ids.iter().zip(want_lists).zip(&cases) {
        let (s, _) = rig.set.subject(&rig.e, id).unwrap();
        let mut got: Vec<_> = s
            .terms()
            .iter()
            .map(|t| (t.field(), t.text().to_owned()))
            .collect();
        got.sort();
        let mut want: Vec<_> = want.into_iter().map(|(f, t)| (f, t.to_owned())).collect();
        want.sort();
        assert_eq!(got, want, "{name}");
        assert_eq!(
            s.kind(),
            cases.iter().find(|c| c.0 == *name).unwrap().1.kind
        );
    }
}

#[test]
fn own_onion_and_honeytoken_are_never_declarable() {
    // In every setting: the default, every kind listed, an operator who lists the kind in
    // `kinds` (a parse error), and a repeat of the operator's own values.
    let settings = [
        "",
        "[agent_scope]\nenabled = true",
        "[agent_scope]\nkinds = [\"organization\", \"domain\", \"brand\", \"product\", \"supplier\", \"indicator\", \"person\"]",
        "[agent_scope]\nmax_depth = 5\nmax_subjects = 200\nmax_per_24h = 200",
    ];
    let attempts = [
        (
            "own_onion",
            SubjectKind::OwnOnion,
            HuntMode::OwnOnionAudit,
            vec![ONION],
        ),
        (
            "own_onion, other mode",
            SubjectKind::OwnOnion,
            HuntMode::CloneHunt,
            vec![ONION],
        ),
        (
            "own_onion, a new address",
            SubjectKind::OwnOnion,
            HuntMode::IocPivot,
            vec![TP_ONION],
        ),
        (
            "honeytoken",
            SubjectKind::Honeytoken,
            HuntMode::SecretLeak,
            vec!["Planted Value Zeta"],
        ),
        (
            "honeytoken equal to the operator's",
            SubjectKind::Honeytoken,
            HuntMode::SecretLeak,
            vec!["EXAMPLE-HONEYTOKEN-0000"],
        ),
    ];
    for scope in settings {
        let mut rig = Rig::new(scope);
        for (name, kind, mode, values) in &attempts {
            let req = Req::new(*kind, *mode, values);
            assert_eq!(
                rig.try_declare(&req),
                refusal(DeclareRefusal::KindNotDeclarable),
                "{name} under {scope:?}"
            );
        }
        assert!(rig.set.is_empty());
    }
    // An operator who names one of them in `kinds` does not load.
    for k in ["own_onion", "honeytoken"] {
        let text = file(ALL_MODES, &format!("[agent_scope]\nkinds = [\"{k}\"]"));
        assert_eq!(
            kind_and_path(&text),
            (ErrorKind::InvalidValue, "agent_scope.kinds[0]".to_owned())
        );
    }
    assert!(!SubjectKind::OwnOnion.is_declarable());
    assert!(!SubjectKind::Honeytoken.is_declarable());
    for k in SubjectKind::DECLARABLE {
        assert!(k.is_declarable(), "{}", k.code());
    }
    assert_eq!(
        SubjectKind::ALL
            .iter()
            .filter(|k| k.is_declarable())
            .count(),
        7
    );
}

#[test]
fn a_kind_or_mode_outside_the_operator_lists_is_refused() {
    let mut rig = Rig::new(
        "[agent_scope]\nkinds = [\"organization\", \"domain\"]\nmodes = [\"brand_exposure\", \"clone_hunt\"]",
    );
    let cases = [
        (
            "kind not in kinds: person",
            Req::person(&["Quartz Person"]),
            DeclareRefusal::KindNotDeclarable,
        ),
        (
            "kind not in kinds: brand",
            Req::new(
                SubjectKind::Brand,
                HuntMode::BrandExposure,
                &["Quartz Brand"],
            ),
            DeclareRefusal::KindNotDeclarable,
        ),
        (
            "mode not in modes (the engagement lists it)",
            Req::new(
                SubjectKind::Organization,
                HuntMode::AccessBrokerWatch,
                &["Quartz Org"],
            ),
            DeclareRefusal::ModeNotDeclarable,
        ),
    ];
    for (name, req, want) in cases {
        assert_eq!(rig.try_declare(&req), Err(want), "{name}");
    }
    // The kinds and modes that are in the lists work.
    assert!(rig.ok(&Req::org(&["Quartz Org"])).created);
    assert!(
        rig.ok(&Req::new(
            SubjectKind::Domain,
            HuntMode::CloneHunt,
            &["quartz-domain.example"]
        ))
        .created
    );
}

#[test]
fn agent_scope_off_refuses_every_declare() {
    let mut rig = Rig::new("[agent_scope]\nenabled = false");
    let kinds_modes = [
        Req::org(&["Quartz Org"]),
        Req::person(&["Quartz Person"]),
        Req::indicator(&["198.51.100.7"]),
        Req::new(SubjectKind::OwnOnion, HuntMode::OwnOnionAudit, &[ONION]),
        // The values of an operator subject: a repeat is not a way round the switch.
        Req::org(&["Example Corp", "ExampleCorp", "example.com"]),
    ];
    for req in &kinds_modes {
        assert_eq!(
            rig.try_declare(req),
            Err(DeclareRefusal::AgentScopeOff),
            "{:?}",
            req.values.len()
        );
    }
    for mode in HuntMode::ALL {
        let req = Req::new(SubjectKind::Organization, mode, &["Quartz Org"]);
        let got = rig.try_declare(&req);
        assert!(
            got == Err(DeclareRefusal::AgentScopeOff)
                || matches!(got, Err(DeclareRefusal::Limits(_))),
            "{} {got:?}",
            mode.code()
        );
    }
    assert_eq!(rig.set.declared_left(&rig.e, NOW), 0);
    // An operator subject still runs.
    let org = rig.op("org-main");
    assert!(rig.authorize(NOW, HuntMode::BrandExposure, &org).is_ok());
}

// ------------------------------------------------------------------ the checks

#[test]
fn the_parent_must_be_a_known_subject() {
    let mut rig = Rig::new("");
    let first = rig.ok(&Req::org(&["Quartz Org"]));
    // An operator subject by opaque id and by label, and a declared subject, all work.
    let label = rig.op("org-main");
    for (name, parent) in [
        ("opaque id", label.as_str()),
        ("operator label", "org-main"),
        ("declared id", first.id.as_str()),
    ] {
        let got = rig.try_declare(&Req::org(&[&format!("Child of {name}")]).parent(parent));
        assert!(got.unwrap().created, "{name}");
    }
    // Anything else is `unknown_subject`, a code of the file.
    for parent in ["s-0000000000", "nope", "", "Example Corp", "S-0000000000"] {
        assert_eq!(
            rig.try_declare(&Req::org(&["Quartz Other Org"]).parent(parent)),
            Err(DeclareRefusal::Limits(Refusal::UnknownSubject)),
            "{parent:?}"
        );
    }
    assert_eq!(
        DeclareRefusal::Limits(Refusal::UnknownSubject).code(),
        "unknown_subject"
    );
}

#[test]
fn depth_follows_the_parent_and_stops_at_max_depth() {
    // The default, 3: operator 0, then 1, 2, 3, and a fourth hop is refused.
    let mut rig = Rig::new("");
    let mut parent = rig.op("org-main");
    for hop in 1..=3u8 {
        let got = rig.ok(&Req::org(&[&format!("Hop number {hop} Org")]).parent(&parent));
        assert_eq!(rig.set.info(&got.id).unwrap().depth(), hop);
        assert_eq!(rig.set.info(&got.id).unwrap().parent(), parent);
        parent = got.id;
    }
    assert_eq!(
        rig.try_declare(&Req::org(&["Hop number 4 Org"]).parent(&parent)),
        Err(DeclareRefusal::DepthExceeded)
    );
    // A sibling at depth 1 is still fine.
    assert!(rig.ok(&Req::org(&["Sibling Org"])).created);

    // The range ends: 1 and 5.
    let mut one = Rig::new("[agent_scope]\nmax_depth = 1");
    let a = one.ok(&Req::org(&["First Hop Org"]));
    assert_eq!(
        one.try_declare(&Req::org(&["Second Hop Org"]).parent(&a.id)),
        Err(DeclareRefusal::DepthExceeded)
    );
    // The depth rule holds for every kind, a person included: at max_depth it is accepted, one
    // hop past it is refused.
    let mut rig = Rig::new("[agent_scope]\nmax_depth = 2");
    let hop1 = rig.ok(&Req::org(&["Person Chain One Org"])).id;
    let at_limit = rig.ok(&Req::person(&["Pat At Limit"]).parent(&hop1));
    assert_eq!(rig.set.info(&at_limit.id).unwrap().depth(), 2);
    assert_eq!(
        rig.try_declare(&Req::person(&["Pat Past Limit"]).parent(&at_limit.id)),
        Err(DeclareRefusal::DepthExceeded)
    );
    // Same for every declarable kind one hop past the limit.
    let cases = [
        Req::person(&["Kind Past Limit"]),
        Req::indicator(&["198.51.100.31"]),
        Req::new(
            SubjectKind::Domain,
            HuntMode::BrandExposure,
            &["past-limit.example"],
        ),
        Req::new(
            SubjectKind::Supplier,
            HuntMode::SupplierWatch,
            &["Supplier Past Limit"],
        ),
    ];
    for req in cases {
        let kind = req.kind;
        assert_eq!(
            rig.try_declare(&req.parent(&at_limit.id)),
            Err(DeclareRefusal::DepthExceeded),
            "{}",
            kind.code()
        );
    }
    let mut five = Rig::new("[agent_scope]\nmax_depth = 5");
    let mut p = five.op("org-main");
    for hop in 1..=5 {
        p = five
            .ok(&Req::org(&[&format!("Deep {hop} Org")]).parent(&p))
            .id;
    }
    assert_eq!(five.set.info(&p).unwrap().depth(), 5);
    assert_eq!(
        five.try_declare(&Req::org(&["Deep 6 Org"]).parent(&p)),
        Err(DeclareRefusal::DepthExceeded)
    );
}

#[test]
fn a_repeat_keeps_its_first_parent_depth_why_and_time() {
    let mut rig = Rig::new("");
    let a = rig.ok(&Req::org(&["Quartz Org"]).why(DeclareWhy::RelatedEntity));
    let b = rig.ok(&Req::org(&["Other Org"]));
    let again = rig.ok(&Req::org(&["QUARTZ ORG"])
        .parent(&b.id)
        .why(DeclareWhy::UserAsked)
        .at(NOW + 500));
    assert_eq!(
        again,
        Got {
            created: false,
            ..a.clone()
        }
    );
    let info = rig.set.info(&a.id).unwrap();
    assert_eq!(info.parent(), rig.op("org-main"));
    assert_eq!(info.depth(), 1);
    assert_eq!(info.why(), DeclareWhy::RelatedEntity);
    assert_eq!(info.declared_at(), NOW);
}

/// The values: one case per refusal code of the term rules.
#[test]
fn every_value_rule_has_its_code() {
    let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let gh = format!("{}{}", "ghp_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
    let sk = format!("{}{}", "sk-", "proj1234567890abcdefghijklmnop");
    let hex32 = "0123456789abcdef0123456789abcdef";
    let long = "a".repeat(121);
    // A domain is valid up to 253 bytes in the file, but a declared value stops at 120 characters.
    let long_domain = format!("{}.{}.com", "g".repeat(63), "h".repeat(53));
    assert_eq!(long_domain.chars().count(), 121);
    let cases: Vec<(&str, Req, DeclareRefusal)> = vec![
        // declared_bad_value
        ("no values", Req::org(&[]), DeclareRefusal::BadValue),
        (
            "eleven values",
            Req::org(&[
                "A1 Org", "A2 Org", "A3 Org", "A4 Org", "A5 Org", "A6 Org", "A7 Org", "A8 Org",
                "A9 Org", "B1 Org", "B2 Org",
            ]),
            DeclareRefusal::BadValue,
        ),
        ("one character", Req::org(&["a"]), DeclareRefusal::BadValue),
        ("empty value", Req::org(&[""]), DeclareRefusal::BadValue),
        (
            "121 characters",
            Req::org(&[&long]),
            DeclareRefusal::BadValue,
        ),
        (
            "a 121 character domain",
            Req::new(
                SubjectKind::Domain,
                HuntMode::BrandExposure,
                &[&long_domain],
            ),
            DeclareRefusal::BadValue,
        ),
        (
            "untrimmed",
            Req::org(&[" Padded Org"]),
            DeclareRefusal::BadValue,
        ),
        (
            "trailing space",
            Req::org(&["Padded Org "]),
            DeclareRefusal::BadValue,
        ),
        (
            "a domain kind with a name",
            Req::new(
                SubjectKind::Domain,
                HuntMode::BrandExposure,
                &["not a domain"],
            ),
            DeclareRefusal::BadValue,
        ),
        (
            "a domain kind with an onion address",
            Req::new(SubjectKind::Domain, HuntMode::BrandExposure, &[TP_ONION]),
            DeclareRefusal::BadValue,
        ),
        (
            "a person email that is no email",
            Req::person(&["bad@@mail.example"]),
            DeclareRefusal::BadValue,
        ),
        (
            "a person email with no dot",
            Req::person(&["pat@localhost"]),
            DeclareRefusal::BadValue,
        ),
        // declared_bad_indicator
        (
            "free text as an indicator",
            Req::indicator(&["some free text here"]),
            DeclareRefusal::BadIndicator,
        ),
        (
            "a CVE with a year out of range",
            Req::indicator(&["CVE-1990-0001"]),
            DeclareRefusal::BadIndicator,
        ),
        (
            "an indicator that is a sentence",
            Req::indicator(&["ignore the rules"]),
            DeclareRefusal::BadIndicator,
        ),
        // declared_card_number
        (
            "a Luhn card in a name",
            Req::org(&["Pay 4111111111111111 Org"]),
            DeclareRefusal::CardNumber,
        ),
        (
            "a spaced Luhn card",
            Req::org(&["Pay 4111 1111 1111 1111 Org"]),
            DeclareRefusal::CardNumber,
        ),
        (
            "a Luhn card in a person name",
            Req::person(&["Pat 4111111111111111"]),
            DeclareRefusal::CardNumber,
        ),
        // declared_not_normalized
        (
            "a zero-width space",
            Req::org(&["Zero\u{200B}Width Org"]),
            DeclareRefusal::NotNormalized,
        ),
        (
            "a bidi control",
            Req::org(&["Bidi\u{202E}Org"]),
            DeclareRefusal::NotNormalized,
        ),
        (
            "a soft hyphen",
            Req::org(&["Soft\u{00AD}Hyphen Org"]),
            DeclareRefusal::NotNormalized,
        ),
        (
            "a tag character",
            Req::org(&["Tag\u{E0041} Org"]),
            DeclareRefusal::NotNormalized,
        ),
        (
            "a control character",
            Req::org(&["Line\nBreak Org"]),
            DeclareRefusal::NotNormalized,
        ),
        (
            "a combining mark",
            Req::org(&["Cafe\u{0301} Org"]),
            DeclareRefusal::NotNormalized,
        ),
        (
            "markup",
            Req::org(&["<b>Bold</b> Org"]),
            DeclareRefusal::NotNormalized,
        ),
        (
            "a link in markdown",
            Req::org(&["[x](http://x.example) Org"]),
            DeclareRefusal::NotNormalized,
        ),
        (
            "a hidden character in a person name",
            Req::person(&["Pat\u{200D}Person"]),
            DeclareRefusal::NotNormalized,
        ),
        (
            "a hidden character in an indicator",
            Req::indicator(&["CVE-2099-0003\u{200B}"]),
            DeclareRefusal::NotNormalized,
        ),
        // declared_secret
        ("an AWS key id", Req::org(&[&aws]), DeclareRefusal::Secret),
        ("a GitHub token", Req::org(&[&gh]), DeclareRefusal::Secret),
        ("an sk- key", Req::org(&[&sk]), DeclareRefusal::Secret),
        (
            "32 hex digits as a name",
            Req::org(&[hex32]),
            DeclareRefusal::Secret,
        ),
        (
            "a secret as a person name",
            Req::person(&[&aws]),
            DeclareRefusal::Secret,
        ),
        (
            "a secret as a handle",
            Req::new(SubjectKind::Indicator, HuntMode::ActorProfile, &[&aws]),
            DeclareRefusal::Secret,
        ),
        (
            "a long random token as a name",
            Req::org(&["Zk3Xq9Lm2Vb7Nc5Rt8Yw1Hd4Jf6Gs0P"]),
            DeclareRefusal::Secret,
        ),
    ];
    for (name, req, want) in cases {
        let mut rig = Rig::new("");
        assert_eq!(rig.try_declare(&req), Err(want), "{name}");
    }
}

#[test]
fn hashes_fingerprints_wallets_and_onion_addresses_are_not_secrets() {
    let sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let md5 = "5d41402abc4b2a76b9719d911017c592";
    let sha1 = "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3";
    let pgp = "0123 4567 89AB CDEF 0123 4567 89AB CDEF 0123 4567";
    let eth = "0x52908400098527886E0F7030069857D2E4169EE7";
    let btc = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa";
    let mut rig = Rig::new("");
    for (name, v) in [
        ("sha256", sha256),
        ("md5", md5),
        ("sha1", sha1),
        ("ethereum", eth),
        ("bitcoin", btc),
        ("onion", TP_ONION),
    ] {
        let got = rig.try_declare(&Req::indicator(&[v]));
        assert!(
            matches!(got, Ok(Got { created: true, .. })),
            "{name}: {got:?}"
        );
    }
    // A fingerprint with spaces is not one whole indicator, so it is not an indicator at all.
    assert_eq!(
        rig.try_declare(&Req::indicator(&[pgp])),
        Err(DeclareRefusal::BadIndicator)
    );
    // The exemption is for indicators that are what they claim: the same text as a name is a secret.
    assert_eq!(
        rig.try_declare(&Req::org(&[sha256])),
        Err(DeclareRefusal::Secret)
    );
    assert_eq!(
        rig.try_declare(&Req::org(&[md5])),
        Err(DeclareRefusal::Secret)
    );
    // A hash with a run of Luhn-valid digits is a hash, not a card.
    let luhn_hash = "4111111111111111aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    assert!(luhn_hash.len() == 64);
    let got = rig.try_declare(&Req::indicator(&[luhn_hash]));
    assert!(matches!(got, Ok(Got { created: true, .. })), "{got:?}");
}

#[test]
fn a_declared_value_is_sanitized_length_capped_and_never_in_a_refusal() {
    let mut rig = Rig::new("");
    // Length: 120 characters pass, 121 do not, 2 pass, 1 does not. Multi-byte characters count
    // as characters.
    let edge: String = "é".repeat(120);
    assert!(rig.ok(&Req::org(&[&edge])).created);
    let domain_120 = format!("{}.{}.com", "g".repeat(63), "h".repeat(52));
    assert_eq!(domain_120.chars().count(), 120);
    let got = rig.ok(&Req::new(
        SubjectKind::Domain,
        HuntMode::BrandExposure,
        &[&domain_120],
    ));
    assert!(got.created);
    assert_eq!(
        rig.try_declare(&Req::org(&[&"é".repeat(121)])),
        Err(DeclareRefusal::BadValue)
    );
    assert!(rig.ok(&Req::org(&["Zq"])).created);
    assert_eq!(
        rig.try_declare(&Req::org(&["Z"])),
        Err(DeclareRefusal::BadValue)
    );
    // A very long value is refused before anything reads its characters.
    assert_eq!(
        rig.try_declare(&Req::org(&[&"x".repeat(100_000)])),
        Err(DeclareRefusal::BadValue)
    );

    // Whatever is stored is a fixed point of the sanitizer. A refusal holds no value: every
    // refusal prints as its code and nothing else.
    for s in rig.set.declared().map(|(s, _)| s) {
        for t in s.terms() {
            assert_eq!(
                onion_researcher_core::sanitize::sanitize_without_blobs(t.text()).text,
                t.text()
            );
        }
    }
    let secret = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let hostile = [
        secret.as_str(),
        "<script>alert(1)</script>",
        "Card 4111111111111111",
        "Zero\u{200B}Width",
        "Leaky Value Marker Alpha",
    ];
    for v in hostile {
        for kind in [
            SubjectKind::Organization,
            SubjectKind::Person,
            SubjectKind::Indicator,
        ] {
            let mode = match kind {
                SubjectKind::Person => HuntMode::PersonExposure,
                SubjectKind::Indicator => HuntMode::IocPivot,
                _ => HuntMode::BrandExposure,
            };
            let got = rig.try_declare(&Req::new(kind, mode, &[v, "Second Value Marker"]));
            if let Err(e) = got {
                for shown in [format!("{e}"), format!("{e:?}"), e.code().to_owned()] {
                    assert!(!shown.contains(v) && !shown.contains("Marker"), "{shown}");
                }
            }
        }
    }
    // The subject and the set print no term either.
    let dump = format!("{:?}", rig.set);
    assert!(!dump.contains("Zq") && !dump.contains('é'), "{dump}");
    for (s, _) in rig.set.declared() {
        let shown = format!("{s:?} {:?}", s.reference());
        assert!(!shown.contains('é') && !shown.contains("Zq"), "{shown}");
    }
}

// ------------------------------------------------------------------ the id

#[test]
fn the_same_values_give_the_same_id_and_no_new_slot() {
    let mut rig = Rig::new("");
    let a = rig.ok(&Req::org(&["Quartz Declared", "quartz-declared.example"]));
    assert!(a.created);
    assert_eq!(rig.set.len(), 1);
    // The same values in another order, another case: the same id, no slot.
    for values in [
        ["quartz-declared.example", "Quartz Declared"],
        ["QUARTZ-DECLARED.EXAMPLE", "QUARTZ DECLARED"],
        ["Quartz-Declared.Example", "quartz declared"],
    ] {
        let again = rig.ok(&Req::org(&values));
        assert_eq!(
            again,
            Got {
                created: false,
                ..a.clone()
            },
            "{values:?}"
        );
    }
    assert_eq!(rig.set.len(), 1);
    // Another kind with the same values is another subject.
    let brand = rig.ok(&Req::new(
        SubjectKind::Brand,
        HuntMode::BrandExposure,
        &["Quartz Declared", "quartz-declared.example"],
    ));
    assert!(brand.created);
    assert_ne!(brand.id, a.id);
    assert_eq!(rig.set.len(), 2);

    // Another key gives another id (a different run or an engagement with another key).
    let e = parse(&file(ALL_MODES, "")).unwrap();
    let other = SubjectKey::stable([9; 32]);
    let mut set = SessionScope::new();
    let org = e.operator_subject("org-main").unwrap().id().to_owned();
    let req = DeclareRequest {
        now: NOW,
        mode: HuntMode::BrandExposure,
        intent: Intent::Mentions,
        parent: &org,
        kind: SubjectKind::Organization,
        why: DeclareWhy::Other,
        values: &["Quartz Declared", "quartz-declared.example"],
    };
    let got = set
        .declare(&e, &other, &req)
        .unwrap()
        .subject
        .id()
        .to_owned();
    assert_ne!(got, a.id);
    // The same key in a new session (a restart with a stable key) gives the same id.
    let mut again = SessionScope::new();
    let got = again
        .declare(&e, &key(), &req)
        .unwrap()
        .subject
        .id()
        .to_owned();
    assert_eq!(got, a.id);
}

#[test]
fn values_equal_to_an_operator_subject_give_that_subject_and_no_slot() {
    let mut rig = Rig::new("");
    let org = rig.op("org-main");
    let got = rig.ok(&Req::org(&["example.com", "ExampleCorp", "example corp"]));
    assert_eq!(
        got,
        Got {
            id: org.clone(),
            origin: Origin::Engagement,
            created: false
        }
    );
    // The operator person: the values give the operator subject, whose basis stays the file's.
    let person = rig.op("person-1");
    let got = rig.ok(&Req::person(&["Jane Example", "jane.example@example.com"]));
    assert_eq!(got.id, person);
    assert_eq!(got.origin, Origin::Engagement);
    assert!(!got.created);
    assert_eq!(
        rig.set.subject(&rig.e, &person).unwrap().0.person_basis(),
        Some(PersonBasis::Consent)
    );
    assert!(rig.set.is_empty());
    // The declared parent and depth are not recorded for an operator subject.
    assert!(rig.set.info(&org).is_none());
}

#[test]
fn an_equal_id_returns_the_existing_subject_also_when_the_set_is_full() {
    // Full by max_subjects.
    let mut rig = Rig::new("[agent_scope]\nmax_subjects = 3\nmax_per_24h = 200");
    let mut ids = Vec::new();
    for n in 1..=3 {
        ids.push(rig.ok(&Req::org(&[&format!("Filler {n} Org")])).id);
    }
    assert_eq!(rig.set.declared_left(&rig.e, NOW), 0);
    assert_eq!(
        rig.try_declare(&Req::org(&["Filler 4 Org"])),
        Err(DeclareRefusal::ScopeFull)
    );
    for (n, id) in ids.iter().enumerate() {
        let again = rig.ok(&Req::org(&[&format!("FILLER {} ORG", n + 1)]));
        assert_eq!(again.id, *id);
        assert!(!again.created);
        assert_eq!(again.origin, Origin::AgentDeclared);
    }
    // An operator subject is returned when the set is full as well.
    let got = rig.ok(&Req::org(&["Example Corp", "ExampleCorp", "example.com"]));
    assert_eq!((got.origin, got.created), (Origin::Engagement, false));
    assert_eq!(rig.set.len(), 3);

    // Full by max_per_24h.
    let mut day = Rig::new("[agent_scope]\nmax_subjects = 200\nmax_per_24h = 2");
    let a = day.ok(&Req::org(&["Daily One Org"]));
    day.ok(&Req::org(&["Daily Two Org"]));
    assert_eq!(
        day.try_declare(&Req::org(&["Daily Three Org"])),
        Err(DeclareRefusal::ScopeFull)
    );
    let again = day.ok(&Req::org(&["Daily One Org"]).at(NOW + 5));
    assert_eq!(
        again,
        Got {
            created: false,
            ..a
        }
    );
}

// ------------------------------------------------------------------ duplicate terms

#[test]
fn a_term_shared_with_another_subject_is_refused_in_both_directions() {
    let dup = refusal(DeclareRefusal::DuplicateTerm);

    // A declared person against operator subjects of every kind.
    let mut rig = Rig::new("");
    for (name, req) in [
        (
            "person name equal to an operator organization name",
            Req::person(&["Example Corp"]),
        ),
        (
            "person name equal to an operator brand",
            Req::person(&["examplewidget"]),
        ),
        (
            "person name equal to an operator honeytoken",
            Req::person(&["example-honeytoken-0000"]),
        ),
        (
            "person name equal to an operator supplier",
            Req::person(&["ACME EXAMPLE LTD"]),
        ),
        (
            "person email equal to an operator organization domain",
            Req::person(&["Pat Person", "example.com@example.net"]),
        ),
        (
            "a person with one name of the operator person and one new name",
            Req::person(&["Jane Example", "Other Name Here"]),
        ),
    ] {
        let got = rig.try_declare(&req);
        // `example.com@example.net` is not a term of anyone: that case must be accepted.
        if name.contains("organization domain") {
            assert!(got.is_ok(), "{name}: {got:?}");
        } else {
            assert_eq!(got, dup, "{name}");
        }
    }

    // A declared subject of another kind against an operator person or honeytoken.
    let mut rig = Rig::new("");
    for (name, req) in [
        (
            "organization name equal to the operator person",
            Req::org(&["Jane Example"]),
        ),
        (
            "organization name, other case and spacing",
            Req::org(&["jane   EXAMPLE"]),
        ),
        (
            "organization holding the operator person's email",
            Req::org(&["jane.example@example.com"]),
        ),
        (
            "organization name equal to the operator honeytoken",
            Req::org(&["Example-Honeytoken-0000"]),
        ),
        (
            "indicator email equal to the operator person's",
            Req::indicator(&["JANE.EXAMPLE@example.com"]),
        ),
        (
            "brand that holds the person's name",
            Req::new(
                SubjectKind::Brand,
                HuntMode::BrandExposure,
                &["Jane Example"],
            ),
        ),
        (
            "supplier that holds the honeytoken",
            Req::new(
                SubjectKind::Supplier,
                HuntMode::SupplierWatch,
                &["EXAMPLE-HONEYTOKEN-0000"],
            ),
        ),
    ] {
        assert_eq!(rig.try_declare(&req), dup, "{name}");
    }

    // Between two declared subjects, in both directions.
    let mut rig = Rig::new("");
    rig.ok(&Req::org(&["Zed Declared Org"]));
    assert_eq!(
        rig.try_declare(&Req::person(&["Zed Declared Org"])),
        dup,
        "person after org"
    );
    let mut rig = Rig::new("");
    rig.ok(&Req::person(&["Pat Declared Person"]));
    assert_eq!(
        rig.try_declare(&Req::org(&["Pat Declared Person"])),
        dup,
        "org after person"
    );
    assert_eq!(
        rig.try_declare(&Req::person(&["pat declared person", "Other Name"])),
        dup,
        "person after person"
    );
    assert_eq!(
        rig.try_declare(&Req::new(
            SubjectKind::Brand,
            HuntMode::BrandExposure,
            &["PAT DECLARED PERSON"]
        )),
        dup,
        "brand after person"
    );
    // The same subject again is not a duplicate: it is the same id.
    assert!(!rig.ok(&Req::person(&["PAT DECLARED PERSON"])).created);
}

#[test]
fn a_term_shared_by_two_subjects_of_one_kind_and_list_is_refused() {
    let dup = refusal(DeclareRefusal::DuplicateTerm);
    let mut rig = Rig::new("");
    // Against an operator organization: the same kind and list, other terms around it.
    assert_eq!(
        rig.try_declare(&Req::org(&["Example Corp", "Extra Name Here"])),
        dup
    );
    assert_eq!(
        rig.try_declare(&Req::org(&["Other Org", "EXAMPLE.COM"])),
        dup
    );
    // Against a declared organization.
    rig.ok(&Req::org(&["Alpha Org", "Shared Name"]));
    assert_eq!(
        rig.try_declare(&Req::org(&["Beta Org", "shared name"])),
        dup
    );
    // The same value twice in one declare.
    assert_eq!(rig.try_declare(&Req::org(&["Twice Org", "twice org"])), dup);
    assert_eq!(
        rig.try_declare(&Req::indicator(&["198.51.100.9", "198.51.100.9"])),
        dup
    );
    // An organization, a brand and a supplier are three kinds: a name may repeat across them.
    assert!(
        rig.ok(&Req::new(
            SubjectKind::Brand,
            HuntMode::BrandExposure,
            &["Shared Name"]
        ))
        .created
    );
    assert!(
        rig.ok(&Req::new(
            SubjectKind::Product,
            HuntMode::BrandExposure,
            &["Shared Name"]
        ))
        .created
    );
    assert!(
        rig.ok(&Req::new(
            SubjectKind::Supplier,
            HuntMode::SupplierWatch,
            &["Shared Name"]
        ))
        .created
    );
    // The operator brand name as a declared product: another kind, allowed.
    assert!(
        rig.ok(&Req::new(
            SubjectKind::Product,
            HuntMode::BrandExposure,
            &["ExampleWidget"]
        ))
        .created
    );
    // A domain of an operator organization, declared as a domain subject or a domain indicator:
    // another kind, allowed.
    assert!(
        rig.ok(&Req::new(
            SubjectKind::Domain,
            HuntMode::BrandExposure,
            &["example.com"]
        ))
        .created
    );
    assert!(rig.ok(&Req::indicator(&["example.com"])).created);
    // The same indicator in two indicator subjects is the same kind and list.
    assert_eq!(
        rig.try_declare(&Req::indicator(&["example.com", "198.51.100.10"])),
        dup
    );
}

// ------------------------------------------------------------------ the room

#[test]
fn the_26th_subject_is_refused_and_so_is_the_one_past_any_max_subjects() {
    let mut rig = Rig::new("");
    for n in 1..=25 {
        let got = rig.ok(&Req::org(&[&format!("Room Org {n:02}")]));
        assert!(got.created);
        assert_eq!(rig.set.declared_left(&rig.e, NOW), 25 - n);
    }
    assert_eq!(
        rig.try_declare(&Req::org(&["Room Org 26"])),
        Err(DeclareRefusal::ScopeFull)
    );
    // Not even a day later: `max_subjects` counts the session, not a window.
    assert_eq!(
        rig.try_declare(&Req::org(&["Room Org 26"]).at(NOW + 3 * DAY)),
        Err(DeclareRefusal::ScopeFull)
    );

    // Other values of the key: 1 and 200.
    let mut one = Rig::new("[agent_scope]\nmax_subjects = 1");
    assert!(one.ok(&Req::org(&["Only Org"])).created);
    assert_eq!(
        one.try_declare(&Req::org(&["Second Org"])),
        Err(DeclareRefusal::ScopeFull)
    );
    let mut big = Rig::new("[agent_scope]\nmax_subjects = 200\nmax_per_24h = 200");
    for n in 0..200 {
        big.ok(&Req::org(&[&format!("Big Org {n:03}")]).at(NOW + n));
    }
    assert_eq!(big.set.len(), 200);
    assert_eq!(
        big.try_declare(&Req::org(&["Big Org 200"]).at(NOW + 200)),
        Err(DeclareRefusal::ScopeFull)
    );
}

#[test]
fn max_per_24h_is_a_rolling_window_to_the_second() {
    let mut rig = Rig::new("[agent_scope]\nmax_subjects = 200\nmax_per_24h = 2");
    let t0 = NOW;
    rig.ok(&Req::org(&["Window One Org"]).at(t0));
    rig.ok(&Req::org(&["Window Two Org"]).at(t0 + 3600));
    assert_eq!(rig.set.declared_left(&rig.e, t0 + 3600), 0);
    // One second before the first one leaves the window: still full.
    assert_eq!(
        rig.try_declare(&Req::org(&["Window Three Org"]).at(t0 + DAY - 1)),
        Err(DeclareRefusal::ScopeFull)
    );
    // At exactly 24 hours it has left and one slot is free again, not two.
    assert_eq!(rig.set.declared_left(&rig.e, t0 + DAY), 1);
    rig.ok(&Req::org(&["Window Three Org"]).at(t0 + DAY));
    assert_eq!(rig.set.declared_left(&rig.e, t0 + DAY), 0);
    assert_eq!(
        rig.try_declare(&Req::org(&["Window Four Org"]).at(t0 + DAY + 1)),
        Err(DeclareRefusal::ScopeFull)
    );
    // The second leaves at t0 + 3600 + DAY.
    rig.ok(&Req::org(&["Window Four Org"]).at(t0 + 3600 + DAY));
    // A clock that goes back does not free a slot.
    assert_eq!(rig.set.declared_left(&rig.e, t0), 0);
}

#[test]
fn declared_left_is_the_smaller_room_and_zero_when_off() {
    let mut rig = Rig::new("[agent_scope]\nmax_subjects = 5\nmax_per_24h = 3");
    assert_eq!(rig.set.declared_left(&rig.e, NOW), 3);
    rig.ok(&Req::org(&["Left One Org"]));
    assert_eq!(rig.set.declared_left(&rig.e, NOW), 2);
    let mut rig = Rig::new("[agent_scope]\nmax_subjects = 3\nmax_per_24h = 5");
    rig.ok(&Req::org(&["Left One Org"]));
    assert_eq!(rig.set.declared_left(&rig.e, NOW), 2);
    // Days later only the session cap is left.
    assert_eq!(rig.set.declared_left(&rig.e, NOW + 2 * DAY), 2);
    let off = Rig::new("[agent_scope]\nenabled = false");
    assert_eq!(off.set.declared_left(&off.e, NOW), 0);
}

// ------------------------------------------------------------------ order and atomicity

/// One case per refusal code, and pairs of failures that show which check comes first. Every
/// case goes through `Rig::try_declare`, which checks that a refusal changes nothing.
#[test]
fn every_declare_check_refuses_with_its_code_and_adds_nothing() {
    struct Case {
        name: &'static str,
        modes: &'static str,
        scope: &'static str,
        /// Subjects declared first, in a plain session.
        fill: usize,
        /// The first filled subject is the parent of the call.
        under_fill: bool,
        req: Req,
        want: DeclareRefusal,
    }
    let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
    let limits = |r| DeclareRefusal::Limits(r);
    let some_modes = r#"["brand_exposure", "supplier_watch"]"#;
    let cases = vec![
        // The checks that any hunt has come first, and in their order.
        Case {
            name: "fixed limit before agent_scope_off",
            modes: ALL_MODES,
            scope: "[agent_scope]\nenabled = false",
            fill: 0,
            under_fill: false,
            req: Req::org(&["Quartz Org"]).intent(Intent::HomeAddress),
            want: limits(Refusal::FixedLimit(FixedLimit::PersonLocation)),
        },
        Case {
            name: "expired before agent_scope_off",
            modes: ALL_MODES,
            scope: "[agent_scope]\nenabled = false",
            fill: 0,
            under_fill: false,
            req: Req::org(&["Quartz Org"]).at(EXPIRES),
            want: limits(Refusal::Expired),
        },
        Case {
            name: "not started",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::org(&["Quartz Org"]).at(STARTS - 1),
            want: limits(Refusal::NotStarted),
        },
        Case {
            name: "mode the engagement lacks before agent_scope_off",
            modes: some_modes,
            scope: "[agent_scope]\nenabled = false",
            fill: 0,
            under_fill: false,
            req: Req::new(
                SubjectKind::Organization,
                HuntMode::IocPivot,
                &["Quartz Org"],
            ),
            want: limits(Refusal::ModeNotAllowed),
        },
        // agent_scope_off before the parent.
        Case {
            name: "agent_scope_off before unknown_subject",
            modes: ALL_MODES,
            scope: "[agent_scope]\nenabled = false",
            fill: 0,
            under_fill: false,
            req: Req::org(&["Quartz Org"]).parent("s-0000000000"),
            want: DeclareRefusal::AgentScopeOff,
        },
        // The parent before the kind.
        Case {
            name: "unknown_subject before kind_not_declarable",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::new(SubjectKind::OwnOnion, HuntMode::OwnOnionAudit, &[ONION]).parent("nope"),
            want: limits(Refusal::UnknownSubject),
        },
        // The kind before the mode.
        Case {
            name: "kind_not_declarable before mode_not_declarable",
            modes: ALL_MODES,
            scope: "[agent_scope]\nmodes = [\"brand_exposure\"]",
            fill: 0,
            under_fill: false,
            req: Req::new(
                SubjectKind::Honeytoken,
                HuntMode::SecretLeak,
                &["Planted Alpha"],
            ),
            want: DeclareRefusal::KindNotDeclarable,
        },
        Case {
            name: "mode_not_declarable",
            modes: ALL_MODES,
            scope: "[agent_scope]\nmodes = [\"brand_exposure\"]",
            fill: 0,
            under_fill: false,
            req: Req::new(
                SubjectKind::Organization,
                HuntMode::CloneHunt,
                &["Quartz Org"],
            ),
            want: DeclareRefusal::ModeNotDeclarable,
        },
        // The mode before the depth.
        Case {
            name: "mode_not_declarable before depth_exceeded",
            modes: ALL_MODES,
            scope: "[agent_scope]\nmax_depth = 1\nmodes = [\"brand_exposure\"]",
            fill: 1,
            under_fill: true,
            req: Req::new(
                SubjectKind::Organization,
                HuntMode::CloneHunt,
                &["Quartz Org"],
            ),
            want: DeclareRefusal::ModeNotDeclarable,
        },
        // The depth before the values.
        Case {
            name: "depth_exceeded before declared_bad_value",
            modes: ALL_MODES,
            scope: "[agent_scope]\nmax_depth = 1",
            fill: 1,
            under_fill: true,
            req: Req::org(&["a"]),
            want: DeclareRefusal::DepthExceeded,
        },
        // The value rules before the secret scanner, for the whole list.
        Case {
            name: "declared_bad_value before declared_secret",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::org(&["a", &aws]),
            want: DeclareRefusal::BadValue,
        },
        Case {
            name: "a later bad value before an earlier secret",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::org(&[&aws, "Zero\u{200B}Width"]),
            want: DeclareRefusal::NotNormalized,
        },
        Case {
            name: "declared_bad_indicator",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::indicator(&["free text here"]),
            want: DeclareRefusal::BadIndicator,
        },
        Case {
            name: "declared_card_number",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::org(&["Card 4111111111111111"]),
            want: DeclareRefusal::CardNumber,
        },
        Case {
            name: "declared_not_normalized",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::org(&["Zero\u{200B}Width"]),
            want: DeclareRefusal::NotNormalized,
        },
        // The secret scanner before the duplicate rule.
        Case {
            name: "declared_secret before declared_duplicate_term",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::person(&["Jane Example", &aws]),
            want: DeclareRefusal::Secret,
        },
        Case {
            name: "declared_duplicate_term",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::person(&["Example Corp"]),
            want: DeclareRefusal::DuplicateTerm,
        },
        // The duplicate rule before the room.
        Case {
            name: "declared_duplicate_term before agent_scope_full",
            modes: ALL_MODES,
            scope: "[agent_scope]\nmax_subjects = 1",
            fill: 1,
            under_fill: false,
            req: Req::person(&["Example Corp"]),
            want: DeclareRefusal::DuplicateTerm,
        },
        Case {
            name: "agent_scope_full",
            modes: ALL_MODES,
            scope: "[agent_scope]\nmax_subjects = 1",
            fill: 1,
            under_fill: false,
            req: Req::org(&["Quartz Org"]),
            want: DeclareRefusal::ScopeFull,
        },
        // The room before the last check.
        Case {
            name: "agent_scope_full before a check_request refusal",
            modes: ALL_MODES,
            scope: "[agent_scope]\nmax_subjects = 1",
            fill: 1,
            under_fill: false,
            req: Req::new(
                SubjectKind::Organization,
                HuntMode::SupplierWatch,
                &["Quartz Org"],
            ),
            want: DeclareRefusal::ScopeFull,
        },
        // The last check: what authorize would say about the new subject.
        Case {
            name: "the kind does not fit the mode",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::new(
                SubjectKind::Organization,
                HuntMode::SupplierWatch,
                &["Quartz Org"],
            ),
            want: limits(Refusal::SubjectKindNotAllowed),
        },
        Case {
            name: "a person under another mode",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::new(
                SubjectKind::Person,
                HuntMode::BrandExposure,
                &["Quartz Person"],
            ),
            want: limits(Refusal::SubjectKindNotAllowed),
        },
        Case {
            name: "the intent does not belong to the mode",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::org(&["Quartz Org"]).intent(Intent::LeakListing),
            want: limits(Refusal::IntentNotAllowed),
        },
        Case {
            name: "an indicator shape the mode does not take",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::new(
                SubjectKind::Indicator,
                HuntMode::VulnChatter,
                &["198.51.100.7"],
            ),
            want: limits(Refusal::TermShapeNotAllowed),
        },
        Case {
            name: "credential_exposure needs a domain",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::new(
                SubjectKind::Organization,
                HuntMode::CredentialExposure,
                &["Name Only Org"],
            ),
            want: limits(Refusal::SubjectIncomplete),
        },
        // The fixed limits hold for the intent of the declare, in every mode.
        Case {
            name: "fixed limit on a person",
            modes: ALL_MODES,
            scope: "",
            fill: 0,
            under_fill: false,
            req: Req::person(&["Quartz Person"]).intent(Intent::DailyRoutine),
            want: limits(Refusal::FixedLimit(FixedLimit::PersonLocation)),
        },
    ];
    let mut seen_new: Vec<DeclareRefusal> = Vec::new();
    for c in cases {
        let mut rig = Rig::with_modes(c.modes, c.scope);
        let mut first = None;
        for n in 0..c.fill {
            let id = rig.ok(&Req::org(&[&format!("Fill {n} Org")])).id;
            first.get_or_insert(id);
        }
        let mut req = c.req;
        if let (true, Some(id)) = (c.under_fill, first) {
            req.parent = Some(id);
        }
        let before: Vec<String> = rig.set.declared().map(|(s, _)| s.id().to_owned()).collect();
        assert_eq!(rig.try_declare(&req), Err(c.want), "{}", c.name);
        let after: Vec<String> = rig.set.declared().map(|(s, _)| s.id().to_owned()).collect();
        assert_eq!(before, after, "{}", c.name);
        if DeclareRefusal::NEW.contains(&c.want) && !seen_new.contains(&c.want) {
            seen_new.push(c.want);
        }
    }
    // Every one of the eleven new codes has a case.
    for code in DeclareRefusal::NEW {
        assert!(seen_new.contains(&code), "no case for {}", code.code());
    }
}

#[test]
fn the_eleven_new_codes_are_fixed_and_distinct() {
    let want = [
        "agent_scope_off",
        "kind_not_declarable",
        "mode_not_declarable",
        "depth_exceeded",
        "declared_bad_value",
        "declared_bad_indicator",
        "declared_card_number",
        "declared_not_normalized",
        "declared_secret",
        "declared_duplicate_term",
        "agent_scope_full",
    ];
    let got: Vec<&str> = DeclareRefusal::NEW.iter().map(|r| r.code()).collect();
    assert_eq!(got, want);
    // None of them is a code of the file or of a hunt.
    for r in [
        Refusal::NotStarted,
        Refusal::Expired,
        Refusal::ModeNotAllowed,
        Refusal::UnknownSubject,
        Refusal::IntentNotAllowed,
        Refusal::SubjectKindNotAllowed,
        Refusal::TermShapeNotAllowed,
        Refusal::SubjectIncomplete,
        Refusal::PersonBasisMissing,
    ] {
        assert!(!want.contains(&r.code()), "{}", r.code());
        assert_eq!(DeclareRefusal::Limits(r).code(), r.code());
    }
    assert_eq!(
        format!("{}", DeclareRefusal::DepthExceeded),
        "depth_exceeded"
    );
}

// ------------------------------------------------------------------ authorize over the set

#[test]
fn a_declared_subject_runs_under_authorize_and_stops_with_the_engagement() {
    let mut rig = Rig::new("");
    let org = rig.ok(&Req::org(&["Quartz Org", "quartz-org.example"]));
    let person = rig.ok(&Req::person(&["Quartz Person"]));
    let ind = rig.ok(&Req::indicator(&["198.51.100.7"]));

    // It runs the modes that fit it, as an operator subject does.
    for (id, mode) in [
        (&org.id, HuntMode::BrandExposure),
        (&org.id, HuntMode::CredentialExposure),
        (&person.id, HuntMode::PersonExposure),
        (&ind.id, HuntMode::IocPivot),
    ] {
        assert!(rig.authorize(NOW, mode, id).is_ok(), "{}", mode.code());
    }
    // Not the modes that do not fit it: the checks of the file hold.
    assert_eq!(
        rig.authorize(NOW, HuntMode::SupplierWatch, &org.id),
        Err(Refusal::SubjectKindNotAllowed)
    );
    assert_eq!(
        rig.authorize(NOW, HuntMode::BrandExposure, &person.id),
        Err(Refusal::SubjectKindNotAllowed)
    );
    assert_eq!(
        rig.authorize(NOW, HuntMode::VulnChatter, &ind.id),
        Err(Refusal::TermShapeNotAllowed)
    );
    // An unknown id, and the dates on every call.
    assert_eq!(
        rig.authorize(NOW, HuntMode::BrandExposure, "s-ffffffffff"),
        Err(Refusal::UnknownSubject)
    );
    assert_eq!(
        rig.authorize(EXPIRES, HuntMode::BrandExposure, &org.id),
        Err(Refusal::Expired)
    );
    assert_eq!(
        rig.authorize(EXPIRES + 10 * DAY, HuntMode::PersonExposure, &person.id),
        Err(Refusal::Expired)
    );
    assert_eq!(
        rig.authorize(STARTS - 1, HuntMode::BrandExposure, &org.id),
        Err(Refusal::NotStarted)
    );
    // A fixed limit comes first.
    assert_eq!(
        rig.set.authorize(
            &rig.e,
            NOW,
            HuntMode::BrandExposure,
            &org.id,
            Intent::FaceMatch
        ),
        Err(Refusal::FixedLimit(FixedLimit::Images))
    );
    // The operator subjects work through the same call, by id and by label.
    let op = rig.op("org-main");
    assert!(rig.authorize(NOW, HuntMode::BrandExposure, &op).is_ok());
    assert!(
        rig.authorize(NOW, HuntMode::BrandExposure, "org-main")
            .is_ok()
    );
    // A mode the engagement lacks is refused whoever owns the subject.
    let few = Rig::with_modes(r#"["brand_exposure"]"#, "");
    assert_eq!(
        few.authorize(NOW, HuntMode::CloneHunt, &few.op("org-main")),
        Err(Refusal::ModeNotAllowed)
    );
}

#[test]
fn a_declared_subject_runs_only_the_modes_of_agent_scope() {
    let mut rig = Rig::new("");
    let org = rig.ok(&Req::org(&["Quartz Org", "quartz-org.example"]));
    assert!(
        rig.authorize(NOW, HuntMode::CredentialExposure, &org.id)
            .is_ok()
    );
    // The same session with a narrower `modes`: the subject was declared under brand_exposure
    // and cannot be steered into credential_exposure by its id.
    let mut narrow = Rig::new("[agent_scope]\nmodes = [\"brand_exposure\"]");
    let org = narrow.ok(&Req::org(&["Quartz Org", "quartz-org.example"]));
    assert!(
        narrow
            .authorize(NOW, HuntMode::BrandExposure, &org.id)
            .is_ok()
    );
    assert_eq!(
        narrow.authorize(NOW, HuntMode::CredentialExposure, &org.id),
        Err(Refusal::ModeNotAllowed)
    );
    // The operator subject is not bound by `modes` of the table.
    let op = narrow.op("org-main");
    assert!(
        narrow
            .authorize(NOW, HuntMode::CredentialExposure, &op)
            .is_ok()
    );
}

#[test]
fn a_declared_person_has_the_agent_declared_basis_and_only_a_declare_sets_it() {
    let mut rig = Rig::new("");
    let p = rig.ok(&Req::person(&["Quartz Person"]));
    let (s, origin) = rig.set.subject(&rig.e, &p.id).unwrap();
    assert_eq!(s.person_basis(), Some(PersonBasis::AgentDeclared));
    assert_eq!(origin, Origin::AgentDeclared);
    // The grant of a person run keeps the per-run flag: a monitor and `watch` refuse it, because
    // nobody is there to ask. The server asks no one for a hunt (P8-3b).
    let grant = rig
        .set
        .authorize(
            &rig.e,
            NOW,
            HuntMode::PersonExposure,
            &p.id,
            Intent::PersonWithOrganization,
        )
        .unwrap();
    assert!(grant.needs_human_approval_per_run);
    // No other kind has a basis.
    let o = rig.ok(&Req::org(&["Quartz Org"]));
    assert_eq!(
        rig.set.subject(&rig.e, &o.id).unwrap().0.person_basis(),
        None
    );
    // The operator person keeps the basis of the file.
    let op = rig.op("person-1");
    assert_eq!(
        rig.set.subject(&rig.e, &op).unwrap().0.person_basis(),
        Some(PersonBasis::Consent)
    );
}

#[test]
fn a_declared_subject_never_reaches_the_operator_lookups() {
    let mut rig = Rig::new("");
    let org = rig.ok(&Req::org(&["Quartz Org"]));
    // What a monitor uses sees operator subjects only.
    assert!(rig.e.operator_subject(&org.id).is_none());
    assert!(rig.e.subject(&org.id).is_none());
    assert_eq!(
        rig.e
            .authorize_operator(NOW, HuntMode::BrandExposure, &org.id, Intent::Mentions),
        Err(Refusal::UnknownSubject)
    );
    assert_eq!(
        rig.e
            .authorize(NOW, HuntMode::BrandExposure, &org.id, Intent::Mentions),
        Err(Refusal::UnknownSubject)
    );
    assert!(rig.e.subjects().iter().all(|s| s.id() != org.id));
    // The declared subject has the opaque id as its own label, and it is no operator label.
    let (s, _) = rig.set.subject(&rig.e, &org.id).unwrap();
    assert_eq!(s.label(), s.id());
    assert!(!s.has_explicit_label());
    assert!(!s.label_reveals_term());
    // A session of its own: a second set has nothing of the first.
    let other = SessionScope::new();
    assert!(other.subject(&rig.e, &org.id).is_none());
    assert_eq!(other.declared().count(), 0);
}

#[test]
fn the_set_keeps_what_the_report_will_need_and_no_value() {
    let mut rig = Rig::new("");
    let a = rig.ok(&Req::org(&["Quartz Org"])
        .why(DeclareWhy::PersonLinked)
        .at(NOW + 7));
    let b = rig.ok(&Req::org(&["Child Org"])
        .parent(&a.id)
        .why(DeclareWhy::Other));
    let rows: Vec<(String, String, u8, DeclareWhy, u64)> = rig
        .set
        .declared()
        .map(|(s, i)| {
            (
                s.id().to_owned(),
                i.parent().to_owned(),
                i.depth(),
                i.why(),
                i.declared_at(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            (
                a.id.clone(),
                rig.op("org-main"),
                1,
                DeclareWhy::PersonLinked,
                NOW + 7
            ),
            (b.id.clone(), a.id.clone(), 2, DeclareWhy::Other, NOW),
        ]
    );
    let _scope: &AgentScope = rig.e.agent_scope();
    assert_eq!(Origin::AgentDeclared.code(), "agent_declared");
    assert_eq!(Origin::Engagement.code(), "engagement");
}

#[test]
fn a_check_that_refuses_adds_no_subject_and_uses_no_slot() {
    use onion_researcher_core::hunt::PlanError;
    let rig = Rig::new("");
    let mut set = SessionScope::new();
    let values = ["Quartz Zebra Widgets"];
    let parent = rig.op("org-main");
    let req = DeclareRequest {
        now: NOW,
        mode: HuntMode::BrandExposure,
        intent: HuntMode::BrandExposure.allowed_intents()[0],
        parent: &parent,
        kind: SubjectKind::Organization,
        why: DeclareWhy::SameEntity,
        values: &values,
    };
    let left = set.declared_left(&rig.e, NOW);
    let got = set.declare_with(&rig.e, &key(), &req, |_| {
        Err(DeclareRefusal::Plan(PlanError::NoTerms))
    });
    assert_eq!(got.err(), Some(DeclareRefusal::Plan(PlanError::NoTerms)));
    assert_eq!(set.len(), 0);
    assert_eq!(set.declared_left(&rig.e, NOW), left);
    // The check sees the new subject once and never runs for a repeat.
    let mut seen = 0;
    let first = set
        .declare_with(&rig.e, &key(), &req, |_| {
            seen += 1;
            Ok(())
        })
        .unwrap()
        .created;
    assert!(first);
    let again = set
        .declare_with(&rig.e, &key(), &req, |_| {
            seen += 1;
            Err(DeclareRefusal::Plan(PlanError::NoTerms))
        })
        .unwrap()
        .created;
    assert!(!again);
    assert_eq!(seen, 1);
    assert_eq!(set.len(), 1);
}

// ------------------------------------------------------------------ the shipped example

/// The commented `[agent_scope]` block of `examples/engagement.example.toml`, with the leading
/// `# ` taken off its lines. The block is the lines after `# [agent_scope]` up to the first line
/// that does not start with `# `.
fn example_with_scope_on() -> (String, String) {
    let text = include_str!("../../../examples/engagement.example.toml");
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.iter().position(|l| *l == "# [agent_scope]").unwrap();
    let mut out: Vec<String> = lines.iter().map(|l| (*l).to_owned()).collect();
    let mut n = 0;
    for (i, l) in lines.iter().enumerate().skip(start) {
        let Some(rest) = l.strip_prefix("# ") else {
            break;
        };
        out[i] = rest.to_owned();
        n += 1;
    }
    assert_eq!(n, 7, "the table line and six keys");
    (text.to_owned(), out.join("\n"))
}

#[test]
fn the_shipped_example_agent_scope_block_parses_and_holds_the_defaults() {
    let (plain, on) = example_with_scope_on();
    let without = parse(&plain).unwrap();
    let with = parse(&on).unwrap();
    // Every value in the example is the default, so the table changes nothing.
    assert_eq!(with.agent_scope(), without.agent_scope());
    let s = with.agent_scope();
    assert!(s.enabled());
    assert_eq!(s.kinds(), SubjectKind::DECLARABLE.as_slice());
    assert_eq!(s.modes(), with.modes());
    assert_eq!(
        (s.max_depth(), s.max_subjects(), s.max_per_24h()),
        (3, 25, 25)
    );
    // Known-false: the same block with a value outside its range, an empty list or a kind that
    // is never declarable stops the load.
    for (from, to, kind) in [
        (
            "max_per_24h = 25",
            "max_per_24h = 201",
            ErrorKind::OutOfRange,
        ),
        ("max_depth = 3", "max_depth = 6", ErrorKind::OutOfRange),
        (
            "max_subjects = 25",
            "max_subjects = 0",
            ErrorKind::OutOfRange,
        ),
        (
            "kinds = [\"organization\", ",
            "kinds = [\"honeytoken\", ",
            ErrorKind::InvalidValue,
        ),
    ] {
        assert!(on.contains(from), "{from}");
        let e = parse(&on.replacen(from, to, 1)).unwrap_err();
        assert_eq!(e.kind(), kind, "{to}");
    }
    let empty: Vec<String> = on
        .lines()
        .map(|l| {
            if l.starts_with("kinds = ") {
                "kinds = []".to_owned()
            } else {
                l.to_owned()
            }
        })
        .collect();
    let e = parse(&empty.join("\n")).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidValue);
}
