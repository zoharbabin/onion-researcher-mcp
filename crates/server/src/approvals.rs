//! Human approval of hosts in `discover` mode (plan 8.1, control POL-04).
//!
//! A host that is not on the allowlist needs a person to say yes before any network call. The
//! server asks through MCP elicitation, so the question goes to the human and not to the model.
//!
//! | Client | Path |
//! |---|---|
//! | no `elicitation` capability | [`Clearance::Refused`] with `approval_required` and the `policy.toml` entry. Nothing is asked. |
//! | protocol before `2026-07-28` | the server sends `elicitation/create` over the open connection and waits ([`Channel::Legacy`]) |
//! | protocol `2026-07-28` or later | the tool call returns `input_required` with the question, and the client retries with the answer ([`Channel::Mrtr`]) |
//!
//! What the model controls: nothing. The prompt text comes from `core::approval::prompt`, which
//! takes facts that code computed. The store is keyed by the host the server asked about, and it
//! is written before the question goes out, so a reply can only settle the entry it belongs to.
//! In the multi round-trip path the retry carries an opaque handle that is a key into this
//! store. It holds no data, so a forged handle finds nothing.
//!
//! The store lives in memory for the life of the process, which is one session. Nothing is
//! written to disk (invariant 10).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use rmcp::RoleServer;
use rmcp::model::{
    ClientCapabilities, ClientResult, ElicitRequest, ElicitRequestParams, ElicitationAction,
    ElicitationSchema, EnumSchema, InputRequest, InputRequests, InputRequiredResult,
    InputResponses, ProtocolVersion, ServerRequest,
};
use rmcp::service::{Peer, PeerRequestOptions, RequestContext, ServiceError};
use serde_json::{Value, json};
use tokio::sync::watch;

use crate::audit::AuditLog;
use crate::catalogs::CatalogSet;
use crate::denylist::Snapshot;
use crate::hex::random_hex;
use onion_researcher_core::address::OnionAddress;
use onion_researcher_core::approval::{
    self, Action, CHOICE_APPROVE, CHOICE_DECLINE, FIELD_DECISION, FIELD_REMEMBER, Verdict,
};
use onion_researcher_core::audit::Tool as AuditTool;
use onion_researcher_core::budget::Tracker;
use onion_researcher_core::policy::Mode;
use onion_researcher_core::status::Status;

/// Reason when the person declined or cancelled, or the reply was not a clear yes.
pub const REASON_DECLINED: &str = "approval_declined";
/// Reason when the client did not declare elicitation.
pub const REASON_NO_ELICITATION: &str = "no_elicitation";
/// Reason when the request to the client failed or the reply was not an answer.
pub const REASON_ERROR: &str = "elicitation_error";
/// Reason when nobody answered within `[approval] timeout_secs`.
pub const REASON_TIMEOUT: &str = "elicitation_timeout";
/// Reason when the call that was asking ended before the answer came.
pub const REASON_INTERRUPTED: &str = "prompt_interrupted";

/// Key of the question in `inputRequests` and `inputResponses`.
pub(crate) const INPUT_KEY: &str = "approval";

const AUDIT_ASKED: &str = "approval_asked";
const AUDIT_GRANTED: &str = "approval_granted";
const AUDIT_GRANTED_ONCE: &str = "approval_granted_once";
const AUDIT_DECLINED: &str = "approval_declined";

/// How a call can reach the client.
pub enum Channel {
    /// The client did not declare form elicitation.
    None,
    /// Server-initiated `elicitation/create` (protocol before `2026-07-28`).
    Legacy(Peer<RoleServer>),
    /// Multi round-trip (protocol `2026-07-28` or later). `responses` and `state` are what the
    /// client sent on this call. Both are untrusted.
    Mrtr {
        responses: Option<InputResponses>,
        state: Option<String>,
    },
}

impl Channel {
    /// What the call's client declared and which protocol it speaks.
    pub fn of(
        context: &RequestContext<RoleServer>,
        responses: Option<InputResponses>,
        state: Option<String>,
    ) -> Channel {
        let form = context
            .client_capabilities()
            .is_some_and(|c| declares_form(&c));
        if !form {
            return Channel::None;
        }
        match context.protocol_version() {
            Some(v) if v >= ProtocolVersion::V_2026_07_28 => Channel::Mrtr { responses, state },
            _ => Channel::Legacy(context.peer.clone()),
        }
    }
}

/// An empty `elicitation` object means form mode, as in `rmcp`.
fn declares_form(c: &ClientCapabilities) -> bool {
    c.elicitation
        .as_ref()
        .is_some_and(|e| e.form.is_some() || e.url.is_none())
}

/// What a call may do about its host.
pub enum Clearance {
    /// The host is approved. Hold the grant until the call ends.
    Go(Grant),
    /// Return this to the client now (multi round-trip: the question).
    Ask(Box<InputRequiredResult>),
    /// End the call with this status and reason.
    Refused(Status, &'static str),
}

/// What one call holds after an approval. A session approval is in the store and covers every
/// call. A one-call approval is only here: it covers this call and a redirect inside it to the
/// same host, and no other call. A later call, a parallel call that did not wait on the same
/// question, and a redirect hop of another call all ask again.
pub struct Grant {
    host: String,
    once: bool,
}

impl Grant {
    fn new(host: &str, once: bool) -> Grant {
        Grant {
            host: host.to_owned(),
            once,
        }
    }

    /// The host this call alone may reach, or `None` when the approval is session-wide.
    pub fn once_host(&self) -> Option<String> {
        self.once.then(|| self.host.clone())
    }
}

/// What the session knows about a host. Used for search results and links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostState {
    Approved,
    Declined,
    /// Not asked yet, or asked and not settled.
    Unknown,
}

#[derive(Clone, Copy)]
enum Answer {
    Approved { remember: bool },
    Declined,
    Unavailable(&'static str),
}

enum Entry {
    /// Approved for the rest of the session.
    Approved,
    /// Declined. Not asked again in this session.
    Declined,
    /// A call is asking now. Other calls for the same host wait on the answer.
    Waiting(watch::Receiver<Option<Answer>>),
    /// Multi round-trip: the question went out and the answer comes on a retry with `handle`.
    Asked { handle: String, since: Instant },
}

#[derive(Default)]
struct State {
    hosts: BTreeMap<String, Entry>,
}

pub struct Approvals {
    mode: Mode,
    timeout: Duration,
    budget: Arc<Mutex<Tracker>>,
    denylist: Arc<Snapshot>,
    catalogs: Arc<CatalogSet>,
    audit: Option<Arc<AuditLog>>,
    state: Mutex<State>,
}

/// The asking call in the legacy path. If its future is dropped before it settles, the entry is
/// removed and the waiters are told the prompt was interrupted.
struct Lead {
    approvals: Arc<Approvals>,
    key: String,
    tx: Option<watch::Sender<Option<Answer>>>,
}

impl Drop for Lead {
    fn drop(&mut self) {
        if self.tx.take().is_some() {
            let mut st = self.approvals.lock();
            if matches!(st.hosts.get(&self.key), Some(Entry::Waiting(_))) {
                st.hosts.remove(&self.key);
            }
        }
    }
}

enum Step {
    Done(Clearance),
    /// Multi round-trip: send the question, with this handle.
    Question(String),
    Wait(watch::Receiver<Option<Answer>>),
    Lead(Lead),
}

impl Approvals {
    pub fn new(
        mode: Mode,
        timeout: Duration,
        budget: Arc<Mutex<Tracker>>,
        denylist: Arc<Snapshot>,
        catalogs: Arc<CatalogSet>,
        audit: Option<Arc<AuditLog>>,
    ) -> Self {
        Approvals {
            mode,
            timeout,
            budget,
            denylist,
            catalogs,
            audit,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn tracker(&self) -> MutexGuard<'_, Tracker> {
        self.budget.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// True when the host is approved for the whole session. A one-call approval is not here: it
    /// lives in the [`Grant`] of its call. A redirect hop never asks.
    pub fn is_approved(&self, host: &str) -> bool {
        matches!(self.lock().hosts.get(host), Some(Entry::Approved))
    }

    pub fn host_state(&self, host: &str) -> HostState {
        match self.lock().hosts.get(host) {
            Some(Entry::Approved) => HostState::Approved,
            Some(Entry::Declined) => HostState::Declined,
            _ => HostState::Unknown,
        }
    }

    /// Approval prompts the session may still show.
    pub fn prompts_left(&self) -> u32 {
        self.tracker().approvals_left()
    }

    /// Counts for `onion_status`. No host.
    pub fn status_json(&self) -> Value {
        let st = self.lock();
        let count = |f: fn(&Entry) -> bool| st.hosts.values().filter(|e| f(e)).count();
        let approved = count(|e| matches!(e, Entry::Approved));
        let declined = count(|e| matches!(e, Entry::Declined));
        drop(st);
        json!({
            "prompts_left": self.tracker().approvals_left(),
            "timeout_secs": self.timeout.as_secs(),
            "approved_hosts": approved,
            "declined_hosts": declined,
        })
    }

    /// Decides whether a call for an unlisted host in `discover` mode may go on. The caller has
    /// already run every check that needs no human, so a person is only asked about a call that
    /// would otherwise run.
    pub async fn clear(
        self: &Arc<Self>,
        host: &OnionAddress,
        channel: Channel,
        now: u64,
    ) -> Clearance {
        let step = self.begin(host, &channel);
        match step {
            Step::Done(g) => g,
            Step::Question(handle) => self.input_required(host, handle, now),
            Step::Wait(mut rx) => {
                let answer = match rx.wait_for(Option::is_some).await {
                    Ok(v) => *v,
                    Err(_) => None,
                };
                match answer {
                    Some(a) => self.after(host, a),
                    None => Clearance::Refused(Status::ApprovalRequired, REASON_INTERRUPTED),
                }
            }
            Step::Lead(mut lead) => {
                let Channel::Legacy(peer) = &channel else {
                    return Clearance::Refused(Status::ApprovalRequired, REASON_ERROR);
                };
                self.audit_asked(host);
                let answer = self.ask(peer, host, now).await;
                self.settle(&mut lead, host, answer)
            }
        }
    }

    /// Reads and writes the store under one lock. Never awaits.
    fn begin(self: &Arc<Self>, host: &OnionAddress, channel: &Channel) -> Step {
        let key = host.host();
        let mut st = self.lock();
        match st.hosts.get(key) {
            Some(Entry::Approved) => {
                return Step::Done(Clearance::Go(Grant::new(key, false)));
            }
            Some(Entry::Declined) => {
                return Step::Done(Clearance::Refused(Status::RefusedPolicy, REASON_DECLINED));
            }
            Some(Entry::Waiting(rx)) => return Step::Wait(rx.clone()),
            Some(Entry::Asked { .. }) | None => {}
        }
        match channel {
            Channel::None => Step::Done(Clearance::Refused(
                Status::ApprovalRequired,
                REASON_NO_ELICITATION,
            )),
            Channel::Legacy(_) => {
                if let Err(r) = self.tracker().reserve_approval() {
                    return Step::Done(Clearance::Refused(Status::RefusedPolicy, r.code()));
                }
                let (tx, rx) = watch::channel(None);
                st.hosts.insert(key.to_owned(), Entry::Waiting(rx));
                Step::Lead(Lead {
                    approvals: Arc::clone(self),
                    key: key.to_owned(),
                    tx: Some(tx),
                })
            }
            Channel::Mrtr { responses, state } => {
                self.mrtr(&mut st, host, responses.as_ref(), state.as_deref())
            }
        }
    }

    /// The multi round-trip path. A reply counts only when its handle is the one this store
    /// issued for this host, and it is not older than the timeout.
    fn mrtr(
        self: &Arc<Self>,
        st: &mut State,
        host: &OnionAddress,
        responses: Option<&InputResponses>,
        state: Option<&str>,
    ) -> Step {
        let key = host.host();
        if let (Some(responses), Some(state)) = (responses, state)
            && matches!(
                st.hosts.get(key),
                Some(Entry::Asked { handle, since })
                    if handle == state && since.elapsed() <= self.timeout
            )
        {
            st.hosts.remove(key);
            let verdict = responses
                .get(INPUT_KEY)
                .map_or(Verdict::Decline, |v| verdict_of_value(v, true));
            return Step::Done(match verdict {
                Verdict::Approve { remember: true } => {
                    st.hosts.insert(key.to_owned(), Entry::Approved);
                    self.audit_host(host, AUDIT_GRANTED);
                    Clearance::Go(Grant::new(key, false))
                }
                Verdict::Approve { remember: false } => {
                    self.audit_host(host, AUDIT_GRANTED_ONCE);
                    Clearance::Go(Grant::new(key, true))
                }
                Verdict::Decline => {
                    st.hosts.insert(key.to_owned(), Entry::Declined);
                    self.audit_host(host, AUDIT_DECLINED);
                    Clearance::Refused(Status::RefusedPolicy, REASON_DECLINED)
                }
            });
        }
        // Ask. A question that is still open keeps its handle and costs no new prompt.
        let open = match st.hosts.get(key) {
            Some(Entry::Asked { handle, since }) if since.elapsed() <= self.timeout => {
                Some(handle.clone())
            }
            _ => None,
        };
        let handle = match open {
            Some(h) => h,
            None => {
                if let Err(r) = self.tracker().reserve_approval() {
                    return Step::Done(Clearance::Refused(Status::RefusedPolicy, r.code()));
                }
                let Ok(h) = random_hex(16) else {
                    return Step::Done(Clearance::Refused(Status::ApprovalRequired, REASON_ERROR));
                };
                st.hosts.insert(
                    key.to_owned(),
                    Entry::Asked {
                        handle: h.clone(),
                        since: Instant::now(),
                    },
                );
                self.audit_asked(host);
                h
            }
        };
        Step::Question(handle)
    }

    /// The `input_required` result that carries the question.
    fn input_required(&self, host: &OnionAddress, handle: String, now: u64) -> Clearance {
        let Some(params) = form_params(self.prompt(host, now)) else {
            return Clearance::Refused(Status::ApprovalRequired, REASON_ERROR);
        };
        let mut requests = InputRequests::new();
        requests.insert(
            INPUT_KEY.to_owned(),
            InputRequest::Elicitation(ElicitRequest::new(params)),
        );
        Clearance::Ask(Box::new(InputRequiredResult::new(
            Some(requests),
            Some(handle),
        )))
    }

    /// The leader writes the answer and wakes the waiters.
    fn settle(self: &Arc<Self>, lead: &mut Lead, host: &OnionAddress, answer: Answer) -> Clearance {
        let key = host.host();
        let gate = {
            let mut st = self.lock();
            st.hosts.remove(key);
            match answer {
                Answer::Approved { remember: true } => {
                    st.hosts.insert(key.to_owned(), Entry::Approved);
                    self.audit_host(host, AUDIT_GRANTED);
                    Clearance::Go(Grant::new(key, false))
                }
                Answer::Approved { remember: false } => {
                    self.audit_host(host, AUDIT_GRANTED_ONCE);
                    Clearance::Go(Grant::new(key, true))
                }
                Answer::Declined => {
                    st.hosts.insert(key.to_owned(), Entry::Declined);
                    self.audit_host(host, AUDIT_DECLINED);
                    Clearance::Refused(Status::RefusedPolicy, REASON_DECLINED)
                }
                Answer::Unavailable(r) => {
                    self.audit_host(host, r);
                    Clearance::Refused(Status::ApprovalRequired, r)
                }
            }
        };
        if let Some(tx) = lead.tx.take() {
            let _ = tx.send(Some(answer));
        }
        gate
    }

    /// A waiter reads the leader's answer.
    fn after(self: &Arc<Self>, host: &OnionAddress, answer: Answer) -> Clearance {
        match answer {
            // A waiter shared the question while it was open, so it shares the answer. Its
            // one-call approval is its own: it is not stored for any later call.
            Answer::Approved { remember } => Clearance::Go(Grant::new(host.host(), !remember)),
            Answer::Declined => Clearance::Refused(Status::RefusedPolicy, REASON_DECLINED),
            Answer::Unavailable(r) => Clearance::Refused(Status::ApprovalRequired, r),
        }
    }

    /// Sends the question and waits. A reply that arrived but is not a usable answer is a
    /// decline. A request that failed, or no answer in time, is not an answer.
    async fn ask(&self, peer: &Peer<RoleServer>, host: &OnionAddress, now: u64) -> Answer {
        let Some(params) = form_params(self.prompt(host, now)) else {
            return Answer::Unavailable(REASON_ERROR);
        };
        let mut options = PeerRequestOptions::no_options();
        options.timeout = Some(self.timeout);
        let request = ServerRequest::ElicitRequest(ElicitRequest::new(params));
        let handle = match peer.send_request_with_option(request, options).await {
            Ok(h) => h,
            Err(_) => return Answer::Unavailable(REASON_ERROR),
        };
        match handle.await_response().await {
            Ok(ClientResult::ElicitResult(r)) => {
                let action = match r.action {
                    ElicitationAction::Accept => Action::Accept,
                    ElicitationAction::Decline => Action::Decline,
                    _ => Action::Cancel,
                };
                match judge_content(action, r.content.as_ref(), true) {
                    Verdict::Approve { remember } => Answer::Approved { remember },
                    Verdict::Decline => Answer::Declined,
                }
            }
            // Something came back, but it was not an answer to this question.
            Ok(_) => Answer::Declined,
            Err(ServiceError::Timeout { .. }) => Answer::Unavailable(REASON_TIMEOUT),
            Err(_) => Answer::Unavailable(REASON_ERROR),
        }
    }

    /// The question, from facts only.
    fn prompt(&self, host: &OnionAddress, now: u64) -> String {
        let listing = self
            .catalogs
            .lookup_many(&[host.host()])
            .remove(host.host());
        let (count, tags) = listing.map_or((0, Vec::new()), |m| (m.labels.len(), m.tags));
        let (left, prompts_left) = {
            let t = self.tracker();
            (t.left(), t.approvals_left())
        };
        // With no random source the prompt shows no tags.
        let nonce = crate::hex::random_hex(16).unwrap_or_default();
        approval::prompt(&approval::Facts {
            host,
            denylist: self.denylist.view(now).level,
            denylisted: self.denylist.tagged(host),
            catalog_count: count,
            catalog_tags: &tags,
            nonce: &nonce,
            requests_left: left.requests,
            new_hosts_left: left.new_hosts,
            prompts_left,
        })
    }

    /// A question is about to reach a person. The question says the host is listed, so the trail
    /// says it too, next to the question event.
    fn audit_asked(&self, host: &OnionAddress) {
        self.audit_host(host, AUDIT_ASKED);
        if self.denylist.tagged(host) {
            self.audit_host(host, crate::denylist::TAGGED);
        }
    }

    fn audit_host(&self, host: &OnionAddress, reason: &'static str) {
        if let Some(a) = &self.audit {
            a.policy_decision(AuditTool::Fetch, self.mode, host.host(), reason);
        }
    }
}

/// The form: a choice that defaults to decline, and a flag for keeping the approval.
fn form_params(message: String) -> Option<ElicitRequestParams> {
    // Decline first, and the default. A client that ignores `default` and shows no choice still
    // cannot approve: only an explicit `approve` in an `accept` reply does (`judge`).
    let choice = EnumSchema::builder(vec![CHOICE_DECLINE.to_owned(), CHOICE_APPROVE.to_owned()])
        .title("Decision")
        .description("Approve this host, or decline.")
        .with_default(CHOICE_DECLINE)
        .ok()?
        .build();
    let schema = ElicitationSchema::builder()
        .required_enum_schema(FIELD_DECISION, choice)
        .optional_bool_with(FIELD_REMEMBER, |b| {
            b.title("Remember for this session")
                .description(
                    "On: keep the approval until this session ends. Off: only the calls that \
                     wait for this answer now, and nothing later.",
                )
                .with_default(false)
        })
        .build()
        .ok()?;
    Some(ElicitRequestParams::FormElicitationParams {
        meta: None,
        message,
        requested_schema: schema,
    })
}

/// Reads `content` against the form that was asked. `with_remember` is true for the host form
/// (a choice and a flag) and false for the run form (a choice only). A reply that does not fit
/// the form is a decline: a content that is not an object, a key the form did not have, a
/// decision that is not a string, or a flag that is not a boolean. A client is free to send
/// anything, and the form is the only contract (MCP elicitation: the client validates, the
/// server must still check).
pub(crate) fn judge_content(
    action: Action,
    content: Option<&Value>,
    with_remember: bool,
) -> Verdict {
    let Some(fields) = content.and_then(Value::as_object) else {
        return Verdict::Decline;
    };
    let known = |k: &str| k == FIELD_DECISION || (with_remember && k == FIELD_REMEMBER);
    let remember = fields.get(FIELD_REMEMBER);
    if !fields.keys().all(|k| known(k)) || remember.is_some_and(|r| !r.is_boolean()) {
        return Verdict::Decline;
    }
    approval::judge(
        action,
        fields.get(FIELD_DECISION).and_then(Value::as_str),
        remember.and_then(Value::as_bool),
    )
}

/// Reads an `ElicitResult` that came back as plain JSON in `inputResponses`.
pub(crate) fn verdict_of_value(v: &Value, with_remember: bool) -> Verdict {
    let action = match v.get("action").and_then(Value::as_str) {
        Some("accept") => Action::Accept,
        Some("decline") => Action::Decline,
        _ => Action::Cancel,
    };
    judge_content(action, v.get("content"), with_remember)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_reply_value_approves_only_as_accept_with_the_exact_choice() {
        let yes = |remember| Verdict::Approve { remember };
        let rows = [
            (
                json!({"action":"accept","content":{"decision":"approve","remember":true}}),
                yes(true),
            ),
            (
                json!({"action":"accept","content":{"decision":"approve","remember":false}}),
                yes(false),
            ),
            (
                json!({"action":"accept","content":{"decision":"approve"}}),
                yes(false),
            ),
            // Known-false inputs: each is a decline.
            (
                json!({"action":"accept","content":{"decision":"approve","remember":"yes"}}),
                Verdict::Decline,
            ),
            (
                json!({"action":"accept","content":{"decision":"approve","remember":1}}),
                Verdict::Decline,
            ),
            (
                json!({"action":"accept","content":{"decision":"approve","remember":null}}),
                Verdict::Decline,
            ),
            (
                json!({"action":"accept","content":{"decision":"approve","extra":"x"}}),
                Verdict::Decline,
            ),
            (
                json!({"action":"accept","content":{"decision":"approve","Remember":true}}),
                Verdict::Decline,
            ),
            (
                json!({"action":"accept","content":["decision","approve"]}),
                Verdict::Decline,
            ),
            (
                json!({"action":"accept","content":{"decision":"decline"}}),
                Verdict::Decline,
            ),
            (
                json!({"action":"accept","content":{"decision":"Approve"}}),
                Verdict::Decline,
            ),
            (
                json!({"action":"accept","content":{"decision":true}}),
                Verdict::Decline,
            ),
            (
                json!({"action":"accept","content":{"decision":["approve"]}}),
                Verdict::Decline,
            ),
            (
                json!({"action":"accept","content":"approve"}),
                Verdict::Decline,
            ),
            (json!({"action":"accept","content":null}), Verdict::Decline),
            (json!({"action":"accept"}), Verdict::Decline),
            (
                json!({"action":"decline","content":{"decision":"approve"}}),
                Verdict::Decline,
            ),
            (
                json!({"action":"cancel","content":{"decision":"approve"}}),
                Verdict::Decline,
            ),
            (
                json!({"action":"ACCEPT","content":{"decision":"approve"}}),
                Verdict::Decline,
            ),
            (
                json!({"action":5,"content":{"decision":"approve"}}),
                Verdict::Decline,
            ),
            (json!({"content":{"decision":"approve"}}), Verdict::Decline),
            (json!("accept"), Verdict::Decline),
            (json!(null), Verdict::Decline),
            (json!([]), Verdict::Decline),
        ];
        for (v, want) in rows {
            assert_eq!(verdict_of_value(&v, true), want, "{v}");
        }
    }

    /// The run form has one field. A flag the form never asked for is a decline.
    #[test]
    fn the_run_form_takes_a_decision_and_nothing_else() {
        let ok = json!({"action":"accept","content":{"decision":"approve"}});
        assert_eq!(
            verdict_of_value(&ok, false),
            Verdict::Approve { remember: false }
        );
        for content in [
            json!({"decision":"approve","remember":true}),
            json!({"decision":"approve","remember":false}),
            json!({"decision":"approve","other":1}),
        ] {
            let v = json!({"action":"accept","content":content});
            assert_eq!(verdict_of_value(&v, false), Verdict::Decline, "{v}");
        }
    }

    fn store() -> Arc<Approvals> {
        Arc::new(Approvals::new(
            Mode::Discover,
            Duration::from_secs(1),
            Arc::new(Mutex::new(Tracker::new(
                onion_researcher_core::policy::Budget::default().session,
            ))),
            Arc::new(Snapshot::none()),
            Arc::new(CatalogSet::none()),
            None,
        ))
    }

    // The asking call can end before the answer (the client cancelled it). Then the entry must
    // go, so the next call asks again, and the calls that waited are told, not left hanging.
    #[test]
    fn a_dropped_asking_call_clears_the_entry_and_wakes_its_waiters() {
        let a = store();
        let (tx, rx) = watch::channel(None);
        a.lock()
            .hosts
            .insert("h.onion".into(), Entry::Waiting(rx.clone()));
        let lead = Lead {
            approvals: Arc::clone(&a),
            key: "h.onion".into(),
            tx: Some(tx),
        };
        assert!(a.lock().hosts.contains_key("h.onion"));
        drop(lead);
        assert!(
            a.lock().hosts.is_empty(),
            "the entry stays and blocks the host"
        );
        assert!(rx.has_changed().is_err(), "the waiters are not woken");
    }

    // A call that settled has taken its sender. Its drop must not remove what settle wrote.
    #[test]
    fn a_settled_asking_call_leaves_the_answer_in_place() {
        let a = store();
        let (tx, _rx) = watch::channel(None);
        let mut lead = Lead {
            approvals: Arc::clone(&a),
            key: "h.onion".into(),
            tx: Some(tx),
        };
        a.lock().hosts.insert("h.onion".into(), Entry::Declined);
        lead.tx = None;
        drop(lead);
        assert!(matches!(
            a.lock().hosts.get("h.onion"),
            Some(Entry::Declined)
        ));
        // A Waiting entry of a call that is still asking is not removed by another key's drop.
        let (tx, rx) = watch::channel(None);
        a.lock()
            .hosts
            .insert("other.onion".into(), Entry::Waiting(rx));
        drop(Lead {
            approvals: Arc::clone(&a),
            key: "h.onion".into(),
            tx: Some(tx),
        });
        assert!(matches!(
            a.lock().hosts.get("other.onion"),
            Some(Entry::Waiting(_))
        ));
        assert!(matches!(
            a.lock().hosts.get("h.onion"),
            Some(Entry::Declined)
        ));
    }

    #[test]
    fn the_form_is_flat_and_defaults_to_decline() {
        let Some(ElicitRequestParams::FormElicitationParams {
            requested_schema, ..
        }) = form_params("m".into())
        else {
            panic!("no form");
        };
        let v = serde_json::to_value(&requested_schema).unwrap();
        assert_eq!(v["type"], "object");
        assert_eq!(v["properties"]["decision"]["type"], "string");
        assert_eq!(
            v["properties"]["decision"]["enum"],
            json!(["decline", "approve"])
        );
        assert_eq!(v["properties"]["decision"]["default"], "decline");
        assert_eq!(v["properties"]["remember"]["type"], "boolean");
        assert_eq!(v["properties"]["remember"]["default"], false);
        assert_eq!(v["required"], json!(["decision"]));
        // Flat: no property is an object or an array.
        for (_, p) in v["properties"].as_object().unwrap() {
            assert!(p["type"] == "string" || p["type"] == "boolean", "{p}");
        }
    }
}
