//! The one-step conversational task workflow, shared as a thin client-side façade.
//!
//! # What this module is
//!
//! A choreography of RPCs that already exist. It turns one ordinary-language request
//! into: a task with a generated id, a claim with the daemon's generation, a governed
//! proposal, a read-only preview, an explicit human approval and one governed execution.
//! It does **not** decide permission, ownership, approval validity or an execution
//! verdict. The daemon owns all of those, and every field that carries them comes back
//! from a daemon reply rather than being composed here.
//!
//! # Why it lives in `orxnuctl`
//!
//! `orxnu-tui` already depends on this crate for the transport and the staged approval
//! workflow (ADR-0060). Putting the choreography here keeps one implementation of the
//! sequence and one implementation of approval, and keeps the TUI free of domain types.
//! A daemon-side façade would mean new protocol methods and a second place that knows
//! how to drive a task — a second task engine, which is explicitly out of scope.
//!
//! # What it deliberately does not do
//!
//! There is no background driver, no automatic continuation, no approval inferred from
//! conversational text and no replay of an ambiguous outcome. A `no_replay` latch is set
//! whenever a reply could not be classified, and subsequent consequential actions are
//! refused until a fresh request starts a new session.

use serde_json::{Value, json};

use crate::approval::{self, ApprovalStart, PreviewRequests, Review};
use crate::client::{CallFailure, CallOrigin, ClientError};

/// The lease label used when no worker is configured. A label, not an authority: the
/// daemon derives the actor from the authenticated socket peer, never from this string.
pub const DEFAULT_WORKER: &str = "tui";

/// JSON-RPC conflict code. A conflict on `task/create` is a definite refusal: no task
/// was created, so retrying once with a fresh id cannot duplicate anything.
const CONFLICT_CODE: i32 = -32041;
/// How many ids are tried before giving up on a collision.
const MAX_CREATE_ATTEMPTS: u8 = 2;

/// Where the one-step workflow is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// No request is in flight.
    Idle,
    /// Creating the durable task.
    Creating,
    /// Acquiring a claim.
    Claiming,
    /// Asking the configured provider for a proposal.
    Proposing,
    /// A proposal is waiting for an explicit human decision.
    AwaitingReview,
    /// An approval was submitted; execution has not been requested.
    ReadyToExecute,
    /// The task is complete, declined or cancelled.
    Done,
    /// A step was refused or its outcome could not be established.
    Failed,
}

/// What a timeline entry represents. Plain-language presentation only; no entry is
/// added until a daemon reply or a local refusal has actually happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    /// A step that the daemon confirmed.
    Progress,
    /// The proposed action being offered for review.
    Plan,
    /// An approval or decline decision.
    Approval,
    /// The actual execution result.
    Result,
    /// A refusal or an unconfirmed outcome.
    Error,
    /// Cancellation, in any of its three distinct states.
    Cancellation,
}

/// One observable step in the conversation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    /// What kind of step this is.
    pub kind: EventKind,
    /// Plain-language text, already safe to render.
    pub text: String,
}

/// Cancellation confirmation state. A single key press never sends `task/cancel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelStage {
    /// No confirmation is pending.
    None,
    /// The person has asked to cancel but has not confirmed.
    AwaitingConfirmation,
}

/// Transient client-side state for one request.
///
/// The daemon-issued ids are private. They are reachable only through the accessors,
/// which the UI uses for its advanced inspection mode; normal rendering uses `events`.
#[derive(Debug)]
pub struct Session {
    phase: Phase,
    events: Vec<Event>,
    task_id: Option<String>,
    worker: String,
    generation: Option<i64>,
    proposal_id: Option<String>,
    review: Option<Review>,
    verdict: Option<Value>,
    no_replay: bool,
    cancel_stage: CancelStage,
    review_displayable: bool,
    next_id: u64,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    /// An empty session using the shipped default worker label.
    #[must_use]
    pub fn new() -> Self {
        Self::with_worker(DEFAULT_WORKER)
    }

    /// A session with an explicit worker label, for diagnosis and tests.
    #[must_use]
    pub fn with_worker(worker: impl Into<String>) -> Self {
        Self {
            phase: Phase::Idle,
            events: Vec::new(),
            task_id: None,
            worker: worker.into(),
            generation: None,
            proposal_id: None,
            review: None,
            verdict: None,
            no_replay: false,
            cancel_stage: CancelStage::None,
            review_displayable: false,
            next_id: 1,
        }
    }

    /// Current phase.
    #[must_use]
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// Timeline entries in the order they happened.
    #[must_use]
    pub fn events(&self) -> &[Event] {
        &self.events
    }

    /// The daemon-issued task id, for advanced inspection only.
    #[must_use]
    pub fn task_id(&self) -> Option<&str> {
        self.task_id.as_deref()
    }

    /// The lease label used by this session.
    #[must_use]
    pub fn worker(&self) -> &str {
        &self.worker
    }

    /// The daemon-issued claim generation, for advanced inspection only.
    #[must_use]
    pub fn claim_generation(&self) -> Option<i64> {
        self.generation
    }

    /// The daemon-issued proposal id, for advanced inspection only.
    #[must_use]
    pub fn proposal_id(&self) -> Option<&str> {
        self.proposal_id.as_deref()
    }

    /// The open review, if a human decision is pending.
    #[must_use]
    pub fn review(&self) -> Option<&Review> {
        self.review.as_ref()
    }

    /// The execution verdict, verbatim from the daemon.
    #[must_use]
    pub fn verdict(&self) -> Option<&Value> {
        self.verdict.as_ref()
    }

    /// Whether an ambiguous outcome has latched further consequential actions.
    #[must_use]
    pub fn no_replay(&self) -> bool {
        self.no_replay
    }

    /// Cancellation confirmation state.
    #[must_use]
    pub fn cancel_stage(&self) -> CancelStage {
        self.cancel_stage
    }

    /// Set from the renderer's measurement of the review card. This is a UI invariant,
    /// not authority: it can withhold a confirmation, never grant one.
    pub fn set_review_displayable(&mut self, fits: bool) {
        self.review_displayable = fits;
    }

    fn push(&mut self, kind: EventKind, text: impl Into<String>) {
        self.events.push(Event {
            kind,
            text: text.into(),
        });
    }

    fn next_id(&mut self) -> String {
        let id = format!("tui-{:016x}", self.next_id);
        self.next_id += 1;
        id
    }

    fn refuse_ambiguous(&mut self, what: &str, origin: CallOrigin) {
        self.no_replay = true;
        self.phase = Phase::Failed;
        let message = match origin {
            CallOrigin::Transport | CallOrigin::ResponseDecoding => format!(
                "{what} outcome is unknown; the request may have been processed. Nothing will be retried."
            ),
            CallOrigin::PreSendUnavailable => {
                format!("{what}: the daemon could not be reached; nothing was sent.")
            }
            _ => format!("{what} could not be completed; nothing was retried."),
        };
        self.push(EventKind::Error, message);
    }

    fn refuse_call(&mut self, what: &str, failure: &CallFailure) {
        if failure.origin == CallOrigin::Refusal {
            self.refuse_error(what, &failure.error);
        } else {
            self.refuse_ambiguous(what, failure.origin);
        }
    }

    fn refuse_error(&mut self, what: &str, error: &ClientError) {
        match error {
            ClientError::Refused { reason, .. } => {
                let why = reason
                    .as_deref()
                    .unwrap_or("the daemon refused the request");
                self.phase = Phase::Failed;
                self.push(EventKind::Error, format!("{what}: {why}."));
            }
            ClientError::Unavailable { .. } => {
                self.phase = Phase::Failed;
                self.push(
                    EventKind::Error,
                    format!("{what}: the daemon is not running."),
                );
            }
            _ => self.refuse_ambiguous(what, CallOrigin::Unknown),
        }
    }
}

/// The human-readable plan shown with a review card.
///
/// Only fields the daemon put in the fresh preview are read. The challenge is never
/// returned by [`Review::preview`] and never reaches this string.
fn describe_plan(review: &Review) -> String {
    let preview = &review.preview()["preview"];
    let capability = preview
        .get("capability")
        .and_then(Value::as_str)
        .unwrap_or("a governed action");
    let target = preview
        .get("target")
        .and_then(Value::as_str)
        .filter(|t| !t.is_empty())
        .map(|t| format!(" Target: {t}."))
        .unwrap_or_default();
    let disclosure = preview
        .get("disclosure")
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty())
        .map(|d| format!(" {d}"))
        .unwrap_or_default();
    format!("Proposed action: {capability}.{target}{disclosure}")
}

/// Whether a `task/create` refusal is a definite id collision.
fn is_id_collision(error: &ClientError) -> bool {
    matches!(error, ClientError::Refused { code, .. } if *code == CONFLICT_CODE)
}

/// Submits one ordinary-language request through the governed one-step workflow.
///
/// No permission, approval or execution verdict is decided here. Every consequential
/// step stops at the daemon's answer, and an ambiguous answer latches `no_replay`.
pub fn submit<R: PreviewRequests>(client: &R, session: &mut Session, intent: &str) {
    let intent = intent.trim();
    if intent.is_empty() {
        session.push(EventKind::Error, "Describe what you want first.");
        return;
    }
    if matches!(session.phase, Phase::AwaitingReview | Phase::ReadyToExecute) {
        session.push(
            EventKind::Error,
            "Finish or decline the current action before starting another.",
        );
        return;
    }
    if session.no_replay {
        session.push(
            EventKind::Error,
            "This session has an unresolved outcome. Submit a new request to start fresh.",
        );
        return;
    }

    session.events.clear();
    session.phase = Phase::Creating;
    session.cancel_stage = CancelStage::None;
    session.verdict = None;
    session.push(EventKind::Progress, "Request understood.");

    let mut created = None;
    for _ in 0..MAX_CREATE_ATTEMPTS {
        let id = session.next_id();
        match client.call_staged("task/create", json!({ "id": id, "content": intent })) {
            Ok(reply) => {
                let returned = reply
                    .get("task")
                    .and_then(Value::as_object)
                    .and_then(|t| t.get("id"))
                    .and_then(Value::as_str)
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned);
                match returned {
                    Some(returned) if returned == id => {
                        created = Some(returned);
                        break;
                    }
                    // A reply that names a different task is not usable: never bind a
                    // later claim to an id the daemon did not confirm for this request.
                    _ => {
                        session.no_replay = true;
                        session.phase = Phase::Failed;
                        session.push(
                            EventKind::Error,
                            "Task creation returned no usable id; nothing else was attempted.",
                        );
                        return;
                    }
                }
            }
            Err(failure) => {
                if failure.origin == CallOrigin::Refusal && is_id_collision(&failure.error) {
                    // A conflict is a definite refusal: no task was created, so a fresh
                    // id cannot duplicate one.
                    continue;
                }
                session.refuse_call("Task creation", &failure);
                return;
            }
        }
    }
    let Some(id) = created else {
        session.phase = Phase::Failed;
        session.push(
            EventKind::Error,
            "Task creation was refused twice for colliding ids; nothing was changed.",
        );
        return;
    };
    session.task_id = Some(id);
    session.push(EventKind::Progress, "Task created.");

    session.phase = Phase::Claiming;
    let task = session.task_id.as_deref().unwrap_or_default().to_owned();
    match client.call_staged(
        "task/claim",
        json!({ "id": task, "worker": session.worker }),
    ) {
        Ok(reply) => {
            let returned = reply
                .get("task")
                .and_then(Value::as_object)
                .and_then(|t| t.get("id"))
                .and_then(Value::as_str);
            let generation = reply
                .get("claim_generation")
                .and_then(Value::as_i64)
                .filter(|g| *g > 0);
            match (returned, generation) {
                (Some(returned), Some(generation)) if returned == task => {
                    session.generation = Some(generation);
                    session.push(EventKind::Progress, "Worker assigned and claim acquired.");
                }
                _ => {
                    session.no_replay = true;
                    session.phase = Phase::Failed;
                    session.push(
                        EventKind::Error,
                        "The claim reply was incomplete; no generation was retained and nothing was proposed.",
                    );
                    return;
                }
            }
        }
        Err(failure) => {
            session.refuse_call("Claim", &failure);
            return;
        }
    }

    session.phase = Phase::Proposing;
    let generation = session.generation.unwrap_or_default();
    match client.call_staged(
        "task/ai-propose",
        json!({
            "task": task,
            "worker": session.worker,
            "claim_generation": generation,
        }),
    ) {
        Ok(reply) => {
            let proposal = reply
                .get("proposal")
                .and_then(Value::as_object)
                .and_then(|p| p.get("proposal_id"))
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .map(str::to_owned);
            match proposal {
                Some(proposal) => {
                    session.proposal_id = Some(proposal);
                    session.push(EventKind::Progress, "Action proposal prepared.");
                }
                None => {
                    session.no_replay = true;
                    session.phase = Phase::Failed;
                    session.push(
                        EventKind::Error,
                        "The provider reply had no usable proposal id; nothing was approved.",
                    );
                    return;
                }
            }
        }
        Err(failure) => {
            session.refuse_call("Proposal", &failure);
            return;
        }
    }

    let proposal = session
        .proposal_id
        .as_deref()
        .unwrap_or_default()
        .to_owned();
    match approval::begin_approval_staged(client, true, &proposal, json!({ "proposal": proposal }))
    {
        Ok(ApprovalStart::Submitted { .. }) => {
            session.push(
                EventKind::Approval,
                "Approval submitted. The action still needs one explicit execution request.",
            );
            session.phase = Phase::ReadyToExecute;
        }
        Ok(ApprovalStart::NeedsReview(review)) => {
            session.push(EventKind::Plan, describe_plan(&review));
            session.review = Some(review);
            session.phase = Phase::AwaitingReview;
        }
        Err(failure) => {
            session.no_replay = true;
            session.phase = Phase::Failed;
            let text = match failure.origin {
                approval::ApprovalFailureOrigin::Transport
                | approval::ApprovalFailureOrigin::ResponseDecoding => {
                    "Approval outcome is unknown; nothing was retried.".to_owned()
                }
                _ => failure.error.to_string(),
            };
            session.push(EventKind::Error, text);
        }
    }
}

/// Approves or declines the open review. No approval is inferred from prose.
pub fn decide<R: PreviewRequests>(client: &R, session: &mut Session, confirmed: bool) {
    if session.phase != Phase::AwaitingReview {
        session.push(
            EventKind::Error,
            "There is no action waiting for a decision.",
        );
        return;
    }
    if confirmed && !session.review_displayable {
        session.push(
            EventKind::Error,
            "The full review card does not fit. Enlarge the terminal to approve, or decline.",
        );
        return;
    }
    let Some(review) = session.review.take() else {
        session.phase = Phase::Failed;
        session.push(EventKind::Error, "The review is no longer available.");
        return;
    };
    match approval::submit_review_staged(client, review, confirmed) {
        Ok(None) => {
            session.push(EventKind::Approval, "Declined. No approval was sent.");
            session.phase = Phase::Done;
        }
        Ok(Some(_)) => {
            session.push(
                EventKind::Approval,
                "Approval submitted. The action still needs one explicit execution request.",
            );
            session.phase = Phase::ReadyToExecute;
        }
        Err(failure) => {
            session.no_replay = true;
            session.phase = Phase::Failed;
            let text = match failure.origin {
                approval::ApprovalFailureOrigin::Transport
                | approval::ApprovalFailureOrigin::ResponseDecoding => {
                    "Approval outcome is unknown; nothing was retried.".to_owned()
                }
                _ => failure.error.to_string(),
            };
            session.push(EventKind::Error, text);
        }
    }
}

/// A reply is accepted only when it names the exact proposal and task, and carries the
/// complete set of verdict fields. Missing fields stay missing; they are never defaulted
/// to success or to "nothing happened".
fn valid_execution_result(reply: &Value, proposal: &str, task: &str) -> bool {
    for key in [
        "proposal",
        "verified",
        "refuted",
        "undetermined",
        "result",
        "uncertainty",
        "task",
        "step",
    ] {
        if reply.get(key).is_none() {
            return false;
        }
    }
    let Some(p) = reply.get("proposal").and_then(Value::as_object) else {
        return false;
    };
    p.get("proposal_id").and_then(Value::as_str) == Some(proposal)
        && p.get("task_id").and_then(Value::as_str) == Some(task)
        && p.get("attempt_no").and_then(Value::as_u64).is_some()
        && p.get("status").and_then(Value::as_str) == Some("approved")
        && reply.get("verified").and_then(Value::as_bool).is_some()
        && reply.get("refuted").and_then(Value::as_bool).is_some()
        && reply.get("undetermined").and_then(Value::as_bool).is_some()
}

/// Submits the existing governed execution operation once.
pub fn execute<R: PreviewRequests>(client: &R, session: &mut Session) {
    if session.phase != Phase::ReadyToExecute || session.no_replay {
        session.push(
            EventKind::Error,
            "There is no approved action that can be executed safely.",
        );
        return;
    }
    let (Some(proposal), Some(task)) = (session.proposal_id.as_deref(), session.task_id.as_deref())
    else {
        session.phase = Phase::Failed;
        session.push(
            EventKind::Error,
            "The approved action has no retained identity.",
        );
        return;
    };
    let proposal = proposal.to_owned();
    let task = task.to_owned();
    match client.call_staged(
        "task/execute",
        json!({ "proposal": proposal, "worker": session.worker }),
    ) {
        Ok(reply) if valid_execution_result(&reply, &proposal, &task) => {
            let verified = reply["verified"].as_bool().unwrap_or(false);
            let refuted = reply["refuted"].as_bool().unwrap_or(false);
            let undetermined = reply["undetermined"].as_bool().unwrap_or(false);
            let message = if undetermined {
                "OpenRayNux cannot establish whether this action completed. It has not marked it as successful. Verification is required before proceeding."
            } else if refuted {
                "The action ran, but the daemon concluded it did not achieve the intended effect. Do not treat it as successful."
            } else if verified {
                "The action completed and was verified."
            } else {
                "The daemon gave no usable outcome; success is not claimed."
            };
            session.push(EventKind::Result, message);
            let task_state = reply
                .get("task")
                .and_then(Value::as_object)
                .and_then(|t| t.get("state"))
                .and_then(Value::as_str);
            if task_state == Some("awaiting-next-step") {
                session.push(
                    EventKind::Result,
                    "The task reached a step boundary. The next step needs a separate operation; nothing continued automatically.",
                );
            }
            session.verdict = Some(reply);
            session.phase = Phase::Done;
        }
        Ok(_) => {
            session.no_replay = true;
            session.phase = Phase::Failed;
            session.push(
                EventKind::Error,
                "The execution reply was incomplete; the outcome is unknown and nothing was retried.",
            );
        }
        Err(failure) => {
            session.refuse_call("Execution", &failure);
        }
    }
}

/// Begins or confirms cancellation. One press never sends `task/cancel`.
///
/// Three results stay distinct: a submitted request (stage one), a server confirmation
/// (stage two) and execution actually stopped (stage three). No `task/cancel` reply
/// provides process-control evidence, so stage three has no producer here and is never
/// claimed.
pub fn cancel<R: PreviewRequests>(client: &R, session: &mut Session, confirmed: bool) {
    let Some(task) = session.task_id.as_deref().map(str::to_owned) else {
        session.push(
            EventKind::Cancellation,
            "There is no task to cancel in this session.",
        );
        return;
    };
    if !confirmed {
        session.cancel_stage = CancelStage::AwaitingConfirmation;
        session.push(
            EventKind::Cancellation,
            "Cancel requested. Press Alt+c again to confirm with the daemon, or Esc to go back.",
        );
        return;
    }
    session.cancel_stage = CancelStage::None;
    match client.call_staged("task/cancel", json!({ "id": task })) {
        Ok(reply) => {
            let returned = reply
                .get("task")
                .and_then(Value::as_object)
                .and_then(|t| t.get("id"))
                .and_then(Value::as_str);
            let state = reply
                .get("task")
                .and_then(Value::as_object)
                .and_then(|t| t.get("state"))
                .and_then(Value::as_str);
            let cancelled = reply.get("cancelled").and_then(Value::as_bool);
            match (returned, state, cancelled) {
                (Some(id), Some(state), Some(true)) if id == task && state == "cancelled" => {
                    session.push(
                        EventKind::Cancellation,
                        "Cancellation confirmed by the daemon. In-flight work may continue; no process-level stop evidence is available.",
                    );
                    session.phase = Phase::Done;
                }
                (Some(id), Some(state), Some(false)) if id == task => {
                    session.push(
                        EventKind::Cancellation,
                        format!("The daemon did not cancel this task (state: {state})."),
                    );
                }
                _ => {
                    session.no_replay = true;
                    session.push(
                        EventKind::Cancellation,
                        "Cancellation outcome unconfirmed; it may have succeeded. Nothing was retried.",
                    );
                }
            }
        }
        Err(failure) => {
            session.no_replay = true;
            match failure.origin {
                CallOrigin::Transport | CallOrigin::ResponseDecoding => session.push(
                    EventKind::Cancellation,
                    "The cancellation response was lost; outcome unknown. Nothing was retried.",
                ),
                _ => session.push(
                    EventKind::Cancellation,
                    format!("Cancellation was refused: {}.", failure.error),
                ),
            }
        }
    }
}

/// Abandons an unsubmitted confirmation. No RPC is sent.
pub fn abandon_cancel(session: &mut Session) {
    if session.cancel_stage == CancelStage::AwaitingConfirmation {
        session.cancel_stage = CancelStage::None;
        session.push(EventKind::Cancellation, "Cancellation confirmation closed.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Fake {
        calls: Mutex<Vec<(String, Value)>>,
        replies: Mutex<Vec<Result<Value, ClientError>>>,
    }

    impl Fake {
        fn new(replies: Vec<Result<Value, ClientError>>) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                replies: Mutex::new(replies),
            }
        }
        fn methods(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|c| c.0.clone())
                .collect()
        }
        fn params(&self, method: &str) -> Vec<Value> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .filter(|c| c.0 == method)
                .map(|c| c.1.clone())
                .collect()
        }
    }

    impl PreviewRequests for Fake {
        fn call(&self, method: &str, params: Value) -> Result<Value, ClientError> {
            self.calls.lock().unwrap().push((method.to_owned(), params));
            self.replies.lock().unwrap().remove(0)
        }
    }

    fn created(id: &str) -> Value {
        json!({ "task": { "id": id, "state": "pending" } })
    }
    fn claimed(id: &str, generation: i64) -> Value {
        json!({ "task": { "id": id }, "claim_generation": generation })
    }
    fn proposal(id: &str, task: &str) -> Value {
        json!({
            "proposal": { "proposal_id": id, "task_id": task, "status": "pending" },
            "waiting_for": "human-approval"
        })
    }
    fn approved_reply(proposal: &str, _task: &str) -> Value {
        json!({
            "approval": { "digest": "a".repeat(64) },
            "proposal": { "proposal_id": proposal }
        })
    }
    fn executed(proposal: &str, task: &str, verified: bool) -> Value {
        json!({
            "proposal": {
                "proposal_id": proposal,
                "task_id": task,
                "attempt_no": 1,
                "status": "approved"
            },
            "verified": verified,
            "refuted": false,
            "undetermined": false,
            "result": "verified",
            "uncertainty": Value::Null,
            "task": { "state": "completed" },
            "step": Value::Null
        })
    }
    fn direct_preview(proposal: &str, task: &str) -> Value {
        json!({
            "preview": {
                "proposal_id": proposal,
                "task_id": task,
                "proposal_kind": "direct-proposal",
                "requires_confirmation": false,
                "operation": "text/word-count",
                "approval_allowed": true
            }
        })
    }

    #[test]
    fn an_intent_reaches_a_review_without_any_caller_supplied_id() {
        let fake = Fake::new(vec![
            Ok(created("tui-0000000000000001")),
            Ok(claimed("tui-0000000000000001", 7)),
            Ok(proposal("p-1", "tui-0000000000000001")),
            Ok(direct_preview("p-1", "tui-0000000000000001")),
            Ok(approved_reply("p-1", "tui-0000000000000001")),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "  Count the words in my notes  ");
        assert_eq!(session.phase(), Phase::ReadyToExecute);
        assert_eq!(session.task_id(), Some("tui-0000000000000001"));
        assert_eq!(session.proposal_id(), Some("p-1"));
        assert_eq!(session.claim_generation(), Some(7));
        let params = fake.params("task/create");
        assert_eq!(params[0]["content"], "Count the words in my notes");
        assert!(
            params[0].get("worker").is_none(),
            "no worker label was typed"
        );
        assert_eq!(
            fake.methods(),
            [
                "task/create",
                "task/claim",
                "task/ai-propose",
                "capability/preview",
                "capability/approve"
            ]
        );
    }

    #[test]
    fn an_empty_intent_sends_nothing() {
        let fake = Fake::new(vec![]);
        let mut session = Session::new();
        submit(&fake, &mut session, "   ");
        assert_eq!(session.phase(), Phase::Idle);
        assert!(fake.methods().is_empty());
    }

    #[test]
    fn a_definite_id_collision_retries_once_with_a_fresh_id() {
        let fake = Fake::new(vec![
            Err(ClientError::Refused {
                code: CONFLICT_CODE,
                message: "conflict".to_owned(),
                reason: Some("task-already-exists".to_owned()),
                detail: None,
            }),
            Ok(created("tui-0000000000000002")),
            Ok(claimed("tui-0000000000000002", 3)),
            Ok(proposal("p-2", "tui-0000000000000002")),
            Ok(direct_preview("p-2", "tui-0000000000000002")),
            Ok(approved_reply("p-2", "tui-0000000000000002")),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_eq!(session.task_id(), Some("tui-0000000000000002"));
        assert_eq!(fake.params("task/create").len(), 2);
    }

    #[test]
    fn an_ambiguous_creation_is_not_retried() {
        let fake = Fake::new(vec![Err(ClientError::Transport("broken".to_owned()))]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert!(session.no_replay());
        assert_eq!(fake.methods(), ["task/create"]);
        assert!(session.events().last().unwrap().text.contains("unknown"));
    }

    #[test]
    fn an_incomplete_claim_is_never_turned_into_a_generation() {
        let fake = Fake::new(vec![
            Ok(created("tui-0000000000000001")),
            Ok(json!({ "task": { "id": "tui-0000000000000001" } })),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_eq!(session.claim_generation(), None);
        assert_eq!(fake.methods(), ["task/create", "task/claim"]);
    }

    #[test]
    fn a_provider_failure_is_reported_honestly() {
        let fake = Fake::new(vec![
            Ok(created("tui-0000000000000001")),
            Ok(claimed("tui-0000000000000001", 7)),
            Err(ClientError::Refused {
                code: -32603,
                message: "provider-http-framing-invalid".to_owned(),
                reason: Some("provider-http-framing-invalid".to_owned()),
                detail: None,
            }),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_eq!(session.phase(), Phase::Failed);
        assert!(
            session
                .events()
                .last()
                .unwrap()
                .text
                .contains("provider-http-framing-invalid")
        );
    }

    #[test]
    fn execution_is_explicit_and_refuses_an_undetermined_reply_as_success() {
        let fake = Fake::new(vec![
            Ok(created("tui-0000000000000001")),
            Ok(claimed("tui-0000000000000001", 7)),
            Ok(proposal("p-1", "tui-0000000000000001")),
            Ok(direct_preview("p-1", "tui-0000000000000001")),
            Ok(approved_reply("p-1", "tui-0000000000000001")),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_eq!(session.phase(), Phase::ReadyToExecute);
        assert!(!fake.methods().contains(&"task/execute".to_owned()));
        // No review was needed; approving already submitted the approval. Execution is
        // still a separate, explicit operation.
        let fake2 = Fake::new(vec![Ok(executed("p-1", "tui-0000000000000001", true))]);
        execute(&fake2, &mut session);
        assert_eq!(session.phase(), Phase::Done);
        assert_eq!(fake2.methods(), ["task/execute"]);
        assert!(session.events().last().unwrap().text.contains("verified"));
    }

    #[test]
    fn an_undetermined_execution_is_never_success() {
        let fake = Fake::new(vec![Ok({
            let mut reply = executed("p-1", "tui-0000000000000001", false);
            reply["undetermined"] = json!(true);
            reply["result"] = json!("undetermined");
            reply
        })]);
        let mut session = Session::new();
        session.phase = Phase::ReadyToExecute;
        session.task_id = Some("tui-0000000000000001".to_owned());
        session.proposal_id = Some("p-1".to_owned());
        execute(&fake, &mut session);
        assert!(
            session
                .events()
                .last()
                .unwrap()
                .text
                .contains("cannot establish")
        );
    }

    #[test]
    fn cancellation_requires_two_stages_and_never_claims_execution_stopped() {
        let fake = Fake::new(vec![Ok(json!({
            "task": { "id": "t1", "state": "cancelled", "lease_holder": Value::Null },
            "cancelled": true
        }))]);
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&fake, &mut session, false);
        assert_eq!(session.cancel_stage(), CancelStage::AwaitingConfirmation);
        assert!(fake.methods().is_empty(), "the first press sent no RPC");
        cancel(&fake, &mut session, true);
        assert_eq!(fake.methods(), ["task/cancel"]);
        let text = &session.events().last().unwrap().text;
        assert!(text.contains("confirmed by the daemon"));
        assert!(!text.contains("execution stopped"));
    }

    #[test]
    fn escape_closes_an_unsubmitted_confirmation() {
        let fake = Fake::new(vec![]);
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&fake, &mut session, false);
        abandon_cancel(&mut session);
        assert_eq!(session.cancel_stage(), CancelStage::None);
        assert!(fake.methods().is_empty());
    }

    #[test]
    fn a_lost_cancellation_response_is_not_a_confirmation() {
        let fake = Fake::new(vec![Err(ClientError::Transport("broken".to_owned()))]);
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&fake, &mut session, true);
        assert!(
            session
                .events()
                .last()
                .unwrap()
                .text
                .contains("outcome unknown")
        );
    }

    fn file_read_preview(proposal: &str, task: &str, challenge: bool) -> Value {
        let mut preview = json!({
            "proposal_id": proposal,
            "task_id": task,
            "proposal_kind": "model-initiated-file-read",
            "requires_confirmation": true,
            "operation": "file-read",
            "capability": "filesystem/read-text",
            "path": "notes.txt",
            "recipient": "provider.example",
            "approval_allowed": true,
            "disclosure": {
                "read_ceiling_bytes": 65536,
                "observation_ceiling_bytes": 32768,
                "max_entries": 8,
                "effective_bytes": 32768,
                "read_only": true,
                "disclosure_possible": true
            }
        });
        if challenge {
            preview["challenge"] = json!("SYNTHETIC-CHALLENGE-DO-NOT-SHOW");
        }
        json!({ "preview": preview })
    }

    #[test]
    fn a_file_read_reaches_a_review_whose_preview_has_no_challenge() {
        let proposal_id = "p-read";
        let task = "tui-0000000000000001";
        let fake = Fake::new(vec![
            Ok(created(task)),
            Ok(claimed(task, 7)),
            Ok(proposal(proposal_id, task)),
            Ok(file_read_preview(proposal_id, task, false)),
            Ok(file_read_preview(proposal_id, task, true)),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "summarise notes.txt");
        assert_eq!(session.phase(), Phase::AwaitingReview);
        let review = session.review().expect("a review is open");
        assert!(!format!("{:?}", review.preview()).contains("SYNTHETIC-CHALLENGE"));
        assert!(review.preview().to_string().contains("notes.txt"));
    }

    #[test]
    fn a_review_cannot_be_approved_while_the_card_does_not_fit() {
        let proposal_id = "p-read";
        let task = "tui-0000000000000001";
        let fake = Fake::new(vec![
            Ok(created(task)),
            Ok(claimed(task, 7)),
            Ok(proposal(proposal_id, task)),
            Ok(file_read_preview(proposal_id, task, false)),
            Ok(file_read_preview(proposal_id, task, true)),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "summarise notes.txt");
        session.set_review_displayable(false);
        decide(&fake, &mut session, true);
        assert_eq!(session.phase(), Phase::AwaitingReview);
        assert!(session.review().is_some());
        assert!(!fake.methods().contains(&"capability/approve".to_owned()));
        // Decline remains available even when nothing fits.
        decide(&fake, &mut session, false);
        assert_eq!(session.phase(), Phase::Done);
        assert!(!fake.methods().contains(&"capability/approve".to_owned()));
    }

    #[test]
    fn conversational_words_are_never_taken_as_approval() {
        let proposal_id = "p-read";
        let task = "tui-0000000000000001";
        let fake = Fake::new(vec![
            Ok(created(task)),
            Ok(claimed(task, 7)),
            Ok(proposal(proposal_id, task)),
            Ok(file_read_preview(proposal_id, task, false)),
            Ok(file_read_preview(proposal_id, task, true)),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "summarise notes.txt");
        submit(&fake, &mut session, "sounds good");
        assert_eq!(session.phase(), Phase::AwaitingReview);
        assert_eq!(fake.params("task/create").len(), 1);
        assert_eq!(fake.params("capability/approve").len(), 0);
    }
}
