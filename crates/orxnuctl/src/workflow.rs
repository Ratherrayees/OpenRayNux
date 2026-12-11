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

use crate::approval::{
    self, ApprovalFailure, ApprovalFailureOrigin, ApprovalStage, ApprovalStart, PreviewRequests,
    Review,
};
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
    reason_code: Option<String>,
    unresolved_warning: bool,
    recovery_cause: Option<RecoveryCause>,
}

impl Event {
    /// Structured daemon/provider refusal reason code captured alongside an error, if any.
    #[must_use]
    pub fn reason_code(&self) -> Option<&str> {
        self.reason_code.as_deref()
    }

    /// Whether this entry records an unresolved or reconciliation-requiring outcome.
    #[must_use]
    pub fn unresolved_warning(&self) -> bool {
        self.unresolved_warning
    }

    /// The primary recovery cause associated with this error entry, if any.
    #[must_use]
    pub fn recovery_cause(&self) -> Option<RecoveryCause> {
        self.recovery_cause
    }
}

/// Cancellation confirmation state. A single key press never sends `task/cancel`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelStage {
    /// No confirmation is pending.
    None,
    /// The person has asked to cancel but has not confirmed.
    AwaitingConfirmation,
}

/// Phase C.1 F-11: the one authoritative cancellation lifecycle state for a
/// session. Exactly one variant holds at a time, so pending/in-doubt/refused
/// can never be displayed as simultaneous truths. A previously *known*
/// committed request (`Requested`) is preserved across transport failures of
/// a later attempt: the retry's outcome is unchecked, but the earlier durable
/// request remains established fact. Transitions to `Idle` happen only on
/// fresh authoritative evidence (a validated reply or a `task/list`
/// inspection) — never on timers, renders, or reconnects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CancelState {
    /// No cancellation outcome is latched.
    #[default]
    Idle,
    /// A cancellation request is durably recorded; terminal cancellation is
    /// not confirmed.
    Requested,
    /// A cancellation attempt's outcome could not be established.
    InDoubt,
    /// The daemon reported the task in a non-cancelled terminal state (or
    /// otherwise definitively non-cancellable for this session).
    Refused,
}

/// Specific reason a finished `Phase::Done` session ended.
///
/// `Phase` continues to represent workflow interaction state; `DoneOutcome` records
/// the settled client outcome so the TUI does not infer it from event prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DoneOutcome {
    /// The entire task finished and was verified (or completed with no proposal needed).
    Completed,
    /// A single step completed cleanly and more steps remain (`awaiting-next-step`).
    StepBoundary,
    /// The human declined a proposed action; the daemon task remains waiting.
    Declined,
    /// The daemon confirmed task cancellation when no prior unresolved latch was held.
    Cancelled,
}

/// Bounded number of replaceable open-task records shown above the current turn.
const MAX_OUTSTANDING_NOTES: usize = 3;

/// Classification of an earlier open daemon task preserved across a new submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutstandingKind {
    /// A proposed action was declined; the daemon task stays waiting for a decision.
    Declined,
    /// A multi-step task reached `awaiting-next-step` and awaits `task/continue`.
    StepBoundary,
    /// A non-blocking refusal left an open task on the daemon.
    RefusedWithOpenTask,
    /// Preview/review failed or was disallowed before durable approval or execution.
    PreviewNeedsRecovery,
}

/// Structured metadata for an earlier open daemon task carried into a replacement turn.
///
/// Retains non-secret task, proposal, and worker identities for Advanced inspection while
/// Normal mode renders only plain-language summaries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutstandingWork {
    /// What kind of open work remains on the daemon.
    pub kind: OutstandingKind,
    /// Daemon task identifier.
    pub task_id: String,
    /// Daemon proposal identifier, when one had already been created.
    pub proposal_id: Option<String>,
    /// Worker identity used by the session that created/claimed this task.
    pub worker: String,
    /// Safe Normal-mode summary describing why the task remains open.
    pub summary: String,
    /// Priority protection flag (`true` for `StepBoundary` ahead of unprotected work).
    pub protected: bool,
}

/// Primary cause of recovery/reconciliation for a failed or interrupted operation.
///
/// Ordered strictly by severity (`ExecutionMayHaveOccurred` highest down to
/// `PreviewNeedsRecovery`) so secondary failures never downgrade a higher-risk cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryCause {
    /// Dispatch may have started, an external effect may have occurred, or the outcome is uncertain.
    ExecutionMayHaveOccurred,
    /// Approval spending or effect preparation ran, and the dispatcher is known not to have started.
    ExecutionPreparationNeedsRecovery,
    /// An approval request may have committed durable approval state, without capability execution.
    ApprovalMayBeCommitted,
    /// Daemon task, lease, proposal, or approval state contradicts active workflow expectations.
    TaskNeedsInspection,
    /// Preview/review failed or was disallowed before durable approval or capability execution.
    PreviewNeedsRecovery,
}

impl RecoveryCause {
    const fn priority(self) -> u8 {
        match self {
            Self::PreviewNeedsRecovery => 1,
            Self::TaskNeedsInspection => 2,
            Self::ApprovalMayBeCommitted => 3,
            Self::ExecutionPreparationNeedsRecovery => 4,
            Self::ExecutionMayHaveOccurred => 5,
        }
    }
}

/// What the client established about a failed step, for the purpose of deciding whether
/// an independent request may begin.
///
/// These are recovery facts, not workflow outcomes. `Done` and `Proposal` remain the only
/// successful outcomes; none of these variants grants approval or asserts execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryDisposition {
    /// The previous operation left nothing that can produce a duplicate effect, and no
    /// daemon task or claim is still active. An independent request may begin.
    SafeToContinue,
    /// The daemon or provider gave a definitive rejection before any effect was possible.
    /// The rejection itself permits a new request; it is not a claim that nothing was sent.
    DefiniteRefusal,
    /// The request may have been processed and an effect may have occurred. A fresh
    /// attempt could duplicate it, so consequential actions stay blocked.
    Ambiguous,
    /// A task or lease may still be active and only authoritative daemon state can settle
    /// it. Phase 2A deliberately blocks; reconciliation belongs to a later stage.
    NeedsReconciliation,
}

/// Which governed step a failure belongs to. The same transport origin means different
/// things at different lifecycle stages: an unsent `task/create` leaves no task, while an
/// unsent `task/cancel` leaves the original operation possibly running.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    Create,
    Claim,
    Propose,
    ApprovePrepare,
    Execute,
    Cancel,
}

/// A filesystem-write proposal awaiting human review (Phase 2G).
///
/// Bound to exactly one proposal id: the values are copied verbatim from that
/// proposal's persisted params in the `task/ai-propose` reply, never
/// reconstructed. While this is `Some`, no approval has been submitted;
/// `decide` is the only route that submits one, and only when the full
/// preview is displayable ([`Session::review_displayable`]).
/// Cleared whenever session identity resets (new request, completion,
/// cancellation), so a stale review can never authorize a later proposal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteReview {
    proposal_id: String,
    path: String,
    contents: String,
}

impl WriteReview {
    /// The proposal this review is about.
    #[must_use]
    pub fn proposal_id(&self) -> &str {
        &self.proposal_id
    }

    /// The exact destination path from the proposal's persisted params.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The exact intended contents from the proposal's persisted params.
    /// Display escaping happens only in the TUI renderer; this value is
    /// never altered for execution (the daemon executes from its own
    /// durable proposal record regardless).
    #[must_use]
    pub fn contents(&self) -> &str {
        &self.contents
    }
}

/// Transient client-side state for one request.
///
/// The daemon-issued ids are private. They are reachable only through the accessors,
/// which the UI uses for its advanced inspection mode; normal rendering uses `events`.
#[derive(Debug)]
pub struct Session {
    phase: Phase,
    done_outcome: Option<DoneOutcome>,
    events: Vec<Event>,
    task_id: Option<String>,
    worker: String,
    generation: Option<i64>,
    proposal_id: Option<String>,
    review: Option<Review>,
    write_review: Option<WriteReview>,
    verdict: Option<Value>,
    no_replay: bool,
    execution_uncertain: bool,
    approval_submission_uncertain: bool,
    /// The single authoritative cancellation lifecycle state (F-11).
    cancel_state: CancelState,
    /// Phase C.2 AUD-01: explicit ownership of the recovery restriction
    /// cancellation itself introduced, as the `(disposition, cause)` tuple it
    /// set. `Some` only when a cancellation attempt latched recovery state
    /// into an otherwise latch-free session. Inspection may clear the latch
    /// only while this still matches the current recovery state (and no
    /// execution/approval uncertainty has been recorded since) — ownership is
    /// never inferred from matching flag shapes, which foreign refusals can
    /// reproduce exactly.
    cancel_recovery_owned: Option<(RecoveryDisposition, RecoveryCause)>,
    /// The typed reason `no_replay` is set, for callers that must not treat every blocked
    /// state as the same fact. `None` means no failure was recorded.
    recovery: Option<RecoveryDisposition>,
    recovery_cause: Option<RecoveryCause>,
    /// Bounded structured records of earlier replaceable open tasks on the daemon.
    outstanding: Vec<OutstandingWork>,
    outstanding_overflow: usize,
    cancel_stage: CancelStage,
    review_displayable: bool,
    render_revision: u64,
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
            done_outcome: None,
            events: Vec::new(),
            task_id: None,
            worker: worker.into(),
            generation: None,
            proposal_id: None,
            review: None,
            verdict: None,
            no_replay: false,
            execution_uncertain: false,
            approval_submission_uncertain: false,
            cancel_state: CancelState::Idle,
            cancel_recovery_owned: None,
            recovery: None,
            recovery_cause: None,
            outstanding: Vec::new(),
            outstanding_overflow: 0,
            cancel_stage: CancelStage::None,
            write_review: None,
            review_displayable: false,
            render_revision: 0,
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

    /// The open filesystem-write review, if one is pending (Phase 2G).
    /// Mutually exclusive with any approval already submitted: while this is
    /// `Some`, approval has not been sent.
    #[must_use]
    pub fn write_review(&self) -> Option<&WriteReview> {
        self.write_review.as_ref()
    }

    /// The execution verdict, verbatim from the daemon.
    #[must_use]
    pub fn verdict(&self) -> Option<&Value> {
        self.verdict.as_ref()
    }

    /// Whether an unresolved outcome has latched further consequential actions.
    #[must_use]
    pub fn no_replay(&self) -> bool {
        self.no_replay
    }

    /// The typed reason for the latch, or `None` when no failure was recorded.
    #[must_use]
    pub fn recovery_disposition(&self) -> Option<RecoveryDisposition> {
        self.recovery
    }

    /// What a settled `Phase::Done` outcome represents.
    #[must_use]
    pub fn done_outcome(&self) -> Option<DoneOutcome> {
        self.done_outcome
    }

    /// Primary cause requiring recovery or inspection, ordered by highest severity.
    #[must_use]
    pub fn recovery_cause(&self) -> Option<RecoveryCause> {
        self.recovery_cause
    }

    /// Whether a capability execution may have started or run without confirmation.
    #[must_use]
    pub fn execution_uncertain(&self) -> bool {
        self.execution_uncertain
    }

    /// Whether an approval submission may have committed durable state on the daemon.
    #[must_use]
    pub fn approval_submission_uncertain(&self) -> bool {
        self.approval_submission_uncertain
    }

    /// The session's single authoritative cancellation lifecycle state.
    #[must_use]
    pub const fn cancel_state(&self) -> CancelState {
        self.cancel_state
    }

    /// Whether the outcome of a `task/cancel` RPC itself is unknown.
    #[must_use]
    pub fn cancel_in_doubt(&self) -> bool {
        self.cancel_state == CancelState::InDoubt
    }

    /// Whether the daemon explicitly reported that the task could not be cancelled.
    #[must_use]
    pub const fn cancel_non_cancellable(&self) -> bool {
        matches!(self.cancel_state, CancelState::Refused)
    }

    /// Whether a cancellation request is durably committed but terminal
    /// cancellation has not been confirmed. This remains visible until fresh
    /// inspection reconciles it or the person deliberately retries; it is
    /// never a completion.
    #[must_use]
    pub const fn cancel_requested_pending(&self) -> bool {
        matches!(self.cancel_state, CancelState::Requested)
    }

    /// Phase C.2 AUD-01: whether the recovery restriction currently latched
    /// is the one cancellation itself introduced. True only while the owned
    /// `(disposition, cause)` tuple is still the session's recovery state and
    /// no execution/approval uncertainty has been recorded since. This is
    /// recorded provenance, not inference from flag shapes.
    fn cancel_owns_recovery(&self) -> bool {
        matches!(
            self.cancel_recovery_owned,
            Some((disposition, cause))
                if self.recovery == Some(disposition)
                    && self.recovery_cause == Some(cause)
        ) && !self.execution_uncertain
            && !self.approval_submission_uncertain
    }

    /// Structured open-task records retained from earlier replaceable turns.
    #[must_use]
    pub fn outstanding(&self) -> &[OutstandingWork] {
        &self.outstanding
    }

    /// Count of older replaceable open tasks no longer retained individually.
    #[must_use]
    pub fn outstanding_overflow(&self) -> usize {
        self.outstanding_overflow
    }

    /// Monotonic counter bumped whenever visible session state changes.
    #[must_use]
    pub fn render_revision(&self) -> u64 {
        self.render_revision
    }

    /// Whether the review card fits the current terminal geometry.
    #[must_use]
    pub fn review_displayable(&self) -> bool {
        self.review_displayable
    }

    fn bump_revision(&mut self) {
        self.render_revision = self.render_revision.saturating_add(1);
    }

    /// Captures legitimately replaceable earlier open daemon work into bounded
    /// `outstanding` at the moment `submit()` replaces a session (`!no_replay`).
    ///
    /// Blocked sessions (`no_replay == true`), fully completed tasks, terminal
    /// cancellations, and pre-send creation failures (`task_id.is_none()`) are never
    /// moved here.
    fn capture_outstanding_if_open(&mut self) {
        if self.no_replay {
            return;
        }
        let Some(task_id) = self.task_id.clone() else {
            return;
        };
        let (kind, summary, protected) = match (self.phase, self.done_outcome, self.recovery_cause)
        {
            (Phase::Done, Some(DoneOutcome::Declined), _) => (
                OutstandingKind::Declined,
                "was declined; the daemon task remains waiting for a decision.",
                false,
            ),
            (Phase::Done, Some(DoneOutcome::StepBoundary), _) => (
                OutstandingKind::StepBoundary,
                "completed a step; the next step awaits continuation.",
                true,
            ),
            (Phase::Failed, _, Some(RecoveryCause::PreviewNeedsRecovery)) => (
                OutstandingKind::PreviewNeedsRecovery,
                "preview was interrupted before approval; no approval was submitted and no action ran.",
                false,
            ),
            (Phase::Failed, _, _) => (
                OutstandingKind::RefusedWithOpenTask,
                "was refused before completion; the task remains open on the daemon.",
                false,
            ),
            _ => return,
        };
        if self.outstanding.len() >= MAX_OUTSTANDING_NOTES {
            // Prefer evicting oldest unprotected work; if all three are StepBoundary,
            // evict the oldest StepBoundary rather than deadlocking the UI.
            let evict_idx = self
                .outstanding
                .iter()
                .position(|item| !item.protected)
                .unwrap_or(0);
            self.outstanding.remove(evict_idx);
            self.outstanding_overflow = self.outstanding_overflow.saturating_add(1);
        }
        self.outstanding.push(OutstandingWork {
            kind,
            task_id,
            proposal_id: self.proposal_id.clone(),
            worker: self.worker.clone(),
            summary: summary.to_owned(),
            protected,
        });
        self.bump_revision();
    }

    fn merge_recovery_cause(&mut self, cause: RecoveryCause) {
        if self
            .recovery_cause
            .is_none_or(|prev| cause.priority() > prev.priority())
        {
            self.recovery_cause = Some(cause);
        }
        self.bump_revision();
    }

    /// Records a recovery disposition and derives `no_replay` alongside `RecoveryCause`.
    fn set_recovery_with_cause(&mut self, disposition: RecoveryDisposition, cause: RecoveryCause) {
        self.recovery = Some(disposition);
        self.no_replay = matches!(
            disposition,
            RecoveryDisposition::Ambiguous | RecoveryDisposition::NeedsReconciliation
        );
        self.merge_recovery_cause(cause);
    }

    fn set_done(&mut self, outcome: DoneOutcome) {
        self.phase = Phase::Done;
        self.done_outcome = Some(outcome);
        self.bump_revision();
    }

    /// Clears per-request authority so a newly permitted request cannot inherit an old
    /// task, claim, proposal, review, verdict or cancellation state.
    fn clear_request_identity(&mut self) {
        self.task_id = None;
        self.generation = None;
        self.proposal_id = None;
        self.review = None;
        self.write_review = None;
        self.verdict = None;
        self.cancel_stage = CancelStage::None;
        self.done_outcome = None;
        self.recovery = None;
        self.recovery_cause = None;
        self.no_replay = false;
        self.execution_uncertain = false;
        self.approval_submission_uncertain = false;
        self.cancel_state = CancelState::Idle;
        self.cancel_recovery_owned = None;
        self.bump_revision();
    }

    /// Cancellation confirmation state.
    #[must_use]
    pub fn cancel_stage(&self) -> CancelStage {
        self.cancel_stage
    }

    /// Set from the renderer's measurement of the review card. This is a UI invariant,
    /// not authority: it can withhold a confirmation, never grant one.
    pub fn set_review_displayable(&mut self, fits: bool) {
        if self.review_displayable != fits {
            self.review_displayable = fits;
            self.bump_revision();
        }
    }

    fn push(&mut self, kind: EventKind, text: impl Into<String>) {
        self.push_with_meta(kind, text, None, false, None);
    }

    fn push_with_meta(
        &mut self,
        kind: EventKind,
        text: impl Into<String>,
        reason_code: Option<&str>,
        unresolved_warning: bool,
        recovery_cause: Option<RecoveryCause>,
    ) {
        self.events.push(Event {
            kind,
            text: text.into(),
            reason_code: reason_code.map(str::to_owned),
            unresolved_warning,
            recovery_cause,
        });
        self.bump_revision();
    }

    fn next_id(&mut self) -> String {
        let id = format!("tui-{:016x}", self.next_id);
        self.next_id += 1;
        id
    }

    /// Maps non-approval transport failures using BOTH `Operation` and `CallOrigin`.
    fn disposition_for_origin(operation: Operation, origin: CallOrigin) -> RecoveryDisposition {
        match origin {
            CallOrigin::RequestEncoding | CallOrigin::PreSendUnavailable => match operation {
                // Pre-send `Execute` did not touch daemon state (`ReadyToExecute` stays retryable).
                Operation::Create | Operation::Execute => RecoveryDisposition::SafeToContinue,
                Operation::ApprovePrepare => RecoveryDisposition::DefiniteRefusal,
                _ => RecoveryDisposition::NeedsReconciliation,
            },
            CallOrigin::Refusal => match operation {
                Operation::Create | Operation::Claim | Operation::ApprovePrepare => {
                    RecoveryDisposition::DefiniteRefusal
                }
                Operation::Propose | Operation::Execute | Operation::Cancel => {
                    RecoveryDisposition::NeedsReconciliation
                }
            },
            CallOrigin::Transport | CallOrigin::ResponseDecoding | CallOrigin::Unknown
                if operation == Operation::ApprovePrepare =>
            {
                RecoveryDisposition::DefiniteRefusal
            }
            CallOrigin::Transport | CallOrigin::ResponseDecoding | CallOrigin::Unknown
                if operation == Operation::Cancel =>
            {
                RecoveryDisposition::NeedsReconciliation
            }
            CallOrigin::Transport | CallOrigin::ResponseDecoding | CallOrigin::Unknown => {
                RecoveryDisposition::Ambiguous
            }
        }
    }

    /// Classifies `task/execute` daemon refusals by verified daemon boundary (`runtime.rs:3815-4399`,
    /// `dispatch.rs:1720-2080`), never assuming execution on pre-spending or unambiguous pre-Stage-7
    /// failures, while retaining `ExecutionMayHaveOccurred` on cross-boundary or unknown reasons.
    fn classify_execute_refusal(reason: Option<&str>) -> (RecoveryCause, bool) {
        const PRE_SPENDING: [&str; 8] = [
            "proposal-not-found",
            "approval-required",
            "approval-expired",
            "approval-step-mismatch",
            "approval-action-mismatch",
            "approval-proposal-mismatch",
            "approval-digest-mismatch",
            "read-not-authorized",
        ];
        // Unambiguous post-spending/post-reservation failures BEFORE `Dispatcher::dispatch` Stage 7.
        // Excludes `sandbox-unavailable` and `audit-journal-unavailable` (both sides of boundary),
        // `durable-state-corrupt`, generic `task_fault` (`conflict`, `not-found`, `storage`,
        // `corrupt`, `stopped`, `unavailable`), and `effect-already-reserved` / `execution-already-registered`.
        const PRE_DISPATCH_PREPARATION: [&str; 23] = [
            "execution-supervisor-unavailable",
            "policy-unavailable",
            "approval-ledger-unavailable",
            "invalid-capability-schema",
            "no-authority-root",
            "actor-may-not-grant",
            "unknown-capability",
            "invalid-capability-params",
            "data-class-exceeded",
            "egress-not-consented",
            "no-grant",
            "grant-expired",
            "approval-approver-cannot-grant",
            "approval-approver-not-authorised",
            "approval-already-used",
            "budget-exceeded",
            "audit-unavailable",
            "invalid-capability-parameters",
            "credential-not-configured",
            "credential-store-unavailable",
            "no-implementation-registered",
            "class-escalation",
            "capability_disabled",
        ];
        match reason {
            Some(r) if PRE_SPENDING.contains(&r) => (RecoveryCause::TaskNeedsInspection, false),
            Some(r)
                if PRE_DISPATCH_PREPARATION.contains(&r)
                    || r == "argv_payload_exposure_refused" =>
            {
                (RecoveryCause::ExecutionPreparationNeedsRecovery, false)
            }
            _ => (RecoveryCause::ExecutionMayHaveOccurred, true),
        }
    }

    /// Classifies an approval failure using BOTH `ApprovalStage` and `ApprovalFailureOrigin`
    /// alongside server refusal reasons (`runtime.rs:4863-5190, 5396-5454`; `approval.rs:533-674`).
    fn classify_approval_failure(
        stage: ApprovalStage,
        origin: ApprovalFailureOrigin,
        error: &ClientError,
    ) -> (RecoveryDisposition, RecoveryCause, bool, String) {
        let reason = match error {
            ClientError::Refused { reason, .. } => reason.as_deref(),
            _ => None,
        };
        let reason_text = reason.unwrap_or("the daemon refused the request");

        match (stage, origin) {
            (ApprovalStage::Payload, _) => (
                RecoveryDisposition::DefiniteRefusal,
                RecoveryCause::PreviewNeedsRecovery,
                false,
                "Approval request could not be validated locally; no request was sent and the task remains waiting.".to_owned(),
            ),
            (
                ApprovalStage::InspectPreview | ApprovalStage::ChallengePreview,
                ApprovalFailureOrigin::RequestEncoding | ApprovalFailureOrigin::PreSendUnavailable,
            ) => (
                RecoveryDisposition::DefiniteRefusal,
                RecoveryCause::PreviewNeedsRecovery,
                false,
                "Action preview request was not sent; the task remains open on the daemon.".to_owned(),
            ),
            (
                ApprovalStage::InspectPreview,
                ApprovalFailureOrigin::LocalValidation,
            ) => (
                // Every `LocalValidation` at `InspectPreview` (`check_preview_id` `Malformed`
                // or `classify_proposal` schema failure) comes from a malformed daemon reply.
                RecoveryDisposition::DefiniteRefusal,
                RecoveryCause::TaskNeedsInspection,
                false,
                "The daemon returned an inconsistent preview response; no approval was submitted and no action ran.".to_owned(),
            ),
            (
                ApprovalStage::ChallengePreview,
                ApprovalFailureOrigin::LocalValidation,
            ) => {
                let is_malformed_daemon_reply = matches!(error, ClientError::Malformed(_))
                    || matches!(error, ClientError::InvalidParams { detail }
                        if detail.contains("the proposal changed")
                            || detail.contains("the preview")
                            || detail.contains("disclosure confirmation")
                            || detail.contains("must be a file read")
                            || detail.contains("unknown proposal kind"));
                if is_malformed_daemon_reply {
                    (
                        RecoveryDisposition::DefiniteRefusal,
                        RecoveryCause::TaskNeedsInspection,
                        false,
                        "The daemon returned an inconsistent preview response; no approval was submitted and no action ran.".to_owned(),
                    )
                } else {
                    (
                        RecoveryDisposition::DefiniteRefusal,
                        RecoveryCause::PreviewNeedsRecovery,
                        false,
                        format!("Preview cannot proceed for approval ({error}); no approval was submitted and no action ran."),
                    )
                }
            }
            (
                ApprovalStage::InspectPreview | ApprovalStage::ChallengePreview,
                ApprovalFailureOrigin::Refusal,
            ) => {
                if matches!(reason, Some("proposal-not-found" | "proposal-not-pending")) {
                    (
                        RecoveryDisposition::DefiniteRefusal,
                        RecoveryCause::TaskNeedsInspection,
                        false,
                        format!("Action preview was refused ({reason_text}); the task state needs inspection and no approval was submitted."),
                    )
                } else {
                    (
                        RecoveryDisposition::DefiniteRefusal,
                        RecoveryCause::PreviewNeedsRecovery,
                        false,
                        format!("Action preview was refused ({reason_text}); no approval was submitted and the task remains open."),
                    )
                }
            }
            (
                ApprovalStage::InspectPreview | ApprovalStage::ChallengePreview,
                ApprovalFailureOrigin::Transport
                | ApprovalFailureOrigin::ResponseDecoding
                | ApprovalFailureOrigin::Unknown,
            ) => (
                // Option B: read-only inspect / ephemeral challenge never commits durable approval or runs an effect.
                RecoveryDisposition::DefiniteRefusal,
                RecoveryCause::PreviewNeedsRecovery,
                false,
                "Action preview was interrupted before review; no approval was submitted and no action ran. Cancel with Alt+c twice or start a new request.".to_owned(),
            ),
            (
                ApprovalStage::ApprovalSubmission,
                ApprovalFailureOrigin::RequestEncoding | ApprovalFailureOrigin::PreSendUnavailable,
            ) => (
                RecoveryDisposition::DefiniteRefusal,
                RecoveryCause::TaskNeedsInspection,
                false,
                "Approval request was not sent; no approval was recorded and the task remains waiting.".to_owned(),
            ),
            (ApprovalStage::ApprovalSubmission, ApprovalFailureOrigin::LocalValidation) => (
                RecoveryDisposition::DefiniteRefusal,
                RecoveryCause::TaskNeedsInspection,
                false,
                format!("Approval request could not be validated locally ({error}); no request was sent and the task remains waiting."),
            ),
            (ApprovalStage::ApprovalSubmission, ApprovalFailureOrigin::Refusal) => match reason {
                Some("read-approval-requires-a-preview-challenge" | "read-approval-recipient-cannot-be-identified") => (
                    RecoveryDisposition::DefiniteRefusal,
                    RecoveryCause::TaskNeedsInspection,
                    false,
                    format!("Approval was refused before any change ({reason_text}); the task remains waiting."),
                ),
                Some("read-authorization-expired") => (
                    RecoveryDisposition::NeedsReconciliation,
                    RecoveryCause::ApprovalMayBeCommitted,
                    true,
                    "Approval was recorded on the daemon, but its read authorization had no remaining lifetime; inspect the task before acting.".to_owned(),
                ),
                Some("approval-already-valid") => (
                    RecoveryDisposition::NeedsReconciliation,
                    RecoveryCause::TaskNeedsInspection,
                    false,
                    "Approval was refused (approval-already-valid): an unexpired approval already exists on the daemon, but no positive approval confirmation was received here; inspect before acting.".to_owned(),
                ),
                Some(
                    "preview-challenge-invalid"
                    | "read-approval-not-confirmed"
                    | "read-authorization-unavailable"
                    | "approval-expired"
                    | "approval-already-consumed"
                    | "approval-not-found"
                    | "approval-proposal-mismatch"
                    | "approval-step-mismatch"
                    | "approval-action-mismatch"
                    | "approval-digest-mismatch"
                    | "step-already-completed"
                    | "proposal-not-found"
                    | "proposal-already-decided",
                ) => (
                    RecoveryDisposition::NeedsReconciliation,
                    RecoveryCause::TaskNeedsInspection,
                    false,
                    format!("Approval was refused ({reason_text}); the proposal or challenge state requires daemon inspection."),
                ),
                _ => (
                    RecoveryDisposition::NeedsReconciliation,
                    RecoveryCause::ApprovalMayBeCommitted,
                    true,
                    format!("Approval was refused ({reason_text}); approval state may have changed on the daemon and no capability ran."),
                ),
            },
            (
                ApprovalStage::ApprovalSubmission,
                ApprovalFailureOrigin::Transport
                | ApprovalFailureOrigin::ResponseDecoding
                | ApprovalFailureOrigin::Unknown,
            ) => (
                RecoveryDisposition::Ambiguous,
                RecoveryCause::ApprovalMayBeCommitted,
                true,
                "Approval confirmation was lost or unreadable; approval may have been committed on the daemon, and no capability execution occurred.".to_owned(),
            ),
        }
    }

    /// Records a non-approval transport/protocol failure with operation-specific truthful wording.
    fn refuse_failure(&mut self, what: &str, operation: Operation, failure: &CallFailure) {
        use RecoveryDisposition as D;
        let reason_opt = match &failure.error {
            ClientError::Refused { reason, .. } => reason.as_deref(),
            _ => None,
        };
        let reason = reason_opt.unwrap_or("the daemon refused the request");

        if operation == Operation::Execute {
            match failure.origin {
                CallOrigin::RequestEncoding | CallOrigin::PreSendUnavailable => {
                    // Request never left client; `ReadyToExecute` remains safe to retry explicitly.
                    let msg = if failure.origin == CallOrigin::RequestEncoding {
                        "Execution request could not be prepared; no request was sent. Press Alt+e to try again."
                    } else {
                        "Execution request was not sent because the daemon is unavailable. Start orxnud and press Alt+e to try again."
                    };
                    self.push_with_meta(EventKind::Error, msg, reason_opt, false, None);
                    return;
                }
                CallOrigin::Refusal => {
                    let (cause, uncertain) = Self::classify_execute_refusal(reason_opt);
                    self.execution_uncertain = uncertain;
                    self.set_recovery_with_cause(D::NeedsReconciliation, cause);
                    self.done_outcome = None;
                    self.phase = Phase::Failed;
                    let msg = match cause {
                        RecoveryCause::TaskNeedsInspection => format!(
                            "Execution was refused ({reason}) before capability dispatch; daemon task or approval state needs inspection. Nothing was retried."
                        ),
                        RecoveryCause::ExecutionPreparationNeedsRecovery => format!(
                            "Execution preparation failed before the capability ran ({reason}), after spending approval or reserving an effect. Do not replay; inspect the task."
                        ),
                        _ => format!(
                            "Execution was refused ({reason}); an external action may have started or run. Outcome is unknown; nothing was retried."
                        ),
                    };
                    self.push_with_meta(EventKind::Error, msg, reason_opt, true, Some(cause));
                    return;
                }
                CallOrigin::Transport | CallOrigin::ResponseDecoding | CallOrigin::Unknown => {
                    self.execution_uncertain = true;
                    self.set_recovery_with_cause(
                        D::Ambiguous,
                        RecoveryCause::ExecutionMayHaveOccurred,
                    );
                    self.done_outcome = None;
                    self.phase = Phase::Failed;
                    self.push_with_meta(
                        EventKind::Error,
                        "Execution outcome is unknown; the action may already have been processed. Nothing will be retried.",
                        None,
                        true,
                        Some(RecoveryCause::ExecutionMayHaveOccurred),
                    );
                    return;
                }
            }
        }

        let disposition = Self::disposition_for_origin(operation, failure.origin);
        let cause = RecoveryCause::TaskNeedsInspection;
        let unresolved = matches!(disposition, D::NeedsReconciliation | D::Ambiguous);
        let message = match (disposition, failure.origin) {
            (D::SafeToContinue, CallOrigin::RequestEncoding) => {
                format!("{what} request could not be prepared; no request was sent.")
            }
            (D::SafeToContinue, CallOrigin::PreSendUnavailable) => {
                format!("{what} request was not sent; no task was created.")
            }
            (D::SafeToContinue, _) => {
                format!("{what} could not be completed; nothing was retried.")
            }
            (D::DefiniteRefusal, _) => format!("{what} was refused: {reason}."),
            (D::NeedsReconciliation, CallOrigin::RequestEncoding)
            | (D::NeedsReconciliation, CallOrigin::PreSendUnavailable) => format!(
                "{what} request was not sent, but the earlier task may still be active. Outcome is unknown; nothing was retried."
            ),
            (D::NeedsReconciliation, CallOrigin::Refusal) => format!(
                "{what} was refused ({reason}); the earlier operation may still be active. Outcome is unknown; nothing was retried."
            ),
            (D::NeedsReconciliation, _) => format!(
                "{what} outcome is unknown; the earlier operation may still be active. Nothing was retried."
            ),
            (D::Ambiguous, _) => format!(
                "{what} outcome is unknown; the request may have been processed. Nothing will be retried."
            ),
        };
        self.set_recovery_with_cause(disposition, cause);
        self.done_outcome = None;
        self.phase = Phase::Failed;
        self.push_with_meta(
            EventKind::Error,
            message,
            reason_opt,
            unresolved,
            Some(cause),
        );
    }

    /// Records an approval-layer failure preserving both stage and origin.
    fn refuse_approval(&mut self, failure: &ApprovalFailure) {
        let reason_opt = match &failure.error {
            ClientError::Refused { reason, .. } => reason.as_deref(),
            _ => None,
        };
        let (disposition, cause, approval_uncertain, message) =
            Self::classify_approval_failure(failure.stage, failure.origin, &failure.error);
        if approval_uncertain {
            self.approval_submission_uncertain = true;
        }
        let unresolved = matches!(
            disposition,
            RecoveryDisposition::NeedsReconciliation | RecoveryDisposition::Ambiguous
        );
        self.set_recovery_with_cause(disposition, cause);
        self.done_outcome = None;
        self.phase = Phase::Failed;
        self.push_with_meta(
            EventKind::Error,
            message,
            reason_opt,
            unresolved,
            Some(cause),
        );
    }

    /// Records a successful reply whose shape could not be classified.
    fn refuse_shape(
        &mut self,
        disposition: RecoveryDisposition,
        cause: RecoveryCause,
        message: impl Into<String>,
    ) {
        if cause == RecoveryCause::ExecutionMayHaveOccurred {
            self.execution_uncertain = true;
        }
        self.set_recovery_with_cause(disposition, cause);
        self.done_outcome = None;
        self.phase = Phase::Failed;
        let unresolved = matches!(
            disposition,
            RecoveryDisposition::NeedsReconciliation | RecoveryDisposition::Ambiguous
        );
        self.push_with_meta(EventKind::Error, message, None, unresolved, Some(cause));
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

/// What a successful `task/ai-propose` reply actually produced.
///
/// A daemon may legitimately complete a task without creating a proposal: the model can
/// answer `{"done": true, ...}`, which ADR-0047 routes through the same fenced engine
/// completion as any other terminal report. Treating that as a missing proposal was the
/// original defect; the two outcomes are now distinct types.
#[derive(Debug, Clone, PartialEq, Eq)]
enum AiProposeOutcome {
    /// A durable proposal was created and must go through staged approval.
    Proposal {
        /// The daemon-issued proposal id, preserved exactly.
        proposal_id: String,
        /// Phase 2G: the proposal's capability, when the reply carries one.
        /// `None` preserves the legacy shape for replies that omit it; only
        /// `filesystem/write-text` changes handling (below).
        capability: Option<String>,
        /// Phase 2G: the proposal's persisted params, verbatim (object, or
        /// parsed from the canonical JSON string the daemon stores).
        params: Option<Value>,
    },
    /// The daemon completed the task; there is nothing to approve or execute.
    Done {
        /// Optional, bounded, sanitized model-derived summary.
        summary: Option<String>,
    },
}

/// Bound for a model-derived summary shown in a terminal. Longer values are refused as
/// malformed rather than silently truncated into a plausible completion.
const MAX_SUMMARY_CHARS: usize = 512;

/// The only task state compatible with a successful `done` completion reply.
const COMPLETED_STATE: &str = "completed";

/// Classifies a successful reply without turning arbitrary missing fields into success.
///
/// Returns a fixed reason on malformed or contradictory shapes; no response text is
/// echoed. A definite daemon refusal is handled by the caller's `Err` branch, not here.
fn classify_ai_propose_reply(reply: &Value, task: &str) -> Result<AiProposeOutcome, &'static str> {
    match reply.get("completed") {
        Some(Value::Bool(true)) => {
            if reply.get("state").and_then(Value::as_str) != Some(COMPLETED_STATE) {
                return Err("a completion reply did not report the completed task state");
            }
            // The daemon's Done reply has no `proposal` key at all. Any such field --
            // including null, an empty object or an empty id -- mixes the two mutually
            // exclusive reply shapes, so none of it may be interpreted as completion.
            if reply.get("proposal").is_some() {
                return Err("a completion reply also carried a proposal");
            }
            let summary = match reply.get("summary") {
                None | Some(Value::Null) => None,
                Some(Value::String(text)) => {
                    if text.chars().count() > MAX_SUMMARY_CHARS {
                        return Err("the completion summary was too long");
                    }
                    if text.chars().any(char::is_control) {
                        return Err("the completion summary contained a control character");
                    }
                    Some(text.clone())
                }
                Some(_) => return Err("the completion summary was not a string"),
            };
            Ok(AiProposeOutcome::Done { summary })
        }
        Some(Value::Bool(false)) => Err("a reply with completed=false did not produce a proposal"),
        Some(_) => Err("the completion flag was not a boolean"),
        None => {
            let proposal = reply
                .get("proposal")
                .and_then(Value::as_object)
                .ok_or("the reply carried no proposal object")?;
            let id = proposal
                .get("proposal_id")
                .and_then(Value::as_str)
                .filter(|id| !id.is_empty())
                .ok_or("the proposal had no usable id")?;
            if let Some(returned) = proposal.get("task_id").and_then(Value::as_str)
                && returned != task
            {
                return Err("the proposal named a different task");
            }
            // Phase 2G: carry the capability and persisted params so a
            // filesystem-write proposal can be reviewed *before* any approval
            // is submitted. Params arrive either as an object or as the
            // canonical JSON string the daemon stores; a string that does not
            // parse is carried as absent, which fails closed for writes below.
            let capability = proposal
                .get("capability")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let params = match proposal.get("params") {
                Some(Value::Object(_)) => proposal.get("params").cloned(),
                Some(Value::String(text)) => serde_json::from_str(text).ok(),
                _ => None,
            };
            Ok(AiProposeOutcome::Proposal {
                proposal_id: id.to_owned(),
                capability,
                params,
            })
        }
    }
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
    if session.cancel_stage == CancelStage::AwaitingConfirmation {
        session.push(
            EventKind::Error,
            "Confirm cancellation with Alt+c or press Esc to go back before starting another request.",
        );
        return;
    }
    if session.no_replay {
        // No recovery control exists in Phase 2A.1. The old task and its audit history are
        // untouched; only a later stage may read daemon state and offer a fresh start.
        session.push(
            EventKind::Error,
            "This session has an unresolved outcome. Another request is blocked to prevent repeating an uncertain action.",
        );
        return;
    }

    // Atomic replacement boundary: all guards passed, so carry any replaceable open
    // daemon work before wiping active request identity and transcript events.
    session.capture_outstanding_if_open();
    session.clear_request_identity();
    session.events.clear();
    session.phase = Phase::Creating;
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
                        // The daemon answered but named no task it owns. A task may
                        // already exist, so only daemon state can settle this.
                        session.refuse_shape(
                            RecoveryDisposition::NeedsReconciliation,
                            RecoveryCause::TaskNeedsInspection,
                            "Task creation returned no usable id; the task may already exist. Outcome is unknown; nothing was retried.",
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
                session.refuse_failure("Task creation", Operation::Create, &failure);
                return;
            }
        }
    }
    let Some(id) = created else {
        session.set_recovery_with_cause(
            RecoveryDisposition::DefiniteRefusal,
            RecoveryCause::TaskNeedsInspection,
        );
        session.done_outcome = None;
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
                    // A lease may already be held under a generation we did not
                    // retain. Do not let a new request inherit or duplicate it.
                    session.refuse_shape(
                        RecoveryDisposition::NeedsReconciliation,
                        RecoveryCause::TaskNeedsInspection,
                        "The claim reply was incomplete; a lease may already be held. Outcome is unknown; nothing was proposed.",
                    );
                    return;
                }
            }
        }
        Err(failure) => {
            session.refuse_failure("Claim", Operation::Claim, &failure);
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
        Ok(reply) => match classify_ai_propose_reply(&reply, &task) {
            Ok(AiProposeOutcome::Proposal {
                proposal_id,
                capability,
                params,
            }) => {
                session.proposal_id = Some(proposal_id.clone());
                session.push(EventKind::Progress, "Action proposal prepared.");
                // Phase 2G: a filesystem-write proposal parks in review. No
                // approval RPC is sent from here; `decide` submits it only
                // after the user confirms a fully-displayable preview. A
                // write whose persisted params cannot be read exactly fails
                // closed: nothing was approved.
                if capability.as_deref() == Some("filesystem/write-text") {
                    let path = params
                        .as_ref()
                        .and_then(|p| p.get("path"))
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let contents = params
                        .as_ref()
                        .and_then(|p| p.get("contents"))
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    match (path, contents) {
                        (Some(path), Some(contents)) => {
                            session.push(
                                EventKind::Plan,
                                format!(
                                    "Write proposal prepared for review: {} ({} bytes). Nothing is approved yet.",
                                    approval::safe_text(&path),
                                    contents.len()
                                ),
                            );
                            session.write_review = Some(WriteReview {
                                proposal_id,
                                path,
                                contents,
                            });
                            session.phase = Phase::AwaitingReview;
                            session.bump_revision();
                            return;
                        }
                        _ => {
                            session.refuse_shape(
                                RecoveryDisposition::NeedsReconciliation,
                                RecoveryCause::TaskNeedsInspection,
                                "The write proposal reply carried no readable path/contents; nothing was approved. The task may still be active.",
                            );
                            return;
                        }
                    }
                }
            }
            Ok(AiProposeOutcome::Done { summary }) => {
                // A definite, successful completion. Nothing was proposed, so there is no
                // claim-bound context left to carry forward and no replay risk.
                session.proposal_id = None;
                session.generation = None;
                session.review = None;
                session.write_review = None;
                session.verdict = None;
                session.set_done(DoneOutcome::Completed);
                session.push(
                    EventKind::Result,
                    "OpenRayNux completed this task. No action or approval was required.",
                );
                if let Some(summary) = summary {
                    session.push(
                        EventKind::Result,
                        format!("Summary: {}", approval::safe_text(&summary)),
                    );
                }
                return;
            }
            Err(reason) => {
                // A successful reply whose shape cannot be understood is a response-level
                // fault. The daemon may already hold durable state and the task is
                // running under our lease, so this needs authoritative state.
                session.refuse_shape(
                    RecoveryDisposition::NeedsReconciliation,
                    RecoveryCause::TaskNeedsInspection,
                    format!("The proposal reply was malformed: {reason}; nothing was approved. The task may still be active."),
                );
                return;
            }
        },
        Err(failure) => {
            session.refuse_failure("Proposal", Operation::Propose, &failure);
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
            session.bump_revision();
        }
        Ok(ApprovalStart::NeedsReview(review)) => {
            session.push(EventKind::Plan, describe_plan(&review));
            session.review = Some(review);
            session.phase = Phase::AwaitingReview;
            session.bump_revision();
        }
        Err(failure) => {
            session.refuse_approval(&failure);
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
    // Phase 2G: a filesystem-write review carries no daemon challenge, so it
    // is decided here. Approval is submitted only on explicit confirmation
    // while the full preview is displayable; a decline sends nothing. The
    // approval RPC itself (digest-bound, daemon-side) is unchanged.
    if let Some(wr) = session.write_review.clone() {
        if confirmed && !session.review_displayable {
            session.push(
                EventKind::Error,
                "The full write preview does not fit. Enlarge the terminal to approve, or decline. Nothing was approved.",
            );
            return;
        }
        if !confirmed {
            session.write_review = None;
            session.push(EventKind::Approval, "Declined. No approval was sent.");
            session.set_done(DoneOutcome::Declined);
            return;
        }
        session.write_review = None;
        match approval::begin_approval_staged(
            client,
            true,
            &wr.proposal_id,
            json!({ "proposal": wr.proposal_id }),
        ) {
            Ok(ApprovalStart::Submitted { .. }) => {
                session.push(
                    EventKind::Approval,
                    "Approval submitted. The action still needs one explicit execution request.",
                );
                session.phase = Phase::ReadyToExecute;
                session.bump_revision();
            }
            // Not expected for a write (no challenge flow applies), but if the
            // daemon classifies it as reviewable, park it in that review
            // rather than approving anything implicitly.
            Ok(ApprovalStart::NeedsReview(review)) => {
                session.review = Some(review);
                session.phase = Phase::AwaitingReview;
                session.bump_revision();
            }
            Err(failure) => {
                session.refuse_approval(&failure);
            }
        }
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
            // The daemon task stays waiting-for-user after a decline; Phase::Done +
            // DoneOutcome::Declined marks client turn end so the next `submit()`
            // carries the open task into `OutstandingWork`.
            session.set_done(DoneOutcome::Declined);
        }
        Ok(Some(_)) => {
            session.push(
                EventKind::Approval,
                "Approval submitted. The action still needs one explicit execution request.",
            );
            session.phase = Phase::ReadyToExecute;
            session.bump_revision();
        }
        Err(failure) => {
            session.refuse_approval(&failure);
        }
    }
}

/// Task states the daemon can report on the wire. A verdict that names any other state
/// is not one this client can interpret, so it is refused rather than treated as success.
const KNOWN_TASK_STATES: [&str; 11] = [
    "pending",
    "running",
    "waiting-for-user",
    "waiting-for-external",
    "paused",
    "cancelled",
    "completed",
    "failed",
    "dead-lettered",
    "needs-verification",
    "awaiting-next-step",
];

/// A reply is accepted only when it names the exact proposal and task, and carries the
/// complete set of verdict fields matching `execute_proposal` (`runtime.rs:4359-4399`).
///
/// Key contract invariants:
/// - `proposal.attempt_no >= 1` (pre-completion `began.proposal` snapshot never resets).
/// - On verified intermediate steps, `task.attempts` resets to `0` (`task_repo.rs:1761`);
///   `task.attempts == 0` must never be rejected for `awaiting-next-step`.
/// - Verified replies require matching `task.steps_completed`, `task.max_steps`, and exact
///   state (`"completed"` iff `steps == max`, `"awaiting-next-step"` iff `steps < max`).
/// - Unverified (`refuted` / `undetermined`) replies require `null` `task`/`step`,
///   `uncertainty.settled == true`, and valid `(task_state, awaiting)` pairs.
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
    if p.get("proposal_id").and_then(Value::as_str) != Some(proposal)
        || p.get("task_id").and_then(Value::as_str) != Some(task)
        || !p
            .get("attempt_no")
            .and_then(Value::as_u64)
            .is_some_and(|n| n >= 1)
        || p.get("status").and_then(Value::as_str) != Some("approved")
    {
        return false;
    }

    // Exactly one verdict flag must be true.
    let flags: Vec<bool> = ["verified", "refuted", "undetermined"]
        .iter()
        .filter_map(|key| reply.get(*key).and_then(Value::as_bool))
        .collect();
    if flags.len() != 3 || flags.iter().filter(|flag| **flag).count() != 1 {
        return false;
    }
    let verified = flags[0];
    let refuted = flags[1];
    let _undetermined = flags[2];
    let Some(result) = reply
        .get("result")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    else {
        return false;
    };

    if verified {
        if !reply.get("uncertainty").is_some_and(Value::is_null) || result != "verified" {
            return false;
        }
        let Some(row) = reply.get("task").and_then(Value::as_object) else {
            return false;
        };
        let Some(s) = reply.get("step").and_then(Value::as_object) else {
            return false;
        };
        let (Some(completed), Some(steps), Some(max), Some(next)) = (
            s.get("completed").and_then(Value::as_u64),
            s.get("steps_completed").and_then(Value::as_u64),
            s.get("max_steps").and_then(Value::as_u64),
            s.get("next_step").and_then(Value::as_u64),
        ) else {
            return false;
        };
        let Some(expected_next) = steps.checked_add(1) else {
            return false;
        };
        if completed == 0 || steps != completed || next != expected_next || max < completed {
            return false;
        }
        let Some(task_steps) = row.get("steps_completed").and_then(Value::as_u64) else {
            return false;
        };
        let Some(task_max) = row.get("max_steps").and_then(Value::as_u64) else {
            return false;
        };
        let expected_state = if steps == max {
            "completed"
        } else {
            "awaiting-next-step"
        };
        if row.get("id").and_then(Value::as_str) != Some(task)
            || task_steps != steps
            || task_max != max
            || row.get("state").and_then(Value::as_str) != Some(expected_state)
        {
            return false;
        }
        return true;
    }

    // Refuted or undetermined execution reply.
    let expected_result = if refuted { "refuted" } else { "undetermined" };
    if result != expected_result
        || !reply.get("task").is_some_and(Value::is_null)
        || !reply.get("step").is_some_and(Value::is_null)
    {
        return false;
    }
    let Some(u) = reply.get("uncertainty").and_then(Value::as_object) else {
        return false;
    };
    if u.get("settled").and_then(Value::as_bool) != Some(true) {
        return false;
    }
    let task_state = u.get("task_state").and_then(Value::as_str);
    let awaiting = u.get("awaiting").and_then(Value::as_str);
    matches!(
        (task_state, awaiting),
        (Some("needs-verification"), Some("human-adjudication"))
            | (Some("pending"), Some("retry"))
            | (Some("dead-lettered"), Some("retry"))
    )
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
            let refuted = reply["refuted"].as_bool().unwrap_or(false);
            let undetermined = reply["undetermined"].as_bool().unwrap_or(false);
            let task_state = reply
                .get("task")
                .and_then(Value::as_object)
                .and_then(|t| t.get("state"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let uncertainty_state = reply
                .get("uncertainty")
                .and_then(|u| u.get("task_state"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            // The verdict is retained whatever it is: it is the only evidence of what
            // the daemon concluded and must not be erased by a later submission.
            session.verdict = Some(reply);
            if undetermined {
                session.execution_uncertain = true;
                session.set_recovery_with_cause(
                    RecoveryDisposition::NeedsReconciliation,
                    RecoveryCause::ExecutionMayHaveOccurred,
                );
                session.done_outcome = None;
                session.phase = Phase::Failed;
                let msg = if uncertainty_state.as_deref() == Some("needs-verification") {
                    "OpenRayNux cannot establish whether this action completed. It has not marked it as successful. Verification is required before proceeding."
                } else {
                    "OpenRayNux cannot establish whether this action completed (task left in retryable state without confirmation). Do not treat it as successful or replay blindly."
                };
                session.push_with_meta(
                    EventKind::Error,
                    msg,
                    None,
                    true,
                    Some(RecoveryCause::ExecutionMayHaveOccurred),
                );
                return;
            }
            if refuted {
                // ADR-0056 and the daemon's `certainty_of`/`effect_status_for_certainty`
                // map every Refuted verdict to `Certainty::Unknown`, therefore to
                // `EffectStatus::Unknown`. The effect may have happened; the client must
                // not read a negative verdict as proof of absence and must not unlatch.
                session.execution_uncertain = true;
                session.set_recovery_with_cause(
                    RecoveryDisposition::NeedsReconciliation,
                    RecoveryCause::ExecutionMayHaveOccurred,
                );
                session.done_outcome = None;
                session.phase = Phase::Failed;
                session.push_with_meta(
                    EventKind::Error,
                    "The action ran, but the daemon could not confirm its effect. The task may still need verification; do not treat this as successful or as proof that nothing happened.",
                    None,
                    true,
                    Some(RecoveryCause::ExecutionMayHaveOccurred),
                );
                return;
            }
            // Only a valid, verified result may be reported as successful Done.
            session.push(EventKind::Result, "The action completed and was verified.");
            let outcome = if task_state.as_deref() == Some("awaiting-next-step") {
                session.push(
                    EventKind::Result,
                    "The task reached a step boundary. The next step needs a separate operation; nothing continued automatically.",
                );
                DoneOutcome::StepBoundary
            } else {
                DoneOutcome::Completed
            };
            session.proposal_id = None;
            session.generation = None;
            session.recovery = None;
            session.recovery_cause = None;
            session.cancel_recovery_owned = None;
            session.execution_uncertain = false;
            session.approval_submission_uncertain = false;
            // A verified execution settles doubt about *this* session's task
            // progression; a known committed cancel request (unreachable here
            // under no_replay, kept for coherence) is not erased by it.
            if matches!(
                session.cancel_state,
                CancelState::InDoubt | CancelState::Refused
            ) {
                session.cancel_state = CancelState::Idle;
            }
            session.no_replay = false;
            session.set_done(outcome);
        }
        Ok(_) => {
            session.refuse_shape(
                RecoveryDisposition::Ambiguous,
                RecoveryCause::ExecutionMayHaveOccurred,
                "The execution reply was incomplete; the outcome is unknown and nothing was retried.",
            );
        }
        Err(failure) => {
            session.refuse_failure("Execution", Operation::Execute, &failure);
        }
    }
}

/// The daemon's answer to `task/cancel`, reduced to the four truthful outcomes.
///
/// Kept private to this module so a client cannot invent a fifth state. A typed
/// outcome that contradicts its own snapshot is treated as unknown, never as a
/// success: the snapshot stays authoritative.
enum ParsedCancellation {
    /// Persisted state is `cancelled`.
    Completed,
    /// Durable request committed; terminal state not reached.
    Requested { id: String, state: String },
    /// Refused before a durable request was recorded by this call.
    Refused {
        state: Option<String>,
        detail: Option<String>,
    },
    /// The result cannot be established from the reply.
    Unknown,
    /// The reply names a different task than this session's. It proves
    /// nothing about this session's task and must not mutate its state.
    WrongTask,
}

/// Terminal states other than `cancelled` (mirrors the daemon's vocabulary;
/// used only to classify legacy/refused snapshots).
const TERMINAL_OTHER_STATES: [&str; 5] = [
    "paused",
    "completed",
    "failed",
    "dead-lettered",
    "needs-verification",
];

fn classify_cancel_reply(reply: &Value, expected: &str) -> ParsedCancellation {
    let task_obj = reply.get("task").and_then(Value::as_object);
    let returned = task_obj.and_then(|t| t.get("id")).and_then(Value::as_str);
    let state = task_obj
        .and_then(|t| t.get("state"))
        .and_then(Value::as_str)
        .filter(|s| KNOWN_TASK_STATES.contains(s));
    let cancelled = reply.get("cancelled").and_then(Value::as_bool);
    let detail = reply
        .get("detail")
        .and_then(Value::as_str)
        .map(str::to_owned);
    // Durable-fence evidence: the snapshot timestamp, or the daemon-derived
    // top-level boolean on typed replies.
    let fenced = task_obj
        .is_some_and(|t| !t.get("cancel_requested_at_ms").is_none_or(Value::is_null))
        || reply.get("cancel_requested").and_then(Value::as_bool) == Some(true);
    // Identity guard (F-10): any identity the reply carries must match this
    // session's task before it may mutate session state.
    let reply_task_id = reply.get("task_id").and_then(Value::as_str);
    if (returned.is_some_and(|id| id != expected))
        || (reply_task_id.is_some_and(|id| id != expected))
    {
        return ParsedCancellation::WrongTask;
    }

    let Some(outcome_field) = reply.get("cancellation_outcome") else {
        // Legacy daemon (field genuinely absent): classify from the snapshot
        // fields it does send — state, the `cancelled` boolean's consistency,
        // and the durable fence — never from the bare boolean alone (F-06).
        return match (returned, state, cancelled) {
            (Some(id), Some("cancelled"), Some(true)) if id == expected => {
                ParsedCancellation::Completed
            }
            (Some(id), Some(state), Some(false)) if id == expected && fenced => {
                if TERMINAL_OTHER_STATES.contains(&state) {
                    ParsedCancellation::Refused {
                        state: Some(state.to_owned()),
                        detail,
                    }
                } else {
                    ParsedCancellation::Requested {
                        id: id.to_owned(),
                        state: state.to_owned(),
                    }
                }
            }
            (Some(id), Some(state), Some(false)) if id == expected => {
                if TERMINAL_OTHER_STATES.contains(&state) {
                    ParsedCancellation::Refused {
                        state: Some(state.to_owned()),
                        detail,
                    }
                } else {
                    ParsedCancellation::Unknown
                }
            }
            _ => ParsedCancellation::Unknown,
        };
    };
    // Present but unrecognized/future outcome words are Unknown, never a
    // silent legacy downgrade (F-10).
    let Ok(outcome) = serde_json::from_value::<crate::CancellationOutcome>(outcome_field.clone())
    else {
        return ParsedCancellation::Unknown;
    };
    match outcome {
        crate::CancellationOutcome::Unknown => ParsedCancellation::Unknown,
        crate::CancellationOutcome::Refused => match (returned, state) {
            (Some(id), state) if id == expected => ParsedCancellation::Refused {
                state: state.map(str::to_owned),
                detail,
            },
            _ => ParsedCancellation::Unknown,
        },
        crate::CancellationOutcome::Requested => match (returned, state, cancelled) {
            (Some(id), Some(state), Some(false))
                if id == expected && state != "cancelled" && fenced =>
            {
                ParsedCancellation::Requested {
                    id: id.to_owned(),
                    state: state.to_owned(),
                }
            }
            _ => ParsedCancellation::Unknown,
        },
        crate::CancellationOutcome::Completed => match (returned, state, cancelled) {
            (Some(id), Some("cancelled"), Some(true)) if id == expected => {
                ParsedCancellation::Completed
            }
            _ => ParsedCancellation::Unknown,
        },
    }
}

/// Begins or confirms cancellation. One press never sends `task/cancel`.
///
/// Cancellation is permitted even under `no_replay == true` on its first explicit confirmation
/// unless `cancel_in_doubt` is already latched or the daemon already confirmed a terminal
/// non-cancellable state. When `no_replay` was already set, confirming `task/cancel` does
/// NOT clear `no_replay` or prior execution/approval uncertainty (R11).
pub fn cancel<R: PreviewRequests>(client: &R, session: &mut Session, confirmed: bool) {
    let Some(task) = session.task_id.as_deref().map(str::to_owned) else {
        session.push(
            EventKind::Cancellation,
            "There is no task to cancel in this session.",
        );
        return;
    };
    // Phase C.1 F-11: doubt/refused gates fire on the *first* press too —
    // arming a confirmation the session will refuse to send is misleading.
    if session.cancel_state == CancelState::InDoubt {
        session.push(
            EventKind::Cancellation,
            "Cancellation outcome is already unconfirmed; refusing to send another cancel request. Inspect the task with Alt+i.",
        );
        return;
    }
    if session.cancel_state == CancelState::Refused {
        session.push(
            EventKind::Cancellation,
            "The daemon already reported this task in a non-cancelled state; inspect it with Alt+i before acting.",
        );
        return;
    }
    if !confirmed {
        session.cancel_stage = CancelStage::AwaitingConfirmation;
        session.push(
            EventKind::Cancellation,
            "Cancel requested. Press Alt+c again to confirm with the daemon, or Esc to go back.",
        );
        return;
    }
    session.cancel_stage = CancelStage::None;

    let prior_no_replay = session.no_replay;
    let latch_preexisted = session.recovery.is_some();
    match client.call_staged("task/cancel", json!({ "id": task })) {
        Ok(reply) => {
            match classify_cancel_reply(&reply, &task) {
                ParsedCancellation::Completed => {
                    session.cancel_state = CancelState::Idle;
                    session.review = None;
                    session.write_review = None;
                    if !prior_no_replay {
                        session.proposal_id = None;
                        session.generation = None;
                        session.verdict = None;
                        session.recovery = None;
                        session.recovery_cause = None;
                        session.cancel_recovery_owned = None;
                        session.execution_uncertain = false;
                        session.approval_submission_uncertain = false;
                        session.no_replay = false;
                        session.set_done(DoneOutcome::Cancelled);
                        session.push(
                            EventKind::Cancellation,
                            "Cancellation confirmed by the daemon. In-flight work may continue; no process-level stop evidence is available.",
                        );
                    } else {
                        // R11 & post-execution safety: never clear an existing `no_replay`
                        // latch on `task/cancel` confirmation because prior execution
                        // uncertainty or post-cancel approval state may still need reconciliation.
                        session.no_replay = true;
                        session.recovery = Some(RecoveryDisposition::NeedsReconciliation);
                        session.merge_recovery_cause(RecoveryCause::TaskNeedsInspection);
                        session.done_outcome = None;
                        session.phase = Phase::Failed;
                        let text = if session.execution_uncertain {
                            "Cancellation confirmed by the daemon, but the earlier execution outcome remains unresolved. Cancellation does not prove the earlier effect did not happen or stopped; inspect it before acting again."
                        } else if session.approval_submission_uncertain {
                            "Cancellation confirmed by the daemon, but the earlier approval submission outcome remains unconfirmed and task/approval state still requires inspection (`orxnuctl task list`)."
                        } else {
                            "Cancellation confirmed by the daemon, but prior unresolved workflow state still requires inspection (`orxnuctl task list`). In-flight work may continue; no process-level stop evidence is available."
                        };
                        session.push(EventKind::Cancellation, text);
                    }
                }
                ParsedCancellation::Requested { id, state } => {
                    // A known, current snapshot with the durable request but no
                    // terminal state. This is NOT completion: keep the task and
                    // any prior uncertainty visible until fresh inspection
                    // reconciles it or the person deliberately retries.
                    session.cancel_state = CancelState::Requested;
                    session.set_recovery_with_cause(
                        RecoveryDisposition::NeedsReconciliation,
                        RecoveryCause::TaskNeedsInspection,
                    );
                    // AUD-01: cancellation owns this restriction only if no
                    // recovery latch pre-existed this attempt (or an earlier
                    // cancellation attempt already owns it).
                    if !latch_preexisted && session.cancel_recovery_owned.is_none() {
                        session.cancel_recovery_owned = Some((
                            RecoveryDisposition::NeedsReconciliation,
                            RecoveryCause::TaskNeedsInspection,
                        ));
                    }
                    session.done_outcome = None;
                    session.phase = Phase::Failed;
                    session.push(
                        EventKind::Cancellation,
                        format!(
                            "Cancellation was requested and is durably recorded for task {}, but it has not completed (state: {state}). Press Alt+i to inspect it before retrying; nothing was retried automatically.",
                            short_task_id(&id)
                        ),
                    );
                }
                ParsedCancellation::Refused { state, detail, .. } => {
                    // A known daemon answer, NOT a lost response.
                    session.cancel_state = CancelState::Refused;
                    session.set_recovery_with_cause(
                        RecoveryDisposition::NeedsReconciliation,
                        RecoveryCause::TaskNeedsInspection,
                    );
                    // AUD-01: cancellation owns this restriction only if no
                    // recovery latch pre-existed this attempt (or an earlier
                    // cancellation attempt already owns it).
                    if !latch_preexisted && session.cancel_recovery_owned.is_none() {
                        session.cancel_recovery_owned = Some((
                            RecoveryDisposition::NeedsReconciliation,
                            RecoveryCause::TaskNeedsInspection,
                        ));
                    }
                    session.done_outcome = None;
                    session.phase = Phase::Failed;
                    let reason = detail.unwrap_or_else(|| match state {
                        Some(state) => format!("reported state: {state}"),
                        None => "the daemon refused the cancellation".to_owned(),
                    });
                    session.push(
                        EventKind::Cancellation,
                        format!(
                            "The daemon did not cancel this task ({reason}); no process-level stop evidence is available. Press Alt+i to inspect it."
                        ),
                    );
                }
                ParsedCancellation::WrongTask => {
                    // F-10: a reply naming another task proves nothing here;
                    // no latch moves on another task's evidence.
                    session.push(
                        EventKind::Cancellation,
                        "The daemon reply named a different task and was ignored; this task's cancellation state is unchanged. Press Alt+i to inspect it.",
                    );
                }
                ParsedCancellation::Unknown => {
                    // F-11: an unknown *retry* does not erase an earlier known
                    // committed request; only a first unknown outcome latches doubt.
                    if session.cancel_state != CancelState::Requested {
                        session.cancel_state = CancelState::InDoubt;
                    }
                    session.set_recovery_with_cause(
                        RecoveryDisposition::NeedsReconciliation,
                        RecoveryCause::TaskNeedsInspection,
                    );
                    // AUD-01: cancellation owns this restriction only if no
                    // recovery latch pre-existed this attempt (or an earlier
                    // cancellation attempt already owns it).
                    if !latch_preexisted && session.cancel_recovery_owned.is_none() {
                        session.cancel_recovery_owned = Some((
                            RecoveryDisposition::NeedsReconciliation,
                            RecoveryCause::TaskNeedsInspection,
                        ));
                    }
                    session.done_outcome = None;
                    session.phase = Phase::Failed;
                    session.push(
                        EventKind::Cancellation,
                        "Cancellation outcome could not be confirmed. Press Alt+i to inspect the task before retrying; nothing was retried.",
                    );
                }
            }
        }
        Err(failure) => {
            let reason = match &failure.error {
                ClientError::Refused { reason, .. } => reason
                    .as_deref()
                    .unwrap_or("the daemon refused the request"),
                _ => "the daemon refused the request",
            };
            match failure.origin {
                CallOrigin::RequestEncoding | CallOrigin::PreSendUnavailable => {
                    // Nothing was sent, so a doubt latched by an earlier lost
                    // attempt is the only thing this clears; a known committed
                    // request (Requested) stands.
                    if session.cancel_state == CancelState::InDoubt {
                        session.cancel_state = CancelState::Idle;
                    }
                    session.push(
                        EventKind::Cancellation,
                        if matches!(failure.origin, CallOrigin::RequestEncoding) {
                            "Cancellation request could not be prepared and was not sent; the task was not cancelled. Try again after fixing the request."
                        } else {
                            "Cancellation request was not sent because the daemon is unavailable; the task was not cancelled. Start orxnud and press Alt+c twice to try again."
                        },
                    );
                }
                CallOrigin::Refusal => {
                    // Known daemon refusal before cancellation is NOT a lost
                    // response. It proves nothing about an *earlier* attempt:
                    // doubt from a lost attempt clears (approved Phase 2A.1
                    // semantics), but a known committed request is preserved
                    // until fresh inspection says otherwise (F-11).
                    if session.cancel_state == CancelState::InDoubt {
                        session.cancel_state = CancelState::Idle;
                    }
                    session.set_recovery_with_cause(
                        RecoveryDisposition::NeedsReconciliation,
                        RecoveryCause::TaskNeedsInspection,
                    );
                    // AUD-01: cancellation owns this restriction only if no
                    // recovery latch pre-existed this attempt (or an earlier
                    // cancellation attempt already owns it).
                    if !latch_preexisted && session.cancel_recovery_owned.is_none() {
                        session.cancel_recovery_owned = Some((
                            RecoveryDisposition::NeedsReconciliation,
                            RecoveryCause::TaskNeedsInspection,
                        ));
                    }
                    session.done_outcome = None;
                    session.phase = Phase::Failed;
                    session.push(
                        EventKind::Cancellation,
                        format!(
                            "Cancellation was refused by the daemon ({reason}); the task was not cancelled. Inspect task state (`orxnuctl task list`) before retrying."
                        ),
                    );
                }
                CallOrigin::Transport | CallOrigin::ResponseDecoding | CallOrigin::Unknown => {
                    // F-11: a lost retry does not erase an earlier known
                    // committed request. From Idle this attempt is doubt;
                    // from Requested the known request stands (completion is
                    // simply unchecked until Alt+i inspection).
                    if session.cancel_state == CancelState::Idle {
                        session.cancel_state = CancelState::InDoubt;
                    }
                    session.set_recovery_with_cause(
                        RecoveryDisposition::NeedsReconciliation,
                        RecoveryCause::TaskNeedsInspection,
                    );
                    // AUD-01: cancellation owns this restriction only if no
                    // recovery latch pre-existed this attempt (or an earlier
                    // cancellation attempt already owns it).
                    if !latch_preexisted && session.cancel_recovery_owned.is_none() {
                        session.cancel_recovery_owned = Some((
                            RecoveryDisposition::NeedsReconciliation,
                            RecoveryCause::TaskNeedsInspection,
                        ));
                    }
                    session.done_outcome = None;
                    session.phase = Phase::Failed;
                    session.push(
                        EventKind::Cancellation,
                        "Cancellation outcome unknown; the cancellation may or may not have succeeded, and in-flight work may continue. Press Alt+i to inspect it; nothing was retried.",
                    );
                }
            }
        }
    }
}

/// Display form for a task id in ordinary conversation text (F-11): full ids
/// stay in session state for inspection/RPC; prose shows a shortened prefix.
fn short_task_id(id: &str) -> String {
    if id.chars().count() <= 12 {
        id.to_owned()
    } else {
        let prefix: String = id.chars().take(8).collect();
        format!("{prefix}…")
    }
}

/// Phase C.1 F-05: fresh, authoritative inspection of this session's task,
/// reconciling cancellation state from the returned snapshot.
///
/// This is the *only* path that resolves a latched `Requested`/`InDoubt`/
/// `Refused` state short of a new validated `task/cancel` reply: a fresh
/// `task/list` read whose row id matches this session's task. Inspection
/// failure, a missing row, or a malformed row changes nothing — uncertainty
/// is never cleared by transport success alone, timers, or renders. No
/// cancellation request is ever issued here; a deliberate retry remains the
/// person's explicit Alt+c twice.
pub fn inspect_task<R: PreviewRequests>(client: &R, session: &mut Session) {
    let Some(task) = session.task_id.as_deref().map(str::to_owned) else {
        session.push(
            EventKind::Cancellation,
            "There is no task to inspect in this session.",
        );
        return;
    };
    let prior_no_replay = session.no_replay;
    // Phase C.2 AUD-01: explicit ownership, recorded when cancellation itself
    // latched recovery state into a latch-free session — never inferred from
    // flag shapes, which foreign refusals reproduce exactly. Only an owned
    // restriction may be cleared by cancellation evidence; anything else
    // (pre-existing or later-introduced) survives untouched (R11).
    let only_cancel = session.cancel_owns_recovery();
    let reply = match client.call("task/list", json!({})) {
        Ok(reply) => reply,
        Err(_) => {
            session.push(
                EventKind::Cancellation,
                "Task inspection failed; cancellation state is unchanged. Nothing was retried.",
            );
            return;
        }
    };
    let Some(row) = reply
        .get("tasks")
        .and_then(Value::as_array)
        .and_then(|tasks| {
            tasks
                .iter()
                .find(|t| t.get("id").and_then(Value::as_str) == Some(task.as_str()))
        })
    else {
        session.push(
            EventKind::Cancellation,
            "Inspection returned no row for this session's task; cancellation state is unchanged.",
        );
        return;
    };
    let Some(state) = row
        .get("state")
        .and_then(Value::as_str)
        .filter(|s| KNOWN_TASK_STATES.contains(s))
        .map(str::to_owned)
    else {
        session.push(
            EventKind::Cancellation,
            "Inspection returned a malformed task state; cancellation state is unchanged.",
        );
        return;
    };
    // Phase C.2 AUD-03: absent is not false. Only an explicit null (unfenced)
    // or a valid non-negative integer timestamp (fenced) is evidence; every
    // other shape is a malformed snapshot and mutates nothing.
    let fenced = match row.get("cancel_requested_at_ms") {
        Some(Value::Null) => false,
        Some(value) => match value.as_i64() {
            Some(ts) if ts >= 0 => true,
            _ => {
                session.push(
                    EventKind::Cancellation,
                    "Inspection returned a malformed cancellation timestamp; cancellation state is unchanged.",
                );
                return;
            }
        },
        None => {
            session.push(
                EventKind::Cancellation,
                "Inspection returned no cancellation timestamp field; cancellation state is unchanged.",
            );
            return;
        }
    };
    if state == "cancelled" {
        session.cancel_state = CancelState::Idle;
        session.review = None;
        session.write_review = None;
        if !prior_no_replay || only_cancel {
            session.proposal_id = None;
            session.generation = None;
            session.verdict = None;
            session.recovery = None;
            session.recovery_cause = None;
            session.cancel_recovery_owned = None;
            session.execution_uncertain = false;
            session.approval_submission_uncertain = false;
            session.no_replay = false;
            session.set_done(DoneOutcome::Cancelled);
            session.push(
                EventKind::Cancellation,
                "Inspection confirms the task is cancelled. In-flight work may continue; no process-level stop evidence is available.",
            );
        } else {
            // Cancellation is resolved; whatever latch remains is not ours.
            session.cancel_recovery_owned = None;
            session.done_outcome = None;
            session.phase = Phase::Failed;
            session.push(
                EventKind::Cancellation,
                "Inspection confirms the task is cancelled, but an earlier unresolved workflow outcome still requires attention. Cancellation does not prove the earlier effect did not happen or stopped.",
            );
        }
    } else if TERMINAL_OTHER_STATES.contains(&state.as_str()) {
        session.cancel_state = CancelState::Refused;
        session.set_recovery_with_cause(
            RecoveryDisposition::NeedsReconciliation,
            RecoveryCause::TaskNeedsInspection,
        );
        session.done_outcome = None;
        session.phase = Phase::Failed;
        session.push(
            EventKind::Cancellation,
            format!(
                "Inspection shows this task is {state}, not cancelled; the cancellation did not complete it."
            ),
        );
    } else if fenced {
        session.cancel_state = CancelState::Requested;
        session.set_recovery_with_cause(
            RecoveryDisposition::NeedsReconciliation,
            RecoveryCause::TaskNeedsInspection,
        );
        session.done_outcome = None;
        session.phase = Phase::Failed;
        session.push(
            EventKind::Cancellation,
            format!(
                "Inspection confirms a cancellation request is recorded for this task, but it has not completed (state: {state}). Press Alt+c twice to retry deliberately, or Alt+i to inspect again."
            ),
        );
    } else {
        // Authoritative fresh evidence: no request was recorded. This is the
        // only inspection outcome that clears doubt without a cancel reply.
        session.cancel_state = CancelState::Idle;
        session.cancel_recovery_owned = None;
        if only_cancel {
            session.recovery = None;
            session.recovery_cause = None;
            session.cancel_recovery_owned = None;
            session.no_replay = false;
            if session.phase == Phase::Failed {
                session.phase = Phase::Idle;
            }
            session.bump_revision();
        }
        session.push(
            EventKind::Cancellation,
            format!(
                "Inspection shows no cancellation request recorded for this task (state: {state}). Press Alt+c twice to cancel deliberately if that is still wanted."
            ),
        );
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
        // Mirrors the daemon's one successful reply (`runtime.rs:4359-4399`): a verified
        // verdict carries matching `task` & `step` counters and null `uncertainty`; an
        // unverified one carries settled `uncertainty` and null `task`/`step`.
        let (result, uncertainty, task_value, step) = if verified {
            (
                "verified",
                Value::Null,
                json!({
                    "id": task,
                    "state": "completed",
                    "attempts": 1,
                    "steps_completed": 1,
                    "max_steps": 1
                }),
                json!({
                    "completed": 1,
                    "steps_completed": 1,
                    "max_steps": 1,
                    "next_step": 2
                }),
            )
        } else {
            (
                "undetermined",
                json!({
                    "settled": true,
                    "task_state": "needs-verification",
                    "awaiting": "human-adjudication"
                }),
                Value::Null,
                Value::Null,
            )
        };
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
            "result": result,
            "uncertainty": uncertainty,
            "task": task_value,
            "step": step
        })
    }

    fn executed_step(
        proposal: &str,
        task: &str,
        completed: u64,
        max_steps: u64,
        task_attempts: u64,
    ) -> Value {
        let state = if completed == max_steps {
            "completed"
        } else {
            "awaiting-next-step"
        };
        json!({
            "proposal": {
                "proposal_id": proposal,
                "task_id": task,
                "attempt_no": 1,
                "status": "approved"
            },
            "verified": true,
            "refuted": false,
            "undetermined": false,
            "result": "verified",
            "uncertainty": Value::Null,
            "task": {
                "id": task,
                "state": state,
                "attempts": task_attempts,
                "steps_completed": completed,
                "max_steps": max_steps
            },
            "step": {
                "completed": completed,
                "steps_completed": completed,
                "max_steps": max_steps,
                "next_step": completed + 1
            }
        })
    }
    fn write_proposal(id: &str, task: &str, path: &str, contents: &str) -> Value {
        json!({
            "proposal": {
                "proposal_id": id,
                "task_id": task,
                "status": "pending",
                "capability": "filesystem/write-text",
                "target": path,
                "params": json!({ "path": path, "contents": contents }).to_string()
            },
            "waiting_for": "human-approval"
        })
    }

    fn write_preview(proposal: &str, task: &str) -> Value {
        json!({
            "preview": {
                "proposal_id": proposal,
                "task_id": task,
                "proposal_kind": "model-initiated",
                "requires_confirmation": false,
                "operation": "file-write",
                "approval_allowed": true
            }
        })
    }

    /// Phase 2G: a write proposal must park in review with NO approval sent,
    /// until the user confirms a fully-displayable preview.
    #[test]
    fn a_write_proposal_parks_in_review_without_approving() {
        let fake = Fake::new(vec![
            Ok(created("tui-0000000000000001")),
            Ok(claimed("tui-0000000000000001", 7)),
            Ok(write_proposal(
                "p-w1",
                "tui-0000000000000001",
                "notes/out.txt",
                "line one\nline two\n",
            )),
            Ok(write_preview("p-w1", "tui-0000000000000001")),
            Ok(approved_reply("p-w1", "tui-0000000000000001")),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "write notes/out.txt");
        assert_eq!(session.phase(), Phase::AwaitingReview);
        let wr = session.write_review().expect("write review present");
        assert_eq!(wr.proposal_id(), "p-w1");
        assert_eq!(wr.path(), "notes/out.txt");
        assert_eq!(wr.contents(), "line one\nline two\n");
        assert!(
            fake.params("capability/approve").is_empty(),
            "no approval may be sent before review: {:?}",
            fake.methods()
        );
    }

    /// Phase 2G: confirm with an undisplayable preview sends nothing; with a
    /// displayable preview it approves exactly once and readies execution.
    #[test]
    fn a_write_cannot_be_approved_until_its_preview_is_displayable() {
        let fake = Fake::new(vec![
            Ok(created("tui-0000000000000001")),
            Ok(claimed("tui-0000000000000001", 7)),
            Ok(write_proposal(
                "p-w1",
                "tui-0000000000000001",
                "a.txt",
                "body",
            )),
            Ok(write_preview("p-w1", "tui-0000000000000001")),
            Ok(write_preview("p-w1", "tui-0000000000000001")),
            Ok(approved_reply("p-w1", "tui-0000000000000001")),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "write a.txt");
        session.set_review_displayable(false);
        decide(&fake, &mut session, true);
        assert!(
            fake.params("capability/approve").is_empty(),
            "incomplete preview must not approve: {:?}",
            fake.methods()
        );
        assert_eq!(session.phase(), Phase::AwaitingReview);
        session.set_review_displayable(true);
        decide(&fake, &mut session, true);
        assert_eq!(fake.params("capability/approve").len(), 1);
        assert_eq!(session.phase(), Phase::ReadyToExecute);
        assert!(session.write_review().is_none());
    }

    /// Phase 2G: execution while a write review is open sends nothing, and
    /// declining sends no approval.
    #[test]
    fn a_write_under_review_cannot_execute_and_decline_sends_nothing() {
        let fake = Fake::new(vec![
            Ok(created("tui-0000000000000001")),
            Ok(claimed("tui-0000000000000001", 7)),
            Ok(write_proposal(
                "p-w1",
                "tui-0000000000000001",
                "a.txt",
                "body",
            )),
            Ok(write_preview("p-w1", "tui-0000000000000001")),
            Ok(approved_reply("p-w1", "tui-0000000000000001")),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "write a.txt");
        execute(&fake, &mut session);
        assert!(
            fake.params("task/execute").is_empty(),
            "execute under review must send nothing: {:?}",
            fake.methods()
        );
        decide(&fake, &mut session, false);
        assert!(
            fake.params("capability/approve").is_empty(),
            "decline must send no approval: {:?}",
            fake.methods()
        );
        assert_eq!(session.phase(), Phase::Done);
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

    #[test]
    fn a_committed_request_is_not_a_completion_and_stays_visible() {
        let fake = Fake::new(vec![Ok(json!({
            "task": { "id": "t1", "state": "waiting-for-user" },
            "cancelled": false,
            "cancel_requested": true,
            "cancellation_outcome": "cancellation-requested",
            "task_id": "t1",
        }))]);
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&fake, &mut session, true);
        assert!(
            session.cancel_requested_pending(),
            "partial state must remain visible"
        );
        assert!(!session.cancel_in_doubt(), "the reply itself is known");
        assert_eq!(session.done_outcome(), None);
        assert_eq!(session.task_id(), Some("t1"), "task context is retained");
        let text = &session.events().last().unwrap().text;
        assert!(text.contains("has not completed"), "{text}");
        assert!(text.contains("t1"), "{text}");
        assert!(!text.contains("Cancellation confirmed"), "{text}");
    }

    #[test]
    fn an_unknown_outcome_latches_uncertainty_and_retains_the_task() {
        let fake = Fake::new(vec![Ok(json!({
            "task_id": "t1",
            "cancellation_outcome": "cancellation-outcome-unknown",
            "cancel_request_known_committed": true,
            "cancel_requested": true,
        }))]);
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&fake, &mut session, true);
        assert!(session.cancel_in_doubt());
        assert!(!session.cancel_requested_pending());
        assert_eq!(session.task_id(), Some("t1"));
        let text = &session.events().last().unwrap().text;
        assert!(text.contains("could not be confirmed"), "{text}");
        assert!(!text.contains("Cancellation confirmed"), "{text}");
        cancel(&fake, &mut session, true);
        assert_eq!(fake.methods(), ["task/cancel"], "no automatic retry");
    }

    #[test]
    fn a_refused_outcome_is_not_reported_as_a_cancellation() {
        let fake = Fake::new(vec![Ok(json!({
            "task": { "id": "t1", "state": "completed" },
            "cancelled": false,
            "cancel_requested": false,
            "cancellation_outcome": "cancellation-refused",
            "detail": "already terminal",
        }))]);
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&fake, &mut session, true);
        assert!(session.cancel_non_cancellable());
        assert!(!session.cancel_in_doubt());
        assert_eq!(session.done_outcome(), None);
        let text = &session.events().last().unwrap().text;
        assert!(text.contains("did not cancel"), "{text}");
        assert!(text.contains("already terminal"), "{text}");
    }

    #[test]
    fn a_typed_completed_outcome_still_completes_the_session() {
        let fake = Fake::new(vec![Ok(json!({
            "task": { "id": "t1", "state": "cancelled" },
            "cancelled": true,
            "cancel_requested": true,
            "cancellation_outcome": "cancellation-completed",
        }))]);
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&fake, &mut session, true);
        assert_eq!(session.done_outcome(), Some(DoneOutcome::Cancelled));
        assert!(!session.cancel_requested_pending());
    }

    /// Phase C.1 F-06: a legacy reply (no outcome field) whose snapshot
    /// carries the durable fence is a pending request — not a refusal, and
    /// not "already terminal".
    #[test]
    fn legacy_partial_cancellation_is_requested_pending_not_refused() {
        let fake = Fake::new(vec![Ok(json!({
            "task": { "id": "t1", "state": "waiting-for-user", "cancel_requested_at_ms": 42 },
            "cancelled": false,
        }))]);
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&fake, &mut session, true);
        assert!(
            session.cancel_requested_pending(),
            "{:?}",
            session.cancel_state()
        );
        assert!(!session.cancel_non_cancellable());
        assert!(!session.cancel_in_doubt());
        assert_eq!(session.done_outcome(), None);
    }

    /// Phase C.1 F-06: legacy terminal-without-fence is a refusal; legacy
    /// nonterminal-without-fence proves nothing and is unknown, not terminal.
    #[test]
    fn legacy_terminal_without_fence_is_refused_and_evidenceless_is_unknown() {
        let fake = Fake::new(vec![Ok(json!({
            "task": { "id": "t1", "state": "completed", "cancel_requested_at_ms": Value::Null },
            "cancelled": false,
        }))]);
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&fake, &mut session, true);
        assert!(
            session.cancel_non_cancellable(),
            "{:?}",
            session.cancel_state()
        );

        let fake = Fake::new(vec![Ok(json!({
            "task": { "id": "t1", "state": "waiting-for-user" },
            "cancelled": false,
        }))]);
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&fake, &mut session, true);
        assert!(session.cancel_in_doubt(), "{:?}", session.cancel_state());
        assert!(!session.cancel_non_cancellable());
    }

    /// Phase C.1 F-10: a present but unrecognized outcome word latches doubt;
    /// it never falls back to legacy completion over a cancelled snapshot.
    #[test]
    fn malformed_outcome_word_latches_doubt_not_legacy_completion() {
        let fake = Fake::new(vec![Ok(json!({
            "task": { "id": "t1", "state": "cancelled" },
            "cancelled": true,
            "cancellation_outcome": "cancellation-mystery",
        }))]);
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&fake, &mut session, true);
        assert!(session.cancel_in_doubt(), "{:?}", session.cancel_state());
        assert_eq!(session.done_outcome(), None);
    }

    /// Phase C.1 F-10: a reply naming another task mutates nothing here.
    #[test]
    fn wrong_task_refused_reply_does_not_latch_this_session() {
        let fake = Fake::new(vec![Ok(json!({
            "task": { "id": "t2", "state": "completed" },
            "cancelled": false,
            "cancellation_outcome": "cancellation-refused",
        }))]);
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&fake, &mut session, true);
        assert_eq!(session.cancel_state(), CancelState::Idle);
        assert!(!session.cancel_non_cancellable());
        let text = &session.events().last().unwrap().text;
        assert!(text.contains("different task"), "{text}");
    }

    fn requested_reply() -> Value {
        json!({
            "task": { "id": "t1", "state": "waiting-for-user", "cancel_requested_at_ms": 42 },
            "cancelled": false,
            "cancel_requested": true,
            "cancellation_outcome": "cancellation-requested",
            "task_id": "t1",
        })
    }

    fn list_reply(state: &str, fence: Value) -> Value {
        json!({
            "tasks": [{
                "id": "t1", "state": state, "cancel_requested_at_ms": fence,
            }],
            "count": 1,
        })
    }

    /// Phase C.1 F-05: fresh inspection showing `Cancelled` resolves a
    /// pending request to a completed cancellation (only-cancel latch clears).
    #[test]
    fn inspect_resolves_pending_to_cancelled() {
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&Fake::new(vec![Ok(requested_reply())]), &mut session, true);
        assert!(session.cancel_requested_pending());
        inspect_task(
            &Fake::new(vec![Ok(list_reply("cancelled", json!(42)))]),
            &mut session,
        );
        assert_eq!(session.cancel_state(), CancelState::Idle);
        assert_eq!(session.done_outcome(), Some(DoneOutcome::Cancelled));
        assert!(!session.no_replay());
    }

    /// Phase C.1 F-05: inspection confirming the request is still pending
    /// keeps `Requested`; inspection proving no request clears doubt and a
    /// deliberate retry is then sent.
    #[test]
    fn inspect_reconciles_pending_and_clears_doubt_on_no_request() {
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&Fake::new(vec![Ok(requested_reply())]), &mut session, true);
        inspect_task(
            &Fake::new(vec![Ok(list_reply("waiting-for-user", json!(42)))]),
            &mut session,
        );
        assert!(session.cancel_requested_pending());
        assert_eq!(session.done_outcome(), None);

        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(
            &Fake::new(vec![Ok(json!({
                "task_id": "t1",
                "cancellation_outcome": "cancellation-outcome-unknown",
                "cancel_request_known_committed": false,
            }))]),
            &mut session,
            true,
        );
        assert!(session.cancel_in_doubt());
        inspect_task(
            &Fake::new(vec![Ok(list_reply("waiting-for-user", Value::Null))]),
            &mut session,
        );
        assert_eq!(session.cancel_state(), CancelState::Idle);
        assert!(
            !session.no_replay(),
            "only-cancel doubt is cleared by evidence"
        );
        // Deliberate retry is available again — explicitly, never automatic.
        let retry = Fake::new(vec![Ok(json!({
            "task": { "id": "t1", "state": "cancelled" },
            "cancelled": true,
            "cancel_requested": true,
            "cancellation_outcome": "cancellation-completed",
        }))]);
        cancel(&retry, &mut session, true);
        assert_eq!(retry.methods(), ["task/cancel"]);
        assert_eq!(session.done_outcome(), Some(DoneOutcome::Cancelled));
    }

    /// Phase C.1 F-05/F-11: failed inspection retains uncertainty; a lost
    /// retry after a known request preserves `Requested` rather than
    /// rewriting history as first-attempt doubt.
    #[test]
    fn inspect_failure_retains_doubt_and_lost_retry_preserves_requested() {
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(
            &Fake::new(vec![Ok(json!({
                "task_id": "t1",
                "cancellation_outcome": "cancellation-outcome-unknown",
                "cancel_request_known_committed": true,
                "cancel_requested": true,
            }))]),
            &mut session,
            true,
        );
        assert!(session.cancel_in_doubt());
        inspect_task(
            &Fake::new(vec![Err(ClientError::Transport("down".to_owned()))]),
            &mut session,
        );
        assert!(
            session.cancel_in_doubt(),
            "failed inspection changes nothing"
        );

        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(&Fake::new(vec![Ok(requested_reply())]), &mut session, true);
        assert!(session.cancel_requested_pending());
        cancel(
            &Fake::new(vec![Err(ClientError::Transport("down".to_owned()))]),
            &mut session,
            true,
        );
        assert!(
            session.cancel_requested_pending(),
            "known request survives a lost retry: {:?}",
            session.cancel_state()
        );
        assert!(!session.cancel_in_doubt());
    }

    /// Phase C.2 AUD-01 (reproduction): an execution pre-spending refusal
    /// latches `(NeedsReconciliation, TaskNeedsInspection)` with both
    /// uncertainty flags false — the exact shape `inspect_task` used to infer
    /// as cancellation-owned. A lost cancel then an unfenced inspection must
    /// NOT clear that foreign restriction.
    #[test]
    fn inspect_does_not_clear_execution_owned_recovery_restriction() {
        let mut session = ready_session("t1");
        execute(
            &StagedFake::new(vec![failed(CallOrigin::Refusal, "approval-expired")]),
            &mut session,
        );
        assert_eq!(session.phase(), Phase::Failed);
        assert!(session.no_replay());
        assert_eq!(
            session.recovery_cause(),
            Some(RecoveryCause::TaskNeedsInspection)
        );
        assert!(!session.execution_uncertain());
        assert_eq!(session.cancel_state(), CancelState::Idle);

        // Cancellation attempt lost in transport -> InDoubt (cancel's own state).
        cancel(
            &StagedFake::new(vec![Err(CallFailure {
                origin: CallOrigin::Transport,
                error: ClientError::Transport("lost".to_owned()),
            })]),
            &mut session,
            true,
        );
        assert!(session.cancel_in_doubt());

        // Fresh inspection: no cancellation fence recorded.
        inspect_task(
            &StagedFake::new(vec![ok(list_reply("waiting-for-user", Value::Null))]),
            &mut session,
        );
        assert_eq!(
            session.cancel_state(),
            CancelState::Idle,
            "the doubt itself is resolved by fresh evidence"
        );
        assert!(
            session.no_replay(),
            "AUD-01: inspection must not erase the execution-owned restriction"
        );
        assert_eq!(
            session.recovery_cause(),
            Some(RecoveryCause::TaskNeedsInspection),
            "AUD-01: foreign recovery cause survives cancellation inspection"
        );
        assert_eq!(
            session.recovery_disposition(),
            Some(RecoveryDisposition::NeedsReconciliation)
        );
        assert_eq!(session.phase(), Phase::Failed);
    }

    /// Phase C.2 AUD-01 (approval variant): an approval-refusal latch
    /// (`approval-already-valid` family) likewise survives cancel+inspect.
    #[test]
    fn inspect_does_not_clear_approval_owned_recovery_restriction() {
        let fake = Fake::new(vec![
            Ok(created("tui-0000000000000001")),
            Ok(claimed("tui-0000000000000001", 7)),
            Ok(proposal("p-1", "tui-0000000000000001")),
            Ok(direct_preview("p-1", "tui-0000000000000001")),
            Err(ClientError::Refused {
                code: -32041,
                message: "conflict".to_owned(),
                reason: Some("approval-already-valid".to_owned()),
                detail: None,
            }),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert!(session.no_replay(), "{:?}", session.events());
        assert_eq!(
            session.recovery_cause(),
            Some(RecoveryCause::TaskNeedsInspection)
        );
        assert!(!session.approval_submission_uncertain());
        assert_eq!(session.cancel_state(), CancelState::Idle);

        cancel(
            &Fake::new(vec![Err(ClientError::Transport("lost".to_owned()))]),
            &mut session,
            true,
        );
        assert!(
            session.cancel_in_doubt(),
            "state={:?} task={:?} events={:?}",
            session.cancel_state(),
            session.task_id(),
            session.events()
        );
        inspect_task(
            &Fake::new(vec![Ok(json!({
                "tasks": [{
                    "id": "tui-0000000000000001",
                    "state": "waiting-for-user",
                    "cancel_requested_at_ms": Value::Null,
                }],
                "count": 1,
            }))]),
            &mut session,
        );
        assert!(session.no_replay(), "AUD-01: approval-owned latch survives");
        assert_eq!(
            session.recovery_cause(),
            Some(RecoveryCause::TaskNeedsInspection)
        );
        assert_eq!(session.phase(), Phase::Failed);
    }

    /// Phase C.2 AUD-01 (later foreign restriction): a restriction introduced
    /// after cancellation became uncertain survives a later inspection.
    #[test]
    fn inspect_preserves_restriction_introduced_after_cancellation() {
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(
            &Fake::new(vec![Err(ClientError::Transport("lost".to_owned()))]),
            &mut session,
            true,
        );
        assert!(session.cancel_in_doubt());
        assert!(session.no_replay());

        // A new, unrelated execution uncertainty is recorded after the doubt.
        session.refuse_failure(
            "Execution",
            Operation::Execute,
            &CallFailure {
                origin: CallOrigin::Transport,
                error: ClientError::Transport("exec lost".to_owned()),
            },
        );
        assert!(session.execution_uncertain());
        assert_eq!(
            session.recovery_cause(),
            Some(RecoveryCause::ExecutionMayHaveOccurred)
        );

        inspect_task(
            &Fake::new(vec![Ok(list_reply("waiting-for-user", Value::Null))]),
            &mut session,
        );
        assert!(session.no_replay());
        assert!(session.execution_uncertain(), "newer restriction survives");
        assert_eq!(
            session.recovery_cause(),
            Some(RecoveryCause::ExecutionMayHaveOccurred)
        );
    }

    /// Phase C.2 AUD-03: a missing or malformed `cancel_requested_at_ms`
    /// field is not unfenced evidence — doubt and protections survive intact.
    #[test]
    fn inspect_malformed_fence_field_preserves_state() {
        for bad in [
            json!({"id": "t1", "state": "waiting-for-user"}),
            json!({"id": "t1", "state": "waiting-for-user", "cancel_requested_at_ms": "42"}),
            json!({"id": "t1", "state": "waiting-for-user", "cancel_requested_at_ms": true}),
            json!({"id": "t1", "state": "waiting-for-user", "cancel_requested_at_ms": -1}),
            json!({"id": "t1", "state": "waiting-for-user", "cancel_requested_at_ms": 1.5}),
        ] {
            let mut session = Session::new();
            session.task_id = Some("t1".to_owned());
            cancel(
                &Fake::new(vec![Err(ClientError::Transport("lost".to_owned()))]),
                &mut session,
                true,
            );
            assert!(session.cancel_in_doubt());
            assert!(session.no_replay());
            inspect_task(
                &Fake::new(vec![Ok(json!({"tasks": [bad], "count": 1}))]),
                &mut session,
            );
            assert!(
                session.cancel_in_doubt(),
                "malformed fence must preserve doubt: {:?}",
                session.events().last()
            );
            assert!(
                session.no_replay(),
                "protections survive malformed inspection"
            );
            assert_eq!(
                session.recovery_cause(),
                Some(RecoveryCause::TaskNeedsInspection)
            );
        }
        // Wrong-task row with a valid fence likewise preserves everything.
        let mut session = Session::new();
        session.task_id = Some("t1".to_owned());
        cancel(
            &Fake::new(vec![Err(ClientError::Transport("lost".to_owned()))]),
            &mut session,
            true,
        );
        inspect_task(
            &Fake::new(vec![Ok(json!({
                "tasks": [{"id": "t2", "state": "cancelled", "cancel_requested_at_ms": 42}],
                "count": 1,
            }))]),
            &mut session,
        );
        assert!(session.cancel_in_doubt());
        assert_eq!(session.done_outcome(), None);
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

    fn completed_reply(summary: Option<&str>) -> Value {
        let mut reply = json!({
            "completed": true,
            "state": "completed",
            "proposed_by": "ai",
            "model": "synthetic-model"
        });
        if let Some(summary) = summary {
            reply["summary"] = json!(summary);
        }
        reply
    }

    fn proposal_reply_with_task(id: &str, task: &str) -> Value {
        json!({
            "proposal": {
                "proposal_id": id,
                "task_id": task,
                "status": "pending"
            },
            "waiting_for": "human-approval"
        })
    }

    #[test]
    fn a_completed_reply_is_a_successful_completion_not_a_missing_proposal() {
        let id = "tui-0000000000000001";
        let fake = Fake::new(vec![
            Ok(json!({ "task": { "id": id, "state": "pending" } })),
            Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
            Ok(completed_reply(None)),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do the needful");
        assert_eq!(session.phase(), Phase::Done);
        assert!(!session.no_replay(), "a definite completion must not latch");
        assert_eq!(session.proposal_id(), None);
        assert_eq!(session.claim_generation(), None);
        let last = session.events().last().expect("a completion event");
        assert_eq!(last.kind, EventKind::Result);
        assert!(last.text.contains("No action or approval was required"));
        assert!(
            !last.text.contains("no usable proposal id"),
            "{}",
            last.text
        );
        let calls = fake.methods();
        assert!(!calls.contains(&"capability/approve".to_owned()));
        assert!(!calls.contains(&"task/execute".to_owned()));
    }

    #[test]
    fn a_safe_summary_is_shown_as_a_separate_completion_event() {
        let id = "tui-0000000000000001";
        let fake = Fake::new(vec![
            Ok(json!({ "task": { "id": id, "state": "pending" } })),
            Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
            Ok(completed_reply(Some("Nothing to do here"))),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "check the report");
        assert_eq!(session.phase(), Phase::Done);
        let texts: Vec<&str> = session
            .events()
            .iter()
            .map(|event| event.text.as_str())
            .collect();
        assert!(
            texts
                .iter()
                .any(|text| text.contains("Summary: Nothing to do here"))
        );
    }

    #[test]
    fn a_completed_reply_without_summary_is_valid() {
        let id = "tui-0000000000000001";
        let fake = Fake::new(vec![
            Ok(json!({ "task": { "id": id, "state": "pending" } })),
            Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
            Ok(completed_reply(None)),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "check the report");
        assert_eq!(session.phase(), Phase::Done);
        assert!(
            !session
                .events()
                .iter()
                .any(|event| event.text.contains("Summary:"))
        );
    }

    #[test]
    fn a_new_request_after_completion_creates_a_separate_task() {
        let first = "tui-0000000000000001";
        let second = "tui-0000000000000002";
        let fake = Fake::new(vec![
            Ok(json!({ "task": { "id": first, "state": "pending" } })),
            Ok(json!({ "task": { "id": first }, "claim_generation": 7 })),
            Ok(completed_reply(None)),
            Ok(json!({ "task": { "id": second, "state": "pending" } })),
            Ok(json!({ "task": { "id": second }, "claim_generation": 9 })),
            Ok(completed_reply(None)),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "first request");
        assert_eq!(session.phase(), Phase::Done);
        assert_eq!(session.task_id(), Some(first));
        submit(&fake, &mut session, "second request");
        assert_eq!(session.phase(), Phase::Done);
        assert_eq!(session.task_id(), Some(second));
        assert_ne!(session.task_id(), Some(first));
        assert!(!session.no_replay());
        assert_eq!(
            fake.params("task/create").len(),
            2,
            "a second independent task was created"
        );
    }

    #[test]
    fn a_contradictory_completed_reply_is_malformed_not_success() {
        let id = "tui-0000000000000001";
        let mut reply = completed_reply(Some("done"));
        reply["proposal"] = json!({ "proposal_id": "p-1", "task_id": id });
        let fake = Fake::new(vec![
            Ok(json!({ "task": { "id": id, "state": "pending" } })),
            Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
            Ok(reply),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_eq!(session.phase(), Phase::Failed);
        assert!(session.no_replay());
        assert!(session.events().last().unwrap().text.contains("malformed"));
        assert!(!fake.methods().contains(&"capability/approve".to_owned()));
    }

    #[test]
    fn malformed_completion_fields_are_refused() {
        let id = "tui-0000000000000001";
        let cases = vec![
            json!({ "state": "completed" }), // completed missing
            json!({ "completed": "true", "state": "completed" }), // wrong type
            json!({ "completed": true, "state": "running" }), // wrong state
            completed_reply(Some(&"x".repeat(2000))), // overlong summary
            completed_reply(Some("bad\u{001b}[31mcontrol")), // terminal control
            {
                // invalid summary type
                let mut reply = completed_reply(Some("ok"));
                reply["summary"] = json!(7);
                reply
            },
        ];
        for reply in cases {
            let fake = Fake::new(vec![
                Ok(json!({ "task": { "id": id, "state": "pending" } })),
                Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
                Ok(reply),
            ]);
            let mut session = Session::new();
            submit(&fake, &mut session, "do it");
            assert_eq!(
                session.phase(),
                Phase::Failed,
                "a malformed reply must not complete"
            );
            assert!(session.no_replay());
            assert!(session.events().last().unwrap().text.contains("malformed"));
        }
    }

    #[test]
    fn a_proposal_reply_still_requires_a_valid_id_and_task_association() {
        let id = "tui-0000000000000001";
        let bad_cases = vec![
            json!({ "proposal": { "proposal_id": "", "task_id": id } }),
            proposal_reply_with_task("p-1", "tui-other"),
        ];
        for reply in bad_cases {
            let fake = Fake::new(vec![
                Ok(json!({ "task": { "id": id, "state": "pending" } })),
                Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
                Ok(reply),
            ]);
            let mut session = Session::new();
            submit(&fake, &mut session, "do it");
            assert_eq!(session.phase(), Phase::Failed);
            assert!(session.no_replay());
            assert!(session.events().last().unwrap().text.contains("malformed"));
            assert!(!fake.methods().contains(&"capability/approve".to_owned()));
        }
    }

    #[test]
    fn a_definite_provider_refusal_still_preserves_its_reason() {
        let id = "tui-0000000000000001";
        let fake = Fake::new(vec![
            Ok(json!({ "task": { "id": id, "state": "pending" } })),
            Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
            Err(ClientError::Refused {
                code: -32043,
                message: "refused".to_owned(),
                reason: Some("provider-unreachable".to_owned()),
                detail: None,
            }),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_eq!(session.phase(), Phase::Failed);
        // A provider refusal is definite about the provider, not about the task: the
        // daemon leaves the task running under our lease when the provider fails, so
        // the only honest disposition is NeedsReconciliation.
        assert!(session.no_replay());
        assert_eq!(
            session.recovery_disposition(),
            Some(RecoveryDisposition::NeedsReconciliation)
        );
        assert!(
            session
                .events()
                .last()
                .unwrap()
                .text
                .contains("provider-unreachable")
        );
    }

    #[test]
    fn an_ambiguous_transport_failure_still_latches() {
        let id = "tui-0000000000000001";
        let fake = Fake::new(vec![
            Ok(json!({ "task": { "id": id, "state": "pending" } })),
            Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
            Err(ClientError::Transport("synthetic".to_owned())),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert!(session.no_replay());
        assert!(
            session
                .events()
                .last()
                .unwrap()
                .text
                .contains("outcome is unknown")
        );
    }

    #[test]
    fn any_proposal_field_on_a_done_reply_is_rejected() {
        let id = "tui-0000000000000001";
        let proposals = [
            json!({}),
            json!({ "proposal_id": "" }),
            Value::Null,
            json!({ "proposal_id": "p-1", "task_id": id }),
            json!("unexpected"),
        ];
        for proposal in proposals {
            let mut reply = completed_reply(None);
            reply["proposal"] = proposal;
            let fake = Fake::new(vec![
                Ok(json!({ "task": { "id": id, "state": "pending" } })),
                Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
                Ok(reply),
            ]);
            let mut session = Session::new();
            submit(&fake, &mut session, "do it");
            assert_eq!(
                session.phase(),
                Phase::Failed,
                "contradictory Done must fail"
            );
            assert!(session.no_replay());
            assert_eq!(
                session.proposal_id(),
                None,
                "no proposal id may be accepted"
            );
            assert!(session.events().last().unwrap().text.contains("malformed"));
            let calls = fake.methods();
            assert!(!calls.contains(&"capability/approve".to_owned()));
            assert!(!calls.contains(&"task/execute".to_owned()));
        }
    }

    #[test]
    fn a_completed_reply_without_a_state_field_is_rejected() {
        let id = "tui-0000000000000001";
        let fake = Fake::new(vec![
            Ok(json!({ "task": { "id": id, "state": "pending" } })),
            Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
            Ok(json!({ "completed": true })), // state deliberately omitted
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_eq!(session.phase(), Phase::Failed);
        assert!(session.no_replay());
        assert_eq!(session.proposal_id(), None);
        assert!(session.events().last().unwrap().text.contains("malformed"));
        assert!(!fake.methods().contains(&"capability/approve".to_owned()));
    }

    #[test]
    fn a_valid_proposal_reply_still_uses_the_existing_approval_path() {
        let id = "tui-0000000000000001";
        let fake = Fake::new(vec![
            Ok(json!({ "task": { "id": id, "state": "pending" } })),
            Ok(json!({ "task": { "id": id }, "claim_generation": 7 })),
            Ok(proposal_reply_with_task("p-preserve-me", id)),
            Ok(json!({
                "preview": {
                    "proposal_id": "p-preserve-me",
                    "task_id": id,
                    "proposal_kind": "direct-proposal",
                    "requires_confirmation": false,
                    "operation": "text/word-count",
                    "approval_allowed": true
                }
            })),
            Ok(json!({ "approval": { "digest": "a".repeat(64) } })),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "count words");
        assert_eq!(session.phase(), Phase::ReadyToExecute);
        assert_eq!(session.proposal_id(), Some("p-preserve-me"));
        assert!(!session.no_replay());
        assert!(fake.methods().contains(&"capability/approve".to_owned()));
    }

    // ---- Stage 2A regression matrix ----

    /// A fake that can inject any `CallOrigin`, including `RequestEncoding`, which the
    /// default `PreviewRequests::call_staged` mapping cannot produce.
    struct StagedFake {
        calls: Mutex<Vec<(String, Value)>>,
        replies: Mutex<Vec<Result<Value, CallFailure>>>,
    }

    impl StagedFake {
        fn new(replies: Vec<Result<Value, CallFailure>>) -> Self {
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

    impl PreviewRequests for StagedFake {
        fn call(&self, method: &str, params: Value) -> Result<Value, ClientError> {
            self.calls.lock().unwrap().push((method.to_owned(), params));
            match self.replies.lock().unwrap().remove(0) {
                Ok(value) => Ok(value),
                Err(failure) => Err(failure.error),
            }
        }
        fn call_staged(&self, method: &str, params: Value) -> Result<Value, CallFailure> {
            self.calls.lock().unwrap().push((method.to_owned(), params));
            self.replies.lock().unwrap().remove(0)
        }
    }

    fn ok(value: Value) -> Result<Value, CallFailure> {
        Ok(value)
    }

    fn failed(origin: CallOrigin, reason: &str) -> Result<Value, CallFailure> {
        Err(CallFailure {
            origin,
            error: ClientError::Refused {
                code: -32043,
                message: reason.to_owned(),
                reason: Some(reason.to_owned()),
                detail: None,
            },
        })
    }

    fn prelude(id: &str) -> Vec<Result<Value, CallFailure>> {
        vec![ok(created(id)), ok(claimed(id, 7)), ok(proposal("p-1", id))]
    }

    fn assert_blocked(session: &Session, expected: RecoveryDisposition) {
        assert!(
            session.no_replay(),
            "a consequential action must stay blocked"
        );
        assert_eq!(session.recovery_disposition(), Some(expected));
        assert_eq!(session.phase(), Phase::Failed);
    }

    #[test]
    fn t1_create_and_claim_ambiguity_stay_blocked() {
        // Create reply names no task the daemon owns: a task may already exist.
        let fake = StagedFake::new(vec![ok(json!({ "task": { "id": "another-task" } }))]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_blocked(&session, RecoveryDisposition::NeedsReconciliation);
        assert_eq!(session.task_id(), None);
        submit(&fake, &mut session, "again");
        assert_eq!(fake.methods(), ["task/create"], "no second create RPC");

        // Claim reply has no generation: a lease may already be held.
        let id = "tui-0000000000000001";
        let mut replies = vec![ok(created(id)), ok(json!({ "task": { "id": id } }))];
        replies.push(failed(CallOrigin::Transport, "synthetic")); // unused if blocked
        let fake = StagedFake::new(replies);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_blocked(&session, RecoveryDisposition::NeedsReconciliation);
        assert_eq!(session.task_id(), Some(id), "task context is preserved");
        assert_eq!(
            session.claim_generation(),
            None,
            "no generation is invented"
        );
        submit(&fake, &mut session, "again");
        assert_eq!(fake.methods(), ["task/create", "task/claim"]);
    }

    #[test]
    fn t1_propose_and_approval_ambiguity_stay_blocked() {
        let id = "tui-0000000000000001";
        for origin in [CallOrigin::Transport, CallOrigin::ResponseDecoding] {
            // Genuine Propose (reply 3) ambiguity stays blocked.
            let fake = StagedFake::new(vec![
                ok(created(id)),
                ok(claimed(id, 7)),
                failed(origin, "lost"),
            ]);
            let mut session = Session::new();
            submit(&fake, &mut session, "do it");
            assert_blocked(&session, RecoveryDisposition::Ambiguous);
            assert_eq!(
                session.recovery_cause(),
                Some(RecoveryCause::TaskNeedsInspection)
            );
            assert_eq!(session.task_id(), Some(id));
            assert_eq!(session.claim_generation(), Some(7));
            submit(&fake, &mut session, "again");
            assert_eq!(
                fake.methods()
                    .iter()
                    .filter(|m| *m == "task/create")
                    .count(),
                1,
                "no retry or second task after Propose ambiguity"
            );

            // Genuine ApprovalSubmission (reply 5) ambiguity stays blocked with ApprovalMayBeCommitted.
            let mut replies = prelude(id);
            replies.push(ok(direct_preview("p-1", id)));
            replies.push(failed(origin, "lost"));
            let fake = StagedFake::new(replies);
            let mut session = Session::new();
            submit(&fake, &mut session, "do it");
            assert_blocked(&session, RecoveryDisposition::Ambiguous);
            assert_eq!(
                session.recovery_cause(),
                Some(RecoveryCause::ApprovalMayBeCommitted)
            );
            assert!(session.approval_submission_uncertain());
            assert!(!session.execution_uncertain());
            submit(&fake, &mut session, "again");
            assert_eq!(
                fake.methods()
                    .iter()
                    .filter(|m| *m == "task/create")
                    .count(),
                1,
                "no retry or second task after ApprovalSubmission ambiguity"
            );

            // Option B: InspectPreview (reply 4) Transport/ResponseDecoding does not mutate
            // durable approval/execution and allows replacement while preserving open task/proposal.
            let mut replies = prelude(id);
            replies.push(failed(origin, "lost"));
            let next_id = "tui-0000000000000002";
            replies.push(ok(created(next_id)));
            replies.push(ok(claimed(next_id, 8)));
            replies.push(ok(completed_reply(None)));
            let fake = StagedFake::new(replies);
            let mut session = Session::new();
            submit(&fake, &mut session, "do it");
            assert_eq!(session.phase(), Phase::Failed);
            assert_eq!(
                session.recovery_cause(),
                Some(RecoveryCause::PreviewNeedsRecovery)
            );
            assert!(!session.no_replay());
            assert!(!session.execution_uncertain());
            assert!(!session.approval_submission_uncertain());
            assert_eq!(session.task_id(), Some(id));
            assert_eq!(session.proposal_id(), Some("p-1"));
            submit(&fake, &mut session, "replacement");
            assert_eq!(session.phase(), Phase::Done);
            assert_eq!(session.task_id(), Some(next_id));
            assert_eq!(session.outstanding().len(), 1);
            assert_eq!(
                session.outstanding()[0].kind,
                OutstandingKind::PreviewNeedsRecovery
            );
            assert_eq!(session.outstanding()[0].task_id, id);
            assert_eq!(session.outstanding()[0].proposal_id.as_deref(), Some("p-1"));
        }
        // A malformed successful proposal reply is a response-level fault, not success.
        let replies = vec![
            ok(created(id)),
            ok(claimed(id, 7)),
            ok(json!({ "proposal": { "proposal_id": "" }, "waiting_for": "human-approval" })),
        ];
        let fake = StagedFake::new(replies);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_blocked(&session, RecoveryDisposition::NeedsReconciliation);
        assert_eq!(session.proposal_id(), None, "no proposal id is invented");
    }

    #[test]
    fn t1_execution_and_dispatch_errors_stay_blocked() {
        let id = "tui-0000000000000001";
        for (origin, expected) in [
            (CallOrigin::Transport, RecoveryDisposition::Ambiguous),
            (
                CallOrigin::Refusal,
                RecoveryDisposition::NeedsReconciliation,
            ),
        ] {
            let mut replies = prelude(id);
            replies.push(ok(direct_preview("p-1", id)));
            replies.push(ok(approved_reply("p-1", id)));
            let session = {
                let fake = StagedFake::new(replies);
                let mut s = Session::new();
                submit(&fake, &mut s, "do it");
                assert_eq!(s.phase(), Phase::ReadyToExecute);
                s
            };
            let reason = if origin == CallOrigin::Refusal {
                "audit-journal-unavailable"
            } else {
                "lost"
            };
            let exec = StagedFake::new(vec![failed(origin, reason)]);
            let mut session = session;
            execute(&exec, &mut session);
            assert_blocked(&session, expected);
            assert!(session.execution_uncertain());
            assert_eq!(
                session.recovery_cause(),
                Some(RecoveryCause::ExecutionMayHaveOccurred)
            );
            assert_eq!(session.task_id(), Some(id));
            assert_eq!(session.proposal_id(), Some("p-1"));
            assert_eq!(session.verdict(), None, "no success verdict is recorded");
            submit(&exec, &mut session, "again");
            assert!(exec.methods().iter().all(|m| m != "task/create"));
        }
    }

    #[test]
    fn t1_cancellation_uncertainty_stays_blocked_without_a_second_cancel() {
        let id = "tui-0000000000000001";
        // Truly lost/malformed cancel replies latch `cancel_in_doubt` and block repeat cancel.
        for reply in [
            failed(CallOrigin::Transport, "lost"),
            failed(CallOrigin::ResponseDecoding, "bad-frame"),
            failed(CallOrigin::Unknown, "unknown"),
            ok(json!({})),
        ] {
            let mut session = ready_session(id);
            let fake = StagedFake::new(vec![reply]);
            cancel(&fake, &mut session, true);
            assert_blocked(&session, RecoveryDisposition::NeedsReconciliation);
            assert!(session.cancel_in_doubt());
            assert_eq!(session.task_id(), Some(id));
            // `cancel_in_doubt` blocks a second cancel: no automatic retry.
            cancel(&fake, &mut session, true);
            assert_eq!(fake.methods(), ["task/cancel"], "no second cancel RPC");
            submit(&fake, &mut session, "again");
            assert!(fake.methods().iter().all(|m| m != "task/create"));
        }

        // A known daemon refusal (e.g. `conflict` from EffectOutcomeUnresolved) does NOT set `cancel_in_doubt`.
        let mut session = ready_session(id);
        let fake = StagedFake::new(vec![
            failed(CallOrigin::Refusal, "conflict"),
            ok(json!({
                "task": { "id": id, "state": "cancelled", "lease_holder": Value::Null },
                "cancelled": true
            })),
        ]);
        cancel(&fake, &mut session, true);
        assert_eq!(
            session.recovery_disposition(),
            Some(RecoveryDisposition::NeedsReconciliation)
        );
        assert!(
            !session.cancel_in_doubt(),
            "known refusal is not lost response"
        );
        assert!(session.no_replay());
        // After inspecting the refusal, an explicit user cancel can be sent again.
        cancel(&fake, &mut session, true);
        assert_eq!(fake.methods(), ["task/cancel", "task/cancel"]);
    }

    #[test]
    fn t1_undetermined_execution_keeps_warning_and_blocks() {
        let id = "tui-0000000000000001";
        let mut reply = executed("p-1", id, false);
        reply["undetermined"] = json!(true);
        reply["verified"] = json!(false);
        reply["result"] = json!("undetermined");
        let fake = StagedFake::new(vec![ok(reply), failed(CallOrigin::Transport, "unused")]);
        let mut session = ready_session(id);
        execute(&fake, &mut session);
        assert_eq!(session.phase(), Phase::Failed, "undetermined is not Done");
        assert_eq!(
            session.recovery_disposition(),
            Some(RecoveryDisposition::NeedsReconciliation)
        );
        assert!(session.no_replay());
        assert!(session.verdict().is_some(), "outcome evidence is retained");
        assert_eq!(session.task_id(), Some(id));
        assert!(
            session
                .events()
                .last()
                .unwrap()
                .text
                .contains("cannot establish")
        );
        let warning = session.events().last().unwrap().text.clone();
        submit(&fake, &mut session, "again");
        assert!(fake.methods().iter().all(|m| m != "task/create"));
        assert!(
            session.events().iter().any(|e| e.text == warning),
            "warning survives"
        );
    }

    #[test]
    fn t2_proven_safe_create_outcomes_allow_a_new_request() {
        let id = "tui-0000000000000001";
        let second = "tui-0000000000000002";
        // A pre-send failure at task creation: no task exists.
        let mut replies = vec![Err(CallFailure {
            origin: CallOrigin::PreSendUnavailable,
            error: ClientError::Unavailable {
                endpoint: "socket".to_owned(),
                reason: "absent".to_owned(),
            },
        })];
        replies.extend(vec![
            ok(created(second)),
            ok(claimed(second, 9)),
            ok(proposal("p-2", second)),
            ok(direct_preview("p-2", second)),
            ok(approved_reply("p-2", second)),
        ]);
        let fake = StagedFake::new(replies);
        let mut session = Session::new();
        submit(&fake, &mut session, "first");
        assert_eq!(
            session.recovery_disposition(),
            Some(RecoveryDisposition::SafeToContinue)
        );
        assert!(!session.no_replay());
        assert!(session.events().last().unwrap().text.contains("not sent"));
        assert!(
            session
                .events()
                .last()
                .unwrap()
                .text
                .contains("no task was created")
        );
        submit(&fake, &mut session, "second");
        assert_eq!(session.phase(), Phase::ReadyToExecute);
        assert_eq!(session.task_id(), Some(second));
        assert_ne!(session.task_id(), Some(id));
        assert_eq!(fake.params("task/create").len(), 2);
        assert_eq!(
            session.claim_generation(),
            Some(9),
            "no stale generation reused"
        );
    }

    #[test]
    fn t2_request_encoding_and_definite_refusal_are_distinguished() {
        let id = "tui-0000000000000001";
        // Encoding at create is provably pre-send and leaves no task.
        let fake = StagedFake::new(vec![Err(CallFailure {
            origin: CallOrigin::RequestEncoding,
            error: ClientError::Malformed("bad frame".to_owned()),
        })]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_eq!(
            session.recovery_disposition(),
            Some(RecoveryDisposition::SafeToContinue)
        );
        assert!(!session.no_replay());
        assert!(
            session
                .events()
                .last()
                .unwrap()
                .text
                .contains("no request was sent")
        );

        // A definite create refusal is not an ambiguous effect.
        let fake = StagedFake::new(vec![failed(CallOrigin::Refusal, "policy-denied")]);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_eq!(
            session.recovery_disposition(),
            Some(RecoveryDisposition::DefiniteRefusal)
        );
        assert!(!session.no_replay());
        assert!(
            session
                .events()
                .last()
                .unwrap()
                .text
                .contains("policy-denied")
        );

        // The same origin at a later step is NOT safe: a task/claim already exists.
        let mut replies = vec![ok(created(id))];
        replies.push(Err(CallFailure {
            origin: CallOrigin::RequestEncoding,
            error: ClientError::Malformed("bad frame".to_owned()),
        }));
        let fake = StagedFake::new(replies);
        let mut session = Session::new();
        submit(&fake, &mut session, "do it");
        assert_eq!(
            session.recovery_disposition(),
            Some(RecoveryDisposition::NeedsReconciliation)
        );
        assert!(session.no_replay());
        assert!(
            session
                .events()
                .last()
                .unwrap()
                .text
                .contains("earlier task may still be active")
        );
    }

    #[test]
    fn t3_origin_and_operation_together_decide_disposition() {
        use RecoveryDisposition as D;
        // Pre-send at create/execute leaves nothing dispatched; pre-send at claim/propose/cancel leaves open task/lease.
        assert_eq!(
            Session::disposition_for_origin(Operation::Create, CallOrigin::PreSendUnavailable),
            D::SafeToContinue
        );
        assert_eq!(
            Session::disposition_for_origin(Operation::Execute, CallOrigin::PreSendUnavailable),
            D::SafeToContinue
        );
        assert_eq!(
            Session::disposition_for_origin(Operation::Claim, CallOrigin::PreSendUnavailable),
            D::NeedsReconciliation
        );
        assert_eq!(
            Session::disposition_for_origin(Operation::Cancel, CallOrigin::PreSendUnavailable),
            D::NeedsReconciliation
        );
        // A refusal is pre-effect at create/claim, not at propose/execute/cancel.
        assert_eq!(
            Session::disposition_for_origin(Operation::Create, CallOrigin::Refusal),
            D::DefiniteRefusal
        );
        assert_eq!(
            Session::disposition_for_origin(Operation::Propose, CallOrigin::Refusal),
            D::NeedsReconciliation
        );
        assert_eq!(
            Session::disposition_for_origin(Operation::Execute, CallOrigin::Refusal),
            D::NeedsReconciliation
        );
        assert_eq!(
            Session::disposition_for_origin(Operation::Cancel, CallOrigin::Refusal),
            D::NeedsReconciliation
        );
        // Lost or unreadable replies are ambiguous on Propose/Execute/ApproveDecision,
        // DefiniteRefusal (Option B replaceable) on ApprovePrepare, and NeedsReconciliation on Cancel.
        for origin in [
            CallOrigin::Transport,
            CallOrigin::ResponseDecoding,
            CallOrigin::Unknown,
        ] {
            assert_eq!(
                Session::disposition_for_origin(Operation::Propose, origin),
                D::Ambiguous
            );
            assert_eq!(
                Session::disposition_for_origin(Operation::ApprovePrepare, origin),
                D::DefiniteRefusal
            );
            assert_eq!(
                Session::disposition_for_origin(Operation::Cancel, origin),
                D::NeedsReconciliation
            );
        }
    }

    #[test]
    fn t4_execution_result_integrity() {
        let id = "tui-0000000000000001";

        // Verified final success reaches Done + Completed.
        let fake = StagedFake::new(vec![ok(executed("p-1", id, true))]);
        let mut session = ready_session(id);
        execute(&fake, &mut session);
        assert_eq!(session.phase(), Phase::Done);
        assert_eq!(session.done_outcome(), Some(DoneOutcome::Completed));
        assert_eq!(session.recovery_disposition(), None);
        assert_eq!(session.recovery_cause(), None);
        assert!(!session.no_replay());
        assert!(!session.execution_uncertain());
        assert!(session.verdict().is_some());

        // Verified intermediate step (with `task.attempts == 0` reset at boundary) reaches Done + StepBoundary.
        let fake = StagedFake::new(vec![ok(executed_step("p-1", id, 1, 2, 0))]);
        let mut session = ready_session(id);
        execute(&fake, &mut session);
        assert_eq!(session.phase(), Phase::Done);
        assert_eq!(session.done_outcome(), Some(DoneOutcome::StepBoundary));
        assert!(!session.no_replay());
        assert!(!session.execution_uncertain());
        assert_eq!(session.task_id(), Some(id));

        // Refuted and undetermined variants (all valid uncertainty pairs) remain unresolved.
        for (flag, result, state, awaiting) in [
            (
                "refuted",
                "refuted",
                "needs-verification",
                "human-adjudication",
            ),
            ("refuted", "refuted", "pending", "retry"),
            ("refuted", "refuted", "dead-lettered", "retry"),
            (
                "undetermined",
                "undetermined",
                "needs-verification",
                "human-adjudication",
            ),
            ("undetermined", "undetermined", "pending", "retry"),
            ("undetermined", "undetermined", "dead-lettered", "retry"),
        ] {
            let mut reply = executed("p-1", id, false);
            reply[flag] = json!(true);
            reply["result"] = json!(result);
            reply["uncertainty"] = json!({
                "settled": true,
                "task_state": state,
                "awaiting": awaiting
            });
            let fake = StagedFake::new(vec![ok(reply)]);
            let mut session = ready_session(id);
            execute(&fake, &mut session);
            assert_eq!(session.phase(), Phase::Failed);
            assert_eq!(session.done_outcome(), None);
            assert_eq!(
                session.recovery_disposition(),
                Some(RecoveryDisposition::NeedsReconciliation)
            );
            assert_eq!(
                session.recovery_cause(),
                Some(RecoveryCause::ExecutionMayHaveOccurred)
            );
            assert!(session.no_replay());
            assert!(session.execution_uncertain());
            assert!(session.verdict().is_some());
            assert_eq!(session.task_id(), Some(id));
            assert_eq!(session.proposal_id(), Some("p-1"));
        }

        // Every malformed/contradictory shape is blocked, with no success verdict.
        let mut malformed: Vec<Value> = Vec::new();
        let mut missing = executed("p-1", id, true);
        missing.as_object_mut().unwrap().remove("refuted");
        malformed.push(missing);
        let mut both = executed("p-1", id, true);
        both["undetermined"] = json!(true);
        malformed.push(both);
        let none = executed("p-1", id, false);
        malformed.push(none);
        let mut wrong_type = executed("p-1", id, true);
        wrong_type["verified"] = json!("yes");
        malformed.push(wrong_type);
        let wrong_task = executed("p-1", "tui-other", true);
        malformed.push(wrong_task);
        let mut attempt_zero = executed("p-1", id, true);
        attempt_zero["proposal"]["attempt_no"] = json!(0);
        malformed.push(attempt_zero);
        let mut unknown_state = executed("p-1", id, true);
        unknown_state["task"]["state"] = json!("not-a-state");
        malformed.push(unknown_state);
        let mut wrong_completed_state = executed_step("p-1", id, 1, 2, 0);
        wrong_completed_state["task"]["state"] = json!("completed");
        malformed.push(wrong_completed_state);
        let mut wrong_boundary_state = executed("p-1", id, true);
        wrong_boundary_state["task"]["state"] = json!("awaiting-next-step");
        malformed.push(wrong_boundary_state);
        let mut missing_task_counters = executed("p-1", id, true);
        missing_task_counters["task"]
            .as_object_mut()
            .unwrap()
            .remove("steps_completed");
        malformed.push(missing_task_counters);
        let mut mismatched_max = executed("p-1", id, true);
        mismatched_max["task"]["max_steps"] = json!(2);
        malformed.push(mismatched_max);
        let mut overflow_steps = executed("p-1", id, true);
        overflow_steps["step"] = json!({
            "completed": u64::MAX,
            "steps_completed": u64::MAX,
            "max_steps": u64::MAX,
            "next_step": 0
        });
        malformed.push(overflow_steps);
        let mut verified_with_uncertainty = executed("p-1", id, true);
        verified_with_uncertainty["uncertainty"] = json!({
            "settled": true, "task_state": "needs-verification", "awaiting": "human-adjudication"
        });
        malformed.push(verified_with_uncertainty);
        let mut empty_result = executed("p-1", id, true);
        empty_result["result"] = json!("");
        malformed.push(empty_result);
        let mut wrong_result = executed("p-1", id, true);
        wrong_result["result"] = json!("refuted");
        malformed.push(wrong_result);
        let mut unsettled = executed("p-1", id, false);
        unsettled["undetermined"] = json!(true);
        unsettled["result"] = json!("undetermined");
        unsettled["uncertainty"]["settled"] = json!(false);
        malformed.push(unsettled);
        let mut bad_awaiting = executed("p-1", id, false);
        bad_awaiting["undetermined"] = json!(true);
        bad_awaiting["result"] = json!("undetermined");
        bad_awaiting["uncertainty"]["awaiting"] = json!("retry");
        malformed.push(bad_awaiting);
        let mut bad_pending_awaiting = executed("p-1", id, false);
        bad_pending_awaiting["undetermined"] = json!(true);
        bad_pending_awaiting["result"] = json!("undetermined");
        bad_pending_awaiting["uncertainty"] = json!({
            "settled": true, "task_state": "pending", "awaiting": "human-adjudication"
        });
        malformed.push(bad_pending_awaiting);
        let mut zero_steps = executed("p-1", id, true);
        zero_steps["step"] = json!({
            "completed": 0, "steps_completed": 0, "max_steps": 0, "next_step": 0
        });
        malformed.push(zero_steps);
        let mut missing_task = executed("p-1", id, true);
        missing_task.as_object_mut().unwrap().remove("task");
        malformed.push(missing_task);
        for reply in malformed {
            let fake = StagedFake::new(vec![ok(reply)]);
            let mut session = ready_session(id);
            execute(&fake, &mut session);
            assert_eq!(session.phase(), Phase::Failed);
            assert_eq!(
                session.recovery_disposition(),
                Some(RecoveryDisposition::Ambiguous)
            );
            assert_eq!(
                session.recovery_cause(),
                Some(RecoveryCause::ExecutionMayHaveOccurred)
            );
            assert!(session.no_replay());
            assert!(session.execution_uncertain());
            assert_eq!(
                session.verdict(),
                None,
                "no success from a malformed result"
            );
        }
    }

    #[test]
    fn t5_done_never_inherits_old_authority() {
        let stale = "tui-old-authority";
        let second = "tui-0000000000000001";
        let mut session = Session::new();
        // Simulate stale authority left over from an earlier phase.
        session.task_id = Some(stale.to_owned());
        session.generation = Some(7);
        session.proposal_id = Some("p-old".to_owned());
        session.verdict = Some(json!({ "stale": true }));
        session.cancel_stage = CancelStage::AwaitingConfirmation;
        session.recovery = Some(RecoveryDisposition::SafeToContinue);
        let fake = StagedFake::new(vec![
            ok(created(second)),
            ok(claimed(second, 9)),
            ok(json!({
                "completed": true,
                "state": "completed",
                "summary": "done"
            })),
        ]);
        // Pending cancel confirmation must first be confirmed or abandoned; once abandoned,
        // submit() clears all stale authority and runs cleanly.
        submit(&fake, &mut session, "blocked while confirming cancel");
        assert_eq!(session.phase(), Phase::Idle);
        assert_eq!(fake.params("task/create").len(), 0);
        abandon_cancel(&mut session);
        submit(&fake, &mut session, "new request");
        assert_eq!(session.phase(), Phase::Done);
        assert_eq!(session.task_id(), Some(second), "fresh task id");
        assert_eq!(
            session.claim_generation(),
            None,
            "stale generation cleared on Done"
        );
        assert_eq!(session.proposal_id(), None, "no proposal invented");
        assert!(session.review().is_none());
        assert_eq!(session.verdict(), None);
        assert_eq!(session.cancel_stage(), CancelStage::None);
        assert_eq!(session.recovery_disposition(), None);
        assert!(!session.no_replay());
        assert_eq!(fake.params("task/create").len(), 1);
        assert!(!fake.methods().contains(&"capability/approve".to_owned()));
        assert!(!fake.methods().contains(&"task/execute".to_owned()));
    }

    fn ready_session(id: &str) -> Session {
        let mut session = Session::new();
        session.phase = Phase::ReadyToExecute;
        session.task_id = Some(id.to_owned());
        session.generation = Some(7);
        session.proposal_id = Some("p-1".to_owned());
        session
    }

    #[test]
    fn t2a1_refuted_execution_remains_unresolved_and_blocks_submission() {
        let id = "tui-0000000000000001";
        let mut reply = executed("p-1", id, false);
        reply["refuted"] = json!(true);
        reply["result"] = json!("refuted");
        let exec = StagedFake::new(vec![ok(reply), failed(CallOrigin::Transport, "unused")]);
        let mut session = ready_session(id);
        execute(&exec, &mut session);
        assert_eq!(
            session.phase(),
            Phase::Failed,
            "a refuted result is not successful Done"
        );
        assert_eq!(
            session.recovery_disposition(),
            Some(RecoveryDisposition::NeedsReconciliation)
        );
        assert!(session.no_replay());
        assert_eq!(session.task_id(), Some(id), "task identity is retained");
        assert_eq!(
            session.proposal_id(),
            Some("p-1"),
            "proposal identity is retained"
        );
        let warning = session.events().last().unwrap().clone();
        assert_eq!(
            warning.kind,
            EventKind::Error,
            "not a successful Result event"
        );
        assert!(warning.text.contains("could not confirm its effect"));
        assert!(!warning.text.contains("completed and was verified"));
        submit(&exec, &mut session, "again");
        assert!(
            exec.methods().iter().all(|m| m != "task/create"),
            "no new task"
        );
        assert!(
            session.events().iter().any(|e| e.text == warning.text),
            "warning survives a blocked submission"
        );
        execute(&exec, &mut session);
        assert_eq!(exec.methods(), ["task/execute"], "no replayed execution");
    }

    #[test]
    fn t2a1_approval_refusals_use_effect_aware_classification() {
        let id = "tui-0000000000000001";
        // Proven pre-redemption refusals on ApprovalSubmission keep task open cleanly.
        for reason in [
            "read-approval-requires-a-preview-challenge",
            "read-approval-recipient-cannot-be-identified",
        ] {
            let mut replies = prelude(id);
            replies.push(ok(direct_preview("p-1", id)));
            replies.push(failed(CallOrigin::Refusal, reason));
            let fake = StagedFake::new(replies);
            let mut session = Session::new();
            submit(&fake, &mut session, "do it");
            assert_eq!(
                session.recovery_disposition(),
                Some(RecoveryDisposition::DefiniteRefusal),
                "reason {reason}"
            );
            assert_eq!(
                session.recovery_cause(),
                Some(RecoveryCause::TaskNeedsInspection),
                "reason {reason}"
            );
            assert!(!session.no_replay(), "reason {reason}");
            assert!(!session.execution_uncertain());
            assert!(!session.approval_submission_uncertain());
            assert_eq!(session.task_id(), Some(id));
            assert_eq!(session.proposal_id(), Some("p-1"));
        }

        // Post-redemption, expired, already-valid, already-consumed, and missing/decided refusals
        // at ApprovalSubmission (including non-read path inside `submit`) require reconciliation
        // without claiming execution occurred or promoting to ReadyToExecute.
        for (reason, expected_cause, expected_approval_uncertain) in [
            (
                "preview-challenge-invalid",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "read-approval-not-confirmed",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "read-authorization-unavailable",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "approval-expired",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "approval-already-valid",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "approval-already-consumed",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "approval-not-found",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "approval-proposal-mismatch",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "approval-step-mismatch",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "approval-action-mismatch",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "approval-digest-mismatch",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "step-already-completed",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "proposal-already-decided",
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                "read-authorization-expired",
                RecoveryCause::ApprovalMayBeCommitted,
                true,
            ),
        ] {
            let mut replies = prelude(id);
            replies.push(ok(direct_preview("p-1", id)));
            replies.push(failed(CallOrigin::Refusal, reason));
            let fake = StagedFake::new(replies);
            let mut session = Session::new();
            submit(&fake, &mut session, "do it");
            assert_eq!(session.phase(), Phase::Failed, "reason {reason}");
            assert_eq!(
                session.recovery_disposition(),
                Some(RecoveryDisposition::NeedsReconciliation),
                "reason {reason}"
            );
            assert_eq!(
                session.recovery_cause(),
                Some(expected_cause),
                "reason {reason}"
            );
            assert!(session.no_replay(), "reason {reason}");
            assert!(!session.execution_uncertain());
            assert_eq!(
                session.approval_submission_uncertain(),
                expected_approval_uncertain,
                "reason {reason}"
            );
            assert_eq!(session.task_id(), Some(id));
            assert_eq!(session.proposal_id(), Some("p-1"));
        }

        // Direct classifier coverage of ApprovalFailure stages and origins.
        let (disp, cause, unc, msg) = Session::classify_approval_failure(
            ApprovalStage::ApprovalSubmission,
            ApprovalFailureOrigin::Refusal,
            &ClientError::Malformed("none".to_owned()),
        );
        assert_eq!(disp, RecoveryDisposition::NeedsReconciliation);
        assert_eq!(cause, RecoveryCause::ApprovalMayBeCommitted);
        assert!(unc);
        assert!(!msg.contains("request was not sent"));
    }

    #[test]
    fn t2a1_phase_a_forbidden_refusals_do_not_claim_approval_committed_or_replay() {
        let id = "tui-0000000000000001";
        let forbidden_code = -32042;
        for reason in [
            "approval-digest-mismatch",
            "approval-proposal-mismatch",
            "approval-action-mismatch",
            "step-already-completed",
        ] {
            let mut replies = prelude(id);
            replies.push(ok(direct_preview("p-1", id)));
            replies.push(Err(CallFailure {
                origin: CallOrigin::Refusal,
                error: ClientError::Refused {
                    code: forbidden_code,
                    message: "forbidden".to_owned(),
                    reason: Some(reason.to_owned()),
                    detail: Some(format!("refused: {reason}")),
                },
            }));
            let fake = StagedFake::new(replies);
            let mut session = Session::new();
            submit(&fake, &mut session, "do it");
            assert_eq!(session.phase(), Phase::Failed, "reason {reason}");
            assert_eq!(
                session.recovery_disposition(),
                Some(RecoveryDisposition::NeedsReconciliation),
                "reason {reason}"
            );
            assert_eq!(
                session.recovery_cause(),
                Some(RecoveryCause::TaskNeedsInspection),
                "reason {reason}"
            );
            assert!(session.no_replay(), "reason {reason}");
            assert!(!session.approval_submission_uncertain(), "reason {reason}");
            assert!(!session.execution_uncertain(), "reason {reason}");

            let err_event = session.events().last().expect("refusal event recorded");
            assert_eq!(err_event.kind, EventKind::Error);
            assert_eq!(err_event.reason_code(), Some(reason));
            assert_eq!(
                err_event.recovery_cause(),
                Some(RecoveryCause::TaskNeedsInspection)
            );
            assert!(
                err_event.text.contains(reason)
                    && err_event.text.contains("requires daemon inspection"),
                "unexpected message for {reason}: {}",
                err_event.text
            );
            assert!(
                !err_event.text.contains("may have changed")
                    && !err_event.text.contains("may have been committed"),
                "false uncertainty claim in message for {reason}: {}",
                err_event.text
            );

            // No automatic approval replay, and no further consequential RPCs while latched.
            assert_eq!(
                fake.methods(),
                [
                    "task/create",
                    "task/claim",
                    "task/ai-propose",
                    "capability/preview",
                    "capability/approve",
                ],
                "unexpected RPC sequence for {reason}"
            );
            submit(&fake, &mut session, "retry");
            execute(&fake, &mut session);
            assert_eq!(
                fake.methods().len(),
                5,
                "blocked session must not replay after {reason}"
            );
        }
    }

    #[test]
    fn t2a1_declined_proposal_remains_visible_after_a_new_request() {
        let first = "tui-0000000000000001";
        let second = "tui-0000000000000002";
        let fake = Fake::new(vec![
            Ok(created(first)),
            Ok(claimed(first, 7)),
            Ok(proposal("p-read", first)),
            Ok(file_read_preview("p-read", first, false)),
            Ok(file_read_preview("p-read", first, true)),
        ]);
        let mut session = Session::new();
        submit(&fake, &mut session, "read notes");
        assert_eq!(session.phase(), Phase::AwaitingReview);
        decide(&fake, &mut session, false);
        assert_eq!(session.phase(), Phase::Done);
        assert_eq!(session.done_outcome(), Some(DoneOutcome::Declined));
        // Section 10.1: capture happens only at `submit()` replacement, not at decline time.
        assert!(session.outstanding().is_empty());

        let fake2 = Fake::new(vec![
            Ok(created(second)),
            Ok(claimed(second, 9)),
            Ok(completed_reply(None)),
        ]);
        submit(&fake2, &mut session, "a new request");
        assert_eq!(session.task_id(), Some(second), "fresh task id");
        assert_eq!(
            session.claim_generation(),
            None,
            "no old generation inherited"
        );
        assert_eq!(session.proposal_id(), None, "no old proposal inherited");
        assert_eq!(session.done_outcome(), Some(DoneOutcome::Completed));
        assert_eq!(session.outstanding().len(), 1);
        let carried = &session.outstanding()[0];
        assert_eq!(carried.kind, OutstandingKind::Declined);
        assert_eq!(carried.task_id, first);
        assert_eq!(carried.proposal_id.as_deref(), Some("p-read"));
        assert!(carried.summary.contains("declined"));
        assert!(carried.summary.contains("waiting for a decision"));
        assert!(!fake2.methods().contains(&"capability/approve".to_owned()));
        assert_eq!(
            session.phase(),
            Phase::Done,
            "the new request itself completed"
        );
    }

    #[test]
    fn t2a1_execute_failure_matrix_separates_presend_prespending_prep_and_collisions() {
        let id = "tui-0000000000000001";

        // 1. Pre-send Execute failure keeps ReadyToExecute safely retryable.
        for origin in [CallOrigin::RequestEncoding, CallOrigin::PreSendUnavailable] {
            let mut s = ready_session(id);
            let fake = StagedFake::new(vec![
                failed(origin, "offline"),
                ok(executed("p-1", id, true)),
            ]);
            execute(&fake, &mut s);
            assert_eq!(s.phase(), Phase::ReadyToExecute);
            assert!(!s.no_replay());
            assert!(!s.execution_uncertain());
            assert_eq!(s.recovery_cause(), None);
            assert!(s.events().last().unwrap().text.contains("not"));
            execute(&fake, &mut s);
            assert_eq!(s.phase(), Phase::Done);
        }

        // 2. Proven pre-spending refusals set TaskNeedsInspection without execution_uncertain.
        for reason in [
            "proposal-not-found",
            "approval-expired",
            "approval-proposal-mismatch",
            "approval-action-mismatch",
            "approval-digest-mismatch",
            "read-not-authorized",
        ] {
            let mut s = ready_session(id);
            let fake = StagedFake::new(vec![failed(CallOrigin::Refusal, reason)]);
            execute(&fake, &mut s);
            assert_eq!(s.phase(), Phase::Failed);
            assert!(s.no_replay());
            assert!(!s.execution_uncertain(), "reason {reason}");
            assert_eq!(
                s.recovery_cause(),
                Some(RecoveryCause::TaskNeedsInspection),
                "reason {reason}"
            );
        }

        // 3. Post-spending/reservation pre-dispatch failures set ExecutionPreparationNeedsRecovery.
        for reason in [
            "execution-supervisor-unavailable",
            "policy-unavailable",
            "credential-not-configured",
            "no-implementation-registered",
            "approval-already-used",
        ] {
            let mut s = ready_session(id);
            let fake = StagedFake::new(vec![failed(CallOrigin::Refusal, reason)]);
            execute(&fake, &mut s);
            assert_eq!(s.phase(), Phase::Failed);
            assert!(s.no_replay());
            assert!(!s.execution_uncertain(), "reason {reason}");
            assert_eq!(
                s.recovery_cause(),
                Some(RecoveryCause::ExecutionPreparationNeedsRecovery),
                "reason {reason}"
            );
        }

        // 4. Cross-boundary and post-dispatch reasons stay conservatively ExecutionMayHaveOccurred.
        for reason in [
            "sandbox-unavailable",
            "audit-journal-unavailable",
            "effect-already-reserved",
            "execution-already-registered",
            "effect-refuted",
            "capability-execution-failed",
            "durable-state-corrupt",
            "conflict",
            "unexpected-reason",
        ] {
            let mut s = ready_session(id);
            let fake = StagedFake::new(vec![failed(CallOrigin::Refusal, reason)]);
            execute(&fake, &mut s);
            assert_eq!(s.phase(), Phase::Failed);
            assert!(s.no_replay());
            assert!(s.execution_uncertain(), "reason {reason}");
            assert_eq!(
                s.recovery_cause(),
                Some(RecoveryCause::ExecutionMayHaveOccurred),
                "reason {reason}"
            );
        }
    }

    #[test]
    fn t2a1_decide_and_preview_local_validation_cover_all_stages() {
        let id = "tui-0000000000000001";

        // Malformed preview response must not be described as a policy restriction or unsent request.
        let mut replies = prelude(id);
        replies.push(ok(json!({
            "preview": { "proposal_id": "other-proposal" }
        })));
        let fake = StagedFake::new(replies);
        let mut s = Session::new();
        submit(&fake, &mut s, "do it");
        assert_eq!(s.phase(), Phase::Failed);
        assert_eq!(s.recovery_cause(), Some(RecoveryCause::TaskNeedsInspection));
        assert!(!s.no_replay());
        let text = &s.events().last().unwrap().text;
        assert!(text.contains("inconsistent preview"));
        assert!(!text.contains("not sent"));

        // Policy/allowed preview gate (`approval_allowed: false`) yields PreviewNeedsRecovery cleanly.
        let mut replies = prelude(id);
        replies.push(ok(file_read_preview("p-1", id, false)));
        let mut blocked_fresh = file_read_preview("p-1", id, true);
        blocked_fresh["preview"]["approval_allowed"] = json!(false);
        blocked_fresh["preview"]["blocked_reason"] = json!("window elapsed");
        replies.push(ok(blocked_fresh));
        let fake = StagedFake::new(replies);
        let mut s = Session::new();
        submit(&fake, &mut s, "read");
        assert_eq!(s.phase(), Phase::Failed);
        assert_eq!(
            s.recovery_cause(),
            Some(RecoveryCause::PreviewNeedsRecovery)
        );
        assert!(!s.no_replay());

        // `decide(true)` pre-send keeps open task without claiming execution; transport loss sets ApprovalMayBeCommitted.
        for (origin, reason, expect_block, expect_cause, expect_approval_unc) in [
            (
                CallOrigin::PreSendUnavailable,
                "offline",
                false,
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
            (
                CallOrigin::Transport,
                "lost",
                true,
                RecoveryCause::ApprovalMayBeCommitted,
                true,
            ),
            (
                CallOrigin::Refusal,
                "approval-already-valid",
                true,
                RecoveryCause::TaskNeedsInspection,
                false,
            ),
        ] {
            let mut s = Session::new();
            let mut prep = prelude(id);
            prep.push(ok(file_read_preview("p-1", id, false)));
            prep.push(ok(file_read_preview("p-1", id, true)));
            let f1 = StagedFake::new(prep);
            submit(&f1, &mut s, "read");
            assert_eq!(s.phase(), Phase::AwaitingReview);
            s.set_review_displayable(true);
            let f2 = StagedFake::new(vec![failed(origin, reason)]);
            decide(&f2, &mut s, true);
            assert_eq!(s.phase(), Phase::Failed);
            assert_eq!(s.no_replay(), expect_block, "origin {origin:?}");
            assert_eq!(s.recovery_cause(), Some(expect_cause));
            assert_eq!(s.approval_submission_uncertain(), expect_approval_unc);
            assert!(!s.execution_uncertain());
            assert_eq!(s.task_id(), Some(id));
        }
    }

    #[test]
    fn t2a1_cancellation_precedence_and_no_replay_retention() {
        let id = "tui-0000000000000001";

        // 1. Confirmed cancellation when `!no_replay` reaches Done + Cancelled.
        let mut s = ready_session(id);
        let f = StagedFake::new(vec![ok(json!({
            "task": { "id": id, "state": "cancelled" },
            "cancelled": true
        }))]);
        cancel(&f, &mut s, false);
        cancel(&f, &mut s, true);
        assert_eq!(s.phase(), Phase::Done);
        assert_eq!(s.done_outcome(), Some(DoneOutcome::Cancelled));
        assert!(!s.no_replay());
        assert!(!s.cancel_in_doubt());

        // 2. First explicit cancel works under `no_replay == true`; confirmed cancel MUST keep
        // `no_replay == true`, primary `ExecutionMayHaveOccurred` / `ApprovalMayBeCommitted`, and identities.
        for (start_cause, start_exec_unc, start_app_unc) in [
            (RecoveryCause::ExecutionMayHaveOccurred, true, false),
            (RecoveryCause::ApprovalMayBeCommitted, false, true),
            (RecoveryCause::TaskNeedsInspection, false, false),
        ] {
            let mut s = ready_session(id);
            s.execution_uncertain = start_exec_unc;
            s.approval_submission_uncertain = start_app_unc;
            s.set_recovery_with_cause(RecoveryDisposition::NeedsReconciliation, start_cause);
            s.phase = Phase::Failed;
            let f = StagedFake::new(vec![ok(json!({
                "task": { "id": id, "state": "cancelled" },
                "cancelled": true
            }))]);
            cancel(&f, &mut s, false);
            cancel(&f, &mut s, true);
            assert_eq!(f.methods(), ["task/cancel"]);
            assert!(s.no_replay(), "R11 must keep no_replay=true");
            assert_eq!(s.phase(), Phase::Failed);
            assert_eq!(s.done_outcome(), None);
            assert_eq!(s.recovery_cause(), Some(start_cause));
            assert_eq!(s.execution_uncertain(), start_exec_unc);
            assert_eq!(s.approval_submission_uncertain(), start_app_unc);
            assert!(!s.cancel_in_doubt());
        }

        // 3. Cancellation ambiguity on top of ExecutionMayHaveOccurred keeps primary cause + sets cancel_in_doubt.
        let mut s = ready_session(id);
        s.execution_uncertain = true;
        s.set_recovery_with_cause(
            RecoveryDisposition::NeedsReconciliation,
            RecoveryCause::ExecutionMayHaveOccurred,
        );
        s.phase = Phase::Failed;
        let f = StagedFake::new(vec![failed(CallOrigin::Transport, "lost")]);
        cancel(&f, &mut s, true);
        assert_eq!(
            s.recovery_cause(),
            Some(RecoveryCause::ExecutionMayHaveOccurred),
            "higher precedence preserved"
        );
        assert!(s.cancel_in_doubt());
        assert!(s.execution_uncertain());
        assert!(s.no_replay());

        // 4. Valid `cancelled: false` keeps `cancel_in_doubt == false` and retains execution_uncertain.
        let mut s = ready_session(id);
        s.execution_uncertain = true;
        s.set_recovery_with_cause(
            RecoveryDisposition::NeedsReconciliation,
            RecoveryCause::ExecutionMayHaveOccurred,
        );
        s.phase = Phase::Failed;
        let f = StagedFake::new(vec![ok(json!({
            "task": { "id": id, "state": "needs-verification" },
            "cancelled": false
        }))]);
        cancel(&f, &mut s, true);
        assert!(!s.cancel_in_doubt());
        assert!(s.execution_uncertain());
        assert!(s.no_replay());
        // Repeat cancel in-session is now rejected without sending another RPC because terminal non-cancellable state is known.
        cancel(&f, &mut s, true);
        assert_eq!(f.methods(), ["task/cancel"]);

        // 5. RequestEncoding & PreSendUnavailable keep cancel_in_doubt == false and omit empty `()`.
        for origin in [CallOrigin::RequestEncoding, CallOrigin::PreSendUnavailable] {
            let mut s = ready_session(id);
            let f = StagedFake::new(vec![failed(origin, "unused")]);
            cancel(&f, &mut s, true);
            assert!(!s.cancel_in_doubt());
            let txt = &s.events().last().unwrap().text;
            assert!(!txt.contains("()"), "must not emit empty (): {txt}");
            assert!(txt.contains("not sent"));
        }
    }

    #[test]
    fn t2a1_submit_guards_outstanding_capture_and_overflow_priority() {
        // 1. All 4 guards preserve prior session completely without capturing or clearing.
        let id = "tui-0000000000000001";
        let mut awaiting = Session::new();
        awaiting.phase = Phase::AwaitingReview;
        awaiting.task_id = Some(id.to_owned());
        submit(&StagedFake::new(vec![]), &mut awaiting, "   ");
        assert!(awaiting.outstanding().is_empty());
        assert_eq!(awaiting.task_id(), Some(id));
        submit(&StagedFake::new(vec![]), &mut awaiting, "new");
        assert!(awaiting.outstanding().is_empty());
        assert_eq!(awaiting.task_id(), Some(id));

        let mut cancelling = ready_session(id);
        cancelling.cancel_stage = CancelStage::AwaitingConfirmation;
        submit(&StagedFake::new(vec![]), &mut cancelling, "new");
        assert_eq!(cancelling.task_id(), Some(id));
        assert!(cancelling.outstanding().is_empty());

        // 2. Completed and Cancelled tasks are never carried into `outstanding`.
        let mut s = Session::new();
        let t_done = "tui-0000000000000001";
        let t_cancel = "tui-0000000000000002";
        let t_3 = "tui-0000000000000003";
        let f_done = StagedFake::new(vec![
            ok(created(t_done)),
            ok(claimed(t_done, 1)),
            ok(completed_reply(None)),
            ok(created(t_cancel)),
            ok(claimed(t_cancel, 2)),
            ok(proposal("p-c", t_cancel)),
            ok(direct_preview("p-c", t_cancel)),
            ok(approved_reply("p-c", t_cancel)),
            ok(json!({ "task": { "id": t_cancel, "state": "cancelled" }, "cancelled": true })),
            ok(created(t_3)),
            ok(claimed(t_3, 3)),
            ok(completed_reply(None)),
        ]);
        submit(&f_done, &mut s, "step one");
        submit(&f_done, &mut s, "to cancel");
        assert!(s.outstanding().is_empty(), "Completed task not carried");
        cancel(&f_done, &mut s, false);
        cancel(&f_done, &mut s, true);
        assert_eq!(s.done_outcome(), Some(DoneOutcome::Cancelled));
        submit(&f_done, &mut s, "after cancel");
        assert!(s.outstanding().is_empty(), "Cancelled task not carried");

        // 3. Overflow retains StepBoundary priority ahead of Declined/RefusedWithOpenTask and never refuses 4th StepBoundary.
        let mut s = Session::new();
        for (i, kind_decline) in [
            (1usize, false),
            (2, true),
            (3, false),
            (4, false),
            (5, false),
        ] {
            let tid = format!("tui-{i:016x}");
            let pid = format!("p-{i}");
            if kind_decline {
                let f = StagedFake::new(vec![
                    ok(created(&tid)),
                    ok(claimed(&tid, i as i64)),
                    ok(proposal(&pid, &tid)),
                    ok(file_read_preview(&pid, &tid, false)),
                    ok(file_read_preview(&pid, &tid, true)),
                ]);
                submit(&f, &mut s, "declined task");
                s.set_review_displayable(true);
                decide(&f, &mut s, false);
            } else {
                let f = StagedFake::new(vec![
                    ok(created(&tid)),
                    ok(claimed(&tid, i as i64)),
                    ok(proposal(&pid, &tid)),
                    ok(direct_preview(&pid, &tid)),
                    ok(approved_reply(&pid, &tid)),
                    ok(executed_step(&pid, &tid, 1, 2, 0)),
                ]);
                submit(&f, &mut s, "multi-step");
                execute(&f, &mut s);
            }
        }
        // Trigger capture of tui-..05 onto existing 3 retained items (which held StepBoundary ..01, Declined ..02, StepBoundary ..03;
        // ..04 evicted Declined ..02 -> remaining after ..05 capture are StepBoundary ..03, ..04, ..05, overflow = 2).
        let t_final = "tui-0000000000000006";
        let final_fake = StagedFake::new(vec![
            ok(created(t_final)),
            ok(claimed(t_final, 9)),
            ok(completed_reply(None)),
        ]);
        submit(&final_fake, &mut s, "finish");
        assert_eq!(s.phase(), Phase::Done);
        assert_eq!(s.outstanding().len(), 3);
        assert_eq!(s.outstanding_overflow(), 2);
        let retained_ids: Vec<&str> = s.outstanding().iter().map(|w| w.task_id.as_str()).collect();
        assert_eq!(
            retained_ids,
            vec![
                "tui-0000000000000003",
                "tui-0000000000000004",
                "tui-0000000000000005",
            ]
        );
        assert!(
            s.outstanding()
                .iter()
                .all(|w| w.kind == OutstandingKind::StepBoundary)
        );
    }
}
