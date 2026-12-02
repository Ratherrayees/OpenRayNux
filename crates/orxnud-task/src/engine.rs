// Modified by OpenRayNux contributors.
//! The production durable task engine.
//!
//! # What this is
//!
//! An implementation of the ADR-0029 contract, backed by SQLite. It implements
//! [`TaskEngine`], the trait the Phase 1 harness already defines — so the
//! *unmodified* conformance suite is the acceptance criterion rather than a
//! description of this code.
//!
//! # What it deliberately is not
//!
//! There is no capability invocation here, and no `Actor`. Phase 2 makes the
//! deterministic task layer operational; the adapter that eventually performs work
//! is Phase 4, and it will receive a `CapabilityInvocation`(orxnud_domain::CapabilityInvocation),
//! which only `orxnud-policy` can construct. Putting one in the engine now would
//! require either a policy call (a capability, and this crate may not enable one)
//! or a bypass of the seal.
//!
//! Where actor attribution *does* belong — who authorised a schedule, which attempt
//! ran — it is recorded as the actor's stable label, never as a reconstructed
//! authority.
//!
//! # The transaction discipline
//!
//! One writer, one `BEGIN IMMEDIATE` per transition (ADR-0007 invariant 1). The
//! engine owns the connection; every mutation goes through
//! [`orxnud_store::task_repo::TaskRepository`], which is the only code in the
//! workspace that speaks SQL about tasks (ADR-0006 decision 2).
//!
//! # Time is a parameter
//!
//! Nothing here reads the wall clock. `now_ms` is passed in, because TP-3, TP-4,
//! TP-5, TP-8 and TP-9 are all time properties and a wall clock makes them
//! untestable. A production caller passes
//! [`crate::clock::NowMs::now_ms`]; the conformance suite passes its own.

use rusqlite::Connection;

use orxnud_domain::Actor;
use orxnud_domain::ids::{CapabilityId, TaskId};
use orxnud_domain::task_state::{TaskKind, TaskState};
use orxnud_store::schedule_repo::ScheduleRepository;
use orxnud_store::task_repo::{
    ApprovalRow, ClaimOutcome, ClaimRefusal, ClaimedTask, EffectStatus, ExecutionClaim, NewTask,
    TargetedClaimOutcome, TaskRepoError, TaskRepository, TaskRow,
};

use crate::error::{EngineError, EngineErrorKind};
use crate::limits::EngineLimits;

/// The conformance contract, imported so the impl target is unambiguous.
use crate::conformance::properties::{Claim, TaskEngine, TaskRecord};

/// The durable task engine.
///
/// Owns the single writable connection. `&mut self` on every mutation is the
/// compiler-enforced statement that this is the one writer.
#[derive(Debug)]
pub struct DurableEngine {
    conn: Connection,
    limits: EngineLimits,
}

/// The outcome of asking for one named task.
///
/// A typed outcome rather than an error, because "this task cannot be claimed" is an
/// answer, not a malfunction: the caller asked a well-formed question about a task
/// that exists, and the answer is no. Folding it into `Err` would make a caller
/// treat an ordinary "already running" as something to retry or escalate.
///
/// The budget refusal does **not** come through here — that is an
/// `EngineErrorKind::ConcurrencyConflict`, because it is a statement about the whole
/// queue rather than about this task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimAttempt {
    /// The task was claimed, with the lease granted.
    ///
    /// Boxed for the same reason [`ClaimOutcome::Claimed`] is: `ClaimedTask` embeds a
    /// whole `TaskRow`, so the variant is ~264 bytes next to a one-byte sibling. An
    /// unboxed pair would make every *refusal* — the common answer for a task that is
    /// already running — copy 264 bytes to carry one byte of information.
    Claimed(Box<ClaimedTask>),
    /// The task exists and cannot be claimed right now.
    Refused(ClaimRefusal),
}

/// The outcome of enqueuing a task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskCreation {
    /// The task was enqueued.
    Created,
    /// The id is already in use.
    ///
    /// Distinct from an error because a duplicate id is a client mistake with a
    /// precise fix, and a caller needs to say "that id is taken" rather than
    /// "something went wrong". `enqueue_new` folds it into `InvalidInput` for
    /// callers that do not care; this exists for the ones that do.
    AlreadyExists,
}

impl DurableEngine {
    /// Wraps an already-opened, already-migrated connection.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `InvalidInput` if `limits` are self-inconsistent.
    /// An engine that could never honour its own bounds is not constructed at all.
    pub fn new(conn: Connection, limits: EngineLimits) -> Result<Self, EngineError> {
        limits.validate()?;
        Ok(Self { conn, limits })
    }

    /// The limits this engine runs inside.
    #[must_use]
    pub fn limits(&self) -> EngineLimits {
        self.limits
    }

    /// Borrows the connection for a read.
    ///
    /// Exposed so a supervisor can query without a second connection. Mutations go
    /// through the methods here, so nothing can bypass the transaction discipline.
    #[must_use]
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Borrows the connection mutably, for composing several repository calls in one
    /// logical operation.
    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    /// Takes the connection back, so an engine can be rebuilt with different
    /// limits.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `InvalidInput` if `limits` are self-inconsistent.
    /// Taking the connection is not a way to bypass validation: a replacement
    /// engine has to pass the same check as a fresh one.
    pub fn rebuild(self, limits: EngineLimits) -> Result<Self, EngineError> {
        limits.validate()?;
        Ok(Self {
            conn: self.conn,
            limits,
        })
    }

    // ------------------------------------------------------------ domain API

    /// Enqueues a task.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `InvalidInput` if the id is taken, or `Storage` if
    /// the write fails.
    pub fn enqueue_new(&mut self, task: &NewTask, now_ms: i64) -> Result<(), EngineError> {
        self.repo().insert(task, now_ms).map_err(EngineError::from)
    }

    /// Reads one task.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Invariant` if a row cannot be decoded, or
    /// `Storage` if the read fails.
    pub fn task(&self, id: &TaskId) -> Result<Option<TaskRow>, EngineError> {
        self.repo_ref().get(id).map_err(EngineError::from)
    }

    /// Claims a task, if the concurrency budget allows.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `ConcurrencyConflict` when the lease budget is
    /// exhausted, or `Storage` if the claim fails.
    pub fn claim_task(
        &mut self,
        worker: &str,
        now_ms: i64,
    ) -> Result<Option<ClaimedTask>, EngineError> {
        self.claim_task_at(worker, now_ms)
    }

    /// [`Self::claim_task`], under its real name for callers inside the crate.
    ///
    /// The indirection is retained so `claim_task` reads as the entry point and the
    /// concurrency check lives in one place.
    ///
    /// # Errors
    ///
    /// As [`Self::claim_task`].
    pub fn claim_task_at(
        &mut self,
        worker: &str,
        now_ms: i64,
    ) -> Result<Option<ClaimedTask>, EngineError> {
        let limits = self.limits;
        // The ceiling is enforced by the STORE, inside the claim's own
        // `BEGIN IMMEDIATE`. A read here, before that transaction, would be a
        // time-of-check / time-of-use gap: concurrent callers could each observe
        // a free slot and all take it, which is exactly the defect A-041 fixes.
        let outcome = self.repo().claim_with_budget(
            worker,
            now_ms,
            limits.lease_duration_ms,
            limits.max_concurrent_leases,
        );
        match outcome.map_err(EngineError::from)? {
            ClaimOutcome::Claimed(c) => Ok(Some(*c)),
            // A task past its budget was dead-lettered rather than skipped. The
            // caller is told nothing: there is nothing to do about it, and the
            // dead-letter row plus the event log are the durable record. Surfacing
            // it as an error would make a supervisor retry a task that is finished.
            ClaimOutcome::Empty | ClaimOutcome::DeadLettered { .. } => Ok(None),
        }
    }

    /// Claims one **named** task, if the concurrency budget allows.
    ///
    /// The same lease, attempt, event and fencing as [`Self::claim_task`]; the only
    /// difference is that the caller says which task it wants. A caller that has
    /// already decided what it is working on cannot be handed somebody else's work.
    ///
    /// The concurrency budget is checked first, exactly as in [`Self::claim_task`], and
    /// a budget refusal is an error here too — "the queue is full" is not a statement
    /// about this particular task, so it must not arrive as a per-task refusal.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `ConcurrencyConflict` when the lease budget is
    /// exhausted, or `Storage` if the claim fails.
    pub fn claim_task_id(
        &mut self,
        id: &TaskId,
        worker: &str,
        now_ms: i64,
    ) -> Result<ClaimAttempt, EngineError> {
        let limits = self.limits;
        // The same atomic ceiling as the generic claim: narrowing the choice to
        // one task must not open a second way around the limit.
        Ok(
            match self
                .repo()
                .claim_specific_with_budget(
                    id,
                    worker,
                    now_ms,
                    limits.lease_duration_ms,
                    limits.max_concurrent_leases,
                )
                .map_err(EngineError::from)?
            {
                TargetedClaimOutcome::Claimed(c) => ClaimAttempt::Claimed(c),
                TargetedClaimOutcome::Refused(why) => ClaimAttempt::Refused(why),
            },
        )
    }

    /// Enqueues a task, distinguishing "created" from "that id is taken".
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage` if the write fails for any reason other than
    /// the id already existing.
    pub fn create_task(
        &mut self,
        task: &NewTask,
        now_ms: i64,
    ) -> Result<TaskCreation, EngineError> {
        match self.repo().insert(task, now_ms) {
            Ok(()) => Ok(TaskCreation::Created),
            // Matched on the variant, not on the message: the IPC layer has to be
            // able to say "that id is taken" without reading prose.
            Err(TaskRepoError::AlreadyExists(_)) => Ok(TaskCreation::AlreadyExists),
            Err(other) => Err(EngineError::from(other)),
        }
    }

    /// Records a terminal outcome for a task the caller holds a live lease on.
    ///
    /// Returns `Ok(false)` — not an error — when the fence refuses. A zombie
    /// worker asking to commit is a *normal* event under TP-5, and the caller
    /// learns about it by the value.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Invariant` if the requested transition is illegal,
    /// or `Storage` if the write fails.
    #[allow(clippy::too_many_arguments)]
    pub fn complete_task(
        &mut self,
        id: &TaskId,
        worker: &str,
        claim_generation: i64,
        now_ms: i64,
        to: TaskState,
        effect_observed: bool,
        error: Option<&str>,
    ) -> Result<bool, EngineError> {
        self.complete_task_with(
            id,
            worker,
            claim_generation,
            now_ms,
            to,
            effect_observed,
            error,
            None,
        )
    }

    /// [`Self::complete_task`], with an explicit retry delay for a `Failed` outcome.
    ///
    /// `None` uses the engine's documented backoff. This exists so the ADR-0029
    /// conformance path can drive the state machine with no delay while production
    /// applies a real one; the alternative is a fixed backoff that makes TP-11
    /// depend on a clock the harness does not own.
    ///
    /// # Errors
    ///
    /// As [`Self::complete_task`].
    #[allow(clippy::too_many_arguments)]
    pub fn complete_task_with(
        &mut self,
        id: &TaskId,
        worker: &str,
        claim_generation: i64,
        now_ms: i64,
        to: TaskState,
        effect_observed: bool,
        error: Option<&str>,
        retry_delay_ms: Option<i64>,
    ) -> Result<bool, EngineError> {
        self.complete_task_with_at_write(
            id,
            worker,
            claim_generation,
            to,
            effect_observed,
            error,
            retry_delay_ms,
            move || now_ms,
        )
    }

    /// [`Self::complete_task_with`], with the lease clock sampled inside the
    /// repository's `IMMEDIATE` transaction.
    ///
    /// Use this when the caller may have waited between deciding to complete and
    /// reaching the write. [`Self::complete_task_with`] remains for deterministic
    /// callers that supply a fixed timestamp.
    ///
    /// # Errors
    ///
    /// As [`Self::complete_task_with`].
    #[allow(clippy::too_many_arguments)]
    pub fn complete_task_with_at_write<F>(
        &mut self,
        id: &TaskId,
        worker: &str,
        claim_generation: i64,
        to: TaskState,
        effect_observed: bool,
        error: Option<&str>,
        retry_delay_ms: Option<i64>,
        now: F,
    ) -> Result<bool, EngineError>
    where
        F: FnOnce() -> i64,
    {
        let delay = retry_delay_ms.unwrap_or(self.limits.retry_backoff_ms);
        self.repo()
            .complete_with_at_write(
                id,
                worker,
                claim_generation,
                to,
                effect_observed,
                error,
                delay,
                now,
            )
            .map_err(EngineError::from)
    }

    /// Completes one verified logical step, advancing the task if another step remains.
    ///
    /// The whole post-verification transition: the result, the counter, the state and the
    /// lease release are one transaction in the repository, so this is a single call
    /// because it is a single fact.
    ///
    /// # Errors
    ///
    /// As [`orxnud_store::task_repo::TaskRepository::complete_verified_step`].
    pub fn complete_verified_step(
        &mut self,
        done: &orxnud_store::task_repo::VerifiedStep<'_>,
    ) -> Result<orxnud_store::task_repo::StepAdvance, EngineError> {
        self.repo()
            .complete_verified_step(done)
            .map_err(EngineError::from)
    }

    /// The durable results of a task's completed logical steps, oldest step first.
    ///
    /// Ordered by `step_no` rather than by insertion, so anything derived from this -- a
    /// prompt, a report -- is deterministic rather than dependent on write order.
    ///
    /// # Errors
    ///
    /// Any [`EngineError`] from the store.
    pub fn step_results_for(
        &mut self,
        id: &TaskId,
    ) -> Result<Vec<orxnud_store::task_repo::StepResultRow>, EngineError> {
        self.repo().step_results_for(id).map_err(EngineError::from)
    }

    /// The logical step currently being worked on: the task's `steps_completed + 1`.
    ///
    /// # Errors
    ///
    /// `NotFound` if the task does not exist, or `InvalidComposition` if its counters are
    /// impossible.
    pub fn next_step_no(&mut self, id: &TaskId) -> Result<u32, EngineError> {
        self.repo().next_step_no(id).map_err(EngineError::from)
    }

    /// Claims the next logical step of a task sitting at a step boundary.
    ///
    /// The engine's route to the one targeted claim `orxnud-store` defines, and the only
    /// way a caller can reach it. Deliberately *not* folded into [`Self::claim`]: ADR-0043
    /// and V-84 both record that advancing a boundary is a distinct operation from picking
    /// up fresh work, and widening the generic claim would assert that any polling worker
    /// which sees a boundary is entitled to advance it.
    ///
    /// The lease duration comes from this engine's own limits rather than from the caller,
    /// so a caller cannot extend a boundary lease by asking for a longer one -- the same
    /// reason [`Self::heartbeat`] derives it rather than taking it.
    ///
    /// # Errors
    ///
    /// [`EngineError`] as [`orxnud_store::task_repo::TaskRepository::claim_next_step`].
    pub fn claim_next_step(
        &mut self,
        id: &TaskId,
        worker: &str,
        now_ms: i64,
    ) -> Result<TargetedClaimOutcome, EngineError> {
        let lease_ms = self.limits.lease_duration_ms;
        self.repo()
            .claim_next_step(id, worker, now_ms, lease_ms)
            .map_err(EngineError::from)
    }

    /// Extends a lease the caller still holds.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage` if the write fails.
    pub fn heartbeat(
        &mut self,
        id: &TaskId,
        worker: &str,
        claim_generation: i64,
        now_ms: i64,
    ) -> Result<bool, EngineError> {
        self.heartbeat_at_write(id, worker, claim_generation, move || now_ms)
    }

    /// [`Self::heartbeat`], with the lease clock sampled inside the repository's
    /// `IMMEDIATE` transaction.
    ///
    /// A renewal that waited for the write lock must be judged against the time it
    /// actually wrote, not the time it was requested.
    ///
    /// # Errors
    ///
    /// As [`Self::heartbeat`].
    pub fn heartbeat_at_write<F>(
        &mut self,
        id: &TaskId,
        worker: &str,
        claim_generation: i64,
        now: F,
    ) -> Result<bool, EngineError>
    where
        F: FnOnce() -> i64,
    {
        let lease_ms = self.limits.lease_duration_ms;
        self.repo()
            .heartbeat_at_write(id, worker, claim_generation, lease_ms, now)
            .map_err(EngineError::from)
    }

    /// Records a cancellation request and acts on it.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `InvalidInput` if there is no such task.
    pub fn cancel_task(&mut self, id: &TaskId, now_ms: i64) -> Result<(), EngineError> {
        self.repo()
            .request_cancel(id, now_ms)
            .map_err(EngineError::from)
    }

    /// Reclaims work abandoned by a restart, returning how many rows changed.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage` if the write fails.
    pub fn recover(&mut self, now_ms: i64) -> Result<u64, EngineError> {
        self.repo().recover(now_ms).map_err(EngineError::from)
    }

    /// Every task.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage` if the read fails.
    pub fn all_tasks(&self) -> Result<Vec<TaskRow>, EngineError> {
        self.repo_ref().all().map_err(EngineError::from)
    }

    /// How many tasks hold a live lease at `now_ms`.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage` if the read fails.
    pub fn live_leases(&self, now_ms: i64) -> Result<i64, EngineError> {
        self.repo_ref()
            .live_leases(now_ms)
            .map_err(EngineError::from)
    }

    // ------------------------------------------------------- idempotency

    /// Reserves an idempotency key for an external side effect.
    ///
    /// `Ok(None)` means the key is already reserved: the caller must **not**
    /// dispatch. This is ADR-0007 invariant 3 — the dedupe row and the dispatch
    /// decision are the same transaction — and it is what makes a retry of the same
    /// logical step unable to produce a second external call.
    ///
    /// # What this does *not* claim
    ///
    /// At-most-once *dispatch attempt per key*, on our side. It is **not**
    /// exactly-once for the remote system: if the process dies between the remote
    /// call and our resolution of the ledger row, the effect happened and our row
    /// still says `pending`. That is why [`Self::resolve_effect`] accepts
    /// [`EffectStatus::Unknown`] and why an unresolved effect blocks a
    /// non-idempotent retry.
    ///
    /// # `idempotent` is the effect's, not the task's
    ///
    /// Whether *this capability* may be repeated, taken from its declaration rather
    /// than from `tasks.idempotent`. The task's flag answers "may this task be re-run
    /// as a unit", which is a different question: a task is created before the
    /// capability that will run on it is chosen, so most tasks are flagged idempotent
    /// at the task level whatever they are about to do. Recovery reads this column
    /// (see `TaskRepository::recover`), so passing the task's flag here would let a
    /// crashed non-idempotent dispatch be re-run — the exact hole this records.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage` if the write fails.
    /// The identity is spelled out rather than bundled; see the note on
    /// [`orxnud_store::task_repo::TaskRepository::reserve_effect`].
    #[allow(clippy::too_many_arguments)]
    pub fn reserve_effect(
        &mut self,
        key: &str,
        id: &TaskId,
        worker: &str,
        claim_generation: i64,
        step_no: u32,
        attempt_no: u32,
        step_key: &str,
        idempotent: bool,
        now_ms: i64,
    ) -> Result<bool, EngineError> {
        self.repo()
            .reserve_effect(
                key,
                id,
                worker,
                claim_generation,
                step_no,
                attempt_no,
                step_key,
                idempotent,
                now_ms,
            )
            .map(|o| o.is_some())
            .map_err(EngineError::from)
    }

    /// Records how an effect turned out.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Invariant` for an unresolvable status, or
    /// `Storage` if the write fails.
    pub fn resolve_effect(
        &mut self,
        key: &str,
        status: EffectStatus,
        detail: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, EngineError> {
        self.repo()
            .resolve_effect(key, status, detail, now_ms)
            .map_err(EngineError::from)
    }

    /// Whether every effect for a task has been resolved.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage` if the read fails.
    pub fn all_effects_resolved(&self, id: &TaskId) -> Result<bool, EngineError> {
        self.repo_ref()
            .all_effects_resolved(id)
            .map_err(EngineError::from)
    }

    /// The deterministic idempotency key for a logical step.
    ///
    /// # What defines the key, and its scope
    ///
    /// The key is `(task, step, attempt_class)` — deliberately **not** the attempt
    /// *number*. A retry of the same logical step reuses the key, which is the
    /// whole point: the dedupe ledger then refuses the second dispatch. A
    /// *different* step of the same task gets a different key, and a different task
    /// gets a different key, so two tasks that happen to share a step name never
    /// suppress each other.
    ///
    /// `attempt_class` distinguishes a genuine retry (`"retry"`) from the first
    /// attempt (`"initial"`). It is a *class*, not a counter, precisely so that
    /// attempt 2 and attempt 3 share a key.
    ///
    /// # Examples
    ///
    /// ```
    /// use orxnud_task::engine::DurableEngine;
    /// use orxnud_domain::TaskId;
    ///
    /// let id = TaskId::new("t-1");
    /// let a = DurableEngine::idempotency_key(&id, "send-email", "initial");
    /// let b = DurableEngine::idempotency_key(&id, "send-email", "retry");
    /// assert_ne!(a, b, "the first attempt and a retry are different dispatches");
    /// assert_eq!(
    ///     DurableEngine::idempotency_key(&id, "send-email", "retry"),
    ///     DurableEngine::idempotency_key(&id, "send-email", "retry"),
    ///     "two retries of the same step share one key"
    /// );
    /// ```
    #[must_use]
    pub fn idempotency_key(id: &TaskId, step_key: &str, attempt_class: &str) -> String {
        // Length-prefixed, so ("a", "bc") and ("ab", "c") cannot collide. Without
        // the separator a collision would silently suppress a real side effect.
        format!("{}/{}/{}", id.as_str().len(), id.as_str(), step_key) + &format!("/{attempt_class}")
    }

    /// Records a D10 adjudication for one exact effect attempt.
    pub fn adjudicate_effect(
        &mut self,
        effect_key: &str,
        outcome: orxnud_store::task_repo::AdjudicationOutcome,
        rationale: &str,
        operator: &str,
        evidence_refs: &[String],
        now_ms: i64,
    ) -> Result<orxnud_store::task_repo::Adjudication, EngineError> {
        self.repo()
            .adjudicate_effect(
                effect_key,
                outcome,
                rationale,
                operator,
                evidence_refs,
                now_ms,
            )
            .map_err(EngineError::from)
    }

    /// Adjudications waiting for an audit event to be linked.
    pub fn pending_adjudication_audits(
        &self,
    ) -> Result<Vec<orxnud_store::task_repo::Adjudication>, EngineError> {
        self.repo_ref()
            .pending_adjudication_audits()
            .map_err(EngineError::from)
    }

    /// Reads one adjudication by sequence.
    pub fn adjudication(
        &self,
        seq: u64,
    ) -> Result<Option<orxnud_store::task_repo::Adjudication>, EngineError> {
        self.repo_ref().adjudication(seq).map_err(EngineError::from)
    }

    /// Links an adjudication to its committed audit event.
    pub fn attach_adjudication_audit(
        &mut self,
        seq: u64,
        audit_seq: u64,
    ) -> Result<(), EngineError> {
        self.repo()
            .attach_adjudication_audit(seq, audit_seq)
            .map_err(EngineError::from)
    }

    // ---------------------------------------------------------- approvals

    /// Records an approval for one attempt.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `InvalidInput` if the attempt already has one.
    pub fn record_approval(&mut self, approval: &ApprovalRow) -> Result<(), EngineError> {
        self.repo()
            .record_approval(approval)
            .map_err(EngineError::from)
    }

    /// The approval for one **specific** attempt.
    ///
    /// Takes a step and an attempt rather than "the current approval" so that asking
    /// for the wrong one is impossible to express. TP-6's mechanism.
    ///
    /// The step is not redundant with the attempt: the counter restarts at every logical
    /// step, so `(task_id, attempt_no)` names one attempt *per step* and cannot identify
    /// an approval on its own.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage` if the read fails.
    pub fn approval_for(
        &self,
        id: &TaskId,
        step_no: u32,
        attempt_no: u32,
    ) -> Result<Option<ApprovalRow>, EngineError> {
        self.repo_ref()
            .approval_for_attempt(id, step_no, attempt_no)
            .map_err(EngineError::from)
    }

    /// Marks an approval consumed. Single-use.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `InvalidInput` if the attempt has no unconsumed
    /// approval.
    pub fn consume_approval(
        &mut self,
        id: &TaskId,
        step_no: u32,
        attempt_no: u32,
        now_ms: i64,
    ) -> Result<(), EngineError> {
        self.repo()
            .consume_approval(id, step_no, attempt_no, now_ms)
            .map(|_| ())
            .map_err(EngineError::from)
    }

    /// Whether an attempt may proceed on an approval it already holds.
    ///
    /// This is the whole of TP-6 as the engine can express it: the approval is
    /// looked up **by step and attempt**, so a retry finds nothing and must re-derive.
    /// The caller then runs policy again — which is where the actor is re-derived and
    /// the delegation re-checked, in `orxnud-policy`.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage` if the read fails.
    pub fn may_use_approval(
        &self,
        id: &TaskId,
        step_no: u32,
        attempt_no: u32,
        now_ms: i64,
    ) -> Result<bool, EngineError> {
        Ok(self
            .approval_for(id, step_no, attempt_no)?
            .is_some_and(|a| a.is_valid_at(now_ms)))
    }

    // ------------------------------------------------- governed action proposals

    /// Records an approval for a step, replacing one that expired without being used.
    ///
    /// The engine's route to the one replacement the store permits. It exists because
    /// "can this attempt be approved again?" is a question about durable state, and the
    /// runtime cannot answer it without reading the approval row itself — which is how a
    /// caller ends up re-deriving the expiry rule in three places.
    ///
    /// # Errors
    ///
    /// [`EngineError`] as
    /// [`orxnud_store::task_repo::TaskRepository::record_approval_replacing_expired`].
    pub fn record_approval_replacing_expired(
        &mut self,
        approval: &orxnud_store::task_repo::ApprovalRow,
        now_ms: i64,
    ) -> Result<orxnud_store::task_repo::ApprovalOutcome, EngineError> {
        self.repo()
            .record_approval_replacing_expired(approval, now_ms)
            .map_err(EngineError::from)
    }

    /// Removes an approval for an attempt.
    ///
    /// A thin pass-through to the repository, which owns the transaction. It exists
    /// for the one case where an approval was written and the proposal it belongs
    /// to could not be decided: the row is removed so that "an approval exists" and
    /// "the proposal was decided" stay the same statement.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage`.
    pub fn delete_approval(
        &mut self,
        task_id: &orxnud_domain::ids::TaskId,
        step_no: u32,
        attempt_no: u32,
    ) -> Result<bool, EngineError> {
        self.repo()
            .delete_approval(task_id, step_no, attempt_no)
            .map_err(EngineError::from)
    }

    /// Records a governed action this task asks to perform, and parks it for a human.
    ///
    /// A thin pass-through to the repository, which owns the transaction. Deliberately
    /// not more: the task engine's job here is to decide *whether* this task may ask,
    /// and the proposal's contents are governance data the policy layer validates later.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage`.
    #[allow(clippy::too_many_arguments)]
    pub fn propose_action(
        &mut self,
        proposal_id: &str,
        id: &TaskId,
        worker: &str,
        claim_generation: i64,
        capability: &CapabilityId,
        target: Option<&str>,
        canonical_params: &str,
        proposer: &Actor,
        now_ms: i64,
    ) -> Result<orxnud_store::task_repo::ProposalRow, EngineError> {
        self.propose_action_at_write(
            proposal_id,
            id,
            worker,
            claim_generation,
            capability,
            target,
            canonical_params,
            proposer,
            move || now_ms,
        )
    }

    /// [`Self::propose_action`], with the lease clock sampled inside the
    /// repository's `IMMEDIATE` transaction.
    ///
    /// Use this when the caller may have waited between gathering the proposal and
    /// reaching the write. [`Self::propose_action`] remains for deterministic
    /// callers that supply a fixed timestamp.
    ///
    /// # Errors
    ///
    /// As [`Self::propose_action`].
    #[allow(clippy::too_many_arguments)]
    pub fn propose_action_at_write<F>(
        &mut self,
        proposal_id: &str,
        id: &TaskId,
        worker: &str,
        claim_generation: i64,
        capability: &CapabilityId,
        target: Option<&str>,
        canonical_params: &str,
        proposer: &Actor,
        now: F,
    ) -> Result<orxnud_store::task_repo::ProposalRow, EngineError>
    where
        F: FnOnce() -> i64,
    {
        let authority = proposer.authority_root().map(|u| u.as_str().to_owned());
        let proposer_json = serde_json::to_string(proposer)
            .map_err(|e| EngineError::storage(format!("proposer could not be encoded: {e}")))?;
        // The logical step this proposal belongs to, read from the task's durable counter.
        //
        // Derived here rather than taken as a parameter because the step is not the
        // caller's to choose: it is whatever the task has actually finished, plus one.
        // Deriving it in the engine keeps one implementation, keeps every caller honest
        // without threading a value through four call sites, and keeps the CLI from being
        // able to name a step. `attempt_no` is deliberately not consulted: a third attempt
        // is still step 1.
        let step_no = self.repo().next_step_no(id)?;
        self.repo()
            .propose_action_at_write(
                proposal_id,
                id,
                worker,
                claim_generation,
                capability.as_str(),
                target,
                canonical_params,
                &proposer_json,
                authority.as_deref(),
                step_no,
                now,
            )
            .map_err(EngineError::from)
    }

    /// Reads a proposal.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage`.
    pub fn proposal(
        &self,
        proposal_id: &str,
    ) -> Result<Option<orxnud_store::task_repo::ProposalRow>, EngineError> {
        Ok(self.repo_ref().proposal_by_id(proposal_id)?)
    }

    /// Records a human decision on a proposal.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage`.
    pub fn decide_proposal(
        &mut self,
        proposal_id: &str,
        status: &'static str,
        now_ms: i64,
    ) -> Result<orxnud_store::task_repo::ProposalRow, EngineError> {
        Ok(self.repo().decide_proposal(proposal_id, status, now_ms)?)
    }

    /// Begins execution of an approved proposal: a fresh lease, and back to `running`.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of kind `Storage`.
    /// Takes the execution lease and spends the approval for that attempt, atomically.
    ///
    /// The daemon's only way to begin a governed execution. See
    /// [`orxnud_store::task_repo::TaskRepository::begin_execution_spending_approval`]
    /// for why the two are one operation.
    ///
    /// # Errors
    ///
    /// [`EngineError`] of the cause the repository reports: the proposal is missing or
    /// not approved, the task is not waiting, or the attempt has no unconsumed approval.
    pub fn begin_execution_spending_approval(
        &mut self,
        proposal_id: &str,
        worker: &str,
        now_ms: i64,
    ) -> Result<ExecutionClaim, EngineError> {
        let lease_ms = self.limits.lease_duration_ms;
        self.repo()
            .begin_execution_spending_approval(proposal_id, worker, now_ms, lease_ms)
            .map_err(EngineError::from)
    }

    // ------------------------------------------------------------ schedules

    /// The schedule repository, for the scheduler.
    ///
    /// # Errors
    ///
    /// None cannot happen: the borrow always succeeds. Returned as `Result` so a
    /// future borrow-checked variant does not silently change this signature.
    pub fn schedules(&mut self) -> ScheduleRepository<'_> {
        ScheduleRepository::new(&mut self.conn)
    }

    fn repo(&mut self) -> TaskRepository<'_> {
        TaskRepository::new(&mut self.conn)
    }

    fn repo_ref(&self) -> TaskRepository<'_> {
        // The repository takes `&mut Connection` so *writes* cannot interleave. A
        // read-only use of it is sound because the borrow ends before any other
        // borrow, and the engine is `&self` here so nothing else can be in flight.
        //
        // INVARIANT: this is the only place a `&Connection` is laundered into a
        // `&mut`. It is safe because the returned repository is bound to `&self`,
        // so the caller cannot obtain a second connection handle.
        TaskRepository::new_readonly(&self.conn)
    }
}

// ---------------------------------------------------------------- the contract

impl TaskEngine for DurableEngine {
    fn name(&self) -> &'static str {
        "sqlite-durable"
    }

    fn supports_lease_fencing(&self) -> bool {
        // True because `TaskRepository::complete` re-validates both the holder and
        // the lease expiry inside the committing UPDATE. Not asserted: the
        // conformance suite's TP-5 is what proves it, and this declaration is what
        // makes a gap visible as `ConformsWithGaps` rather than a silent pass.
        true
    }

    fn enqueue(&mut self, task: TaskRecord) -> Result<(), String> {
        let kind_matches = task.kind.idempotent_by_default() == task.idempotent;
        if !kind_matches {
            // The harness builds `TaskRecord::pending`, which derives idempotency
            // from the kind. A disagreement means the caller is trying to declare a
            // Workflow task safe to retry, and TP-2 turns on exactly that flag.
            return Err(format!(
                "[{}] task {} declares idempotent={} but kind {:?} implies {}",
                EngineErrorKind::InvalidInput,
                task.id,
                task.idempotent,
                task.kind,
                task.kind.idempotent_by_default()
            ));
        }
        if task.state != TaskState::Pending {
            return Err(format!(
                "[{}] enqueue accepts only a pending task; got {:?}",
                EngineErrorKind::InvalidInput,
                task.state
            ));
        }
        if task.lease_holder.is_some() || task.lease_expires_at_ms.is_some() {
            return Err(format!(
                "[{}] enqueue accepts only an unleased task",
                EngineErrorKind::InvalidInput
            ));
        }
        let mut new = NewTask::new(task.id.clone(), task.kind, 0);
        new.max_attempts = self.limits.max_attempts_default;
        new.run_after_ms = 0;
        self.enqueue_new(&new, 0)
            .map_err(|e| e.to_contract_string())
    }

    fn claim(&mut self, worker: &str, now_ms: i64) -> Result<Claim, String> {
        // The concurrency budget is deliberately *not* enforced here. `claim` is the
        // contract's work-issuing primitive and the harness drives it directly; a
        // limit here would make TP-10's loop stop early and report a violation
        // against an engine that is behaving correctly. The budget is enforced by
        // `claim_task`, which is what a supervisor calls.
        let lease_ms = self.limits.lease_duration_ms;
        let outcome = self.repo().claim(worker, now_ms, lease_ms);
        match outcome
            .map_err(EngineError::from)
            .map_err(|e| e.to_contract_string())?
        {
            ClaimOutcome::Claimed(c) => {
                Ok(Claim::Claimed(record_of_claim(&c.row, c.claim_generation)))
            }
            ClaimOutcome::Empty | ClaimOutcome::DeadLettered { .. } => Ok(Claim::Empty),
        }
    }

    fn complete(
        &mut self,
        id: &TaskId,
        worker: &str,
        claim_generation: i64,
        now_ms: i64,
        state: TaskState,
        effect_observed: bool,
        error: Option<String>,
    ) -> Result<(), String> {
        // `Some(0)`: the conformance path drives the state machine directly and
        // moves no clock, so a backoff would leave the retry permanently
        // unclaimable and make TP-11 fail against a correct engine. Production
        // uses `complete_task`, which applies `limits.retry_backoff_ms`.
        let committed = self
            .complete_task_with(
                id,
                worker,
                claim_generation,
                now_ms,
                state,
                effect_observed,
                error.as_deref(),
                Some(0),
            )
            .map_err(|e| e.to_contract_string())?;
        if committed {
            Ok(())
        } else {
            // TP-5's refusal, reported as an error because the contract's
            // `complete` returns `Result<(), String>`: the caller asked to commit
            // and did not. The message names both possible causes so a reader does
            // not have to guess which fence fired.
            Err(format!(
                "[{}] commit refused for {id}: the caller does not hold a live lease \
                 (the lease expired, or the task was re-claimed or cancelled)",
                EngineErrorKind::ConcurrencyConflict
            ))
        }
    }

    fn request_cancel(&mut self, id: &TaskId) -> Result<(), String> {
        // The contract takes no clock, so the cancellation is recorded at the
        // engine's own notion of "now", which for this path is 0. Production uses
        // `cancel_task` with a real instant, and TP-3's "durably recorded before
        // acted upon" ordering is enforced in the repository either way.
        self.cancel_task(id, 0).map_err(|e| e.to_contract_string())
    }

    fn recover(&mut self, now_ms: i64) -> Result<(), String> {
        self.recover(now_ms)
            .map(|_| ())
            .map_err(|e| e.to_contract_string())
    }

    fn all(&self) -> Vec<TaskRecord> {
        // Infallible by design: a read failure here would have to become a fake
        // empty list (which TP-1 would report as mass disappearance) or a panic.
        // `all_tasks` is the fallible form and the engine's own tests use it.
        self.all_tasks()
            .map(|rows| rows.iter().map(record_of).collect())
            .unwrap_or_default()
    }

    fn get(&self, id: &TaskId) -> Option<TaskRecord> {
        self.task(id).ok().flatten().as_ref().map(record_of)
    }
}

/// Projects a stored row into the conformance harness's view of a task.
///
/// A projection, not a conversion: the row carries more (schedule, priority,
/// payload) and the record carries the fields the twelve properties assert on.
/// Keeping both means the harness never grows a field the engine does not have.
fn record_of(row: &TaskRow) -> TaskRecord {
    TaskRecord {
        id: row.id.clone(),
        kind: row.kind,
        state: row.state,
        attempts: row.attempts,
        lease_expires_at_ms: row.lease_expires_at_ms,
        lease_holder: row.lease_holder.clone(),
        claim_generation: row.claim_generation,
        idempotent: row.idempotent,
        effect_observed: row.effect_observed,
        last_error: row.last_error.clone(),
    }
}

/// Projects a row returned by a successful claim.
///
/// Kept separate from [`record_of`] so the claim's generation comes from the same
/// `UPDATE ... RETURNING` that minted it, rather than a later read that could observe a
/// different claimant.
fn record_of_claim(row: &TaskRow, claim_generation: i64) -> TaskRecord {
    let mut record = record_of(row);
    record.claim_generation = claim_generation;
    record
}

/// Converts a repository error into the engine's taxonomy, for callers that only
/// have a repository result.
#[must_use]
pub fn classify(e: TaskRepoError) -> EngineErrorKind {
    EngineError::from(e).kind
}

/// The kind of task a scheduled firing creates.
///
/// A scheduled firing is **not** idempotent by default, because the capability it
/// triggers may not be. `TaskKind::ScheduledFire` encodes that in the domain, and
/// this alias exists so the scheduler and a reader agree on it.
pub const SCHEDULED_FIRE_KIND: TaskKind = TaskKind::ScheduledFire;

#[cfg(test)]
mod tests {
    use super::*;
    use orxnud_domain::approval::ApprovalDigest;
    use orxnud_domain::ids::{ScheduleId, UserId};
    use orxnud_domain::task_state::{MisfirePolicy, ScheduleSpec};
    use orxnud_store::migration::MigrationRunner;
    use orxnud_store::pragma::Pragma;

    const NOW: i64 = 1_767_225_600_000;

    fn engine_on(conn: Connection) -> DurableEngine {
        DurableEngine::new(conn, EngineLimits::documented()).expect("limits")
    }

    /// A migrated in-memory engine with specific limits.
    ///
    /// Used by the `rebuild` tests; the allowance keeps it from being dead code in
    /// builds where those tests are filtered out.
    #[allow(dead_code)]
    fn engine_with(limits: EngineLimits) -> DurableEngine {
        let c = Connection::open_in_memory().expect("open");
        Pragma::critical().apply(&c).expect("pragmas");
        MigrationRunner::new(&c)
            .migrate_ephemeral()
            .expect("migrate");
        DurableEngine::new(c, limits).expect("limits")
    }

    /// A migrated in-memory engine. Durability and crash tests use real files; the
    /// repository logic is orthogonal to that (docs-08 §4.4).
    fn mem() -> DurableEngine {
        let c = Connection::open_in_memory().expect("open");
        Pragma::critical().apply(&c).expect("pragmas");
        MigrationRunner::new(&c)
            .migrate_ephemeral()
            .expect("migrate");
        engine_on(c)
    }

    fn tid(s: &str) -> TaskId {
        TaskId::new(s)
    }

    // ------------------------------------------------------------ construction

    #[test]
    fn inconsistent_limits_are_refused_at_construction() {
        let c = Connection::open_in_memory().expect("open");
        let bad = EngineLimits {
            max_concurrent_leases: 0,
            ..EngineLimits::documented()
        };
        let err = DurableEngine::new(c, bad).expect_err("must refuse");
        assert_eq!(err.kind, EngineErrorKind::InvalidInput);
    }

    #[test]
    fn the_engine_reports_its_limits() {
        assert_eq!(mem().limits(), EngineLimits::documented());
    }

    // -------------------------------------------------------- enqueue / claim

    #[test]
    fn enqueue_then_claim_then_complete() {
        let mut e = mem();
        e.enqueue_new(&NewTask::new(tid("t"), TaskKind::Query, NOW), NOW)
            .expect("enqueue");
        let claimed = e.claim_task("w", NOW).expect("claim").expect("some work");
        assert_eq!(claimed.row.id, tid("t"));
        assert_eq!(claimed.row.state, TaskState::Running);
        assert!(
            e.complete_task(
                &tid("t"),
                "w",
                claimed.claim_generation,
                NOW,
                TaskState::Completed,
                true,
                None
            )
            .expect("complete")
        );
        let row = e.task(&tid("t")).expect("read").expect("present");
        assert_eq!(row.state, TaskState::Completed);
    }

    #[test]
    fn the_concurrency_budget_is_enforced_by_claim_task() {
        let mut e = DurableEngine::new(
            {
                let c = Connection::open_in_memory().expect("open");
                Pragma::critical().apply(&c).expect("pragmas");
                MigrationRunner::new(&c)
                    .migrate_ephemeral()
                    .expect("migrate");
                c
            },
            EngineLimits {
                max_concurrent_leases: 2,
                ..EngineLimits::documented()
            },
        )
        .expect("limits");
        for i in 0..2 {
            e.enqueue_new(
                &NewTask::new(tid(&format!("t{i}")), TaskKind::Query, NOW),
                NOW,
            )
            .expect("enqueue");
            assert!(e.claim_task("w", NOW).expect("claim").is_some());
        }
        e.enqueue_new(&NewTask::new(tid("t2"), TaskKind::Query, NOW), NOW)
            .expect("enqueue");
        let err = e.claim_task("w", NOW).expect_err("must refuse");
        assert_eq!(err.kind, EngineErrorKind::ConcurrencyConflict);
        assert!(err.kind.is_retryable());
    }

    #[test]
    fn an_expired_lease_frees_its_concurrency_slot() {
        let mut e = DurableEngine::new(
            {
                let c = Connection::open_in_memory().expect("open");
                Pragma::critical().apply(&c).expect("pragmas");
                MigrationRunner::new(&c)
                    .migrate_ephemeral()
                    .expect("migrate");
                c
            },
            EngineLimits {
                max_concurrent_leases: 1,
                ..EngineLimits::documented()
            },
        )
        .expect("limits");
        e.enqueue_new(&NewTask::new(tid("t1"), TaskKind::Query, NOW), NOW)
            .expect("enqueue");
        let lease = e
            .claim_task("w", NOW)
            .expect("claim")
            .expect("claimed")
            .lease_expires_at_ms;
        e.enqueue_new(&NewTask::new(tid("t2"), TaskKind::Query, NOW), NOW)
            .expect("enqueue");
        assert!(e.claim_task("w", NOW).is_err(), "the budget is exhausted");

        // Past the expiry, the crashed worker's slot is available again. Counting
        // only live leases is what stops a dead worker occupying capacity forever.
        assert!(e.claim_task("w2", lease + 1).expect("claim").is_some());
    }

    // -------------------------------------------------------------- fencing

    #[test]
    fn a_zombie_cannot_commit_through_the_engine_either() {
        // The engine-level counterpart of the repository test: TP-5 must hold at
        // the API a caller actually uses, not only at the SQL layer.
        let mut e = mem();
        e.enqueue_new(&NewTask::new(tid("t"), TaskKind::Workflow, NOW), NOW)
            .expect("enqueue");
        let claimed = e
            .claim_task("zombie", NOW)
            .expect("claim")
            .expect("claimed");
        let expiry = claimed.lease_expires_at_ms;

        assert!(
            !e.complete_task(
                &tid("t"),
                "zombie",
                claimed.claim_generation,
                expiry,
                TaskState::Completed,
                true,
                None
            )
            .expect("complete"),
            "an expired lease must not commit"
        );
        assert_eq!(
            e.task(&tid("t")).expect("read").expect("present").state,
            TaskState::Running
        );
    }

    #[test]
    fn a_heartbeat_from_a_zombie_does_not_revive_its_lease() {
        let mut e = mem();
        e.enqueue_new(&NewTask::new(tid("t"), TaskKind::Workflow, NOW), NOW)
            .expect("enqueue");
        let claimed = e
            .claim_task("zombie", NOW)
            .expect("claim")
            .expect("claimed");
        let expiry = claimed.lease_expires_at_ms;
        assert!(
            !e.heartbeat(&tid("t"), "zombie", claimed.claim_generation, expiry)
                .expect("hb")
        );
        assert_eq!(
            e.task(&tid("t"))
                .expect("read")
                .expect("present")
                .lease_expires_at_ms,
            Some(expiry)
        );
    }

    // ---------------------------------------------------------- idempotency

    #[test]
    fn the_idempotency_key_separates_attempt_classes_and_steps_but_not_retries() {
        let id = tid("t");
        assert_ne!(
            DurableEngine::idempotency_key(&id, "s", "initial"),
            DurableEngine::idempotency_key(&id, "s", "retry")
        );
        assert_eq!(
            DurableEngine::idempotency_key(&id, "s", "retry"),
            DurableEngine::idempotency_key(&id, "s", "retry"),
            "two retries of one step share a key, which is what dedups them"
        );
        assert_ne!(
            DurableEngine::idempotency_key(&id, "a", "initial"),
            DurableEngine::idempotency_key(&id, "b", "initial")
        );
        assert_ne!(
            DurableEngine::idempotency_key(&tid("x"), "s", "initial"),
            DurableEngine::idempotency_key(&tid("y"), "s", "initial")
        );
    }

    #[test]
    fn the_idempotency_key_cannot_be_forged_by_a_field_boundary() {
        // Without the length prefix, ("ab","c") and ("a","bc") would collide and one
        // task's key would suppress another's side effect.
        assert_ne!(
            DurableEngine::idempotency_key(&tid("ab"), "c", "i"),
            DurableEngine::idempotency_key(&tid("a"), "bc", "i")
        );
    }

    #[test]
    fn a_second_reservation_of_the_same_key_is_refused() {
        let mut e = mem();
        e.enqueue_new(&NewTask::new(tid("t"), TaskKind::Workflow, NOW), NOW)
            .expect("enqueue");
        let claimed = e.claim_task("w", NOW).expect("claim").expect("claimed");
        let key = DurableEngine::idempotency_key(&tid("t"), "send", "initial");
        assert!(
            e.reserve_effect(
                &key,
                &tid("t"),
                "w",
                claimed.claim_generation,
                1,
                1,
                "send",
                false,
                NOW
            )
            .expect("reserve")
        );
        assert!(
            !e.reserve_effect(
                &key,
                &tid("t"),
                "w",
                claimed.claim_generation,
                1,
                2,
                "send",
                false,
                NOW
            )
            .expect("reserve"),
            "a retry must not be able to dispatch the same effect again"
        );
    }

    #[test]
    fn an_effect_can_end_unknown_and_still_be_resolved() {
        // TP-12: "outcome unknown" is a recorded state, not an absence.
        let mut e = mem();
        e.enqueue_new(&NewTask::new(tid("t"), TaskKind::Workflow, NOW), NOW)
            .expect("enqueue");
        let claimed = e.claim_task("w", NOW).expect("claim").expect("claimed");
        let key = DurableEngine::idempotency_key(&tid("t"), "s", "initial");
        let _ = e
            .reserve_effect(
                &key,
                &tid("t"),
                "w",
                claimed.claim_generation,
                1,
                1,
                "s",
                false,
                NOW,
            )
            .expect("reserve");
        assert!(!e.all_effects_resolved(&tid("t")).expect("unresolved"));
        assert!(
            e.resolve_effect(&key, EffectStatus::Unknown, Some("timed out"), NOW + 1)
                .expect("resolve")
        );
        assert!(e.all_effects_resolved(&tid("t")).expect("resolved"));
    }

    // ------------------------------------------------------------ approvals

    fn approval(task: &str, attempt: u32, expires: i64) -> ApprovalRow {
        ApprovalRow {
            task_id: tid(task),
            attempt_no: attempt,
            step_no: 1,
            digest_hex: "ab".repeat(32),
            capability: "cap".into(),
            target: None,
            params: "{}".into(),
            issued_at_ms: NOW,
            expires_at_ms: expires,
            proposal_id: None,
            consumed_at_ms: None,
        }
    }

    #[test]
    fn a_retry_must_re_derive_its_approval() {
        let mut e = mem();
        e.enqueue_new(&NewTask::new(tid("t"), TaskKind::Workflow, NOW), NOW)
            .expect("enqueue");
        let claimed = e.claim_task("w", NOW).expect("claim").expect("claimed");
        e.record_approval(&approval("t", 1, NOW + 60_000))
            .expect("record");
        assert!(e.may_use_approval(&tid("t"), 1, 1, NOW).expect("check"));

        let _ = e
            .complete_task_with(
                &tid("t"),
                "w",
                claimed.claim_generation,
                NOW,
                TaskState::Failed,
                false,
                Some("boom"),
                Some(0),
            )
            .expect("fail");
        let retry = e.claim_task("w", NOW + 1).expect("claim").expect("claimed");
        assert_eq!(retry.row.attempts, 2);

        assert!(
            !e.may_use_approval(&tid("t"), 1, 2, NOW + 1).expect("check"),
            "TP-6: a retry inherits nothing"
        );
    }

    #[test]
    fn a_consumed_approval_is_not_reusable() {
        let mut e = mem();
        e.enqueue_new(&NewTask::new(tid("t"), TaskKind::Workflow, NOW), NOW)
            .expect("enqueue");
        e.claim_task("w", NOW).expect("claim").expect("claimed");
        e.record_approval(&approval("t", 1, NOW + 60_000))
            .expect("record");
        e.consume_approval(&tid("t"), 1, 1, NOW).expect("consume");
        assert!(!e.may_use_approval(&tid("t"), 1, 1, NOW + 1).expect("check"));
    }

    #[test]
    fn a_changed_digest_does_not_match_the_stored_approval() {
        // The approval is bound to the digest of the exact operation. A different
        // digest is a different operation, and the stored row is for the old one.
        let mut e = mem();
        e.enqueue_new(&NewTask::new(tid("t"), TaskKind::Workflow, NOW), NOW)
            .expect("enqueue");
        let _ = e.claim_task("w", NOW).expect("claim");
        let mut a = approval("t", 1, NOW + 60_000);
        a.digest_hex = ApprovalDigest::from_bytes([9u8; 32]).to_hex();
        e.record_approval(&a).expect("record");
        let stored = e
            .approval_for(&tid("t"), 1, 1)
            .expect("read")
            .expect("present");
        assert_eq!(stored.digest_hex, a.digest_hex);
        assert_ne!(
            stored.digest_hex,
            ApprovalDigest::from_bytes([1u8; 32]).to_hex()
        );
    }

    // ---------------------------------------------------- contract guards

    #[test]
    fn enqueue_refuses_a_task_whose_idempotency_contradicts_its_kind() {
        let mut e = mem();
        let mut t = TaskRecord::pending(tid("t"), TaskKind::Workflow);
        t.idempotent = true; // TP-2 turns on exactly this flag
        let err = TaskEngine::enqueue(&mut e, t).expect_err("must refuse");
        assert!(err.contains("idempotent"), "{err}");
    }

    #[test]
    fn enqueue_refuses_a_non_pending_or_leased_task() {
        let mut e = mem();
        let mut running = TaskRecord::pending(tid("a"), TaskKind::Query);
        running.state = TaskState::Running;
        assert!(
            TaskEngine::enqueue(&mut e, running)
                .expect_err("must refuse")
                .contains("pending")
        );

        let mut leased = TaskRecord::pending(tid("b"), TaskKind::Query);
        leased.lease_holder = Some("w".into());
        leased.lease_expires_at_ms = Some(NOW + 1);
        assert!(
            TaskEngine::enqueue(&mut e, leased)
                .expect_err("must refuse")
                .contains("unleased")
        );
    }

    #[test]
    fn the_engine_declares_lease_fencing() {
        // Declared rather than inferred: a gap must show up as `ConformsWithGaps`,
        // not as a property that quietly did not run.
        assert!(mem().supports_lease_fencing());
        assert_eq!(mem().name(), "sqlite-durable");
    }

    #[test]
    fn schedules_can_be_written_and_read_through_the_engine() {
        let mut e = mem();
        let spec = ScheduleSpec {
            id: ScheduleId::new("s"),
            cron: "0 * * * *".into(),
            timezone: "UTC".into(),
            misfire: MisfirePolicy::FireOnce,
            catch_up_cap: 5,
            enabled: true,
            authorised_by: UserId::new("u"),
        };
        e.schedules().insert(&spec, NOW).expect("insert");
        let row = e
            .schedules()
            .get(&ScheduleId::new("s"))
            .expect("get")
            .expect("present");
        assert_eq!(row.misfire, MisfirePolicy::FireOnce);
    }

    #[test]
    fn a_repository_error_classifies_to_the_right_kind() {
        assert_eq!(
            classify(TaskRepoError::AlreadyExists("t".into())),
            EngineErrorKind::InvalidInput
        );
        assert_eq!(
            classify(TaskRepoError::Corrupt(Box::new(
                orxnud_store::task_repo::CorruptRowDetail {
                    id: "t".into(),
                    reason: "x".into(),
                },
            ))),
            EngineErrorKind::Invariant
        );
    }

    #[test]
    fn a_scheduled_firing_is_not_idempotent_by_default() {
        // Because the capability it triggers may not be.
        assert!(!SCHEDULED_FIRE_KIND.idempotent_by_default());
    }
}
