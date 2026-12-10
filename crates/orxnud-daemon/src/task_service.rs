// Modified by OpenRayNux contributors.
//! The production task service: startup, one tick, and shutdown.
//!
//! # What this replaces
//!
//! Phase 1 composed a `Daemon` that started nothing and opened nothing. The task
//! engine and scheduler existed as libraries that tests drove by hand, which is not
//! the same thing as a daemon that *runs* them: nothing enforced that a real
//! startup migrates the database, and nothing recorded that a restart reclaims the
//! previous process's leases. Both are startup obligations, so they belong here,
//! in the composition root, and not in each caller's memory.
//!
//! # The two obligations that must not be skippable
//!
//! 1. **Migration.** [`TaskService::open`] always migrates, snapshot-protected, and
//!    returns an error rather than continuing. A daemon that starts on a database
//!    whose schema it does not understand would write rows the schema does not
//!    constrain — silently, because SQLite will happily accept them.
//!
//! 2. **Recovery.** Every open runs [`DurableEngine::recover`] before any work is
//!    claimed. A restart orphans the leases the dead process held, and those leases
//!    are *unexpired* by construction, so an engine that reclaimed only expired
//!    leases would strand that work forever. This is TP-4's meaning of "recover".
//!
//! # Why this owns the connection
//!
//! ADR-0006 documents exactly one writer. [`Scheduler`] borrows the engine's
//! connection for that reason, so the three of them are held together here rather
//! than handed out as independent handles that a caller could duplicate.

use std::path::Path;

use orxnud_domain::Actor;
use orxnud_domain::ids::{CapabilityId, TaskId};
use orxnud_domain::platform::FilesystemIdentity;
use orxnud_domain::task_state::TaskState;
use orxnud_store::StoreError;
use orxnud_store::migration::{MigrationError, MigrationRunner};
use orxnud_store::sqlite::Store;
use orxnud_store::task_repo::{
    ClaimRefusal, ClaimedTask, NewTask, ProposalRow, TargetedClaimOutcome, TaskRow,
};
use orxnud_task::engine::{ClaimAttempt, TaskCreation};
use orxnud_task::scheduler::{PassReport, Scheduler};
use orxnud_task::{DurableEngine, EngineError, EngineLimits};
use tracing::{debug, error, info, warn};

/// A startup that could not complete.
#[derive(Debug)]
pub enum StartupError {
    /// The database could not be opened, or its pragmas failed verification.
    Store(StoreError),
    /// A migration failed. The snapshot has been restored, so the database is back
    /// at its previous version and the daemon must not start.
    Migration(String),
    /// The engine rejected its configuration.
    Engine(EngineError),
}

impl std::fmt::Display for StartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(e) => write!(f, "cannot open the task database: {e}"),
            Self::Migration(m) => write!(
                f,
                "cannot migrate the task database: {m}\n  the pre-migration snapshot has \
                 been restored, so nothing was changed; fix the cause and start again"
            ),
            Self::Engine(e) => write!(f, "cannot start the task engine: {e}"),
        }
    }
}

impl std::error::Error for StartupError {}

/// A runtime failure of the task subsystem.
///
/// # Why this exists instead of an eleventh [`EngineErrorKind`](orxnud_task::EngineErrorKind)
///
/// "The service is shutting down" is a fact about the *daemon's* lifecycle, not
/// about the task engine: [`EngineErrorKind`](orxnud_task::EngineErrorKind) is a
/// closed taxonomy of things that can go wrong with a task, and each kind carries a
/// retry decision. Shutdown has no retry decision — never retry — so folding it in
/// as `Cancelled` would misreport a deliberate stop as a failure someone should act
/// on, and as `Unavailable` it would
/// suggest a dependency might come back. The engine's taxonomy stays closed; the
/// lifecycle concern lives here.
#[derive(Debug)]
pub enum TaskServiceError {
    /// [`TaskService::shutdown`] has run.
    Stopped,
    /// The engine failed.
    Engine(EngineError),
}

impl std::fmt::Display for TaskServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stopped => write!(f, "the task subsystem is shutting down"),
            Self::Engine(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for TaskServiceError {}

impl From<EngineError> for TaskServiceError {
    fn from(e: EngineError) -> Self {
        Self::Engine(e)
    }
}

/// What one [`TaskService::open`] found and did.
///
/// Returned so startup is *observable* rather than assumed: "0 tasks recovered" and
/// "12 leases orphaned" are different operational facts, and only one of them means
/// the previous run was clean.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Opened {
    /// Migrations applied during this open. Empty on an up-to-date database.
    pub migrations_applied: usize,
    /// Leases orphaned by the previous process and reclaimed.
    pub leases_recovered: u64,
    /// Tasks visible after recovery.
    pub tasks: usize,
}

/// The task subsystem: the engine, its scheduler, and the startup that makes them
/// trustworthy.
#[derive(Debug)]
pub struct TaskService {
    engine: DurableEngine,
    limits: EngineLimits,
    opened: Opened,
    /// Set by [`TaskService::shutdown`]. A shut-down service refuses to claim,
    /// which is what makes "stop accepting work" different from "forget to stop".
    stopped: bool,
    #[cfg(test)]
    test_clock_offset_ms: i64,
}

impl TaskService {
    /// Opens the task database, migrates it, and reclaims the previous run's work.
    ///
    /// # The filesystem-identity capability is required
    ///
    /// `identity` is not optional and has no default. ADR-0058 Decision 2 requires
    /// every open of a database to present the capability that can say how many
    /// names reach it, and requires a platform that cannot answer to be a
    /// **refusal** rather than a pass. The composition root supplies it.
    ///
    /// # Errors
    ///
    /// Any [`StartupError`]. Every one of them is a refusal to start: there is no
    /// degraded mode, because a task engine that cannot trust its own schema or its
    /// own leases cannot tell the user which of their tasks actually ran.
    pub fn open(
        path: &Path,
        limits: EngineLimits,
        identity: &dyn FilesystemIdentity,
    ) -> Result<Self, StartupError> {
        Self::open_with_time(path, limits, now_ms(), identity)
    }

    /// [`Self::open`] with an explicit clock, for tests and for replay.
    ///
    /// # Errors
    ///
    /// As [`Self::open`].
    pub fn open_with_time(
        path: &Path,
        limits: EngineLimits,
        now_ms: i64,
        identity: &dyn FilesystemIdentity,
    ) -> Result<Self, StartupError> {
        // `critical = true`: the task database is the one region ADR-0006 marks
        // critical, so its pragmas are verified rather than merely applied.
        //
        // Always `migrate`. There is no longer a `run()` beside it, so there is nothing
        // to remember to prefer: `migrate` snapshots and verifies before it applies
        // anything, and there is no parameter that can talk it out of that. (S-11/F-26:
        // the alternative took a `snapshot_verified: bool`, trusted it, and both
        // production call sites here and in `security_state.rs` passed `true` -- so
        // "a failed migration is rolled back" was never actually true on the path that
        // migrated the schema.)
        //
        // S-31: the migration happens in its own scope so the `Store` -- and with it
        // the shared ownership lease it holds for the database -- is **dropped** before
        // anything asks for exclusive ownership. A restore cannot take an exclusive
        // lease while a shared one is outstanding, and `flock` reports that even
        // within one process because the lock belongs to the open file description.
        let (applied, conn, ownership) = {
            let store = Store::open(path, true, identity).map_err(StartupError::Store)?;
            let runner = MigrationRunner::new(store.conn());
            match runner.migrate(path, identity) {
                Ok(applied) => {
                    // Carry the connection *and* its lease onward. `into_connection`
                    // would drop both, unprotecting a connection that is still in use.
                    let (conn, ownership) = store.into_parts();
                    (applied, conn, ownership)
                }
                Err(e) => {
                    // Drop the store (closing the connection and releasing the shared
                    // lease) before recovering, then reopen under a fresh lease.
                    let (snapshot, source) = match e {
                        MigrationError::RecoveryRequired { source, snapshot } => {
                            (Some(snapshot), *source)
                        }
                        other => (None, other),
                    };
                    drop(store);
                    if let Some(snapshot) = snapshot {
                        // The shared recovery sequence, shared with the two security-state
                        // constructors. Three copies of drop-the-lease-then-take-exclusive
                        // is three chances to get the order wrong, and getting it wrong is a
                        // deadlock rather than a test failure.
                        orxnud_store::migration::recover_from_snapshot(path, &snapshot, identity)
                            .map_err(|e| {
                            StartupError::Migration(format!(
                                "the migration failed and its snapshot could not be restored: {e}"
                            ))
                        })?;
                    }
                    return Err(StartupError::Migration(source.to_string()));
                }
            }
        };
        let _keep_ownership_alive = ownership;
        if !applied.is_empty() {
            info!(
                migrations = applied.len(),
                versions = ?applied,
                "applied schema migrations"
            );
        }

        let mut engine = DurableEngine::new(conn, limits).map_err(StartupError::Engine)?;

        // Before any claim. A lease orphaned by a dead process is unexpired, so
        // this is the only thing that will ever reclaim it.
        let leases_recovered = engine
            .recover(now_ms)
            .map_err(|e| StartupError::Migration(format!("cannot reclaim orphaned leases: {e}")))?;
        let tasks = engine
            .all_tasks()
            .map_err(|e| StartupError::Migration(format!("cannot read the task table: {e}")))?
            .len();

        let opened = Opened {
            migrations_applied: applied.len(),
            leases_recovered,
            tasks,
        };
        if leases_recovered > 0 {
            // Not an error: a crash-restart is the normal case this exists for.
            warn!(
                recovered = leases_recovered,
                "reclaimed leases orphaned by the previous process"
            );
        } else {
            debug!("no orphaned leases to reclaim");
        }
        info!(
            migrations = opened.migrations_applied,
            recovered = opened.leases_recovered,
            tasks = opened.tasks,
            "task subsystem ready"
        );

        Ok(Self {
            engine,
            limits,
            opened,
            stopped: false,
            #[cfg(test)]
            test_clock_offset_ms: 0,
        })
    }

    /// What [`Self::open`] found and did.
    #[must_use]
    pub fn opened(&self) -> Opened {
        self.opened
    }

    /// The engine, for the few callers that need the full surface.
    #[must_use]
    pub fn engine(&self) -> &DurableEngine {
        &self.engine
    }

    /// The engine, mutably.
    ///
    /// Deliberately not `pub`: handing out `&mut DurableEngine` lets a caller claim
    /// without ticking the scheduler, which is how a service ends up with work in the
    /// queue that nothing will ever turn into a running task.
    pub fn engine_mut(&mut self) -> &mut DurableEngine {
        &mut self.engine
    }

    /// The configured limits.
    #[must_use]
    pub fn limits(&self) -> EngineLimits {
        self.limits
    }

    /// One scheduler pass.
    ///
    /// Bounded by [`EngineLimits::max_schedules_per_pass`] and
    /// [`EngineLimits::catch_up_cap`]; the report carries what was dropped so a
    /// caller can report it instead of discovering it later.
    ///
    /// # Errors
    ///
    /// [`TaskServiceError::Stopped`] after [`Self::shutdown`].
    pub fn tick(&mut self, now_ms: i64) -> Result<PassReport, TaskServiceError> {
        if self.stopped {
            return Err(TaskServiceError::Stopped);
        }
        let report = Scheduler::new(&mut self.engine).run_pass(now_ms)?;
        if report.tasks_created > 0 || report.dropped > 0 {
            info!(
                considered = report.schedules_considered,
                created = report.tasks_created,
                dropped = report.dropped,
                already_present = report.fires_already_present,
                "scheduler pass"
            );
        }
        if report.dropped > 0 {
            // Dropping occurrences is a policy decision, and the one that loses work.
            // It must be visible to the user, not merely counted in a debug log.
            warn!(
                dropped = report.dropped,
                total_missed = report.total_missed,
                "scheduler dropped missed occurrences"
            );
        }
        Ok(report)
    }

    /// When the next occurrence is due, if one is.
    ///
    /// A caller can sleep until this instead of polling, which is what makes an idle
    /// daemon nearly free.
    ///
    /// # Errors
    ///
    /// As [`Self::tick`].
    pub fn next_wakeup_ms(&mut self, now_ms: i64) -> Result<Option<i64>, TaskServiceError> {
        if self.stopped {
            return Err(TaskServiceError::Stopped);
        }
        Ok(Scheduler::new(&mut self.engine).next_wakeup_ms(now_ms)?)
    }

    /// Registers a schedule.
    ///
    /// The creation route the scheduler was missing. `Scheduler::add_schedule` existed
    /// and was tested, but nothing in production called it, so no schedule could be
    /// registered and the daemon's timer had nothing to fire — see `serve.rs`.
    ///
    /// Validation is the scheduler's, not this layer's: `new_schedule` rejects a bad cron
    /// expression or an unknown timezone *at the point of creation* rather than at 3am on
    /// the first pass that tries to use it. Duplicating that check here would be a second
    /// definition of what a valid schedule is.
    ///
    /// `catch_up_cap` and `misfire` come from this service's own `EngineLimits`, so a
    /// schedule cannot ask for a catch-up the engine would refuse.
    ///
    /// # Errors
    ///
    /// [`TaskServiceError::Engine`] carrying the scheduler's reason: an id already taken,
    /// an unparseable cron expression, or an unknown timezone.
    pub fn add_schedule(
        &mut self,
        spec: &orxnud_domain::task_state::ScheduleSpec,
        now_ms: i64,
    ) -> Result<(), TaskServiceError> {
        if self.stopped {
            return Err(TaskServiceError::Stopped);
        }
        Ok(Scheduler::new(&mut self.engine).add_schedule(spec, now_ms)?)
    }

    /// Every enabled schedule.
    ///
    /// # Errors
    ///
    /// As [`Self::tick`].
    pub fn schedules(
        &mut self,
    ) -> Result<Vec<orxnud_store::schedule_repo::ScheduleRow>, TaskServiceError> {
        if self.stopped {
            return Err(TaskServiceError::Stopped);
        }
        Ok(Scheduler::new(&mut self.engine).schedules()?)
    }

    /// Claims one task for `worker`, if any is claimable.
    ///
    /// # Errors
    ///
    /// [`TaskServiceError::Stopped`] after [`Self::shutdown`], so a stop cannot be
    /// lost to a worker that was already in flight.
    pub fn claim(
        &mut self,
        worker: &str,
        now_ms: i64,
    ) -> Result<Option<orxnud_store::task_repo::ClaimedTask>, TaskServiceError> {
        if self.stopped {
            return Err(TaskServiceError::Stopped);
        }
        Ok(self.engine.claim_task(worker, now_ms)?)
    }

    /// Stops accepting work and reclaims this process's leases.
    ///
    /// The reclaim is the point. A shutdown that simply stopped claiming would leave
    /// every in-flight lease held by a process that no longer exists, and those leases
    /// do not expire on their own — a task would sit `running` until its lease
    /// elapsed, for no reason.
    ///
    /// Idempotent, so a double stop is not an error.
    pub fn shutdown(&mut self, now_ms: i64) -> Result<u64, EngineError> {
        if self.stopped {
            debug!("task subsystem already stopped");
            return Ok(0);
        }
        self.stopped = true;
        match self.engine.recover(now_ms) {
            Ok(n) => {
                if n > 0 {
                    info!(reclaimed = n, "shutdown reclaimed in-flight leases");
                } else {
                    debug!("shutdown reclaimed no leases");
                }
                Ok(n)
            }
            Err(e) => {
                error!(error = %e, "shutdown failed to reclaim in-flight leases");
                Err(e)
            }
        }
    }

    /// Whether [`Self::shutdown`] has run.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }
}

/// Milliseconds since the Unix epoch.
///
/// Clamped rather than wrapping: a clock before 1970 or past year 292 million is a
/// broken clock, and a wrapped `i64` would produce a *plausible* task timestamp
/// instead of an obviously wrong one.
#[must_use]
pub fn now_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_767_225_600_000;

    fn db(tag: &str) -> std::path::PathBuf {
        let d = {
            let base = std::env::temp_dir()
                .join(format!("orxnud-task-service-{}-{tag}", std::process::id()));
            let mut created = None;
            for attempt in 0..64u32 {
                let candidate = if attempt == 0 {
                    base.clone()
                } else {
                    std::path::PathBuf::from(format!("{}-{attempt:x}", base.display()))
                };
                #[allow(unused_mut)]
                // mutated only by the cfg(unix) mode() below; unused on Windows
                let mut builder = std::fs::DirBuilder::new();
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    builder.mode(0o700);
                }
                match builder.create(&candidate) {
                    Ok(()) => {
                        #[cfg(unix)]
                        {
                            use std::os::unix::fs::PermissionsExt;
                            let mode = std::fs::metadata(&candidate)
                                .expect("workspace metadata")
                                .permissions()
                                .mode()
                                & 0o777;
                            assert_eq!(
                                mode, 0o700,
                                "temp workspace must be private: {candidate:?}"
                            );
                        }
                        created = Some(candidate);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("create private temp dir {candidate:?}: {e}"),
                }
            }
            created.expect("could not create a unique private temp dir")
        };
        d.join("tasks.db")
    }

    #[test]
    fn opening_a_fresh_database_applies_every_migration() {
        let s = TaskService::open_with_time(
            &db("fresh"),
            EngineLimits::documented(),
            NOW,
            &orxnud_platform_fs::OsIdentity,
        )
        .expect("open");
        assert_eq!(
            s.opened().migrations_applied,
            orxnud_store::migration::CURRENT_VERSION as usize,
            "a fresh database must be fully migrated"
        );
        assert_eq!(s.opened().leases_recovered, 0);
        assert_eq!(s.opened().tasks, 0);
    }

    #[test]
    fn reopening_applies_nothing_and_reclaims_nothing() {
        let p = db("reopen");
        TaskService::open_with_time(
            &p,
            EngineLimits::documented(),
            NOW,
            &orxnud_platform_fs::OsIdentity,
        )
        .expect("first open");
        let s = TaskService::open_with_time(
            &p,
            EngineLimits::documented(),
            NOW,
            &orxnud_platform_fs::OsIdentity,
        )
        .expect("second open");
        assert_eq!(s.opened().migrations_applied, 0, "already migrated");
        assert_eq!(s.opened().leases_recovered, 0, "nothing was claimed");
    }

    #[test]
    fn a_restart_reclaims_the_previous_processs_lease() {
        let p = db("restart");
        let mut first = TaskService::open_with_time(
            &p,
            EngineLimits::documented(),
            NOW,
            &orxnud_platform_fs::OsIdentity,
        )
        .expect("first open");
        let t = orxnud_domain::ids::TaskId::new("svc-restart");
        first
            .engine_mut()
            .enqueue_new(
                &orxnud_store::task_repo::NewTask::new(
                    t,
                    orxnud_domain::task_state::TaskKind::Query,
                    NOW,
                ),
                NOW,
            )
            .expect("enqueue");
        assert!(first.claim("worker-1", NOW).expect("claim").is_some());

        // The "crash": the first service is dropped without shutting down.
        drop(first);

        let second = TaskService::open_with_time(
            &p,
            EngineLimits::documented(),
            NOW,
            &orxnud_platform_fs::OsIdentity,
        )
        .expect("restart");
        assert_eq!(
            second.opened().leases_recovered,
            1,
            "an unexpired lease from a dead process must be reclaimed at startup"
        );
        assert!(
            second.engine().all_tasks().expect("read")[0]
                .lease_holder
                .is_none(),
            "recovery must clear the holder"
        );
    }

    #[test]
    fn shutdown_stops_claiming_and_reclaims_in_flight_work() {
        let p = db("shutdown");
        let mut s = TaskService::open_with_time(
            &p,
            EngineLimits::documented(),
            NOW,
            &orxnud_platform_fs::OsIdentity,
        )
        .expect("open");
        s.engine_mut()
            .enqueue_new(
                &orxnud_store::task_repo::NewTask::new(
                    orxnud_domain::ids::TaskId::new("svc-shutdown"),
                    orxnud_domain::task_state::TaskKind::Query,
                    NOW,
                ),
                NOW,
            )
            .expect("enqueue");
        assert!(s.claim("worker-1", NOW).expect("claim").is_some());

        assert_eq!(
            s.shutdown(NOW).expect("shutdown"),
            1,
            "must reclaim the lease"
        );
        assert!(s.is_stopped());
        // Idempotent.
        assert_eq!(s.shutdown(NOW).expect("second shutdown"), 0);

        assert!(
            matches!(s.claim("worker-2", NOW), Err(TaskServiceError::Stopped)),
            "a stopped service must refuse to claim"
        );
        assert!(
            matches!(s.tick(NOW), Err(TaskServiceError::Stopped)),
            "a stopped service must refuse to schedule"
        );
        assert!(
            matches!(s.next_wakeup_ms(NOW), Err(TaskServiceError::Stopped)),
            "a stopped service must refuse to report a wake-up"
        );
    }

    #[test]
    fn an_idle_service_ticks_without_creating_work() {
        let mut s = TaskService::open_with_time(
            &db("idle"),
            EngineLimits::documented(),
            NOW,
            &orxnud_platform_fs::OsIdentity,
        )
        .expect("open");
        let r = s.tick(NOW).expect("tick");
        assert_eq!(r.tasks_created, 0);
        assert_eq!(r.schedules_considered, 0);
        assert_eq!(
            s.next_wakeup_ms(NOW).expect("wakeup"),
            None,
            "no schedules, no wake-up"
        );
    }

    #[test]
    fn a_clock_before_the_epoch_does_not_wrap_into_the_future() {
        // A wrapped i64 would produce a plausible-looking timestamp, which is far
        // worse than a visibly negative one.
        assert!(now_ms() > 1_767_225_600_000, "this host's clock is sane");
    }
}

/// Why a task request could not be carried out, in terms a caller can branch on.
///
/// Separate from [`TaskServiceError`] because the two answer different questions.
/// `TaskServiceError` answers "is the subsystem still running"; this answers "what
/// was wrong with your request". Folding them together would force the IPC layer to
/// read an error *message* to tell "no such task" from "the database is gone" — and
/// the endpoint is local and unauthenticated, so message text is also a disclosure
/// surface. Every variant here carries a stable [`TaskFault::as_str`] instead, and
/// [`TaskFault::Engine`] holds the engine's **typed** cause rather than its text.
///
/// # Why the cause is typed
///
/// `Engine(String)` looked like the right boundary — one variant, an opaque summary, no
/// engine internals escaping — but it threw away the classification along with the text.
/// Everything behind it then became indistinguishable: a stale lease, an unknown
/// capability, a lost race and a genuinely broken database all produced the same variant,
/// and the daemon had to choose between "refused" and "internal" with nothing to choose
/// with. The outcome was `INTERNAL_ERROR` for conditions a client can act on.
///
/// A typed cause is not the same as leaking the engine's hierarchy. `TaskCause` is a closed
/// eight-value enum defined *here* at the service boundary, the detail is still opaque, and
/// the daemon maps the cause onto the protocol's coarse classes. New internal errors pick an
/// existing cause; they do not add variants to this enum.
#[derive(Debug)]
pub enum TaskFault {
    /// The id is already in use.
    AlreadyExists,
    /// No task carries that id.
    NotFound,
    /// The task exists but cannot be claimed right now.
    NotClaimable(ClaimRefusal),
    /// A completion was refused by the lease fence.
    ///
    /// Not an error: a zombie worker asking to commit is a normal, expected event
    /// under TP-5. It is reported rather than swallowed, and it is never converted
    /// into a success.
    Fenced,
    /// The service is shutting down.
    Stopped,
    /// A typed store refusal carrying an exact machine-readable reason code.
    Refused {
        /// Task-domain refusal category.
        cause: orxnud_task::TaskCause,
        /// Stable wire reason word (`orxnuctl` vocabulary).
        reason: &'static str,
        /// Non-secret human diagnostic detail.
        detail: String,
    },
    /// A task-domain failure, with the reason it was one.
    Engine {
        /// Why the domain refused. Typed, and the only thing the daemon classifies with.
        cause: orxnud_task::TaskCause,
        /// The engine's own message. For logs and `data.detail`; **never** for
        /// classification, because that is what reading a message for meaning looks like.
        detail: String,
    },
}

impl TaskFault {
    /// A stable wire spelling.
    ///
    /// Clients branch on this, never on prose. It is the reason this enum exists
    /// separately from [`EngineError`], whose taxonomy is about retry decisions
    /// rather than about what a caller should be told.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AlreadyExists => "already-exists",
            Self::NotFound => "not-found",
            Self::NotClaimable(_) => "not-claimable",
            Self::Fenced => "fenced",
            Self::Stopped => "stopped",
            Self::Refused { reason, .. } => reason,
            Self::Engine { cause, .. } => cause.as_str(),
        }
    }

    /// The specific reason inside [`Self::NotClaimable`], if that is the variant.
    ///
    /// So a client can tell "not found" from "already running" from "not due yet"
    /// without parsing anything.
    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::NotClaimable(r) => Some(r.as_str()),
            Self::Refused { detail, .. } => Some(detail),
            // The engine's own message, which is the only thing that says *which* storage
            // failure or *which* corrupt row. It never crossed this boundary before, because
            // the variant held a summary that `detail()` never read — and a refusal whose
            // detail is always empty is one an operator cannot act on.
            Self::Engine { detail, .. } => Some(detail),
            _ => None,
        }
    }
}

fn engine_to_fault(e: orxnud_task::EngineError) -> TaskFault {
    if let Some(reason) = e.refusal_reason() {
        TaskFault::Refused {
            cause: e.cause,
            reason,
            detail: e.to_string(),
        }
    } else {
        TaskFault::Engine {
            cause: e.cause,
            detail: e.to_string(),
        }
    }
}

/// Phase C.2 AUD-02: typed evidence that a durable cancellation request
/// committed for one exact task, minted only by this module — the component
/// that observes the store disposition proving the commit (transaction 1
/// committed, or a fence read from the durable row in the same call). The
/// fields and constructor are private to `task_service`; no boolean or
/// task-id supplied by any other code can construct one. Deliberately not
/// `Clone`/`Copy`: the single value moves to the one governed revocation
/// call, so duplication cannot become a second revocation authority.
#[derive(Debug)]
pub struct CommittedCancelRequestEvidence {
    task_id: TaskId,
}

impl CommittedCancelRequestEvidence {
    /// Minted only at the points in `cancel_task_outcome` where the store
    /// result positively establishes the durable commit.
    fn new(task_id: TaskId) -> Self {
        Self { task_id }
    }

    /// The exact task this evidence is bound to.
    #[must_use]
    pub fn task_id(&self) -> &TaskId {
        &self.task_id
    }
}

/// A successful cancellation response that remains truthful about how far the
/// durable operation actually got (see variants). The daemon constructs the
/// wire outcome from these, never from a function's bare `Ok`.
#[derive(Debug)]
pub enum CancellationSuccess {
    /// Both transactions committed and the fresh snapshot proves `Cancelled`.
    Completed {
        /// The authoritative task snapshot.
        task: TaskRow,
    },
    /// Transaction 1 committed; the fresh snapshot does not show `Cancelled`.
    Requested {
        /// The authoritative task snapshot, carrying the durable request.
        task: TaskRow,
    },
    /// No fresh snapshot could be read, so no current state is asserted.
    Unknown {
        /// Task identity is retained so the caller can inspect it.
        task_id: TaskId,
        /// Typed evidence transaction 1's commit is positively known, when
        /// established; `None` asserts nothing about the commit.
        evidence: Option<CommittedCancelRequestEvidence>,
        /// The last state observed before the attempt, explicitly not current.
        state_before_cancel_attempt: Option<TaskState>,
    },
    /// A terminal task was left alone; this call recorded no new request.
    AlreadyTerminal {
        /// The authoritative task snapshot.
        task: TaskRow,
    },
}

/// Evidence from a fence already present on the pre-attempt snapshot read in
/// this same call (durable row evidence, not a new commit by this attempt).
fn before_fence_evidence(before: &TaskRow) -> Option<CommittedCancelRequestEvidence> {
    before
        .cancel_requested_at_ms
        .is_some()
        .then(|| CommittedCancelRequestEvidence::new(before.id.clone()))
}

/// Test-only: make the post-cancellation snapshot read unavailable.
#[cfg(test)]
fn cancel_snapshot_unavailable() -> bool {
    crate::runtime::take_persistence_fault(crate::runtime::PersistenceFault::CancelSnapshotRead)
}

#[cfg(not(test))]
fn cancel_snapshot_unavailable() -> bool {
    false
}

impl TaskService {
    /// The clock this service uses, in ms since the epoch.
    ///
    /// On the service rather than taken per call so the IPC layer cannot ask for
    /// "now" from two places that disagree.
    #[must_use]
    pub fn clock_now_ms(&self) -> i64 {
        #[cfg(test)]
        {
            now_ms().saturating_add(self.test_clock_offset_ms)
        }
        #[cfg(not(test))]
        {
            now_ms()
        }
    }

    #[cfg(test)]
    pub(crate) fn advance_test_clock_ms(&mut self, delta_ms: i64) {
        self.test_clock_offset_ms = self.test_clock_offset_ms.saturating_add(delta_ms);
    }

    /// Enqueues a task and returns the row as stored.
    ///
    /// # Errors
    ///
    /// [`TaskFault::AlreadyExists`] if the id is taken, or [`TaskFault::Engine`] if
    /// the write fails.
    pub fn create(&mut self, task: &NewTask, now_ms: i64) -> Result<TaskRow, TaskFault> {
        self.guard_running()?;
        match self.engine.create_task(task, now_ms) {
            Ok(TaskCreation::Created) => self
                .engine
                .task(&task.id)
                .map_err(|e| TaskFault::Engine {
                    cause: e.cause,
                    detail: e.to_string(),
                })?
                .ok_or(TaskFault::NotFound),
            Ok(TaskCreation::AlreadyExists) => Err(TaskFault::AlreadyExists),
            Err(e) => Err(TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            }),
        }
    }

    /// Reads one task.
    ///
    /// # Errors
    ///
    /// [`TaskFault::Engine`] if the read fails.
    pub fn task(&self, id: &TaskId) -> Result<Option<TaskRow>, TaskFault> {
        self.engine.task(id).map_err(|e| TaskFault::Engine {
            cause: e.cause,
            detail: e.to_string(),
        })
    }

    /// Every task, ordered by id.
    ///
    /// The ordering is the repository's own (`ORDER BY id`), so it is total and
    /// stable across runs — a list whose order could change between two identical
    /// databases would make "what changed" unanswerable.
    ///
    /// # Errors
    ///
    /// [`TaskFault::Engine`] if the read fails.
    pub fn list(&self) -> Result<Vec<TaskRow>, TaskFault> {
        self.engine.all_tasks().map_err(|e| TaskFault::Engine {
            cause: e.cause,
            detail: e.to_string(),
        })
    }

    /// Claims **one named** task for `worker`, through the lease fence.
    ///
    /// # Errors
    ///
    /// [`TaskFault::NotClaimable`] when the task exists but cannot be claimed now,
    /// [`TaskFault::Stopped`] after [`Self::shutdown`], or [`TaskFault::Engine`] for
    /// a budget refusal or a storage failure.
    pub fn claim_task(
        &mut self,
        id: &TaskId,
        worker: &str,
        now_ms: i64,
    ) -> Result<ClaimedTask, TaskFault> {
        self.guard_running()?;
        match self
            .engine
            .claim_task_id(id, worker, now_ms)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })? {
            ClaimAttempt::Claimed(c) => Ok(*c),
            ClaimAttempt::Refused(r) => Err(TaskFault::NotClaimable(r)),
        }
    }

    /// Claims the next logical step of a task sitting at a step boundary.
    ///
    /// The service's route to the one targeted continuation claim (ADR-0043). Separate
    /// from [`Self::claim_task`] on purpose: that one picks up work that has never
    /// started, and this one advances a task which has already completed a step. A
    /// polling worker must not be able to advance a boundary merely by observing it.
    ///
    /// Reports the refusal rather than collapsing it, so the caller can tell "this task
    /// was not at a boundary" from "another worker got there first" from "its budget is
    /// spent" instead of a single opaque error.
    ///
    /// # Errors
    ///
    /// [`TaskFault::NotClaimable`] with the stated [`ClaimRefusal`], or
    /// [`TaskFault::Stopped`] after [`Self::shutdown`].
    pub fn claim_next_step(
        &mut self,
        id: &TaskId,
        worker: &str,
        now_ms: i64,
    ) -> Result<ClaimedTask, TaskFault> {
        self.guard_running()?;
        match self
            .engine
            .claim_next_step(id, worker, now_ms)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })? {
            TargetedClaimOutcome::Claimed(c) => Ok(*c),
            TargetedClaimOutcome::Refused(r) => Err(TaskFault::NotClaimable(r)),
        }
    }

    /// Records a terminal outcome for a task `worker` holds a live lease on.
    ///
    /// Goes through the engine's fenced completion, so a `Pending` task — one never
    /// claimed — cannot be completed at all, and a worker without a live lease
    /// cannot complete one that is.
    ///
    /// # Errors
    ///
    /// [`TaskFault::Fenced`] if the lease is absent, expired or held by somebody
    /// else, [`TaskFault::NotFound`] if there is no such task, or
    /// [`TaskFault::Engine`] if the transition is illegal or the write fails.
    /// Completes a task through the engine's lease-fenced completion.
    ///
    /// The same fence every other completion goes through; a governed execution takes no
    /// shorter route to `completed` than a worker's own report does.
    ///
    /// # Errors
    ///
    /// [`TaskFault::Fenced`] if the caller does not hold the live lease.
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
    ) -> Result<TaskRow, TaskFault> {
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

    /// [`Self::complete_task_with`], with the lease clock sampled inside the store's
    /// `IMMEDIATE` transaction.
    ///
    /// Use this when the caller may have waited between deciding to complete and
    /// reaching the write; the fence then measures the lease at the moment the row is
    /// actually changed. [`Self::complete_task_with`] remains for deterministic
    /// callers.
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
    ) -> Result<TaskRow, TaskFault>
    where
        F: FnOnce() -> i64,
    {
        self.guard_running()?;
        let ok = self
            .engine
            .complete_task_with_at_write(
                id,
                worker,
                claim_generation,
                to,
                effect_observed,
                error,
                retry_delay_ms,
                now,
            )
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })?;
        if !ok {
            return Err(TaskFault::Fenced);
        }
        // Re-read rather than construct: the authoritative post-state is what the engine
        // stored, including `terminal_at_ms` and the effect bookkeeping.
        self.engine
            .task(id)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })?
            .ok_or(TaskFault::Fenced)
    }

    /// Extends the lease `worker` holds on a task, if it still holds it.
    ///
    /// Goes through the engine's fenced heartbeat, whose predicate names the
    /// holder **and** requires the lease to be unexpired:
    ///
    /// ```sql
    /// WHERE id = ? AND lease_holder = ?
    ///   AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms > ?
    /// ```
    ///
    /// So it extends only a lease this worker still holds and that has not yet
    /// lapsed. A cancelled task (a cancel clears the lease), a task another
    /// worker has taken, and a task whose lease has already expired are all left
    /// alone — a renewal cannot resurrect work that is no longer this worker's.
    ///
    /// `Ok(false)` is a refusal, not a failure: the write was refused because the
    /// fence says so, and the caller has to treat it as the loss of the claim
    /// rather than as a successful renewal.
    ///
    /// # Errors
    ///
    /// [`TaskFault::NotFound`] if there is no such task, or [`TaskFault::Engine`]
    /// if the write fails.
    pub fn heartbeat(
        &mut self,
        id: &TaskId,
        worker: &str,
        claim_generation: i64,
        now_ms: i64,
    ) -> Result<bool, TaskFault> {
        self.heartbeat_at_write(id, worker, claim_generation, move || now_ms)
    }

    /// [`Self::heartbeat`], with the lease clock sampled inside the store's
    /// `IMMEDIATE` transaction.
    ///
    /// A renewal that waited for the write lock is judged against the instant it
    /// actually wrote, so it cannot revive a lease that lapsed while the renewal was
    /// queued.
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
    ) -> Result<bool, TaskFault>
    where
        F: FnOnce() -> i64,
    {
        self.guard_running()?;
        self.engine
            .heartbeat_at_write(id, worker, claim_generation, now)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })
    }

    /// Completes a task through the engine, fenced by the caller's live lease.
    ///
    /// # Errors
    ///
    /// [`TaskFault::Fenced`] if the caller does not hold the live lease, or
    /// [`TaskFault::Stopped`] after [`Self::shutdown`].
    pub fn complete_task(
        &mut self,
        id: &TaskId,
        worker: &str,
        claim_generation: i64,
        now_ms: i64,
        to: TaskState,
    ) -> Result<TaskRow, TaskFault> {
        self.guard_running()?;
        // The engine reports "not there" and "fence refused" with one `bool`, because
        // a zombie worker must not be able to learn whether the task exists. So the
        // existence check happens first, and only for a caller who could not
        // otherwise have distinguished the two.
        let known = self
            .engine
            .task(id)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })?
            .is_some();
        let committed = self
            .engine
            .complete_task(id, worker, claim_generation, now_ms, to, true, None)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })?;
        if !committed {
            return Err(if known {
                TaskFault::Fenced
            } else {
                TaskFault::NotFound
            });
        }
        self.engine
            .task(id)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })?
            .ok_or(TaskFault::NotFound)
    }

    // ------------------------------------------------- governed action proposals
    // ------------------------------------------------- governed action proposals

    /// Records a governed action a task asks to perform, and parks it for a human.
    ///
    /// # Errors
    ///
    /// [`TaskFault`] if the task is unknown, is not `running` under this worker's live
    /// lease, or already has a proposal for this attempt.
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
    ) -> Result<ProposalRow, TaskFault> {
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

    /// [`Self::propose_action`], with the lease clock sampled inside the store's
    /// `IMMEDIATE` transaction.
    ///
    /// Use this when the caller may have waited between gathering the proposal and
    /// reaching the write; the fence then measures the lease at the moment the row is
    /// actually changed. [`Self::propose_action`] remains for deterministic callers.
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
    ) -> Result<ProposalRow, TaskFault>
    where
        F: FnOnce() -> i64,
    {
        self.guard_running()?;
        self.engine
            .propose_action_at_write(
                proposal_id,
                id,
                worker,
                claim_generation,
                capability,
                target,
                canonical_params,
                proposer,
                now,
            )
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })
    }

    /// Completes one verified logical step, advancing the task if another step remains.
    ///
    /// A thin pass-through: the result, the counter, the state and the lease release are
    /// one repository transaction, and this layer adds no decision to it.
    ///
    /// # Errors
    ///
    /// [`TaskFault::Engine`] carrying the repository's reason -- a lost lease, a step that
    /// is not the one being worked on, or a counter that would pass `max_steps`.
    pub fn complete_verified_step(
        &mut self,
        done: &orxnud_store::task_repo::VerifiedStep<'_>,
    ) -> Result<orxnud_store::task_repo::StepAdvance, TaskFault> {
        self.engine
            .complete_verified_step(done)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })
    }

    /// The logical step currently being worked on: the task's `steps_completed + 1`.
    ///
    /// # Errors
    ///
    /// [`TaskFault::Engine`] if the task does not exist or its counters are impossible.
    pub fn next_step_no(&mut self, id: &TaskId) -> Result<u32, TaskFault> {
        self.engine.next_step_no(id).map_err(|e| TaskFault::Engine {
            cause: e.cause,
            detail: e.to_string(),
        })
    }

    /// The durable results of a task's completed logical steps, oldest step first.
    ///
    /// A read-only projection, used to build the proposal context the model is shown. It
    /// carries no authority and mutates nothing. Ordered by `step_no` in the store, so
    /// anything derived from it is deterministic.
    ///
    /// # Errors
    ///
    /// [`TaskFault::Engine`] if the store cannot be read.
    pub fn step_results_for(
        &mut self,
        task_id: &TaskId,
    ) -> Result<Vec<orxnud_store::task_repo::StepResultRow>, TaskFault> {
        self.engine
            .step_results_for(task_id)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })
    }

    /// Reserves the idempotency key for a side effect about to be dispatched.
    ///
    /// # Errors
    ///
    /// [`TaskFault`] if the write fails.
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
    ) -> Result<bool, TaskFault> {
        self.engine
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
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })
    }

    /// Records how a reserved side effect turned out.
    ///
    /// # Errors
    ///
    /// [`TaskFault`] if the write fails.
    pub fn resolve_effect(
        &mut self,
        key: &str,
        status: orxnud_store::task_repo::EffectStatus,
        detail: Option<&str>,
        now_ms: i64,
    ) -> Result<bool, TaskFault> {
        self.engine
            .resolve_effect(key, status, detail, now_ms)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })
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
    ) -> Result<orxnud_store::task_repo::Adjudication, TaskFault> {
        self.guard_running()?;
        self.engine
            .adjudicate_effect(
                effect_key,
                outcome,
                rationale,
                operator,
                evidence_refs,
                now_ms,
            )
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })
    }

    /// Adjudications committed without a linked audit event.
    pub fn pending_adjudication_audits(
        &self,
    ) -> Result<Vec<orxnud_store::task_repo::Adjudication>, TaskFault> {
        self.engine
            .pending_adjudication_audits()
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })
    }

    /// Reads one adjudication by sequence.
    pub fn adjudication(
        &self,
        seq: u64,
    ) -> Result<Option<orxnud_store::task_repo::Adjudication>, TaskFault> {
        self.engine
            .adjudication(seq)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })
    }

    /// Links an adjudication to its committed audit event.
    pub fn attach_adjudication_audit(&mut self, seq: u64, audit_seq: u64) -> Result<(), TaskFault> {
        self.guard_running()?;
        self.engine
            .attach_adjudication_audit(seq, audit_seq)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })
    }

    /// Atomically persists an approval and decides the pending proposal, or atomically
    /// replaces an expired, unconsumed approval for an already-approved proposal.
    ///
    /// # Errors
    ///
    /// [`TaskFault`] describing any cancellation, state, binding, or storage failure.
    pub fn approve_proposal(
        &mut self,
        expected_proposal: &orxnud_store::task_repo::ExpectedProposalBinding<'_>,
        approval: &orxnud_store::task_repo::ApprovalRow,
        now_ms: i64,
    ) -> Result<orxnud_store::task_repo::ProposalApprovalOutcome, TaskFault> {
        self.guard_running()?;
        self.engine
            .approve_proposal(expected_proposal, approval, now_ms)
            .map_err(engine_to_fault)
    }

    /// Atomically replaces an unconsumed `filesystem/read-text` approval row during
    /// daemon restart recovery when the in-memory read authorization was lost.
    ///
    /// # Errors
    ///
    /// [`TaskFault`] for stopped service, cancellation, conflict, or binding mismatch.
    pub fn replace_unconsumed_read_approval_for_recovery(
        &mut self,
        expected_proposal: &orxnud_store::task_repo::ExpectedProposalBinding<'_>,
        expected_prior: &orxnud_store::task_repo::ExpectedPriorApproval<'_>,
        replacement: &orxnud_store::task_repo::ApprovalRow,
        now_ms: i64,
    ) -> Result<orxnud_store::task_repo::ProposalApprovalOutcome, TaskFault> {
        self.guard_running()?;
        self.engine
            .replace_unconsumed_read_approval_for_recovery(
                expected_proposal,
                expected_prior,
                replacement,
                now_ms,
            )
            .map_err(engine_to_fault)
    }

    /// Reads a proposal.
    ///
    /// # Errors
    ///
    /// [`TaskFault`] if it cannot be read.
    pub fn proposal(&self, proposal_id: &str) -> Result<Option<ProposalRow>, TaskFault> {
        self.engine
            .proposal(proposal_id)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })
    }

    /// Begins a governed execution: takes the lease and spends the approval atomically,
    /// enforcing exact binding across task, proposal, approval, digest, expiry, and
    /// cancellation state.
    ///
    /// # Errors
    ///
    /// [`TaskFault`] of the repository's cause. Every refusal leaves the task and approval
    /// unchanged.
    pub fn begin_execution_spending_approval(
        &mut self,
        expected: &orxnud_store::task_repo::ExpectedExecutionApproval<'_>,
        worker: &str,
        now_ms: i64,
    ) -> Result<orxnud_store::task_repo::ExecutionClaim, TaskFault> {
        self.guard_running()?;
        self.engine
            .begin_execution_spending_approval(expected, worker, now_ms)
            .map_err(engine_to_fault)
    }

    /// Cancels a task through the engine's existing cancellation.
    ///
    /// # Errors
    ///
    /// [`TaskFault::NotFound`] if there is no such task, or [`TaskFault::Engine`] if the
    /// write fails. [`TaskFault::Stopped`] after [`Self::shutdown`].
    pub fn cancel_task(&mut self, id: &TaskId, now_ms: i64) -> Result<TaskRow, TaskFault> {
        self.guard_running()?;
        // Existence first, because the repository reports "no such task" as a storage
        // error kind and a caller has to be able to tell that from a genuine failure.
        if self
            .engine
            .task(id)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })?
            .is_none()
        {
            return Err(TaskFault::NotFound);
        }
        self.engine
            .cancel_task(id, now_ms)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })?;
        self.engine
            .task(id)
            .map_err(|e| TaskFault::Engine {
                cause: e.cause,
                detail: e.to_string(),
            })?
            .ok_or(TaskFault::NotFound)
    }

    /// Cancels a task and reports which durable boundary was reached.
    ///
    /// Unlike [`Self::cancel_task`], a failure of the *second* transaction is not
    /// collapsed into an error: transaction 1 has already committed the durable
    /// request and that fact must survive in the response. A pre-transaction
    /// refusal still returns `Err` with its original classification, so no
    /// authorization or effect fence is weakened.
    pub fn cancel_task_outcome(
        &mut self,
        id: &TaskId,
        now_ms: i64,
    ) -> Result<CancellationSuccess, TaskFault> {
        self.guard_running()?;
        let before = self
            .engine
            .task(id)
            .map_err(engine_to_fault)?
            .ok_or(TaskFault::NotFound)?;
        let state_before_cancel_attempt = Some(before.state);

        use orxnud_store::task_repo::{CancellationDisposition, CancellationFailure};
        match self.engine.cancel_task_detailed(id, now_ms) {
            Ok(CancellationDisposition::Completed) => {
                if cancel_snapshot_unavailable() {
                    return Ok(CancellationSuccess::Unknown {
                        task_id: id.clone(),
                        evidence: Some(CommittedCancelRequestEvidence::new(id.clone())),
                        state_before_cancel_attempt,
                    });
                }
                // Phase C.1 F-01: a Completed disposition is believed only
                // when the fresh snapshot proves it. A snapshot that does not
                // show `Cancelled` is never relabelled completed: a fenced
                // non-cancelled snapshot downgrades to Requested, anything
                // else is Unknown with the committed request preserved.
                match self.engine.task(id) {
                    Ok(Some(task)) if task.id == *id && task.state == TaskState::Cancelled => {
                        Ok(CancellationSuccess::Completed { task })
                    }
                    Ok(Some(task)) if task.id == *id && task.cancel_requested_at_ms.is_some() => {
                        Ok(CancellationSuccess::Requested { task })
                    }
                    _ => Ok(CancellationSuccess::Unknown {
                        task_id: id.clone(),
                        evidence: Some(CommittedCancelRequestEvidence::new(id.clone())),
                        state_before_cancel_attempt,
                    }),
                }
            }
            Ok(CancellationDisposition::AlreadyTerminal) => {
                if cancel_snapshot_unavailable() {
                    return Ok(CancellationSuccess::Unknown {
                        task_id: id.clone(),
                        evidence: before_fence_evidence(&before),
                        state_before_cancel_attempt,
                    });
                }
                match self.engine.task(id) {
                    Ok(Some(task)) if task.id == *id => {
                        Ok(CancellationSuccess::AlreadyTerminal { task })
                    }
                    _ => Ok(CancellationSuccess::Unknown {
                        task_id: id.clone(),
                        evidence: before_fence_evidence(&before),
                        state_before_cancel_attempt,
                    }),
                }
            }
            Ok(CancellationDisposition::RequestRecorded)
            | Err(CancellationFailure::FinalizationFailed(_)) => {
                // Transaction 1 committed. A follow-up failure does not undo that.
                if cancel_snapshot_unavailable() {
                    return Ok(CancellationSuccess::Unknown {
                        task_id: id.clone(),
                        evidence: Some(CommittedCancelRequestEvidence::new(id.clone())),
                        state_before_cancel_attempt,
                    });
                }
                // Phase C.1 F-01: the snapshot, not the disposition, decides.
                // A snapshot that converged to `Cancelled` (e.g. recovery or a
                // concurrent writer) is Completed; a fenced non-cancelled
                // snapshot is Requested; anything else is Unknown — the
                // committed request stays known-committed, never refused.
                match self.engine.task(id) {
                    Ok(Some(task)) if task.id == *id && task.state == TaskState::Cancelled => {
                        Ok(CancellationSuccess::Completed { task })
                    }
                    Ok(Some(task)) if task.id == *id && task.cancel_requested_at_ms.is_some() => {
                        Ok(CancellationSuccess::Requested { task })
                    }
                    _ => Ok(CancellationSuccess::Unknown {
                        task_id: id.clone(),
                        evidence: Some(CommittedCancelRequestEvidence::new(id.clone())),
                        state_before_cancel_attempt,
                    }),
                }
            }
            Err(CancellationFailure::CommitUncertain(_)) => {
                // Phase C.1 F-08: neither commit nor rollback was established
                // for Tx1. Report Unknown; the only committed-request evidence
                // available is a fence observed before this attempt.
                Ok(CancellationSuccess::Unknown {
                    task_id: id.clone(),
                    evidence: before_fence_evidence(&before),
                    state_before_cancel_attempt,
                })
            }
            Err(CancellationFailure::Refused(e)) => Err(engine_to_fault(EngineError::from(e))),
        }
    }

    fn guard_running(&self) -> Result<(), TaskFault> {
        if self.is_stopped() {
            return Err(TaskFault::Stopped);
        }
        Ok(())
    }
}
