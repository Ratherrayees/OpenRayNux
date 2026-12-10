//! Execution-scoped process control and claim-loss supervision.
//!
//! The registry and the supervisor deliberately do **not** use the `governed` mutex:
//! synchronous capability dispatch holds `governed` for its whole duration, so a
//! supervisor that needed it could not terminate the very execution it supervises.
//!
//! A control object is registered under the full immutable execution identity before
//! the capability process is allowed to spawn. The supervisor renews that exact claim
//! on its own database connection. Only an authoritative determination that the exact
//! claim was replaced or revoked requests termination; busy databases, timeouts and
//! ambiguous results remain `Uncertain` and never cause a signal.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use orxnud_platform_sandbox::AttemptControl;

/// The immutable identity of one execution attempt.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExecutionKey {
    /// The task whose claim is being supervised.
    pub task_id: String,
    /// The logical step the attempt belongs to.
    pub step_no: u32,
    /// The attempt number within that step.
    pub attempt_no: u32,
    /// The worker that holds the original claim.
    pub worker: String,
    /// The immutable fencing generation of the original claim.
    pub claim_generation: i64,
    /// The proposal that authorized this attempt, when there is one.
    pub proposal_id: Option<String>,
}

/// Per-attempt control objects, keyed by exact execution identity.
///
/// Its lock is independent of `governed` and of the task repository. Registration,
/// lookup and deregistration never touch the database or the dispatcher.
#[derive(Debug, Default)]
pub struct ExecutionControlRegistry {
    entries: Mutex<HashMap<ExecutionKey, Arc<AttemptControl>>>,
}

impl ExecutionControlRegistry {
    #[must_use]
    /// An empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a control for an attempt. A duplicate key is refused so a later attempt
    /// can never silently reuse an earlier one's control.
    pub fn register(&self, key: ExecutionKey, control: Arc<AttemptControl>) -> bool {
        let mut entries = self.entries.lock().expect("execution registry poisoned");
        if entries.contains_key(&key) {
            return false;
        }
        entries.insert(key, control);
        true
    }

    /// The control registered for exactly this attempt.
    #[must_use]
    pub fn get(&self, key: &ExecutionKey) -> Option<Arc<AttemptControl>> {
        self.entries
            .lock()
            .expect("execution registry poisoned")
            .get(key)
            .map(Arc::clone)
    }

    /// Remove the control when the attempt's process lifecycle is complete.
    pub fn deregister(&self, key: &ExecutionKey) {
        self.entries
            .lock()
            .expect("execution registry poisoned")
            .remove(key);
    }

    /// Number of live registrations; used by tests and status reporting.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries
            .lock()
            .expect("execution registry poisoned")
            .len()
    }

    /// Whether no attempt is currently registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What the supervisor observed on one renewal tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupervisedClaim {
    /// The exact claim was renewed.
    Valid,
    /// Authoritative evidence proved the exact claim is gone.
    Lost,
    /// The claim could not be confirmed or refuted; no process action is allowed.
    Uncertain,
    /// The supervisor was asked to stop.
    Stopped,
}

#[derive(Debug, Default)]
struct StopSignal {
    stop: AtomicBool,
    wake: Condvar,
    mutex: Mutex<()>,
}

impl StopSignal {
    fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let guard = self.mutex.lock().expect("supervisor stop poisoned");
        drop(guard);
        self.wake.notify_all();
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Wait for the next tick or a stop, without a busy loop.
    fn wait(&self, interval: Duration) -> bool {
        let guard = self.mutex.lock().expect("supervisor stop poisoned");
        if self.stopped() {
            return true;
        }
        let (guard, _) = self
            .wake
            .wait_timeout(guard, interval)
            .expect("supervisor stop poisoned");
        drop(guard);
        self.stopped()
    }
}

/// Creates one independent supervisor per execution.
///
/// The factory owns the database path and the filesystem-identity capability; it never
/// holds the `governed` mutex or a task repository from the dispatch path.
#[derive(Clone)]
pub struct ExecutionSupervisorFactory {
    database: PathBuf,
    identity: orxnud_platform_fs::OsIdentity,
    lease_ms: i64,
    interval: Duration,
}

impl std::fmt::Debug for ExecutionSupervisorFactory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecutionSupervisorFactory")
            .field("database", &self.database)
            .finish_non_exhaustive()
    }
}

impl ExecutionSupervisorFactory {
    #[must_use]
    /// A factory over the given database, identity capability and configured lease.
    pub fn new(database: PathBuf, identity: orxnud_platform_fs::OsIdentity, lease_ms: i64) -> Self {
        // A renewal cadence derived from the configured lease, never a universal value.
        // At least one millisecond so a very short lease cannot become a busy loop.
        let interval_ms = (lease_ms / 3).max(1);
        Self {
            database,
            identity,
            lease_ms,
            interval: Duration::from_millis(interval_ms as u64),
        }
    }

    /// Start supervising one exact claim. The returned handle owns the thread and stops
    /// it on drop.
    pub fn start(
        &self,
        key: ExecutionKey,
        control: Arc<AttemptControl>,
    ) -> std::io::Result<ExecutionSupervisor> {
        let database = self.database.clone();
        let identity = self.identity;
        let lease_ms = self.lease_ms;
        let interval = self.interval;
        let signal = Arc::new(StopSignal::default());
        let thread_signal = Arc::clone(&signal);
        let handle = std::thread::Builder::new()
            .name(format!("orxnud-exec-{}", key.task_id))
            .spawn(move || {
                // A second connection on the same database. `Store::open` takes the
                // shared access lease, which explicitly permits multiple holders.
                let store = match orxnud_store::Store::open(&database, true, &identity) {
                    Ok(store) => store,
                    Err(e) => {
                        tracing::error!(error = %e, "execution supervisor could not open store");
                        return;
                    }
                };
                let task_id = orxnud_domain::ids::TaskId::new(&key.task_id);
                {
                    let mut repo =
                        orxnud_store::task_repo::TaskRepository::new_readonly(store.conn());
                    loop {
                        if thread_signal.wait(interval) {
                            break;
                        }
                        let outcome = repo.renew_claim_exact(
                            &task_id,
                            &key.worker,
                            key.claim_generation,
                            key.attempt_no,
                            crate::task_service::now_ms(),
                            lease_ms,
                        );
                        match outcome {
                            orxnud_store::task_repo::ClaimRenewal::Valid => {}
                            orxnud_store::task_repo::ClaimRenewal::Lost => {
                                // Authoritative loss only. Request best-effort termination
                                // of this attempt's own scope; never a different attempt.
                                control.request_cancel();
                                break;
                            }
                            orxnud_store::task_repo::ClaimRenewal::Uncertain => {
                                // Temporary failure is not ownership loss. Do not signal.
                            }
                        }
                    }
                }
                // Dropping the store closes the connection and releases its shared lease.
                drop(store);
            })?;
        Ok(ExecutionSupervisor {
            signal,
            handle: Some(handle),
        })
    }
}

/// Owns one supervisor thread. Dropping it stops and joins the thread.
#[derive(Debug)]
pub struct ExecutionSupervisor {
    signal: Arc<StopSignal>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ExecutionSupervisor {
    /// Ask the supervisor to stop and wait for it. Does not acquire `governed`.
    pub fn stop(&mut self) {
        self.signal.stop();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for ExecutionSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Everything the request-routing layer needs for process control.
#[derive(Debug)]
pub struct ExecutionControl {
    /// The per-attempt control registry, with its own lock.
    pub registry: Arc<ExecutionControlRegistry>,
    /// The factory that starts independent claim supervisors.
    pub supervisor: ExecutionSupervisorFactory,
}

#[cfg(test)]
mod tests {
    use super::*;
    use orxnud_domain::ids::TaskId;
    use orxnud_domain::task_state::TaskKind;

    fn key(tag: &str, generation: i64) -> ExecutionKey {
        ExecutionKey {
            task_id: format!("t-{tag}"),
            step_no: 1,
            attempt_no: 1,
            worker: "w".to_owned(),
            claim_generation: generation,
            proposal_id: None,
        }
    }

    #[test]
    fn registry_keys_include_the_claim_generation() {
        let registry = ExecutionControlRegistry::new();
        let first = Arc::new(AttemptControl::new());
        let second = Arc::new(AttemptControl::new());
        assert!(registry.register(key("a", 1), first));
        assert!(
            registry.register(key("a", 2), second),
            "a new generation is distinct"
        );
        assert!(!registry.register(key("a", 1), Arc::new(AttemptControl::new())));
        assert_eq!(registry.len(), 2);
        registry.deregister(&key("a", 1));
        assert_eq!(registry.len(), 1);
        assert!(registry.get(&key("a", 2)).is_some());
        assert!(registry.get(&key("a", 1)).is_none());
    }

    #[test]
    fn authoritative_generation_change_requests_this_attempts_cancellation() {
        let dir = {
            let base =
                std::env::temp_dir().join(format!("orxnud-exec-supervisor-{}", std::process::id()));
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
        let database = dir.join("state.db");
        let identity = orxnud_platform_fs::OsIdentity;
        let (generation, attempt_no) = {
            let mut store = orxnud_store::Store::open(&database, true, &identity).expect("store");
            let runner = orxnud_store::MigrationRunner::new(store.conn());
            runner.migrate_ephemeral().expect("migrate");
            let mut repo = orxnud_store::task_repo::TaskRepository::new(store.conn_mut());
            repo.insert(
                &orxnud_store::task_repo::NewTask::new(
                    TaskId::new("supervised"),
                    TaskKind::Workflow,
                    1_000,
                ),
                1_000,
            )
            .expect("insert");
            let outcome = repo.claim("w", 1_000, 50).expect("claim");
            match outcome {
                orxnud_store::task_repo::ClaimOutcome::Claimed(cl) => {
                    (cl.claim_generation, cl.attempt_no)
                }
                other => panic!("expected a claim, got {other:?}"),
            }
        };
        let control = Arc::new(AttemptControl::new());
        let key = ExecutionKey {
            task_id: "supervised".to_owned(),
            step_no: 1,
            attempt_no,
            worker: "w".to_owned(),
            claim_generation: generation,
            proposal_id: None,
        };
        let factory = ExecutionSupervisorFactory::new(database.clone(), identity, 50);
        let mut supervisor = factory
            .start(key.clone(), Arc::clone(&control))
            .expect("start");

        // A newer generation is authoritative loss of the exact claim.
        {
            let store = orxnud_store::Store::open(&database, true, &identity).expect("store");
            store
                .conn()
                .execute(
                    "UPDATE tasks SET claim_generation = claim_generation + 1 WHERE id = 'supervised';",
                    [],
                )
                .expect("replace generation");
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !control.cancel_requested() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            control.cancel_requested(),
            "authoritative claim loss must request this attempt's cancellation"
        );
        supervisor.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_valid_claim_never_requests_cancellation() {
        let dir = {
            let base = std::env::temp_dir().join(format!(
                "orxnud-exec-supervisor-valid-{}",
                std::process::id()
            ));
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
        let database = dir.join("state.db");
        let identity = orxnud_platform_fs::OsIdentity;
        let (generation, attempt_no) = {
            let mut store = orxnud_store::Store::open(&database, true, &identity).expect("store");
            orxnud_store::MigrationRunner::new(store.conn())
                .migrate_ephemeral()
                .expect("migrate");
            let mut repo = orxnud_store::task_repo::TaskRepository::new(store.conn_mut());
            repo.insert(
                &orxnud_store::task_repo::NewTask::new(
                    TaskId::new("valid"),
                    TaskKind::Workflow,
                    1_000,
                ),
                1_000,
            )
            .expect("insert");
            match repo.claim("w", 1_000, 60_000).expect("claim") {
                orxnud_store::task_repo::ClaimOutcome::Claimed(cl) => {
                    (cl.claim_generation, cl.attempt_no)
                }
                other => panic!("expected a claim, got {other:?}"),
            }
        };
        let control = Arc::new(AttemptControl::new());
        let key = ExecutionKey {
            task_id: "valid".to_owned(),
            step_no: 1,
            attempt_no,
            worker: "w".to_owned(),
            claim_generation: generation,
            proposal_id: None,
        };
        let factory = ExecutionSupervisorFactory::new(database.clone(), identity, 60_000);
        let mut supervisor = factory.start(key, Arc::clone(&control)).expect("start");
        std::thread::sleep(std::time::Duration::from_millis(80));
        assert!(
            !control.cancel_requested(),
            "a valid claim must never cause process interruption"
        );
        supervisor.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn registry_keys_distinguish_worker_and_proposal() {
        let registry = ExecutionControlRegistry::new();
        let mut k = key("b", 3);
        assert!(registry.register(k.clone(), Arc::new(AttemptControl::new())));
        k.worker = "other".to_owned();
        assert!(registry.register(k.clone(), Arc::new(AttemptControl::new())));
        k.worker = "w".to_owned();
        k.proposal_id = Some("p1".to_owned());
        assert!(registry.register(k, Arc::new(AttemptControl::new())));
        assert_eq!(registry.len(), 3);
    }
}
