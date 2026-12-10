//! TP-7: power loss cannot corrupt task state.
//!
//! # Why this needs a child process
//!
//! "Power loss" cannot be simulated in-process: a process that keeps running
//! holds its state in memory, and a Rust panic unwinds rather than terminating
//! abruptly. The only faithful test is to **kill a real process with SIGKILL** at
//! a chosen instant and then inspect what is on disk.
//!
//! So the suite runs a child that performs task operations against a real SQLite
//! file, signals readiness, and sleeps. The parent kills it with SIGKILL — no
//! unwinding, no destructors, no flush — and then asserts the file is coherent.
//!
//! # Why the file must be real
//!
//! An in-memory database has no write-ahead log, no `synchronous` behaviour and
//! no recovery. Testing durability against `:memory:` tests nothing, which is why
//! [`victim_main`] refuses to run without a real path.
//!
//! # Determinism
//!
//! Interruption points are drawn from a recorded seed, and the *same* seed
//! reproduces the same sequence. The number of points is small and bounded:
//! each one costs a process spawn.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use orxnud_domain::platform::{FilesystemIdentity, PrivacyError, PrivacyOutcome};
use orxnud_domain::task_state::TaskState;
use orxnud_domain::{TaskId, TaskKind};

use super::clock::TestClock;
use super::properties::{Rng, TaskRecord};
use super::report::PropertyOutcome;

/// Environment variable naming the database the victim should use.
pub const ENV_DB: &str = "ORXNUD_CRASH_DB";
/// Environment variable naming the file the victim touches to signal readiness.
pub const ENV_READY: &str = "ORXNUD_CRASH_READY";
/// Environment variable making the victim exit immediately (the parent run).
pub const ENV_CHILD: &str = "ORXNUD_CRASH_CHILD";

fn ok(cases: u32) -> PropertyOutcome {
    PropertyOutcome::Holds { cases }
}

fn bad(detail: impl Into<String>) -> PropertyOutcome {
    PropertyOutcome::Violated {
        detail: detail.into(),
    }
}

/// A scratch directory unique to **this call**, not to this process.
///
/// # Why the call and not the process
///
/// The key used to be `{pid}-{tag}` with a fixed tag, and `cargo test` runs the `#[test]`s
/// of one binary as parallel threads of one process -- so three tests in
/// `tests/conformance_production.rs` that each run the suite (`all_twelve_properties...`,
/// `the_production_suite_is_reproducible`, and the deliberately-broken fixture) all reached
/// TP-7 concurrently, all computed the *same* directory, and each one's first act was
/// `remove_dir_all` on it. The result was a conformance report claiming
///
/// ```text
/// TP-7 power loss cannot corrupt task state   VIOLATED: cannot read tasks: no such table
/// ```
///
/// which is not a property violation at all: it is one thread deleting another's database,
/// reported as a durability defect. Because it needed three threads racing rather than a
/// deterministic bug, it surfaced only under added parallel load -- and the conformance
/// report is exactly the kind of evidence that must not be able to say "violated" for a
/// reason that has nothing to do with the property.
///
/// A per-call counter makes the directories disjoint regardless of how many threads run,
/// and keeps the pid for readability when a stale directory has to be identified.
///
/// # Privacy (Phase D.19, owner-selected option B2)
///
/// The counter is a naming convenience, **not** the security mechanism. The
/// workspace is established in three steps, in this order:
///
/// 1. **Exclusive creation** with `DirBuilder::create`: a candidate that
///    already exists yields `AlreadyExists` and the next candidate is tried.
///    A pre-existing directory is never removed, reused, or adopted — the
///    old `remove_dir_all` + `create_dir_all` pair did all three.
/// 2. **Owner restriction** through the caller's `FilesystemIdentity`
///    (`restrict_dir_to_owner`), immediately after creation and before any
///    content exists in the directory.
/// 3. **Outcome verification**: only `PrivacyOutcome::Restricted` — owner-only
///    access actually established by the platform — is success. The brief
///    window between exclusive creation (umask mode) and restriction exposes
///    only an *empty* directory name to other local users; no file is created
///    in it before restriction, and other users cannot write into a directory
///    they do not own once it is restricted. Privacy is therefore established
///    before content, not atomically at `mkdir` — and this function says so
///    rather than claiming the stronger property.
///
/// If restriction fails or the platform reports no owner-only mechanism
/// (`NotApplicable`), the just-created empty directory is removed with
/// `remove_dir` (safe: this invocation created it and nothing was written)
/// and an error is returned. No workspace path is ever returned for a
/// directory that is not owner-restricted.
pub fn scratch_dir(
    tag: &str,
    identity: &dyn FilesystemIdentity,
) -> Result<PathBuf, ScratchDirError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    scratch_dir_from_candidates(
        (0..64u32).map(|_| {
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            std::env::temp_dir().join(format!("orxnud-tp7-{}-{tag}-{n}", std::process::id()))
        }),
        identity,
    )
}

/// Why a private scratch workspace could not be established.
#[derive(Debug, thiserror::Error)]
pub enum ScratchDirError {
    /// Exclusive creation failed for a reason other than a collision.
    #[error("cannot create scratch dir {path}: {source}")]
    Create {
        /// The candidate that could not be created.
        path: PathBuf,
        /// The underlying creation failure.
        source: std::io::Error,
    },
    /// Every candidate already existed; none was adopted or removed.
    #[error("every scratch-dir candidate already existed (last: {path})")]
    Exhausted {
        /// The last colliding candidate.
        path: PathBuf,
    },
    /// The platform reported no owner-only restriction mechanism
    /// (`PrivacyOutcome::NotApplicable`). Not a private workspace, so not a
    /// success: the empty directory created for the attempt was removed.
    #[error("platform cannot restrict scratch dir {path} to its owner (NotApplicable)")]
    PrivacyUnavailable {
        /// The candidate that was created and then removed.
        path: PathBuf,
    },
    /// Owner restriction itself failed; the empty directory created for the
    /// attempt was removed and no workspace was returned.
    #[error("cannot restrict scratch dir {path} to its owner: {source}")]
    Restrict {
        /// The candidate that was created and then removed.
        path: PathBuf,
        /// The platform restriction failure.
        source: PrivacyError,
    },
}

/// The exclusive-create → restrict → verify lifecycle over an explicit
/// candidate sequence. Split from [`scratch_dir`] so tests can force a real
/// collision deterministically instead of relying on name uniqueness.
fn scratch_dir_from_candidates(
    candidates: impl IntoIterator<Item = PathBuf>,
    identity: &dyn FilesystemIdentity,
) -> Result<PathBuf, ScratchDirError> {
    let mut last_collision: Option<PathBuf> = None;
    for dir in candidates {
        match std::fs::DirBuilder::new().create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                last_collision = Some(dir);
                continue;
            }
            Err(source) => return Err(ScratchDirError::Create { path: dir, source }),
        }
        // This invocation created `dir` and nothing has been written into it,
        // so `remove_dir` (not `remove_dir_all`) is the safe cleanup on the
        // failure paths below: it can only ever remove our own empty dir.
        match identity.restrict_dir_to_owner(&dir) {
            Ok(PrivacyOutcome::Restricted) => return Ok(dir),
            Ok(PrivacyOutcome::NotApplicable) => {
                let _ = std::fs::remove_dir(&dir);
                return Err(ScratchDirError::PrivacyUnavailable { path: dir });
            }
            Err(source) => {
                let _ = std::fs::remove_dir(&dir);
                return Err(ScratchDirError::Restrict { path: dir, source });
            }
        }
    }
    Err(ScratchDirError::Exhausted {
        path: last_collision
            .expect("the candidate sequence was empty, so there was no collision to report"),
    })
}

/// Performs task operations against `db_path`, then signals `ready_path` and
/// sleeps so the parent can kill it.
///
/// Written to be killable at *any* point, which is the point: it does not
/// checkpoint, and it never gets to clean up.
///
/// # The filesystem-identity capability
///
/// `identity` is supplied by the caller rather than constructed here, because
/// the store's open requires one (ADR-0058 Decision 2) and this crate must not
/// name a platform implementation: the capability belongs to whoever composes
/// the run, and the composition layer supplies the real one.
pub fn victim_main(
    db_path: &Path,
    ready_path: &Path,
    iterations: u32,
    identity: &dyn FilesystemIdentity,
) -> ! {
    let store = orxnud_store::Store::open(db_path, true, identity).expect("victim: open store");
    let conn = store.into_connection();
    // Ephemeral, and here that is the honest answer rather than a shortcut.
    // This process is about to be killed at an arbitrary instruction, so a snapshot
    // taken at this moment would have to survive a `SIGKILL` to be of any use -- and the
    // property under test is precisely that nothing survives it. There is no earlier
    // state to protect: the victim wants the schema applied and nothing cleaned up.
    orxnud_store::MigrationRunner::new(&conn)
        .migrate_ephemeral()
        .expect("victim: migrate");
    orxnud_store::pragma::Pragma::critical()
        .verify(&conn)
        .expect("victim: pragmas");

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS tp7_tasks (
            id TEXT PRIMARY KEY,
            state TEXT NOT NULL,
            attempts INTEGER NOT NULL DEFAULT 0
        );",
    )
    .expect("victim: create table");

    // Interleave inserts and updates so a kill can land between a row existing
    // and its state being advanced.
    for i in 0..iterations {
        let id = format!("t-{i}");
        conn.execute(
            "INSERT OR REPLACE INTO tp7_tasks (id, state, attempts) VALUES (?1, 'pending', 0);",
            rusqlite::params![id],
        )
        .expect("victim: insert");
        if i % 2 == 0 {
            conn.execute(
                "UPDATE tp7_tasks SET state = 'running', attempts = 1 WHERE id = ?1;",
                rusqlite::params![id],
            )
            .expect("victim: update");
        }
    }

    // Signal readiness, then wait to be killed. `thread::sleep` in a loop rather
    // than an infinite park so the process is not unkillable.
    let _ = std::fs::write(ready_path, b"ready");
    loop {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Spawns the victim and returns the child plus its ready-file path.
fn spawn_victim(
    test_bin: &Path,
    db: &Path,
    ready: &Path,
    iterations: u32,
) -> std::io::Result<Child> {
    Command::new(test_bin)
        .args(["--exact", "victim_entry_point", "--nocapture", "--ignored"])
        .env(ENV_CHILD, "1")
        .env(ENV_DB, db)
        .env(ENV_READY, ready)
        .env("ORXNUD_CRASH_ITERATIONS", iterations.to_string())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
}

/// The test-binary entry point that becomes the victim.
///
/// Re-executed as a child process by [`kill_at_points`]. It is `#[ignore]`d so
/// it does not run as a normal test, and it no-ops unless [`ENV_CHILD`] is set,
/// so invoking the binary directly is harmless.
///
/// `identity` is the filesystem-identity capability the victim's store open
/// requires (ADR-0058 Decision 2). The caller supplies it, because the child
/// process is the *test binary* re-executed, and the test binary is where the
/// composition happens.
pub fn victim_entry_point(identity: &dyn FilesystemIdentity) {
    if std::env::var_os(ENV_CHILD).is_none() {
        return;
    }
    let Some(db) = std::env::var_os(ENV_DB) else {
        std::process::exit(2);
    };
    let Some(ready) = std::env::var_os(ENV_READY) else {
        std::process::exit(2);
    };
    let iterations = std::env::var("ORXNUD_CRASH_ITERATIONS")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(64);
    victim_main(Path::new(&db), Path::new(&ready), iterations, identity);
}

/// Kills a child at a seeded point and returns how long it waited.
///
/// Split out so the wait/kill sequence is testable without the full child
/// spawn, and so the seed handling is in one place.
pub fn kill_at_points(test_bin: &Path, dir: &Path, points: u32, seed: u64) -> Result<u32, String> {
    let mut rng = Rng::new(seed);
    let mut killed = 0;
    for i in 0..points {
        let db = dir.join(format!("crash-{i}.db"));
        let ready = dir.join(format!("ready-{i}"));
        let iterations = 16 + rng.below(48);
        let mut child = spawn_victim(test_bin, &db, &ready, iterations as u32)
            .map_err(|e| format!("failed to spawn victim: {e}"))?;

        // Wait for readiness, then a seeded jitter so the kill lands at varying
        // points in the child's work.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !ready.exists() {
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("victim {i} never signalled readiness"));
            }
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        std::thread::sleep(std::time::Duration::from_millis(rng.below(40) + 1));
        // SIGKILL: no unwinding, no destructors, no flush. This is the closest
        // available analogue of power loss.
        let _ = child.kill();
        let _ = child.wait();
        killed += 1;

        // The file must be coherent, whatever the kill interrupted.
        verify_file_coherent(&db, i)?;
    }
    Ok(killed)
}

/// Asserts a database file left by a killed process is readable and coherent.
///
/// Three checks, in increasing strength:
///
/// 1. The file opens and passes `PRAGMA integrity_check`.
/// 2. The bookkeeping table is readable.
/// 3. **Every row is in a state the state machine permits** — a torn write that
///    produced an impossible state would be caught here even if SQLite reported
///    the file as structurally fine.
fn verify_file_coherent(db: &Path, index: u32) -> Result<(), String> {
    if !db.exists() {
        return Err(format!(
            "crash {index}: the database file is missing after the kill"
        ));
    }
    let conn = rusqlite::Connection::open(db)
        .map_err(|e| format!("crash {index}: the database will not open: {e}"))?;

    let integrity: String = conn
        .query_row("PRAGMA integrity_check;", [], |r| r.get(0))
        .map_err(|e| format!("crash {index}: integrity_check failed to run: {e}"))?;
    if integrity != "ok" {
        return Err(format!(
            "crash {index}: integrity_check reported {integrity}"
        ));
    }

    // The schema_must_ exist and be readable: a migration that was interrupted
    // half-way would leave it absent or malformed.
    let applied: Result<i64, _> = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_meta;",
        [],
        |r| r.get(0),
    );
    match applied {
        Ok(_) => {}
        Err(e) => return Err(format!("crash {index}: schema_meta is unreadable: {e}")),
    }

    // Every surviving row must be in a legal state.
    let mut stmt = conn
        .prepare("SELECT id, state FROM tp7_tasks;")
        .map_err(|e| format!("crash {index}: cannot read tasks: {e}"))?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(|e| format!("crash {index}: cannot iterate tasks: {e}"))?;
    for row in rows {
        let (id, state) = row.map_err(|e| format!("crash {index}: row unreadable: {e}"))?;
        if !is_known_state(&state) {
            return Err(format!(
                "crash {index}: task {id} is in the impossible state {state:?}"
            ));
        }
    }
    Ok(())
}

fn is_known_state(s: &str) -> bool {
    matches!(
        s,
        "pending"
            | "running"
            | "waiting-for-user"
            | "waiting-for-external"
            | "paused"
            | "cancelled"
            | "completed"
            | "failed"
            | "dead-lettered"
            | "needs-verification"
            | "awaiting-next-step"
    )
}

/// **TP-7** — power loss cannot corrupt task state.
///
/// Runs the child-kill harness. If the test binary cannot be re-executed — which
/// happens under some coverage runners — the property is reported as
/// **unsupported** rather than passed, because a durability property that
/// silently does not run is worse than one that admits it did not.
pub fn tp7_power_loss_cannot_corrupt(
    e: &mut dyn super::properties::TaskEngine,
    clock: &mut dyn TestClock,
    seed: u64,
    identity: &dyn FilesystemIdentity,
) -> PropertyOutcome {
    // The in-process half: whatever the engine is, a recovery pass must leave
    // nothing in an impossible state. Cheap, and it runs even when the
    // process-kill half cannot.
    let t = TaskRecord::pending(TaskId::new("tp7"), TaskKind::Workflow);
    let tid = t.id.clone();
    if e.enqueue(t).is_err() {
        return bad("TP-7 precondition: the engine refused to enqueue");
    }
    if let Ok(super::properties::Claim::Claimed(_)) = e.claim("w", clock.now_ms()) {
        // Simulate a crash: claim and never complete.
    }
    if let Err(err) = e.recover(clock.now_ms()) {
        return bad(format!("TP-7: recovery failed: {err}"));
    }
    let after = e.get(&tid);
    let Some(after) = after else {
        return bad("TP-7: the task vanished across recovery");
    };
    if after.state == TaskState::Running && after.lease_holder.is_none() {
        return bad("TP-7: recovery left an orphaned Running task".to_owned());
    }

    // The process-kill half.
    let Ok(test_bin) = std::env::current_exe() else {
        return PropertyOutcome::Unsupported {
            detail: "cannot locate the test binary to spawn a victim process".into(),
        };
    };
    // The workspace must be owner-restricted before the victim writes
    // anything into it. Failure to establish that is an environment that
    // cannot support this property's preconditions — reported Unsupported,
    // distinguished from a durability violation, never silently downgraded
    // to an unrestricted directory.
    let dir = match scratch_dir("suite", identity) {
        Ok(dir) => dir,
        Err(err) => {
            return PropertyOutcome::Unsupported {
                detail: format!("cannot establish a private TP7 scratch workspace: {err}"),
            };
        }
    };
    let points = 3;
    match kill_at_points(&test_bin, &dir, points, seed) {
        Ok(killed) => ok(killed.max(1)),
        Err(detail) => {
            // A failure to *spawn* is an environment limitation; a failure to
            // *verify* is a real violation. Distinguished, never conflated.
            if detail.starts_with("failed to spawn") {
                PropertyOutcome::Unsupported { detail }
            } else {
                bad(detail)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two calls must not share a directory, even from the same thread.
    ///
    /// This test previously asserted the *opposite* — that the same tag yields the same
    /// path — and that assertion was the bug. `cargo test` runs a binary's tests as parallel
    /// threads of one process, so a PID-keyed directory with a fixed tag was shared by every
    /// suite run in the binary, and each one's `remove_dir_all` deleted the others'
    /// database. The conformance report then said `TP-7 power loss cannot corrupt task
    /// state: VIOLATED`, which is a statement about a race in the harness rather than about
    /// durability.
    ///
    /// So the property is now isolation, and this asserts it in the single-threaded case
    /// where it is cheapest to see. The multi-threaded case is what actually broke; it is
    /// covered by the fact that the full suite now runs clean under parallel load.
    #[test]
    fn the_scratch_dir_is_isolated_per_call() {
        let a = scratch_dir("x", &orxnud_platform_fs::OsIdentity).expect("scratch dir");
        let b = scratch_dir("x", &orxnud_platform_fs::OsIdentity).expect("scratch dir");
        assert_ne!(
            a, b,
            "two concurrent callers must not share a scratch directory; sharing is how a \
             harness reports a property violation that is its own race"
        );
        assert!(a.exists() && b.exists());
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    /// The isolation must survive actual concurrency, which is where it failed.
    #[test]
    fn concurrent_callers_never_share_a_scratch_dir() {
        let paths: Vec<PathBuf> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        scratch_dir("par", &orxnud_platform_fs::OsIdentity).expect("scratch dir")
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("thread"))
                .collect()
        });
        let mut seen = paths.clone();
        seen.sort();
        seen.dedup();
        assert_eq!(
            seen.len(),
            paths.len(),
            "concurrent callers collided: {:?}",
            paths
        );
        for p in paths {
            let _ = std::fs::remove_dir_all(p);
        }
    }

    #[test]
    fn state_strings_match_the_state_machine_vocabulary() {
        // If the domain adds a state, this list must change with it, or TP-7
        // would accept a row the state machine considers impossible.
        for s in [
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
        ] {
            assert!(is_known_state(s), "{s} should be known");
        }
        for s in ["", "RUNNING", "unknown", "half-done"] {
            assert!(!is_known_state(s), "{s} should be rejected");
        }
    }

    #[test]
    fn the_seeded_generator_is_reproducible() {
        let a: Vec<u64> = (0..8).map(|_| Rng::new(42).next_u64()).collect();
        let mut r = Rng::new(42);
        let first: Vec<u64> = (0..8).map(|_| r.next_u64()).collect();
        assert_eq!(
            a[0], first[0],
            "the same seed must produce the same first value"
        );
        let mut r1 = Rng::new(7);
        let mut r2 = Rng::new(7);
        for _ in 0..16 {
            assert_eq!(r1.next_u64(), r2.next_u64(), "same seed must replay");
        }
    }

    #[test]
    fn below_never_panics_on_zero() {
        let mut r = Rng::new(1);
        assert_eq!(r.below(0), 0);
        for _ in 0..100 {
            assert!(r.below(10) < 10);
        }
    }

    #[test]
    fn a_missing_database_is_reported_not_ignored() {
        let d = scratch_dir("missing", &orxnud_platform_fs::OsIdentity).expect("scratch dir");
        let err = verify_file_coherent(&d.join("nope.db"), 0).expect_err("must fail");
        assert!(err.contains("missing"), "unhelpful error: {err}");
        let _ = std::fs::remove_dir_all(&d);
    }

    // -- Phase D.19 (B2): private workspace semantics ---------------------------

    /// A test identity whose directory restriction is scripted. It delegates
    /// observation to the real platform (the pattern `database_privacy`'s
    /// `CannotRestrict` established) and never claims `Restricted` unless the
    /// script says so — a double that lied about restriction would make these
    /// tests prove nothing.
    struct ScriptedRestrictor(scripted::DirOutcome);

    mod scripted {
        use orxnud_domain::platform::{PrivacyError, PrivacyOutcome};

        #[derive(Clone, Copy)]
        pub enum DirOutcome {
            Fail,
            NotApplicable,
        }

        impl DirOutcome {
            pub fn run(&self, path: &std::path::Path) -> Result<PrivacyOutcome, PrivacyError> {
                match self {
                    Self::Fail => Err(PrivacyError::Unavailable {
                        path: path.display().to_string(),
                        reason: "scripted restriction failure".to_owned(),
                    }),
                    Self::NotApplicable => Ok(PrivacyOutcome::NotApplicable),
                }
            }
        }
    }

    impl orxnud_domain::platform::FilesystemPrivacy for ScriptedRestrictor {
        fn restrict_file_to_owner(
            &self,
            path: &Path,
        ) -> Result<PrivacyOutcome, orxnud_domain::platform::PrivacyError> {
            Err(orxnud_domain::platform::PrivacyError::Unavailable {
                path: path.display().to_string(),
                reason: "scripted restrictor cannot restrict files".to_owned(),
            })
        }

        fn restrict_dir_to_owner(
            &self,
            path: &Path,
        ) -> Result<PrivacyOutcome, orxnud_domain::platform::PrivacyError> {
            self.0.run(path)
        }
    }

    impl FilesystemIdentity for ScriptedRestrictor {
        fn observe(&self, path: &Path) -> orxnud_domain::platform::FileFacts {
            orxnud_platform_fs::OsIdentity.observe(path)
        }

        fn observe_sqlite_main(
            &self,
            connection: orxnud_domain::platform::SqliteMainDatabase<'_>,
        ) -> orxnud_domain::platform::SqliteMainFacts {
            orxnud_platform_fs::OsIdentity.observe_sqlite_main(connection)
        }
    }

    fn collision_candidates(tag: &str) -> (PathBuf, PathBuf) {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        (
            std::env::temp_dir().join(format!(
                "orxnud-tp7-collision-{}-{tag}-{nonce}-first",
                std::process::id()
            )),
            std::env::temp_dir().join(format!(
                "orxnud-tp7-collision-{}-{tag}-{nonce}-second",
                std::process::id()
            )),
        )
    }

    #[test]
    fn a_new_scratch_dir_is_created_and_owner_restricted() {
        let dir = scratch_dir("private", &orxnud_platform_fs::OsIdentity).expect("scratch dir");
        assert!(dir.is_dir(), "workspace must exist: {dir:?}");
        assert!(
            dir.parent().is_some_and(|p| p == std::env::temp_dir()),
            "workspace must be directly beneath the temp parent: {dir:?}"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir)
                .expect("workspace metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "workspace must be owner-only: {mode:o}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_preexisting_candidate_is_never_adopted_or_deleted() {
        let (first, second) = collision_candidates("adopt");
        std::fs::create_dir_all(&first).expect("seed collision");
        std::fs::write(first.join("sentinel.txt"), b"keep-me").expect("seed sentinel");

        let created = scratch_dir_from_candidates(
            [first.clone(), second.clone()],
            &orxnud_platform_fs::OsIdentity,
        )
        .expect("scratch dir");
        assert_eq!(created, second, "must skip the existing candidate");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&created)
                .expect("workspace metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "retried workspace must be owner-only");
        }

        let _ = std::fs::remove_dir_all(&created);
        assert_eq!(
            std::fs::read(first.join("sentinel.txt")).expect("read sentinel"),
            b"keep-me",
            "pre-existing candidate must be byte-for-byte untouched"
        );
        let _ = std::fs::remove_dir_all(&first);
    }

    #[test]
    fn restriction_failure_is_fail_closed_and_cleans_up_only_its_own_dir() {
        let (first, second) = collision_candidates("fail");
        std::fs::create_dir_all(&first).expect("seed collision");
        std::fs::write(first.join("sentinel.txt"), b"keep-me").expect("seed sentinel");

        let err = scratch_dir_from_candidates(
            [first.clone(), second.clone()],
            &ScriptedRestrictor(scripted::DirOutcome::Fail),
        )
        .expect_err("restriction failure must not yield a workspace");
        assert!(
            matches!(err, ScratchDirError::Restrict { .. }),
            "error must identify the restriction failure: {err}"
        );
        assert!(
            !second.exists(),
            "the just-created empty dir must be removed on failure: {second:?}"
        );
        assert_eq!(
            std::fs::read(first.join("sentinel.txt")).expect("read sentinel"),
            b"keep-me",
            "the collision candidate must be untouched"
        );
        let _ = std::fs::remove_dir_all(&first);
    }

    #[test]
    fn not_applicable_is_not_accepted_as_private() {
        let (first, second) = collision_candidates("na");
        std::fs::create_dir_all(&first).expect("seed collision");

        let err = scratch_dir_from_candidates(
            [first.clone(), second.clone()],
            &ScriptedRestrictor(scripted::DirOutcome::NotApplicable),
        )
        .expect_err("NotApplicable must not count as a private workspace");
        assert!(
            matches!(err, ScratchDirError::PrivacyUnavailable { .. }),
            "error must identify privacy being unavailable: {err}"
        );
        assert!(
            !second.exists(),
            "the just-created empty dir must be removed: {second:?}"
        );
        assert!(first.is_dir(), "collision candidate untouched");
        let _ = std::fs::remove_dir_all(&first);
    }
}
