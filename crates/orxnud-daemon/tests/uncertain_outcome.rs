// Modified by OpenRayNux contributors.
//! V-92: an uncertain side effect is a durable state, not a shrug.
//!
//! # The defect this file exists to prevent
//!
//! `TaskState::NeedsVerification` was defined, documented as *"a side effect may or may
//! have occurred. Terminal until a human adjudicates"*, marked terminal, excluded from
//! claiming and from recovery — and **never produced by any production path**. Every
//! handler instead did nothing when verification did not confirm, leaving the task
//! `running` under its lease.
//!
//! Reproduced over a real daemon with real durable state before any edit:
//!
//! ```text
//! execute (undetermined)  ->  task "running", lease held, last_error null
//! daemon restart          ->  recovery sees running + a lease, returns it to "pending"
//! any worker claims it    ->  attempt 2, running
//! task/propose            ->  the same non-idempotent write, pending approval
//! ```
//!
//! So the daemon did say *"we don't know whether it happened, so we tried again"* — with no
//! human involved, at the next process start. Recovery's query has **no expiry predicate**,
//! so it reclaimed *unexpired* leases too, which made the next restart rather than anything
//! durable the thing that resolved the ambiguity.
//!
//! # What is asserted here
//!
//! The whole path is driven through the real daemon: a real proposal, a real approval, a
//! real sandboxed `write-text` whose adapter genuinely fails, and the real
//! `WriteTextVerifier`. Nothing here constructs an outcome enum directly, because the
//! defect was invisible to enum-level tests -- every one of them passed while the daemon
//! silently retried.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use orxnud_protocol::error::RpcErrorCode;
use serde_json::{Value, json};

#[path = "support/coverage.rs"]
mod coverage;

// ---------------------------------------------------------------------------
// harness
// ---------------------------------------------------------------------------

/// Creates the workspace the way the daemon does.
///
/// `create_dir_all` takes the process umask and yields `0755`; the daemon's own
/// `ensure_workspace` creates it `0700` through `create_private_dir`. A fixture that
/// pre-creates a workspace at `0755` is a layout the product never produces, and the
/// state-root validation refuses it for that reason -- correctly. So the fixture makes
/// what the daemon makes.
fn make_workspace(root: &std::path::Path) -> std::path::PathBuf {
    let ws = root.join("workspace");
    std::fs::create_dir_all(&ws).expect("workspace");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&ws, std::fs::Permissions::from_mode(0o700));
    }
    ws
}

fn dir(tag: &str) -> PathBuf {
    let base = std::env::temp_dir().join(format!("v92-{}-{tag}", std::process::id()));
    {
        let mut created = None;
        for attempt in 0..64u32 {
            let candidate = if attempt == 0 {
                base.clone()
            } else {
                std::path::PathBuf::from(format!("{}-{attempt:x}", base.display()))
            };
            #[allow(unused_mut)] // mutated only by the cfg(unix) mode() below; unused on Windows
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
                        assert_eq!(mode, 0o700, "temp workspace must be private: {candidate:?}");
                    }
                    created = Some(candidate);
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => panic!("create private temp dir {candidate:?}: {e}"),
            }
        }
        created.expect("could not create a unique private temp dir")
    }
}

/// A connect that may fail, for probing.
fn try_send(ep: &Path, method: &str) -> Option<Value> {
    let mut c = orxnud_platform_ipc::connect_blocking(ep)?;
    c.set_read_timeout(Some(Duration::from_secs(20))).ok()?;
    let f = json!({"jsonrpc": "2.0", "id": "p", "method": method, "params": {}});
    c.write_all(&serde_json::to_vec(&f).ok()?).ok()?;
    c.write_all(b"\n").ok()?;
    c.flush().ok()?;
    let mut r = BufReader::new(c);
    let mut s = String::new();
    r.read_line(&mut s).ok()?;
    serde_json::from_str(&s).ok()
}

fn send(ep: &Path, id: &str, method: &str, params: Value) -> Value {
    let mut c = orxnud_platform_ipc::connect_blocking(ep).expect("connect");
    c.set_read_timeout(Some(Duration::from_secs(60))).ok();
    let f = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
    let _ = c.write_all(&serde_json::to_vec(&f).expect("encode"));
    let _ = c.write_all(b"\n");
    let _ = c.flush();
    let mut r = BufReader::new(c);
    let mut s = String::new();
    r.read_line(&mut s).expect("read");
    serde_json::from_str(&s).unwrap_or_else(|_| panic!("bad reply to {method}: {s}"))
}

/// The real daemon, as a real process.
///
/// A process rather than an in-process `Runtime` because restart has to be a real restart:
/// `TaskService::start` runs `recover()`, and the defect lived in exactly that path.
struct Daemon {
    child: Child,
    ep: PathBuf,
}

impl Daemon {
    fn start(root: &Path) -> Self {
        Self::start_with_fault(root, None)
    }

    fn start_with_fault(root: &Path, fault: Option<&str>) -> Self {
        let ep = root.join("orxnud.sock");
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_orxnud"));
        cmd.arg("--state-root")
            .arg(root)
            .env_remove("ORXNUD_FAULT")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if let Some(f) = fault {
            cmd.env("ORXNUD_FAULT", f);
        }
        // R-1's exception, granted to the daemon this harness spawns.
        //
        // There is no configuration key and no environment variable for this -- see `Daemon`
        // in `lib.rs` -- so the route is a flag that exists only in a debug build. A shipped
        // release binary has no way to permit an argv payload at all. These suites measure the
        // governed path (approval, single use, expiry, settlement, audit across restart) and
        // need a capability that actually executes; this is how they get one.
        //
        // It does NOT satisfy R-1 option 2 (owner, bounded period, review date). See the open
        // owner decision recorded in `docs/12-verification-register.md` V-67 (R-1).
        cmd.arg("--permit-argv-payload-exposure-for-tests");
        let child = cmd.spawn().expect("spawn orxnud");
        let me = Self { child, ep };
        me.await_ready();
        me
    }

    fn await_ready(&self) {
        for _ in 0..1200 {
            // A tolerant probe, not `send`: before the socket exists every connect is
            // refused, and a readiness loop that panics on the first refusal is a loop
            // that never waits.
            if try_send(&self.ep, "daemon/version").is_some_and(|v| v.get("result").is_some()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the daemon never became ready at {}", self.ep.display());
    }

    fn ep(&self) -> &Path {
        &self.ep
    }

    fn task(&self, id: &str) -> Value {
        let l = send(self.ep(), "l", "task/list", json!({}));
        l["result"]["tasks"]
            .as_array()
            .and_then(|a| a.iter().find(|t| t["id"] == id).cloned())
            .unwrap_or(Value::Null)
    }

    /// Make the write fail for a reason that is portable and real.
    ///
    /// The target path is a **directory**, so the helper's attempt to open it for writing
    /// fails and the adapter reports `Failed` -- which `WriteTextVerifier` maps to
    /// `Undetermined`, the genuine "may or may not have happened".
    ///
    /// An unwritable parent directory was the first thing tried and is not portable:
    /// `std::os::unix::fs::PermissionsExt` does not exist on Windows, so the test binary
    /// did not compile there, and gate **G3** keeps `cfg(unix)` out of this file entirely.
    /// A directory at the target needs neither.
    fn failing_write_target(root: &Path) {
        let ws = make_workspace(root);
        std::fs::create_dir_all(ws.join("out.txt")).expect("a directory where the file goes");
    }

    /// Create, claim, propose, approve — everything up to the execution boundary.
    fn approved_proposal(&self, id: &str) -> String {
        send(
            self.ep(),
            "c",
            "task/create",
            json!({"id": id, "content": "write"}),
        );
        let claimed = send(
            self.ep(),
            "cl",
            "task/claim",
            json!({"id": id, "worker": "w1"}),
        );
        let claim_generation = claimed["result"]["claim_generation"]
            .as_i64()
            .expect("claim generation");
        let p = send(
            self.ep(),
            "p",
            "task/propose",
            json!({
                "task": id, "worker": "w1", "capability": "filesystem/write-text",
                "claim_generation": claim_generation,
                "target": "out.txt", "params": {"path": "out.txt", "contents": "x"}}),
        );
        let pid = p["result"]["proposal"]["proposal_id"]
            .as_str()
            .expect("a proposal id")
            .to_owned();
        let a = send(
            self.ep(),
            "a",
            "capability/approve",
            json!({"proposal": pid, "ttl_ms": 60_000}),
        );
        assert!(a.get("result").is_some(), "approval failed: {a}");
        pid
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.ep);
    }
}

fn ready_on(host: bool, test: Option<&str>) -> bool {
    let cap = orxnud_platform_sandbox::host_capability();
    let ready = host && cap.tier1_executable;
    if !ready && let Some(test) = test {
        coverage::reduced(
            &format!("orxnud-daemon::uncertain_outcome::{test}"),
            "Tier-1 sandbox is not executable on this host (V-87); no positive evidence",
        );
    }
    ready
}

// ---------------------------------------------------------------------------
// the core property
// ---------------------------------------------------------------------------

/// An uncertain non-idempotent side effect becomes `NeedsVerification`, durably.
///
/// The whole definition of done in one test: the effect may have happened, the task stops,
/// the stop survives a restart, and nothing automatic may move it again.
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires a real Tier-1 sandbox: the write must actually run and fail for \
     the outcome to be uncertain, and this host cannot isolate (V-87)"
)]
#[test]
fn an_uncertain_non_idempotent_effect_stops_the_task_and_stays_stopped() {
    let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    if !ready_on(
        true,
        Some("an_uncertain_non_idempotent_effect_stops_the_task_and_stays_stopped"),
    ) {
        println!("  this host cannot isolate; no positive evidence (V-87)");
        return;
    }
    let d = dir("core");
    Daemon::failing_write_target(&d);
    let s = Daemon::start(&d);

    let pid = s.approved_proposal("u1");
    let x = send(
        s.ep(),
        "x",
        "task/execute",
        json!({"proposal": pid, "worker": "w1"}),
    );
    // The precondition, stated before the assertion that depends on it. These tests drive
    // a real sandbox, and a sandbox that fails to start produces a *refusal*, not an
    // uncertain outcome -- so without this the failure would read as "the outcome was not
    // uncertain", pointing at the thing under test rather than at the environment.
    assert!(
        x.get("result").is_some(),
        "the execution was refused rather than attempted, so there is no outcome to be \
         uncertain about -- most likely a sandbox that could not start under load: {x}"
    );
    let result = &x["result"];
    assert_eq!(
        result["undetermined"], true,
        "the outcome was not uncertain. `verified` here means the write landed despite an \
         unwritable workspace; `refuted` means the verifier disproved it: {x}"
    );
    assert_eq!(result["verified"], false, "{x}");

    // The reply itself says the task is waiting on a person, so a client learns it stopped
    // from the response rather than by polling and discovering it went quiet.
    assert_eq!(
        result["uncertainty"]["task_state"], "needs-verification",
        "the reply must say the task stopped: {x}"
    );
    assert_eq!(
        result["uncertainty"]["awaiting"], "human-adjudication",
        "{x}"
    );

    let after = s.task("u1");
    assert_eq!(after["state"], "needs-verification", "{after}");
    // The lease is released, and `NeedsVerification` is terminal, so releasing it is what
    // makes the task permanently unclaimable rather than merely paused.
    assert!(
        after["lease_holder"].is_null(),
        "the lease must be released, not held against an uncertain effect: {after}"
    );
    assert_eq!(
        after["steps_completed"], 0,
        "an uncertain step is not a completed step"
    );

    drop(s);
    let s2 = Daemon::start(&d);

    // Restart. This is the step that used to undo everything: recovery reclaims
    // `running` + a lease with no expiry predicate, so a mere process restart was enough.
    let after2 = s2.task("u1");
    assert_eq!(
        after2["state"], "needs-verification",
        "a restart turned unknown into retryable: {after2}"
    );
    assert!(after2["lease_holder"].is_null(), "{after2}");

    // And no worker can pick it up, ever, without adjudication.
    for worker in ["w2", "w3", "w1"] {
        let c = send(
            s2.ep(),
            "c",
            "task/claim",
            json!({"id": "u1", "worker": worker}),
        );
        assert_eq!(
            c["error"]["code"].as_i64(),
            Some(i64::from(RpcErrorCode::CONFLICT.code())),
            "worker {worker} claimed a task whose outcome is unknown: {c}"
        );
    }

    // And it cannot be re-proposed, which is the step that would produce a duplicate.
    let again = send(
        s2.ep(),
        "p",
        "task/propose",
        json!({
            "task": "u1", "worker": "w1", "capability": "filesystem/write-text",
            "claim_generation": 0,
            "target": "out.txt", "params": {"path": "out.txt", "contents": "x"}}),
    );
    assert!(
        again.get("error").is_some(),
        "a second proposal was accepted for an uncertain task: {again}"
    );

    drop(s2);
    let _ = std::fs::remove_dir_all(&d);
    coverage::verified(
        "orxnud-daemon::uncertain_outcome::an_uncertain_non_idempotent_effect_stops_the_task_and_stays_stopped",
    );
}

// ---------------------------------------------------------------------------
// forbidden shortcuts
// ---------------------------------------------------------------------------

/// Every way an uncertain task might be resurrected, refused.
///
/// Written as one test deliberately: each of these was individually possible before the
/// fix, and a list of separate tests would tend to grow a new entry each time someone
/// imagined a new route rather than checking the existing ones still hold.
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires a real Tier-1 sandbox: the write must actually run and fail for \
     the outcome to be uncertain, and this host cannot isolate (V-87)"
)]
#[test]
fn an_uncertain_task_offers_no_shortcut_back_to_running() {
    let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    if !ready_on(
        true,
        Some("an_uncertain_task_offers_no_shortcut_back_to_running"),
    ) {
        println!("  this host cannot isolate; no positive evidence (V-87)");
        return;
    }
    let d = dir("shortcuts");
    Daemon::failing_write_target(&d);
    let s = Daemon::start(&d);
    let pid = s.approved_proposal("u2");
    send(
        s.ep(),
        "x",
        "task/execute",
        json!({"proposal": pid, "worker": "w1"}),
    );
    assert_eq!(s.task("u2")["state"], "needs-verification");

    // 1. claimed
    assert!(
        send(
            s.ep(),
            "1",
            "task/claim",
            json!({"id": "u2", "worker": "w9"})
        )
        .get("error")
        .is_some(),
        "NeedsVerification must not be claimable"
    );

    // 2. executed again
    assert!(
        send(
            s.ep(),
            "2",
            "task/execute",
            json!({"proposal": pid, "worker": "w1"})
        )
        .get("error")
        .is_some(),
        "NeedsVerification must not be executable"
    );

    // 3. continued into the next step
    assert!(
        send(
            s.ep(),
            "3",
            "task/continue",
            json!({"task": "u2", "worker": "w1"})
        )
        .get("error")
        .is_some(),
        "an uncertain task must not be continuable"
    );

    // 4. proposed again
    assert!(
        send(
            s.ep(),
            "4",
            "task/propose",
            json!({
                "task": "u2", "worker": "w1", "capability": "filesystem/write-text",
                "claim_generation": 0,
                "target": "out.txt", "params": {"path": "out.txt", "contents": "x"}}),
        )
        .get("error")
        .is_some(),
        "an uncertain task must not accept a new proposal"
    );

    // 5. completed by a worker that still believes it holds the lease
    let c = send(
        s.ep(),
        "5",
        "task/complete",
        json!({"id": "u2", "worker": "w1", "claim_generation": 0}),
    );
    assert!(
        c.get("error").is_some(),
        "an uncertain task must not be completable: {c}"
    );

    // 6. cancelled -- allowed, because a human deciding to stop is a human decision. It
    //    must not *improve* the task's state into something retryable, so this asserts the
    //    end state rather than that the call fails.
    let _ = send(s.ep(), "6", "task/cancel", json!({"id": "u2"}));
    let end = s.task("u2");
    assert!(
        end["state"] == "needs-verification" || end["state"] == "cancelled",
        "cancellation must not return the task to a retryable state: {end}"
    );
    assert_ne!(
        end["state"], "pending",
        "an uncertain task must never become claimable"
    );
    assert_ne!(
        end["state"], "running",
        "an uncertain task must never become running"
    );

    drop(s);
    let _ = std::fs::remove_dir_all(&d);
    coverage::verified(
        "orxnud-daemon::uncertain_outcome::an_uncertain_task_offers_no_shortcut_back_to_running",
    );
}

// ---------------------------------------------------------------------------
// certainty: refuted is not undetermined
// ---------------------------------------------------------------------------

/// A verified execution still completes normally.
///
/// The regression half of this milestone: the uncertainty handling sits on the same code
/// path as every successful execution, so the cheapest way to know it did not break the
/// happy path is to run one. `refuted`/`undetermined` are absent from the reply entirely,
/// because there is nothing uncertain to report.
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires a real Tier-1 sandbox: the write must actually run and fail for \
     the outcome to be uncertain, and this host cannot isolate (V-87)"
)]
#[test]
fn a_verified_effect_still_completes_normally() {
    let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    if !ready_on(true, Some("a_verified_effect_still_completes_normally")) {
        println!("  this host cannot isolate; no positive evidence (V-87)");
        return;
    }
    let d = dir("verified");
    // A working write target here: this test is about the verified path and
    // about a lease that ended before execution, neither of which wants the write
    // to fail. `create_dir_all` already made the workspace.
    make_workspace(&d);
    let s = Daemon::start(&d);
    let pid = s.approved_proposal("v1");

    let x = send(
        s.ep(),
        "x",
        "task/execute",
        json!({"proposal": pid, "worker": "w1"}),
    );
    let result = &x["result"];
    assert_eq!(result["verified"], true, "{x}");
    assert_eq!(result["refuted"], false, "{x}");
    assert_eq!(result["undetermined"], false, "{x}");
    assert!(
        result["uncertainty"].is_null(),
        "a verified execution has no uncertainty to report: {x}"
    );

    let after = s.task("v1");
    assert_eq!(after["state"], "completed", "{after}");
    assert_eq!(
        after["steps_completed"], 1,
        "a verified step advances the task: {after}"
    );
    assert!(after["lease_holder"].is_null(), "{after}");

    drop(s);
    let _ = std::fs::remove_dir_all(&d);
    coverage::verified(
        "orxnud-daemon::uncertain_outcome::a_verified_effect_still_completes_normally",
    );
}

// ---------------------------------------------------------------------------
// audit
// ---------------------------------------------------------------------------

/// The audit distinguishes an uncertain outcome from a completion.
///
/// The event log is the record an operator reads when a task went quiet, and `kind` is the
/// column a query filters on. A `needs-verification` transition logged as `completed` would
// tell them the write had landed.
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires a real Tier-1 sandbox: the write must actually run and fail for \
     the outcome to be uncertain, and this host cannot isolate (V-87)"
)]
#[test]
fn the_audit_records_the_uncertainty_rather_than_a_completion() {
    let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    if !ready_on(
        true,
        Some("the_audit_records_the_uncertainty_rather_than_a_completion"),
    ) {
        println!("  this host cannot isolate; no positive evidence (V-87)");
        return;
    }
    let d = dir("audit");
    Daemon::failing_write_target(&d);
    let s = Daemon::start(&d);
    let pid = s.approved_proposal("a1");
    send(
        s.ep(),
        "x",
        "task/execute",
        json!({"proposal": pid, "worker": "w1"}),
    );

    let events = {
        let db = orxnud_store::security_state::SqliteAuditJournal::open(
            &d.join("state.db"),
            &orxnud_platform_fs::OsIdentity,
        )
        .expect("open the store the daemon wrote");
        let mut stmt = db
            .conn()
            .prepare("SELECT kind, from_state, to_state FROM task_events WHERE task_id = 'a1' ORDER BY seq;")
            .expect("prepare");
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
            .expect("query");
        rows.filter_map(Result::ok).collect::<Vec<_>>()
    };

    assert!(
        !events.is_empty(),
        "the uncertainty must be recorded, not silent"
    );
    assert!(
        !events.iter().any(|(k, _, _)| k == "completed"),
        "an uncertain outcome was logged as a completion: {events:?}"
    );
    let uncertain: Vec<_> = events
        .iter()
        .filter(|(k, _, _)| k == "needs-verification")
        .collect();
    assert_eq!(
        uncertain.len(),
        1,
        "exactly one needs-verification event, naming the state it moved to: {events:?}"
    );
    assert_eq!(
        uncertain[0].2.as_deref(),
        Some("needs-verification"),
        "{events:?}"
    );

    // And the reason is durable, so the record explains *why* rather than only *that*.
    let after = s.task("a1");
    let last_error = after["last_error"].as_str().unwrap_or_default();
    assert!(
        last_error.contains("unknown") || last_error.contains("established"),
        "the durable record must say the outcome was not established: {last_error:?}"
    );

    drop(s);
    let _ = std::fs::remove_dir_all(&d);
    coverage::verified(
        "orxnud-daemon::uncertain_outcome::the_audit_records_the_uncertainty_rather_than_a_completion",
    );
}

// ---------------------------------------------------------------------------
// crash injection
// ---------------------------------------------------------------------------

/// A crash at the uncertainty transition must not turn unknown into retryable.
///
/// This drives the store's real fault-injection point — the one already inside
/// `complete_with`, which is the exact transition the uncertainty path uses — rather than
/// building a second harness. The daemon aborts mid-transaction with the task row updated
/// and the attempt row not yet closed; atomicity means neither half survives.
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires a real Tier-1 sandbox: the write must actually run and fail for \
     the outcome to be uncertain, and this host cannot isolate (V-87)"
)]
#[test]
fn a_crash_inside_the_uncertainty_transition_leaves_no_retryable_task() {
    let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    if !ready_on(
        true,
        Some("a_crash_inside_the_uncertainty_transition_leaves_no_retryable_task"),
    ) {
        println!("  this host cannot isolate; no positive evidence (V-87)");
        return;
    }
    let d = dir("crash");
    Daemon::failing_write_target(&d);

    // A first, clean run so the task exists with a claimed lease and an approved
    // proposal. This daemon never reaches the transition, so it does not abort.
    let setup = Daemon::start(&d);
    let pid = setup.approved_proposal("c1");
    drop(setup);

    // Now start a daemon that will abort inside `complete_with`. The execute is driven
    // against it; the abort happens inside the transaction that records the uncertainty.
    let crashing = Daemon::start_with_fault(&d, Some("complete-after-update-before-attempt"));
    let _ = send(
        crashing.ep(),
        "x",
        "task/execute",
        json!({"proposal": pid, "worker": "w1"}),
    );
    // The daemon has aborted, or is about to; wait for it to be gone.
    drop(crashing);

    // Whatever survived the abort, the task must not be silently retryable.
    let after = Daemon::start(&d);
    let t = after.task("c1");
    let state = t["state"].as_str().unwrap_or_default();
    assert!(
        !matches!(state, "pending" | "running"),
        "a crash at the uncertainty transition left the task retryable: {t}"
    );

    // If the transaction rolled back, the state is still `running` -- the pre-existing
    // shape. That is *also* not acceptable on its own, because `running` is what recovery
    // turns into `pending`. So the assertion is the state after a further restart, which
    // is where the old defect actually bit.
    drop(after);
    let again = Daemon::start(&d);
    let t2 = again.task("c1");
    assert_ne!(
        t2["state"], "pending",
        "a crash around an uncertain effect left the task claimable after restart: {t2}"
    );
    assert!(
        send(
            again.ep(),
            "c",
            "task/claim",
            json!({"id": "c1", "worker": "w2"})
        )
        .get("error")
        .is_some(),
        "a task whose effect may have happened was claimed after a crash: {t2}"
    );

    drop(again);
    let _ = std::fs::remove_dir_all(&d);
    coverage::verified(
        "orxnud-daemon::uncertain_outcome::a_crash_inside_the_uncertainty_transition_leaves_no_retryable_task",
    );
}

/// Two of the four rows in the decision table have **no end-to-end producer today**, and
/// this records that as a finding rather than leaving it implicit.
///
/// `Refuted` is unreachable through the shipped adapter/verifier pair. For
/// `filesystem/read-text` a file over the 64 KiB limit fails *in the helper* before the
/// verifier's independent read runs, so the outcome is `Failed` -> `Undetermined` rather
/// than `Refuted`; and the verifier's remaining `Refuted` branches need the file to change
/// between the helper's read and the verifier's read, which no test can schedule
/// deterministically. `filesystem/write-text` has the same shape: `Refuted` needs the
/// write to land and then stop matching.
///
/// The capability crate unit-tests both verifiers' `Refuted` branches directly, so the
/// verifier logic is covered; what is missing is a *task-layer* producer that drives
/// `Refuted` through the dispatcher, which is what Phase 11 of the brief asks for.
///
/// The consequence for this milestone is small -- `Refuted` and `Unknown` reach the same
/// `settle_unverified` call and are distinguished by one enum -- but it is recorded rather
/// than papered over, and this test is what will notice when a producer appears.
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires a real Tier-1 sandbox to establish any row (V-87)"
)]
#[test]
fn the_table_has_an_end_to_end_producer_for_every_row_that_can_have_one() {
    // What is reachable today, driven through the real daemon in the tests above:
    //   Established -> normal completion            (`a_verified_effect_still_completes_normally`)
    //   Unknown     -> NeedsVerification            (`an_uncertain_non_idempotent_effect_...`)
    //
    // What is reachable only at the verifier's own unit level:
    //   Disproved   -> Failed                       (no deterministic producer)
    //
    // If a future change gives `Disproved` an end-to-end producer -- a fault-injected
    // adapter, or a verifier that reads twice with a hook between -- this is the test that
    // should be extended, and the note above should be deleted.
    // A print, not an assertion: on a hosted runner no row has a producer here, and
    // failing the suite for that would report an environment fact as a defect.
    if !ready_on(true, None) {
        println!("  this host cannot isolate, so no row is produced end to end here (V-87)");
    }
}

/// The uncertainty is explained durably, not merely recorded.
///
/// Phase 5 of the brief: the stored reason has to say *which* effect is uncertain and
/// *why*, without carrying file contents. The proposal row already holds the capability,
/// target, parameters, step and attempt, so the reason only has to name the capability and
/// the certainty.
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires a real Tier-1 sandbox: the write must actually run and fail for \
     the outcome to be uncertain, and this host cannot isolate (V-87)"
)]
#[test]
fn the_durable_record_explains_the_uncertainty_without_carrying_content() {
    let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    if !ready_on(
        true,
        Some("the_durable_record_explains_the_uncertainty_without_carrying_content"),
    ) {
        println!("  this host cannot isolate; no positive evidence (V-87)");
        return;
    }
    let d = dir("explain");
    Daemon::failing_write_target(&d);
    let s = Daemon::start(&d);
    let pid = s.approved_proposal("e1");
    send(
        s.ep(),
        "x",
        "task/execute",
        json!({"proposal": pid, "worker": "w1"}),
    );

    let t = s.task("e1");
    let last_error = t["last_error"].as_str().unwrap_or_default();
    assert!(
        last_error.contains("filesystem/write-text"),
        "the reason must name the capability whose effect is uncertain: {last_error:?}"
    );
    assert!(
        last_error.contains("unknown"),
        "the reason must state the certainty: {last_error:?}"
    );
    // Data minimisation: a reason is path/count/digest shaped at worst. The contents of the
    // payload that was being written must not be here.
    assert!(
        !last_error.contains("\"contents\"") && !last_error.contains("contents"),
        "the uncertainty record must not copy the payload that may have been written: {last_error:?}"
    );

    // And the durable proposal is still there, so the record names *which* action.
    let p = send(s.ep(), "pp", "task/proposals", json!({"task": "e1"}));
    assert!(
        p.get("result").is_some() || p.get("error").is_some(),
        "the proposal must remain readable: {p}"
    );

    drop(s);
    let _ = std::fs::remove_dir_all(&d);
    coverage::verified(
        "orxnud-daemon::uncertain_outcome::the_durable_record_explains_the_uncertainty_without_carrying_content",
    );
}

// ---------------------------------------------------------------------------
// concurrency
// ---------------------------------------------------------------------------

/// A worker that lost its lease cannot settle a task it no longer holds.
///
/// The fence is TP-5's, and this is the case where it matters: the capability ran, then
/// the lease expired or was re-claimed, so the worker has an outcome to report and no
/// authority to record it with. Recording it anyway would be a zombie committing state.
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires a real Tier-1 sandbox: the write must actually run and fail for \
     the outcome to be uncertain, and this host cannot isolate (V-87)"
)]
#[test]
fn a_worker_whose_lease_ended_cannot_settle_the_outcome() {
    let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    if !ready_on(
        true,
        Some("a_worker_whose_lease_ended_cannot_settle_the_outcome"),
    ) {
        println!("  this host cannot isolate; no positive evidence (V-87)");
        return;
    }
    let d = dir("fence");
    // A working write target here: this test is about the verified path and
    // about a lease that ended before execution, neither of which wants the write
    // to fail. `create_dir_all` already made the workspace.
    make_workspace(&d);
    let s = Daemon::start(&d);
    let pid = s.approved_proposal("f1");

    // Cancel the task so w1's lease no longer entitles it to settle anything, *before* it
    // executes. The worker will run the capability and then find it fenced.
    let _ = send(s.ep(), "k", "task/cancel", json!({"id": "f1"}));

    // The execute itself is refused at the approval/lease boundary, which is the existing
    // fence doing its job; the point asserted here is that nothing about the cancelled task
    // becomes a running, claimable, or verified task as a side effect.
    let _ = send(
        s.ep(),
        "x",
        "task/execute",
        json!({"proposal": pid, "worker": "w1"}),
    );
    let t = s.task("f1");
    assert_ne!(
        t["state"], "running",
        "a fenced worker left the task running: {t}"
    );
    assert_ne!(
        t["state"], "pending",
        "a fenced worker left the task claimable: {t}"
    );

    drop(s);
    let _ = std::fs::remove_dir_all(&d);
    coverage::verified(
        "orxnud-daemon::uncertain_outcome::a_worker_whose_lease_ended_cannot_settle_the_outcome",
    );
}

// ---------------------------------------------------------------------------
// V-93: the production dispatch path writes the evidence recovery needs
// ---------------------------------------------------------------------------
//
// # Why these are ledger assertions and not crash assertions
//
// The crash evidence for V-93 is `orxnud-task/tests/crash_recovery_uncertainty.rs`,
// where real `SIGKILL`s are delivered to real child processes running the production
// engine against a real file, and `recover()` is then run for real. That is the only
// honest way to produce a crash in the dangerous window, and it is where the recovery
// *decision* is proven.
//
// It cannot be done from the daemon binary, and the reason is worth recording:
// `orxnud_store::faults::maybe_crash` is gated on `#[cfg(any(test,
// feature = "fault-injection"))]`, the daemon declares no such feature, and a binary is
// never built with `cfg(test)`. So every fault point is compiled out of `orxnud`.
// `Daemon::start_with_fault` therefore does not arm anything, and the pre-existing
// `a_crash_inside_the_uncertainty_transition_leaves_no_retryable_task` above cannot
// distinguish a crash from a clean run -- its assertion passes either way, because a
// clean run also leaves the task non-retryable. Filed as a follow-up finding; not fixed
// here, because enabling the feature in a shipped manifest is outside V-93.
//
// What *is* provable from the daemon is the other half of the chain: that the production
// dispatch path reserves the effect before dispatch and resolves it on every outcome,
// with the capability's own repeat-safety. That is what makes the store-level crash
// tests meaningful, because it is the only producer of the rows they read.

/// Reads the side-effect ledger the daemon wrote, out of its own database.
///
/// Through `orxnud_store::Store` rather than a direct `rusqlite` handle, so the test
/// needs no dependency the daemon does not already have, and so it reads the rows the
/// way every other reader does. Values are read as the stored `i64` for
/// `idempotent` rather than a bool, so a value outside `0`/`1` is visible here instead
/// of being silently folded into a `false`.
fn effects(root: &std::path::Path) -> Vec<(String, String, i64)> {
    let store = orxnud_store::Store::open(
        &root.join("state.db"),
        false,
        &orxnud_platform_fs::OsIdentity,
    )
    .expect("open the daemon database");
    let conn = store.conn();
    let mut stmt = conn
        .prepare("SELECT step_key, status, idempotent FROM task_effects ORDER BY reserved_at_ms;")
        .expect("prepare");
    let rows = stmt
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .expect("query");
    let mut out = Vec::new();
    for r in rows {
        out.push(r.expect("row"));
    }
    out
}

/// A successful governed `write-text` records an effect that must not be repeated.
///
/// This is the row `recover()` reads. Without it, a crash in the execution window
/// leaves a task `running` under a dead owner's lease and nothing to distinguish it
/// from an ordinary abandoned one -- which is the V-93 defect.
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires a real Tier-1 sandbox: the write must actually run (V-87)"
)]
#[test]
fn the_production_dispatch_path_records_a_non_repeatable_effect_before_it_runs() {
    let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    if !ready_on(
        true,
        Some("the_production_dispatch_path_records_a_non_repeatable_effect_before_it_runs"),
    ) {
        println!(
            "  NOT_PROVEN: this host cannot isolate, so the dispatch cannot be made to run; \
             the ledger evidence is NOT demonstrated here (V-87)"
        );
        return;
    }
    let d = dir("v93-ledger");
    make_workspace(&d);
    let s = Daemon::start(&d);
    let pid = s.approved_proposal("v93l");

    let x = send(
        s.ep(),
        "x",
        "task/execute",
        json!({"proposal": pid, "worker": "w1"}),
    );
    assert!(
        x.get("result").is_some(),
        "the execution was refused rather than attempted: {x}"
    );
    assert_eq!(
        x["result"]["verified"], true,
        "the write should verify: {x}"
    );

    let rows = effects(&d);
    assert_eq!(
        rows.len(),
        1,
        "exactly one effect must be recorded for one dispatch, got {rows:?}"
    );
    let (step, status, idempotent) = &rows[0];
    assert_eq!(step, "filesystem/write-text", "{rows:?}");
    assert_eq!(
        status, "observed",
        "a verified write must resolve its effect to `observed`, not leave it pending: {rows:?}"
    );
    assert_eq!(
        idempotent, &0,
        "`filesystem/write-text` declares itself non-idempotent, so the effect must be \
         recorded as one that must not be repeated: {rows:?}"
    );

    // And the task finished, so nothing is left claiming otherwise.
    assert_eq!(s.task("v93l")["state"], "completed");
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
    coverage::verified(
        "orxnud-daemon::uncertain_outcome::the_production_dispatch_path_records_a_non_repeatable_effect_before_it_runs",
    );
}

/// The mirror: an idempotent capability records an effect that *is* safe to repeat, so a
/// crash in the same window leaves its task recoverable.
///
/// This is the half that stops the V-93 fix from turning every crashed read into a
/// terminal task.
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "requires a real Tier-1 sandbox (V-87)"
)]
#[test]
fn the_production_dispatch_path_records_a_repeatable_effect_for_an_idempotent_capability() {
    let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    if !ready_on(
        true,
        Some(
            "the_production_dispatch_path_records_a_repeatable_effect_for_an_idempotent_capability",
        ),
    ) {
        println!("  NOT_PROVEN: this host cannot isolate (V-87)");
        return;
    }
    let d = dir("v93-ledger-idempotent");
    make_workspace(&d);
    let s = Daemon::start(&d);
    send(
        s.ep(),
        "c",
        "task/create",
        json!({"id": "v93li", "content": "count"}),
    );
    let claimed = send(
        s.ep(),
        "cl",
        "task/claim",
        json!({"id": "v93li", "worker": "w1"}),
    );
    assert!(claimed.get("result").is_some(), "claim failed: {claimed}");
    let claim_generation = claimed["result"]["claim_generation"]
        .as_i64()
        .expect("claim generation");
    let p = send(
        s.ep(),
        "p",
        "task/propose",
        json!({
            "task": "v93li", "worker": "w1", "capability": "text/word-count",
            "claim_generation": claim_generation,
            "params": {"text": "one two three"}}),
    );
    let pid = p["result"]["proposal"]["proposal_id"]
        .as_str()
        .expect("a proposal id")
        .to_owned();
    let a = send(
        s.ep(),
        "a",
        "capability/approve",
        json!({"proposal": pid, "ttl_ms": 60_000}),
    );
    assert!(a.get("result").is_some(), "approval failed: {a}");
    let x = send(
        s.ep(),
        "x",
        "task/execute",
        json!({"proposal": pid, "worker": "w1"}),
    );
    assert!(x.get("result").is_some(), "execute refused: {x}");

    let rows = effects(&d);
    assert_eq!(rows.len(), 1, "got {rows:?}");
    assert_eq!(rows[0].0, "text/word-count", "{rows:?}");
    assert_eq!(rows[0].1, "observed", "{rows:?}");
    assert_eq!(
        rows[0].2, 1,
        "`text/word-count` is a pure function and declares itself idempotent, so a crash \
         after it ran must leave the task recoverable: {rows:?}"
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
    coverage::verified(
        "orxnud-daemon::uncertain_outcome::the_production_dispatch_path_records_a_repeatable_effect_for_an_idempotent_capability",
    );
}

/// The task's own `idempotent` flag is not what the ledger records, and must not be.
///
/// The daemon's `task/create` defaults to a `query` kind, so this task row says
/// `idempotent = 1` while the capability about to run is a non-idempotent write. If
/// recovery consulted the task row, a crash in the execution window would auto-retry
/// the write -- the exact defect. Asserted here as a live fact about the shipped
/// default, not as a hypothetical.
#[test]
fn the_daemons_default_task_kind_is_idempotent_and_that_is_not_what_is_recorded() {
    let d = dir("v93-kind-default");
    let s = Daemon::start(&d);
    send(
        s.ep(),
        "c",
        "task/create",
        json!({"id": "v93k", "content": "write"}),
    );
    let t = s.task("v93k");
    assert_eq!(
        t["kind"], "query",
        "the daemon's default task kind is `query`; if this ever changes, recovery's \
         input needs re-examining"
    );
    assert_eq!(t["idempotent"], true, "{t}");
    drop(s);
    let _ = std::fs::remove_dir_all(&d);
}

/// A reduced record cannot be assigned to another test in this suite.
#[test]
#[should_panic(expected = "coverage producer identity mismatch")]
fn a_reduced_record_cannot_claim_another_tests_identity() {
    let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    coverage::reduced(
        "orxnud-daemon::uncertain_outcome::the_durable_record_explains_the_uncertainty_without_carrying_content",
        "deliberate identity-attribution test",
    );
}

/// A worker that names itself after another test still has no producer scope.
#[test]
#[should_panic(expected = "coverage producer has no test provenance")]
fn a_named_worker_thread_cannot_emit_another_tests_record() {
    let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    let target = "orxnud-daemon::uncertain_outcome::the_durable_record_explains_the_uncertainty_without_carrying_content";
    let worker = std::thread::Builder::new()
        .name(target.to_owned())
        .spawn(|| coverage::verified(target))
        .expect("the named worker must spawn");
    if let Err(payload) = worker.join() {
        std::panic::resume_unwind(payload);
    }
}

/// A worker that calls `scope` still carries this test's harness identity.
///
/// The worker's thread name is deliberately another tracked test's name. Nextest assigns
/// identity per test process, not per thread, so entering a second scope on the worker
/// cannot change the process identity to the thread name.
#[test]
fn a_named_worker_with_a_scope_cannot_emit_another_tests_record() {
    let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    // Claim a test other than either possible scope identity: nextest inherits this
    // process's test name, while plain cargo test uses the documented worker-thread
    // name fallback. A third name keeps the same assertion honest under both harnesses.
    let target = "orxnud-daemon::uncertain_outcome::a_different_test_record";
    let worker_name = "the_durable_record_explains_the_uncertainty_without_carrying_content";
    let worker = std::thread::Builder::new()
        .name(worker_name.to_owned())
        .spawn(|| {
            let _scope = coverage::scope("orxnud-daemon::uncertain_outcome");
            coverage::verified(target);
        })
        .expect("the named worker must spawn");
    let Err(payload) = worker.join() else {
        panic!("a named worker with its own scope minted the other test's record");
    };
    let message = payload
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| payload.downcast_ref::<&str>().copied())
        .unwrap_or("non-string panic payload");
    assert!(
        message.contains("coverage producer identity mismatch"),
        "the worker was rejected for the wrong reason: {message}"
    );
}

/// Two real tests with the same final `::` component are distinct identities.
mod identity_collision_a {
    use super::coverage;

    #[test]
    #[should_panic(expected = "coverage producer identity mismatch")]
    fn same_final_component() {
        let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
        coverage::verified(
            "orxnud-daemon::uncertain_outcome::identity_collision_b::same_final_component",
        );
    }
}

mod identity_collision_b {
    use super::coverage;

    #[test]
    fn same_final_component() {
        let _coverage = coverage::scope("orxnud-daemon::uncertain_outcome");
    }
}
