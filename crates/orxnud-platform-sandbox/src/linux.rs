// Modified by OpenRayNux contributors.
//! The Linux backend: `bubblewrap`, namespaces, and what they actually guarantee.
//!
//! # What this backend provides, precisely
//!
//! Everything below was measured on the Phase 4 host (Fedora 44, kernel 6.x,
//! `bubblewrap 0.12.0`), not read from a man page. Where a guarantee is *not*
//! provided, this module says so and the contract refuses to pretend otherwise.
//!
//! | Guarantee | Status | Mechanism |
//! |---|---|---|
//! | Visibility | **PROVEN** | `--unshare-pid`, `--unshare-net`, `--ro-bind` / `--bind` / `--tmpfs` |
//! | Tree lifetime | **PROVEN** | `--unshare-pid` + `--die-with-parent`; kernel kills the namespace when init dies |
//! | Resource ceilings | **NOT PROVEN** | `memory.max`, `pids.max`, `cpu.max` are unwritable in this user session |
//!
//! # Tree lifetime: how it is *actually* achieved, and the first wrong answer
//!
//! ## The first measurement was wrong
//!
//! An earlier version of this file documented that all three of these escaped:
//!
//! ```text
//! --unshare-pid --die-with-parent  -> ESCAPED
//! --unshare-pid                    -> ESCAPED
//! --die-with-parent                -> ESCAPED
//! ```
//!
//! **That was a measurement error.** The check looked for the grandchild's PID in the
//! host's `/proc`, but the PID the helper reported was the one it saw **inside** its
//! new PID namespace. On the host, `3` is an unrelated process, so the check found a
//! live `/proc/3` and concluded the grandchild had escaped.
//!
//! The corrected check watches the grandchild's *heartbeat* advancing on disk, which
//! distinguishes a live process from a stale file. With that:
//!
//! ```text
//! --unshare-pid --die-with-parent  -> CONTAINED   (5 of 5 runs, SIGTERM and SIGKILL)
//! --unshare-pid only              -> ESCAPED
//! --die-with-parent only          -> ESCAPED
//! neither                         -> ESCAPED
//! ```
//!
//! ## Why the combination works, and neither flag does alone
//!
//! `PR_SET_PDEATHSIG` on its own is genuinely insufficient: it fires when the **direct**
//! parent dies, and a helper that has double-forked and called `setsid` is no longer a
//! direct child. That part of the first analysis was correct.
//!
//! What was missed is that `--unshare-pid` makes the sandboxed process **PID 1 of a new
//! PID namespace**, and the kernel guarantees that when a namespace's init process
//! dies, *every* remaining process in that namespace is sent `SIGKILL`. So the chain is:
//!
//! ```text
//! supervisor signals bwrap
//!   -> bwrap's PDEATHSIG fires
//!   -> the namespace init dies
//!   -> the kernel SIGKILLs the whole namespace, including the detached grandchild
//! ```
//!
//! The grandchild cannot opt out: leaving a PID namespace requires privileges the
//! sandboxed process does not have.
//!
//! ## The conditions, stated plainly
//!
//! This guarantee depends on **the supervisor signalling `bwrap`**, never the child
//! directly. Signalling the child would kill the grandchild's parent without triggering
//! `PDEATHSIG`, leaving the namespace init alive. [`BwrapRunner::run`] therefore always
//! signals the `bwrap` process it spawned. A future refactor that signals the inner
//! process would silently break containment, so this is called out in the code too.
//!
//! `cgroup.kill` remains the stronger mechanism — it walks the cgroup, so it handles
//! concurrent forks and needs no namespace — and remains the right answer once a host
//! delegates the controllers. On this host `cgroup.kill` *is* writable but the
//! resource controllers are not, so it is not yet a better option.
//!
//! # Why `bubblewrap` and not hand-rolled namespaces
//!
//! Constructing the namespace/mount/seccomp setup by hand needs `unsafe`, and gate G4
//! forbids it. `bwrap` also gets the ordering right — namespaces unshare before the
//! mounts, so the child never observes a partially-constructed root — and handles
//! `setuid` restoration, which is easy to get subtly wrong.

use crate::execution_control::OwnedProcess;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Unique suffix for child-side gate files across processes and attempts.
static GATE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn new_gate_path() -> std::path::PathBuf {
    let serial = GATE_SEQUENCE.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "orxnud-launch-gate-{}-{serial}.gate",
        std::process::id()
    ))
}
use std::time::{Duration, Instant};

use crate::cgroup::{CgroupV2, ResourceControl};
use crate::contract::{
    AvailableGuarantees, CapturedStream, ExecutionResult, ExecutionStatus, NetworkPolicy, Resource,
    ResourceLimits, SandboxRunner, SandboxSpec, SandboxUnavailable,
};

/// The bubblewrap executable.
const BWRAP: &str = "bwrap";

/// The directories the Linux command builder binds from the host, in emission order.
///
/// # Why this is a `pub const` and not an inline array
///
/// The daemon validates its state root and workspace against the set of paths that
/// will actually be mounted, and a second copy of this list would be a second answer
/// to "what gets mounted" — the two drifting apart is how a validator starts
/// rejecting nothing. So the list lives here, [`host_backed_bind_destinations`] is
/// the one function that filters it, and both this file and the daemon call that
/// function.
pub const HOST_BACKED_BIND_CANDIDATES: &[&str] = &["/usr", "/lib", "/lib64", "/bin", "/sbin"];

/// The destinations bubblewrap creates itself inside the new root.
///
/// `/proc` and `/dev` are built by bubblewrap rather than bound from the host, so
/// they cannot carry a host symlink into the destination walk. They are still
/// destinations: a grant placed beneath one is later shadowed by it, which is a
/// namespace collision rather than an escape, and the daemon rejects those too —
/// through [`BWRAP_CREATED_DESTINATIONS`], for that different reason.
///
/// `/tmp` is deliberately **not** here. It is a fresh empty tmpfs, mounted *before*
/// any grant, so no pre-existing symlink can appear in it.
pub const BWRAP_CREATED_DESTINATIONS: &[&str] = &["/proc", "/dev"];

/// The host-backed bind destinations this host will actually bind.
///
/// The existence filter is the command builder's own: a candidate that does not exist
/// on this host is not bound, and on a merged-`/usr` layout `/bin`, `/lib`,
/// `/lib64` and `/sbin` are symlinks into `/usr` that still exist and are still
/// bound. Filtering here — rather than letting the daemon guess — is what makes the
/// daemon's overlap check see exactly the mounts that will happen.
///
/// # What this does not tell you
///
/// These are the *destination* paths as bubblewrap spells them. A caller comparing
/// its own canonical path against them must also compare against the canonical form
/// of each one, because on a merged-`/usr` host `realpath("/bin")` is `/usr/bin`
/// while the mount is still spelled `/bin`. The daemon does both; see its validator.
#[must_use]
pub fn host_backed_bind_destinations() -> Vec<&'static str> {
    HOST_BACKED_BIND_CANDIDATES
        .iter()
        .copied()
        .filter(|d| std::path::Path::new(d).exists())
        .collect()
}

/// The destinations bubblewrap creates itself, on this host's backend.
///
/// Empty where there is no sandbox backend: nothing is mounted there, so nothing can
/// collide.
#[must_use]
pub fn bwrap_created_destinations() -> Vec<&'static str> {
    BWRAP_CREATED_DESTINATIONS.to_vec()
}

/// A Linux sandbox runner.
///
/// Cloning is cheap and the runner is stateless apart from the cancellation flag, so a
/// supervisor can hold one per in-flight execution.
#[derive(Clone)]
pub struct BwrapRunner {
    /// Set to request cancellation of whatever is currently running.
    cancel: Arc<AtomicBool>,
}

impl Default for BwrapRunner {
    fn default() -> Self {
        Self::new()
    }
}

impl BwrapRunner {
    /// A runner that is not cancelling anything.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Probes what this host actually provides.
    ///
    /// Runs `bwrap` once with no grants. A refusal here is the whole Phase 4b
    /// blocker, discovered at startup rather than at dispatch time.
    #[must_use]
    pub fn probe() -> AvailableGuarantees {
        let bwrap_present = Command::new(BWRAP)
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        let visibility = bwrap_present && Self::namespace_probe();
        // `cgroup.kill` and the resource controllers. Probed by attempting the write,
        // because "the controller is listed" and "we may use it" are different facts —
        // this host lists `memory` and `pids` in `cgroup.controllers` and refuses both.
        // Tree lifetime comes from the PID namespace plus `PDEATHSIG`, both of which
        // `namespace_probe` already exercised. Resource ceilings are separate and still
        // unavailable here: the controllers are listed in `cgroup.controllers` but every
        // write is refused in this user session.
        let av = CgroupV2::discover().availability;
        let resources = visibility && (av.memory || av.processes || av.cpu);
        // The probe now runs the product argv, so `--unshare-pid` and
        // `--die-with-parent` are both exercised. That is not the whole tree-lifetime
        // claim: this field still aliases visibility rather than probing `cgroup.kill`
        // (DOC-008/F-02), and the alias is not corrected here.
        let tree_lifetime = visibility;

        AvailableGuarantees {
            visibility,
            tree_lifetime,
            resources,
        }
    }

    /// The exact `bwrap` argument vector for a spec.
    ///
    /// Exposed because a supervisor sometimes must exec through a wrapper — to place
    /// the sandbox under a poisoned parent environment for a test, or to apply an
    /// ambient wrapper such as a cgroup manager. Callers get the same argv
    /// [`Self::run`] would use, so a wrapper cannot accidentally produce a weaker
    /// sandbox than the one the spec describes.
    ///
    /// # Errors
    ///
    /// As `build_command`: a relative program path is refused.
    pub fn argv_for(spec: &SandboxSpec) -> Result<Vec<String>, SandboxUnavailable> {
        build_command(spec).map(|(argv, _)| argv)
    }

    /// Whether the product sandbox can actually be started on this host.
    fn namespace_probe() -> bool {
        Self::namespace_probe_command()
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// The probe's command, built through the same argv builder as production.
    ///
    /// Extracted so [`Self::namespace_probe`] and [`Self::probe_identity`] run the *same*
    /// namespaces and the same root construction. A diagnostic that built its own would
    /// be measuring a different configuration from the one that decides whether a
    /// capability runs.
    fn namespace_probe_command() -> Command {
        Self::probe_command("/bin/true", &[])
    }

    /// Builds a probe command from a minimal spec through [`build_command`].
    ///
    /// The probe used to pass `--ro-bind / /`, which mounts the host root and therefore
    /// did not test the product's closed `--tmpfs` root or its path confinement. Using
    /// the production builder makes a probe pass mean the product invocation is
    /// executable, rather than a statement about a different sandbox.
    fn probe_command(program: &str, args: &[&str]) -> Command {
        let mut spec = SandboxSpec::new(program);
        spec.args = args.iter().map(|a| (*a).to_owned()).collect();
        let (argv, _) = build_command(&spec)
            .expect("the probe program is absolute; only a relative one is refused");
        let mut c = Command::new(BWRAP);
        c.args(argv);
        c
    }

    /// The identity observed **inside** the probe sandbox: `(uid_map, CapEff)`.
    ///
    /// # Why this exists
    ///
    /// "Can this host sandbox a Tier-1 capability?" is one question. "Is the sandbox that
    /// just answered it the sandbox users run?" is a different one, and the answer
    /// distinguishes two environments that both report success:
    ///
    /// * **Production.** The caller is unprivileged, so `bwrap` has to create a nested
    ///   user namespace to gain any capability. Inside, `uid_map` is a single-entry map
    ///   such as `1000 0 1` and `CapEff` is zero.
    /// * **Not production.** The caller already holds `CAP_SYS_ADMIN` (a `--privileged`
    ///   or `--cap-add=SYS_ADMIN` container). `bwrap` then runs *without* nesting:
    ///   `uid_map` is the full identity map `0 0 4294967295` and the sandbox inherits the
    ///   caller's capabilities.
    ///
    /// The second is a materially weaker claim about the security boundary, so a test run
    /// in it is not evidence that the production path works. Measured on both, rather
    /// than assumed.
    ///
    /// `None` when the probe cannot run at all, which is the incapable-host case.
    #[must_use]
    pub fn probe_identity() -> Option<(String, String)> {
        let out = Self::probe_command(
            "/bin/sh",
            &[
                "-c",
                "cat /proc/self/uid_map; grep CapEff /proc/self/status",
            ],
        )
        .stderr(Stdio::null())
        .output()
        .ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let uid_map = text
            .lines()
            // `uid_map` lines are right-aligned and begin with padding, so a line has to
            // be trimmed before it can be recognised as three numbers.
            .map(str::trim)
            .find(|l| {
                let f: Vec<_> = l.split_whitespace().collect();
                f.len() == 3
                    && f.iter()
                        .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
            })
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .unwrap_or_else(|| "unreadable".to_owned());
        let cap_eff = text
            .lines()
            .find_map(|l| l.strip_prefix("CapEff:"))
            .map(|v| v.trim().to_owned())
            .unwrap_or_else(|| "unreadable".to_owned());
        Some((uid_map, cap_eff))
    }
}

impl BwrapRunner {
    /// # `Refused` means *before*, and that is checkable rather than promised
    ///
    /// This function has one spawn point. Five refusals sit above it — the availability
    /// check, the limit translation, the "required but nothing named" rule, cgroup
    /// creation under `Resource::Required`, and command construction — and each is
    /// textually unreachable from anything below. Two failures sit *below* it, and
    /// neither may report itself as a refusal:
    ///
    /// | below the spawn point | status | why not `Refused` |
    /// |---|---|---|
    /// | the supervisor never joins the dedicated cgroup | [`ExecutionStatus::Abandoned`] | a process existed, and up to two seconds of polling passed while it did whatever it did |
    /// | `try_wait` fails while waiting for the supervisor | [`ExecutionStatus::Killed`] | a process existed and we lost track of it |
    ///
    /// This split is what makes the invariant enforceable rather than promised. Both used
    /// to report [`ExecutionStatus::Refused`], which is a claim that nothing ran, and the
    /// capability layer turns that claim into *"definitely did not happen, so retrying is
    /// safe"* — while the membership check can fail *because* the payload joined, ran and
    /// exited inside the poll interval. The comment that used to assert "every `Err` and
    /// `Refused` path below is decided before `spawn_supervisor` is reached" was, by
    /// inspection of this function, false.
    ///
    /// # The `unproven` field answers a different question
    ///
    /// A non-empty `unproven` means the caller *accepted* best-effort containment and this
    /// host could not provide it. That is an agreed weakening, recorded so the audit record
    /// can carry it — not a failure, and never a substitute for
    /// [`ExecutionStatus::Abandoned`].
    fn run_impl(
        &self,
        spec: &SandboxSpec,
        control: Option<&crate::execution_control::AttemptControl>,
    ) -> Result<ExecutionResult, SandboxUnavailable> {
        let available = Self::probe();

        // Fail closed on a required guarantee we cannot provide. Checked *before* the
        // process is built, so a refusal never leaves a half-started sandbox.
        if let Err(e) = available.check(spec) {
            return Ok(ExecutionResult {
                status: ExecutionStatus::Refused(e),
                stdout: CapturedStream::empty(),
                stderr: CapturedStream::empty(),
                elapsed: Duration::ZERO,
                unproven: Vec::new(),
            });
        }

        // No process exists until the parent has registered this attempt's control and
        // opened its gate. With no control (the legacy direct-run path) there is nothing
        // to wait for.
        if let Some(control) = control {
            control.wait_until_released();
        }

        let cancel = match control {
            Some(control) => control.cancel_flag(),
            None => std::sync::Arc::clone(&self.cancel),
        };
        cancel.store(false, Ordering::SeqCst);

        // --- resource setup, before a process exists ---------------------
        //
        // The dedicated child is created and its ceilings written *before* the
        // supervisor is spawned, so there is no window in which a payload could be
        // running without the limits that were required for it. Creation succeeding
        // and a later control write failing is treated as total failure: a partially
        // configured cgroup is not a weaker sandbox, it is a broken one.
        //
        // The translation from the spec's portable limits to cgroup controls happens
        // first, and it is fallible. An inexpressible limit is a refusal, not a shorter
        // control list -- a dropped control would be an unestablished required guarantee
        // with nothing to show for it.
        let controls = match controls_for(spec) {
            Ok(v) => v,
            Err(e) => {
                // Before any cgroup is created and before any process exists.
                return Ok(ExecutionResult {
                    status: ExecutionStatus::Refused(e),
                    stdout: CapturedStream::empty(),
                    stderr: CapturedStream::empty(),
                    elapsed: Duration::ZERO,
                    unproven: Vec::new(),
                });
            }
        };
        // `Resource::Required` with nothing to enforce is not a satisfiable request.
        //
        // This is a fail-open that measurement found: a spec that *requires* OS-enforced
        // ceilings but names none passed `available.check` (which asks whether the host
        // *can* enforce, not whether anything was asked for), created no cgroup, ran the
        // payload unbounded, and reported `unproven: []` -- a required guarantee
        // silently absent, with no record anywhere that it was missing.
        //
        // Which of the two is wrong depends on intent, and the honest reading of
        // "required" is that it demands *something*. So it is refused as incoherent
        // rather than executed unbounded. A caller who means "no particular ceiling,
        // just make sure you could" asks for [`Resource::Observed`], which is what that
        // value is for.
        if controls.is_empty() && spec.requires.resources == Resource::Required {
            return Ok(ExecutionResult {
                status: ExecutionStatus::Refused(SandboxUnavailable::Invalid(
                    "OS-enforced resource ceilings are required but no ceiling was named; \
                     a required guarantee with nothing to enforce would run the payload \
                     unbounded"
                        .to_owned(),
                )),
                stdout: CapturedStream::empty(),
                stderr: CapturedStream::empty(),
                elapsed: Duration::ZERO,
                unproven: Vec::new(),
            });
        }
        let mut owned: Option<CgroupV2> = None;
        if !controls.is_empty() {
            match CgroupV2::discover().create("exec", &controls) {
                Ok(cg) => owned = Some(cg),
                Err(e) if spec.requires.resources == Resource::Required => {
                    // Fail closed: refuse *before* spawning, so no process is created
                    // and no credential-bearing environment is ever bound.
                    return Ok(ExecutionResult {
                        status: ExecutionStatus::Refused(
                            SandboxUnavailable::GuaranteeUnavailable {
                                guarantee: "OS-enforced resource ceilings",
                                detail: format!(
                                    "a required ceiling could not be established: {}",
                                    e.reason
                                ),
                            },
                        ),
                        stdout: CapturedStream::empty(),
                        stderr: CapturedStream::empty(),
                        elapsed: Duration::ZERO,
                        unproven: Vec::new(),
                    });
                }
                Err(_) => {
                    // Not required: the honest degradation is to proceed and record the
                    // gap below. Never to silently run with no ceiling at all.
                }
            }
        }

        let (argv, _program) = match build_command(spec) {
            Ok(v) => v,
            Err(e) => {
                return Ok(ExecutionResult {
                    status: ExecutionStatus::Refused(e),
                    stdout: CapturedStream::empty(),
                    stderr: CapturedStream::empty(),
                    elapsed: Duration::ZERO,
                    unproven: Vec::new(),
                });
            }
        };

        // A per-attempt child-side gate. Its path is given to the launcher through a
        // private environment variable; the capability cannot choose or forge it.
        let gate_path = control.map(|_| new_gate_path());
        if let Some(path) = gate_path.as_deref() {
            let _ = std::fs::remove_file(path);
        }
        if let (Some(control), Some(path)) = (control, gate_path.as_deref()) {
            control.arm_child_gate(path.to_path_buf());
        }

        let started = Instant::now();
        let (child, stdin_writer) = match spawn_supervisor(
            BWRAP,
            &argv,
            owned.as_ref(),
            spec.stdin_payload.as_deref(),
            gate_path.as_deref(),
        ) {
            Ok((child, writer)) => (OwnedProcess::new(child), writer),
            Err(e) => {
                // `owned` drops here, removing the dedicated child. A spawn failure must
                // not leave a cgroup behind, and must never fall back to running without
                // the required ceilings.
                drop(owned);
                return Ok(ExecutionResult {
                    status: ExecutionStatus::SpawnFailed(e.to_string()),
                    stdout: CapturedStream::empty(),
                    stderr: CapturedStream::empty(),
                    elapsed: started.elapsed(),
                    unproven: Vec::new(),
                });
            }
        };

        // Record this attempt's process scope before a supervisor can signal it. The
        // scope carries a process-start identity so a late signal can never hit a reused
        // pid.
        if let Some(control) = control {
            let cgroup_path = owned.as_ref().map(|cg| cg.path.clone());
            let registered =
                crate::execution_control::ProcessScope::observe(child.id(), cgroup_path)
                    .is_some_and(|scope| control.register_scope(scope));
            if !registered {
                // The child-side gate stays closed: the capability must never run under
                // an unregistered process scope.
                if let Some(cg) = &owned {
                    let _ = cg.kill_all();
                }
                let _ = child.terminate();
                let _ = child.wait();
                control.abort_launch(gate_path.as_deref());
                return Ok(ExecutionResult {
                    status: ExecutionStatus::Killed,
                    stdout: CapturedStream::empty(),
                    stderr: CapturedStream::empty(),
                    elapsed: started.elapsed(),
                    unproven: Vec::new(),
                });
            }
        }

        // Membership is verified, not assumed. Writing limits to a cgroup says nothing
        // about who is inside it, so the only admissible evidence that this execution is
        // resource-controlled is our own supervisor appearing in `cgroup.procs`.
        let joined = match &owned {
            None => true,
            Some(cg) => {
                // Awaited, not sampled. `spawn` returns as soon as the child is forked,
                // which is before it has executed anything -- including the write that
                // puts it in the cgroup. A single immediate read therefore sees an empty
                // `cgroup.procs` for a supervisor that is about to join, and would reject
                // a perfectly good execution. The wait is bounded so a child that never
                // joins fails closed rather than hanging.
                let deadline = Instant::now() + Duration::from_millis(2_000);
                loop {
                    if cg.contains(child.id()) {
                        break true;
                    }
                    // A child that has already been reaped will never join.
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        break false;
                    }
                    if Instant::now() >= deadline {
                        break false;
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
        };
        if !joined {
            let detail = match &owned {
                Some(cg) => format!(
                    "the supervisor did not join the dedicated cgroup (members: {}, \
                     reaped: {:?}); the requested ceilings would not have applied",
                    cg.member_count(),
                    child.try_wait().ok()
                ),
                None => "no dedicated cgroup was established".to_owned(),
            };
            if let Some(cg) = &owned {
                let _ = cg.kill_all();
            }
            let _ = child.terminate();
            let _ = child.wait();
            // The child is reaped, so the writer is unblocked and this join is bounded.
            let _ = finish_stdin_writer(stdin_writer);
            drop(owned);
            if let Some(control) = control {
                control.clear_scope();
                if let Some(path) = gate_path.as_deref() {
                    let _ = std::fs::remove_file(path);
                }
            }
            return Ok(ExecutionResult {
                // `Abandoned`, not `Refused`, and this is the site the distinction exists
                // for. A supervisor was created: `spawn_supervisor` returned `Ok` above,
                // and up to two seconds elapsed while this function polled for its
                // membership.
                //
                // The poll can fail for reasons that have nothing to do with whether the
                // payload ran — `contains` swallows every read error, and the loop also
                // gives up when `try_wait` finds the supervisor *already reaped*, which is
                // what happens when it joined, ran the payload and exited between two
                // polls. The kill below is not evidence either: it is issued after the
                // fact, and on an already-exited supervisor it does nothing.
                //
                // Reporting this as `Refused` claimed "nothing ran" for an execution that
                // may have completed its side effect, and every consumer downstream reads
                // that claim as permission to repeat the effect. `Abandoned` says what is
                // actually known: a process existed, and its outcome is not established.
                status: ExecutionStatus::Abandoned(SandboxUnavailable::GuaranteeUnavailable {
                    guarantee: "OS-enforced resource ceilings",
                    detail,
                }),
                stdout: CapturedStream::empty(),
                stderr: CapturedStream::empty(),
                elapsed: started.elapsed(),
                unproven: Vec::new(),
            });
        }

        let cap = spec.limits.output_bytes;
        let deadline = spec.limits.wall_clock;

        // Two reader threads, so neither stream can deadlock the supervisor by filling
        // its pipe while we wait on the other. A single-threaded read of both is the
        // classic way to hang a supervisor forever, and this brief requires that the
        // parent must never block indefinitely on `stdout`.
        let mut out_pipe = child.take_stdout();
        let mut err_pipe = child.take_stderr();
        let out_handle = std::thread::spawn(move || read_capped(&mut out_pipe, cap));
        let err_handle = std::thread::spawn(move || read_capped(&mut err_pipe, cap));

        // Release the child-side barrier only now: the actual process scope is
        // registered, ownership was rechecked, and the supervisor can already act on
        // this exact attempt. A cancellation that arrived during launch wins here; the
        // gated child is killed and reaped without ever running capability code.
        if let Some(control) = control {
            let released = control.release_child_gate();
            if !released {
                if let Some(cg) = &owned {
                    let _ = cg.kill_all();
                }
                let _ = child.terminate();
                let _ = child.wait();
                control.abort_launch(gate_path.as_deref());
                return Ok(ExecutionResult {
                    status: ExecutionStatus::Killed,
                    stdout: CapturedStream::empty(),
                    stderr: CapturedStream::empty(),
                    elapsed: started.elapsed(),
                    unproven: Vec::new(),
                });
            }
        }

        let mut timed_out = false;
        let mut cancelled = false;
        let status = loop {
            match child.try_wait() {
                Ok(Some(s)) => break s,
                Ok(None) => {}
                Err(_errno) => {
                    // `Killed`, not `SpawnFailed`. `spawn_supervisor` succeeded above, so
                    // a process exists; `SpawnFailed` is documented as *nothing ran*, and
                    // losing track of a live supervisor is exactly the case it must not be
                    // used for. Both reach the capability layer as `Unknown`, so this
                    // corrects the label rather than the behaviour.
                    //
                    // The errno is deliberately dropped. It is the second thing lost here,
                    // after the process, and every channel this crate has for it is either
                    // the payload's own stdout/stderr — which would corrupt the record of
                    // what the payload said — or `unproven`, which means "the caller agreed
                    // to run without this guarantee" and would turn a fault into an
                    // agreed degradation. The status is the security-relevant part, and it
                    // is reported exactly.
                    //
                    // The two reader threads are left running: they are bounded, they hold
                    // no authority, and joining them here would mean blocking in the one
                    // branch whose whole point is that we have already lost the thread.
                    //
                    // The stdin writer is different, and deliberately so: this branch has
                    // lost track of the supervisor, so it cannot know the pipe has closed,
                    // and ADR-0054 Decision 3a forbids leaving it untracked. It is detached
                    // rather than joined for the same reason the readers are -- and the
                    // outcome here is already `Killed`, which reaches the capability layer
                    // as `Unknown`, so an interrupted send settles as an uncertain effect
                    // rather than a verified one.
                    drop(stdin_writer);
                    if let Some(control) = control {
                        control.clear_scope();
                        if let Some(path) = gate_path.as_deref() {
                            let _ = std::fs::remove_file(path);
                        }
                    }
                    return Ok(ExecutionResult {
                        status: ExecutionStatus::Killed,
                        stdout: CapturedStream::empty(),
                        stderr: CapturedStream::empty(),
                        elapsed: started.elapsed(),
                        unproven: Vec::new(),
                    });
                }
            }
            if started.elapsed() >= deadline {
                timed_out = true;
                // `cgroup.kill` first, then the signal. The signal alone reaches only the
                // supervisor; a descendant that has forked and detached from the pipe
                // would survive it. The cgroup kill is the only mechanism that terminates
                // every member, including one forked concurrently with this loop.
                if let Some(cg) = &owned {
                    let _ = cg.kill_all();
                }
                // SIGKILL rather than SIGTERM: the Phase 4 spike established that a
                // helper may ignore SIGTERM, and a graceful-then-forceful path would
                // wait out a grace period for a process that never honours it.
                let _ = child.terminate();
                let _ = child.wait();
                break std::process::ExitStatus::default();
            }
            if cancel.load(Ordering::SeqCst) {
                cancelled = true;
                if let Some(cg) = &owned {
                    let _ = cg.kill_all();
                }
                let _ = child.terminate();
                let _ = child.wait();
                break std::process::ExitStatus::default();
            }
            std::thread::sleep(Duration::from_millis(5));
        };

        // Bounded join. Discovered by removing `--die-with-parent` as a teeth-check:
        // the supervisor then hung forever, because a surviving descendant keeps the
        // stdout pipe open and the reader thread never sees EOF.
        //
        // A hang is the worst failure a supervisor can have, so the readers are
        // abandoned rather than waited on. The threads leak; the daemon does not. The
        // output is reported as truncated, because a helper whose pipe never closed
        // produced output we could not vouch for.
        let stdout = join_bounded(out_handle, Duration::from_millis(2_000));
        let stderr = join_bounded(err_handle, Duration::from_millis(2_000));

        // The stdin writer, unlike the readers, is joined outright rather than bounded
        // and abandoned. Every path that reaches here has already killed and reaped the
        // supervisor -- normal exit, deadline, or cancellation all fall out of the loop
        // above after `child.kill(); child.wait();` -- so the pipe's read end is closed
        // and a writer blocked in `write` returns `EPIPE` immediately. The join is
        // therefore bounded by the child's own teardown, not by the payload's size.
        //
        // ADR-0054 Decision 3a: leaving this thread untracked is what turns a cancelled
        // send into a hang, so it is joined on every path where the child's fate is
        // known. A write error here means the child never received the payload, which the
        // capability layer must not report as a successful effect -- the verifier settles
        // that, and an incomplete delivery produces no verifiable write.
        let stdin_write = finish_stdin_writer(stdin_writer);

        // Record what was *not* provided. Non-empty only when the caller explicitly
        // accepted best-effort containment, and the audit record must carry it.
        let mut unproven = Vec::new();
        if spec.requires.tree_lifetime == crate::contract::TreeLifetime::BestEffort
            && !available.tree_lifetime
        {
            unproven.push((
                "process-tree lifetime containment",
                "no cgroup `cgroup.kill` on this host; a detached descendant may outlive \
                 the execution"
                    .to_owned(),
            ));
        }
        // Only reachable when the caller did *not* require enforcement: a required
        // ceiling either got established or the execution was refused above.
        if owned.is_none() && spec.requires.resources == Resource::Observed {
            if spec.limits.memory_bytes.is_some() {
                unproven.push((
                    "OS-enforced memory ceiling",
                    format!(
                        "no usable cgroup controller on this host; the requested {} MiB is \
                         not enforced",
                        spec.limits.memory_bytes.unwrap_or(0) / (1024 * 1024)
                    ),
                ));
            }
            if spec.limits.max_processes.is_some() {
                unproven.push((
                    "OS-enforced process ceiling",
                    "no usable pids controller on this host; the requested ceiling is not \
                     enforced"
                        .to_owned(),
                ));
            }
            if spec.limits.cpu_cores.is_some() {
                unproven.push((
                    "OS-enforced CPU ceiling",
                    "no usable cpu controller on this host; the requested ceiling is not \
                     enforced"
                        .to_owned(),
                ));
            }
        }

        let status = if timed_out {
            ExecutionStatus::TimedOut
        } else if cancelled {
            ExecutionStatus::Cancelled
        } else if stdin_write
            .as_ref()
            .is_some_and(std::result::Result::is_err)
        {
            // ADR-0054 Decision 3: a failed write makes the execution **fail**, and it
            // may not be reported as a verified effect. The child demonstrably did not
            // receive the payload it was sent, so `Exited(0)` would be a lie about work
            // that never arrived.
            //
            // `Killed` is the right label here and not a guess: it means "a process
            // existed and its outcome is not established", which reaches the capability
            // layer as `Unknown` and therefore settles as `Undetermined` under ADR-0053 --
            // the classification for an effect that may or may not have occurred. Using
            // `Failed` instead would claim nothing happened, and every consumer downstream
            // reads that claim as permission to repeat the effect.
            //
            // Ordered after `timed_out` and `cancelled` because those are more specific
            // about *why*, and both already refuse to report success.
            ExecutionStatus::Killed
        } else if stdout.truncated || stderr.truncated {
            ExecutionStatus::OutputExceeded {
                stream: if stdout.truncated { "stdout" } else { "stderr" },
                cap,
            }
        } else {
            ExecutionStatus::Exited(status.code().unwrap_or(-1))
        };

        // Members are swept before removal so a descendant holding stdout open cannot
        // keep the cgroup alive, and removal stays bounded.
        if let Some(cg) = &owned {
            let _ = cg.kill_all();
        }
        drop(owned);
        // The process has been reaped; a late signal from a stale control must not target
        // a pid that may already have been reused.
        if let Some(control) = control {
            control.clear_scope();
            if let Some(path) = gate_path.as_deref() {
                let _ = std::fs::remove_file(path);
            }
        }

        Ok(ExecutionResult {
            status,
            stdout,
            stderr,
            elapsed: started.elapsed(),
            unproven,
        })
    }
}

impl SandboxRunner for BwrapRunner {
    fn available_guarantees(&self) -> AvailableGuarantees {
        Self::probe()
    }

    fn cancel(&self) -> Result<(), SandboxUnavailable> {
        self.cancel.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn run(&self, spec: &SandboxSpec) -> Result<ExecutionResult, SandboxUnavailable> {
        self.run_impl(spec, None)
    }

    fn run_with_control(
        &self,
        spec: &SandboxSpec,
        control: &crate::execution_control::AttemptControl,
    ) -> Result<ExecutionResult, SandboxUnavailable> {
        self.run_impl(spec, Some(control))
    }
}

impl CapturedStream {
    /// An empty, complete stream.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            bytes: Vec::new(),
            truncated: false,
            dropped: 0,
        }
    }
}

/// Joins a reader thread, giving up after `budget`.
///
/// Returns what the thread produced if it finished in time, and a truncated stream
/// otherwise. The thread is detached, not killed: it holds a pipe and will exit when
/// the pipe finally closes.
fn join_bounded(
    handle: std::thread::JoinHandle<CapturedStream>,
    budget: Duration,
) -> CapturedStream {
    let (tx, rx) = std::sync::mpsc::channel();
    // A second thread that sends the result on, so this one can time out without
    // joining the original.
    std::thread::spawn(move || {
        let result = handle.join().unwrap_or_else(|_| CapturedStream::empty());
        let _ = tx.send(result);
    });
    match rx.recv_timeout(budget) {
        Ok(s) => s,
        Err(_) => CapturedStream {
            bytes: Vec::new(),
            truncated: true,
            dropped: 0,
        },
    }
}

/// Reads up to `cap` bytes, discarding the rest rather than growing without bound.
///
/// This is the defence against output flooding: a helper that prints forever costs
/// the supervisor `cap` bytes and nothing more.
fn read_capped<R: Read>(r: &mut Option<R>, cap: u64) -> CapturedStream {
    let Some(mut src) = r.take() else {
        return CapturedStream::empty();
    };
    let cap_usize = usize::try_from(cap).unwrap_or(usize::MAX);
    let mut bytes = Vec::new();
    let mut dropped = 0u64;
    let mut buf = [0u8; 8192];
    loop {
        match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let room = cap_usize.saturating_sub(bytes.len());
                if room == 0 {
                    dropped += n as u64;
                } else if n <= room {
                    bytes.extend_from_slice(&buf[..n]);
                } else {
                    bytes.extend_from_slice(&buf[..room]);
                    dropped += (n - room) as u64;
                }
            }
            // A read error ends the stream. The helper is not trusted to close
            // cleanly, and a supervisor that blocks on a broken pipe is the failure
            // mode this phase exists to prevent.
            Err(_) => break,
        }
    }
    CapturedStream {
        truncated: dropped > 0,
        dropped,
        bytes,
    }
}

/// Builds the `bwrap` argument vector and the in-sandbox program path.
///
/// # Errors
///
/// [`SandboxUnavailable::Invalid`] for a configuration that cannot be expressed —
/// chiefly a relative program path, which would resolve against the sandbox root and
/// silently become a different executable.
/// The cgroup controls a spec's *portable* limits translate to.
/// This is the whole of the platform-specific knowledge the runner needs, and it
/// lives here rather than in the capability layer: a contract says "64 MiB", never
/// "memory.max" or a cgroup path.
/// Spawns the sandbox supervisor, placing it in the dedicated cgroup first.
///
/// # Why a shell wrapper rather than adopt-after-spawn
///
/// The obvious sequence is spawn, then write the child's pid to `cgroup.procs`. That is
/// a race: cgroup membership is inherited at `fork`, so anything the supervisor forked
/// before the write keeps the *parent's* limits forever, with no error anywhere. The
/// window is `bwrap`'s own startup -- several namespace setups and a `/proc` mount -- and
/// a payload started inside it would be unconstrained.
///
/// Writing the pid from a shell before `exec` closes the window without `unsafe`:
/// `sh` writes `$$` to `cgroup.procs` and then `exec`s `bwrap`, which preserves the pid.
/// `bwrap` is therefore already a member before it can fork anything, and every
/// descendant inherits membership.
///
/// `std::process::Command` has no pre-exec hook without `unsafe`, so this is the
/// standard no-`unsafe` way to do it. The `|| exit` is load-bearing: if the join fails the
/// supervisor must never start, because a running unconstrained process is exactly the
/// failure this design exists to prevent.
/// The launcher script runs before `exec`, writes the launcher pid to `cgroup.procs`
/// when a dedicated cgroup is requested, and then — when a child gate is armed — waits
/// for the parent to create the release file. The `kill -0 "$PPID"` check makes parent
/// death a refusal: the capability is never released to an unowned launcher.
///
/// No command text is interpolated: the daemon binary and its arguments arrive as
/// positional parameters, and the gate path arrives through an environment variable the
/// parent sets after `env_clear`.
const GATED_LAUNCHER: &str = "printf %s \"$$\" > \"$1\" || exit 97; shift; \
     if [ -n \"$ORXNUD_LAUNCH_GATE\" ]; then \
       while [ ! -e \"$ORXNUD_LAUNCH_GATE\" ]; do \
         kill -0 \"$PPID\" || exit 98; sleep 0.01; \
       done; \
     fi; exec \"$@\"";

fn spawn_supervisor(
    program: &str,
    argv: &[String],
    cgroup: Option<&CgroupV2>,
    stdin_payload: Option<&[u8]>,
    gate_path: Option<&std::path::Path>,
) -> std::io::Result<(std::process::Child, Option<StdinWriter>)> {
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        // With no cgroup and no gate, preserve the historical direct-bwrap path.
        .arg(if cgroup.is_none() && gate_path.is_none() {
            "exec \"$@\""
        } else if cgroup.is_none() {
            "if [ -n \"$ORXNUD_LAUNCH_GATE\" ]; then \
               while [ ! -e \"$ORXNUD_LAUNCH_GATE\" ]; do \
                 kill -0 \"$PPID\" || exit 98; sleep 0.01; \
               done; \
             fi; exec \"$@\""
        } else {
            GATED_LAUNCHER
        });
    if let Some(cg) = cgroup {
        let procs = cg.path.join("cgroup.procs");
        command.arg("orxnud-join-cgroup").arg(&procs);
    } else {
        // A `$0` placeholder: `sh -c` consumes it as `$0`, leaving `$@` as exactly
        // the requested program and its arguments.
        command.arg("orxnud-launch");
    }
    command
        .arg(program)
        .args(argv)
        .stdin(stdin_mode(stdin_payload))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // `bwrap` must not inherit our environment: it is the single most
        // effective way for a parent secret to reach a child. The child's own
        // environment is set explicitly by `--setenv` below.
        .env_clear();
    if let Some(path) = gate_path {
        command.env("ORXNUD_LAUNCH_GATE", path);
    }
    let mut child = command.spawn()?;

    // ADR-0054 Decision 3: the write happens on a dedicated thread, because a pipe fills
    // and the parent would otherwise block in `write` before the child ever starts
    // reading.
    //
    // Decision 3a: the thread **closes** stdin after writing, rather than merely stopping.
    // A sender that holds the write end open leaves the receiver blocked in its
    // "read to EOF" step forever while the parent is simultaneously blocked in `wait` --
    // a hang, not a failure, and nothing reports it.
    //
    // Both branches inherit the same pipe through `exec`, so the joiner shell's stdin is
    // `bwrap`'s stdin is the child's stdin.
    let writer = stdin_payload.and_then(|payload| {
        let mut pipe = child.stdin.take()?;
        let bytes = payload.to_vec();
        Some(std::thread::spawn(move || {
            let result = pipe.write_all(&bytes);
            // Explicit close, then report. Dropping `pipe` would close it too, but the
            // ordering is stated rather than left to a destructor.
            drop(pipe);
            result
        }))
    });
    Ok((child, writer))
}

/// `Stdio::piped` when there is a payload, `Stdio::null` when there is not.
///
/// Not merged: `None` means `/dev/null`, and a receiver can tell that from a stream
/// that opened and closed immediately. The capability layer frames that difference.
fn stdin_mode(payload: Option<&[u8]>) -> Stdio {
    if payload.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    }
}

/// The thread writing the child's stdin, and how to finish with it.
type StdinWriter = std::thread::JoinHandle<std::io::Result<()>>;

/// Joins the stdin writer after the child is gone.
///
/// Called only once the supervisor has been reaped or killed, which is what makes the
/// join bounded: the read end of the pipe is closed, so a writer blocked in `write`
/// unblocks with `EPIPE` rather than waiting for a reader that will never come.
///
/// ADR-0054 Decision 3a forbids an untracked writer thread. Every exit path in `run`
/// kills and reaps the child before returning, so joining here is safe on all of them.
fn finish_stdin_writer(writer: Option<StdinWriter>) -> Option<std::io::Result<()>> {
    writer.and_then(|w| w.join().ok())
}

/// The cgroup v2 control file that expresses each limit this module can enforce.
///
/// # No control is optional
///
/// The brief's rule — *a requested control is established or the execution is refused* —
/// means this returns an error rather than a shorter list. The previous version pushed
/// whatever it could and dropped the rest, which is how a `cpu_cores` of `NaN` produced a
/// cgroup with no `cpu.max` at all while the contract said CPU was required: `NaN > 0.0`
/// is false, the `if let` never fired, and the omission was invisible. A silently dropped
/// control is a required guarantee quietly not provided.
///
/// # `cpu_cores` is converted here, and only here
///
/// The portable contract speaks in fractional cores; `cpu.max` speaks in a quota of
/// microseconds per period. Nothing else in the crate performs that conversion, so there
/// is exactly one place where the two units can be confused.
///
/// # Errors
///
/// [`SandboxUnavailable::Invalid`] naming the limit that could not be expressed. The
/// [`crate::cgroup::LimitInvalid`] detail is carried through so the caller sees the
/// offending number and the range the kernel accepts.
fn controls_for(spec: &SandboxSpec) -> Result<Vec<ResourceControl>, SandboxUnavailable> {
    let mut v = Vec::new();
    if let Some(b) = spec.limits.memory_bytes {
        // Validate before pushing, so a `u64::MAX` budget is refused here -- where the
        // caller can still be told which number was wrong -- rather than becoming a
        // `memory.max` of `max`, which is how a memory ceiling quietly becomes no ceiling.
        ResourceControl::Memory { bytes: b }
            .validate()
            .map_err(|e| SandboxUnavailable::Invalid(e.to_string()))?;
        v.push(ResourceControl::Memory { bytes: b });
        // A memory ceiling evaded by swapping is not a memory ceiling, so the budget is
        // pinned to zero alongside it. `0` is a valid, meaningful `memory.swap.max`, so
        // this one is not a validation concern -- only a policy one.
        ResourceControl::Swap { bytes: 0 }
            .validate()
            .map_err(|e| SandboxUnavailable::Invalid(e.to_string()))?;
        v.push(ResourceControl::Swap { bytes: 0 });
    }
    if let Some(p) = spec.limits.max_processes {
        ResourceControl::Processes { max: p }
            .validate()
            .map_err(|e| SandboxUnavailable::Invalid(e.to_string()))?;
        v.push(ResourceControl::Processes { max: p });
    }
    if let Some(c) = spec.limits.cpu_cores {
        // An explicit conversion, with the rounding stated rather than inherited from
        // `as u64`'s truncation-toward-zero.
        //
        // `as u64` on an `f64` saturates, which is why the `f64::INFINITY` and `1e300`
        // cases used to produce a quota of `u64::MAX` -- a value the kernel stores as
        // `max`, i.e. *unlimited*, so an absurd request silently became no request at all.
        // Converting through a checked helper and letting [`ResourceControl::validate`]
        // judge the result means every one of `NaN`, `inf`, a negative value, zero and a
        // saturating magnitude is refused with a message naming it.
        //
        // The period is the CFS default of 100 ms, inside the kernel's accepted
        // `1000..=1000000` us range (verified). The quota is rounded to the nearest
        // microsecond and then floored at one period-millisecond, which is the CFS
        // bandwidth granularity: anything finer is not expressible, and rounding it to
        // the nearest representable value would *widen* a very small budget by up to
        // 1000x -- a ceiling quietly becoming a looser one.
        const PERIOD_US: u64 = 100_000;
        let scaled = c * PERIOD_US as f64;
        let quota_us = if scaled.is_finite() && scaled >= 0.0 {
            scaled.round() as u64
        } else {
            // Non-finite or negative cannot be ordered against the kernel's range at all,
            // so it is refused by validation rather than coerced here.
            u64::MAX
        };
        let cpu = ResourceControl::Cpu {
            quota_us,
            period_us: PERIOD_US,
        };
        cpu.validate()
            .map_err(|e| SandboxUnavailable::Invalid(e.to_string()))?;
        v.push(cpu);
    }
    Ok(v)
}

fn build_command(spec: &SandboxSpec) -> Result<(Vec<String>, String), SandboxUnavailable> {
    if !spec.program.is_absolute() {
        return Err(SandboxUnavailable::Invalid(format!(
            "program {} must be an absolute path; a relative one would resolve inside \
             the sandbox and silently run something else",
            spec.program.display()
        )));
    }

    let mut argv: Vec<String> = vec![
        // Namespace the process tree. `Visibility`, not `TreeLifetime`.
        "--unshare-pid".into(),
        "--unshare-ipc".into(),
        "--unshare-uts".into(),
        "--unshare-cgroup".into(),
        // Parent-death signal for the *direct* child. Documented as not being subtree
        // containment; see the module docs.
        "--die-with-parent".into(),
    ];

    if spec.network == NetworkPolicy::None {
        // Verified against a live listener on the host loopback in the Phase 4 spike.
        argv.push("--unshare-net".into());
    }

    // A tmpfs root: nothing from the host filesystem is visible unless bound below.
    // `--ro-bind /usr` and friends are then added back, because a capability with no
    // runtime at all cannot do anything.
    argv.push("--tmpfs".into());
    argv.push("/tmp".into());

    // The one source of truth: the daemon's state-root validation asks this same
    // function what will be mounted, so the two cannot disagree. Inline it here and
    // the validator silently checks a shorter list than the sandbox actually builds.
    for dir in host_backed_bind_destinations() {
        argv.push("--ro-bind".into());
        argv.push(dir.into());
        argv.push(dir.into());
    }

    for p in &spec.fs.read_only {
        argv.push("--ro-bind".into());
        argv.push(p.display().to_string());
        argv.push(p.display().to_string());
    }
    for p in &spec.fs.read_write {
        argv.push("--bind".into());
        argv.push(p.display().to_string());
        argv.push(p.display().to_string());
    }

    // Paths that must be absent get an empty tmpfs over them, so a refusal is
    // observable rather than merely implied by a missing grant.
    for p in &spec.fs.denied {
        argv.push("--tmpfs".into());
        argv.push(p.display().to_string());
    }

    argv.push("--proc".into());
    argv.push("/proc".into());
    argv.push("--dev".into());
    argv.push("/dev".into());
    argv.push("--chdir".into());
    argv.push(spec.working_dir.display().to_string());

    // The child's environment, explicitly. `--clearenv` first so nothing leaks from
    // the supervisor, then only what the caller granted.
    argv.push("--clearenv".into());
    for (k, v) in &spec.env {
        argv.push("--setenv".into());
        argv.push(k.clone());
        argv.push(v.clone());
    }

    // `--` ends bwrap's own options, so a program path or argument beginning with
    // `-` cannot be reinterpreted as an option to the sandbox tool itself.
    argv.push("--".into());
    let program = spec.program.display().to_string();
    argv.push(program.clone());
    argv.extend(spec.args.iter().cloned());

    Ok((argv, program))
}

/// The environment the supervisor itself holds, for tests.
///
/// Deliberately *not* a public accessor: a function that returned the process
/// environment would be an invitation, and the credential boundary is enforced by
/// never building one.
/// An environment map with nothing in it, for tests that assert closure.
#[must_use]
pub fn empty_env() -> BTreeMap<String, String> {
    BTreeMap::new()
}

/// The `ResourceLimits` a test should use when it wants ceilings observed rather than
/// enforced.
#[must_use]
pub fn observed_only_limits() -> ResourceLimits {
    ResourceLimits {
        memory_bytes: Some(64 * 1024 * 1024),
        max_processes: Some(32),
        cpu_cores: Some(0.5),
        ..ResourceLimits::default()
    }
}

// `#[cfg(unix)]`, and this is the one place the `cfg` is both necessary and legal: every
// test below asserts Linux kernel behaviour -- `bwrap` argv, a tmpfs root, a network
// namespace, an empty environment -- and none of it exists on another platform. Gating the
// module rather than each test is honest about that, and `cfg` is permitted here because
// this crate is an `orxnud-platform-*`; outside one, G3 forbids it.
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::execution_control::{AttemptControl, ProcessScope};

    /// A real child is spawned through the same gated launcher production uses. Its
    /// first capability action writes a marker; the marker must not appear until the
    /// parent has registered the actual process scope and released the child-side gate.
    /// Narrow bwrap-backed check of the production gate ordering. The gate is checked
    /// by the host launcher *before* `exec bwrap`, so bwrap's private /tmp mount cannot
    /// affect it. This host did not complete a sandboxed marker write after release, so
    /// only the pre-release barrier is asserted here; that limitation is reported.
    #[test]
    fn bwrap_launcher_honours_the_child_gate() {
        if !BwrapRunner::probe().visibility {
            return;
        }
        let dir =
            std::path::PathBuf::from(format!("/var/tmp/orxnud-bwrap-gate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("test dir");
        let marker = dir.join("capability-ran");
        let _ = std::fs::remove_file(&marker);
        let mut spec = SandboxSpec::new("/bin/sh")
            .arg("-c")
            .arg(format!("printf ok > {}", marker.display()))
            .grant_rw(dir.clone());
        spec.requires.resources = crate::contract::Resource::Observed;
        spec = spec.with_deadline(Duration::from_secs(3));
        let control = std::sync::Arc::new(AttemptControl::new());
        control.release();
        control.hold_child_release_for_test();
        let runner_control = std::sync::Arc::clone(&control);
        let handle =
            std::thread::spawn(move || BwrapRunner::new().run_with_control(&spec, &runner_control));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(
            !marker.exists(),
            "bwrap capability ran before the child gate was released"
        );
        assert!(control.registration_succeeded());
        control.permit_child_release_for_test();
        let _result = handle.join().expect("bwrap runner joined");
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while !marker.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(marker.exists(), "bwrap capability should run after release");
        if let Some(path) = control.child_gate_path() {
            let _ = std::fs::remove_file(path);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_real_child_runs_only_after_scope_registration_and_release() {
        let dir = {
            let base =
                std::env::temp_dir().join(format!("orxnud-launch-barrier-{}", std::process::id()));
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
        let marker = dir.join("capability-ran");
        let gate = dir.join("release.gate");
        let argv = vec!["-c".to_owned(), format!("printf ok > {}", marker.display())];
        let (mut child, writer) =
            spawn_supervisor("/bin/sh", &argv, None, None, Some(&gate)).expect("spawn gated child");
        drop(writer);
        let control = AttemptControl::new();
        control.arm_child_gate(gate.clone());
        let scope = ProcessScope::observe(child.id(), None).expect("observe real child");
        control.register_scope(scope);
        assert!(control.has_verifiable_scope());

        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(
            !marker.exists(),
            "capability executed before the child-side gate was released"
        );

        assert!(control.release_child_gate());
        let _status = child.wait().expect("reap child");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !marker.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(marker.exists(), "capability should run after release");
        control.clear_scope();
        let _ = std::fs::remove_file(&gate);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A cancellation that arrives before release wins: the gated child is killed and
    /// reaped without ever performing its capability action.
    /// A real child is spawned through the production launcher, then the actual
    /// process-scope registration is forced to fail. The gate must remain closed, the
    /// child must be reaped, and the shared cleanup must leave no stale control state.
    #[test]
    fn failed_process_registration_prevents_execution_and_cleans_up() {
        let dir = {
            let base = std::env::temp_dir().join(format!(
                "orxnud-registration-failure-{}",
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
        let marker = dir.join("capability-ran");
        let gate = dir.join("release.gate");
        let argv = vec!["-c".to_owned(), format!("printf ok > {}", marker.display())];
        let (child, writer) =
            spawn_supervisor("/bin/sh", &argv, None, None, Some(&gate)).expect("spawn gated child");
        drop(writer);
        let child = OwnedProcess::new(child);

        let control = AttemptControl::new();
        control.arm_child_gate(gate.clone());
        control.fail_next_registration_for_test();
        let scope = ProcessScope::observe(child.id(), None).expect("observe real child");
        assert!(
            !control.register_scope(scope),
            "registration failure must be observable"
        );
        assert!(!control.registration_succeeded());
        assert!(!control.child_released());

        // The production failure path: terminate/reap the gated child and clean up.
        let _ = child.terminate();
        let _ = child.wait();
        control.abort_launch(Some(&gate));

        assert!(!control.registration_succeeded());
        assert!(!control.child_released());
        assert!(control.cancel_requested());
        assert!(!gate.exists(), "gate resource must be removed");
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(
            !marker.exists(),
            "capability must never execute on failed registration"
        );

        // Idempotent duplicate cleanup cannot signal anything or recreate the gate.
        control.abort_launch(Some(&gate));
        assert!(!control.registration_succeeded());
        assert!(!marker.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Cancellation racing a failed registration cannot release the child.
    #[test]
    fn cancellation_racing_registration_failure_never_releases() {
        let dir = {
            let base = std::env::temp_dir().join(format!(
                "orxnud-registration-cancel-race-{}",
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
        let marker = dir.join("capability-ran");
        let gate = dir.join("release.gate");
        let argv = vec!["-c".to_owned(), format!("printf ok > {}", marker.display())];
        let (child, writer) =
            spawn_supervisor("/bin/sh", &argv, None, None, Some(&gate)).expect("spawn gated child");
        drop(writer);
        let child = OwnedProcess::new(child);
        let control = AttemptControl::new();
        control.arm_child_gate(gate.clone());
        control.fail_next_registration_for_test();

        // Cancellation arrives while registration is still in flight.
        control.request_cancel();
        let scope = ProcessScope::observe(child.id(), None).expect("observe real child");
        let _ = control.register_scope(scope);
        assert!(!control.release_child_gate(), "cancel must win the race");
        let _ = child.terminate();
        let _ = child.wait();
        control.abort_launch(Some(&gate));
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(!marker.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn claim_loss_before_release_prevents_capability_execution() {
        let dir = {
            let base = std::env::temp_dir().join(format!(
                "orxnud-launch-barrier-cancel-{}",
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
        let marker = dir.join("capability-ran");
        let gate = dir.join("release.gate");
        let argv = vec!["-c".to_owned(), format!("printf ok > {}", marker.display())];
        let (mut child, writer) =
            spawn_supervisor("/bin/sh", &argv, None, None, Some(&gate)).expect("spawn gated child");
        drop(writer);
        let control = AttemptControl::new();
        control.arm_child_gate(gate.clone());
        control
            .register_scope(ProcessScope::observe(child.id(), None).expect("observe real child"));

        // This is what an authoritative claim loss before release looks like.
        control.request_cancel();
        assert!(
            !control.release_child_gate(),
            "a lost claim must not release the capability"
        );
        let _ = child.kill();
        let _ = child.wait();
        std::thread::sleep(std::time::Duration::from_millis(100));
        assert!(
            !marker.exists(),
            "a gated child must not execute after cancellation"
        );
        control.clear_scope();
        let _ = std::fs::remove_file(&gate);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Once a child is reaped, its owned handle can no longer signal anything, so a
    /// late control operation cannot hit a reused pid.
    #[test]
    fn a_reaped_child_handle_cannot_signal_again() {
        let mut child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg("exec sleep 30")
            .spawn()
            .expect("spawn child");
        let scope = ProcessScope::observe(child.id(), None).expect("observe child");
        assert!(scope.is_still_this_process());
        child.kill().expect("first signal reaches the owned child");
        let _ = child.wait();
        assert!(
            !scope.is_still_this_process(),
            "the reaped scope no longer names a live process"
        );
        // The owned handle may still accept a kill call after wait on some platforms,
        // but the reaped scope no longer names a live process, and no signal path in
        // this crate targets a numeric pid from a ProcessScope.
        let _ = child.kill();
    }

    // ------------------------------------------- one source of truth for the mounts

    /// **Every host-backed mount `build_command` emits is in
    /// [`host_backed_bind_destinations`], and nothing else is.**
    ///
    /// # Why this test exists
    ///
    /// The daemon validates its state root and workspace against that set, so a mount
    /// that appears in the argv without appearing in the set is a location the daemon
    /// believes is safe and the sandbox actually mounts. The two lists lived in the same
    /// expression when this was written; a future edit that adds a bind — a new system
    /// directory, a capability-supplied runtime path — would leave the validator
    /// checking a shorter list than the sandbox builds, and nothing else would notice.
    ///
    /// This test fails in that case, in the direction that matters: it reads the real
    /// rendered argv rather than re-deriving the expectation, so it cannot agree with a
    /// wrong implementation.
    ///
    /// # Why it is not a tautology
    ///
    /// It is not comparing the function with itself. The expected set is rebuilt here
    /// from the argv by walking the flag pairs, which is a different traversal from the
    /// filter the function performs — and it also pins the *literal destination
    /// strings*, which is what the daemon's validator needs, rather than the resolved
    /// host paths.
    #[test]
    fn every_host_backed_bind_in_the_argv_is_in_the_destination_set() {
        let spec = SandboxSpec::new("/bin/true");
        let (argv, _program) = build_command(&spec).expect("a trivial spec renders");

        // Every `--ro-bind SRC DEST` and `--bind SRC DEST` pair, in order.
        let mut i = 0;
        let mut bound: Vec<String> = Vec::new();
        while i < argv.len() {
            if argv[i] == "--ro-bind" || argv[i] == "--bind" {
                let src = argv
                    .get(i + 1)
                    .expect("a bind flag is followed by a source");
                let dest = argv
                    .get(i + 2)
                    .expect("a bind flag is followed by a destination");
                // Source and destination are the same string for the system binds this
                // checks; a capability grant uses its own path. Only the *destination*
                // matters for overlap, so that is what is collected.
                assert_eq!(
                    src, dest,
                    "a bind whose source and destination differ is a capability grant, not a \
                     system bind; this check is about the system mounts"
                );
                bound.push(dest.clone());
                i += 3;
            } else {
                i += 1;
            }
        }

        let expected: Vec<&str> = host_backed_bind_destinations();
        // The system binds are the ones whose destination is a candidate. A grant path
        // that happens to equal a candidate is indistinguishable here and is fine: it
        // would be bound either way, and the daemon's validator sees it.
        for dest in &bound {
            assert!(
                expected.contains(&dest.as_str()),
                "build_command emitted --ro-bind for {dest}, which \
                 host_backed_bind_destinations() does not report; the daemon's state-root \
                 validator would not know this path is mounted"
            );
        }
        for want in &expected {
            assert!(
                bound.iter().any(|b| b == want),
                "host_backed_bind_destinations() reports {want}, but build_command does not \
                 bind it; the daemon would reject a state root beneath a path that is not \
                 actually mounted"
            );
        }
    }

    /// The candidate list and the filtered set agree about what exists.
    ///
    /// A candidate that does not exist is filtered out, and one that does is kept — the
    /// filter is the whole mechanism by which the daemon learns what will be mounted on
    /// *this* host, so it is worth pinning both halves rather than only the set.
    #[test]
    fn the_destination_set_is_the_candidate_list_filtered_by_existence() {
        let set = host_backed_bind_destinations();
        for candidate in HOST_BACKED_BIND_CANDIDATES {
            let exists = std::path::Path::new(candidate).exists();
            assert_eq!(
                set.contains(candidate),
                exists,
                "{} is {} but the destination set {} it; the daemon's overlap check \
                 depends on this filter being exactly the build's own",
                candidate,
                if exists { "present" } else { "absent" },
                if set.contains(candidate) {
                    "includes"
                } else {
                    "excludes"
                }
            );
        }
        assert!(
            set.len() <= HOST_BACKED_BIND_CANDIDATES.len(),
            "the filtered set cannot be larger than the candidate list"
        );
    }

    // ------------------------------------------- `Refused` means "before", structurally

    /// This file's own text, at compile time.
    ///
    /// `include_str!` rather than a `fs::read` of a path: the constant is checked against
    /// the file being compiled, so a renamed or moved module cannot leave the check reading
    /// something else, and there is no path to get wrong.
    const SOURCE: &str = include_str!("linux.rs");

    /// The production `BwrapRunner::run` body, with comments and the test module removed.
    ///
    /// Comments have to go because this function's own documentation names every status it
    /// is *about*, and a check that could not tell a mention from a construction would be a
    /// check nobody could satisfy. Stripping whole lines is enough: a construction is always
    /// on a line of its own or the first of a struct literal, so no line here has a
    /// construction and a comment in the same place.
    fn production_run() -> String {
        let body = SOURCE
            .split_once("impl BwrapRunner {")
            .expect("the Linux runner's impl must still be here")
            .1
            .split_once("#[cfg(all(test, unix))]")
            .expect("the test module must still be here")
            .0;
        body.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// **`ExecutionStatus::Refused` may only be constructed before `spawn_supervisor`.**
    ///
    /// # Why a source check and not a test
    ///
    /// The property is about control flow, and the control flow in question is unreachable
    /// by execution: the give-up branch fires only when a host delegates a cgroup base
    /// *and* the supervisor fails to appear in it within two seconds. A test that provoked
    /// it would need that host, so on every other machine it would either skip or — worse —
    /// pass vacuously, which is how "the boundary was never exercised" comes to read as
    /// success.
    ///
    /// So the check is on the text, and it is a real check rather than a comment: it finds
    /// the one call that starts a process and asserts that no `Refused` is constructed after
    /// it. `Refused` means "nothing ran", and a caller reads that as permission to repeat the
    /// effect; the single site that violated it returned a status indistinguishable from the
    /// five legitimate refusals, and the capability layer had no way to tell them apart.
    ///
    /// `Abandoned` exists so that site has a correct value to return, and this is what keeps
    /// it correct. The failure mode it guards against is a future edit adding a sixth
    /// pre-spawn refusal *below* the spawn point, which would compile, pass every other test
    /// in the workspace, and re-open the same hole.
    #[test]
    fn no_refusal_is_constructed_after_a_process_exists() {
        let run = production_run();
        let spawn = run
            .find("spawn_supervisor(")
            .expect("the spawn call must still be here; if it moved, this check is stale");
        for (at, _) in run.match_indices("ExecutionStatus::Refused") {
            assert!(
                at < spawn,
                "an ExecutionStatus::Refused is constructed at byte {at} of `run`, which is \
                 after the spawn point at byte {spawn}. `Refused` claims nothing ran, so it may \
                 only be built before a process exists; a failure after the spawn point is \
                 `ExecutionStatus::Abandoned` or `ExecutionStatus::Killed`."
            );
        }
    }

    /// The same property stated from the other side: the post-spawn give-up really does
    /// report the post-spawn value, and the pre-spawn count is what it is claimed to be.
    ///
    /// Without it the check above would also pass on a build that had *deleted* the
    /// membership check, or that had reached it and returned nothing at all.
    #[test]
    fn the_post_spawn_give_up_reports_abandoned_and_the_pre_spawn_refusals_are_five() {
        let run = production_run();
        let spawn = run
            .find("spawn_supervisor(")
            .expect("the spawn call must still be here");
        let abandon = run
            .find("ExecutionStatus::Abandoned")
            .expect("the membership check must report a value that admits a process existed");
        assert!(
            abandon > spawn,
            "the abandonment has to be reachable, so it must be constructed after the spawn \
             point, not above it"
        );
        assert_eq!(
            run.match_indices("ExecutionStatus::Refused").count(),
            5,
            "five pre-spawn refusals, and no sixth: the availability check, the limit \
             translation, the required-but-unnamed rule, cgroup creation under Required, and \
             command construction"
        );
    }

    #[test]
    fn a_relative_program_is_refused_rather_than_reinterpreted() {
        let spec = SandboxSpec::new("relative/path");
        match build_command(&spec) {
            Err(SandboxUnavailable::Invalid(why)) => {
                assert!(why.contains("absolute"), "{why}");
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn the_environment_is_cleared_before_anything_is_granted() {
        let spec = SandboxSpec::new("/bin/true").env("ALLOWED", "yes");
        let (argv, _) = build_command(&spec).expect("build");
        let clear = argv
            .iter()
            .position(|a| a == "--clearenv")
            .expect("--clearenv");
        let setenv = argv.iter().position(|a| a == "--setenv").expect("--setenv");
        assert!(
            clear < setenv,
            "--clearenv must come first, or the grant is a lie"
        );
        // And only the granted variable appears.
        assert_eq!(argv.iter().filter(|a| *a == "ALLOWED").count(), 1);
    }

    #[test]
    fn no_networking_means_a_network_namespace() {
        let spec = SandboxSpec::new("/bin/true");
        let (argv, _) = build_command(&spec).expect("build");
        assert!(
            argv.iter().any(|a| a == "--unshare-net"),
            "no network must mean a netns"
        );
    }

    #[test]
    fn granted_network_omits_the_namespace() {
        let spec = SandboxSpec::new("/bin/true").with_network();
        let (argv, _) = build_command(&spec).expect("build");
        assert!(
            !argv.iter().any(|a| a == "--unshare-net"),
            "granting network must remove the netns, not merely not add it"
        );
    }

    #[test]
    fn the_program_and_its_arguments_are_after_a_double_dash() {
        // A hostile argument beginning with `-` must not become an option to bwrap.
        let spec = SandboxSpec::new("/bin/echo")
            .arg("--unshare-everything")
            .arg("-x");
        let (argv, program) = build_command(&spec).expect("build");
        let sep = argv.iter().position(|a| a == "--").expect("--");
        assert_eq!(argv[sep + 1], program);
        assert_eq!(argv[sep + 2], "--unshare-everything");
        assert_eq!(argv[sep + 3], "-x");
    }

    #[test]
    fn the_namespace_probe_runs_the_product_argv_not_the_host_root() {
        let probe: Vec<String> = BwrapRunner::namespace_probe_command()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let (product, _) = build_command(&SandboxSpec::new("/bin/true")).expect("build");
        assert_eq!(
            probe, product,
            "the probe must run the same argv as a production execution, or it measures a \
             different sandbox"
        );
        assert!(
            !probe
                .windows(3)
                .any(|w| w[0] == "--ro-bind" && w[1] == "/" && w[2] == "/"),
            "the probe must not mount the host root; that is not the product's path \
             confinement: {probe:?}"
        );
    }

    #[test]
    fn a_denied_path_gets_an_empty_tmpfs_so_refusal_is_observable() {
        let spec = SandboxSpec::new("/bin/true").deny("/home/user/.ssh");
        let (argv, _) = build_command(&spec).expect("build");
        // Not `position(...)`: `/tmp` also gets a tmpfs, and the first match is that
        // one. Search for the *pair* instead.
        let overmounted = argv
            .windows(2)
            .any(|w| w[0] == "--tmpfs" && w[1] == "/home/user/.ssh");
        assert!(overmounted, "the denied path must be overmounted: {argv:?}");
    }

    #[test]
    fn a_capped_reader_keeps_the_cap_and_counts_the_drop() {
        let big = vec![b'x'; 40_000];
        let mut src = std::io::Cursor::new(big);
        let out = read_capped(&mut Some(&mut src), 1_000);
        assert_eq!(out.bytes.len(), 1_000, "the cap must hold");
        assert!(out.truncated, "truncation must be reported");
        assert_eq!(out.dropped, 39_000);
    }

    #[test]
    fn an_uncapped_reader_keeps_everything() {
        let mut src = std::io::Cursor::new(vec![7u8; 100]);
        let out = read_capped(&mut Some(&mut src), 1_000_000);
        assert_eq!(out.bytes.len(), 100);
        assert!(!out.truncated);
        assert_eq!(out.dropped, 0);
    }

    #[test]
    fn a_missing_pipe_is_an_empty_stream_not_a_panic() {
        let mut nothing: Option<std::io::Cursor<Vec<u8>>> = None;
        let out = read_capped(&mut nothing, 1024);
        assert!(out.bytes.is_empty() && !out.truncated);
    }

    #[test]
    fn the_probe_reports_what_the_host_actually_provides() {
        // Not an assertion that a guarantee *is* available — this host may provide
        // none of them. The assertion is that the probe runs and reports honestly,
        // so a caller can decide before dispatch.
        let have = BwrapRunner::probe();
        // bwrap is installed on the Phase 4 host, so visibility must be found.
        assert!(
            have.visibility,
            "bwrap is installed; the probe must find it"
        );
        // Resources are reported against ground truth rather than a hardcoded `false`.
        //
        // These tests used to assert "this host delegates nothing", which was true when
        // they were written and stopped being true when delegation was found. A test that
        // encodes a host property as a constant reports the wrong problem the moment the
        // host changes -- it is a change detector, not a check of the probe.
        let av = CgroupV2::discover().availability;
        assert_eq!(
            have.resources,
            av.memory || av.processes || av.cpu,
            "the probe must report exactly what the cgroup hierarchy allows"
        );
        if !have.resources {
            assert!(!av.memory && !av.processes && !av.cpu);
        }
    }

    #[test]
    fn a_required_resource_control_that_cannot_be_written_is_refused() {
        // The fail-closed rule, exercised against the availability the host actually
        // reports rather than against an assumption about which host that is.
        //
        // When this host *can* limit, the honest assertion is that a required spec runs;
        // when it cannot, the honest assertion is a refusal. Either way the rule is the
        // same: never run a required ceiling without one.
        let have = BwrapRunner::probe();
        let mut spec = SandboxSpec::new("/bin/true");
        spec.requires.resources = crate::contract::Resource::Required;
        spec.limits.memory_bytes = Some(64 * 1024 * 1024);
        let result = BwrapRunner::new().run(&spec).expect("run");
        if have.resources {
            assert!(
                !matches!(result.status, ExecutionStatus::Refused(_)),
                "a required ceiling this host can enforce must not be refused: {:?}",
                result.status
            );
        } else {
            match result.status {
                ExecutionStatus::Refused(SandboxUnavailable::GuaranteeUnavailable {
                    guarantee,
                    ..
                }) => assert_eq!(guarantee, "OS-enforced resource ceilings"),
                other => panic!("expected a refusal, got {other:?}"),
            }
        }
    }

    #[test]
    fn an_observed_ceiling_is_either_enforced_or_reported_as_unproven() {
        // The honest degradation, both branches: with `Observed`, a ceiling the platform
        // provides is enforced, and one it cannot provide is recorded as a gap. Never a
        // silent run with no ceiling and no record.
        use crate::contract::Resource;
        let have = BwrapRunner::probe();
        let mut spec = SandboxSpec::new("/bin/true");
        spec.requires.resources = Resource::Observed;
        spec.limits.memory_bytes = Some(64 * 1024 * 1024);
        let result = BwrapRunner::new().run(&spec).expect("run");
        if have.resources {
            assert!(
                !result
                    .unproven
                    .iter()
                    .any(|(g, _)| *g == "OS-enforced memory ceiling"),
                "an enforced ceiling must not be reported as unproven"
            );
        } else {
            assert!(
                result
                    .unproven
                    .iter()
                    .any(|(g, _)| *g == "OS-enforced memory ceiling"),
                "an unenforced ceiling must be reported: {:?}",
                result.unproven
            );
        }
    }

    // ------------------------------------------------------- V-46: limit validation

    #[test]
    fn required_ceilings_with_nothing_to_enforce_are_refused_not_run_unbounded() {
        // The fail-open that measurement found, and the worst of the set.
        //
        // Before this, `spec.requires.resources = Required` with every limit unset
        // produced a cgroup-free run that reported `Exited(0)` and `unproven: []`. A
        // required guarantee was silently absent with nothing recorded anywhere that it
        // was missing -- the run looked clean while enforcing nothing at all.
        //
        // Refused as incoherent, and refused *before* any process exists.
        let mut spec = SandboxSpec::new("/bin/true");
        spec.requires.resources = Resource::Required;
        let result = BwrapRunner::new().run(&spec).expect("run returns a result");
        match result.status {
            ExecutionStatus::Refused(SandboxUnavailable::Invalid(why)) => {
                assert!(
                    why.contains("no ceiling was named"),
                    "the refusal must name the incoherence: {why}"
                );
            }
            other => panic!(
                "a required guarantee with nothing to enforce must be refused, got {other:?} \
                 -- an unbounded run reporting success is the fail-open this closes"
            ),
        }
        assert_eq!(
            result.elapsed,
            Duration::ZERO,
            "the refusal must not have waited"
        );
        assert!(result.stdout.bytes.is_empty(), "nothing may have run");
    }

    #[test]
    fn an_observed_request_with_no_ceilings_is_permitted() {
        // The other side of the same rule, so the refusal cannot be a blanket ban.
        //
        // `Observed` means "make sure you could enforce these, and I accept best effort" --
        // with no ceiling named there is nothing to enforce and nothing to report.
        let mut spec = SandboxSpec::new("/bin/true");
        spec.requires.resources = Resource::Observed;
        let result = BwrapRunner::new().run(&spec).expect("run");
        assert!(
            !matches!(result.status, ExecutionStatus::Refused(_)),
            "an observed request with no ceilings is coherent: {:?}",
            result.status
        );
    }

    #[test]
    fn a_nan_or_infinite_cpu_budget_is_refused_rather_than_dropped_or_widened() {
        // The silent-drop defect, pinned.
        //
        // `NaN > 0.0` is false, so the old `if let ... && c > 0.0` never fired and the CPU
        // control vanished: a *required* CPU ceiling ran with no CPU ceiling, silently.
        // `f64::INFINITY` was worse in the other direction -- `as u64` saturates, so the
        // quota became `u64::MAX`, which the kernel stores as `max`, i.e. *unlimited*.
        // Both now refuse, and both refuse before a cgroup exists.
        for cores in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, 0.0] {
            let mut spec = SandboxSpec::new("/bin/true");
            spec.requires.resources = Resource::Required;
            spec.limits.cpu_cores = Some(cores);
            let err = controls_for(&spec).expect_err(&format!(
                "cpu_cores={cores} must be refused, not silently dropped"
            ));
            assert!(
                matches!(err, SandboxUnavailable::Invalid(_)),
                "an unusable budget is an invalid configuration, got {err:?}"
            );
            let result = BwrapRunner::new().run(&spec).expect("run returns a result");
            assert!(
                matches!(result.status, ExecutionStatus::Refused(_)),
                "cpu_cores={cores} must not run: {:?}",
                result.status
            );
            assert_eq!(
                result.elapsed,
                Duration::ZERO,
                "cpu_cores={cores} must be refused before any process exists"
            );
        }
    }

    #[test]
    fn an_unlimited_memory_budget_is_refused_rather_than_becoming_no_limit() {
        // `memory.max` is signed in the kernel, so `u64::MAX` is stored as the literal
        // `max`: verified by write-then-read on this host. A capability asking for an
        // enormous memory budget would otherwise get an uncapped workload while believing
        // it was bounded.
        let mut spec = SandboxSpec::new("/bin/true");
        spec.requires.resources = Resource::Required;
        spec.limits.memory_bytes = Some(u64::MAX);
        let err = controls_for(&spec).expect_err("u64::MAX is not a memory ceiling");
        assert!(err.to_string().contains("memory"), "{err}");

        let result = BwrapRunner::new().run(&spec).expect("run returns a result");
        assert!(
            matches!(result.status, ExecutionStatus::Refused(_)),
            "an uncapped memory request must not run as though it were capped: {:?}",
            result.status
        );
    }

    #[test]
    fn a_zero_process_budget_is_refused_before_a_cgroup_is_created() {
        // `pids.max = 0` is accepted by the kernel and admits no process at all,
        // including the payload. Honouring it would surface much later, as a supervisor
        // that failed to join, with no mention of the number responsible.
        let mut spec = SandboxSpec::new("/bin/true");
        spec.requires.resources = Resource::Required;
        spec.limits.max_processes = Some(0);
        let err = controls_for(&spec).expect_err("0 processes admits no payload");
        assert!(err.to_string().contains("processes"), "{err}");
        let result = BwrapRunner::new().run(&spec).expect("run returns a result");
        assert!(
            matches!(result.status, ExecutionStatus::Refused(_)),
            "{:?}",
            result.status
        );
    }

    #[test]
    fn fractional_cores_convert_to_the_exact_microsecond_quota() {
        // The unit conversion, stated and tested.
        //
        // The portable contract speaks fractional cores; `cpu.max` speaks a quota of
        // microseconds per period. Half a core at the 100 ms CFS period is 50 000 us.
        // Asserting the rendered value is what makes the conversion auditable: a change
        // of period, or a switch to `round` vs truncation, moves these numbers.
        let quota = |cores: f64| -> String {
            let mut spec = SandboxSpec::new("/bin/true");
            spec.limits.cpu_cores = Some(cores);
            controls_for(&spec)
                .expect("expressible")
                .into_iter()
                .find(|c| c.file() == "cpu.max")
                .expect("a cpu control")
                .value()
        };
        assert_eq!(quota(0.5), "50000 100000");
        assert_eq!(quota(1.0), "100000 100000");
        assert_eq!(quota(0.25), "25000 100000");
        assert_eq!(quota(2.0), "200000 100000");
        // A value too fine to express is refused rather than rounded *up* to the
        // granularity, which would widen a very small budget by up to 1000x.
        assert!(
            controls_for(&{
                let mut s = SandboxSpec::new("/bin/true");
                s.limits.cpu_cores = Some(0.000001);
                s
            })
            .is_err(),
            "a millionth of a core is below the CFS granularity and must be refused, not \
             rounded up to something looser"
        );
    }

    #[test]
    fn a_memory_ceiling_implies_no_swap() {
        // A memory ceiling evaded by swapping is not a memory ceiling, so swap is pinned
        // to zero alongside it. Asserted because it is a policy the platform adds on the
        // caller's behalf: a capability that asked only for memory gets a swap decision
        // too, and that should be visible rather than incidental.
        let mut spec = SandboxSpec::new("/bin/true");
        spec.limits.memory_bytes = Some(32 * 1024 * 1024);
        let controls = controls_for(&spec).expect("memory is expressible");
        let files: Vec<&str> = controls.iter().map(|c| c.file()).collect();
        assert!(
            files.contains(&"memory.max") && files.contains(&"memory.swap.max"),
            "a memory ceiling must pin swap as well: {files:?}"
        );
        let swap = controls
            .iter()
            .find(|c| c.file() == "memory.swap.max")
            .unwrap();
        assert_eq!(
            swap.value(),
            "0",
            "swap must be forbidden, not merely bounded"
        );
    }

    #[test]
    fn a_request_with_no_limits_at_all_produces_no_controls() {
        // The distinction the refusal above depends on: "no ceilings named" must be
        // distinguishable from "ceilings named", or the refusal would be unfalsifiable.
        let spec = SandboxSpec::new("/bin/true");
        assert!(
            controls_for(&spec)
                .expect("an empty set is not an error")
                .is_empty(),
            "a spec that names no ceiling must yield no control"
        );
    }
}
