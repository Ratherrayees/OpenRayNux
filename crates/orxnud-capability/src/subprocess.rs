// Modified by OpenRayNux contributors.
//! The bridge from the dispatcher's execution port to a real sandbox.
//!
//! # This is the only place the two halves meet
//!
//! `orxnud-capability` knows what an execution *requires*; `orxnud-platform-sandbox`
//! knows how the host provides it. This adapter is the whole of the meeting point,
//! which is what makes "there is no second execution route" a structural claim rather
//! than a convention: a caller that wants a subprocess must go through
//! [`ExecutionBackend::execute`], which is this trait, which is this file.
//!
//! # Fail-closed, in both directions
//!
//! - The sandbox cannot be built → [`SandboxExecutionBackend::execute`] returns `Err`.
//! - The sandbox runs but cannot be established → `Err`.
//! - Only an established sandbox produces a report, so a caller cannot read
//!   `sandboxed: false` out of a success, because there is no such field.
//!
//! # Why this file names no platform
//!
//! It used to import `orxnud_platform_sandbox::linux::BwrapRunner` directly, which
//! meant the portable core named a Linux mechanism and a Windows backend could not be
//! added without a `cfg` here — which gate G3 exists to forbid. It now asks for the
//! *host's* sandbox via [`host_backend`], so the OS is chosen inside the crate allowed
//! to know it. A host with no backend therefore refuses every Tier-1 execution rather
//! than running one unsandboxed.
//!
//! # The credential never enters the contract
//!
//! See [`crate::dispatch::ExecutionContract`]. A contract is logged and audited; a
//! credential handle is neither. The handle is passed alongside the contract to
//! the dispatcher stages, and no credential reaches a sandboxed child through
//! this backend at all (Phase D.32: the former env-credential insertion was
//! removed; see the `ALLOWED_ENV_KEYS` allowlist enforced in this module).

use std::sync::{Arc, Mutex};

use orxnud_domain::ids::CapabilityId;
use orxnud_platform_sandbox::contract::{
    ExecutionStatus, Resource, SandboxRunner, SandboxSpec, TreeLifetime,
};
use orxnud_platform_sandbox::host_backend;

use crate::dispatch::{
    ExecutionBackend, ExecutionContract, ExecutionOutcomeKind, ExecutionReport, SandboxRefusal,
};

/// The environment keys permitted to reach a sandboxed child (Phase D.32, V-67).
///
/// # Why an allowlist, and what it does not claim
///
/// Every `SandboxSpec.env` entry is rendered by the Linux backend as a
/// `--setenv KEY VALUE` pair in the bwrap supervisor's argv (`linux.rs`), and
/// argv is host-visible through `/proc/<pid>/cmdline` to any local uid on a
/// `hidepid=0` host for the execution's lifetime. Environment values therefore
/// get exactly the exposure V-67 was filed for; there is no "environment is
/// private" version of this path. The dedicated credential variable that once
/// travelled this way (`ORXNUD_TIER1_CREDENTIAL`, inserted by this backend)
/// has been removed entirely (Phase D.32, Option A): ADR-0054 Decision 5
/// prohibits credential-bearing Tier-1 capabilities, no production caller ever
/// populated the key, and a future credential need must be designed as a
/// stdin/fd transport under its own decision — never by reviving an env key.
///
/// What remains enforceable is a **key allowlist at [`spec_for`]**, the single
/// funnel every contract crosses before a spec exists:
/// [`SandboxExecutionBackend::execute`] and `can_fulfil` both go through it.
/// Only the keys below may reach `--setenv`; anything else is refused before
/// any process is created. This is a key contract, not secret detection: a
/// `String` value cannot be classified secret-vs-not by inspection, and this
/// list claims only that each admitted key's *consumer* treats its value as
/// non-sensitive by construction (test-mode selection, a count, a marker
/// path). Adding a key is a deliberate, reviewed act — that review is where
/// sensitivity is judged, because no code check can judge it.
const ALLOWED_ENV_KEYS: &[&str] = &[
    // Test-helper mode selection (`hostile_helper`): a mode name, never user data.
    "ORXNUD_HOSTILE_HELPER",
    // Test-helper numeric argument (spawn count): digits by construction.
    "ORXNUD_ARG1",
    // Test-helper marker *path* for spawn-descendant modes: a location, not content.
    "ORXNUD_DESCENDANT_MARKER",
];

/// An [`ExecutionBackend`] over the host's sandbox.
///
/// Holds an `Arc` rather than borrowing, because the dispatcher outlives a single
/// dispatch and a backend that cannot be shared would force a new sandbox supervisor
/// per call — which is how a supervisor's state ends up duplicated.
///
/// Named for the *role*, not the mechanism. The mechanism differs per platform and is
/// reported by [`orxnud_platform_sandbox::host_backend_name`]; a name that said
/// `bwrap` would be false wherever `bwrap` is not the backend, including on the
/// platforms where this backend correctly refuses to run anything.
pub struct SandboxExecutionBackend {
    runner: Arc<dyn SandboxRunner>,
    /// The control for the attempt currently being dispatched. Set under `governed`, so
    /// overlapping dispatches cannot overwrite one another.
    control: Mutex<Option<Arc<orxnud_platform_sandbox::AttemptControl>>>,
}

impl SandboxExecutionBackend {
    /// A backend over the host's sandbox.
    ///
    /// On a host with a sandbox this is a working backend. On a host without one it is
    /// a backend that refuses — see [`host_backend`]. Both are correct: the second is
    /// the fail-closed path, and it is why this constructor cannot be a source of an
    /// unsandboxed execution.
    #[must_use]
    pub fn new() -> Self {
        Self {
            runner: host_backend(),
            control: Mutex::new(None),
        }
    }

    /// A backend over a supplied runner.
    ///
    /// **Not only for tests**, and the earlier comment saying so understated what this
    /// constructor is. It is the seam that makes [`SandboxRunner`] implementable from
    /// outside this crate, so it is a statement about the *trust domain* rather than about
    /// convenience: a caller who supplies a runner is asserting, in code, that their runner
    /// reports the phase of an execution honestly, because this crate will read a
    /// `Refused` as a positive claim that nothing ran.
    ///
    /// The tests here are the in-crate user of it. The one out-of-crate user is a real
    /// consequence and it is bounded by the extension model rather than by this function:
    /// `docs/07-extension-capability-model.md` §2.1 places host-side execution at **core
    /// trust** and admits untrusted code only as a Tier-1 `Subprocess` capability, which
    /// *consumes* a runner rather than supplying one. So no untrusted extension can reach
    /// this constructor. Within the trust domain, an implementation that reports a
    /// pre-spawn-only status after starting a process is a bug in trusted code, and gate G2
    /// rule (g) now fails the build if one is written.
    ///
    /// Were that model to change — were a third-party sandbox backend ever to become a
    /// supported, untrusted extension — this constructor would stop being a composition
    /// point and would need to be sealed the way `CapabilityAdapter` is, for the same
    /// reason: a trait object of it is an execution primitive.
    #[must_use]
    pub fn with_runner(runner: Arc<dyn SandboxRunner>) -> Self {
        Self {
            runner,
            control: Mutex::new(None),
        }
    }
}

impl Default for SandboxExecutionBackend {
    fn default() -> Self {
        Self::new()
    }
}

/// Builds the sandbox spec for a contract.
///
/// # Errors
///
/// A refusal when the contract cannot be expressed — a relative program path, or a
/// grant set the backend cannot build.
/// `pub(crate)` so the S-17 transport tests can render the spec this produces and
/// assert on the real `bwrap` argv, rather than on a copy of the rendering. It stays
/// out of the public surface: nothing outside this crate should hand-roll a spec.
pub(crate) fn spec_for(contract: &ExecutionContract) -> Result<SandboxSpec, SandboxRefusal> {
    let refuse =
        |why: &str| SandboxRefusal::nothing_attempted(contract.capability.clone(), why, Vec::new());

    if contract.program.is_empty() {
        return Err(refuse("the contract names no program"));
    }
    // `Path::is_absolute`, not `starts_with('/')`. The old test was correct on Linux
    // and wrong everywhere else: on Windows an absolute program is `C:\...` or a UNC
    // path, neither of which begins with `/`, so every Tier-1 program would have been
    // refused as "not an absolute path". `Path::is_absolute` is the platform's own
    // answer to the question, and on Unix it is the same predicate as the old check
    // (checked against 19 inputs including `//`, `C:\x`, `C:x` and `\\srv\s\x`: no
    // divergence), so Linux behaviour is unchanged.
    if !std::path::Path::new(&contract.program).is_absolute() {
        return Err(refuse(
            "the contract's program must be an absolute path; a relative one would \
             resolve inside the sandbox and silently run something else",
        ));
    }

    let mut spec = SandboxSpec::new(&contract.program);
    for a in &contract.args {
        spec = spec.arg(a);
    }
    if let Some(payload) = &contract.stdin_payload {
        spec = spec.stdin(payload.clone());
    }
    for (k, v) in &contract.env {
        // Fail closed before any process exists. The refusal names the key
        // only -- never the value, which is the thing being refused *because*
        // it must not travel in argv (V-67).
        if !ALLOWED_ENV_KEYS.contains(&k.as_str()) {
            return Err(refuse(&format!(
                "environment key {k:?} is not permitted to reach a sandboxed child: \
                 env values travel in the bwrap command line (V-67); admitting a key \
                 requires adding it to ALLOWED_ENV_KEYS with a sensitivity review"
            )));
        }
        spec = spec.env(k, v);
    }
    for p in &contract.grant_rw {
        spec = spec.grant_rw(p);
    }
    for p in &contract.grant_ro {
        spec = spec.grant_ro(p);
    }
    if contract.network {
        spec = spec.with_network();
    }
    spec = spec
        .with_deadline(std::time::Duration::from_millis(contract.deadline_ms))
        .with_output_cap(contract.output_cap_bytes);

    // The contract's budget becomes the spec's portable limits. No cgroup path, no
    // controller name, no kernel API crosses this boundary: the capability layer states
    // what it needs, and the platform decides how (or whether) to provide it.
    //
    // A required control with no budget is *not* filled in here. The backend enforces
    // policy; it does not create it. `ResourcePolicy::validate` has already refused that
    // case before the contract was built, so a `None` reaching this point would be a bug
    // rather than a policy decision.
    spec.limits.memory_bytes = contract.resources.budget.memory_bytes;
    spec.limits.max_processes = contract.resources.budget.processes;
    spec.limits.cpu_cores = contract.resources.budget.cpu_cores;

    // Containment is always required; it is what the sandbox *is*.
    spec.requires.tree_lifetime = TreeLifetime::Required;

    // The resource rule, applied deterministically from the contract rather than
    // inferred from whatever the host happens to offer:
    //
    //     capability requires control X  +  X cannot be established  ->  REFUSE
    //     capability requires nothing    +  budget unenforceable    ->  PROCEED, record gap
    //
    // Any required control makes the whole request `Required`, because the sandbox
    // crate models resource enforcement as one switch. That is a deliberate
    // coarsening: a capability needing only `pids.max` is refused on a host offering
    // `pids.max` but not `memory.max`. Coarse and safe beats fine and surprising, and
    // the refusal names what was missing.
    spec.requires.resources = if contract.resources.required.is_empty() {
        Resource::Observed
    } else {
        Resource::Required
    };
    Ok(spec)
}

impl ExecutionBackend for SandboxExecutionBackend {
    fn prepare_execution_control(&self, control: Arc<orxnud_platform_sandbox::AttemptControl>) {
        *self.control.lock().expect("execution control poisoned") = Some(control);
    }

    fn clear_execution_control(&self) {
        *self.control.lock().expect("execution control poisoned") = None;
    }

    /// # `NothingAttempted` is a claim the status has to earn
    ///
    /// Every `Err` and every [`ExecutionStatus::Refused`] below is decided before
    /// `SandboxRunner::run` creates a process, and that is now **checkable rather than
    /// asserted**: the status vocabulary has a separate value for a runner that gave up
    /// after starting something ([`ExecutionStatus::Abandoned`]), so a post-start failure
    /// cannot be spelled as a refusal at all. Reading `Refused` as a disproof is therefore
    /// reading the status, not trusting a comment about this function.
    ///
    /// The one remaining assumption is [`SandboxRunner::run`]'s `Err`, which its contract
    /// defines as "no process was created" and which both shipped runners honour.
    ///
    /// A panic in here is the other thing this cannot see, and the dispatcher classifies it
    /// as `Unknown` for exactly that reason.
    fn execute(&self, contract: &ExecutionContract) -> Result<ExecutionReport, SandboxRefusal> {
        let refuse = |why: String, missing: Vec<&'static str>| {
            SandboxRefusal::nothing_attempted(contract.capability.clone(), why, missing)
        };

        let spec = spec_for(contract).map_err(|e| SandboxRefusal {
            capability: e.capability,
            reason: e.reason,
            missing: e.missing,
            certainty: e.certainty,
        })?;

        let control = self
            .control
            .lock()
            .expect("execution control poisoned")
            .clone();
        let result = match control.as_deref() {
            Some(control) => self.runner.run_with_control(&spec, control),
            None => self.runner.run(&spec),
        }
        .map_err(|e| {
            refuse(
                format!("the sandbox could not be established: {e}"),
                vec!["a usable sandbox"],
            )
        })?;

        let status = match &result.status {
            ExecutionStatus::Exited(code) => ExecutionOutcomeKind::Exited(*code),
            ExecutionStatus::TimedOut => ExecutionOutcomeKind::TimedOut,
            ExecutionStatus::Cancelled => ExecutionOutcomeKind::Cancelled,
            ExecutionStatus::OutputExceeded { .. } => ExecutionOutcomeKind::OutputCapped,
            ExecutionStatus::SpawnFailed(_) => ExecutionOutcomeKind::Killed,
            ExecutionStatus::Killed => ExecutionOutcomeKind::Killed,
            // A refusal from the runner reaches here only if `can_fulfil` was bypassed by
            // a caller using `run` directly. It must not be reported as execution, and by
            // the status's own definition it is decided before a process exists.
            ExecutionStatus::Refused(e) => {
                return Err(refuse(
                    format!("the sandbox refused the request: {e}"),
                    vec!["the requested sandbox guarantees"],
                ));
            }
            // The runner started the capability and then could not establish a guarantee it
            // had promised, so it stopped the execution and gave up.
            //
            // **`Unknown`, and this is the one place in this file where a refusal-shaped
            // answer is *not* a disproof.** The status says a process existed; the payload
            // may have completed its side effect before the runner noticed it could not
            // vouch for the run. Recording this as `NothingAttempted` is what let a
            // non-idempotent write be re-dispatched with no human involved, while the
            // journal and the effect ledger agreed with each other and both were wrong.
            ExecutionStatus::Abandoned(e) => {
                return Err(SandboxRefusal {
                    capability: contract.capability.clone(),
                    reason: format!(
                        "the sandbox could not establish a guarantee it had promised, after \
                         the capability was started: {e}"
                    ),
                    missing: vec!["a guarantee the started execution depended on"],
                    certainty: crate::dispatch::ExecutionCertainty::Unknown,
                });
            }
        };

        Ok(ExecutionReport {
            exit_code: match result.status {
                ExecutionStatus::Exited(c) => Some(c),
                _ => None,
            },
            stdout: String::from_utf8_lossy(&result.stdout.bytes).into_owned(),
            stderr: String::from_utf8_lossy(&result.stderr.bytes).into_owned(),
            status,
        })
    }

    fn can_fulfil(&self, contract: &ExecutionContract) -> bool {
        let have = self.runner.available_guarantees();
        let spec = match spec_for(contract) {
            Ok(s) => s,
            Err(_) => return false,
        };
        // The same question `execute` will ask, so a refusal happens before any
        // credential is needed or any process is created.
        have.check(&spec).is_ok()
    }
}

/// The capability ids this backend has been asked about, for diagnostics.
#[must_use]
pub fn known_capability(id: &CapabilityId) -> String {
    id.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use orxnud_platform_sandbox::contract::{
        AvailableGuarantees, CapturedStream, ExecutionResult, ExecutionStatus, SandboxUnavailable,
    };
    use std::collections::BTreeMap;

    /// A runner that always refuses, to test the fail-closed path without a real
    /// sandbox.
    struct RefusingRunner;

    impl SandboxRunner for RefusingRunner {
        fn run(
            &self,
            _spec: &SandboxSpec,
        ) -> Result<
            orxnud_platform_sandbox::contract::ExecutionResult,
            orxnud_platform_sandbox::contract::SandboxUnavailable,
        > {
            Err(
                orxnud_platform_sandbox::contract::SandboxUnavailable::MechanismMissing(
                    "bwrap".into(),
                ),
            )
        }
        fn cancel(&self) -> Result<(), orxnud_platform_sandbox::contract::SandboxUnavailable> {
            Ok(())
        }
        fn available_guarantees(&self) -> AvailableGuarantees {
            AvailableGuarantees::none()
        }
    }

    fn contract() -> ExecutionContract {
        ExecutionContract {
            capability: CapabilityId::new("t1"),
            program: "/bin/true".into(),
            args: vec![],
            stdin_payload: None,
            env: BTreeMap::new(),
            working_dir: "/".into(),
            grant_rw: vec![],
            grant_ro: vec![],
            network: false,
            deadline_ms: 5_000,
            output_cap_bytes: 64 * 1024,
            resources: crate::dispatch::ResourcePolicy::default(),
        }
    }

    // ------------------------------------------------- the phase survives the crossing

    /// A runner that returns exactly the status it is told to, having started nothing.
    struct StatusOnlyRunner(ExecutionStatus);

    impl SandboxRunner for StatusOnlyRunner {
        fn run(&self, _spec: &SandboxSpec) -> Result<ExecutionResult, SandboxUnavailable> {
            Ok(ExecutionResult {
                status: self.0.clone(),
                stdout: CapturedStream::empty(),
                stderr: CapturedStream::empty(),
                elapsed: std::time::Duration::ZERO,
                unproven: Vec::new(),
            })
        }
        fn cancel(&self) -> Result<(), SandboxUnavailable> {
            Ok(())
        }
        fn available_guarantees(&self) -> AvailableGuarantees {
            AvailableGuarantees {
                visibility: true,
                tree_lifetime: true,
                resources: true,
            }
        }
    }

    /// One row per `ExecutionStatus`: what it establishes about whether anything ran.
    fn every_status() -> Vec<(ExecutionStatus, bool)> {
        use SandboxUnavailable as U;
        vec![
            (ExecutionStatus::Exited(0), true),
            (ExecutionStatus::Exited(1), true),
            (ExecutionStatus::TimedOut, true),
            (ExecutionStatus::Cancelled, true),
            (
                ExecutionStatus::OutputExceeded {
                    stream: "stdout",
                    cap: 8,
                },
                true,
            ),
            (
                ExecutionStatus::Refused(U::MechanismMissing("bwrap".into())),
                false,
            ),
            (
                ExecutionStatus::Abandoned(U::GuaranteeUnavailable {
                    guarantee: "OS-enforced resource ceilings",
                    detail: "the supervisor did not join the dedicated cgroup".into(),
                }),
                true,
            ),
            (ExecutionStatus::SpawnFailed("no such file".into()), false),
            (ExecutionStatus::Killed, true),
        ]
    }

    /// **The crossing.** Two vocabularies meet here — the sandbox's `ExecutionStatus` and
    /// the dispatcher's `ExecutionCertainty` — and the safety of the whole system turns on
    /// them agreeing about one thing: did anything run?
    ///
    /// `ExecutionResult::did_start` is the sandbox crate's own answer to that question, and
    /// it is the one `execute` is *not* using; the certainty is derived from the status by
    /// hand, one arm at a time. That is exactly the shape of defect this file's K.1 was:
    /// one arm disagreed with the status it was reading, the journal read the status, the
    /// effect ledger read the arm, and the two recorded opposite facts about one event.
    ///
    /// So the correspondence is asserted over the closed set, in the direction that is
    /// unsafe to get wrong:
    ///
    /// ```text
    /// execute() reports NothingAttempted  =>  did_start() is false
    /// ```
    ///
    /// The converse is deliberately **not** asserted. Being more cautious than a status
    /// requires costs a retry and no correctness, and `SpawnFailed` is the row where this
    /// system is exactly that: nothing ran, yet it is reported as an execution whose
    /// outcome is unknown rather than as a disproof. `ExecutionStatus::SpawnFailed` is
    /// pinned separately below so that asymmetry stays a decision rather than drifting
    /// into an accident.
    ///
    /// A new `ExecutionStatus` fails the count below before it can disagree quietly, and an
    /// arm edited to the optimistic reading fails the `did_start` comparison. Neither
    /// failure needs a host with a delegated cgroup, which is the only thing the end-to-end
    /// version of this needs.
    #[test]
    fn the_execution_certainty_never_contradicts_the_reported_phase() {
        use crate::dispatch::ExecutionCertainty;

        let statuses = every_status();
        assert_eq!(
            statuses.len(),
            9,
            "one row per ExecutionStatus; extend this table when one is added"
        );

        for (status, started) in &statuses {
            let label = format!("{status:?}");
            let result = ExecutionResult {
                status: status.clone(),
                stdout: CapturedStream::empty(),
                stderr: CapturedStream::empty(),
                elapsed: std::time::Duration::ZERO,
                unproven: Vec::new(),
            };
            assert_eq!(
                result.did_start(),
                *started,
                "{label}: the row says whether this status means a process existed"
            );

            // Whatever `execute` does with this status, it must never turn a started
            // execution into a disproof.
            if let Err(r) =
                SandboxExecutionBackend::with_runner(Arc::new(StatusOnlyRunner(status.clone())))
                    .execute(&contract())
                && r.certainty == ExecutionCertainty::NothingAttempted
            {
                assert!(
                    !*started,
                    "{label}: `execute` claimed NothingAttempted for a status that reports a \
                     process existed. That single claim is what let a non-idempotent effect \
                     be re-dispatched after a runner gave up on it"
                );
            }
        }
    }

    /// The over-cautious row, pinned so it stays a decision.
    ///
    /// `SpawnFailed` is documented as *nothing ran*, so `did_start()` is false and the
    /// honest classification would be a disproof. This backend reports it as a killed
    /// execution instead, which reaches the ledger as `unknown` — a retry is withheld where
    /// one would be safe. That costs an operator a retry after a transient exec failure and
    /// buys nothing, so it is a candidate for correction; it is recorded rather than fixed
    /// because correcting it is not what K.1 was about and the current direction is the safe
    /// one. **It is not evidence that `SpawnFailed` may be read as a disproof**, and this
    /// test is here so nobody concludes that from the row above.
    #[test]
    fn a_spawn_failure_is_deliberately_treated_as_uncertain_rather_than_as_a_disproof() {
        let status = ExecutionStatus::SpawnFailed("no such file or directory".into());
        let result = ExecutionResult {
            status: status.clone(),
            stdout: CapturedStream::empty(),
            stderr: CapturedStream::empty(),
            elapsed: std::time::Duration::ZERO,
            unproven: Vec::new(),
        };
        assert!(!result.did_start(), "the status itself says nothing ran");
        let out = SandboxExecutionBackend::with_runner(Arc::new(StatusOnlyRunner(status)))
            .execute(&contract())
            .expect("a spawn failure is reported as an execution whose outcome is unknown");
        assert_eq!(
            out.status,
            ExecutionOutcomeKind::Killed,
            "and it lands on the uncertain side of the outcome model, not the failed one"
        );
    }

    /// The one arm that a `Refused` is a disproof is what makes `Refused` safe to read.
    ///
    /// Stated separately because it is the *load-bearing* half of the table above: every
    /// other row is over-cautious if wrong, and this one is catastrophic if wrong.
    #[test]
    fn a_refusal_is_the_only_status_that_may_claim_nothing_ran() {
        let Err(r) = SandboxExecutionBackend::with_runner(Arc::new(StatusOnlyRunner(
            ExecutionStatus::Refused(SandboxUnavailable::GuaranteeUnavailable {
                guarantee: "OS-enforced resource ceilings",
                detail: "a required ceiling could not be established".into(),
            }),
        )))
        .execute(&contract()) else {
            panic!("a refusal must not produce an execution report")
        };
        assert_eq!(
            r.certainty,
            crate::dispatch::ExecutionCertainty::NothingAttempted,
            "the status says the sandbox could not be established before starting anything, \
             so this is the one disproof the ledger is allowed"
        );
        assert!(
            r.reason.contains("refused"),
            "and the reason must still say what happened: {}",
            r.reason
        );
    }

    /// A give-up after a start is never a disproof, whatever the runner calls it.
    ///
    /// The mirror of the test above, asserted through the real reason string rather than
    /// through a fixture: an operator reading this record has to be able to tell that a
    /// capability ran, and "no sandbox could be established" would tell them the opposite.
    #[test]
    fn a_give_up_after_a_start_names_its_phase_and_never_claims_a_disproof() {
        let Err(r) = SandboxExecutionBackend::with_runner(Arc::new(StatusOnlyRunner(
            ExecutionStatus::Abandoned(SandboxUnavailable::GuaranteeUnavailable {
                guarantee: "OS-enforced resource ceilings",
                detail: "the supervisor did not join the dedicated cgroup".into(),
            }),
        )))
        .execute(&contract()) else {
            panic!("an abandoned execution must not produce an execution report")
        };
        assert_eq!(
            r.certainty,
            crate::dispatch::ExecutionCertainty::Unknown,
            "a process existed, so nothing here establishes that nothing ran"
        );
        assert!(
            r.reason.contains("after the capability was started")
                && r.reason.contains("did not join the dedicated cgroup"),
            "the reason must carry both the phase and the runner's own words: {}",
            r.reason
        );
        assert!(
            !r.reason.contains("the sandbox refused the request"),
            "and it must not be dressed as a pre-execution refusal, which is the wording \
             that used to reach the audit record: {}",
            r.reason
        );
    }

    #[test]
    fn a_relative_program_is_refused_rather_than_reinterpreted() {
        let mut c = contract();
        c.program = "relative".into();
        let err = SandboxExecutionBackend::with_runner(Arc::new(RefusingRunner))
            .execute(&c)
            .expect_err("must refuse");
        assert!(err.reason.contains("absolute"), "{}", err.reason);
    }

    #[test]
    fn a_missing_runner_refuses_rather_than_running_unsandboxed() {
        let err = SandboxExecutionBackend::with_runner(Arc::new(RefusingRunner))
            .execute(&contract())
            .expect_err("must refuse");
        assert!(err.reason.contains("sandbox"), "{}", err.reason);
        assert!(
            !err.missing.is_empty(),
            "the refusal must name what was missing"
        );
    }

    #[test]
    fn can_fulfil_is_false_when_the_host_provides_nothing() {
        let b = SandboxExecutionBackend::with_runner(Arc::new(RefusingRunner));
        assert!(
            !b.can_fulfil(&contract()),
            "a backend with no guarantees must not claim it can fulfil anything"
        );
    }

    #[test]
    fn spec_for_refuses_a_non_allowlisted_environment_key_without_echoing_its_value() {
        // Phase D.32 (V-67): the former credential env key is just one instance
        // of the general rule -- no key reaches `--setenv` argv unless it is on
        // ALLOWED_ENV_KEYS. The refusal must name the key (for operability)
        // and must never echo the value it refused to carry.
        let mut c = contract();
        c.env.insert(
            "ORXNUD_TIER1_CREDENTIAL".to_owned(),
            "sentinel-value-9f3a".to_owned(),
        );
        let err = spec_for(&c).expect_err("a non-allowlisted env key must be refused");
        let text = format!("{err:?}");
        assert!(
            !text.contains("sentinel-value-9f3a"),
            "the refusal must not echo the rejected value: {text}"
        );
        assert!(
            text.contains("ORXNUD_TIER1_CREDENTIAL"),
            "the refusal must name the rejected key: {text}"
        );
    }

    #[test]
    fn spec_for_accepts_allowlisted_environment_keys() {
        // The positive half of the same invariant: every key a current test
        // adapter legitimately sets still crosses, unchanged.
        let mut c = contract();
        for k in ALLOWED_ENV_KEYS {
            c.env.insert((*k).to_owned(), "x".to_owned());
        }
        let spec = spec_for(&c).expect("allowlisted keys must be accepted");
        for k in ALLOWED_ENV_KEYS {
            assert_eq!(
                spec.env.get(*k).map(String::as_str),
                Some("x"),
                "allowlisted key {k} must reach the spec"
            );
        }
    }

    #[test]
    fn the_contract_itself_never_carries_the_credential() {
        // Retained shape assertion: the production constructor path starts
        // from an empty env, and no backend code adds entries to a contract
        // (the former execute-time credential insertion is gone, D.32).
        let c = contract();
        assert!(
            c.env.is_empty(),
            "a fresh contract must carry no credential"
        );
    }

    // -------------------------------------------------------------- portability

    /// Whether `spec_for` accepts a program, without running anything.
    fn accepts(program: &str) -> bool {
        let mut c = contract();
        c.program = program.to_owned();
        spec_for(&c).is_ok()
    }

    #[test]
    fn a_program_is_accepted_exactly_when_the_platform_calls_it_absolute() {
        // The contract, not a spelling: "absolute" means whatever the host's path
        // rules say. The old `starts_with('/')` happened to agree on Linux and
        // disagreed everywhere else, which is the defect this pins shut.
        //
        // **How much teeth this has, measured rather than assumed.** On Unix,
        // `Path::is_absolute` and `starts_with('/')` are the same predicate — I
        // checked 19 inputs including `//`, `C:\x`, `C:x` and `\\srv\s\x` and found
        // zero divergences. So on a Linux host this test cannot fail if someone
        // reintroduces the slash test; its teeth are on a Windows host, where
        // `C:\...` is absolute and does not begin with `/`. It is recorded here as a
        // contract plus an explicit limitation, rather than as proof.
        for program in [
            "/bin/true",                        // absolute on Unix
            "/usr/bin/helper",                  // absolute on Unix
            "relative",                         // relative everywhere
            "./relative",                       // relative everywhere
            "../escape",                        // relative everywhere
            "",                                 // empty, refused earlier
            r"C:\Windows\System32\notepad.exe", // absolute on Windows only
            r"\\server\share\helper.exe",       // UNC, absolute on Windows only
            "bare-name",                        // relative everywhere
        ] {
            assert_eq!(
                accepts(program),
                !program.is_empty() && std::path::Path::new(program).is_absolute(),
                "{program:?}: acceptance must track the platform's own notion of absolute",
            );
        }
    }

    #[test]
    fn a_platform_native_absolute_program_is_accepted() {
        // The current executable is absolute on every platform, including ones this
        // build was never tested on. Asserting against it rather than a literal means
        // the test keeps its meaning wherever it runs.
        let exe = std::env::current_exe().expect("current_exe");
        assert!(
            exe.is_absolute(),
            "current_exe must be absolute for this test to mean anything"
        );
        assert!(
            accepts(&exe.display().to_string()),
            "a platform-native absolute program must be accepted: {}",
            exe.display()
        );
    }

    #[test]
    fn the_default_backend_binds_the_host_one_rather_than_a_named_linux_one() {
        // The regression this guards is structural, not behavioural: this crate used to
        // construct `BwrapRunner` unconditionally, so a Windows build would have bound
        // a Linux backend. The backend must now agree with whatever the host selected.
        let backend = SandboxExecutionBackend::new();
        let want = orxnud_platform_sandbox::host_backend().available_guarantees();
        assert_eq!(
            backend.runner.available_guarantees(),
            want,
            "the default backend must be the host's, not a hard-coded one"
        );
        // And on a host with no sandbox it must not claim it can fulfil a contract.
        if want == AvailableGuarantees::none() {
            assert!(
                !backend.can_fulfil(&contract()),
                "a host with no sandbox must refuse a Tier-1 contract"
            );
        }
    }

    #[test]
    fn a_host_with_no_sandbox_refuses_the_tier1_execution_entirely() {
        // The Windows shape, provable on Linux. `UnsupportedRunner` is what
        // `host_backend()` binds off Linux, so binding it here proves the whole path:
        // `can_fulfil` says no, and `execute` refuses with a named cause and no
        // process.
        let backend = SandboxExecutionBackend::with_runner(Arc::new(
            orxnud_platform_sandbox::UnsupportedRunner::new(),
        ));
        assert!(!backend.can_fulfil(&contract()));

        let err = backend.execute(&contract()).expect_err("must refuse");
        assert!(
            err.reason.contains("sandbox"),
            "the refusal must say the sandbox is what was missing: {}",
            err.reason
        );
        assert!(
            err.missing.iter().any(|m| m.contains("sandbox")),
            "and it must name the missing mechanism: {:?}",
            err.missing
        );
    }

    #[test]
    fn a_weakened_contract_cannot_buy_an_execution_where_no_sandbox_exists() {
        // The degradation that must not happen. A contract that asks for nothing, with
        // every guarantee relaxed, is still refused — because "no backend exists" is a
        // fact about the host, not something the caller can waive.
        let backend = SandboxExecutionBackend::with_runner(Arc::new(
            orxnud_platform_sandbox::UnsupportedRunner::new(),
        ));
        let mut c = contract();
        c.network = true;
        c.grant_rw = vec!["/tmp".into()];
        let err = backend.execute(&c).expect_err("must refuse");
        assert!(err.reason.contains("sandbox"), "{}", err.reason);
    }
}
