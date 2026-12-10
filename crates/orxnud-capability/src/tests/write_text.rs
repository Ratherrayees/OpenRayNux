// Modified by OpenRayNux contributors.
//! `filesystem/write-text` through the real governed path, with a real sandbox.
//!
//! # What these tests are for
//!
//! The unit tests in `write_text.rs` prove the capability's *logic*: parameter
//! validation, path resolution, the refusal to run in-process. They cannot prove the
//! capability *works*, because both of the things that make it a governed capability —
//! the sandbox and the verifier — are outside the capability's own code.
//!
//! So every test here goes through `Dispatcher::dispatch` with the host's real sandbox
//! (`SandboxExecutionBackend`, which is `bubblewrap` on Linux) and a High-risk
//! declaration, which means an approval is genuinely required and genuinely checked. No
//! stub backend appears anywhere in this file: a fake would pass for a plan no real
//! sandbox can establish, which is the failure mode these tests exist to rule out.
//!
//! `NOW` is a fixed instant, which is what makes the expiry and single-use tests
//! deterministic rather than timing-dependent.

// Declared once in `tests/mod.rs`, since a module path inside
// `tests/` would otherwise resolve per-file.
use super::{Registry, coverage, support};

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::dispatch::{AdapterBundle, DispatchOutcome, Dispatcher, ExecutionBackend, SandboxPlan};
use crate::verification::VerificationOutcome;
use crate::write_text::{self, WriteTextBundle};
use orxnud_domain::approval::NormalizedParams;
use orxnud_domain::enums::{DataClass, RiskClass};
use orxnud_domain::ids::{CapabilityId, GrantId, RunId, TaskId, UserId};
use orxnud_domain::invocation::{ActionRequest, InvocationContext};
use orxnud_domain::{Actor, AuthChannel};
use orxnud_policy::budget::BudgetLedger;
use orxnud_policy::policy_set::{Grant, PolicySet};
use orxnud_policy::{CapabilityDeclaration, PolicyEngine};

use support::FakeSecrets;

/// An execution contract for a plan, exactly as the dispatcher builds one.
///
/// Written out rather than reached for, because `Dispatcher::contract_for` is private
/// and duplicating its seven-field mapping here is cheaper than exposing it: the test
/// needs to build a contract for a plan the bundle *refused* to produce, which is
/// precisely the case the dispatcher's own method cannot serve.
fn contract(plan: SandboxPlan) -> crate::dispatch::ExecutionContract {
    crate::dispatch::ExecutionContract {
        capability: cap(),
        program: plan.program,
        args: plan.args,
        // Carried, not defaulted. A helper that expected this to be `None` would run
        // against an empty stdin and refuse -- which is correct behaviour and would make
        // every test in this file fail for a reason that has nothing to do with what they
        // are testing.
        stdin_payload: plan.stdin_payload,
        env: plan.env,
        working_dir: plan.working_dir,
        grant_rw: plan.grant_rw,
        grant_ro: plan.grant_ro,
        network: plan.network,
        deadline_ms: plan.deadline_ms,
        output_cap_bytes: plan.output_cap_bytes,
        resources: plan.resources,
    }
}

/// A real `CapabilityInvocation`, minted the only way one can be: by policy.
///
/// Its fields are private and `AuthorisedInvocation` is the only producer, so a test
/// that wants a genuine invocation has to ask the policy engine for one. Which is
/// also the point -- an invocation assembled from parts would not be the thing the
/// dispatcher passes to a bundle.
fn invocation(params: &serde_json::Value) -> orxnud_policy::authority::CapabilityInvocation {
    let mut engine = policy();
    engine
        .authorise_for_dispatch(
            request("a.txt", "x"),
            human(),
            context(),
            Some("a.txt".to_owned()),
            orxnud_policy::canonical_params(params),
            Some(&orxnud_policy::issue_approval(
                &human(),
                &human(),
                &cap(),
                Some("a.txt"),
                &orxnud_policy::canonical_params(params),
                NOW,
                NOW + 60_000,
                RiskClass::High,
                1,
                None,
            )),
            NOW,
        )
        .expect("a permitted, approved request yields an invocation")
        .invocation
}

/// A fixed instant, so expiry is a fact about the inputs rather than about the clock.
// The suite grants R-1's owner-approved exception, on purpose.
//
// `WriteTextBundle::argv_payload()` is `true` — it really does put `--contents` in
// `argv` (V-67) — so under the shipped default this suite's capability would be
// refused before it reached the sandbox, and every test here would be asserting a
// refusal it did not come to test. Granting it here keeps these tests measuring the
// capability, and keeps `governed_path`'s argv-payload tests measuring the gate.
//
// This is an exception, not a fix. The underlying exposure is unchanged and remains
// open; see `docs/12-verification-register.md` V-67 (R-1).
fn permitted() -> [CapabilityId; 1] {
    [CapabilityId::new("filesystem/write-text")]
}

const NOW: i64 = 1_767_225_600_000;

fn cap() -> CapabilityId {
    CapabilityId::new(write_text::WRITE_TEXT_ID)
}

fn human() -> Actor {
    Actor::Human {
        user: UserId::new("local"),
        via: AuthChannel::LocalInteractive,
    }
}

/// A grant, so the refusal these tests care about is the *approval* refusal rather than
/// a missing-grant refusal. Both are refusals; only one of them is interesting.
fn grant() -> Grant {
    Grant {
        id: GrantId::new("g-1"),
        granted_by: UserId::new("local"),
        capability: cap(),
        max_data_class: DataClass::Public,
        may_grant: false,
        expires_at_ms: i64::MAX,
        revoked: false,
    }
}

fn policy() -> PolicyEngine {
    let mut engine = PolicyEngine::new(
        PolicySet::deny_all("v1").with_grant(grant()),
        BudgetLedger::empty().with_global(1_000),
        "v1",
    );
    // High risk: this is the class that makes an approval mandatory, so every test below
    // is exercising the approval gate rather than a trivial allow.
    engine.register(CapabilityDeclaration::new(
        cap(),
        RiskClass::High,
        DataClass::Public,
        false,
        1,
    ));
    engine
}

fn request(path: &str, contents: &str) -> ActionRequest {
    ActionRequest::new(
        TaskId::new("t-1"),
        RunId::new("r-1"),
        0,
        cap(),
        serde_json::json!({"path": path, "contents": contents}),
        DataClass::Public,
        DataClass::Public,
    )
}

fn context() -> InvocationContext {
    InvocationContext::new("k-1", 30_000, "c-1")
}

fn params(path: &str, contents: &str) -> NormalizedParams {
    orxnud_policy::canonical_params(&serde_json::json!({"path": path, "contents": contents}))
}

/// A workspace, the bundle over it, and the dispatcher that runs it.
struct Fixture {
    root: PathBuf,
    workspace: PathBuf,
    bundle: WriteTextBundle,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let root = {
            let base = std::env::temp_dir().join(format!("orxnud-wt-{}-{tag}", std::process::id()));
            let mut created = None;
            for attempt in 0..64u32 {
                let candidate = if attempt == 0 {
                    base.clone()
                } else {
                    std::path::PathBuf::from(format!("{}-{attempt:x}", base.display()))
                };
                if candidate.symlink_metadata().is_ok() {
                    continue;
                }
                match orxnud_platform_fs::create_private_dir(&candidate) {
                    Ok(_) => {
                        created = Some(candidate);
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => panic!("create private temp dir {candidate:?}: {e}"),
                }
            }
            created.expect("could not create a unique private temp dir")
        };
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&workspace).expect("workspace");
        let helper = write_text::resolve_helper().expect(
            "the Tier-1 child must be built before this suite means anything; \
             run `cargo build -p orxnud-capability`",
        );
        Self {
            bundle: WriteTextBundle::new(&workspace, helper),
            workspace,
            root,
        }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.workspace.join(relative)
    }

    fn bundles(&self) -> Registry {
        let mut b: BTreeMap<CapabilityId, Arc<dyn AdapterBundle + Send + Sync>> = BTreeMap::new();
        b.insert(cap(), Arc::new(self.bundle.clone()));
        Registry::from_bundles(b)
    }

    /// One governed dispatch through the real sandbox, with a throwaway engine.
    ///
    /// Fine for every test except the single-use one, which needs the *same* engine --
    /// and therefore the same approval ledger -- across two dispatches. A fresh
    /// `PolicyEngine` means a fresh in-memory ledger, which would report the second use
    /// of an approval as unspent and make that test pass for the wrong reason.
    fn dispatch(
        &self,
        path: &str,
        contents: &str,
        target: Option<&str>,
        approval: Option<&orxnud_domain::ApprovalRecord>,
        now_ms: i64,
    ) -> Result<DispatchOutcome, crate::dispatch::DispatchError> {
        let mut engine = policy();
        self.dispatch_with(&mut engine, path, contents, target, approval, now_ms)
    }

    /// A governed dispatch against a caller-supplied engine, so the ledger persists.
    fn dispatch_with(
        &self,
        engine: &mut PolicyEngine,
        path: &str,
        contents: &str,
        target: Option<&str>,
        approval: Option<&orxnud_domain::ApprovalRecord>,
        now_ms: i64,
    ) -> Result<DispatchOutcome, crate::dispatch::DispatchError> {
        let secrets = FakeSecrets::new();
        let mut d = Dispatcher::new(engine, &secrets, self.bundles())
            .with_permitted_argv_payload(permitted())
            .with_execution(Arc::new(crate::subprocess::SandboxExecutionBackend::new()));
        d.dispatch(
            request(path, contents),
            human(),
            context(),
            target.map(str::to_owned),
            params(path, contents),
            approval,
            None,
            now_ms,
        )
    }

    /// A fresh approval for one operation.
    fn approval(&self, path: &str, contents: &str, ttl_ms: i64) -> orxnud_domain::ApprovalRecord {
        orxnud_policy::issue_approval(
            &human(),
            &human(),
            &cap(),
            Some(path),
            &params(path, contents),
            NOW,
            NOW + ttl_ms,
            RiskClass::High,
            1,
            None,
        )
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Whether this host has a usable sandbox at all.
///
/// A host without one *refuses* Tier-1 work, which is the correct behaviour and makes
/// these tests unrunnable rather than wrong. They report that and pass vacuously only
/// where the assertion is about policy rather than about the sandbox; the sandbox tests
/// below fail loudly instead, because "the boundary was never exercised" must not read
/// as success.
fn sandbox_available() -> bool {
    orxnud_platform_sandbox::host_backend_name() != "unsupported"
}

fn require_sandbox(test: &str) -> bool {
    if sandbox_available() {
        return true;
    }
    coverage::reduced(
        &format!("orxnud-capability::suites::write_text::{test}"),
        "sandbox backend unsupported; the governed Tier-1 path was not exercised",
    );
    eprintln!(
        "{test}: no sandbox backend on this host; the governed Tier-1 path cannot be exercised"
    );
    false
}

// ---------------------------------------------------------------------------
// The capability runs, and the sandbox contains it
// ---------------------------------------------------------------------------

#[test]
fn an_approved_write_reaches_the_sandbox_and_verifies_from_the_filesystem() {
    let _coverage = coverage::scope("orxnud-capability::suites::write_text");
    if !require_sandbox("an_approved_write_reaches_the_sandbox_and_verifies_from_the_filesystem") {
        return;
    }
    let fixture = Fixture::new("happy");
    let approval = fixture.approval("a.txt", "alpha", 60_000);

    let outcome = fixture
        .dispatch("a.txt", "alpha", Some("a.txt"), Some(&approval), NOW)
        .expect("an approved, permitted write must dispatch");

    assert_eq!(
        std::fs::read_to_string(fixture.path("a.txt")).expect("the file exists"),
        "alpha",
        "the sandboxed child must have written the requested bytes"
    );
    assert!(
        outcome.is_verified(),
        "verification must read the file and confirm it: {:?}",
        outcome.verification
    );
    assert!(
        matches!(
            outcome.execution,
            crate::verification::ExecutionOutcome::Succeeded { .. }
        ),
        "the child must have exited cleanly: {:?}",
        outcome.execution
    );
    coverage::verified(
        "orxnud-capability::suites::write_text::an_approved_write_reaches_the_sandbox_and_verifies_from_the_filesystem",
    );
}

#[test]
fn a_write_without_an_approval_is_refused_and_nothing_is_written() {
    let fixture = Fixture::new("no-approval");
    let refusal = fixture
        .dispatch("a.txt", "alpha", Some("a.txt"), None, NOW)
        .expect_err("High risk with no approval must be refused");

    assert!(
        refusal.to_string().contains("approval-required"),
        "the refusal must name the missing approval: {refusal}"
    );
    assert!(
        !fixture.path("a.txt").exists(),
        "a refused dispatch must not have written anything"
    );
}

#[test]
fn bytes_arrive_exactly_with_nothing_interpreted() {
    let _coverage = coverage::scope("orxnud-capability::suites::write_text");
    if !require_sandbox("bytes_arrive_exactly_with_nothing_interpreted") {
        return;
    }
    let fixture = Fixture::new("bytes");
    // Non-ASCII, a newline, a control character, and shell metacharacters. If any of
    // this were expanded the capability would be a shell wearing a file-writing hat.
    let awkward = "line one\nsecond \u{1F980}\ttab\u{0007}bell $(id) `whoami` ; rm -rf /";
    let approval = fixture.approval("bytes.bin", awkward, 60_000);

    fixture
        .dispatch(
            "bytes.bin",
            awkward,
            Some("bytes.bin"),
            Some(&approval),
            NOW,
        )
        .expect("dispatch");

    assert_eq!(
        std::fs::read(fixture.path("bytes.bin")).expect("read"),
        awkward.as_bytes(),
        "the bytes must arrive exactly"
    );
    coverage::verified(
        "orxnud-capability::suites::write_text::bytes_arrive_exactly_with_nothing_interpreted",
    );
}

#[test]
fn an_empty_file_is_the_requested_effect_not_a_missing_one() {
    let _coverage = coverage::scope("orxnud-capability::suites::write_text");
    if !require_sandbox("an_empty_file_is_the_requested_effect_not_a_missing_one") {
        return;
    }
    let fixture = Fixture::new("empty");
    let approval = fixture.approval("empty.txt", "", 60_000);

    let outcome = fixture
        .dispatch("empty.txt", "", Some("empty.txt"), Some(&approval), NOW)
        .expect("dispatch");

    assert!(
        fixture.path("empty.txt").exists(),
        "an empty file is still a file"
    );
    assert_eq!(std::fs::read(fixture.path("empty.txt")).expect("read"), b"");
    assert!(
        outcome.is_verified(),
        "an empty file verifies: {:?}",
        outcome.verification
    );
    coverage::verified(
        "orxnud-capability::suites::write_text::an_empty_file_is_the_requested_effect_not_a_missing_one",
    );
}

/// The escape test: the boundary is the sandbox, and this proves it.
///
/// Asserted as an *effect* — the file does not appear outside the workspace — rather
/// than as an exit code, so a child that reported success while writing nowhere would
/// still fail the test. And the hand-built plan deliberately bypasses the bundle's own
/// validation, because the question is what happens when validation is *not* the thing
/// stopping the write.
#[test]
fn an_escaping_path_cannot_reach_the_host_filesystem() {
    let _coverage = coverage::scope("orxnud-capability::suites::write_text");
    if !require_sandbox("an_escaping_path_cannot_reach_the_host_filesystem") {
        return;
    }
    let fixture = Fixture::new("escape");
    let outside = fixture.root.join("escaped.txt");

    // (1) Validation refuses it, so a caller gets a reason rather than a mystery.
    assert!(
        fixture
            .dispatch("../escaped.txt", "pwned", Some("../escaped.txt"), None, NOW)
            .is_err(),
        "an escaping path must never dispatch"
    );

    // (2) The sandbox would refuse it even if validation did not. This plan is built by
    // hand with the escaping path, which the bundle's own `sandbox_plan` refuses to
    // produce — that refusal is (1), and this is the layer beneath it.
    let helper = write_text::resolve_helper().expect("helper built");
    let plan = SandboxPlan {
        stdin_payload: None,
        program: helper.display().to_string(),
        args: vec![
            "--path".to_owned(),
            outside.display().to_string(),
            "--contents".to_owned(),
            "pwned".to_owned(),
        ],
        env: Default::default(),
        working_dir: fixture.workspace.display().to_string(),
        grant_rw: vec![fixture.workspace.display().to_string()],
        grant_ro: vec![helper.display().to_string()],
        network: false,
        deadline_ms: 10_000,
        output_cap_bytes: 64 * 1024,
        resources: crate::dispatch::ResourcePolicy {
            required: Vec::new(),
            budget: crate::dispatch::ResourceBudget {
                memory_bytes: Some(64 * 1024 * 1024),
                // Matches the capability's own budget; see V-65 for why this is not 1.
                processes: Some(16),
                cpu_cores: Some(1.0),
            },
        },
    };
    // The real backend, but *not* through the dispatcher: the point here is the sandbox
    // layer on its own, answering a plan the bundle deliberately refused to build. A
    // policy engine and a secrets store would be unused, and reaching for them would
    // make the escape look like an authorised operation.
    let backend = Arc::new(crate::subprocess::SandboxExecutionBackend::new());
    // Err, or Ok with the write landing on the sandbox's own tmpfs: both mean the host
    // is untouched, and the assertion below is the one that matters.
    let _ = backend.execute(&contract(plan));

    assert!(
        !outside.exists(),
        "a sandboxed write escaped the workspace: {}",
        outside.display()
    );
    coverage::verified(
        "orxnud-capability::suites::write_text::an_escaping_path_cannot_reach_the_host_filesystem",
    );
}

// ---------------------------------------------------------------------------
// The approval binds to one operation
// ---------------------------------------------------------------------------

#[test]
fn an_approval_for_one_parameter_set_does_not_authorise_another() {
    let _coverage = coverage::scope("orxnud-capability::suites::write_text");
    if !require_sandbox("an_approval_for_one_parameter_set_does_not_authorise_another") {
        return;
    }
    let fixture = Fixture::new("substitute");

    // Approved: alpha.
    let approval = fixture.approval("a.txt", "alpha", 60_000);
    fixture
        .dispatch("a.txt", "alpha", Some("a.txt"), Some(&approval), NOW)
        .expect("the approved operation must run");
    assert_eq!(
        std::fs::read_to_string(fixture.path("a.txt")).expect("read"),
        "alpha"
    );

    // Same capability, same target, same path -- different contents, reusing alpha's
    // approval. This is the substitution V-63 exists to prevent, and the reason an
    // approval is bound to a parameter set rather than to a capability.
    let refusal = fixture
        .dispatch("a.txt", "beta", Some("a.txt"), Some(&approval), NOW)
        .expect_err("beta must not be authorised by an approval for alpha");
    assert!(
        refusal.to_string().contains("approval-digest-mismatch"),
        "the refusal must be the digest check, not something incidental: {refusal}"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("a.txt")).expect("read"),
        "alpha",
        "the refused dispatch must not have modified the file"
    );
    coverage::verified(
        "orxnud-capability::suites::write_text::an_approval_for_one_parameter_set_does_not_authorise_another",
    );
}

#[test]
fn object_key_order_does_not_change_what_an_approval_authorises() {
    let _coverage = coverage::scope("orxnud-capability::suites::write_text");
    if !require_sandbox("object_key_order_does_not_change_what_an_approval_authorises") {
        return;
    }
    let fixture = Fixture::new("key-order");

    // Issued for {"path":..., "contents":...} in that order.
    let approval = fixture.approval("a.txt", "alpha", 60_000);
    assert_eq!(
        approval.params.as_str(),
        r#"{"contents":"alpha","path":"a.txt"}"#,
        "the canonical form is sorted, which is what makes order irrelevant"
    );

    // The same operation, written the other way round, must still be authorised: this is
    // one operation written two ways, not two operations.
    let secrets = FakeSecrets::new();
    let mut engine = policy();
    let mut d = Dispatcher::new(&mut engine, &secrets, fixture.bundles())
        .with_permitted_argv_payload(permitted())
        .with_execution(Arc::new(crate::subprocess::SandboxExecutionBackend::new()));
    let reversed: ActionRequest = ActionRequest::new(
        TaskId::new("t-1"),
        RunId::new("r-1"),
        0,
        cap(),
        serde_json::json!({"contents": "alpha", "path": "a.txt"}),
        DataClass::Public,
        DataClass::Public,
    );
    let outcome = d
        .dispatch(
            reversed,
            human(),
            context(),
            Some("a.txt".to_owned()),
            // Canonicalised the same way dispatch canonicalises, from the reversed text.
            orxnud_policy::canonical_params(
                &serde_json::json!({"contents": "alpha", "path": "a.txt"}),
            ),
            Some(&approval),
            None,
            NOW,
        )
        .expect("a reordered but identical request is the same approved operation");
    assert!(outcome.is_verified(), "{:?}", outcome.verification);
    coverage::verified(
        "orxnud-capability::suites::write_text::object_key_order_does_not_change_what_an_approval_authorises",
    );
}

// ---------------------------------------------------------------------------
// Expiry -- the V-62 regression, made external
// ---------------------------------------------------------------------------

#[test]
fn an_expired_approval_is_refused_and_nothing_is_written() {
    let _coverage = coverage::scope("orxnud-capability::suites::write_text");
    if !require_sandbox("an_expired_approval_is_refused_and_nothing_is_written") {
        return;
    }
    let fixture = Fixture::new("expired");

    // Expires at NOW + 10.
    let approval = fixture.approval("late.txt", "alpha", 10);

    // Dispatched at NOW + 11. No sleeping: the instant is an argument, which is what
    // makes this deterministic. Under the V-62 defect `now_ms` was pinned at 0, so
    // `0 < expires_at_ms` was true for *any* expiry and every approval verified forever.
    let refusal = fixture
        .dispatch(
            "late.txt",
            "alpha",
            Some("late.txt"),
            Some(&approval),
            NOW + 11,
        )
        .expect_err("an expired approval must be refused");
    assert!(
        refusal.to_string().contains("approval-expired"),
        "the refusal must be the expiry check: {refusal}"
    );
    assert!(
        !fixture.path("late.txt").exists(),
        "an expired approval must not have written anything"
    );
    coverage::verified(
        "orxnud-capability::suites::write_text::an_expired_approval_is_refused_and_nothing_is_written",
    );
}

#[test]
fn an_approval_is_valid_right_up_to_its_expiry() {
    let fixture = Fixture::new("boundary");
    let approval = fixture.approval("edge.txt", "alpha", 10);

    // One millisecond inside the window. The comparison is `now < expires`, so this is
    // the last instant at which the approval is live.
    assert!(approval.is_valid_at(NOW + 9), "just inside the window");
    assert!(
        !approval.is_valid_at(NOW + 10),
        "the boundary itself is expired"
    );
    assert!(
        fixture
            .dispatch(
                "edge.txt",
                "alpha",
                Some("edge.txt"),
                Some(&approval),
                NOW + 9
            )
            .is_ok(),
        "an approval must work right up to its expiry"
    );
}

// ---------------------------------------------------------------------------
// Single use
// ---------------------------------------------------------------------------

#[test]
fn an_approval_succeeds_once_and_is_refused_the_second_time() {
    let _coverage = coverage::scope("orxnud-capability::suites::write_text");
    if !require_sandbox("an_approval_succeeds_once_and_is_refused_the_second_time") {
        return;
    }
    let fixture = Fixture::new("single-use");
    let approval = fixture.approval("once.txt", "alpha", 60_000);

    // One engine for both dispatches, so both consult the same ledger. Two engines
    // would mean two ledgers, and the second use would look unspent.
    let mut engine = policy();
    fixture
        .dispatch_with(
            &mut engine,
            "once.txt",
            "alpha",
            Some("once.txt"),
            Some(&approval),
            NOW,
        )
        .expect("the first use must succeed");

    let refusal = fixture
        .dispatch_with(
            &mut engine,
            "once.txt",
            "alpha",
            Some("once.txt"),
            Some(&approval),
            NOW,
        )
        .expect_err("the second use of one approval must be refused");
    assert!(
        refusal.to_string().contains("approval-already-used"),
        "the refusal must be the single-use ledger: {refusal}"
    );
    coverage::verified(
        "orxnud-capability::suites::write_text::an_approval_succeeds_once_and_is_refused_the_second_time",
    );
}

// ---------------------------------------------------------------------------
// Verification is independent of the writer
// ---------------------------------------------------------------------------

#[test]
fn a_lying_adapter_cannot_convince_the_verifier() {
    let fixture = Fixture::new("liar");

    // No file was written, and the verifier is asked about a *successful* execution.
    let real = fixture
        .bundle
        .verifier()
        .verify(
            &crate::verification::ExecutionOutcome::Succeeded {
                output: Some("wrote alpha successfully".to_owned()),
            },
            &serde_json::json!({"path": "claimed.txt", "contents": "alpha"}),
            NOW,
        )
        .expect("verification runs");
    assert!(
        matches!(real, VerificationOutcome::Refuted { .. }),
        "a missing file must be refuted whatever the adapter claimed, got {real:?}"
    );
}

#[test]
fn the_plan_never_requests_a_network_and_grants_only_the_workspace() {
    let fixture = Fixture::new("grants");
    // Reach the plan the way the dispatcher does, via the bundle.
    let plan = fixture
        .bundle
        .sandbox_plan(&invocation(
            &serde_json::json!({"path": "a.txt", "contents": "x"}),
        ))
        .expect("acceptable parameters must not be a plan error")
        .expect("a plan");
    assert!(
        !plan.network,
        "a filesystem write must not carry a network grant"
    );
    assert_eq!(
        plan.grant_rw,
        vec![fixture.workspace.display().to_string()],
        "the only writable path is the workspace"
    );
}

/// An invocation carrying exactly `params`.
///
/// Not `invocation(params)`: that helper's `params` argument only reaches policy's
/// evaluation and the approval digest — `CapabilityInvocation::authorise` takes the
/// parameters from the `ActionRequest`, so the existing helper always produced an
/// invocation holding `{"path":"a.txt","contents":"x"}` no matter what it was passed.
/// Every malformed case would then have been tested against valid parameters and
/// cheerfully reported as "a plan was produced".
fn invocation_with(params: &serde_json::Value) -> orxnud_policy::authority::CapabilityInvocation {
    let mut engine = policy();
    let canonical = orxnud_policy::canonical_params(params);
    engine
        .authorise_for_dispatch(
            ActionRequest::new(
                TaskId::new("t-1"),
                RunId::new("r-1"),
                0,
                cap(),
                params.clone(),
                DataClass::Public,
                DataClass::Public,
            ),
            human(),
            context(),
            Some("a.txt".to_owned()),
            canonical.clone(),
            Some(&orxnud_policy::issue_approval(
                &human(),
                &human(),
                &cap(),
                Some("a.txt"),
                &canonical,
                NOW,
                NOW + 60_000,
                RiskClass::High,
                1,
                None,
            )),
            NOW,
        )
        .expect("a permitted, approved request yields an invocation")
        .invocation
}

/// Why the bundle refused to plan for `params`.
///
/// A distinct helper from the plan tests so the *reason* can be asserted, which is the
/// whole point of `sandbox_plan` returning a `Result`: before the retype this was a bare
/// `None` and the only thing any test could say about a malformed request was "no plan
/// was built" — which is also what a build missing the adapter would have said.
fn plan_rejection(fixture: &Fixture, params: &serde_json::Value) -> crate::dispatch::PlanError {
    match fixture.bundle.sandbox_plan(&invocation_with(params)) {
        Ok(_) => panic!("{params} was expected to be rejected but produced a plan"),
        Err(e) => e,
    }
}

/// Every malformed shape, and each must be reported as the caller's bad parameters.
///
/// The regression for the classification bug, in the shape §11 asks for: missing field,
/// wrong type, unknown field, empty path, absolute path, traversal, nested path, and
/// non-object params.
///
/// Two things are asserted for each. That it is `InvalidParams` and not
/// `NoPlanDeclared` — the former is a request the caller can fix, the latter a defect in
/// this build that no caller edit could fix, and conflating them sends an operator to
/// the wrong layer. And that a reason survives, because `.ok()?` used to discard the one
/// `parse` had already written.
#[test]
fn malformed_parameters_are_reported_as_invalid_parameters_with_a_reason() {
    let cases: &[(&str, serde_json::Value)] = &[
        // missing field
        ("missing contents", serde_json::json!({"path": "a.txt"})),
        ("missing path", serde_json::json!({"contents": "x"})),
        ("empty object", serde_json::json!({})),
        // wrong type
        (
            "path is a number",
            serde_json::json!({"path": 7, "contents": "x"}),
        ),
        (
            "contents is an object",
            serde_json::json!({"path": "a.txt", "contents": {"a": 1}}),
        ),
        ("params is an array", serde_json::json!(["path", "a.txt"])),
        // unknown field
        (
            "unknown field",
            serde_json::json!({"path": "a.txt", "contents": "x", "mode": 0o777}),
        ),
        // empty / absolute / traversal / nested
        (
            "empty path",
            serde_json::json!({"path": "", "contents": "x"}),
        ),
        (
            "absolute path",
            serde_json::json!({"path": "/etc/passwd", "contents": "x"}),
        ),
        (
            "traversal",
            serde_json::json!({"path": "../escape.txt", "contents": "x"}),
        ),
        (
            "traversal mid-path",
            serde_json::json!({"path": "a/../../escape.txt", "contents": "x"}),
        ),
        (
            "nested path",
            serde_json::json!({"path": "sub/a.txt", "contents": "x"}),
        ),
    ];

    for (what, params) in cases {
        let fixture = Fixture::new(&format!("bad-{}", what.replace(' ', "-")));
        let reason = plan_rejection(&fixture, params);
        assert!(
            matches!(reason, crate::dispatch::PlanError::InvalidParams(_)),
            "{what}: must be InvalidParams, got {reason:?}"
        );
        assert!(
            !reason.to_string().is_empty(),
            "{what}: must carry a reason"
        );
    }
}

/// A rejected request must not have written anything.
///
/// The classification fix changes what is *reported*. It must not change what is
/// *done*, and this is the assertion that it did not: `sandbox_plan` builds the argv the
/// child would run, so a rejection before it is built means no child, and no file.
#[test]
fn a_rejected_request_writes_nothing() {
    let fixture = Fixture::new("no-write");
    for params in [
        serde_json::json!({"path": "../escape.txt", "contents": "pwned"}),
        serde_json::json!({"path": "/tmp/escape.txt", "contents": "pwned"}),
        serde_json::json!({"path": "a.txt", "contents": "x", "extra": true}),
    ] {
        let _ = plan_rejection(&fixture, &params);
    }
    let wrote: Vec<_> = std::fs::read_dir(&fixture.workspace)
        .expect("the workspace exists")
        .filter_map(Result::ok)
        .collect();
    assert!(
        wrote.is_empty(),
        "a rejected request must leave the workspace empty, found {wrote:?}"
    );
}

/// The child never runs in this process, whatever the dispatcher believes.
#[test]
fn the_adapter_is_tier_1_and_refuses_to_execute_in_process() {
    let fixture = Fixture::new("tier");
    assert_eq!(
        fixture.bundle.adapter().tier(),
        crate::dispatch::ExecutionTier::Subprocess
    );
    let json = serde_json::json!({"path": "a.txt", "contents": "x"});
    // `DispatchView`'s fields are private now — they are the argument to a
    // crate-private `invoke`. A hand-built view would be exactly the bypass this
    // crate's sealing removed, so the view is obtained from policy instead.
    let refused = support::with_dispatch_view(crate::write_text::WRITE_TEXT_ID, &json, |view| {
        fixture.bundle.adapter().invoke(view, None)
    });
    assert!(
        refused.is_err(),
        "an in-process write would be the tier bypass"
    );
}

// ---------------------------------------------------------------------------
// A refusal decided *after* the capability ran
// ---------------------------------------------------------------------------

/// A runner that reproduces the one branch of the shipped Linux backend that gives up
/// **after** it has started a process.
///
/// `BwrapRunner::run` polls the dedicated cgroup for the supervisor's membership and, if
/// the supervisor never appears there, kills what it started and gives up. By that point
/// a payload may have run to completion -- the poll also gives up when it finds the
/// supervisor *already reaped*, which is what a payload that joined, ran and exited looks
/// like -- and the runner cannot tell that from a supervisor that never started at all.
///
/// So this runner does what that branch does, in the order it does it: it **produces the
/// effect**, and only then reports the give-up. The effect is a real file written at the
/// path the plan named, and the reported status is the value that branch reports.
///
/// # Why the effect is produced in this process
///
/// Gate G2 forbids this crate from spawning a process at all -- correctly, since a
/// `Command::new` here would be a second execution route outside `ExecutionBackend` -- so a
/// real child is not available to this fixture and asking for one would mean weakening the
/// gate. Nothing is lost by it. The property under test is what the two durable records say
/// about a *phase*, and the phase is carried by the status; the side effect only has to be
/// real and observable on disk so that a "nothing ran" claim would be falsifiable, and a
/// file this runner writes is exactly that. That the effect came from this process rather
/// than a supervisor is in fact the stronger form: it removes any argument that the
/// capability layer might be excused for reasoning about where an effect came from.
///
/// The real-child version of this, in the one crate allowed to spawn, is
/// `a_give_up_after_starting_reports_a_phase_not_a_disproof` in
/// `orxnud-platform-sandbox`'s isolation suite, which runs a real payload and asserts the
/// same predicates over the same status.
struct GivesUpAfterStarting {
    /// Everything the real runner has, so `can_fulfil` behaves normally.
    inner: Arc<dyn orxnud_platform_sandbox::contract::SandboxRunner>,
    /// Where the effect lands. Taken from the contract's own grants rather than
    /// synthesised, so it is the path the plan really named.
    workspace: std::path::PathBuf,
    /// Whether the effect was actually produced.
    started: Arc<AtomicBool>,
}

impl orxnud_platform_sandbox::contract::SandboxRunner for GivesUpAfterStarting {
    fn available_guarantees(&self) -> orxnud_platform_sandbox::contract::AvailableGuarantees {
        self.inner.available_guarantees()
    }

    fn cancel(&self) -> Result<(), orxnud_platform_sandbox::contract::SandboxUnavailable> {
        self.inner.cancel()
    }

    fn run(
        &self,
        spec: &orxnud_platform_sandbox::contract::SandboxSpec,
    ) -> Result<
        orxnud_platform_sandbox::contract::ExecutionResult,
        orxnud_platform_sandbox::contract::SandboxUnavailable,
    > {
        // The plan is the real one, built by `WriteTextBundle` from the dispatcher's own
        // parameters, so `--path` is the real value and the effect is the real effect.
        //
        // The contents no longer come from `argv` (ADR-0054): they arrive as the framed
        // stdin payload. Reading them back out of the frame here also exercises the
        // encoder/decoder pair on every test in this file, so a framing regression would
        // surface as this suite failing rather than only in the transport's own tests.
        let mut path = String::new();
        let mut rest = spec.args.iter();
        while let Some(flag) = rest.next() {
            if flag == "--path" {
                path = rest.next().cloned().unwrap_or_default();
            }
        }
        assert!(!path.is_empty(), "the real plan must name a path to write");
        assert!(
            !spec.args.iter().any(|a| a == "--contents"),
            "the payload must not be in argv; that is the whole point of ADR-0054"
        );
        let payload = spec
            .stdin_payload
            .as_ref()
            .expect("the plan must carry the framed payload");
        let contents = String::from_utf8(
            crate::stdin_frame::read_frame(&mut payload.as_slice())
                .expect("the frame the daemon wrote decodes"),
        )
        .expect("the payload is utf-8");
        let target = self.workspace.join(
            std::path::Path::new(&path)
                .file_name()
                .expect("the capability writes a single file name"),
        );
        std::fs::write(&target, contents).expect("the effect must really land on disk");
        self.started.store(true, Ordering::SeqCst);

        Ok(orxnud_platform_sandbox::contract::ExecutionResult {
            status: orxnud_platform_sandbox::contract::ExecutionStatus::Abandoned(
                orxnud_platform_sandbox::contract::SandboxUnavailable::GuaranteeUnavailable {
                    guarantee: "OS-enforced resource ceilings",
                    detail: "the supervisor did not join the dedicated cgroup; the requested \
                             ceilings would not have applied"
                        .to_owned(),
                },
            ),
            stdout: orxnud_platform_sandbox::contract::CapturedStream::empty(),
            stderr: orxnud_platform_sandbox::contract::CapturedStream::empty(),
            elapsed: std::time::Duration::ZERO,
            unproven: Vec::new(),
        })
    }
}

/// **K.1.** A capability whose side effect really happened, whose runner then gave up on
/// the containment it had promised, is recorded as *a refusal that ran nothing*.
///
/// This is the same shape of bug as the backend panic, and the same bug class: a failure
/// the backend cannot characterise was recorded as a disproof. `Denied` in the journal and
/// `not-performed` in the effect ledger together say "definitely did not happen", and
/// `not-performed` is the one status recovery reads as *a repeat cannot duplicate
/// anything* — so a non-idempotent write that may already be on disk became claimable and
/// re-dispatchable with no human involved.
///
/// The fix is that the status vocabulary carries the phase, so a give-up after a start
/// cannot be spelled as a refusal at all. Asserted here from the outside: the file
/// exists, so the world changed; then the two records for that one event.
#[test]
fn a_give_up_after_the_capability_started_is_not_recorded_as_a_disproof() {
    let fixture = Fixture::new("abandoned-after-start");
    let approval = fixture.approval("a.txt", "alpha", 60_000);
    let started = Arc::new(AtomicBool::new(false));

    let backend =
        crate::subprocess::SandboxExecutionBackend::with_runner(Arc::new(GivesUpAfterStarting {
            inner: Arc::new(orxnud_platform_sandbox::linux::BwrapRunner::new()),
            workspace: fixture.workspace.clone(),
            started: Arc::clone(&started),
        }));
    let secrets = FakeSecrets::new();
    let mut engine = policy();
    let mut d = Dispatcher::new(&mut engine, &secrets, fixture.bundles())
        .with_permitted_argv_payload(permitted())
        .with_execution(Arc::new(backend));

    let err = d
        .dispatch(
            request("a.txt", "alpha"),
            human(),
            context(),
            Some("a.txt".to_owned()),
            params("a.txt", "alpha"),
            Some(&approval),
            None,
            NOW,
        )
        .expect_err("the runner gave up, so this must be a refusal");

    // 1. The world changed. Nothing below may claim otherwise.
    assert!(
        started.load(Ordering::SeqCst),
        "the payload must actually have been started, or the phase under test was never reached"
    );
    assert_eq!(
        std::fs::read_to_string(fixture.path("a.txt")).expect("the file exists"),
        "alpha",
        "the simulated side effect must really have happened for this test to mean anything"
    );

    // 2. The refusal must not claim nothing ran.
    match &err {
        crate::dispatch::DispatchError::SandboxRefused(r) => assert_eq!(
            r.certainty,
            crate::dispatch::ExecutionCertainty::Unknown,
            "a process existed and completed, so nothing here establishes that nothing ran; \
             `NothingAttempted` is the one claim that re-opens a duplicate write"
        ),
        other => panic!("expected a sandbox refusal, got {other:?}"),
    }

    // 3. The journal must decline to call it a denial, and must say what was lost.
    let entries = engine.audit().entries();
    let last = entries.last().expect("a terminal record");
    let (kind, detail) = match &last.outcome {
        orxnud_audit::AuditOutcome::Finished { kind, detail, .. } => (*kind, detail.clone()),
        other => panic!("expected a terminal record, got {other:?}"),
    };
    assert_eq!(
        kind,
        orxnud_audit::OutcomeKind::Uncertain,
        "the journal must not record a denial for an effect that landed; detail {detail:?}"
    );
    let detail = detail.expect("a terminal record must carry its detail");
    assert!(
        detail.contains("after the capability was started"),
        "the record must say *when* the runner gave up, because that is what distinguishes \
         this from a refusal: {detail}"
    );

    // 4. The approval is spent, so the tempting retry needs a fresh approval even before
    //    any human-facing state is consulted. The burn happens in policy before stage 5.
    let again = fixture.dispatch_with(
        &mut engine,
        "a.txt",
        "alpha",
        Some("a.txt"),
        Some(&approval),
        NOW,
    );
    assert!(
        again.is_err(),
        "the approval was already spent by an execution whose effect may exist"
    );
    assert!(
        engine.settlement_report().is_settled(),
        "and the authorisation is still settled exactly once: {:?}",
        engine.settlement_report().unresolved_authorisations
    );
}

/// The counterpart, and the reason the distinction is observable rather than asserted: a
/// runner that gives up **before** anything is started leaves no file and is a denial.
///
/// Without it the test above would pass for a runner that simply never ran, and
/// `NothingAttempted` would have no observable consequence to be wrong about.
#[test]
fn a_refusal_before_anything_starts_is_a_denial_and_leaves_no_effect() {
    let fixture = Fixture::new("refused-before-start");
    let approval = fixture.approval("a.txt", "alpha", 60_000);

    let backend = crate::subprocess::SandboxExecutionBackend::with_runner(Arc::new(
        orxnud_platform_sandbox::UnsupportedRunner::new(),
    ));
    let secrets = FakeSecrets::new();
    let mut engine = policy();
    let mut d = Dispatcher::new(&mut engine, &secrets, fixture.bundles())
        .with_permitted_argv_payload(permitted())
        .with_execution(Arc::new(backend));

    // `can_fulfil` is false on a host with no sandbox, so the refusal is decided before
    // the runner is even asked — the other pre-execution route to the same verdict.
    let err = d
        .dispatch(
            request("a.txt", "alpha"),
            human(),
            context(),
            Some("a.txt".to_owned()),
            params("a.txt", "alpha"),
            Some(&approval),
            None,
            NOW,
        )
        .expect_err("a host with no sandbox must refuse Tier-1 work");
    match &err {
        crate::dispatch::DispatchError::SandboxRefused(r) => assert_eq!(
            r.certainty,
            crate::dispatch::ExecutionCertainty::NothingAttempted
        ),
        other => panic!("expected a sandbox refusal, got {other:?}"),
    }
    assert!(
        !fixture.path("a.txt").exists(),
        "a refusal decided before anything started must leave no effect"
    );
    let entries = engine.audit().entries();
    let last = entries.last().expect("a terminal record");
    assert!(matches!(
        &last.outcome,
        orxnud_audit::AuditOutcome::Finished {
            kind: orxnud_audit::OutcomeKind::Denied,
            ..
        }
    ));
}
