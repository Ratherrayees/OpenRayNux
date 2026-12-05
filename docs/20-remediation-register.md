# OpenRayNux Remediation Register

**Purpose.** Canonical index of the 23 remediation packages `REM-001`…`REM-023` carried forward from the Phase 6 investigation reports. This register records package identity, provenance, historical classification and current v1.0.0 applicability. It does **not** authorize implementation, verification or release work, and it does not close, regrade, split, merge or renumber any historical finding.

## Provenance rules

1. **Historical origin** is the Phase 6 report that introduced or last materially changed the package. Phase 6 reports were delivered in conversation and are **not tracked in the repository**; that fact is recorded, not hidden.
2. **Evidence provenance** distinguishes direct source inspection (with path and line range), existing test assertions, historical Phase 6 report assertions, owner decisions, inference and NOT VERIFIED items. A copied report assertion remains report provenance until independently inspected.
3. **Classification provenance** records the historical type and which report or evidence established it.
4. **Current v1.0.0 applicability** is MANDATORY, CONDITIONAL, DEFERRED, OUT OF SCOPE or NOT YET DETERMINED, and states whether it follows an owner decision, a mandatory invariant, conditional functionality, an evidence prerequisite or a historical report only.
5. **Verification and closure** records acceptance criteria, required evidence, actual verification and residual risk. No test was executed for this register.

Owner decisions referenced below are recorded in `docs/19-owner-decisions.md` with `OD-` IDs.

---

## REM-001 — Credential-bearing Tier-1 security

- **A. Historical origin.** Phase 6A–6R; associated findings V-67, R-1, AUD-10. Historical classification: DESIGN DECISION REQUIRED / DECISION; conditional gate under the earlier D2 framing.
- **B. Evidence provenance.** Source inspection: `crates/orxnud-platform-sandbox/src/linux.rs:1110-1115` (`SandboxSpec.env` → `bwrap --setenv` argv); `crates/orxnud-daemon/src/runtime.rs:3796-3798, 5977-5979` (`credential_ref=None` at both daemon call sites); `crates/orxnud-capability/src/subprocess.rs:71, 223-225, 259-261, 335-338`; `crates/orxnud-daemon/src/lib.rs:797-834`. Historical register: `docs/12-verification-register.md:74-79`. No test executed here.
- **C. Classification provenance.** Historical design/decision package; refined in Phase 7A-R into evidence/exclusion plus standing guards. No confirmed source defect in the shipped boundary.
- **D. v1.0.0 applicability.** CONDITIONAL evidence requirement under OD-002: the owner preserves the prohibition. Not resolved, and not an implementation requirement for a prohibited channel. Applies because of a mandatory invariant and owner scope decision.
- **E. Verification and closure.** Required evidence: release inventory contains no credential-bearing Tier-1 capability; default refusal effective; redaction effective (`redact_env`); no configuration/environment grant route; V-67/R-1 closure evidence with host conditions. Residual risk: prohibition absence not yet demonstrated in a release artifact. **Current status: NOT VERIFIED.**

## REM-002 — Migration and snapshot restore lifecycle

- **A. Historical origin.** Phase 2 §6 / Phase 6; F-26, F-26b, F-26c, S-11, S-31.
- **B. Evidence provenance.** Source inspection: `crates/orxnud-store/src/migration.rs:692-717, 753-870, 1161-1226`; `crates/orxnud-store/src/backup.rs:849-960`; `crates/orxnud-store/src/recovery.rs:372-390, 487-518, 669-771, 884-945`. Tests exist in `recovery.rs` roll-forward module; not executed in verification phases.
- **C. Classification provenance.** PARTIALLY RESOLVED / P0; mandatory release blocker from Phase 2–6 evidence.
- **D. v1.0.0 applicability.** MANDATORY — mandatory data-integrity invariant, independent of owner scope decisions.
- **E. Verification and closure.** Acceptance: failure classes A–F, real crash/restart, G16/G17 evidence at release SHA. Residual: lexical G16/G17 enforcement; no fresh runtime execution in audit phases. **NOT VERIFIED.**

## REM-003 — Windows directory durability

- **A. Historical origin.** Phase 6B–6R; S-29, F-26b(Windows).
- **B. Evidence provenance.** Source inspection: `crates/orxnud-store/src/backup.rs:1043-1045`; `crates/orxnud-store/src/recovery.rs:372-390, 430-454`; Windows tests never executed here.
- **C. Classification provenance.** CONFIRMED DEFECT + EVIDENCE GAP / P1; historical.
- **D. v1.0.0 applicability.** OUT OF SCOPE under OD-001 (Linux only). No Windows code deletion authorized; future support remains possible.
- **E. Verification and closure.** Deferred. Residual risk: Windows runtime durability unmeasured. **NOT VERIFIED.**

## REM-004 — Uncertainty safety and effect evidence

- **A. Historical origin.** Phase 2–6; V-109, AUD-07, VFY-0379.
- **B. Evidence provenance.** Source inspection: `crates/orxnud-store/src/task_repo.rs:3787-3822, 4062-4081`; `crates/orxnud-daemon/src/runtime.rs:3437-3453, 2799`; `crates/orxnud-domain/src/task_state.rs:180-190`. Existing tests in `v93_effect_scope.rs`, `v97_effect_visibility.rs`, `uncertain_outcome.rs`; not executed in verification phases.
- **C. Classification provenance.** Core ALREADY RESOLVED — EVIDENCE REQUIRED; EVIDENCE priority; mandatory.
- **D. v1.0.0 applicability.** MANDATORY core evidence under invariant; OD-011 adds separately specified operator adjudication. OD-012…019 do not condition core.
- **E. Verification and closure.** Acceptance: invariant suite at release SHA; D10 adjudication tests if implemented; OD-024 fencing is a separate requirement. Residual: settlement fencing not implemented. **Core source VERIFIED; runtime NOT VERIFIED.**

## REM-005 — TUI cancellation key binding and confirmation

- **A. Historical origin.** Phase 6A–6R; AUD-01.
- **B. Evidence provenance.** Source: `crates/orxnu-tui/src/main.rs:106` (bare `'c'` → cancel); `crates/orxnu-tui/src/app.rs:1216-1255`. Tests exist in `app.rs`; not executed here.
- **C. Classification provenance.** CONFIRMED ACTIONABLE DEFECT / P1; mandatory.
- **D. v1.0.0 applicability.** MANDATORY under OD-007 two-step confirmation with truthful status. Not active-execution interruption (OD-012…015).
- **E. Verification and closure.** Acceptance: key-event matrix for selected contract, confirm/reject paths, review-overlay guard, truthful request-vs-confirmed status. `orxnuctl::workflow::cancel` now requires two explicit presses, sends no RPC on the first, treats a lost response as unknown, distinguishes daemon confirmation from the unproven "execution stopped" state, and `abandon_cancel` closes an unsubmitted confirmation on Escape. Key and fake-RPC tests cover all of these. **IMPLEMENTED in P2; V-113.**

## REM-006 — CLI exit semantics

- **A. Historical origin.** Phase 6A–6R; AUD-02.
- **B. Evidence provenance.** Source: `crates/orxnuctl/src/task.rs:242-256`; `crates/orxnuctl/src/main.rs:142-155`; `crates/orxnuctl/src/main.rs:9-14` design note. E2E tests not executed here.
- **C. Classification provenance.** CONFIRMED ACTIONABLE DEFECT / P1; mandatory.
- **D. v1.0.0 applicability.** MANDATORY under OD-008 dedicated non-zero code for undetermined; numeric mapping specification pending.
- **E. Verification and closure.** Acceptance: five-outcome process-level exit matrix. Residual: no numeric assignment recorded. **Source VERIFIED; NOT IMPLEMENTED.**

## REM-007 — Terminal and process cleanup

- **A. Historical origin.** Phase 6F–6R; F-08.
- **B. Evidence provenance.** Source: `crates/orxnu-tui/src/main.rs:25-40` (normal/error cleanup; panic path not covered).
- **C. Classification provenance.** PARTIALLY RESOLVED / P2; non-blocking in scope (accepted residual).
- **D. v1.0.0 applicability.** NON-BLOCKING but in shipped TUI scope. No owner decision changes it.
- **E. Verification and closure.** Residual: panic-path terminal restoration not demonstrated. **PARTIALLY VERIFIED; no runtime test.**

## REM-008 — Scheduler fire-to-task durability

- **A. Historical origin.** Phase 6C–6R; AUD-03 part A.
- **B. Evidence provenance.** Source: `crates/orxnud-store/src/schedule_repo.rs:343-379`; `crates/orxnud-task/src/scheduler.rs:246`; `crates/orxnud-task/src/engine.rs:158`; `crates/orxnud-store/src/schema.rs:363-372`.
- **C. Classification provenance.** PARTIALLY RESOLVED / P1.
- **D. v1.0.0 applicability.** MANDATORY conditional release prerequisite activated by OD-003 basic scheduling.
- **E. Verification and closure.** Acceptance: crash between fire link and task row, no lost or duplicate occurrence. Residual: no concurrency test. **PARTIALLY VERIFIED.**

## REM-009 — Deadline enforcement

- **A. Historical origin.** Phase 6B–6R; deadline `deadline_timeout_ms`.
- **B. Evidence provenance.** Source: `crates/orxnud-task/src/limits.rs:38-39, 157-162` (validated, no consumer found).
- **C. Classification provenance.** MISSING CAPABILITY / P2; non-blocking in scope.
- **D. v1.0.0 applicability.** NON-BLOCKING; general task concern, not activated by D3a.
- **E. Verification and closure.** Acceptance: enforce or formally withdraw field. Residual: unresolved scope. **NOT VERIFIED.**

## REM-010 — Worker identity and trust boundary

- **A. Historical origin.** Phase 6B–6R; V-104.
- **B. Evidence provenance.** Source: `crates/orxnud-daemon/src/runtime.rs:1703, 2184`; `crates/orxnud-store/src/task_repo.rs:2966-2987`; identity from authenticated principal per ADR-0037/V-91.
- **C. Classification provenance.** Design limitation documented / P3; non-blocking in scope.
- **D. v1.0.0 applicability.** NON-BLOCKING; no new owner decision required.
- **E. Verification and closure.** Residual: worker string is a label, not proof of identity. **PARTIALLY VERIFIED.**

## REM-011 — Automatic retention

- **A. Historical origin.** Phase 6B–6R; retention janitor.
- **B. Evidence provenance.** Source: `crates/orxnud-store/src/region.rs:147-205` (policy strings only); `docs/10-open-questions.md` Q-OPEN-22 (new).
- **C. Classification provenance.** MISSING CAPABILITY / P3; historical.
- **D. v1.0.0 applicability.** CONDITIONAL/MANDATORY functional scope under OD-005 and Q-OPEN-22 specification.
- **E. Verification and closure.** Acceptance: cleanup eligibility/schedule with audit, spent approvals and unresolved effect rows protected. Residual: retention periods not selected. **SPECIFICATION PENDING.**

## REM-012 — CLI read timeout

- **A. Historical origin.** Phase 6B–6R; AUD-06.
- **B. Evidence provenance.** Source: `crates/orxnuctl/src/client.rs:280-288` (no read timeout in production client).
- **C. Classification provenance.** CONFIRMED ACTIONABLE DEFECT / P2; non-blocking.
- **D. v1.0.0 applicability.** NON-BLOCKING in scope.
- **E. Verification and closure.** Residual: silent-peer timeout unverified. **NOT VERIFIED.**

## REM-013 — RegionRegistry key columns

- **A. Historical origin.** Phase 6B–6R; RegionRegistry mapping defect.
- **B. Evidence provenance.** Source: `crates/orxnud-store/src/region.rs:148-245`; `crates/orxnud-store/src/schema.rs:216, 233, 312, 323, 369`; no production caller found.
- **C. Classification provenance.** CONFIRMED DEFECT (latent) / P3; deferred.
- **D. v1.0.0 applicability.** DEFERRED — outside shipped capability set.
- **E. Verification and closure.** Residual: wrong key columns remain latent. **SOURCE VERIFIED.**

## REM-014 — Digest separator collision (AUD-11 / VFY-0200)

- **A. Historical origin.** Phase 6B–6R; AUD-11, VFY-0200.
- **B. Evidence provenance.** Source: `crates/orxnud-policy/src/digest.rs:55-87, 422-451`; no distinct-input collision demonstrated.
- **C. Classification provenance.** UNVERIFIED / EVIDENCE; non-blocking in scope.
- **D. v1.0.0 applicability.** NON-BLOCKING; not associated with OD-002.
- **E. Verification and closure.** Acceptance: demonstrated distinct-input collision pair or proof of non-reachability. Residual: unverified. **NOT VERIFIED.**

## REM-015 — Task retry-budget verification

- **A. Historical origin.** Phase 6A–6R; no separate finding ID (AUD-12 moved to REM-022).
- **B. Evidence provenance.** Source: `crates/orxnud-store/src/schema.rs:177`; `crates/orxnud-store/src/task_repo.rs:446-447, 1620, 2092-2148`.
- **C. Classification provenance.** PARTIALLY RESOLVED / P3.
- **D. v1.0.0 applicability.** NON-BLOCKING in scope.
- **E. Verification and closure.** Residual: restart/budget test not executed. **PARTIALLY VERIFIED.**

## REM-016 — Configuration, notifications and observability

- **A. Historical origin.** Phase 6B–6R; inert config/OTLP/notifier.
- **B. Evidence provenance.** Source: `crates/orxnud-daemon/src/lib.rs:972-1062`; `crates/orxnud-platform-notify/src/lib.rs:60-70` with no daemon caller found; `crates/orxnud-obs/src/lib.rs:243, 254, 301`.
- **C. Classification provenance.** DESIGN DECISION REQUIRED / DECISION; historical.
- **D. v1.0.0 applicability.** MANDATORY functional scope under OD-005; Q-OPEN-22 specification pending.
- **E. Verification and closure.** Acceptance: stored values affect behaviour; notification delivery evidence; local vs external telemetry distinguished. Residual: specification pending. **NOT IMPLEMENTED.**

## REM-017 — V-108 Linux sandbox residual

- **A. Historical origin.** Phase 6B–6R; V-108.
- **B. Evidence provenance.** Source: `crates/orxnud-platform-sandbox/src/linux.rs:96`; `docs/12-verification-register.md:81-90`; `scripts/run-sandbox-tests.sh:173-174`.
- **C. Classification provenance.** ACCEPTED RESIDUAL (Linux) / P3; D5 cross-reference optional.
- **D. v1.0.0 applicability.** ACCEPTED RESIDUAL under documented historical evidence; not D1 (Windows) related.
- **E. Verification and closure.** Residual: host-dependent bwrap version; no universal safety proof. **PARTIALLY VERIFIED.**

## REM-018 — Shutdown lifecycle

- **A. Historical origin.** Phase 6B–6R; `TaskService::shutdown` uncalled in production.
- **B. Evidence provenance.** Source: `crates/orxnud-daemon/src/task_service.rs:420-441, 586, 592`; `crates/orxnud-daemon/src/serve.rs:592` is `JoinSet::shutdown`; startup recovery at `task_service.rs:236-240`.
- **C. Classification provenance.** PARTIALLY RESOLVED / P2; deferred.
- **D. v1.0.0 applicability.** DEFERRED; startup recovery covers ordinary operation.
- **E. Verification and closure.** Residual: orderly shutdown reclamation uncalled. **SOURCE VERIFIED.**

## REM-019 — Daemon recovery ownership

- **A. Historical origin.** Phase 6G–6R; CON-08 (Phase 1 contradiction ledger) + `PROV-RECOVERY-OWNERSHIP-001` (provisional).
- **B. Evidence provenance.** Source: `crates/orxnud-daemon/src/runtime.rs:605-700, 741-778`; `crates/orxnud-store/src/task_repo.rs:3753-3910`. No runtime two-daemon reproduction.
- **C. Classification provenance.** CONFIRMED ACTIONABLE DEFECT / **P1** — mandatory v1.0.0 technical gate from Phase 6G evidence.
- **D. v1.0.0 applicability.** MANDATORY; OD-010 (D9 deferral) does not remove it.
- **E. Verification and closure.** Acceptance: ownership before recovery; live leases not reclaimed; two-process test. Residual: source-established only. **NOT VERIFIED at runtime.**

## REM-020 — Release evidence and gates

- **A. Historical origin.** Phase 6A–6R; release evidence, G9 flakiness.
- **B. Evidence provenance.** Source: `scripts/ci-gates.sh:1151-1175, 1305-1318`; 0 tags; G12 skips.
- **C. Classification provenance.** EVIDENCE GAP / EVIDENCE; mandatory gate.
- **D. v1.0.0 applicability.** MANDATORY under OD-006 (D5); G12 SKIPPED/waived for first release unless valid baseline verified.
- **E. Verification and closure.** Acceptance: executed gates, SHA-tagged artifacts, explicit gate states, reviewer/host/waiver records. Residual: reviewer, hosted environment and waiver procedure outstanding. **NOT VERIFIED.**

## REM-021 — Documentation drift

- **A. Historical origin.** Phase 6B–6R; CON-03, stale `2026-11-30`.
- **B. Evidence provenance.** Source: `docs/09-decisions.md:7405`; `docs/README.md:347`; `docs/12-verification-register.md:1314, 1443, 2540`.
- **C. Classification provenance.** DESIGN DECISION REQUIRED / P3.
- **D. v1.0.0 applicability.** DEFERRED beyond this authorized documentation scope.
- **E. Verification and closure.** Residual: stale date remains owner-set outside repo; deadline is 2026-12-31. **SOURCE VERIFIED.**

## REM-022 — Durable policy budget ledger

- **A. Historical origin.** Phase 6A–6R; AUD-12 and ADR-0028 durability claim.
- **B. Evidence provenance.** Source: `crates/orxnud-policy/src/budget.rs:17-22, 81-85`; `docs/09-decisions.md:2095`.
- **C. Classification provenance.** CONFIRMED IMPLEMENTATION/DOCUMENTATION DISCREPANCY / P1 + DECISION.
- **D. v1.0.0 applicability.** MANDATORY functional requirement under OD-009 (D8).
- **E. Verification and closure.** Acceptance: durable persistence, transaction/failure semantics. Residual: specification pending. **SOURCE VERIFIED; NOT IMPLEMENTED.**

## REM-023 — Schedule management and misfire mutation

- **A. Historical origin.** Phase 6B–6R; AUD-03 B+C.
- **B. Evidence provenance.** Source: `crates/orxnud-protocol/src/method.rs:143, 150, 199-200, 230-231`; `crates/orxnud-domain/src/task_state.rs:269-312`.
- **C. Classification provenance.** MISSING CAPABILITY / P3.
- **D. v1.0.0 applicability.** MANDATORY functional scope under OD-004 (D3b); separate from REM-008.
- **E. Verification and closure.** Acceptance: edit/pause/resume/delete/configurable misfire with safe replay semantics. Residual: specification pending. **NOT IMPLEMENTED.**

---

**Register integrity.** Exactly 23 entries (`REM-001`…`REM-023`). No historical finding identity was created, closed, regraded, split, merged or renumbered by this register. Package existence does not imply implementation or owner approval.
