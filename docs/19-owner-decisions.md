# OpenRayNux Owner Decision Register

**Status.** Canonical record of owner decisions supplied on **2026-11-27** for v1.0.0 scope and governance, plus the later release-strategy decision **OD-025 / D12 (2026-12-02)**. This register records decisions; it does not authorize implementation, verification, release creation or further documentation changes.

## Namespace and reading rules

- Canonical IDs are `OD-001` onward. The historical Phase 6 alias (`D1`…`D10`, `D11a-*`…, `D11b-*`…, `RAW-*` and `FENCING`) is retained in a separate column.
- The ADR sub-decisions `D1`…`D6` in `docs/09-decisions.md` are **not** these owner decisions. Do not read an alias without its `OD-` namespace.
- `SELECTED` means the owner chose that option. `INHERITED RECOMMENDATION` means a Phase 6 recommendation adopted as a baseline but **not** separately selected by the owner. `RESOLVED BY ANOTHER DECISION` means no independent decision exists.
- `SPECIFICATION PENDING` means the selected scope is recorded but the technical design is not.
- Owner rationale is recorded only where the owner actually supplied one. "Not supplied" is not a decision.

## Decision records

### OD-001 — Alias D1 — Windows support in v1.0.0

- **Question.** Is Windows an officially supported platform for v1.0.0?
- **Options considered.** Include Windows as a first-class release platform; exclude it from official first-release support.
- **Final owner selection.** **Linux only for official v1.0.0 support.**
- **Owner rationale.** Windows code, crates, tests and CI support must not be deleted merely because official first-release support is excluded; future Windows support remains possible.
- **v1.0.0 consequences.** ADR-0026's Windows first-class commitment is superseded **for the first release only**. REM-003 is outside first-release scope; no Windows code is authorized for deletion.
- **Related ADR.** ADR-0026 (`docs/09-decisions.md:1900-1933`), with the dated amendment appended below it.
- **Related packages.** REM-003.
- **Technical specification status.** Not required for v1.0.0; future Windows support requires a separate scope decision.
- **Evidence.** `docs/09-decisions.md:1902-1905`; `crates/orxnud-platform-sandbox/src/platform.rs:60`; `crates/orxnud-platform-ipc/src/lib.rs:563-572`.
- **Decision date.** 2026-11-27.
- **Status.** SELECTED; ADR-0026 SUPERSEDED for v1.0.0 only.

### OD-002 — Alias D2 — Credential-bearing Tier-1 functionality

- **Question.** May credential-bearing Tier-1 capabilities ship in v1.0.0?
- **Options considered.** Include a credential-bearing Tier-1 capability; preserve the existing prohibition. An earlier conversational selection to include was explicitly rejected by the owner and was never a canonical repository decision.
- **Final owner selection.** **Preserve the existing prohibition.**
- **Owner rationale.** Aligns with ADR-0055 Decision 10 and its existing owner-decision block. The prohibition must not be broadened to all API-key usage or provider authentication.
- **v1.0.0 consequences.** The Tier-1 boundary remains exactly as canonically defined. REM-001 is **not** resolved; it is an evidence/exclusion requirement plus standing default-refusal and redaction guards, not implementation of a prohibited channel.
- **Related ADR.** ADR-0054 Decision 5; ADR-0055 Decision 10 (`docs/09-decisions.md:5607-5618`) and owner-decision block (`:5822-5828`).
- **Related packages.** REM-001.
- **Technical specification status.** No credential channel is authorized. Exclusion evidence remains required.
- **Evidence.** `docs/12-verification-register.md:74-79` (*"no such capability ships"*); `crates/orxnud-daemon/src/lib.rs:797-834`; `crates/orxnud-capability/src/subprocess.rs:71, 223-225, 259-261, 335-338`.
- **Decision date.** 2026-11-27.
- **Status.** SELECTED (reaffirmation of the existing canonical position).

### OD-003 — Alias D3a — Basic scheduling

- **Question.** Is basic scheduled task execution in v1.0.0?
- **Final owner selection.** **Include basic scheduled execution.**
- **Owner rationale.** Not supplied.
- **Consequences.** REM-008 remains relevant; fire-record/task-row durability is a conditional release prerequisite.
- **Related packages.** REM-008.
- **Technical specification status.** Selected scope recorded; acceptance criteria remain in REM-008.
- **Evidence.** `crates/orxnud-task/src/scheduler.rs:343-379`; `crates/orxnud-store/src/schedule_repo.rs:343-379`.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-004 — Alias D3b — Schedule management and misfire policies

- **Question.** Does v1.0.0 include comprehensive schedule management?
- **Options considered.** Basic create/list only; edit, pause, resume, delete and configurable misfire policies.
- **Final owner selection.** **Include edit, pause, resume, delete and configurable misfire policies.**
- **Owner rationale.** Detailed misfire and replay semantics remain engineering specifications, not invented guarantees.
- **Consequences.** REM-023 remains a separate package from REM-008. Unsafe automatic replay must not be inferred from configurability.
- **Related packages.** REM-023; separate from REM-008.
- **Technical specification status.** SPECIFICATION PENDING (misfire/replay semantics).
- **Evidence.** `crates/orxnud-protocol/src/method.rs:143, 150, 199-200, 230-231`; `crates/orxnud-domain/src/task_state.rs:269-312`.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-005 — Alias D4 — Operational capabilities

- **Question.** Are retention, notifications, functional configuration and observability in v1.0.0?
- **Final owner selection.** **Include all four.**
- **Owner rationale.** All four require separately verifiable technical acceptance criteria.
- **Consequences.** REM-011 and REM-016 remain relevant; Q-OPEN-22 records the technical specification question.
- **Related packages.** REM-011, REM-016.
- **Technical specification status.** SPECIFICATION PENDING (Q-OPEN-22).
- **Evidence.** `crates/orxnud-store/src/region.rs:147-205`; `crates/orxnud-obs/src/lib.rs:243, 254, 301`; `docs/10-open-questions.md` Q-OPEN-22.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-006 — Alias D5 — Release governance

- **Question.** What review and release-authority model applies?
- **Final owner selection.** **Tiered, risk-based independent review:** independent technical review for security-critical, recovery/execution-ownership and credential/permission-boundary changes; owner review for ordinary changes; owner retains final release authority.
- **Owner rationale.** Risk-tiered review; final authority remains with the owner.
- **Outstanding operational arrangements.** Independent reviewer identity; hosted Tier-1 Linux CI environment; exact waiver procedure. These are arrangements to be established, not changes to this selection.
- **Consequences.** REM-020 remains mandatory evidence. G12 is SKIPPED/waived for the first release unless an independently valid baseline mechanism is established and verified; a skipped gate is never reported as PASSED.
- **Related packages.** REM-020; REM-017 evidence context.
- **Technical specification status.** SPECIFICATION PENDING for the three operational arrangements.
- **Evidence.** `scripts/ci-gates.sh:1151-1175, 1305-1318`.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-007 — Alias D6 — TUI cancellation contract

- **Final owner selection.** **Two-step confirmation with truthful status reporting.**
- **Required distinctions.** Cancellation request submitted; cancellation confirmed by the server; execution actually stopped. Never claim execution stopped without evidence. Phase C (V-119) refines the server-confirmed half into four distinguishable outcomes: cancellation completed, durable request recorded but completion pending, outcome unknown, and refused. A request is never presented as a completion.
- **Owner rationale.** Truthful reporting of uncertain execution state.
- **Related packages.** REM-005.
- **Technical specification status.** SPECIFICATION PENDING historically; the exact UI flow is now implemented in P2 (V-113), extended in Phase C (V-119) and corrected in Phase C.1 (V-119). The first key records a submitted request without sending an RPC; the second explicit key sends `task/cancel`; a lost response stays unknown; a committed request without a confirmed terminal state stays visible as "requested, not finished"; "execution stopped" is never claimed without process evidence, which this route does not provide. Phase C.1 adds a real inspection action (`Alt+i` in the shipped conversation handler, with a Ctrl+Shift fallback) that reconciles cancellation state only from a fresh `task/list` snapshot for the session's task; no displayed instruction lacks a handler, and plain letters still compose text. Pre-transaction refusals remain structured JSON-RPC errors, while `cancellation-refused` is the in-band outcome for an already-terminal non-cancelled task (see the protocol enum documentation).
- **Evidence.** `crates/orxnu-tui/src/main.rs:106`; `crates/orxnu-tui/src/app.rs:1216-1255`.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-008 — Alias D7 — CLI exit semantics

- **Final owner selection.** **Dedicated non-zero exit code for undetermined outcomes**, distinct from verified success and confirmed failure.
- **Owner rationale.** Exact numerical assignments remain an engineering specification.
- **Related packages.** REM-006.
- **Technical specification status.** SPECIFICATION PENDING (numeric values).
- **Evidence.** `crates/orxnuctl/src/task.rs:242-256`; `crates/orxnuctl/src/main.rs:142-155`.
- **Decision date.** 2026-11-27. **Status.** SELECTED.
- **Disposition (2026-12-09).** **OWNER DECISION CONFIRMED — OPTION C: NUMERICAL SPECIFICATION DEFERRED BEYOND v0.5.0.** The previously selected direction (dedicated non-zero code for undetermined outcomes) remains selected and is not reversed; only its numerical specification is deferred. The currently documented CLI 0/1 contract (`crates/orxnuctl/src/main.rs`: 0 success, non-zero failure, no workflow-outcome distinctions encoded) remains in force for v0.5.0, and no CLI exit-code implementation change is authorized by this decision. A later scoped specification must assess compatibility, script behavior, and which outcomes require distinct numerical representations. This resolves the v0.5.0 scope question only; no numerical values are decided.

### OD-009 — Alias D8 — Policy budget durability

- **Final owner selection.** **Policy budget consumption must survive daemon restarts.**
- **Owner rationale.** Durable persistence and failure semantics require engineering specification. Do not invent fail-open behaviour.
- **Related packages.** REM-022.
- **Technical specification status.** SPECIFICATION PENDING.
- **Evidence.** `crates/orxnud-policy/src/budget.rs:17-22, 81-85`; `docs/09-decisions.md:2095`.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-010 — Alias D9 — Cross-restart process reconciliation

- **Final owner selection.** **Defer automatic cross-restart process reconciliation from v1.0.0.**
- **Owner rationale.** Uncertain surviving-process states must be reported honestly, with operator investigation where necessary. This does not waive REM-019.
- **Related packages.** REM-004/T scope; REM-019 unaffected.
- **Technical specification status.** Deferred for first release.
- **Evidence.** `crates/orxnud-store/src/task_repo.rs:315-360`; `crates/orxnud-platform-sandbox/src/linux.rs:500-644`.
- **Decision date.** 2026-11-27. **Status.** SELECTED (DEFERRED scope).

### OD-011 — Alias D10 — Operator effect adjudication

- **Final owner selection.** **Include minimal evidence-backed adjudication.**
- **Permitted recorded conclusions.** Observed; Not performed; Unknown. Rationale and an audit record are required. Unknown must remain unknown unless sufficient evidence supports another conclusion.
- **Owner rationale.** A desired operator outcome is not evidence; certainty must not be manufactured.
- **Related packages.** REM-004 (additional scope); its core evidence requirement remains independently mandatory.
- **Technical specification status.** SPECIFICATION PENDING.
- **Evidence.** `docs/10-open-questions.md` Q-OPEN-18; `crates/orxnud-protocol/src/method.rs:183-229` (no adjudication RPC today).
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-012 — Alias D11a-1 — Provider interruption on explicit cancellation

- **Final owner selection.** **Defer active provider interruption.**
- **Owner rationale.** Not supplied.
- **Related packages.** provisional `REM-CANCEL-INFLIGHT` boundary (no permanent ID assigned).
- **Evidence.** `crates/orxnud-daemon/src/runtime.rs:1996-2015`.
- **Decision date.** 2026-11-27. **Status.** SELECTED (DEFERRED).

### OD-013 — Alias D11a-2 — Capability interruption on explicit cancellation

- **Final owner selection.** **Defer active capability interruption.**
- **Technical limitation recorded.** Synchronous dispatch holds the governed mutex (`crates/orxnud-daemon/src/runtime.rs:3534`); same-daemon cancellation waits (`:5487`).
- **Decision date.** 2026-11-27. **Status.** SELECTED (DEFERRED).

### OD-014 — Alias D11a-3 — Sandbox termination on explicit cancellation

- **Final owner selection.** **Best-effort sandbox termination.**
- **Limit recorded.** `SandboxRunner::cancel()` has no production caller (`crates/orxnud-platform-sandbox/src/contract.rs:589`; only `platform.rs:413` test). Best effort is not guaranteed interruption.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-015 — Alias D11a-4 — Process-scope cleanup on explicit cancellation

- **Final owner selection.** **Best-effort cleanup of the associated sandbox process scope, with truthful reporting of incomplete or unknown cleanup.**
- **Limit recorded.** Direct-child reaping exists on ordinary paths (`crates/orxnud-platform-sandbox/src/linux.rs:634-644`); descendant-empty verification is not established.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-016 — Alias D11b-1 — Provider-wait ownership-loss behaviour

- **Final owner selection.** **Accept existing provider-wait ownership-loss behaviour.**
- **Evidence.** `crates/orxnud-daemon/src/runtime.rs:2318-2349` (`claim-lost`).
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-017 — Alias D11b-2 — Provider-computation interruption

- **Final owner selection.** **Defer provider-computation interruption.**
- **Evidence.** `crates/orxnud-daemon/src/runtime.rs:1996-2015`.
- **Decision date.** 2026-11-27. **Status.** SELECTED (DEFERRED).

### OD-018 — Alias D11b-3 — Synchronous capability interruption

- **Final owner selection.** **Defer active capability interruption after ownership loss.**
- **Technical limitation recorded.** No ownership monitor during synchronous dispatch; the existing heartbeat re-acquires the same non-reentrant mutex held by execution (`crates/orxnud-daemon/src/runtime.rs:2321, 3534, 3773-3777`). Any stronger guarantee requires an independent monitoring architecture.
- **Decision date.** 2026-11-27. **Status.** SELECTED (DEFERRED).

### OD-019 — Alias D11b-4 — Sandbox termination after ownership loss

- **Final owner selection.** **Best-effort termination of associated sandbox processes when task ownership is lost.**
- **Limits recorded.** Does not promise complete capability interruption or prove absence of external effects. Asynchronous provider-wait path can attempt termination; synchronous dispatch path cannot timely detect ownership loss under the held mutex without new architecture. Exact specification and separate authorization required.
- **Evidence.** `crates/orxnud-platform-sandbox/src/linux.rs:331-333, 638-644`; `crates/orxnud-daemon/src/runtime.rs:2321, 3534`.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-020 — Alias RAW-B — Additional durable disclosure accounting

- **Final owner selection.** **Defer additional durable disclosure accounting.**
- **Evidence.** `crates/orxnud-audit/src/record.rs:58-100`.
- **Decision date.** 2026-11-27. **Status.** SELECTED (DEFERRED).

### OD-021 — Alias RAW-C1 — Client transport read success

- **Final owner selection.** **Accept successful client-side reading without a durable receipt guarantee.**
- **Evidence.** `crates/orxnuctl/src/client.rs:280-288`.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-022 — Alias RAW-C2 — Request/response correlation

- **Final owner selection.** **Enforce request/response correlation across the protocol.**
- **Evidence.** `crates/orxnud-protocol/src/frame.rs:21-43, 167-201`; `crates/orxnuctl/src/client.rs:212-222` (no `.id` comparison found).
- **Technical specification status.** SPECIFICATION PENDING.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-023 — Alias RAW-C3 — Explicit protocol acknowledgement

- **Final owner selection.** **No explicit protocol acknowledgement in v1.0.0.**
- **Decision date.** 2026-11-27. **Status.** SELECTED (DEFERRED).

### OD-024 — Alias FENCING — Effect-settlement ownership fencing

- **Question.** Must a stale execution owner be prevented from settling an effect after losing authority?
- **Final owner selection.** **Require stronger ownership fencing before v1.0.0.**
- **Owner rationale.** A stale execution owner must not settle an effect after losing authority over the task.
- **Technical specification status.** SPECIFICATION PENDING — exact atomic transaction/fencing design and its interaction with D10 adjudication.
- **Evidence.** `crates/orxnud-store/src/task_repo.rs:4062-4081` (no lease/generation predicate) versus `:1636-1653` (task-completion fence).
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-025 — Alias D12 — Release strategy: v0.5.0 Linux MVP / Early Access

- **Question.** What is the first release target, and what platform does it officially support?
- **Final owner selection.** The current product is **OpenRayNux v0.5.0 — Linux MVP / Early Access**. The future **v1.0.0** is intended to be a substantially more complete, stable release, officially supported on **Linux and Windows**, with a more complete user experience and operational tooling.
- **Owner rationale.** The current Linux MVP is released early to gather real-world validation and feedback while the broader product continues development. Windows implementation and qualification belong to the future v1.0.0 roadmap.
- **Precise supersession.** This decision supersedes **only the version-specific platform assumption** in OD-001 / D1 and the ADR-0026 2026-11-27 amendment: "Linux only for official v1.0.0 support". For v0.5.0 the product is Linux-only Early Access; future v1.0.0 is intended to support Linux and Windows. The original OD-001 record is preserved and its requirement that Windows source code, crates and tests continue to be preserved remains in force.
- **Meaning of Windows support.** Windows may be called officially supported only after genuine platform implementation and platform-specific installation, security, recovery and release qualification — not merely preserved source or successful compilation.
- **Consequences.** The original Linux-only technical implementation scope, D9, D10, D11b-4, OD-024 and every other established decision remain unchanged. No extensive v1.0.0 feature roadmap is established by this decision; that scope is to be set separately before v1.0.0 development begins.
- **Related records.** OD-001 (`docs/19-owner-decisions.md`), ADR-0026 amendment (`docs/09-decisions.md`), `docs/21-release-evidence.md`.
- **Decision date.** 2026-12-02. **Status.** SELECTED; version-specific part of OD-001 SUPERSEDED; original OD-001 preserved.

### OD-026 — License: Apache License 2.0

- **Question.** Which license governs OpenRayNux project-owned code and distributed archives?
- **Final owner selection.** **Apache License, Version 2.0** (`LICENSE`, SPDX `Apache-2.0`). The decision applies to OpenRayNux project-owned code and to the Linux distribution archive, which must include the license text. Third-party dependencies retain their respective licenses.
- **Consequences.** Cargo package metadata declares `Apache-2.0` through workspace inheritance. Existing third-party copyright and NOTICE obligations remain applicable; no third-party notice is removed or re-licensed. No CLA, DCO or contributor agreement is created by this decision. No fabricated copyright holder or date is inserted into the canonical license text.
- **Related records.** `LICENSE`, `THIRD-PARTY-LICENSES`, `Cargo.toml`, `scripts/build-release-archive.sh`, `scripts/generate-third-party-licenses.sh`, `docs/README.md`.
- **Decision date.** 2026-12-02. **Status.** SELECTED; no earlier license decision in this register is rewritten.


### OD-027 — Phase C.2 residual R-01 — explicit `no_replay` guard in `decide()`

- **Question.** Must `decide()` gain an explicit `no_replay` early-return before v0.5.0, or is its current protection (phase invariant: every identical-tuple setter also sets `Phase::Failed`, and `AwaitingReview` is reachable only after a wholesale clear) accepted for the Linux MVP?
- **Evidence.** Independent C.2 audit setter inventory (2026-12-09): `submit` gates on `no_replay` (`crates/orxnuctl/src/workflow.rs:1197`), `execute` on phase+`no_replay` (`:1581`), `decide` on phase only (`:1394`). No reachable identical-tuple foreign setter exists in the latched state today; `inspect_task`'s own setters are ownership-neutral.
- **Security or release impact.** None reachable today. The risk is future fragility: a later phase-preserving setter could reopen AUD-01.
- **Available options.** (A) Accept as a documented P3 limitation for v0.5.0 and add the guard post-release. (B) Add the one-line guard before v0.5.0 (runtime-adjacent workflow change, outside Phase D authority). (C) Leave undecided.
- **Agent recommendation (not an owner decision).** Option A for v0.5.0, with the guard taken in the next workflow-touching change.
- **Owner status.** **RESOLVED — OPTION A CONFIRMED (2026-12-09).**
- **Disposition.** **OWNER DECISION CONFIRMED — OPTION A: P3 LIMITATION ACCEPTED FOR v0.5.0.** The current phase-invariant protection against the reported `decide()` replay bypass is accepted for v0.5.0; the explicit `no_replay` guard is deferred to a future workflow hardening change. The Phase D.5 investigation found no reachable bypass through the traced current state transitions. Future changes to recovery setters and phase transitions must preserve the invariant or introduce the explicit guard. This acceptance authorizes no runtime change and must not be read as proof that future workflow changes cannot introduce a bypass.

### OD-028 — Phase C.2 residual R-02 — genuine Tx1 COMMIT-error execution evidence

- **Question.** Is the current evidence (pinned rusqlite 0.41.1 source semantics, read-back defense, classifier unit tests) sufficient for v0.5.0, or is a fault-injection seam for genuine COMMIT failures required first?
- **Evidence.** `docs/12` V-120; `crates/orxnud-store/src/task_repo.rs` classifiers `classify_tx1_commit_readback`/`classify_terminal_readback` and `commit_error_readback_classifications_are_exact`. No existing facility can fail the COMMIT statement itself; no production fault path was invented.
- **Security or release impact.** Low: every classification arm is pinned and fail-safe (uncertainty, never false refusal/completion). Impact is evidence depth, not observed behavior.
- **Available options.** (A) Accept as a documented verification limitation for v0.5.0. (B) Fund a fault-injection seam before release. (C) Leave undecided.
- **Agent recommendation (not an owner decision).** Option A for v0.5.0.
- **Owner status.** **RESOLVED — OPTION A CONFIRMED (2026-12-09).**
- **Disposition.** **OWNER DECISION CONFIRMED — OPTION A: P3 COMMIT-INJECTION EVIDENCE LIMITATION ACCEPTED FOR v0.5.0.** Existing source-backed rusqlite transaction evidence and executed read-back classifier tests are accepted for v0.5.0; a genuine COMMIT-call failure has not been experimentally injected and the dedicated fault-injection seam is deferred. No production or persistence implementation change is authorized. The missing experiment remains an explicit verification limitation and is not equivalent to classifier-test coverage.

### OD-029 — Phase C.2 residual R-03 — row-based durable cancellation proof

- **Question.** Does the accepted Phase B.1 P3 limitation (crate-mintable `DurableCancelProof::verify_durable_cancellation(&TaskRow)`) remain accepted for v0.5.0 now that the new known-commit path is type-sealed?
- **Evidence.** `crates/orxnud-daemon/src/read_dispatch_authorization.rs` (`verify_durable_cancellation` unchanged, same callers as B.1); the C.2 evidence path (`CommittedCancelRequestEvidence`) cannot be constructed outside `task_service`. Consequence of forgery on either path is wrongful revocation only, never authority grant.
- **Security or release impact.** Low; same trust class as the accepted B.1 item.
- **Available options.** (A) Confirm the B.1 acceptance carries to v0.5.0. (B) Require sealing the row constructor before release. (C) Leave undecided.
- **Agent recommendation (not an owner decision).** Option A.
- **Owner status.** **RESOLVED — OPTION A CONFIRMED (2026-12-09).**
- **Disposition.** **OWNER DECISION CONFIRMED — OPTION A: PHASE B.1 ACCEPTANCE CARRIED FORWARD TO v0.5.0.** The previously accepted row-based durable cancellation proof constructor limitation remains accepted for v0.5.0; the constructor remains `pub(crate)`, and the evidence-sealed Phase C.2 path continues to cover the known-commit/unknown-follow-up case. Narrowing or unifying the older constructor is deferred future hardening; no visibility or behavior change is authorized. The original Phase B.1 acceptance is preserved above; this decision carries it forward explicitly.

### OD-030 — Mandatory gates for the v0.5.0 Linux MVP declaration

- **Question.** Which gates must be green, in an environment containing the pinned tools, before v0.5.0 may be declared release-ready: the full canonical set (G1–G11, G13–G17 with G12 at publishing), or a reduced set?
- **Evidence.** `docs/21-release-evidence.md` §565-686 records the canonical local gate set as MVP CORE and G12 as a publishing prerequisite. Phase D.1 (2026-12-09) classified every gate from `scripts/ci-gates.sh` NAMES and the ci.yml jobs: readiness gates are G1 format, G2 dependency graph, G2d authority boundary, G3 platform boundary, G4 unsafe, G5 portable core (wasm), G6 clippy, G7 workspace members, G8 licences/supply chain, G9 tests, G10 secret hygiene, G11 vulnerabilities, G13 boundary-gate self-tests, G14 CI toolchain pinning, G15 rustdoc, G16 migration snapshot path, G17 recovery-aware opens. Publishing-only: G12 semver (meaningful only against a release tag at publishing time). Platform/hosted-specific, not local readiness gates: windows-check, windows-portability, sandbox-integration and resource-enforcement CI jobs. Current-tree evidence (Phase D run): G5/G8/G11/G12 blocked on missing tools in this environment, G9 blocked on environmental binary layout (V-121); all other readiness gates pass. Phase D run on this tree (2026-12-09, Fedora 45/host without `cargo-deny`, `cargo-audit`, `cargo-semver-checks`, a wasm32 target, or `cargo-nextest`): G1, G2, G2d, G3, G4, G6, G7, G10, G13, G14, G15, G16, G17 passed; G5, G8, G11, G12 failed on missing tools; G9 failed in its provenance pre-step on the environmental binary-layout mechanism (see V-121). No release tag exists.
- **Security or release impact.** Direct: determines whether v0.5.0 can be declared ready at all.
- **Available options.** (A) Require the full canonical set green in a prepared environment (tools installed) plus G12 at publishing; treat current-tree result as BLOCKED until then. (B) Declare a reduced mandatory set for v0.5.0 Early Access with the remainder as known limitations. (C) Leave undecided.
- **Agent recommendation (not an owner decision).** Adopt the classification above formally: Linux MVP readiness requires G1–G11 and G13–G17 green in a prepared environment; G12 is required at publishing, not for the readiness declaration itself. This matches the existing docs/21 record and changes no gate behaviour.
- **Owner status.** **RESOLVED — OPTION B CONFIRMED (2026-12-09).**
- **Disposition.** **OWNER DECISION CONFIRMED — OPTION B: READINESS AND PUBLISHING GATES SEPARATED.** Linux MVP readiness gates are G1–G11 and G13–G17, required to pass in the prepared verification environment for a readiness declaration. G12 (semver) is a publishing prerequisite, mandatory before the publishing operation; it must not force a publishing tag merely to declare pre-publication readiness. Platform-specific checks deferred by the documented v0.5.0 scope remain deferred. This formally adopts the split already recorded in `docs/21-release-evidence.md`; separating G12 does not make any other gate pass and removes no mandatory readiness gate. Gate definitions and script behavior are unchanged.

### OD-031 — Inherited CLI E2E sandbox-refusal assertion (V-122)

- **Question.** Is the stale expectation (`approval-already-consumed` vs the daemon's `proposal-already-decided` after a sandbox refusal) to be corrected as a test-only change before v0.5.0, or accepted as a known-red E2E test for Early Access?
- **Evidence.** `docs/12` V-122; reproduced identically pre- and post-C.2 (2026-12-09 copied-layout run: 44 passed, 1 failed, sole failure this test). Behavior is fail-closed under either reason word.
- **Security or release impact.** Release hygiene: a red E2E suite in a correct layout undermines readiness claims even though no unsafe behavior was found.
- **Available options.** (A) Correct the assertion under separate authorization (test-only). (B) Accept the known-red test for v0.5.0 with this record. (C) Revisit the Phase A reason taxonomy itself (task-state check before consumption check).
- **Agent recommendation (not an owner decision).** Option A before any readiness declaration; the taxonomy question (C) should be answered explicitly by the owner if A is not taken.
- **Owner status.** **OWNER DECISION CONFIRMED — OPTION A AUTHORIZED; IMPLEMENTED AND VERIFIED.** The project owner explicitly authorized the exact test-only correction specified in Phase D.2, followed by the prescribed verification (Phase D.3, 2026-12-09). Authorized scope: `crates/orxnuctl/tests/cli_e2e.rs` only — step 3 of `a_sandbox_refusal_leaves_the_task_cancellable` now asserts error code `-32041`, reason `proposal-already-decided`, and a not-waiting-for-user detail, replacing the stale `approval-already-consumed` expectation for this running-task path. Results: corrected individual test passed; complete copied-layout CLI E2E suite 45 passed, 0 failed; CLI library 147 passed; daemon taxonomy test passed; formatting and Clippy clean. Limitation: native-layout execution remains NOT VERIFIED (daemon-spawn ENOENT under cargo's build-out layout); the copied-layout workaround does not claim native execution. Runtime behaviour and refusal taxonomy were unchanged; no runtime authorization was granted or implied by this decision.

### OD-032 — Deferred `orxnu` → `ornux` migration and Review Item 4

- **Question.** What is the recorded scope and timing of the deferred `orxnu` → `ornux` naming migration and of Review Item 4, and do either affect v0.5.0?
- **Evidence.** Repository search 2026-12-09: no occurrence of `ornux` and no occurrence of `Review Item` exists in `docs/` or `crates/`; no decision record for either item was found. Crate and binary names remain `orxnu-*` / `orxnu-tui` in the current tree.
- **Security or release impact.** Naming only if purely lexical; unknown until the items are defined. Recorded here so the deferral is visible rather than implicit.
- **Available options.** (A) Explicitly defer both past v0.5.0 and record the deferral. (B) Define and schedule them before v0.5.0. (C) Close them as not planned.
- **Agent recommendation (not an owner decision).** Option A: record an explicit deferral; do not rename in the v0.5.0 tree.
- **Owner status.** **OWNER DECISION CONFIRMED — DEFERRED BEYOND v0.5.0.** The deferral is the previously established project scope, confirmed for this record in Phase D.1 (2026-12-09). Repository evidence is consistent with it: no rename work has begun (crate/binary names remain `orxnu-*`/`orxnu-tui`; the only occurrences of `ornux`/`Review Item` in the tree are this entry and its Phase D predecessor), and neither item appears in the v0.5.0 MVP scope table in `docs/21-release-evidence.md`, so neither blocks the Linux MVP. Implementation follow-up when the deferral lifts: scope the rename (crates, binaries, socket paths, state roots) and define Review Item 4 before scheduling either.

### OD-033 — V-67 residual credential environment path (Phase D.32)

- **Decision.** **OPTION A SELECTED: remove the dedicated credential environment transport.** The `ORXNUD_TIER1_CREDENTIAL` mechanism (constant, `stdin_credential()` lookup, backend env insertion, credential filter in `redact_env`) is deleted. Option B (retain generic env handling behind a credential-key prohibition check) was rejected: key-name prohibition cannot classify values and is bypassable by alias keys, so it would have added machinery while leaving the sensitive path structurally available. Removal is safe because investigation found no production inserter or consumer — ADR-0054 Decision 5 already prohibits credential-bearing Tier-1 capabilities, so the machinery served no legitimate use.
- **Generic environment contract selected.** `spec_for` (the single funnel from `ExecutionContract` to `SandboxSpec`, used by both `execute` and `can_fulfil`) now refuses any env key not in `ALLOWED_ENV_KEYS` before a process exists, naming the key only. The list is derived from actual usage (three test-helper keys, non-sensitive by construction; production adapters declare none). Adding a key requires a deliberate reviewed change to that list. This does not claim secret detection in values.
- **Relationship to ADR-0054 / R-1.** Decision 5 (no credential-bearing Tier-1 capabilities) stands unchanged. Decision 7's refusal-until-R-1-evidence posture for write-text is unchanged. R-1's credential-sentinel evidence condition remains formally outstanding while Decision 5 prohibits the capabilities that would produce it; this deletion removes the mechanism that made the condition relevant to env transport and does not by itself declare R-1 satisfied. S-17 framed-stdin payload transport (the R-1 payload half) stands as implemented and tested.
- **Future credential-bearing Tier-1 work** requires a separate security design (stdin-framed or fd-based transport) under a new decision; it must not revive environment-variable carriage.
- **Status.** SELECTED AND IMPLEMENTED (Phase D.32). V-67 register disposition: MITIGATED BUT OPEN with P3-equivalent residual severity, pending owner-recorded closure (see V-67 addendum, `docs/12-verification-register.md`).

### OD-034 — R-1 condition 1b not applicable to v0.5.0 under Decision 5

- **Decision.** Credential-sentinel qualification under R-1 condition 1b is recorded **not applicable to the v0.5.0 release** while ADR-0054 Decision 5 prohibits credential-bearing Tier-1 capabilities. This is a scope disposition, not a security certification: Decision 5 remains unchanged, no credential-bearing Tier-1 capability is authorised, and no claim of credential-channel safety is created by this record. ADR-0055's eleven evidence items remain the precondition for *considering* any future credential channel; meeting them would not by itself lift Decision 5 (ADR-0055 Decision 10).
- **Status.** SELECTED AND RECORDED (Phase 1C, 2026-12-11).

### OD-035 — Conditional lifting of Decision 7 for `filesystem/write-text`

- **Decision.** The Decision 7 default refusal is **lifted specifically for `filesystem/write-text`**, conditional on successful Phase 1C qualification (release-mode governed write execution with independent verification, R-1 conditions 1a/2/3 satisfied, this record and the V-67 addendum in place). The lifting applies to no other capability, creates no credential transport, changes no approval/digest/sandbox/audit behaviour, and does not declare the release published or ready. The generic dispatcher gate refusing declared argv-payload capabilities remains intact for any future capability that declares content in argv. The write-text bundle's declaration is corrected to `ArgvPayload::None` — the honest description of a transport in which contents never enter argv — implementing this decision in code.
- **Non-atomic write acceptance.** The owner accepts non-atomic truncate-then-write as a documented v0.5.0 Early Access limitation: an interruption may leave a partially written file; independent result verification prevents any such outcome being reported as verified success, and an indeterminate result is not proof the original contents survived. Atomicity/durability are not guaranteed; atomic replacement may be reconsidered post-v0.5.0.
- **V-67 disposition.** Owner-approved final disposition recorded in the register's V-67 addendum (2026-12-11): original P0 payload exposure eliminated by S-17; dedicated credential env transport deleted (OD-033); generic env allowlist-bounded; residual accepted at P3-equivalent within the declared threat model. **Status: CLOSED WITH OWNER-ACCEPTED P3 RESIDUAL.**
- **Status.** SELECTED AND IMPLEMENTED (Phase 1C, 2026-12-11); hosted qualification evidence recorded in the Phase 1C final report.

## Cross-references that are not separate decisions

| Alias | Recording | Reason |
|---|---|---|
| RAW-A | INHERITED RECOMMENDATION — generic terminal `Completed` audit retained as Phase 6 baseline | not separately selected by the owner |
| RAW-C4 | NOT APPLICABLE — human consumption is not machine-verifiable | no selectable protocol guarantee |
| D11a-5 | RESOLVED BY D6 — honest cancellation status | do not create a second decision |

## Mandatory Engineering Invariants — Not Owner-Selectable

| Invariant | Source reference | Source-verification status | Implementation status | Residual limitation |
|---|---|---|---|---|
| Undetermined external effects must not silently become success | `crates/orxnud-daemon/src/runtime.rs:3437-3453`; `crates/orxnud-store/src/task_repo.rs:3790-3807` | VERIFIED | implemented | none |
| Unknown effects must not become `not-performed` without positive evidence | `crates/orxnud-daemon/src/runtime.rs:2799, 3437-3451` | VERIFIED | implemented | none |
| Effect evidence must be preserved as required | `crates/orxnud-store/src/task_repo.rs:3787-3822` | VERIFIED | implemented | none |
| Task completion must obey lease/claim-generation fencing | `crates/orxnud-store/src/task_repo.rs:1636-1653` | VERIFIED | implemented | none |
| Recovery must establish authoritative daemon ownership before mutating another live daemon's tasks | pre-bind recovery defect, REM-019 | VERIFIED from source | **not implemented** | mandatory blocker |
| Effect settlement must obey the newly selected ownership-fencing requirement | OD-024; `crates/orxnud-store/src/task_repo.rs:4062-4081` | VERIFIED source gap | **not implemented** | specification pending |
| D10 adjudication must not manufacture certainty | OD-011; Q-OPEN-18 | VERIFIED requirement | not implemented | specification pending |
| Cancellation reporting must not claim execution stopped without evidence | OD-007; `crates/orxnud-daemon/src/runtime.rs:5603-5605` | VERIFIED source | UI work pending | mutex-bounded timing |
| Process termination must not be equated with descendant termination | `crates/orxnud-platform-sandbox/src/linux.rs:500-644` | VERIFIED | partial | descendant-empty proof absent |
| Credential secrecy and redaction remain mandatory | `crates/orxnud-capability/src/subprocess.rs:71, 223-225` | VERIFIED | implemented | not runtime-tested in this phase |
| Approval and capability authorization boundaries must not be weakened | policy engine and dispatcher; ADR-0037 | VERIFIED | implemented | none |
| Skipped or unexecuted gates must never be represented as passed | `scripts/ci-gates.sh:1151-1175, 1305-1318` | VERIFIED | gate behaviour | first-release G12 waived |
| Audit records must remain truthful | `crates/orxnud-store/src/schema.rs:394-400` | VERIFIED | implemented | none |

These invariants are referenced by the remediation register but are **not** owner-selectable options.

---

**Recording note.** No implementation, verification, release action or further documentation edit is authorized by this register. Historical ADR sub-decisions `D1`…`D6` are not redefined here.
