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
- **Required distinctions.** Cancellation request submitted; cancellation confirmed by the server; execution actually stopped. Never claim execution stopped without evidence.
- **Owner rationale.** Truthful reporting of uncertain execution state.
- **Related packages.** REM-005.
- **Technical specification status.** SPECIFICATION PENDING historically; the exact UI flow is now implemented in P2 (V-113). The first key records a submitted request without sending an RPC; the second explicit key sends `task/cancel`; a lost response stays unknown; "execution stopped" is never claimed without process evidence, which this route does not provide.
- **Evidence.** `crates/orxnu-tui/src/main.rs:106`; `crates/orxnu-tui/src/app.rs:1216-1255`.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

### OD-008 — Alias D7 — CLI exit semantics

- **Final owner selection.** **Dedicated non-zero exit code for undetermined outcomes**, distinct from verified success and confirmed failure.
- **Owner rationale.** Exact numerical assignments remain an engineering specification.
- **Related packages.** REM-006.
- **Technical specification status.** SPECIFICATION PENDING (numeric values).
- **Evidence.** `crates/orxnuctl/src/task.rs:242-256`; `crates/orxnuctl/src/main.rs:142-155`.
- **Decision date.** 2026-11-27. **Status.** SELECTED.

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
