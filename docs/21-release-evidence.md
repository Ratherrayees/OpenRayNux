# OpenRayNux v0.5.0 Linux MVP Release Evidence

This document records what was actually implemented and verified during the
Phase 8A implementation sequence. It is evidence, not a release authorization.

## A. Release identity

- Project / intended version: **OpenRayNux v0.5.0 — Linux MVP / Early Access**
  (the v1.0.0 qualification sections below are historical and superseded by the
  approved v0.5.0 release strategy, OD-025 / D12).
- Repository: `/home/rayees/Projects/OpenSource/OpenRayNux`.
- Branch: `feat/tui-preview-correctness`.
- Tested HEAD: `9e42f1ac32acbd49d8a96973da66df88b24762ec`.
- Commit subject: `feat(tui): validate preview identity, provenance and operation outcomes`.
- Upstream: `origin/feat/tui-preview-correctness`.
- Worktree at verification: not clean. It contains the Phase 7B documentation changes
  plus implementation changes from Packages 1–6, all unstaged.
- Index hash (read-only): `e1ffe6198c0c1fb9182c2de40871f8e6dcb0655f2bc0b1c6d926af17f7e9d7ef`.
- Schema version: 19.
- Toolchain: `rustc 1.98.1 (48a229cea 2026-09-01)`, `cargo 1.98.1 (797e8a9bc 2026-08-05)`.
- Verification environment: `Linux 7.3.4-300.fc45.x86_64 x86_64`.

## B. Completed implementation packages

The following packages were implemented in the working tree above. Their
behaviour is described by the corresponding implementation reports; only the
commands in section D are independent evidence from the current session.

1. **Package 1 — durable execution authorization and attempt identity.**
   One `task_attempts` row per dispatchable attempt, with claim generation,
   proposal identity and authorization source committed before dispatch.
2. **Package 2 — exact proposal approval binding.**
   Approval rows and v4 digests bind the exact proposal; legacy v3 approvals
   remain content-bound and are never promoted.
3. **Package 3 — installation ownership.**
   Canonical root-derived `daemon.lock`, exclusive nonblocking `flock`, acquired
   before persistent initialization and held for the daemon lifetime.
4. **Package 4 — per-attempt process control.**
   Child-side registration-before-execution barrier, owned process lifecycle,
   `ClaimRenewal::{Valid, Lost, Uncertain}`, and best-effort termination only
   after genuine exact-claim loss. Its final correction adds a bwrap-backed
   launch-order test and registration-failure cleanup.
5. **Package 5 — recovery, obligations, and D10 adjudication.**
   All-attempt recovery effect checks, no synthetic obligations from
   `max_steps`, append-only adjudications, durable pending audit-delivery
   obligations, duplicate-safe reconciliation, and trusted installation-owner
   operator identity.
6. **Package 6 — audit correlation, integrity, and this evidence.**
   Hash-covered v2 outcome detail and exact execution correlation, database-enforced
   append-only triggers, chain verification tests, and this release-evidence document.
   The final correction added migration 19 (`audit_append_only`).

## C. Security verification

| Property | Status | Evidence / limitation |
|---|---|---|
| Attempt identity is durable before dispatch | VERIFIED | Package 1 tests; store suite in section D |
| Exact proposal binding, with legacy v3 preserved | VERIFIED | Package 2 tests; policy/store suites |
| One participating daemon per installation | VERIFIED | Package 3 lock tests, including cross-process test |
| Capability cannot execute before process registration | VERIFIED | Package 4 real-child and bwrap-backed tests |
| Only genuine claim loss triggers process termination | VERIFIED | Package 4 renewal/loss tests |
| Older unresolved effects are not hidden | VERIFIED | Package 5 store recovery tests |
| No synthetic plan obligations from `max_steps` | VERIFIED | Package 5 obligation tests |
| Every adjudication has a durable audit obligation and duplicate-safe delivery | VERIFIED | Package 5 daemon reconciliation tests |
| Operator identity is the trusted authenticated installation owner | VERIFIED | Package 5 final correction route test |
| v2 audit detail is hash-covered | VERIFIED | `v2_detail_is_hash_covered_without_changing_legacy_bytes`, `v2_detail_tampering_is_detected` |
| Hash-chain tampering detection | VERIFIED | audit chain test suite (30 tests) |
| Audit history append-only by database constraint | VERIFIED | Migration 19 triggers reject ordinary UPDATE and DELETE (`append_only_triggers_block_ordinary_update_and_delete`); privileged trigger removal can still tamper |
| Full workspace CI / release gates | NOT VERIFIED | Only the commands in section D were executed |
| Production-like daemon runtime | NOT VERIFIED | No production daemon was started |
| Full end-to-end UI/TUI/CLI and provider flows | NOT VERIFIED | Not executed in this session |

## D. Test evidence — commands executed in this session

All commands below completed successfully unless stated otherwise.

- `cargo fmt --all -- --check` — PASS (final correction).
- `cargo check -p orxnud-domain` — PASS.
- `cargo check -p orxnud-policy` — PASS.
- `cargo check -p orxnud-store` — PASS.
- `cargo check -p orxnud-task` — PASS.
- `cargo check -p orxnud-protocol` — PASS.
- `cargo check -p orxnud-platform-fs` — PASS.
- `cargo check -p orxnud-platform-sandbox` — PASS.
- `cargo check -p orxnud-capability` — PASS.
- `cargo check -p orxnud-daemon` — PASS.
- `cargo check --workspace` — PASS.
- `cargo test --workspace --no-run` — PASS.
- `cargo test -p orxnud-audit` — PASS: 30 passed, 0 failed.
- `cargo test -p orxnud-policy --lib` — PASS: 79 passed, 0 failed.
- `cargo test -p orxnud-store --lib` — PASS: 383 passed, 0 failed, 1 ignored.
- `cargo test -p orxnud-task --lib` — PASS: 85 passed, 0 failed.
- `cargo test -p orxnud-protocol` — PASS: 30 passed, 0 failed.
- `cargo test -p orxnud-platform-sandbox --lib` — PASS: 81 passed, 0 failed.
- `cargo test -p orxnud-daemon --lib` — PASS: 248 passed, 0 failed (plus a filtered single-test run).
- `cargo test -p orxnud-daemon --test settlement_recovery` — PASS: 3 passed, 0 failed.
- `cargo build --release --workspace` — PASS: first (uncached) final-correction build finished the release profile in 26.26s; a final cached rebuild also passed (0.19s).
- Final correction totals: `cargo test -p orxnud-audit` 32 passed;
  `cargo test -p orxnud-policy --lib` 79 passed;
  `cargo test -p orxnud-store --lib` 384 passed, 1 ignored;
  `cargo test -p orxnud-task --lib` 85 passed;
  `cargo test -p orxnud-protocol` 30 passed;
  `cargo test -p orxnud-platform-sandbox --lib` 81 passed;
  `cargo test -p orxnud-daemon --lib` 248 passed;
  `cargo test -p orxnud-daemon --test settlement_recovery` 3 passed.

No command above was run against a production installation or user database.
Earlier package reports are reported evidence only, not independent test results
from this session.

## E. Migration and compatibility

- Current schema version: 19.
- Migration tests in the store suite passed, including preservation of prior
  data and rejection of unsupported newer schemas.
- Fresh database creation was exercised through isolated test fixtures.
- Historical audit records remain decodable; the v2 detail format is opt-in and
  leaves historical canonical bytes unchanged.
- Downgrade to an older binary remains an **external operational prohibition**.
  Pre-gate older binaries may not enforce the newer-schema guard themselves.
- No production migration or backup/restore test was executed.

## F. Runtime and process limitations

- bwrap-backed launch-order coverage exists and passed in the Package 4 security
  correction; no production capability dispatch was performed.
- Real-child process tests cover registration failure, cancellation races,
  signal/wait/reap serialization, and PID-reuse safety.
- No pidfd requirement was introduced; no kernel compatibility floor was selected.
- Descendant termination remains best-effort; descendant-empty verification is
  not established.
- Old-daemon quiescence before upgrade remains an operator responsibility.
- No cross-restart process adoption or reconciliation was introduced (D9).

## G. Recovery and operator limitations

- Tasks without an authoritative accepted-plan snapshot remain indeterminate; no
  obligations are fabricated from `max_steps`.
- Same-task continuation remains unresolved between Options A and B.
- D10 operator identity is `"installation-owner"`, derived from the authenticated
  principal; no caller-supplied identity is accepted.
- Adjudication audit delivery is recoverable and duplicate-safe; pending delivery
  is visible until the audit event is linked.
- External-effect outcomes remain uncertain where the evidence does not establish
  them; process exit or termination is never treated as proof of effect absence.

## H. Unverified release gates

The following were **not** completed and must not be read as passed:

- Full workspace CI.
- Packaging and installation/upgrade tests.
- Production-like daemon runtime and real capability dispatch.
- Real provider integration and external-effect verification.
- End-to-end desktop UI/TUI/CLI flows.
- Backup and restore.
- Security review requirements not actually fulfilled.
- Supported hardware/environment matrix.
- Production database migration.


## Final Package 6 correction — append-only, correlation, and delivery

### Audit immutability and truncation

- Database-enforced append-only protection: migration 19 adds `BEFORE UPDATE` and
  `BEFORE DELETE` triggers on `audit_log` that abort the statement. A legitimate
  `INSERT` still succeeds. Tamper tests explicitly drop the trigger to simulate a
  privileged actor.
- Corruption detection: seq/order, hash, predecessor hash, malformed payload, and
  v2 detail/correlation tampering are detected by `AuditChain::verify`.
- Terminal-suffix truncation: **NOT DETECTED** by the internal hash chain. A
  valid prefix still verifies. No independent trusted checkpoint exists in this
  architecture; a local checkpoint would share the same operating-system trust
  boundary and would not establish privileged-tamper resistance. This is an
  accepted limitation, not a claimed guarantee.
- Append-only is database-enforced against ordinary application calls, but not
  against a privileged actor able to drop triggers and edit the database.

### Exact execution correlation

- `AuditRecord` v2 adds hash-covered optional `step_no`, `attempt_no`,
  `claim_generation`, `proposal_id`, and `effect_key`, serialized with length-prefixed
  strings under the existing `detail_v2` format. Historical records keep their
  original canonical bytes.
- `execute_proposal` appends an execution-correlation event naming the exact effect
  key, task, step, attempt, worker, generation and proposal. It describes the durable
  reservation and attempt, not an external effect outcome.
- Package 5 adjudication correlation (`adjudication:<seq>`) is unchanged.
- No logical-effect ID, audit UUID, or speculative relationship was introduced.

### State/audit consistency classification

| Transition | Audit mechanism | Classification |
|---|---|---|
| Proposal authorization | Policy event separate from task transaction | EXISTING WEAKER CONTRACT |
| Execution attempt / effect reservation | Store attempt transaction plus appended correlation event | EXISTING WEAKER CONTRACT |
| Effect settlement | Store settlement and terminal policy event on separate operations | EXISTING WEAKER CONTRACT |
| D10 adjudication | Durable pending obligation plus duplicate-safe reconciliation | DURABLE OUTBOX |
| Disclosure | Policy append before provider request | EXISTING WEAKER CONTRACT |
| Task completion / NeedsVerification | Task store transaction with existing correlation | EXISTING WEAKER CONTRACT |

The weaker contracts can lose an audit event if the separate append fails after the
state commits; the implementation does not promise recovery for those paths. Only D10
adjudication promises durable recovery, which remains duplicate-safe. No weaker path
is claimed atomic.

### Remaining limitations

- Privileged truncation and privileged rewrite remain outside the trust boundary.
- Same-task continuation remains unresolved between Options A and B.
- Accepted-plan obligations remain indeterminate without an authoritative source.
- Unverified release gates in section H remain NOT VERIFIED.


## Release qualification — 2026-11-30

This section records the v1.0.0 release qualification executed on 2026-11-30. No
source was modified by this qualification; the only repository change is this
narrowly scoped evidence update. Earlier implementation reports remain attributed
as reports and are not re-labelled as tests executed here.

### Qualified source tree

- Branch: `feat/tui-preview-correctness`; HEAD: `9e42f1ac32acbd49d8a96973da66df88b24762ec`.
- Staged: none. Index hash: `e1ffe6198c0c1fb9182c2de40871f8e6dcb0655f2bc0b1c6d926af17f7e9d7ef`.
- Tracked working-tree diff hash (`git diff | sha256sum`):
  `15b19e4b3e70a26b73cd1031726582aa9d1ec85d2b4be83ca0313a843a4509b6`.
- Untracked source included in testing: `crates/orxnud-daemon/src/execution_control.rs`,
  `crates/orxnud-daemon/src/instance_ownership.rs`,
  `crates/orxnud-platform-fs/src/instance_lock.rs`,
  `crates/orxnud-platform-sandbox/src/execution_control.rs`.
- Schema version: 19. Fresh isolated database created with version 19, 16 tables and
  both append-only triggers (`audit_log_no_update`, `audit_log_no_delete`).
- Toolchain: `rustc 1.98.1 (48a229cea 2026-09-01)`; `cargo 1.98.1 (797e8a9bc 2026-08-05)`.
- Environment: `Linux 7.3.4-300.fc45.x86_64 x86_64`, 16 CPUs, 15 GiB RAM.
  `cargo-nextest 0.9.146`, `cargo-deny 0.20.2`, `cargo-audit 0.22.2`,
  `cargo-semver-checks 0.51.0` were present. `bwrap` present; `npm`, `node`,
  `rpmbuild`, `dpkg-deb` absent.

### Canonical scope sources

`docs/README.md`, `docs/19-owner-decisions.md`, `docs/20-remediation-register.md`,
`docs/10-open-questions.md`, `.github/workflows/ci.yml`, `scripts/ci-gates.sh`,
`Cargo.toml` and the live source. Linux is the only officially supported platform;
the MVP TUI, installation ownership, D9/D10/D11b-4, OD-024 and the deferred naming
migration remain as previously decided. No desktop/Tauri crate, `package.json`,
desktop file, `.spec`, `.deb` recipe or installed packaging tool exists in this tree.

### Gate inventory and results

| Gate | Source | Method / command | Result | Impact |
|---|---|---|---|---|
| Formatting | CI convention | `cargo fmt --all -- --check` | VERIFIED (PASS, 2.45s) | none |
| Workspace check | CI convention | `cargo check --workspace` | VERIFIED (PASS, 0.82s) | none |
| Test compilation | CI convention | `cargo test --workspace --no-run` | VERIFIED (PASS, 0.67s) | none |
| Workspace tests (libtest) | CI convention | `cargo test --workspace` | FAILED (exit 101; 1 harness-identity failure; later crates not reached) | BLOCKER |
| Workspace tests (canonical runner) | `scripts/ci-gates.sh` G9 | `cargo nextest run --workspace --no-fail-fast` | FAILED: 2232 run, 2219 passed (2 leaky), 13 failed, 6 skipped | BLOCKER |
| Canonical gate script | `.github/workflows/ci.yml` | `CI=true RUSTFLAGS="-D warnings" ./scripts/ci-gates.sh` | FAILED: G3, G6, G9, G16 failed; G12 skipped | BLOCKER |
| Release-profile build | CI convention | `cargo build --release --workspace` | VERIFIED (PASS; cached rebuild 0.45s) | none |
| Sandbox capability | `scripts/preflight.sh` | host probe | VERIFIED: Tier-1 executable, nested user namespace `1000 0 1` | none |
| Migration and preservation | store suite | `cargo nextest run -p orxnud-store -E 'test(migration)'` | VERIFIED: 54/54 passed | none |
| Newer-schema refusal | store suite | focused nextest filter | VERIFIED: 1/1 passed | none |
| Backup/restore API | store suite | `cargo nextest run -p orxnud-store -E 'test(backup)'` | VERIFIED: 33/33 passed | none |
| D10 adjudication storage | store suite | focused nextest filter | VERIFIED: 2/2 passed | none |
| Installation ownership | daemon suite | focused nextest filters | VERIFIED: 6/6 ownership + 6/6 instance tests passed | none |
| Adjudication reconciliation | daemon suite | focused nextest filter | VERIFIED: 1/1 passed | none |
| Real capability dispatch | capability suite | `cargo nextest run -p orxnud-capability -E 'test(suites::read_text_real)'` | VERIFIED: 11/11 passed | none |
| Sandbox isolation | sandbox suite | `cargo nextest run -p orxnud-platform-sandbox -E 'binary(isolation)'` | VERIFIED: 26/26 passed | none |
| Process launch gate | sandbox suite | focused nextest filter | VERIFIED: 8/8 passed | none |
| Crash/uncertain effects | task suite | `cargo nextest run -p orxnud-task -E 'binary(crash_recovery_uncertainty)'` | VERIFIED: 22 passed, 1 skipped | none |
| Mandatory TUI unit tests | TUI suite | `cargo nextest run -p orxnu-tui` | VERIFIED: 109/109 passed | none |
| CLI tests | CLI suite | `cargo nextest run -p orxnuctl` | VERIFIED: 126/126 passed | none |
| Provider offline config | CLI suite | focused nextest filter | VERIFIED: 7/7 passed; no real provider contacted | none |
| Fresh install / lock / restart | live binaries | isolated `XDG_STATE_HOME` start, second-daemon refusal, TERM, restart | VERIFIED: socket created, `daemon.lock` retained after shutdown, second daemon refused (exit 1), restart preserved task, independent root worked | none |
| Real TUI startup/exit | live binary in pty | 120x30 pseudo-terminal, sent `q` | VERIFIED: rendered `OpenRayNux`, `daemon=running`, `rq-1` `pending`; exit 0 in 0.803s | none |
| Desktop UI | no Tauri/Svelte tree | inspection | NOT APPLICABLE to this source tree | none |
| Packaging | docs/06 §5 describes `.rpm`/`.deb`/AppImage/Flatpak | inspection; no recipe or tool present | NOT VERIFIED / BLOCKED | BLOCKER |
| Real provider operation | scope decision | not executed (no authorization/credentials) | NOT VERIFIED | known limitation |
| Backup/restore through shipped CLI | inspection | no CLI backup command; store API only | NOT VERIFIED | HIGH RISK |
| Production migration | explicit exclusion | not executed | NOT VERIFIED | known limitation |
| Full CI (hosted runners) | `.github/workflows/ci.yml` | not executed here | NOT VERIFIED | known limitation |

### Observed failures (evidence preserved, no source fixes made)

1. `cargo test --workspace` fails at
   `suites::governed_path::a_named_worker_with_a_scope_cannot_emit_another_tests_record`.
   `crates/orxnud-capability/src/tests/coverage.rs` documents that coverage identity
   comes from nextest's per-process variables and that a plain `cargo test` falls back
   to the harness thread name. The same test passes under
   `cargo nextest run -p orxnud-capability -E 'test(=suites::governed_path::a_named_worker_with_a_scope_cannot_emit_another_tests_record)'`.
   This is a runner prerequisite, not a production regression, but it makes the plain
   workspace test command fail on this host.
2. `cargo nextest run --workspace --no-fail-fast`: 13 failures. Three daemon
   `tasks`/`taxonomy` tests expect `durable-state-corrupt` and a successful restart on
   the same root, but now receive `approval-digest-mismatch` and
   `InstallationAlreadyOwned` respectively; one task durability test expects a table
   list that omits `effect_adjudications` and `task_plan_obligations`; three v93 tests
   expect `Pending` where the engine now reports `NeedsVerification`; six v95/v97 tests
   build pre-Package-1 state and receive
   `no task t step 1 attempt 1 has no attempt record to bind to proposal`. Full output
   was preserved at `/tmp/opencode/nextest-full.log` during the session.
3. `CI=true RUSTFLAGS="-D warnings" ./scripts/ci-gates.sh` exits 1:
   - G3: three platform-boundary violations in `crates/orxnud-daemon/src/instance_ownership.rs`
     (`cfg(unix)` at lines 67/112 and `std::os::unix` at line 69).
   - G6: six `-D warnings` Clippy errors in `crates/orxnud-store/src/task_repo.rs`
     (`type_complexity` at 2809; `unused_mut` at 8114/8239/11061; unused `generation` at 10913).
   - G9: the same four test-build warnings are promoted to errors, so the canonical
     test-compilation gate fails before tests run.
   - G16: three `DROP TRIGGER` calls in
     `crates/orxnud-capability/src/tests/durable_state.rs` (lines 443/488/577) are
     classified as unsnapshotted schema changes.
   - G12 skipped: no release tag to compare against.
   Full output was preserved at `/tmp/opencode/ci-gates.log` during the session.
4. Operator-facing inconsistency: `orxnud --doctor` still prints
   "single instance: enforced by the endpoint above, not by a lock file (no
   daemon.lock is created...)", while the live isolated start created `daemon.lock`,
   refused a second daemon through it, and retained the file after shutdown. The
   diagnostic contradicts the implemented and observed ownership mechanism.

### Classification of blockers and risks

- **BLOCKER** — canonical CI gate script fails (G3, G6, G9, G16) and the workspace
  nextest suite has 13 failures. Smallest next action: correct the four gate
  violations and update the stale test expectations under separate authorization;
  re-run `cargo nextest run --workspace --no-fail-fast` and `./scripts/ci-gates.sh`.
- **BLOCKER** — no package recipe or buildable distribution exists for the only
  supported platform, while `docs/06-deployment-platform-model.md` §5 describes
  Linux packaging as a release target. Smallest next action: separate packaging
  authorization and a real package-build/installation test.
- **HIGH RISK** — `orxnud --doctor` misstates installation ownership; operators can
  be told no lock exists when one does. Smallest next action: update the diagnostic
  text and assert it against the live lock.
- **HIGH RISK** — backup/restore exists only as a store API, with no shipped CLI or
  tested end-to-end operator procedure.
- **KNOWN LIMITATION** — no real provider operation, production migration, hosted
  CI run, desktop UI, or privileged-tamper/tail-truncation detection. These remain
  outside the evidence produced here.

### Release-readiness conclusion

**RELEASE QUALIFICATION COMPLETE — RELEASE READINESS NOT VERIFIED.** The backend
builds, the focused security and interface suites pass, and an isolated Linux install,
lock, restart, CLI and real TUI were exercised successfully. However the canonical CI
gates and the full workspace test suite are failing, no package can be built from this
tree, and an operator-facing diagnostic is stale. Those are unresolved mandatory
release blockers, so v1.0.0 cannot responsibly be called release-ready.


## Remediation and requalification — 2026-12-01

This section records the remediation of the release blockers identified on
2026-11-30. All earlier failed results above are preserved; they are historical and
were resolved by the changes listed here. No source fix from an earlier package was
reopened beyond the bounded corrections below.

### Exact tested source-tree identity

- Branch / HEAD: `feat/tui-preview-correctness` / `9e42f1ac32acbd49d8a96973da66df88b24762ec`.
- Staged: none. Index hash: `e1ffe6198c0c1fb9182c2de40871f8e6dcb0655f2bc0b1c6d926af17f7e9d7ef`.
- Tracked diff hash after remediation: recorded in the manifest below; the earlier
  value `15b19e4b3e70a26b73cd1031726582aa9d1ec85d2b4be83ca0313a843a4509b6` identifies
  the pre-remediation tree.
- Reproducible manifest: `target/dist/source-tree-manifest.txt`, SHA-256
  `e7d6dad5e573d4c64b6f82558052c2fec2170fa28d00d977108f31a244c5d0b4`. It lists sorted
  SHA-256 values for all 61 tracked-modified and untracked files in the tested tree,
  excluding `target/` and this evidence document itself, plus HEAD, index hash, tracked
  diff hash, toolchain and artifact hash.
- Toolchain: `rustc 1.98.1 (48a229cea 2026-09-01)`, `cargo 1.98.1`; host
  `Linux 7.3.4-300.fc45.x86_64 x86_64`, 16 CPUs, 15 GiB RAM.

### Corrections made

| Gate / issue | Before | Correction |
|---|---|---|
| G3 platform boundary | 3 violations in `orxnud-daemon/src/instance_ownership.rs` (`cfg(unix)`, `std::os::unix`) | Platform-specific open/lock moved into `orxnud-platform-fs::instance_lock::acquire_installation_lock`; daemon only classifies the result. Lock path, O_NOFOLLOW/O_CLOEXEC, mode 0600, regular-file check, nonblocking flock, already-owned classification and descriptor lifetime unchanged. |
| G6 / G9 Clippy | type complexity, unused muts, unused variable, bool assert, two 8-argument functions | `ClaimAuthorityRow` alias; a `ClaimCommit` argument group; `assert!`; `mut` removed only where unnecessary; one narrow documented `too_many_arguments` allowance on each per-connection entry point. SQL, transaction boundaries, binding and error classification unchanged. |
| G16 unsnapshotted DDL | 3 `DROP TRIGGER` calls in `durable_state.rs` | The three tamper tests carry explicit `#[cfg(test)]`, so the DDL is recognized as test-only; production migration-19 triggers remain enabled. |
| 13 workspace nextest failures | see 2026-11-30 section | `recover()` restored its documented `(step_no, attempt_no)` scope (genuine regression); V-95 fixtures now build Package 1 attempt rows with the authorized worker; V-93/V-97 expectations unchanged; daemon corrupt-state fixtures re-seal the v4 digest so the parse guard—not the binding fence—is exercised; durability table inventory includes the two migration-18 tables; `Serving::crash()` awaits abort so the kernel lock is released before restart. |
| Plain Cargo test | coverage identity assumed nextest | Two worker-scope tests now claim a third test identity, so the same provenance assertion holds under both libtest thread-name fallback and nextest process identity. |
| Two leaky tests | orphaned `sleep 300` descendants | Tracked direct children with explicit `wait()`; descendant PIDs recorded and killed; no processes remain. |
| `orxnud --doctor` | claimed no `daemon.lock` is created | Reports the real root-derived lock path and presence, and states that file existence is not ownership and that the read-only probe does not take the lock. |
| Packaging | no buildable artifact | `scripts/build-release-archive.sh` builds a deterministic Linux user-local tarball with install/uninstall scripts and checksums. |

### Commands and results from this remediation

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | PASS |
| `cargo check --workspace` | PASS |
| `cargo test --workspace --no-run` | PASS |
| `cargo test --workspace` | PASS (106 `test result: ok` lines; 0 failed; 95.92s) |
| `cargo nextest run --workspace --no-fail-fast` | PASS: 2232 passed, 0 failed, 6 skipped, 0 leaky (26.45s) |
| `cargo build --release --workspace` | PASS |
| `CI=true RUSTFLAGS="-D warnings" ./scripts/ci-gates.sh` | PASS: all selected gates; G12 skipped (no release tag to compare). 262.03s |
| `RUSTFLAGS="-D warnings" cargo clippy --workspace --all-targets` | PASS |
| `python3 scripts/gate_policy.py g3 --root .` / `g16` | PASS |
| store migration / backup focused nextest | 54/54 and 33/33 passed |
| daemon ownership / doctor focused nextest | 6/6 and 7/7 passed |
| TUI / CLI focused nextest | 109/109 and 126/126 passed |
| sandbox isolation / task crash-recovery focused nextest | 26/26 and 22 passed, 1 skipped |
| `./scripts/build-release-archive.sh` (twice) | Same SHA-256 on both builds |

All 13 previously failing tests were also run individually and pass. Evidence logs
were kept at `/tmp/opencode/nextest-remediation-1.log`, `nextest-final.log`,
`cargo-test-final2.log`, `ci-gates-final.log` and `clippy1.log` during the session.

### Linux distribution artifact

- Format: self-contained user-local Linux `tar.gz` for `x86_64-unknown-linux-gnu`.
  This is deliberately **not** an RPM, DEB, AppImage or Flatpak: `docs/06` §5 names
  those as packaging targets but the repository has no recipe or builder for them and
  `rpmbuild`/`dpkg-deb` are absent. No native-package claim is made.
- Path: `target/dist/openraynux-0.1.0-x86_64-unknown-linux-gnu.tar.gz`.
- SHA-256: `45f8556228b4534939fe86345870366680d0671f72708ad3b794f4f1438894c2`
  (identical across two builds from the same source).
- Contents: `VERSION` (crate version `0.1.0`, qualification `v1.0.0`, HEAD, target),
  `README.txt`, `SHA256SUMS`, `install.sh`, `uninstall.sh`, and mode-0755 binaries
  `orxnud`, `orxnuctl`, `orxnu-tui`. No credentials, databases, user state, audit
  artifacts or build outputs.
- Disposable installation: extracted to a temp root, `install.sh --prefix` installed
  three binaries, `--version` worked, the installed daemon started under an isolated
  `XDG_STATE_HOME`, created its socket and persistent `daemon.lock`, accepted
  `task/create`, and stopped cleanly; `uninstall.sh` removed exactly the three
  manifest-listed binaries and left the state database intact. Checksums verified.

### Remaining limitations after remediation

- G12 (semver gate) remains SKIPPED because there is no release tag to compare; no
  tag was created. Full hosted CI, packaging installation for native formats,
  production migration, real provider operations, production daemon execution and
  end-to-end desktop UI remain NOT VERIFIED.
- Privileged terminal-suffix audit truncation is still not detected by the
  self-contained chain; weaker state/audit contracts remain as documented.
- Same-task continuation remains unresolved; accepted-plan obligations remain
  indeterminate where no authoritative snapshot exists.
- The archive is an unauthenticated tarball: no signing or distribution channel was
  authorized or implemented.

### Decision

**REMEDIATION COMPLETE — RELEASE QUALIFICATION READY FOR FINAL REVIEW.**
Every previously failing gate and test now passes locally, and a reproducible Linux
artifact with a tested user-local install/uninstall path exists. This is not itself a
release-readiness assertion: the unexecuted gates above still require explicit
authorization and evidence.


## Final reconciliation — 2026-12-01

This final reconciliation addresses only the two remaining questions from the
release-blocker remediation. Earlier qualification and remediation history is
preserved unchanged above.

### A. Package 5 recovery and settlement preservation

The two contracts are independent and remain so:

- **Attempt-scoped recovery selection.** `TaskRepository::recover`
  (`crates/orxnud-store/src/task_repo.rs`) selects orphaned `running`/leased tasks,
  then classifies only effects whose `(step_no, attempt_no)` matches the current
  execution: `(e.step_no IS NULL OR e.step_no = t.steps_completed + 1)` AND
  `e.attempt_no = t.attempts`. Non-idempotent unsettled effects in that exact scope
  set `NeedsVerification`; a `not-performed` effect does not. This is the corrected
  selection scope; it was not widened again.
- **Task-wide settlement visibility.** `has_unresolved_effects`,
  `unsettled_effect_keys`, `unfulfilled_obligations` and `all_effects_resolved` in the
  same file deliberately query by `task_id` only. `unsettled_effect_keys` excludes
  only `not-performed` and `observed`, so Pending and Unknown remain visible for
  every step and attempt, idempotent or not. `unfulfilled_obligations` accepts only
  an `observed` effect with a resolution timestamp, so `not-performed` fulfils no
  obligation. The cancellation gate in `request_cancel` also rejects a task with any
  pending effect for the whole task, and `propose_action` / `begin_execution_spending_approval`
  fence the exact current `(step, attempt)` without hiding older rows from the
  task-wide helpers.

Source evidence: `crates/orxnud-store/src/task_repo.rs` (definitions at ~4429, 4901,
4917, 5042; cancellation gate ~2948; proposal gate ~3258; recovery ~4072) and
`crates/orxnud-task/src/engine.rs` (task/effect wrappers).

Test evidence (all executed in this reconciliation):
`idempotent_pending_and_unknown_effects_are_unsettled` (1/1),
`an_unresolved_earlier_effect_blocks_even_after_a_later_step` (1/1),
`adjudication_targets_one_exact_effect_and_preserves_history` (1/1),
`v93_effect_scope` (16/16), `v97_effect_visibility` (7/7 including
`recovery_scope_is_not_a_wildcard`, `a_stale_row_from_an_earlier_attempt_does_not_block_the_retry`,
`no_state_in_the_table_hides_an_unresolved_effect_from_recovery`),
`crash_recovery_uncertainty` (22 passed, 1 skipped) and store migration tests (43/43).
The earlier-attempt case is directly covered because
`idempotent_pending_and_unknown_effects_are_unsettled` places Pending on attempt 1
and Unknown on attempt 2 and expects both keys back.

**Classification: VERIFIED — correctly separated; no source change made.**

### B. Release-version consistency

| Version source | Value before | Value now |
|---|---|---|
| Release designation | v1.0.0 | v1.0.0 |
| Cargo workspace/package version | 0.1.0 | **1.0.0** |
| All 17 crate versions | inherited 0.1.0 | inherited 1.0.0 |
| `orxnud --version` | 0.1.0 | **1.0.0** |
| `orxnuctl --version` | 0.1.0 (protocol 1) | **1.0.0 (protocol 1)** |
| Archive filename | `openraynux-0.1.0-…tar.gz` | **`openraynux-1.0.0-…tar.gz`** |
| Archive `VERSION` crate_version | 0.1.0 | **1.0.0** |
| Installed CLI version | 0.1.0 | **1.0.0** |
| Release evidence | intended v1.0.0, packaged 0.1.0 | aligned |

**Authoritative contract:** the workspace `Cargo.toml` version is the release
version; `CARGO_PKG_VERSION` feeds both executables and the archive builder. No
pre-existing project document authorized a separate internal 0.1.0 crate version for
a v1.0.0 release. The earlier `VERSION` note calling that distinction intentional
was introduced by the remediation itself and was therefore not an existing contract.
The inconsistency was corrected by setting the workspace version to 1.0.0; all crates
and `Cargo.lock` inherit it. No application behavior changed.

Changed files: `Cargo.toml`, `Cargo.lock` (regenerated), `scripts/build-release-archive.sh`
(VERSION note), and this document.

The previous artifact was preserved and recorded:
`target/dist/openraynux-0.1.0-x86_64-unknown-linux-gnu.tar.gz`, SHA-256
`45f8556228b4534939fe86345870366680d0671f72708ad3b794f4f1438894c2`. It is
superseded and must not be released.

### C. Artifact verification after correction

- New artifact: `target/dist/openraynux-1.0.0-x86_64-unknown-linux-gnu.tar.gz`,
  format: self-contained user-local Linux tar.gz (not RPM/DEB/AppImage/Flatpak).
- SHA-256: `6e20783ad46ee2642ebbb890acb9253c4daa62d7772f91d81196a651b4a45f0f`,
  identical across two consecutive builds.
- `VERSION`: `crate_version=1.0.0`, `release_qualified_as=v1.0.0`,
  `source_head=9e42f1ac…`, note now states the crate version is authoritative.
- Embedded versions: `orxnud 1.0.0`, `orxnuctl 1.0.0 (protocol 1)`.
- Contents: three mode-0755 binaries, `VERSION`, `README.txt`, `SHA256SUMS`,
  `install.sh`, `uninstall.sh`; no credentials, user state, audit artefacts or build
  outputs. Archive checksums verified.
- Disposable install: installed into a temp prefix, reported version 1.0.0,
  refused an overwrite without truncating the manifest, started an isolated daemon
  (socket + persistent lock + `task/create` succeeded), stopped cleanly, and
  uninstall removed exactly the three binaries while preserving the state database.
  A first install-script defect (refused overwrite erased the manifest, leaving
  binaries on uninstall) was found by this test and fixed before the final rebuild.

### D. Reconciliation verification and status

Final source-tree manifest: `target/dist/source-tree-manifest.txt`, SHA-256
`f3617beea49651d7fbdeb30453867970cd33d92d4d1a36ecc757ac4a834f3180` (62 files:
every tracked-modified/untracked file except `target/` and this document, plus HEAD,
index hash, tracked diff hash, toolchain, release artifact and superseded artifact
hashes).

Commands executed: `cargo fmt --all -- --check` PASS; `cargo check --workspace` PASS;
`cargo test --workspace --no-run` PASS; `cargo test --workspace` PASS (106 ok groups,
0 failures); `cargo nextest run --workspace --no-fail-fast` PASS (2232 passed, 6
skipped, 0 leaky); `CI=true RUSTFLAGS="-D warnings" ./scripts/ci-gates.sh` PASS with
G12 skipped (no release tag); archive builds and install/uninstall as above.

This reconciliation changes the release *artifact identity* but not the release
decision. G12 remains NOT VERIFIED; full hosted CI, native packages, production
migration, provider operations, production daemon, desktop UI, backup/restore CLI,
privileged audit truncation, weaker state/audit contracts, same-task continuation and
the D9/D10/D11b-4/OD-024 boundaries remain as previously recorded.


## v0.5.0 Linux MVP release qualification — 2026-12-02

### 1. Release strategy and owner decision

The owner selected **OD-025 — Alias D12 — Release strategy: v0.5.0 Linux MVP /
Early Access** (`docs/19-owner-decisions.md`), recorded 2026-12-02. It supersedes
**only the version-specific platform assumption** in OD-001/D1: v0.5.0 is Linux-only
Early Access; future v1.0.0 is intended to be a substantially more complete, stable
release officially supporting Linux and Windows after genuine implementation and
platform-specific qualification. The original D1 record, Windows source preservation,
D9, D10, D11b-4, OD-024 and all other settled decisions remain unchanged. ADR-0026,
Q-OPEN-22, the owner register and `docs/README.md` were updated with minimal
supersession notes; protected audit documents were not touched.

### 2. Exact v0.5.0 MVP scope

| Capability | Classification | Basis |
|---|---|---|
| Linux x86_64 daemon, UDS IPC, root-derived `daemon.lock`, exclusive kernel ownership | **MVP CORE** | implemented, tested; single supported platform |
| MVP TUI: startup, daemon status, task inspection, pending/`NeedsVerification`, approval/execute/complete/cancel presentation, two-step cancellation, graceful quit | **MVP CORE** | 109 unit tests plus real pty run |
| CLI: `doctor`, `task create/list/claim/complete`, provider credential config | **MVP CORE** | 126 tests plus live disposable flows |
| Authorization: attempt identity, v4 proposal-bound approval, legacy v3, exact claim generation | **MVP CORE** | Packages 1–2 suites, full workspace |
| Process control: bwrap launch gate, registration-before-execution, `OwnedProcess`, exact claim loss only | **MVP CORE** | sandbox/isolation and control suites |
| Conservative recovery, D10 adjudication, durable audit delivery, audit chain v19 | **MVP CORE** | Package 5/6 suites, full workspace |
| Fresh schema 19, supported upgrades, newer-schema refusal, preservation of historical indeterminacy | **MVP CORE** | 54 migration + 33 backup tests |
| Reproducible Linux user-local tar.gz with install/uninstall and user-data preservation | **MVP CORE** | built twice, identical hash, disposable install |
| Canonical local CI gate set (G1–G11, G13–G17) | **MVP CORE** | `CI=true` gate script PASS |
| Scripted provider for deterministic offline evaluation | **MVP SUPPORTED** | documented test provider; 7 config tests |
| Real provider HTTP/credential operations | **EARLY ACCESS LIMITATION** | offline config only; no external operation authorized |
| Verified store snapshot/restore API without operator CLI | **EARLY ACCESS LIMITATION** | 33 tests; no shipped backup command |
| Native `.rpm`/`.deb`/AppImage/Flatpak packages | **DEFERRED / NOT REQUIRED** | no recipe or builder in scope |
| Desktop/Tauri UI | **DEFERRED** | absent from this tree |
| Windows implementation and official support | **DEFERRED TO v1.0.0** | source preserved, not qualified |
| Full hosted CI workflow execution | **ENVIRONMENTAL / DEFERRED** | local canonical gates executed; hosted runner not used |
| G12 semver comparison | **PUBLISHING PREREQUISITE** | no release tag; gate skipped |
| Same-task continuation A/B, direct retry, logical-effect ID | **NOT IMPLEMENTED / EXCLUDED** | unresolved owner decision / OD-024 |
| pidfd or selected kernel floor; descendant-empty verification | **KNOWN LIMITATION** | not established |
| Privileged terminal-suffix audit truncation | **KNOWN LIMITATION** | self-contained chain cannot detect it |

Tested platform: `x86_64-unknown-linux-gnu`, glibc 2.44, Linux
`7.3.4-300.fc45.x86_64`. Other distributions are unverified, not claimed supported.

### 3. Exact tested source-tree identity

- HEAD `9e42f1ac32acbd49d8a96973da66df88b24762ec` on `feat/tui-preview-correctness`.
  HEAD alone is **not** the product: the worktree contains tracked modifications and
  untracked source files. Index hash `e1ffe619…`; no staged changes.
- Deterministic manifest: `target/dist/source-tree-manifest.txt`, SHA-256
  `30dd7e8ea987d5c559fbd11bf5008daf5ae7e8981de6cd2d141847a90b68c110`. It hashes 62
  tracked-modified/untracked files (including packaging and decision records), HEAD,
  index hash, tracked diff hash, toolchain, target and artifact hashes. Excluded:
  `target/`, the manifest itself, and this evidence document (self-reference).
- Toolchain: `rustc 1.98.1 (48a229cea 2026-09-01)`, `cargo 1.98.1 (797e8a9bc 2026-08-05)`.
- Schema version 19.

### 4. Version consistency

Workspace `Cargo.toml` version is `0.5.0`; all 17 crates inherit it and `Cargo.lock`
was regenerated. Verified outputs: `orxnud 0.5.0`, `orxnuctl 0.5.0 (protocol 1)`,
both embedded in the archive and after installation. Archive filename, `VERSION`
(`crate_version=0.5.0`, `release_qualified_as=v0.5.0`) and this evidence agree.
The prior `openraynux-1.0.0-x86_64-unknown-linux-gnu.tar.gz`
(`6e20783ad46ee2642ebbb890acb9253c4daa62d7772f91d81196a651b4a45f0f`) is preserved
and **superseded**; the older `0.1.0` artifact also remains as historical evidence.

### 5. Artifact and installation

- Artifact: `target/dist/openraynux-0.5.0-x86_64-unknown-linux-gnu.tar.gz`, SHA-256
  `cd7beb7976bd05f020eece7f7a1171666e7dc796a10c0671f00ce07a07c67185`, identical
  across two consecutive builds.
- Inventory: mode-0755 `orxnud`, `orxnuctl`, `orxnu-tui`; `VERSION`, `README.txt`,
  `SHA256SUMS`, `install.sh`, `uninstall.sh`. No credentials, secrets, user state,
  audit artefacts or build outputs. Archive checksums verified.
- Disposable install: user-local prefix install, version outputs 0.5.0, refused
  overwrite without damaging the manifest, daemon created socket and persistent
  `daemon.lock`, second daemon refused (exit 1), `doctor` reported real capabilities,
  `task create`/`list` worked, shutdown and restart preserved the task, an independent
  pre-created state root served independently, uninstall removed exactly the three
  binaries and preserved the state database. (The first independent-root attempt
  failed only because the harness had not created the root; the daemon deliberately
  refuses to create it. With the root prepared, the gate passed.)
- Real TUI pseudo-terminal run against the installed daemon: exit 0, rendered
  `OpenRayNux`, `daemon=running` and the pending task `v05-1`.

### 6. Verification commands and results

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | PASS |
| `cargo check --workspace` | PASS |
| `cargo test --workspace --no-run` | PASS |
| `cargo test --workspace` | PASS: 106 `test result: ok` groups, 0 failures (94.08s) |
| `cargo nextest run --workspace --no-fail-fast` | PASS: 2232 passed, 6 skipped, 0 leaky |
| `cargo build --release --workspace` | PASS |
| `CI=true RUSTFLAGS="-D warnings" ./scripts/ci-gates.sh` | PASS; G12 skipped (no tag) |
| store migration / backup | 54/54, 33/33 passed |
| ownership / doctor / isolation / crash recovery | 6/6, 7/7, 26/26, 22 passed + 1 skipped |
| TUI / CLI suites | 109/109, 126/126 passed |
| archive builds ×2 and install/uninstall | PASS, identical SHA-256 |

One initial post-version-change `cargo test --workspace` run saw a transient
`InstallationAlreadyOwned` in one continuation test; isolated and full-binary reruns
and a clean full workspace rerun all passed with no source change.

### 7. Limitations and gates not claimed

Mandatory MVP blockers: none observed. Remaining items are explicitly disclosed:
no operator backup/restore CLI (users should keep an offline copy of the state
directory while the daemon is stopped and treat it as best-effort, not an online
backup); no real provider calls under this authorization; no native packages; no
desktop UI; no Windows qualification until v1.0.0; hosted CI and G12 not executed;
privileged audit truncation, weaker state/audit contracts, D9/D10/D11b-4/OD-024
boundaries, unresolved same-task continuation, accepted-plan indeterminacy, no
pidfd/kernel floor, and best-effort descendant termination remain as recorded.

### 8. Decision

**v0.5.0 RELEASE QUALIFICATION COMPLETE — RELEASE READINESS VERIFIED** for the
documented Linux MVP / Early Access contract: every mandatory gate above was
executed with passing evidence, the artifact is reproducible and correctly
identified, and all accepted limitations are disclosed. This is not a v1.0.0
stability claim, a Windows-support claim, or a publication authorization.


## Apache 2.0 compliance clarification — 2026-12-02

This addendum corrects an earlier compliance assessment and records the
file-level review required by Apache License 2.0 Section 4(b). It preserves all
historical qualification and licensing evidence above.

### Licensing history

The workspace previously declared `Apache-2.0 OR MIT`. An `OR` expression offers
recipients a choice, so Apache 2.0 was already an available license for the
project-owned code before the metadata was narrowed to `Apache-2.0`. It is
therefore incorrect to describe Apache 2.0 as entirely new to this codebase,
and the earlier claim that Section 4(b) was inapplicable for that reason is
withdrawn. OD-026 remains the owner's decision to standardize on Apache-2.0.

### Section 4(b) file-level review

Section 4(b) requires modified files to carry prominent notices stating that
they were changed. Review of the 55 tracked modified files found:

- 54 distributable project files existed in HEAD and are modified in the
  worktree (48 Rust sources/tests, 4 Markdown documents, 2 TOML manifests).
  Each now begins with a neutral notice: `Modified by OpenRayNux contributors.`
  in the appropriate comment syntax (`//`, `#`, or HTML comment). This notice
  states modification only; it invents no copyright holder, author or date and
  does not replace any existing attribution.
- `Cargo.lock` is generated by Cargo and carries its own generated-file banner;
  no hand-written notice was inserted. It is not a hand-modified source file.
- New project files (the four new Rust modules, new governance/evidence
  documents, the archive builder, the license generator and its vendored
  upstream license texts) are new works, not modifications of a pre-existing
  Work, so no Section 4(b) notice was added.
- The canonical root `LICENSE` and retrieved third-party license texts were
  left byte-identical to their upstream sources; inserting notices there would
  modify upstream license text.
- `AGENTS.md` is local-only, excluded via `.git/info/exclude`, and is neither
  distributed nor modified.

No existing copyright or attribution statement was deleted or rewritten. No
notice was added to untouched files.

### Third-party license resolution

The four previously unresolved packages were resolved from the exact commit
recorded in each published crate's `.cargo_vcs_info.json`:

| Package | Version | Upstream revision | Texts | SHA-256 |
|---|---|---|---|---|
| defmt-parser | 1.0.0 | `knurling-rs/defmt@4a8cdb44891ed57b8ff5a023b6bec7137c48708f` | `LICENSE-APACHE`, `LICENSE-MIT` | `8173d5c2…`, `2710a622…` |
| ratatui-termina | 0.1.0 | `ratatui/ratatui@e665c36cb14752a61cd777fbd06dbef8474f2add` | workspace-root `LICENSE` (MIT) | `50eb43e8…` |
| vtparse | 0.6.2 | `wez/wezterm@edeae72b5fc55c7fa4aa1d08bbefd08c5493f757` | workspace-root `LICENSE.md` (MIT) | `37db33bb…` |
| wezterm-input-types | 0.1.0 | `wez/wezterm@d5ca5509b95edc31291ba29bd1fcbf3f0b12c92d` | workspace-root `LICENSE.md` (MIT) | `37db33bb…` |

The texts are vendored under `third-party-licenses/` with full provenance in
`third-party-licenses/PROVENANCE.md`. `scripts/generate-third-party-licenses.sh`
verifies each local SHA-256 before inclusion, preserves each declared SPDX
expression (including `MIT OR Apache-2.0` for defmt-parser), and fails clearly
on a missing or mismatched source. Two consecutive runs produced identical
`THIRD-PARTY-LICENSES` SHA-256 values; the document now contains 292 dependency
entries, 5 verified vendored license texts and 0 unresolved entries.

### Status

Apache-2.0 licensing review: Section 4(b) addressed by file-level notices;
Section 4(d) not applicable because no NOTICE-bearing upstream work was found;
third-party redistribution material is included in the archive builder. The
existing qualified archive was not rebuilt during this compliance work, so the
final licensed artifact must be rebuilt after the authorized commit sequence.


## Final signed release verification — 2026-12-02

This section records verification of the actual committed release source, not
an earlier working-tree report. Historical qualification and remediation
entries above are preserved.

### Signed commit sequence

| Order | Full SHA | Subject | Signed / verified |
|---|---|---|---|
| 1 | `c8638b8f3bee113215fa1a1a93c8f8e79931573c` | `feat(core): durable authorization, process control, recovery and audit integrity` | SSH Ed25519 / PASS |
| 2 | `483504ad773411f7d25fc738045f98406b3d07ff` | `docs: record owner decisions and preserve Phase 7B governance` | SSH Ed25519 / PASS |
| 3 | `d3befca38b48af2c39067c3116f481de75f42237` | `build: declare Apache-2.0 licensing and align v0.5.0 packaging` | SSH Ed25519 / PASS |

All three commits report: `Good "git" signature for rayiesamin@gmail.com with
ED25519 key SHA256:1F2n+bcYFiA0oLR1ukgvZNHkJ6fZJT86q6Wn9M3yfeo`. Author and
committer are `Rayees Amin <rayiesamin@gmail.com>`.

**Release source identity:** Commit 3, tree
`f8413937e78b2fdeadf499432581904080c493fb`. This evidence document is the
final documentation commit (Commit 4) and is not part of the release source.

### Verification on the committed source

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | PASS |
| `cargo check --workspace --locked` | PASS |
| `cargo metadata --no-deps --format-version 1` | PASS — `Apache-2.0`, `0.5.0`, 17 packages |
| `cargo deny check licenses` | PASS — `licenses ok` |
| `cargo test --workspace --locked` | PASS — 106 `test result: ok` groups, 0 failures, 187.28s |
| `cargo nextest run --workspace --locked --no-fail-fast` | PASS — 2232 passed, 0 failed, 6 skipped, 0 leaky |
| `CI=true RUSTFLAGS="-D warnings" ./scripts/ci-gates.sh` | PASS — all selected gates, G12 skipped (no release tag), 290.42s |
| `scripts/generate-third-party-licenses.sh` twice | PASS — identical SHA-256 `dad82fd9fcd74a70b66b9c8db0a9cfdda20be88a67b3140faeb987b0e0b953ce` |

The third-party document contains 292 dependency entries, 5 verified vendored
license texts, and zero unresolved entries. The root `LICENSE` remains the
canonical Apache 2.0 text (`cfc7749b…`). Section 4(b) modification notices are
present on all 54 tracked files modified from HEAD; `Cargo.lock`, generated
files, upstream license texts and new files are excluded by the documented
file-level rule.

### Release artifact and manifest

- Archive: `target/dist/openraynux-0.5.0-x86_64-unknown-linux-gnu.tar.gz`
- SHA-256: `ef0da065928ac3a19ca96285d009e272a953ab0d70ac38681bd5d680c3a01a94`
- Two consecutive builds produced the same hash.
- `VERSION`: `crate_version=0.5.0`, `release_qualified_as=v0.5.0`,
  `source_head=d3befca38b48af2c39067c3116f481de75f42237` (Commit 3).
- Inventory: three mode-0755 binaries, `VERSION`, `README.txt`, `SHA256SUMS`,
  `LICENSE`, `THIRD-PARTY-LICENSES`, `install.sh`, `uninstall.sh`; no agents
  files, credentials, databases, logs, audit records or build caches.
- Disposable install: user-local install reported 0.5.0 binaries, license files
  present, isolated daemon created socket and persistent `daemon.lock`, doctor
  reported wired store/audit and tier-1 capability, `task create`/`list`
  worked, shutdown preserved the lock file, uninstall removed exactly the
  installed binaries and preserved the state database.
- Source-tree manifest: `target/dist/source-tree-manifest.txt`, SHA-256
  `2310d0708b049a60fab3c4b2b1891f9bb9820ef36d100e0ab837ab946a8c88b6`. It
  records Commit 3, its tree, the committed tree inventory hash, an empty
  working-tree diff hash, toolchain, target and the artifact hash. Excluded:
  `target/`, the manifest itself, this evidence document, and locally excluded
  `AGENTS.md`.
- The old `cd7beb79…` archive was preserved outside the repository before
  replacement: `/tmp/opencode/qualified-archive-backups/openraynux-0.5.0-cd7beb7976bd05f020eece7f7a1171666e7dc796a10c0671f00ce07a07c67185.tar.gz`.

### Remaining limitations

No push is authorized, so no hosted CI run exists for these three signed
commits and GitHub `verified: true` for them remains pending. G12 remains
skipped without a release tag. Previously accepted limitations remain:
privileged audit truncation, weaker state/audit contracts, accepted-plan
indeterminacy, same-task continuation unresolved, D9/D10/D11b-4/OD-024
boundaries, no pidfd/kernel floor, best-effort descendant termination, and
no v1.0.0 stability or Windows-support claim.

Local verification of the committed v0.5.0 Linux MVP source passed; remote
verification and publication remain separate, later decisions.

## I. Release decision

**RELEASE EVIDENCE COMPLETE — RELEASE READINESS NOT VERIFIED.**

Package 6 is complete as a bounded implementation and verification record, but
the unverified release gates in section H prevent a claim that v1.0.0 is
release-ready.

The 2026-11-30 release qualification reached the same conclusion independently:
**RELEASE QUALIFICATION COMPLETE — RELEASE READINESS NOT VERIFIED**, with the
blockers and risks recorded in the qualification section above.

2026-12-01 remediation conclusion: **REMEDIATION COMPLETE — RELEASE QUALIFICATION
READY FOR FINAL REVIEW**. Release readiness remains a separate decision.

2026-12-01 final reconciliation: **FINAL RECONCILIATION COMPLETE — READY FOR
RELEASE-READINESS REVIEW**. Release readiness remains
**RELEASE READINESS NOT VERIFIED**.

2026-12-02 v0.5.0 decision: **v0.5.0 RELEASE QUALIFICATION COMPLETE — RELEASE
READINESS VERIFIED** for the Linux MVP / Early Access scope; the earlier v1.0.0
qualification and reconciliation entries remain historical.

2026-12-02 final signed sequence: **FOUR SIGNED LOCAL COMMITS CREATED — LOCAL
RELEASE VERIFICATION PASSED**; GitHub verification and hosted CI for the new
commits remain pending because no push was authorized.


## Phase D reconciliation — 2026-12-09

This section is documentation-only. No source, test, manifest, or configuration
was changed by Phase D; the two ADR additions, three verification rows, and six
pending owner decisions it produced are listed below. Earlier sections are
historical records for other trees and are preserved unchanged; in particular
the 2026-12-02 qualification above was measured on branch
`feat/tui-preview-correctness` at `9e42f1ac…`, **not** on the current tree.

### Tested source-tree identity

- Branch: `fix/windows-test-cfg-v0.5.0`; HEAD:
  `c1abba029337c314e5b15a93dc2750ec8cd36a3a`; upstream
  `origin/fix/windows-test-cfg-v0.5.0`, ahead 12.
- Worktree at verification: not clean — 33 tracked files modified (Phase
  A/B/B.1/C/C.1/C.2 cumulative, unstaged) plus one untracked file
  (`crates/orxnud-protocol/src/cancellation.rs`). Tracked diff hash
  (`git diff | sha256sum`) `d88a73fa…` before Phase D documentation edits.
- Toolchain: `rustc 1.98.1`/`cargo 1.98.1` are **not** what this host provides;
  measured here: `rustc 1.100.0 (Fedora 1.100.0-1.fc45)`,
  `cargo 1.100.0`, `Linux 7.3.4-300.fc45.x86_64 x86_64`.
- Schema and version claims from earlier sections were not re-measured in
  Phase D and are not restated as current-tree facts.

### Commands executed in Phase D (this tree)

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | PASS (exit 0) |
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS (pre-existing manifest warnings only) |
| `cargo build --bins` | PASS |
| `cargo test -p orxnud-protocol` | PASS: 32 passed |
| `cargo test -p orxnud-store` | PASS: lib 409 passed, 1 ignored; all suites ok |
| `cargo test -p orxnud-task` | PASS: 17 suites ok (270 passed, 5 ignored) |
| `cargo test -p orxnuctl --lib` | PASS: 147 passed |
| `cargo test -p orxnu-tui` | PASS: 114 lib + 47 bin passed |
| `cargo test -p orxnud-daemon --lib` (cargo layout) | 283 passed, 2 failed — environmental helper-discovery pair |
| daemon lib binary copied beside helpers (`/tmp`) | PASS: 285 passed, 0 failed |
| daemon `tasks` binary copied beside helpers | PASS: 39 passed, 0 failed |
| CLI E2E copied layout | 44 passed, 1 failed (`a_sandbox_refusal_leaves_the_task_cancellable`, inherited; V-122) |
| `CI=true RUSTFLAGS="-D warnings" ./scripts/ci-gates.sh` | FAIL (exit 1): G5, G8, G9, G11, G12 failed; G1, G2, G2d, G3, G4, G6, G7, G10, G13 (183 self-tests), G14, G15, G16, G17 passed |

Gate failure classification (exact log lines): G5 `wasm32-unknown-unknown is not
installed`; G8 `cargo-deny is not installed`; G11 `cargo-audit is not installed`;
G12 `cargo-semver-checks is not installed` (and no release tag exists); G9 fails
in the coverage-provenance pre-step with `no hostile_helper-* binary in
target/debug/build/orxnud-capability/<hash>/out` — the established environmental
binary-layout mechanism. None of these is a code failure reproduced in the
component suites above, and none is relabelled a pass.

### Documentation produced by Phase D

- ADR-0061 (truthful cancellation outcomes; two-transaction fence) and
  ADR-0062 (recovery ownership and type-sealed committed-cancellation
  evidence), appended to `docs/09-decisions.md` following its conventions.
- V-120 (Phase C.2 AUD-01..04 verified), V-121 (this gate evidence), V-122
  (inherited E2E failure, FAILED-visible) in `docs/12-verification-register.md`.
- OD-027..OD-032 (all **PENDING**) in `docs/19-owner-decisions.md`: R-01 guard,
  R-02 COMMIT-injection evidence, R-03 row-proof acceptance, mandatory-gate
  definition, inherited E2E disposition, and the `orxnu`→`ornux` / Review
  Item 4 deferral (no prior record exists in the repository).
- This section. `docs/README.md` ADR/V-row counts corrected to the measured
  values (60 primary ADRs through ADR-0062; 122 V rows through V-122).

### Readiness conclusion for this tree

**BLOCKED.** The canonical gate set recorded as MVP CORE in the 2026-12-02
section above (G1–G11, G13–G17, with G12 as a publishing prerequisite) did not
pass on this tree: G5/G8/G11/G12 lack their tools in this environment, G9 is
blocked by the environmental binary layout, no release tag exists for G12, the
copied-layout CLI E2E suite retains one inherited failure, and OD-027..OD-032
are unresolved owner decisions. Component suites and the copied-layout daemon
suites pass, and no new code defect was found by Phase D; but that is not a
release-readiness verdict for this tree. No tag, release, or publication action
was taken.


## Phase D.1 investigation — 2026-12-09

Documentation-only investigation on the same tree as the Phase D section
above (branch `fix/windows-test-cfg-v0.5.0`, HEAD `c1abba0…`, 36 tracked
files modified including Phase D's five documentation files). No source,
test, manifest, or configuration was changed.

### G9 root cause (verified by experiment)

G9's coverage-provenance pre-step runs the payload test
`suites::governed_path::v46::the_payload_is_constrained_before_it_executes_work`.
That test locates its sandbox payload by scanning its own executable
directory for `hostile_helper-*`
(`crates/orxnud-capability/src/tests/support/mod.rs` `helper_path`); the
helper is the test binary of
`crates/orxnud-platform-sandbox/tests/hostile_helper.rs`. On this host
(rustc/cargo 1.100.0) the capability lib-test binary cargo executes sits
alone in `target/debug/build/orxnud-capability/<hash>/out/`, while
`hostile_helper-*` binaries exist under `target/debug/deps/` and the
sandbox package's own build-out directory. Experiment (outside the
repository): the same test binary fails alone with the G9 assert message and
passes with a `hostile_helper-*` sibling copied beside it, recording real
kernel cgroup intervention. Classification: **BLOCKED (environmental
toolchain layout)**, not a code failure. Remediation options for a future
authorized change: run gates on a toolchain/host whose test binaries land
in the shared `deps/` directory; teach the test-support scan a
`deps/`-relative candidate (test-support only); or copy the helper beside
the test binary in the gate script (test-infrastructure only). None was
applied in Phase D.1. This is the same root mechanism as the daemon-suite
copied-layout workaround, but G9's script invokes `cargo test` internally,
so that workaround does not apply to it.

### Gate classification (proposal, not policy change)

Readiness gates (must pass in a prepared environment for a Linux MVP
readiness declaration): G1 format, G2 dependency graph, G2d authority
boundary, G3 platform boundary, G4 unsafe, G5 portable core (wasm), G6
clippy, G7 workspace members, G8 licences/supply chain, G9 tests, G10 secret
hygiene, G11 vulnerabilities, G13 boundary-gate self-tests, G14 CI toolchain
pinning, G15 rustdoc, G16 migration snapshot path, G17 recovery-aware opens.
Publishing-only: G12 semver (requires a release tag; docs/21 already records
it as a publishing prerequisite). Platform/hosted-specific CI jobs
(windows-check, windows-portability, sandbox-integration,
resource-enforcement, portable-core) are not local readiness gates; per
OD-025 they belong to the deferred v1.0.0 scope. Formal adoption is OD-030,
still **PENDING** owner decision.

### V-122 diagnosis (summary; full text in V-122)

Test-only stale expectation. Post-sandbox-refusal state is `running` with
the approval spent; re-approval is refused by the task-state pre-check
(`proposal-already-decided`) before the consumed check is reachable —
consistent with the approved Phase A/B taxonomy and the same test's step 2.
Fail-closed either way; no security regression indicated. Proposed
correction (not applied): assert `proposal-already-decided` on this path.
Disposition: OD-031, PENDING. V-122 remains FAILED until corrected and
re-verified under separate authorization.

### Residual limitations reassessed

- **R-01 (P3):** `decide()` has no explicit `no_replay` guard; protection is
  the phase invariant (identical-tuple setters all set `Failed`;
  `AwaitingReview` only post-clear). No reachable bypass found. Smallest
  future hardening: add `no_replay` to decide's entry guard. → OD-027.
- **R-02 (P3):** genuine Tx1 COMMIT error still unexecuted; rusqlite 0.41.1
  source + read-back classifiers (`commit_error_readback_classifications_are_exact`)
  are the evidence. A dedicated injection seam would be test-infrastructure
  work with no production-code change. → OD-028.
- **R-03 (P3, accepted B.1):** row-based `verify_durable_cancellation`
  remains crate-mintable; C.2 sealed the evidence path without widening the
  row path (same callers). → OD-029 (confirmation pending).

### OD-032 reconciliation

The `orxnu` → `ornux` migration and Review Item 4 are recorded in OD-032 as
**OWNER DECISION CONFIRMED — DEFERRED BEYOND v0.5.0**. Repository evidence is
consistent: no rename work has begun, names are unchanged, and neither item
appears in the v0.5.0 MVP scope above. No implementation was started.

### Remaining verification plan (dependency-ordered)

| # | Item | Prerequisite | Exact documented command | Blocks |
|---|---|---|---|---|
| 1 | G5 wasm target | install `wasm32-unknown-unknown` (gate message: `rustup target add wasm32-unknown-unknown`) | `./scripts/ci-gates.sh G5` | readiness |
| 2 | G8 cargo-deny | install pinned tool (ci.yml install-action) | `./scripts/ci-gates.sh G8` | readiness |
| 3 | G11 cargo-audit | install pinned tool | `./scripts/ci-gates.sh G11` | readiness |
| 4 | G9 layout | toolchain/host with shared `deps/` layout, or authorized test-support scan fix | `./scripts/ci-gates.sh G9` | readiness |
| 5 | V-122 correction | owner authorization (OD-031) | copied-layout CLI E2E (expect 45/45) | readiness evidence |
| 6 | Full canonical run | 1–4 prepared | `CI=true RUSTFLAGS="-D warnings" ./scripts/ci-gates.sh` | readiness |
| 7 | G12 semver | `cargo-semver-checks` + release tag at publishing | `./scripts/ci-gates.sh G12` | publishing only |
| 8 | PTY TUI | ignored harness exists | `cargo test -p orxnuctl --test phase1_done_tui_e2e -- --ignored` | readiness evidence (owner may require) |
| 9 | Mutation | clean/committed tree (`scripts/mutate.sh` refuses dirty trees) | `scripts/mutate.sh` | deferred evidence |
| 10 | Windows / Tier-1 cross-host | hosted runners / capable host | `.github/workflows/ci.yml` windows jobs; `scripts/run-sandbox-tests.sh --host` | deferred platform (v1.0.0) |
| 11 | COMMIT injection | seam decision (OD-028) | new fault test (not yet existing) | accepted limitation unless owner requires |

No readiness declaration is made by this section.


## Phase D.2 preparation — 2026-12-09

Preparation only: no patch applied, no owner decision resolved, no runtime or
test source changed. Baseline re-verified identical to the Phase D end-state
(36 tracked modified, hash `a77da615…` before this section).

### V-122 proposed correction (NOT APPLIED — awaiting owner authorization, OD-031)

Diagnosis re-verified at current line numbers. After the sandbox refusal the
task is `running` under its lease with the approval spent. Re-approval hits
the task-state pre-check in `approve_proposal`
(`crates/orxnud-daemon/src/runtime.rs:5019`: `state != WaitingForUser` →
Conflict `proposal-already-decided`) before the consumed-approval check
(`:5102`, reachable only when the task is waiting again). The sibling daemon
test at `runtime.rs:8661-8726` pins both precedences deliberately:
already-decided when not waiting, `approval-already-consumed` when waiting
with a consumed row. The E2E expectation at `crates/orxnuctl/tests/cli_e2e.rs:3640`
is therefore stale; behavior is fail-closed (steps 2/4/5 of the same test
pass: re-execute refused, re-claim refused, cancel succeeds with lease
cleared).

Proposed minimal test-only patch (unified diff; NOT APPLIED):

```diff
--- a/crates/orxnuctl/tests/cli_e2e.rs
+++ b/crates/orxnuctl/tests/cli_e2e.rs
@@ -3633,13 +3633,17 @@
-    // 3. Re-approval is refused because the approval was consumed.
+    // 3. Re-approval is refused by the task-state pre-check: the task is
+    //    running, not waiting-for-user, so the consumed-approval check is
+    //    never reached (precedence pinned by daemon taxonomy test 6a).
     let reapproved = rpc_call(
         &root.join("orxnud.sock"),
         "capability/approve",
         serde_json::json!({"proposal": proposal_id, "ttl_ms": 60_000}),
     );
+    assert_eq!(reapproved["error"]["code"], -32041, "{reapproved}");
     assert_eq!(
-        reapproved["error"]["data"]["reason"], "approval-already-consumed",
-        "the approval was already consumed: {reapproved}"
+        reapproved["error"]["data"]["reason"], "proposal-already-decided",
+        "the running task cannot be re-approved: {reapproved}"
     );
+    let detail = reapproved["error"]["data"]["detail"].as_str().expect("detail");
+    assert!(detail.contains("not waiting-for-user"), "{reapproved}");
```

The `approval-already-consumed` invariant remains covered where it is
reachable (waiting task, consumed row) by the daemon taxonomy test; no
security assertion is removed — the patch strengthens this step by also
pinning the error code and detail. Post-authorization verification:
copied-layout single test, then full copied-layout CLI E2E (expected
45 passed, 0 failed), `cargo test -p orxnuctl --lib`,
`cargo test -p orxnud-daemon --lib phase_a_refusal_reasons_and_jsonrpc_wire_mapping_are_preserved`
(already passing pre-patch), `cargo fmt --check`, clippy on the test target.

### Owner decision brief (all remain PENDING except OD-032)

Prepared in full in the Phase D.2 report: OD-008 (numeric exit codes for
undetermined outcomes; direction already SELECTED in OD-008, numerics
pending — current binary exits 0 for in-band Unknown per the documented
binary contract in `crates/orxnuctl/src/main.rs`), OD-027 (R-01 decide
guard), OD-028 (R-02 COMMIT-injection evidence depth), OD-029 (R-03
row-proof acceptance carry-forward), OD-030 (readiness vs publishing gate
split — G12 publishing-only proposed), OD-031 (V-122 disposition: authorize
the test-only patch above, accept known-red, or revisit taxonomy).
OD-032 remains CONFIRMED DEFERRED BEYOND v0.5.0. No decision was resolved
by this phase; V-122 remains FAILED.


## Phase D.4 reconciliation — 2026-12-09

Documentation-only reconciliation following the owner-authorized Phase D.3
correction. No source, test, manifest, or configuration was changed in this
phase; the V-122 correction itself was applied and verified in Phase D.3.

- **V-122 is now VERIFIED (copied-layout):** the authorized test-only
  correction in `crates/orxnuctl/tests/cli_e2e.rs` asserts error code
  `-32041`, reason `proposal-already-decided`, and the not-waiting-for-user
  detail for re-approval of a running task whose approval was spent. Phase
  D.3 evidence: corrected individual test 1 passed; complete copied-layout
  CLI E2E 45 passed, 0 failed; CLI library 147 passed; daemon taxonomy test
  `phase_a_refusal_reasons_and_jsonrpc_wire_mapping_are_preserved` passed;
  `cargo fmt --check` and CLI Clippy clean. Native-layout execution remains
  NOT VERIFIED (`spawn orxnud: Os { code: 2, kind: NotFound }`); the
  copied-layout pass does not claim native execution.
- **OD-031 is RESOLVED:** OWNER DECISION CONFIRMED — OPTION A AUTHORIZED;
  IMPLEMENTED AND VERIFIED (test-only scope; runtime taxonomy unchanged).
- **V-121 evidence updated, status unchanged:** the CLI E2E sub-evidence is
  now 45/45 copied-layout, but V-121 remains **NOT VERIFIED / BLOCKED**
  because G5 (missing wasm32 target), G8 (missing cargo-deny), G9
  (environmental binary layout), G11 (missing cargo-audit), and G12
  (missing cargo-semver-checks; publishing prerequisite, no tag) remain
  unresolved, and OD-030 (gate policy adoption) is still pending.
- **Other owner decisions unchanged:** OD-008 and OD-027…OD-030 remain
  PENDING; OD-032 remains CONFIRMED DEFERRED BEYOND v0.5.0.
- **Overall release readiness remains BLOCKED.** This reconciliation closes
  the inherited CLI E2E failure only; it does not declare any readiness
  gate green.


## Phase D.7 owner decision reconciliation — 2026-12-09

Documentation-only reconciliation. The project owner explicitly approved all
five recommended options from Phase D.6; this section records them. No code,
test, gate, or configuration was changed, and no verification was newly
executed in this phase.

### A. Owner decisions

- **OD-008 — Option C:** numerical CLI exit-code specification deferred
  beyond v0.5.0. The previously selected direction (dedicated non-zero code
  for undetermined outcomes) remains selected and is not reversed; the
  documented 0/1 contract remains in force for v0.5.0. No exit-code values
  are decided by this decision.
- **OD-027 — Option A:** P3 `no_replay` phase-invariant limitation accepted
  for v0.5.0; explicit guard deferred to a future workflow hardening change.
- **OD-028 — Option A:** P3 genuine COMMIT-injection evidence limitation
  accepted for v0.5.0; dedicated seam deferred.
- **OD-029 — Option A:** Phase B.1 acceptance of the row-based durable
  cancellation proof constructor carried forward for v0.5.0; narrowing
  deferred.
- **OD-030 — Option B:** readiness and publishing gates separated (below).

### B. Gate-policy adoption

Readiness (must pass in a prepared environment): G1–G11 and G13–G17.
Publishing prerequisite: G12, mandatory before the publishing operation.
G12 must not force a publishing tag merely to declare pre-publication
readiness. This formally adopts the split already proposed above; it
changes no gate definition or script behaviour, and separating G12 does
not make any other gate pass.

### C. Accepted security limitations

R-01, R-02, and R-03 are accepted v0.5.0 limitations on their original
technical evidence (Phase D.5/D.6 investigations; V-120). No new security
hardening was implemented and no test coverage was added by these
decisions; the limitations remain visible for future milestones
(explicit `decide()` guard; genuine COMMIT-call injection; constructor
narrowing).

### D. CLI contract decision

The documented 0/1 CLI contract remains in effect for v0.5.0; numerical
expansion is deferred beyond v0.5.0 under OD-008 Option C.

### E. Remaining readiness work

G5 (missing wasm32 target), G8 (missing `cargo-deny`), G9 (binary-layout/
provenance), and G11 (missing `cargo-audit`) remain readiness blockers in
this environment; the complete canonical readiness set must still pass in
a prepared environment. G12 is now a publishing prerequisite under the
adopted policy. OD-031 remains resolved (implemented and verified in
Phase D.3, recorded in Phase D.4); OD-032 remains confirmed deferred
beyond v0.5.0.

### F. Overall status

**RELEASE READINESS: BLOCKED**

The policy decisions are complete; the technical readiness gates above
remain unfinished. Historical Phase D through D.6 evidence above is
unchanged.

---

## Phase D.23/D.24 reconciliation — 2026-12-10 (superseding status update)

This section supersedes the status statements above **for the current
cumulative tree only**. Every historical result above (including the
BLOCKED status at F and the Dec-9 gate/tool state) is retained unchanged
as the record of its own time.

- **Owner decisions.** OD-008 (numerical CLI exit codes deferred beyond
  v0.5.0; 0/1 contract stands), OD-027, OD-028, OD-029 (P3 limitations
  accepted for v0.5.0), OD-030 (readiness gates G1–G11 + G13–G17; G12 a
  publishing prerequisite), OD-031 (V-122 correction implemented and
  verified) and OD-032 (deferred beyond v0.5.0) are all RESOLVED in
  `docs/19-owner-decisions.md`. Statements above that they were pending
  describe the Dec-9 position, not the current one.
- **Technical readiness evidence.** In the prepared isolated environment
  (Rust 1.98.1; Fedora 45, kernel 7.3.4-300.fc45, x86_64, cgroup v2
  delegated), the adopted gate set G1–G11 + G13–G17 passed in full in
  Phase D.22: G9 ran **2441 passed, 7 skipped, 0 failed** with coverage
  provenance verified; G11 reported 7 warning-class findings (not
  failures) per `deny.toml` policy. The Dec-9 tool-availability blockers
  (G5/G8/G9/G11) were resolved by that prepared environment, not by
  changing any gate. This evidence is for the single named host above;
  other distributions/kernels remain unverified, as §2 already states.
- **Security work since the snapshot above.** D.19 made the TP7
  conformance workspace private (exclusive creation + owner restriction
  through `FilesystemIdentity`, fail-closed); D.21/D.22 made the v46
  cgroup observation deterministic (observer-confirmed release;
  workload forge attempts refused by read-only release grant) and
  validated hostile-helper protocol compatibility before dispatch.
- **PTY evidence.** The ignored PTY acceptance harness
  (`phase1_done_tui_e2e`, real PTY 120×40, real daemon + TUI) passed on
  the current cumulative tree on 2026-12-10 (pre-commit): 1 passed in
  0.92s. This supersedes reliance on the Dec-02 PTY run for the current
  tree; automated TUI suites in G9 are separate evidence and were not
  substituted for it.
- **G12.** NOT RUN. `cargo-semver-checks` is not installed in the
  verification environment and no release tag exists; under OD-030 G12
  is a publishing prerequisite, run at publishing time against a tag
  baseline. It is not a readiness gate and its absence does not make
  the technical evidence above incomplete.
- **Declaration vs publishing.** Technical readiness *evidence* (the
  gate set above) exists for the current cumulative tree. A release
  *declaration* still requires the release candidate to be committed
  under explicit owner authorization and re-verified on that committed
  tree (Phase D.24 prepared the candidate and stopped at the
  authorization checkpoint; no staging or commit was performed by the
  agent). *Publishing* (tag, G12, artifacts, GitHub release) is not
  authorized by anything in this document and has not occurred. No
  release is declared or published by this evidence.
